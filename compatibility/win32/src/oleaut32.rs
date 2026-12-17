//! oleaut32: BSTRs, VARIANTs, SAFEARRAYs, error objects and dispatch helpers.
//!
//! A BSTR is a UTF-16 string preceded by its byte length (a DWORD) and
//! followed by a NUL; the pointer handed out is the string itself. Blocks
//! come from the process heap and are never cached, so SetOaNoCache has
//! nothing to turn off. VARIANTs, SAFEARRAYs (one or more dense dimensions,
//! deep copied strings/interfaces/variants), IErrorInfo/ICreateErrorInfo and
//! the basic IDispatch helpers follow the Win32 and Wine behaviour in both
//! 64-bit and 32-bit layouts.
#![allow(non_snake_case)]
use crate::kernel32;
use alloc::{boxed::Box, collections::BTreeMap, vec::Vec};
use core::sync::atomic::{AtomicU32, Ordering};
use os_std::sync::Mutex;

const S_OK: u32 = 0;
const S_FALSE: u32 = 1;
const E_INVALIDARG: u32 = 0x8007_0057;
const E_OUTOFMEMORY: u32 = 0x8007_000e;
const DISP_E_BADVARTYPE: u32 = 0x8002_0008;
const DISP_E_TYPEMISMATCH: u32 = 0x8002_0005;
const DISP_E_BADPARAMCOUNT: u32 = 0x8002_000e;
const DISP_E_BADINDEX: u32 = 0x8002_000b;
const DISP_E_ARRAYISLOCKED: u32 = 0x8002_000d;
const E_NOINTERFACE: u32 = 0x8000_4002;
const E_FAIL: u32 = 0x8000_4005;
const E_UNEXPECTED: u32 = 0x8000_ffff;
const E_NOTIMPL: u32 = 0x8000_4001;
const TYPE_E_LIBNOTREGISTERED: u32 = 0x8002_801d;

const IID_IUNKNOWN: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46];
/// {00020400-0000-0000-C000-000000000046}
const IID_IDISPATCH: [u8; 16] = [0x00, 0x04, 0x02, 0x00, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46];

// ---- IErrorInfo / ICreateErrorInfo --------------------------------------------------------

#[repr(C)]
struct ErrorInfo {
    /// IErrorInfo vtable (this pointer = object address).
    ei_vtbl: &'static IErrorInfoVtbl,
    /// ICreateErrorInfo vtable (this pointer = object address + 8).
    ci_vtbl: &'static ICreateErrorInfoVtbl,
    refs: AtomicU32,
    guid: [u8; 16],
    source: u64,
    description: u64,
    help_file: u64,
    help_context: u32,
}

#[repr(C)]
struct IErrorInfoVtbl {
    query_interface: extern "win64" fn(u64, *const [u8; 16], *mut u64) -> u32,
    add_ref: extern "win64" fn(u64) -> u32,
    release: extern "win64" fn(u64) -> u32,
    get_guid: extern "win64" fn(u64, *mut [u8; 16]) -> u32,
    get_source: extern "win64" fn(u64, *mut u64) -> u32,
    get_description: extern "win64" fn(u64, *mut u64) -> u32,
    get_help_file: extern "win64" fn(u64, *mut u64) -> u32,
    get_help_context: extern "win64" fn(u64, *mut u32) -> u32,
}

#[repr(C)]
struct ICreateErrorInfoVtbl {
    query_interface: extern "win64" fn(u64, *const [u8; 16], *mut u64) -> u32,
    add_ref: extern "win64" fn(u64) -> u32,
    release: extern "win64" fn(u64) -> u32,
    set_guid: extern "win64" fn(u64, *const [u8; 16]) -> u32,
    set_source: extern "win64" fn(u64, *const u16) -> u32,
    set_description: extern "win64" fn(u64, *const u16) -> u32,
    set_help_file: extern "win64" fn(u64, *const u16) -> u32,
    set_help_context: extern "win64" fn(u64, u32) -> u32,
}

static IERRORINFO_VTBL: IErrorInfoVtbl = IErrorInfoVtbl {
    query_interface: ei_query_interface,
    add_ref: ei_add_ref,
    release: ei_release,
    get_guid: ei_get_guid,
    get_source: ei_get_source,
    get_description: ei_get_description,
    get_help_file: ei_get_help_file,
    get_help_context: ei_get_help_context,
};

static ICREATEERRORINFO_VTBL: ICreateErrorInfoVtbl = ICreateErrorInfoVtbl {
    query_interface: ci_query_interface,
    add_ref: ci_add_ref,
    release: ci_release,
    set_guid: ci_set_guid,
    set_source: ci_set_source,
    set_description: ci_set_description,
    set_help_file: ci_set_help_file,
    set_help_context: ci_set_help_context,
};

/// IErrorInfo {1CF2B120-547D-101B-8E65-08002B2BD119}
const IID_IERRORINFO: [u8; 16] =
    [0x20, 0xb1, 0xf2, 0x1c, 0x7d, 0x54, 0x1b, 0x10, 0x8e, 0x65, 0x08, 0x00, 0x2b, 0x2b, 0xd1, 0x19];
/// ICreateErrorInfo {22F03340-547D-101B-8E65-08002B2BD119}
const IID_ICREATEERRORINFO: [u8; 16] =
    [0x40, 0x33, 0xf0, 0x22, 0x7d, 0x54, 0x1b, 0x10, 0x8e, 0x65, 0x08, 0x00, 0x2b, 0x2b, 0xd1, 0x19];

fn error_info_from_ei<'a>(this: u64) -> &'a ErrorInfo {
    // SAFETY: an IErrorInfo pointer at the start of an ErrorInfo.
    unsafe { &*(this as *const ErrorInfo) }
}

fn error_info_from_ci<'a>(this: u64) -> &'a ErrorInfo {
    // SAFETY: an ICreateErrorInfo pointer at offset 8 of an ErrorInfo.
    unsafe { &*((this - 8) as *const ErrorInfo) }
}

fn error_info_base_from_ei(this: u64) -> u64 {
    this
}

fn error_info_base_from_ci(this: u64) -> u64 {
    this - 8
}

fn error_info_query(base: u64, riid: *const [u8; 16], out: *mut u64) -> u32 {
    if riid.is_null() || out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's IID and out pointer.
    unsafe {
        let id = *riid;
        if id == IID_IUNKNOWN || id == IID_IERRORINFO {
            ei_add_ref(base);
            *out = base;
            S_OK
        } else if id == IID_ICREATEERRORINFO {
            ci_add_ref(base + 8);
            *out = base + 8;
            S_OK
        } else {
            *out = 0;
            E_NOINTERFACE
        }
    }
}

fn error_info_add_ref(base: u64) -> u32 {
    // SAFETY: base points to a live ErrorInfo.
    unsafe { (*(base as *const ErrorInfo)).refs.fetch_add(1, Ordering::AcqRel) + 1 }
}

fn error_info_release(base: u64) -> u32 {
    // SAFETY: base points to a live ErrorInfo.
    let left = unsafe { (*(base as *const ErrorInfo)).refs.fetch_sub(1, Ordering::AcqRel) - 1 };
    if left == 0 {
        // SAFETY: the last reference: the Box from CreateErrorInfo.
        let e = unsafe { Box::from_raw(base as *mut ErrorInfo) };
        SysFreeString(e.source);
        SysFreeString(e.description);
        SysFreeString(e.help_file);
    }
    left
}

extern "win64" fn ei_query_interface(this: u64, riid: *const [u8; 16], out: *mut u64) -> u32 {
    error_info_query(error_info_base_from_ei(this), riid, out)
}

extern "win64" fn ei_add_ref(this: u64) -> u32 {
    error_info_add_ref(error_info_base_from_ei(this))
}

extern "win64" fn ei_release(this: u64) -> u32 {
    error_info_release(error_info_base_from_ei(this))
}

extern "win64" fn ci_query_interface(this: u64, riid: *const [u8; 16], out: *mut u64) -> u32 {
    error_info_query(error_info_base_from_ci(this), riid, out)
}

extern "win64" fn ci_add_ref(this: u64) -> u32 {
    error_info_add_ref(error_info_base_from_ci(this))
}

extern "win64" fn ci_release(this: u64) -> u32 {
    error_info_release(error_info_base_from_ci(this))
}

extern "win64" fn ei_get_guid(this: u64, out: *mut [u8; 16]) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's GUID.
    unsafe { *out = error_info_from_ei(this).guid };
    S_OK
}

fn error_info_copy_string(src: u64, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let copy = if src == 0 { 0 } else { copy_bstr(src) };
    // SAFETY: the caller's BSTR*.
    unsafe { *out = copy };
    S_OK
}

extern "win64" fn ei_get_source(this: u64, out: *mut u64) -> u32 {
    error_info_copy_string(error_info_from_ei(this).source, out)
}

extern "win64" fn ei_get_description(this: u64, out: *mut u64) -> u32 {
    error_info_copy_string(error_info_from_ei(this).description, out)
}

extern "win64" fn ei_get_help_file(this: u64, out: *mut u64) -> u32 {
    error_info_copy_string(error_info_from_ei(this).help_file, out)
}

extern "win64" fn ei_get_help_context(this: u64, out: *mut u32) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's DWORD.
    unsafe { *out = error_info_from_ei(this).help_context };
    S_OK
}

extern "win64" fn ci_set_guid(this: u64, guid: *const [u8; 16]) -> u32 {
    if guid.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's GUID and the object is uniquely referenced here.
    let base = error_info_base_from_ci(this);
    unsafe { (*(base as *mut ErrorInfo)).guid = *guid };
    S_OK
}

fn error_info_set_string(at: *mut u64, s: *const u16) -> u32 {
    let new = if s.is_null() { 0 } else { SysAllocString(s) };
    if !s.is_null() && new == 0 {
        return E_OUTOFMEMORY;
    }
    // SAFETY: caller passes a field pointer of a live ErrorInfo.
    let old = unsafe { core::mem::replace(&mut *at, new) };
    SysFreeString(old);
    S_OK
}

extern "win64" fn ci_set_source(this: u64, s: *const u16) -> u32 {
    let base = error_info_base_from_ci(this);
    let at = unsafe { core::ptr::addr_of_mut!((*(base as *mut ErrorInfo)).source) };
    error_info_set_string(at, s)
}

extern "win64" fn ci_set_description(this: u64, s: *const u16) -> u32 {
    let base = error_info_base_from_ci(this);
    let at = unsafe { core::ptr::addr_of_mut!((*(base as *mut ErrorInfo)).description) };
    error_info_set_string(at, s)
}

extern "win64" fn ci_set_help_file(this: u64, s: *const u16) -> u32 {
    let base = error_info_base_from_ci(this);
    let at = unsafe { core::ptr::addr_of_mut!((*(base as *mut ErrorInfo)).help_file) };
    error_info_set_string(at, s)
}

extern "win64" fn ci_set_help_context(this: u64, ctx: u32) -> u32 {
    let base = error_info_base_from_ci(this);
    // SAFETY: the object is uniquely referenced here.
    unsafe { (*(base as *mut ErrorInfo)).help_context = ctx };
    S_OK
}

extern "win64" fn CreateErrorInfo(out: *mut u64) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let base = Box::into_raw(Box::new(ErrorInfo {
        ei_vtbl: &IERRORINFO_VTBL,
        ci_vtbl: &ICREATEERRORINFO_VTBL,
        refs: AtomicU32::new(1),
        guid: [0; 16],
        source: 0,
        description: 0,
        help_file: 0,
        help_context: 0,
    })) as u64;
    // SAFETY: the caller's out pointer; return ICreateErrorInfo at offset 8.
    unsafe { *out = base + 8 };
    S_OK
}

static ERROR_INFO: Mutex<BTreeMap<u64, u64>> = Mutex::new(BTreeMap::new());

pub fn thread_exit() {
    let info = ERROR_INFO.lock().unwrap().remove(&os_sys::gettid());
    if let Some(info) = info {
        error_ref(info, 2);
    }
}

fn error_ref(info: u64, slot: usize) {
    if info == 0 {
        return;
    }
    // SAFETY: an IErrorInfo (or other COM interface) whose first three slots
    // are IUnknown; slot 1 is AddRef and slot 2 Release.
    unsafe {
        if crate::wow64::is_active() {
            let vtbl = *(info as *const u32) as u64;
            let f = *((vtbl + 4 * slot as u64) as *const u32);
            crate::wow64::callback(f as u64, &[info]);
        } else {
            let vtable = *(info as *const *const u64);
            let f: extern "win64" fn(u64) -> u32 = core::mem::transmute(*vtable.add(slot));
            f(info);
        }
    }
}

pub(crate) extern "win64" fn SetErrorInfo(reserved: u32, info: u64) -> u32 {
    if reserved != 0 {
        return E_INVALIDARG;
    }
    if info != 0 {
        error_ref(info, 1);
    }
    let old = {
        let mut errors = ERROR_INFO.lock().unwrap();
        if info == 0 {
            errors.remove(&os_sys::gettid())
        } else {
            errors.insert(os_sys::gettid(), info)
        }
    };
    if let Some(old) = old {
        error_ref(old, 2);
    }
    S_OK
}

pub(crate) extern "win64" fn GetErrorInfo(reserved: u32, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller supplies an IErrorInfo* output.
    unsafe { *out = 0 };
    if reserved != 0 {
        return E_INVALIDARG;
    }
    let info = ERROR_INFO.lock().unwrap().remove(&os_sys::gettid());
    if let Some(info) = info {
        // Transfer the thread's retained reference to the caller.
        unsafe { *out = info };
        S_OK
    } else {
        1 // S_FALSE: no error object on this thread.
    }
}

/// The heap block of a BSTR: the 4-byte length sits right before the
/// string, at the end of a 16-byte header.
const HEADER: u64 = 16;

/// A BSTR of `bytes` bytes, copied from `src` (or zeroed when NULL).
fn alloc_bstr(src: *const u8, bytes: u32) -> u64 {
    let Some(block) = kernel32::heap_alloc(HEADER as usize + bytes as usize + 2, true) else { return 0 };
    let s = block + HEADER;
    // SAFETY: a fresh block of HEADER + bytes + 2 bytes; `src` has `bytes`.
    unsafe {
        *((s - 4) as *mut u32) = bytes;
        if !src.is_null() {
            core::ptr::copy_nonoverlapping(src, s as *mut u8, bytes as usize);
        }
    }
    s
}

fn wide_len(p: *const u16) -> usize {
    let mut n = 0;
    // SAFETY: a NUL-terminated UTF-16 string.
    while unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    n
}

extern "win64" fn SysAllocString(s: *const u16) -> u64 {
    if s.is_null() {
        return 0;
    }
    alloc_bstr(s as *const u8, (wide_len(s) * 2) as u32)
}

extern "win64" fn SysAllocStringLen(s: *const u16, len: u32) -> u64 {
    if len > u32::MAX / 2 - 16 {
        return 0;
    }
    alloc_bstr(s as *const u8, len * 2)
}

extern "win64" fn SysAllocStringByteLen(s: *const u8, len: u32) -> u64 {
    if len > u32::MAX - 32 {
        return 0;
    }
    alloc_bstr(s, len)
}

extern "win64" fn SysFreeString(s: u64) {
    if s != 0 {
        kernel32::heap_free(s - HEADER);
    }
}

extern "win64" fn SysStringByteLen(s: u64) -> u32 {
    if s == 0 {
        return 0;
    }
    // SAFETY: a BSTR: its length precedes it.
    unsafe { *((s - 4) as *const u32) }
}

extern "win64" fn SysStringLen(s: u64) -> u32 {
    SysStringByteLen(s) / 2
}

/// Replaces *old with a new BSTR (the source may overlap the old one).
fn realloc(old: *mut u64, src: *const u8, bytes: u32) -> i32 {
    if old.is_null() {
        return 0;
    }
    let new = alloc_bstr(src, bytes);
    if new == 0 {
        return 0;
    }
    // SAFETY: the caller's BSTR pointer.
    unsafe {
        SysFreeString(*old);
        *old = new;
    }
    1
}

extern "win64" fn SysReAllocString(old: *mut u64, s: *const u16) -> i32 {
    if s.is_null() {
        return realloc(old, core::ptr::null(), 0);
    }
    realloc(old, s as *const u8, (wide_len(s) * 2) as u32)
}

extern "win64" fn SysReAllocStringLen(old: *mut u64, s: *const u16, len: u32) -> i32 {
    if len > u32::MAX / 2 - 16 {
        return 0;
    }
    realloc(old, s as *const u8, len * 2)
}

extern "win64" fn SetOaNoCache() {}

// ---- VARIANT ----------------------------------------------------------------------------

mod coerce;
use coerce::{VariantChangeType, VariantChangeTypeEx};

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
const VT_I1: u16 = 16;
const VT_UI1: u16 = 17;
const VT_UI2: u16 = 18;
const VT_UI4: u16 = 19;
const VT_I8: u16 = 20;
const VT_UI8: u16 = 21;
const VT_INT: u16 = 22;
const VT_UINT: u16 = 23;
const VT_RECORD: u16 = 36;
const VT_ARRAY: u16 = 0x2000;
const VT_BYREF: u16 = 0x4000;

/// Types a VARIANT holds by value without owning anything.
fn plain(vt: u16) -> bool {
    matches!(vt, 0..=7 | 10 | 11 | 14 | 16..=23 | 25 | 26)
}

/// A copy of a BSTR (PropVariantCopy uses it).
pub(crate) fn copy_bstr(b: u64) -> u64 {
    SysAllocStringByteLen(b as *const u8, SysStringByteLen(b))
}

pub(crate) fn free_bstr(b: u64) {
    SysFreeString(b);
}

extern "win64" fn VariantInit(v: *mut u8) {
    if !v.is_null() {
        // SAFETY: the caller's 24-byte VARIANT; only vt and the reserved words are set.
        unsafe { core::ptr::write_bytes(v, 0, 8) };
    }
}

extern "win64" fn VariantClear(v: *mut u8) -> u32 {
    if v.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's VARIANT.
    let vt = unsafe { *(v as *const u16) };
    // A 32-bit caller's VARIANT holds 4-byte pointers.
    let narrow = crate::wow64::is_active();
    let value = unsafe {
        if narrow {
            *(v.add(8) as *const u32) as u64
        } else {
            *(v.add(8) as *const u64)
        }
    };
    if vt & VT_BYREF != 0 {
        // References are not owned; only the type must be valid.
        if !plain(vt & !VT_BYREF) && ![VT_BSTR, VT_DISPATCH, VT_UNKNOWN, 12].contains(&(vt & !VT_BYREF)) {
            return DISP_E_BADVARTYPE;
        }
    } else if vt & VT_ARRAY != 0 {
        if value != 0 {
            let hr = SafeArrayDestroy(value);
            if hr != S_OK {
                return hr;
            }
        }
    } else if vt == VT_RECORD {
        return if value == 0 { S_OK } else { DISP_E_BADVARTYPE };
    } else if vt == VT_BSTR {
        SysFreeString(value);
    } else if vt == VT_DISPATCH || vt == VT_UNKNOWN {
        if value != 0 && narrow {
            // SAFETY: a 32-bit COM interface pointer: Release is vtable slot 2.
            let release = unsafe { *((*(value as *const u32) as u64 + 8) as *const u32) };
            crate::wow64::call32(release, &[value as u32]);
        } else if value != 0 {
            // SAFETY: a COM interface pointer: IUnknown::Release is vtable slot 2.
            unsafe {
                let vtbl = *(value as *const *const u64);
                let release: extern "win64" fn(u64) -> u32 = core::mem::transmute(*vtbl.add(2));
                release(value);
            }
        }
    } else if !plain(vt) {
        return DISP_E_BADVARTYPE;
    }
    // SAFETY: as above.
    unsafe { *(v as *mut u16) = VT_EMPTY };
    S_OK
}

extern "win64" fn VariantCopy(dst: *mut u8, src: *const u8) -> u32 {
    if dst.is_null() || src.is_null() {
        return E_INVALIDARG;
    }
    if core::ptr::eq(dst, src) {
        return S_OK;
    }
    // A 32-bit caller's VARIANT is 16 bytes with 4-byte pointers.
    let narrow = crate::wow64::is_active();
    let size = if narrow { 16 } else { 24 };
    // SAFETY: the caller's VARIANTs (size bytes each).
    let (vt, value) = unsafe {
        (*(src as *const u16), if narrow { *(src.add(8) as *const u32) as u64 } else { *(src.add(8) as *const u64) })
    };
    if vt == VT_RECORD {
        return DISP_E_BADVARTYPE; // no record copies
    }
    let hr = VariantClear(dst);
    if hr != S_OK {
        return hr;
    }
    if vt & VT_ARRAY != 0 && vt & VT_BYREF == 0 {
        // Deep copy of the SAFEARRAY, then the header.
        let mut copy = 0u64;
        if value != 0 {
            let hr = SafeArrayCopy(value, &mut copy);
            if hr != S_OK {
                return hr;
            }
        }
        // SAFETY: as above.
        unsafe {
            core::ptr::copy_nonoverlapping(src, dst, size);
            let at = dst.add(8);
            if narrow {
                *(at as *mut u32) = copy as u32;
            } else {
                *(at as *mut u64) = copy;
            }
        }
        return S_OK;
    }
    // SAFETY: as above.
    unsafe { core::ptr::copy_nonoverlapping(src, dst, size) };
    if vt == VT_BSTR && value != 0 {
        let copy = SysAllocStringByteLen(value as *const u8, SysStringByteLen(value));
        if copy == 0 {
            // SAFETY: as above.
            unsafe { *(dst as *mut u16) = VT_EMPTY };
            return E_OUTOFMEMORY;
        }
        // SAFETY: as above.
        unsafe {
            if narrow {
                *(dst.add(8) as *mut u32) = copy as u32;
            } else {
                *(dst.add(8) as *mut u64) = copy;
            }
        }
    } else if (vt == VT_DISPATCH || vt == VT_UNKNOWN) && value != 0 && narrow {
        // SAFETY: a 32-bit interface: IUnknown::AddRef is vtable slot 1.
        let add_ref = unsafe { *((*(value as *const u32) as u64 + 4) as *const u32) };
        crate::wow64::callback(add_ref as u64, &[value]);
    } else if (vt == VT_DISPATCH || vt == VT_UNKNOWN) && value != 0 {
        // SAFETY: IUnknown::AddRef is vtable slot 1.
        unsafe {
            let vtbl = *(value as *const *const u64);
            let add_ref: extern "win64" fn(u64) -> u32 = core::mem::transmute(*vtbl.add(1));
            add_ref(value);
        }
    }
    S_OK
}

/// VariantCopyInd: copy the value a VARIANT refers to (dereferencing a
/// VT_BYREF source) into a by-value destination.
extern "win64" fn VariantCopyInd(dst: *mut u8, src: *const u8) -> u32 {
    if dst.is_null() || src.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's VARIANT.
    let vt = unsafe { *(src as *const u16) };
    if vt & VT_BYREF == 0 {
        return VariantCopy(dst, src);
    }
    let narrow = crate::wow64::is_active();
    // SAFETY: the pointer field of the caller's VARIANT.
    let ptr = unsafe {
        if narrow {
            *(src.add(8) as *const u32) as u64
        } else {
            *(src.add(8) as *const u64)
        }
    };
    if ptr == 0 {
        let hr = VariantClear(dst);
        if hr == S_OK {
            unsafe { *(dst as *mut u16) = VT_EMPTY };
        }
        return hr;
    }
    let base = vt & !VT_BYREF;
    let mut temp = [0u8; 24];
    // SAFETY: the caller's pointed-to value; layouts follow the source type.
    unsafe {
        *(temp.as_mut_ptr() as *mut u16) = base;
        let at = temp.as_mut_ptr().add(8);
        match base {
            VT_I1 | VT_UI1 => *at = *(ptr as *const u8),
            VT_I2 | VT_UI2 | VT_BOOL => core::ptr::write_unaligned(at as *mut u16, *(ptr as *const u16)),
            VT_I4 | VT_UI4 | VT_INT | VT_UINT | VT_ERROR | VT_R4 => {
                core::ptr::write_unaligned(at as *mut u32, *(ptr as *const u32))
            }
            VT_I8 | VT_UI8 | VT_R8 | VT_CY | VT_DATE => {
                core::ptr::write_unaligned(at as *mut u64, *(ptr as *const u64))
            }
            VT_BSTR | VT_DISPATCH | VT_UNKNOWN => {
                let p = if narrow { *(ptr as *const u32) as u64 } else { *(ptr as *const u64) };
                if narrow {
                    *(at as *mut u32) = p as u32;
                } else {
                    *(at as *mut u64) = p;
                }
            }
            VT_VARIANT => return VariantCopyInd(dst, ptr as *const u8),
            VT_ARRAY => {
                let p = if narrow { *(ptr as *const u32) as u64 } else { *(ptr as *const u64) };
                let mut copy = 0u64;
                let hr = if p != 0 { SafeArrayCopy(p, &mut copy) } else { S_OK };
                if hr != S_OK {
                    return hr;
                }
                let hr = VariantClear(dst);
                if hr != S_OK {
                    if copy != 0 {
                        SafeArrayDestroy(copy);
                    }
                    return hr;
                }
                core::ptr::write_bytes(dst, 0, if narrow { 16 } else { 24 });
                *(dst as *mut u16) = base;
                if narrow {
                    *(dst.add(8) as *mut u32) = copy as u32;
                } else {
                    *(dst.add(8) as *mut u64) = copy;
                }
                return S_OK;
            }
            _ => return DISP_E_BADVARTYPE,
        }
    }
    VariantCopy(dst, temp.as_ptr())
}
// ---- SAFEARRAY and type library / dispatch helpers --------------------------------------

const FADF_HAVEVARTYPE: u16 = 0x0080;
const FADF_BSTR: u16 = 0x0100;
const FADF_UNKNOWN: u16 = 0x0200;
const FADF_DISPATCH: u16 = 0x0400;
const FADF_VARIANT: u16 = 0x0800;

const SA_PREFIX: u64 = 32;
const SA_HEADER: u64 = 24;

fn ptr_size() -> u32 {
    if crate::wow64::is_active() {
        4
    } else {
        8
    }
}

fn read_ptr_at(p: u64) -> u64 {
    // SAFETY: p points to a live pointer field in the caller's layout.
    unsafe {
        if crate::wow64::is_active() {
            *(p as *const u32) as u64
        } else {
            *(p as *const u64)
        }
    }
}

fn write_ptr_at(p: u64, v: u64) {
    // SAFETY: p points to a writable pointer field in the caller's layout.
    unsafe {
        if crate::wow64::is_active() {
            *(p as *mut u32) = v as u32;
        } else {
            *(p as *mut u64) = v;
        }
    }
}

fn elem_size_and_features(vt: u16) -> Option<(u32, u16)> {
    let (cb, feat) = match vt {
        16 | 17 => (1, FADF_HAVEVARTYPE),
        2 | 18 | 11 => (2, FADF_HAVEVARTYPE),
        3 | 19 | 4 | 22 | 23 | 10 => (4, FADF_HAVEVARTYPE),
        20 | 21 | 5 | 6 | 7 | 64 => (8, FADF_HAVEVARTYPE),
        VT_BSTR => (ptr_size(), FADF_HAVEVARTYPE | FADF_BSTR),
        VT_DISPATCH => (ptr_size(), FADF_HAVEVARTYPE | FADF_DISPATCH),
        VT_UNKNOWN => (ptr_size(), FADF_HAVEVARTYPE | FADF_UNKNOWN),
        12 => (if crate::wow64::is_active() { 16 } else { 24 }, FADF_HAVEVARTYPE | FADF_VARIANT),
        _ => return None,
    };
    Some((cb, feat))
}

fn sa_dims(psa: u64) -> u16 {
    // SAFETY: psa is a live SAFEARRAY.
    unsafe { *(psa as *const u16) }
}

fn sa_feat(psa: u64) -> u16 {
    // SAFETY: psa is a live SAFEARRAY.
    unsafe { *((psa + 2) as *const u16) }
}

fn sa_cb(psa: u64) -> u32 {
    // SAFETY: psa is a live SAFEARRAY.
    unsafe { *((psa + 4) as *const u32) }
}

fn sa_locks(psa: u64) -> u32 {
    // SAFETY: psa is a live SAFEARRAY.
    unsafe { *((psa + 8) as *const u32) }
}

fn sa_locks_set(psa: u64, v: u32) {
    // SAFETY: psa is a live SAFEARRAY.
    unsafe { *((psa + 8) as *mut u32) = v };
}

fn sa_pv(psa: u64) -> u64 {
    // SAFETY: psa is a live SAFEARRAY.
    unsafe { *((psa + 16) as *const u64) }
}

fn sa_pv_set(psa: u64, p: u64) {
    // SAFETY: psa is a live SAFEARRAY.
    unsafe { *((psa + 16) as *mut u64) = p };
}

fn sa_bound(psa: u64, index: usize) -> (u32, i32) {
    // SAFETY: psa is a live SAFEARRAY with index < cDims.
    unsafe {
        let at = psa + SA_HEADER + 8 * index as u64;
        (*(at as *const u32), *((at + 4) as *const i32))
    }
}

fn sa_bound_set(psa: u64, index: usize, count: u32, lbound: i32) {
    // SAFETY: psa is a live SAFEARRAY with index < cDims.
    unsafe {
        let at = psa + SA_HEADER + 8 * index as u64;
        *(at as *mut u32) = count;
        *((at + 4) as *mut i32) = lbound;
    }
}

fn sa_total(psa: u64) -> Option<usize> {
    let dims = sa_dims(psa) as usize;
    if dims == 0 {
        return Some(0);
    }
    let mut total = 1usize;
    for i in 0..dims {
        let (count, _) = sa_bound(psa, i);
        total = total.checked_mul(count as usize)?;
    }
    Some(total)
}

fn sa_data_bytes(psa: u64) -> Option<usize> {
    sa_total(psa)?.checked_mul(sa_cb(psa) as usize)
}

fn sa_alloc_descriptor(vt: u16, dims: usize) -> u64 {
    if dims == 0 || dims > 64 {
        return 0;
    }
    let size = SA_PREFIX as usize + SA_HEADER as usize + 8 * dims;
    let Some(block) = kernel32::heap_alloc(size, true) else { return 0 };
    let psa = block + SA_PREFIX;
    // SAFETY: a fresh zeroed block of size SA_PREFIX + SA_HEADER + 8*dims.
    unsafe {
        *((psa - 4) as *mut u32) = vt as u32;
        *(psa as *mut u16) = dims as u16;
    }
    if let Some((cb, feat)) = elem_size_and_features(vt) {
        // SAFETY: as above.
        unsafe {
            *((psa + 2) as *mut u16) = feat;
            *((psa + 4) as *mut u32) = cb;
        }
    }
    psa
}

fn sa_alloc_data(psa: u64) -> u32 {
    if psa == 0 {
        return E_INVALIDARG;
    }
    if sa_pv(psa) != 0 {
        return S_OK;
    }
    let Some(bytes) = sa_data_bytes(psa) else { return E_OUTOFMEMORY };
    let Some(data) = kernel32::heap_alloc(bytes.max(1), true) else { return E_OUTOFMEMORY };
    sa_pv_set(psa, data);
    S_OK
}

fn sa_clear_element(feat: u16, addr: u64) {
    if feat & FADF_BSTR != 0 {
        let p = read_ptr_at(addr);
        if p != 0 {
            SysFreeString(p);
        }
        write_ptr_at(addr, 0);
    } else if feat & (FADF_UNKNOWN | FADF_DISPATCH) != 0 {
        let p = read_ptr_at(addr);
        if p != 0 {
            error_ref(p, 2);
        }
        write_ptr_at(addr, 0);
    } else if feat & FADF_VARIANT != 0 {
        VariantClear(addr as *mut u8);
    }
}

fn sa_clear_data(psa: u64) {
    let pv = sa_pv(psa);
    let feat = sa_feat(psa);
    if pv == 0 {
        return;
    }
    if feat & (FADF_BSTR | FADF_UNKNOWN | FADF_DISPATCH | FADF_VARIANT) != 0 {
        let cb = sa_cb(psa) as u64;
        if let Some(total) = sa_total(psa) {
            for i in 0..total as u64 {
                sa_clear_element(feat, pv + i * cb);
            }
        }
    }
}

fn sa_offset(psa: u64, indices: *const i32) -> Result<u64, u32> {
    if psa == 0 || indices.is_null() {
        return Err(E_INVALIDARG);
    }
    let dims = sa_dims(psa) as usize;
    if dims == 0 {
        return Err(DISP_E_BADINDEX);
    }
    let cb = sa_cb(psa) as u64;
    if cb == 0 {
        return Err(E_INVALIDARG);
    }
    let mut linear = 0usize;
    for d in 0..dims {
        // The rightmost dimension is rgsabound[0]; indices[0] is dimension 1.
        let bi = dims - 1 - d;
        let (count, lbound) = sa_bound(psa, bi);
        // SAFETY: caller's array of dims indices.
        let idx = unsafe { *indices.add(d) } as i64;
        let rel = idx - lbound as i64;
        if rel < 0 || rel >= count as i64 {
            return Err(DISP_E_BADINDEX);
        }
        linear = linear.checked_mul(count as usize).and_then(|v| v.checked_add(rel as usize)).ok_or(DISP_E_BADINDEX)?;
    }
    (linear as u64).checked_mul(cb).ok_or(DISP_E_BADINDEX)
}

fn sa_create(vt: u16, bounds: &[(u32, i32)]) -> u64 {
    if bounds.is_empty() || bounds.len() > 64 || elem_size_and_features(vt).is_none() {
        return 0;
    }
    let mut total = 1usize;
    for &(count, _) in bounds {
        match total.checked_mul(count as usize) {
            Some(t) => total = t,
            None => return 0,
        }
    }
    let psa = sa_alloc_descriptor(vt, bounds.len());
    if psa == 0 {
        return 0;
    }
    for (i, &(count, lbound)) in bounds.iter().enumerate() {
        sa_bound_set(psa, i, count, lbound);
    }
    if sa_data_bytes(psa).is_none() || sa_alloc_data(psa) != S_OK {
        kernel32::heap_free(psa - SA_PREFIX);
        return 0;
    }
    psa
}

extern "win64" fn SafeArrayAllocDescriptor(dims: u32, out: *mut u64) -> u32 {
    if out.is_null() || dims == 0 || dims > 64 {
        return E_INVALIDARG;
    }
    let psa = sa_alloc_descriptor(0, dims as usize);
    if psa == 0 {
        return E_OUTOFMEMORY;
    }
    // SAFETY: caller's SAFEARRAY**.
    unsafe { *out = psa };
    S_OK
}

extern "win64" fn SafeArrayAllocDescriptorEx(vt: u16, dims: u32, out: *mut u64) -> u32 {
    if out.is_null() || dims == 0 || dims > 64 {
        return E_INVALIDARG;
    }
    let psa = sa_alloc_descriptor(vt, dims as usize);
    if psa == 0 {
        return E_OUTOFMEMORY;
    }
    // SAFETY: caller's SAFEARRAY**.
    unsafe { *out = psa };
    S_OK
}

extern "win64" fn SafeArrayAllocData(psa: u64) -> u32 {
    sa_alloc_data(psa)
}

extern "win64" fn SafeArrayCreate(vt: u16, dims: u32, bounds: *const [i32; 2]) -> u64 {
    if dims == 0 || dims > 64 || bounds.is_null() {
        return 0;
    }
    let mut b = Vec::with_capacity(dims as usize);
    for i in 0..dims as usize {
        // SAFETY: caller's array of dims SAFEARRAYBOUNDs.
        let pair = unsafe { *bounds.add(i) };
        b.push((pair[0] as u32, pair[1]));
    }
    sa_create(vt, &b)
}

extern "win64" fn SafeArrayCreateEx(vt: u16, dims: u32, bounds: *const [i32; 2], _extra: u64) -> u64 {
    SafeArrayCreate(vt, dims, bounds)
}

extern "win64" fn SafeArrayCreateVector(vt: u16, lbound: i32, count: u32) -> u64 {
    sa_create(vt, &[(count, lbound)])
}

extern "win64" fn SafeArrayCreateVectorEx(vt: u16, lbound: i32, count: u32, _extra: u64) -> u64 {
    SafeArrayCreateVector(vt, lbound, count)
}

extern "win64" fn SafeArrayDestroyData(psa: u64) -> u32 {
    if psa == 0 {
        return E_INVALIDARG;
    }
    if sa_locks(psa) != 0 {
        return DISP_E_ARRAYISLOCKED;
    }
    let pv = sa_pv(psa);
    if pv != 0 {
        sa_clear_data(psa);
        kernel32::heap_free(pv);
        sa_pv_set(psa, 0);
    }
    S_OK
}

extern "win64" fn SafeArrayDestroyDescriptor(psa: u64) -> u32 {
    if psa == 0 {
        return E_INVALIDARG;
    }
    if sa_locks(psa) != 0 {
        return DISP_E_ARRAYISLOCKED;
    }
    kernel32::heap_free(psa - SA_PREFIX);
    S_OK
}

extern "win64" fn SafeArrayDestroy(psa: u64) -> u32 {
    if psa == 0 {
        return S_OK;
    }
    if sa_locks(psa) != 0 {
        return DISP_E_ARRAYISLOCKED;
    }
    let pv = sa_pv(psa);
    if pv != 0 {
        sa_clear_data(psa);
        kernel32::heap_free(pv);
    }
    kernel32::heap_free(psa - SA_PREFIX);
    S_OK
}

extern "win64" fn SafeArrayRedim(psa: u64, new_bound: *const [i32; 2]) -> u32 {
    if psa == 0 || new_bound.is_null() {
        return E_INVALIDARG;
    }
    if sa_locks(psa) != 0 {
        return DISP_E_ARRAYISLOCKED;
    }
    let dims = sa_dims(psa) as usize;
    if dims == 0 {
        return E_UNEXPECTED;
    }
    // SAFETY: caller's SAFEARRAYBOUND for the last dimension.
    let nb = unsafe { *new_bound };
    let (new_count, new_lbound) = (nb[0] as u32, nb[1]);
    // SAFETY: psa is live; gather old bounds in dimension order 1..dims.
    let mut old_bounds = Vec::with_capacity(dims);
    for d in 0..dims {
        old_bounds.push(sa_bound(psa, dims - 1 - d));
    }
    let old_total = match sa_total(psa) {
        Some(t) => t,
        None => return E_OUTOFMEMORY,
    };
    let cb = sa_cb(psa) as u64;
    let feat = sa_feat(psa);
    let mut new_bounds = old_bounds.clone();
    if dims > 0 {
        new_bounds[dims - 1] = (new_count, new_lbound);
    }
    let mut new_total = 1usize;
    for &(count, _) in &new_bounds {
        match new_total.checked_mul(count as usize) {
            Some(t) => new_total = t,
            None => return E_OUTOFMEMORY,
        }
    }
    let Some(new_bytes) = new_total.checked_mul(cb as usize) else { return E_OUTOFMEMORY };
    let Some(new_pv) = kernel32::heap_alloc(new_bytes.max(1), true) else { return E_OUTOFMEMORY };
    let old_pv = sa_pv(psa);
    // SAFETY: pointers point to allocated blocks of at least the used sizes.
    unsafe {
        if old_pv != 0 && old_total != 0 && cb != 0 {
            let old_counts: Vec<usize> = old_bounds.iter().map(|&(c, _)| c as usize).collect();
            let new_counts: Vec<usize> = new_bounds.iter().map(|&(c, _)| c as usize).collect();
            let mut new_stride = alloc::vec![1usize; dims];
            for d in (0..dims.saturating_sub(1)).rev() {
                new_stride[d] = new_stride[d + 1].saturating_mul(new_counts[d + 1].max(1));
            }
            let mut old_suffix = alloc::vec![1usize; dims];
            for d in (0..dims.saturating_sub(1)).rev() {
                old_suffix[d] = old_suffix[d + 1].saturating_mul(old_counts[d + 1].max(1));
            }
            for idx in 0..old_total {
                let old_addr = old_pv + idx as u64 * cb;
                let mut new_lin = 0usize;
                let mut ok = true;
                for d in 0..dims {
                    let count = old_counts[d];
                    if count == 0 {
                        ok = false;
                        break;
                    }
                    let rel = (idx / old_suffix[d]) % count;
                    let abs = old_bounds[d].1 as i64 + rel as i64;
                    let nrel = abs - new_bounds[d].1 as i64;
                    if nrel < 0 || nrel >= new_counts[d] as i64 {
                        ok = false;
                        break;
                    }
                    new_lin += nrel as usize * new_stride[d];
                }
                if ok {
                    let dst = new_pv + new_lin as u64 * cb;
                    core::ptr::copy_nonoverlapping(old_addr as *const u8, dst as *mut u8, cb as usize);
                    // Transfer ownership: zero the old slot so the raw free below frees nothing twice.
                    core::ptr::write_bytes(old_addr as *mut u8, 0, cb as usize);
                } else {
                    sa_clear_element(feat, old_addr);
                }
            }
        }
    }
    if old_pv != 0 {
        kernel32::heap_free(old_pv);
    }
    sa_pv_set(psa, new_pv);
    sa_bound_set(psa, 0, new_count, new_lbound);
    S_OK
}

extern "win64" fn SafeArrayGetDim(psa: u64) -> u32 {
    if psa == 0 {
        return 0;
    }
    sa_dims(psa) as u32
}

extern "win64" fn SafeArrayGetElemsize(psa: u64) -> u32 {
    if psa == 0 {
        return 0;
    }
    sa_cb(psa)
}

extern "win64" fn SafeArrayAccessData(psa: u64, out: *mut u64) -> u32 {
    if psa == 0 || out.is_null() {
        return E_INVALIDARG;
    }
    let locks = sa_locks(psa);
    if locks >= 0xffff {
        return E_UNEXPECTED;
    }
    let pv = sa_pv(psa);
    if pv == 0 {
        return E_UNEXPECTED;
    }
    sa_locks_set(psa, locks + 1);
    // SAFETY: caller's out pointer.
    unsafe { *out = pv };
    S_OK
}

extern "win64" fn SafeArrayUnaccessData(psa: u64) -> u32 {
    if psa == 0 {
        return E_INVALIDARG;
    }
    let locks = sa_locks(psa);
    if locks == 0 {
        return E_UNEXPECTED;
    }
    sa_locks_set(psa, locks - 1);
    S_OK
}

extern "win64" fn SafeArrayLock(psa: u64) -> u32 {
    if psa == 0 {
        return E_INVALIDARG;
    }
    let locks = sa_locks(psa);
    if locks >= 0xffff {
        return E_UNEXPECTED;
    }
    sa_locks_set(psa, locks + 1);
    S_OK
}

extern "win64" fn SafeArrayUnlock(psa: u64) -> u32 {
    if psa == 0 {
        return E_INVALIDARG;
    }
    let locks = sa_locks(psa);
    if locks == 0 {
        return E_UNEXPECTED;
    }
    sa_locks_set(psa, locks - 1);
    S_OK
}

extern "win64" fn SafeArrayPtrOfIndex(psa: u64, indices: *const i32, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let off = match sa_offset(psa, indices) {
        Ok(off) => off,
        Err(e) => return e,
    };
    let pv = sa_pv(psa);
    if pv == 0 {
        return E_INVALIDARG;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = pv + off };
    S_OK
}

extern "win64" fn SafeArrayPutElement(psa: u64, indices: *const i32, pv: *const u8) -> u32 {
    let off = match sa_offset(psa, indices) {
        Ok(off) => off,
        Err(e) => return e,
    };
    let base = sa_pv(psa);
    if base == 0 {
        return E_INVALIDARG;
    }
    let feat = sa_feat(psa);
    let cb = sa_cb(psa) as usize;
    let elem = base + off;
    if feat & FADF_BSTR != 0 {
        let copy = if pv.is_null() {
            0
        } else {
            let s = copy_bstr(pv as u64);
            if s == 0 {
                return E_OUTOFMEMORY;
            }
            s
        };
        let old = read_ptr_at(elem);
        if old != 0 {
            SysFreeString(old);
        }
        write_ptr_at(elem, copy);
        S_OK
    } else if feat & (FADF_UNKNOWN | FADF_DISPATCH) != 0 {
        let p = pv as u64;
        if p != 0 {
            error_ref(p, 1);
        }
        let old = read_ptr_at(elem);
        if old != 0 {
            error_ref(old, 2);
        }
        write_ptr_at(elem, p);
        S_OK
    } else if feat & FADF_VARIANT != 0 {
        if pv.is_null() {
            return E_INVALIDARG;
        }
        VariantCopy(elem as *mut u8, pv)
    } else {
        if pv.is_null() {
            return E_INVALIDARG;
        }
        // SAFETY: elem has cb bytes; pv points to cb bytes of data.
        unsafe { core::ptr::copy_nonoverlapping(pv, elem as *mut u8, cb) };
        S_OK
    }
}

extern "win64" fn SafeArrayGetElement(psa: u64, indices: *const i32, pv: *mut u8) -> u32 {
    if pv.is_null() {
        return E_INVALIDARG;
    }
    let off = match sa_offset(psa, indices) {
        Ok(off) => off,
        Err(e) => return e,
    };
    let base = sa_pv(psa);
    if base == 0 {
        return E_INVALIDARG;
    }
    let feat = sa_feat(psa);
    let cb = sa_cb(psa) as usize;
    let elem = base + off;
    if feat & FADF_BSTR != 0 {
        let src = read_ptr_at(elem);
        let copy = if src == 0 { 0 } else { copy_bstr(src) };
        if src != 0 && copy == 0 {
            return E_OUTOFMEMORY;
        }
        write_ptr_at(pv as u64, copy);
        S_OK
    } else if feat & (FADF_UNKNOWN | FADF_DISPATCH) != 0 {
        let p = read_ptr_at(elem);
        if p != 0 {
            error_ref(p, 1);
        }
        write_ptr_at(pv as u64, p);
        S_OK
    } else if feat & FADF_VARIANT != 0 {
        VariantInit(pv);
        VariantCopy(pv, elem as *const u8)
    } else {
        // SAFETY: elem has cb bytes; pv points to cb bytes of output.
        unsafe { core::ptr::copy_nonoverlapping(elem as *const u8, pv, cb) };
        S_OK
    }
}

fn sa_copy_element(feat: u16, cb: usize, src: u64, dst: u64) -> u32 {
    if feat & FADF_BSTR != 0 {
        let p = read_ptr_at(src);
        let copy = if p == 0 { 0 } else { copy_bstr(p) };
        if p != 0 && copy == 0 {
            return E_OUTOFMEMORY;
        }
        write_ptr_at(dst, copy);
        S_OK
    } else if feat & (FADF_UNKNOWN | FADF_DISPATCH) != 0 {
        let p = read_ptr_at(src);
        if p != 0 {
            error_ref(p, 1);
        }
        write_ptr_at(dst, p);
        S_OK
    } else if feat & FADF_VARIANT != 0 {
        VariantCopy(dst as *mut u8, src as *const u8)
    } else {
        // SAFETY: both point to cb-byte elements.
        unsafe { core::ptr::copy_nonoverlapping(src as *const u8, dst as *mut u8, cb) };
        S_OK
    }
}

extern "win64" fn SafeArrayCopy(psa: u64, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    if psa == 0 {
        return E_INVALIDARG;
    }
    let dims = sa_dims(psa) as usize;
    if dims == 0 || dims > 64 {
        return E_INVALIDARG;
    }
    let vt = unsafe { *((psa - 4) as *const u32) as u16 };
    let mut bounds = Vec::with_capacity(dims);
    for i in 0..dims {
        bounds.push(sa_bound(psa, i));
    }
    let copy = sa_create(vt, &bounds);
    if copy == 0 {
        return E_OUTOFMEMORY;
    }
    let feat = sa_feat(psa);
    let cb = sa_cb(psa) as usize;
    let src_pv = sa_pv(psa);
    let dst_pv = sa_pv(copy);
    if src_pv != 0 && dst_pv != 0 {
        if let Some(total) = sa_total(psa) {
            for i in 0..total as u64 {
                let addr = i * cb as u64;
                let hr = sa_copy_element(feat, cb, src_pv + addr, dst_pv + addr);
                if hr != S_OK {
                    let _ = SafeArrayDestroy(copy);
                    return hr;
                }
            }
        }
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = copy };
    S_OK
}

extern "win64" fn SafeArrayCopyData(src: u64, dst: u64) -> u32 {
    if src == 0 || dst == 0 {
        return E_INVALIDARG;
    }
    if sa_dims(src) != sa_dims(dst) || sa_cb(src) != sa_cb(dst) || sa_total(src) != sa_total(dst) {
        return E_INVALIDARG;
    }
    if sa_pv(dst) == 0 {
        let hr = sa_alloc_data(dst);
        if hr != S_OK {
            return hr;
        }
    }
    let src_pv = sa_pv(src);
    let dst_pv = sa_pv(dst);
    let feat = sa_feat(dst);
    let cb = sa_cb(dst) as usize;
    let total = sa_total(src).unwrap_or(0);
    // Clear any existing destination values before overwriting them.
    for i in 0..total as u64 {
        sa_clear_element(feat, dst_pv + i * cb as u64);
    }
    if src_pv == 0 {
        return S_OK;
    }
    for i in 0..total as u64 {
        let addr = i * cb as u64;
        let hr = sa_copy_element(sa_feat(src), cb, src_pv + addr, dst_pv + addr);
        if hr != S_OK {
            return hr;
        }
    }
    S_OK
}

extern "win64" fn SafeArrayGetLBound(psa: u64, dim: u32, out: *mut i32) -> u32 {
    if psa == 0 || out.is_null() {
        return E_INVALIDARG;
    }
    let dims = sa_dims(psa) as u32;
    if dim == 0 || dim > dims {
        return DISP_E_BADINDEX;
    }
    let (_, lbound) = sa_bound(psa, (dims - dim) as usize);
    // SAFETY: caller's out pointer.
    unsafe { *out = lbound };
    S_OK
}

extern "win64" fn SafeArrayGetUBound(psa: u64, dim: u32, out: *mut i32) -> u32 {
    if psa == 0 || out.is_null() {
        return E_INVALIDARG;
    }
    let dims = sa_dims(psa) as u32;
    if dim == 0 || dim > dims {
        return DISP_E_BADINDEX;
    }
    let (count, lbound) = sa_bound(psa, (dims - dim) as usize);
    // SAFETY: caller's out pointer.
    unsafe { *out = lbound.wrapping_add(count as i32).wrapping_sub(1) };
    S_OK
}

extern "win64" fn SafeArrayGetVartype(psa: u64, out: *mut u16) -> u32 {
    if psa == 0 || out.is_null() {
        return E_INVALIDARG;
    }
    let feat = sa_feat(psa);
    if feat & FADF_HAVEVARTYPE == 0 {
        return E_INVALIDARG;
    }
    // SAFETY: caller's out pointer; VT prefix sits at psa - 4.
    unsafe { *out = *((psa - 4) as *const u32) as u16 };
    S_OK
}

extern "win64" fn SafeArraySetIID(psa: u64, guid: *const [u8; 16]) -> u32 {
    if psa == 0 || guid.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's GUID; prefix has room at psa - 20.
    unsafe { core::ptr::copy_nonoverlapping(guid as *const u8, (psa - 20) as *mut u8, 16) };
    S_OK
}

extern "win64" fn SafeArrayGetIID(psa: u64, guid: *mut [u8; 16]) -> u32 {
    if psa == 0 || guid.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's GUID output.
    unsafe { core::ptr::copy_nonoverlapping((psa - 20) as *const u8, guid as *mut u8, 16) };
    S_OK
}

extern "win64" fn SafeArrayGetRecordInfo(_psa: u64, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    E_NOTIMPL
}

extern "win64" fn SafeArraySetRecordInfo(_psa: u64, _info: u64) -> u32 {
    E_NOTIMPL
}

extern "win64" fn DispGetIDsOfNames(ptinfo: u64, names: *const u64, count: u32, dispids: *mut i32) -> u32 {
    if ptinfo == 0 || (count > 0 && (names.is_null() || dispids.is_null())) {
        return E_INVALIDARG;
    }
    // SAFETY: ITypeInfo::GetIDsOfNames is vtable slot 10.
    unsafe {
        let vtbl = *(ptinfo as *const *const u64);
        let f: extern "win64" fn(u64, *const u64, u32, *mut i32) -> u32 = core::mem::transmute(*vtbl.add(10));
        f(ptinfo, names, count, dispids)
    }
}

extern "win64" fn LoadRegTypeLib(
    _rguid: *const u8,
    _ver_major: u16,
    _ver_minor: u16,
    _lcid: u32,
    out: *mut u64,
) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    TYPE_E_LIBNOTREGISTERED
}

extern "win64" fn RegisterTypeLib(_typelib: u64, path: *const u16, _help_dir: *const u16) -> u32 {
    if path.is_null() {
        return E_INVALIDARG;
    }
    // No type-library reader/registry store exists in winrun yet.
    TYPE_E_CANTLOADLIBRARY
}

extern "win64" fn UnRegisterTypeLib(guid: *const [u8; 16], _major: u16, _minor: u16, _lcid: u32, _syskind: u32) -> u32 {
    if guid.is_null() {
        return E_INVALIDARG;
    }
    TYPE_E_LIBNOTREGISTERED
}

extern "win64" fn GetRecordInfoFromTypeInfo(_typeinfo: u64, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    E_NOTIMPL
}

extern "win64" fn QueryPathOfRegTypeLib(
    _guid: *const u8,
    _ver_major: u16,
    _ver_minor: u16,
    _lcid: u32,
    out: *mut u64,
) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    TYPE_E_LIBNOTREGISTERED
}

// ---- IDispatch helpers ---------------------------------------------------------------------

#[repr(C)]
struct DispatchVtbl {
    query_interface: extern "win64" fn(u64, *const [u8; 16], *mut u64) -> u32,
    add_ref: extern "win64" fn(u64) -> u32,
    release: extern "win64" fn(u64) -> u32,
    get_type_info_count: extern "win64" fn(u64, *mut u32) -> u32,
    get_type_info: extern "win64" fn(u64, u32, u32, *mut u64) -> u32,
    get_ids_of_names: extern "win64" fn(u64, *const [u8; 16], *const u64, u32, u32, *mut i32) -> u32,
    invoke: extern "win64" fn(u64, i32, *const [u8; 16], u32, u16, *mut u8, *mut u8, *mut u8, *mut u32) -> u32,
}

#[repr(C)]
struct StdDispatch {
    vtbl: &'static DispatchVtbl,
    refs: AtomicU32,
    pv_this: u64,
    ptinfo: u64,
}

static DISPATCH_VTBL: DispatchVtbl = DispatchVtbl {
    query_interface: disp_qi,
    add_ref: disp_addref,
    release: disp_release,
    get_type_info_count: disp_get_type_info_count,
    get_type_info: disp_get_type_info,
    get_ids_of_names: disp_get_ids_of_names,
    invoke: disp_invoke,
};

fn std_dispatch<'a>(this: u64) -> &'a StdDispatch {
    // SAFETY: an object created by CreateStdDispatch.
    unsafe { &*(this as *const StdDispatch) }
}

extern "win64" fn disp_qi(this: u64, riid: *const [u8; 16], out: *mut u64) -> u32 {
    if riid.is_null() || out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's IID and out pointer.
    unsafe {
        if *riid == IID_IUNKNOWN || *riid == IID_IDISPATCH {
            disp_addref(this);
            *out = this;
            return S_OK;
        }
        *out = 0;
    }
    E_NOINTERFACE
}

extern "win64" fn disp_addref(this: u64) -> u32 {
    std_dispatch(this).refs.fetch_add(1, Ordering::AcqRel) + 1
}

extern "win64" fn disp_release(this: u64) -> u32 {
    let left = std_dispatch(this).refs.fetch_sub(1, Ordering::AcqRel) - 1;
    if left == 0 {
        // SAFETY: the last reference to the Box made by CreateStdDispatch.
        let obj = unsafe { Box::from_raw(this as *mut StdDispatch) };
        if obj.ptinfo != 0 {
            error_ref(obj.ptinfo, 2);
        }
    }
    left
}

extern "win64" fn disp_get_type_info_count(_this: u64, out: *mut u32) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 1 };
    S_OK
}

extern "win64" fn disp_get_type_info(this: u64, index: u32, _lcid: u32, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    if index != 0 {
        return DISP_E_BADINDEX;
    }
    let ptinfo = std_dispatch(this).ptinfo;
    if ptinfo == 0 {
        return E_NOINTERFACE;
    }
    error_ref(ptinfo, 1);
    // SAFETY: caller's out pointer.
    unsafe { *out = ptinfo };
    S_OK
}

extern "win64" fn disp_get_ids_of_names(
    this: u64,
    _riid: *const [u8; 16],
    names: *const u64,
    count: u32,
    _lcid: u32,
    dispids: *mut i32,
) -> u32 {
    if count > 0 && (names.is_null() || dispids.is_null()) {
        return E_INVALIDARG;
    }
    let ptinfo = std_dispatch(this).ptinfo;
    DispGetIDsOfNames(ptinfo, names, count, dispids)
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn disp_invoke(
    this: u64,
    dispid: i32,
    _riid: *const [u8; 16],
    _lcid: u32,
    flags: u16,
    params: *mut u8,
    result: *mut u8,
    excep: *mut u8,
    arg_err: *mut u32,
) -> u32 {
    let d = std_dispatch(this);
    if d.ptinfo == 0 {
        return E_NOINTERFACE;
    }
    // SAFETY: ITypeInfo::Invoke is vtable slot 11.
    unsafe {
        let vtbl = *(d.ptinfo as *const *const u64);
        let f: extern "win64" fn(u64, u64, i32, u16, *mut u8, *mut u8, *mut u8, *mut u32) -> u32 =
            core::mem::transmute(*vtbl.add(11));
        f(d.ptinfo, d.pv_this, dispid, flags, params, result, excep, arg_err)
    }
}

extern "win64" fn CreateStdDispatch(outer: u64, pv_this: u64, ptinfo: u64, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    if pv_this == 0 || ptinfo == 0 {
        return E_INVALIDARG;
    }
    let _ = outer;
    error_ref(ptinfo, 1);
    let obj =
        Box::into_raw(Box::new(StdDispatch { vtbl: &DISPATCH_VTBL, refs: AtomicU32::new(1), pv_this, ptinfo })) as u64;
    // SAFETY: caller's out pointer.
    unsafe { *out = obj };
    S_OK
}

extern "win64" fn DispInvoke(
    pv_this: u64,
    ptinfo: u64,
    dispid: i32,
    flags: u16,
    params: *mut u8,
    result: *mut u8,
    excep: *mut u8,
    arg_err: *mut u32,
) -> u32 {
    if ptinfo == 0 {
        return E_INVALIDARG;
    }
    // SAFETY: ITypeInfo::Invoke is vtable slot 11.
    unsafe {
        let vtbl = *(ptinfo as *const *const u64);
        let f: extern "win64" fn(u64, u64, i32, u16, *mut u8, *mut u8, *mut u8, *mut u32) -> u32 =
            core::mem::transmute(*vtbl.add(11));
        f(ptinfo, pv_this, dispid, flags, params, result, excep, arg_err)
    }
}

extern "win64" fn DispGetParam(params: *const u8, position: u32, vt: u16, result: *mut u8, arg_err: *mut u32) -> u32 {
    if params.is_null() || result.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's DISPPARAMS (rgvarg @0, rgdispidNamedArgs @8,
    // cArgs @16, cNamedArgs @20 on x64; x86 layout in wow64 uses 4-byte fields).
    let (rgvarg, c_args) = unsafe {
        if crate::wow64::is_active() {
            (*(params as *const u32) as u64, *(params.add(8) as *const u32))
        } else {
            (*(params as *const u64), *(params.add(16) as *const u32))
        }
    };
    if position >= c_args || rgvarg == 0 {
        if !arg_err.is_null() {
            // SAFETY: caller's error index output.
            unsafe { *arg_err = position };
        }
        return DISP_E_BADPARAMCOUNT;
    }
    let stride = if crate::wow64::is_active() { 16usize } else { 24usize };
    let idx = (c_args - 1 - position) as usize;
    let src = (rgvarg + (idx * stride) as u64) as *const u8;
    // SAFETY: caller's source VARIANT in rgvarg.
    let src_vt = unsafe { *(src as *const u16) };
    let hr =
        if vt == 0x0c || vt == src_vt { VariantCopy(result, src) } else { VariantChangeTypeEx(result, src, 0, 0, vt) };
    if hr != S_OK && !arg_err.is_null() {
        // SAFETY: caller's error index output.
        unsafe { *arg_err = position };
    }
    hr
}

extern "win64" fn CreateDispTypeInfo(_data: u64, _lcid: u32, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    E_NOTIMPL
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn DispCallFunc(
    _pv_instance: u64,
    _vft: u64,
    _cc: u32,
    _vt_return: u16,
    _actuals: u32,
    _vt: *const u16,
    _args: *const *const u8,
    _result: *mut u8,
) -> u32 {
    E_NOTIMPL
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn OleCreatePropertyFrame(
    _hwnd_owner: u64,
    _x: u32,
    _y: u32,
    _caption: *const u16,
    _objects: u32,
    _unk: *const u64,
    _pages: u32,
    _clsids: *const u8,
    _lcid: u32,
    _reserved: u32,
    _pv_reserved: u64,
) -> u32 {
    E_NOTIMPL
}

extern "win64" fn OleCreatePropertyFrameIndirect(_params: *const u8) -> u32 {
    E_NOTIMPL
}

pub(crate) fn sys_alloc_string(p: *const u16) -> u64 {
    SysAllocString(p)
}

pub(crate) fn sys_alloc_string_len(p: *const u16, len: u32) -> u64 {
    SysAllocStringLen(p, len)
}

pub(crate) fn sys_free_string(b: u64) {
    SysFreeString(b);
}

pub(crate) fn sys_string_len(b: u64) -> u32 {
    SysStringLen(b)
}

pub(crate) fn variant_clear(v: *mut u8) -> u32 {
    VariantClear(v)
}

pub(crate) fn safe_array_create_vector(vt: u16, lbound: i32, count: u32) -> u64 {
    SafeArrayCreateVector(vt, lbound, count)
}

pub(crate) fn safe_array_destroy(psa: u64) -> u32 {
    SafeArrayDestroy(psa)
}

pub(crate) fn safe_array_access_data(psa: u64, out: *mut u64) -> u32 {
    SafeArrayAccessData(psa, out)
}

pub(crate) fn safe_array_unaccess_data(psa: u64) -> u32 {
    SafeArrayUnaccessData(psa)
}

pub(crate) fn safe_array_get_element(psa: u64, indices: *const i32, pv: *mut u8) -> u32 {
    SafeArrayGetElement(psa, indices, pv)
}

pub(crate) fn safe_array_put_element(psa: u64, indices: *const i32, pv: *const u8) -> u32 {
    SafeArrayPutElement(psa, indices, pv)
}

pub(crate) fn safe_array_get_lbound(psa: u64, dim: u32, out: *mut i32) -> u32 {
    SafeArrayGetLBound(psa, dim, out)
}

pub(crate) fn safe_array_get_ubound(psa: u64, dim: u32, out: *mut i32) -> u32 {
    SafeArrayGetUBound(psa, dim, out)
}

pub(crate) fn safe_array_get_dim(psa: u64) -> u32 {
    SafeArrayGetDim(psa)
}

fn variant_out(src: *const u8, lcid: u32, flags: u16, target: u16, out: u64) -> u32 {
    if out == 0 {
        return E_INVALIDARG;
    }
    let mut dst = [0u8; 24];
    let hr = VariantChangeTypeEx(dst.as_mut_ptr(), src, lcid, flags, target);
    if hr != S_OK {
        return hr;
    }
    let narrow = crate::wow64::is_active();
    // SAFETY: dst is a local VARIANT; out is the caller output pointer.
    unsafe {
        let at = dst.as_ptr().add(8);
        match target {
            VT_BSTR => {
                let p = if narrow { *(at as *const u32) as u64 } else { *(at as *const u64) };
                if narrow {
                    *(out as *mut u32) = p as u32;
                } else {
                    *(out as *mut u64) = p;
                }
                // Ownership of the BSTR moves to the caller.
                *(dst.as_mut_ptr() as *mut u16) = VT_EMPTY;
            }
            VT_I1 => *(out as *mut i8) = *(at as *const i8),
            VT_UI1 => *(out as *mut u8) = *at,
            VT_I2 | VT_BOOL => *(out as *mut i16) = *(at as *const i16),
            VT_UI2 => *(out as *mut u16) = *(at as *const u16),
            VT_I4 | VT_INT => *(out as *mut i32) = *(at as *const i32),
            VT_UI4 | VT_UINT | VT_ERROR => *(out as *mut u32) = *(at as *const u32),
            VT_I8 | VT_CY => *(out as *mut i64) = *(at as *const i64),
            VT_UI8 => *(out as *mut u64) = *(at as *const u64),
            VT_R4 => *(out as *mut f32) = *(at as *const f32),
            VT_R8 | VT_DATE => *(out as *mut f64) = *(at as *const f64),
            _ => return DISP_E_BADVARTYPE,
        }
    }
    S_OK
}

fn make_num_variant(vt: u16, bits: u64) -> [u8; 24] {
    let mut v = [0u8; 24];
    // SAFETY: local VARIANT storage.
    unsafe {
        *(v.as_mut_ptr() as *mut u16) = vt;
        core::ptr::write_unaligned(v.as_mut_ptr().add(8) as *mut u64, bits);
    }
    v
}

extern "win64" fn VarI1FromUI1(v_in: u8, out: u64) -> u32 {
    let src = make_num_variant(VT_UI1, (|v: u8| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I1, out)
}

extern "win64" fn VarI1FromI2(v_in: i16, out: u64) -> u32 {
    let src = make_num_variant(VT_I2, (|v: i16| v as u16 as i64 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I1, out)
}

extern "win64" fn VarI1FromUI2(v_in: u16, out: u64) -> u32 {
    let src = make_num_variant(VT_UI2, (|v: u16| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I1, out)
}

extern "win64" fn VarI1FromI4(v_in: i32, out: u64) -> u32 {
    let src = make_num_variant(VT_I4, (|v: i32| v as u32 as i64 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I1, out)
}

extern "win64" fn VarI1FromUI4(v_in: u32, out: u64) -> u32 {
    let src = make_num_variant(VT_UI4, (|v: u32| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I1, out)
}

extern "win64" fn VarI1FromI8(v_in: i64, out: u64) -> u32 {
    let src = make_num_variant(VT_I8, (|v: i64| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I1, out)
}

extern "win64" fn VarI1FromUI8(v_in: u64, out: u64) -> u32 {
    let src = make_num_variant(VT_UI8, (|v: u64| v)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I1, out)
}

extern "win64" fn VarI1FromR4(v_in: f32, out: u64) -> u32 {
    let src = make_num_variant(VT_R4, (|v: f32| v.to_bits() as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I1, out)
}

extern "win64" fn VarI1FromR8(v_in: f64, out: u64) -> u32 {
    let src = make_num_variant(VT_R8, (|v: f64| v.to_bits())(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I1, out)
}

extern "win64" fn VarI1FromBool(v_in: i16, out: u64) -> u32 {
    let src = make_num_variant(VT_BOOL, (|v: i16| v as u16 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I1, out)
}

extern "win64" fn VarI1FromCy(v_in: i64, out: u64) -> u32 {
    let src = make_num_variant(VT_CY, (|v: i64| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I1, out)
}

extern "win64" fn VarI1FromDate(v_in: f64, out: u64) -> u32 {
    let src = make_num_variant(VT_DATE, (|v: f64| v.to_bits())(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I1, out)
}

extern "win64" fn VarUI1FromI1(v_in: i8, out: u64) -> u32 {
    let src = make_num_variant(VT_I1, (|v: i8| v as u8 as i64 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI1, out)
}

extern "win64" fn VarUI1FromI2(v_in: i16, out: u64) -> u32 {
    let src = make_num_variant(VT_I2, (|v: i16| v as u16 as i64 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI1, out)
}

extern "win64" fn VarUI1FromUI2(v_in: u16, out: u64) -> u32 {
    let src = make_num_variant(VT_UI2, (|v: u16| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI1, out)
}

extern "win64" fn VarUI1FromI4(v_in: i32, out: u64) -> u32 {
    let src = make_num_variant(VT_I4, (|v: i32| v as u32 as i64 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI1, out)
}

extern "win64" fn VarUI1FromUI4(v_in: u32, out: u64) -> u32 {
    let src = make_num_variant(VT_UI4, (|v: u32| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI1, out)
}

extern "win64" fn VarUI1FromI8(v_in: i64, out: u64) -> u32 {
    let src = make_num_variant(VT_I8, (|v: i64| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI1, out)
}

extern "win64" fn VarUI1FromUI8(v_in: u64, out: u64) -> u32 {
    let src = make_num_variant(VT_UI8, (|v: u64| v)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI1, out)
}

extern "win64" fn VarUI1FromR4(v_in: f32, out: u64) -> u32 {
    let src = make_num_variant(VT_R4, (|v: f32| v.to_bits() as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI1, out)
}

extern "win64" fn VarUI1FromR8(v_in: f64, out: u64) -> u32 {
    let src = make_num_variant(VT_R8, (|v: f64| v.to_bits())(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI1, out)
}

extern "win64" fn VarUI1FromBool(v_in: i16, out: u64) -> u32 {
    let src = make_num_variant(VT_BOOL, (|v: i16| v as u16 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI1, out)
}

extern "win64" fn VarUI1FromCy(v_in: i64, out: u64) -> u32 {
    let src = make_num_variant(VT_CY, (|v: i64| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI1, out)
}

extern "win64" fn VarUI1FromDate(v_in: f64, out: u64) -> u32 {
    let src = make_num_variant(VT_DATE, (|v: f64| v.to_bits())(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI1, out)
}

extern "win64" fn VarI2FromI1(v_in: i8, out: u64) -> u32 {
    let src = make_num_variant(VT_I1, (|v: i8| v as u8 as i64 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I2, out)
}

extern "win64" fn VarI2FromUI1(v_in: u8, out: u64) -> u32 {
    let src = make_num_variant(VT_UI1, (|v: u8| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I2, out)
}

extern "win64" fn VarI2FromUI2(v_in: u16, out: u64) -> u32 {
    let src = make_num_variant(VT_UI2, (|v: u16| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I2, out)
}

extern "win64" fn VarI2FromI4(v_in: i32, out: u64) -> u32 {
    let src = make_num_variant(VT_I4, (|v: i32| v as u32 as i64 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I2, out)
}

extern "win64" fn VarI2FromUI4(v_in: u32, out: u64) -> u32 {
    let src = make_num_variant(VT_UI4, (|v: u32| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I2, out)
}

extern "win64" fn VarI2FromI8(v_in: i64, out: u64) -> u32 {
    let src = make_num_variant(VT_I8, (|v: i64| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I2, out)
}

extern "win64" fn VarI2FromUI8(v_in: u64, out: u64) -> u32 {
    let src = make_num_variant(VT_UI8, (|v: u64| v)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I2, out)
}

extern "win64" fn VarI2FromR4(v_in: f32, out: u64) -> u32 {
    let src = make_num_variant(VT_R4, (|v: f32| v.to_bits() as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I2, out)
}

extern "win64" fn VarI2FromR8(v_in: f64, out: u64) -> u32 {
    let src = make_num_variant(VT_R8, (|v: f64| v.to_bits())(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I2, out)
}

extern "win64" fn VarI2FromBool(v_in: i16, out: u64) -> u32 {
    let src = make_num_variant(VT_BOOL, (|v: i16| v as u16 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I2, out)
}

extern "win64" fn VarI2FromCy(v_in: i64, out: u64) -> u32 {
    let src = make_num_variant(VT_CY, (|v: i64| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I2, out)
}

extern "win64" fn VarI2FromDate(v_in: f64, out: u64) -> u32 {
    let src = make_num_variant(VT_DATE, (|v: f64| v.to_bits())(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I2, out)
}

extern "win64" fn VarUI2FromI1(v_in: i8, out: u64) -> u32 {
    let src = make_num_variant(VT_I1, (|v: i8| v as u8 as i64 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI2, out)
}

extern "win64" fn VarUI2FromUI1(v_in: u8, out: u64) -> u32 {
    let src = make_num_variant(VT_UI1, (|v: u8| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI2, out)
}

extern "win64" fn VarUI2FromI2(v_in: i16, out: u64) -> u32 {
    let src = make_num_variant(VT_I2, (|v: i16| v as u16 as i64 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI2, out)
}

extern "win64" fn VarUI2FromI4(v_in: i32, out: u64) -> u32 {
    let src = make_num_variant(VT_I4, (|v: i32| v as u32 as i64 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI2, out)
}

extern "win64" fn VarUI2FromUI4(v_in: u32, out: u64) -> u32 {
    let src = make_num_variant(VT_UI4, (|v: u32| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI2, out)
}

extern "win64" fn VarUI2FromI8(v_in: i64, out: u64) -> u32 {
    let src = make_num_variant(VT_I8, (|v: i64| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI2, out)
}

extern "win64" fn VarUI2FromUI8(v_in: u64, out: u64) -> u32 {
    let src = make_num_variant(VT_UI8, (|v: u64| v)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI2, out)
}

extern "win64" fn VarUI2FromR4(v_in: f32, out: u64) -> u32 {
    let src = make_num_variant(VT_R4, (|v: f32| v.to_bits() as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI2, out)
}

extern "win64" fn VarUI2FromR8(v_in: f64, out: u64) -> u32 {
    let src = make_num_variant(VT_R8, (|v: f64| v.to_bits())(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI2, out)
}

extern "win64" fn VarUI2FromBool(v_in: i16, out: u64) -> u32 {
    let src = make_num_variant(VT_BOOL, (|v: i16| v as u16 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI2, out)
}

extern "win64" fn VarUI2FromCy(v_in: i64, out: u64) -> u32 {
    let src = make_num_variant(VT_CY, (|v: i64| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI2, out)
}

extern "win64" fn VarUI2FromDate(v_in: f64, out: u64) -> u32 {
    let src = make_num_variant(VT_DATE, (|v: f64| v.to_bits())(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI2, out)
}

extern "win64" fn VarI4FromI1(v_in: i8, out: u64) -> u32 {
    let src = make_num_variant(VT_I1, (|v: i8| v as u8 as i64 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I4, out)
}

extern "win64" fn VarI4FromUI1(v_in: u8, out: u64) -> u32 {
    let src = make_num_variant(VT_UI1, (|v: u8| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I4, out)
}

extern "win64" fn VarI4FromI2(v_in: i16, out: u64) -> u32 {
    let src = make_num_variant(VT_I2, (|v: i16| v as u16 as i64 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I4, out)
}

extern "win64" fn VarI4FromUI2(v_in: u16, out: u64) -> u32 {
    let src = make_num_variant(VT_UI2, (|v: u16| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I4, out)
}

extern "win64" fn VarI4FromUI4(v_in: u32, out: u64) -> u32 {
    let src = make_num_variant(VT_UI4, (|v: u32| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I4, out)
}

extern "win64" fn VarI4FromI8(v_in: i64, out: u64) -> u32 {
    let src = make_num_variant(VT_I8, (|v: i64| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I4, out)
}

extern "win64" fn VarI4FromUI8(v_in: u64, out: u64) -> u32 {
    let src = make_num_variant(VT_UI8, (|v: u64| v)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I4, out)
}

extern "win64" fn VarI4FromR4(v_in: f32, out: u64) -> u32 {
    let src = make_num_variant(VT_R4, (|v: f32| v.to_bits() as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I4, out)
}

extern "win64" fn VarI4FromR8(v_in: f64, out: u64) -> u32 {
    let src = make_num_variant(VT_R8, (|v: f64| v.to_bits())(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I4, out)
}

extern "win64" fn VarI4FromBool(v_in: i16, out: u64) -> u32 {
    let src = make_num_variant(VT_BOOL, (|v: i16| v as u16 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I4, out)
}

extern "win64" fn VarI4FromCy(v_in: i64, out: u64) -> u32 {
    let src = make_num_variant(VT_CY, (|v: i64| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I4, out)
}

extern "win64" fn VarI4FromDate(v_in: f64, out: u64) -> u32 {
    let src = make_num_variant(VT_DATE, (|v: f64| v.to_bits())(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I4, out)
}

extern "win64" fn VarUI4FromI1(v_in: i8, out: u64) -> u32 {
    let src = make_num_variant(VT_I1, (|v: i8| v as u8 as i64 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI4, out)
}

extern "win64" fn VarUI4FromUI1(v_in: u8, out: u64) -> u32 {
    let src = make_num_variant(VT_UI1, (|v: u8| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI4, out)
}

extern "win64" fn VarUI4FromI2(v_in: i16, out: u64) -> u32 {
    let src = make_num_variant(VT_I2, (|v: i16| v as u16 as i64 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI4, out)
}

extern "win64" fn VarUI4FromUI2(v_in: u16, out: u64) -> u32 {
    let src = make_num_variant(VT_UI2, (|v: u16| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI4, out)
}

extern "win64" fn VarUI4FromI4(v_in: i32, out: u64) -> u32 {
    let src = make_num_variant(VT_I4, (|v: i32| v as u32 as i64 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI4, out)
}

extern "win64" fn VarUI4FromI8(v_in: i64, out: u64) -> u32 {
    let src = make_num_variant(VT_I8, (|v: i64| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI4, out)
}

extern "win64" fn VarUI4FromUI8(v_in: u64, out: u64) -> u32 {
    let src = make_num_variant(VT_UI8, (|v: u64| v)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI4, out)
}

extern "win64" fn VarUI4FromR4(v_in: f32, out: u64) -> u32 {
    let src = make_num_variant(VT_R4, (|v: f32| v.to_bits() as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI4, out)
}

extern "win64" fn VarUI4FromR8(v_in: f64, out: u64) -> u32 {
    let src = make_num_variant(VT_R8, (|v: f64| v.to_bits())(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI4, out)
}

extern "win64" fn VarUI4FromBool(v_in: i16, out: u64) -> u32 {
    let src = make_num_variant(VT_BOOL, (|v: i16| v as u16 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI4, out)
}

extern "win64" fn VarUI4FromCy(v_in: i64, out: u64) -> u32 {
    let src = make_num_variant(VT_CY, (|v: i64| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI4, out)
}

extern "win64" fn VarUI4FromDate(v_in: f64, out: u64) -> u32 {
    let src = make_num_variant(VT_DATE, (|v: f64| v.to_bits())(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI4, out)
}

extern "win64" fn VarI8FromI1(v_in: i8, out: u64) -> u32 {
    let src = make_num_variant(VT_I1, (|v: i8| v as u8 as i64 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I8, out)
}

extern "win64" fn VarI8FromUI1(v_in: u8, out: u64) -> u32 {
    let src = make_num_variant(VT_UI1, (|v: u8| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I8, out)
}

extern "win64" fn VarI8FromI2(v_in: i16, out: u64) -> u32 {
    let src = make_num_variant(VT_I2, (|v: i16| v as u16 as i64 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I8, out)
}

extern "win64" fn VarI8FromUI2(v_in: u16, out: u64) -> u32 {
    let src = make_num_variant(VT_UI2, (|v: u16| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I8, out)
}

extern "win64" fn VarI8FromI4(v_in: i32, out: u64) -> u32 {
    let src = make_num_variant(VT_I4, (|v: i32| v as u32 as i64 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I8, out)
}

extern "win64" fn VarI8FromUI4(v_in: u32, out: u64) -> u32 {
    let src = make_num_variant(VT_UI4, (|v: u32| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I8, out)
}

extern "win64" fn VarI8FromUI8(v_in: u64, out: u64) -> u32 {
    let src = make_num_variant(VT_UI8, (|v: u64| v)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I8, out)
}

extern "win64" fn VarI8FromR4(v_in: f32, out: u64) -> u32 {
    let src = make_num_variant(VT_R4, (|v: f32| v.to_bits() as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I8, out)
}

extern "win64" fn VarI8FromR8(v_in: f64, out: u64) -> u32 {
    let src = make_num_variant(VT_R8, (|v: f64| v.to_bits())(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I8, out)
}

extern "win64" fn VarI8FromBool(v_in: i16, out: u64) -> u32 {
    let src = make_num_variant(VT_BOOL, (|v: i16| v as u16 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I8, out)
}

extern "win64" fn VarI8FromCy(v_in: i64, out: u64) -> u32 {
    let src = make_num_variant(VT_CY, (|v: i64| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I8, out)
}

extern "win64" fn VarI8FromDate(v_in: f64, out: u64) -> u32 {
    let src = make_num_variant(VT_DATE, (|v: f64| v.to_bits())(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_I8, out)
}

extern "win64" fn VarUI8FromI1(v_in: i8, out: u64) -> u32 {
    let src = make_num_variant(VT_I1, (|v: i8| v as u8 as i64 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI8, out)
}

extern "win64" fn VarUI8FromUI1(v_in: u8, out: u64) -> u32 {
    let src = make_num_variant(VT_UI1, (|v: u8| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI8, out)
}

extern "win64" fn VarUI8FromI2(v_in: i16, out: u64) -> u32 {
    let src = make_num_variant(VT_I2, (|v: i16| v as u16 as i64 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI8, out)
}

extern "win64" fn VarUI8FromUI2(v_in: u16, out: u64) -> u32 {
    let src = make_num_variant(VT_UI2, (|v: u16| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI8, out)
}

extern "win64" fn VarUI8FromI4(v_in: i32, out: u64) -> u32 {
    let src = make_num_variant(VT_I4, (|v: i32| v as u32 as i64 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI8, out)
}

extern "win64" fn VarUI8FromUI4(v_in: u32, out: u64) -> u32 {
    let src = make_num_variant(VT_UI4, (|v: u32| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI8, out)
}

extern "win64" fn VarUI8FromI8(v_in: i64, out: u64) -> u32 {
    let src = make_num_variant(VT_I8, (|v: i64| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI8, out)
}

extern "win64" fn VarUI8FromR4(v_in: f32, out: u64) -> u32 {
    let src = make_num_variant(VT_R4, (|v: f32| v.to_bits() as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI8, out)
}

extern "win64" fn VarUI8FromR8(v_in: f64, out: u64) -> u32 {
    let src = make_num_variant(VT_R8, (|v: f64| v.to_bits())(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI8, out)
}

extern "win64" fn VarUI8FromBool(v_in: i16, out: u64) -> u32 {
    let src = make_num_variant(VT_BOOL, (|v: i16| v as u16 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI8, out)
}

extern "win64" fn VarUI8FromCy(v_in: i64, out: u64) -> u32 {
    let src = make_num_variant(VT_CY, (|v: i64| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI8, out)
}

extern "win64" fn VarUI8FromDate(v_in: f64, out: u64) -> u32 {
    let src = make_num_variant(VT_DATE, (|v: f64| v.to_bits())(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_UI8, out)
}

extern "win64" fn VarR4FromI1(v_in: i8, out: u64) -> u32 {
    let src = make_num_variant(VT_I1, (|v: i8| v as u8 as i64 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_R4, out)
}

extern "win64" fn VarR4FromUI1(v_in: u8, out: u64) -> u32 {
    let src = make_num_variant(VT_UI1, (|v: u8| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_R4, out)
}

extern "win64" fn VarR4FromI2(v_in: i16, out: u64) -> u32 {
    let src = make_num_variant(VT_I2, (|v: i16| v as u16 as i64 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_R4, out)
}

extern "win64" fn VarR4FromUI2(v_in: u16, out: u64) -> u32 {
    let src = make_num_variant(VT_UI2, (|v: u16| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_R4, out)
}

extern "win64" fn VarR4FromI4(v_in: i32, out: u64) -> u32 {
    let src = make_num_variant(VT_I4, (|v: i32| v as u32 as i64 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_R4, out)
}

extern "win64" fn VarR4FromUI4(v_in: u32, out: u64) -> u32 {
    let src = make_num_variant(VT_UI4, (|v: u32| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_R4, out)
}

extern "win64" fn VarR4FromI8(v_in: i64, out: u64) -> u32 {
    let src = make_num_variant(VT_I8, (|v: i64| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_R4, out)
}

extern "win64" fn VarR4FromUI8(v_in: u64, out: u64) -> u32 {
    let src = make_num_variant(VT_UI8, (|v: u64| v)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_R4, out)
}

extern "win64" fn VarR4FromR8(v_in: f64, out: u64) -> u32 {
    let src = make_num_variant(VT_R8, (|v: f64| v.to_bits())(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_R4, out)
}

extern "win64" fn VarR4FromBool(v_in: i16, out: u64) -> u32 {
    let src = make_num_variant(VT_BOOL, (|v: i16| v as u16 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_R4, out)
}

extern "win64" fn VarR4FromCy(v_in: i64, out: u64) -> u32 {
    let src = make_num_variant(VT_CY, (|v: i64| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_R4, out)
}

extern "win64" fn VarR4FromDate(v_in: f64, out: u64) -> u32 {
    let src = make_num_variant(VT_DATE, (|v: f64| v.to_bits())(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_R4, out)
}

extern "win64" fn VarR8FromI1(v_in: i8, out: u64) -> u32 {
    let src = make_num_variant(VT_I1, (|v: i8| v as u8 as i64 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_R8, out)
}

extern "win64" fn VarR8FromUI1(v_in: u8, out: u64) -> u32 {
    let src = make_num_variant(VT_UI1, (|v: u8| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_R8, out)
}

extern "win64" fn VarR8FromI2(v_in: i16, out: u64) -> u32 {
    let src = make_num_variant(VT_I2, (|v: i16| v as u16 as i64 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_R8, out)
}

extern "win64" fn VarR8FromUI2(v_in: u16, out: u64) -> u32 {
    let src = make_num_variant(VT_UI2, (|v: u16| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_R8, out)
}

extern "win64" fn VarR8FromI4(v_in: i32, out: u64) -> u32 {
    let src = make_num_variant(VT_I4, (|v: i32| v as u32 as i64 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_R8, out)
}

extern "win64" fn VarR8FromUI4(v_in: u32, out: u64) -> u32 {
    let src = make_num_variant(VT_UI4, (|v: u32| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_R8, out)
}

extern "win64" fn VarR8FromI8(v_in: i64, out: u64) -> u32 {
    let src = make_num_variant(VT_I8, (|v: i64| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_R8, out)
}

extern "win64" fn VarR8FromUI8(v_in: u64, out: u64) -> u32 {
    let src = make_num_variant(VT_UI8, (|v: u64| v)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_R8, out)
}

extern "win64" fn VarR8FromR4(v_in: f32, out: u64) -> u32 {
    let src = make_num_variant(VT_R4, (|v: f32| v.to_bits() as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_R8, out)
}

extern "win64" fn VarR8FromBool(v_in: i16, out: u64) -> u32 {
    let src = make_num_variant(VT_BOOL, (|v: i16| v as u16 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_R8, out)
}

extern "win64" fn VarR8FromCy(v_in: i64, out: u64) -> u32 {
    let src = make_num_variant(VT_CY, (|v: i64| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_R8, out)
}

extern "win64" fn VarR8FromDate(v_in: f64, out: u64) -> u32 {
    let src = make_num_variant(VT_DATE, (|v: f64| v.to_bits())(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_R8, out)
}

extern "win64" fn VarBoolFromI1(v_in: i8, out: u64) -> u32 {
    let src = make_num_variant(VT_I1, (|v: i8| v as u8 as i64 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_BOOL, out)
}

extern "win64" fn VarBoolFromUI1(v_in: u8, out: u64) -> u32 {
    let src = make_num_variant(VT_UI1, (|v: u8| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_BOOL, out)
}

extern "win64" fn VarBoolFromI2(v_in: i16, out: u64) -> u32 {
    let src = make_num_variant(VT_I2, (|v: i16| v as u16 as i64 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_BOOL, out)
}

extern "win64" fn VarBoolFromUI2(v_in: u16, out: u64) -> u32 {
    let src = make_num_variant(VT_UI2, (|v: u16| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_BOOL, out)
}

extern "win64" fn VarBoolFromI4(v_in: i32, out: u64) -> u32 {
    let src = make_num_variant(VT_I4, (|v: i32| v as u32 as i64 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_BOOL, out)
}

extern "win64" fn VarBoolFromUI4(v_in: u32, out: u64) -> u32 {
    let src = make_num_variant(VT_UI4, (|v: u32| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_BOOL, out)
}

extern "win64" fn VarBoolFromI8(v_in: i64, out: u64) -> u32 {
    let src = make_num_variant(VT_I8, (|v: i64| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_BOOL, out)
}

extern "win64" fn VarBoolFromUI8(v_in: u64, out: u64) -> u32 {
    let src = make_num_variant(VT_UI8, (|v: u64| v)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_BOOL, out)
}

extern "win64" fn VarBoolFromR4(v_in: f32, out: u64) -> u32 {
    let src = make_num_variant(VT_R4, (|v: f32| v.to_bits() as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_BOOL, out)
}

extern "win64" fn VarBoolFromR8(v_in: f64, out: u64) -> u32 {
    let src = make_num_variant(VT_R8, (|v: f64| v.to_bits())(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_BOOL, out)
}

extern "win64" fn VarBoolFromCy(v_in: i64, out: u64) -> u32 {
    let src = make_num_variant(VT_CY, (|v: i64| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_BOOL, out)
}

extern "win64" fn VarBoolFromDate(v_in: f64, out: u64) -> u32 {
    let src = make_num_variant(VT_DATE, (|v: f64| v.to_bits())(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_BOOL, out)
}

extern "win64" fn VarCyFromI1(v_in: i8, out: u64) -> u32 {
    let src = make_num_variant(VT_I1, (|v: i8| v as u8 as i64 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_CY, out)
}

extern "win64" fn VarCyFromUI1(v_in: u8, out: u64) -> u32 {
    let src = make_num_variant(VT_UI1, (|v: u8| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_CY, out)
}

extern "win64" fn VarCyFromI2(v_in: i16, out: u64) -> u32 {
    let src = make_num_variant(VT_I2, (|v: i16| v as u16 as i64 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_CY, out)
}

extern "win64" fn VarCyFromUI2(v_in: u16, out: u64) -> u32 {
    let src = make_num_variant(VT_UI2, (|v: u16| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_CY, out)
}

extern "win64" fn VarCyFromI4(v_in: i32, out: u64) -> u32 {
    let src = make_num_variant(VT_I4, (|v: i32| v as u32 as i64 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_CY, out)
}

extern "win64" fn VarCyFromUI4(v_in: u32, out: u64) -> u32 {
    let src = make_num_variant(VT_UI4, (|v: u32| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_CY, out)
}

extern "win64" fn VarCyFromI8(v_in: i64, out: u64) -> u32 {
    let src = make_num_variant(VT_I8, (|v: i64| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_CY, out)
}

extern "win64" fn VarCyFromUI8(v_in: u64, out: u64) -> u32 {
    let src = make_num_variant(VT_UI8, (|v: u64| v)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_CY, out)
}

extern "win64" fn VarCyFromR4(v_in: f32, out: u64) -> u32 {
    let src = make_num_variant(VT_R4, (|v: f32| v.to_bits() as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_CY, out)
}

extern "win64" fn VarCyFromR8(v_in: f64, out: u64) -> u32 {
    let src = make_num_variant(VT_R8, (|v: f64| v.to_bits())(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_CY, out)
}

extern "win64" fn VarCyFromBool(v_in: i16, out: u64) -> u32 {
    let src = make_num_variant(VT_BOOL, (|v: i16| v as u16 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_CY, out)
}

extern "win64" fn VarCyFromDec(v_in: *const u8, out: *mut i64) -> u32 {
    if v_in.is_null() || out.is_null() {
        return E_INVALIDARG;
    }
    // DECIMAL: wReserved u16, scale u8, sign u8, Hi32 u32, Lo64 u64.
    let scale = unsafe { *v_in.add(2) } as u32;
    let negative = unsafe { *v_in.add(3) } & 0x80 != 0;
    let hi = unsafe { core::ptr::read_unaligned(v_in.add(4) as *const u32) } as u128;
    let lo = unsafe { core::ptr::read_unaligned(v_in.add(8) as *const u64) } as u128;
    let mag = (hi << 64) | lo;
    let mut pow10 = 1u128;
    if scale > 28 {
        return DISP_E_OVERFLOW;
    }
    for _ in 0..scale {
        if let Some(p) = pow10.checked_mul(10) {
            pow10 = p;
        } else {
            return DISP_E_OVERFLOW;
        }
    }
    let scaled = if scale <= 4 {
        let mut m = 1u128;
        for _ in scale..4 {
            m = m.saturating_mul(10);
        }
        match mag.checked_mul(m) {
            Some(v) => v,
            None => return DISP_E_OVERFLOW,
        }
    } else {
        let div = pow10 / 10_000;
        let q = mag / div;
        let r = mag % div;
        if r.saturating_mul(2) >= div {
            q.saturating_add(1)
        } else {
            q
        }
    };
    let max = if negative { (i64::MAX as u128) + 1 } else { i64::MAX as u128 };
    if scaled > max {
        return DISP_E_OVERFLOW;
    }
    let v = if negative {
        if scaled == (i64::MAX as u128) + 1 {
            i64::MIN
        } else {
            -(scaled as i64)
        }
    } else {
        scaled as i64
    };
    // SAFETY: caller's CY output.
    unsafe { *out = v };
    S_OK
}

extern "win64" fn VarCyFromDate(v_in: f64, out: u64) -> u32 {
    let src = make_num_variant(VT_DATE, (|v: f64| v.to_bits())(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_CY, out)
}

extern "win64" fn VarDateFromI1(v_in: i8, out: u64) -> u32 {
    let src = make_num_variant(VT_I1, (|v: i8| v as u8 as i64 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_DATE, out)
}

extern "win64" fn VarDateFromUI1(v_in: u8, out: u64) -> u32 {
    let src = make_num_variant(VT_UI1, (|v: u8| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_DATE, out)
}

extern "win64" fn VarDateFromI2(v_in: i16, out: u64) -> u32 {
    let src = make_num_variant(VT_I2, (|v: i16| v as u16 as i64 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_DATE, out)
}

extern "win64" fn VarDateFromUI2(v_in: u16, out: u64) -> u32 {
    let src = make_num_variant(VT_UI2, (|v: u16| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_DATE, out)
}

extern "win64" fn VarDateFromI4(v_in: i32, out: u64) -> u32 {
    let src = make_num_variant(VT_I4, (|v: i32| v as u32 as i64 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_DATE, out)
}

extern "win64" fn VarDateFromUI4(v_in: u32, out: u64) -> u32 {
    let src = make_num_variant(VT_UI4, (|v: u32| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_DATE, out)
}

extern "win64" fn VarDateFromI8(v_in: i64, out: u64) -> u32 {
    let src = make_num_variant(VT_I8, (|v: i64| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_DATE, out)
}

extern "win64" fn VarDateFromUI8(v_in: u64, out: u64) -> u32 {
    let src = make_num_variant(VT_UI8, (|v: u64| v)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_DATE, out)
}

extern "win64" fn VarDateFromR4(v_in: f32, out: u64) -> u32 {
    let src = make_num_variant(VT_R4, (|v: f32| v.to_bits() as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_DATE, out)
}

extern "win64" fn VarDateFromR8(v_in: f64, out: u64) -> u32 {
    let src = make_num_variant(VT_R8, (|v: f64| v.to_bits())(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_DATE, out)
}

extern "win64" fn VarDateFromBool(v_in: i16, out: u64) -> u32 {
    let src = make_num_variant(VT_BOOL, (|v: i16| v as u16 as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_DATE, out)
}

extern "win64" fn VarDateFromCy(v_in: i64, out: u64) -> u32 {
    let src = make_num_variant(VT_CY, (|v: i64| v as u64)(v_in));
    variant_out(src.as_ptr(), 0x0409, 0, VT_DATE, out)
}

extern "win64" fn VarBstrFromI1(v_in: i8, lcid: u32, flags: u32, out: u64) -> u32 {
    let src = make_num_variant(VT_I1, (|v: i8| v as u8 as i64 as u64)(v_in));
    variant_out(src.as_ptr(), lcid, flags as u16, VT_BSTR, out)
}

extern "win64" fn VarBstrFromUI1(v_in: u8, lcid: u32, flags: u32, out: u64) -> u32 {
    let src = make_num_variant(VT_UI1, (|v: u8| v as u64)(v_in));
    variant_out(src.as_ptr(), lcid, flags as u16, VT_BSTR, out)
}

extern "win64" fn VarBstrFromI2(v_in: i16, lcid: u32, flags: u32, out: u64) -> u32 {
    let src = make_num_variant(VT_I2, (|v: i16| v as u16 as i64 as u64)(v_in));
    variant_out(src.as_ptr(), lcid, flags as u16, VT_BSTR, out)
}

extern "win64" fn VarBstrFromUI2(v_in: u16, lcid: u32, flags: u32, out: u64) -> u32 {
    let src = make_num_variant(VT_UI2, (|v: u16| v as u64)(v_in));
    variant_out(src.as_ptr(), lcid, flags as u16, VT_BSTR, out)
}

extern "win64" fn VarBstrFromI4(v_in: i32, lcid: u32, flags: u32, out: u64) -> u32 {
    let src = make_num_variant(VT_I4, (|v: i32| v as u32 as i64 as u64)(v_in));
    variant_out(src.as_ptr(), lcid, flags as u16, VT_BSTR, out)
}

extern "win64" fn VarBstrFromUI4(v_in: u32, lcid: u32, flags: u32, out: u64) -> u32 {
    let src = make_num_variant(VT_UI4, (|v: u32| v as u64)(v_in));
    variant_out(src.as_ptr(), lcid, flags as u16, VT_BSTR, out)
}

extern "win64" fn VarBstrFromI8(v_in: i64, lcid: u32, flags: u32, out: u64) -> u32 {
    let src = make_num_variant(VT_I8, (|v: i64| v as u64)(v_in));
    variant_out(src.as_ptr(), lcid, flags as u16, VT_BSTR, out)
}

extern "win64" fn VarBstrFromUI8(v_in: u64, lcid: u32, flags: u32, out: u64) -> u32 {
    let src = make_num_variant(VT_UI8, (|v: u64| v)(v_in));
    variant_out(src.as_ptr(), lcid, flags as u16, VT_BSTR, out)
}

extern "win64" fn VarBstrFromR4(v_in: f32, lcid: u32, flags: u32, out: u64) -> u32 {
    let src = make_num_variant(VT_R4, (|v: f32| v.to_bits() as u64)(v_in));
    variant_out(src.as_ptr(), lcid, flags as u16, VT_BSTR, out)
}

extern "win64" fn VarBstrFromR8(v_in: f64, lcid: u32, flags: u32, out: u64) -> u32 {
    let src = make_num_variant(VT_R8, (|v: f64| v.to_bits())(v_in));
    variant_out(src.as_ptr(), lcid, flags as u16, VT_BSTR, out)
}

extern "win64" fn VarBstrFromBool(v_in: i16, lcid: u32, flags: u32, out: u64) -> u32 {
    let src = make_num_variant(VT_BOOL, (|v: i16| v as u16 as u64)(v_in));
    variant_out(src.as_ptr(), lcid, flags as u16, VT_BSTR, out)
}

extern "win64" fn VarBstrFromCy(v_in: i64, lcid: u32, flags: u32, out: u64) -> u32 {
    let src = make_num_variant(VT_CY, (|v: i64| v as u64)(v_in));
    variant_out(src.as_ptr(), lcid, flags as u16, VT_BSTR, out)
}

extern "win64" fn VarBstrFromDate(v_in: f64, lcid: u32, flags: u32, out: u64) -> u32 {
    let src = make_num_variant(VT_DATE, (|v: f64| v.to_bits())(v_in));
    variant_out(src.as_ptr(), lcid, flags as u16, VT_BSTR, out)
}

extern "win64" fn VarI1FromStr(s: *const u16, lcid: u32, flags: u32, out: u64) -> u32 {
    if s.is_null() || out == 0 {
        return E_INVALIDARG;
    }
    let b = SysAllocString(s);
    if b == 0 {
        return E_OUTOFMEMORY;
    }
    let src = make_num_variant(VT_BSTR, b);
    let hr = variant_out(src.as_ptr(), lcid, flags as u16, VT_I1, out);
    SysFreeString(b);
    hr
}

extern "win64" fn VarUI1FromStr(s: *const u16, lcid: u32, flags: u32, out: u64) -> u32 {
    if s.is_null() || out == 0 {
        return E_INVALIDARG;
    }
    let b = SysAllocString(s);
    if b == 0 {
        return E_OUTOFMEMORY;
    }
    let src = make_num_variant(VT_BSTR, b);
    let hr = variant_out(src.as_ptr(), lcid, flags as u16, VT_UI1, out);
    SysFreeString(b);
    hr
}

extern "win64" fn VarI2FromStr(s: *const u16, lcid: u32, flags: u32, out: u64) -> u32 {
    if s.is_null() || out == 0 {
        return E_INVALIDARG;
    }
    let b = SysAllocString(s);
    if b == 0 {
        return E_OUTOFMEMORY;
    }
    let src = make_num_variant(VT_BSTR, b);
    let hr = variant_out(src.as_ptr(), lcid, flags as u16, VT_I2, out);
    SysFreeString(b);
    hr
}

extern "win64" fn VarUI2FromStr(s: *const u16, lcid: u32, flags: u32, out: u64) -> u32 {
    if s.is_null() || out == 0 {
        return E_INVALIDARG;
    }
    let b = SysAllocString(s);
    if b == 0 {
        return E_OUTOFMEMORY;
    }
    let src = make_num_variant(VT_BSTR, b);
    let hr = variant_out(src.as_ptr(), lcid, flags as u16, VT_UI2, out);
    SysFreeString(b);
    hr
}

extern "win64" fn VarI4FromStr(s: *const u16, lcid: u32, flags: u32, out: u64) -> u32 {
    if s.is_null() || out == 0 {
        return E_INVALIDARG;
    }
    let b = SysAllocString(s);
    if b == 0 {
        return E_OUTOFMEMORY;
    }
    let src = make_num_variant(VT_BSTR, b);
    let hr = variant_out(src.as_ptr(), lcid, flags as u16, VT_I4, out);
    SysFreeString(b);
    hr
}

extern "win64" fn VarI8FromStr(s: *const u16, lcid: u32, flags: u32, out: u64) -> u32 {
    if s.is_null() || out == 0 {
        return E_INVALIDARG;
    }
    let b = SysAllocString(s);
    if b == 0 {
        return E_OUTOFMEMORY;
    }
    let src = make_num_variant(VT_BSTR, b);
    let hr = variant_out(src.as_ptr(), lcid, flags as u16, VT_I8, out);
    SysFreeString(b);
    hr
}

extern "win64" fn VarUI8FromStr(s: *const u16, lcid: u32, flags: u32, out: u64) -> u32 {
    if s.is_null() || out == 0 {
        return E_INVALIDARG;
    }
    let b = SysAllocString(s);
    if b == 0 {
        return E_OUTOFMEMORY;
    }
    let src = make_num_variant(VT_BSTR, b);
    let hr = variant_out(src.as_ptr(), lcid, flags as u16, VT_UI8, out);
    SysFreeString(b);
    hr
}

extern "win64" fn VarR4FromStr(s: *const u16, lcid: u32, flags: u32, out: u64) -> u32 {
    if s.is_null() || out == 0 {
        return E_INVALIDARG;
    }
    let b = SysAllocString(s);
    if b == 0 {
        return E_OUTOFMEMORY;
    }
    let src = make_num_variant(VT_BSTR, b);
    let hr = variant_out(src.as_ptr(), lcid, flags as u16, VT_R4, out);
    SysFreeString(b);
    hr
}

extern "win64" fn VarR8FromStr(s: *const u16, lcid: u32, flags: u32, out: u64) -> u32 {
    if s.is_null() || out == 0 {
        return E_INVALIDARG;
    }
    let b = SysAllocString(s);
    if b == 0 {
        return E_OUTOFMEMORY;
    }
    let src = make_num_variant(VT_BSTR, b);
    let hr = variant_out(src.as_ptr(), lcid, flags as u16, VT_R8, out);
    SysFreeString(b);
    hr
}

extern "win64" fn VarBoolFromStr(s: *const u16, lcid: u32, flags: u32, out: u64) -> u32 {
    if s.is_null() || out == 0 {
        return E_INVALIDARG;
    }
    let b = SysAllocString(s);
    if b == 0 {
        return E_OUTOFMEMORY;
    }
    let src = make_num_variant(VT_BSTR, b);
    let hr = variant_out(src.as_ptr(), lcid, flags as u16, VT_BOOL, out);
    SysFreeString(b);
    hr
}

extern "win64" fn VarCyFromStr(s: *const u16, lcid: u32, flags: u32, out: u64) -> u32 {
    if s.is_null() || out == 0 {
        return E_INVALIDARG;
    }
    let b = SysAllocString(s);
    if b == 0 {
        return E_OUTOFMEMORY;
    }
    let src = make_num_variant(VT_BSTR, b);
    let hr = variant_out(src.as_ptr(), lcid, flags as u16, VT_CY, out);
    SysFreeString(b);
    hr
}

extern "win64" fn VarDateFromStr(s: *const u16, lcid: u32, flags: u32, out: u64) -> u32 {
    if s.is_null() || out == 0 {
        return E_INVALIDARG;
    }
    let b = SysAllocString(s);
    if b == 0 {
        return E_OUTOFMEMORY;
    }
    let src = make_num_variant(VT_BSTR, b);
    let hr = variant_out(src.as_ptr(), lcid, flags as u16, VT_DATE, out);
    SysFreeString(b);
    hr
}

extern "win64" fn VarBstrCat(left: u64, right: u64, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let la = if left == 0 { 0 } else { SysStringLen(left) } as usize;
    let lb = if right == 0 { 0 } else { SysStringLen(right) } as usize;
    let b = SysAllocStringLen(core::ptr::null(), (la + lb) as u32);
    if b == 0 {
        return E_OUTOFMEMORY;
    }
    // SAFETY: b has la + lb UTF-16 units and a NUL terminator.
    unsafe {
        if la != 0 {
            core::ptr::copy_nonoverlapping(left as *const u16, b as *mut u16, la);
        }
        if lb != 0 {
            core::ptr::copy_nonoverlapping(right as *const u16, (b as *mut u16).add(la), lb);
        }
        *out = b;
    }
    S_OK
}

extern "win64" fn VariantTimeToDosDateTime(date: f64, out_date: *mut u16, out_time: *mut u16) -> i32 {
    if out_date.is_null() || out_time.is_null() {
        return 0;
    }
    let mut st = [0u16; 8];
    if VariantTimeToSystemTime(date, &mut st) == 0 {
        return 0;
    }
    let (year, month, day) = (st[0], st[1], st[3]);
    let (hour, minute, second) = (st[4], st[5], st[6]);
    if !(1980..=2107).contains(&year) || month == 0 || month > 12 || day == 0 || day > 31 {
        return 0;
    }
    // SAFETY: caller's USHORT outputs.
    unsafe {
        *out_date = ((year - 1980) << 9) | (month << 5) | day;
        *out_time = (hour << 11) | (minute << 5) | (second / 2);
    }
    1
}

extern "win64" fn DosDateTimeToVariantTime(dos_date: u16, dos_time: u16, out: *mut f64) -> i32 {
    if out.is_null() {
        return 0;
    }
    let year = 1980 + ((dos_date >> 9) & 0x7f) as u16;
    let month = (dos_date >> 5) & 0xf;
    let day = dos_date & 0x1f;
    let hour = (dos_time >> 11) & 0x1f;
    let minute = (dos_time >> 5) & 0x3f;
    let second = (dos_time & 0x1f) * 2;
    let st = [year, month, 0, day, hour.min(23), minute.min(59), second.min(59), 0];
    SystemTimeToVariantTime(&st, out)
}

extern "win64" fn VectorFromBstr(b: u64, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    let len = if b == 0 { 0 } else { SysStringByteLen(b) };
    let sa = SafeArrayCreateVector(VT_UI1, 0, len);
    if sa == 0 {
        return E_OUTOFMEMORY;
    }
    if len != 0 {
        let mut data = 0u64;
        let hr = SafeArrayAccessData(sa, &mut data);
        if hr != S_OK {
            SafeArrayDestroy(sa);
            return hr;
        }
        // SAFETY: the vector holds len bytes and b holds SysStringByteLen bytes.
        unsafe { core::ptr::copy_nonoverlapping(b as *const u8, data as *mut u8, len as usize) };
        let _ = SafeArrayUnaccessData(sa);
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = sa };
    S_OK
}

extern "win64" fn BstrFromVector(sa: u64, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    if sa == 0 {
        return E_INVALIDARG;
    }
    let mut vt = 0u16;
    if SafeArrayGetVartype(sa, &mut vt) != S_OK || vt != VT_UI1 {
        return DISP_E_TYPEMISMATCH;
    }
    let mut lb = 0i32;
    let mut ub = 0i32;
    if SafeArrayGetLBound(sa, 1, &mut lb) != S_OK || SafeArrayGetUBound(sa, 1, &mut ub) != S_OK {
        return E_INVALIDARG;
    }
    let count = if ub >= lb { (ub - lb + 1) as u32 } else { 0 };
    let mut data = 0u64;
    let hr = SafeArrayAccessData(sa, &mut data);
    if hr != S_OK {
        return hr;
    }
    let b = SysAllocStringByteLen(data as *const u8, count);
    let _ = SafeArrayUnaccessData(sa);
    if b == 0 && count != 0 {
        return E_OUTOFMEMORY;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = b };
    S_OK
}

// ---- VARIANT arithmetic, comparisons, UDATE and custom data --------------------------------

const DISP_E_DIVBYZERO: u32 = 0x8002_0012;

fn variant_vt(p: *const u8) -> u16 {
    unsafe { core::ptr::read_unaligned(p as *const u16) }
}

fn variant_to_f64(p: *const u8) -> Result<f64, u32> {
    let mut tmp = [0u8; 24];
    let hr = coerce::VariantChangeTypeEx(tmp.as_mut_ptr(), p, 0x0409, 0, VT_R8);
    if hr != S_OK {
        return Err(hr);
    }
    Ok(unsafe { core::ptr::read_unaligned(tmp.as_ptr().add(8) as *const f64) })
}

fn numeric_target(a: u16, b: u16) -> u16 {
    let (a, b) = (a & 0x0fff, b & 0x0fff);
    if a == VT_R8 || b == VT_R8 {
        return VT_R8;
    }
    if a == VT_R4 || b == VT_R4 {
        return VT_R4;
    }
    if a == VT_CY || b == VT_CY {
        return VT_CY;
    }
    if a == VT_DATE || b == VT_DATE {
        return VT_DATE;
    }
    if a == VT_UI8 || b == VT_UI8 {
        return VT_UI8;
    }
    if a == VT_I8 || b == VT_I8 {
        return VT_I8;
    }
    if matches!(a, VT_UI4 | VT_UINT) || matches!(b, VT_UI4 | VT_UINT) {
        return VT_UI4;
    }
    if matches!(a, VT_I4 | VT_INT | VT_ERROR) || matches!(b, VT_I4 | VT_INT | VT_ERROR) {
        return VT_I4;
    }
    if a == VT_UI2 || b == VT_UI2 {
        return VT_UI2;
    }
    if a == VT_I2 || b == VT_I2 {
        return VT_I2;
    }
    if a == VT_UI1 || b == VT_UI1 {
        return VT_UI1;
    }
    if a == VT_I1 || b == VT_I1 {
        return VT_I1;
    }
    if a == VT_BOOL || b == VT_BOOL {
        return VT_I4;
    }
    VT_R8
}

fn store_f64_as(out: *mut u8, target: u16, value: f64) -> u32 {
    let mut tmp = [0u8; 24];
    // SAFETY: local VARIANT storage.
    unsafe {
        *(tmp.as_mut_ptr() as *mut u16) = VT_R8;
        core::ptr::write_unaligned(tmp.as_mut_ptr().add(8) as *mut f64, value);
    }
    coerce::VariantChangeTypeEx(out, tmp.as_ptr(), 0x0409, 0, target)
}

#[derive(Clone, Copy)]
enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    IDiv,
}

fn var_binop(left: *const u8, right: *const u8, out: *mut u8, op: BinOp) -> u32 {
    if left.is_null() || right.is_null() || out.is_null() {
        return E_INVALIDARG;
    }
    let (lv, rv) = (variant_vt(left), variant_vt(right));
    if lv & VT_BYREF != 0 || rv & VT_BYREF != 0 || lv & VT_ARRAY != 0 || rv & VT_ARRAY != 0 {
        return DISP_E_BADVARTYPE;
    }
    let mut target = numeric_target(lv, rv);
    if matches!(op, BinOp::Div) && target != VT_R4 && target != VT_R8 {
        target = VT_R8;
    }
    if matches!(op, BinOp::Mod | BinOp::IDiv) && matches!(target, VT_R4 | VT_R8 | VT_DATE | VT_CY) {
        target = VT_I4;
    }
    let a = match variant_to_f64(left) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let b = match variant_to_f64(right) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let value = match op {
        BinOp::Add => a + b,
        BinOp::Sub => a - b,
        BinOp::Mul => a * b,
        BinOp::Div => {
            if b == 0.0 {
                return DISP_E_DIVBYZERO;
            }
            a / b
        }
        BinOp::Mod => {
            if b == 0.0 {
                return DISP_E_DIVBYZERO;
            }
            a % b
        }
        BinOp::IDiv => {
            if b == 0.0 {
                return DISP_E_DIVBYZERO;
            }
            crate::ucrt::math::trunc_f(a / b)
        }
    };
    store_f64_as(out, target, value)
}

extern "win64" fn VarAdd(left: *const u8, right: *const u8, out: *mut u8) -> u32 {
    var_binop(left, right, out, BinOp::Add)
}

extern "win64" fn VarSub(left: *const u8, right: *const u8, out: *mut u8) -> u32 {
    var_binop(left, right, out, BinOp::Sub)
}

extern "win64" fn VarMul(left: *const u8, right: *const u8, out: *mut u8) -> u32 {
    var_binop(left, right, out, BinOp::Mul)
}

extern "win64" fn VarDiv(left: *const u8, right: *const u8, out: *mut u8) -> u32 {
    var_binop(left, right, out, BinOp::Div)
}

extern "win64" fn VarMod(left: *const u8, right: *const u8, out: *mut u8) -> u32 {
    var_binop(left, right, out, BinOp::Mod)
}

extern "win64" fn VarIdiv(left: *const u8, right: *const u8, out: *mut u8) -> u32 {
    var_binop(left, right, out, BinOp::IDiv)
}

fn unary_target(vt: u16) -> u16 {
    let base = vt & 0x0fff;
    match base {
        VT_R4 => VT_R4,
        VT_R8 => VT_R8,
        VT_DATE => VT_DATE,
        VT_CY => VT_CY,
        VT_I1 => VT_I1,
        VT_UI1 => VT_UI1,
        VT_I2 => VT_I2,
        VT_UI2 => VT_UI2,
        VT_I4 | VT_INT => VT_I4,
        VT_UI4 | VT_UINT => VT_UI4,
        VT_I8 => VT_I8,
        VT_UI8 => VT_UI8,
        VT_BOOL => VT_I4,
        _ => VT_R8,
    }
}

extern "win64" fn VarNeg(src: *const u8, out: *mut u8) -> u32 {
    if src.is_null() || out.is_null() {
        return E_INVALIDARG;
    }
    let vt = variant_vt(src);
    if vt == VT_EMPTY || vt == VT_NULL {
        return DISP_E_TYPEMISMATCH;
    }
    let v = match variant_to_f64(src) {
        Ok(v) => v,
        Err(e) => return e,
    };
    store_f64_as(out, unary_target(vt), -v)
}

extern "win64" fn VarAbs(src: *const u8, out: *mut u8) -> u32 {
    if src.is_null() || out.is_null() {
        return E_INVALIDARG;
    }
    let vt = variant_vt(src);
    if vt == VT_EMPTY || vt == VT_NULL {
        return DISP_E_TYPEMISMATCH;
    }
    let v = match variant_to_f64(src) {
        Ok(v) => v,
        Err(e) => return e,
    };
    store_f64_as(out, unary_target(vt), v.abs())
}

fn variant_bstr_ptr(p: *const u8) -> u64 {
    unsafe {
        if crate::wow64::is_active() {
            core::ptr::read_unaligned(p.add(8) as *const u32) as u64
        } else {
            core::ptr::read_unaligned(p.add(8) as *const u64)
        }
    }
}

fn store_bstr_variant(out: *mut u8, b: u64) -> u32 {
    let hr = VariantClear(out);
    if hr != S_OK {
        SysFreeString(b);
        return hr;
    }
    let narrow = crate::wow64::is_active();
    let n = if narrow { 16 } else { 24 };
    unsafe {
        core::ptr::write_bytes(out, 0, n);
        *(out as *mut u16) = VT_BSTR;
        if narrow {
            *(out.add(8) as *mut u32) = b as u32;
        } else {
            *(out.add(8) as *mut u64) = b;
        }
    }
    S_OK
}

extern "win64" fn VarCat(left: *const u8, right: *const u8, out: *mut u8) -> u32 {
    if left.is_null() || right.is_null() || out.is_null() {
        return E_INVALIDARG;
    }
    let mut a = [0u8; 24];
    let mut b = [0u8; 24];
    let hr = coerce::VariantChangeTypeEx(a.as_mut_ptr(), left, 0x0409, 0, VT_BSTR);
    if hr != S_OK {
        return hr;
    }
    let hr = coerce::VariantChangeTypeEx(b.as_mut_ptr(), right, 0x0409, 0, VT_BSTR);
    if hr != S_OK {
        let _ = VariantClear(a.as_mut_ptr());
        return hr;
    }
    let pa = variant_bstr_ptr(a.as_ptr());
    let pb = variant_bstr_ptr(b.as_ptr());
    let la = if pa == 0 { 0 } else { SysStringLen(pa) as usize };
    let lb = if pb == 0 { 0 } else { SysStringLen(pb) as usize };
    let combined = SysAllocStringLen(core::ptr::null(), (la + lb) as u32);
    if combined == 0 && la + lb != 0 {
        let _ = VariantClear(a.as_mut_ptr());
        let _ = VariantClear(b.as_mut_ptr());
        return E_OUTOFMEMORY;
    }
    if combined != 0 {
        unsafe {
            if la != 0 {
                core::ptr::copy_nonoverlapping(pa as *const u16, combined as *mut u16, la);
            }
            if lb != 0 {
                core::ptr::copy_nonoverlapping(pb as *const u16, (combined as *mut u16).add(la), lb);
            }
        }
    }
    let _ = VariantClear(a.as_mut_ptr());
    let _ = VariantClear(b.as_mut_ptr());
    if combined == 0 {
        return store_bstr_variant(out, 0);
    }
    store_bstr_variant(out, combined)
}

extern "win64" fn VarCmp(left: *const u8, right: *const u8, lcid: u32, flags: u32) -> u32 {
    if left.is_null() || right.is_null() {
        return E_INVALIDARG;
    }
    let (lv, rv) = (variant_vt(left), variant_vt(right));
    if lv == VT_NULL && rv == VT_NULL {
        return 1; // VARCMP_EQ
    }
    if lv == VT_NULL || rv == VT_NULL {
        return 3; // VARCMP_NULL
    }
    if lv == VT_BSTR || rv == VT_BSTR {
        let mut a = [0u8; 24];
        let mut b = [0u8; 24];
        let hr = coerce::VariantChangeTypeEx(a.as_mut_ptr(), left, lcid, 0, VT_BSTR);
        if hr != S_OK {
            return hr;
        }
        let hr = coerce::VariantChangeTypeEx(b.as_mut_ptr(), right, lcid, 0, VT_BSTR);
        if hr != S_OK {
            let _ = VariantClear(a.as_mut_ptr());
            return hr;
        }
        let pa = variant_bstr_ptr(a.as_ptr());
        let pb = variant_bstr_ptr(b.as_ptr());
        let cmp = VarBstrCmp(pa, pb, lcid, flags);
        let _ = VariantClear(a.as_mut_ptr());
        let _ = VariantClear(b.as_mut_ptr());
        return cmp;
    }
    let a = match variant_to_f64(left) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let b = match variant_to_f64(right) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if a < b {
        0 // VARCMP_LT
    } else if a > b {
        2 // VARCMP_GT
    } else {
        1 // VARCMP_EQ
    }
}

fn read_udate_st(ud: *const u8) -> [u16; 8] {
    let mut st = [0u16; 8];
    for (i, slot) in st.iter_mut().enumerate() {
        *slot = unsafe { core::ptr::read_unaligned(ud.add(i * 2) as *const u16) };
    }
    st
}

extern "win64" fn VarDateFromUdate(ud: *const u8, _flags: u32, out: *mut f64) -> u32 {
    if ud.is_null() || out.is_null() {
        return E_INVALIDARG;
    }
    let st = read_udate_st(ud);
    let mut date = 0f64;
    if SystemTimeToVariantTime(&st, &mut date) == 0 {
        return E_INVALIDARG;
    }
    // SAFETY: caller's DATE output.
    unsafe { *out = date };
    S_OK
}

extern "win64" fn VarDateFromUdateEx(ud: *const u8, _lcid: u32, flags: u32, out: *mut f64) -> u32 {
    VarDateFromUdate(ud, flags, out)
}

extern "win64" fn VarUdateFromDate(date: f64, _flags: u32, out: *mut u8) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let mut st = [0u16; 8];
    if VariantTimeToSystemTime(date, &mut st) == 0 {
        return E_INVALIDARG;
    }
    let mut day_of_year = 0u16;
    if st[0] >= 100 && st[1] >= 1 && st[1] <= 12 && st[3] >= 1 && st[3] <= 31 {
        let d = fernt_ui::time::days_from_civil(st[0] as i64, st[1] as u32, st[3] as u32) as i64;
        let jan1 = fernt_ui::time::days_from_civil(st[0] as i64, 1, 1) as i64;
        day_of_year = (d - jan1 + 1).clamp(1, 366) as u16;
    }
    // SAFETY: caller's UDATE (SYSTEMTIME + USHORT wDayOfYear).
    unsafe {
        for (i, v) in st.iter().enumerate() {
            core::ptr::write_unaligned(out.add(i * 2) as *mut u16, *v);
        }
        core::ptr::write_unaligned(out.add(16) as *mut u16, day_of_year);
    }
    S_OK
}

extern "win64" fn ClearCustData(data: *mut u8) {
    if data.is_null() {
        return;
    }
    let narrow = crate::wow64::is_active();
    let count = unsafe { core::ptr::read_unaligned(data as *const u32) };
    let ptr = unsafe {
        if narrow {
            core::ptr::read_unaligned(data.add(4) as *const u32) as u64
        } else {
            core::ptr::read_unaligned(data.add(8) as *const u64)
        }
    };
    if ptr != 0 {
        let item_size = if narrow { 32u64 } else { 40u64 };
        for i in 0..count as u64 {
            let item = (ptr + i * item_size) as *mut u8;
            if !item.is_null() {
                VariantClear(unsafe { item.add(16) });
            }
        }
        crate::ole32::CoTaskMemFree(ptr);
    }
    unsafe {
        core::ptr::write_unaligned(data as *mut u32, 0);
        if narrow {
            core::ptr::write_unaligned(data.add(4) as *mut u32, 0);
        } else {
            core::ptr::write_unaligned(data.add(8) as *mut u64, 0);
        }
    }
}

pub fn exports() -> Vec<(&'static str, u64)> {
    export_table![
        VariantChangeType,
        VariantChangeTypeEx,
        SysAllocString,
        SysReAllocString,
        SysAllocStringLen,
        SysReAllocStringLen,
        SysAllocStringByteLen,
        SysFreeString,
        SysStringLen,
        SysStringByteLen,
        SetOaNoCache,
        VariantInit,
        VariantClear,
        VariantCopy,
        VariantCopyInd,
        GetErrorInfo,
        SetErrorInfo,
        CreateErrorInfo,
        SafeArrayCreate,
        SafeArrayCreateEx,
        SafeArrayCreateVector,
        SafeArrayCreateVectorEx,
        SafeArrayDestroy,
        SafeArrayDestroyData,
        SafeArrayDestroyDescriptor,
        SafeArrayAccessData,
        SafeArrayUnaccessData,
        SafeArrayLock,
        SafeArrayUnlock,
        SafeArrayPutElement,
        SafeArrayGetElement,
        SafeArrayGetLBound,
        SafeArrayGetUBound,
        SafeArrayGetVartype,
        SafeArrayGetDim,
        SafeArrayGetElemsize,
        SafeArrayAllocDescriptor,
        SafeArrayAllocDescriptorEx,
        SafeArrayAllocData,
        SafeArrayRedim,
        SafeArrayCopy,
        SafeArrayCopyData,
        SafeArrayPtrOfIndex,
        SafeArrayGetIID,
        SafeArraySetIID,
        SafeArrayGetRecordInfo,
        SafeArraySetRecordInfo,
        DispGetIDsOfNames,
        DispGetParam,
        DispInvoke,
        DispCallFunc,
        CreateDispTypeInfo,
        LoadRegTypeLib,
        QueryPathOfRegTypeLib,
        RegisterTypeLib,
        UnRegisterTypeLib,
        GetRecordInfoFromTypeInfo,
        CreateStdDispatch,
        OleCreatePropertyFrame,
        OleCreatePropertyFrameIndirect,
        LoadTypeLib,
        LoadTypeLibEx,
        VariantTimeToSystemTime,
        VariantTimeToDosDateTime,
        DosDateTimeToVariantTime,
        SystemTimeToVariantTime,
        VarBstrCmp,
        VarBstrCat,
        VectorFromBstr,
        BstrFromVector,
        VarI1FromUI1,
        VarI1FromI2,
        VarI1FromUI2,
        VarI1FromI4,
        VarI1FromUI4,
        VarI1FromI8,
        VarI1FromUI8,
        VarI1FromR4,
        VarI1FromR8,
        VarI1FromBool,
        VarI1FromCy,
        VarI1FromDate,
        VarUI1FromI1,
        VarUI1FromI2,
        VarUI1FromUI2,
        VarUI1FromI4,
        VarUI1FromUI4,
        VarUI1FromI8,
        VarUI1FromUI8,
        VarUI1FromR4,
        VarUI1FromR8,
        VarUI1FromBool,
        VarUI1FromCy,
        VarUI1FromDate,
        VarI2FromI1,
        VarI2FromUI1,
        VarI2FromUI2,
        VarI2FromI4,
        VarI2FromUI4,
        VarI2FromI8,
        VarI2FromUI8,
        VarI2FromR4,
        VarI2FromR8,
        VarI2FromBool,
        VarI2FromCy,
        VarI2FromDate,
        VarUI2FromI1,
        VarUI2FromUI1,
        VarUI2FromI2,
        VarUI2FromI4,
        VarUI2FromUI4,
        VarUI2FromI8,
        VarUI2FromUI8,
        VarUI2FromR4,
        VarUI2FromR8,
        VarUI2FromBool,
        VarUI2FromCy,
        VarUI2FromDate,
        VarI4FromI1,
        VarI4FromUI1,
        VarI4FromI2,
        VarI4FromUI2,
        VarI4FromUI4,
        VarI4FromI8,
        VarI4FromUI8,
        VarI4FromR4,
        VarI4FromR8,
        VarI4FromBool,
        VarI4FromCy,
        VarI4FromDate,
        VarUI4FromI1,
        VarUI4FromUI1,
        VarUI4FromI2,
        VarUI4FromUI2,
        VarUI4FromI4,
        VarUI4FromI8,
        VarUI4FromUI8,
        VarUI4FromR4,
        VarUI4FromR8,
        VarUI4FromBool,
        VarUI4FromCy,
        VarUI4FromDate,
        VarI8FromI1,
        VarI8FromUI1,
        VarI8FromI2,
        VarI8FromUI2,
        VarI8FromI4,
        VarI8FromUI4,
        VarI8FromUI8,
        VarI8FromR4,
        VarI8FromR8,
        VarI8FromBool,
        VarI8FromCy,
        VarI8FromDate,
        VarUI8FromI1,
        VarUI8FromUI1,
        VarUI8FromI2,
        VarUI8FromUI2,
        VarUI8FromI4,
        VarUI8FromUI4,
        VarUI8FromI8,
        VarUI8FromR4,
        VarUI8FromR8,
        VarUI8FromBool,
        VarUI8FromCy,
        VarUI8FromDate,
        VarR4FromI1,
        VarR4FromUI1,
        VarR4FromI2,
        VarR4FromUI2,
        VarR4FromI4,
        VarR4FromUI4,
        VarR4FromI8,
        VarR4FromUI8,
        VarR4FromR8,
        VarR4FromBool,
        VarR4FromCy,
        VarR4FromDate,
        VarR8FromI1,
        VarR8FromUI1,
        VarR8FromI2,
        VarR8FromUI2,
        VarR8FromI4,
        VarR8FromUI4,
        VarR8FromI8,
        VarR8FromUI8,
        VarR8FromR4,
        VarR8FromBool,
        VarR8FromCy,
        VarR8FromDate,
        VarBoolFromI1,
        VarBoolFromUI1,
        VarBoolFromI2,
        VarBoolFromUI2,
        VarBoolFromI4,
        VarBoolFromUI4,
        VarBoolFromI8,
        VarBoolFromUI8,
        VarBoolFromR4,
        VarBoolFromR8,
        VarBoolFromCy,
        VarBoolFromDate,
        VarCyFromI1,
        VarCyFromUI1,
        VarCyFromI2,
        VarCyFromUI2,
        VarCyFromI4,
        VarCyFromUI4,
        VarCyFromI8,
        VarCyFromUI8,
        VarCyFromR4,
        VarCyFromR8,
        VarCyFromBool,
        VarCyFromDate,
        VarCyFromDec,
        VarDateFromI1,
        VarDateFromUI1,
        VarDateFromI2,
        VarDateFromUI2,
        VarDateFromI4,
        VarDateFromUI4,
        VarDateFromI8,
        VarDateFromUI8,
        VarDateFromR4,
        VarDateFromR8,
        VarDateFromBool,
        VarDateFromCy,
        VarBstrFromI1,
        VarBstrFromUI1,
        VarBstrFromI2,
        VarBstrFromUI2,
        VarBstrFromI4,
        VarBstrFromUI4,
        VarBstrFromI8,
        VarBstrFromUI8,
        VarBstrFromR4,
        VarBstrFromR8,
        VarBstrFromBool,
        VarBstrFromCy,
        VarBstrFromDate,
        VarI1FromStr,
        VarUI1FromStr,
        VarI2FromStr,
        VarUI2FromStr,
        VarI4FromStr,
        VarI8FromStr,
        VarUI8FromStr,
        VarR4FromStr,
        VarR8FromStr,
        VarBoolFromStr,
        VarCyFromStr,
        VarDateFromStr,
        VarBstrCat,
        VarUI4FromStr,
        VarAdd,
        VarSub,
        VarMul,
        VarDiv,
        VarMod,
        VarIdiv,
        VarNeg,
        VarAbs,
        VarCat,
        VarCmp,
        VarDateFromUdate,
        VarDateFromUdateEx,
        VarUdateFromDate,
        ClearCustData
    ]
}

const TYPE_E_CANTLOADLIBRARY: u32 = 0x8002_9C4A;

/// There is no type-library reader (and no ITypeLib) in winrun, so no
/// library loads, as LoadRegTypeLib finds none registered.
extern "win64" fn LoadTypeLib(file: *const u16, out: *mut u64) -> u32 {
    if out.is_null() || file.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's out pointer.
    unsafe { *out = 0 };
    TYPE_E_CANTLOADLIBRARY
}

extern "win64" fn LoadTypeLibEx(file: *const u16, _kind: u32, out: *mut u64) -> u32 {
    LoadTypeLib(file, out)
}

/// A DATE (days since 1899-12-30; the fraction is the time of day, also
/// for negative dates) as a SYSTEMTIME, to the nearest second. FALSE
/// outside 100-01-01..9999-12-31.
extern "win64" fn VariantTimeToSystemTime(date: f64, out: *mut [u16; 8]) -> i32 {
    if out.is_null() || !(-657_434.0..2_958_466.0).contains(&date) {
        return 0;
    }
    let mut days = date as i64;
    let mut secs = ((date - days as f64).abs() * 86_400.0 + 0.5) as i64;
    if secs >= 86_400 {
        secs -= 86_400;
        days += if date < 0.0 { -1 } else { 1 };
    }
    let day = fernt_ui::time::days_from_civil(1899, 12, 30) + days;
    let (y, m, d) = fernt_ui::time::civil_from_days(day);
    let weekday = fernt_ui::time::weekday(day) as u16;
    // SAFETY: the caller's SYSTEMTIME.
    unsafe {
        *out = [
            y as u16,
            m as u16,
            weekday,
            d as u16,
            (secs / 3600) as u16,
            (secs / 60 % 60) as u16,
            (secs % 60) as u16,
            0,
        ]
    };
    1
}

/// VariantTimeToSystemTime for a 32-bit caller: the DATE as its bits.
pub(crate) extern "win64" fn VariantTimeToSystemTime32(date: u64, out: *mut [u16; 8]) -> i32 {
    VariantTimeToSystemTime(f64::from_bits(date), out)
}

/// A SYSTEMTIME as its DATE (days since 1899-12-30), to the nearest second.
extern "win64" fn SystemTimeToVariantTime(st: *const [u16; 8], out: *mut f64) -> i32 {
    if st.is_null() || out.is_null() {
        return 0;
    }
    let s = unsafe { *st };
    let (year, month, day) = (s[0] as i64, s[1] as u32, s[3] as u32);
    let (hour, minute, second) = (s[4] as i64, s[5] as i64, s[6] as i64);
    if !(100..=9999).contains(&year) || month == 0 || month > 12 || day == 0 || day > 31 {
        return 0;
    }
    if hour > 23 || minute > 59 || second > 59 {
        return 0;
    }
    let days = fernt_ui::time::days_from_civil(year, month, day) as i64;
    let base = fernt_ui::time::days_from_civil(1899, 12, 30) as i64;
    // Reject dates that normalize to a different calendar day.
    let (cy, cm, cd) = fernt_ui::time::civil_from_days(days);
    if cy != year || cm != month || cd != day {
        return 0;
    }
    let secs = hour * 3600 + minute * 60 + second;
    let date = (days - base) as f64 + secs as f64 / 86_400.0;
    // SAFETY: the caller's out pointer.
    unsafe { *out = date };
    1
}

const DISP_E_OVERFLOW: u32 = 0x8002_000A;

/// The locales FerNT has formats for: en-US (also the user and system
/// default) and the invariant locale, both with "." decimals and ","
/// thousands. Any other LCID has no data here.
fn known_lcid(lcid: u32) -> bool {
    matches!(lcid & 0xffff, 0x0409 | 0x0400 | 0x0800 | 0x007f | 0x0009)
}

/// VarUI4FromStr: number text in the locale's format, rounded half to
/// even. An LCID FerNT has no formats for is E_INVALIDARG rather than a
/// guess at its separators.
extern "win64" fn VarUI4FromStr(s: *const u16, lcid: u32, _flags: u32, out: *mut u32) -> u32 {
    if s.is_null() || out.is_null() || !known_lcid(lcid) {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's NUL-terminated string.
    let Some(text) = (unsafe { crate::path::wide_to_string(s) }) else { return DISP_E_TYPEMISMATCH };
    let Some(v) = coerce::parse_number(&text) else { return DISP_E_TYPEMISMATCH };
    let v = coerce::round_even(v);
    if !(0.0..=u32::MAX as f64).contains(&v) {
        return DISP_E_OVERFLOW;
    }
    // SAFETY: the caller's out pointer.
    unsafe { *out = v as u32 };
    S_OK
}

const NORM_IGNORECASE: u32 = 0x1;
const NORM_IGNORESYMBOLS: u32 = 0x4;

/// VarBstrCmp: VARCMP_LT (0), _EQ (1), _GT (2). A NULL BSTR is an empty
/// string. With LCID 0 the strings compare byte by byte (all of
/// SysStringByteLen); otherwise in CompareString order for the locale,
/// without case under NORM_IGNORECASE and without symbols under
/// NORM_IGNORESYMBOLS.
extern "win64" fn VarBstrCmp(a: u64, b: u64, lcid: u32, flags: u32) -> u32 {
    let order = if lcid == 0 {
        let bytes = |p: u64| -> Vec<u8> {
            if p == 0 {
                return Vec::new();
            }
            // SAFETY: a BSTR: its byte length precedes it.
            unsafe { core::slice::from_raw_parts(p as *const u8, SysStringByteLen(p) as usize).to_vec() }
        };
        bytes(a).cmp(&bytes(b))
    } else {
        if !known_lcid(lcid) {
            return E_INVALIDARG;
        }
        let units = |p: u64| -> Vec<u16> {
            if p == 0 {
                return Vec::new();
            }
            // SAFETY: a BSTR of SysStringLen units.
            let u = unsafe { core::slice::from_raw_parts(p as *const u16, SysStringLen(p) as usize) };
            if flags & NORM_IGNORESYMBOLS != 0 {
                char::decode_utf16(u.iter().copied())
                    .filter_map(Result::ok)
                    .filter(|c| c.is_alphanumeric() || c.is_whitespace())
                    .flat_map(|c| {
                        let mut b = [0u16; 2];
                        c.encode_utf16(&mut b).to_vec()
                    })
                    .collect()
            } else {
                u.to_vec()
            }
        };
        crate::locale::compare_text(&units(a), &units(b), flags & NORM_IGNORECASE != 0)
    };
    match order {
        core::cmp::Ordering::Less => 0,
        core::cmp::Ordering::Equal => 1,
        core::cmp::Ordering::Greater => 2,
    }
}

/// The ordinals programs import these by.
pub fn ordinals() -> Vec<(u16, u64)> {
    let f = |p: *const ()| p as usize as u64;
    alloc::vec![
        (2, f(SysAllocString as *const ())),
        (3, f(SysReAllocString as *const ())),
        (4, f(SysAllocStringLen as *const ())),
        (5, f(SysReAllocStringLen as *const ())),
        (6, f(SysFreeString as *const ())),
        (7, f(SysStringLen as *const ())),
        (8, f(VariantInit as *const ())),
        (9, f(VariantClear as *const ())),
        (10, f(VariantCopy as *const ())),
        (12, f(VariantChangeType as *const ())),
        (147, f(VariantChangeTypeEx as *const ())),
        (16, f(SafeArrayDestroy as *const ())),
        (19, f(SafeArrayGetUBound as *const ())),
        (20, f(SafeArrayGetLBound as *const ())),
        (23, f(SafeArrayAccessData as *const ())),
        (24, f(SafeArrayUnaccessData as *const ())),
        (25, f(SafeArrayGetElement as *const ())),
        (26, f(SafeArrayPutElement as *const ())),
        (29, f(DispGetIDsOfNames as *const ())),
        (32, f(CreateStdDispatch as *const ())),
        (77, f(SafeArrayGetVartype as *const ())),
        (17, f(SafeArrayGetDim as *const ())),
        (18, f(SafeArrayGetElemsize as *const ())),
        (37, f(SafeArrayAllocData as *const ())),
        (41, f(SafeArrayAllocDescriptorEx as *const ())),
        (44, f(SafeArraySetRecordInfo as *const ())),
        (161, f(LoadTypeLib as *const ())),
        (185, f(VariantTimeToSystemTime as *const ())),
        (277, f(VarUI4FromStr as *const ())),
        (314, f(VarBstrCmp as *const ())),
        (162, f(LoadRegTypeLib as *const ())),
        (163, f(RegisterTypeLib as *const ())),
        (164, f(QueryPathOfRegTypeLib as *const ())),
        (183, f(LoadTypeLibEx as *const ())),
        (186, f(UnRegisterTypeLib as *const ())),
        (411, f(SafeArrayCreateVector as *const ())),
        (417, f(OleCreatePropertyFrame as *const ())),
        (149, f(SysStringByteLen as *const ())),
        (150, f(SysAllocStringByteLen as *const ())),
        (200, f(GetErrorInfo as *const ())),
        (202, f(CreateErrorInfo as *const ())),
        (228, f(VarCyFromDec as *const ())),
        (323, f(GetRecordInfoFromTypeInfo as *const ())),
        (201, f(SetErrorInfo as *const ())),
        (327, f(SetOaNoCache as *const ())),
    ]
}
