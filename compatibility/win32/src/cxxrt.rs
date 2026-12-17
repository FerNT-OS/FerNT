//! Legacy C++ runtime support that msvcrt.dll exports next to the C
//! runtime: the MSVC x64 layouts of std::exception and std::type_info,
//! their vtables and mangled entry points, C++ throw glue
//! (`_CxxThrowException`), the C++ frame handler and the runtime
//! error/onexit hooks.
//!
//! The exception and type_info objects have the msvcrt layout:
//!
//!   exception:   [vtable, char *name, int do_free]              (24 bytes)
//!   type_info:   [vtable, char *undecorated, char mangled[]]    (16 + name)
//!
//! `_CxxThrowException` raises the MSVC C++ exception record
//! (0xE06D7363 with the 4 x64 parameters: frame magic, object, throw
//! info and image base). Catch dispatch in `__CxxFrameHandler3` still
//! needs the FuncInfo/try-block decoder, so it continues the search.

#![allow(non_snake_case)]

use crate::kernel32;
use crate::ucrt;
use alloc::vec::Vec;
use os_std::sync::Mutex;

const EH_EXCEPTION_NUMBER: u32 = 0xE06D_7363;
const EXCEPTION_NONCONTINUABLE: u32 = 0x1;
const CXX_FRAME_MAGIC_VC6: u64 = 0x1993_0520;
/// `ExceptionContinueSearch`: this frame has no handler for the record.
const EXCEPTION_DISPOSITION_CONTINUE_SEARCH: i32 = 1;
/// MSVC runtime error exit code (`_amsg_exit`).
const AMSG_EXIT_CODE: u32 = 255;
/// Size of the legacy msvcrt `type_info` object (vtable, name, mangled[128]).
const TYPE_INFO_STRIDE: usize = 144;

// ---- std::exception -----------------------------------------------------------------

#[repr(C)]
struct Exception {
    vtable: *const ExceptionVtable,
    name: *mut u8,
    do_free: i32,
}

type ExceptionDtor = unsafe extern "win64" fn(*mut Exception, u32) -> *mut Exception;
type ExceptionWhat = unsafe extern "win64" fn(*const Exception) -> *const u8;

#[repr(C)]
struct ExceptionVtable {
    dtor: ExceptionDtor,
    what: ExceptionWhat,
}

static EXCEPTION_VTABLE: ExceptionVtable = ExceptionVtable { dtor: exception_vec_dtor, what: exception_what };

const _: () = assert!(core::mem::size_of::<Exception>() == 24);
const _: () = assert!(core::mem::offset_of!(Exception, name) == 8);
const _: () = assert!(core::mem::offset_of!(Exception, do_free) == 16);

unsafe fn dup_cstr(p: *const u8) -> *mut u8 {
    if p.is_null() {
        return core::ptr::null_mut();
    }
    let mut len = 0usize;
    // SAFETY: the caller passes a NUL-terminated message.
    while unsafe { *p.add(len) } != 0 {
        len += 1;
    }
    let copy = ucrt::crt_malloc(len + 1);
    if copy.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: the new block holds len + 1 bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(p, copy, len);
        *copy.add(len) = 0;
    }
    copy
}

unsafe fn exception_destroy(this: *mut Exception) {
    if this.is_null() {
        return;
    }
    // SAFETY: caller's exception object.
    let e = unsafe { &mut *this };
    if e.do_free != 0 && !e.name.is_null() {
        ucrt::crt_free(e.name);
    }
    e.name = core::ptr::null_mut();
    e.do_free = 0;
}

unsafe fn exception_copy(this: *mut Exception, other: *const Exception) -> *mut Exception {
    if this.is_null() {
        return core::ptr::null_mut();
    }
    let message = if other.is_null() {
        core::ptr::null()
    } else {
        // SAFETY: caller's source exception.
        unsafe { (*other).name as *const u8 }
    };
    let copy = unsafe { dup_cstr(message) };
    // SAFETY: caller's destination exception.
    unsafe {
        *this = Exception { vtable: &EXCEPTION_VTABLE, name: copy, do_free: if copy.is_null() { 0 } else { 1 } };
    }
    this
}

/// `??0exception@@QEAA@AEBQEBD@Z`: copy the message into the object.
extern "win64" fn exception_ctor_ref(this: *mut Exception, message: *const *const u8) -> *mut Exception {
    if this.is_null() {
        return core::ptr::null_mut();
    }
    let msg = if message.is_null() {
        core::ptr::null()
    } else {
        // SAFETY: caller's pointer to the message pointer.
        unsafe { *message }
    };
    let copy = unsafe { dup_cstr(msg) };
    // SAFETY: caller's exception storage.
    unsafe {
        *this = Exception { vtable: &EXCEPTION_VTABLE, name: copy, do_free: if copy.is_null() { 0 } else { 1 } };
    }
    this
}

/// `??0exception@@QEAA@AEBQEBDH@Z`: keep the caller's literal unfreed.
extern "win64" fn exception_ctor_ref_int(
    this: *mut Exception,
    message: *const *const u8,
    _noalloc: i32,
) -> *mut Exception {
    if this.is_null() {
        return core::ptr::null_mut();
    }
    let msg = if message.is_null() {
        core::ptr::null()
    } else {
        // SAFETY: caller's pointer to the message pointer.
        unsafe { *message }
    };
    // SAFETY: caller's exception storage.
    unsafe {
        *this = Exception { vtable: &EXCEPTION_VTABLE, name: msg as *mut u8, do_free: 0 };
    }
    this
}

/// `??0exception@@QEAA@XZ`: the default (empty) exception.
extern "win64" fn exception_ctor_default(this: *mut Exception) -> *mut Exception {
    if this.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: caller's exception storage.
    unsafe { *this = Exception { vtable: &EXCEPTION_VTABLE, name: core::ptr::null_mut(), do_free: 0 } };
    this
}

/// `??0exception@@QEAA@AEBV0@@Z`: deep copy of another exception.
extern "win64" fn exception_ctor_copy(this: *mut Exception, other: *const Exception) -> *mut Exception {
    unsafe { exception_copy(this, other) }
}

/// `??1exception@@UEAA@XZ`: release the owned message copy.
extern "win64" fn exception_dtor(this: *mut Exception) {
    unsafe { exception_destroy(this) };
}

/// `?what@exception@@UEBAPEBDXZ`.
unsafe extern "win64" fn exception_what(this: *const Exception) -> *const u8 {
    if !this.is_null() {
        // SAFETY: caller's exception object.
        let name = unsafe { (*this).name };
        if !name.is_null() {
            return name;
        }
    }
    b"Unknown exception\0".as_ptr()
}

/// `??4exception@@QEAAAEAV0@AEBV0@@Z`: assignment over an existing object.
extern "win64" fn exception_assign(this: *mut Exception, other: *const Exception) -> *mut Exception {
    if this.is_null() {
        return core::ptr::null_mut();
    }
    if this as *const Exception == other {
        return this;
    }
    unsafe { exception_destroy(this) };
    unsafe { exception_copy(this, other) }
}

/// MSVC vector/scalar deleting destructor used in the exception vtable.
unsafe extern "win64" fn exception_vec_dtor(this: *mut Exception, flags: u32) -> *mut Exception {
    if this.is_null() {
        return core::ptr::null_mut();
    }
    if flags & 2 != 0 {
        // Array new cookie: element count immediately before the first object.
        // SAFETY: the cookie exists for arrays created by operator new[].
        let cookie = unsafe { (this as *mut isize).sub(1) };
        // SAFETY: cookie word precedes the array.
        let count = unsafe { *cookie };
        if count > 0 {
            let mut i = count as usize;
            while i > 0 {
                i -= 1;
                // SAFETY: element i lies inside the allocated array.
                unsafe { exception_destroy(this.add(i)) };
            }
        }
        // SAFETY: the allocation starts at the cookie.
        ucrt::crt_free(cookie as *mut u8);
    } else {
        unsafe { exception_destroy(this) };
        if flags & 1 != 0 {
            ucrt::crt_free(this as *mut u8);
        }
    }
    this
}

// ---- std::type_info -----------------------------------------------------------------

#[repr(C)]
struct TypeInfo {
    vtable: *const TypeInfoVtable,
    name: *mut u8,
    // mangled decorated name follows at offset 16
}

type TypeInfoDtor = unsafe extern "win64" fn(*mut TypeInfo, u32) -> *mut TypeInfo;

#[repr(C)]
struct TypeInfoVtable {
    dtor: TypeInfoDtor,
}

static TYPE_INFO_VTABLE: TypeInfoVtable = TypeInfoVtable { dtor: type_info_vec_dtor };

const _: () = assert!(core::mem::size_of::<TypeInfo>() == 16);
const _: () = assert!(core::mem::offset_of!(TypeInfo, name) == 8);

unsafe fn type_info_destroy(this: *mut TypeInfo) {
    if this.is_null() {
        return;
    }
    // SAFETY: caller's type_info object.
    let name = unsafe { (*this).name };
    if !name.is_null() {
        ucrt::crt_free(name);
        // SAFETY: caller's type_info object.
        unsafe { (*this).name = core::ptr::null_mut() };
    }
}

/// `??1type_info@@UEAA@XZ`: free the lazily demangled name, if any.
extern "win64" fn type_info_dtor(this: *mut TypeInfo) {
    unsafe { type_info_destroy(this) };
}

/// MSVC vector/scalar deleting destructor used in the type_info vtable.
unsafe extern "win64" fn type_info_vec_dtor(this: *mut TypeInfo, flags: u32) -> *mut TypeInfo {
    if this.is_null() {
        return core::ptr::null_mut();
    }
    if flags & 2 != 0 {
        // SAFETY: the array cookie precedes the first element.
        let cookie = unsafe { (this as *mut isize).sub(1) };
        // SAFETY: cookie word precedes the array.
        let count = unsafe { *cookie };
        if count > 0 {
            for i in 0..count as usize {
                // SAFETY: element i is within the allocated array.
                let elem = unsafe { (this as *mut u8).add(i * TYPE_INFO_STRIDE) } as *mut TypeInfo;
                unsafe { type_info_destroy(elem) };
            }
        }
        // SAFETY: the allocation starts at the cookie.
        ucrt::crt_free(cookie as *mut u8);
    } else {
        unsafe { type_info_destroy(this) };
        if flags & 1 != 0 {
            ucrt::crt_free(this as *mut u8);
        }
    }
    this
}

// ---- C++ exception glue -------------------------------------------------------------

/// Raises the MSVC C++ exception record with its four x64 parameters.
extern "win64" fn _CxxThrowException(object: *mut u8, throw_info: *const u8) -> ! {
    // The fourth parameter is the image base of the throw info (for the RVA
    // fields inside the FuncInfo/ThrowInfo structures).
    let base = crate::loader::image_containing(throw_info as u64).map_or(0, |(base, _)| base);
    let args = [CXX_FRAME_MAGIC_VC6, object as u64, throw_info as u64, base];
    loop {
        // SAFETY: args is a valid four-element exception information array and
        // the raised exception is the MSVC C++ throw record.
        unsafe {
            crate::exceptions::RaiseException(
                EH_EXCEPTION_NUMBER,
                EXCEPTION_NONCONTINUABLE,
                args.len() as u32,
                args.as_ptr(),
            );
        }
    }
}

/// `__CxxFrameHandler3`: no FuncInfo catch decoder yet; let outer frames see
/// the exception rather than claiming it was handled.
extern "win64" fn __CxxFrameHandler3(_record: *mut u8, _frame: u64, _context: *mut u8, _dispatcher: *mut u8) -> i32 {
    EXCEPTION_DISPOSITION_CONTINUE_SEARCH
}

/// `_XcptFilter`: dispatch the C signal handler for the SEH code through the
/// UCRT signal table.
extern "win64" fn _XcptFilter(code: u32, pointers: u64) -> i32 {
    ucrt::xcpt_filter(code, pointers)
}

// ---- runtime error and DLL onexit hooks --------------------------------------------

/// `_amsg_exit`: print the runtime error index and terminate with 255.
extern "win64" fn _amsg_exit(msg_num: i32) -> ! {
    os_std::eprintln!("winrun: msvcrt runtime error {msg_num}");
    kernel32::ExitProcess(AMSG_EXIT_CODE)
}

static DLLONEXIT_LOCK: Mutex<()> = Mutex::new(());

/// `__dllonexit`: append to a DLL-local onexit table. The table is a heap
/// block addressed by `*start` with `*end` one past the last entry; its
/// capacity comes from the heap block size.
extern "win64" fn __dllonexit(func: u64, pfirst: *mut *mut u64, plast: *mut *mut u64) -> u64 {
    if func == 0 || pfirst.is_null() || plast.is_null() {
        return 0;
    }
    let _guard = DLLONEXIT_LOCK.lock().unwrap();
    // SAFETY: the caller's table start/end pointers.
    unsafe {
        let mut first = *pfirst;
        let mut last = *plast;
        if first.is_null() {
            if !last.is_null() {
                return 0;
            }
            let new = ucrt::crt_malloc(32 * 8) as *mut u64;
            if new.is_null() {
                return 0;
            }
            first = new;
            last = new;
            *pfirst = first;
            *plast = last;
        } else if last.is_null() || (last as usize) < (first as usize) {
            return 0;
        }
        let used = ((last as usize) - (first as usize)) / 8;
        let cap = kernel32::heap_size(first as u64) / 8;
        if cap <= used {
            let new_cap = if cap == 0 { used.saturating_add(32) } else { cap.saturating_mul(2) };
            let Some(new_u64) = kernel32::heap_alloc(new_cap * 8, false) else { return 0 };
            let new = new_u64 as *mut u64;
            core::ptr::copy_nonoverlapping(first, new, used);
            ucrt::crt_free(first as *mut u8);
            first = new;
            last = new.add(used);
            *pfirst = first;
            *plast = last;
        }
        *last = func;
        *plast = last.add(1);
        func
    }
}

// ---- type_info methods (msvcrt layout) ------------------------------------------------

fn raw_name(this: *const TypeInfo) -> *const u8 {
    if this.is_null() {
        core::ptr::null()
    } else {
        // SAFETY: the decorated name follows the vtable and name fields at 16.
        unsafe { (this as *const u8).add(16) }
    }
}

fn cstr_cmp(a: *const u8, b: *const u8) -> i32 {
    if a.is_null() || b.is_null() {
        return if a == b {
            0
        } else if a.is_null() {
            -1
        } else {
            1
        };
    }
    let mut i = 0usize;
    loop {
        // SAFETY: the caller passes NUL-terminated strings; stop at NUL.
        let (x, y) = unsafe { (*a.add(i), *b.add(i)) };
        if x != y {
            return x as i32 - y as i32;
        }
        if x == 0 {
            return 0;
        }
        i += 1;
    }
}

/// `??8type_info@@QEBAHAEBV0@@Z`: operator== compares the decorated names.
extern "win64" fn type_info_equal(this: *const TypeInfo, other: *const TypeInfo) -> i32 {
    (cstr_cmp(raw_name(this), raw_name(other)) == 0) as i32
}

/// `??9type_info@@QEBAHAEBV0@@Z`.
extern "win64" fn type_info_not_equal(this: *const TypeInfo, other: *const TypeInfo) -> i32 {
    (cstr_cmp(raw_name(this), raw_name(other)) != 0) as i32
}

/// `?before@type_info@@QEBAHAEBV1@@Z`: ordering by decorated name.
extern "win64" fn type_info_before(this: *const TypeInfo, other: *const TypeInfo) -> i32 {
    (cstr_cmp(raw_name(this), raw_name(other)) < 0) as i32
}

/// `?raw_name@type_info@@QEBAPEBDXZ`.
extern "win64" fn type_info_raw_name(this: *const TypeInfo) -> *const u8 {
    raw_name(this)
}

/// `?name@type_info@@QEBAPEBDXZ`: the cached undecorated name, or the
/// decorated name if no cache exists.
extern "win64" fn type_info_name(this: *const TypeInfo) -> *const u8 {
    if this.is_null() {
        return core::ptr::null();
    }
    // SAFETY: caller's type_info object.
    let name = unsafe { (*this).name };
    if name.is_null() {
        raw_name(this)
    } else {
        name
    }
}

/// `?name@type_info@@QEBAPEBDPEAU__type_info_node@@@Z`.
extern "win64" fn type_info_name_node(this: *const TypeInfo, _node: *mut u8) -> *const u8 {
    type_info_name(this)
}

// ---- vcruntime/UCRT C++ runtime helpers -----------------------------------------------

/// The newer C++ runtime layout: __std_type_info_data is an undecorated-name
/// pointer followed at the pointer-width offset by the decorated name array;
/// the decorated string's first byte is the type kind, so names start at
/// `_DecoratedName + 1`.
fn type_info_stride() -> u64 {
    if crate::wow64::is_active() {
        4
    } else {
        8
    }
}

unsafe fn std_type_info_decorated(data: *const u8) -> *const u8 {
    if data.is_null() {
        return core::ptr::null();
    }
    // SAFETY: caller's __std_type_info_data.
    unsafe { data.add(type_info_stride() as usize + 1) }
}

fn cstr_underlying_len(p: *const u8) -> usize {
    let mut n = 0;
    while !p.is_null() && unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    n
}

/// `__std_type_info_compare`.
extern "win64" fn std_type_info_compare(lhs: *const u8, rhs: *const u8) -> i32 {
    if lhs == rhs {
        return 0;
    }
    if lhs.is_null() || rhs.is_null() {
        return 1;
    }
    cstr_cmp(unsafe { std_type_info_decorated(lhs) }, unsafe { std_type_info_decorated(rhs) })
}

/// `__std_type_info_hash`: FNV-1a over the decorated name, folded to 32 bits
/// on x64 as in the MSVC runtime.
extern "win64" fn std_type_info_hash(data: *const u8) -> usize {
    if data.is_null() {
        return 0;
    }
    let name = unsafe { std_type_info_decorated(data) };
    let wide = type_info_stride() == 8;
    let (mut hash, prime): (u64, u64) =
        if wide { (14695981039346656037, 1099511628211) } else { (2166136261, 16777619) };
    let len = cstr_underlying_len(name);
    for i in 0..len {
        // SAFETY: decorated string is NUL-terminated and len bounds it.
        let b = unsafe { *name.add(i) } as u64;
        hash ^= b;
        hash = hash.wrapping_mul(prime);
    }
    if wide {
        hash ^= hash >> 32;
    }
    hash as usize
}

/// Names allocated by __std_type_info_name, per root __type_info_node.
static TYPE_INFO_NAMES: Mutex<Vec<(u64, u64)>> = Mutex::new(Vec::new());

/// A small type-only MSVC decorated-name demangler for the common RTTI forms
/// (?AVClass@@, ?AUStruct@@, ?AVOuter@Inner@@...).  Complex templates keep
/// their decorator text rather than failing the whole name.
fn demangle_type_name(decorated: &[u8]) -> Vec<u8> {
    let mut s = decorated;
    if let Some(rest) = s.strip_prefix(b"?A") {
        if !rest.is_empty() && matches!(rest[0], b'V' | b'U' | b'W' | b'T') {
            s = &rest[1..];
        } else {
            s = rest;
        }
    }
    let body = if let Some(at) = s.windows(2).rposition(|w| w == b"@@") { &s[..at] } else { s };
    let mut parts: Vec<Vec<u8>> = body
        .split(|&c| c == b'@')
        .filter(|p| !p.is_empty())
        .map(|p| if let Some(t) = p.strip_prefix(b"?$") { t.to_vec() } else { p.to_vec() })
        .collect();
    if parts.is_empty() {
        return decorated.to_vec();
    }
    if parts.len() > 1 {
        // MSVC stores the innermost component first.
        parts.reverse();
    }
    let mut out = Vec::new();
    for (i, part) in parts.iter().enumerate() {
        if i != 0 {
            out.extend_from_slice(b"::");
        }
        out.extend_from_slice(part);
    }
    out
}

/// `__std_type_info_name`: lazily demangle and cache the type name.
extern "win64" fn std_type_info_name(data: *mut u8, root: *mut u8) -> *const u8 {
    if data.is_null() {
        return core::ptr::null();
    }
    let narrow = type_info_stride() == 4;
    // SAFETY: caller's __std_type_info_data; the first word is the cache.
    let cached = unsafe {
        if narrow {
            core::ptr::read_unaligned(data as *const u32) as *const u8
        } else {
            core::ptr::read_unaligned(data as *const u64) as *const u8
        }
    };
    if !cached.is_null() {
        return cached;
    }
    let name = unsafe { std_type_info_decorated(data) };
    if name.is_null() {
        return core::ptr::null();
    }
    let len = cstr_underlying_len(name);
    let dename = demangle_type_name(unsafe { core::slice::from_raw_parts(name, len) });
    let alloc = ucrt::crt_malloc(dename.len() + 1);
    if alloc.is_null() {
        return core::ptr::null();
    }
    // SAFETY: alloc is dename.len() + 1 bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(dename.as_ptr(), alloc, dename.len());
        *alloc.add(dename.len()) = 0;
    }
    let ptr = alloc as *const u8;
    // SAFETY: the cache slot is pointer-sized inside the caller's data.
    unsafe {
        if narrow {
            core::ptr::write_unaligned(data as *mut u32, ptr as u32);
        } else {
            core::ptr::write_unaligned(data as *mut u64, ptr as u64);
        }
    }
    TYPE_INFO_NAMES.lock().unwrap().push((root as u64, alloc as u64));
    ptr
}

/// `__std_type_info_destroy_list`: release names cached under a node.
extern "win64" fn std_type_info_destroy_list(root: *mut u8) {
    let key = root as u64;
    let taken: Vec<u64> = {
        let mut names = TYPE_INFO_NAMES.lock().unwrap();
        let mut mine = Vec::new();
        let mut keep = Vec::new();
        for &(r, p) in names.iter() {
            if r == key {
                mine.push(p);
            } else {
                keep.push((r, p));
            }
        }
        *names = keep;
        mine
    };
    for p in taken {
        ucrt::crt_free(p as *mut u8);
    }
}

/// `__std_exception_copy`: duplicate the message into the destination.
extern "win64" fn std_exception_copy(src: *const u8, dst: *mut u8) {
    if src.is_null() || dst.is_null() {
        return;
    }
    let narrow = type_info_stride() == 4;
    // SAFETY: caller's __std_exception_data values.
    let (what, do_free) = unsafe {
        let p = if narrow {
            core::ptr::read_unaligned(src as *const u32) as *const u8
        } else {
            core::ptr::read_unaligned(src as *const u64) as *const u8
        };
        let f = *src.add(type_info_stride() as usize);
        (p, f)
    };
    let _ = do_free;
    let (copy, owned) = if what.is_null() {
        (core::ptr::null_mut(), 0u8)
    } else {
        let n = cstr_underlying_len(what) + 1;
        let c = ucrt::crt_malloc(n);
        if c.is_null() {
            (core::ptr::null_mut(), 0u8)
        } else {
            // SAFETY: c has n bytes, what has at least n bytes.
            unsafe { core::ptr::copy_nonoverlapping(what, c, n) };
            (c, 1u8)
        }
    };
    // SAFETY: write the destination fields in the caller's width.
    unsafe {
        if narrow {
            core::ptr::write_unaligned(dst as *mut u32, copy as u32);
        } else {
            core::ptr::write_unaligned(dst as *mut u64, copy as u64);
        }
        *dst.add(type_info_stride() as usize) = owned;
    }
}

/// `__std_exception_destroy`: free the copied message when owned.
extern "win64" fn std_exception_destroy(data: *mut u8) {
    if data.is_null() {
        return;
    }
    let narrow = type_info_stride() == 4;
    // SAFETY: caller's __std_exception_data.
    let (what, do_free) = unsafe {
        let p = if narrow {
            core::ptr::read_unaligned(data as *const u32) as *mut u8
        } else {
            core::ptr::read_unaligned(data as *const u64) as *mut u8
        };
        (p, *data.add(type_info_stride() as usize))
    };
    if !what.is_null() && do_free & 1 != 0 {
        ucrt::crt_free(what);
    }
    // SAFETY: clear the structure's pointer and ownership flag.
    unsafe {
        if narrow {
            core::ptr::write_unaligned(data as *mut u32, 0);
        } else {
            core::ptr::write_unaligned(data as *mut u64, 0);
        }
        *data.add(type_info_stride() as usize) = 0;
    }
}

/// `__std_terminate`: no terminate handler chain is installed; end the
/// process with the failure status Windows uses.
extern "win64" fn std_terminate() -> ! {
    kernel32::ExitProcess(AMSG_EXIT_CODE)
}

/// `__CxxFrameHandler4`: modern MSVC catch dispatch (FuncInfo v4) is not
/// decoded yet; continue the search like __CxxFrameHandler3.
extern "win64" fn __CxxFrameHandler4(_record: *mut u8, _frame: u64, _context: *mut u8, _dispatcher: *mut u8) -> i32 {
    EXCEPTION_DISPOSITION_CONTINUE_SEARCH
}

/// `__CxxFrameHandler` and `__CxxFrameHandler2`: older MSVC frame handlers
/// use the same documented fallback here.
extern "win64" fn __CxxFrameHandler(_record: *mut u8, _frame: u64, _context: *mut u8, _dispatcher: *mut u8) -> i32 {
    EXCEPTION_DISPOSITION_CONTINUE_SEARCH
}

extern "win64" fn __CxxFrameHandler2(_record: *mut u8, _frame: u64, _context: *mut u8, _dispatcher: *mut u8) -> i32 {
    EXCEPTION_DISPOSITION_CONTINUE_SEARCH
}

pub fn exports() -> Vec<(&'static str, u64)> {
    alloc::vec![
        ("??_7exception@@6B@", &EXCEPTION_VTABLE as *const _ as u64),
        ("??_7type_info@@6B@", &TYPE_INFO_VTABLE as *const _ as u64),
        ("??0exception@@QEAA@AEBQEBD@Z", exception_ctor_ref as *const () as u64),
        ("??0exception@@QEAA@AEBQEBDH@Z", exception_ctor_ref_int as *const () as u64),
        ("??0exception@@QEAA@AEBV0@@Z", exception_ctor_copy as *const () as u64),
        ("??0exception@@QEAA@XZ", exception_ctor_default as *const () as u64),
        ("??1exception@@UEAA@XZ", exception_dtor as *const () as u64),
        ("??4exception@@QEAAAEAV0@AEBV0@@Z", exception_assign as *const () as u64),
        ("?what@exception@@UEBAPEBDXZ", exception_what as *const () as u64),
        ("??1type_info@@UEAA@XZ", type_info_dtor as *const () as u64),
        ("??8type_info@@QEBAHAEBV0@@Z", type_info_equal as *const () as u64),
        ("??9type_info@@QEBAHAEBV0@@Z", type_info_not_equal as *const () as u64),
        ("?before@type_info@@QEBAHAEBV1@@Z", type_info_before as *const () as u64),
        ("?name@type_info@@QEBAPEBDXZ", type_info_name as *const () as u64),
        ("?name@type_info@@QEBAPEBDPEAU__type_info_node@@@Z", type_info_name_node as *const () as u64),
        ("?raw_name@type_info@@QEBAPEBDXZ", type_info_raw_name as *const () as u64),
        ("_CxxThrowException", _CxxThrowException as *const () as u64),
        ("__CxxFrameHandler", __CxxFrameHandler as *const () as u64),
        ("__CxxFrameHandler2", __CxxFrameHandler2 as *const () as u64),
        ("__CxxFrameHandler3", __CxxFrameHandler3 as *const () as u64),
        ("__CxxFrameHandler4", __CxxFrameHandler4 as *const () as u64),
        ("_XcptFilter", _XcptFilter as *const () as u64),
        ("_amsg_exit", _amsg_exit as *const () as u64),
        ("__dllonexit", __dllonexit as *const () as u64),
    ]
}

/// The C++ runtime exports ucrtbase.dll carries (modern MSVC programs import
/// these from the UCRT rather than the legacy msvcrt).
pub fn ucrt_exports() -> Vec<(&'static str, u64)> {
    alloc::vec![
        ("__std_type_info_compare", std_type_info_compare as *const () as u64),
        ("__std_type_info_hash", std_type_info_hash as *const () as u64),
        ("__std_type_info_name", std_type_info_name as *const () as u64),
        ("__std_type_info_destroy_list", std_type_info_destroy_list as *const () as u64),
        ("__std_exception_copy", std_exception_copy as *const () as u64),
        ("__std_exception_destroy", std_exception_destroy as *const () as u64),
        ("__std_terminate", std_terminate as *const () as u64),
        ("_CxxThrowException", _CxxThrowException as *const () as u64),
        ("__CxxFrameHandler", __CxxFrameHandler as *const () as u64),
        ("__CxxFrameHandler2", __CxxFrameHandler2 as *const () as u64),
        ("__CxxFrameHandler3", __CxxFrameHandler3 as *const () as u64),
        ("__CxxFrameHandler4", __CxxFrameHandler4 as *const () as u64),
    ]
}
