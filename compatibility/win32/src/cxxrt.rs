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
        ("_CxxThrowException", _CxxThrowException as *const () as u64),
        ("__CxxFrameHandler3", __CxxFrameHandler3 as *const () as u64),
        ("_XcptFilter", _XcptFilter as *const () as u64),
        ("_amsg_exit", _amsg_exit as *const () as u64),
        ("__dllonexit", __dllonexit as *const () as u64),
    ]
}
