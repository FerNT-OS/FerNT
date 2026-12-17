//! Module and memory enumeration of the current Windows process, using real
//! loader handles and FerNT's process records. Remote process memory/querying
//! is not supported.
#![allow(non_snake_case)]
use crate::{error::*, kernel32::fail, loader, teb};
use alloc::vec::Vec;
extern "win64" fn K32EnumProcessModules(process: u64, modules: *mut u64, bytes: u32, needed: *mut u32) -> i32 {
    if crate::process::handle_pid(process) != Some(crate::kernel32::pid()) {
        return fail(ERROR_INVALID_HANDLE, 0);
    }
    if needed.is_null() || (modules.is_null() && bytes != 0) {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // HMODULEs are pointer-sized: 4 bytes each for a 32-bit caller.
    let width = if crate::wow64::is_active() { 4 } else { 8 };
    let list = loader::summary();
    // SAFETY: the caller's out pointers; `bytes` bounds the array.
    unsafe {
        *needed = list.len() as u32 * width;
    }
    for (i, (_, base, _, _, _)) in list.iter().take((bytes / width) as usize).enumerate() {
        unsafe {
            if width == 4 {
                core::ptr::write_unaligned((modules as *mut u32).add(i), *base as u32);
            } else {
                *modules.add(i) = *base;
            }
        }
    }
    1
}
extern "win64" fn K32EnumProcessModulesEx(
    process: u64,
    modules: *mut u64,
    bytes: u32,
    needed: *mut u32,
    filter: u32,
) -> i32 {
    if filter != 0 && filter != 2 && filter != 3 {
        return fail(ERROR_NOT_SUPPORTED, 0);
    }
    K32EnumProcessModules(process, modules, bytes, needed)
}
/// K32EnumProcesses: the ids of every process in the kernel's process
/// table, the System Idle Process (0) first as on Windows.
extern "win64" fn K32EnumProcesses(ids: *mut u32, bytes: u32, needed: *mut u32) -> i32 {
    if needed.is_null() || (ids.is_null() && bytes != 0) {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let mut info = alloc::vec![fernt_abi::ipc::ProcInfo::default(); 512];
    let n = os_sys::proc_list(&mut info).unwrap_or(0);
    let list: Vec<u32> = core::iter::once(0).chain(info[..n].iter().map(|p| p.pid as u32)).collect();
    let fit = list.len().min(bytes as usize / 4);
    // SAFETY: the caller's array of `bytes` bytes and out count.
    unsafe {
        core::ptr::copy_nonoverlapping(list.as_ptr(), ids, fit);
        *needed = (fit * 4) as u32;
    }
    1
}

/// Calls a wide-string API into a growing buffer and converts the result to
/// the ANSI (UTF-8) code page.
fn wide_call_to_ansi(mut call: impl FnMut(*mut u16, u32) -> u32, buf: *mut u8, size: u32) -> u32 {
    let mut cap = 1024usize;
    loop {
        let mut wide = alloc::vec![0u16; cap];
        let n = call(wide.as_mut_ptr(), cap as u32);
        if n != 0 {
            let s = alloc::string::String::from_utf16_lossy(&wide[..n as usize]);
            let r = crate::kernel32::out_a(&s, buf, size);
            if r >= size {
                return fail(ERROR_INSUFFICIENT_BUFFER, 0);
            }
            return r;
        }
        if teb::last_error() != ERROR_INSUFFICIENT_BUFFER || cap >= 32768 {
            return 0;
        }
        cap *= 2;
    }
}

extern "win64" fn GetMappedFileNameW(process: u64, addr: u64, buf: *mut u16, size: u32) -> u32 {
    crate::procinfo::K32GetMappedFileNameW(process, addr, buf, size)
}

extern "win64" fn GetMappedFileNameA(process: u64, addr: u64, buf: *mut u8, size: u32) -> u32 {
    wide_call_to_ansi(|w, n| GetMappedFileNameW(process, addr, w, n), buf, size)
}

extern "win64" fn K32GetMappedFileNameA(process: u64, addr: u64, buf: *mut u8, size: u32) -> u32 {
    GetMappedFileNameA(process, addr, buf, size)
}

extern "win64" fn GetProcessImageFileNameW(process: u64, buf: *mut u16, size: u32) -> u32 {
    crate::procinfo::K32GetProcessImageFileNameW(process, buf, size)
}

extern "win64" fn GetProcessImageFileNameA(process: u64, buf: *mut u8, size: u32) -> u32 {
    wide_call_to_ansi(|w, n| GetProcessImageFileNameW(process, w, n), buf, size)
}

extern "win64" fn K32GetProcessImageFileNameA(process: u64, buf: *mut u8, size: u32) -> u32 {
    GetProcessImageFileNameA(process, buf, size)
}

extern "win64" fn GetPerformanceInfo(info: *mut u8, cb: u32) -> i32 {
    crate::procinfo::K32GetPerformanceInfo(info, cb)
}

extern "win64" fn QueryWorkingSet(process: u64, buf: *mut u8, len: u32) -> i32 {
    crate::procinfo::K32QueryWorkingSet(process, buf, len)
}

extern "win64" fn QueryWorkingSetEx(process: u64, buf: *mut u8, len: u32) -> i32 {
    crate::procinfo::K32QueryWorkingSetEx(process, buf, len)
}

pub fn kernel_exports() -> Vec<(&'static str, u64)> {
    export_table![
        K32EnumProcessModules,
        K32EnumProcessModulesEx,
        K32EnumProcesses,
        K32GetMappedFileNameA,
        K32GetProcessImageFileNameA,
        GetMappedFileNameA,
        GetMappedFileNameW,
        GetProcessImageFileNameA,
        GetProcessImageFileNameW,
        GetPerformanceInfo,
        QueryWorkingSet,
        QueryWorkingSetEx
    ]
}
pub fn exports() -> Vec<(&'static str, u64)> {
    alloc::vec![
        ("EnumProcessModules", K32EnumProcessModules as *const () as u64),
        ("EnumProcessModulesEx", K32EnumProcessModulesEx as *const () as u64),
        ("EnumProcesses", K32EnumProcesses as *const () as u64),
        ("GetMappedFileNameW", GetMappedFileNameW as *const () as u64),
        ("GetMappedFileNameA", GetMappedFileNameA as *const () as u64),
        ("GetProcessImageFileNameW", GetProcessImageFileNameW as *const () as u64),
        ("GetProcessImageFileNameA", GetProcessImageFileNameA as *const () as u64),
        ("GetPerformanceInfo", GetPerformanceInfo as *const () as u64),
        ("QueryWorkingSet", QueryWorkingSet as *const () as u64),
        ("QueryWorkingSetEx", QueryWorkingSetEx as *const () as u64)
    ]
}
