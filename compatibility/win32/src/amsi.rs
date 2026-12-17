// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Antimalware Scan Interface: FerNT has no antimalware provider, so scans
//! complete with AMSI_RESULT_NOT_DETECTED and contexts stay process-local.

#![allow(non_snake_case)]

use alloc::vec::Vec;

const S_OK: u32 = 0;
const E_INVALIDARG: u32 = 0x8007_0057;
const AMSI_RESULT_NOT_DETECTED: u32 = 1;

extern "win64" fn AmsiInitialize(_app_name: *const u16, context: *mut u64) -> u32 {
    if context.is_null() {
        return E_INVALIDARG;
    }
    let Some(mem) = crate::kernel32::heap_alloc(16, true) else { return 0x8007_000e };
    // SAFETY: fresh zeroed 16-byte allocation owned by AMSI until Uninitialize.
    unsafe {
        core::ptr::write_bytes(mem as *mut u8, 0, 16);
        *context = mem;
    }
    S_OK
}

extern "win64" fn AmsiUninitialize(context: u64) {
    if context != 0 {
        crate::kernel32::heap_free(context);
    }
}

extern "win64" fn AmsiOpenSession(context: u64, session: *mut u64) -> u32 {
    if context == 0 || session.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's out pointer.
    unsafe { *session = context };
    S_OK
}

extern "win64" fn AmsiCloseSession(_context: u64, _session: u64) {}

fn scan_result(result: *mut u32) -> u32 {
    if result.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's out pointer.
    unsafe { *result = AMSI_RESULT_NOT_DETECTED };
    S_OK
}

extern "win64" fn AmsiScanBuffer(
    _context: u64,
    buffer: *const u8,
    length: u32,
    _content_name: *const u16,
    _session: u64,
    result: *mut u32,
) -> u32 {
    if buffer.is_null() && length != 0 {
        return E_INVALIDARG;
    }
    scan_result(result)
}

extern "win64" fn AmsiScanString(
    _context: u64,
    string: *const u16,
    length: i32,
    _content_name: *const u16,
    _session: u64,
    result: *mut u32,
) -> u32 {
    if string.is_null() && length != 0 {
        return E_INVALIDARG;
    }
    scan_result(result)
}

extern "win64" fn AmsiNotifyOperation(
    _context: u64,
    _operation: *const u16,
    _buffer: *const u8,
    _length: u32,
    result: *mut u32,
) -> u32 {
    scan_result(result)
}

pub fn exports() -> Vec<(&'static str, u64)> {
    alloc::vec![
        ("AmsiInitialize", AmsiInitialize as *const () as u64),
        ("AmsiUninitialize", AmsiUninitialize as *const () as u64),
        ("AmsiOpenSession", AmsiOpenSession as *const () as u64),
        ("AmsiCloseSession", AmsiCloseSession as *const () as u64),
        ("AmsiScanBuffer", AmsiScanBuffer as *const () as u64),
        ("AmsiScanString", AmsiScanString as *const () as u64),
        ("AmsiNotifyOperation", AmsiNotifyOperation as *const () as u64),
    ]
}
