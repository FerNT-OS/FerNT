// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! mpr.dll: network drive helpers. FerNT has no Windows network redirector,
//! so mapping, enumerating or querying a network connection reports the
//! documented "no connection / no network" error. WNetGetUser answers for
//! the local user when no device name is given, and WNetGetLastError returns
//! the extended error recorded for the calling thread.

#![allow(non_snake_case)]

use crate::error::*;
use crate::kernel32::fail;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use os_std::sync::Mutex;

const ERROR_CONNECTION_UNAVAIL: u32 = 1201;
const ERROR_NO_NETWORK: u32 = 1222;
const ERROR_NOT_CONNECTED: u32 = 2250;

#[derive(Clone)]
struct LastError {
    code: u32,
    error: String,
    name: String,
}

static LAST_ERRORS: Mutex<BTreeMap<u64, LastError>> = Mutex::new(BTreeMap::new());

fn record_error(code: u32, error: &str, name: &str) {
    LAST_ERRORS
        .lock()
        .unwrap()
        .insert(crate::teb::current_tid(), LastError { code, error: String::from(error), name: String::from(name) });
}

fn fail_net(code: u32, error: &str) -> u32 {
    record_error(code, error, "");
    fail(code, 0)
}

extern "win64" fn WNetGetConnectionW(local: *const u16, _remote: *mut u16, length: *mut u32) -> u32 {
    if local.is_null() || length.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    fail_net(ERROR_CONNECTION_UNAVAIL, "The specified network connection is unavailable.")
}

extern "win64" fn WNetGetConnectionA(local: *const u8, _remote: *mut u8, length: *mut u32) -> u32 {
    if local.is_null() || length.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    fail_net(ERROR_CONNECTION_UNAVAIL, "The specified network connection is unavailable.")
}

extern "win64" fn WNetAddConnectionW(remote: *const u16, _password: *const u16, _local: *const u16) -> u32 {
    if remote.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    fail_net(ERROR_NOT_SUPPORTED, "The requested operation is not supported.")
}

extern "win64" fn WNetAddConnectionA(remote: *const u8, _password: *const u8, _local: *const u8) -> u32 {
    if remote.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    fail_net(ERROR_NOT_SUPPORTED, "The requested operation is not supported.")
}

extern "win64" fn WNetAddConnection2W(resource: u64, _password: *const u16, _user: *const u16, _flags: u32) -> u32 {
    if resource == 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    fail_net(ERROR_NOT_SUPPORTED, "The requested operation is not supported.")
}

extern "win64" fn WNetAddConnection2A(resource: u64, _password: *const u8, _user: *const u8, _flags: u32) -> u32 {
    if resource == 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    fail_net(ERROR_NOT_SUPPORTED, "The requested operation is not supported.")
}

extern "win64" fn WNetAddConnection3W(
    _owner: u64,
    resource: u64,
    _password: *const u16,
    _user: *const u16,
    _flags: u32,
) -> u32 {
    if resource == 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    fail_net(ERROR_NOT_SUPPORTED, "The requested operation is not supported.")
}

extern "win64" fn WNetAddConnection3A(
    _owner: u64,
    resource: u64,
    _password: *const u8,
    _user: *const u8,
    _flags: u32,
) -> u32 {
    if resource == 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    fail_net(ERROR_NOT_SUPPORTED, "The requested operation is not supported.")
}

extern "win64" fn WNetUseConnectionW(
    _owner: u64,
    resource: u64,
    _password: *const u16,
    _user: *const u16,
    _flags: u32,
    _access_name: *mut u16,
    _buffer_size: *mut u32,
    result: *mut u32,
) -> u32 {
    if resource == 0 || result.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: the caller's result pointer.
    unsafe { *result = 0 };
    fail_net(ERROR_NOT_SUPPORTED, "The requested operation is not supported.")
}

extern "win64" fn WNetUseConnectionA(
    _owner: u64,
    resource: u64,
    _password: *const u8,
    _user: *const u8,
    _flags: u32,
    _access_name: *mut u8,
    _buffer_size: *mut u32,
    result: *mut u32,
) -> u32 {
    if resource == 0 || result.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: the caller's result pointer.
    unsafe { *result = 0 };
    fail_net(ERROR_NOT_SUPPORTED, "The requested operation is not supported.")
}

extern "win64" fn WNetCancelConnectionW(name: *const u16, _force: i32) -> u32 {
    if name.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    fail_net(ERROR_CONNECTION_UNAVAIL, "The specified network connection is unavailable.")
}

extern "win64" fn WNetCancelConnectionA(name: *const u8, _force: i32) -> u32 {
    if name.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    fail_net(ERROR_CONNECTION_UNAVAIL, "The specified network connection is unavailable.")
}

extern "win64" fn WNetCancelConnection2W(name: *const u16, _flags: u32, _force: i32) -> u32 {
    if name.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    fail_net(ERROR_CONNECTION_UNAVAIL, "The specified network connection is unavailable.")
}

extern "win64" fn WNetCancelConnection2A(name: *const u8, _flags: u32, _force: i32) -> u32 {
    if name.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    fail_net(ERROR_CONNECTION_UNAVAIL, "The specified network connection is unavailable.")
}

fn get_user(name: *const u16, buf: *mut u16, len: *mut u32, wide_buf: bool) -> u32 {
    if len.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    if !name.is_null() {
        // SAFETY: NUL-terminated device name.
        let dev = unsafe { crate::path::wide_to_string(name) }.unwrap_or_default();
        if !dev.is_empty() {
            return fail_net(ERROR_CONNECTION_UNAVAIL, "The specified network connection is unavailable.");
        }
    }
    let user = crate::accounts::current_user_name();
    let need = if wide_buf { user.encode_utf16().count() + 1 } else { user.len() + 1 };
    // SAFETY: the caller's in/out length and buffer.
    unsafe {
        let room = *len as usize;
        *len = need as u32;
        if buf.is_null() || room < need {
            return fail(ERROR_MORE_DATA, 0);
        }
        if wide_buf {
            for (i, c) in user.encode_utf16().enumerate() {
                *buf.add(i) = c;
            }
            *buf.add(need - 1) = 0;
        } else {
            let dst = buf as *mut u8;
            core::ptr::copy_nonoverlapping(user.as_ptr(), dst, user.len());
            *dst.add(user.len()) = 0;
        }
    }
    0
}

extern "win64" fn WNetGetUserW(name: *const u16, buf: *mut u16, len: *mut u32) -> u32 {
    get_user(name, buf, len, true)
}

extern "win64" fn WNetGetUserA(name: *const u8, buf: *mut u8, len: *mut u32) -> u32 {
    if len.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    if !name.is_null() {
        // SAFETY: NUL-terminated device name.
        let dev = unsafe { crate::path::ansi_to_string(name) }.unwrap_or_default();
        if !dev.is_empty() {
            return fail_net(ERROR_CONNECTION_UNAVAIL, "The specified network connection is unavailable.");
        }
    }
    let user = crate::accounts::current_user_name();
    let need = user.len() + 1;
    // SAFETY: the caller's in/out length and buffer.
    unsafe {
        let room = *len as usize;
        *len = need as u32;
        if buf.is_null() || room < need {
            return fail(ERROR_MORE_DATA, 0);
        }
        core::ptr::copy_nonoverlapping(user.as_ptr(), buf, user.len());
        *buf.add(user.len()) = 0;
    }
    0
}

fn copy_error_text_wide(s: &str, buf: *mut u16, size: u32) {
    if buf.is_null() || size == 0 {
        return;
    }
    let units: Vec<u16> = s.encode_utf16().take(size as usize - 1).collect();
    // SAFETY: the caller's buffer of size units.
    unsafe {
        core::ptr::copy_nonoverlapping(units.as_ptr(), buf, units.len());
        *buf.add(units.len()) = 0;
    }
}

fn copy_error_text_ansi(s: &str, buf: *mut u8, size: u32) {
    if buf.is_null() || size == 0 {
        return;
    }
    let bytes = s.as_bytes();
    let n = bytes.len().min(size as usize - 1);
    // SAFETY: the caller's buffer of size bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, n);
        *buf.add(n) = 0;
    }
}

extern "win64" fn WNetGetLastErrorW(
    code: *mut u32,
    error_buf: *mut u16,
    error_size: u32,
    name_buf: *mut u16,
    name_size: u32,
) -> u32 {
    if code.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let saved = LAST_ERRORS.lock().unwrap().get(&crate::teb::current_tid()).cloned();
    let (c, msg, name) = match saved {
        Some(e) => (e.code, e.error, e.name),
        None => (0, String::new(), String::new()),
    };
    // SAFETY: caller's out pointer.
    unsafe { *code = c };
    copy_error_text_wide(&msg, error_buf, error_size);
    copy_error_text_wide(&name, name_buf, name_size);
    0
}

extern "win64" fn WNetGetLastErrorA(
    code: *mut u32,
    error_buf: *mut u8,
    error_size: u32,
    name_buf: *mut u8,
    name_size: u32,
) -> u32 {
    if code.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let saved = LAST_ERRORS.lock().unwrap().get(&crate::teb::current_tid()).cloned();
    let (c, msg, name) = match saved {
        Some(e) => (e.code, e.error, e.name),
        None => (0, String::new(), String::new()),
    };
    // SAFETY: caller's out pointer.
    unsafe { *code = c };
    copy_error_text_ansi(&msg, error_buf, error_size);
    copy_error_text_ansi(&name, name_buf, name_size);
    0
}

extern "win64" fn WNetOpenEnumW(_scope: u32, _type: u32, _usage: u32, _resource: u64, handle: *mut u64) -> u32 {
    if handle.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: caller's out pointer.
    unsafe { *handle = 0 };
    fail_net(ERROR_NO_NETWORK, "The network is not present or not started.")
}

extern "win64" fn WNetOpenEnumA(_scope: u32, _type: u32, _usage: u32, _resource: u64, handle: *mut u64) -> u32 {
    if handle.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: caller's out pointer.
    unsafe { *handle = 0 };
    fail_net(ERROR_NO_NETWORK, "The network is not present or not started.")
}

extern "win64" fn WNetEnumResourceW(_handle: u64, _count: *mut u32, _buffer: u64, _buffer_size: *mut u32) -> u32 {
    fail(ERROR_INVALID_HANDLE, 0)
}

extern "win64" fn WNetEnumResourceA(_handle: u64, _count: *mut u32, _buffer: u64, _buffer_size: *mut u32) -> u32 {
    fail(ERROR_INVALID_HANDLE, 0)
}

extern "win64" fn WNetCloseEnum(_handle: u64) -> u32 {
    fail(ERROR_INVALID_HANDLE, 0)
}

fn universal_name(path: String, info_level: u32, buffer: *mut u8, buffer_size: *mut u32, wide_buf: bool) -> u32 {
    if buffer_size.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    if info_level != 1 {
        return fail_net(ERROR_NOT_SUPPORTED, "The requested information level is not supported.");
    }
    if !path.starts_with("\\\\") {
        return fail_net(ERROR_NOT_CONNECTED, "The device is not connected.");
    }
    let need = if wide_buf { 8 + (path.encode_utf16().count() + 1) * 2 } else { 8 + path.len() + 1 };
    // SAFETY: the caller's in/out size pointer.
    let room = unsafe { *buffer_size } as usize;
    // SAFETY: as above.
    unsafe { *buffer_size = need as u32 };
    if buffer.is_null() || room < need {
        return fail(ERROR_MORE_DATA, 0);
    }
    // The struct is { LPWSTR/LPSTR lpUniversalName; }, with the string right
    // after the pointer.
    let ptr_val = buffer as u64 + 8;
    // SAFETY: buffer holds the pointer and the string.
    unsafe {
        core::ptr::write_unaligned(buffer as *mut u64, ptr_val);
        let dst = buffer.add(8);
        if wide_buf {
            let units: Vec<u16> = path.encode_utf16().chain(core::iter::once(0)).collect();
            core::ptr::copy_nonoverlapping(units.as_ptr(), dst as *mut u16, units.len());
        } else {
            let bytes: Vec<u8> = path.bytes().chain(core::iter::once(0)).collect();
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len());
        }
    }
    0
}

extern "win64" fn WNetGetUniversalNameW(
    local_path: *const u16,
    info_level: u32,
    buffer: *mut u8,
    buffer_size: *mut u32,
) -> u32 {
    if local_path.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: NUL-terminated path.
    let Some(path) = (unsafe { crate::path::wide_to_string(local_path) }) else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    universal_name(path, info_level, buffer, buffer_size, true)
}

extern "win64" fn WNetGetUniversalNameA(
    local_path: *const u8,
    info_level: u32,
    buffer: *mut u8,
    buffer_size: *mut u32,
) -> u32 {
    if local_path.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: NUL-terminated path.
    let Some(path) = (unsafe { crate::path::ansi_to_string(local_path) }) else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    universal_name(path, info_level, buffer, buffer_size, false)
}

pub fn exports() -> Vec<(&'static str, u64)> {
    alloc::vec![
        ("WNetGetConnectionW", WNetGetConnectionW as *const () as u64),
        ("WNetGetConnectionA", WNetGetConnectionA as *const () as u64),
        ("WNetAddConnectionW", WNetAddConnectionW as *const () as u64),
        ("WNetAddConnectionA", WNetAddConnectionA as *const () as u64),
        ("WNetAddConnection2W", WNetAddConnection2W as *const () as u64),
        ("WNetAddConnection2A", WNetAddConnection2A as *const () as u64),
        ("WNetAddConnection3W", WNetAddConnection3W as *const () as u64),
        ("WNetAddConnection3A", WNetAddConnection3A as *const () as u64),
        ("WNetUseConnectionW", WNetUseConnectionW as *const () as u64),
        ("WNetUseConnectionA", WNetUseConnectionA as *const () as u64),
        ("WNetCancelConnectionW", WNetCancelConnectionW as *const () as u64),
        ("WNetCancelConnectionA", WNetCancelConnectionA as *const () as u64),
        ("WNetCancelConnection2W", WNetCancelConnection2W as *const () as u64),
        ("WNetCancelConnection2A", WNetCancelConnection2A as *const () as u64),
        ("WNetGetUserW", WNetGetUserW as *const () as u64),
        ("WNetGetUserA", WNetGetUserA as *const () as u64),
        ("WNetGetLastErrorW", WNetGetLastErrorW as *const () as u64),
        ("WNetGetLastErrorA", WNetGetLastErrorA as *const () as u64),
        ("WNetOpenEnumW", WNetOpenEnumW as *const () as u64),
        ("WNetOpenEnumA", WNetOpenEnumA as *const () as u64),
        ("WNetEnumResourceW", WNetEnumResourceW as *const () as u64),
        ("WNetEnumResourceA", WNetEnumResourceA as *const () as u64),
        ("WNetCloseEnum", WNetCloseEnum as *const () as u64),
        ("WNetGetUniversalNameW", WNetGetUniversalNameW as *const () as u64),
        ("WNetGetUniversalNameA", WNetGetUniversalNameA as *const () as u64),
    ]
}
