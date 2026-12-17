// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! mpr.dll: network drive helpers. FerNT has no Windows network redirector,
//! so mapping or querying a network drive reports that no connection exists.

#![allow(non_snake_case)]

use crate::error::*;
use crate::kernel32::fail;
use alloc::vec::Vec;

const ERROR_CONNECTION_UNAVAIL: u32 = 1201;
const ERROR_NOT_SUPPORTED: u32 = 50;

extern "win64" fn WNetGetConnectionW(_local_name: *const u16, _remote: *mut u16, _length: *mut u32) -> u32 {
    fail(ERROR_CONNECTION_UNAVAIL, 0)
}

extern "win64" fn WNetGetConnectionA(_local_name: *const u8, _remote: *mut u8, _length: *mut u32) -> u32 {
    fail(ERROR_CONNECTION_UNAVAIL, 0)
}

extern "win64" fn WNetAddConnection2W(_resource: u64, _password: *const u16, _user: *const u16, _flags: u32) -> u32 {
    fail(ERROR_NOT_SUPPORTED, 0)
}

extern "win64" fn WNetAddConnection2A(_resource: u64, _password: *const u8, _user: *const u8, _flags: u32) -> u32 {
    fail(ERROR_NOT_SUPPORTED, 0)
}

extern "win64" fn WNetCancelConnection2W(_name: *const u16, _flags: u32, _force: i32) -> u32 {
    fail(ERROR_CONNECTION_UNAVAIL, 0)
}

extern "win64" fn WNetCancelConnection2A(_name: *const u8, _flags: u32, _force: i32) -> u32 {
    fail(ERROR_CONNECTION_UNAVAIL, 0)
}

pub fn exports() -> Vec<(&'static str, u64)> {
    alloc::vec![
        ("WNetGetConnectionW", WNetGetConnectionW as *const () as u64),
        ("WNetGetConnectionA", WNetGetConnectionA as *const () as u64),
        ("WNetAddConnection2W", WNetAddConnection2W as *const () as u64),
        ("WNetAddConnection2A", WNetAddConnection2A as *const () as u64),
        ("WNetCancelConnection2W", WNetCancelConnection2W as *const () as u64),
        ("WNetCancelConnection2A", WNetCancelConnection2A as *const () as u64),
    ]
}
