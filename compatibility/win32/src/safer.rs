// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Software Restriction Policies (Safer) API: FerNT has no SRP rules, so
//! every program is identified as fully trusted and the current token is
//! unrestricted.

#![allow(non_snake_case)]

use crate::error::*;
use crate::kernel32::fail;
use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use os_std::sync::Mutex;

static NEXT: AtomicU64 = AtomicU64::new(0x5341_0001);
static LEVELS: Mutex<BTreeSet<u64>> = Mutex::new(BTreeSet::new());

fn new_level() -> u64 {
    let h = NEXT.fetch_add(1, Ordering::Relaxed);
    LEVELS.lock().unwrap().insert(h);
    h
}

extern "win64" fn SaferIdentifyLevel(_count: u32, _properties: *const u8, level: *mut u64, _reserved: u64) -> i32 {
    if level.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let h = new_level();
    // SAFETY: caller's out handle.
    unsafe { *level = h };
    1
}

extern "win64" fn SaferIdentifyLevelA(count: u32, properties: *const u8, level: *mut u64, reserved: u64) -> i32 {
    SaferIdentifyLevel(count, properties, level, reserved)
}

extern "win64" fn SaferCreateLevel(_scope: u32, _level: u32, _flags: u32, level: *mut u64, _reserved: u64) -> i32 {
    if level.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let h = new_level();
    // SAFETY: caller's out handle.
    unsafe { *level = h };
    1
}

extern "win64" fn SaferCloseLevel(level: u64) -> i32 {
    if LEVELS.lock().unwrap().remove(&level) {
        1
    } else {
        fail(ERROR_INVALID_HANDLE, 0)
    }
}

extern "win64" fn SaferComputeTokenFromLevel(
    level: u64,
    in_token: u64,
    out_token: *mut u64,
    flags: u32,
    _reserved: u64,
) -> i32 {
    if out_token.is_null() || !LEVELS.lock().unwrap().contains(&level) {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFER_TOKEN_NULL_IF_EQUAL: with no SRP policy the resulting token is
    // the caller's unrestricted token, which Windows reports as no new
    // handle.
    if flags & 2 != 0 {
        // SAFETY: caller's out handle.
        unsafe { *out_token = 0 };
        return 1;
    }
    if in_token != 0 {
        // Duplicate a caller-supplied token through its handle: opening the
        // token object for the current process is not valid for an arbitrary
        // handle, so return a fresh current-process token below instead.
    }
    let mut handle = 0u64;
    if crate::tokens::OpenProcessToken(crate::objects::CURRENT_PROCESS, 0x000f_01ff, &mut handle) == 0 {
        return 0;
    }
    // SAFETY: caller's out handle; owns the new token reference.
    unsafe { *out_token = handle };
    1
}

pub fn exports() -> Vec<(&'static str, u64)> {
    alloc::vec![
        ("SaferIdentifyLevel", SaferIdentifyLevel as *const () as u64),
        ("SaferIdentifyLevelA", SaferIdentifyLevelA as *const () as u64),
        ("SaferCreateLevel", SaferCreateLevel as *const () as u64),
        ("SaferCloseLevel", SaferCloseLevel as *const () as u64),
        ("SaferComputeTokenFromLevel", SaferComputeTokenFromLevel as *const () as u64),
    ]
}
