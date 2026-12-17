// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Windows Lockdown Policy: FerNT enforces no WDAC/Ci policy, so every
//! query reports an unlocked configuration and allows execution.

#![allow(non_snake_case)]

use alloc::vec::Vec;

const S_OK: u32 = 0;
const E_INVALIDARG: u32 = 0x8007_0057;
const WLDP_LOCKDOWN_DEFINED_FLAG: u32 = 0x8000_0000;
const WLDP_EXECUTION_POLICY_ALLOWED: u32 = 1;

extern "win64" fn WldpGetLockdownPolicy(host: *const u8, state: *mut u32, _flags: u32) -> u32 {
    if state.is_null() {
        return E_INVALIDARG;
    }
    if !host.is_null() {
        let revision = unsafe { core::ptr::read_unaligned(host as *const u32) };
        let host_id = unsafe { core::ptr::read_unaligned(host.add(4) as *const u32) };
        if revision != 1 || host_id >= 8 {
            return E_INVALIDARG;
        }
    }
    // SAFETY: caller's out pointer.
    unsafe { *state = WLDP_LOCKDOWN_DEFINED_FLAG };
    S_OK
}

extern "win64" fn WldpCanExecuteBuffer(
    _guid: *const u8,
    _options: u32,
    buffer: *const u8,
    length: u32,
    _path: *const u16,
    policy: *mut u32,
) -> u32 {
    if policy.is_null() || (buffer.is_null() && length != 0) {
        return E_INVALIDARG;
    }
    // SAFETY: caller's out pointer.
    unsafe { *policy = WLDP_EXECUTION_POLICY_ALLOWED };
    S_OK
}

extern "win64" fn WldpCanExecuteFile(
    _guid: *const u8,
    _options: u32,
    _file: u64,
    _path: *const u16,
    policy: *mut u32,
) -> u32 {
    if policy.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's out pointer.
    unsafe { *policy = WLDP_EXECUTION_POLICY_ALLOWED };
    S_OK
}

extern "win64" fn WldpCanExecuteStream(
    _guid: *const u8,
    _options: u32,
    _stream: u64,
    _path: *const u16,
    policy: *mut u32,
) -> u32 {
    if policy.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's out pointer.
    unsafe { *policy = WLDP_EXECUTION_POLICY_ALLOWED };
    S_OK
}

extern "win64" fn WldpIsClassInApprovedList(
    _clsid: *const u8,
    _host: *const u8,
    approved: *mut i32,
    _flags: u32,
) -> u32 {
    if approved.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's out pointer.
    unsafe { *approved = 1 };
    S_OK
}

extern "win64" fn WldpGetApplicationSettingBoolean(_name: *const u16, value: *mut i32) -> u32 {
    if value.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's out pointer.
    unsafe { *value = 0 };
    S_OK
}

extern "win64" fn WldpIsDynamicCodePolicyEnabled(enabled: *mut i32) -> u32 {
    if enabled.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's out pointer.
    unsafe { *enabled = 0 };
    S_OK
}

extern "win64" fn WldpIsProductionConfiguration(out: *mut i32) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    S_OK
}

extern "win64" fn WldpQueryWindowsLockdownMode(out: *mut u32) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    S_OK
}

extern "win64" fn WldpQueryWindowsLockdownRestriction(out: *mut u32) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    S_OK
}

extern "win64" fn WldpQueryPolicySettingEnabled(_setting: u32, out: *mut i32) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    S_OK
}

extern "win64" fn WldpSetDynamicCodeTrust(_file: u64) -> u32 {
    S_OK
}

extern "win64" fn WldpQueryDynamicCodeTrust(_file: u64, _buffer: u64, _length: u32) -> u32 {
    S_OK
}

pub fn exports() -> Vec<(&'static str, u64)> {
    alloc::vec![
        ("WldpGetLockdownPolicy", WldpGetLockdownPolicy as *const () as u64),
        ("WldpCanExecuteBuffer", WldpCanExecuteBuffer as *const () as u64),
        ("WldpCanExecuteFile", WldpCanExecuteFile as *const () as u64),
        ("WldpCanExecuteStream", WldpCanExecuteStream as *const () as u64),
        ("WldpIsClassInApprovedList", WldpIsClassInApprovedList as *const () as u64),
        ("WldpGetApplicationSettingBoolean", WldpGetApplicationSettingBoolean as *const () as u64),
        ("WldpIsDynamicCodePolicyEnabled", WldpIsDynamicCodePolicyEnabled as *const () as u64),
        ("WldpIsProductionConfiguration", WldpIsProductionConfiguration as *const () as u64),
        ("WldpQueryWindowsLockdownMode", WldpQueryWindowsLockdownMode as *const () as u64),
        ("WldpQueryWindowsLockdownRestriction", WldpQueryWindowsLockdownRestriction as *const () as u64),
        ("WldpQueryPolicySettingEnabled", WldpQueryPolicySettingEnabled as *const () as u64),
        ("WldpSetDynamicCodeTrust", WldpSetDynamicCodeTrust as *const () as u64),
        ("WldpQueryDynamicCodeTrust", WldpQueryDynamicCodeTrust as *const () as u64),
    ]
}
