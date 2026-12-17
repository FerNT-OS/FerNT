// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Windows driver service constants and ImagePath expansion.

use alloc::string::{String, ToString};

pub const SERVICE_KERNEL_DRIVER: u32 = 1;

pub const SERVICE_BOOT_START: u32 = 0;
pub const SERVICE_SYSTEM_START: u32 = 1;
pub const SERVICE_AUTO_START: u32 = 2;
pub const SERVICE_DEMAND_START: u32 = 3;
pub const SERVICE_DISABLED: u32 = 4;

pub const SERVICE_ERROR_IGNORE: u32 = 0;
pub const SERVICE_ERROR_NORMAL: u32 = 1;
pub const SERVICE_ERROR_SEVERE: u32 = 2;
pub const SERVICE_ERROR_CRITICAL: u32 = 3;

/// Largest service key name accepted from the SCM (keeps the registry path
/// and driver object construction bounded).
pub const MAX_SERVICE_NAME: usize = 200;

/// Whether `name` is a usable Windows service key name.
pub fn valid_service_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_SERVICE_NAME
        && name.trim() == name
        && !name.contains(['\\', '/', '\0'])
        && !name.chars().any(|c| c.is_control())
}

/// Whether a service definition is a kernel driver service FerNT can store.
pub fn valid_kernel_driver_config(service_type: u32, start_type: u32, error_control: u32, image_path: &str) -> bool {
    service_type == SERVICE_KERNEL_DRIVER
        && start_type <= SERVICE_DISABLED
        && error_control <= SERVICE_ERROR_CRITICAL
        && !image_path.trim().is_empty()
}

/// Expands a Windows driver ImagePath to a Win32 path on FerNT.
///
/// Supported Windows forms: quoted paths, `\??\C:\...`, `\SystemRoot\...`
/// (mapped to `C:\FerNT\...`), and paths relative to the system root such
/// as `System32\drivers\foo.sys`. On FerNT `C:\FerNT` is the Windows
/// system directory (`/FerNT`) and `C:\` is the FerNT root.
pub fn expand_image_path(raw: &str) -> String {
    let mut s = raw.trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        s = &s[1..s.len() - 1];
    }
    let mut path: String = s.replace('/', "\\");
    if let Some(rest) = path.strip_prefix("\\??\\") {
        path = rest.to_string();
    }
    let lower = path.to_ascii_lowercase();
    if lower == "\\systemroot" {
        return String::from("C:\\FerNT");
    }
    if lower.starts_with("\\systemroot\\") {
        return alloc::format!("C:\\FerNT\\{}", &path["\\systemroot\\".len()..]);
    }
    // A drive-absolute path is already complete.
    if path.len() >= 2 && path.as_bytes()[1] == b':' && path.as_bytes()[0].is_ascii_alphabetic() {
        return path;
    }
    // Windows kernel driver ImagePaths are relative to the system root
    // (`System32\drivers\foo.sys`) unless driven to another directory.
    let tail = path.trim_start_matches('\\');
    alloc::format!("C:\\FerNT\\{tail}")
}
