//! ntdll.dll: the NT native API subset FerNT implements, over the same
//! objects and FerNT facilities as kernel32 (files, sections as shared
//! memory, virtual memory, threads, waits, delays), with NTSTATUS results.

#![allow(non_snake_case)]

use crate::error::*;
use crate::kernel32;
use crate::objects::{self, Object};
use crate::{loader, mapping, mem, teb};
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};
use fernt_pe_loader::link::Symbol;

/// UNICODE_STRING at `p` → String.
///
/// # Safety
/// `p` must point to a valid UNICODE_STRING.
unsafe fn unicode(p: u64) -> Option<String> {
    if p == 0 {
        return None;
    }
    // SAFETY: the caller's UNICODE_STRING (Length, MaximumLength, Buffer).
    unsafe {
        let len: u16 = teb::get(p, 0);
        let buf: u64 = teb::get(p, 8);
        if buf == 0 {
            return Some(String::new());
        }
        let units = core::slice::from_raw_parts(buf as *const u16, len as usize / 2);
        Some(char::decode_utf16(units.iter().copied()).map(|c| c.unwrap_or('\u{FFFD}')).collect())
    }
}

/// OBJECT_ATTRIBUTES (Length, RootDirectory, ObjectName, ...) → the NT
/// name, with the `\??\` DOS-device prefix removed.
///
/// # Safety
/// `oa` must point to a valid OBJECT_ATTRIBUTES.
unsafe fn object_name(oa: u64) -> Option<String> {
    if oa == 0 {
        return None;
    }
    // SAFETY: OBJECT_ATTRIBUTES: RootDirectory at 8, ObjectName at 16.
    let (root, name_ptr) = unsafe { (teb::get::<u64>(oa, 8), teb::get::<u64>(oa, 16)) };
    let raw = unsafe { unicode(name_ptr)? };
    let joined = if root != 0 && !raw.starts_with('\\') {
        match objects::get(root) {
            Some(Object::Directory(d)) => alloc::format!("{}\\{}", d.path.trim_end_matches('\\'), raw),
            Some(Object::File(f)) if f.is_dir => {
                alloc::format!("{}\\{}", crate::path::to_windows(&f.path).trim_end_matches('\\'), raw)
            }
            _ => return None,
        }
    } else {
        raw
    };
    Some(joined.strip_prefix("\\??\\").map(String::from).unwrap_or(joined))
}

/// IO_STATUS_BLOCK: Status, Information.
fn iosb(p: u64, status: NtStatus, info: u64) {
    if p != 0 {
        // SAFETY: the caller's IO_STATUS_BLOCK.
        unsafe {
            teb::put(p, 0, status as u64);
            teb::put(p, 8, info);
        }
    }
}

fn win32_to_status(e: u32) -> NtStatus {
    match e {
        ERROR_FILE_NOT_FOUND => STATUS_OBJECT_NAME_NOT_FOUND,
        ERROR_PATH_NOT_FOUND => STATUS_OBJECT_PATH_NOT_FOUND,
        ERROR_ACCESS_DENIED => STATUS_ACCESS_DENIED,
        ERROR_INVALID_HANDLE => STATUS_INVALID_HANDLE,
        ERROR_SHARING_VIOLATION => STATUS_SHARING_VIOLATION,
        ERROR_FILE_EXISTS | ERROR_ALREADY_EXISTS => STATUS_OBJECT_NAME_COLLISION,
        ERROR_INVALID_NAME => STATUS_OBJECT_NAME_INVALID,
        ERROR_NOT_ENOUGH_MEMORY => STATUS_NO_MEMORY,
        ERROR_DISK_FULL => STATUS_DISK_FULL,
        ERROR_DIR_NOT_EMPTY => STATUS_DIRECTORY_NOT_EMPTY,
        ERROR_NOT_SUPPORTED => STATUS_NOT_SUPPORTED,
        _ => STATUS_INVALID_PARAMETER,
    }
}

// NtCreateFile CreateDisposition → CreateFile disposition.
const FILE_SUPERSEDE: u32 = 0;
const FILE_OPEN: u32 = 1;
const FILE_CREATE: u32 = 2;
const FILE_OPEN_IF: u32 = 3;
const FILE_OVERWRITE: u32 = 4;
const FILE_OVERWRITE_IF: u32 = 5;
const FILE_DIRECTORY_FILE: u32 = 0x1;
const FILE_DELETE_ON_CLOSE: u32 = 0x1000;

extern "win64" fn NtCreateFile(
    handle: *mut u64,
    access: u32,
    oa: u64,
    io: u64,
    _alloc: u64,
    _attrs: u32,
    share: u32,
    disposition: u32,
    options: u32,
    _ea: u64,
    _ea_len: u32,
) -> NtStatus {
    // SAFETY: the caller's OBJECT_ATTRIBUTES.
    let Some(name) = (unsafe { object_name(oa) }) else { return STATUS_INVALID_PARAMETER };
    let disp = match disposition {
        FILE_SUPERSEDE | FILE_OVERWRITE_IF => 2,
        FILE_OPEN => 3,
        FILE_CREATE => 1,
        FILE_OPEN_IF => 4,
        FILE_OVERWRITE => 5,
        _ => return STATUS_INVALID_PARAMETER,
    };
    let mut flags = 0;
    if options & FILE_DIRECTORY_FILE != 0 {
        flags |= 0x0200_0000;
    }
    if options & FILE_DELETE_ON_CLOSE != 0 {
        flags |= 0x0400_0000;
    }
    match kernel32::create_file(&name, access, share, disp, flags) {
        Ok((h, existed)) => {
            // SAFETY: the caller's out pointer.
            unsafe { *handle = h };
            let info = match (existed, disposition) {
                (true, FILE_SUPERSEDE) => 0,                     // FILE_SUPERSEDED
                (true, FILE_OVERWRITE | FILE_OVERWRITE_IF) => 3, // FILE_OVERWRITTEN
                (true, _) => 1,                                  // FILE_OPENED
                (false, _) => 2,                                 // FILE_CREATED
            };
            iosb(io, STATUS_SUCCESS, info);
            STATUS_SUCCESS
        }
        Err(e) => {
            let s = win32_to_status(e);
            iosb(io, s, 0);
            s
        }
    }
}

extern "win64" fn NtOpenFile(handle: *mut u64, access: u32, oa: u64, io: u64, share: u32, options: u32) -> NtStatus {
    NtCreateFile(handle, access, oa, io, 0, 0, share, FILE_OPEN, options, 0, 0)
}

fn byte_offset(p: *const i64) -> Option<u64> {
    if p.is_null() {
        None
    } else {
        // SAFETY: the caller's LARGE_INTEGER.
        let v = unsafe { *p };
        (v >= 0).then_some(v as u64)
    }
}

extern "win64" fn NtReadFile(
    h: u64,
    _event: u64,
    _apc: u64,
    _ctx: u64,
    io: u64,
    buf: *mut u8,
    len: u32,
    offset: *const i64,
    _key: u64,
) -> NtStatus {
    match kernel32::read_handle(h, buf, len, byte_offset(offset)) {
        Ok(0) if len > 0 => {
            iosb(io, STATUS_END_OF_FILE, 0);
            STATUS_END_OF_FILE
        }
        Ok(n) => {
            iosb(io, STATUS_SUCCESS, n as u64);
            STATUS_SUCCESS
        }
        Err(e) => {
            let s = win32_to_status(e);
            iosb(io, s, 0);
            s
        }
    }
}

extern "win64" fn NtWriteFile(
    h: u64,
    _event: u64,
    _apc: u64,
    _ctx: u64,
    io: u64,
    buf: *const u8,
    len: u32,
    offset: *const i64,
    _key: u64,
) -> NtStatus {
    match kernel32::write_handle(h, buf, len, byte_offset(offset)) {
        Ok(n) => {
            iosb(io, STATUS_SUCCESS, n as u64);
            STATUS_SUCCESS
        }
        Err(e) => {
            let s = win32_to_status(e);
            iosb(io, s, 0);
            s
        }
    }
}

const FILE_BASIC_INFORMATION: u32 = 4;
const FILE_STANDARD_INFORMATION: u32 = 5;
const FILE_INTERNAL_INFORMATION: u32 = 6;
const FILE_EA_INFORMATION: u32 = 7;
const FILE_ACCESS_INFORMATION: u32 = 8;
const FILE_NAME_INFORMATION: u32 = 9;
const FILE_POSITION_INFORMATION: u32 = 14;
const FILE_MODE_INFORMATION: u32 = 16;
const FILE_ALIGNMENT_INFORMATION: u32 = 17;
const FILE_NETWORK_OPEN_INFORMATION: u32 = 34;

fn file_name_nt(f: &objects::FileObj) -> String {
    crate::path::nt_path(&crate::path::to_windows(&f.path))
}

extern "win64" fn NtQueryInformationFile(h: u64, io: u64, out: *mut u8, len: u32, class: u32) -> NtStatus {
    let f = match objects::file(h) {
        Ok(f) => f,
        Err(_) => return STATUS_INVALID_HANDLE,
    };
    let s = match os_sys::fstat(f.fd) {
        Ok(s) => s,
        Err(e) => return errno_to_status(e),
    };
    let o = out as u64;
    // SAFETY: each branch checks `len` against the structure it writes.
    unsafe {
        match class {
            FILE_BASIC_INFORMATION if len >= 40 => {
                teb::put(o, 0, kernel32::filetime(s.ctime_ns));
                teb::put(o, 8, kernel32::filetime(s.atime_ns));
                teb::put(o, 16, kernel32::filetime(s.mtime_ns));
                teb::put(o, 24, kernel32::filetime(s.ctime_ns));
                teb::put(o, 32, kernel32::attributes(&s));
                iosb(io, STATUS_SUCCESS, 40);
            }
            FILE_STANDARD_INFORMATION if len >= 24 => {
                teb::put(o, 0, s.blocks * 512);
                teb::put(o, 8, s.size);
                teb::put(o, 16, s.nlink);
                teb::put(o, 20, f.delete_on_close.load(Ordering::Relaxed) as u8);
                teb::put(o, 21, f.is_dir as u8);
                iosb(io, STATUS_SUCCESS, 24);
            }
            FILE_POSITION_INFORMATION if len >= 8 => {
                let pos = os_sys::seek(f.fd, 0, fernt_abi::SEEK_CUR).unwrap_or(0);
                teb::put(o, 0, pos);
                iosb(io, STATUS_SUCCESS, 8);
            }
            FILE_INTERNAL_INFORMATION if len >= 8 => {
                teb::put(o, 0, s.ino);
                iosb(io, STATUS_SUCCESS, 8);
            }
            FILE_EA_INFORMATION if len >= 4 => {
                teb::put(o, 0, 0u32);
                iosb(io, STATUS_SUCCESS, 4);
            }
            FILE_ACCESS_INFORMATION if len >= 4 => {
                let mut access = 0u32;
                if f.access.0 {
                    access |= 1;
                }
                if f.access.1 {
                    access |= 2;
                }
                if f.access.2 {
                    access |= 0x1_0000;
                }
                teb::put(o, 0, access);
                iosb(io, STATUS_SUCCESS, 4);
            }
            FILE_MODE_INFORMATION if len >= 4 => {
                teb::put(o, 0, 0u32);
                iosb(io, STATUS_SUCCESS, 4);
            }
            FILE_ALIGNMENT_INFORMATION if len >= 4 => {
                teb::put(o, 0, 0u32);
                iosb(io, STATUS_SUCCESS, 4);
            }
            FILE_NETWORK_OPEN_INFORMATION if len >= 56 => {
                core::ptr::write_bytes(out, 0, 56);
                teb::put(o, 0, kernel32::filetime(s.ctime_ns));
                teb::put(o, 8, kernel32::filetime(s.atime_ns));
                teb::put(o, 16, kernel32::filetime(s.mtime_ns));
                teb::put(o, 24, kernel32::filetime(s.ctime_ns));
                teb::put(o, 32, s.blocks * 512);
                teb::put(o, 40, s.size);
                teb::put(o, 48, kernel32::attributes(&s));
                iosb(io, STATUS_SUCCESS, 56);
            }
            FILE_NAME_INFORMATION if len >= 4 => {
                let units: Vec<u16> = file_name_nt(&f).encode_utf16().collect();
                let bytes = units.len() * 2;
                let room = len as usize - 4;
                let take = room.min(bytes);
                teb::put(o, 0, bytes as u32);
                if take >= 2 {
                    core::ptr::copy_nonoverlapping(units.as_ptr() as *const u8, out.add(4), take & !1);
                }
                let s = if take >= bytes { STATUS_SUCCESS } else { STATUS_BUFFER_OVERFLOW };
                iosb(io, s, (4 + (take & !1)) as u64);
                if s != STATUS_SUCCESS {
                    return s;
                }
            }
            FILE_BASIC_INFORMATION
            | FILE_STANDARD_INFORMATION
            | FILE_POSITION_INFORMATION
            | FILE_INTERNAL_INFORMATION
            | FILE_EA_INFORMATION
            | FILE_ACCESS_INFORMATION
            | FILE_MODE_INFORMATION
            | FILE_ALIGNMENT_INFORMATION
            | FILE_NETWORK_OPEN_INFORMATION
            | FILE_NAME_INFORMATION => return STATUS_INFO_LENGTH_MISMATCH,
            _ => return STATUS_INVALID_INFO_CLASS,
        }
    }
    STATUS_SUCCESS
}

extern "win64" fn NtSetInformationFile(h: u64, io: u64, info: *mut u8, len: u32, class: u32) -> NtStatus {
    let f = match objects::file(h) {
        Ok(f) => f,
        Err(_) => return STATUS_INVALID_HANDLE,
    };
    if info.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p = info as u64;
    // SAFETY: each branch checks the caller's buffer length.
    let status = unsafe {
        match class {
            FILE_BASIC_INFORMATION if len >= 40 => {
                let (ct, at, wt) = (teb::get::<u64>(p, 0), teb::get::<u64>(p, 8), teb::get::<u64>(p, 16));
                let attrs = teb::get::<u32>(p, 32);
                let changed = at != 0 || wt != 0;
                let mut mask = 0u64;
                let to_ns = |ft: u64| ((ft as i64) - 116_444_736_000_000_000).saturating_mul(100);
                let (mut atime, mut mtime) = (0i64, 0i64);
                if at != 0 && at != u64::MAX {
                    mask |= 1;
                    atime = to_ns(at);
                }
                if wt != 0 && wt != u64::MAX {
                    mask |= 2;
                    mtime = to_ns(wt);
                }
                if changed && mask != 0 {
                    if let Err(e) = os_sys::futimes(f.fd, mask, atime, mtime) {
                        return errno_to_status(e);
                    }
                }
                let _ = ct;
                if attrs != 0 && attrs != u32::MAX {
                    match os_sys::set_attributes(&f.path, attrs & !0x10) {
                        Ok(()) => {}
                        Err(fernt_abi::Errno::NotSupported | fernt_abi::Errno::Unsupported) => {
                            let ro = attrs & 1 != 0;
                            let mode = if ro { 0o444 } else { 0o644 };
                            let _ = os_sys::chmod(&f.path, mode);
                        }
                        Err(e) => return errno_to_status(e),
                    }
                }
                STATUS_SUCCESS
            }
            FILE_POSITION_INFORMATION if len >= 8 => {
                let offset = teb::get::<i64>(p, 0);
                if offset < 0 {
                    STATUS_INVALID_PARAMETER
                } else {
                    match os_sys::seek(f.fd, offset, fernt_abi::SEEK_SET) {
                        Ok(_) => STATUS_SUCCESS,
                        Err(e) => errno_to_status(e),
                    }
                }
            }
            FILE_POSITION_INFORMATION | FILE_BASIC_INFORMATION => STATUS_INFO_LENGTH_MISMATCH,
            13 if len >= 1 => {
                // FileDispositionInformation
                let delete = *info != 0;
                if delete && f.is_dir {
                    let path = f.path.clone();
                    let non_empty = os_std::fs::read_dir(&path).map(|mut it| it.next().is_some()).unwrap_or(false);
                    if non_empty {
                        return STATUS_DIRECTORY_NOT_EMPTY;
                    }
                }
                f.delete_on_close.store(delete, Ordering::Relaxed);
                STATUS_SUCCESS
            }
            13 => STATUS_INFO_LENGTH_MISMATCH,
            FILE_MODE_INFORMATION if len >= 4 => STATUS_SUCCESS,
            FILE_MODE_INFORMATION => STATUS_INFO_LENGTH_MISMATCH,
            19 if len >= 8 => STATUS_SUCCESS, // FileAllocationInformation
            19 => STATUS_INFO_LENGTH_MISMATCH,
            20 if len >= 8 => {
                // FileEndOfFileInformation
                let size = teb::get::<i64>(p, 0).max(0) as u64;
                if f.is_dir {
                    STATUS_INVALID_PARAMETER
                } else {
                    match os_sys::ftruncate(f.fd, size) {
                        Ok(()) => STATUS_SUCCESS,
                        Err(e) => errno_to_status(e),
                    }
                }
            }
            20 => STATUS_INFO_LENGTH_MISMATCH,
            _ => return STATUS_INVALID_INFO_CLASS,
        }
    };
    iosb(io, status, 0);
    status
}

// ---- file attributes and volume information ----------------------------------

fn object_path(oa: u64) -> Result<String, NtStatus> {
    // SAFETY: the caller's OBJECT_ATTRIBUTES.
    let name = unsafe { object_name(oa) }.ok_or(STATUS_INVALID_PARAMETER)?;
    if name.is_empty() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    Ok(name)
}

fn stat_object(oa: u64) -> Result<fernt_abi::FileStat, NtStatus> {
    let name = object_path(oa)?;
    match kernel32::locate(&name) {
        Ok((p, true)) => os_sys::stat(&p).map_err(errno_to_status),
        Ok((_, false)) => Err(STATUS_OBJECT_NAME_NOT_FOUND),
        Err(e) => Err(win32_to_status(e)),
    }
}

extern "win64" fn NtQueryAttributesFile(oa: u64, out: *mut u8) -> NtStatus {
    if out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let s = match stat_object(oa) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let p = out as u64;
    // SAFETY: the caller's FILE_BASIC_INFORMATION (40 bytes).
    unsafe {
        teb::put(p, 0, kernel32::filetime(s.ctime_ns));
        teb::put(p, 8, kernel32::filetime(s.atime_ns));
        teb::put(p, 16, kernel32::filetime(s.mtime_ns));
        teb::put(p, 24, kernel32::filetime(s.ctime_ns));
        teb::put(p, 32, kernel32::attributes(&s));
    }
    STATUS_SUCCESS
}

extern "win64" fn NtQueryFullAttributesFile(oa: u64, out: *mut u8) -> NtStatus {
    if out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let s = match stat_object(oa) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let p = out as u64;
    // SAFETY: the caller's FILE_NETWORK_OPEN_INFORMATION (56 bytes).
    unsafe {
        core::ptr::write_bytes(out, 0, 56);
        teb::put(p, 0, kernel32::filetime(s.ctime_ns));
        teb::put(p, 8, kernel32::filetime(s.atime_ns));
        teb::put(p, 16, kernel32::filetime(s.mtime_ns));
        teb::put(p, 24, kernel32::filetime(s.ctime_ns));
        teb::put(p, 32, s.blocks * 512);
        teb::put(p, 40, s.size);
        teb::put(p, 48, kernel32::attributes(&s));
    }
    STATUS_SUCCESS
}

extern "win64" fn NtQueryVolumeInformationFile(h: u64, io: u64, out: *mut u8, len: u32, class: u32) -> NtStatus {
    if out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let f = match objects::get(h) {
        Some(Object::File(f)) => Some(f),
        Some(Object::Pipe(_)) => None,
        _ => return STATUS_INVALID_HANDLE,
    };
    if f.is_none() && class != 2 {
        let s = STATUS_INVALID_HANDLE;
        iosb(io, s, 0);
        return s;
    }
    let p = out as u64;
    let status = match class {
        0 => {
            // FileFsVolumeInformation
            let label: Vec<u16> = "FerNT".encode_utf16().collect();
            let need = 18 + label.len() * 2;
            if (len as usize) < need {
                let s = STATUS_INFO_LENGTH_MISMATCH;
                iosb(io, s, 0);
                return s;
            }
            let serial = f.as_ref().map_or(0x1234_5678, |f| f.key.0 as u32) ^ 0x5A5A_0000;
            // SAFETY: buffer checked above.
            unsafe {
                core::ptr::write_bytes(out, 0, need);
                teb::put(p, 0, 0u64); // VolumeCreationTime
                teb::put(p, 8, serial);
                teb::put(p, 12, (label.len() * 2) as u32);
                *out.add(16) = 0; // SupportsObjects
                for (i, u) in label.iter().enumerate() {
                    core::ptr::write_unaligned((out.add(18 + i * 2)) as *mut u16, *u);
                }
            }
            iosb(io, STATUS_SUCCESS, need as u64);
            STATUS_SUCCESS
        }
        1 | 4 => {
            // FileFsSizeInformation / FileFsFullSizeInformation
            let need = if class == 1 { 24 } else { 32 };
            if (len as usize) < need {
                let s = STATUS_INFO_LENGTH_MISMATCH;
                iosb(io, s, 0);
                return s;
            }
            let path = f.as_ref().map(|f| f.path.clone()).unwrap_or_else(|| String::from("/"));
            let (total, free, block) = match os_sys::statfs(&path) {
                Ok(s) => (s.total_blocks, s.free_blocks, s.block_size.max(1)),
                Err(_) => (0, 0, 512),
            };
            let sectors = (block / 512).max(1);
            // SAFETY: buffer checked above.
            unsafe {
                core::ptr::write_bytes(out, 0, need);
                teb::put(p, 0, total);
                teb::put(p, 8, free);
                if class == 4 {
                    teb::put(p, 16, free);
                    teb::put(p, 24, sectors as u32);
                    teb::put(p, 28, 512u32);
                } else {
                    teb::put(p, 16, sectors as u32);
                    teb::put(p, 20, 512u32);
                }
            }
            iosb(io, STATUS_SUCCESS, need as u64);
            STATUS_SUCCESS
        }
        2 => {
            // FileFsDeviceInformation
            if len < 8 {
                let s = STATUS_INFO_LENGTH_MISMATCH;
                iosb(io, s, 0);
                return s;
            }
            let (device, chars) = if f.is_some() {
                (7u32, 0x20u32) // FILE_DEVICE_DISK, FILE_DEVICE_IS_MOUNTED
            } else {
                (17u32, 0u32) // FILE_DEVICE_NAMED_PIPE
            };
            // SAFETY: 8-byte structure checked above.
            unsafe {
                teb::put(p, 0, device);
                teb::put(p, 4, chars);
            }
            iosb(io, STATUS_SUCCESS, 8);
            STATUS_SUCCESS
        }
        3 => {
            // FileFsAttributeInformation
            if len < 12 {
                let s = STATUS_INFO_LENGTH_MISMATCH;
                iosb(io, s, 0);
                return s;
            }
            let path = f.as_ref().map(|f| f.path.clone()).unwrap_or_else(|| String::from("/"));
            let name = match os_sys::statfs(&path) {
                Ok(s) => String::from(fernt_abi::ipc::field_str(&s.fstype)).to_ascii_uppercase(),
                Err(_) => String::from("NTFS"),
            };
            let name = if name.is_empty() { String::from("NTFS") } else { name };
            let units: Vec<u16> = name.encode_utf16().collect();
            let need = 12 + units.len() * 2;
            if (len as usize) < need {
                let s = STATUS_INFO_LENGTH_MISMATCH;
                iosb(io, s, 0);
                return s;
            }
            // SAFETY: buffer checked above.
            unsafe {
                core::ptr::write_bytes(out, 0, need);
                teb::put(p, 0, 0x0000_000fu32); // case-sensitive, unicode, persistent ACLs, named streams
                teb::put(p, 4, 255u32);
                teb::put(p, 8, (units.len() * 2) as u32);
                core::ptr::copy_nonoverlapping(units.as_ptr() as *const u8, out.add(12), units.len() * 2);
            }
            iosb(io, STATUS_SUCCESS, need as u64);
            STATUS_SUCCESS
        }
        _ => {
            let s = STATUS_INVALID_INFO_CLASS;
            iosb(io, s, 0);
            return s;
        }
    };
    status
}

fn match_wildcard(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.chars().map(|c| c.to_ascii_lowercase()).collect();
    let n: Vec<char> = name.chars().map(|c| c.to_ascii_lowercase()).collect();
    let (mut pi, mut ni) = (0usize, 0usize);
    let (mut star, mut mark) = (None::<usize>, 0usize);
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ni;
            pi += 1;
        } else if let Some(sp) = star {
            pi = sp + 1;
            mark += 1;
            ni = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

extern "win64" fn NtQueryDirectoryFile(
    h: u64,
    _event: u64,
    _apc: u64,
    _ctx: u64,
    io: u64,
    out: *mut u8,
    len: u32,
    class: u32,
    single: u8,
    pattern: u64,
    restart: u8,
) -> NtStatus {
    let f = match objects::file(h) {
        Ok(f) => f,
        Err(_) => return STATUS_INVALID_HANDLE,
    };
    if !f.is_dir {
        return STATUS_NOT_A_DIRECTORY;
    }
    if out.is_null() && len != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    if !matches!(class, 1 | 2 | 3 | 12) {
        return STATUS_INVALID_INFO_CLASS;
    }
    let pat = if pattern == 0 {
        String::from("*")
    } else {
        // SAFETY: the caller's UNICODE_STRING.
        unsafe { unicode(pattern) }.unwrap_or_else(|| String::from("*"))
    };
    let pat = if pat.is_empty() { String::from("*") } else { pat };
    let dir = f.path.clone();
    let mut rows: Vec<(String, fernt_abi::FileStat)> = Vec::new();
    if !crate::path::is_drive_root(&dir) {
        let parent = dir.rsplit_once('/').map_or("/", |(p, _)| if p.is_empty() { "/" } else { p });
        for (name, at) in [(".", dir.as_str()), ("..", parent)] {
            if match_wildcard(&pat, name) {
                if let Ok(st) = os_sys::lstat(at) {
                    rows.push((String::from(name), st));
                }
            }
        }
    }
    match os_std::fs::read_dir(&dir) {
        Ok(rd) => {
            for entry in rd {
                let name = entry.file_name();
                if match_wildcard(&pat, name) {
                    if let Ok(st) = os_sys::lstat(&alloc::format!("{dir}/{name}")) {
                        rows.push((String::from(name), st));
                    }
                }
            }
        }
        Err(_) => return STATUS_OBJECT_PATH_NOT_FOUND,
    }
    let mut cursors = DIRECTORY_CURSORS.lock().unwrap();
    let cursor = if restart != 0 { 0 } else { *cursors.get(&h).unwrap_or(&0) };
    if cursor >= rows.len() {
        cursors.insert(h, rows.len());
        let s = if cursor == 0 { STATUS_NO_SUCH_FILE } else { STATUS_NO_MORE_FILES };
        iosb(io, s, 0);
        return s;
    }
    let mut entries: Vec<Vec<u8>> = Vec::new();
    let mut used = 0usize;
    let mut idx = cursor;
    while idx < rows.len() && entries.len() < if single != 0 { 1 } else { usize::MAX } {
        let (name, st) = &rows[idx];
        let units: Vec<u16> = name.encode_utf16().collect();
        let name_bytes = units.len() * 2;
        let header = match class {
            1 => 64,
            2 => 68,
            3 => 94,
            _ => 12,
        };
        let mut total = (header + name_bytes + 7) & !7;
        if total == 0 {
            total = 8;
        }
        if entries.is_empty() && total > len as usize {
            let s = STATUS_INFO_LENGTH_MISMATCH;
            iosb(io, s, 0);
            return s;
        }
        if used + total > len as usize {
            break;
        }
        let mut e = alloc::vec![0u8; total];
        let attrs = kernel32::attributes(st);
        match class {
            12 => {
                e[8..12].copy_from_slice(&(name_bytes as u32).to_le_bytes());
                for (k, u) in units.iter().enumerate() {
                    e[12 + k * 2..14 + k * 2].copy_from_slice(&u.to_le_bytes());
                }
            }
            _ => {
                e[4..8].copy_from_slice(&0u32.to_le_bytes()); // FileIndex
                e[8..16].copy_from_slice(&kernel32::filetime(st.ctime_ns).to_le_bytes());
                e[16..24].copy_from_slice(&kernel32::filetime(st.atime_ns).to_le_bytes());
                e[24..32].copy_from_slice(&kernel32::filetime(st.mtime_ns).to_le_bytes());
                e[32..40].copy_from_slice(&kernel32::filetime(st.ctime_ns).to_le_bytes());
                e[40..48].copy_from_slice(&st.size.to_le_bytes());
                e[48..56].copy_from_slice(&(st.blocks * 512).to_le_bytes());
                e[56..60].copy_from_slice(&attrs.to_le_bytes());
                e[60..64].copy_from_slice(&(name_bytes as u32).to_le_bytes());
                if class == 2 || class == 3 {
                    e[64..68].copy_from_slice(&0u32.to_le_bytes()); // EaSize
                }
                if class == 3 {
                    e[68] = 0; // ShortNameLength
                }
                for (k, u) in units.iter().enumerate() {
                    let off = match class {
                        1 => 64,
                        2 => 68,
                        _ => 94,
                    } + k * 2;
                    e[off..off + 2].copy_from_slice(&u.to_le_bytes());
                }
            }
        }
        if let Some(prev) = entries.last_mut() {
            let off = prev.len() as u32;
            prev[0..4].copy_from_slice(&off.to_le_bytes());
        }
        used += e.len();
        entries.push(e);
        idx += 1;
    }
    cursors.insert(h, idx);
    let mut at = 0usize;
    for e in &entries {
        // SAFETY: entries fit in the caller's buffer of len bytes.
        unsafe { core::ptr::copy_nonoverlapping(e.as_ptr(), out.add(at), e.len()) };
        at += e.len();
    }
    iosb(io, STATUS_SUCCESS, at as u64);
    STATUS_SUCCESS
}

extern "win64" fn NtClose(h: u64) -> NtStatus {
    DIRECTORY_CURSORS.lock().unwrap().remove(&h);
    if objects::close(h) || crate::registry::close_key(h) {
        STATUS_SUCCESS
    } else {
        STATUS_INVALID_HANDLE
    }
}

/// Sections of the page file or of a file handle (mapping.rs). Names in
/// the object attributes are not read: NT sections here are unnamed.
const STATUS_SECTION_NOT_IMAGE: NtStatus = 0xC000_0049;
const SEC_FILE: u32 = 0x80_0000;
const SEC_COMMIT: u32 = 0x800_0000;

/// SectionBasicInformation (0): base address (none: sections are not
/// based), allocation attributes and size (24 bytes). Sections here are
/// never images (SectionImageInformation fails as for a data section).
extern "win64" fn NtQuerySection(h: u64, class: u32, out: *mut u8, len: u32, ret: *mut u32) -> NtStatus {
    let Some(Object::Section(s)) = objects::get(h) else { return STATUS_INVALID_HANDLE };
    match class {
        0 => {
            if (len as usize) < 24 || out.is_null() {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: the caller's SECTION_BASIC_INFORMATION.
            unsafe {
                core::ptr::write_bytes(out, 0, 24);
                teb::put(out as u64, 8, if s.file.is_some() { SEC_FILE } else { SEC_COMMIT });
                teb::put(out as u64, 16, s.size);
            }
            if !ret.is_null() {
                // SAFETY: the caller's out pointer.
                unsafe { *ret = 24 };
            }
            0
        }
        1 => STATUS_SECTION_NOT_IMAGE,
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

extern "win64" fn NtCreateSection(
    out: *mut u64,
    _access: u32,
    oa: u64,
    size: *const i64,
    protect: u32,
    attrs: u32,
    file: u64,
) -> NtStatus {
    if out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let size = byte_offset(size).unwrap_or(0);
    let name = if oa != 0 {
        // SAFETY: caller's OBJECT_ATTRIBUTES.
        unsafe { nt_object_name(oa) }
    } else {
        None
    };
    match mapping::create((file != 0).then_some(file), protect | (attrs & !0xFF), size, name) {
        Ok((h, _)) => {
            // SAFETY: the caller's out pointer.
            unsafe { *out = h };
            STATUS_SUCCESS
        }
        Err(s) => s,
    }
}

extern "win64" fn NtOpenSection(out: *mut u64, _access: u32, oa: u64) -> NtStatus {
    if out.is_null() || oa == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller's OBJECT_ATTRIBUTES.
    let Some(name) = (unsafe { nt_object_name(oa) }) else { return STATUS_INVALID_PARAMETER };
    let existing = match objects::find_named(&name) {
        Some(Object::Section(s)) => Some(objects::insert(Object::Section(s))),
        Some(_) => return STATUS_OBJECT_TYPE_MISMATCH,
        None => crate::namespace::open(&name, crate::namespace::Kind::Section),
    };
    match existing {
        Some(h) => {
            // SAFETY: the caller's out pointer.
            unsafe { *out = h };
            STATUS_SUCCESS
        }
        None => {
            if crate::namespace::taken_by_other_kind(&name, crate::namespace::Kind::Section) {
                STATUS_OBJECT_TYPE_MISMATCH
            } else {
                STATUS_OBJECT_NAME_NOT_FOUND
            }
        }
    }
}

extern "win64" fn NtMapViewOfSection(
    section: u64,
    process: u64,
    base: *mut u64,
    _zero_bits: u64,
    _commit: usize,
    offset: *const i64,
    view_size: *mut usize,
    _inherit: u32,
    _kind: u32,
    protect: u32,
) -> NtStatus {
    if process != objects::CURRENT_PROCESS {
        return STATUS_NOT_SUPPORTED;
    }
    // SAFETY: the caller's in/out pointers.
    if !base.is_null() && unsafe { *base } != 0 {
        return STATUS_NOT_SUPPORTED; // placement at a chosen address
    }
    let access = match protect & 0xFF {
        mem::PAGE_READWRITE => mapping::FILE_MAP_WRITE | mapping::FILE_MAP_READ,
        mem::PAGE_WRITECOPY => mapping::FILE_MAP_COPY,
        mem::PAGE_EXECUTE_READ => mapping::FILE_MAP_EXECUTE | mapping::FILE_MAP_READ,
        _ => mapping::FILE_MAP_READ,
    };
    // SAFETY: as above.
    let len = if view_size.is_null() { 0 } else { (unsafe { *view_size }) as u64 };
    match mapping::map(section, access, byte_offset(offset).unwrap_or(0), len) {
        Ok((p, size)) => {
            // SAFETY: the caller's in/out pointers.
            unsafe {
                *base = p;
                if !view_size.is_null() {
                    *view_size = size as usize;
                }
            }
            STATUS_SUCCESS
        }
        Err(s) => s,
    }
}

extern "win64" fn NtUnmapViewOfSection(process: u64, base: u64) -> NtStatus {
    if process != objects::CURRENT_PROCESS {
        return STATUS_NOT_SUPPORTED;
    }
    match mapping::unmap(base) {
        Ok(()) => STATUS_SUCCESS,
        Err(s) => s,
    }
}

extern "win64" fn NtAllocateVirtualMemory(
    process: u64,
    base: *mut u64,
    _zero_bits: u64,
    size: *mut usize,
    kind: u32,
    protect: u32,
) -> NtStatus {
    if process != objects::CURRENT_PROCESS || base.is_null() || size.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: the caller's in/out pointers.
    unsafe {
        match mem::virtual_alloc(*base, *size, kind, protect) {
            Ok(b) => {
                *base = b;
                *size = (*size).next_multiple_of(mem::PAGE);
                STATUS_SUCCESS
            }
            Err(s) => s,
        }
    }
}

extern "win64" fn NtFreeVirtualMemory(process: u64, base: *mut u64, size: *mut usize, kind: u32) -> NtStatus {
    if process != objects::CURRENT_PROCESS || base.is_null() || size.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: the caller's pointers.
    unsafe { mem::virtual_free(*base, *size, kind).err().unwrap_or(STATUS_SUCCESS) }
}

extern "win64" fn NtProtectVirtualMemory(
    process: u64,
    base: *mut u64,
    size: *mut usize,
    protect: u32,
    old: *mut u32,
) -> NtStatus {
    if process != objects::CURRENT_PROCESS || base.is_null() || size.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: the caller's pointers.
    unsafe {
        match mem::virtual_protect(*base, *size, protect) {
            Ok(o) => {
                if !old.is_null() {
                    *old = o;
                }
                STATUS_SUCCESS
            }
            Err(s) => s,
        }
    }
}

extern "win64" fn NtQueryVirtualMemory(
    process: u64,
    addr: u64,
    class: u32,
    out: *mut u8,
    len: usize,
    ret: *mut usize,
) -> NtStatus {
    if process != objects::CURRENT_PROCESS {
        return STATUS_NOT_SUPPORTED;
    }
    match class {
        0 => {
            if out.is_null() || len < 48 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            match mem::virtual_query(addr) {
                Some(i) => {
                    kernel32::write_mbi(out, &i);
                    if !ret.is_null() {
                        // SAFETY: the caller's out pointer.
                        unsafe { *ret = 48 };
                    }
                    STATUS_SUCCESS
                }
                None => STATUS_INVALID_PARAMETER,
            }
        }
        2 => {
            // MemoryMappedFilenameInformation: UNICODE_STRING + NT path
            // of the image containing the address.
            if mem::virtual_query(addr).is_none() {
                return STATUS_INVALID_PARAMETER;
            }
            let Some((base, _)) = loader::image_containing(addr) else {
                return STATUS_ACCESS_DENIED;
            };
            let Some(m) = loader::modules().into_iter().find(|m| m.base == base) else {
                return STATUS_UNSUCCESSFUL;
            };
            let text = crate::path::nt_path(&m.path);
            let units: Vec<u16> = text.encode_utf16().collect();
            let bytes = units.len() * 2;
            let need = 16 + bytes + 2;
            if !ret.is_null() {
                // SAFETY: caller's out pointer.
                unsafe { *ret = need };
            }
            if out.is_null() || len < need {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: caller's buffer of len bytes (checked).
            unsafe {
                core::ptr::write_bytes(out, 0, need);
                core::ptr::write_unaligned(out as *mut u16, bytes as u16);
                core::ptr::write_unaligned((out as *mut u16).add(1), (bytes + 2) as u16);
                core::ptr::write_unaligned(out.add(8) as *mut u64, out as u64 + 16);
                core::ptr::copy_nonoverlapping(units.as_ptr() as *const u8, out.add(16), bytes);
                core::ptr::write_unaligned(out.add(16 + bytes) as *mut u16, 0);
            }
            STATUS_SUCCESS
        }
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

extern "win64" fn NtCreateThreadEx(
    out: *mut u64,
    _access: u32,
    _oa: u64,
    process: u64,
    start: u64,
    arg: u64,
    flags: u32,
    _zero_bits: usize,
    _stack_commit: usize,
    stack_reserve: usize,
    _attrs: u64,
) -> NtStatus {
    if process != objects::CURRENT_PROCESS || start == 0 || out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let size = kernel32::stack_reserve(stack_reserve, true);
    match kernel32::spawn_thread(start, arg, size, flags & 1 != 0) {
        Ok(t) => {
            // SAFETY: the caller's out pointer.
            unsafe { *out = objects::insert(Object::Thread(t)) };
            STATUS_SUCCESS
        }
        Err(_) => STATUS_NO_MEMORY,
    }
}

/// Timeouts: negative = relative, in 100 ns units; NULL = forever.
pub(crate) fn timeout_ms(t: *const i64) -> Result<u32, NtStatus> {
    if t.is_null() {
        return Ok(objects::INFINITE);
    }
    // SAFETY: the caller's LARGE_INTEGER.
    let v = unsafe { *t };
    let units = if v > 0 {
        let ns = os_sys::clock(fernt_abi::CLOCK_REALTIME).map_err(errno_to_status)? as i64;
        (v as u64).saturating_sub(kernel32::filetime(ns))
    } else {
        v.unsigned_abs()
    };
    Ok(units.div_ceil(10_000).min(objects::INFINITE as u64 - 1) as u32)
}

extern "win64" fn NtWaitForSingleObject(h: u64, alertable: u8, timeout: *const i64) -> NtStatus {
    let ms = match timeout_ms(timeout) {
        Ok(ms) => ms,
        Err(s) => return s,
    };
    let r = if alertable != 0 {
        // STATUS_USER_APC has WAIT_IO_COMPLETION's value.
        Ok(crate::apc::alertable_wait(ms, objects::WAIT_TIMEOUT, |slice| {
            objects::wait(&[h], false, slice).unwrap_or(objects::WAIT_FAILED)
        }))
        .and_then(|r| if r == objects::WAIT_FAILED { Err(()) } else { Ok(r) })
    } else {
        objects::wait(&[h], false, ms).map_err(|_| ())
    };
    match r {
        Ok(objects::WAIT_TIMEOUT) => STATUS_TIMEOUT,
        Ok(r) => r,
        Err(_) => STATUS_INVALID_HANDLE,
    }
}

extern "win64" fn NtDelayExecution(alertable: u8, interval: *const i64) -> NtStatus {
    if alertable != 0 {
        let ms = match timeout_ms(interval) {
            Ok(ms) => ms,
            Err(s) => return s,
        };
        return crate::apc::alertable_wait(ms, STATUS_SUCCESS, |slice| {
            os_std::thread::sleep(core::time::Duration::from_millis(slice as u64));
            STATUS_SUCCESS
        });
    }
    match timeout_ms(interval) {
        Ok(objects::INFINITE) => loop {
            os_std::thread::sleep(core::time::Duration::from_secs(3600));
        },
        Ok(0) => os_std::thread::yield_now(),
        Ok(ms) => os_std::thread::sleep(core::time::Duration::from_millis(ms as u64)),
        Err(s) => return s,
    }
    STATUS_SUCCESS
}

const PROCESS_BASIC_INFORMATION: u32 = 0;

fn put_ret(ret: *mut u32, n: u32) {
    if !ret.is_null() {
        // SAFETY: the caller's out pointer.
        unsafe { *ret = n };
    }
}

unsafe fn wide_z_units(p: u64) -> Vec<u16> {
    let mut out = Vec::new();
    if p == 0 {
        return out;
    }
    for i in 0..(1usize << 16) {
        // SAFETY: a NUL-terminated UTF-16 string from the caller/process state.
        let u = unsafe { core::ptr::read_unaligned((p + i as u64 * 2) as *const u16) };
        if u == 0 {
            break;
        }
        out.push(u);
    }
    out
}

fn write_unicode_buffer(out: *mut u8, len: u32, ret: *mut u32, text: &str) -> NtStatus {
    let units: Vec<u16> = text.encode_utf16().collect();
    let bytes = units.len() * 2;
    let need = 16 + bytes + 2;
    put_ret(ret, need as u32);
    if out.is_null() || (len as usize) < need {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    // SAFETY: the caller's buffer of len bytes (checked).
    unsafe {
        core::ptr::write_bytes(out, 0, need);
        core::ptr::write_unaligned(out as *mut u16, bytes as u16);
        core::ptr::write_unaligned((out as *mut u16).add(1), (bytes + 2) as u16);
        core::ptr::write_unaligned((out.add(8)) as *mut u64, out as u64 + 16);
        core::ptr::copy_nonoverlapping(units.as_ptr() as *const u8, out.add(16), bytes);
        core::ptr::write_unaligned((out.add(16 + bytes)) as *mut u16, 0);
    }
    STATUS_SUCCESS
}

fn own_process(process: u64) -> Option<bool> {
    if process == objects::CURRENT_PROCESS {
        return Some(true);
    }
    match crate::process::handle_pid(process) {
        Some(pid) if pid == kernel32::pid() => Some(true),
        Some(_) => Some(false),
        None => None,
    }
}

extern "win64" fn NtQueryInformationProcess(
    process: u64,
    class: u32,
    out: *mut u8,
    len: u32,
    ret: *mut u32,
) -> NtStatus {
    let Some(own) = own_process(process) else { return STATUS_INVALID_HANDLE };
    if !own {
        return STATUS_NOT_SUPPORTED;
    }
    let pid = kernel32::pid();
    let o = out as u64;
    match class {
        PROCESS_BASIC_INFORMATION => {
            if out.is_null() || len < 48 {
                put_ret(ret, 48);
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: PROCESS_BASIC_INFORMATION is 48 bytes (checked).
            unsafe {
                core::ptr::write_bytes(out, 0, 48);
                teb::put(o, 0, 259u64); // ExitStatus: STILL_ACTIVE
                teb::put(o, 8, teb::peb());
                teb::put(o, 16, 1u64); // affinity
                teb::put(o, 24, 8u64); // base priority
                teb::put(o, 32, pid);
            }
            put_ret(ret, 48);
            STATUS_SUCCESS
        }
        2 => {
            // ProcessIoCounters: six zero counters.
            if out.is_null() || len < 48 {
                put_ret(ret, 48);
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: the caller's 48-byte structure.
            unsafe { core::ptr::write_bytes(out, 0, 48) };
            put_ret(ret, 48);
            STATUS_SUCCESS
        }
        3 => {
            // ProcessVmCounters (11 SIZE_Ts).
            if out.is_null() || len < 88 {
                put_ret(ret, 88);
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let bytes = crate::procinfo::process_info(pid).map(|i| i.frames.saturating_mul(4096)).unwrap_or(0);
            // SAFETY: the caller's 88-byte structure.
            unsafe {
                core::ptr::write_bytes(out, 0, 88);
                teb::put(o, 0, bytes); // PeakVirtualSize
                teb::put(o, 8, bytes); // VirtualSize
                teb::put(o, 32, bytes); // PeakWorkingSetSize
                teb::put(o, 40, bytes); // WorkingSetSize
                teb::put(o, 72, bytes); // PagefileUsage
                teb::put(o, 80, bytes); // PeakPagefileUsage
            }
            put_ret(ret, 88);
            STATUS_SUCCESS
        }
        4 => {
            // ProcessTimes: CreationTime, ExitTime, KernelTime, UserTime.
            if out.is_null() || len < 32 {
                put_ret(ret, 32);
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let info = crate::procinfo::process_info(pid);
            let ticks = info.as_ref().map_or(0, |i| i.cpu_ticks);
            // SAFETY: the caller's 32-byte structure.
            unsafe {
                core::ptr::write_bytes(out, 0, 32);
                teb::put(o, 0, kernel32::filetime(crate::sysext::process_start_ns() as i64));
                teb::put(o, 24, ticks.saturating_mul(10_000));
            }
            put_ret(ret, 32);
            STATUS_SUCCESS
        }
        7 => {
            // ProcessDebugPort: 0 when not debugged.
            if out.is_null() || len < 8 {
                put_ret(ret, 8);
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: caller's ULONG_PTR.
            unsafe { core::ptr::write_unaligned(out as *mut u64, 0) };
            put_ret(ret, 8);
            STATUS_SUCCESS
        }
        12 => {
            // ProcessDefaultHardErrorMode
            if out.is_null() || len < 4 {
                put_ret(ret, 4);
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: caller's ULONG.
            unsafe { core::ptr::write_unaligned(out as *mut u32, 0) };
            put_ret(ret, 4);
            STATUS_SUCCESS
        }
        18 | 33 => {
            // ProcessPriorityClass (NORMAL_PRIORITY_CLASS), ProcessIoPriority (normal).
            if out.is_null() || len < 4 {
                put_ret(ret, 4);
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let v = if class == 18 { 0x20u32 } else { 2u32 };
            // SAFETY: caller's ULONG.
            unsafe { core::ptr::write_unaligned(out as *mut u32, v) };
            put_ret(ret, 4);
            STATUS_SUCCESS
        }
        20 => {
            // ProcessHandleCount
            if out.is_null() || len < 4 {
                put_ret(ret, 4);
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: caller's ULONG.
            unsafe { core::ptr::write_unaligned(out as *mut u32, objects::count() as u32) };
            put_ret(ret, 4);
            STATUS_SUCCESS
        }
        21 => {
            // ProcessAffinityMask
            if out.is_null() || len < 8 {
                put_ret(ret, 8);
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let count = os_sys::cpu_info().map_or(1u32, |(c, _)| c).clamp(1, 64);
            let mask = if count >= 64 { u64::MAX } else { (1u64 << count) - 1 };
            // SAFETY: caller's KAFFINITY.
            unsafe { core::ptr::write_unaligned(out as *mut u64, mask) };
            put_ret(ret, 8);
            STATUS_SUCCESS
        }
        22 | 24 => {
            // ProcessPriorityBoost, ProcessSessionInformation
            if out.is_null() || len < 4 {
                put_ret(ret, 4);
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let v = if class == 24 { 1u32 } else { 0u32 };
            // SAFETY: caller's ULONG.
            unsafe { core::ptr::write_unaligned(out as *mut u32, v) };
            put_ret(ret, 4);
            STATUS_SUCCESS
        }
        26 => {
            // ProcessWow64Information
            if out.is_null() || len < 8 {
                put_ret(ret, 8);
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: caller's ULONG_PTR.
            unsafe { core::ptr::write_unaligned(out as *mut u64, 0) };
            put_ret(ret, 8);
            STATUS_SUCCESS
        }
        27 | 43 => {
            // ProcessImageFileName (NT path) / ProcessImageFileNameWin32.
            let Some(name) = kernel32::module_name(0) else { return STATUS_UNSUCCESSFUL };
            let text = if class == 27 { crate::path::nt_path(&name) } else { name };
            write_unicode_buffer(out, len, ret, &text)
        }
        29 | 34 => {
            // ProcessBreakOnTermination / ProcessExecuteFlags
            if out.is_null() || len < 4 {
                put_ret(ret, 4);
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: caller's ULONG.
            unsafe { core::ptr::write_unaligned(out as *mut u32, 0) };
            put_ret(ret, 4);
            STATUS_SUCCESS
        }
        30 => {
            // ProcessDebugObjectHandle: no debug object.
            if out.is_null() || len < 8 {
                put_ret(ret, 8);
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: caller's HANDLE.
            unsafe { core::ptr::write_unaligned(out as *mut u64, 0) };
            put_ret(ret, 8);
            STATUS_PORT_NOT_SET
        }
        31 => {
            // ProcessDebugFlags: 1 (NoDebugInherit) when not debugged.
            if out.is_null() || len < 4 {
                put_ret(ret, 4);
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: caller's ULONG.
            unsafe { core::ptr::write_unaligned(out as *mut u32, 1) };
            put_ret(ret, 4);
            STATUS_SUCCESS
        }
        36 => {
            // ProcessCookie
            if out.is_null() || len < 4 {
                put_ret(ret, 4);
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let cookie = crate::rtl::EncodePointer(0x1234_5678) as u32 ^ pid as u32;
            // SAFETY: caller's ULONG.
            unsafe { core::ptr::write_unaligned(out as *mut u32, cookie) };
            put_ret(ret, 4);
            STATUS_SUCCESS
        }
        40 => {
            // ProcessInstrumentationCallback: report none.
            if out.is_null() || len < 16 {
                put_ret(ret, 16);
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: caller's PROCESS_INSTRUMENTATION_CALLBACK_INFORMATION.
            unsafe { core::ptr::write_bytes(out, 0, 16) };
            put_ret(ret, 16);
            STATUS_SUCCESS
        }
        60 => {
            // ProcessCommandLineInformation
            let cmd_ptr = kernel32::with_process(|p| p.command_line_w);
            // SAFETY: process command line is a NUL-terminated UTF-16 string.
            let units = unsafe { wide_z_units(cmd_ptr) };
            let text = String::from_utf16_lossy(&units);
            write_unicode_buffer(out, len, ret, &text)
        }
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

const PROCESS_PRIORITY_CLASS_IDLE: u32 = 0x40;
const PROCESS_PRIORITY_CLASS_NORMAL: u32 = 0x20;
const PROCESS_PRIORITY_CLASS_HIGH: u32 = 0x80;
const PROCESS_PRIORITY_CLASS_REALTIME: u32 = 0x100;
const PROCESS_PRIORITY_CLASS_BELOW_NORMAL: u32 = 0x4000;
const PROCESS_PRIORITY_CLASS_ABOVE_NORMAL: u32 = 0x8000;

extern "win64" fn NtSetInformationProcess(process: u64, class: u32, info: *mut u8, len: u32) -> NtStatus {
    let Some(own) = own_process(process) else { return STATUS_INVALID_HANDLE };
    if !own {
        return STATUS_ACCESS_DENIED;
    }
    if info.is_null() && len != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let p = info as u64;
    match class {
        18 => {
            if len < 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: caller's ULONG priority class.
            let v = unsafe { core::ptr::read_unaligned(info as *const u32) };
            if matches!(
                v,
                PROCESS_PRIORITY_CLASS_IDLE
                    | PROCESS_PRIORITY_CLASS_NORMAL
                    | PROCESS_PRIORITY_CLASS_HIGH
                    | PROCESS_PRIORITY_CLASS_REALTIME
                    | PROCESS_PRIORITY_CLASS_BELOW_NORMAL
                    | PROCESS_PRIORITY_CLASS_ABOVE_NORMAL
            ) {
                STATUS_SUCCESS
            } else {
                STATUS_INVALID_PARAMETER
            }
        }
        21 => {
            if len < 8 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: caller's KAFFINITY.
            let mask = unsafe { core::ptr::read_unaligned(info as *const u64) };
            if mask == 0 {
                return STATUS_INVALID_PARAMETER;
            }
            // Best effort: apply to the calling thread.
            match os_sys::thread_affinity(0, mask) {
                Ok(_) => STATUS_SUCCESS,
                Err(_) => STATUS_SUCCESS,
            }
        }
        29 | 34 | 48 => {
            if len < 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            STATUS_SUCCESS
        }
        40 => {
            if len < 16 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: caller's PROCESS_INSTRUMENTATION_CALLBACK_INFORMATION.
            let callback = unsafe { core::ptr::read_unaligned((p + 8) as *const u64) };
            if callback == 0 {
                STATUS_SUCCESS
            } else {
                STATUS_NOT_SUPPORTED
            }
        }
        52 => {
            if len < 4 || info.is_null() {
                return STATUS_INVALID_PARAMETER;
            }
            STATUS_SUCCESS
        }
        12 => {
            if len < 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            STATUS_SUCCESS
        }
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

fn thread_id_of(h: u64) -> Option<u32> {
    if h == objects::CURRENT_THREAD {
        return Some(teb::current_tid() as u32);
    }
    match objects::get(h) {
        Some(Object::Thread(t)) => Some(t.tid.load(Ordering::SeqCst)),
        _ => None,
    }
}

extern "win64" fn NtSetInformationThread(h: u64, class: u32, info: *mut u8, len: u32) -> NtStatus {
    let Some(tid) = thread_id_of(h) else { return STATUS_INVALID_HANDLE };
    if class == 17 {
        // ThreadHideFromDebugger: success (we have no debugger to hide from).
        return if len <= 1 { STATUS_SUCCESS } else { STATUS_INFO_LENGTH_MISMATCH };
    }
    match class {
        2 => {
            // ThreadPriority
            if len < 4 || info.is_null() {
                return STATUS_INVALID_PARAMETER;
            }
            // SAFETY: caller's LONG priority.
            let prio = unsafe { core::ptr::read_unaligned(info as *const i32) };
            kernel32::apply_priority(tid as u64, prio);
            STATUS_SUCCESS
        }
        3 => {
            // ThreadAffinityMask
            if len < 8 || info.is_null() {
                return STATUS_INVALID_PARAMETER;
            }
            // SAFETY: caller's KAFFINITY.
            let mask = unsafe { core::ptr::read_unaligned(info as *const u64) };
            if mask == 0 {
                return STATUS_INVALID_PARAMETER;
            }
            match os_sys::thread_affinity(tid as u64, mask) {
                Ok(_) => STATUS_SUCCESS,
                Err(e) => errno_to_status(e),
            }
        }
        10 | 12 | 29 => {
            if len < 4 && class != 12 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            STATUS_SUCCESS
        }
        5 => STATUS_SUCCESS,  // ThreadImpersonationToken: no impersonation state
        38 => STATUS_SUCCESS, // ThreadNameInformation: accepted
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

extern "win64" fn NtOpenProcess(out: *mut u64, _access: u32, _oa: u64, client_id: *const u64) -> NtStatus {
    if out.is_null() || client_id.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller's CLIENT_ID { UniqueProcess, UniqueThread }.
    let pid = unsafe { core::ptr::read_unaligned(client_id) };
    let Some(proc) = crate::process::process_for_pid(pid) else { return STATUS_INVALID_CID };
    let h = objects::insert(Object::Process(proc));
    // SAFETY: caller's out pointer.
    unsafe { *out = h };
    STATUS_SUCCESS
}

extern "win64" fn NtOpenThread(out: *mut u64, _access: u32, _oa: u64, client_id: *const u64) -> NtStatus {
    if out.is_null() || client_id.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller's CLIENT_ID { UniqueProcess, UniqueThread }.
    let (pid, tid) = unsafe { (core::ptr::read_unaligned(client_id), core::ptr::read_unaligned(client_id.add(1))) };
    if pid != kernel32::pid() {
        return STATUS_NOT_SUPPORTED;
    }
    let Some(t) = kernel32::thread_object(tid as u32) else { return STATUS_INVALID_CID };
    let h = objects::insert(Object::Thread(t));
    // SAFETY: caller's out pointer.
    unsafe { *out = h };
    STATUS_SUCCESS
}

extern "win64" fn NtGetContextThread(h: u64, ctx: u64) -> NtStatus {
    if crate::unwind::GetThreadContext(h, ctx) != 0 {
        STATUS_SUCCESS
    } else {
        win32_to_status(teb::last_error())
    }
}

extern "win64" fn NtSetContextThread(h: u64, ctx: u64) -> NtStatus {
    if crate::unwind::SetThreadContext(h, ctx) != 0 {
        STATUS_SUCCESS
    } else {
        win32_to_status(teb::last_error())
    }
}

extern "win64" fn NtSuspendThread(h: u64, previous: *mut u32) -> NtStatus {
    let Some(tid) = thread_id_of(h) else { return STATUS_INVALID_HANDLE };
    let created = match objects::get(h) {
        Some(Object::Thread(t)) => {
            if t.done.load(Ordering::SeqCst) {
                return STATUS_ACCESS_DENIED;
            }
            t.suspended.load(Ordering::SeqCst) as u64
        }
        _ => 0,
    };
    match os_sys::thread_suspend(tid as u64, fernt_abi::suspend::SUSPEND) {
        Ok(prev) => {
            if !previous.is_null() {
                // SAFETY: caller's out pointer.
                unsafe { *previous = (prev + created) as u32 };
            }
            STATUS_SUCCESS
        }
        Err(e) => errno_to_status(e),
    }
}

extern "win64" fn NtResumeThread(h: u64, previous: *mut u32) -> NtStatus {
    let r = kernel32::ResumeThread(h);
    if r == u32::MAX {
        win32_to_status(teb::last_error())
    } else {
        if !previous.is_null() {
            // SAFETY: caller's out pointer.
            unsafe { *previous = r };
        }
        STATUS_SUCCESS
    }
}

extern "win64" fn NtWaitForMultipleObjects(
    count: u32,
    handles: *const u64,
    wait_type: u32,
    alertable: u8,
    timeout: *const i64,
) -> NtStatus {
    if handles.is_null() || count == 0 || count > 64 || wait_type > 1 {
        return STATUS_INVALID_PARAMETER;
    }
    let ms = match timeout_ms(timeout) {
        Ok(ms) => ms,
        Err(s) => return s,
    };
    let all = (wait_type == 1) as i32;
    let r = if alertable != 0 {
        crate::apc::alertable_wait(ms, objects::WAIT_TIMEOUT, |slice| {
            kernel32::WaitForMultipleObjectsEx(count, handles, all, slice, 0)
        })
    } else {
        kernel32::WaitForMultipleObjects(count, handles, all, ms)
    };
    match r {
        objects::WAIT_FAILED => win32_to_status(teb::last_error()),
        objects::WAIT_TIMEOUT => STATUS_TIMEOUT,
        other => other,
    }
}

extern "win64" fn NtTerminateProcess(process: u64, status: u32) -> NtStatus {
    if process == objects::CURRENT_PROCESS || process == 0 {
        kernel32::ExitProcess(status);
    }
    STATUS_ACCESS_DENIED
}

extern "win64" fn NtQuerySystemTime(out: *mut u64) -> NtStatus {
    if out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let ns = os_sys::clock(fernt_abi::CLOCK_REALTIME).unwrap_or(0) as i64;
    // SAFETY: the caller's LARGE_INTEGER.
    unsafe { *out = kernel32::filetime(ns) };
    STATUS_SUCCESS
}

/// The loader lock of LdrLockLoaderLock: (owner thread, depth). It
/// serialises callers that inspect the module list; winrun's own loading
/// has its own lock and needs no exclusion from them.
static LOADER_LOCK: os_std::sync::Mutex<(u64, u32)> = os_std::sync::Mutex::new((0, 0));
static LOADER_COOKIE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

/// LdrLockLoaderLock: LDR_LOCK_LOADER_LOCK_FLAG_TRY_ONLY (2) does not
/// wait; `state` is 1 when the lock was taken, 2 when it was busy.
extern "win64" fn LdrLockLoaderLock(flags: u32, state: *mut u32, cookie: *mut u64) -> NtStatus {
    if flags & !3 != 0 || (flags & 2 != 0 && state.is_null()) || cookie.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let me = os_sys::gettid();
    loop {
        {
            let mut l = LOADER_LOCK.lock().unwrap();
            if l.1 == 0 || l.0 == me {
                *l = (me, l.1 + 1);
                break;
            }
        }
        if flags & 2 != 0 {
            // SAFETY: the caller's out pointers.
            unsafe {
                *state = 2;
                *cookie = 0;
            }
            return STATUS_SUCCESS;
        }
        os_std::thread::sleep(core::time::Duration::from_millis(1));
    }
    // SAFETY: as above.
    unsafe {
        if !state.is_null() {
            *state = 1;
        }
        *cookie = LOADER_COOKIE.fetch_add(1, Ordering::Relaxed);
    }
    STATUS_SUCCESS
}

/// LdrRegisterDllNotification: `callback(reason, data, context)` runs for
/// every DLL loaded (reason 1) or unloaded (2) from now on; the cookie
/// unregisters it.
extern "win64" fn LdrRegisterDllNotification(flags: u32, callback: u64, context: u64, cookie: *mut u64) -> NtStatus {
    if flags != 0 || callback == 0 || cookie.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let c = crate::loader::register_dll_notification(callback, context);
    // SAFETY: the caller's out pointer.
    unsafe { *cookie = c };
    STATUS_SUCCESS
}

extern "win64" fn LdrUnregisterDllNotification(cookie: u64) -> NtStatus {
    if crate::loader::unregister_dll_notification(cookie) {
        STATUS_SUCCESS
    } else {
        STATUS_DLL_NOT_FOUND
    }
}

extern "win64" fn LdrUnlockLoaderLock(flags: u32, cookie: u64) -> NtStatus {
    if flags & !1 != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    if cookie == 0 {
        return STATUS_SUCCESS;
    }
    let mut l = LOADER_LOCK.lock().unwrap();
    if l.0 != os_sys::gettid() || l.1 == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    l.1 -= 1;
    STATUS_SUCCESS
}

/// ANSI_STRING (Length, MaximumLength, Buffer) → String.
///
/// # Safety
/// `p` is NULL or a valid ANSI_STRING.
unsafe fn ansi_string(p: u64) -> Option<String> {
    if p == 0 {
        return None;
    }
    // SAFETY: caller's ANSI_STRING (Length u16 at 0, Buffer u64 at 8).
    unsafe {
        let len: u16 = teb::get(p, 0);
        let buf: u64 = teb::get(p, 8);
        if len == 0 {
            return Some(String::new());
        }
        if buf == 0 {
            return None;
        }
        let bytes = core::slice::from_raw_parts(buf as *const u8, len as usize);
        Some(match core::str::from_utf8(bytes) {
            Ok(s) => String::from(s),
            Err(_) => bytes.iter().map(|&b| b as char).collect(),
        })
    }
}

extern "win64" fn LdrLoadDll(_path: u64, _flags: u32, name: *const u64, out: *mut u64) -> NtStatus {
    if out.is_null() || name.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller's UNICODE_STRING DllName.
    let Some(dll) = (unsafe { unicode(name as u64) }) else { return STATUS_INVALID_PARAMETER };
    if dll.is_empty() {
        return STATUS_INVALID_PARAMETER;
    }
    match loader::load_library(&dll) {
        Ok(h) => {
            // SAFETY: caller's out pointer.
            unsafe { *out = h };
            STATUS_SUCCESS
        }
        Err(e) => {
            teb::set_last_error(e);
            match e {
                ERROR_MOD_NOT_FOUND => STATUS_DLL_NOT_FOUND,
                ERROR_PROC_NOT_FOUND => STATUS_ENTRYPOINT_NOT_FOUND,
                ERROR_DLL_INIT_FAILED => STATUS_DLL_INIT_FAILED,
                _ => win32_to_status(e),
            }
        }
    }
}

extern "win64" fn LdrUnloadDll(h: u64) -> NtStatus {
    match loader::free_library(h) {
        Ok(()) => STATUS_SUCCESS,
        Err(e) => {
            teb::set_last_error(e);
            if e == ERROR_MOD_NOT_FOUND {
                STATUS_DLL_NOT_FOUND
            } else {
                win32_to_status(e)
            }
        }
    }
}

fn ldr_address_status(e: u32) -> NtStatus {
    match e {
        ERROR_MOD_NOT_FOUND => STATUS_DLL_NOT_FOUND,
        ERROR_PROC_NOT_FOUND => STATUS_ENTRYPOINT_NOT_FOUND,
        _ => win32_to_status(e),
    }
}

extern "win64" fn LdrGetProcedureAddress(module: u64, name: u64, ordinal: u16, out: *mut u64) -> NtStatus {
    if out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let sym_name;
    let sym = if name == 0 {
        if ordinal == 0 {
            return STATUS_INVALID_PARAMETER;
        }
        Symbol::Ordinal(ordinal)
    } else {
        // SAFETY: caller's ANSI_STRING.
        let Some(s) = (unsafe { ansi_string(name) }) else { return STATUS_INVALID_PARAMETER };
        if s.is_empty() && ordinal == 0 {
            return STATUS_INVALID_PARAMETER;
        }
        sym_name = s;
        if sym_name.is_empty() {
            Symbol::Ordinal(ordinal)
        } else {
            Symbol::Name(&sym_name)
        }
    };
    match loader::get_proc_address(module, sym) {
        Ok(a) => {
            // SAFETY: caller's out pointer.
            unsafe { *out = a };
            STATUS_SUCCESS
        }
        Err(e) => ldr_address_status(e),
    }
}

extern "win64" fn LdrGetProcedureAddressEx(
    module: u64,
    name: u64,
    ordinal: u16,
    out: *mut u64,
    _flags: u32,
) -> NtStatus {
    LdrGetProcedureAddress(module, name, ordinal, out)
}

fn ldr_get_dll_handle(name: u64, out: *mut u64) -> NtStatus {
    if out.is_null() || name == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller's UNICODE_STRING.
    let Some(dll) = (unsafe { unicode(name) }) else { return STATUS_INVALID_PARAMETER };
    if dll.is_empty() {
        return STATUS_INVALID_PARAMETER;
    }
    match loader::get_module_handle(Some(&dll)) {
        Some(h) => {
            // SAFETY: caller's out pointer.
            unsafe { *out = h };
            STATUS_SUCCESS
        }
        None => STATUS_DLL_NOT_FOUND,
    }
}

extern "win64" fn LdrGetDllHandle(_path: u64, _chars: u32, name: u64, out: *mut u64) -> NtStatus {
    ldr_get_dll_handle(name, out)
}

extern "win64" fn LdrGetDllHandleEx(_flags: u32, _path: u64, _chars: u64, name: u64, out: *mut u64) -> NtStatus {
    ldr_get_dll_handle(name, out)
}

extern "win64" fn LdrQueryProcessModuleInformation(info: *mut u8, len: u32, ret: *mut u32) -> NtStatus {
    let bytes = process_modules_bytes();
    put_ret(ret, bytes.len() as u32);
    if info.is_null() || (len as usize) < bytes.len() {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    // SAFETY: caller's buffer of len bytes.
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), info, bytes.len()) };
    STATUS_SUCCESS
}

unsafe fn safe_read64(addr: u64) -> Option<u64> {
    if addr == 0 || crate::sysext::is_bad_read(addr, 8) {
        None
    } else {
        // SAFETY: probed readable.
        Some(unsafe { core::ptr::read_unaligned(addr as *const u64) })
    }
}

extern "win64" fn LdrFindEntryForAddress(addr: u64, out: *mut u64) -> NtStatus {
    if out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let peb = teb::peb();
    // PEB.Ldr at 0x18; LDR_DATA_TABLE_ENTRY.InMemoryOrderLinks at 0x10,
    // DllBase at 0x30, SizeOfImage at 0x40; PEB_LDR_DATA list head at 0x20.
    let Some(ldr) = (unsafe { safe_read64(peb + 0x18) }) else { return STATUS_NOT_FOUND };
    let head = ldr + 0x20;
    let Some(mut cur) = (unsafe { safe_read64(head) }) else { return STATUS_NOT_FOUND };
    for _ in 0..1024 {
        if cur == head || crate::sysext::is_bad_read(cur, 8) {
            break;
        }
        let entry = cur.wrapping_sub(0x10);
        let base = unsafe { safe_read64(entry + 0x30) };
        let size = if crate::sysext::is_bad_read(entry + 0x40, 4) {
            0
        } else {
            // SAFETY: probed readable; SizeOfImage is a ULONG.
            unsafe { core::ptr::read_unaligned((entry + 0x40) as *const u32) as u64 }
        };
        if let Some(base) = base {
            if addr >= base && addr < base.saturating_add(size) {
                // SAFETY: caller's out pointer.
                unsafe { *out = entry };
                return STATUS_SUCCESS;
            }
        }
        let Some(next) = (unsafe { safe_read64(cur) }) else { break };
        cur = next;
    }
    STATUS_NOT_FOUND
}

/// The unload event trace: RTL_UNLOAD_EVENT_TRACE records of DLLs that
/// were unloaded. Its size, count and (empty) array, as the variables
/// Windows exposes: FreeLibrary keeps no history here.
static UNLOAD_TRACE: [u64; 16] = [0; 16];
static UNLOAD_TRACE_SIZE: u32 = 0x68; // sizeof(RTL_UNLOAD_EVENT_TRACE)
static UNLOAD_TRACE_COUNT: u32 = 0;
static UNLOAD_TRACE_PTR: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

extern "win64" fn RtlGetUnloadEventTraceEx(size: *mut *const u32, count: *mut *const u32, trace: *mut *const u64) {
    UNLOAD_TRACE_PTR.store(UNLOAD_TRACE.as_ptr() as u64, Ordering::Relaxed);
    // SAFETY: the caller's out pointers.
    unsafe {
        if !size.is_null() {
            *size = &UNLOAD_TRACE_SIZE;
        }
        if !count.is_null() {
            *count = &UNLOAD_TRACE_COUNT;
        }
        if !trace.is_null() {
            *trace = UNLOAD_TRACE_PTR.as_ptr() as *const u64;
        }
    }
}

/// TEB.LastStatusValue on x64.
const LAST_STATUS: usize = 0x1250;

/// Also records `s` as the thread's last NTSTATUS, as Windows does.
extern "win64" fn RtlNtStatusToDosErrorNoTeb(s: NtStatus) -> u32 {
    status_to_win32(s)
}

extern "win64" fn RtlSetLastWin32ErrorAndNtStatusFromNtStatus(s: NtStatus) {
    teb::set_last_error(status_to_win32(s));
    let t = teb::current();
    if t != 0 {
        // SAFETY: the calling thread's TEB.
        unsafe { teb::put(t, LAST_STATUS, s) };
    }
}

extern "win64" fn NtCurrentTeb() -> u64 {
    teb::current()
}

extern "win64" fn RtlNtStatusToDosError(s: NtStatus) -> u32 {
    let t = teb::current();
    if t != 0 {
        // SAFETY: the calling thread's TEB (TEB_SIZE bytes).
        unsafe { teb::put(t, LAST_STATUS, s) };
    }
    status_to_win32(s)
}

extern "win64" fn RtlGetLastNtStatus() -> NtStatus {
    let t = teb::current();
    // SAFETY: as above.
    if t == 0 {
        STATUS_SUCCESS
    } else {
        unsafe { teb::get(t, LAST_STATUS) }
    }
}

extern "win64" fn RtlGetLastWin32Error() -> u32 {
    teb::last_error()
}

extern "win64" fn RtlSetLastWin32Error(e: u32) {
    teb::set_last_error(e)
}

extern "win64" fn RtlGetCurrentPeb() -> u64 {
    teb::peb()
}

/// RTL_OSVERSIONINFOW: the presented Windows version (10.0.19041).
extern "win64" fn RtlGetVersion(info: *mut u8) -> NtStatus {
    if info.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let p = info as u64;
    // SAFETY: the structure starts with its size (u32) and fields up to the
    // caller's declared size; clearing all but OSVersionInfoSize leaves
    // szCSDVersion and the service pack fields zeroed.
    let size = unsafe { core::ptr::read_unaligned(info as *const u32) } as usize;
    if size < 20 {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe {
        if size > 20 {
            core::ptr::write_bytes(info.add(20), 0, size.min(284) - 20);
        }
        teb::put(p, 4, 10u32);
        teb::put(p, 8, 0u32);
        teb::put(p, 12, 19041u32);
        teb::put(p, 16, 2u32);
    }
    STATUS_SUCCESS
}

const STATUS_NOT_FOUND: NtStatus = 0xC000_0225;
const STATUS_INVALID_DEVICE_REQUEST: NtStatus = 0xC000_0010;

/// Nothing is ever pending (kernel32's CancelIoEx says the same).
extern "win64" fn NtCancelIoFileEx(h: u64, _io: u64, _status: u64) -> NtStatus {
    if objects::get(h).is_none() {
        return STATUS_INVALID_HANDLE;
    }
    STATUS_NOT_FOUND
}

/// No device controls are implemented for FerNT's files and devices.
#[allow(clippy::too_many_arguments)]
extern "win64" fn NtDeviceIoControlFile(
    h: u64,
    _e: u64,
    _apc: u64,
    _ctx: u64,
    _io: u64,
    _code: u32,
    _i: u64,
    _il: u32,
    _o: u64,
    _ol: u32,
) -> NtStatus {
    if objects::get(h).is_none() {
        return STATUS_INVALID_HANDLE;
    }
    STATUS_INVALID_DEVICE_REQUEST
}

const STATUS_NO_MORE_ENTRIES: NtStatus = 0x8000_001A;
const STATUS_OBJECT_PATH_SYNTAX_BAD: NtStatus = 0xC000_003B;
const STATUS_ACCESS_VIOLATION: NtStatus = 0xC000_0005;
const STATUS_MORE_ENTRIES: NtStatus = 0x0000_0105;
const STATUS_BUFFER_TOO_SMALL: NtStatus = 0xC000_0023;
const DIRECTORY_QUERY: u32 = 1;

/// The object namespace FerNT offers: the root, holding `BaseNamedObjects`,
/// which holds the named events, mutexes, semaphores, timers and sections
/// of the process.
fn directory_path(name: &str) -> Option<&'static str> {
    match name.trim_end_matches('\\').to_ascii_lowercase().as_str() {
        "" => Some("\\"),
        "\\basenamedobjects" => Some("\\BaseNamedObjects"),
        _ => None,
    }
}

/// NtOpenDirectoryObject(&handle, access, &OBJECT_ATTRIBUTES): opens `\\` or
/// `\\BaseNamedObjects` (also relative to an open directory).
extern "win64" fn NtOpenDirectoryObject(handle: *mut u64, _access: u32, oa: u64) -> NtStatus {
    if handle.is_null() || oa == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: an OBJECT_ATTRIBUTES: RootDirectory at 8, ObjectName at 16.
    let (root, name_ptr) = unsafe {
        (core::ptr::read_unaligned((oa + 8) as *const u64), core::ptr::read_unaligned((oa + 16) as *const u64))
    };
    if name_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: a UNICODE_STRING: Length at 0, Buffer at 8.
    let name = unsafe {
        let len = core::ptr::read_unaligned(name_ptr as *const u16) as usize / 2;
        let buf = core::ptr::read_unaligned((name_ptr + 8) as *const u64) as *const u16;
        if buf.is_null() {
            String::new()
        } else {
            String::from_utf16_lossy(core::slice::from_raw_parts(buf, len))
        }
    };
    let full = if root != 0 {
        let Some(Object::Directory(d)) = objects::get(root) else { return STATUS_INVALID_HANDLE };
        alloc::format!("{}\\{}", d.path.trim_end_matches('\\'), name)
    } else {
        if !name.starts_with('\\') {
            return STATUS_OBJECT_PATH_SYNTAX_BAD;
        }
        name
    };
    let Some(path) = directory_path(&full) else { return STATUS_OBJECT_NAME_NOT_FOUND };
    // SAFETY: the caller's out pointer.
    unsafe {
        *handle = objects::insert(Object::Directory(alloc::sync::Arc::new(objects::DirectoryObj {
            path: String::from(path),
        })))
    };
    0
}

/// The (name, type) entries of a directory.
fn directory_entries(path: &str) -> Vec<(String, &'static str)> {
    if path == "\\" {
        alloc::vec![(String::from("BaseNamedObjects"), "Directory")]
    } else {
        objects::named_objects()
    }
}

/// NtQueryDirectoryObject: an array of OBJECT_DIRECTORY_INFORMATION (a name
/// and a type name, both UNICODE_STRINGs) ended by a zero entry, then the
/// strings. `ctx` is the index of the next entry: it counts up as entries
/// are returned and `restart` sets it back to 0. STATUS_MORE_ENTRIES means
/// more remain after those that fit, STATUS_NO_MORE_ENTRIES that none are
/// left, STATUS_BUFFER_TOO_SMALL that not even one fits (`ret` has the size
/// that one needs).
#[allow(clippy::too_many_arguments)]
extern "win64" fn NtQueryDirectoryObject(
    h: u64,
    buf: u64,
    len: u32,
    single: u8,
    restart: u8,
    ctx: *mut u32,
    ret: *mut u32,
) -> NtStatus {
    let Some(Object::Directory(dir)) = objects::get(h) else { return STATUS_INVALID_HANDLE };
    if ctx.is_null() {
        return STATUS_ACCESS_VIOLATION;
    }
    let entries = directory_entries(&dir.path);
    // SAFETY: the caller's context word.
    let start = if restart != 0 { 0 } else { unsafe { *ctx } } as usize;
    if start >= entries.len() {
        // SAFETY: the caller's context word.
        unsafe { *ctx = start as u32 };
        return STATUS_NO_MORE_ENTRIES;
    }
    // Bytes of one entry's strings, with their NULs, and the fixed part: the
    // entries so far plus the terminating zero entry.
    let strings =
        |e: &(String, &'static str)| (e.0.encode_utf16().count() + 1) * 2 + (e.1.encode_utf16().count() + 1) * 2;
    let want = if single != 0 { 1 } else { entries.len() - start };
    let mut fit = 0usize;
    let mut need = 32usize;
    for e in entries[start..].iter().take(want) {
        let next = need + 32 + strings(e);
        if next > len as usize && fit > 0 {
            break;
        }
        need = next;
        fit += 1;
        if next > len as usize {
            break;
        }
    }
    if buf == 0 || need > len as usize {
        if !ret.is_null() {
            // SAFETY: the caller's out pointer.
            unsafe { *ret = need as u32 };
        }
        return STATUS_BUFFER_TOO_SMALL;
    }
    let mut text = buf + 32 * (fit as u64 + 1);
    // SAFETY: the caller's buffer holds `len` bytes, of which `need` are used.
    unsafe {
        core::ptr::write_bytes(buf as *mut u8, 0, 32 * (fit + 1));
        for (i, e) in entries[start..start + fit].iter().enumerate() {
            let at = buf + 32 * i as u64;
            for (k, s) in [(0u64, e.0.as_str()), (16, e.1)] {
                let units: Vec<u16> = s.encode_utf16().collect();
                let bytes = units.len() * 2;
                core::ptr::copy_nonoverlapping(units.as_ptr() as *const u8, text as *mut u8, bytes);
                core::ptr::write_unaligned((text + bytes as u64) as *mut u16, 0);
                core::ptr::write_unaligned((at + k) as *mut u16, bytes as u16);
                core::ptr::write_unaligned((at + k + 2) as *mut u16, bytes as u16 + 2);
                core::ptr::write_unaligned((at + k + 8) as *mut u64, text);
                text += bytes as u64 + 2;
            }
        }
        *ctx = (start + fit) as u32;
        if !ret.is_null() {
            *ret = need as u32;
        }
    }
    if start + fit < entries.len() && single == 0 {
        STATUS_MORE_ENTRIES
    } else {
        0
    }
}

/// SystemBasicInformation (0) and SystemProcessorPerformanceInformation
/// (8) from the kernel's memory and scheduler counters; other classes are
/// not available.
/// RTL_PROCESS_MODULES (header count + 0x128-byte entries) from the
/// loaded modules.
fn process_modules_bytes() -> Vec<u8> {
    let mods = loader::modules();
    let mut out = alloc::vec![0u8; 8 + mods.len() * 0x128];
    out[0..4].copy_from_slice(&(mods.len() as u32).to_le_bytes());
    for (i, m) in mods.iter().enumerate() {
        let e = 8 + i * 0x128;
        let base = m.base.to_le_bytes();
        out[e + 8..e + 16].copy_from_slice(&base); // MappedBase
        out[e + 16..e + 24].copy_from_slice(&base); // ImageBase
        out[e + 24..e + 28].copy_from_slice(&(m.size.min(u32::MAX as u64) as u32).to_le_bytes());
        out[e + 32..e + 34].copy_from_slice(&(i as u16).to_le_bytes());
        out[e + 34..e + 36].copy_from_slice(&(i as u16).to_le_bytes());
        out[e + 36..e + 38].copy_from_slice(&1u16.to_le_bytes());
        let path = crate::path::nt_path(&m.path);
        let bytes = path.as_bytes();
        let file_off = path.rfind('\\').map_or(0, |k| k + 1);
        out[e + 38..e + 40].copy_from_slice(&(file_off.min(u16::MAX as usize) as u16).to_le_bytes());
        let n = bytes.len().min(255);
        out[e + 40..e + 40 + n].copy_from_slice(&bytes[..n]);
    }
    out
}

struct ProcRow {
    pid: u64,
    parent: u64,
    threads: u32,
    frames: u64,
    cpu_ticks: u64,
    name: Vec<u16>,
    tids: Vec<u32>,
}

fn process_rows() -> Vec<ProcRow> {
    let own = kernel32::pid();
    let mut raw = alloc::vec![fernt_abi::ipc::ProcInfo::default(); 512];
    let n = os_sys::proc_list(&mut raw).unwrap_or(0);
    let own_tids: Vec<u32> = kernel32::thread_list().into_iter().map(|(tid, _)| tid).collect();
    let mut rows = Vec::new();
    for p in raw.into_iter().take(n) {
        let threads = p.threads.max(1);
        let tids: Vec<u32> = if p.pid == own {
            if own_tids.is_empty() {
                alloc::vec![teb::current_tid() as u32]
            } else {
                own_tids.clone()
            }
        } else {
            (0..threads).map(|i| (p.pid as u32).wrapping_mul(0x10000).wrapping_add(i) | 1).collect()
        };
        let threads = tids.len().max(1) as u32;
        let name_text = fernt_abi::ipc::field_str(&p.name);
        rows.push(ProcRow {
            pid: p.pid,
            parent: p.parent,
            threads,
            frames: p.frames,
            cpu_ticks: p.cpu_ticks,
            name: name_text.encode_utf16().collect(),
            tids,
        });
    }
    rows
}

fn process_row_len(r: &ProcRow) -> usize {
    let threads = r.tids.len().max(1);
    (0x100 + threads * 0x50 + r.name.len() * 2 + 7) & !7
}

fn system_processes_bytes(rows: &[ProcRow], buf: *mut u8) -> usize {
    let own = kernel32::pid();
    let mut at = 0usize;
    for (i, r) in rows.iter().enumerate() {
        let entry_len = process_row_len(r);
        let name_off = 0x100 + r.tids.len().max(1) * 0x50;
        unsafe {
            core::ptr::write_bytes(buf.add(at), 0, entry_len);
            let e = buf.add(at) as *mut u8;
            let next = if i + 1 == rows.len() { 0 } else { entry_len } as u32;
            core::ptr::write_unaligned(e as *mut u32, next);
            core::ptr::write_unaligned(e.add(4) as *mut u32, r.threads);
            let bytes = r.frames.saturating_mul(4096);
            core::ptr::write_unaligned(e.add(8) as *mut u64, bytes);
            core::ptr::write_unaligned(e.add(20) as *mut u32, r.threads);
            if r.pid == own {
                core::ptr::write_unaligned(
                    e.add(32) as *mut u64,
                    kernel32::filetime(crate::sysext::process_start_ns() as i64),
                );
            }
            core::ptr::write_unaligned(e.add(40) as *mut u64, r.cpu_ticks.saturating_mul(10_000));
            let name_bytes = r.name.len() * 2;
            core::ptr::write_unaligned(e.add(56) as *mut u16, name_bytes as u16);
            core::ptr::write_unaligned(e.add(58) as *mut u16, (name_bytes + 2) as u16);
            core::ptr::write_unaligned(
                e.add(64) as *mut u64,
                if r.name.is_empty() { 0 } else { (buf.add(at + name_off)) as u64 },
            );
            core::ptr::write_unaligned(e.add(72) as *mut i32, 8);
            core::ptr::write_unaligned(e.add(80) as *mut u64, r.pid);
            core::ptr::write_unaligned(e.add(88) as *mut u64, r.parent);
            core::ptr::write_unaligned(e.add(100) as *mut u32, 1);
            core::ptr::write_unaligned(e.add(112) as *mut u64, bytes);
            core::ptr::write_unaligned(e.add(120) as *mut u64, bytes);
            core::ptr::write_unaligned(e.add(136) as *mut u64, bytes);
            core::ptr::write_unaligned(e.add(144) as *mut u64, bytes);
            core::ptr::write_unaligned(e.add(184) as *mut u64, bytes);
            core::ptr::write_unaligned(e.add(192) as *mut u64, bytes);
            core::ptr::write_unaligned(e.add(200) as *mut u64, bytes);
            if !r.name.is_empty() {
                core::ptr::copy_nonoverlapping(r.name.as_ptr() as *const u8, e.add(name_off), name_bytes);
            }
            let tids: &[u32] = &r.tids;
            let count = tids.len().max(1);
            for t in 0..count {
                let tid = tids.get(t).copied().unwrap_or(1);
                let th = e.add(0x100 + t * 0x50);
                core::ptr::write_unaligned(th.add(32) as *mut u64, 0);
                core::ptr::write_unaligned(th.add(40) as *mut u64, r.pid);
                core::ptr::write_unaligned(th.add(48) as *mut u64, tid as u64);
                core::ptr::write_unaligned(th.add(56) as *mut i32, 8);
                core::ptr::write_unaligned(th.add(60) as *mut i32, 8);
                core::ptr::write_unaligned(th.add(68) as *mut u32, 5); // Waiting
            }
        }
        at += entry_len;
    }
    at
}

extern "win64" fn NtQuerySystemInformation(class: u32, buf: *mut u8, len: u32, ret: *mut u32) -> NtStatus {
    let narrow = crate::wow64::is_active();
    let p = buf as u64;
    match class {
        0 => {
            let Ok(info) = os_sys::sysinfo() else { return STATUS_UNSUCCESSFUL };
            let need: u32 = if narrow { 44 } else { 64 };
            put_ret(ret, need);
            if buf.is_null() || len < need {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: the caller's buffer of need bytes.
            unsafe {
                core::ptr::write_bytes(buf, 0, need as usize);
                teb::put(p, 4, 156_250u32);
                teb::put(p, 8, 4096u32);
                teb::put(p, 12, (info.total_memory / 4096) as u32);
                teb::put(p, 16, 1u32);
                teb::put(p, 20, (info.total_memory / 4096) as u32);
                teb::put(p, 24, 0x10000u32);
                if narrow {
                    teb::put(p, 28, 0x10000u32);
                    teb::put(p, 32, 0x7FFE_FFFFu32);
                    teb::put(p, 36, 1u32);
                    teb::put(p, 40, 1u8);
                } else {
                    teb::put(p, 32, 0x10000u64);
                    teb::put(p, 40, 0x7FFF_FFFE_FFFFu64);
                    teb::put(p, 48, 1u64);
                    teb::put(p, 56, 1u8);
                }
            }
            STATUS_SUCCESS
        }
        3 => {
            // SystemTimeOfDayInformation
            let need = 48u32;
            put_ret(ret, need);
            if buf.is_null() || len < need {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let now = os_sys::clock(fernt_abi::CLOCK_REALTIME).unwrap_or(0) as i64;
            // SAFETY: caller's 48-byte structure.
            unsafe {
                core::ptr::write_bytes(buf, 0, 48);
                teb::put(p, 0, kernel32::filetime(crate::sysext::process_start_ns() as i64));
                teb::put(p, 8, kernel32::filetime(now));
            }
            STATUS_SUCCESS
        }
        5 => {
            // SystemProcessInformation
            let rows = process_rows();
            let need: usize = rows.iter().map(process_row_len).sum();
            put_ret(ret, need as u32);
            if buf.is_null() || (len as usize) < need {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let written = system_processes_bytes(&rows, buf);
            put_ret(ret, written as u32);
            STATUS_SUCCESS
        }
        8 => {
            // SystemProcessorPerformanceInformation: one entry per CPU.
            let Ok(info) = os_sys::sysinfo() else { return STATUS_UNSUCCESSFUL };
            let cpus = os_sys::cpu_info().map_or(1u32, |(c, _)| c).max(1);
            let need = cpus * 48;
            put_ret(ret, need);
            if buf.is_null() || len < need {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: caller's buffer of need bytes.
            unsafe {
                core::ptr::write_bytes(buf, 0, need as usize);
                let idle = (info.idle_ticks / cpus as u64) * 10_000;
                let kernel = (info.ticks / cpus as u64) * 10_000;
                let busy = kernel.saturating_sub(idle);
                for i in 0..cpus as usize {
                    let at = p + i as u64 * 48;
                    teb::put(at, 0, idle);
                    teb::put(at, 8, kernel);
                    teb::put(at, 16, busy);
                }
            }
            STATUS_SUCCESS
        }
        11 => {
            // SystemModuleInformation
            let bytes = process_modules_bytes();
            put_ret(ret, bytes.len() as u32);
            if buf.is_null() || (len as usize) < bytes.len() {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: caller's buffer of len bytes.
            unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, bytes.len()) };
            STATUS_SUCCESS
        }
        35 => {
            // SystemKernelDebuggerInformation: enabled=0, not present=1.
            let need = 2u32;
            put_ret(ret, need);
            if buf.is_null() || len < need {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: caller's 2-byte structure.
            unsafe {
                *buf = 0;
                *buf.add(1) = 1;
            }
            STATUS_SUCCESS
        }
        61 => {
            // SystemLogicalProcessorInformation: one core relationship per CPU.
            let cpus = os_sys::cpu_info().map_or(1u32, |(c, _)| c).clamp(1, 64);
            let need = cpus * 32;
            put_ret(ret, need);
            if buf.is_null() || len < need {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: caller's buffer of need bytes.
            unsafe {
                core::ptr::write_bytes(buf, 0, need as usize);
                for i in 0..cpus as usize {
                    let at = p + i as u64 * 32;
                    teb::put(at, 0, 1u64 << i);
                    teb::put(at, 8, 0u32); // RelationProcessorCore
                }
            }
            STATUS_SUCCESS
        }
        103 => {
            // SystemCodeIntegrityInformation: Length=8, enabled.
            let need = 8u32;
            put_ret(ret, need);
            if buf.is_null() || len < need {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: caller's 8-byte structure.
            unsafe {
                teb::put(p, 0, 8u32);
                teb::put(p, 4, 1u32);
            }
            STATUS_SUCCESS
        }
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

/// DOS path → "\??\C:\..." NT path in a process-heap UNICODE_STRING
/// (RtlFreeUnicodeString frees it), with the file part pointed to.
const STATUS_PORT_NOT_SET: NtStatus = 0xC000_0353;
const STATUS_INVALID_CID: NtStatus = 0xC000_000B;
const STATUS_SEMAPHORE_LIMIT_EXCEEDED: NtStatus = 0xC000_004C;
const STATUS_NO_MORE_FILES: NtStatus = 0x8000_0006;
const STATUS_NO_SUCH_FILE: NtStatus = 0xC000_000F;
const STATUS_NOT_A_DIRECTORY: NtStatus = 0xC000_0103;
const STATUS_BUFFER_OVERFLOW: NtStatus = 0x8000_0005;

/// Per-handle cursor of NtQueryDirectoryFile scans.
static DIRECTORY_CURSORS: os_std::sync::Mutex<BTreeMap<u64, usize>> = os_std::sync::Mutex::new(BTreeMap::new());

pub(crate) extern "win64" fn RtlDosPathNameToNtPathName_U_WithStatus(
    dos: *const u16,
    nt: *mut u8,
    file_part: *mut u64,
    relative: *mut u8,
) -> NtStatus {
    if nt.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: a NUL-terminated name.
    let Some(name) = (unsafe { crate::path::wide_to_string(dos) }) else { return STATUS_OBJECT_NAME_INVALID };
    let full = match kernel32::full_path(Some(name)) {
        Ok(f) => f,
        Err(_) => return STATUS_OBJECT_NAME_INVALID,
    };
    let text = alloc::format!("{0}??{0}{full}", BACKSLASH);
    let w: Vec<u16> = text.encode_utf16().chain(core::iter::once(0)).collect();
    let Some(p) = kernel32::heap_alloc(w.len() * 2, false) else { return STATUS_NO_MEMORY };
    // SAFETY: a fresh block for the string; the caller's structures.
    unsafe {
        core::ptr::copy_nonoverlapping(w.as_ptr(), p as *mut u16, w.len());
        teb::put(nt as u64, 0, ((w.len() - 1) * 2) as u16);
        teb::put(nt as u64, 2, (w.len() * 2) as u16);
        teb::put(nt as u64, 8, p);
        if !file_part.is_null() {
            let last = text.rfind(BACKSLASH).map_or(0, |i| text[..=i].encode_utf16().count());
            *file_part = if last < w.len() - 1 { p + last as u64 * 2 } else { 0 };
        }
        if !relative.is_null() {
            core::ptr::write_bytes(relative, 0, 32); // RTL_RELATIVE_NAME_U: none
        }
    }
    STATUS_SUCCESS
}

const BACKSLASH: char = '\\';

const STATUS_OBJECT_TYPE_MISMATCH: NtStatus = 0xC000_0024;
const STATUS_MUTANT_NOT_OWNED: NtStatus = 0xC000_004B;
const DUPLICATE_CLOSE_SOURCE: u32 = 1;
const DUPLICATE_SAME_ATTRIBUTES: u32 = 4;

/// The object name of an OBJECT_ATTRIBUTES, with a leading
/// `\BaseNamedObjects\` (any case) removed: kernel32's names are plain.
unsafe fn nt_object_name(oa: u64) -> Option<String> {
    // SAFETY: the caller's OBJECT_ATTRIBUTES, as in object_name.
    let n = unsafe { object_name(oa) }?;
    let lower = n.to_ascii_lowercase();
    match lower.strip_prefix("\\basenamedobjects\\") {
        Some(_) => Some(String::from(&n[18..])),
        None => Some(n),
    }
}

/// Opens a named event or mutant of this process, or one another process
/// holds under the name (the object namespace, as kernel32 sees it).
fn open_named_nt(
    name: Option<String>,
    kind: crate::namespace::Kind,
    want: fn(&Object) -> bool,
) -> Result<u64, NtStatus> {
    let Some(name) = name else { return Err(STATUS_INVALID_PARAMETER) };
    match objects::find_named(&name) {
        Some(o) if want(&o) => Ok(objects::insert(o)),
        Some(_) => Err(STATUS_OBJECT_TYPE_MISMATCH),
        None => crate::namespace::open(&name, kind).ok_or(STATUS_OBJECT_NAME_NOT_FOUND),
    }
}

fn event_of(h: u64) -> Option<alloc::sync::Arc<objects::EventObj>> {
    match objects::get(h) {
        Some(Object::Event(e)) => Some(e),
        _ => None,
    }
}

fn put_prev(prev: *mut i32, was: bool) {
    if !prev.is_null() {
        // SAFETY: the caller's out pointer (a LONG previous state).
        unsafe { *prev = was as i32 };
    }
}

/// EventType: NotificationEvent (0) is manual-reset off, SynchronizationEvent (1) on.
extern "win64" fn NtCreateEvent(out: *mut u64, _access: u32, oa: u64, kind: u32, initial: u8) -> NtStatus {
    if out.is_null() || kind > 1 {
        return STATUS_INVALID_PARAMETER;
    }
    let h = kernel32::create_event(kind == 1, initial != 0, unsafe { nt_object_name(oa) });
    if h == 0 {
        return win32_to_status(teb::last_error());
    }
    if teb::last_error() == ERROR_ALREADY_EXISTS {
        objects::close(h);
        return STATUS_OBJECT_NAME_COLLISION;
    }
    // SAFETY: the caller's out pointer.
    unsafe { *out = h };
    STATUS_SUCCESS
}

extern "win64" fn NtOpenEvent(out: *mut u64, _access: u32, oa: u64) -> NtStatus {
    match open_named_nt(unsafe { nt_object_name(oa) }, crate::namespace::Kind::Event, |o| matches!(o, Object::Event(_)))
    {
        Ok(h) => {
            // SAFETY: the caller's out pointer.
            unsafe { *out = h };
            STATUS_SUCCESS
        }
        Err(s) => s,
    }
}

extern "win64" fn NtSetEvent(h: u64, prev: *mut i32) -> NtStatus {
    let Some(e) = event_of(h) else { return STATUS_INVALID_HANDLE };
    let was = e.is_set();
    e.set(true);
    put_prev(prev, was);
    STATUS_SUCCESS
}

extern "win64" fn NtResetEvent(h: u64, prev: *mut i32) -> NtStatus {
    let Some(e) = event_of(h) else { return STATUS_INVALID_HANDLE };
    let was = e.is_set();
    e.set(false);
    put_prev(prev, was);
    STATUS_SUCCESS
}

/// NtClearEvent is the reset operation under its other name.
extern "win64" fn NtClearEvent(h: u64, prev: *mut i32) -> NtStatus {
    NtResetEvent(h, prev)
}

extern "win64" fn NtPulseEvent(h: u64, prev: *mut i32) -> NtStatus {
    let Some(e) = event_of(h) else { return STATUS_INVALID_HANDLE };
    let was = e.is_set();
    e.set(true);
    e.set(false);
    put_prev(prev, was);
    STATUS_SUCCESS
}

/// EventBasicInformation (0): EventType and EventState, one DWORD each.
extern "win64" fn NtQueryEvent(h: u64, class: u32, out: *mut u8, len: u32, ret: *mut u32) -> NtStatus {
    if class != 0 {
        return STATUS_INVALID_INFO_CLASS;
    }
    if !ret.is_null() {
        // SAFETY: the caller's out pointer.
        unsafe { *ret = 8 };
    }
    if out.is_null() || len < 8 {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    let Some(e) = event_of(h) else { return STATUS_INVALID_HANDLE };
    let both = (e.manual as u32 as u64) | ((e.is_set() as u32 as u64) << 32);
    // SAFETY: the caller's buffer holds the two DWORDs checked above.
    unsafe { teb::put(out as u64, 0, both) };
    STATUS_SUCCESS
}

extern "win64" fn NtCreateMutant(out: *mut u64, _access: u32, oa: u64, initial_owner: u8) -> NtStatus {
    if out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let h = kernel32::create_mutex(initial_owner != 0, unsafe { nt_object_name(oa) });
    if h == 0 {
        return win32_to_status(teb::last_error());
    }
    if teb::last_error() == ERROR_ALREADY_EXISTS {
        objects::close(h);
        return STATUS_OBJECT_NAME_COLLISION;
    }
    // SAFETY: the caller's out pointer.
    unsafe { *out = h };
    STATUS_SUCCESS
}

extern "win64" fn NtOpenMutant(out: *mut u64, _access: u32, oa: u64) -> NtStatus {
    match open_named_nt(unsafe { nt_object_name(oa) }, crate::namespace::Kind::Mutex, |o| matches!(o, Object::Mutex(_)))
    {
        Ok(h) => {
            // SAFETY: the caller's out pointer.
            unsafe { *out = h };
            STATUS_SUCCESS
        }
        Err(s) => s,
    }
}

extern "win64" fn NtReleaseMutant(h: u64, previous: *mut i32) -> NtStatus {
    match objects::get(h) {
        Some(Object::Mutex(m)) => {
            let (_, old) = m.owner_count();
            if m.release(teb::current_tid() as u32).is_ok() {
                if !previous.is_null() {
                    // SAFETY: the caller's optional out pointer.
                    unsafe { *previous = old as i32 };
                }
                STATUS_SUCCESS
            } else {
                STATUS_MUTANT_NOT_OWNED
            }
        }
        _ => STATUS_INVALID_HANDLE,
    }
}

/// MutantBasicInformation (0): CurrentCount, OwnedByCaller, Abandoned.
/// FerNT tracks no abandonment, so the last byte is always clear.
extern "win64" fn NtQueryMutant(h: u64, class: u32, out: *mut u8, len: u32, ret: *mut u32) -> NtStatus {
    if class != 0 {
        return STATUS_INVALID_INFO_CLASS;
    }
    if !ret.is_null() {
        // SAFETY: the caller's out pointer.
        unsafe { *ret = 8 };
    }
    if out.is_null() || len < 8 {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    match objects::get(h) {
        Some(Object::Mutex(m)) => {
            let (owner, count) = m.owner_count();
            let owned = owner != 0 && owner == teb::current_tid() as u32;
            let both = (count as u32 as u64) | ((owned as u64) << 32);
            // SAFETY: the caller's buffer holds the structure checked above.
            unsafe { teb::put(out as u64, 0, both) };
            STATUS_SUCCESS
        }
        _ => STATUS_INVALID_HANDLE,
    }
}

/// Named semaphores made through the native API, kept by name for later
/// NtOpenSemaphore calls in this process (kernel32's CreateSemaphore does
/// not name them).
static NAMED_SEMAPHORES: os_std::sync::Mutex<Vec<(String, alloc::sync::Weak<objects::SemaphoreObj>)>> =
    os_std::sync::Mutex::new(Vec::new());

extern "win64" fn NtCreateSemaphore(out: *mut u64, _access: u32, oa: u64, initial: i32, maximum: i32) -> NtStatus {
    if out.is_null() || maximum <= 0 || initial < 0 || initial > maximum {
        return STATUS_INVALID_PARAMETER;
    }
    let name = if oa != 0 {
        // SAFETY: the caller's OBJECT_ATTRIBUTES.
        unsafe { nt_object_name(oa) }
    } else {
        None
    };
    if let Some(name) = &name {
        let mut named = NAMED_SEMAPHORES.lock().unwrap();
        named.retain(|(_, w)| w.strong_count() > 0);
        if named.iter().any(|(n, _)| n.eq_ignore_ascii_case(name)) {
            return STATUS_OBJECT_NAME_COLLISION;
        }
        let s = Arc::new(objects::SemaphoreObj { count: os_std::sync::Mutex::new(initial), max: maximum });
        let h = objects::insert(Object::Semaphore(s.clone()));
        named.push((name.clone(), Arc::downgrade(&s)));
        // SAFETY: the caller's out pointer.
        unsafe { *out = h };
        return STATUS_SUCCESS;
    }
    let h = kernel32::CreateSemaphoreA(0, initial, maximum, core::ptr::null());
    if h == 0 {
        return win32_to_status(teb::last_error());
    }
    // SAFETY: the caller's out pointer.
    unsafe { *out = h };
    STATUS_SUCCESS
}

extern "win64" fn NtOpenSemaphore(out: *mut u64, _access: u32, oa: u64) -> NtStatus {
    if out.is_null() || oa == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: the caller's OBJECT_ATTRIBUTES.
    let Some(name) = (unsafe { nt_object_name(oa) }) else { return STATUS_INVALID_PARAMETER };
    let mut named = NAMED_SEMAPHORES.lock().unwrap();
    named.retain(|(_, w)| w.strong_count() > 0);
    match named.iter().find(|(n, _)| n.eq_ignore_ascii_case(&name)).and_then(|(_, w)| w.upgrade()) {
        Some(s) => {
            drop(named);
            let h = objects::insert(Object::Semaphore(s));
            // SAFETY: the caller's out pointer.
            unsafe { *out = h };
            STATUS_SUCCESS
        }
        None => {
            drop(named);
            if objects::find_named(&name).is_some() {
                STATUS_OBJECT_TYPE_MISMATCH
            } else {
                STATUS_OBJECT_NAME_NOT_FOUND
            }
        }
    }
}

extern "win64" fn NtReleaseSemaphore(h: u64, count: i32, previous: *mut i32) -> NtStatus {
    let Some(Object::Semaphore(s)) = objects::get(h) else { return STATUS_INVALID_HANDLE };
    {
        let mut c = s.count.lock().unwrap();
        if count <= 0 || *c + count > s.max {
            return STATUS_SEMAPHORE_LIMIT_EXCEEDED;
        }
        if !previous.is_null() {
            // SAFETY: the caller's optional out pointer.
            unsafe { *previous = *c };
        }
        *c += count;
    }
    objects::signal_all();
    STATUS_SUCCESS
}

/// SemaphoreBasicInformation (0): CurrentCount and MaximumCount.
extern "win64" fn NtQuerySemaphore(h: u64, class: u32, out: *mut u8, len: u32, ret: *mut u32) -> NtStatus {
    if class != 0 {
        return STATUS_INVALID_INFO_CLASS;
    }
    if !ret.is_null() {
        // SAFETY: the caller's out pointer.
        unsafe { *ret = 8 };
    }
    if out.is_null() || len < 8 {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    match objects::get(h) {
        Some(Object::Semaphore(s)) => {
            let both = (*s.count.lock().unwrap() as u32 as u64) | ((s.max as u32 as u64) << 32);
            // SAFETY: the caller's buffer holds the structure checked above.
            unsafe { teb::put(out as u64, 0, both) };
            STATUS_SUCCESS
        }
        _ => STATUS_INVALID_HANDLE,
    }
}

fn timer_of(h: u64) -> Option<alloc::sync::Arc<objects::TimerObj>> {
    match objects::get(h) {
        Some(Object::Timer(t)) => Some(t),
        _ => None,
    }
}

/// TimerType: NotificationTimer (0) is manual-reset, SynchronizationTimer
/// (1) auto-reset.
extern "win64" fn NtCreateTimer(out: *mut u64, _access: u32, oa: u64, timer_type: u32) -> NtStatus {
    if out.is_null() || timer_type > 1 {
        return STATUS_INVALID_PARAMETER;
    }
    match crate::timers::nt_create(unsafe { nt_object_name(oa) }, timer_type == 0) {
        Ok((h, existed)) => {
            if existed {
                objects::close(h);
                return STATUS_OBJECT_NAME_COLLISION;
            }
            // SAFETY: the caller's out pointer.
            unsafe { *out = h };
            STATUS_SUCCESS
        }
        Err(ERROR_INVALID_HANDLE) => STATUS_OBJECT_TYPE_MISMATCH,
        Err(e) => win32_to_status(e),
    }
}

extern "win64" fn NtOpenTimer(out: *mut u64, _access: u32, oa: u64) -> NtStatus {
    if out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(name) = (unsafe { nt_object_name(oa) }) else { return STATUS_INVALID_PARAMETER };
    match objects::find_named(&name) {
        Some(o @ Object::Timer(_)) => {
            // SAFETY: the caller's out pointer.
            unsafe { *out = objects::insert(o) };
            STATUS_SUCCESS
        }
        Some(_) => STATUS_OBJECT_TYPE_MISMATCH,
        None => STATUS_OBJECT_NAME_NOT_FOUND,
    }
}

/// NtSetTimer: negative DueTime is relative to now, non-negative is an
/// absolute FILETIME; Period is in milliseconds. APC callbacks are not
/// supported.
extern "win64" fn NtSetTimer(
    h: u64,
    due: *const i64,
    apc: u64,
    _context: u64,
    _wake: u8,
    period: i32,
    prev: *mut u8,
) -> NtStatus {
    if due.is_null() || period < 0 {
        return STATUS_INVALID_PARAMETER;
    }
    if apc != 0 {
        return STATUS_NOT_SUPPORTED;
    }
    let Some(t) = timer_of(h) else { return STATUS_INVALID_HANDLE };
    // SAFETY: the caller's LARGE_INTEGER.
    let value = unsafe { core::ptr::read_unaligned(due) };
    match crate::timers::nt_set(&t, value, period) {
        Ok(was) => {
            if !prev.is_null() {
                // SAFETY: the caller's optional out pointer.
                unsafe { *prev = was as u8 };
            }
            STATUS_SUCCESS
        }
        Err(e) => win32_to_status(e),
    }
}

extern "win64" fn NtCancelTimer(h: u64, prev: *mut u8) -> NtStatus {
    let Some(t) = timer_of(h) else { return STATUS_INVALID_HANDLE };
    let was = crate::timers::nt_cancel(&t);
    if !prev.is_null() {
        // SAFETY: the caller's optional out pointer.
        unsafe { *prev = was as u8 };
    }
    STATUS_SUCCESS
}

/// TimerBasicInformation (0): TimeRemaining (100ns units, 0 when due) and
/// SignalState as a byte, padded to 16 bytes.
extern "win64" fn NtQueryTimer(h: u64, class: u32, out: *mut u8, len: u32, ret: *mut u32) -> NtStatus {
    if class != 0 {
        return STATUS_INVALID_INFO_CLASS;
    }
    if !ret.is_null() {
        // SAFETY: the caller's out pointer.
        unsafe { *ret = 16 };
    }
    if out.is_null() || len < 16 {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    let Some(t) = timer_of(h) else { return STATUS_INVALID_HANDLE };
    let (remaining, signaled) = crate::timers::nt_query(&t);
    // SAFETY: the caller's 16-byte buffer checked above.
    unsafe {
        teb::put(out as u64, 0, remaining as u64);
        *out.add(8) = signaled as u8;
    }
    STATUS_SUCCESS
}

const STATUS_NOT_SAME_OBJECT: NtStatus = 0xC000_01AC;

/// NtCompareObjects: whether two handles refer to the same kernel object.
extern "win64" fn NtCompareObjects(a: u64, b: u64) -> NtStatus {
    let (Some(x), Some(y)) = (objects::get(a), objects::get(b)) else { return STATUS_INVALID_HANDLE };
    if objects::same_kernel_object(&x, &y) {
        STATUS_SUCCESS
    } else {
        STATUS_NOT_SAME_OBJECT
    }
}

/// Duplicates a handle of this process into this process: the same object
/// under a new handle, as DuplicateHandle's same-process case does.
/// Handles of other processes are not offered here.
extern "win64" fn NtDuplicateObject(
    src_process: u64,
    src: u64,
    dst_process: u64,
    dst: *mut u64,
    _access: u32,
    _attrs: u32,
    options: u32,
) -> NtStatus {
    if dst.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if src_process != objects::CURRENT_PROCESS || dst_process != objects::CURRENT_PROCESS {
        return STATUS_NOT_SUPPORTED;
    }
    let Some(o) = objects::get(src) else { return STATUS_INVALID_HANDLE };
    let keep_flags = options & DUPLICATE_SAME_ATTRIBUTES != 0 && objects::is_inheritable(src);
    let out = objects::insert(o);
    if keep_flags {
        objects::set_inheritable(out, true);
    }
    // SAFETY: the caller's out pointer.
    unsafe { *dst = out };
    if options & DUPLICATE_CLOSE_SOURCE != 0 {
        objects::close(src);
    }
    STATUS_SUCCESS
}

extern "win64" fn NtCancelIoFile(h: u64, io: u64) -> NtStatus {
    NtCancelIoFileEx(h, io, 0)
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn NtFsControlFile(
    h: u64,
    e: u64,
    apc: u64,
    ctx: u64,
    io: u64,
    code: u32,
    i: u64,
    il: u32,
    o: u64,
    ol: u32,
) -> NtStatus {
    NtDeviceIoControlFile(h, e, apc, ctx, io, code, i, il, o, ol)
}

extern "win64" fn NtFlushBuffersFile(h: u64, io: u64) -> NtStatus {
    let s = match objects::get(h) {
        Some(Object::File(f)) => match os_sys::fsync(f.fd) {
            Ok(()) => STATUS_SUCCESS,
            Err(e) => errno_to_status(e),
        },
        Some(_) => STATUS_INVALID_DEVICE_REQUEST,
        None => STATUS_INVALID_HANDLE,
    };
    iosb(io, s, 0);
    s
}

extern "win64" fn NtQueryPerformanceCounter(counter: *mut i64, frequency: *mut i64) -> NtStatus {
    if counter.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: the caller's out pointers.
    unsafe {
        *counter = os_sys::clock(fernt_abi::CLOCK_MONOTONIC).unwrap_or(0) as i64;
        if !frequency.is_null() {
            *frequency = 1_000_000_000;
        }
    }
    STATUS_SUCCESS
}

extern "win64" fn NtWriteVirtualMemory(h: u64, addr: u64, buf: u64, len: usize, done: *mut usize) -> NtStatus {
    if !done.is_null() {
        // SAFETY: caller's out pointer.
        unsafe { *done = 0 };
    }
    let own = h == objects::CURRENT_PROCESS
        || matches!(objects::get(h), Some(Object::Process(p)) if p.pid == kernel32::pid());
    if !own {
        return STATUS_ACCESS_DENIED;
    }
    if len == 0 {
        return STATUS_SUCCESS;
    }
    if addr == 0 || buf == 0 || crate::sysext::is_bad_read(addr, len) || crate::sysext::is_bad_read(buf, len) {
        return 0x8000_000D; // STATUS_PARTIAL_COPY
    }
    let first = addr & !(mem::PAGE as u64 - 1);
    let end = (addr + len as u64).next_multiple_of(mem::PAGE as u64);
    let span = (end - first) as usize;
    let info = mem::virtual_query(first);
    let writable = info.as_ref().is_some_and(|i| {
        matches!(
            i.protect & 0xFF,
            mem::PAGE_READWRITE | mem::PAGE_WRITECOPY | mem::PAGE_EXECUTE_READWRITE | mem::PAGE_EXECUTE_WRITECOPY
        )
    });
    // SAFETY: both ranges were probed readable; if the destination is not
    // writable, temporarily make its pages writable through the memory
    // bookkeeping and restore them afterwards.
    unsafe {
        if writable {
            core::ptr::copy(buf as *const u8, addr as *mut u8, len);
        } else {
            let old = match mem::virtual_protect(first, span, mem::PAGE_READWRITE) {
                Ok(o) => o,
                Err(s) => return s,
            };
            core::ptr::copy(buf as *const u8, addr as *mut u8, len);
            let _ = mem::virtual_protect(first, span, old);
        }
    }
    if !done.is_null() {
        // SAFETY: caller's out pointer.
        unsafe { *done = len };
    }
    STATUS_SUCCESS
}

extern "win64" fn NtAllocateLocallyUniqueId(out: *mut u8) -> NtStatus {
    if out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    static NEXT_LUID: AtomicU32 = AtomicU32::new(1);
    let low = NEXT_LUID.fetch_add(1, Ordering::Relaxed);
    // SAFETY: caller's LUID (LowPart u32, HighPart u32).
    unsafe {
        teb::put(out as u64, 0, low);
        teb::put(out as u64, 4, 0u32);
    }
    STATUS_SUCCESS
}

extern "win64" fn NtYieldExecution() -> NtStatus {
    os_std::thread::yield_now();
    STATUS_SUCCESS
}

extern "win64" fn NtTestAlert() -> NtStatus {
    let _ = crate::apc::drain();
    STATUS_SUCCESS
}

extern "win64" fn NtAlertThread(h: u64) -> NtStatus {
    if thread_id_of(h).is_some() {
        STATUS_SUCCESS
    } else {
        STATUS_INVALID_HANDLE
    }
}

extern "win64" fn NtTerminateThread(h: u64, status: u32) -> NtStatus {
    let Some(tid) = thread_id_of(h) else { return STATUS_INVALID_HANDLE };
    if h == objects::CURRENT_THREAD || tid == teb::current_tid() as u32 {
        kernel32::ExitThread(status);
    }
    if crate::procinfo::TerminateThread(h, status) != 0 {
        STATUS_SUCCESS
    } else {
        win32_to_status(teb::last_error())
    }
}

extern "win64" fn NtQueryTimerResolution(coarsest: *mut u32, finest: *mut u32, current: *mut u32) -> NtStatus {
    // 15.625 ms, the Windows default and the FerNT scheduler tick.
    // SAFETY: each pointer is NULL or the caller's out slot.
    unsafe {
        if !coarsest.is_null() {
            *coarsest = 156_250;
        }
        if !finest.is_null() {
            *finest = 156_250;
        }
        if !current.is_null() {
            *current = 156_250;
        }
    }
    STATUS_SUCCESS
}

extern "win64" fn NtSetTimerResolution(desired: u32, set: u8, current: *mut u32) -> NtStatus {
    let _ = (desired, set);
    if !current.is_null() {
        // SAFETY: caller's out slot.
        unsafe { *current = 156_250 };
    }
    STATUS_SUCCESS
}

/// Raises a breakpoint exception through the normal Windows fault path.
extern "win64" fn DbgBreakPoint() {
    // SAFETY: int3 raises EXCEPTION_BREAKPOINT, as on Windows.
    unsafe { core::arch::asm!("int3") };
}

/// No kernel debugger is connected on FerNT: log the prompt under -v,
/// return an empty response and report zero bytes read.
extern "win64" fn DbgPrompt(prompt: *const u8, response: *mut u8, max: u32) -> u32 {
    if crate::VERBOSE.load(core::sync::atomic::Ordering::Relaxed) && !prompt.is_null() {
        // SAFETY: a NUL-terminated debug prompt from the caller.
        if let Some(s) = unsafe { crate::path::ansi_to_string(prompt) } {
            os_std::eprintln!("[dbg] {}", s.trim_end());
        }
    }
    if !response.is_null() && max > 0 {
        // SAFETY: the caller's response buffer.
        unsafe { *response = 0 };
    }
    0
}

/// No kernel debugger is connected: drop the formatted debug print.
extern "win64" fn DbgPrintEx(component: u32, level: u32, fmt: *const u8) -> u32 {
    if crate::VERBOSE.load(core::sync::atomic::Ordering::Relaxed) && !fmt.is_null() {
        // SAFETY: a NUL-terminated format string from the caller.
        if let Some(s) = unsafe { crate::path::ansi_to_string(fmt) } {
            os_std::eprintln!("[dbg {component}:{level}] {}", s.trim_end());
        }
    }
    0
}

pub fn exports() -> Vec<(&'static str, u64)> {
    let mut exports = export_table![
        NtCreateFile,
        NtOpenFile,
        NtReadFile,
        NtWriteFile,
        NtQueryInformationFile,
        NtClose,
        NtCreateSection,
        NtOpenSection,
        NtQuerySection,
        NtMapViewOfSection,
        NtUnmapViewOfSection,
        NtAllocateVirtualMemory,
        NtFreeVirtualMemory,
        NtProtectVirtualMemory,
        NtQueryVirtualMemory,
        NtCreateThreadEx,
        NtWaitForSingleObject,
        NtDelayExecution,
        NtQueryInformationProcess,
        NtTerminateProcess,
        NtQuerySystemTime,
        RtlNtStatusToDosError,
        RtlNtStatusToDosErrorNoTeb,
        RtlSetLastWin32ErrorAndNtStatusFromNtStatus,
        NtCurrentTeb,
        NtCancelIoFile,
        NtFsControlFile,
        RtlGetLastNtStatus,
        LdrLockLoaderLock,
        LdrRegisterDllNotification,
        LdrUnregisterDllNotification,
        LdrUnlockLoaderLock,
        RtlGetUnloadEventTraceEx,
        RtlGetLastWin32Error,
        RtlSetLastWin32Error,
        RtlGetCurrentPeb,
        RtlGetVersion,
        NtCancelIoFileEx,
        NtDeviceIoControlFile,
        NtOpenDirectoryObject,
        NtQueryDirectoryObject,
        NtQuerySystemInformation,
        RtlDosPathNameToNtPathName_U_WithStatus,
        NtCreateEvent,
        NtOpenEvent,
        NtSetEvent,
        NtResetEvent,
        NtClearEvent,
        NtPulseEvent,
        NtQueryEvent,
        NtCreateMutant,
        NtOpenMutant,
        NtReleaseMutant,
        NtQueryMutant,
        NtCreateSemaphore,
        NtOpenSemaphore,
        NtQuerySemaphore,
        NtDuplicateObject,
        NtFlushBuffersFile,
        NtQueryPerformanceCounter,
        NtCreateTimer,
        NtOpenTimer,
        NtSetTimer,
        NtCancelTimer,
        NtQueryTimer,
        NtCompareObjects,
        NtSetInformationFile,
        NtQueryAttributesFile,
        NtQueryFullAttributesFile,
        NtQueryVolumeInformationFile,
        NtQueryDirectoryFile,
        NtSetInformationProcess,
        NtSetInformationThread,
        NtOpenProcess,
        NtOpenThread,
        NtWriteVirtualMemory,
        NtGetContextThread,
        NtSetContextThread,
        NtSuspendThread,
        NtResumeThread,
        NtWaitForMultipleObjects,
        NtReleaseSemaphore,
        NtAllocateLocallyUniqueId,
        NtYieldExecution,
        NtTestAlert,
        NtAlertThread,
        NtTerminateThread,
        NtQueryTimerResolution,
        NtSetTimerResolution,
        DbgBreakPoint,
        DbgPrompt,
        DbgPrintEx,
        LdrLoadDll,
        LdrUnloadDll,
        LdrGetProcedureAddress,
        LdrGetProcedureAddressEx,
        LdrGetDllHandle,
        LdrGetDllHandleEx,
        LdrQueryProcessModuleInformation,
        LdrFindEntryForAddress,
    ];
    exports.extend(crate::tokens::ntdll_exports());
    exports.extend(crate::security::ntdll_exports());
    // Zw* are the same entry points as Nt* for a user-mode caller (the
    // difference is only the mode the return goes to), so both names
    // export the one implementation.
    exports.extend([
        ("ZwCreateFile", NtCreateFile as *const () as u64),
        ("ZwOpenFile", NtOpenFile as *const () as u64),
        ("ZwReadFile", NtReadFile as *const () as u64),
        ("ZwWriteFile", NtWriteFile as *const () as u64),
        ("ZwQueryInformationFile", NtQueryInformationFile as *const () as u64),
        ("ZwClose", NtClose as *const () as u64),
        ("ZwCreateSection", NtCreateSection as *const () as u64),
        ("ZwOpenSection", NtOpenSection as *const () as u64),
        ("ZwQuerySection", NtQuerySection as *const () as u64),
        ("ZwMapViewOfSection", NtMapViewOfSection as *const () as u64),
        ("ZwUnmapViewOfSection", NtUnmapViewOfSection as *const () as u64),
        ("ZwAllocateVirtualMemory", NtAllocateVirtualMemory as *const () as u64),
        ("ZwFreeVirtualMemory", NtFreeVirtualMemory as *const () as u64),
        ("ZwProtectVirtualMemory", NtProtectVirtualMemory as *const () as u64),
        ("ZwQueryVirtualMemory", NtQueryVirtualMemory as *const () as u64),
        ("ZwCreateThreadEx", NtCreateThreadEx as *const () as u64),
        ("ZwWaitForSingleObject", NtWaitForSingleObject as *const () as u64),
        ("ZwDelayExecution", NtDelayExecution as *const () as u64),
        ("ZwQueryInformationProcess", NtQueryInformationProcess as *const () as u64),
        ("ZwTerminateProcess", NtTerminateProcess as *const () as u64),
        ("ZwQuerySystemTime", NtQuerySystemTime as *const () as u64),
        ("ZwCancelIoFileEx", NtCancelIoFileEx as *const () as u64),
        ("ZwCancelIoFile", NtCancelIoFile as *const () as u64),
        ("ZwDeviceIoControlFile", NtDeviceIoControlFile as *const () as u64),
        ("ZwFsControlFile", NtFsControlFile as *const () as u64),
        ("ZwOpenDirectoryObject", NtOpenDirectoryObject as *const () as u64),
        ("ZwQueryDirectoryObject", NtQueryDirectoryObject as *const () as u64),
        ("ZwQuerySystemInformation", NtQuerySystemInformation as *const () as u64),
        ("ZwCreateEvent", NtCreateEvent as *const () as u64),
        ("ZwOpenEvent", NtOpenEvent as *const () as u64),
        ("ZwSetEvent", NtSetEvent as *const () as u64),
        ("ZwResetEvent", NtResetEvent as *const () as u64),
        ("ZwClearEvent", NtClearEvent as *const () as u64),
        ("ZwPulseEvent", NtPulseEvent as *const () as u64),
        ("ZwQueryEvent", NtQueryEvent as *const () as u64),
        ("ZwCreateMutant", NtCreateMutant as *const () as u64),
        ("ZwOpenMutant", NtOpenMutant as *const () as u64),
        ("ZwReleaseMutant", NtReleaseMutant as *const () as u64),
        ("ZwQueryMutant", NtQueryMutant as *const () as u64),
        ("ZwCreateSemaphore", NtCreateSemaphore as *const () as u64),
        ("ZwOpenSemaphore", NtOpenSemaphore as *const () as u64),
        ("ZwQuerySemaphore", NtQuerySemaphore as *const () as u64),
        ("ZwDuplicateObject", NtDuplicateObject as *const () as u64),
        ("ZwFlushBuffersFile", NtFlushBuffersFile as *const () as u64),
        ("ZwQueryPerformanceCounter", NtQueryPerformanceCounter as *const () as u64),
        ("ZwCreateTimer", NtCreateTimer as *const () as u64),
        ("ZwOpenTimer", NtOpenTimer as *const () as u64),
        ("ZwSetTimer", NtSetTimer as *const () as u64),
        ("ZwCancelTimer", NtCancelTimer as *const () as u64),
        ("ZwQueryTimer", NtQueryTimer as *const () as u64),
        ("ZwCompareObjects", NtCompareObjects as *const () as u64),
        ("ZwSetInformationFile", NtSetInformationFile as *const () as u64),
        ("ZwQueryAttributesFile", NtQueryAttributesFile as *const () as u64),
        ("ZwQueryFullAttributesFile", NtQueryFullAttributesFile as *const () as u64),
        ("ZwQueryVolumeInformationFile", NtQueryVolumeInformationFile as *const () as u64),
        ("ZwQueryDirectoryFile", NtQueryDirectoryFile as *const () as u64),
        ("ZwSetInformationProcess", NtSetInformationProcess as *const () as u64),
        ("ZwSetInformationThread", NtSetInformationThread as *const () as u64),
        ("ZwOpenProcess", NtOpenProcess as *const () as u64),
        ("ZwOpenThread", NtOpenThread as *const () as u64),
        ("ZwWriteVirtualMemory", NtWriteVirtualMemory as *const () as u64),
        ("ZwGetContextThread", NtGetContextThread as *const () as u64),
        ("ZwSetContextThread", NtSetContextThread as *const () as u64),
        ("ZwSuspendThread", NtSuspendThread as *const () as u64),
        ("ZwResumeThread", NtResumeThread as *const () as u64),
        ("ZwWaitForMultipleObjects", NtWaitForMultipleObjects as *const () as u64),
        ("ZwReleaseSemaphore", NtReleaseSemaphore as *const () as u64),
        ("ZwAllocateLocallyUniqueId", NtAllocateLocallyUniqueId as *const () as u64),
        ("ZwYieldExecution", NtYieldExecution as *const () as u64),
        ("ZwTestAlert", NtTestAlert as *const () as u64),
        ("ZwAlertThread", NtAlertThread as *const () as u64),
        ("ZwTerminateThread", NtTerminateThread as *const () as u64),
        ("ZwQueryTimerResolution", NtQueryTimerResolution as *const () as u64),
        ("ZwSetTimerResolution", NtSetTimerResolution as *const () as u64),
    ]);
    exports.extend(crate::exceptions::native_exports());
    exports.extend(crate::rtl::ntdll_exports());
    exports.extend(crate::unwind::ntdll_exports());
    exports.extend(crate::sysext::ntdll_exports());
    exports.extend(crate::seh::ntdll_exports());
    exports.extend(crate::process::ntdll_exports());
    exports.extend(crate::keyed::exports());
    exports.extend(crate::ntreg::exports());
    exports.extend(crate::procinfo::ntdll_exports());
    exports
}
