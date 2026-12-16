//! C: maps to the FerNT root; mounted volumes remain accessible below it.
//! Volume information and directory enumeration use the real VFS.
#![allow(non_snake_case)]
use crate::{
    error::*,
    kernel32::{self, fail, out_w},
    path, teb,
};
use alloc::{collections::BTreeMap, string::String, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};
use fernt_abi::{FileStat, FsStat};
use os_std::{fs, sync::Mutex};

fn locate(p: *const u16) -> Result<String, u32> {
    let win = unsafe { path::wide_to_string(p) }.unwrap_or_else(|| String::from("C:\\"));
    let cwd = path::to_windows(os_std::env::current_dir().map_err(|_| ERROR_PATH_NOT_FOUND)?.as_str());
    path::resolve(&path::to_fernt(&win, &cwd)?)
        .and_then(|(p, exists)| if exists { Ok(p) } else { Err(ERROR_PATH_NOT_FOUND) })
}
fn usage(p: *const u16) -> Result<FsStat, u32> {
    os_sys::statfs(&locate(p)?).map_err(errno_to_win32)
}

pub(crate) extern "win64" fn GetLogicalDriveStringsW(size: u32, out: *mut u16) -> u32 {
    let drives = path::drives();
    let need = drives.len() * 4 + 1;
    if out.is_null() || (size as usize) < need {
        return need as u32;
    }
    let mut at = 0usize;
    unsafe {
        for (letter, _) in &drives {
            *out.add(at) = *letter as u16;
            *out.add(at + 1) = b':' as u16;
            *out.add(at + 2) = b'\\' as u16;
            *out.add(at + 3) = 0;
            at += 4;
        }
        *out.add(at) = 0;
    }
    (need - 1) as u32
}
extern "win64" fn GetLogicalDrives() -> u32 {
    let mut mask = 0u32;
    for (letter, _) in path::drives() {
        mask |= 1u32 << (letter as u8 - b'A');
    }
    mask
}
pub(crate) extern "win64" fn GetDriveTypeW(root: *const u16) -> u32 {
    let s = match usage(root) {
        Ok(s) => s,
        Err(_) => return 1,
    };
    if fernt_abi::ipc::field_str(&s.fstype) == "tmpfs" {
        return 6;
    }
    match locate(root) {
        Ok(p) if p == "/media" || p.starts_with("/media/") || p == "/run/media" || p.starts_with("/run/media/") => 2,
        _ => 3,
    }
}
pub(crate) extern "win64" fn GetDiskFreeSpaceExW(
    root: *const u16,
    avail: *mut u64,
    total: *mut u64,
    free: *mut u64,
) -> i32 {
    let s = match usage(root) {
        Ok(s) => s,
        Err(e) => return fail(e, 0),
    };
    unsafe {
        if !avail.is_null() {
            *avail = s.free_blocks.saturating_mul(s.block_size);
        }
        if !total.is_null() {
            *total = s.total_blocks.saturating_mul(s.block_size);
        }
        if !free.is_null() {
            *free = s.free_blocks.saturating_mul(s.block_size);
        }
    }
    1
}
extern "win64" fn GetDiskFreeSpaceA(
    root: *const u8,
    sectors: *mut u32,
    bytes: *mut u32,
    free: *mut u32,
    total: *mut u32,
) -> i32 {
    // SAFETY: NULL (the current drive) or a NUL-terminated name.
    let w = unsafe { path::ansi_to_wide(root) };
    GetDiskFreeSpaceW(w.as_ref().map_or(core::ptr::null(), |w| w.as_ptr()), sectors, bytes, free, total)
}
extern "win64" fn GetDiskFreeSpaceW(
    root: *const u16,
    sectors: *mut u32,
    bytes: *mut u32,
    free: *mut u32,
    total: *mut u32,
) -> i32 {
    let s = match usage(root) {
        Ok(s) => s,
        Err(e) => return fail(e, 0),
    };
    unsafe {
        if !sectors.is_null() {
            *sectors = (s.block_size / 512).max(1) as u32;
        }
        if !bytes.is_null() {
            *bytes = 512;
        }
        if !free.is_null() {
            *free = s.free_blocks.min(u32::MAX as u64) as u32;
        }
        if !total.is_null() {
            *total = s.total_blocks.min(u32::MAX as u64) as u32;
        }
    }
    1
}
#[allow(clippy::too_many_arguments)]
extern "win64" fn GetVolumeInformationA(
    root: *const u8,
    label: *mut u8,
    label_cap: u32,
    serial: *mut u32,
    max_component: *mut u32,
    flags: *mut u32,
    fsname: *mut u8,
    fs_cap: u32,
) -> i32 {
    // SAFETY: NULL or a NUL-terminated root.
    let wroot: Option<Vec<u16>> = unsafe { crate::path::ansi_to_wide(root) };
    let mut wl = alloc::vec![0u16; label_cap as usize];
    let mut wf = alloc::vec![0u16; fs_cap as usize];
    let ok = GetVolumeInformationW(
        wroot.as_ref().map_or(core::ptr::null(), |w| w.as_ptr()),
        if label.is_null() { core::ptr::null_mut() } else { wl.as_mut_ptr() },
        label_cap,
        serial,
        max_component,
        flags,
        if fsname.is_null() { core::ptr::null_mut() } else { wf.as_mut_ptr() },
        fs_cap,
    );
    if ok != 0 {
        let narrow = |w: &[u16]| String::from_utf16_lossy(&w[..w.iter().position(|&u| u == 0).unwrap_or(w.len())]);
        crate::kernel32::out_a(&narrow(&wl), label, label_cap);
        crate::kernel32::out_a(&narrow(&wf), fsname, fs_cap);
    }
    ok
}

extern "win64" fn GetVolumeInformationW(
    root: *const u16,
    label: *mut u16,
    label_cap: u32,
    serial: *mut u32,
    max_component: *mut u32,
    flags: *mut u32,
    fsname: *mut u16,
    fs_cap: u32,
) -> i32 {
    let s = match usage(root) {
        Ok(s) => s,
        Err(e) => return fail(e, 0),
    };
    let fstype = fernt_abi::ipc::field_str(&s.fstype);
    // A mount's source is its display label. The serial is FerNT's volume id.
    let mount = os_std::system::mounts().unwrap_or_default().into_iter().find(|m| m.dev == s.dev);
    let name = mount.as_ref().map_or("FerNT", |m| os_std::system::field_str(&m.source));
    if (!label.is_null() && label_cap <= name.encode_utf16().count() as u32)
        || (!fsname.is_null() && fs_cap <= fstype.encode_utf16().count() as u32)
    {
        return fail(ERROR_INSUFFICIENT_BUFFER, 0);
    }
    unsafe {
        if !serial.is_null() {
            *serial = s.dev as u32;
        }
        if !max_component.is_null() {
            *max_component = 255;
        }
        if !flags.is_null() {
            const FILE_CASE_PRESERVED_NAMES: u32 = 0x2;
            const FILE_UNICODE_ON_DISK: u32 = 0x4;
            const FILE_PERSISTENT_ACLS: u32 = 0x8;
            const FILE_SUPPORTS_REPARSE_POINTS: u32 = 0x80;
            const FILE_NAMED_STREAMS: u32 = 0x40000;
            const FILE_READ_ONLY_VOLUME: u32 = 0x80000;
            let mut f = 2 | 4;
            if fstype == "ntfs" {
                f |= FILE_CASE_PRESERVED_NAMES
                    | FILE_UNICODE_ON_DISK
                    | FILE_PERSISTENT_ACLS
                    | FILE_SUPPORTS_REPARSE_POINTS
                    | FILE_NAMED_STREAMS;
            }
            if s.flags & fernt_abi::MOUNT_READ_ONLY != 0 {
                f |= FILE_READ_ONLY_VOLUME;
            }
            *flags = f;
        }
    }
    out_w(name, label, label_cap);
    let fs_display: &str = match fstype {
        "ntfs" => "NTFS",
        "fat32" => "FAT32",
        "exfat" => "exFAT",
        "ext4" => "EXT4",
        _ => fstype,
    };
    out_w(fs_display, fsname, fs_cap);
    1
}

struct Search {
    rows: Vec<(String, FileStat)>,
    next: usize,
}
static SEARCHES: Mutex<BTreeMap<u64, Search>> = Mutex::new(BTreeMap::new());
static NEXT: AtomicU64 = AtomicU64::new(0x5000_0000);

fn matches(pattern: &str, name: &str) -> bool {
    if pattern == "*.*" {
        return true;
    }
    let p = pattern.as_bytes();
    let n = name.as_bytes();
    let (mut i, mut j, mut star, mut retry) = (0, 0, None, 0);
    while j < n.len() {
        if i < p.len() && (p[i] == b'?' || p[i].eq_ignore_ascii_case(&n[j])) {
            i += 1;
            j += 1;
        } else if i < p.len() && p[i] == b'*' {
            star = Some(i);
            i += 1;
            retry = j;
        } else if let Some(s) = star {
            retry += 1;
            j = retry;
            i = s + 1;
        } else {
            return false;
        }
    }
    while i < p.len() && p[i] == b'*' {
        i += 1;
    }
    i == p.len()
}
fn write_find(out: u64, name: &str, st: &FileStat) -> i32 {
    if out == 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let name: Vec<u16> = name.encode_utf16().collect();
    if name.len() >= 260 {
        return fail(ERROR_FILENAME_EXCED_RANGE, 0);
    }
    // WIN32_FIND_DATAW: DWORDs/FILETIMEs followed by 260 WCHARs + 14 WCHARs.
    unsafe {
        core::ptr::write_bytes(out as *mut u8, 0, 592);
        teb::put(out, 0, kernel32::attributes(st));
        for (off, ns) in [(4, st.ctime_ns), (12, st.atime_ns), (20, st.mtime_ns)] {
            teb::put(out, off, kernel32::filetime(ns));
        }
        teb::put(out, 28, (st.size >> 32) as u32);
        teb::put(out, 32, st.size as u32);
        core::ptr::copy_nonoverlapping(name.as_ptr(), (out + 44) as *mut u16, name.len());
    }
    1
}
fn matches_exact(pattern: &str, name: &str) -> bool {
    if pattern == "*.*" {
        return true;
    }
    let p = pattern.as_bytes();
    let n = name.as_bytes();
    let (mut i, mut j, mut star, mut retry) = (0, 0, None, 0);
    while j < n.len() {
        if i < p.len() && (p[i] == b'?' || p[i] == n[j]) {
            i += 1;
            j += 1;
        } else if i < p.len() && p[i] == b'*' {
            star = Some(i);
            i += 1;
            retry = j;
        } else if let Some(s) = star {
            retry += 1;
            j = retry;
            i = s + 1;
        } else {
            return false;
        }
    }
    while i < p.len() && p[i] == b'*' {
        i += 1;
    }
    i == p.len()
}

pub(crate) extern "win64" fn FindFirstFileW(pattern: *const u16, out: u64) -> u64 {
    find_first(pattern, out, false)
}

/// FIND_FIRST_EX_CASE_SENSITIVE compares the pattern's characters as they
/// are; the default search folds ASCII case like Windows does.
pub(crate) fn find_first(pattern: *const u16, out: u64, case_sensitive: bool) -> u64 {
    if out == 0 {
        return fail(ERROR_INVALID_PARAMETER, u64::MAX);
    }
    let Some(win) = (unsafe { path::wide_to_string(pattern) }) else {
        return fail(ERROR_INVALID_PARAMETER, u64::MAX);
    };
    let win = win.replace('/', "\\");
    let (dir, pattern) = win.rsplit_once('\\').unwrap_or((".", &win));
    let rooted_drive;
    let dir = if dir.len() == 2 && dir.ends_with(':') {
        rooted_drive = alloc::format!("{dir}\\");
        rooted_drive.as_str()
    } else {
        dir
    };
    let cwd = path::to_windows(
        os_std::env::current_dir().map(|p| String::from(p.as_str())).unwrap_or_else(|_| String::from("/")).as_str(),
    );
    let dir = match path::to_fernt(if dir.is_empty() { "\\" } else { dir }, &cwd)
        .and_then(|p| path::resolve(&p).map(|(p, _)| p))
    {
        Ok(p) => p,
        Err(e) => return fail(e, u64::MAX),
    };
    let rd = match fs::read_dir(&dir) {
        Ok(r) => r,
        Err(_) => return fail(ERROR_PATH_NOT_FOUND, u64::MAX),
    };
    let mut rows = Vec::new();
    // Every directory but a drive's root lists "." and ".." first, so a
    // search of an empty directory with "*" finds them rather than failing
    // with ERROR_FILE_NOT_FOUND (directory enumerators rely on this).
    if !path::is_drive_root(&dir) {
        let parent = dir.rsplit_once('/').map_or("/", |(p, _)| if p.is_empty() { "/" } else { p });
        for (name, at) in [(".", dir.as_str()), ("..", parent)] {
            if if case_sensitive { matches_exact(pattern, name) } else { matches(pattern, name) } {
                if let Ok(st) = os_sys::stat(at) {
                    rows.push((String::from(name), st));
                }
            }
        }
    }
    for entry in rd {
        let name = entry.file_name();
        if if case_sensitive { matches_exact(pattern, name) } else { matches(pattern, name) } {
            if let Ok(st) = os_sys::lstat(&alloc::format!("{dir}/{name}")) {
                rows.push((String::from(name), st));
            }
        }
    }
    let Some((name, st)) = rows.first() else {
        return fail(ERROR_FILE_NOT_FOUND, u64::MAX);
    };
    if write_find(out, name, st) == 0 {
        return u64::MAX;
    }
    let mut searches = SEARCHES.lock().unwrap();
    if searches.len() >= 256 {
        return fail(ERROR_TOO_MANY_OPEN_FILES, u64::MAX);
    }
    let h = NEXT.fetch_add(4, Ordering::Relaxed);
    searches.insert(h, Search { rows, next: 1 });
    h
}
extern "win64" fn FindNextFileW(h: u64, out: u64) -> i32 {
    let mut searches = SEARCHES.lock().unwrap();
    let Some(s) = searches.get_mut(&h) else {
        return fail(ERROR_INVALID_HANDLE, 0);
    };
    let Some((name, st)) = s.rows.get(s.next) else {
        return fail(18, 0);
    };
    let ok = write_find(out, name, st);
    if ok != 0 {
        s.next += 1;
    }
    ok
}
/// WIN32_FIND_DATAW (592 bytes) → WIN32_FIND_DATAA (320 bytes): the same
/// 44-byte head, then cFileName[260] and cAlternateFileName[14] in the
/// ANSI code page (UTF-8).
/// A WIN32_FIND_DATAW, aligned for its UTF-16 file names.
#[repr(C, align(8))]
struct FindDataW([u8; 592]);

fn find_data_to_ansi(w: &[u8; 592], out: u64) -> i32 {
    // SAFETY: the name at offset 44 is NUL-terminated within 260 units.
    let name = unsafe { path::wide_to_string(w.as_ptr().add(44) as *const u16) }.unwrap_or_default();
    if name.len() >= 260 {
        return fail(ERROR_FILENAME_EXCED_RANGE, 0);
    }
    // SAFETY: the caller's 320-byte WIN32_FIND_DATAA.
    unsafe {
        core::ptr::write_bytes(out as *mut u8, 0, 320);
        core::ptr::copy_nonoverlapping(w.as_ptr(), out as *mut u8, 44);
        core::ptr::copy_nonoverlapping(name.as_ptr(), (out + 44) as *mut u8, name.len());
    }
    1
}
extern "win64" fn FindFirstFileA(pattern: *const u8, out: u64) -> u64 {
    if out == 0 {
        return fail(ERROR_INVALID_PARAMETER, u64::MAX);
    }
    // SAFETY: a NUL-terminated pattern.
    let Some(p) = (unsafe { path::ansi_to_wide(pattern) }) else { return fail(ERROR_INVALID_PARAMETER, u64::MAX) };
    let mut w = FindDataW([0u8; 592]);
    let h = FindFirstFileW(p.as_ptr(), w.0.as_mut_ptr() as u64);
    if h != u64::MAX && find_data_to_ansi(&w.0, out) == 0 {
        FindClose(h);
        return u64::MAX;
    }
    h
}
extern "win64" fn FindNextFileA(h: u64, out: u64) -> i32 {
    if out == 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let mut w = FindDataW([0u8; 592]);
    if FindNextFileW(h, w.0.as_mut_ptr() as u64) == 0 {
        return 0;
    }
    find_data_to_ansi(&w.0, out)
}
extern "win64" fn FindClose(h: u64) -> i32 {
    if SEARCHES.lock().unwrap().remove(&h).is_some() {
        1
    } else {
        fail(ERROR_INVALID_HANDLE, 0)
    }
}
/// A drive's DOS device name (`\Device\HarddiskVolumeN`). With a NULL
/// name the list of drive names (`C:`) separated by NULs is returned.
extern "win64" fn QueryDosDeviceW(name: *const u16, buf: *mut u16, max: u32) -> u32 {
    // SAFETY: NULL or a NUL-terminated name.
    let n = unsafe { path::wide_to_string(name) };
    let drives = path::drives();
    let targets: Vec<String> = match n.as_deref() {
        None => drives.iter().map(|(l, _)| alloc::format!("{l}:")).collect(),
        Some(d) => {
            let b = d.as_bytes();
            if b.len() != 2 || b[1] != b':' || !b[0].is_ascii_alphabetic() {
                return fail(ERROR_FILE_NOT_FOUND, 0);
            }
            let l = b[0].to_ascii_uppercase() as char;
            match drives.iter().position(|(dl, _)| *dl == l) {
                Some(i) => alloc::vec![alloc::format!("\\Device\\HarddiskVolume{}", i + 1)],
                None => return fail(ERROR_FILE_NOT_FOUND, 0),
            }
        }
    };
    let mut w = Vec::new();
    for target in &targets {
        w.extend(target.encode_utf16());
        w.push(0);
    }
    w.push(0);
    if buf.is_null() || (max as usize) < w.len() {
        return fail(ERROR_INSUFFICIENT_BUFFER, 0);
    }
    // SAFETY: the caller's buffer of `max` units.
    unsafe { core::ptr::copy_nonoverlapping(w.as_ptr(), buf, w.len()) };
    w.len() as u32
}
/// The drive root of the volume containing `name`.
extern "win64" fn GetVolumePathNameW(name: *const u16, buf: *mut u16, len: u32) -> i32 {
    // SAFETY: a NUL-terminated name.
    let Some(text) = (unsafe { path::wide_to_string(name) }) else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    let cwd =
        path::to_windows(os_std::env::current_dir().map(|p| String::from(p.as_str())).unwrap_or_default().as_str());
    let fernt = match path::to_fernt(&text, &cwd) {
        Ok(p) => p,
        Err(e) => return fail(e, 0),
    };
    let (letter, _) = path::drive_for_fernt(&fernt);
    let out = alloc::format!("{letter}:\\");
    let r = kernel32::out_w(&out, buf, len);
    if r >= len {
        return fail(ERROR_FILENAME_EXCED_RANGE, 0);
    }
    1
}
/// FindFirstFileExW's search with the result in WIN32_FIND_DATAA: both
/// info levels (standard, basic) fill the same structure.
extern "win64" fn FindFirstFileExA(pattern: *const u8, level: u32, data: u64, op: u32, filter: u64, flags: u32) -> u64 {
    if data == 0 {
        return fail(ERROR_INVALID_PARAMETER, u64::MAX);
    }
    // SAFETY: a NUL-terminated pattern.
    let Some(p) = (unsafe { path::ansi_to_wide(pattern) }) else { return fail(ERROR_INVALID_PARAMETER, u64::MAX) };
    let mut w = FindDataW([0u8; 592]);
    let h = crate::files::FindFirstFileExW(p.as_ptr(), level, w.0.as_mut_ptr() as u64, op, filter, flags);
    if h != u64::MAX && find_data_to_ansi(&w.0, data) == 0 {
        FindClose(h);
        return u64::MAX;
    }
    h
}

pub fn exports() -> Vec<(&'static str, u64)> {
    export_table![
        GetLogicalDriveStringsW,
        GetLogicalDrives,
        GetDriveTypeW,
        GetDiskFreeSpaceExW,
        GetDiskFreeSpaceW,
        QueryDosDeviceW,
        GetVolumePathNameW,
        GetDiskFreeSpaceA,
        GetVolumeInformationW,
        GetVolumeInformationA,
        FindFirstFileW,
        FindFirstFileA,
        FindNextFileA,
        FindNextFileW,
        FindClose,
        FindFirstFileExA,
    ]
}
