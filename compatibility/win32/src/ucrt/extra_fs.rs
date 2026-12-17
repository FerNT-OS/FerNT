//! Additional filesystem functions of the filesystem contract: find
//! enumeration, path splitting/joining, drive and disk information, and
//! PATH searching.

use super::fs;
use super::*;
use alloc::string::String;

k32fn!(fn find_first_file = "FindFirstFileW"(pattern: *const u16, data: *mut u8) -> u64);
k32fn!(fn find_next_file = "FindNextFileW"(h: u64, data: *mut u8) -> i32);
k32fn!(fn find_close_handle = "FindClose"(h: u64) -> i32);
k32fn!(fn get_disk_free = "GetDiskFreeSpaceW"(root: *const u16, spc: *mut u32, bps: *mut u32, free: *mut u32, total: *mut u32) -> i32);
k32fn!(fn set_current_directory = "SetCurrentDirectoryW"(p: *const u16) -> i32);
k32fn!(fn get_env_w = "GetEnvironmentVariableW"(name: *const u16, buf: *mut u16, size: u32) -> u32);

// ---- find enumeration -----------------------------------------------------------------

fn read_u32(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
}

fn filetime_secs(lo: u32, hi: u32) -> i64 {
    let ticks = lo as u64 | ((hi as u64) << 32);
    ((ticks as i128 - 116_444_736_000_000_000i128) / 10_000_000) as i64
}

fn fill_find(out: u64, data: &[u8; 592], wide: bool, time64: bool, size64: bool) {
    if out == 0 {
        return;
    }
    let unit = if wide { 2usize } else { 1usize };
    let (tc, ta, tw, sz, name_off) = match (time64, size64) {
        (true, true) => (8usize, 16, 24, 32, 40usize),
        (true, false) => (8, 16, 24, 32, 36),
        (false, true) => (4, 8, 12, 16, 24),
        (false, false) => (4, 8, 12, 16, 20),
    };
    let total = name_off + 260 * unit;
    let attrib = read_u32(data, 0);
    let t_create = filetime_secs(read_u32(data, 4), read_u32(data, 8));
    let t_access = filetime_secs(read_u32(data, 12), read_u32(data, 16));
    let t_write = filetime_secs(read_u32(data, 20), read_u32(data, 24));
    let size = read_u32(data, 32) as u64 | ((read_u32(data, 28) as u64) << 32);
    // SAFETY: caller's destination buffer of the selected _finddata layout.
    unsafe {
        core::ptr::write_bytes(out as *mut u8, 0, total);
        put_u32(out, 0, attrib);
        if time64 {
            put_i64(out, tc, t_create);
            put_i64(out, ta, t_access);
            put_i64(out, tw, t_write);
        } else {
            put_u32(out, tc, t_create as i32 as u32);
            put_u32(out, ta, t_access as i32 as u32);
            put_u32(out, tw, t_write as i32 as u32);
        }
        if size64 {
            put_i64(out, sz, size as i64);
        } else {
            put_u32(out, sz, size as u32);
        }
        let src = data.as_ptr().add(44) as *const u16;
        if wide {
            let dst = (out as *mut u8).add(name_off) as *mut u16;
            let mut n = 0usize;
            while n < 259 {
                let u = core::ptr::read_unaligned(src.add(n));
                if u == 0 {
                    break;
                }
                core::ptr::write_unaligned(dst.add(n), u);
                n += 1;
            }
        } else {
            let dst = (out as *mut u8).add(name_off);
            let mut units = Vec::new();
            let mut n = 0usize;
            while n < 259 {
                let u = core::ptr::read_unaligned(src.add(n));
                if u == 0 {
                    break;
                }
                units.push(u);
                n += 1;
            }
            let text = String::from_utf16_lossy(&units).into_bytes();
            let k = text.len().min(259);
            core::ptr::copy_nonoverlapping(text.as_ptr(), dst, k);
            *dst.add(k) = 0;
        }
    }
}

fn put_u32(p: u64, off: usize, v: u32) {
    // SAFETY: caller checks the destination layout.
    unsafe { core::ptr::write_unaligned((p as *mut u8).add(off) as *mut u32, v) };
}

fn put_i64(p: u64, off: usize, v: i64) {
    // SAFETY: caller checks the destination layout.
    unsafe { core::ptr::write_unaligned((p as *mut u8).add(off) as *mut i64, v) };
}

fn find_first(pattern: Vec<u16>, out: u64, wide: bool, time64: bool, size64: bool) -> i64 {
    if out == 0 {
        return invalid(EINVAL, -1);
    }
    let mut p = pattern;
    p.push(0);
    let mut data = [0u8; 592];
    let h = find_first_file(p.as_ptr(), data.as_mut_ptr());
    if h == u64::MAX {
        dosmaperr(get_last_error());
        return -1;
    }
    fill_find(out, &data, wide, time64, size64);
    h as i64
}

fn find_next(h: i64, out: u64, wide: bool, time64: bool, size64: bool) -> i32 {
    if h < 0 || out == 0 {
        return invalid(EINVAL, -1);
    }
    let mut data = [0u8; 592];
    if find_next_file(h as u64, data.as_mut_ptr()) == 0 {
        dosmaperr(get_last_error());
        return -1;
    }
    fill_find(out, &data, wide, time64, size64);
    0
}

fn find_close(h: i64) -> i32 {
    if h < 0 {
        return invalid(EINVAL, -1);
    }
    if find_close_handle(h as u64) == 0 {
        dosmaperr(get_last_error());
        return -1;
    }
    0
}

macro_rules! find_narrow {
    ($first:ident, $next:ident, $time64:expr, $size64:expr) => {
        extern "win64" fn $first(pattern: *const u8, out: u64) -> i64 {
            validate!(!pattern.is_null(), EINVAL, -1);
            find_first(fs::widen_path(pattern), out, false, $time64, $size64)
        }
        extern "win64" fn $next(h: i64, out: u64) -> i32 {
            find_next(h, out, false, $time64, $size64)
        }
    };
}

macro_rules! find_wide {
    ($first:ident, $next:ident, $time64:expr, $size64:expr) => {
        extern "win64" fn $first(pattern: *const u16, out: u64) -> i64 {
            validate!(!pattern.is_null(), EINVAL, -1);
            find_first(fs::wide_path(pattern), out, true, $time64, $size64)
        }
        extern "win64" fn $next(h: i64, out: u64) -> i32 {
            find_next(h, out, true, $time64, $size64)
        }
    };
}

find_narrow!(_findfirst32, _findnext32, false, false);
find_narrow!(_findfirst32i64, _findnext32i64, false, true);
find_narrow!(_findfirst64, _findnext64, true, true);
find_narrow!(_findfirst64i32, _findnext64i32, true, false);
find_wide!(_wfindfirst32, _wfindnext32, false, false);
find_wide!(_wfindfirst32i64, _wfindnext32i64, false, true);
find_wide!(_wfindfirst64, _wfindnext64, true, true);
find_wide!(_wfindfirst64i32, _wfindnext64i32, true, false);

// ---- path splitting and joining -------------------------------------------------------

trait PathCh: Copy + PartialEq + Default {
    fn slash(self) -> bool;
    fn colon(self) -> bool;
    fn dot(self) -> bool;
}

impl PathCh for u8 {
    fn slash(self) -> bool {
        self == b'\\' || self == b'/'
    }
    fn colon(self) -> bool {
        self == b':'
    }
    fn dot(self) -> bool {
        self == b'.'
    }
}

impl PathCh for u16 {
    fn slash(self) -> bool {
        self == b'\\' as u16 || self == b'/' as u16
    }
    fn colon(self) -> bool {
        self == b':' as u16
    }
    fn dot(self) -> bool {
        self == b'.' as u16
    }
}

struct Parts {
    drive: (usize, usize),
    dir: (usize, usize),
    fname: (usize, usize),
    ext: (usize, usize),
}

fn split_parts<T: PathCh>(p: &[T]) -> Parts {
    let mut drive_end = 0usize;
    if p.len() >= 2 && p[1].colon() {
        drive_end = 2;
    }
    let rest = &p[drive_end..];
    let last_sep = rest.iter().rposition(|c| c.slash());
    let (dir_len, name_start) = match last_sep {
        Some(i) => (i + 1, i + 1),
        None => (0, 0),
    };
    let name = &rest[name_start..];
    let dot = name.iter().rposition(|c| c.dot());
    let (fname_len, ext_start) = match dot {
        Some(i) => (i, i),
        None => (name.len(), name.len()),
    };
    Parts {
        drive: (0, drive_end),
        dir: (drive_end, drive_end + dir_len),
        fname: (drive_end + name_start, drive_end + name_start + fname_len),
        ext: (drive_end + name_start + ext_start, p.len()),
    }
}

fn splitpath<T: PathCh>(path: *const T, drive: *mut T, dir: *mut T, fname: *mut T, ext: *mut T) {
    if path.is_null() {
        return;
    }
    let mut n = 0usize;
    // SAFETY: NUL-terminated path.
    while unsafe { *path.add(n) } != T::default() {
        n += 1;
    }
    let p = unsafe { core::slice::from_raw_parts(path, n) };
    let parts = split_parts(p);
    for (dst, range) in [(drive, parts.drive), (dir, parts.dir), (fname, parts.fname), (ext, parts.ext)] {
        if !dst.is_null() {
            let len = range.1 - range.0;
            unsafe {
                core::ptr::copy_nonoverlapping(p.as_ptr().add(range.0), dst, len);
                *dst.add(len) = T::default();
            }
        }
    }
}

fn splitpath_s<T: PathCh>(
    path: *const T,
    drive: *mut T,
    drive_n: usize,
    dir: *mut T,
    dir_n: usize,
    fname: *mut T,
    fname_n: usize,
    ext: *mut T,
    ext_n: usize,
) -> i32 {
    validate!(!path.is_null(), EINVAL, EINVAL);
    let parts = {
        let mut n = 0usize;
        // SAFETY: NUL-terminated path.
        while unsafe { *path.add(n) } != T::default() {
            n += 1;
        }
        let p = unsafe { core::slice::from_raw_parts(path, n) };
        (p, split_parts(p))
    };
    let (p, parts) = parts;
    let slots = [
        (drive, drive_n, parts.drive),
        (dir, dir_n, parts.dir),
        (fname, fname_n, parts.fname),
        (ext, ext_n, parts.ext),
    ];
    for &(dst, cap, range) in &slots {
        if dst.is_null() {
            if cap != 0 {
                return invalid(EINVAL, EINVAL);
            }
        } else if cap == 0 {
            return invalid(EINVAL, EINVAL);
        } else {
            let len = range.1 - range.0;
            if len + 1 > cap {
                for &(d, _, _) in &slots {
                    if !d.is_null() {
                        // SAFETY: non-empty destination.
                        unsafe { *d = T::default() };
                    }
                }
                set_errno(ERANGE);
                return ERANGE;
            }
        }
    }
    for &(dst, cap, range) in &slots {
        if !dst.is_null() {
            let len = range.1 - range.0;
            let _ = cap;
            // SAFETY: capacity checked above.
            unsafe {
                core::ptr::copy_nonoverlapping(p.as_ptr().add(range.0), dst, len);
                *dst.add(len) = T::default();
            }
        }
    }
    0
}

extern "win64" fn _splitpath(path: *const u8, drive: *mut u8, dir: *mut u8, fname: *mut u8, ext: *mut u8) {
    splitpath(path, drive, dir, fname, ext);
}

extern "win64" fn _wsplitpath(path: *const u16, drive: *mut u16, dir: *mut u16, fname: *mut u16, ext: *mut u16) {
    splitpath(path, drive, dir, fname, ext);
}

extern "win64" fn _splitpath_s(
    path: *const u8,
    drive: *mut u8,
    dn: usize,
    dir: *mut u8,
    dirn: usize,
    fname: *mut u8,
    fn_: usize,
    ext: *mut u8,
    extn: usize,
) -> i32 {
    splitpath_s(path, drive, dn, dir, dirn, fname, fn_, ext, extn)
}

extern "win64" fn _wsplitpath_s(
    path: *const u16,
    drive: *mut u16,
    dn: usize,
    dir: *mut u16,
    dirn: usize,
    fname: *mut u16,
    fn_: usize,
    ext: *mut u16,
    extn: usize,
) -> i32 {
    splitpath_s(path, drive, dn, dir, dirn, fname, fn_, ext, extn)
}

fn makepath_s<T: PathCh>(out: *mut T, cap: usize, parts: [*const T; 4]) -> i32 {
    validate!(!out.is_null() && cap > 0, EINVAL, EINVAL);
    let mut total = 0usize;
    for part in parts {
        if !part.is_null() {
            let mut n = 0usize;
            // SAFETY: NUL-terminated component.
            while n < usize::MAX && unsafe { *part.add(n) } != T::default() {
                n += 1;
            }
            total += n;
        }
    }
    if total + 1 > cap {
        // SAFETY: cap > 0.
        unsafe { *out = T::default() };
        set_errno(ERANGE);
        return ERANGE;
    }
    let mut at = 0usize;
    for part in parts {
        if part.is_null() {
            continue;
        }
        let mut n = 0usize;
        loop {
            let c = unsafe { *part.add(n) };
            if c == T::default() {
                break;
            }
            // SAFETY: capacity checked.
            unsafe { *out.add(at) = c };
            at += 1;
            n += 1;
        }
    }
    // SAFETY: total + 1 <= cap.
    unsafe { *out.add(at) = T::default() };
    0
}

fn makepath<T: PathCh>(out: *mut T, parts: [*const T; 4]) {
    if out.is_null() {
        return;
    }
    let mut at = 0usize;
    for part in parts {
        if part.is_null() {
            continue;
        }
        let mut n = 0usize;
        loop {
            let c = unsafe { *part.add(n) };
            if c == T::default() {
                break;
            }
            unsafe { *out.add(at) = c };
            at += 1;
            n += 1;
        }
    }
    unsafe { *out.add(at) = T::default() };
}

extern "win64" fn _makepath(dst: *mut u8, drive: *const u8, dir: *const u8, fname: *const u8, ext: *const u8) {
    makepath(dst, [drive, dir, fname, ext]);
}

extern "win64" fn _wmakepath(dst: *mut u16, drive: *const u16, dir: *const u16, fname: *const u16, ext: *const u16) {
    makepath(dst, [drive, dir, fname, ext]);
}

extern "win64" fn _makepath_s(
    dst: *mut u8,
    cap: usize,
    drive: *const u8,
    dir: *const u8,
    fname: *const u8,
    ext: *const u8,
) -> i32 {
    makepath_s(dst, cap, [drive, dir, fname, ext])
}

extern "win64" fn _wmakepath_s(
    dst: *mut u16,
    cap: usize,
    drive: *const u16,
    dir: *const u16,
    fname: *const u16,
    ext: *const u16,
) -> i32 {
    makepath_s(dst, cap, [drive, dir, fname, ext])
}

// ---- drives and disk information -----------------------------------------------------

fn current_drive_letter() -> char {
    let cwd = os_std::env::current_dir().map(|p| String::from(p.as_str())).unwrap_or_else(|_| String::from("/"));
    crate::path::drive_for_fernt(&cwd).0
}

extern "win64" fn _getdrive() -> i32 {
    (current_drive_letter() as u8 - b'A' + 1) as i32
}

extern "win64" fn _chdrive(drive: i32) -> i32 {
    if !(1..=26).contains(&drive) {
        ptd().doserrno = 15;
        set_errno(EACCES);
        return -1;
    }
    let letter = (b'A' + (drive as u8 - 1)) as char;
    if letter == current_drive_letter() {
        return 0;
    }
    if crate::path::drive_root(letter).is_none() {
        ptd().doserrno = 15;
        set_errno(EACCES);
        return -1;
    }
    let root = [letter as u16, b':' as u16, b'\\' as u16, 0];
    if set_current_directory(root.as_ptr()) == 0 {
        dosmaperr(get_last_error());
        -1
    } else {
        0
    }
}

#[repr(C)]
struct DiskFree {
    total_clusters: u32,
    free_clusters: u32,
    sectors_per_cluster: u32,
    bytes_per_sector: u32,
}

extern "win64" fn _getdiskfree(drive: i32, out: *mut DiskFree) -> i32 {
    if !(0..=26).contains(&drive) {
        ptd().doserrno = 15;
        set_errno(EACCES);
        return -1;
    }
    validate!(!out.is_null(), EINVAL, -1);
    let root;
    let root_ptr = if drive == 0 {
        core::ptr::null()
    } else {
        let letter = (b'A' + (drive as u8 - 1)) as u16;
        root = [letter, b':' as u16, b'\\' as u16, 0];
        root.as_ptr()
    };
    let (mut spc, mut bps, mut free, mut total) = (0u32, 0u32, 0u32, 0u32);
    if get_disk_free(root_ptr, &mut spc, &mut bps, &mut free, &mut total) == 0 {
        dosmaperr(get_last_error());
        return -1;
    }
    // SAFETY: validated destination.
    unsafe {
        *out = DiskFree { total_clusters: total, free_clusters: free, sectors_per_cluster: spc, bytes_per_sector: bps };
    }
    0
}

// ---- PATH searching ------------------------------------------------------------------

fn env_value(name: &[u8]) -> Vec<u16> {
    let mut n: Vec<u16> = String::from_utf8_lossy(name).encode_utf16().collect();
    n.push(0);
    let need = get_env_w(n.as_ptr(), core::ptr::null_mut(), 0);
    if need == 0 {
        return Vec::new();
    }
    let mut buf = alloc::vec![0u16; need as usize];
    let got = get_env_w(n.as_ptr(), buf.as_mut_ptr(), need);
    buf.truncate(got as usize);
    buf
}

fn has_path_sep(p: &[u16]) -> bool {
    p.iter().any(|&c| c == b'\\' as u16 || c == b'/' as u16 || c == b':' as u16)
}

fn search_file(filename: &[u16], var: &[u8]) -> Option<Vec<u16>> {
    let mut f = filename.to_vec();
    f.push(0);
    if has_path_sep(filename) {
        return (fs::get_file_attributes(f.as_ptr()) != u32::MAX).then(|| filename.to_vec());
    }
    let value = env_value(var);
    if value.is_empty() {
        return None;
    }
    for dir in value.split(|&c| c == b';' as u16) {
        let mut full: Vec<u16> = dir.to_vec();
        if !full.is_empty() && full.last() != Some(&(b'\\' as u16)) && full.last() != Some(&(b'/' as u16)) {
            full.push(b'\\' as u16);
        }
        full.extend_from_slice(filename);
        let mut z = full.clone();
        z.push(0);
        if fs::get_file_attributes(z.as_ptr()) != u32::MAX {
            return Some(full);
        }
    }
    None
}

extern "win64" fn _wsearchenv(filename: *const u16, varname: *const u16, pathbuf: *mut u16) {
    if filename.is_null() || varname.is_null() || pathbuf.is_null() {
        return;
    }
    let file = unsafe { wstr(filename) };
    let var = String::from_utf16_lossy(unsafe { wstr(varname) }).into_bytes();
    let found = search_file(file, &var);
    // SAFETY: caller's buffer is large enough for a full path.
    unsafe {
        if let Some(p) = found {
            core::ptr::copy_nonoverlapping(p.as_ptr(), pathbuf, p.len());
            *pathbuf.add(p.len()) = 0;
        } else {
            *pathbuf = 0;
        }
    }
}

extern "win64" fn _searchenv(filename: *const u8, varname: *const u8, pathbuf: *mut u8) {
    if filename.is_null() || varname.is_null() || pathbuf.is_null() {
        return;
    }
    let file: Vec<u16> = String::from_utf8_lossy(unsafe { cstr(filename) }).encode_utf16().collect();
    let var = unsafe { cstr(varname) };
    let found = search_file(&file, var);
    // SAFETY: caller's buffer is large enough for a full path.
    unsafe {
        if let Some(p) = found {
            let text = String::from_utf16_lossy(&p).into_bytes();
            core::ptr::copy_nonoverlapping(text.as_ptr(), pathbuf, text.len());
            *pathbuf.add(text.len()) = 0;
        } else {
            *pathbuf = 0;
        }
    }
}

extern "win64" fn _searchenv_s(filename: *const u8, varname: *const u8, pathbuf: *mut u8, cap: usize) -> i32 {
    validate!(!filename.is_null() && !varname.is_null() && !pathbuf.is_null() && cap > 0, EINVAL, EINVAL);
    let file: Vec<u16> = String::from_utf8_lossy(unsafe { cstr(filename) }).encode_utf16().collect();
    let var = unsafe { cstr(varname) };
    let found = search_file(&file, var);
    let text = found.map(|p| String::from_utf16_lossy(&p).into_bytes()).unwrap_or_default();
    if text.len() + 1 > cap {
        // SAFETY: cap > 0.
        unsafe { *pathbuf = 0 };
        set_errno(ERANGE);
        return ERANGE;
    }
    // SAFETY: checked capacity.
    unsafe {
        core::ptr::copy_nonoverlapping(text.as_ptr(), pathbuf, text.len());
        *pathbuf.add(text.len()) = 0;
    }
    0
}

extern "win64" fn _wsearchenv_s(filename: *const u16, varname: *const u16, pathbuf: *mut u16, cap: usize) -> i32 {
    validate!(!filename.is_null() && !varname.is_null() && !pathbuf.is_null() && cap > 0, EINVAL, EINVAL);
    let file = unsafe { wstr(filename) };
    let var = String::from_utf16_lossy(unsafe { wstr(varname) }).into_bytes();
    let found = search_file(file, &var).unwrap_or_default();
    if found.len() + 1 > cap {
        // SAFETY: cap > 0.
        unsafe { *pathbuf = 0 };
        set_errno(ERANGE);
        return ERANGE;
    }
    // SAFETY: checked capacity.
    unsafe {
        core::ptr::copy_nonoverlapping(found.as_ptr(), pathbuf, found.len());
        *pathbuf.add(found.len()) = 0;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rd_u32(p: *const u8, off: usize) -> u32 {
        unsafe { core::ptr::read_unaligned(p.add(off) as *const u32) }
    }
    fn rd_i64(p: *const u8, off: usize) -> i64 {
        unsafe { core::ptr::read_unaligned(p.add(off) as *const i64) }
    }

    #[test]
    fn split_and_join_paths() {
        let path = b"C:\\dir\\file.txt\0";
        let parts = split_parts(unsafe { cstr(path.as_ptr()) });
        assert_eq!(parts.drive, (0, 2));
        assert_eq!(parts.dir, (2, 7));
        assert_eq!(parts.fname, (7, 11));
        assert_eq!(parts.ext, (11, 15));

        let mut drive = [0u8; 4];
        let mut dir = [0u8; 8];
        let mut fname = [0u8; 8];
        let mut ext = [0u8; 8];
        let r = _splitpath_s(
            path.as_ptr(),
            drive.as_mut_ptr(),
            4,
            dir.as_mut_ptr(),
            8,
            fname.as_mut_ptr(),
            8,
            ext.as_mut_ptr(),
            8,
        );
        assert_eq!(r, 0);
        assert_eq!(unsafe { cstr(drive.as_ptr()) }, b"C:");
        assert_eq!(unsafe { cstr(dir.as_ptr()) }, b"\\dir\\");
        assert_eq!(unsafe { cstr(fname.as_ptr()) }, b"file");
        assert_eq!(unsafe { cstr(ext.as_ptr()) }, b".txt");

        let small = [0u8; 2];
        let r = _splitpath_s(
            path.as_ptr(),
            drive.as_mut_ptr(),
            4,
            dir.as_mut_ptr(),
            8,
            fname.as_mut_ptr(),
            small.len(),
            ext.as_mut_ptr(),
            8,
        );
        assert_eq!(r, ERANGE);
        assert_eq!(small[0], 0);

        let mut joined = [0u8; 32];
        let r = _makepath_s(
            joined.as_mut_ptr(),
            joined.len(),
            b"C:\0".as_ptr(),
            b"\\dir\\\0".as_ptr(),
            b"file\0".as_ptr(),
            b".txt\0".as_ptr(),
        );
        assert_eq!(r, 0);
        assert_eq!(unsafe { cstr(joined.as_ptr()) }, b"C:\\dir\\file.txt");
    }

    #[test]
    fn find_data_layouts() {
        let mut data = [0u8; 592];
        let ft = ((100i64 + 11_644_473_600i64) * 10_000_000i64) as u64;
        for off in [4usize, 12, 20] {
            data[off..off + 8].copy_from_slice(&ft.to_le_bytes());
        }
        data[0..4].copy_from_slice(&0x20u32.to_le_bytes());
        data[28..32].copy_from_slice(&0u32.to_le_bytes());
        data[32..36].copy_from_slice(&0x1234u32.to_le_bytes());
        let name: Vec<u16> = "test.txt".encode_utf16().collect();
        for (i, u) in name.iter().enumerate() {
            let off = 44 + i * 2;
            data[off..off + 2].copy_from_slice(&u.to_le_bytes());
        }
        let mut out = [0u64; 40];
        let p = out.as_mut_ptr() as u64;
        fill_find(p, &data, false, true, false);
        let bytes = out.as_mut_ptr() as *const u8;
        assert_eq!(rd_u32(bytes, 0), 0x20);
        assert_eq!(rd_i64(bytes, 8), 100);
        assert_eq!(rd_i64(bytes, 16), 100);
        assert_eq!(rd_i64(bytes, 24), 100);
        assert_eq!(rd_u32(bytes, 32), 0x1234);
        assert_eq!(unsafe { cstr(bytes.add(36)) }, b"test.txt");

        let mut wout = [0u64; 80];
        let wp = wout.as_mut_ptr() as u64;
        fill_find(wp, &data, true, true, true);
        let wb = wout.as_mut_ptr() as *const u8;
        assert_eq!(rd_u32(wb, 0), 0x20);
        assert_eq!(rd_i64(wb, 8), 100);
        assert_eq!(rd_i64(wb, 32), 0x1234);
        let wname = unsafe { core::slice::from_raw_parts(wb.add(40) as *const u16, 8) };
        assert_eq!(wname, &name[..]);
    }
}

pub fn exports() -> Vec<(&'static str, u64)> {
    let mut v = export_table![
        _findfirst32,
        _findnext32,
        _findfirst32i64,
        _findnext32i64,
        _findfirst64,
        _findnext64,
        _findfirst64i32,
        _findnext64i32,
        _wfindfirst32,
        _wfindnext32,
        _wfindfirst32i64,
        _wfindnext32i64,
        _wfindfirst64,
        _wfindnext64,
        _wfindfirst64i32,
        _wfindnext64i32,
        _splitpath,
        _wsplitpath,
        _splitpath_s,
        _wsplitpath_s,
        _makepath,
        _wmakepath,
        _makepath_s,
        _wmakepath_s,
        _getdrive,
        _chdrive,
        _getdiskfree,
        _searchenv,
        _searchenv_s,
        _wsearchenv,
        _wsearchenv_s,
    ];
    v.push(("_findclose", find_close as *const () as u64));
    v.push(("_findfirst", _findfirst64i32 as *const () as u64));
    v
}
