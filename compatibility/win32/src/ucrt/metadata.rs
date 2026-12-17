//! Windows CRT stat layouts, readonly-mode changes and temporary names.
//! File data comes from Win32 handles; paths retain the runtime's C: map.
use super::*;

k32fn!(fn info = "GetFileInformationByHandle"(h: u64, p: *mut u32) -> i32);
k32fn!(fn kind = "GetFileType"(h: u64) -> u32);
k32fn!(fn create = "CreateFileW"(p: *const u16, a: u32, s: u32, sa: u64, d: u32, f: u32, t: u64) -> u64);
k32fn!(fn close = "CloseHandle"(h: u64) -> i32);
k32fn!(fn drives = "GetLogicalDrives"() -> u32);
k32fn!(fn set_attributes = "SetFileAttributesW"(p: *const u16, a: u32) -> i32);

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Header {
    dev: u32,
    ino: u16,
    mode: u16,
    nlink: i16,
    uid: i16,
    gid: i16,
    rdev: u32,
}

#[repr(C)]
#[derive(Default)]
struct Stat64 {
    header: Header,
    size: i64,
    atime: i64,
    mtime: i64,
    ctime: i64,
}
#[repr(C)]
#[derive(Default)]
struct Stat64i32 {
    header: Header,
    size: i32,
    atime: i64,
    mtime: i64,
    ctime: i64,
}

const _: () = assert!(core::mem::size_of::<Stat64>() == 56);
const _: () = assert!(core::mem::size_of::<Stat64i32>() == 48);

fn stat(h: u64, executable: bool) -> Result<Stat64, i32> {
    let ft = kind(h);
    if ft == 2 || ft == 3 {
        return Ok(Stat64 {
            header: Header { mode: if ft == 2 { 0x2000 } else { 0x1000 }, nlink: 1, ..Header::default() },
            ..Stat64::default()
        });
    }
    let mut b = [0u32; 13];
    if info(h, b.as_mut_ptr()) == 0 {
        dosmaperr(get_last_error());
        return Err(errno());
    }
    let directory = b[0] & 0x10 != 0;
    let mut mode = if directory { 0x4000 } else { 0x8000 } | 0o444;
    if b[0] & 1 == 0 {
        mode |= 0o222;
    }
    if directory || executable {
        mode |= 0o111;
    }
    let seconds = |i| {
        let ticks = b[i] as u64 | (b[i + 1] as u64) << 32;
        ((ticks as i128 - 116_444_736_000_000_000i128) / 10_000_000) as i64
    };
    Ok(Stat64 {
        header: Header { dev: 2, rdev: 2, mode, nlink: b[10].min(i16::MAX as u32) as i16, ..Header::default() },
        size: (b[9] as u64 | (b[8] as u64) << 32) as i64,
        atime: seconds(3),
        mtime: seconds(5),
        ctime: seconds(1),
    })
}

fn by_path(p: *const u16) -> Result<Stat64, i32> {
    // SAFETY: callers validate a NUL-terminated path.
    let path = unsafe { wstr(p) };
    let name = alloc::string::String::from_utf16_lossy(path).to_ascii_lowercase();
    let executable = [".exe", ".com", ".bat", ".cmd"].iter().any(|s| name.ends_with(s));
    // FILE_FLAG_BACKUP_SEMANTICS permits directory metadata handles.
    let h = create(p, 0, 7, 0, 3, 0x0200_0000, 0);
    if h == u64::MAX {
        dosmaperr(get_last_error());
        return Err(errno());
    }
    let value = stat(h, executable);
    close(h);
    value
}

extern "win64" fn _wstat64(p: *const u16, out: *mut Stat64) -> i32 {
    validate!(!p.is_null() && !out.is_null(), EINVAL, -1);
    match by_path(p) {
        Ok(s) => {
            /* SAFETY: validated destination with the _stat64 layout. */
            unsafe { *out = s };
            0
        }
        Err(_) => -1,
    }
}

fn write_small(out: *mut Stat64i32, s: Stat64) -> i32 {
    let Ok(size) = i32::try_from(s.size) else {
        set_errno(ERANGE);
        return -1;
    };
    // SAFETY: callers validate the destination with the _stat64i32 layout.
    unsafe { *out = Stat64i32 { header: s.header, size, atime: s.atime, mtime: s.mtime, ctime: s.ctime } };
    0
}

extern "win64" fn _wstat64i32(p: *const u16, out: *mut Stat64i32) -> i32 {
    validate!(!p.is_null() && !out.is_null(), EINVAL, -1);
    by_path(p).map_or(-1, |s| write_small(out, s))
}

extern "win64" fn _fstat64i32(fd: i32, out: *mut Stat64i32) -> i32 {
    validate!(!out.is_null(), EINVAL, -1);
    let Some(h) = lowio::handle_of(fd) else { return invalid(EBADF, -1) };
    stat(h, false).map_or(-1, |s| write_small(out, s))
}

#[repr(C)]
#[derive(Default)]
struct Stat32 {
    header: Header,
    size: i32,
    atime: i32,
    mtime: i32,
    ctime: i32,
}

#[repr(C)]
#[derive(Default)]
struct Stat32i64 {
    header: Header,
    _pad: u32,
    size: i64,
    atime: i32,
    mtime: i32,
    ctime: i32,
    _tail: u32,
}

fn time32(v: i64) -> Option<i32> {
    i32::try_from(v).ok()
}

fn write_32(out: *mut Stat32, s: Stat64) -> i32 {
    let size = match i32::try_from(s.size) {
        Ok(v) => v,
        Err(_) => {
            set_errno(ERANGE);
            return -1;
        }
    };
    let (Some(atime), Some(mtime), Some(ctime)) = (time32(s.atime), time32(s.mtime), time32(s.ctime)) else {
        set_errno(ERANGE);
        return -1;
    };
    // SAFETY: caller validates the destination with the _stat32 layout.
    unsafe { *out = Stat32 { header: s.header, size, atime, mtime, ctime } };
    0
}

fn write_32i64(out: *mut Stat32i64, s: Stat64) -> i32 {
    let (Some(atime), Some(mtime), Some(ctime)) = (time32(s.atime), time32(s.mtime), time32(s.ctime)) else {
        set_errno(ERANGE);
        return -1;
    };
    // SAFETY: caller validates the destination with the _stat32i64 layout.
    unsafe {
        *out = Stat32i64 { header: s.header, _pad: 0, size: s.size, atime, mtime, ctime, _tail: 0 };
    }
    0
}

extern "win64" fn _stat64(p: *const u8, out: *mut Stat64) -> i32 {
    validate!(!p.is_null(), EINVAL, -1);
    _wstat64(fs::widen_path(p).as_ptr(), out)
}

extern "win64" fn _stat64i32(p: *const u8, out: *mut Stat64i32) -> i32 {
    validate!(!p.is_null(), EINVAL, -1);
    _wstat64i32(fs::widen_path(p).as_ptr(), out)
}

extern "win64" fn _stat32(p: *const u8, out: *mut Stat32) -> i32 {
    validate!(!p.is_null() && !out.is_null(), EINVAL, -1);
    match by_path(fs::widen_path(p).as_ptr()) {
        Ok(s) => write_32(out, s),
        Err(_) => -1,
    }
}

extern "win64" fn _wstat32(p: *const u16, out: *mut Stat32) -> i32 {
    validate!(!p.is_null() && !out.is_null(), EINVAL, -1);
    match by_path(p) {
        Ok(s) => write_32(out, s),
        Err(_) => -1,
    }
}

extern "win64" fn _stat32i64(p: *const u8, out: *mut Stat32i64) -> i32 {
    validate!(!p.is_null() && !out.is_null(), EINVAL, -1);
    match by_path(fs::widen_path(p).as_ptr()) {
        Ok(s) => write_32i64(out, s),
        Err(_) => -1,
    }
}

extern "win64" fn _wstat32i64(p: *const u16, out: *mut Stat32i64) -> i32 {
    validate!(!p.is_null() && !out.is_null(), EINVAL, -1);
    match by_path(p) {
        Ok(s) => write_32i64(out, s),
        Err(_) => -1,
    }
}

extern "win64" fn _fstat64(fd: i32, out: *mut Stat64) -> i32 {
    validate!(!out.is_null(), EINVAL, -1);
    let Some(h) = lowio::handle_of(fd) else { return invalid(EBADF, -1) };
    match stat(h, false) {
        Ok(s) => {
            // SAFETY: validated destination.
            unsafe { *out = s };
            0
        }
        Err(_) => -1,
    }
}

extern "win64" fn _fstat32(fd: i32, out: *mut Stat32) -> i32 {
    validate!(!out.is_null(), EINVAL, -1);
    let Some(h) = lowio::handle_of(fd) else { return invalid(EBADF, -1) };
    match stat(h, false) {
        Ok(s) => write_32(out, s),
        Err(_) => -1,
    }
}

extern "win64" fn _fstat32i64(fd: i32, out: *mut Stat32i64) -> i32 {
    validate!(!out.is_null(), EINVAL, -1);
    let Some(h) = lowio::handle_of(fd) else { return invalid(EBADF, -1) };
    match stat(h, false) {
        Ok(s) => write_32i64(out, s),
        Err(_) => -1,
    }
}

extern "win64" fn _getdrives() -> u32 {
    drives()
}

fn chmod(p: *const u16, mode: i32) -> i32 {
    validate!(!p.is_null(), EINVAL, -1);
    validate!(mode & !0x180 == 0, EINVAL, -1);
    let a = fs::get_file_attributes(p);
    if a == u32::MAX {
        dosmaperr(get_last_error());
        return -1;
    }
    let attrs = if mode & 0x80 != 0 { a & !1 } else { a | 1 };
    if set_attributes(p, attrs) == 0 {
        dosmaperr(get_last_error());
        -1
    } else {
        0
    }
}

extern "win64" fn _wchmod(p: *const u16, mode: i32) -> i32 {
    chmod(p, mode)
}

extern "win64" fn _chmod(p: *const u8, mode: i32) -> i32 {
    validate!(!p.is_null(), EINVAL, -1);
    chmod(fs::widen_path(p).as_ptr(), mode)
}

// ---- utime ----------------------------------------------------------------------------

k32fn!(fn set_file_time = "SetFileTime"(h: u64, c: *const u64, a: *const u64, w: *const u64) -> i32);

fn unix_to_filetime(sec: i64) -> u64 {
    let v = (sec as i128 + 11_644_473_600i128) * 10_000_000i128;
    v.clamp(1, u64::MAX as i128) as u64
}

fn now_unix() -> i64 {
    (os_sys::clock(fernt_abi::CLOCK_REALTIME).unwrap_or(0) / 1_000_000_000) as i64
}

fn set_times(h: u64, actime: Option<i64>, modtime: Option<i64>) -> i32 {
    let a = actime.map(unix_to_filetime);
    let w = modtime.map(unix_to_filetime);
    let ap = a.as_ref().map_or(core::ptr::null(), |v| v as *const u64);
    let wp = w.as_ref().map_or(core::ptr::null(), |v| v as *const u64);
    if set_file_time(h, core::ptr::null(), ap, wp) == 0 {
        dosmaperr(get_last_error());
        -1
    } else {
        0
    }
}

extern "win64" fn _futime64(fd: i32, times: *const [i64; 2]) -> i32 {
    let Some(h) = lowio::handle_of(fd) else { return invalid(EBADF, -1) };
    if times.is_null() {
        let t = now_unix();
        set_times(h, Some(t), Some(t))
    } else {
        // SAFETY: caller's _utimbuf64.
        let [a, m] = unsafe { *times };
        set_times(h, (a >= 0).then_some(a), (m >= 0).then_some(m))
    }
}

extern "win64" fn _futime32(fd: i32, times: *const [i32; 2]) -> i32 {
    let Some(h) = lowio::handle_of(fd) else { return invalid(EBADF, -1) };
    if times.is_null() {
        let t = now_unix();
        set_times(h, Some(t), Some(t))
    } else {
        // SAFETY: caller's _utimbuf (32-bit time_t).
        let [a, m] = unsafe { *times };
        set_times(h, (a >= 0).then_some(a as i64), (m >= 0).then_some(m as i64))
    }
}

fn utime_path(p: *const u16, actime: Option<i64>, modtime: Option<i64>) -> i32 {
    validate!(!p.is_null(), EINVAL, -1);
    let h = create(p, 0x100, 7, 0, 3, 0x0200_0000, 0);
    if h == u64::MAX {
        dosmaperr(get_last_error());
        return -1;
    }
    let r = set_times(h, actime, modtime);
    close(h);
    r
}

extern "win64" fn _wutime64(p: *const u16, times: *const [i64; 2]) -> i32 {
    if times.is_null() {
        let t = now_unix();
        utime_path(p, Some(t), Some(t))
    } else {
        // SAFETY: caller's _utimbuf64.
        let [a, m] = unsafe { *times };
        utime_path(p, (a >= 0).then_some(a), (m >= 0).then_some(m))
    }
}

extern "win64" fn _utime64(p: *const u8, times: *const [i64; 2]) -> i32 {
    validate!(!p.is_null(), EINVAL, -1);
    _wutime64(fs::widen_path(p).as_ptr(), times)
}

extern "win64" fn _wutime32(p: *const u16, times: *const [i32; 2]) -> i32 {
    if times.is_null() {
        let t = now_unix();
        utime_path(p, Some(t), Some(t))
    } else {
        // SAFETY: caller's _utimbuf (32-bit time_t).
        let [a, m] = unsafe { *times };
        utime_path(p, (a >= 0).then_some(a as i64), (m >= 0).then_some(m as i64))
    }
}

extern "win64" fn _utime32(p: *const u8, times: *const [i32; 2]) -> i32 {
    validate!(!p.is_null(), EINVAL, -1);
    _wutime32(fs::widen_path(p).as_ptr(), times)
}

// Legacy MSVCRT names: time_t is 64-bit on x64, so they take _utimbuf64.
extern "win64" fn _utime(p: *const u8, times: *const [i64; 2]) -> i32 {
    _utime64(p, times)
}

extern "win64" fn utime(p: *const u8, times: *const [i64; 2]) -> i32 {
    _utime64(p, times)
}

extern "win64" fn _wutime(p: *const u16, times: *const [i64; 2]) -> i32 {
    _wutime64(p, times)
}

extern "win64" fn _futime(fd: i32, times: *const [i64; 2]) -> i32 {
    _futime64(fd, times)
}

/// Choose an absent name; like the UCRT this does not create a file.
/// The caller must still create it atomically (e.g. _O_CREAT|_O_EXCL).
fn mktemp<T: Copy + Into<u32> + From<u8>>(p: *mut T, cap: usize) -> i32 {
    validate!(!p.is_null() && cap > 0, EINVAL, EINVAL);
    let mut n = 0;
    // SAFETY: read no more than the declared buffer capacity.
    while n < cap && unsafe { (*p.add(n)).into() } != 0 {
        n += 1;
    }
    if n == cap || n < 6 || (n - 6..n).any(|i| unsafe { (*p.add(i)).into() } != b'X' as u32) {
        // SAFETY: cap > 0.
        unsafe { *p = T::from(0) };
        return invalid(EINVAL, EINVAL);
    }
    let pid = crate::kernel32::pid() % 100_000;
    for letter in b'a'..=b'z' {
        let mut number = pid;
        // SAFETY: the six trailing Xs lie within the checked buffer.
        unsafe {
            *p.add(n - 6) = T::from(letter);
            for i in (n - 5..n).rev() {
                *p.add(i) = T::from(b'0' + (number % 10) as u8);
                number /= 10;
            }
        }
        let units: Vec<u16> = (0..n).map(|i| unsafe { (*p.add(i)).into() } as u16).collect();
        let mut path: Vec<u16> = if core::mem::size_of::<T>() == 1 {
            let bytes: Vec<u8> = units.iter().map(|&c| c as u8).collect();
            alloc::string::String::from_utf8_lossy(&bytes).encode_utf16().collect()
        } else {
            units
        };
        path.push(0);
        if fs::get_file_attributes(path.as_ptr()) == u32::MAX {
            let error = get_last_error();
            // Only a missing file name means the candidate is free; a
            // missing parent directory is a real error.
            if error == 2 {
                return 0;
            }
            // SAFETY: cap > 0.
            unsafe { *p = T::from(0) };
            dosmaperr(error);
            return errno();
        }
    }
    // SAFETY: cap > 0.
    unsafe { *p = T::from(0) };
    set_errno(EEXIST);
    EEXIST
}

extern "win64" fn _mktemp_s(p: *mut u8, n: usize) -> i32 {
    mktemp(p, n)
}
extern "win64" fn _wmktemp_s(p: *mut u16, n: usize) -> i32 {
    mktemp(p, n)
}

extern "win64" fn _mktemp(p: *mut u8) -> *mut u8 {
    if p.is_null() {
        return core::ptr::null_mut();
    }
    let mut n = 0usize;
    while n < 4096 && unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    if mktemp(p, n + 1) == 0 {
        p
    } else {
        core::ptr::null_mut()
    }
}

extern "win64" fn _wmktemp(p: *mut u16) -> *mut u16 {
    if p.is_null() {
        return core::ptr::null_mut();
    }
    let mut n = 0usize;
    while n < 4096 && unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    if mktemp(p, n + 1) == 0 {
        p
    } else {
        core::ptr::null_mut()
    }
}

pub fn exports() -> Vec<(&'static str, u64)> {
    export_table![
        _wstat64,
        _wstat64i32,
        _stat64,
        _stat64i32,
        _wstat32,
        _wstat32i64,
        _stat32,
        _stat32i64,
        _fstat64,
        _fstat64i32,
        _fstat32,
        _fstat32i64,
        _getdrives,
        _wchmod,
        _chmod,
        _wutime64,
        _utime64,
        _wutime32,
        _utime32,
        _utime,
        utime,
        _wutime,
        _futime64,
        _futime32,
        _futime,
        _mktemp_s,
        _wmktemp_s,
        _mktemp,
        _wmktemp,
    ]
}
