//! Windows path names and drive letters on the FerNT VFS.
//!
//! `C:` is the FerNT root; mounted volumes become `D:`, `E:`, ... in mount
//! order. Virtual mounts (tmpfs, devfs), the ESP at `/boot` and `/tmp`/`/run`
//! stay below `C:`. `\` and `/` both separate components; `\\?\` prefixes
//! are accepted; `NUL` is `/dev/null`. Names are matched ASCII
//! case-insensitively, component by component, keeping each file's canonical
//! spelling (an exact match wins, as on the VFS); new names keep the
//! caller's spelling. UNC paths do not exist (`ERROR_PATH_NOT_FOUND`).

use crate::error::*;
use alloc::string::String;
use alloc::vec::Vec;
use os_std::fs;

/// TEMP: histogram of file writes, dumped every 1000 calls.
pub fn note_write(path: &str, n: usize) {
    if !crate::EVENTS.load(core::sync::atomic::Ordering::Relaxed) {
        return;
    }
    static N: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    static W: os_std::sync::Mutex<Vec<(String, u64, u64)>> = os_std::sync::Mutex::new(Vec::new());
    let k = N.fetch_add(1, core::sync::atomic::Ordering::Relaxed) + 1;
    let mut list = W.lock().unwrap();
    match list.iter_mut().find(|(p, _, _)| p == path) {
        Some(e) => {
            e.1 += 1;
            e.2 += n as u64;
        }
        None => list.push((String::from(path), 1, n as u64)),
    }
    if k.is_multiple_of(1000) {
        list.sort_unstable_by_key(|a| core::cmp::Reverse(a.1));
        let mut s = String::new();
        for (p, c, b) in list.iter().take(8) {
            core::fmt::Write::write_fmt(&mut s, format_args!(" {}x{c}/{b}B", p)).ok();
        }
        os_std::eprintln!("winrun: write top n={k} tid={}{s}", os_sys::gettid());
        list.clear();
    }
}

/// TEMP: logs every 1000th stat/lstat the shims perform, with its caller tag.
pub fn note_stat(path: &str, what: &str) {
    if !crate::EVENTS.load(core::sync::atomic::Ordering::Relaxed) {
        return;
    }
    static N: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    static STATS: os_std::sync::Mutex<Vec<(String, u64)>> = os_std::sync::Mutex::new(Vec::new());
    let n = N.fetch_add(1, core::sync::atomic::Ordering::Relaxed) + 1;
    let mut list = STATS.lock().unwrap();
    match list.iter_mut().find(|(p, _)| p == path) {
        Some(e) => e.1 += 1,
        None => list.push((String::from(path), 1)),
    }
    if n.is_multiple_of(1000) {
        list.sort_unstable_by_key(|a| core::cmp::Reverse(a.1));
        let mut s = String::new();
        for (p, c) in list.iter().take(8) {
            core::fmt::Write::write_fmt(&mut s, format_args!(" {}x{c}", p)).ok();
        }
        os_std::eprintln!("winrun: stat top n={n} what={what} tid={}{s}", os_sys::gettid());
        list.clear();
    }
}

/// Longest path accepted (Windows `MAX_PATH` does not apply with `\\?\`).
pub const MAX_PATH_CHARS: usize = 4096;

static DRIVES: os_std::sync::Mutex<Option<Vec<(char, String)>>> = os_std::sync::Mutex::new(None);

fn load_drives() -> Vec<(char, String)> {
    let mut out = alloc::vec![('C', String::from("/"))];
    let mut devs = Vec::new();
    if let Ok(st) = os_sys::stat("/") {
        devs.push(st.dev);
    }
    let Ok(mounts) = os_std::system::mounts() else { return out };
    let mut letter = b'D';
    for m in mounts {
        let raw = fernt_abi::ipc::field_str(&m.path);
        let path = if raw == "/" { "/" } else { raw.trim_end_matches('/') };
        let fstype = fernt_abi::ipc::field_str(&m.fstype);
        if path == "/" {
            if !devs.contains(&m.dev) {
                devs.push(m.dev);
            }
            continue;
        }
        if matches!(fstype, "tmpfs" | "devfs" | "proc" | "sysfs") {
            continue;
        }
        if path == "/boot"
            || path.starts_with("/boot/")
            || path == "/dev"
            || path.starts_with("/dev/")
            || path == "/proc"
            || path.starts_with("/proc/")
            || path == "/sys"
            || path.starts_with("/sys/")
            || path == "/tmp"
            || path.starts_with("/tmp/")
            || path == "/run/media"
            || path == "/run"
            || (path.starts_with("/run/") && !path.starts_with("/run/media/"))
        {
            continue;
        }
        if devs.contains(&m.dev) {
            continue;
        }
        if letter > b'Z' {
            break;
        }
        devs.push(m.dev);
        out.push((letter as char, String::from(path)));
        letter += 1;
    }
    out
}

fn cached_drives() -> Vec<(char, String)> {
    let mut g = DRIVES.lock().unwrap();
    if g.is_none() {
        *g = Some(load_drives());
    }
    g.as_ref().unwrap().clone()
}

fn mount_path(path: &str) -> bool {
    path == "/mnt"
        || path.starts_with("/mnt/")
        || path == "/media"
        || path.starts_with("/media/")
        || path == "/run/media"
        || path.starts_with("/run/media/")
}

fn maybe_refresh(path: &str) {
    let path = if path.is_empty() { "/" } else { path };
    let mut g = DRIVES.lock().unwrap();
    let covered = match &*g {
        None => false,
        Some(list) => list.iter().skip(1).any(|(_, r)| {
            path == r.as_str()
                || (path.len() > r.len() && path.starts_with(r.as_str()) && path.as_bytes()[r.len()] == b'/')
        }),
    };
    if g.is_none() || (mount_path(path) && !covered) {
        *g = Some(load_drives());
    }
}

/// Every Windows drive letter and the FerNT path at its root, refreshed
/// from the mount table.
pub fn drives() -> Vec<(char, String)> {
    let list = load_drives();
    *DRIVES.lock().unwrap() = Some(list.clone());
    list
}

/// The FerNT path at the root of drive `letter`, if the drive exists.
pub fn drive_root(letter: char) -> Option<String> {
    let l = letter.to_ascii_uppercase();
    if l == 'C' {
        return Some(String::from("/"));
    }
    if let Some((_, r)) = cached_drives().into_iter().find(|(c, _)| *c == l) {
        return Some(r);
    }
    drives().into_iter().find(|(c, _)| *c == l).map(|(_, r)| r)
}

/// The drive letter and mount root that contain a FerNT path.
pub fn drive_for_fernt(path: &str) -> (char, String) {
    let path = if path.is_empty() { "/" } else { path };
    maybe_refresh(path);
    let mut best = ('C', String::from("/"));
    let mut best_len = 0usize;
    for (l, r) in cached_drives() {
        if l == 'C' || r == "/" {
            continue;
        }
        if path == r || (path.len() > r.len() && path.starts_with(r.as_str()) && path.as_bytes()[r.len()] == b'/') {
            if r.len() > best_len {
                best_len = r.len();
                best = (l, r);
            }
        }
    }
    best
}

pub fn is_drive_root(path: &str) -> bool {
    let path = if path.is_empty() { "/" } else { path };
    let (_, root) = drive_for_fernt(path);
    path == root
}

/// `X:` as its DOS device name (`\Device\HarddiskVolumeN`).
pub fn dos_device(letter: char) -> Option<String> {
    let l = letter.to_ascii_uppercase();
    if !l.is_ascii_uppercase() {
        return None;
    }
    let i = cached_drives().iter().position(|(c, _)| *c == l)?;
    Some(alloc::format!("\\Device\\HarddiskVolume{}", i + 1))
}

/// A Windows path in NT device form (`\Device\HarddiskVolumeN\...`).
pub fn nt_path(win: &str) -> String {
    let b = win.as_bytes();
    let letter = if b.len() >= 2 && b[1] == b':' && b[0].is_ascii_alphabetic() {
        b[0].to_ascii_uppercase() as char
    } else {
        'C'
    };
    let dev = dos_device(letter).unwrap_or_else(|| String::from("\\Device\\HarddiskVolume1"));
    alloc::format!("{dev}{}", win.get(2..).unwrap_or(""))
}

#[derive(Debug, PartialEq, Eq)]
pub enum Special {
    Null,
    ConsoleOut,
    ConsoleIn,
}

/// Translates a Windows path to an absolute FerNT path (not yet matched
/// case-insensitively). Errors are Win32 codes.
pub fn to_fernt(win: &str, cwd: &str) -> Result<String, u32> {
    if win.is_empty() || win.len() > MAX_PATH_CHARS || win.contains('\0') {
        return Err(if win.len() > MAX_PATH_CHARS { ERROR_FILENAME_EXCED_RANGE } else { ERROR_INVALID_NAME });
    }
    let mut p: String = win.replace('/', "\\");
    if p.len() >= 8 && p[..8].eq_ignore_ascii_case("\\\\?\\UNC\\") {
        return Err(ERROR_PATH_NOT_FOUND); // extended UNC path
    }
    if let Some(rest) = p.strip_prefix("\\\\?\\") {
        p = String::from(rest);
    }
    if p.starts_with("\\\\") {
        return Err(ERROR_PATH_NOT_FOUND); // UNC
    }
    let cwd_drive = if cwd.len() >= 2 && cwd.as_bytes()[1] == b':' && cwd.as_bytes()[0].is_ascii_alphabetic() {
        cwd.as_bytes()[0].to_ascii_uppercase() as char
    } else {
        'C'
    };
    let b = p.as_bytes();
    let (target, rooted, rest): (char, bool, &str) = if b.len() >= 2 && b[1] == b':' {
        if !b[0].is_ascii_alphabetic() {
            return Err(ERROR_INVALID_NAME);
        }
        let r = &p[2..];
        (b[0].to_ascii_uppercase() as char, r.starts_with('\\'), r)
    } else {
        (cwd_drive, p.starts_with('\\'), p.as_str())
    };
    let root = drive_root(target).ok_or(ERROR_PATH_NOT_FOUND)?;
    let mut parts: Vec<&str> = Vec::new();
    if !rooted && target == cwd_drive {
        let c = if cwd.len() >= 2 && cwd.as_bytes()[1] == b':' { &cwd[2..] } else { cwd };
        parts.extend(c.split('\\').filter(|s| !s.is_empty() && *s != "." && *s != ".."));
    }
    for comp in rest.split('\\') {
        match comp {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => {
                // Trailing dots and spaces are dropped by Windows.
                let t = c.trim_end_matches(['.', ' ']);
                if t.is_empty() || t.contains(['<', '>', '"', '|', '?', '*', ':']) || t.chars().any(|ch| ch < ' ') {
                    return Err(ERROR_INVALID_NAME);
                }
                parts.push(t);
            }
        }
    }
    let mut out = root;
    if !parts.is_empty() {
        if out != "/" {
            out.push('/');
        }
        out.push_str(&parts.join("/"));
    }
    Ok(out)
}

/// Device names that are not files.
pub fn special(win: &str) -> Option<Special> {
    let last = win.rsplit(['\\', '/']).next().unwrap_or(win);
    let stem = last.split('.').next().unwrap_or("");
    if stem.eq_ignore_ascii_case("NUL") {
        Some(Special::Null)
    } else if last.eq_ignore_ascii_case("CONOUT$") || stem.eq_ignore_ascii_case("CON") {
        Some(Special::ConsoleOut)
    } else if last.eq_ignore_ascii_case("CONIN$") {
        Some(Special::ConsoleIn)
    } else {
        None
    }
}

/// The FerNT path back as a Windows path on its drive.
pub fn to_windows(fernt: &str) -> String {
    let path = if fernt.is_empty() { "/" } else { fernt };
    let (letter, root) = drive_for_fernt(path);
    let mut s = String::new();
    s.push(letter);
    s.push(':');
    s.push('\\');
    if path == root || (root == "/" && path == "/") {
        return s;
    }
    let rest = if root == "/" {
        path.strip_prefix('/').unwrap_or(path)
    } else {
        path.strip_prefix(root.as_str()).unwrap_or("").trim_start_matches('/')
    };
    s.push_str(&rest.replace('/', "\\"));
    s
}

/// Matches `path` (absolute, `/`-separated) case-insensitively. Returns
/// the canonical path and whether the last component exists; a missing
/// directory before the last component is `ERROR_PATH_NOT_FOUND`.
pub fn resolve(path: &str) -> Result<(String, bool), u32> {
    let comps: Vec<&str> = path.split('/').filter(|c| !c.is_empty()).collect();
    let mut cur = String::from("/");
    for (i, comp) in comps.iter().enumerate() {
        let last = i + 1 == comps.len();
        let exact = join(&cur, comp);
        note_stat(&exact, "resolve");
        let found = match fs::symlink_metadata(&exact) {
            Ok(m) => Some((exact, Some(m))),
            Err(_) => find_ci(&cur, comp).map(|n| {
                let p = join(&cur, &n);
                let m = fs::symlink_metadata(&p).ok();
                (p, m)
            }),
        };
        match found {
            Some((p, m)) => {
                if !last {
                    // A link still has to be followed; a plain non-directory
                    // is rejected without a second syscall.
                    let is_dir = match m {
                        Some(m) if m.is_dir() => true,
                        Some(m) if !m.is_symlink() => false,
                        _ => fs::metadata(&p).map(|m| m.is_dir()).unwrap_or(false),
                    };
                    if !is_dir {
                        return Err(ERROR_PATH_NOT_FOUND);
                    }
                }
                cur = p;
            }
            None if last => return Ok((join(&cur, comp), false)),
            None => return Err(ERROR_PATH_NOT_FOUND),
        }
    }
    Ok((cur, true))
}

fn join(dir: &str, name: &str) -> String {
    let mut s = String::from(dir);
    if !s.ends_with('/') {
        s.push('/');
    }
    s.push_str(name);
    s
}

fn find_ci(dir: &str, name: &str) -> Option<String> {
    let rd = fs::read_dir(dir).ok()?;
    for e in rd {
        if e.file_name().eq_ignore_ascii_case(name) {
            return Some(String::from(e.file_name()));
        }
    }
    None
}

/// Decodes a NUL-terminated UTF-16 string.
///
/// # Safety
/// `p` must point to a readable NUL-terminated UTF-16 string.
pub unsafe fn wide_to_string(p: *const u16) -> Option<String> {
    if p.is_null() {
        return None;
    }
    let mut n = 0;
    // SAFETY: the caller guarantees a terminator within readable memory.
    while unsafe { *p.add(n) } != 0 {
        n += 1;
        if n > MAX_PATH_CHARS * 8 {
            return None;
        }
    }
    // SAFETY: `n` units were just read.
    let units = unsafe { core::slice::from_raw_parts(p, n) };
    Some(char::decode_utf16(units.iter().copied()).map(|c| c.unwrap_or('\u{FFFD}')).collect())
}

/// A NUL-terminated ANSI string as NUL-terminated UTF-16, for forwarding
/// an -A function to its -W implementation (None for NULL).
///
/// # Safety
/// As [`ansi_to_string`].
pub unsafe fn ansi_to_wide(p: *const u8) -> Option<Vec<u16>> {
    // SAFETY: forwarded.
    unsafe { ansi_to_string(p) }.map(|s| s.encode_utf16().chain(core::iter::once(0)).collect())
}

/// Decodes a NUL-terminated ANSI string (treated as UTF-8, bytes above
/// 0x7F that are not valid UTF-8 as Latin-1).
///
/// # Safety
/// `p` must point to a readable NUL-terminated byte string.
pub unsafe fn ansi_to_string(p: *const u8) -> Option<String> {
    if p.is_null() {
        return None;
    }
    let mut n = 0;
    // SAFETY: as above.
    while unsafe { *p.add(n) } != 0 {
        n += 1;
        if n > MAX_PATH_CHARS * 8 {
            return None;
        }
    }
    // SAFETY: `n` bytes were just read.
    let bytes = unsafe { core::slice::from_raw_parts(p, n) };
    Some(match core::str::from_utf8(bytes) {
        Ok(s) => String::from(s),
        Err(_) => bytes.iter().map(|&b| b as char).collect(),
    })
}
