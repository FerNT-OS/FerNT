//! shlwapi path helpers and the WinRT string/activation entry points of
//! combase. HSTRINGs are real counted strings; FerNT registers no WinRT
//! runtime classes, so activation reports REGDB_E_CLASSNOTREG.
#![allow(non_snake_case)]
use crate::kernel32;
use alloc::string::String;
use alloc::vec::Vec;

const MAX_PATH: usize = 260;
const S_FALSE: u32 = 1;

/// # Safety
/// `p` is a NUL-terminated UTF-16 string.
unsafe fn read(p: *const u16) -> Vec<u16> {
    let mut n = 0;
    // SAFETY: the caller's guarantee.
    while unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    // SAFETY: `n` units were just read.
    unsafe { core::slice::from_raw_parts(p, n) }.to_vec()
}

/// # Safety
/// `p` has room for MAX_PATH units.
unsafe fn write(p: *mut u16, s: &[u16]) {
    // SAFETY: the caller's guarantee; s.len() < MAX_PATH is checked by callers.
    unsafe {
        core::ptr::copy_nonoverlapping(s.as_ptr(), p, s.len());
        *p.add(s.len()) = 0;
    }
}

const BS: u16 = b'\\' as u16;

/// Length of the root ("C:\", "\", "\\server\share") of a path.
fn root_len(s: &[u16]) -> usize {
    if s.len() >= 2 && s[1] == b':' as u16 {
        return if s.get(2) == Some(&BS) { 3 } else { 2 };
    }
    if s.len() >= 2 && s[0] == BS && s[1] == BS {
        // \\server\share
        let mut parts = 0;
        for (i, &c) in s.iter().enumerate().skip(2) {
            if c == BS {
                parts += 1;
                if parts == 2 {
                    return i;
                }
            }
        }
        return s.len();
    }
    usize::from(s.first() == Some(&BS))
}

/// Removes the last element and its backslash; TRUE if anything changed.
pub(crate) extern "win64" fn PathRemoveFileSpecW(p: *mut u16) -> i32 {
    if p.is_null() {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated path buffer.
    let s = unsafe { read(p) };
    let root = root_len(&s);
    let cut = match s.iter().rposition(|&c| c == BS) {
        Some(i) if i >= root => i,
        Some(_) | None if s.len() > root => root,
        _ => return 0,
    };
    let cut = if cut < root { root } else { cut };
    if cut == s.len() {
        return 0;
    }
    // SAFETY: shortening in place.
    unsafe { *p.add(cut) = 0 };
    1
}

/// Resolves "." and ".." elements after the root.
fn canonicalize(s: &[u16]) -> Vec<u16> {
    let root = root_len(s);
    let mut parts: Vec<&[u16]> = Vec::new();
    for part in s[root..].split(|&c| c == BS) {
        match part {
            [] => {}
            [d] if *d == b'.' as u16 => {}
            [a, b] if *a == b'.' as u16 && *b == b'.' as u16 => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    let mut out = s[..root].to_vec();
    for (i, p) in parts.iter().enumerate() {
        if i > 0 || (!out.is_empty() && out.last() != Some(&BS)) {
            out.push(BS);
        }
        out.extend_from_slice(p);
    }
    if s.last() == Some(&BS) && !parts.is_empty() {
        out.push(BS);
    }
    out
}

pub(crate) extern "win64" fn PathAppendW(p: *mut u16, more: *const u16) -> i32 {
    if p.is_null() || more.is_null() {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated strings.
    let (base, add) = unsafe { (read(p), read(more)) };
    if add.len() >= 2 && add[0] == BS && add[1] == BS {
        return 0; // a UNC path cannot be appended
    }
    let mut joined = base.clone();
    let add_trimmed: &[u16] = {
        let start = add.iter().position(|&c| c != BS).unwrap_or(add.len());
        &add[start..]
    };
    if !add_trimmed.is_empty() {
        if !joined.is_empty() && joined.last() != Some(&BS) {
            joined.push(BS);
        }
        joined.extend_from_slice(add_trimmed);
    }
    let out = canonicalize(&joined);
    if out.len() >= MAX_PATH {
        return 0;
    }
    // SAFETY: the caller's MAX_PATH buffer.
    unsafe { write(p, &out) };
    1
}

fn lower(c: u16) -> u16 {
    char::from_u32(c as u32).map_or(c, |ch| {
        let mut l = ch.to_lowercase();
        match (l.next(), l.next()) {
            (Some(x), None) if (x as u32) < 0x10000 => x as u16,
            _ => c,
        }
    })
}

pub(crate) fn wildcard(name: &[u16], pat: &[u16]) -> bool {
    let (mut n, mut p) = (0, 0);
    let (mut star, mut mark) = (None, 0);
    while n < name.len() {
        if p < pat.len() && (pat[p] == b'?' as u16 || lower(pat[p]) == lower(name[n])) {
            n += 1;
            p += 1;
        } else if p < pat.len() && pat[p] == b'*' as u16 {
            star = Some(p);
            mark = n;
            p += 1;
        } else if let Some(s) = star {
            p = s + 1;
            mark += 1;
            n = mark;
        } else {
            return false;
        }
    }
    while p < pat.len() && pat[p] == b'*' as u16 {
        p += 1;
    }
    p == pat.len()
}

/// Matches the file name against ';'-separated wildcard specs, ignoring
/// case; "*.*" matches every name.
pub(crate) extern "win64" fn PathMatchSpecW(file: *const u16, spec: *const u16) -> i32 {
    if file.is_null() || spec.is_null() {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated strings.
    let (name, specs) = unsafe { (read(file), read(spec)) };
    let leaf_start = name.iter().rposition(|&c| c == BS).map_or(0, |i| i + 1);
    let leaf = &name[leaf_start..];
    for s in specs.split(|&c| c == b';' as u16) {
        let s: Vec<u16> = s.iter().copied().skip_while(|&c| c == b' ' as u16).collect();
        if s.is_empty() {
            continue;
        }
        let star_dot_star = [b'*' as u16, b'.' as u16, b'*' as u16];
        if s == star_dot_star || wildcard(leaf, &s) || wildcard(&name, &s) {
            return 1;
        }
    }
    0
}

/// PathCchCanonicalize: removes "." and ".." components (never above the
/// root) of a path; the result must fit `cch` units with its NUL.
extern "win64" fn PathCchCanonicalize(out: *mut u16, cch: usize, input: *const u16) -> u32 {
    const E_INVALIDARG: u32 = 0x8007_0057;
    const E_INSUFFICIENT_BUFFER: u32 = 0x8007_007A;
    if out.is_null() || cch == 0 || cch > 32768 {
        return E_INVALIDARG;
    }
    // SAFETY: a NUL-terminated path.
    let Some(p) = (unsafe { crate::path::wide_to_string(input) }) else { return E_INVALIDARG };
    let sep = '\\';
    // A root that ".." cannot climb above: "C:\", "\\server\share\" or "\".
    let (root, rest) = if p.len() >= 3 && p.as_bytes()[1] == b':' && p[2..].starts_with(sep) {
        (alloc::string::String::from(&p[..3]), &p[3..])
    } else if let Some(unc) = p.strip_prefix("\\\\") {
        let parts: Vec<&str> = unc.splitn(3, sep).collect();
        let root = alloc::format!("\\\\{}\\{}", parts.first().unwrap_or(&""), parts.get(1).unwrap_or(&""));
        (if parts.len() > 2 { alloc::format!("{root}\\") } else { root }, *parts.get(2).unwrap_or(&""))
    } else if let Some(r) = p.strip_prefix(sep) {
        (alloc::string::String::from("\\"), r)
    } else {
        (alloc::string::String::new(), p.as_str())
    };
    let mut parts: Vec<&str> = Vec::new();
    for c in rest.split(sep) {
        match c {
            "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    // A trailing "." or ".." leaves no empty last component behind.
    if (rest.ends_with("\\.") || rest.ends_with("\\..") || rest == "." || rest == "..") && parts.last() == Some(&"") {
        parts.pop();
    }
    let mut s = root + &parts.join("\\");
    if s.is_empty() {
        s.push('\\');
    }
    let w: Vec<u16> = s.encode_utf16().collect();
    if w.len() + 1 > cch {
        // SAFETY: the caller's buffer of at least one unit.
        unsafe { *out = 0 };
        return E_INSUFFICIENT_BUFFER;
    }
    // SAFETY: the caller's buffer of `cch` units.
    unsafe {
        core::ptr::copy_nonoverlapping(w.as_ptr(), out, w.len());
        *out.add(w.len()) = 0;
    }
    0
}

/// The kernelbase export address of PathCchCanonicalize.
pub fn path_cch_canonicalize() -> u64 {
    PathCchCanonicalize as *const () as u64
}

// ---- PathCch (kernelbase) ------------------------------------------------------------------

const SPACE_CCH: u16 = b' ' as u16;
const S_OK_CCH: u32 = 0;
const S_FALSE_CCH: u32 = 1;
const E_INVALIDARG_CCH: u32 = 0x8007_0057;
const E_INSUFFICIENT_BUFFER_CCH: u32 = 0x8007_007a;
const PATHCCH_DO_NOT_NORMALIZE_SEGMENTS: u32 = 0x8;
const PATHCCH_ENSURE_TRAILING_SLASH: u32 = 0x20;
const PATHCCH_KNOWN: u32 = 0x1 | 0x2 | 0x4 | 0x8 | 0x10 | 0x20;

fn cch_string(s: &str, out: *mut u16, cch: usize) -> Result<usize, u32> {
    if out.is_null() || cch == 0 || cch > 32768 {
        return Err(E_INVALIDARG_CCH);
    }
    let w: Vec<u16> = s.encode_utf16().collect();
    if w.len() + 1 > cch {
        // SAFETY: the caller's buffer has at least one unit.
        unsafe { *out = 0 };
        return Err(E_INSUFFICIENT_BUFFER_CCH);
    }
    // SAFETY: the caller's buffer of cch units.
    unsafe {
        core::ptr::copy_nonoverlapping(w.as_ptr(), out, w.len());
        *out.add(w.len()) = 0;
    }
    Ok(w.len())
}

/// PathCchCanonicalizeEx: canonicalize a path into a Cch buffer.
fn pathcch_canonicalize(out: *mut u16, cch: usize, input: *const u16, flags: u32) -> u32 {
    if out.is_null() || cch == 0 || cch > 32768 || flags & !PATHCCH_KNOWN != 0 {
        return E_INVALIDARG_CCH;
    }
    // SAFETY: a NUL-terminated path.
    let Some(p) = (unsafe { crate::path::wide_to_string(input) }) else { return E_INVALIDARG_CCH };
    let mut s = if flags & PATHCCH_DO_NOT_NORMALIZE_SEGMENTS != 0 {
        p
    } else {
        let sep = '\\';
        let (root, rest) = if p.len() >= 3 && p.as_bytes()[1] == b':' && p[2..].starts_with(sep) {
            (alloc::string::String::from(&p[..3]), &p[3..])
        } else if let Some(unc) = p.strip_prefix("\\\\") {
            let parts: Vec<&str> = unc.splitn(3, sep).collect();
            let root = alloc::format!("\\\\{}\\{}", parts.first().unwrap_or(&""), parts.get(1).unwrap_or(&""));
            (if parts.len() > 2 { alloc::format!("{root}\\") } else { root }, *parts.get(2).unwrap_or(&""))
        } else if let Some(r) = p.strip_prefix(sep) {
            (alloc::string::String::from("\\"), r)
        } else {
            (alloc::string::String::new(), p.as_str())
        };
        let mut parts: Vec<&str> = Vec::new();
        for c in rest.split(sep) {
            match c {
                "." => {}
                ".." => {
                    parts.pop();
                }
                c => parts.push(c),
            }
        }
        if (rest.ends_with("\\.") || rest.ends_with("\\..") || rest == "." || rest == "..") && parts.last() == Some(&"")
        {
            parts.pop();
        }
        let mut s = root + &parts.join("\\");
        if s.is_empty() {
            s.push('\\');
        }
        s
    };
    if flags & PATHCCH_ENSURE_TRAILING_SLASH != 0 && !s.ends_with('\\') {
        s.push('\\');
    }
    if s.len() == 2 && s.as_bytes()[0].is_ascii_alphabetic() && s.as_bytes()[1] == b':' {
        s.push('\\');
    }
    match cch_string(&s, out, cch) {
        Ok(_) => S_OK_CCH,
        Err(e) => e,
    }
}

extern "win64" fn PathCchCanonicalizeEx(out: *mut u16, cch: usize, input: *const u16, flags: u32) -> u32 {
    pathcch_canonicalize(out, cch, input, flags)
}

fn cch_root_of(s: &str) -> &str {
    let b = s.as_bytes();
    if b.len() >= 3 && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/') {
        return &s[..3];
    }
    if b.len() >= 2 && b[1] == b':' {
        return &s[..2];
    }
    if s.starts_with("\\\\") {
        let mut count = 0;
        for (i, c) in s.char_indices().skip(2) {
            if c == '\\' {
                count += 1;
                if count == 2 {
                    return &s[..i];
                }
            }
        }
        return s;
    }
    if s.starts_with('\\') {
        return &s[..1];
    }
    ""
}

fn cch_combine(in_: &str, more: &str) -> String {
    let is_abs = |s: &str| {
        let b = s.as_bytes();
        (b.len() >= 2 && b[1] == b':' && b[0].is_ascii_alphabetic()) || s.starts_with("\\\\")
    };
    if more.is_empty() {
        return String::from(in_);
    }
    if is_abs(more) || in_.is_empty() {
        return String::from(more);
    }
    if more.starts_with('\\') && !more.starts_with("\\\\") {
        let root = cch_root_of(in_);
        let mut s = String::from(root.trim_end_matches('\\'));
        s.push_str(more);
        return s;
    }
    let mut s = String::from(in_);
    if !s.is_empty() && !s.ends_with('\\') && !more.starts_with('\\') {
        s.push('\\');
    }
    s.push_str(more);
    s
}

fn pathcch_combine(out: *mut u16, cch: usize, in_: *const u16, more: *const u16, flags: u32) -> u32 {
    if out.is_null() || cch == 0 || cch > 32768 || flags & !PATHCCH_KNOWN != 0 {
        return E_INVALIDARG_CCH;
    }
    if in_.is_null() && more.is_null() {
        // SAFETY: out is a writable buffer of at least one unit.
        unsafe { *out = 0 };
        return E_INVALIDARG_CCH;
    }
    // SAFETY: NULL or NUL-terminated paths.
    let a = if in_.is_null() {
        String::new()
    } else {
        match unsafe { crate::path::wide_to_string(in_) } {
            Some(s) => s,
            None => return E_INVALIDARG_CCH,
        }
    };
    let b = if more.is_null() {
        String::new()
    } else {
        match unsafe { crate::path::wide_to_string(more) } {
            Some(s) => s,
            None => return E_INVALIDARG_CCH,
        }
    };
    let joined = cch_combine(&a, &b);
    let tmp: Vec<u16> = joined.encode_utf16().chain(core::iter::once(0)).collect();
    pathcch_canonicalize(out, cch, tmp.as_ptr(), flags)
}

extern "win64" fn PathCchCombineEx(out: *mut u16, cch: usize, in_: *const u16, more: *const u16, flags: u32) -> u32 {
    pathcch_combine(out, cch, in_, more, flags)
}

extern "win64" fn PathCchCombine(out: *mut u16, cch: usize, in_: *const u16, more: *const u16) -> u32 {
    pathcch_combine(out, cch, in_, more, 0)
}

fn pathcch_append(out: *mut u16, cch: usize, more: *const u16, flags: u32) -> u32 {
    if out.is_null() || cch == 0 || more.is_null() || flags & !PATHCCH_KNOWN != 0 {
        return E_INVALIDARG_CCH;
    }
    // SAFETY: the caller's NUL-terminated strings.
    let (Some(base), Some(add)) =
        (unsafe { crate::path::wide_to_string(out) }, unsafe { crate::path::wide_to_string(more) })
    else {
        return E_INVALIDARG_CCH;
    };
    let add = if add.starts_with('\\') && !add.starts_with("\\\\") { String::from(&add[1..]) } else { add };
    let joined = cch_combine(&base, &add);
    let tmp: Vec<u16> = joined.encode_utf16().chain(core::iter::once(0)).collect();
    let mut result = alloc::vec![0u16; cch];
    let hr = pathcch_canonicalize(result.as_mut_ptr(), cch, tmp.as_ptr(), flags);
    if hr != S_OK_CCH {
        return hr;
    }
    // SAFETY: result is NUL-terminated and fits in out of cch units.
    unsafe {
        let n = result.iter().position(|&c| c == 0).unwrap_or(0);
        core::ptr::copy_nonoverlapping(result.as_ptr(), out, n + 1);
    }
    S_OK_CCH
}

extern "win64" fn PathCchAppendEx(out: *mut u16, cch: usize, more: *const u16, flags: u32) -> u32 {
    pathcch_append(out, cch, more, flags)
}

extern "win64" fn PathCchAppend(out: *mut u16, cch: usize, more: *const u16) -> u32 {
    pathcch_append(out, cch, more, 0)
}

fn cch_scan(s: &[u16]) -> Option<usize> {
    s.iter().position(|&c| c == 0)
}

extern "win64" fn PathCchFindExtension(path: *const u16, cch: usize, out: *mut *const u16) -> u32 {
    if path.is_null() || cch == 0 || cch > 32768 || out.is_null() {
        if !out.is_null() {
            unsafe { *out = core::ptr::null() };
        }
        return E_INVALIDARG_CCH;
    }
    // SAFETY: the caller's path of at most cch units.
    let units = unsafe { core::slice::from_raw_parts(path, cch) };
    let Some(n) = cch_scan(units) else { return E_INVALIDARG_CCH };
    let mut dot = None;
    for (i, &c) in units[..n].iter().enumerate() {
        if c == BS || c == SPACE_CCH {
            dot = None;
        } else if c == b'.' as u16 {
            dot = Some(i);
        }
    }
    // SAFETY: inside the caller's string.
    unsafe {
        *out = match dot {
            Some(i) => path.add(i),
            None => path.add(n),
        };
    }
    S_OK_CCH
}

extern "win64" fn PathCchIsRoot(path: *const u16) -> i32 {
    if path.is_null() {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated path.
    let s = unsafe { read(path) };
    is_root_wide(&s) as i32
}

fn is_root_wide(s: &[u16]) -> bool {
    match s {
        [BS] => true,
        [_, c, BS] if *c == b':' as u16 => true,
        [BS, BS, rest @ ..] => {
            !rest.is_empty() && rest.iter().filter(|&&c| c == BS).count() <= 1 && rest.last() != Some(&BS)
        }
        _ => false,
    }
}

fn cch_root_len(s: &[u16]) -> usize {
    if s.len() >= 2 && s[1] == b':' as u16 {
        return if s.get(2) == Some(&BS) { 3 } else { 2 };
    }
    if s.len() >= 2 && s[0] == BS && s[1] == BS {
        let mut parts = 0;
        for (i, &c) in s.iter().enumerate().skip(2) {
            if c == BS {
                parts += 1;
                if parts == 2 {
                    return i;
                }
            }
        }
        return s.len();
    }
    usize::from(s.first() == Some(&BS))
}

extern "win64" fn PathCchAddBackslashEx(path: *mut u16, cch: usize, end: *mut *mut u16, remaining: *mut usize) -> u32 {
    if path.is_null() || cch == 0 {
        return E_INVALIDARG_CCH;
    }
    // SAFETY: the caller's path buffer of cch units.
    let s = unsafe { core::slice::from_raw_parts(path, cch) };
    let Some(n) = cch_scan(s) else { return E_INVALIDARG_CCH };
    let changed = if n == 0 || s[n - 1] != BS {
        if n + 1 >= cch {
            if !end.is_null() {
                unsafe { *end = core::ptr::null_mut() };
            }
            if !remaining.is_null() {
                unsafe { *remaining = 0 };
            }
            return E_INSUFFICIENT_BUFFER_CCH;
        }
        // SAFETY: room for the backslash and NUL.
        unsafe {
            *path.add(n) = BS;
            *path.add(n + 1) = 0;
        }
        true
    } else {
        false
    };
    let len = if changed { n + 1 } else { n };
    if !end.is_null() {
        // SAFETY: inside/one past the caller's buffer.
        unsafe { *end = path.add(len) };
    }
    if !remaining.is_null() {
        // SAFETY: the caller's out pointer.
        unsafe { *remaining = cch - len };
    }
    if changed {
        S_OK_CCH
    } else {
        S_FALSE_CCH
    }
}

extern "win64" fn PathCchAddBackslash(path: *mut u16, cch: usize) -> u32 {
    PathCchAddBackslashEx(path, cch, core::ptr::null_mut(), core::ptr::null_mut())
}

extern "win64" fn PathCchRemoveBackslashEx(
    path: *mut u16,
    cch: usize,
    end: *mut *mut u16,
    remaining: *mut usize,
) -> u32 {
    if path.is_null() || cch == 0 || cch > 32768 || end.is_null() || remaining.is_null() {
        if !end.is_null() {
            unsafe { *end = core::ptr::null_mut() };
        }
        if !remaining.is_null() {
            unsafe { *remaining = 0 };
        }
        return E_INVALIDARG_CCH;
    }
    // SAFETY: the caller's path buffer of cch units.
    let s = unsafe { core::slice::from_raw_parts(path, cch) };
    let Some(n) = cch_scan(s) else { return E_INVALIDARG_CCH };
    let mut len = n;
    let mut changed = false;
    if n > 0 && s[n - 1] == BS && !is_root_wide(&s[..n]) {
        // SAFETY: shortening in place.
        unsafe { *path.add(n - 1) = 0 };
        len = n - 1;
        changed = true;
    }
    // SAFETY: inside the caller's buffer and the caller's out pointer.
    unsafe {
        *end = path.add(len);
        *remaining = cch - len;
    }
    if changed {
        S_OK_CCH
    } else {
        S_FALSE_CCH
    }
}

extern "win64" fn PathCchRemoveBackslash(path: *mut u16, cch: usize) -> u32 {
    let mut end = core::ptr::null_mut();
    let mut remaining = 0usize;
    PathCchRemoveBackslashEx(path, cch, &mut end, &mut remaining)
}
fn cch_extension_at(s: &[u16]) -> Option<usize> {
    let mut dot = None;
    for (i, &c) in s.iter().enumerate() {
        if c == BS || c == SPACE_CCH {
            dot = None;
        } else if c == b'.' as u16 {
            dot = Some(i);
        }
    }
    dot
}

fn cch_add_extension(path: *mut u16, cch: usize, ext: *const u16, allow_existing: bool) -> u32 {
    if path.is_null() || cch == 0 || cch > 32768 || ext.is_null() {
        return E_INVALIDARG_CCH;
    }
    // SAFETY: the caller's NUL-terminated extension.
    let ext = unsafe { read(ext) };
    for (i, &c) in ext.iter().enumerate() {
        if (c == b'.' as u16 && i > 0) || c == SPACE_CCH || c == BS {
            return E_INVALIDARG_CCH;
        }
    }
    // SAFETY: the caller's path buffer of cch units.
    let s = unsafe { core::slice::from_raw_parts(path, cch) };
    let Some(n) = cch_scan(s) else { return E_INVALIDARG_CCH };
    if !allow_existing && cch_extension_at(&s[..n]).is_some() {
        return S_FALSE_CCH;
    }
    let has_dot = ext.first() == Some(&(b'.' as u16));
    let dot_len = usize::from(!has_dot);
    if n + dot_len + ext.len() + 1 > cch {
        return E_INSUFFICIENT_BUFFER_CCH;
    }
    if ext.is_empty() || (has_dot && ext.len() == 1) {
        return S_OK_CCH;
    }
    let mut at = n;
    // SAFETY: room checked.
    unsafe {
        if !has_dot {
            *path.add(at) = b'.' as u16;
            at += 1;
        }
        core::ptr::copy_nonoverlapping(ext.as_ptr(), path.add(at), ext.len());
        *path.add(at + ext.len()) = 0;
    }
    S_OK_CCH
}

extern "win64" fn PathCchAddExtension(path: *mut u16, cch: usize, ext: *const u16) -> u32 {
    cch_add_extension(path, cch, ext, false)
}

extern "win64" fn PathCchRemoveExtension(path: *mut u16, cch: usize) -> u32 {
    if path.is_null() || cch == 0 || cch > 32768 {
        return E_INVALIDARG_CCH;
    }
    // SAFETY: the caller's path buffer of cch units.
    let s = unsafe { core::slice::from_raw_parts(path, cch) };
    let Some(n) = cch_scan(s) else { return E_INVALIDARG_CCH };
    let Some(at) = cch_extension_at(&s[..n]) else { return S_FALSE_CCH };
    // SAFETY: shortening in place.
    unsafe { *path.add(at) = 0 };
    S_OK_CCH
}

extern "win64" fn PathCchRenameExtension(path: *mut u16, cch: usize, ext: *const u16) -> u32 {
    let hr = PathCchRemoveExtension(path, cch);
    if hr != S_OK_CCH && hr != S_FALSE_CCH {
        return hr;
    }
    let hr = cch_add_extension(path, cch, ext, true);
    if hr == S_OK_CCH || hr == S_FALSE_CCH {
        S_OK_CCH
    } else {
        hr
    }
}
extern "win64" fn PathCchRemoveFileSpec(path: *mut u16, cch: usize) -> u32 {
    if path.is_null() || cch == 0 || cch > 32768 {
        return E_INVALIDARG_CCH;
    }
    if PathRemoveFileSpecW(path) != 0 {
        S_OK_CCH
    } else {
        S_FALSE_CCH
    }
}

extern "win64" fn PathCchSkipRoot(path: *const u16, out: *mut *const u16) -> u32 {
    if path.is_null() || out.is_null() {
        return E_INVALIDARG_CCH;
    }
    // SAFETY: the caller's NUL-terminated path.
    let s = unsafe { read(path) };
    if s.is_empty() {
        return E_INVALIDARG_CCH;
    }
    let root = cch_root_len(&s);
    if root == 0 || (root == 2 && s[1] == b':' as u16) {
        // SAFETY: the caller's out pointer.
        unsafe { *out = path.add(s.len()) };
        return E_INVALIDARG_CCH;
    }
    let mut at = root;
    if s.len() >= 2 && s[1] == BS && at < s.len() {
        at += 1;
    }
    // SAFETY: inside the caller's string.
    unsafe { *out = path.add(at) };
    S_OK_CCH
}
extern "win64" fn PathCchStripToRoot(path: *mut u16, cch: usize) -> u32 {
    if path.is_null() || cch == 0 || cch > 32768 {
        return E_INVALIDARG_CCH;
    }
    // SAFETY: the caller's path buffer of cch units.
    let s = unsafe { core::slice::from_raw_parts(path, cch) };
    let Some(n) = cch_scan(s) else { return E_INVALIDARG_CCH };
    if n == 0 {
        return E_INVALIDARG_CCH;
    }
    let root = cch_root_len(&s[..n]);
    if root == 0 || (root == 2 && s[1] == b':' as u16) {
        // SAFETY: shortening in place.
        unsafe { *path = 0 };
        return E_INVALIDARG_CCH;
    }
    if root >= n {
        return S_FALSE_CCH;
    }
    // SAFETY: shortening in place.
    unsafe { *path.add(root) = 0 };
    S_OK_CCH
}
extern "win64" fn PathCchStripPrefix(path: *mut u16, cch: usize) -> u32 {
    if path.is_null() || cch == 0 || cch > 32768 {
        return E_INVALIDARG_CCH;
    }
    // SAFETY: the caller's NUL-terminated path.
    let s = unsafe { read(path) };
    let unc_prefix: [u16; 8] = [BS, BS, b'?' as u16, BS, b'U' as u16, b'N' as u16, b'C' as u16, BS];
    let plain_prefix: [u16; 4] = [BS, BS, b'?' as u16, BS];
    let alt_prefix: [u16; 4] = [BS, b'?' as u16, b'?' as u16, BS];
    let (skip, repl): (usize, &[u16]) = if s.len() >= 8 && s[..8] == unc_prefix {
        (8, &[BS, BS])
    } else if s.len() >= 4 && (s[..4] == plain_prefix || s[..4] == alt_prefix) {
        (4, &[])
    } else {
        return S_FALSE_CCH;
    };
    let rest = &s[skip..];
    if rest.len() + repl.len() + 1 > cch {
        return E_INSUFFICIENT_BUFFER_CCH;
    }
    // SAFETY: room checked; copy handles overlap.
    unsafe {
        core::ptr::copy(rest.as_ptr(), path.add(repl.len()), rest.len());
        core::ptr::copy_nonoverlapping(repl.as_ptr(), path, repl.len());
        *path.add(repl.len() + rest.len()) = 0;
    }
    S_OK_CCH
}

pub fn path_cch_exports() -> Vec<(&'static str, u64)> {
    export_table![
        PathCchCanonicalize,
        PathCchCanonicalizeEx,
        PathCchCombine,
        PathCchCombineEx,
        PathCchAppend,
        PathCchAppendEx,
        PathCchFindExtension,
        PathCchIsRoot,
        PathCchAddBackslash,
        PathCchAddBackslashEx,
        PathCchRemoveBackslash,
        PathCchRemoveBackslashEx,
        PathCchAddExtension,
        PathCchRemoveExtension,
        PathCchRenameExtension,
        PathCchRemoveFileSpec,
        PathCchSkipRoot,
        PathCchStripToRoot,
        PathCchStripPrefix
    ]
}

/// Joins `dir` and `file` the way PathCombineW does: an absolute `file`
/// (drive or UNC) replaces `dir`, a rooted one ("\x") keeps only the root
/// of `dir`; the result is canonicalized. NULL if both are NULL or the
/// result does not fit MAX_PATH (the buffer is then empty).
pub(crate) extern "win64" fn PathCombineW(dest: *mut u16, dir: *const u16, file: *const u16) -> *mut u16 {
    if dest.is_null() {
        return core::ptr::null_mut();
    }
    let fail = || {
        // SAFETY: the caller's MAX_PATH buffer.
        unsafe { *dest = 0 };
        core::ptr::null_mut()
    };
    if dir.is_null() && file.is_null() {
        return fail();
    }
    // SAFETY: NUL-terminated strings (or NULL).
    let d = if dir.is_null() { Vec::new() } else { unsafe { read(dir) } };
    // SAFETY: as above.
    let f = if file.is_null() { Vec::new() } else { unsafe { read(file) } };
    let absolute = (f.len() >= 2 && f[1] == b':' as u16) || (f.len() >= 2 && f[0] == BS && f[1] == BS);
    let joined = if absolute || d.is_empty() {
        f
    } else if f.first() == Some(&BS) {
        let mut j = d[..root_len(&d)].to_vec();
        while j.last() == Some(&BS) {
            j.pop();
        }
        j.extend_from_slice(&f);
        j
    } else {
        let mut j = d;
        if !f.is_empty() {
            if j.last() != Some(&BS) {
                j.push(BS);
            }
            j.extend_from_slice(&f);
        }
        j
    };
    let out = canonicalize(&joined);
    if out.len() >= MAX_PATH {
        return fail();
    }
    // SAFETY: the caller's MAX_PATH buffer.
    unsafe { write(dest, &out) };
    dest
}

/// The extension of the last element: its last '.', or the terminating
/// NUL when it has none. A '\' or a space after the dot means no extension,
/// as in shlwapi.
extern "win64" fn PathFindExtensionW(p: *const u16) -> *const u16 {
    if p.is_null() {
        return p;
    }
    let mut dot = None;
    let mut i = 0;
    // SAFETY: the caller's NUL-terminated path.
    unsafe {
        loop {
            match *p.add(i) {
                0 => break,
                c if c == b'.' as u16 => dot = Some(i),
                c if c == BS || c == b' ' as u16 => dot = None,
                _ => {}
            }
            i += 1;
        }
        p.add(dot.unwrap_or(i))
    }
}

/// Removes the extension PathFindExtensionW finds, in place.
extern "win64" fn PathRemoveExtensionW(p: *mut u16) {
    if p.is_null() {
        return;
    }
    let ext = PathFindExtensionW(p) as *mut u16;
    // SAFETY: inside the caller's string, at its extension or its end.
    unsafe { *ext = 0 };
}

/// The last element: what follows the last '\', '/' or ':' that has a
/// non-separator after it (so "C:\a\b\" gives "b\").
extern "win64" fn PathFindFileNameW(p: *const u16) -> *const u16 {
    if p.is_null() {
        return p;
    }
    // SAFETY: the caller's NUL-terminated path.
    let s = unsafe { read(p) };
    let sep = |c: u16| c == BS || c == b'/' as u16;
    let mut start = 0;
    for i in 0..s.len() {
        if (sep(s[i]) || s[i] == b':' as u16) && i + 1 < s.len() && !sep(s[i + 1]) {
            start = i + 1;
        }
    }
    // SAFETY: within the string.
    unsafe { p.add(start) }
}

/// FerNT has no network drives: only UNC paths are network paths.
extern "win64" fn PathIsNetworkPathW(p: *const u16) -> i32 {
    if p.is_null() {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated path.
    let s = unsafe { read(p) };
    (s.len() >= 2 && s[0] == BS && s[1] == BS) as i32
}

/// Replaces the longest leading folder that one of the documented
/// variables names with "%NAME%"; FALSE if none matches or it does not fit.
pub(crate) extern "win64" fn PathUnExpandEnvStringsW(p: *const u16, out: *mut u16, cch: u32) -> i32 {
    if p.is_null() || out.is_null() {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated path.
    let s = unsafe { read(p) };
    let mut best: Option<(&str, usize)> = None;
    for name in ["ALLUSERSPROFILE", "APPDATA", "ProgramFiles", "SystemRoot", "SystemDrive", "USERPROFILE"] {
        let Some(v) = kernel32::env_get(name) else { continue };
        let v: Vec<u16> = v.encode_utf16().collect();
        if v.is_empty() || v.len() > s.len() || best.is_some_and(|(_, n)| n >= v.len()) {
            continue;
        }
        if s[..v.len()].iter().zip(&v).all(|(a, b)| lower(*a) == lower(*b)) {
            best = Some((name, v.len()));
        }
    }
    let Some((name, n)) = best else { return 0 };
    let mut r: Vec<u16> = alloc::format!("%{name}%").encode_utf16().collect();
    r.extend_from_slice(&s[n..]);
    if r.len() + 1 > cch as usize {
        return 0;
    }
    // SAFETY: the caller's buffer of `cch` units.
    unsafe {
        core::ptr::copy_nonoverlapping(r.as_ptr(), out, r.len());
        *out.add(r.len()) = 0;
    }
    1
}

/// Case-insensitive search; an empty needle finds nothing.
extern "win64" fn StrStrIW(hay: *const u16, needle: *const u16) -> *const u16 {
    if hay.is_null() || needle.is_null() {
        return core::ptr::null();
    }
    // SAFETY: the caller's NUL-terminated strings.
    let (h, n) = unsafe { (read(hay), read(needle)) };
    if n.is_empty() || n.len() > h.len() {
        return core::ptr::null();
    }
    match (0..=h.len() - n.len()).find(|&i| h[i..i + n.len()].iter().zip(&n).all(|(a, b)| lower(*a) == lower(*b))) {
        // SAFETY: within the string.
        Some(i) => unsafe { hay.add(i) },
        None => core::ptr::null(),
    }
}

/// FerNT registers no file associations.
extern "win64" fn AssocQueryStringW(
    _flags: u32,
    _what: u32,
    _assoc: *const u16,
    _extra: *const u16,
    out: *mut u16,
    len: *mut u32,
) -> u32 {
    if !out.is_null() && !len.is_null() {
        // SAFETY: the caller's buffer of at least one unit when *len > 0.
        unsafe {
            if *len > 0 {
                *out = 0;
            }
        }
    }
    0x8007_0483 // HRESULT_FROM_WIN32(ERROR_NO_ASSOCIATION)
}

/// IsOS (ordinal 437): the answers Windows 10/11 Pro gives on a workstation
/// that is not in a domain, as observed on Windows 10.0.26300.
extern "win64" fn IsOS(feature: u32) -> i32 {
    matches!(feature, 1 | 3 | 4 | 7 | 18 | 20 | 25 | 26 | 37) as i32
}

/// {6d5140c1-7436-11ce-8034-00aa006009fa}
const IID_ISERVICE_PROVIDER: [u8; 16] =
    [0xc1, 0x40, 0x51, 0x6d, 0x36, 0x74, 0xce, 0x11, 0x80, 0x34, 0x00, 0xaa, 0x00, 0x60, 0x09, 0xfa];
const E_FAIL: u32 = 0x8000_4005;

type QueryInterface = extern "win64" fn(u64, *const u8, *mut u64) -> u32;
type QueryService = extern "win64" fn(u64, *const u8, *const u8, *mut u64) -> u32;
type Release = extern "win64" fn(u64) -> u32;

/// IUnknown_QueryService (ordinal 176): asks the object for
/// IServiceProvider and forwards to its QueryService; an object without
/// that interface fails with E_FAIL, as documented.
extern "win64" fn IUnknown_QueryService(punk: u64, service: *const u8, riid: *const u8, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's out pointer.
    unsafe { *out = 0 };
    if punk == 0 || service.is_null() || riid.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: `punk` is a COM object: its first word is its vtable, whose
    // first slot is QueryInterface and third is Release.
    let (qi, release): (QueryInterface, Release) = unsafe {
        let vtbl = *(punk as *const *const u64);
        if vtbl.is_null() {
            return E_FAIL;
        }
        (core::mem::transmute(*vtbl), core::mem::transmute(*vtbl.add(2)))
    };
    let mut sp = 0u64;
    if qi(punk, IID_ISERVICE_PROVIDER.as_ptr(), &mut sp) != 0 || sp == 0 {
        return E_FAIL;
    }
    // SAFETY: an IServiceProvider, whose QueryService is vtable slot 3.
    let qs: QueryService = unsafe { core::mem::transmute(*(sp as *const *const u64).cast::<u64>().add(3)) };
    let hr = qs(sp, service, riid, out);
    release(sp);
    hr
}

/// `ordinals()` value of IUnknown_QueryService, for the import mapping.
pub(crate) fn query_service_address() -> u64 {
    IUnknown_QueryService as *const () as u64
}

/// IUnknown_QueryService from a 32-bit caller: the object is 32-bit code,
/// so its vtable is called through the WoW64 gate, and the interface it
/// returns is kept in a page below 4 GiB.
#[allow(non_snake_case)]
pub(crate) extern "win64" fn IUnknown_QueryService32(punk: u32, service: u32, riid: u32, out: u32) -> u32 {
    if out == 0 {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's 32-bit out pointer.
    unsafe { core::ptr::write_unaligned(out as *mut u32, 0) };
    if punk == 0 || service == 0 || riid == 0 {
        return E_INVALIDARG;
    }
    let iid = IID_ISERVICE_PROVIDER.as_ptr() as u64;
    assert!(iid < 1 << 32, "shlwapi: IID above 4 GiB cannot be passed to 32-bit code");
    let Some(page) = crate::mem::alloc_pages(crate::mem::PAGE, crate::mem::Prot::ReadWrite) else {
        return E_OUTOFMEMORY;
    };
    let sp_slot = page as u32;
    let hr = (|| {
        // SAFETY: `punk` is a COM object in the guest's address space.
        let vtbl = unsafe { core::ptr::read_unaligned(punk as *const u32) };
        if vtbl == 0 {
            return E_FAIL;
        }
        // SAFETY: slot 0 of a COM vtable is QueryInterface.
        let qi = unsafe { core::ptr::read_unaligned(vtbl as *const u32) };
        if crate::wow64::call32(qi, &[punk, iid as u32, sp_slot]) != 0 {
            return E_FAIL;
        }
        // SAFETY: the interface pointer the object wrote to the page.
        let sp = unsafe { core::ptr::read_unaligned(sp_slot as *const u32) };
        if sp == 0 {
            return E_FAIL;
        }
        // SAFETY: slots 2 (Release) and 3 (QueryService) of its vtable.
        let (release, qs) = unsafe {
            let vtbl = core::ptr::read_unaligned(sp as *const u32);
            (core::ptr::read_unaligned((vtbl + 8) as *const u32), core::ptr::read_unaligned((vtbl + 12) as *const u32))
        };
        let hr = crate::wow64::call32(qs, &[sp, service, riid, out]);
        crate::wow64::call32(release, &[sp]);
        hr
    })();
    crate::mem::free_pages(page, crate::mem::PAGE);
    hr
}

pub fn ordinals() -> Vec<(u16, u64)> {
    alloc::vec![(437, IsOS as *const () as u64), (176, query_service_address())]
}

fn com_call(punk: u64, slot: usize, args: &[u64]) -> u32 {
    if punk == 0 {
        return 0;
    }
    if crate::wow64::is_active() {
        // SAFETY: a 32-bit COM object and its vtable.
        let vtbl = unsafe { core::ptr::read_unaligned(punk as *const u32) };
        if vtbl == 0 {
            return 0;
        }
        // SAFETY: slot of the object's vtable.
        let f = unsafe { core::ptr::read_unaligned((vtbl as usize + slot * 4) as *const u32) };
        let mut all = alloc::vec![punk as u32];
        all.extend(args.iter().map(|&x| x as u32));
        crate::wow64::call32(f, &all)
    } else {
        // SAFETY: a 64-bit COM object and its vtable.
        let vtbl = unsafe { core::ptr::read_unaligned(punk as *const u64) };
        if vtbl == 0 {
            return 0;
        }
        // SAFETY: slot of the object's vtable.
        let f = unsafe { core::ptr::read_unaligned((vtbl as usize + slot * 8) as *const u64) };
        let a = args;
        match a.len() {
            0 => unsafe { core::mem::transmute::<u64, extern "win64" fn(u64) -> u32>(f)(punk) },
            1 => unsafe { core::mem::transmute::<u64, extern "win64" fn(u64, u64) -> u32>(f)(punk, a[0]) },
            2 => unsafe { core::mem::transmute::<u64, extern "win64" fn(u64, u64, u64) -> u32>(f)(punk, a[0], a[1]) },
            3 => unsafe {
                core::mem::transmute::<u64, extern "win64" fn(u64, u64, u64, u64) -> u32>(f)(punk, a[0], a[1], a[2])
            },
            4 => unsafe {
                core::mem::transmute::<u64, extern "win64" fn(u64, u64, u64, u64, u64) -> u32>(f)(
                    punk, a[0], a[1], a[2], a[3],
                )
            },
            _ => 0,
        }
    }
}

extern "win64" fn IUnknown_AtomicRelease(ppunk: *mut u64) {
    if ppunk.is_null() {
        return;
    }
    // SAFETY: caller's interface pointer slot.
    let p = unsafe { *ppunk };
    if p == 0 {
        return;
    }
    // SAFETY: as above; clear before release so reentrancy cannot double-release.
    unsafe { *ppunk = 0 };
    com_call(p, 2, &[]);
}

extern "win64" fn IUnknown_Set(ppunk: *mut u64, punk: u64) {
    if ppunk.is_null() {
        return;
    }
    if punk != 0 {
        com_call(punk, 1, &[]);
    }
    // SAFETY: caller's interface pointer slot.
    let old = unsafe { core::ptr::replace(ppunk, punk) };
    if old != 0 {
        com_call(old, 2, &[]);
    }
}

const IID_IOBJECTWITHSITE: [u8; 16] =
    [0xa3, 0x01, 0x48, 0xfc, 0xa9, 0x2b, 0xcf, 0x11, 0xa2, 0x29, 0x00, 0xaa, 0x00, 0x3d, 0x73, 0x52];

extern "win64" fn IUnknown_GetSite(punk: u64, riid: *const u8, out: *mut u64) -> u32 {
    if punk == 0 || riid.is_null() {
        return 0x8007_0057;
    }
    if out.is_null() {
        return 0x8000_4003; // E_POINTER
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    let mut site = 0u64;
    let iid_ptr = IID_IOBJECTWITHSITE.as_ptr() as u64;
    if crate::wow64::is_active() && iid_ptr >= 1 << 32 {
        return 0x8000_4001;
    }
    let hr = com_call(punk, 0, &[iid_ptr, &mut site as *mut u64 as u64]);
    if hr != 0 || site == 0 {
        return hr;
    }
    let hr = com_call(site, 4, &[riid as u64, out as u64]);
    com_call(site, 2, &[]);
    hr
}

extern "win64" fn IUnknown_SetSite(punk: u64, site: u64) -> u32 {
    if punk == 0 {
        return 0x8007_0057;
    }
    let mut object = 0u64;
    let iid_ptr = IID_IOBJECTWITHSITE.as_ptr() as u64;
    let hr = com_call(punk, 0, &[iid_ptr, &mut object as *mut u64 as u64]);
    if hr != 0 || object == 0 {
        return hr;
    }
    let hr = com_call(object, 3, &[site]);
    com_call(object, 2, &[]);
    hr
}

pub fn iunknown_exports() -> Vec<(&'static str, u64)> {
    export_table![IUnknown_AtomicRelease, IUnknown_Set, IUnknown_GetSite, IUnknown_SetSite]
}

// ---- IStream helpers, QISearch, file/memory streams, association queries ----------------

const STG_E_ACCESSDENIED: u32 = 0x8003_0005;
const STG_E_FILENOTFOUND: u32 = 0x8003_0002;
const STG_E_INVALIDFUNCTION: u32 = 0x8003_0001;
const STG_E_INVALIDPARAMETER: u32 = 0x8003_0057;

extern "win64" fn IStream_Read(pstm: u64, pv: *mut u8, cb: u32) -> u32 {
    if pstm == 0 {
        return STG_E_INVALIDPARAMETER;
    }
    if cb == 0 {
        return S_OK;
    }
    if pv.is_null() {
        return 0x8007_0057; // E_INVALIDARG
    }
    let mut read = 0u32;
    let hr = com_call(pstm, 3, &[pv as u64, cb as u64, &mut read as *mut u32 as u64]);
    if hr != S_OK {
        return hr;
    }
    if read != cb {
        return E_FAIL;
    }
    S_OK
}

extern "win64" fn IStream_Write(pstm: u64, pv: *const u8, cb: u32) -> u32 {
    if pstm == 0 {
        return STG_E_INVALIDPARAMETER;
    }
    if cb == 0 {
        return S_OK;
    }
    if pv.is_null() {
        return 0x8007_0057;
    }
    let mut written = 0u32;
    let hr = com_call(pstm, 4, &[pv as u64, cb as u64, &mut written as *mut u32 as u64]);
    if hr != S_OK {
        return hr;
    }
    if written != cb {
        return E_FAIL;
    }
    S_OK
}

extern "win64" fn IStream_Reset(pstm: u64) -> u32 {
    if pstm == 0 {
        return STG_E_INVALIDPARAMETER;
    }
    // Seek(0, STREAM_SEEK_SET, NULL)
    com_call(pstm, 5, &[0, 0, 0])
}

extern "win64" fn IStream_Size(pstm: u64, pui: *mut u64) -> u32 {
    if pstm == 0 || pui.is_null() {
        return 0x8007_0057;
    }
    let mut stat = [0u8; 80];
    let hr = com_call(pstm, 12, &[stat.as_mut_ptr() as u64, 0]);
    if hr != S_OK {
        return hr;
    }
    let at = if crate::wow64::is_active() { 8 } else { 16 };
    let size = unsafe { core::ptr::read_unaligned(stat.as_ptr().add(at) as *const u64) };
    unsafe { *pui = size };
    S_OK
}

extern "win64" fn IStream_Copy(src: u64, dst: u64, cb: u32) -> u32 {
    if src == 0 || dst == 0 {
        return STG_E_INVALIDPARAMETER;
    }
    let mut left = cb;
    let mut buf = [0u8; 4096];
    while left != 0 {
        let want = left.min(buf.len() as u32);
        let mut read = 0u32;
        let hr = com_call(src, 3, &[buf.as_mut_ptr() as u64, want as u64, &mut read as *mut u32 as u64]);
        if hr != S_OK && hr != S_FALSE {
            return hr;
        }
        if read == 0 {
            return E_FAIL;
        }
        let mut written = 0u32;
        let hr = com_call(dst, 4, &[buf.as_ptr() as u64, read as u64, &mut written as *mut u32 as u64]);
        if hr != S_OK {
            return hr;
        }
        if written != read {
            return E_FAIL;
        }
        left -= read;
        if read < want {
            return E_FAIL;
        }
    }
    S_OK
}

extern "win64" fn QISearch(that: u64, table: *const u8, riid: *const u8, out: *mut u64) -> u32 {
    if that == 0 || table.is_null() || riid.is_null() || out.is_null() {
        return 0x8007_0057;
    }
    let narrow = crate::wow64::is_active();
    let want = unsafe { core::slice::from_raw_parts(riid, 16) };
    let mut at = table as u64;
    loop {
        let (piid, off) = unsafe {
            if narrow {
                let piid = core::ptr::read_unaligned(at as *const u32) as u64;
                let off = core::ptr::read_unaligned((at + 4) as *const u32) as u64;
                (piid, off)
            } else {
                let piid = core::ptr::read_unaligned(at as *const u64);
                let off = core::ptr::read_unaligned((at + 8) as *const u64);
                (piid, off)
            }
        };
        if piid == 0 {
            break;
        }
        let cand = unsafe { core::slice::from_raw_parts(piid as *const u8, 16) };
        if cand == want {
            let ptr = that.wrapping_add(off);
            com_call(ptr, 1, &[]); // IUnknown::AddRef
            unsafe {
                if narrow {
                    core::ptr::write_unaligned(out as *mut u32, ptr as u32);
                } else {
                    *out = ptr;
                }
            }
            return S_OK;
        }
        at = at.wrapping_add(if narrow { 8 } else { 16 });
    }
    unsafe {
        if narrow {
            core::ptr::write_unaligned(out as *mut u32, 0);
        } else {
            *out = 0;
        }
    }
    0x8000_4002 // E_NOINTERFACE
}

extern "win64" fn SHCreateMemStream(init: *const u8, cb: u32) -> u64 {
    if init.is_null() && cb != 0 {
        return 0;
    }
    let bytes = if cb == 0 {
        &[][..]
    } else {
        // SAFETY: caller supplies cb bytes at init.
        unsafe { core::slice::from_raw_parts(init, cb as usize) }
    };
    let mut out = 0u64;
    if crate::ole32::create_mem_stream_from_bytes(bytes, &mut out) == S_OK {
        out
    } else {
        0
    }
}

fn map_file_error(e: u32) -> u32 {
    match e {
        2 | 3 => STG_E_FILENOTFOUND,
        5 => STG_E_ACCESSDENIED,
        123 => STG_E_INVALIDFUNCTION,
        _ => STG_E_INVALIDPARAMETER,
    }
}

fn create_stream_on_file_wide(
    file: *const u16,
    mode: u32,
    _attrs: u32,
    fcreate: i32,
    template: u64,
    out: *mut u64,
) -> u32 {
    if out.is_null() {
        return STG_E_INVALIDPARAMETER;
    }
    unsafe { *out = 0 };
    if template != 0 {
        return STG_E_INVALIDFUNCTION;
    }
    if file.is_null() {
        return STG_E_INVALIDPARAMETER;
    }
    if mode & 3 == 3 || mode & 0x0001_0000 != 0 {
        // STGM_TRANSACTED needs structured storage transactions.
        return STG_E_INVALIDFUNCTION;
    }
    let Some(win) = (unsafe { crate::path::wide_to_string(file) }) else { return STG_E_INVALIDPARAMETER };
    if win.is_empty() {
        return STG_E_FILENOTFOUND;
    }
    let (fernt, exists) = match kernel32::locate(&win) {
        Ok(v) => v,
        Err(e) => return map_file_error(e),
    };
    let writable = mode & 3 != 0;
    let create = fcreate != 0 || mode & 0x0000_1000 != 0;
    let truncate = mode & 0x0000_1000 != 0;
    if !exists {
        if !create || !writable {
            return STG_E_FILENOTFOUND;
        }
        if let Err(e) = os_std::fs::write(&fernt, &[]) {
            return map_file_error(e.raw_os_error().map_or(5, crate::error::errno_to_win32));
        }
    }
    if let Ok(meta) = os_std::fs::metadata(&fernt) {
        if meta.is_dir() {
            return STG_E_ACCESSDENIED;
        }
        if writable && !truncate {
            if let Err(e) = os_std::fs::OpenOptions::new().write(true).open(&fernt) {
                return map_file_error(e.raw_os_error().map_or(5, crate::error::errno_to_win32));
            }
        }
    }
    let data = if truncate {
        Vec::new()
    } else if exists {
        match os_std::fs::read(&fernt) {
            Ok(b) => b,
            Err(e) => return map_file_error(e.raw_os_error().map_or(5, crate::error::errno_to_win32)),
        }
    } else {
        Vec::new()
    };
    if truncate {
        let _ = os_std::fs::write(&fernt, &[]);
    }
    crate::ole32::create_file_stream(&data, fernt, writable, out)
}

extern "win64" fn SHCreateStreamOnFileW(file: *const u16, mode: u32, out: *mut u64) -> u32 {
    create_stream_on_file_wide(file, mode, 0, 0, 0, out)
}

extern "win64" fn SHCreateStreamOnFileA(file: *const u8, mode: u32, out: *mut u64) -> u32 {
    // SAFETY: NULL or NUL-terminated ANSI path.
    let wide = unsafe { crate::path::ansi_to_wide(file) };
    create_stream_on_file_wide(wide.as_ref().map_or(core::ptr::null(), |w| w.as_ptr()), mode, 0, 0, 0, out)
}

extern "win64" fn SHCreateStreamOnFileEx(
    file: *const u16,
    mode: u32,
    attrs: u32,
    fcreate: i32,
    template: u64,
    out: *mut u64,
) -> u32 {
    create_stream_on_file_wide(file, mode, attrs, fcreate, template, out)
}

extern "win64" fn AssocQueryStringA(
    _flags: u32,
    _what: u32,
    _assoc: *const u8,
    _extra: *const u8,
    out: *mut u8,
    len: *mut u32,
) -> u32 {
    if !out.is_null() && !len.is_null() {
        // SAFETY: caller's buffer of at least one byte when *len > 0.
        unsafe {
            if *len > 0 {
                *out = 0;
            }
        }
    }
    0x8007_0483 // HRESULT_FROM_WIN32(ERROR_NO_ASSOCIATION)
}

pub fn exports() -> Vec<(&'static str, u64)> {
    export_table![
        PathFindExtensionW,
        PathRemoveExtensionW,
        PathRemoveFileSpecW,
        PathAppendW,
        PathMatchSpecW,
        PathCombineW,
        PathFindFileNameW,
        PathIsNetworkPathW,
        PathUnExpandEnvStringsW,
        StrStrIW,
        AssocQueryStringW,
        IsOS,
        IUnknown_QueryService,
        IUnknown_AtomicRelease,
        IUnknown_Set,
        IUnknown_GetSite,
        IUnknown_SetSite,
        IStream_Read,
        IStream_Write,
        IStream_Reset,
        IStream_Size,
        IStream_Copy,
        QISearch,
        SHCreateMemStream,
        SHCreateStreamOnFileW,
        SHCreateStreamOnFileA,
        SHCreateStreamOnFileEx,
        AssocQueryStringA,
    ]
}

// ---- WinRT ---------------------------------------------------------------------

const S_OK: u32 = 0;
const E_INVALIDARG: u32 = 0x8007_0057;
const E_OUTOFMEMORY: u32 = 0x8007_000e;
const REGDB_E_CLASSNOTREG: u32 = 0x8004_0154;

/// HSTRING_HEADER / heap string: flags (1 = reference), length, buffer.
#[repr(C)]
struct HString {
    flags: u32,
    length: u32,
    buffer: *const u16,
    _reserved: u64,
}

extern "win64" fn WindowsCreateStringReference(src: *const u16, len: u32, header: *mut HString, out: *mut u64) -> u32 {
    if out.is_null() || header.is_null() || (src.is_null() && len != 0) {
        return E_INVALIDARG;
    }
    // A reference must point at a NUL-terminated string of `len` units.
    // SAFETY: the caller's string of len + 1 units.
    if len != 0 && unsafe { *src.add(len as usize) } != 0 {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's header and out pointer.
    unsafe {
        if len == 0 {
            *out = 0;
            return S_OK;
        }
        header.write(HString { flags: 1, length: len, buffer: src, _reserved: 0 });
        *out = header as u64;
    }
    S_OK
}

extern "win64" fn WindowsCreateString(src: *const u16, len: u32, out: *mut u64) -> u32 {
    if out.is_null() || (src.is_null() && len != 0) {
        return E_INVALIDARG;
    }
    if len == 0 {
        // SAFETY: the caller's out pointer.
        unsafe { *out = 0 };
        return S_OK;
    }
    let Some(p) = kernel32::heap_alloc(core::mem::size_of::<HString>() + (len as usize + 1) * 2, false) else {
        return E_OUTOFMEMORY;
    };
    // SAFETY: a fresh block holding the header and len + 1 units.
    unsafe {
        let text = (p as usize + core::mem::size_of::<HString>()) as *mut u16;
        core::ptr::copy_nonoverlapping(src, text, len as usize);
        *text.add(len as usize) = 0;
        (p as *mut HString).write(HString { flags: 0, length: len, buffer: text, _reserved: 0 });
        *out = p;
    }
    S_OK
}

extern "win64" fn WindowsDeleteString(s: u64) -> u32 {
    // SAFETY: NULL, a reference (not owned) or a WindowsCreateString block.
    if s != 0 && unsafe { (*(s as *const HString)).flags } == 0 {
        kernel32::heap_free(s);
    }
    S_OK
}

extern "win64" fn WindowsGetStringRawBuffer(s: u64, len: *mut u32) -> *const u16 {
    static EMPTY: u16 = 0;
    // SAFETY: NULL or a valid HSTRING.
    let (buf, n) = if s == 0 {
        (&EMPTY as *const u16, 0)
    } else {
        unsafe { ((*(s as *const HString)).buffer, (*(s as *const HString)).length) }
    };
    if !len.is_null() {
        // SAFETY: the caller's out pointer.
        unsafe { *len = n };
    }
    buf
}

extern "win64" fn WindowsGetStringLen(s: u64) -> u32 {
    // SAFETY: as above.
    if s == 0 {
        0
    } else {
        unsafe { (*(s as *const HString)).length }
    }
}

extern "win64" fn RoGetActivationFactory(class: u64, _iid: u64, out: *mut u64) -> u32 {
    if out.is_null() || class == 0 {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's out pointer.
    unsafe { *out = 0 };
    REGDB_E_CLASSNOTREG
}

/// Nothing on FerNT is an activatable WinRT class, so activation reports the
/// class as not registered (as `RoGetActivationFactory` does) and the caller
/// takes its non-WinRT path.
extern "win64" fn RoActivateInstance(class: u64, out: *mut u64) -> u32 {
    if out.is_null() || class == 0 {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's out pointer.
    unsafe { *out = 0 };
    REGDB_E_CLASSNOTREG
}

/// `WindowsCompareStringOrdinal`: the UTF-16 code units compared in order,
/// which is what the WinRT string functions define.
extern "win64" fn WindowsCompareStringOrdinal(a: u64, b: u64, out: *mut i32) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: NULL or a valid HSTRING.
    let (pa, la) = if a == 0 {
        (core::ptr::null::<u16>(), 0)
    } else {
        unsafe { ((*(a as *const HString)).buffer, (*(a as *const HString)).length) }
    };
    // SAFETY: as above.
    let (pb, lb) = if b == 0 {
        (core::ptr::null::<u16>(), 0)
    } else {
        unsafe { ((*(b as *const HString)).buffer, (*(b as *const HString)).length) }
    };
    let mut result = 0i32;
    for i in 0..la.min(lb) {
        // SAFETY: both strings have at least that many units.
        let (x, y) = unsafe { (*pa.add(i as usize), *pb.add(i as usize)) };
        if x != y {
            result = if x < y { -1 } else { 1 };
            break;
        }
    }
    if result == 0 && la != lb {
        result = if la < lb { -1 } else { 1 };
    }
    // SAFETY: the caller's out pointer.
    unsafe { *out = result };
    S_OK
}

/// RoInitialize: COM for the Windows Runtime: RO_INIT_SINGLETHREADED (0)
/// is an STA, RO_INIT_MULTITHREADED (1) the MTA.
extern "win64" fn RoInitialize(kind: u32) -> u32 {
    match kind {
        0 => crate::ole32::co_initialize(true),
        1 => crate::ole32::co_initialize(false),
        _ => 0x8007_0057, // E_INVALIDARG
    }
}

extern "win64" fn RoUninitialize() {
    crate::ole32::co_uninitialize();
}

pub fn combase_exports() -> Vec<(&'static str, u64)> {
    export_table![
        RoInitialize,
        RoUninitialize,
        WindowsCreateStringReference,
        WindowsCreateString,
        WindowsDeleteString,
        WindowsGetStringRawBuffer,
        WindowsGetStringLen,
        RoGetActivationFactory,
        RoActivateInstance,
        WindowsCompareStringOrdinal,
    ]
}
