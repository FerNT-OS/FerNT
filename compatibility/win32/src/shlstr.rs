//! More of shlwapi: the path and string helpers nearly every Windows
//! program and installer links (`PathIsRelative`, `PathAddBackslash`,
//! `PathCanonicalize`, `StrCmpI`, `StrToIntEx`, `StrFormatByteSize`, ...),
//! in their wide and ANSI forms. `shlwapi.rs` has the first set; both are
//! exported by shlwapi.dll.
//!
//! The rules are shlwapi's own, where they differ from what a file system
//! would say: a path is text, a root is `X:\`, `\` or `\\server\share`, an
//! extension ends at a space, comparisons use the user's (here: the
//! Unicode simple) case folding. ANSI text is Latin-1, as in the rest of
//! this runtime's ANSI entry points.
#![allow(non_snake_case)]
use crate::kernel32;
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;

const MAX_PATH: usize = 260;
const BS: u16 = b'\\' as u16;
const COLON: u16 = b':' as u16;
const QUOTE: u16 = b'"' as u16;
const SPACE: u16 = b' ' as u16;
const DOT: u16 = b'.' as u16;

/// # Safety
/// `p` is a NUL-terminated UTF-16 string.
unsafe fn len(p: *const u16) -> usize {
    let mut n = 0;
    // SAFETY: the caller's guarantee.
    while unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    n
}

/// # Safety
/// `p` is a NUL-terminated UTF-16 string that lives as long as the result
/// is used.
unsafe fn text<'a>(p: *const u16) -> &'a [u16] {
    // SAFETY: the caller's guarantee; `len` units were just read.
    unsafe { core::slice::from_raw_parts(p, len(p)) }
}

/// # Safety
/// `p` has room for `s.len() + 1` units.
unsafe fn put(p: *mut u16, s: &[u16]) {
    // SAFETY: the caller's guarantee.
    unsafe {
        core::ptr::copy_nonoverlapping(s.as_ptr(), p, s.len());
        *p.add(s.len()) = 0;
    }
}

/// # Safety
/// `p` is NULL or a NUL-terminated byte string.
unsafe fn ansi(p: *const u8) -> Option<Vec<u16>> {
    if p.is_null() {
        return None;
    }
    let mut out = Vec::new();
    let mut i = 0;
    // SAFETY: the caller's guarantee.
    while unsafe { *p.add(i) } != 0 {
        // SAFETY: inside the string.
        out.push(unsafe { *p.add(i) } as u16);
        i += 1;
    }
    Some(out)
}

/// # Safety
/// `p` has room for `s.len() + 1` bytes.
unsafe fn put_ansi(p: *mut u8, s: &[u16]) {
    for (i, &c) in s.iter().enumerate() {
        // SAFETY: the caller's guarantee. Characters outside Latin-1 have
        // no ANSI form here.
        unsafe { *p.add(i) = if c < 0x100 { c as u8 } else { b'?' } };
    }
    // SAFETY: room for the terminator.
    unsafe { *p.add(s.len()) = 0 };
}

/// The case-insensitive form of a UTF-16 unit (simple folding; units of a
/// surrogate pair are left alone).
fn fold(c: u16) -> u16 {
    match char::from_u32(c as u32) {
        Some(ch) => {
            let mut lower = ch.to_lowercase();
            match (lower.next(), lower.next()) {
                (Some(l), None) if (l as u32) < 0x1_0000 => l as u32 as u16,
                _ => c,
            }
        }
        None => c,
    }
}

fn compare(a: &[u16], b: &[u16], ignore_case: bool) -> i32 {
    let key = |c: &u16| if ignore_case { fold(*c) } else { *c };
    match a.iter().map(key).cmp(b.iter().map(key)) {
        Ordering::Less => -1,
        Ordering::Equal => 0,
        Ordering::Greater => 1,
    }
}

fn find(hay: &[u16], needle: &[u16], ignore_case: bool) -> Option<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return None;
    }
    (0..=hay.len() - needle.len()).find(|&i| compare(&hay[i..i + needle.len()], needle, ignore_case) == 0)
}

/// Length of the root of a path: `X:\` (3), `X:` (2), `\\server\share`
/// (up to the end of the share) or `\` (1); 0 for a relative path.
fn root_len(s: &[u16]) -> usize {
    if s.len() >= 2 && s[1] == COLON {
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

/// shlwapi's "is a root": `X:\`, `\`, `\\server` or `\\server\share`.
fn is_root(s: &[u16]) -> bool {
    match s {
        [BS] => true,
        [_, COLON, BS] => true,
        [BS, BS, rest @ ..] => {
            !rest.is_empty() && rest.iter().filter(|&&c| c == BS).count() <= 1 && rest.last() != Some(&BS)
        }
        _ => false,
    }
}

/// Index of the file name: after the last separator that is followed by
/// more text (`C:\a\b\` names `b\`).
fn file_name(s: &[u16]) -> usize {
    let mut at = 0;
    for i in 0..s.len() {
        if (s[i] == BS || s[i] == b'/' as u16 || s[i] == COLON)
            && i + 1 < s.len()
            && s[i + 1] != BS
            && s[i + 1] != b'/' as u16
        {
            at = i + 1;
        }
    }
    at
}

/// Index of the extension's dot, or the length when there is none.
fn extension(s: &[u16]) -> usize {
    let mut dot = None;
    for (i, &c) in s.iter().enumerate() {
        match c {
            DOT => dot = Some(i),
            BS | SPACE => dot = None,
            _ => {}
        }
    }
    dot.unwrap_or(s.len())
}

/// Resolves `.` and `..` elements after the root, as PathCanonicalize does:
/// `..` at the root is dropped, an emptied path is `\`.
fn canonical(s: &[u16]) -> Vec<u16> {
    let root = root_len(s);
    let mut parts: Vec<&[u16]> = Vec::new();
    for part in s[root..].split(|&c| c == BS) {
        match part {
            [] | [DOT] => {}
            [DOT, DOT] => {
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
    if out.is_empty() {
        out.push(BS);
    } else if out.len() == 2 && out[1] == COLON {
        // "C:" alone is not a path: PathCanonicalize makes it the root.
        out.push(BS);
    }
    out
}

// ---- path predicates ---------------------------------------------------------------------------

extern "win64" fn PathIsRelativeW(p: *const u16) -> i32 {
    if p.is_null() {
        return 1;
    }
    // SAFETY: the caller's NUL-terminated path.
    let s = unsafe { text(p) };
    (s.first() != Some(&BS) && s.get(1) != Some(&COLON)) as i32
}

extern "win64" fn PathIsRootW(p: *const u16) -> i32 {
    // SAFETY: NULL or the caller's NUL-terminated path.
    !p.is_null() as i32
        & is_root(unsafe {
            if p.is_null() {
                &[]
            } else {
                text(p)
            }
        }) as i32
}

extern "win64" fn PathIsUNCW(p: *const u16) -> i32 {
    if p.is_null() {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated path.
    let s = unsafe { text(p) };
    (s.len() >= 2 && s[0] == BS && s[1] == BS && s.get(2) != Some(&(b'?' as u16))) as i32
}

/// A path with no `\` and no `:` is a file specification.
extern "win64" fn PathIsFileSpecW(p: *const u16) -> i32 {
    if p.is_null() {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated path.
    (!unsafe { text(p) }.iter().any(|&c| c == BS || c == COLON)) as i32
}

/// A URL has a scheme: two or more letters, digits, `+`, `-` or `.`
/// before a colon (one letter would be a drive).
extern "win64" fn PathIsURLW(p: *const u16) -> i32 {
    if p.is_null() {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated string.
    let s = unsafe { text(p) };
    let Some(colon) = s.iter().position(|&c| c == COLON) else { return 0 };
    let scheme_char =
        |c: &u16| *c < 0x80 && ((*c as u8).is_ascii_alphanumeric() || matches!(*c as u8, b'+' | b'-' | b'.'));
    (colon >= 2 && s[..colon].iter().all(scheme_char) && (s[0] as u8).is_ascii_alphabetic() && s[0] < 0x80) as i32
}

/// FILE_ATTRIBUTE_DIRECTORY (nonzero) for an existing directory.
extern "win64" fn PathIsDirectoryW(p: *const u16) -> i32 {
    // SAFETY: NULL or a NUL-terminated name.
    let Some(win) = (unsafe { crate::path::wide_to_string(p) }) else { return 0 };
    match kernel32::locate(&win) {
        Ok((path, true)) if os_std::fs::metadata(&path).is_ok_and(|m| m.is_dir()) => 0x10,
        _ => 0,
    }
}

/// Whether `prefix` is a whole-element prefix of `path` (ignoring case).
extern "win64" fn PathIsPrefixW(prefix: *const u16, path: *const u16) -> i32 {
    if prefix.is_null() || path.is_null() {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated strings.
    let (a, b) = unsafe { (text(prefix), text(path)) };
    let a = if a.len() > root_len(a) && a.last() == Some(&BS) { &a[..a.len() - 1] } else { a };
    if a.is_empty() || a.len() > b.len() || compare(a, &b[..a.len()], true) != 0 {
        return 0;
    }
    (a.len() == b.len() || b[a.len()] == BS || a.last() == Some(&BS)) as i32
}

// ---- path editing ------------------------------------------------------------------------------

/// Adds a trailing backslash; returns the terminator, or NULL when the
/// path would exceed MAX_PATH.
extern "win64" fn PathAddBackslashW(p: *mut u16) -> *mut u16 {
    if p.is_null() {
        return p;
    }
    // SAFETY: the caller's MAX_PATH buffer holding a NUL-terminated path.
    unsafe {
        let n = len(p);
        if n == 0 || *p.add(n - 1) == BS {
            return p.add(n);
        }
        if n + 1 >= MAX_PATH {
            return core::ptr::null_mut();
        }
        *p.add(n) = BS;
        *p.add(n + 1) = 0;
        p.add(n + 1)
    }
}

/// Removes a trailing backslash, except a root's; returns the terminator
/// when one was removed, the last character otherwise.
extern "win64" fn PathRemoveBackslashW(p: *mut u16) -> *mut u16 {
    if p.is_null() {
        return p;
    }
    // SAFETY: the caller's NUL-terminated path buffer.
    unsafe {
        let s = text(p);
        let Some(last) = s.len().checked_sub(1) else { return p };
        if s[last] == BS && !is_root(s) {
            *p.add(last) = 0;
        }
        p.add(last)
    }
}

/// Leaves only the file name.
extern "win64" fn PathStripPathW(p: *mut u16) {
    if p.is_null() {
        return;
    }
    // SAFETY: the caller's NUL-terminated path buffer, shortened in place.
    unsafe {
        let s = text(p).to_vec();
        let at = file_name(&s);
        if at > 0 {
            put(p, &s[at..]);
        }
    }
}

/// Leaves only the root; FALSE for a path without one.
extern "win64" fn PathStripToRootW(p: *mut u16) -> i32 {
    if p.is_null() {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated path buffer, shortened in place.
    unsafe {
        let root = root_len(text(p));
        *p.add(root) = 0;
        (root > 0) as i32
    }
}

/// Adds `ext` (".exe" when NULL) to a path that has no extension.
extern "win64" fn PathAddExtensionW(p: *mut u16, ext: *const u16) -> i32 {
    if p.is_null() {
        return 0;
    }
    const EXE: [u16; 4] = [DOT, b'e' as u16, b'x' as u16, b'e' as u16];
    // SAFETY: the caller's MAX_PATH buffer and NUL-terminated extension.
    unsafe {
        let s = text(p);
        let ext = if ext.is_null() { &EXE[..] } else { text(ext) };
        if extension(s) != s.len() || s.len() + ext.len() >= MAX_PATH {
            return 0;
        }
        let at = s.len();
        put(p.add(at), ext);
        1
    }
}

/// Replaces the extension (or adds one).
extern "win64" fn PathRenameExtensionW(p: *mut u16, ext: *const u16) -> i32 {
    if p.is_null() || ext.is_null() {
        return 0;
    }
    // SAFETY: the caller's MAX_PATH buffer and NUL-terminated extension.
    unsafe {
        let s = text(p);
        let ext = text(ext);
        let at = extension(s);
        if at + ext.len() >= MAX_PATH {
            return 0;
        }
        put(p.add(at), ext);
        1
    }
}

/// Puts a path that contains spaces in quotes.
extern "win64" fn PathQuoteSpacesW(p: *mut u16) -> i32 {
    if p.is_null() {
        return 0;
    }
    // SAFETY: the caller's MAX_PATH buffer holding a NUL-terminated path.
    unsafe {
        let s = text(p).to_vec();
        if !s.contains(&SPACE) || s.len() + 2 >= MAX_PATH {
            return 0;
        }
        let mut quoted = Vec::with_capacity(s.len() + 2);
        quoted.push(QUOTE);
        quoted.extend_from_slice(&s);
        quoted.push(QUOTE);
        put(p, &quoted);
        1
    }
}

/// Removes the quotes around a path.
extern "win64" fn PathUnquoteSpacesW(p: *mut u16) -> i32 {
    if p.is_null() {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated path buffer, shortened in place.
    unsafe {
        let s = text(p).to_vec();
        if s.first() != Some(&QUOTE) {
            return 0;
        }
        let end = if s.len() >= 2 && s.last() == Some(&QUOTE) { s.len() - 1 } else { s.len() };
        put(p, &s[1..end]);
        1
    }
}

/// Index of the arguments of a command line: after the first space
/// outside quotes; the length when there are none.
fn args_at(s: &[u16]) -> usize {
    let mut quoted = false;
    for (i, &c) in s.iter().enumerate() {
        match c {
            QUOTE => quoted = !quoted,
            SPACE if !quoted => return i + 1,
            _ => {}
        }
    }
    s.len()
}

extern "win64" fn PathGetArgsW(p: *const u16) -> *const u16 {
    if p.is_null() {
        return p;
    }
    // SAFETY: the caller's NUL-terminated command line.
    unsafe { p.add(args_at(text(p))) }
}

extern "win64" fn PathRemoveArgsW(p: *mut u16) {
    if p.is_null() {
        return;
    }
    // SAFETY: the caller's NUL-terminated command line, shortened in place.
    unsafe {
        let s = text(p);
        let at = args_at(s);
        if at < s.len() {
            *p.add(at - 1) = 0;
        } else if s.last() == Some(&SPACE) {
            // A trailing space and nothing after it.
            *p.add(s.len() - 1) = 0;
        }
    }
}

/// The text after the root; NULL for a path without one.
extern "win64" fn PathSkipRootW(p: *const u16) -> *const u16 {
    if p.is_null() {
        return p;
    }
    // SAFETY: the caller's NUL-terminated path.
    unsafe {
        let s = text(p);
        let mut root = root_len(s);
        if root == 0 || (root == 2 && s[1] == COLON) {
            return core::ptr::null();
        }
        // After "\\server\share" comes the separator.
        if s.len() >= 2 && s[1] == BS && root < s.len() {
            root += 1;
        }
        p.add(root)
    }
}

/// The element after the next backslash; the terminator when there is no
/// backslash; NULL at the end.
extern "win64" fn PathFindNextComponentW(p: *const u16) -> *const u16 {
    if p.is_null() {
        return p;
    }
    // SAFETY: the caller's NUL-terminated path.
    unsafe {
        let s = text(p);
        if s.is_empty() {
            return core::ptr::null();
        }
        match s.iter().position(|&c| c == BS) {
            // A UNC prefix is skipped whole.
            Some(0) if s.get(1) == Some(&BS) => p.add(2),
            Some(i) => p.add(i + 1),
            None => p.add(s.len()),
        }
    }
}

/// Resolves `.` and `..`; `dst` has MAX_PATH units.
extern "win64" fn PathCanonicalizeW(dst: *mut u16, src: *const u16) -> i32 {
    if dst.is_null() {
        return crate::kernel32::fail(87, 0);
    }
    // SAFETY: the caller's MAX_PATH buffer.
    unsafe { *dst = 0 };
    if src.is_null() {
        return crate::kernel32::fail(87, 0);
    }
    // SAFETY: the caller's NUL-terminated path.
    let out = canonical(unsafe { text(src) });
    if out.len() >= MAX_PATH {
        return crate::kernel32::fail(206, 0);
    }
    // SAFETY: checked against MAX_PATH.
    unsafe { put(dst, &out) };
    1
}

// ---- strings -----------------------------------------------------------------------------------

/// # Safety
/// NULL or NUL-terminated strings; NULL compares as an empty string.
unsafe fn pair<'a>(a: *const u16, b: *const u16) -> (&'a [u16], &'a [u16]) {
    // SAFETY: the caller's guarantee.
    unsafe { (if a.is_null() { &[] } else { text(a) }, if b.is_null() { &[] } else { text(b) }) }
}

extern "win64" fn StrCmpW(a: *const u16, b: *const u16) -> i32 {
    // SAFETY: the caller's strings.
    let (a, b) = unsafe { pair(a, b) };
    compare(a, b, false)
}

extern "win64" fn StrCmpIW(a: *const u16, b: *const u16) -> i32 {
    // SAFETY: the caller's strings.
    let (a, b) = unsafe { pair(a, b) };
    compare(a, b, true)
}

fn compare_n(a: &[u16], b: &[u16], n: i32, ignore_case: bool) -> i32 {
    let n = n.max(0) as usize;
    compare(&a[..a.len().min(n)], &b[..b.len().min(n)], ignore_case)
}

extern "win64" fn StrCmpNW(a: *const u16, b: *const u16, n: i32) -> i32 {
    // SAFETY: the caller's strings.
    let (a, b) = unsafe { pair(a, b) };
    compare_n(a, b, n, false)
}

extern "win64" fn StrCmpNIW(a: *const u16, b: *const u16, n: i32) -> i32 {
    // SAFETY: the caller's strings.
    let (a, b) = unsafe { pair(a, b) };
    compare_n(a, b, n, true)
}

/// Zero when the two characters are equal ignoring case.
extern "win64" fn ChrCmpIW(a: u16, b: u16) -> i32 {
    (fold(a) != fold(b)) as i32
}

fn chr(s: *const u16, ch: u16, ignore_case: bool, last: bool) -> *const u16 {
    if s.is_null() {
        return s;
    }
    // SAFETY: the caller's NUL-terminated string.
    let t = unsafe { text(s) };
    let is = |c: &u16| if ignore_case { fold(*c) == fold(ch) } else { *c == ch };
    let at = if last { t.iter().rposition(is) } else { t.iter().position(is) };
    // SAFETY: an index inside the string.
    at.map_or(core::ptr::null(), |i| unsafe { s.add(i) })
}

extern "win64" fn StrChrW(s: *const u16, ch: u16) -> *const u16 {
    chr(s, ch, false, false)
}

extern "win64" fn StrChrIW(s: *const u16, ch: u16) -> *const u16 {
    chr(s, ch, true, false)
}

/// The last `ch` before `end` (the end of the string when NULL).
fn rchr(s: *const u16, end: *const u16, ch: u16, ignore_case: bool) -> *const u16 {
    if s.is_null() {
        return s;
    }
    // SAFETY: the caller's NUL-terminated string; `end` points into it.
    let t = unsafe { text(s) };
    let limit = if end.is_null() { t.len() } else { ((end as usize).saturating_sub(s as usize) / 2).min(t.len()) };
    let is = |c: &u16| if ignore_case { fold(*c) == fold(ch) } else { *c == ch };
    // SAFETY: an index inside the string.
    t[..limit].iter().rposition(is).map_or(core::ptr::null(), |i| unsafe { s.add(i) })
}

extern "win64" fn StrRChrW(s: *const u16, end: *const u16, ch: u16) -> *const u16 {
    rchr(s, end, ch, false)
}

extern "win64" fn StrRChrIW(s: *const u16, end: *const u16, ch: u16) -> *const u16 {
    rchr(s, end, ch, true)
}

extern "win64" fn StrStrW(s: *const u16, sub: *const u16) -> *const u16 {
    if s.is_null() || sub.is_null() {
        return core::ptr::null();
    }
    // SAFETY: the caller's NUL-terminated strings; an index inside `s`.
    unsafe { find(text(s), text(sub), false).map_or(core::ptr::null(), |i| s.add(i)) }
}

/// The last occurrence of `sub` in `s` that starts before `end`.
extern "win64" fn StrRStrIW(s: *const u16, end: *const u16, sub: *const u16) -> *const u16 {
    if s.is_null() || sub.is_null() {
        return core::ptr::null();
    }
    // SAFETY: the caller's NUL-terminated strings; `end` points into `s`.
    unsafe {
        let (t, needle) = (text(s), text(sub));
        if needle.is_empty() || needle.len() > t.len() {
            return core::ptr::null();
        }
        // A match has to lie wholly before `end`.
        let limit = if end.is_null() { t.len() } else { ((end as usize).saturating_sub(s as usize) / 2).min(t.len()) };
        (0..=t.len() - needle.len())
            .rev()
            .filter(|&i| i + needle.len() <= limit)
            .find(|&i| compare(&t[i..i + needle.len()], needle, true) == 0)
            .map_or(core::ptr::null(), |i| s.add(i))
    }
}

/// Number of leading characters of `s` that are (`inside`) or are not in `set`.
fn span(s: *const u16, set: *const u16, inside: bool) -> i32 {
    if s.is_null() || set.is_null() {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated strings.
    let (t, set) = unsafe { (text(s), text(set)) };
    t.iter().position(|c| set.contains(c) != inside).unwrap_or(t.len()) as i32
}

extern "win64" fn StrSpnW(s: *const u16, set: *const u16) -> i32 {
    span(s, set, true)
}

extern "win64" fn StrCSpnW(s: *const u16, set: *const u16) -> i32 {
    span(s, set, false)
}

/// The first character of `s` that is in `set`.
extern "win64" fn StrPBrkW(s: *const u16, set: *const u16) -> *const u16 {
    if s.is_null() || set.is_null() {
        return core::ptr::null();
    }
    // SAFETY: the caller's NUL-terminated strings; an index inside `s`.
    unsafe {
        let (t, set) = (text(s), text(set));
        t.iter().position(|c| set.contains(c)).map_or(core::ptr::null(), |i| s.add(i))
    }
}

/// Parses an integer. `skip_space` and `hex` are what StrToIntEx adds to
/// StrToInt: leading white space, a `+` sign, and with STIF_SUPPORT_HEX a
/// `0x` prefix. `None` without a digit.
fn parse_int(s: &[u16], extended: bool, hex: bool) -> Option<i64> {
    let mut i = 0;
    if extended {
        while s.get(i).is_some_and(|&c| c == SPACE || c == 9 || c == 10) {
            i += 1;
        }
    }
    let negative = s.get(i) == Some(&(b'-' as u16));
    if negative || (extended && s.get(i) == Some(&(b'+' as u16))) {
        i += 1;
    }
    let digit = |c: u16, radix: u32| char::from_u32(c as u32).and_then(|ch| ch.to_digit(radix));
    let radix = if hex
        && s.get(i) == Some(&(b'0' as u16))
        && s.get(i + 1).is_some_and(|&c| c == b'x' as u16 || c == b'X' as u16)
    {
        i += 2;
        16
    } else {
        10
    };
    let mut value: i64 = 0;
    let mut digits = 0;
    while let Some(d) = s.get(i).and_then(|&c| digit(c, radix)) {
        value = value.wrapping_mul(radix as i64).wrapping_add(d as i64);
        digits += 1;
        i += 1;
    }
    // Windows ignores the sign of a 0x-prefixed hexadecimal value.
    (digits > 0).then_some(if negative && radix == 10 { value.wrapping_neg() } else { value })
}

/// Decimal digits with an optional `-`; 0 when there are none.
extern "win64" fn StrToIntW(s: *const u16) -> i32 {
    if s.is_null() {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated string.
    parse_int(unsafe { text(s) }, false, false).unwrap_or(0) as i32
}

const STIF_SUPPORT_HEX: u32 = 1;

extern "win64" fn StrToIntExW(s: *const u16, flags: u32, out: *mut i32) -> i32 {
    if s.is_null() || out.is_null() {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated string and result.
    unsafe {
        match parse_int(text(s), true, flags & STIF_SUPPORT_HEX != 0) {
            Some(v) => {
                *out = v as i32;
                1
            }
            None => 0,
        }
    }
}

extern "win64" fn StrToInt64ExW(s: *const u16, flags: u32, out: *mut i64) -> i32 {
    if s.is_null() || out.is_null() {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated string and result.
    unsafe {
        match parse_int(text(s), true, flags & STIF_SUPPORT_HEX != 0) {
            Some(v) => {
                *out = v;
                1
            }
            None => 0,
        }
    }
}

/// A copy in a LocalAlloc block (the caller frees it with LocalFree).
extern "win64" fn StrDupW(s: *const u16) -> *mut u16 {
    // SAFETY: NULL or the caller's NUL-terminated string.
    let t = unsafe {
        if s.is_null() {
            &[]
        } else {
            text(s)
        }
    };
    let Some(block) = kernel32::heap_alloc((t.len() + 1) * 2, false) else { return core::ptr::null_mut() };
    // SAFETY: a fresh block of len + 1 units.
    unsafe { put(block as *mut u16, t) };
    block as *mut u16
}

/// A copy in a CoTaskMemAlloc block.
extern "win64" fn SHStrDupW(s: *const u16, out: *mut *mut u16) -> u32 {
    const E_INVALIDARG: u32 = 0x8007_0057;
    const E_OUTOFMEMORY: u32 = 0x8007_000E;
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's result pointer.
    unsafe { *out = core::ptr::null_mut() };
    if s.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's NUL-terminated string.
    let t = unsafe { text(s) };
    let block = crate::ole32::CoTaskMemAlloc((t.len() + 1) * 2);
    if block == 0 {
        return E_OUTOFMEMORY;
    }
    // SAFETY: a fresh block of len + 1 units; the caller's result pointer.
    unsafe {
        put(block as *mut u16, t);
        *out = block as *mut u16;
    }
    0
}

extern "win64" fn StrCpyW(dst: *mut u16, src: *const u16) -> *mut u16 {
    if !dst.is_null() && !src.is_null() {
        // SAFETY: the caller's string and a buffer that holds it.
        unsafe { put(dst, &text(src).to_vec()) };
    }
    dst
}

extern "win64" fn StrCatW(dst: *mut u16, src: *const u16) -> *mut u16 {
    if !dst.is_null() && !src.is_null() {
        // SAFETY: the caller's strings and a buffer that holds both.
        unsafe { put(dst.add(len(dst)), &text(src).to_vec()) };
    }
    dst
}

/// Copies at most `cap - 1` characters and always terminates.
extern "win64" fn StrCpyNW(dst: *mut u16, src: *const u16, cap: i32) -> *mut u16 {
    if dst.is_null() || cap <= 0 {
        return dst;
    }
    // SAFETY: the caller's buffer of `cap` units and NUL-terminated source.
    unsafe {
        let t = if src.is_null() { Vec::new() } else { text(src).to_vec() };
        put(dst, &t[..t.len().min(cap as usize - 1)]);
    }
    dst
}

/// Appends as much of `src` as a buffer of `cap` units in all holds.
extern "win64" fn StrCatBuffW(dst: *mut u16, src: *const u16, cap: i32) -> *mut u16 {
    if dst.is_null() || src.is_null() || cap <= 0 {
        return dst;
    }
    // SAFETY: the caller's buffer of `cap` units and NUL-terminated strings.
    unsafe {
        let have = len(dst);
        let room = (cap as usize).saturating_sub(have + 1);
        let t = text(src).to_vec();
        if (cap as usize) > have {
            put(dst.add(have), &t[..t.len().min(room)]);
        }
    }
    dst
}

/// Removes the characters of `set` from both ends; TRUE if any was removed.
extern "win64" fn StrTrimW(s: *mut u16, set: *const u16) -> i32 {
    if s.is_null() || set.is_null() {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated strings; `s` is shortened in place.
    unsafe {
        let t = text(s).to_vec();
        let set = text(set);
        let start = t.iter().position(|c| !set.contains(c)).unwrap_or(t.len());
        let end = t.iter().rposition(|c| !set.contains(c)).map_or(start, |i| i + 1);
        if start == 0 && end == t.len() {
            return 0;
        }
        put(s, &t[start..end]);
        1
    }
}

/// A size as the shell shows it: `532 bytes`, `1.50 KB`, `23.5 MB`,
/// `100 GB`: three significant digits, cut off, not rounded.
fn byte_size(bytes: u64) -> alloc::string::String {
    const UNITS: [&str; 6] = ["KB", "MB", "GB", "TB", "PB", "EB"];
    if bytes < 1024 {
        return alloc::format!("{bytes} bytes");
    }
    // The largest unit the value reaches, and the value in it times 1000:
    // exact, so the digits are cut off where the shell cuts them.
    let unit = ((63 - bytes.leading_zeros()) / 10) as usize - 1;
    let thousandths = (bytes as u128 * 1000) >> (10 * (unit + 1));
    let (int, frac) = ((thousandths / 1000) as u64, (thousandths % 1000) as u64);
    let unit = UNITS[unit];
    match int {
        0..=9 => alloc::format!("{int}.{:02} {unit}", frac / 10),
        10..=99 => alloc::format!("{int}.{} {unit}", frac / 100),
        _ => alloc::format!("{int} {unit}"),
    }
}

fn format_byte_size_ex(bytes: i64, flags: u32) -> Option<alloc::string::String> {
    if flags != 1 && flags != 2 {
        return None;
    }
    if bytes < 1024 {
        return Some(alloc::format!("{bytes} bytes"));
    }
    let u = bytes as u128;
    const UNITS: [char; 6] = ['K', 'M', 'G', 'T', 'P', 'E'];
    // Choose the largest binary unit that fits.
    let mut exp = 0usize;
    let mut base: u128 = 1024;
    while exp + 1 < UNITS.len() && u >= base * 1024 {
        base *= 1024;
        exp += 1;
    }
    let whole = u / base;
    let decimals = if whole < 10 {
        2
    } else if whole < 100 {
        1
    } else {
        0
    };
    let scale: u128 = 10u128.pow(decimals as u32);
    let scaled = if flags == 1 { (u * scale + base / 2) / base } else { (u * scale) / base };
    let (int_part, frac_part) = (scaled / scale, scaled % scale);
    let mut text = alloc::format!("{int_part}");
    if decimals > 0 {
        text.push('.');
        if decimals == 1 {
            text.push_str(&alloc::format!("{}", frac_part));
        } else {
            text.push_str(&alloc::format!("{:02}", frac_part));
        }
    }
    text.push(' ');
    text.push(UNITS[exp]);
    text.push('B');
    Some(text)
}

extern "win64" fn StrFormatByteSizeW(bytes: i64, buf: *mut u16, cap: u32) -> *mut u16 {
    if buf.is_null() || cap == 0 {
        return buf;
    }
    let text: Vec<u16> = match format_byte_size_ex(bytes, 2) {
        Some(s) => s.encode_utf16().collect(),
        None => Vec::new(),
    };
    // SAFETY: the caller's buffer of cap units.
    unsafe { put(buf, &text[..text.len().min(cap as usize - 1)]) };
    buf
}

// ---- ANSI forms --------------------------------------------------------------------------------

/// Runs a wide in-place path edit on an ANSI buffer of MAX_PATH bytes.
///
/// # Safety
/// `p` is NULL or such a buffer holding a NUL-terminated path.
unsafe fn edit_ansi<R: Default>(p: *mut u8, edit: impl FnOnce(*mut u16) -> R) -> R {
    // SAFETY: the caller's guarantee.
    let Some(mut wide) = (unsafe { ansi(p) }) else { return R::default() };
    wide.resize(MAX_PATH + 4, 0);
    let result = edit(wide.as_mut_ptr());
    let n = wide.iter().position(|&c| c == 0).unwrap_or(0).min(MAX_PATH - 1);
    // SAFETY: at most MAX_PATH bytes with the terminator.
    unsafe { put_ansi(p, &wide[..n]) };
    result
}

/// The wide form of an ANSI string, NUL-terminated; empty for NULL.
///
/// # Safety
/// `p` is NULL or a NUL-terminated byte string.
unsafe fn widen(p: *const u8) -> Vec<u16> {
    // SAFETY: the caller's guarantee.
    let mut w = unsafe { ansi(p) }.unwrap_or_default();
    w.push(0);
    w
}

/// A pointer into the ANSI string `p` where the wide function, run on its
/// wide form, pointed to (byte and unit offsets are the same in Latin-1).
fn same_offset(p: *const u8, wide: &[u16], at: *const u16) -> *const u8 {
    if at.is_null() {
        return core::ptr::null();
    }
    // SAFETY: `at` points into `wide`, which mirrors `p` unit for byte.
    unsafe { p.add((at as usize - wide.as_ptr() as usize) / 2) }
}

extern "win64" fn PathIsRelativeA(p: *const u8) -> i32 {
    if p.is_null() {
        return 1;
    }
    // SAFETY: the caller's NUL-terminated path.
    PathIsRelativeW(unsafe { widen(p) }.as_ptr())
}

extern "win64" fn PathIsRootA(p: *const u8) -> i32 {
    if p.is_null() {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated path.
    PathIsRootW(unsafe { widen(p) }.as_ptr())
}

extern "win64" fn PathIsUNCA(p: *const u8) -> i32 {
    if p.is_null() {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated path.
    PathIsUNCW(unsafe { widen(p) }.as_ptr())
}

extern "win64" fn PathIsURLA(p: *const u8) -> i32 {
    if p.is_null() {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated string.
    PathIsURLW(unsafe { widen(p) }.as_ptr())
}

extern "win64" fn PathIsDirectoryA(p: *const u8) -> i32 {
    if p.is_null() {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated path.
    PathIsDirectoryW(unsafe { widen(p) }.as_ptr())
}

extern "win64" fn PathFileExistsW(p: *const u16) -> i32 {
    if p.is_null() {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated path.
    let Some(win) = (unsafe { crate::path::wide_to_string(p) }) else { return 0 };
    matches!(kernel32::locate(&win), Ok((_, true))) as i32
}

extern "win64" fn PathFileExistsA(p: *const u8) -> i32 {
    if p.is_null() {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated path.
    let wide = unsafe { widen(p) };
    PathFileExistsW(wide.as_ptr())
}

extern "win64" fn PathFileExistsAndAttributesW(p: *const u16, attrs: *mut u32) -> i32 {
    const INVALID_FILE_ATTRIBUTES: u32 = 0xffff_ffff;
    if !attrs.is_null() {
        unsafe { *attrs = INVALID_FILE_ATTRIBUTES };
    }
    if p.is_null() {
        return 0;
    }
    let Some(win) = (unsafe { crate::path::wide_to_string(p) }) else { return 0 };
    match kernel32::locate(&win) {
        Ok((path, true)) => match os_sys::stat(&path) {
            Ok(st) => {
                if !attrs.is_null() {
                    unsafe { *attrs = kernel32::attributes(&st) };
                }
                1
            }
            Err(_) => 0,
        },
        _ => 0,
    }
}

extern "win64" fn PathFileExistsAndAttributesA(p: *const u8, attrs: *mut u32) -> i32 {
    if p.is_null() {
        if !attrs.is_null() {
            unsafe { *attrs = 0xffff_ffff };
        }
        return 0;
    }
    let wide = unsafe { widen(p) };
    PathFileExistsAndAttributesW(wide.as_ptr(), attrs)
}

extern "win64" fn PathFindFileNameA(p: *const u8) -> *const u8 {
    if p.is_null() {
        return p;
    }
    // SAFETY: the caller's NUL-terminated path; an index inside it.
    unsafe { p.add(file_name(&ansi(p).unwrap_or_default())) }
}

extern "win64" fn PathFindExtensionA(p: *const u8) -> *const u8 {
    if p.is_null() {
        return p;
    }
    // SAFETY: the caller's NUL-terminated path; an index inside it.
    unsafe { p.add(extension(&ansi(p).unwrap_or_default())) }
}

extern "win64" fn PathGetArgsA(p: *const u8) -> *const u8 {
    if p.is_null() {
        return p;
    }
    // SAFETY: the caller's NUL-terminated command line; an index inside it.
    unsafe { p.add(args_at(&ansi(p).unwrap_or_default())) }
}

extern "win64" fn PathAddBackslashA(p: *mut u8) -> *mut u8 {
    if p.is_null() {
        return p;
    }
    // SAFETY: the caller's MAX_PATH buffer.
    let added = unsafe { edit_ansi(p, |w| !PathAddBackslashW(w).is_null()) };
    if !added {
        return core::ptr::null_mut();
    }
    // SAFETY: the edited, NUL-terminated buffer.
    unsafe { p.add(ansi(p).map_or(0, |s| s.len())) }
}

extern "win64" fn PathRemoveBackslashA(p: *mut u8) -> *mut u8 {
    if p.is_null() {
        return p;
    }
    // SAFETY: the caller's buffer; the edit only shortens it.
    unsafe {
        edit_ansi(p, |w| {
            PathRemoveBackslashW(w);
        });
        let n = ansi(p).map_or(0, |s| s.len());
        p.add(n.saturating_sub(1))
    }
}

extern "win64" fn PathStripPathA(p: *mut u8) {
    // SAFETY: NULL or the caller's buffer; the edit only shortens it.
    unsafe { edit_ansi(p, |w| PathStripPathW(w)) }
}

extern "win64" fn PathRemoveArgsA(p: *mut u8) {
    // SAFETY: NULL or the caller's buffer; the edit only shortens it.
    unsafe { edit_ansi(p, |w| PathRemoveArgsW(w)) }
}

extern "win64" fn PathStripToRootA(p: *mut u8) -> i32 {
    // SAFETY: NULL or the caller's buffer; the edit only shortens it.
    unsafe { edit_ansi(p, |w| PathStripToRootW(w)) }
}

extern "win64" fn PathQuoteSpacesA(p: *mut u8) -> i32 {
    // SAFETY: NULL or the caller's MAX_PATH buffer.
    unsafe { edit_ansi(p, |w| PathQuoteSpacesW(w)) }
}

extern "win64" fn PathUnquoteSpacesA(p: *mut u8) -> i32 {
    // SAFETY: NULL or the caller's buffer; the edit only shortens it.
    unsafe { edit_ansi(p, |w| PathUnquoteSpacesW(w)) }
}

extern "win64" fn PathAddExtensionA(p: *mut u8, ext: *const u8) -> i32 {
    // SAFETY: the caller's MAX_PATH buffer and NUL-terminated extension.
    unsafe {
        let ext_wide = if ext.is_null() { None } else { Some(widen(ext)) };
        edit_ansi(p, |w| PathAddExtensionW(w, ext_wide.as_ref().map_or(core::ptr::null(), |e| e.as_ptr())))
    }
}

extern "win64" fn PathRenameExtensionA(p: *mut u8, ext: *const u8) -> i32 {
    if ext.is_null() {
        return 0;
    }
    // SAFETY: the caller's MAX_PATH buffer and NUL-terminated extension.
    unsafe {
        let ext_wide = widen(ext);
        edit_ansi(p, |w| PathRenameExtensionW(w, ext_wide.as_ptr()))
    }
}

extern "win64" fn PathCanonicalizeA(dst: *mut u8, src: *const u8) -> i32 {
    if dst.is_null() {
        return crate::kernel32::fail(87, 0);
    }
    // SAFETY: the caller's MAX_PATH buffer.
    unsafe { *dst = 0 };
    if src.is_null() {
        return crate::kernel32::fail(87, 0);
    }
    // SAFETY: the caller's NUL-terminated path.
    let out = canonical(&unsafe { ansi(src) }.unwrap_or_default());
    if out.len() >= MAX_PATH {
        return crate::kernel32::fail(206, 0);
    }
    // SAFETY: checked against MAX_PATH.
    unsafe { put_ansi(dst, &out) };
    1
}

extern "win64" fn StrChrA(s: *const u8, ch: u16) -> *const u8 {
    if s.is_null() {
        return s;
    }
    // SAFETY: the caller's NUL-terminated string.
    let wide = unsafe { widen(s) };
    same_offset(s, &wide, StrChrW(wide.as_ptr(), ch & 0xff))
}

extern "win64" fn StrChrIA(s: *const u8, ch: u16) -> *const u8 {
    if s.is_null() {
        return s;
    }
    // SAFETY: the caller's NUL-terminated string.
    let wide = unsafe { widen(s) };
    same_offset(s, &wide, StrChrIW(wide.as_ptr(), ch & 0xff))
}

extern "win64" fn StrRChrA(s: *const u8, end: *const u8, ch: u16) -> *const u8 {
    if s.is_null() {
        return s;
    }
    // SAFETY: the caller's NUL-terminated string; `end` points into it.
    let wide = unsafe { widen(s) };
    let wide_end = if end.is_null() {
        core::ptr::null()
    } else {
        // SAFETY: the same offset in the wide copy, clamped to its length.
        unsafe { wide.as_ptr().add(((end as usize).saturating_sub(s as usize)).min(wide.len() - 1)) }
    };
    same_offset(s, &wide, StrRChrW(wide.as_ptr(), wide_end, ch & 0xff))
}

fn str_str_a(s: *const u8, sub: *const u8, ignore_case: bool) -> *const u8 {
    if s.is_null() || sub.is_null() {
        return core::ptr::null();
    }
    // SAFETY: the caller's NUL-terminated strings.
    let (hay, needle) = unsafe { (ansi(s).unwrap_or_default(), ansi(sub).unwrap_or_default()) };
    // SAFETY: an index inside `s`.
    find(&hay, &needle, ignore_case).map_or(core::ptr::null(), |i| unsafe { s.add(i) })
}

extern "win64" fn StrStrA(s: *const u8, sub: *const u8) -> *const u8 {
    str_str_a(s, sub, false)
}

extern "win64" fn StrStrIA(s: *const u8, sub: *const u8) -> *const u8 {
    str_str_a(s, sub, true)
}

fn compare_n_a(a: *const u8, b: *const u8, n: i32, ignore_case: bool) -> i32 {
    // SAFETY: NULL or the caller's NUL-terminated strings.
    let (a, b) = unsafe { (ansi(a).unwrap_or_default(), ansi(b).unwrap_or_default()) };
    compare_n(&a, &b, n, ignore_case)
}

extern "win64" fn StrCmpNA(a: *const u8, b: *const u8, n: i32) -> i32 {
    compare_n_a(a, b, n, false)
}

extern "win64" fn StrCmpNIA(a: *const u8, b: *const u8, n: i32) -> i32 {
    compare_n_a(a, b, n, true)
}

extern "win64" fn StrToIntA(s: *const u8) -> i32 {
    // SAFETY: NULL or the caller's NUL-terminated string.
    parse_int(&unsafe { ansi(s) }.unwrap_or_default(), false, false).unwrap_or(0) as i32
}

extern "win64" fn StrToIntExA(s: *const u8, flags: u32, out: *mut i32) -> i32 {
    if s.is_null() || out.is_null() {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated string.
    let wide = unsafe { widen(s) };
    StrToIntExW(wide.as_ptr(), flags, out)
}

extern "win64" fn StrDupA(s: *const u8) -> *mut u8 {
    // SAFETY: NULL or the caller's NUL-terminated string.
    let t = unsafe { ansi(s) }.unwrap_or_default();
    let Some(block) = kernel32::heap_alloc(t.len() + 1, false) else { return core::ptr::null_mut() };
    // SAFETY: a fresh block of len + 1 bytes.
    unsafe { put_ansi(block as *mut u8, &t) };
    block as *mut u8
}

extern "win64" fn StrTrimA(s: *mut u8, set: *const u8) -> i32 {
    if s.is_null() || set.is_null() {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated strings; `s` is shortened in place.
    unsafe {
        let mut wide = widen(s);
        let set = widen(set);
        let trimmed = StrTrimW(wide.as_mut_ptr(), set.as_ptr());
        let n = wide.iter().position(|&c| c == 0).unwrap_or(0);
        put_ansi(s, &wide[..n]);
        trimmed
    }
}

extern "win64" fn StrFormatByteSizeA(bytes: u32, buf: *mut u8, cap: u32) -> *mut u8 {
    if buf.is_null() || cap == 0 {
        return buf;
    }
    let text: Vec<u16> = byte_size(bytes as u64).encode_utf16().collect();
    // SAFETY: the caller's buffer of `cap` bytes.
    unsafe { put_ansi(buf, &text[..text.len().min(cap as usize - 1)]) };
    buf
}

// ---- more path helpers -------------------------------------------------------------------------

fn same_root(a: &[u16], b: &[u16]) -> bool {
    let key = |s: &[u16]| -> Option<Vec<u16>> {
        if s.len() >= 2 && s[1] == COLON && (s[0] as u8).is_ascii_alphabetic() && s[0] < 0x80 {
            return Some(alloc::vec![(s[0] as u8).to_ascii_uppercase() as u16, COLON]);
        }
        if s.len() >= 2 && s[0] == BS && s[1] == BS {
            let n = root_len(s);
            return Some(s[..n].iter().map(|&c| fold(c)).collect());
        }
        if s.first() == Some(&BS) {
            return Some(alloc::vec![BS]);
        }
        None
    };
    match (key(a), key(b)) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

extern "win64" fn PathIsUNCServerW(p: *const u16) -> i32 {
    if p.is_null() {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated path.
    let s = unsafe { text(p) };
    (s.len() > 2 && s[0] == BS && s[1] == BS && !s[2..].contains(&BS)) as i32
}

extern "win64" fn PathIsUNCServerShareW(p: *const u16) -> i32 {
    if p.is_null() {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated path.
    let s = unsafe { text(p) };
    if s.len() <= 3 || s[0] != BS || s[1] != BS || s.last() == Some(&BS) {
        return 0;
    }
    let rest = &s[2..];
    let mut parts = rest.split(|&c| c == BS);
    let (Some(server), Some(share), None) = (parts.next(), parts.next(), parts.next()) else { return 0 };
    (!server.is_empty() && !share.is_empty()) as i32
}

extern "win64" fn PathIsSameRootW(a: *const u16, b: *const u16) -> i32 {
    if a.is_null() || b.is_null() {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated paths.
    same_root(unsafe { text(a) }, unsafe { text(b) }) as i32
}

extern "win64" fn PathIsDirectoryEmptyW(p: *const u16) -> i32 {
    // SAFETY: NULL or a NUL-terminated path.
    let Some(win) = (unsafe { crate::path::wide_to_string(p) }) else { return 0 };
    let Ok((path, is_dir)) = kernel32::locate(&win) else { return 0 };
    if !is_dir {
        return 0;
    }
    os_std::fs::read_dir(&path).map(|mut it| it.next().is_none()).unwrap_or(false) as i32
}

extern "win64" fn PathIsLFNFileSpecW(p: *const u16) -> i32 {
    if p.is_null() {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated path.
    let s = unsafe { text(p) };
    let leaf = &s[file_name(s)..];
    if leaf.is_empty()
        || leaf == [DOT]
        || leaf == [DOT, DOT]
        || leaf.last() == Some(&SPACE)
        || leaf.last() == Some(&DOT)
    {
        return 0;
    }
    let ok =
        leaf.iter().all(|&c| c >= 32 && !matches!(c, 0x22 | 0x2a | 0x2f | 0x3a | 0x3c | 0x3e | 0x3f | 0x5c | 0x7c));
    ok as i32
}

extern "win64" fn PathIsSystemFolderW(p: *const u16, attrs: u32) -> i32 {
    let mut attrs = attrs;
    if !p.is_null() {
        // SAFETY: the caller's NUL-terminated path.
        if !unsafe { text(p) }.is_empty() {
            let Some(win) = (unsafe { crate::path::wide_to_string(p) }) else { return 0 };
            let Ok((path, _)) = kernel32::locate(&win) else { return 0 };
            let Ok(st) = os_sys::lstat(&path) else { return 0 };
            attrs = kernel32::attributes(&st);
        }
    }
    (attrs & 0x10 != 0 && attrs & (0x4 | 0x1) != 0) as i32
}

extern "win64" fn PathGetDriveNumberW(p: *const u16) -> i32 {
    if p.is_null() {
        return -1;
    }
    // SAFETY: the caller's NUL-terminated path.
    let s = unsafe { text(p) };
    if s.len() >= 2 && s[1] == COLON && s[0] < 0x80 && (s[0] as u8).is_ascii_alphabetic() {
        ((s[0] as u8).to_ascii_uppercase() - b'A') as i32
    } else {
        -1
    }
}

extern "win64" fn PathRemoveBlanksW(p: *mut u16) {
    if p.is_null() {
        return;
    }
    // SAFETY: the caller's NUL-terminated path buffer.
    unsafe {
        let s = text(p).to_vec();
        let start = s.iter().position(|&c| c != SPACE).unwrap_or(s.len());
        let end = s.iter().rposition(|&c| c != SPACE).map_or(start, |i| i + 1);
        put(p, &s[start..end]);
    }
}

extern "win64" fn PathGetCharTypeW(ch: u16) -> u32 {
    if ch == b'*' as u16 || ch == b'?' as u16 {
        return 0x4; // GCT_WILD
    }
    if ch == BS || ch == b'/' as u16 {
        return 0x8; // GCT_SEPARATOR
    }
    if ch < 32 || matches!(ch, 0x22 | 0x3c | 0x3e | 0x7c) {
        return 0; // GCT_INVALID
    }
    0x3 // GCT_LFNCHAR | GCT_SHORTCHAR
}

extern "win64" fn PathBuildRootW(root: *mut u16, drive: i32) {
    if root.is_null() {
        return;
    }
    // SAFETY: the caller's buffer of at least 4 units.
    unsafe {
        if (0..26).contains(&drive) {
            *root = (b'A' + drive as u8) as u16;
            *root.add(1) = COLON;
            *root.add(2) = BS;
            *root.add(3) = 0;
        } else {
            *root = 0;
        }
    }
}

extern "win64" fn PathRemoveExtensionA(p: *mut u8) {
    // SAFETY: NULL or the caller's NUL-terminated buffer.
    unsafe {
        edit_ansi(p, |w| {
            let s = text(w).to_vec();
            let at = extension(&s);
            if at < s.len() {
                *w.add(at) = 0;
            }
        });
    }
}

extern "win64" fn PathRemoveFileSpecA(p: *mut u8) -> i32 {
    // SAFETY: NULL or the caller's MAX_PATH buffer.
    unsafe { edit_ansi(p, |w| crate::shlwapi::PathRemoveFileSpecW(w)) }
}

extern "win64" fn PathAppendA(p: *mut u8, more: *const u8) -> i32 {
    if more.is_null() {
        return 0;
    }
    // SAFETY: the caller's buffers.
    unsafe {
        let add = widen(more);
        edit_ansi(p, |w| crate::shlwapi::PathAppendW(w, add.as_ptr()))
    }
}

extern "win64" fn PathCombineA(dest: *mut u8, dir: *const u8, file: *const u8) -> *mut u8 {
    if dest.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: the caller's strings (or NULL).
    let d = if dir.is_null() { None } else { Some(unsafe { widen(dir) }) };
    let f = if file.is_null() { None } else { Some(unsafe { widen(file) }) };
    let mut out = [0u16; MAX_PATH];
    let r = crate::shlwapi::PathCombineW(
        out.as_mut_ptr(),
        d.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
        f.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
    );
    if r.is_null() {
        // SAFETY: the caller's MAX_PATH buffer.
        unsafe { *dest = 0 };
        return core::ptr::null_mut();
    }
    let n = out.iter().position(|&c| c == 0).unwrap_or(0);
    // SAFETY: the caller's MAX_PATH buffer.
    unsafe { put_ansi(dest, &out[..n]) };
    dest
}

fn match_spec_ex(file: &[u16], spec: &[u16], flags: u32) -> bool {
    let leaf_start = file.iter().rposition(|&c| c == BS).map_or(0, |i| i + 1);
    let leaf = &file[leaf_start..];
    let multiple = flags & 1 != 0;
    let strip_spaces = flags & 0x10000 == 0;
    let one = |s: &[u16]| {
        let s: Vec<u16> =
            if strip_spaces { s.iter().copied().skip_while(|&c| c == SPACE).collect() } else { s.to_vec() };
        let star_dot_star = [b'*' as u16, DOT, b'*' as u16];
        !s.is_empty()
            && (s == star_dot_star || crate::shlwapi::wildcard(leaf, &s) || crate::shlwapi::wildcard(file, &s))
    };
    if multiple {
        spec.split(|&c| c == b';' as u16).any(one)
    } else {
        one(spec)
    }
}

extern "win64" fn PathMatchSpecExW(file: *const u16, spec: *const u16, flags: u32) -> u32 {
    if file.is_null() || spec.is_null() || flags & !0x10001 != 0 {
        return 0x8007_0057; // E_INVALIDARG
    }
    // SAFETY: the caller's NUL-terminated strings.
    let (f, s) = unsafe { (text(file), text(spec)) };
    if match_spec_ex(f, s, flags) {
        0
    } else {
        1 // S_FALSE
    }
}

extern "win64" fn PathMatchSpecExA(file: *const u8, spec: *const u8, flags: u32) -> u32 {
    // SAFETY: NULL or NUL-terminated strings.
    let (f, s) = unsafe { (widen(file), widen(spec)) };
    PathMatchSpecExW(f.as_ptr(), s.as_ptr(), flags)
}

extern "win64" fn PathMatchSpecA(file: *const u8, spec: *const u8) -> i32 {
    // SAFETY: NULL or NUL-terminated strings.
    let (f, s) = unsafe { (widen(file), widen(spec)) };
    crate::shlwapi::PathMatchSpecW(f.as_ptr(), s.as_ptr())
}

extern "win64" fn PathCompactPathExW(dst: *mut u16, src: *const u16, cch_max: u32, flags: u32) -> i32 {
    let _ = flags;
    if dst.is_null() || src.is_null() {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated source.
    let s = unsafe { text(src) };
    // SAFETY: dst is a valid buffer.
    unsafe { *dst = 0 };
    let cch = cch_max as usize;
    if cch < 2 {
        return 1;
    }
    if s.len() + 1 < cch {
        // SAFETY: room checked.
        unsafe { put(dst, &s.to_vec()) };
        return 1;
    }
    let ellipses = [DOT, DOT, DOT];
    let file = file_name(s);
    let mut out: Vec<u16> = Vec::new();
    if file == 0 {
        if cch <= 4 {
            out.extend(core::iter::repeat(DOT).take(cch - 1));
        } else {
            let keep = (cch - 4).min(s.len());
            out.extend_from_slice(&s[..keep]);
            out.extend_from_slice(&ellipses);
        }
    } else {
        let sep = file - 1;
        let file_len_incl_nul = s.len() + 2 - file;
        if file_len_incl_nul + 3 > cch {
            if cch <= 4 {
                out.extend(core::iter::repeat(DOT).take(cch - 1));
            } else if cch <= 8 {
                out.extend_from_slice(&ellipses);
                if cch >= 5 {
                    out.push(s[sep]);
                }
                while out.len() + 1 < cch {
                    out.push(DOT);
                }
            } else {
                out.extend_from_slice(&ellipses);
                out.push(s[sep]);
                let keep = (cch - 8).min(s.len() - file);
                out.extend_from_slice(&s[file..file + keep]);
                out.extend_from_slice(&ellipses);
            }
        } else {
            let keep = (cch - file_len_incl_nul - 3).min(s.len());
            out.extend_from_slice(&s[..keep]);
            out.extend_from_slice(&ellipses);
            out.extend_from_slice(&s[sep..]);
        }
    }
    // Keep the destination NUL-terminated and within cch units.
    if out.len() >= cch {
        out.truncate(cch - 1);
    }
    // SAFETY: out fits in cch.
    unsafe { put(dst, &out) };
    1
}

extern "win64" fn PathCompactPathExA(dst: *mut u8, src: *const u8, cch_max: u32, flags: u32) -> i32 {
    if src.is_null() {
        return 0;
    }
    // SAFETY: NULL or NUL-terminated string.
    let wide = unsafe { widen(src) };
    let mut out = alloc::vec![0u16; cch_max.max(1) as usize];
    let r = PathCompactPathExW(out.as_mut_ptr(), wide.as_ptr(), cch_max, flags);
    let n = out.iter().position(|&c| c == 0).unwrap_or(0).min(cch_max.saturating_sub(1) as usize);
    if !dst.is_null() {
        // SAFETY: caller's cch_max buffer.
        unsafe { put_ansi(dst, &out[..n]) };
    }
    r
}

extern "win64" fn PathCompactPathW(dst: *mut u16, src: *const u16, dx: u32) -> i32 {
    if dst.is_null() || src.is_null() || dx == 0 {
        return 0;
    }
    let chars = (dx / 8).max(4) as u32;
    PathCompactPathExW(dst, src, chars.max(4).min(MAX_PATH as u32), 0)
}

extern "win64" fn PathCompactPathA(dst: *mut u8, src: *const u8, dx: u32) -> i32 {
    if src.is_null() {
        return 0;
    }
    // SAFETY: NULL or NUL-terminated string.
    let wide = unsafe { widen(src) };
    let mut out = [0u16; MAX_PATH];
    let r = PathCompactPathW(out.as_mut_ptr(), wide.as_ptr(), dx);
    let n = out.iter().position(|&c| c == 0).unwrap_or(0);
    if !dst.is_null() {
        // SAFETY: the caller's MAX_PATH buffer.
        unsafe { put_ansi(dst, &out[..n]) };
    }
    r
}

extern "win64" fn PathCommonPrefixW(file1: *const u16, file2: *const u16, prefix: *mut u16) -> i32 {
    if file1.is_null() || file2.is_null() {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated paths.
    let (a, b) = unsafe { (text(file1), text(file2)) };
    let mut n = 0;
    while n < a.len() && n < b.len() && fold(a[n]) == fold(b[n]) {
        n += 1;
    }
    if n == 0 {
        if !prefix.is_null() {
            // SAFETY: the caller's buffer.
            unsafe { *prefix = 0 };
        }
        return 0;
    }
    if n < a.len() && n < b.len() {
        while n > 0 && a[n - 1] != BS {
            n -= 1;
        }
        if n > root_len(a) && n > 0 && a[n - 1] == BS {
            n -= 1;
        }
    }
    if !prefix.is_null() {
        // SAFETY: at most MAX_PATH units are expected by the caller.
        unsafe { put(prefix, &a[..n.min(MAX_PATH - 1)]) };
    }
    n.min(MAX_PATH - 1) as i32
}

extern "win64" fn PathCommonPrefixA(file1: *const u8, file2: *const u8, prefix: *mut u8) -> i32 {
    // SAFETY: NULL or NUL-terminated strings.
    let (a, b) = unsafe { (widen(file1), widen(file2)) };
    let mut out = [0u16; MAX_PATH];
    let n = PathCommonPrefixW(a.as_ptr(), b.as_ptr(), out.as_mut_ptr());
    if !prefix.is_null() {
        let m = out.iter().position(|&c| c == 0).unwrap_or(0);
        // SAFETY: the caller's MAX_PATH buffer.
        unsafe { put_ansi(prefix, &out[..m]) };
    }
    n
}

fn path_components(s: &[u16]) -> Vec<Vec<u16>> {
    let root = root_len(s);
    s[root..].split(|&c| c == BS || c == b'/' as u16).filter(|p| !p.is_empty()).map(|p| p.to_vec()).collect()
}

extern "win64" fn PathRelativePathToW(
    out: *mut u16,
    from: *const u16,
    attr_from: u32,
    to: *const u16,
    attr_to: u32,
) -> i32 {
    if out.is_null() || from.is_null() || to.is_null() {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated paths.
    let (a, b) = unsafe { (text(from), text(to)) };
    if !same_root(a, b) {
        // SAFETY: the caller's buffer.
        unsafe { *out = 0 };
        return 0;
    }
    let mut base = path_components(a);
    if attr_from & 0x10 == 0 {
        base.pop();
    }
    let target = path_components(b);
    let mut common = 0;
    while common < base.len() && common < target.len() && compare(&base[common], &target[common], true) == 0 {
        common += 1;
    }
    let mut rel: Vec<u16> = Vec::new();
    if common == base.len() && common == target.len() {
        rel.extend_from_slice(&[DOT]);
        if attr_to & 0x10 != 0 {
            rel.push(BS);
        }
    } else {
        for _ in common..base.len() {
            rel.extend_from_slice(&[DOT, DOT]);
            rel.push(BS);
        }
        if common == base.len() && common < target.len() {
            rel.extend_from_slice(&[DOT, BS]);
        }
        for (i, part) in target[common..].iter().enumerate() {
            if i > 0 || (common < base.len() && !rel.is_empty() && rel.last() != Some(&BS)) {
                rel.push(BS);
            }
            rel.extend_from_slice(part);
        }
        if attr_to & 0x10 != 0 && !rel.is_empty() && rel.last() != Some(&BS) {
            rel.push(BS);
        }
        if rel.is_empty() {
            rel.push(DOT);
        }
    }
    if rel.len() >= MAX_PATH {
        return 0;
    }
    // SAFETY: the caller's MAX_PATH buffer.
    unsafe { put(out, &rel) };
    1
}

extern "win64" fn PathRelativePathToA(
    out: *mut u8,
    from: *const u8,
    attr_from: u32,
    to: *const u8,
    attr_to: u32,
) -> i32 {
    if out.is_null() || from.is_null() || to.is_null() {
        return 0;
    }
    // SAFETY: NULL or NUL-terminated strings.
    let (a, b) = unsafe { (widen(from), widen(to)) };
    let mut w = [0u16; MAX_PATH];
    let r = PathRelativePathToW(w.as_mut_ptr(), a.as_ptr(), attr_from, b.as_ptr(), attr_to);
    let n = w.iter().position(|&c| c == 0).unwrap_or(0);
    // SAFETY: the caller's MAX_PATH buffer.
    unsafe { put_ansi(out, &w[..n]) };
    r
}

extern "win64" fn PathSearchAndQualifyW(path: *const u16, out: *mut u16, cch: u32) -> i32 {
    if path.is_null() || out.is_null() || cch == 0 {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated path.
    let s = unsafe { text(path) };
    if s.is_empty() {
        // SAFETY: room checked.
        unsafe { *out = 0 };
        return 0;
    }
    let mut qualified = Vec::new();
    let absolute = (s.len() >= 2 && s[1] == COLON) || s.first() == Some(&BS);
    if !absolute {
        let cwd = kernel32::cwd_win();
        let cw: Vec<u16> = cwd.encode_utf16().collect();
        qualified.extend_from_slice(&cw);
        if qualified.last() != Some(&BS) {
            qualified.push(BS);
        }
    }
    qualified.extend_from_slice(s);
    let canon = canonical(&qualified);
    if canon.len() + 1 > cch as usize {
        // SAFETY: the caller's buffer of cch units.
        unsafe { *out = 0 };
        return 0;
    }
    // SAFETY: room checked.
    unsafe { put(out, &canon) };
    1
}

extern "win64" fn PathSearchAndQualifyA(path: *const u8, out: *mut u8, cch: u32) -> i32 {
    if path.is_null() || out.is_null() || cch == 0 {
        return 0;
    }
    // SAFETY: NULL or NUL-terminated string.
    let wide = unsafe { widen(path) };
    let mut w = alloc::vec![0u16; cch as usize];
    let r = PathSearchAndQualifyW(wide.as_ptr(), w.as_mut_ptr(), cch);
    if r == 0 {
        // SAFETY: the caller's buffer.
        unsafe { *out = 0 };
        return 0;
    }
    let n = w.iter().position(|&c| c == 0).unwrap_or(0);
    // SAFETY: room checked.
    unsafe { put_ansi(out, &w[..n]) };
    1
}

extern "win64" fn PathParseIconLocationW(p: *mut u16) -> i32 {
    if p.is_null() {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated buffer.
    unsafe {
        let s = text(p).to_vec();
        let Some(comma) = s.iter().rposition(|&c| c == b',' as u16) else { return 0 };
        let rest = &s[comma + 1..];
        let mut i = 0;
        while i < rest.len() && rest[i] == SPACE {
            i += 1;
        }
        let neg = rest.get(i) == Some(&(b'-' as u16));
        if neg {
            i += 1;
        }
        let mut v: i32 = 0;
        let mut digits = 0;
        while i < rest.len() && rest[i] >= b'0' as u16 && rest[i] <= b'9' as u16 {
            v = v.saturating_mul(10).saturating_add((rest[i] - b'0' as u16) as i32);
            digits += 1;
            i += 1;
        }
        if digits == 0 {
            return 0;
        }
        let mut end = comma;
        while end > 0 && s[end - 1] == SPACE {
            end -= 1;
        }
        *p.add(end) = 0;
        if neg {
            -v
        } else {
            v
        }
    }
}

extern "win64" fn PathParseIconLocationA(p: *mut u8) -> i32 {
    if p.is_null() {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated buffer.
    unsafe {
        let mut w = widen(p);
        w.resize(MAX_PATH + 4, 0);
        let index = PathParseIconLocationW(w.as_mut_ptr());
        let n = w.iter().position(|&c| c == 0).unwrap_or(0);
        put_ansi(p, &w[..n]);
        index
    }
}

extern "win64" fn PathFindOnPathW(file: *mut u16, dirs: *const *const u16) -> i32 {
    if file.is_null() {
        return 0;
    }
    // SAFETY: the caller's buffer.
    unsafe {
        let name = text(file).to_vec();
        if name.is_empty() {
            return 0;
        }
        let name_s = String::from_utf16_lossy(&name);
        if (name.contains(&BS) || name.contains(&COLON)) && kernel32::locate(&name_s).is_ok() {
            return 1;
        }
        if kernel32::locate(&name_s).is_ok() && !name.contains(&BS) && !name.contains(&COLON) {
            return 1;
        }
        let mut candidates: Vec<Vec<u16>> = Vec::new();
        if dirs.is_null() {
            if let Some(path) = kernel32::env_get("PATH") {
                for part in path.split(';') {
                    if !part.is_empty() {
                        candidates.push(part.encode_utf16().collect());
                    }
                }
            }
        } else {
            let mut i = 0;
            loop {
                let d = *dirs.add(i);
                if d.is_null() {
                    break;
                }
                candidates.push(text(d).to_vec());
                i += 1;
            }
        }
        for dir in candidates {
            let mut cand = dir.clone();
            if cand.last() != Some(&BS) {
                cand.push(BS);
            }
            cand.extend_from_slice(&name);
            let cand_s = String::from_utf16_lossy(&cand);
            if kernel32::locate(&cand_s).is_ok() && cand.len() + 1 <= MAX_PATH {
                put(file, &cand);
                return 1;
            }
        }
        0
    }
}

extern "win64" fn PathFindOnPathA(file: *mut u8, dirs: *const *const u8) -> i32 {
    if file.is_null() {
        return 0;
    }
    // SAFETY: the caller's buffer.
    unsafe {
        let mut w = widen(file);
        w.resize(MAX_PATH, 0);
        let mut wdirs: Vec<Vec<u16>> = Vec::new();
        if !dirs.is_null() {
            let mut i = 0;
            loop {
                let d = *dirs.add(i);
                if d.is_null() {
                    break;
                }
                wdirs.push(widen(d));
                i += 1;
            }
        }
        let mut ptrs: Vec<*const u16> = wdirs.iter_mut().map(|d| d.as_ptr()).collect();
        ptrs.push(core::ptr::null());
        let found = PathFindOnPathW(w.as_mut_ptr(), if dirs.is_null() { core::ptr::null() } else { ptrs.as_ptr() });
        if found != 0 {
            let n = w.iter().position(|&c| c == 0).unwrap_or(0);
            put_ansi(file, &w[..n]);
        }
        found
    }
}

extern "win64" fn PathMakePrettyW(p: *mut u16) -> i32 {
    if p.is_null() {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated buffer.
    unsafe {
        let s = text(p).to_vec();
        if s.is_empty() {
            return 1;
        }
        if s.iter().any(|&c| char::from_u32(c as u32).is_some_and(|ch| ch.is_lowercase())) {
            return 0;
        }
        let mut out = s.clone();
        for c in out.iter_mut().skip(1) {
            if let Some(ch) = char::from_u32(*c as u32) {
                let mut l = ch.to_lowercase();
                if let (Some(x), None) = (l.next(), l.next()) {
                    if (x as u32) < 0x10000 {
                        *c = x as u16;
                    }
                }
            }
        }
        put(p, &out);
        1
    }
}

extern "win64" fn PathMakePrettyA(p: *mut u8) -> i32 {
    // SAFETY: NULL or the caller's buffer.
    unsafe { edit_ansi(p, |w| PathMakePrettyW(w)) }
}

extern "win64" fn PathUnExpandEnvStringsA(p: *const u8, out: *mut u8, cch: u32) -> i32 {
    if p.is_null() || out.is_null() || cch == 0 {
        return 0;
    }
    // SAFETY: the caller's strings.
    let wide = unsafe { widen(p) };
    let mut buf = alloc::vec![0u16; cch as usize];
    let r = crate::shlwapi::PathUnExpandEnvStringsW(wide.as_ptr(), buf.as_mut_ptr(), cch);
    if r == 0 {
        // SAFETY: the caller's buffer.
        unsafe { *out = 0 };
        return 0;
    }
    let n = buf.iter().position(|&c| c == 0).unwrap_or(0);
    // SAFETY: room checked.
    unsafe { put_ansi(out, &buf[..n]) };
    1
}

extern "win64" fn PathIsNetworkPathA(p: *const u8) -> i32 {
    if p.is_null() {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated path.
    let s = unsafe { ansi(p).unwrap_or_default() };
    (s.len() >= 2 && s[0] == BS && s[1] == BS) as i32
}

extern "win64" fn PathIsFileSpecA(p: *const u8) -> i32 {
    if p.is_null() {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated path.
    let s = unsafe { ansi(p).unwrap_or_default() };
    (!s.iter().any(|&c| c == BS || c == COLON)) as i32
}

extern "win64" fn PathIsPrefixA(prefix: *const u8, path: *const u8) -> i32 {
    // SAFETY: NULL or NUL-terminated strings.
    let (a, b) = unsafe { (widen(prefix), widen(path)) };
    PathIsPrefixW(a.as_ptr(), b.as_ptr())
}

extern "win64" fn PathIsUNCServerA(p: *const u8) -> i32 {
    if p.is_null() {
        return 0;
    }
    // SAFETY: NULL or NUL-terminated path.
    let w = unsafe { widen(p) };
    PathIsUNCServerW(w.as_ptr())
}

extern "win64" fn PathIsUNCServerShareA(p: *const u8) -> i32 {
    if p.is_null() {
        return 0;
    }
    // SAFETY: NULL or NUL-terminated path.
    let w = unsafe { widen(p) };
    PathIsUNCServerShareW(w.as_ptr())
}

extern "win64" fn PathIsSameRootA(a: *const u8, b: *const u8) -> i32 {
    // SAFETY: NULL or NUL-terminated paths.
    let (x, y) = unsafe { (widen(a), widen(b)) };
    PathIsSameRootW(x.as_ptr(), y.as_ptr())
}

extern "win64" fn PathIsDirectoryEmptyA(p: *const u8) -> i32 {
    if p.is_null() {
        return 0;
    }
    // SAFETY: NULL or NUL-terminated path.
    let w = unsafe { widen(p) };
    PathIsDirectoryEmptyW(w.as_ptr())
}

extern "win64" fn PathIsLFNFileSpecA(p: *const u8) -> i32 {
    if p.is_null() {
        return 0;
    }
    // SAFETY: NULL or NUL-terminated path.
    let w = unsafe { widen(p) };
    PathIsLFNFileSpecW(w.as_ptr())
}

extern "win64" fn PathIsSystemFolderA(p: *const u8, attrs: u32) -> i32 {
    if p.is_null() {
        return 0;
    }
    // SAFETY: NULL or NUL-terminated path.
    let w = unsafe { widen(p) };
    PathIsSystemFolderW(w.as_ptr(), attrs)
}

extern "win64" fn PathGetDriveNumberA(p: *const u8) -> i32 {
    if p.is_null() {
        return -1;
    }
    // SAFETY: NULL or NUL-terminated path.
    let w = unsafe { widen(p) };
    PathGetDriveNumberW(w.as_ptr())
}

extern "win64" fn PathRemoveBlanksA(p: *mut u8) {
    // SAFETY: NULL or the caller's buffer.
    unsafe { edit_ansi(p, |w| PathRemoveBlanksW(w)) }
}

extern "win64" fn PathGetCharTypeA(ch: u8) -> u32 {
    PathGetCharTypeW(ch as u16)
}

extern "win64" fn PathBuildRootA(root: *mut u8, drive: i32) {
    if root.is_null() {
        return;
    }
    // SAFETY: the caller's buffer of at least 4 bytes.
    unsafe {
        if (0..26).contains(&drive) {
            *root = b'A' + drive as u8;
            *root.add(1) = b':';
            *root.add(2) = b'\\';
            *root.add(3) = 0;
        } else {
            *root = 0;
        }
    }
}

extern "win64" fn PathSkipRootA(p: *const u8) -> *const u8 {
    if p.is_null() {
        return p;
    }
    // SAFETY: the caller's NUL-terminated path; indices inside it.
    let s = unsafe { ansi(p).unwrap_or_default() };
    let root = root_len(&s);
    if root == 0 || (root == 2 && s[1] == COLON) {
        return core::ptr::null();
    }
    let at = if s.len() >= 2 && s[1] == BS && root < s.len() { root + 1 } else { root };
    // SAFETY: inside the caller's string.
    unsafe { p.add(at) }
}

extern "win64" fn PathFindNextComponentA(p: *const u8) -> *const u8 {
    if p.is_null() {
        return p;
    }
    // SAFETY: the caller's NUL-terminated path.
    let s = unsafe { ansi(p).unwrap_or_default() };
    if s.is_empty() {
        return core::ptr::null();
    }
    let at = match s.iter().position(|&c| c == BS) {
        Some(0) if s.get(1) == Some(&BS) => 2,
        Some(i) => i + 1,
        None => s.len(),
    };
    // SAFETY: inside the caller's string.
    unsafe { p.add(at) }
}

extern "win64" fn PathUndecorateW(p: *mut u16) {
    if p.is_null() {
        return;
    }
    // SAFETY: the caller's NUL-terminated buffer.
    unsafe {
        let s = text(p).to_vec();
        let dot = extension(&s);
        if dot == 0 || s[dot - 1] != b']' as u16 {
            return;
        }
        let mut skip = dot - 1;
        while skip > 0 && s[skip - 1] >= b'0' as u16 && s[skip - 1] <= b'9' as u16 {
            skip -= 1;
        }
        if skip > 0 && s[skip - 1] == b'[' as u16 && (skip < 2 || s[skip - 2] != BS) {
            let mut out = s[..skip - 1].to_vec();
            out.extend_from_slice(&s[dot..]);
            put(p, &out);
        }
    }
}

extern "win64" fn PathUndecorateA(p: *mut u8) {
    // SAFETY: NULL or the caller's NUL-terminated buffer.
    unsafe { edit_ansi(p, |w| PathUndecorateW(w)) }
}

// ---- more string helpers -----------------------------------------------------------------------

extern "win64" fn StrRChrIA(s: *const u16, end: *const u16, ch: u16) -> *const u16 {
    rchr(s, end, ch, true)
}

fn strstr_n(s: *const u16, sub: *const u16, max: u32, ignore_case: bool) -> *const u16 {
    if s.is_null() || sub.is_null() || max == 0 {
        return core::ptr::null();
    }
    // SAFETY: the caller's strings.
    let (hay, needle) = unsafe { (text(s), text(sub)) };
    if needle.is_empty() || needle.len() > hay.len() {
        return core::ptr::null();
    }
    (0..=hay.len() - needle.len())
        .filter(|&i| i < max as usize)
        .find(|&i| compare(&hay[i..i + needle.len()], needle, ignore_case) == 0)
        .map_or(core::ptr::null(), |i| unsafe { s.add(i) })
}

extern "win64" fn StrStrNW(s: *const u16, sub: *const u16, max: u32) -> *const u16 {
    strstr_n(s, sub, max, false)
}

extern "win64" fn StrStrNIW(s: *const u16, sub: *const u16, max: u32) -> *const u16 {
    strstr_n(s, sub, max, true)
}

extern "win64" fn StrStrNA(s: *const u8, sub: *const u8, max: u32) -> *const u8 {
    if s.is_null() || sub.is_null() {
        return core::ptr::null();
    }
    // SAFETY: the caller's strings.
    let (h, n) = unsafe { (ansi(s).unwrap_or_default(), ansi(sub).unwrap_or_default()) };
    if n.is_empty() || n.len() > h.len() {
        return core::ptr::null();
    }
    (0..=h.len() - n.len())
        .filter(|&i| i < max as usize)
        .find(|&i| compare(&h[i..i + n.len()], &n, false) == 0)
        .map_or(core::ptr::null(), |i| unsafe { s.add(i) })
}

extern "win64" fn StrStrNIA(s: *const u8, sub: *const u8, max: u32) -> *const u8 {
    if s.is_null() || sub.is_null() {
        return core::ptr::null();
    }
    // SAFETY: the caller's strings.
    let (h, n) = unsafe { (ansi(s).unwrap_or_default(), ansi(sub).unwrap_or_default()) };
    if n.is_empty() || n.len() > h.len() {
        return core::ptr::null();
    }
    (0..=h.len() - n.len())
        .filter(|&i| i < max as usize)
        .find(|&i| compare(&h[i..i + n.len()], &n, true) == 0)
        .map_or(core::ptr::null(), |i| unsafe { s.add(i) })
}

extern "win64" fn StrChrNW(s: *const u16, ch: u16, max: u32) -> *const u16 {
    if s.is_null() || max == 0 {
        return core::ptr::null();
    }
    // SAFETY: the caller's string, bounded.
    let t = unsafe { text(s) };
    let limit = t.len().min(max as usize);
    t[..limit].iter().position(|&c| c == ch).map_or(core::ptr::null(), |i| unsafe { s.add(i) })
}

extern "win64" fn StrChrNIW(s: *const u16, ch: u16, max: u32) -> *const u16 {
    if s.is_null() || max == 0 {
        return core::ptr::null();
    }
    // SAFETY: as above.
    let t = unsafe { text(s) };
    let limit = t.len().min(max as usize);
    let f = fold(ch);
    t[..limit].iter().position(|&c| fold(c) == f).map_or(core::ptr::null(), |i| unsafe { s.add(i) })
}

extern "win64" fn StrChrNA(s: *const u8, ch: u16, max: u32) -> *const u8 {
    if s.is_null() || max == 0 {
        return core::ptr::null();
    }
    // SAFETY: the caller's string.
    let t = unsafe { ansi(s).unwrap_or_default() };
    let limit = t.len().min(max as usize);
    t[..limit].iter().position(|&c| c == (ch & 0xff)).map_or(core::ptr::null(), |i| unsafe { s.add(i) })
}

extern "win64" fn StrChrNIA(s: *const u8, ch: u16, max: u32) -> *const u8 {
    if s.is_null() || max == 0 {
        return core::ptr::null();
    }
    // SAFETY: the caller's string.
    let t = unsafe { ansi(s).unwrap_or_default() };
    let limit = t.len().min(max as usize);
    let f = fold(ch & 0xff);
    t[..limit].iter().position(|&c| fold(c) == f).map_or(core::ptr::null(), |i| unsafe { s.add(i) })
}

extern "win64" fn StrCSpnIW(s: *const u16, set: *const u16) -> i32 {
    if s.is_null() || set.is_null() {
        return 0;
    }
    // SAFETY: the caller's strings.
    let (t, set) = unsafe { (text(s), text(set)) };
    t.iter().position(|c| !set.iter().any(|&x| fold(x) == fold(*c))).unwrap_or(t.len()) as i32
}

extern "win64" fn StrCSpnIA(s: *const u8, set: *const u8) -> i32 {
    if s.is_null() || set.is_null() {
        return 0;
    }
    // SAFETY: the caller's strings.
    let (t, set) = unsafe { (ansi(s).unwrap_or_default(), ansi(set).unwrap_or_default()) };
    t.iter().position(|c| !set.iter().any(|&x| fold(x) == fold(*c))).unwrap_or(t.len()) as i32
}

extern "win64" fn StrSpnA(s: *const u8, set: *const u8) -> i32 {
    if s.is_null() || set.is_null() {
        return 0;
    }
    // SAFETY: the caller's strings.
    let (t, set) = unsafe { (ansi(s).unwrap_or_default(), ansi(set).unwrap_or_default()) };
    t.iter().position(|c| !set.contains(c)).unwrap_or(t.len()) as i32
}

extern "win64" fn StrPBrkA(s: *const u8, set: *const u8) -> *const u8 {
    if s.is_null() || set.is_null() {
        return core::ptr::null();
    }
    // SAFETY: the caller's strings.
    let (t, set) = unsafe { (ansi(s).unwrap_or_default(), ansi(set).unwrap_or_default()) };
    t.iter().position(|c| set.contains(c)).map_or(core::ptr::null(), |i| unsafe { s.add(i) })
}

extern "win64" fn StrCmpCA(a: *const u8, b: *const u8) -> i32 {
    // SAFETY: NULL or NUL-terminated strings.
    compare(&unsafe { ansi(a) }.unwrap_or_default(), &unsafe { ansi(b) }.unwrap_or_default(), false)
}

extern "win64" fn StrCmpICA(a: *const u8, b: *const u8) -> i32 {
    // SAFETY: NULL or NUL-terminated strings.
    compare(&unsafe { ansi(a) }.unwrap_or_default(), &unsafe { ansi(b) }.unwrap_or_default(), true)
}

extern "win64" fn StrCmpCW(a: *const u16, b: *const u16) -> i32 {
    // SAFETY: NULL or NUL-terminated strings.
    let (a, b) = unsafe { pair(a, b) };
    compare(a, b, false)
}

extern "win64" fn StrCmpICW(a: *const u16, b: *const u16) -> i32 {
    // SAFETY: NULL or NUL-terminated strings.
    let (a, b) = unsafe { pair(a, b) };
    compare(a, b, true)
}

extern "win64" fn StrCmpNCA(a: *const u8, b: *const u8, n: i32) -> i32 {
    compare_n_a(a, b, n, false)
}

extern "win64" fn StrCmpNICA(a: *const u8, b: *const u8, n: i32) -> i32 {
    compare_n_a(a, b, n, true)
}

extern "win64" fn StrCmpNCW(a: *const u16, b: *const u16, n: i32) -> i32 {
    // SAFETY: NULL or NUL-terminated strings.
    let (a, b) = unsafe { pair(a, b) };
    compare_n(a, b, n, false)
}

extern "win64" fn StrCmpNICW(a: *const u16, b: *const u16, n: i32) -> i32 {
    // SAFETY: NULL or NUL-terminated strings.
    let (a, b) = unsafe { pair(a, b) };
    compare_n(a, b, n, true)
}

fn logical_cmp(a: &[u16], b: &[u16]) -> i32 {
    let (mut i, mut j) = (0usize, 0usize);
    loop {
        if i >= a.len() && j >= b.len() {
            return 0;
        }
        if i >= a.len() {
            return -1;
        }
        if j >= b.len() {
            return 1;
        }
        let da = a[i] >= b'0' as u16 && a[i] <= b'9' as u16;
        let db = b[j] >= b'0' as u16 && b[j] <= b'9' as u16;
        if da && db {
            let si = i;
            while i < a.len() && a[i] >= b'0' as u16 && a[i] <= b'9' as u16 {
                i += 1;
            }
            let sj = j;
            while j < b.len() && b[j] >= b'0' as u16 && b[j] <= b'9' as u16 {
                j += 1;
            }
            let na = &a[si..i];
            let nb = &b[sj..j];
            let ta = na.iter().position(|&c| c != b'0' as u16).unwrap_or(na.len());
            let tb = nb.iter().position(|&c| c != b'0' as u16).unwrap_or(nb.len());
            let (la, lb) = (na.len() - ta, nb.len() - tb);
            if la != lb {
                return if la < lb { -1 } else { 1 };
            }
            let ord = na[ta..].cmp(&nb[tb..]);
            if ord != Ordering::Equal {
                return if ord == Ordering::Less { -1 } else { 1 };
            }
        } else {
            let fa = fold(a[i]);
            let fb = fold(b[j]);
            if fa != fb {
                return if fa < fb { -1 } else { 1 };
            }
            if a[i] != b[j] {
                return if a[i] < b[j] { -1 } else { 1 };
            }
            i += 1;
            j += 1;
        }
    }
}

extern "win64" fn StrCmpLogicalW(a: *const u16, b: *const u16) -> i32 {
    if a.is_null() && b.is_null() {
        return 0;
    }
    // SAFETY: NULL or NUL-terminated strings.
    let (a, b) = unsafe { pair(a, b) };
    logical_cmp(a, b)
}

extern "win64" fn StrNCatW(dst: *mut u16, src: *const u16, cap: i32) -> *mut u16 {
    if dst.is_null() || src.is_null() || cap <= 0 {
        return dst;
    }
    // SAFETY: the caller's strings and destination of cap units.
    unsafe {
        let have = len(dst);
        let room = (cap as usize).saturating_sub(have + 1);
        if room == 0 {
            return dst;
        }
        let t = text(src).to_vec();
        put(dst.add(have), &t[..t.len().min(room)]);
    }
    dst
}

extern "win64" fn StrNCatA(dst: *mut u8, src: *const u8, cap: i32) -> *mut u8 {
    if dst.is_null() || src.is_null() || cap <= 0 {
        return dst;
    }
    // SAFETY: caller's buffers.
    unsafe {
        let have = ansi(dst).map_or(0, |v| v.len());
        let room = (cap as usize).saturating_sub(have + 1);
        let t = ansi(src).unwrap_or_default();
        let n = t.len().min(room);
        core::ptr::copy_nonoverlapping(src, dst.add(have), n);
        *dst.add(have + n) = 0;
    }
    dst
}

extern "win64" fn StrCatBuffA(dst: *mut u8, src: *const u8, cap: i32) -> *mut u8 {
    if dst.is_null() || src.is_null() || cap <= 0 {
        return dst;
    }
    // SAFETY: caller's buffers.
    unsafe {
        let have = ansi(dst).map_or(0, |v| v.len());
        if (cap as usize) <= have {
            return dst;
        }
        let t = ansi(src).unwrap_or_default();
        let room = cap as usize - have - 1;
        let n = t.len().min(room);
        core::ptr::copy_nonoverlapping(src, dst.add(have), n);
        *dst.add(have + n) = 0;
    }
    dst
}

extern "win64" fn StrRStrIA(s: *const u8, end: *const u8, sub: *const u8) -> *const u8 {
    if s.is_null() || sub.is_null() {
        return core::ptr::null();
    }
    // SAFETY: the caller's strings.
    let (t, needle) = unsafe { (ansi(s).unwrap_or_default(), ansi(sub).unwrap_or_default()) };
    if needle.is_empty() || needle.len() > t.len() {
        return core::ptr::null();
    }
    let limit = if end.is_null() { t.len() } else { ((end as usize).saturating_sub(s as usize)).min(t.len()) };
    (0..=t.len() - needle.len())
        .rev()
        .filter(|&i| i + needle.len() <= limit)
        .find(|&i| compare(&t[i..i + needle.len()], &needle, true) == 0)
        .map_or(core::ptr::null(), |i| unsafe { s.add(i) })
}

extern "win64" fn StrToInt64ExA(s: *const u8, flags: u32, out: *mut i64) -> i32 {
    if s.is_null() || out.is_null() {
        return 0;
    }
    // SAFETY: the caller's NUL-terminated string and result.
    unsafe {
        match parse_int(&ansi(s).unwrap_or_default(), true, flags & STIF_SUPPORT_HEX != 0) {
            Some(v) => {
                *out = v;
                1
            }
            None => 0,
        }
    }
}

extern "win64" fn StrFormatByteSize64A(bytes: i64, buf: *mut u8, cap: u32) -> *mut u8 {
    if buf.is_null() || cap == 0 {
        return buf;
    }
    let text: Vec<u16> = format_byte_size_ex(bytes, 2).unwrap_or_default().encode_utf16().collect();
    // SAFETY: the caller's buffer of cap bytes.
    unsafe { put_ansi(buf, &text[..text.len().min(cap as usize - 1)]) };
    buf
}

fn kb_size(bytes: i64) -> alloc::string::String {
    let kb = (bytes + 1023) / 1024;
    let neg = kb < 0;
    let digits = alloc::format!("{}", kb.unsigned_abs());
    let mut out = String::new();
    if neg {
        out.push('-');
    }
    let len = digits.len();
    for (i, c) in digits.bytes().enumerate() {
        if i > 0 && (len - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c as char);
    }
    out.push_str(" KB");
    out
}

extern "win64" fn StrFormatKBSizeW(bytes: i64, buf: *mut u16, cap: u32) -> *mut u16 {
    if buf.is_null() || cap == 0 {
        return buf;
    }
    let text: Vec<u16> = kb_size(bytes).encode_utf16().collect();
    // SAFETY: the caller's buffer of cap units.
    unsafe { put(buf, &text[..text.len().min(cap as usize - 1)]) };
    buf
}

extern "win64" fn StrFormatKBSizeA(bytes: i64, buf: *mut u8, cap: u32) -> *mut u8 {
    if buf.is_null() || cap == 0 {
        return buf;
    }
    let text: Vec<u16> = kb_size(bytes).encode_utf16().collect();
    // SAFETY: the caller's buffer of cap bytes.
    unsafe { put_ansi(buf, &text[..text.len().min(cap as usize - 1)]) };
    buf
}

extern "win64" fn StrFormatByteSizeEx(bytes: i64, flags: u32, buf: *mut u16, cap: u32) -> u32 {
    if buf.is_null() || cap == 0 {
        return 0x8007_0057;
    }
    let Some(s) = format_byte_size_ex(bytes, flags) else { return 0x8007_0057 };
    let text: Vec<u16> = s.encode_utf16().collect();
    // SAFETY: the caller's buffer of cap units.
    unsafe { put(buf, &text[..text.len().min(cap as usize - 1)]) };
    0
}

fn write_time_class(out: &mut String, value: u32, unit: &str, digits: i32) -> i32 {
    let raw = alloc::format!("{value}");
    let mut bytes: Vec<u8> = raw.bytes().collect();
    let mut remaining = digits.max(0);
    if remaining <= 0 {
        return 0;
    }
    if (remaining as usize) < bytes.len() {
        for b in bytes.iter_mut().skip(remaining as usize) {
            *b = b'0';
        }
        remaining = 0;
    } else {
        remaining -= bytes.len() as i32;
    }
    out.push(' ');
    out.push_str(core::str::from_utf8(&bytes).unwrap_or("0"));
    out.push(' ');
    out.push_str(unit);
    remaining
}

fn time_interval(ms: u32, digits: i32) -> (alloc::string::String, bool) {
    if digits <= 0 {
        return (String::new(), false);
    }
    let total_sec = ((ms as u64 + 500) / 1000) as u32;
    let h = total_sec / 3600;
    let m = (total_sec / 60) % 60;
    let s = total_sec % 60;
    let mut out = String::new();
    let mut left = digits;
    if h > 0 {
        left = write_time_class(&mut out, h, "hr", left);
    }
    if m > 0 && left > 0 {
        left = write_time_class(&mut out, m, "min", left);
    }
    if left > 0 {
        write_time_class(&mut out, s, "sec", left);
    }
    (out, true)
}

extern "win64" fn StrFromTimeIntervalW(out: *mut u16, cap: u32, ms: u32, digits: i32) -> i32 {
    if out.is_null() || cap == 0 {
        return 0;
    }
    if digits <= 0 || cap == 1 {
        // SAFETY: one unit available.
        unsafe { *out = 0 };
        return 0;
    }
    let (text, _) = time_interval(ms, digits);
    let units: Vec<u16> = text.encode_utf16().collect();
    let n = units.len().min(cap as usize - 1);
    // SAFETY: the caller's buffer of cap units.
    unsafe { put(out, &units[..n]) };
    n as i32
}

extern "win64" fn StrFromTimeIntervalA(out: *mut u8, cap: u32, ms: u32, digits: i32) -> i32 {
    if out.is_null() || cap == 0 {
        return 0;
    }
    if digits <= 0 || cap == 1 {
        // SAFETY: one byte available.
        unsafe { *out = 0 };
        return 0;
    }
    let (text, _) = time_interval(ms, digits);
    let b = text.as_bytes();
    let n = b.len().min(cap as usize - 1);
    // SAFETY: the caller's buffer of cap bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(b.as_ptr(), out, n);
        *out.add(n) = 0;
    }
    n as i32
}

extern "win64" fn StrIsIntlEqualW(case_sensitive: i32, a: *const u16, b: *const u16, n: i32) -> i32 {
    // SAFETY: NULL or NUL-terminated strings.
    let (x, y) = unsafe { (if a.is_null() { &[][..] } else { text(a) }, if b.is_null() { &[][..] } else { text(b) }) };
    let (x, y) = if n < 0 { (x, y) } else { (&x[..x.len().min(n as usize)], &y[..y.len().min(n as usize)]) };
    (compare(x, y, case_sensitive == 0) == 0) as i32
}

extern "win64" fn StrIsIntlEqualA(case_sensitive: i32, a: *const u8, b: *const u8, n: i32) -> i32 {
    // SAFETY: NULL or NUL-terminated strings.
    let (x, y) = unsafe {
        (
            if a.is_null() { Vec::new() } else { ansi(a).unwrap_or_default() },
            if b.is_null() { Vec::new() } else { ansi(b).unwrap_or_default() },
        )
    };
    let (x, y) =
        if n < 0 { (x, y) } else { (x[..x.len().min(n as usize)].to_vec(), y[..y.len().min(n as usize)].to_vec()) };
    (compare(&x, &y, case_sensitive == 0) == 0) as i32
}

extern "win64" fn IntlStrEqWorkerW(case_sensitive: i32, a: *const u16, b: *const u16, n: i32) -> i32 {
    StrIsIntlEqualW(case_sensitive, a, b, n)
}

extern "win64" fn IntlStrEqWorkerA(case_sensitive: i32, a: *const u8, b: *const u8, n: i32) -> i32 {
    StrIsIntlEqualA(case_sensitive, a, b, n)
}

extern "win64" fn SHStrDupA(s: *const u8, out: *mut *mut u16) -> u32 {
    if s.is_null() || out.is_null() {
        return 0x8007_0057;
    }
    // SAFETY: the caller's NUL-terminated string.
    let mut w = unsafe { ansi(s) }.unwrap_or_default();
    w.push(0);
    SHStrDupW(w.as_ptr(), out)
}

extern "win64" fn IsCharSpaceW(ch: u16) -> i32 {
    let c = char::from_u32(ch as u32).unwrap_or('\0');
    c.is_whitespace() as i32
}

extern "win64" fn IsCharSpaceA(ch: u8) -> i32 {
    (ch as char).is_ascii_whitespace() as i32
}

fn wnsprintf_w_inner(out: *mut u16, cch: i32, fmt: *const u16, args: *const u64) -> i32 {
    if out.is_null() || fmt.is_null() || cch <= 0 {
        return -1;
    }
    // SAFETY: the caller's NUL-terminated format.
    let Some(fmt_s) = (unsafe { crate::path::wide_to_string(fmt) }) else { return -1 };
    let units: Vec<u16> = fmt_s.encode_utf16().collect();
    let Some(text) = crate::ucrt::printf::win32_wide(&units, args) else { return -1 };
    let n = text.len().min(cch as usize - 1);
    // SAFETY: the caller's buffer of cch units.
    unsafe {
        core::ptr::copy_nonoverlapping(text.as_ptr(), out, n);
        *out.add(n) = 0;
    }
    n as i32
}

fn wnsprintf_a_inner(out: *mut u8, cch: i32, fmt: *const u8, args: *const u64) -> i32 {
    if out.is_null() || fmt.is_null() || cch <= 0 {
        return -1;
    }
    // SAFETY: the caller's NUL-terminated format.
    let Some(fmt_s) = (unsafe { crate::path::ansi_to_string(fmt) }) else { return -1 };
    let Some(text) = crate::ucrt::printf::win32_narrow(fmt_s.as_bytes(), args) else { return -1 };
    let n = text.len().min(cch as usize - 1);
    // SAFETY: the caller's buffer of cch bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(text.as_ptr(), out, n);
        *out.add(n) = 0;
    }
    n as i32
}

#[unsafe(naked)]
extern "win64" fn wnsprintfW() {
    core::arch::naked_asm!(
        "mov [rsp+32], r9",
        "lea r9, [rsp+32]",
        "jmp {target}",
        target = sym wnsprintf_w_inner
    )
}

#[unsafe(naked)]
extern "win64" fn wnsprintfA() {
    core::arch::naked_asm!(
        "mov [rsp+32], r9",
        "lea r9, [rsp+32]",
        "jmp {target}",
        target = sym wnsprintf_a_inner
    )
}

extern "win64" fn wvnsprintfW(out: *mut u16, cch: i32, fmt: *const u16, args: *const u64) -> i32 {
    wnsprintf_w_inner(out, cch, fmt, args)
}

extern "win64" fn wvnsprintfA(out: *mut u8, cch: i32, fmt: *const u8, args: *const u64) -> i32 {
    wnsprintf_a_inner(out, cch, fmt, args)
}

// ---- URL helpers -------------------------------------------------------------------------------

const E_INVALIDARG_URL: u32 = 0x8007_0057;
const E_POINTER_URL: u32 = 0x8000_4003;
const S_OK_URL: u32 = 0;

pub(crate) fn percent_encode(s: &str, space_only: bool) -> String {
    let mut out = String::new();
    for &b in s.as_bytes() {
        let safe = if space_only {
            b != b' '
        } else {
            b.is_ascii_alphanumeric()
                || matches!(b, b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')')
                || matches!(
                    b,
                    b':' | b'/' | b'?' | b'#' | b'[' | b']' | b'@' | b'$' | b'&' | b'+' | b',' | b';' | b'=' | b'%'
                )
        };
        if safe {
            out.push(b as char);
        } else {
            out.push('%');
            out.push_str(&alloc::format!("{b:02X}"));
        }
    }
    out
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hex = |c: u8| (c as char).to_digit(16);
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    match core::str::from_utf8(&out) {
        Ok(t) => String::from(t),
        Err(_) => out.iter().map(|&x| x as char).collect(),
    }
}

fn url_out_w(s: &str, buf: *mut u16, pcch: *mut u32) -> u32 {
    if pcch.is_null() {
        return E_INVALIDARG_URL;
    }
    // SAFETY: caller's in/out length.
    let cap = unsafe { *pcch } as usize;
    let w: Vec<u16> = s.encode_utf16().collect();
    if buf.is_null() && cap != 0 {
        return E_INVALIDARG_URL;
    }
    if cap == 0 {
        return E_INVALIDARG_URL;
    }
    if cap < w.len() + 1 {
        // SAFETY: caller's length pointer.
        unsafe { *pcch = (w.len() + 1) as u32 };
        return E_POINTER_URL;
    }
    // SAFETY: caller's buffer of cap units.
    unsafe {
        core::ptr::copy_nonoverlapping(w.as_ptr(), buf, w.len());
        *buf.add(w.len()) = 0;
        *pcch = w.len() as u32;
    }
    S_OK_URL
}

fn url_out_w_combine(s: &str, buf: *mut u16, pcch: *mut u32) -> u32 {
    if pcch.is_null() {
        return E_INVALIDARG_URL;
    }
    let cap = unsafe { *pcch } as usize;
    let w: Vec<u16> = s.encode_utf16().collect();
    if buf.is_null() {
        // SAFETY: caller's length pointer.
        unsafe { *pcch = (w.len() + 1) as u32 };
        return E_POINTER_URL;
    }
    if cap < w.len() + 1 {
        unsafe { *pcch = (w.len() + 1) as u32 };
        return E_POINTER_URL;
    }
    // SAFETY: caller's buffer of cap units.
    unsafe {
        core::ptr::copy_nonoverlapping(w.as_ptr(), buf, w.len());
        *buf.add(w.len()) = 0;
        *pcch = w.len() as u32;
    }
    S_OK_URL
}

fn url_out_a(s: &str, buf: *mut u8, pcch: *mut u32) -> u32 {
    if pcch.is_null() {
        return E_INVALIDARG_URL;
    }
    let cap = unsafe { *pcch } as usize;
    let b = s.as_bytes();
    if buf.is_null() && cap != 0 {
        return E_INVALIDARG_URL;
    }
    if cap == 0 {
        return E_INVALIDARG_URL;
    }
    if cap < b.len() + 1 {
        // SAFETY: caller's length pointer.
        unsafe { *pcch = (b.len() + 1) as u32 };
        return E_POINTER_URL;
    }
    // SAFETY: caller's buffer of cap bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(b.as_ptr(), buf, b.len());
        *buf.add(b.len()) = 0;
        *pcch = b.len() as u32;
    }
    S_OK_URL
}

fn url_a_common(src: *const u8, buf: *mut u8, pcch: *mut u32, prep: impl FnOnce(&str) -> String) -> u32 {
    if src.is_null() || pcch.is_null() {
        return E_INVALIDARG_URL;
    }
    // SAFETY: NUL-terminated input.
    let s = unsafe { ansi(src).unwrap_or_default() };
    let text: String = s.iter().map(|&u| u as u8 as char).collect();
    let out = prep(&text);
    url_out_a(&out, buf, pcch)
}

fn url_w_common(src: *const u16, buf: *mut u16, pcch: *mut u32, prep: impl FnOnce(&str) -> String) -> u32 {
    if src.is_null() || pcch.is_null() {
        return E_INVALIDARG_URL;
    }
    // SAFETY: NUL-terminated input.
    let Some(s) = (unsafe { crate::path::wide_to_string(src) }) else { return E_INVALIDARG_URL };
    let out = prep(&s);
    url_out_w(&out, buf, pcch)
}

fn url_has_scheme(s: &str) -> bool {
    let Some(colon) = s.find(':') else { return false };
    colon >= 2
        && s[..colon].bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        && s.as_bytes()[0].is_ascii_alphabetic()
}

fn canonicalize_url(s: &str, flags: u32) -> String {
    if s.is_empty() {
        return String::new();
    }
    let mut out = String::from(s);
    if let Some(pos) = out.find("://") {
        let scheme: String = out[..pos].chars().map(|c| c.to_ascii_lowercase()).collect();
        let after = &out[pos + 3..];
        let end = after.find('/').unwrap_or(after.len());
        let host: String = after[..end].chars().map(|c| c.to_ascii_lowercase()).collect();
        out = alloc::format!("{scheme}://{host}{}", &after[end..]);
    }
    out = out.replace('\\', "/");
    if let Some(pos) = out.find("://") {
        let after = &out[pos + 3..];
        if let Some(slash) = after.find('/') {
            let scheme_host = &out[..pos + 3 + slash];
            let path = &after[slash..];
            let mut segs: Vec<&str> = Vec::new();
            let trailing = path.ends_with('/');
            for seg in path.split('/') {
                match seg {
                    "" | "." => {}
                    ".." => {
                        segs.pop();
                    }
                    p => segs.push(p),
                }
            }
            let mut newpath = String::from("/");
            newpath.push_str(&segs.join("/"));
            if trailing && !newpath.ends_with('/') {
                newpath.push('/');
            }
            out = alloc::format!("{scheme_host}{newpath}");
        }
    }
    if flags & 0x1000_0000 != 0 {
        out = percent_decode(&out);
    }
    if flags & 0x0400_0000 != 0 || flags & 0x2000_0000 != 0 {
        out = percent_encode(&out, flags & 0x0400_0000 != 0 && flags & 0x2000_0000 == 0);
    }
    out
}

extern "win64" fn UrlCanonicalizeW(src: *const u16, buf: *mut u16, pcch: *mut u32, flags: u32) -> u32 {
    url_w_common(src, buf, pcch, |s| canonicalize_url(s, flags))
}

extern "win64" fn UrlCanonicalizeA(src: *const u8, buf: *mut u8, pcch: *mut u32, flags: u32) -> u32 {
    url_a_common(src, buf, pcch, |s| canonicalize_url(s, flags))
}

fn combine_url(base: &str, rel: &str) -> String {
    if rel.is_empty() {
        return String::from(base);
    }
    if url_has_scheme(rel) || rel.starts_with("//") {
        return String::from(rel);
    }
    if base.is_empty() {
        return String::from(rel);
    }
    let no_frag = base.split('#').next().unwrap_or(base);
    if rel.starts_with('#') {
        return alloc::format!("{no_frag}{rel}");
    }
    let no_query = no_frag.split('?').next().unwrap_or(no_frag);
    if rel.starts_with('?') {
        return alloc::format!("{no_query}{rel}");
    }
    if let Some(pos) = base.find("://") {
        let after = &base[pos + 3..];
        let host_end = after.find('/').map_or(after.len(), |i| i);
        let scheme_host = &base[..pos + 3 + host_end];
        if rel.starts_with('/') {
            return canonicalize_url(&alloc::format!("{scheme_host}{rel}"), 0);
        }
        let base_path = &after[host_end..];
        let base_dir = match base_path.rfind('/') {
            Some(i) => &base_path[..i + 1],
            None => "/",
        };
        return canonicalize_url(&alloc::format!("{scheme_host}{base_dir}{rel}"), 0);
    }
    let base_dir = match base.rfind('/') {
        Some(i) => &base[..i + 1],
        None => "",
    };
    alloc::format!("{base_dir}{rel}")
}

extern "win64" fn UrlCombineW(base: *const u16, rel: *const u16, buf: *mut u16, pcch: *mut u32, flags: u32) -> u32 {
    let _ = flags;
    if base.is_null() || rel.is_null() || pcch.is_null() {
        return E_INVALIDARG_URL;
    }
    // SAFETY: NUL-terminated strings.
    let (Some(a), Some(b)) =
        (unsafe { crate::path::wide_to_string(base) }, unsafe { crate::path::wide_to_string(rel) })
    else {
        return E_INVALIDARG_URL;
    };
    url_out_w_combine(&combine_url(&a, &b), buf, pcch)
}

extern "win64" fn UrlCombineA(base: *const u8, rel: *const u8, buf: *mut u8, pcch: *mut u32, flags: u32) -> u32 {
    let _ = flags;
    if base.is_null() || rel.is_null() || pcch.is_null() {
        return E_INVALIDARG_URL;
    }
    // SAFETY: NUL-terminated strings.
    let (Some(a), Some(b)) =
        (unsafe { crate::path::ansi_to_string(base) }, unsafe { crate::path::ansi_to_string(rel) })
    else {
        return E_INVALIDARG_URL;
    };
    if buf.is_null() {
        let out = combine_url(&a, &b);
        let n = out.len();
        // SAFETY: caller's length pointer.
        unsafe { *pcch = (n + 1) as u32 };
        return E_POINTER_URL;
    }
    let out = combine_url(&a, &b);
    url_out_a(&out, buf, pcch)
}

extern "win64" fn UrlIsW(url: *const u16, kind: u32) -> i32 {
    if url.is_null() {
        return 0;
    }
    // SAFETY: NUL-terminated URL.
    let Some(s) = (unsafe { crate::path::wide_to_string(url) }) else { return 0 };
    let r = match kind {
        0 => url_has_scheme(&s),
        1 => {
            let Some(colon) = s.find(':') else { return 0 };
            url_has_scheme(&s) && !s[colon + 1..].starts_with("//")
        }
        2 => !url_has_scheme(&s) || s.starts_with("file:"),
        3 => s.len() >= 5 && s[..5].eq_ignore_ascii_case("file:"),
        4 => url_has_scheme(&s) || s.starts_with("//"),
        5 => s.ends_with('/') || s.ends_with('\\'),
        6 => s.contains('?'),
        _ => false,
    };
    r as i32
}

extern "win64" fn UrlIsA(url: *const u8, kind: u32) -> i32 {
    if url.is_null() {
        return 0;
    }
    // SAFETY: NUL-terminated URL.
    let Some(s) = (unsafe { crate::path::ansi_to_string(url) }) else { return 0 };
    let w: Vec<u16> = s.encode_utf16().chain(core::iter::once(0)).collect();
    UrlIsW(w.as_ptr(), kind)
}

extern "win64" fn UrlIsOpaqueW(url: *const u16) -> i32 {
    UrlIsW(url, 1)
}
extern "win64" fn UrlIsOpaqueA(url: *const u8) -> i32 {
    UrlIsA(url, 1)
}
extern "win64" fn UrlIsNoHistoryW(url: *const u16) -> i32 {
    UrlIsW(url, 2)
}
extern "win64" fn UrlIsNoHistoryA(url: *const u8) -> i32 {
    UrlIsA(url, 2)
}

fn path_to_url(s: &str) -> String {
    if url_has_scheme(s) {
        return String::from(s);
    }
    let p = s.replace('\\', "/");
    let mut out = String::from("file://");
    if p.starts_with("//") {
        out.push_str(&p[2..]);
    } else {
        out.push('/');
        out.push_str(&p);
    }
    percent_encode(&out, true)
}

fn url_to_path(s: &str) -> Option<String> {
    let rest = if s.len() >= 5 && s[..5].eq_ignore_ascii_case("file:") {
        &s[5..]
    } else {
        return Some(String::from(s));
    };
    let mut rest = rest;
    if rest.starts_with("//") {
        rest = &rest[2..];
        if let Some(slash) = rest.find('/') {
            let host = &rest[..slash];
            if host.eq_ignore_ascii_case("localhost") || host.is_empty() {
                rest = &rest[slash..];
            } else {
                let unc = alloc::format!("//{host}{}", &rest[slash..]);
                return Some(percent_decode(&unc).replace('/', "\\"));
            }
        }
    }
    let mut path = percent_decode(rest);
    if path.starts_with('/') && path.len() >= 3 && path.as_bytes()[2] == b':' {
        path.remove(0);
    }
    Some(path.replace('/', "\\"))
}

extern "win64" fn UrlCreateFromPathW(path: *const u16, buf: *mut u16, pcch: *mut u32, flags: u32) -> u32 {
    let _ = flags;
    url_w_common(path, buf, pcch, path_to_url)
}

extern "win64" fn UrlCreateFromPathA(path: *const u8, buf: *mut u8, pcch: *mut u32, flags: u32) -> u32 {
    let _ = flags;
    url_a_common(path, buf, pcch, path_to_url)
}

extern "win64" fn PathCreateFromUrlW(url: *const u16, buf: *mut u16, pcch: *mut u32, flags: u32) -> u32 {
    let _ = flags;
    url_w_common(url, buf, pcch, |s| url_to_path(s).unwrap_or_else(|| String::from(s)))
}

extern "win64" fn PathCreateFromUrlA(url: *const u8, buf: *mut u8, pcch: *mut u32, flags: u32) -> u32 {
    let _ = flags;
    url_a_common(url, buf, pcch, |s| url_to_path(s).unwrap_or_else(|| String::from(s)))
}

fn rpc_alloc_like(s: &str) -> Option<u64> {
    let w: Vec<u16> = s.encode_utf16().chain(core::iter::once(0)).collect();
    let p = crate::ole32::CoTaskMemAlloc(w.len() * 2);
    if p == 0 {
        return None;
    }
    // SAFETY: fresh block of w.len() units.
    unsafe { core::ptr::copy_nonoverlapping(w.as_ptr(), p as *mut u16, w.len()) };
    Some(p)
}

extern "win64" fn PathCreateFromUrlAlloc(url: *const u16, out: *mut u64, flags: u32) -> u32 {
    let _ = flags;
    if url.is_null() || out.is_null() {
        return E_INVALIDARG_URL;
    }
    // SAFETY: NUL-terminated URL.
    let Some(s) = (unsafe { crate::path::wide_to_string(url) }) else { return E_INVALIDARG_URL };
    let path = url_to_path(&s).unwrap_or(s);
    match rpc_alloc_like(&path) {
        Some(p) => {
            // SAFETY: caller's out pointer.
            unsafe { *out = p };
            S_OK_URL
        }
        None => 0x8007_000E,
    }
}

extern "win64" fn UrlEscapeW(src: *const u16, buf: *mut u16, pcch: *mut u32, flags: u32) -> u32 {
    let space_only = flags & 0x0400_0000 != 0;
    url_w_common(src, buf, pcch, |s| percent_encode(s, space_only))
}

extern "win64" fn UrlEscapeA(src: *const u8, buf: *mut u8, pcch: *mut u32, flags: u32) -> u32 {
    let space_only = flags & 0x0400_0000 != 0;
    url_a_common(src, buf, pcch, |s| percent_encode(s, space_only))
}

extern "win64" fn UrlUnescapeW(src: *mut u16, buf: *mut u16, pcch: *mut u32, flags: u32) -> u32 {
    if src.is_null() || pcch.is_null() {
        return E_INVALIDARG_URL;
    }
    // SAFETY: NUL-terminated URL.
    let Some(s) = (unsafe { crate::path::wide_to_string(src) }) else { return E_INVALIDARG_URL };
    let out = percent_decode(&s);
    if buf.is_null() {
        if flags & 0x0010_0000 != 0 {
            let w: Vec<u16> = out.encode_utf16().chain(core::iter::once(0)).collect();
            // SAFETY: result is not longer than the escaped source.
            unsafe { core::ptr::copy_nonoverlapping(w.as_ptr(), src, w.len()) };
            unsafe { *pcch = w.len() as u32 - 1 };
            return S_OK_URL;
        }
        // SAFETY: caller's length pointer.
        unsafe { *pcch = (out.chars().count() + 1) as u32 };
        return E_POINTER_URL;
    }
    url_out_w(&out, buf, pcch)
}

extern "win64" fn UrlUnescapeA(src: *mut u8, buf: *mut u8, pcch: *mut u32, flags: u32) -> u32 {
    if src.is_null() || pcch.is_null() {
        return E_INVALIDARG_URL;
    }
    // SAFETY: NUL-terminated URL.
    let Some(s) = (unsafe { crate::path::ansi_to_string(src) }) else { return E_INVALIDARG_URL };
    let out = percent_decode(&s);
    if flags & 0x0010_0000 != 0 && buf.is_null() {
        let b = out.as_bytes();
        // SAFETY: result is not longer than the escaped source.
        unsafe {
            core::ptr::copy_nonoverlapping(b.as_ptr(), src, b.len());
            *src.add(b.len()) = 0;
            *pcch = b.len() as u32;
        }
        return S_OK_URL;
    }
    url_out_a(&out, buf, pcch)
}

extern "win64" fn UrlGetPartW(input: *const u16, buf: *mut u16, pcch: *mut u32, part: u32, flags: u32) -> u32 {
    let _ = flags;
    if input.is_null() {
        return E_INVALIDARG_URL;
    }
    // SAFETY: NUL-terminated URL.
    let Some(s) = (unsafe { crate::path::wide_to_string(input) }) else { return E_INVALIDARG_URL };
    let scheme_end = s.find(':');
    let (scheme, rest) = match scheme_end {
        Some(i) => (&s[..i], &s[i + 1..]),
        None => ("", s.as_str()),
    };
    let after = rest.strip_prefix("//").unwrap_or("");
    let authority_end = after.find(['/', '?', '#']).unwrap_or(after.len());
    let authority = &after[..authority_end];
    let (userinfo, hostport) = match authority.rfind('@') {
        Some(i) => (&authority[..i], &authority[i + 1..]),
        None => ("", authority),
    };
    let (user, pass) = match userinfo.find(':') {
        Some(i) => (&userinfo[..i], &userinfo[i + 1..]),
        None => (userinfo, ""),
    };
    let (host, port) = match hostport.rfind(':') {
        Some(i) => (&hostport[..i], &hostport[i + 1..]),
        None => (hostport, ""),
    };
    let query = match s.find('?') {
        Some(i) => &s[i + 1..],
        None => "",
    };
    let value = match part {
        1 => scheme,
        2 => host,
        3 => user,
        4 => pass,
        5 => port,
        6 => query,
        _ => return E_INVALIDARG_URL,
    };
    url_out_w(value, buf, pcch)
}

extern "win64" fn UrlGetPartA(input: *const u8, buf: *mut u8, pcch: *mut u32, part: u32, flags: u32) -> u32 {
    if input.is_null() {
        return E_INVALIDARG_URL;
    }
    // SAFETY: NUL-terminated URL.
    let Some(s) = (unsafe { crate::path::ansi_to_string(input) }) else { return E_INVALIDARG_URL };
    let w: Vec<u16> = s.encode_utf16().chain(core::iter::once(0)).collect();
    let mut out = alloc::vec![0u16; 1024];
    let mut size = out.len() as u32;
    let hr = UrlGetPartW(w.as_ptr(), out.as_mut_ptr(), &mut size, part, flags);
    if hr != S_OK_URL {
        return hr;
    }
    let text = String::from_utf16_lossy(&out[..size as usize]);
    url_out_a(&text, buf, pcch)
}

extern "win64" fn UrlHashW(url: *const u16, hash: *mut u8, len: u32) -> u32 {
    if url.is_null() || hash.is_null() || len == 0 {
        return E_INVALIDARG_URL;
    }
    // SAFETY: NUL-terminated URL.
    let Some(s) = (unsafe { crate::path::wide_to_string(url) }) else { return E_INVALIDARG_URL };
    let bytes = s.as_bytes();
    let mut h: u32 = 0x811c_9dc5;
    for i in 0..len as usize {
        h ^= bytes.get(i).copied().unwrap_or(0) as u32;
        h = h.wrapping_mul(0x0100_0193);
        // SAFETY: caller's hash buffer of len bytes.
        unsafe { *hash.add(i) = (h >> 16) as u8 };
    }
    S_OK_URL
}

extern "win64" fn UrlHashA(url: *const u8, hash: *mut u8, len: u32) -> u32 {
    if url.is_null() {
        return E_INVALIDARG_URL;
    }
    // SAFETY: NUL-terminated URL.
    let Some(s) = (unsafe { crate::path::ansi_to_string(url) }) else { return E_INVALIDARG_URL };
    let w: Vec<u16> = s.encode_utf16().chain(core::iter::once(0)).collect();
    UrlHashW(w.as_ptr(), hash, len)
}

extern "win64" fn UrlApplySchemeW(src: *const u16, buf: *mut u16, pcch: *mut u32, flags: u32) -> u32 {
    url_w_common(src, buf, pcch, |s| {
        if url_has_scheme(s) {
            String::from(s)
        } else if flags & 0x4 != 0 {
            path_to_url(s)
        } else if flags & 0x2 != 0 {
            alloc::format!("http://{s}")
        } else {
            String::from(s)
        }
    })
}

extern "win64" fn UrlApplySchemeA(src: *const u8, buf: *mut u8, pcch: *mut u32, flags: u32) -> u32 {
    url_a_common(src, buf, pcch, |s| {
        if url_has_scheme(s) {
            String::from(s)
        } else if flags & 0x4 != 0 {
            path_to_url(s)
        } else if flags & 0x2 != 0 {
            alloc::format!("http://{s}")
        } else {
            String::from(s)
        }
    })
}

extern "win64" fn UrlCompareW(a: *const u16, b: *const u16, ignore_slash: i32) -> i32 {
    if a.is_null() || b.is_null() {
        return 0;
    }
    // SAFETY: NUL-terminated URLs.
    let (Some(x), Some(y)) = (unsafe { crate::path::wide_to_string(a) }, unsafe { crate::path::wide_to_string(b) })
    else {
        return 0;
    };
    let x = canonicalize_url(&x, 0);
    let y = canonicalize_url(&y, 0);
    let (x, y) =
        if ignore_slash != 0 { (x.trim_end_matches('/'), y.trim_end_matches('/')) } else { (x.as_str(), y.as_str()) };
    compare(&x.encode_utf16().collect::<Vec<u16>>(), &y.encode_utf16().collect::<Vec<u16>>(), true)
}

extern "win64" fn UrlCompareA(a: *const u8, b: *const u8, ignore_slash: i32) -> i32 {
    if a.is_null() || b.is_null() {
        return 0;
    }
    // SAFETY: NUL-terminated URLs.
    let (Some(x), Some(y)) = (unsafe { crate::path::ansi_to_string(a) }, unsafe { crate::path::ansi_to_string(b) })
    else {
        return 0;
    };
    let x: Vec<u16> = x.encode_utf16().chain(core::iter::once(0)).collect();
    let y: Vec<u16> = y.encode_utf16().chain(core::iter::once(0)).collect();
    UrlCompareW(x.as_ptr(), y.as_ptr(), ignore_slash)
}

// ---- shell registry helpers ----------------------------------------------------------------------

const SHKEY_ALL: u32 = 0xF003F;
const SHKEY_QUERY: u32 = 0x20019;

fn wide_or_null(p: *const u8) -> Option<Vec<u16>> {
    if p.is_null() {
        return None;
    }
    // SAFETY: NUL-terminated ANSI string.
    let s = unsafe { crate::path::ansi_to_string(p) }?;
    Some(s.encode_utf16().chain(core::iter::once(0)).collect())
}

extern "win64" fn SHGetValueW(
    hkey: u64,
    sub: *const u16,
    value: *const u16,
    kind: *mut u32,
    data: *mut u8,
    size: *mut u32,
) -> u32 {
    let mut key = hkey;
    let mut opened = false;
    if !sub.is_null() && !unsafe { text(sub) }.is_empty() {
        let mut h = 0u64;
        let r = crate::registry::RegOpenKeyExW(hkey, sub, 0, SHKEY_QUERY, &mut h);
        if r != 0 {
            return r;
        }
        key = h;
        opened = true;
    }
    let r = crate::registry::RegQueryValueExW(key, value, core::ptr::null(), kind, data, size);
    if opened {
        crate::registry::close_key(key);
    }
    r
}

extern "win64" fn SHGetValueA(
    hkey: u64,
    sub: *const u8,
    value: *const u8,
    kind: *mut u32,
    data: *mut u8,
    size: *mut u32,
) -> u32 {
    let s = wide_or_null(sub);
    let v = wide_or_null(value);
    SHGetValueW(
        hkey,
        s.as_ref().map_or(core::ptr::null(), |x| x.as_ptr()),
        v.as_ref().map_or(core::ptr::null(), |x| x.as_ptr()),
        kind,
        data,
        size,
    )
}

extern "win64" fn SHSetValueW(
    hkey: u64,
    sub: *const u16,
    value: *const u16,
    kind: u32,
    data: *const u8,
    size: u32,
) -> u32 {
    let mut key = hkey;
    let mut opened = false;
    if !sub.is_null() && !unsafe { text(sub) }.is_empty() {
        let mut h = 0u64;
        let r = crate::registry::RegCreateKeyExW(
            hkey,
            sub,
            0,
            core::ptr::null(),
            0,
            SHKEY_ALL,
            0,
            &mut h,
            core::ptr::null_mut(),
        );
        if r != 0 {
            return r;
        }
        key = h;
        opened = true;
    }
    let r = crate::registry::RegSetValueExW(key, value, 0, kind, data, size);
    if opened {
        crate::registry::close_key(key);
    }
    r
}

extern "win64" fn SHSetValueA(
    hkey: u64,
    sub: *const u8,
    value: *const u8,
    kind: u32,
    data: *const u8,
    size: u32,
) -> u32 {
    let s = wide_or_null(sub);
    let v = wide_or_null(value);
    SHSetValueW(
        hkey,
        s.as_ref().map_or(core::ptr::null(), |x| x.as_ptr()),
        v.as_ref().map_or(core::ptr::null(), |x| x.as_ptr()),
        kind,
        data,
        size,
    )
}

extern "win64" fn SHDeleteValueW(hkey: u64, sub: *const u16, value: *const u16) -> u32 {
    let mut key = hkey;
    let mut opened = false;
    if !sub.is_null() && !unsafe { text(sub) }.is_empty() {
        let mut h = 0u64;
        let r = crate::registry::RegOpenKeyExW(hkey, sub, 0, SHKEY_ALL, &mut h);
        if r != 0 {
            return r;
        }
        key = h;
        opened = true;
    }
    let r = crate::registry::RegDeleteValueW(key, value);
    if opened {
        crate::registry::close_key(key);
    }
    r
}

extern "win64" fn SHDeleteValueA(hkey: u64, sub: *const u8, value: *const u8) -> u32 {
    let s = wide_or_null(sub);
    let v = wide_or_null(value);
    SHDeleteValueW(
        hkey,
        s.as_ref().map_or(core::ptr::null(), |x| x.as_ptr()),
        v.as_ref().map_or(core::ptr::null(), |x| x.as_ptr()),
    )
}

extern "win64" fn SHDeleteKeyW(hkey: u64, sub: *const u16) -> u32 {
    crate::registry::RegDeleteTreeW(hkey, sub)
}

extern "win64" fn SHDeleteKeyA(hkey: u64, sub: *const u8) -> u32 {
    let s = wide_or_null(sub);
    SHDeleteKeyW(hkey, s.as_ref().map_or(core::ptr::null(), |x| x.as_ptr()))
}

extern "win64" fn SHDeleteEmptyKeyW(hkey: u64, sub: *const u16) -> u32 {
    crate::registry::RegDeleteTreeW(hkey, sub)
}

extern "win64" fn SHDeleteEmptyKeyA(hkey: u64, sub: *const u8) -> u32 {
    let s = wide_or_null(sub);
    SHDeleteEmptyKeyW(hkey, s.as_ref().map_or(core::ptr::null(), |x| x.as_ptr()))
}

extern "win64" fn SHQueryValueExW(
    hkey: u64,
    value: *const u16,
    reserved: *const u32,
    kind: *mut u32,
    data: *mut u8,
    size: *mut u32,
) -> u32 {
    crate::registry::RegQueryValueExW(hkey, value, reserved, kind, data, size)
}

extern "win64" fn SHQueryValueExA(
    hkey: u64,
    value: *const u8,
    reserved: *const u32,
    kind: *mut u32,
    data: *mut u8,
    size: *mut u32,
) -> u32 {
    let v = wide_or_null(value);
    SHQueryValueExW(hkey, v.as_ref().map_or(core::ptr::null(), |x| x.as_ptr()), reserved, kind, data, size)
}

extern "win64" fn SHRegGetValueW(
    hkey: u64,
    sub: *const u16,
    value: *const u16,
    flags: u32,
    kind: *mut u32,
    data: *mut u8,
    size: *mut u32,
) -> u32 {
    crate::registry::RegGetValueW(hkey, sub, value, flags, kind, data, size)
}

extern "win64" fn SHRegGetValueA(
    hkey: u64,
    sub: *const u8,
    value: *const u8,
    flags: u32,
    kind: *mut u32,
    data: *mut u8,
    size: *mut u32,
) -> u32 {
    let s = wide_or_null(sub);
    let v = wide_or_null(value);
    SHRegGetValueW(
        hkey,
        s.as_ref().map_or(core::ptr::null(), |x| x.as_ptr()),
        v.as_ref().map_or(core::ptr::null(), |x| x.as_ptr()),
        flags,
        kind,
        data,
        size,
    )
}

pub fn exports() -> Vec<(&'static str, u64)> {
    export_table![
        PathIsRelativeW,
        PathIsRootW,
        PathIsUNCW,
        PathIsFileSpecW,
        PathIsURLW,
        PathIsDirectoryW,
        PathIsPrefixW,
        PathAddBackslashW,
        PathRemoveBackslashW,
        PathStripPathW,
        PathStripToRootW,
        PathAddExtensionW,
        PathRenameExtensionW,
        PathQuoteSpacesW,
        PathUnquoteSpacesW,
        PathGetArgsW,
        PathRemoveArgsW,
        PathSkipRootW,
        PathFindNextComponentW,
        PathCanonicalizeW,
        StrCmpW,
        StrCmpIW,
        StrCmpNW,
        StrCmpNIW,
        ChrCmpIW,
        StrChrW,
        StrChrIW,
        StrRChrW,
        StrRChrIW,
        StrStrW,
        StrRStrIW,
        StrSpnW,
        StrCSpnW,
        StrPBrkW,
        StrToIntW,
        StrToIntExW,
        StrToInt64ExW,
        StrDupW,
        SHStrDupW,
        StrCpyW,
        StrCatW,
        StrCpyNW,
        StrCatBuffW,
        StrTrimW,
        StrFormatByteSizeW,
        PathIsRelativeA,
        PathIsRootA,
        PathIsUNCA,
        PathIsURLA,
        PathIsDirectoryA,
        PathFileExistsW,
        PathFileExistsA,
        PathFileExistsAndAttributesW,
        PathFileExistsAndAttributesA,
        PathFindFileNameA,
        PathFindExtensionA,
        PathGetArgsA,
        PathAddBackslashA,
        PathRemoveBackslashA,
        PathStripPathA,
        PathRemoveArgsA,
        PathStripToRootA,
        PathQuoteSpacesA,
        PathUnquoteSpacesA,
        PathAddExtensionA,
        PathRenameExtensionA,
        PathCanonicalizeA,
        StrChrA,
        StrChrIA,
        StrRChrA,
        StrStrA,
        StrStrIA,
        StrCmpNA,
        StrCmpNIA,
        StrToIntA,
        StrToIntExA,
        StrDupA,
        StrTrimA,
        StrFormatByteSizeA,
        PathIsUNCServerW,
        PathIsUNCServerShareW,
        PathIsSameRootW,
        PathIsDirectoryEmptyW,
        PathIsLFNFileSpecW,
        PathIsSystemFolderW,
        PathGetDriveNumberW,
        PathRemoveBlanksW,
        PathGetCharTypeW,
        PathBuildRootW,
        PathRemoveExtensionA,
        PathRemoveFileSpecA,
        PathAppendA,
        PathCombineA,
        PathMatchSpecExW,
        PathMatchSpecExA,
        PathMatchSpecA,
        PathCompactPathExW,
        PathCompactPathExA,
        PathCompactPathW,
        PathCompactPathA,
        PathCommonPrefixW,
        PathCommonPrefixA,
        PathRelativePathToW,
        PathRelativePathToA,
        PathSearchAndQualifyW,
        PathSearchAndQualifyA,
        PathParseIconLocationW,
        PathParseIconLocationA,
        PathFindOnPathW,
        PathFindOnPathA,
        PathMakePrettyW,
        PathMakePrettyA,
        PathUnExpandEnvStringsA,
        PathIsNetworkPathA,
        PathIsFileSpecA,
        PathIsPrefixA,
        PathIsUNCServerA,
        PathIsUNCServerShareA,
        PathIsSameRootA,
        PathIsDirectoryEmptyA,
        PathIsLFNFileSpecA,
        PathIsSystemFolderA,
        PathGetDriveNumberA,
        PathRemoveBlanksA,
        PathGetCharTypeA,
        PathBuildRootA,
        PathSkipRootA,
        PathFindNextComponentA,
        PathUndecorateW,
        PathUndecorateA,
        StrRChrIA,
        StrStrNW,
        StrStrNIW,
        StrStrNA,
        StrStrNIA,
        StrChrNW,
        StrChrNIW,
        StrChrNA,
        StrChrNIA,
        StrCSpnIW,
        StrCSpnIA,
        StrSpnA,
        StrPBrkA,
        StrCmpCA,
        StrCmpICA,
        StrCmpCW,
        StrCmpICW,
        StrCmpNCA,
        StrCmpNICA,
        StrCmpNCW,
        StrCmpNICW,
        StrCmpLogicalW,
        StrNCatW,
        StrNCatA,
        StrCatBuffA,
        StrRStrIA,
        StrToInt64ExA,
        StrFormatByteSize64A,
        StrFormatKBSizeW,
        StrFormatKBSizeA,
        StrFormatByteSizeEx,
        StrFromTimeIntervalW,
        StrFromTimeIntervalA,
        StrIsIntlEqualW,
        StrIsIntlEqualA,
        IntlStrEqWorkerW,
        IntlStrEqWorkerA,
        SHStrDupA,
        IsCharSpaceW,
        IsCharSpaceA,
        wnsprintfW,
        wnsprintfA,
        wvnsprintfW,
        wvnsprintfA,
        UrlCanonicalizeW,
        UrlCanonicalizeA,
        UrlCombineW,
        UrlCombineA,
        UrlIsW,
        UrlIsA,
        UrlIsOpaqueW,
        UrlIsOpaqueA,
        UrlIsNoHistoryW,
        UrlIsNoHistoryA,
        UrlCreateFromPathW,
        UrlCreateFromPathA,
        PathCreateFromUrlW,
        PathCreateFromUrlA,
        PathCreateFromUrlAlloc,
        UrlEscapeW,
        UrlEscapeA,
        UrlUnescapeW,
        UrlUnescapeA,
        UrlGetPartW,
        UrlGetPartA,
        UrlHashW,
        UrlHashA,
        UrlApplySchemeW,
        UrlApplySchemeA,
        UrlCompareW,
        UrlCompareA,
        SHGetValueW,
        SHGetValueA,
        SHSetValueW,
        SHSetValueA,
        SHDeleteValueW,
        SHDeleteValueA,
        SHDeleteKeyW,
        SHDeleteKeyA,
        SHDeleteEmptyKeyW,
        SHDeleteEmptyKeyA,
        SHQueryValueExW,
        SHQueryValueExA,
        SHRegGetValueW,
        SHRegGetValueA,
    ]
}
