//! Initialization files: GetPrivateProfileStringW and
//! WritePrivateProfileStringW (kernel32). Section and key names compare
//! case-insensitively; a file name without a directory lives in
//! C:\FerNT, as on Windows. Files are read as UTF-16 (with a BOM), UTF-8
//! or ANSI (Latin-1), and written back in the encoding they had (UTF-8
//! for new files). Values in matching single or double quotes are
//! returned without them.

#![allow(non_snake_case)] // Win32 API names

use crate::kernel32::{cwd_win, fail};
use crate::path;
use alloc::string::String;
use alloc::vec::Vec;

const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_MORE_DATA: u32 = 234;

struct Ini {
    /// (section, [(key, value)]), in file order; lines that are neither
    /// are kept as keys without `=` so writing preserves them.
    sections: Vec<(String, Vec<(String, Option<String>)>)>,
    encoding: Encoding,
}

#[derive(Clone, Copy, PartialEq)]
enum Encoding {
    Utf16,
    /// UTF-8, with the byte order mark the file had.
    Utf8 {
        bom: bool,
    },
    /// Bytes that are not UTF-8: one character per byte (Latin-1), so a
    /// rewrite keeps every byte of the other lines.
    Ansi,
}

fn file_path(name: &str) -> Result<String, u32> {
    let win = if name.contains(['\\', '/', ':']) { String::from(name) } else { alloc::format!("C:\\FerNT\\{name}") };
    path::to_fernt(&win, &cwd_win())
}

fn parse(bytes: &[u8]) -> Ini {
    let (text, encoding) = if bytes.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = bytes[2..].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        (String::from_utf16_lossy(&units), Encoding::Utf16)
    } else {
        let (b, bom) = match bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
            Some(rest) => (rest, true),
            None => (bytes, false),
        };
        match core::str::from_utf8(b) {
            Ok(t) => (String::from(t), Encoding::Utf8 { bom }),
            Err(_) => (b.iter().map(|&c| c as char).collect(), Encoding::Ansi),
        }
    };
    let mut sections: Vec<(String, Vec<(String, Option<String>)>)> = alloc::vec![(String::new(), Vec::new())];
    for line in text.lines() {
        let t = line.trim();
        if let Some(name) = t.strip_prefix('[').and_then(|r| r.split_once(']')).map(|(n, _)| n.trim()) {
            sections.push((String::from(name), Vec::new()));
        } else if let Some((k, v)) = t.split_once('=') {
            sections.last_mut().expect("one section").1.push((String::from(k.trim()), Some(String::from(v.trim()))));
        } else if !t.is_empty() {
            sections.last_mut().expect("one section").1.push((String::from(t), None));
        }
    }
    Ini { sections, encoding }
}

fn render(ini: &Ini) -> Vec<u8> {
    let mut text = String::new();
    for (i, (name, entries)) in ini.sections.iter().enumerate() {
        if i > 0 {
            text.push_str(&alloc::format!("[{name}]\r\n"));
        }
        for (k, v) in entries {
            match v {
                Some(v) => text.push_str(&alloc::format!("{k}={v}\r\n")),
                None => text.push_str(&alloc::format!("{k}\r\n")),
            }
        }
    }
    match ini.encoding {
        Encoding::Utf16 => {
            let mut out = alloc::vec![0xFF, 0xFE];
            for u in text.encode_utf16() {
                out.extend_from_slice(&u.to_le_bytes());
            }
            out
        }
        Encoding::Utf8 { bom } => {
            let mut out = if bom { alloc::vec![0xEF, 0xBB, 0xBF] } else { Vec::new() };
            out.extend_from_slice(text.as_bytes());
            out
        }
        // A character the code page cannot hold becomes '?', as
        // WideCharToMultiByte's default character does.
        Encoding::Ansi => text.chars().map(|c| u8::try_from(c as u32).unwrap_or(b'?')).collect(),
    }
}

/// A value as GetPrivateProfileString returns it: without one pair of
/// matching enclosing quotes.
fn unquote(v: &str) -> &str {
    let b = v.as_bytes();
    if b.len() >= 2 && (b[0] == b'"' || b[0] == b'\'') && b[b.len() - 1] == b[0] {
        &v[1..v.len() - 1]
    } else {
        v
    }
}

fn find<'a>(ini: &'a Ini, section: &str) -> Option<&'a Vec<(String, Option<String>)>> {
    ini.sections.iter().skip(1).find(|(n, _)| n.eq_ignore_ascii_case(section)).map(|(_, e)| e)
}

/// Copies `items` into `buf` (`size` characters) as Windows does: one
/// string, or a NUL-separated list ending with two NULs; returns the
/// characters copied without the final NUL.
fn put(buf: *mut u16, size: u32, items: &[String], list: bool) -> u32 {
    if buf.is_null() || size == 0 {
        return 0;
    }
    let size = size as usize;
    let mut out: Vec<u16> = Vec::new();
    for s in items {
        out.extend(s.encode_utf16());
        if list {
            out.push(0);
        }
    }
    let (n, truncated) = if list {
        // Room for the terminating extra NUL.
        if out.len() + 1 > size {
            (size.saturating_sub(2), true)
        } else {
            (out.len(), false)
        }
    } else if out.len() + 1 > size {
        (size - 1, true)
    } else {
        (out.len(), false)
    };
    // SAFETY: the caller's buffer holds `size` characters; n + 2 <= size.
    unsafe {
        core::ptr::copy_nonoverlapping(out.as_ptr(), buf, n);
        *buf.add(n) = 0;
        if list && n + 1 < size {
            *buf.add(n + 1) = 0;
        }
    }
    if truncated {
        crate::teb::set_last_error(ERROR_MORE_DATA);
    }
    n as u32
}

pub extern "win64" fn GetPrivateProfileStringW(
    section: *const u16,
    key: *const u16,
    default: *const u16,
    buf: *mut u16,
    size: u32,
    file: *const u16,
) -> u32 {
    // SAFETY: Windows contract: NUL-terminated strings or null.
    let (section, key, default, file) = unsafe {
        (
            path::wide_to_string(section),
            path::wide_to_string(key),
            path::wide_to_string(default),
            path::wide_to_string(file),
        )
    };
    let Some(file) = file else { return fail(ERROR_INVALID_PARAMETER, 0) };
    let default = String::from(default.unwrap_or_default().trim_end());
    let ini = file_path(&file).ok().and_then(|p| os_std::fs::read(&p).ok()).map(|b| parse(&b));
    let Some(ini) = ini else {
        crate::teb::set_last_error(ERROR_FILE_NOT_FOUND);
        // Section and key lists of a missing file are empty; only a value
        // lookup falls back to the default.
        return match (&section, &key) {
            (Some(_), Some(_)) => put(buf, size, &[default], false),
            _ => put(buf, size, &[], true),
        };
    };
    match (section, key) {
        (None, _) => put(buf, size, &ini.sections.iter().skip(1).map(|(n, _)| n.clone()).collect::<Vec<_>>(), true),
        (Some(s), None) => {
            let keys: Vec<String> = find(&ini, &s)
                .map(|e| e.iter().filter(|(_, v)| v.is_some()).map(|(k, _)| k.clone()).collect())
                .unwrap_or_default();
            put(buf, size, &keys, true)
        }
        (Some(s), Some(k)) => {
            let value = find(&ini, &s)
                .and_then(|e| e.iter().find(|(n, v)| v.is_some() && n.eq_ignore_ascii_case(&k)))
                .and_then(|(_, v)| v.clone());
            put(buf, size, &[value.map_or(default, |v| String::from(unquote(&v)))], false)
        }
    }
}

/// The leading integer of a profile value as Windows reads it: optional
/// sign, then decimal digits (or `0x` and hex digits); anything after them
/// is ignored, and a value without digits is 0.
fn profile_int(text: &str) -> u32 {
    let t = text.trim_start();
    let (negative, t) = match t.as_bytes().first() {
        Some(b'-') => (true, &t[1..]),
        Some(b'+') => (false, &t[1..]),
        _ => (false, t),
    };
    let (radix, digits) = match t.get(..2) {
        Some("0x" | "0X") => (16, &t[2..]),
        _ => (10, t),
    };
    let mut value: u32 = 0;
    for c in digits.chars().map_while(|c| c.to_digit(radix)) {
        value = value.wrapping_mul(radix).wrapping_add(c);
    }
    if negative {
        value.wrapping_neg()
    } else {
        value
    }
}

/// The integer value of `key` in `section`, `default` when the file,
/// section or key is missing.

pub extern "win64" fn GetPrivateProfileStringA(
    section: *const u8,
    key: *const u8,
    default: *const u8,
    buf: *mut u8,
    size: u32,
    file: *const u8,
) -> u32 {
    if buf.is_null() || size == 0 {
        return 0;
    }
    // SAFETY: Windows contract: NUL-terminated strings or null.
    let s = unsafe { path::ansi_to_wide(section) };
    let k = unsafe { path::ansi_to_wide(key) };
    let d = unsafe { path::ansi_to_wide(default) };
    let f = unsafe { path::ansi_to_wide(file) };
    let ptr = |v: &Option<Vec<u16>>| v.as_ref().map_or(core::ptr::null(), |w| w.as_ptr());
    let mut wide = alloc::vec![0u16; size as usize];
    let n = GetPrivateProfileStringW(ptr(&s), ptr(&k), ptr(&d), wide.as_mut_ptr(), size, ptr(&f)) as usize;
    let mut out = Vec::new();
    if s.is_none() || k.is_none() {
        // NUL-separated list (section names or keys).
        let mut start = 0usize;
        for i in 0..n {
            if wide[i] == 0 {
                if i > start {
                    let part = String::from_utf16_lossy(&wide[start..i]);
                    out.extend_from_slice(part.as_bytes());
                    out.push(0);
                }
                start = i + 1;
            }
        }
        if start < n {
            let part = String::from_utf16_lossy(&wide[start..n]);
            out.extend_from_slice(part.as_bytes());
            out.push(0);
        }
    } else {
        let text = String::from_utf16_lossy(&wide[..n]);
        out.extend_from_slice(text.as_bytes());
    }
    let cap = size as usize - 1;
    let take = out.len().min(cap);
    // SAFETY: caller's buffer of size bytes; take < size.
    unsafe {
        core::ptr::copy_nonoverlapping(out.as_ptr(), buf, take);
        *buf.add(take) = 0;
    }
    if take < out.len() {
        crate::teb::set_last_error(ERROR_MORE_DATA);
    }
    take as u32
}

fn win_ini() -> Vec<u16> {
    "win.ini".encode_utf16().chain(core::iter::once(0)).collect()
}

pub extern "win64" fn GetProfileStringW(
    section: *const u16,
    key: *const u16,
    default: *const u16,
    buf: *mut u16,
    size: u32,
) -> u32 {
    let file = win_ini();
    GetPrivateProfileStringW(section, key, default, buf, size, file.as_ptr())
}

pub extern "win64" fn GetProfileStringA(
    section: *const u8,
    key: *const u8,
    default: *const u8,
    buf: *mut u8,
    size: u32,
) -> u32 {
    let file: Vec<u16> = "win.ini".encode_utf16().chain(core::iter::once(0)).collect();
    let s = unsafe { path::ansi_to_wide(section) };
    let k = unsafe { path::ansi_to_wide(key) };
    let d = unsafe { path::ansi_to_wide(default) };
    let ptr = |v: &Option<Vec<u16>>| v.as_ref().map_or(core::ptr::null(), |w| w.as_ptr());
    if buf.is_null() || size == 0 {
        return 0;
    }
    let mut wide = alloc::vec![0u16; size as usize];
    let n = GetPrivateProfileStringW(ptr(&s), ptr(&k), ptr(&d), wide.as_mut_ptr(), size, file.as_ptr()) as usize;
    let text = String::from_utf16_lossy(&wide[..n]);
    let bytes = text.as_bytes();
    let take = bytes.len().min(size as usize - 1);
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, take);
        *buf.add(take) = 0;
    }
    if take < bytes.len() {
        crate::teb::set_last_error(ERROR_MORE_DATA);
    }
    take as u32
}

pub extern "win64" fn GetProfileIntW(section: *const u16, key: *const u16, default: i32) -> u32 {
    let file = win_ini();
    GetPrivateProfileIntW(section, key, default, file.as_ptr())
}

pub extern "win64" fn GetProfileIntA(section: *const u8, key: *const u8, default: i32) -> u32 {
    let file: Vec<u16> = "win.ini".encode_utf16().chain(core::iter::once(0)).collect();
    let s = unsafe { path::ansi_to_wide(section) };
    let k = unsafe { path::ansi_to_wide(key) };
    let ptr = |v: &Option<Vec<u16>>| v.as_ref().map_or(core::ptr::null(), |w| w.as_ptr());
    GetPrivateProfileIntW(ptr(&s), ptr(&k), default, file.as_ptr())
}

pub extern "win64" fn WriteProfileStringW(section: *const u16, key: *const u16, value: *const u16) -> i32 {
    let file = win_ini();
    WritePrivateProfileStringW(section, key, value, file.as_ptr())
}

pub extern "win64" fn WriteProfileStringA(section: *const u8, key: *const u8, value: *const u8) -> i32 {
    let file: Vec<u16> = "win.ini".encode_utf16().chain(core::iter::once(0)).collect();
    let s = unsafe { path::ansi_to_wide(section) };
    let k = unsafe { path::ansi_to_wide(key) };
    let v = unsafe { path::ansi_to_wide(value) };
    let ptr = |x: &Option<Vec<u16>>| x.as_ref().map_or(core::ptr::null(), |w| w.as_ptr());
    WritePrivateProfileStringW(ptr(&s), ptr(&k), ptr(&v), file.as_ptr())
}

pub extern "win64" fn GetProfileSectionW(section: *const u16, buf: *mut u16, size: u32) -> u32 {
    let file = win_ini();
    GetPrivateProfileSectionW(section, buf, size, file.as_ptr())
}

pub extern "win64" fn GetProfileSectionA(section: *const u8, buf: *mut u8, size: u32) -> u32 {
    const WIN_INI_A: &[u8] = b"win.ini\0";
    get_section_a(section, buf, size, WIN_INI_A.as_ptr(), false)
}

pub extern "win64" fn WriteProfileSectionW(section: *const u16, string: *const u16) -> i32 {
    let file = win_ini();
    WritePrivateProfileSectionW(section, string, file.as_ptr())
}

pub extern "win64" fn WriteProfileSectionA(section: *const u8, string: *const u8) -> i32 {
    let file: Vec<u16> = "win.ini".encode_utf16().chain(core::iter::once(0)).collect();
    let s = unsafe { path::ansi_to_wide(section) };
    let v = unsafe { path::ansi_to_wide(string) };
    let ptr = |x: &Option<Vec<u16>>| x.as_ref().map_or(core::ptr::null(), |w| w.as_ptr());
    WritePrivateProfileSectionW(ptr(&s), ptr(&v), file.as_ptr())
}

pub extern "win64" fn GetPrivateProfileIntW(
    section: *const u16,
    key: *const u16,
    default: i32,
    file: *const u16,
) -> u32 {
    // SAFETY: Windows contract: NUL-terminated strings or null.
    let (section, key, file) =
        unsafe { (path::wide_to_string(section), path::wide_to_string(key), path::wide_to_string(file)) };
    let (Some(section), Some(key), Some(file)) = (section, key, file) else { return default as u32 };
    let ini = file_path(&file).ok().and_then(|p| os_std::fs::read(&p).ok()).map(|b| parse(&b));
    let value = ini.as_ref().and_then(|ini| {
        find(ini, &section)
            .and_then(|e| e.iter().find(|(n, v)| v.is_some() && n.eq_ignore_ascii_case(&key)))
            .and_then(|(_, v)| v.clone())
    });
    match value {
        Some(v) => profile_int(unquote(&v)),
        None => default as u32,
    }
}

pub extern "win64" fn GetPrivateProfileIntA(section: *const u8, key: *const u8, default: i32, file: *const u8) -> u32 {
    let wide = |p: *const u8| -> Option<Vec<u16>> {
        // SAFETY: Windows contract: a NUL-terminated ANSI string or null.
        unsafe { path::ansi_to_string(p) }.map(|s| s.encode_utf16().chain(core::iter::once(0)).collect())
    };
    let (s, k, f) = (wide(section), wide(key), wide(file));
    let ptr = |v: &Option<Vec<u16>>| v.as_ref().map_or(core::ptr::null(), |v| v.as_ptr());
    GetPrivateProfileIntW(ptr(&s), ptr(&k), default, ptr(&f))
}

pub extern "win64" fn WritePrivateProfileStringW(
    section: *const u16,
    key: *const u16,
    value: *const u16,
    file: *const u16,
) -> i32 {
    // SAFETY: Windows contract: NUL-terminated strings or null.
    let (section, key, value, file) = unsafe {
        (
            path::wide_to_string(section),
            path::wide_to_string(key),
            path::wide_to_string(value),
            path::wide_to_string(file),
        )
    };
    let (Some(section), Some(file)) = (section, file) else { return fail(ERROR_INVALID_PARAMETER, 0) };
    let path = match file_path(&file) {
        Ok(p) => p,
        Err(e) => return fail(e, 0),
    };
    // Only a missing file starts empty: any other read error must not
    // let the write below replace a file whose entries were not read.
    let mut ini = match os_std::fs::read(&path) {
        Ok(b) => parse(&b),
        Err(e) if e.kind() == os_std::error::ErrorKind::NotFound => {
            Ini { sections: alloc::vec![(String::new(), Vec::new())], encoding: Encoding::Utf8 { bom: false } }
        }
        Err(e) if e.kind() == os_std::error::ErrorKind::PermissionDenied => return fail(ERROR_ACCESS_DENIED, 0),
        Err(_) => return fail(ERROR_FILE_NOT_FOUND, 0),
    };
    let at = ini.sections.iter().skip(1).position(|(n, _)| n.eq_ignore_ascii_case(&section)).map(|i| i + 1);
    match (key, at) {
        // No key: the whole section goes.
        (None, Some(i)) => {
            ini.sections.remove(i);
        }
        (None, None) => return 1,
        (Some(k), at) => {
            let i = at.unwrap_or_else(|| {
                ini.sections.push((section.clone(), Vec::new()));
                ini.sections.len() - 1
            });
            let entries = &mut ini.sections[i].1;
            let pos = entries.iter().position(|(n, v)| v.is_some() && n.eq_ignore_ascii_case(&k));
            match (value, pos) {
                (Some(v), Some(p)) => entries[p].1 = Some(v),
                (Some(v), None) => entries.push((k, Some(v))),
                (None, Some(p)) => {
                    entries.remove(p);
                }
                (None, None) => {}
            }
        }
    }
    match os_std::fs::write(&path, render(&ini)) {
        Ok(()) => 1,
        Err(_) => fail(ERROR_FILE_NOT_FOUND, 0),
    }
}

/// Reads a profile for editing; a missing file starts empty.
fn read_for_write(path: &str) -> Result<Ini, u32> {
    match os_std::fs::read(path) {
        Ok(b) => Ok(parse(&b)),
        Err(e) if e.kind() == os_std::error::ErrorKind::NotFound => {
            Ok(Ini { sections: alloc::vec![(String::new(), Vec::new())], encoding: Encoding::Utf8 { bom: false } })
        }
        Err(e) if e.kind() == os_std::error::ErrorKind::PermissionDenied => Err(ERROR_ACCESS_DENIED),
        Err(_) => Err(ERROR_FILE_NOT_FOUND),
    }
}

fn write_ini(path: &str, ini: &Ini) -> i32 {
    match os_std::fs::write(path, render(ini)) {
        Ok(()) => 1,
        Err(e) if e.kind() == os_std::error::ErrorKind::PermissionDenied => fail(ERROR_ACCESS_DENIED, 0),
        Err(_) => fail(ERROR_FILE_NOT_FOUND, 0),
    }
}

pub extern "win64" fn GetPrivateProfileSectionW(
    section: *const u16,
    buf: *mut u16,
    size: u32,
    file: *const u16,
) -> u32 {
    // SAFETY: Windows contract: NUL-terminated strings or null.
    let (section, file) = unsafe { (path::wide_to_string(section), path::wide_to_string(file)) };
    let Some(file) = file else { return fail(ERROR_INVALID_PARAMETER, 0) };
    let ini = file_path(&file).ok().and_then(|p| os_std::fs::read(&p).ok()).map(|b| parse(&b));
    let Some(ini) = ini else {
        crate::teb::set_last_error(ERROR_FILE_NOT_FOUND);
        return put(buf, size, &[], true);
    };
    let items: Vec<String> = section
        .as_deref()
        .and_then(|s| find(&ini, s))
        .map(|entries| entries.iter().filter_map(|(k, v)| v.as_ref().map(|v| alloc::format!("{k}={v}"))).collect())
        .unwrap_or_default();
    put(buf, size, &items, true)
}

pub extern "win64" fn GetPrivateProfileSectionNamesW(buf: *mut u16, size: u32, file: *const u16) -> u32 {
    // SAFETY: Windows contract: NUL-terminated strings or null.
    let file = unsafe { path::wide_to_string(file) };
    let Some(file) = file else { return fail(ERROR_INVALID_PARAMETER, 0) };
    let ini = file_path(&file).ok().and_then(|p| os_std::fs::read(&p).ok()).map(|b| parse(&b));
    let Some(ini) = ini else {
        crate::teb::set_last_error(ERROR_FILE_NOT_FOUND);
        return put(buf, size, &[], true);
    };
    let names: Vec<String> = ini.sections.iter().skip(1).map(|(n, _)| n.clone()).collect();
    put(buf, size, &names, true)
}

pub extern "win64" fn WritePrivateProfileSectionW(section: *const u16, string: *const u16, file: *const u16) -> i32 {
    // SAFETY: Windows contract: NUL-terminated strings or null.
    let (section, file) = unsafe { (path::wide_to_string(section), path::wide_to_string(file)) };
    let (Some(section), Some(file)) = (section, file) else { return fail(ERROR_INVALID_PARAMETER, 0) };
    let path = match file_path(&file) {
        Ok(p) => p,
        Err(e) => return fail(e, 0),
    };
    let mut ini = match read_for_write(&path) {
        Ok(i) => i,
        Err(e) => return fail(e, 0),
    };
    let at = ini.sections.iter().skip(1).position(|(n, _)| n.eq_ignore_ascii_case(&section)).map(|i| i + 1);
    if string.is_null() {
        if let Some(i) = at {
            ini.sections.remove(i);
        }
        return write_ini(&path, &ini);
    }
    let mut entries: Vec<(String, Option<String>)> = Vec::new();
    let mut p = string;
    // SAFETY: the caller passes a double-NUL-terminated list of entries.
    unsafe {
        while *p != 0 {
            let text = path::wide_to_string(p).unwrap_or_default();
            let trimmed = text.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                entries.push((String::from(k.trim()), Some(String::from(v.trim()))));
            } else if !trimmed.is_empty() {
                entries.push((String::from(trimmed), None));
            }
            let mut n = 0usize;
            while *p.add(n) != 0 {
                n += 1;
            }
            p = p.add(n + 1);
        }
    }
    match at {
        Some(i) => ini.sections[i].1 = entries,
        None => {
            ini.sections.push((section, entries));
        }
    }
    write_ini(&path, &ini)
}

fn hex_bytes(data: &[u8]) -> String {
    data.iter().map(|b| alloc::format!("{b:02x}")).collect()
}

fn unhex_bytes(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

pub extern "win64" fn WritePrivateProfileStructW(
    section: *const u16,
    key: *const u16,
    data: *const u8,
    size: u32,
    file: *const u16,
) -> i32 {
    // SAFETY: Windows contract: the pointers are the caller's.
    let (section, key, file) =
        unsafe { (path::wide_to_string(section), path::wide_to_string(key), path::wide_to_string(file)) };
    let (Some(section), Some(key), Some(file)) = (section, key, file) else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    if data.is_null() && size != 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: the caller's size bytes.
    let bytes =
        if size == 0 { Vec::new() } else { unsafe { core::slice::from_raw_parts(data, size as usize) }.to_vec() };
    let hex = hex_bytes(&bytes);
    let text: Vec<u16> = hex.encode_utf16().chain(core::iter::once(0)).collect();
    let s: Vec<u16> = section.encode_utf16().chain(core::iter::once(0)).collect();
    let k: Vec<u16> = key.encode_utf16().chain(core::iter::once(0)).collect();
    let f: Vec<u16> = file.encode_utf16().chain(core::iter::once(0)).collect();
    WritePrivateProfileStringW(s.as_ptr(), k.as_ptr(), text.as_ptr(), f.as_ptr())
}

pub extern "win64" fn GetPrivateProfileStructW(
    section: *const u16,
    key: *const u16,
    data: *mut u8,
    size: u32,
    file: *const u16,
) -> i32 {
    // SAFETY: Windows contract: the pointers are the caller's.
    let (section, key, file) =
        unsafe { (path::wide_to_string(section), path::wide_to_string(key), path::wide_to_string(file)) };
    let (Some(section), Some(key), Some(file)) = (section, key, file) else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    if data.is_null() && size != 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let ini = file_path(&file).ok().and_then(|p| os_std::fs::read(&p).ok()).map(|b| parse(&b));
    let Some(ini) = ini else {
        return fail(ERROR_FILE_NOT_FOUND, 0);
    };
    let Some(value) = find(&ini, &section)
        .and_then(|e| e.iter().find(|(n, v)| v.is_some() && n.eq_ignore_ascii_case(&key)))
        .and_then(|(_, v)| v.clone())
    else {
        crate::teb::set_last_error(ERROR_FILE_NOT_FOUND);
        return 0;
    };
    let Some(bytes) = unhex_bytes(unquote(&value)) else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    if bytes.len() != size as usize {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: the caller's buffer of size bytes.
    unsafe {
        if size != 0 {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), data, size as usize);
        }
    }
    1
}

pub extern "win64" fn WritePrivateProfileStringA(
    section: *const u8,
    key: *const u8,
    value: *const u8,
    file: *const u8,
) -> i32 {
    // SAFETY: Windows contract: NUL-terminated strings or null.
    let (s, k, v, f) = unsafe {
        (path::ansi_to_wide(section), path::ansi_to_wide(key), path::ansi_to_wide(value), path::ansi_to_wide(file))
    };
    let ptr = |x: &Option<Vec<u16>>| x.as_ref().map_or(core::ptr::null(), |w| w.as_ptr());
    WritePrivateProfileStringW(ptr(&s), ptr(&k), ptr(&v), ptr(&f))
}

pub extern "win64" fn WritePrivateProfileSectionA(section: *const u8, string: *const u8, file: *const u8) -> i32 {
    // SAFETY: Windows contract: NUL-terminated strings or null.
    let (s, f) = unsafe { (path::ansi_to_wide(section), path::ansi_to_wide(file)) };
    if string.is_null() {
        return WritePrivateProfileSectionW(
            s.as_ref().map_or(core::ptr::null(), |w| w.as_ptr()),
            core::ptr::null(),
            f.as_ref().map_or(core::ptr::null(), |w| w.as_ptr()),
        );
    }
    // Convert the double-NUL ANSI list to a double-NUL UTF-16 list.
    let mut wide: Vec<u16> = Vec::new();
    let mut p = string;
    // SAFETY: caller's double-NUL list.
    unsafe {
        loop {
            if *p == 0 {
                wide.push(0);
                if *p.add(1) == 0 {
                    break;
                }
                p = p.add(1);
                continue;
            }
            let text = path::ansi_to_string(p).unwrap_or_default();
            wide.extend(text.encode_utf16());
            wide.push(0);
            let mut n = 0usize;
            while *p.add(n) != 0 {
                n += 1;
            }
            p = p.add(n + 1);
        }
    }
    WritePrivateProfileSectionW(
        s.as_ref().map_or(core::ptr::null(), |w| w.as_ptr()),
        wide.as_ptr(),
        f.as_ref().map_or(core::ptr::null(), |w| w.as_ptr()),
    )
}

fn get_section_a(section: *const u8, buf: *mut u8, size: u32, file: *const u8, names: bool) -> u32 {
    if buf.is_null() || size == 0 {
        return 0;
    }
    let (s, f) = unsafe { (path::ansi_to_wide(section), path::ansi_to_wide(file)) };
    let sp = s.as_ref().map_or(core::ptr::null(), |w| w.as_ptr());
    let fp = f.as_ref().map_or(core::ptr::null(), |w| w.as_ptr());
    let mut w = alloc::vec![0u16; 65536];
    let n = if names {
        GetPrivateProfileSectionNamesW(w.as_mut_ptr(), w.len() as u32, fp)
    } else {
        GetPrivateProfileSectionW(sp, w.as_mut_ptr(), w.len() as u32, fp)
    } as usize;
    let text = String::from_utf16_lossy(&w[..n]);
    let bytes = text.as_bytes();
    let cap = size as usize;
    let take = bytes.len().min(cap - 1);
    // SAFETY: caller buffer of size bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, take);
        *buf.add(take) = 0;
    }
    take as u32
}

pub extern "win64" fn GetPrivateProfileSectionA(section: *const u8, buf: *mut u8, size: u32, file: *const u8) -> u32 {
    get_section_a(section, buf, size, file, false)
}

pub extern "win64" fn GetPrivateProfileSectionNamesA(buf: *mut u8, size: u32, file: *const u8) -> u32 {
    get_section_a(core::ptr::null(), buf, size, file, true)
}

pub extern "win64" fn WritePrivateProfileStructA(
    section: *const u8,
    key: *const u8,
    data: *const u8,
    size: u32,
    file: *const u8,
) -> i32 {
    let (s, k, f) = unsafe { (path::ansi_to_wide(section), path::ansi_to_wide(key), path::ansi_to_wide(file)) };
    let ptr = |x: &Option<Vec<u16>>| x.as_ref().map_or(core::ptr::null(), |w| w.as_ptr());
    WritePrivateProfileStructW(ptr(&s), ptr(&k), data, size, ptr(&f))
}

pub extern "win64" fn GetPrivateProfileStructA(
    section: *const u8,
    key: *const u8,
    data: *mut u8,
    size: u32,
    file: *const u8,
) -> i32 {
    let (s, k, f) = unsafe { (path::ansi_to_wide(section), path::ansi_to_wide(key), path::ansi_to_wide(file)) };
    let ptr = |x: &Option<Vec<u16>>| x.as_ref().map_or(core::ptr::null(), |w| w.as_ptr());
    GetPrivateProfileStructW(ptr(&s), ptr(&k), data, size, ptr(&f))
}

pub fn extra_exports() -> Vec<(&'static str, u64)> {
    export_table![
        GetPrivateProfileStringA,
        GetProfileStringW,
        GetProfileStringA,
        GetProfileIntW,
        GetProfileIntA,
        WriteProfileStringW,
        WriteProfileStringA,
        GetProfileSectionW,
        GetProfileSectionA,
        WriteProfileSectionW,
        WriteProfileSectionA,
        GetPrivateProfileSectionW,
        GetPrivateProfileSectionNamesW,
        WritePrivateProfileSectionW,
        GetPrivateProfileSectionA,
        GetPrivateProfileSectionNamesA,
        WritePrivateProfileSectionA,
        WritePrivateProfileStringA,
        WritePrivateProfileStructW,
        GetPrivateProfileStructW,
        WritePrivateProfileStructA,
        GetPrivateProfileStructA,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_render_roundtrip() {
        let ini = parse(b"[Setup]\r\nPath=C:\\Steam\r\nQuoted=\"C:\\Program Files\"\r\n; note\r\n");
        let entries = find(&ini, "setup").unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].0, "Path");
        assert_eq!(unquote(entries[1].1.as_deref().unwrap()), "C:\\Program Files");
        assert_eq!(unquote("\"x\""), "x");
        assert_eq!(unquote("'x'"), "x");
        let again = parse(&render(&ini));
        assert_eq!(again.sections.len(), ini.sections.len());
    }

    #[test]
    fn profile_int_prefix() {
        assert_eq!(profile_int("  -5x"), (-5i32) as u32);
        assert_eq!(profile_int("0x10zz"), 16);
        assert_eq!(profile_int("42"), 42);
        assert_eq!(profile_int("nope"), 0);
    }
}
