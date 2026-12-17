//! Credential Manager (CredRead/CredWrite/CredDelete/CredEnumerate/CredFree,
//! ANSI and Unicode forms) over a per-user file, $HOME/.fernt-credentials,
//! created with mode 0600 so only its owner can read it. Unlike Windows the
//! blobs are not encrypted with a user key; the file permission is their
//! only protection. Session-persistent credentials live in memory.
#![allow(non_snake_case)]
use crate::{error::*, kernel32::fail, path, teb};
use alloc::{collections::BTreeMap, format, string::String, vec::Vec};
use os_std::sync::Mutex;

const CRED_PERSIST_SESSION: u32 = 1;
const CRED_MAX_CREDENTIAL_BLOB_SIZE: u32 = 5 * 512;
const CRED_MAX_ATTRIBUTES: usize = 64;
const CRED_MAX_VALUE_SIZE: usize = 2560;
const CRED_PRESERVE_CREDENTIAL_BLOB: u32 = 1;
const CRED_ENUMERATE_ALL_CREDENTIALS: u32 = 1;

#[derive(Clone)]
struct CredAttr {
    keyword: String,
    flags: u32,
    value: Vec<u8>,
}

#[derive(Clone)]
struct Cred {
    flags: u32,
    kind: u32,
    target: String,
    user: String,
    comment: String,
    persist: u32,
    blob: Vec<u8>,
    written: u64,
    alias: String,
    attrs: Vec<CredAttr>,
}

/// Session credentials; the persistent ones are read from the file.
static SESSION: Mutex<Vec<Cred>> = Mutex::new(Vec::new());
/// Multi-block allocations returned by CredEnumerate: array -> credentials.
static ENUMERATIONS: Mutex<BTreeMap<u64, Vec<u64>>> = Mutex::new(BTreeMap::new());

fn file() -> String {
    let home = os_std::env::var("HOME").unwrap_or_else(|_| String::from("/Users/user"));
    format!("{}/.fernt-credentials", home.trim_end_matches('/'))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

fn encode_attrs(attrs: &[CredAttr]) -> String {
    attrs
        .iter()
        .map(|a| format!("{}:{}:{}", hex(a.keyword.as_bytes()), a.flags, hex(&a.value)))
        .collect::<Vec<_>>()
        .join(",")
}

fn decode_attrs(s: &str) -> Vec<CredAttr> {
    if s.is_empty() {
        return Vec::new();
    }
    s.split(',')
        .filter_map(|a| {
            let mut f = a.split(':');
            let keyword = unhex(f.next()?).and_then(|b| String::from_utf8(b).ok())?;
            let flags = f.next()?.parse().ok()?;
            let value = unhex(f.next()?)?;
            Some(CredAttr { keyword, flags, value })
        })
        .collect()
}

fn load() -> Vec<Cred> {
    let Ok(mut text) = os_std::fs::read_to_string(file()) else { return Vec::new() };
    let s = |h: &str| unhex(h).and_then(|b| String::from_utf8(b).ok());
    let creds = text
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            let [kind, target, user, comment, persist, blob, written, rest @ ..] = f.as_slice() else { return None };
            let alias = rest.first().copied().map(s).unwrap_or_else(|| Some(String::new()))?;
            let flags = rest.get(1).and_then(|v| v.parse().ok()).unwrap_or(0);
            let attrs = rest.get(2).map(|v| decode_attrs(v)).unwrap_or_default();
            Some(Cred {
                flags,
                kind: kind.parse().ok()?,
                target: s(target)?,
                user: s(user)?,
                comment: s(comment)?,
                persist: persist.parse().ok()?,
                blob: unhex(blob)?,
                written: written.parse().ok()?,
                alias,
                attrs,
            })
        })
        .collect();
    crate::bcrypt::zeroize(unsafe { text.as_mut_vec() });
    creds
}

fn store(all: &[Cred]) -> Result<(), u32> {
    let mut text = String::new();
    for c in all {
        text.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            c.kind,
            hex(c.target.as_bytes()),
            hex(c.user.as_bytes()),
            hex(c.comment.as_bytes()),
            c.persist,
            hex(&c.blob),
            c.written,
            hex(c.alias.as_bytes()),
            c.flags,
            encode_attrs(&c.attrs),
        ));
    }
    let name = file();
    let tmp = format!("{name}.{}.tmp", crate::kernel32::pid());
    let fd = os_sys::open(&tmp, fernt_abi::OPEN_WRITE | fernt_abi::OPEN_CREATE | fernt_abi::OPEN_TRUNCATE, 0o600)
        .map_err(errno_to_win32)?;
    let r = os_sys::write(fd, text.as_bytes()).map(|_| ()).and_then(|()| os_sys::fsync(fd));
    let _ = os_sys::close(fd);
    crate::bcrypt::zeroize(unsafe { text.as_mut_vec() });
    if let Err(e) = r {
        let _ = os_sys::unlink(&tmp);
        return Err(errno_to_win32(e));
    }
    os_sys::rename(&tmp, &name).map_err(errno_to_win32)
}

fn find(target: &str, kind: u32) -> Option<Cred> {
    let same = |c: &&Cred| c.kind == kind && c.target.eq_ignore_ascii_case(target);
    SESSION.lock().unwrap().iter().find(same).cloned().or_else(|| load().iter().find(same).cloned()).or_else(|| {
        let by_alias = |c: &&Cred| c.kind == kind && c.alias.eq_ignore_ascii_case(target);
        SESSION.lock().unwrap().iter().find(by_alias).cloned().or_else(|| load().iter().find(by_alias).cloned())
    })
}

/// CREDENTIALA/W (80 bytes): Flags, Type, TargetName, Comment, LastWritten,
/// CredentialBlobSize, CredentialBlob, Persist, AttributeCount,
/// Attributes, TargetAlias, UserName.
unsafe fn string_at(p: u64, wide: bool) -> String {
    if p == 0 {
        return String::new();
    }
    // SAFETY: the caller's NUL-terminated string.
    unsafe {
        if wide {
            path::wide_to_string(p as *const u16).unwrap_or_default()
        } else {
            path::ansi_to_string(p as *const u8).unwrap_or_default()
        }
    }
}

unsafe fn read_cred(p: u64, wide: bool) -> Option<Cred> {
    // SAFETY: the caller's CREDENTIALA/W structure and its buffers.
    unsafe {
        let blob_len: u32 = teb::get(p, 32);
        let blob_p: u64 = teb::get(p, 40);
        if blob_len > CRED_MAX_CREDENTIAL_BLOB_SIZE || (blob_len > 0 && blob_p == 0) {
            return None;
        }
        let target_p: u64 = teb::get(p, 8);
        if target_p == 0 {
            return None;
        }
        let target = string_at(target_p, wide);
        let count = teb::get::<u32>(p, 52) as usize;
        let attrs_p: u64 = teb::get(p, 56);
        if count > CRED_MAX_ATTRIBUTES || (count > 0 && attrs_p == 0) {
            return None;
        }
        let mut attrs = Vec::with_capacity(count);
        for i in 0..count {
            let a = attrs_p + 24 * i as u64;
            let keyword = string_at(teb::get::<u64>(a, 0), wide);
            if keyword.is_empty() {
                return None;
            }
            let flags = teb::get::<u32>(a, 8);
            let size = teb::get::<u32>(a, 12) as usize;
            let value_p = teb::get::<u64>(a, 16);
            if size > CRED_MAX_VALUE_SIZE || (size > 0 && value_p == 0) {
                return None;
            }
            let value =
                if size == 0 { Vec::new() } else { core::slice::from_raw_parts(value_p as *const u8, size).to_vec() };
            attrs.push(CredAttr { keyword, flags, value });
        }
        Some(Cred {
            flags: teb::get(p, 0),
            kind: teb::get(p, 4),
            target,
            comment: string_at(teb::get::<u64>(p, 16), wide),
            written: crate::sysext::now_filetime(),
            blob: if blob_len == 0 {
                Vec::new()
            } else {
                core::slice::from_raw_parts(blob_p as *const u8, blob_len as usize).to_vec()
            },
            persist: teb::get(p, 48),
            user: string_at(teb::get::<u64>(p, 72), wide),
            alias: string_at(teb::get::<u64>(p, 64), wide),
            attrs,
        })
    }
}

fn append_aligned(bytes: &mut Vec<u8>, data: &[u8]) -> usize {
    while !bytes.len().is_multiple_of(8) {
        bytes.push(0);
    }
    let at = bytes.len();
    bytes.extend_from_slice(data);
    at
}

fn encode_str(s: &str, wide: bool) -> Vec<u8> {
    if wide {
        s.encode_utf16().chain(core::iter::once(0)).flat_map(u16::to_le_bytes).collect()
    } else {
        let mut v = s.as_bytes().to_vec();
        v.push(0);
        v
    }
}

/// One heap block: the CREDENTIAL block, then the target, comment, alias,
/// user name, attributes and blob it points to (freed by CredFree).
fn build_cred(c: &Cred, wide: bool) -> Option<u64> {
    let mut b = alloc::vec![0u8; 80];
    let mut fixups: Vec<(usize, usize)> = Vec::new();
    let add_string = |b: &mut Vec<u8>, fixups: &mut Vec<(usize, usize)>, field: usize, s: &str, force: bool| {
        if s.is_empty() && !force {
            return;
        }
        let off = append_aligned(b, &encode_str(s, wide));
        fixups.push((field, off));
    };
    add_string(&mut b, &mut fixups, 8, &c.target, true);
    add_string(&mut b, &mut fixups, 16, &c.comment, false);
    add_string(&mut b, &mut fixups, 64, &c.alias, false);
    add_string(&mut b, &mut fixups, 72, &c.user, false);
    if !c.attrs.is_empty() {
        while !b.len().is_multiple_of(8) {
            b.push(0);
        }
        let arr = b.len();
        b.resize(arr + 24 * c.attrs.len(), 0);
        fixups.push((56, arr));
        for (i, a) in c.attrs.iter().enumerate() {
            let e = arr + 24 * i;
            let off = append_aligned(&mut b, &encode_str(&a.keyword, wide));
            fixups.push((e, off));
            b[e + 8..e + 12].copy_from_slice(&a.flags.to_le_bytes());
            b[e + 12..e + 16].copy_from_slice(&(a.value.len() as u32).to_le_bytes());
            if !a.value.is_empty() {
                let voff = append_aligned(&mut b, &a.value);
                fixups.push((e + 16, voff));
            }
        }
    }
    if !c.blob.is_empty() {
        let off = append_aligned(&mut b, &c.blob);
        fixups.push((40, off));
    }
    b[0..4].copy_from_slice(&c.flags.to_le_bytes());
    b[4..8].copy_from_slice(&c.kind.to_le_bytes());
    b[24..32].copy_from_slice(&c.written.to_le_bytes());
    b[32..36].copy_from_slice(&(c.blob.len() as u32).to_le_bytes());
    b[48..52].copy_from_slice(&c.persist.to_le_bytes());
    b[52..56].copy_from_slice(&(c.attrs.len() as u32).to_le_bytes());
    let p = crate::kernel32::heap_alloc(b.len(), true)?;
    for (at, target) in fixups {
        b[at..at + 8].copy_from_slice(&(p + target as u64).to_le_bytes());
    }
    // SAFETY: a fresh heap block of b.len() bytes; b is the same size.
    unsafe { core::ptr::copy_nonoverlapping(b.as_ptr(), p as *mut u8, b.len()) };
    Some(p)
}

fn write_cred(write_flags: u32, mut c: Cred) -> Result<(), u32> {
    if write_flags & !CRED_PRESERVE_CREDENTIAL_BLOB != 0 {
        return Err(ERROR_INVALID_PARAMETER);
    }
    if !(1..=6).contains(&c.kind) || !(1..=3).contains(&c.persist) || c.target.is_empty() {
        return Err(ERROR_INVALID_PARAMETER);
    }
    if c.attrs.len() > CRED_MAX_ATTRIBUTES {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let preserve = write_flags & CRED_PRESERVE_CREDENTIAL_BLOB != 0 && c.blob.is_empty();
    if preserve {
        if let Some(old) = find(&c.target, c.kind) {
            c.blob = old.blob;
        }
    }
    c.flags &= !CRED_PRESERVE_CREDENTIAL_BLOB;
    let same = |x: &Cred| x.kind == c.kind && x.target.eq_ignore_ascii_case(&c.target);
    if c.persist == CRED_PERSIST_SESSION {
        let mut s = SESSION.lock().unwrap();
        s.retain(|x| !same(x));
        s.push(c);
        return Ok(());
    }
    let mut all = load();
    all.retain(|x| !same(x));
    all.push(c);
    store(&all)
}

extern "win64" fn CredWriteA(cred: *const u8, flags: u32) -> i32 {
    if cred.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: the caller's CREDENTIALA.
    let Some(c) = (unsafe { read_cred(cred as u64, false) }) else { return fail(ERROR_INVALID_PARAMETER, 0) };
    match write_cred(flags, c) {
        Ok(()) => 1,
        Err(e) => fail(e, 0),
    }
}

extern "win64" fn CredWriteW(cred: *const u8, flags: u32) -> i32 {
    if cred.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: the caller's CREDENTIALW.
    let Some(c) = (unsafe { read_cred(cred as u64, true) }) else { return fail(ERROR_INVALID_PARAMETER, 0) };
    match write_cred(flags, c) {
        Ok(()) => 1,
        Err(e) => fail(e, 0),
    }
}

extern "win64" fn CredReadA(target: *const u8, kind: u32, flags: u32, out: *mut u64) -> i32 {
    if out.is_null() || flags != 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: a NUL-terminated target name.
    let Some(t) = (unsafe { path::ansi_to_string(target) }) else { return fail(ERROR_INVALID_PARAMETER, 0) };
    let Some(c) = find(&t, kind) else { return fail(ERROR_NOT_FOUND, 0) };
    let Some(p) = build_cred(&c, false) else { return fail(ERROR_NOT_ENOUGH_MEMORY, 0) };
    // SAFETY: the caller's out pointer.
    unsafe { *out = p };
    1
}

extern "win64" fn CredReadW(target: *const u16, kind: u32, flags: u32, out: *mut u64) -> i32 {
    if out.is_null() || flags != 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: a NUL-terminated target name.
    let Some(t) = (unsafe { path::wide_to_string(target) }) else { return fail(ERROR_INVALID_PARAMETER, 0) };
    let Some(c) = find(&t, kind) else { return fail(ERROR_NOT_FOUND, 0) };
    let Some(p) = build_cred(&c, true) else { return fail(ERROR_NOT_ENOUGH_MEMORY, 0) };
    // SAFETY: the caller's out pointer.
    unsafe { *out = p };
    1
}

fn delete_cred(t: &str, kind: u32) -> Result<(), u32> {
    let same = |x: &Cred| x.kind == kind && (x.target.eq_ignore_ascii_case(t) || x.alias.eq_ignore_ascii_case(t));
    let mut s = SESSION.lock().unwrap();
    let before = s.len();
    s.retain(|x| !same(x));
    if s.len() != before {
        return Ok(());
    }
    drop(s);
    let mut all = load();
    let before = all.len();
    all.retain(|x| !same(x));
    if all.len() == before {
        return Err(ERROR_NOT_FOUND);
    }
    store(&all)
}

extern "win64" fn CredDeleteA(target: *const u8, kind: u32, flags: u32) -> i32 {
    if flags != 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: a NUL-terminated target name.
    let Some(t) = (unsafe { path::ansi_to_string(target) }) else { return fail(ERROR_INVALID_PARAMETER, 0) };
    match delete_cred(&t, kind) {
        Ok(()) => 1,
        Err(e) => fail(e, 0),
    }
}

extern "win64" fn CredDeleteW(target: *const u16, kind: u32, flags: u32) -> i32 {
    if flags != 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: a NUL-terminated target name.
    let Some(t) = (unsafe { path::wide_to_string(target) }) else { return fail(ERROR_INVALID_PARAMETER, 0) };
    match delete_cred(&t, kind) {
        Ok(()) => 1,
        Err(e) => fail(e, 0),
    }
}

fn matches_filter(target: &str, filter: Option<&str>) -> bool {
    match filter {
        None => true,
        Some(f) => match f.strip_suffix('*') {
            Some(prefix) => target.to_lowercase().starts_with(&prefix.to_lowercase()),
            None => target.eq_ignore_ascii_case(f),
        },
    }
}

fn enumerate_creds(filter: Option<&str>) -> Vec<Cred> {
    let mut all = SESSION.lock().unwrap().clone();
    for c in load() {
        if !all.iter().any(|x| x.kind == c.kind && x.target.eq_ignore_ascii_case(&c.target)) {
            all.push(c);
        }
    }
    all.retain(|c| matches_filter(&c.target, filter));
    all
}

fn enumerate_common(filter: Option<&str>, flags: u32, count: *mut u32, out: *mut u64, wide: bool) -> i32 {
    if count.is_null() || out.is_null() || flags & !CRED_ENUMERATE_ALL_CREDENTIALS != 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let creds = enumerate_creds(filter);
    if creds.is_empty() {
        // SAFETY: the caller's out pointers.
        unsafe {
            *count = 0;
            *out = 0;
        }
        return 1;
    }
    let Some(array) = crate::kernel32::heap_alloc(creds.len() * 8, true) else {
        return fail(ERROR_NOT_ENOUGH_MEMORY, 0);
    };
    let mut blocks = Vec::with_capacity(creds.len());
    for (i, c) in creds.iter().enumerate() {
        let Some(p) = build_cred(c, wide) else {
            for b in blocks {
                crate::kernel32::heap_free(b);
            }
            crate::kernel32::heap_free(array);
            return fail(ERROR_NOT_ENOUGH_MEMORY, 0);
        };
        blocks.push(p);
        // SAFETY: fresh array of creds.len() pointers.
        unsafe { *((array + 8 * i as u64) as *mut u64) = p };
    }
    ENUMERATIONS.lock().unwrap().insert(array, blocks);
    // SAFETY: the caller's out pointers.
    unsafe {
        *count = creds.len() as u32;
        *out = array;
    }
    1
}

extern "win64" fn CredEnumerateW(filter: *const u16, flags: u32, count: *mut u32, out: *mut u64) -> i32 {
    // SAFETY: NULL or a NUL-terminated filter.
    let filter = if filter.is_null() { None } else { unsafe { path::wide_to_string(filter) } };
    enumerate_common(filter.as_deref(), flags, count, out, true)
}

extern "win64" fn CredEnumerateA(filter: *const u8, flags: u32, count: *mut u32, out: *mut u64) -> i32 {
    // SAFETY: NULL or a NUL-terminated filter.
    let filter = if filter.is_null() { None } else { unsafe { path::ansi_to_string(filter) } };
    enumerate_common(filter.as_deref(), flags, count, out, false)
}

extern "win64" fn CredFree(p: u64) {
    if p == 0 {
        return;
    }
    let removed = ENUMERATIONS.lock().unwrap().remove(&p);
    if let Some(children) = removed {
        for child in children {
            crate::kernel32::heap_free(child);
        }
        crate::kernel32::heap_free(p);
        return;
    }
    // A credential freed separately from its enumeration: forget it in the
    // owning list so freeing the array later does not free it twice.
    {
        let mut map = ENUMERATIONS.lock().unwrap();
        for list in map.values_mut() {
            if let Some(i) = list.iter().position(|&c| c == p) {
                list.remove(i);
                break;
            }
        }
    }
    crate::kernel32::heap_free(p);
}

// ---- credential protection and lookup ----------------------------------------------------------

const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_INVALID_DATA: u32 = 13;
const ERROR_NOT_CAPABLE: u32 = 775;
const CRED_PROTECTION_USER: u32 = 1;
const CRED_PROTECTION_UNPROTECTED: u32 = 0;
const CRED_TYPE_GENERIC: u32 = 1;
const PROTECT_PREFIX: &str = "FERNTPROT1:";
const PROTECT_ENTROPY: &[u8] = b"fernt-credprotect-v1";

fn b64_encode(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for k in 0..4 {
            if k <= c.len() {
                out.push(T[(n >> (18 - 6 * k) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn b64_value(c: u8) -> Option<u32> {
    Some(match c {
        b'A'..=b'Z' => c - b'A' as u8,
        b'a'..=b'z' => c - b'a' as u8 + 26,
        b'0'..=b'9' => c - b'0' as u8 + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    } as u32)
}

fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if bytes.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::new();
    for c in bytes.chunks(4) {
        let a = b64_value(c[0])?;
        let b = b64_value(c[1])?;
        out.push((a << 2 | b >> 4) as u8);
        if c[2] != b'=' {
            let cv = b64_value(c[2])?;
            out.push((b << 4 | cv >> 2) as u8);
            if c[3] != b'=' {
                out.push((cv << 6 | b64_value(c[3])?) as u8);
            }
        } else if c[3] != b'=' {
            return None;
        }
    }
    Some(out)
}

fn protect_text(plain: &mut Vec<u8>) -> Result<String, u32> {
    while plain.last() == Some(&0) {
        plain.pop();
    }
    let blob = crate::crypt32::protect_bytes(plain, &[], PROTECT_ENTROPY, false)?;
    Ok(format!("{PROTECT_PREFIX}{}", b64_encode(&blob)))
}

fn unprotect_text(text: &str, wide: bool) -> Result<Vec<u8>, u32> {
    let Some(rest) = text.strip_prefix(PROTECT_PREFIX) else { return Err(ERROR_INVALID_DATA) };
    let Some(blob) = b64_decode(rest) else { return Err(ERROR_INVALID_DATA) };
    let (plain, _) = crate::crypt32::unprotect_bytes(&blob, PROTECT_ENTROPY).map_err(|_| ERROR_NOT_CAPABLE)?;
    if wide && plain.len() % 2 != 0 {
        return Err(ERROR_INVALID_DATA);
    }
    Ok(plain)
}

/// CredProtectW: encrypts `cchCredentials` Unicode characters with the
/// user's DPAPI key into a NUL-terminated base64-protected string.
extern "win64" fn CredProtectW(
    _as_self: i32,
    creds: *const u16,
    cch: u32,
    out: *mut u16,
    max_chars: *mut u32,
    protection: *mut u32,
) -> i32 {
    if creds.is_null() || max_chars.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: caller's cch Unicode characters.
    let units = if cch == 0 { &[][..] } else { unsafe { core::slice::from_raw_parts(creds, cch as usize) } };
    let mut plain: Vec<u8> = units.iter().flat_map(|u| u.to_le_bytes()).collect();
    let text = match protect_text(&mut plain) {
        Ok(t) => t,
        Err(e) => {
            crate::bcrypt::zeroize(&mut plain);
            return fail(e, 0);
        }
    };
    crate::bcrypt::zeroize(&mut plain);
    let out_units: Vec<u16> = text.encode_utf16().chain(core::iter::once(0)).collect();
    let needed = out_units.len() as u32;
    if !protection.is_null() {
        // SAFETY: caller's CRED_PROTECTION_TYPE pointer.
        unsafe { *protection = CRED_PROTECTION_USER };
    }
    // SAFETY: caller's size pointer and optional output buffer.
    unsafe {
        if out.is_null() || *max_chars < needed {
            *max_chars = needed;
            return fail(ERROR_INSUFFICIENT_BUFFER, 0);
        }
        core::ptr::copy_nonoverlapping(out_units.as_ptr(), out, out_units.len());
        *max_chars = needed;
    }
    1
}

extern "win64" fn CredProtectA(
    _as_self: i32,
    creds: *const u8,
    cch: u32,
    out: *mut u8,
    max_chars: *mut u32,
    protection: *mut u32,
) -> i32 {
    if creds.is_null() || max_chars.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: caller's cch bytes.
    let mut plain =
        if cch == 0 { Vec::new() } else { unsafe { core::slice::from_raw_parts(creds, cch as usize).to_vec() } };
    let text = match protect_text(&mut plain) {
        Ok(t) => t,
        Err(e) => {
            crate::bcrypt::zeroize(&mut plain);
            return fail(e, 0);
        }
    };
    crate::bcrypt::zeroize(&mut plain);
    let bytes = text.as_bytes();
    let needed = bytes.len() as u32 + 1;
    if !protection.is_null() {
        // SAFETY: caller's CRED_PROTECTION_TYPE pointer.
        unsafe { *protection = CRED_PROTECTION_USER };
    }
    // SAFETY: caller's size pointer and optional output buffer.
    unsafe {
        if out.is_null() || *max_chars < needed {
            *max_chars = needed;
            return fail(ERROR_INSUFFICIENT_BUFFER, 0);
        }
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len());
        *out.add(bytes.len()) = 0;
        *max_chars = needed;
    }
    1
}

extern "win64" fn CredUnprotectW(
    _as_self: i32,
    creds: *const u16,
    cch: u32,
    out: *mut u16,
    max_chars: *mut u32,
) -> i32 {
    if creds.is_null() || max_chars.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: caller's cch Unicode characters.
    let units = if cch == 0 { &[][..] } else { unsafe { core::slice::from_raw_parts(creds, cch as usize) } };
    let units: Vec<u16> = units.iter().copied().take_while(|&u| u != 0).collect();
    let text = String::from_utf16_lossy(&units);
    let plain = match unprotect_text(&text, true) {
        Ok(p) => p,
        Err(e) => return fail(e, 0),
    };
    let out_units: Vec<u16> = plain.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
    let needed = out_units.len() as u32 + 1;
    // SAFETY: caller's size pointer and optional output buffer.
    unsafe {
        if out.is_null() || *max_chars < needed {
            *max_chars = needed;
            return fail(ERROR_INSUFFICIENT_BUFFER, 0);
        }
        core::ptr::copy_nonoverlapping(out_units.as_ptr(), out, out_units.len());
        *out.add(out_units.len()) = 0;
        *max_chars = needed;
    }
    1
}

extern "win64" fn CredUnprotectA(_as_self: i32, creds: *const u8, cch: u32, out: *mut u8, max_chars: *mut u32) -> i32 {
    if creds.is_null() || max_chars.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: caller's cch bytes.
    let bytes = if cch == 0 { &[][..] } else { unsafe { core::slice::from_raw_parts(creds, cch as usize) } };
    let bytes: Vec<u8> = bytes.iter().copied().take_while(|&b| b != 0).collect();
    let text = String::from_utf8_lossy(&bytes);
    let plain = match unprotect_text(&text, false) {
        Ok(p) => p,
        Err(e) => return fail(e, 0),
    };
    let needed = plain.len() as u32 + 1;
    // SAFETY: caller's size pointer and optional output buffer.
    unsafe {
        if out.is_null() || *max_chars < needed {
            *max_chars = needed;
            return fail(ERROR_INSUFFICIENT_BUFFER, 0);
        }
        core::ptr::copy_nonoverlapping(plain.as_ptr(), out, plain.len());
        *out.add(plain.len()) = 0;
        *max_chars = needed;
    }
    1
}

extern "win64" fn CredIsProtectedW(creds: *const u16, protection: *mut u32) -> i32 {
    if creds.is_null() || protection.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: NUL-terminated string.
    let text = unsafe { path::wide_to_string(creds) }.unwrap_or_default();
    let ty = if text.starts_with(PROTECT_PREFIX) { CRED_PROTECTION_USER } else { CRED_PROTECTION_UNPROTECTED };
    // SAFETY: caller's out pointer.
    unsafe { *protection = ty };
    1
}

extern "win64" fn CredIsProtectedA(creds: *const u8, protection: *mut u32) -> i32 {
    if creds.is_null() || protection.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: NUL-terminated string.
    let text = unsafe { path::ansi_to_string(creds) }.unwrap_or_default();
    let ty = if text.starts_with(PROTECT_PREFIX) { CRED_PROTECTION_USER } else { CRED_PROTECTION_UNPROTECTED };
    // SAFETY: caller's out pointer.
    unsafe { *protection = ty };
    1
}

/// Matches a credential target pattern against a target resource name.
fn target_score(pattern: &str, target: &str) -> Option<usize> {
    let p: Vec<char> = pattern.chars().map(|c| c.to_ascii_lowercase()).collect();
    let t: Vec<char> = target.chars().map(|c| c.to_ascii_lowercase()).collect();
    let mut dp = alloc::vec![false; t.len() + 1];
    dp[0] = true;
    for &pc in &p {
        if pc == '*' {
            for j in 1..=t.len() {
                dp[j] = dp[j] || dp[j - 1];
            }
        } else if pc == '?' {
            for j in (1..=t.len()).rev() {
                dp[j] = dp[j - 1];
            }
            dp[0] = false;
        } else {
            for j in (1..=t.len()).rev() {
                dp[j] = dp[j - 1] && t[j - 1] == pc;
            }
            dp[0] = false;
        }
    }
    if !dp[t.len()] {
        return None;
    }
    let literals = p.iter().filter(|&&c| c != '*' && c != '?').count();
    let exact = !p.iter().any(|&c| c == '*' || c == '?');
    Some(literals + if exact { 1_000_000 } else { 0 })
}

fn find_best(target: &str, kind: u32, wide: bool, out: *mut u64) -> i32 {
    if out.is_null() || kind != CRED_TYPE_GENERIC {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let creds = enumerate_creds(None);
    let mut best: Option<(usize, usize)> = None;
    for (i, c) in creds.iter().enumerate() {
        if c.kind != kind {
            continue;
        }
        let score = target_score(&c.target, target)
            .or_else(|| (c.alias != c.target).then(|| target_score(&c.alias, target)).flatten());
        if let Some(score) = score {
            if best.is_none_or(|(_, s)| score > s) {
                best = Some((i, score));
            }
        }
    }
    let Some((index, _)) = best else { return fail(ERROR_NOT_FOUND, 0) };
    match build_cred(&creds[index], wide) {
        Some(p) => {
            // SAFETY: caller's out pointer.
            unsafe { *out = p };
            1
        }
        None => fail(ERROR_NOT_ENOUGH_MEMORY, 0),
    }
}

extern "win64" fn CredFindBestCredentialW(target: *const u16, kind: u32, flags: u32, out: *mut u64) -> i32 {
    if flags != 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: NUL-terminated target name.
    let Some(target) = (unsafe { path::wide_to_string(target) }) else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    find_best(&target, kind, true, out)
}

extern "win64" fn CredFindBestCredentialA(target: *const u8, kind: u32, flags: u32, out: *mut u64) -> i32 {
    if flags != 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: NUL-terminated target name.
    let Some(target) = (unsafe { path::ansi_to_string(target) }) else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    find_best(&target, kind, false, out)
}

pub fn exports() -> Vec<(&'static str, u64)> {
    export_table![
        CredWriteA,
        CredWriteW,
        CredReadA,
        CredReadW,
        CredDeleteA,
        CredDeleteW,
        CredEnumerateA,
        CredEnumerateW,
        CredFindBestCredentialA,
        CredFindBestCredentialW,
        CredProtectA,
        CredProtectW,
        CredUnprotectA,
        CredUnprotectW,
        CredIsProtectedA,
        CredIsProtectedW,
        CredFree
    ]
}
