//! National language support for FerNT's one locale. FerNT has no locale
//! database: the system and user locale is English (United States), LCID
//! 0x0409, consistent with its US keyboard layout, and every code page is
//! UTF-8 (GetACP/GetOEMCP report 65001). Other locale names fail.
//!
//! String comparison and sort keys order by case-folded Unicode scalar
//! values, then lower case before upper case. That is a deterministic
//! linguistic-style order, not Windows' full sorting tables; flags that
//! need those tables (ignoring accents, digits as numbers, kana) fail with
//! ERROR_NOT_SUPPORTED. Character types come from Unicode properties.
#![allow(non_snake_case)]
use crate::{
    error::*,
    kernel32::{self, fail},
    path,
};
use alloc::{string::String, vec::Vec};
use core::cmp::Ordering;

const ERROR_INVALID_FLAGS: u32 = 1004;
const LCID_EN_US: u32 = 0x0409;
const LCID_INVARIANT: u32 = 0x007F;

/// The locale a name denotes: Some(true) for en-US, Some(false) for the
/// invariant locale.
pub(crate) fn locale(name: *const u16) -> Option<bool> {
    // SAFETY: NULL or a NUL-terminated name.
    match unsafe { path::wide_to_string(name) } {
        None => Some(true), // LOCALE_NAME_USER_DEFAULT
        Some(n) if n.is_empty() => Some(false),
        Some(n) if n.eq_ignore_ascii_case("en-US") || n.eq_ignore_ascii_case("en") || n == "!x-sys-default-locale" => {
            Some(true)
        }
        Some(_) => None,
    }
}

fn units(s: *const u16, n: i32) -> Option<Vec<u16>> {
    if s.is_null() {
        return None;
    }
    let len = if n < 0 {
        let mut i = 0;
        // SAFETY: a NUL-terminated string.
        while unsafe { *s.add(i) } != 0 {
            i += 1;
        }
        i
    } else {
        n as usize
    };
    // SAFETY: `len` units of the caller's string.
    Some(unsafe { core::slice::from_raw_parts(s, len) }.to_vec())
}

fn chars(u: &[u16]) -> Vec<char> {
    char::decode_utf16(u.iter().copied()).map(|c| c.unwrap_or('\u{FFFD}')).collect()
}

fn fold(c: char) -> char {
    let mut l = c.to_lowercase();
    match (l.next(), l.next()) {
        (Some(x), None) => x,
        _ => c,
    }
}

const NORM_IGNORECASE: u32 = 0x1;
const LINGUISTIC_IGNORECASE: u32 = 0x10;
const SORT_STRINGSORT: u32 = 0x1000;
const NORM_LINGUISTIC_CASING: u32 = 0x0800_0000;
const NORM_IGNORENONSPACE: u32 = 0x2;
const NORM_IGNORESYMBOLS: u32 = 0x4;
const SORT_DIGITSASNUMBERS: u32 = 0x8;
const LINGUISTIC_IGNOREDIACRITIC: u32 = 0x20;
const NORM_IGNOREKANATYPE: u32 = 0x10000;
const NORM_IGNOREWIDTH: u32 = 0x20000;

fn width_fold(c: char) -> char {
    match c as u32 {
        0x3000 => ' ',
        v @ 0xFF01..=0xFF5E => char::from_u32(v - 0xFF01 + 0x21).unwrap_or(c),
        _ => c,
    }
}

fn width_expand(c: char) -> char {
    match c as u32 {
        0x20 => '\u{3000}',
        v @ 0x21..=0x7E => char::from_u32(v + 0xFEE0).unwrap_or(c),
        _ => c,
    }
}

fn kana_fold(c: char) -> char {
    let v = c as u32;
    if (0x30A1..=0x30F6).contains(&v) {
        char::from_u32(v - 0x60).unwrap_or(c)
    } else {
        c
    }
}

fn kana_to(c: char, katakana: bool) -> char {
    let v = c as u32;
    if katakana && (0x3041..=0x3096).contains(&v) {
        char::from_u32(v + 0x60).unwrap_or(c)
    } else if !katakana && (0x30A1..=0x30F6).contains(&v) {
        char::from_u32(v - 0x60).unwrap_or(c)
    } else {
        c
    }
}

fn diacritic_base(c: char) -> Option<char> {
    if (0x300..=0x36F).contains(&(c as u32)) {
        return Some('\0');
    }
    crate::nls::decompose(c).map(|(base, _)| base)
}

/// Applies the CompareString/LCMapString flag transformations. With
/// fold_case false the original case is kept for tie-breaking.
fn transform(text: &[char], flags: u32, fold_case: bool) -> Vec<char> {
    let ignore_nonspace = flags & (NORM_IGNORENONSPACE | LINGUISTIC_IGNOREDIACRITIC) != 0;
    let ignore_symbols = flags & NORM_IGNORESYMBOLS != 0;
    let ignore_width = flags & NORM_IGNOREWIDTH != 0;
    let ignore_kana = flags & NORM_IGNOREKANATYPE != 0;
    let mut out = Vec::with_capacity(text.len());
    for &c in text {
        let mut c = if ignore_width { width_fold(c) } else { c };
        if ignore_kana {
            c = kana_fold(c);
        }
        if ignore_nonspace {
            match diacritic_base(c) {
                Some('\0') => continue,
                Some(b) => c = b,
                None => {}
            }
        }
        if ignore_symbols && !c.is_alphanumeric() && !c.is_whitespace() {
            continue;
        }
        if fold_case {
            c = fold(c);
        }
        out.push(c);
    }
    out
}

fn compare_digits(a: &[char], b: &[char]) -> Ordering {
    let (mut i, mut j) = (0usize, 0usize);
    loop {
        if i >= a.len() && j >= b.len() {
            return Ordering::Equal;
        }
        if i >= a.len() {
            return Ordering::Less;
        }
        if j >= b.len() {
            return Ordering::Greater;
        }
        let da = a[i].is_ascii_digit();
        let db = b[j].is_ascii_digit();
        if da && db {
            let si = i;
            while i < a.len() && a[i].is_ascii_digit() {
                i += 1;
            }
            let sj = j;
            while j < b.len() && b[j].is_ascii_digit() {
                j += 1;
            }
            let sa: String = a[si..i].iter().collect();
            let sb: String = b[sj..j].iter().collect();
            let ta = sa.trim_start_matches('0');
            let tb = sb.trim_start_matches('0');
            let ord = ta.len().cmp(&tb.len()).then_with(|| ta.cmp(tb));
            if ord != Ordering::Equal {
                return ord;
            }
        } else {
            let ord = fold(a[i]).cmp(&fold(b[j]));
            if ord != Ordering::Equal {
                return ord;
            }
            i += 1;
            j += 1;
        }
    }
}

fn compare_flags(a: &[char], b: &[char], flags: u32) -> Ordering {
    let ignore_case = flags & (NORM_IGNORECASE | LINGUISTIC_IGNORECASE) != 0;
    let pa = transform(a, flags, true);
    let pb = transform(b, flags, true);
    let primary = if flags & SORT_DIGITSASNUMBERS != 0 { compare_digits(&pa, &pb) } else { pa.cmp(&pb) };
    if primary != Ordering::Equal || ignore_case {
        return primary;
    }
    let ca = transform(a, flags, false);
    let cb = transform(b, flags, false);
    for (x, y) in ca.iter().zip(&cb) {
        if x != y {
            return if fold(*x) == fold(*y) && x.is_lowercase() { Ordering::Less } else { x.cmp(y) };
        }
    }
    Ordering::Equal
}

fn compare(a: &[char], b: &[char], ignore_case: bool) -> Ordering {
    let flags = if ignore_case { NORM_IGNORECASE } else { 0 };
    compare_flags(a, b, flags)
}

#[allow(clippy::too_many_arguments)]
/// Compares two NUL-terminated strings in CompareString order.
/// [`compare_wide`] for NUL-terminated ANSI strings (UTF-8 with Latin-1
/// fallback, as everywhere in the runtime).
pub(crate) fn compare_ansi(a: *const u8, b: *const u8, ignore_case: bool) -> Ordering {
    let decode = |s: *const u8| -> Vec<char> {
        // SAFETY: the caller passes NUL-terminated strings.
        let bytes = unsafe { core::ffi::CStr::from_ptr(s.cast()) }.to_bytes();
        match core::str::from_utf8(bytes) {
            Ok(t) => t.chars().collect(),
            Err(_) => bytes.iter().map(|&b| b as char).collect(),
        }
    };
    compare(&decode(a), &decode(b), ignore_case)
}

/// Two UTF-16 strings in CompareString order.
pub(crate) fn compare_text(a: &[u16], b: &[u16], ignore_case: bool) -> Ordering {
    compare(&chars(a), &chars(b), ignore_case)
}

pub(crate) fn compare_wide(a: *const u16, b: *const u16, ignore_case: bool) -> Ordering {
    let (Some(x), Some(y)) = (units(a, -1), units(b, -1)) else { return Ordering::Equal };
    compare(&chars(&x), &chars(&y), ignore_case)
}

pub(crate) extern "win64" fn CompareStringEx(
    name: *const u16,
    flags: u32,
    s1: *const u16,
    n1: i32,
    s2: *const u16,
    n2: i32,
    version: u64,
    reserved: u64,
    param: u64,
) -> i32 {
    if reserved != 0 || param != 0 || version != 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let known = NORM_IGNORECASE
        | NORM_IGNORENONSPACE
        | NORM_IGNORESYMBOLS
        | SORT_DIGITSASNUMBERS
        | LINGUISTIC_IGNORECASE
        | LINGUISTIC_IGNOREDIACRITIC
        | SORT_STRINGSORT
        | NORM_IGNOREKANATYPE
        | NORM_IGNOREWIDTH
        | NORM_LINGUISTIC_CASING;
    if flags & !known != 0 {
        return fail(ERROR_NOT_SUPPORTED, 0);
    }
    if locale(name).is_none() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let (Some(a), Some(b)) = (units(s1, n1), units(s2, n2)) else { return fail(ERROR_INVALID_PARAMETER, 0) };
    match compare_flags(&chars(&a), &chars(&b), flags) {
        Ordering::Less => 1,
        Ordering::Equal => 2,
        Ordering::Greater => 3,
    }
}

const LCMAP_LOWERCASE: u32 = 0x100;
const LCMAP_UPPERCASE: u32 = 0x200;
const LCMAP_TITLECASE: u32 = 0x300;
const LCMAP_SORTKEY: u32 = 0x400;
const LCMAP_BYTEREV: u32 = 0x800;
const LCMAP_HIRAGANA: u32 = 0x0010_0000;
const LCMAP_KATAKANA: u32 = 0x0020_0000;
const LCMAP_HALFWIDTH: u32 = 0x0040_0000;
const LCMAP_FULLWIDTH: u32 = 0x0080_0000;
const LCMAP_LINGUISTIC_CASING: u32 = 0x0100_0000;

/// Sort key: case-folded scalars (3 bytes each, big endian), 0x01, one
/// case byte per character (0 lower/other, 1 upper), 0x00. memcmp of two
/// keys orders like compare.
fn sort_key(s: &[char], flags: u32) -> Vec<u8> {
    let ignore_case = flags & (NORM_IGNORECASE | LINGUISTIC_IGNORECASE) != 0;
    let primary = transform(s, flags, true);
    let mut k = Vec::with_capacity(primary.len() * 4 + 2);
    for &c in &primary {
        let f = c as u32 + 2; // above the separator bytes
        k.extend_from_slice(&[(f >> 16) as u8, (f >> 8) as u8, f as u8]);
    }
    k.push(1);
    if !ignore_case {
        let cased = transform(s, flags, false);
        k.extend(cased.iter().map(|c| u8::from(c.is_uppercase()) + 2));
    }
    k.push(0);
    if flags & LCMAP_BYTEREV != 0 {
        k.reverse();
    }
    k
}

#[allow(clippy::too_many_arguments)]
pub(crate) extern "win64" fn LCMapStringEx(
    name: *const u16,
    flags: u32,
    src: *const u16,
    n: i32,
    dst: *mut u16,
    cap: i32,
    version: u64,
    reserved: u64,
    param: u64,
) -> i32 {
    if reserved != 0 || param != 0 || version != 0 || n == 0 || cap < 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    if locale(name).is_none() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let Some(input) = units(src, n) else { return fail(ERROR_INVALID_PARAMETER, 0) };
    let text = chars(&input);
    let case_flags = flags & (LCMAP_LOWERCASE | LCMAP_UPPERCASE);
    let known_norm = NORM_IGNORECASE
        | NORM_IGNORENONSPACE
        | NORM_IGNORESYMBOLS
        | SORT_DIGITSASNUMBERS
        | LINGUISTIC_IGNORECASE
        | LINGUISTIC_IGNOREDIACRITIC
        | SORT_STRINGSORT
        | NORM_IGNOREKANATYPE
        | NORM_IGNOREWIDTH;
    if flags & LCMAP_SORTKEY != 0 {
        if flags & !(LCMAP_SORTKEY | LCMAP_BYTEREV | known_norm | NORM_LINGUISTIC_CASING) != 0 {
            return fail(ERROR_INVALID_FLAGS, 0);
        }
        let key = sort_key(&text, flags);
        if cap == 0 {
            return key.len() as i32;
        }
        if (cap as usize) < key.len() {
            return fail(ERROR_INSUFFICIENT_BUFFER, 0);
        }
        // SAFETY: for sort keys the destination is a byte buffer of cap bytes.
        unsafe { core::ptr::copy_nonoverlapping(key.as_ptr(), dst as *mut u8, key.len()) };
        return key.len() as i32;
    }
    let map_flags = LCMAP_FULLWIDTH | LCMAP_HALFWIDTH | LCMAP_HIRAGANA | LCMAP_KATAKANA;
    if flags & !(case_flags | map_flags | LCMAP_LINGUISTIC_CASING) != 0 {
        return fail(ERROR_NOT_SUPPORTED, 0);
    }
    if case_flags == 0 && flags & (map_flags | LCMAP_LINGUISTIC_CASING) == 0 {
        return fail(ERROR_INVALID_FLAGS, 0);
    }
    // Simple mapping keeps the UTF-16 length, as Windows does.
    let mapped: String = text
        .iter()
        .enumerate()
        .map(|(i, &c)| {
            let mut c = c;
            if case_flags == LCMAP_LOWERCASE {
                let mut m = c.to_lowercase();
                if let (Some(x), None) = (m.next(), m.next()) {
                    c = x;
                }
            } else if case_flags == LCMAP_UPPERCASE {
                let mut m = c.to_uppercase();
                if let (Some(x), None) = (m.next(), m.next()) {
                    c = x;
                }
            } else if case_flags == LCMAP_TITLECASE {
                let lower =
                    if i == 0 { c.to_uppercase().next().unwrap_or(c) } else { c.to_lowercase().next().unwrap_or(c) };
                c = lower;
            }
            if flags & LCMAP_FULLWIDTH != 0 {
                c = width_expand(c);
            }
            if flags & LCMAP_HALFWIDTH != 0 {
                c = width_fold(c);
            }
            if flags & LCMAP_HIRAGANA != 0 {
                c = kana_to(c, false);
            }
            if flags & LCMAP_KATAKANA != 0 {
                c = kana_to(c, true);
            }
            c
        })
        .collect();
    // A NUL-terminated source (n < 0) maps its terminator too.
    let out: Vec<u16> = mapped.encode_utf16().chain((n < 0).then_some(0)).collect();
    if cap == 0 {
        return out.len() as i32;
    }
    if (cap as usize) < out.len() {
        return fail(ERROR_INSUFFICIENT_BUFFER, 0);
    }
    // SAFETY: the caller's buffer of `cap` units.
    unsafe { core::ptr::copy_nonoverlapping(out.as_ptr(), dst, out.len()) };
    out.len() as i32
}

const CT_CTYPE1: u32 = 1;
const CT_CTYPE2: u32 = 2;
const CT_CTYPE3: u32 = 4;

fn ctype1(c: char) -> u16 {
    let mut t = 0x200; // C1_DEFINED
    if c.is_uppercase() {
        t |= 0x1;
    }
    if c.is_lowercase() {
        t |= 0x2;
    }
    if c.is_ascii_digit() {
        t |= 0x4;
    }
    if c.is_whitespace() {
        t |= 0x8;
    }
    if c.is_ascii_punctuation() || (!c.is_alphanumeric() && !c.is_whitespace() && !c.is_control() && c as u32 > 0x7f) {
        t |= 0x10;
    }
    if c.is_control() {
        t |= 0x20;
    }
    if c == ' ' || c == '\t' {
        t |= 0x40;
    }
    if c.is_ascii_hexdigit() {
        t |= 0x80;
    }
    if c.is_alphabetic() {
        t |= 0x100;
    }
    t
}

/// Bidirectional category, from the general properties available here.
fn ctype2(c: char) -> u16 {
    if c.is_ascii_digit() {
        3 // C2_EUROPENUMBER
    } else if c.is_alphabetic() {
        1 // C2_LEFTTORIGHT
    } else if c == '\n' || c == '\r' {
        8 // C2_BLOCKSEPARATOR
    } else if c == '\t' {
        9 // C2_SEGMENTSEPARATOR
    } else if c.is_whitespace() {
        10 // C2_WHITESPACE
    } else if c.is_control() {
        0 // C2_NOTAPPLICABLE
    } else {
        11 // C2_OTHERNEUTRAL
    }
}

fn ctype3(c: char) -> u16 {
    let mut t = 0;
    if c.is_alphabetic() {
        t |= 0x8000; // C3_ALPHA
    }
    if (c as u32) < 0x80 {
        t |= 0x40; // C3_HALFWIDTH
    }
    if !c.is_alphanumeric() && !c.is_whitespace() && !c.is_control() {
        t |= 0x8; // C3_SYMBOL
    }
    t
}

extern "win64" fn GetStringTypeW(kind: u32, src: *const u16, n: i32, out: *mut u16) -> i32 {
    let f: fn(char) -> u16 = match kind {
        CT_CTYPE1 => ctype1,
        CT_CTYPE2 => ctype2,
        CT_CTYPE3 => ctype3,
        _ => return fail(ERROR_INVALID_FLAGS, 0),
    };
    let (Some(u), false) = (units(src, n), out.is_null()) else { return fail(ERROR_INVALID_PARAMETER, 0) };
    // One result per UTF-16 unit; a surrogate pair gets its character's type twice.
    let mut i = 0;
    for c in char::decode_utf16(u.iter().copied()) {
        let (t, width) = match c {
            Ok(c) => (f(c), c.len_utf16()),
            Err(_) => (0, 1),
        };
        for _ in 0..width {
            // SAFETY: the caller's array of one entry per unit.
            unsafe { *out.add(i) = t };
            i += 1;
        }
    }
    1
}

/// CPINFO for the supported code pages (UTF-8, UTF-16, Latin-1, CP1252,
/// CP437, CP850 and US-ASCII).
extern "win64" fn GetCPInfo(cp: u32, out: *mut u8) -> i32 {
    if out.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let mut info = [0u8; 20];
    if crate::nls::cp_info(cp, &mut info).is_none() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: the caller's 20-byte CPINFO.
    unsafe { core::ptr::copy_nonoverlapping(info.as_ptr(), out, 20) };
    1
}

const LOCALE_RETURN_NUMBER: u32 = 0x2000_0000;
const LOCALE_NOUSEROVERRIDE: u32 = 0x8000_0000;

/// en-US locale data (the invariant locale differs only in its names).
fn locale_info(lctype: u32, en_us: bool) -> Option<String> {
    const DAYS: [&str; 7] = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
    const MONTHS: [&str; 12] = [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ];
    let s = match lctype {
        0x01 => {
            if en_us {
                "0409"
            } else {
                "007f"
            }
        } // LOCALE_ILANGUAGE
        0x02 | 0x72 | 0x73 => {
            if en_us {
                "English (United States)"
            } else {
                "Invariant Language (Invariant Country)"
            }
        }
        0x03 => {
            if en_us {
                "ENU"
            } else {
                "IVL"
            }
        } // LOCALE_SABBREVLANGNAME
        0x04 | 0x6f | 0x1001 => {
            if en_us {
                "English"
            } else {
                "Invariant Language"
            }
        }
        0x06 | 0x1002 | 0x08 => {
            if en_us {
                "United States"
            } else {
                "Invariant Country"
            }
        }
        0x0B => "65001",   // LOCALE_IDEFAULTCODEPAGE
        0x1004 => "65001", // LOCALE_IDEFAULTANSICODEPAGE
        0x0D => {
            if en_us {
                "1"
            } else {
                "0"
            }
        } // LOCALE_IMEASURE
        0x0E => ".",
        0x0F => ",",
        0x10 => "3;0",
        0x11 => "2",
        0x12 => "1",
        0x13 => "0123456789",
        0x14 => {
            if en_us {
                "$"
            } else {
                "\u{a4}"
            }
        }
        0x15 => {
            if en_us {
                "USD"
            } else {
                "XDR"
            }
        }
        0x16 => ".",
        0x17 => ",",
        0x18 => "3;0",
        0x19 => "2",
        0x1B => "0",
        0x1C => "0",
        0x1D => "/",
        0x1E => ":",
        0x1F => {
            if en_us {
                "M/d/yyyy"
            } else {
                "MM/dd/yyyy"
            }
        }
        0x20 => {
            if en_us {
                "dddd, MMMM d, yyyy"
            } else {
                "dddd, dd MMMM yyyy"
            }
        }
        0x1003 => {
            if en_us {
                "h:mm:ss tt"
            } else {
                "HH:mm:ss"
            }
        }
        0x1009 => "1", // LOCALE_ICALENDARTYPE: Gregorian
        0x100C => "6", // LOCALE_IFIRSTDAYOFWEEK: Sunday
        0x1010 => "1",
        0x28 => "AM",
        0x29 => "PM",
        0x2A..=0x30 => DAYS[(lctype - 0x2A) as usize],
        0x31..=0x37 => &DAYS[(lctype - 0x31) as usize][..3],
        0x38..=0x43 => MONTHS[(lctype - 0x38) as usize],
        0x44..=0x4F => &MONTHS[(lctype - 0x44) as usize][..3],
        0x50 => "",
        0x51 => "-",
        0x59 => {
            if en_us {
                "en"
            } else {
                "iv"
            }
        } // LOCALE_SISO639LANGNAME
        0x5A => {
            if en_us {
                "US"
            } else {
                "IV"
            }
        } // LOCALE_SISO3166CTRYNAME
        0x5C => {
            if en_us {
                "en-US"
            } else {
                ""
            }
        } // LOCALE_SNAME
        0x69 => "NaN",
        0x6A => "Infinity",
        0x6B => "-Infinity",
        0x6D => {
            if en_us {
                "en"
            } else {
                ""
            }
        } // LOCALE_SPARENT
        0x05 => {
            if en_us {
                "1"
            } else {
                "0"
            }
        } // LOCALE_ICOUNTRY
        0x07 => {
            if en_us {
                "USA"
            } else {
                "IVL"
            }
        } // LOCALE_SABBREVCTRYNAME
        0x09 => {
            if en_us {
                "0409"
            } else {
                "007f"
            }
        } // LOCALE_IDEFAULTLANGUAGE
        0x0A => {
            if en_us {
                "1"
            } else {
                "0"
            }
        } // LOCALE_IDEFAULTCOUNTRY
        0x0C => ",",
        0x21..=0x27 => {
            if lctype == 0x24 {
                "1"
            } else {
                "0"
            }
        }
        0x52 => "1",
        0x53 => "1",
        0x54 => "1",
        0x55 => "0",
        0x56 => "1",
        0x57 => "0",
        0x5B => "244",
        0x1006 => {
            if en_us {
                "MMMM yyyy"
            } else {
                "yyyy MMMM"
            }
        }
        0x1007 => {
            if en_us {
                "US Dollar"
            } else {
                "Special Drawing Rights"
            }
        }
        0x1008 => {
            if en_us {
                "US Dollar"
            } else {
                "Special Drawing Rights"
            }
        }
        0x100A => "1",
        0x100B => "0",
        0x100D => "0",
        0x1011 => "10000",
        0x1012 => "500",
        0x1013 => "Windows Sort",
        0x1014 => "1",
        0x5D => "hh:mm:ss",
        0x60..=0x66 => {
            const SHORT: [&str; 7] = ["Mo", "Tu", "We", "Th", "Fr", "Sa", "Su"];
            SHORT[(lctype - 0x60) as usize]
        }
        0x67 => "ENG",
        0x68 => "USA",
        0x6C => "Latn",
        0x6E => "UTF-8",
        0x70 => "0",
        0x71 => {
            if en_us {
                "0"
            } else {
                "1"
            }
        }
        0x74 => "0",
        0x75 => "0",
        0x76 => "%",
        0x77 => "\u{2030}",
        0x78 => "MMMM d",
        0x79 => "h:mm tt",
        0x7A => "en-Latn-US",
        0x7B => "en-US",
        0x7E => "AM",
        0x7F => "PM",
        _ => return None,
    };
    Some(String::from(s))
}

pub(crate) extern "win64" fn GetLocaleInfoEx(name: *const u16, lctype: u32, buf: *mut u16, size: i32) -> i32 {
    let Some(en_us) = locale(name) else { return fail(ERROR_INVALID_PARAMETER, 0) };
    let queried = unsafe { path::wide_to_string(name) };
    let lang_only = queried.as_deref().is_some_and(|n| n.eq_ignore_ascii_case("en"));
    let kind = lctype & !(LOCALE_RETURN_NUMBER | LOCALE_NOUSEROVERRIDE | 0x0400_0000);
    let Some(mut v) = locale_info(kind, en_us) else { return fail(ERROR_INVALID_FLAGS, 0) };
    if lang_only {
        match kind {
            0x5C => v = String::from("en"), // LOCALE_SNAME
            0x6D => v = String::new(),      // LOCALE_SPARENT
            0x5A => v = String::new(),      // LOCALE_SISO3166CTRYNAME
            _ => {}
        }
    }
    if lctype & LOCALE_RETURN_NUMBER != 0 {
        let radix = if kind == 0x01 { 16 } else { 10 };
        let Ok(n) = u32::from_str_radix(&v, radix) else { return fail(ERROR_INVALID_FLAGS, 0) };
        if size == 0 {
            return 2;
        }
        if size < 2 || buf.is_null() {
            return fail(ERROR_INSUFFICIENT_BUFFER, 0);
        }
        // SAFETY: two units of the caller's buffer hold the DWORD.
        unsafe { core::ptr::write_unaligned(buf as *mut u32, n) };
        return 2;
    }
    let r = kernel32::out_w(&v, buf, size as u32);
    if size == 0 {
        return r as i32;
    }
    if r >= size as u32 {
        return fail(ERROR_INSUFFICIENT_BUFFER, 0);
    }
    r as i32 + 1
}

extern "win64" fn GetUserDefaultLangID() -> u16 {
    LCID_EN_US as u16
}

extern "win64" fn GetUserDefaultUILanguage() -> u16 {
    LCID_EN_US as u16
}

extern "win64" fn GetThreadUILanguage() -> u16 {
    LCID_EN_US as u16
}

extern "win64" fn SetThreadUILanguage(lang: u16) -> u16 {
    if lang == 0 || lang == LCID_EN_US as u16 {
        LCID_EN_US as u16
    } else {
        fail(ERROR_INVALID_PARAMETER, 0) as u16
    }
}

extern "win64" fn SetThreadLocale(lcid: u32) -> i32 {
    if lcid == 0 || lcid == 0x0400 || lcid == 0x0800 || lcid == LCID_EN_US {
        1
    } else {
        fail(ERROR_INVALID_PARAMETER, 0)
    }
}

extern "win64" fn GetUserDefaultLCID() -> u32 {
    LCID_EN_US
}

extern "win64" fn GetUserDefaultLocaleName(buf: *mut u16, size: i32) -> i32 {
    let r = kernel32::out_w("en-US", buf, size as u32);
    if r >= size as u32 {
        return fail(ERROR_INSUFFICIENT_BUFFER, 0);
    }
    r as i32 + 1
}

/// LOCALE_ENUMPROCEX(name, flags, param) → continue?
extern "win64" fn EnumSystemLocalesEx(proc_: u64, flags: u32, param: u64, reserved: u64) -> i32 {
    if proc_ == 0 || reserved != 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let all = flags & 0x30 == 0;
    let mut list: Vec<(&str, u32)> = Vec::new();
    if all || flags & 0x10 != 0 {
        list.push(("en", 0x10)); // LOCALE_NEUTRALDATA
    }
    if all || flags & 0x20 != 0 {
        list.push(("en-US", 0x21)); // LOCALE_SPECIFICDATA | LOCALE_WINDOWS
    }
    for (name, kind) in list {
        let w: Vec<u16> = name.encode_utf16().chain(core::iter::once(0)).collect();
        if crate::wow64::callback(proc_, &[w.as_ptr() as u64, kind as u64, param]) as u32 == 0 {
            break;
        }
    }
    1
}

/// The system locale is the user's: FerNT has one locale for everything.
extern "win64" fn GetSystemDefaultLCID() -> u32 {
    GetUserDefaultLCID()
}

extern "win64" fn GetSystemDefaultUILanguage() -> u16 {
    LCID_EN_US as u16
}

extern "win64" fn GetSystemDefaultLocaleName(buf: *mut u16, size: i32) -> i32 {
    GetUserDefaultLocaleName(buf, size)
}

/// GetStringTypeExW: GetStringTypeW with the LCID validated and ignored.
extern "win64" fn GetStringTypeExW(_lcid: u32, kind: u32, src: *const u16, n: i32, out: *mut u16) -> i32 {
    GetStringTypeW(kind, src, n, out)
}

extern "win64" fn GetStringTypeExA(_lcid: u32, kind: u32, src: *const u8, n: i32, out: *mut u16) -> i32 {
    if src.is_null() || out.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: NULL or NUL-terminated ANSI string; convert Latin-1 units.
    let mut units: Vec<u16> = unsafe {
        if n < 0 {
            let mut v = Vec::new();
            let mut i = 0;
            while *src.add(i) != 0 {
                v.push(*src.add(i) as u16);
                i += 1;
            }
            v.push(0);
            v
        } else {
            core::slice::from_raw_parts(src, n as usize).iter().map(|&b| b as u16).collect()
        }
    };
    let r = GetStringTypeW(kind, units.as_mut_ptr(), units.len() as i32, out);
    r
}

extern "win64" fn GetStringTypeA(_lcid: u32, kind: u32, src: *const u8, n: i32, out: *mut u16) -> i32 {
    GetStringTypeExA(_lcid, kind, src, n, out)
}

const CAL_MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];
const CAL_MONTHS_ABBR: [&str; 12] =
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const CAL_DAYS: [&str; 7] = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
const CAL_DAYS_ABBR: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const CAL_DAYS_SHORT: [&str; 7] = ["Su", "Mo", "Tu", "We", "Th", "Fr", "Sa"];

fn calendar_text(kind: u32) -> Option<String> {
    let month_name = |index: usize| CAL_MONTHS.get(index).copied().unwrap_or("");
    let month_abbr = |index: usize| CAL_MONTHS_ABBR.get(index).copied().unwrap_or("");
    let s = match kind {
        0x0001 => "1",
        0x0002 => "Gregorian Calendar",
        0x0003 | 0x0004 => "",
        0x0005 => "M/d/yyyy",
        0x0006 => "dddd, MMMM d, yyyy",
        0x0007..=0x000d => CAL_DAYS.get((kind - 0x0007) as usize).copied().unwrap_or(""),
        0x000e..=0x0014 => CAL_DAYS_ABBR.get((kind - 0x000e) as usize).copied().unwrap_or(""),
        0x0015..=0x0021 => month_name((kind - 0x0015) as usize),
        0x0022..=0x002e => month_abbr((kind - 0x0022) as usize),
        0x002f => "MMMM yyyy",
        0x0030 => "2041",
        0x0031..=0x0037 => CAL_DAYS_SHORT.get((kind - 0x0031) as usize).copied().unwrap_or(""),
        0x0038 => "MMMM d",
        0x0039 => "",
        0x003a => "dddd, MMMM d, yyyy",
        0x003b => "MMMM yyyy",
        0x003c..=0x0048 => month_name((kind - 0x003c) as usize),
        0x0049..=0x0055 => month_abbr((kind - 0x0049) as usize),
        _ => return None,
    };
    Some(String::from(s))
}

fn calendar_number(kind: u32) -> Option<u32> {
    match kind {
        0x0030 => Some(2041),
        0x0001 => Some(1),
        _ => None,
    }
}

fn valid_calendar(calendar: u32) -> bool {
    matches!(calendar, 0 | 1 | 2)
}

/// GetCalendarInfoEx: the invariant en-US Gregorian calendar. The FerNT
/// locale is UTC/en-US; CAL_RETURN_NUMBER returns a DWORD in lpValue.
extern "win64" fn GetCalendarInfoEx(
    locale_name: *const u16,
    calendar: u32,
    _reserved: *const u16,
    cal_type: u32,
    buf: *mut u16,
    cch_data: i32,
    value: *mut u32,
) -> i32 {
    const CAL_RETURN_NUMBER: u32 = 0x2000_0000;
    if self::locale(locale_name).is_none() || !valid_calendar(calendar) || cch_data < 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let kind = cal_type & 0x0000_ffff;
    if cal_type & CAL_RETURN_NUMBER != 0 {
        let Some(number) = calendar_number(kind) else { return fail(ERROR_INVALID_FLAGS, 0) };
        if !value.is_null() {
            // SAFETY: caller's DWORD out pointer.
            unsafe { *value = number };
        }
        return 2;
    }
    let Some(text) = calendar_text(kind) else { return fail(ERROR_INVALID_FLAGS, 0) };
    let r = kernel32::out_w(&text, buf, cch_data.max(0) as u32);
    if cch_data == 0 {
        return r as i32;
    }
    if r >= cch_data as u32 {
        return fail(ERROR_INSUFFICIENT_BUFFER, 0);
    }
    r as i32 + 1
}

extern "win64" fn GetCalendarInfoW(
    _lcid: u32,
    calendar: u32,
    cal_type: u32,
    buf: *mut u16,
    cch_data: i32,
    value: *mut u32,
) -> i32 {
    GetCalendarInfoEx(core::ptr::null(), calendar, core::ptr::null(), cal_type, buf, cch_data, value)
}

extern "win64" fn GetCalendarInfoA(
    _lcid: u32,
    calendar: u32,
    cal_type: u32,
    buf: *mut u8,
    cch_data: i32,
    value: *mut u32,
) -> i32 {
    const CAL_RETURN_NUMBER: u32 = 0x2000_0000;
    if !valid_calendar(calendar) || cch_data < 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let kind = cal_type & 0x0000_ffff;
    if cal_type & CAL_RETURN_NUMBER != 0 {
        let Some(number) = calendar_number(kind) else { return fail(ERROR_INVALID_FLAGS, 0) };
        if !value.is_null() {
            // SAFETY: caller's DWORD out pointer.
            unsafe { *value = number };
        }
        return 4;
    }
    let Some(text) = calendar_text(kind) else { return fail(ERROR_INVALID_FLAGS, 0) };
    let r = kernel32::out_a(&text, buf, cch_data.max(0) as u32);
    if cch_data == 0 {
        return r as i32;
    }
    if r >= cch_data as u32 {
        return fail(ERROR_INSUFFICIENT_BUFFER, 0);
    }
    r as i32 + 1
}

/// EnumCalendarInfoExEx: FerNT has one Gregorian en-US calendar, so the
/// callback sees one result for the requested CALTYPE.
extern "win64" fn EnumCalendarInfoExEx(
    callback: u64,
    locale_name: *const u16,
    calendar: u32,
    _reserved: *const u16,
    cal_type: u32,
    lparam: u64,
) -> i32 {
    if callback == 0 || self::locale(locale_name).is_none() || !valid_calendar(calendar) {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    const CAL_RETURN_NUMBER: u32 = 0x2000_0000;
    let kind = cal_type & 0x0000_ffff;
    let text = if cal_type & CAL_RETURN_NUMBER != 0 {
        let Some(n) = calendar_number(kind) else { return fail(ERROR_INVALID_FLAGS, 0) };
        alloc::format!("{n}")
    } else {
        let Some(t) = calendar_text(kind) else { return fail(ERROR_INVALID_FLAGS, 0) };
        t
    };
    let wide: Vec<u16> = text.encode_utf16().chain(core::iter::once(0)).collect();
    let f: extern "win64" fn(*const u16, u32, *const u16, u64) -> i32 =
        unsafe { core::mem::transmute(callback as usize) };
    let _ = f(wide.as_ptr(), 1, core::ptr::null(), lparam);
    1
}

fn calendar_callback_text(cal_type: u32) -> Result<String, u32> {
    const CAL_RETURN_NUMBER: u32 = 0x2000_0000;
    let kind = cal_type & 0x0000_ffff;
    if cal_type & CAL_RETURN_NUMBER != 0 {
        calendar_number(kind).map(|n| alloc::format!("{n}")).ok_or(ERROR_INVALID_FLAGS)
    } else {
        calendar_text(kind).ok_or(ERROR_INVALID_FLAGS)
    }
}

fn lcid_ok(lcid: u32) -> bool {
    matches!(lcid, 0 | 0x0400 | 0x0800 | 0x0C00 | 0x1400 | LCID_EN_US | LCID_INVARIANT)
}

fn enum_calendar(proc_: u64, lcid: u32, calendar: u32, cal_type: u32, wide: bool, with_calendar: bool) -> i32 {
    if proc_ == 0 || !lcid_ok(lcid) || !valid_calendar(calendar) {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let Ok(text) = calendar_callback_text(cal_type) else { return fail(ERROR_INVALID_FLAGS, 0) };
    if wide {
        let units: Vec<u16> = text.encode_utf16().chain(core::iter::once(0)).collect();
        let r = if with_calendar {
            crate::wow64::callback(proc_, &[units.as_ptr() as u64, 1])
        } else {
            crate::wow64::callback(proc_, &[units.as_ptr() as u64])
        };
        let _ = r;
    } else {
        let bytes: Vec<u8> = text.bytes().chain(core::iter::once(0)).collect();
        let r = if with_calendar {
            crate::wow64::callback(proc_, &[bytes.as_ptr() as u64, 1])
        } else {
            crate::wow64::callback(proc_, &[bytes.as_ptr() as u64])
        };
        let _ = r;
    }
    1
}

extern "win64" fn EnumCalendarInfoW(proc_: u64, lcid: u32, calendar: u32, cal_type: u32) -> i32 {
    enum_calendar(proc_, lcid, calendar, cal_type, true, false)
}

extern "win64" fn EnumCalendarInfoA(proc_: u64, lcid: u32, calendar: u32, cal_type: u32) -> i32 {
    enum_calendar(proc_, lcid, calendar, cal_type, false, false)
}

extern "win64" fn EnumCalendarInfoExW(proc_: u64, lcid: u32, calendar: u32, cal_type: u32) -> i32 {
    enum_calendar(proc_, lcid, calendar, cal_type, true, true)
}

extern "win64" fn EnumCalendarInfoExA(proc_: u64, lcid: u32, calendar: u32, cal_type: u32) -> i32 {
    enum_calendar(proc_, lcid, calendar, cal_type, false, true)
}

fn time_format_list(flags: u32) -> Vec<String> {
    const TIME_NOMINUTESORSECONDS: u32 = 0x1;
    const TIME_NOSECONDS: u32 = 0x2;
    const TIME_NOTIMEMARKER: u32 = 0x4;
    const TIME_FORCE24HOURFORMAT: u32 = 0x8;
    let force24 = flags & TIME_FORCE24HOURFORMAT != 0;
    let minutes = flags & TIME_NOMINUTESORSECONDS == 0;
    let seconds = flags & (TIME_NOMINUTESORSECONDS | TIME_NOSECONDS) == 0;
    let marker = flags & TIME_NOTIMEMARKER == 0;
    let mut formats: Vec<String> = Vec::new();
    let hour = if force24 { "HH" } else { "h" };
    let mut fmt = String::from(hour);
    if minutes {
        fmt.push_str(":mm");
    }
    if seconds {
        fmt.push_str(":ss");
    }
    if !force24 && marker {
        fmt.push_str(" tt");
    }
    formats.push(fmt);
    if seconds {
        let mut short = String::from(hour);
        if minutes {
            short.push_str(":mm");
        }
        if !force24 && marker {
            short.push_str(" tt");
        }
        if short != formats[0] {
            formats.push(short);
        }
    }
    formats
}

fn date_format_list(flags: u32) -> Vec<&'static str> {
    const DATE_SHORTDATE: u32 = 0x1;
    const DATE_LONGDATE: u32 = 0x2;
    const DATE_YEARMONTH: u32 = 0x8;
    const DATE_MONTHDAY: u32 = 0x80;
    let mut formats: Vec<&'static str> = Vec::new();
    if flags & DATE_SHORTDATE != 0 {
        formats.push("M/d/yyyy");
    }
    if flags & DATE_LONGDATE != 0 {
        formats.push("dddd, MMMM d, yyyy");
    }
    if flags & DATE_YEARMONTH != 0 {
        formats.push("MMMM yyyy");
    }
    if flags & DATE_MONTHDAY != 0 {
        formats.push("MMMM d");
    }
    if formats.is_empty() {
        formats.push("M/d/yyyy");
        formats.push("dddd, MMMM d, yyyy");
    }
    formats
}

extern "win64" fn EnumTimeFormatsEx(callback: u64, locale_name: *const u16, flags: u32, lparam: u64) -> i32 {
    if callback == 0 || self::locale(locale_name).is_none() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    for text in time_format_list(flags) {
        let wide: Vec<u16> = text.encode_utf16().chain(core::iter::once(0)).collect();
        if crate::wow64::callback(callback, &[wide.as_ptr() as u64, lparam]) as u32 == 0 {
            break;
        }
    }
    1
}

extern "win64" fn EnumTimeFormatsW(callback: u64, lcid: u32, flags: u32) -> i32 {
    if callback == 0 || !lcid_ok(lcid) {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    for text in time_format_list(flags) {
        let wide: Vec<u16> = text.encode_utf16().chain(core::iter::once(0)).collect();
        if crate::wow64::callback(callback, &[wide.as_ptr() as u64]) as u32 == 0 {
            break;
        }
    }
    1
}

extern "win64" fn EnumTimeFormatsA(callback: u64, lcid: u32, flags: u32) -> i32 {
    if callback == 0 || !lcid_ok(lcid) {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    for text in time_format_list(flags) {
        let bytes: Vec<u8> = text.bytes().chain(core::iter::once(0)).collect();
        if crate::wow64::callback(callback, &[bytes.as_ptr() as u64]) as u32 == 0 {
            break;
        }
    }
    1
}

extern "win64" fn EnumDateFormatsExEx(callback: u64, locale_name: *const u16, flags: u32, lparam: u64) -> i32 {
    if callback == 0 || self::locale(locale_name).is_none() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    for text in date_format_list(flags) {
        let wide: Vec<u16> = text.encode_utf16().chain(core::iter::once(0)).collect();
        if crate::wow64::callback(callback, &[wide.as_ptr() as u64, 1, lparam]) as u32 == 0 {
            break;
        }
    }
    1
}

extern "win64" fn EnumDateFormatsW(callback: u64, lcid: u32, flags: u32) -> i32 {
    if callback == 0 || !lcid_ok(lcid) {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    for text in date_format_list(flags) {
        let wide: Vec<u16> = text.encode_utf16().chain(core::iter::once(0)).collect();
        if crate::wow64::callback(callback, &[wide.as_ptr() as u64]) as u32 == 0 {
            break;
        }
    }
    1
}

extern "win64" fn EnumDateFormatsA(callback: u64, lcid: u32, flags: u32) -> i32 {
    if callback == 0 || !lcid_ok(lcid) {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    for text in date_format_list(flags) {
        let bytes: Vec<u8> = text.bytes().chain(core::iter::once(0)).collect();
        if crate::wow64::callback(callback, &[bytes.as_ptr() as u64]) as u32 == 0 {
            break;
        }
    }
    1
}

extern "win64" fn EnumDateFormatsExW(callback: u64, lcid: u32, flags: u32) -> i32 {
    if callback == 0 || !lcid_ok(lcid) {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    for text in date_format_list(flags) {
        let wide: Vec<u16> = text.encode_utf16().chain(core::iter::once(0)).collect();
        if crate::wow64::callback(callback, &[wide.as_ptr() as u64, 1]) as u32 == 0 {
            break;
        }
    }
    1
}

extern "win64" fn EnumDateFormatsExA(callback: u64, lcid: u32, flags: u32) -> i32 {
    if callback == 0 || !lcid_ok(lcid) {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    for text in date_format_list(flags) {
        let bytes: Vec<u8> = text.bytes().chain(core::iter::once(0)).collect();
        if crate::wow64::callback(callback, &[bytes.as_ptr() as u64, 1]) as u32 == 0 {
            break;
        }
    }
    1
}

fn wide_units(ptr: *const u16, len: i32) -> Vec<u16> {
    if ptr.is_null() {
        return Vec::new();
    }
    if len < 0 {
        let mut v = Vec::new();
        let mut i = 0usize;
        loop {
            let u = unsafe { *ptr.add(i) };
            if u == 0 {
                break;
            }
            v.push(u);
            i += 1;
        }
        v
    } else {
        unsafe { core::slice::from_raw_parts(ptr, len as usize) }.to_vec()
    }
}

fn units_equal(a: &[u16], b: &[u16], ignore_case: bool) -> bool {
    a.len() == b.len()
        && a.iter().zip(b).all(|(&x, &y)| {
            if ignore_case {
                let lx = if x < 0x80 { (x as u8).to_ascii_lowercase() as u16 } else { x };
                let ly = if y < 0x80 { (y as u8).to_ascii_lowercase() as u16 } else { y };
                lx == ly
            } else {
                x == y
            }
        })
}

fn find_units(haystack: &[u16], needle: &[u16], flags: u32, found: *mut i32) -> i32 {
    const NORM_IGNORECASE: u32 = 0x0000_0001;
    const FIND_STARTSWITH: u32 = 0x0010_0000;
    const FIND_ENDSWITH: u32 = 0x0020_0000;
    const FIND_FROMEND: u32 = 0x0080_0000;
    let ignore_case = flags & NORM_IGNORECASE != 0;
    if needle.is_empty() {
        if !found.is_null() {
            unsafe { *found = 0 };
        }
        return 0;
    }
    if needle.len() > haystack.len() {
        return -1;
    }
    let mut result = -1;
    if flags & FIND_STARTSWITH != 0 {
        if units_equal(&haystack[..needle.len()], needle, ignore_case) {
            result = 0;
        }
    } else if flags & FIND_ENDSWITH != 0 {
        let at = haystack.len() - needle.len();
        if units_equal(&haystack[at..], needle, ignore_case) {
            result = at as i32;
        }
    } else if flags & FIND_FROMEND != 0 {
        let mut at = haystack.len() - needle.len() + 1;
        while at > 0 {
            at -= 1;
            if units_equal(&haystack[at..at + needle.len()], needle, ignore_case) {
                result = at as i32;
                break;
            }
        }
    } else {
        for at in 0..=haystack.len() - needle.len() {
            if units_equal(&haystack[at..at + needle.len()], needle, ignore_case) {
                result = at as i32;
                break;
            }
        }
    }
    if result >= 0 && !found.is_null() {
        unsafe { *found = needle.len() as i32 };
    }
    result
}

/// FindNLSStringEx: ordinal/linguistic substring search over UTF-16 units
/// with the supported NORM_IGNORECASE and FIND_* flags.
extern "win64" fn FindNLSStringEx(
    _locale_name: *const u16,
    flags: u32,
    source: *const u16,
    cch_source: i32,
    value: *const u16,
    cch_value: i32,
    found: *mut i32,
    _version: u64,
    _reserved: u64,
    _sort: u64,
) -> i32 {
    if source.is_null() || value.is_null() || cch_source == 0 || cch_value == 0 {
        if !found.is_null() {
            unsafe { *found = 0 };
        }
        return if source.is_null() || value.is_null() { fail(ERROR_INVALID_PARAMETER, -1) } else { -1 };
    }
    let haystack = wide_units(source, cch_source);
    let needle = wide_units(value, cch_value);
    find_units(&haystack, &needle, flags, found)
}

/// FindStringOrdinal: ordinal search with FIND_* flags and bIgnoreCase.
extern "win64" fn FindStringOrdinal(
    flags: u32,
    source: *const u16,
    cch_source: i32,
    value: *const u16,
    cch_value: i32,
    ignore_case: i32,
) -> i32 {
    if source.is_null() || value.is_null() {
        return fail(ERROR_INVALID_PARAMETER, -1);
    }
    let haystack = wide_units(source, cch_source);
    let needle = wide_units(value, cch_value);
    find_units(&haystack, &needle, flags | if ignore_case != 0 { 1 } else { 0 }, core::ptr::null_mut())
}

static EMPTY_LOCALE_NAME: [u16; 1] = [0];

fn nls_lcid_name(lcid: u32) -> Option<*const u16> {
    match lcid {
        0 | 0x0400 | 0x0800 | 0x0C00 | 0x1400 | LCID_EN_US => Some(core::ptr::null()),
        LCID_INVARIANT => Some(EMPTY_LOCALE_NAME.as_ptr()),
        _ => None,
    }
}

/// FindNLSString: the LCID form of FindNLSStringEx.
extern "win64" fn FindNLSString(
    lcid: u32,
    flags: u32,
    source: *const u16,
    cch_source: i32,
    value: *const u16,
    cch_value: i32,
    found: *mut i32,
) -> i32 {
    let Some(name) = nls_lcid_name(lcid) else { return fail(ERROR_INVALID_PARAMETER, -1) };
    FindNLSStringEx(name, flags, source, cch_source, value, cch_value, found, 0, 0, 0)
}

pub fn exports() -> Vec<(&'static str, u64)> {
    export_table![
        CompareStringEx,
        LCMapStringEx,
        GetStringTypeW,
        GetCPInfo,
        GetLocaleInfoEx,
        GetCalendarInfoEx,
        GetCalendarInfoW,
        GetCalendarInfoA,
        EnumCalendarInfoExEx,
        EnumCalendarInfoW,
        EnumCalendarInfoA,
        EnumCalendarInfoExW,
        EnumCalendarInfoExA,
        EnumTimeFormatsEx,
        EnumTimeFormatsW,
        EnumTimeFormatsA,
        EnumDateFormatsExEx,
        EnumDateFormatsW,
        EnumDateFormatsA,
        EnumDateFormatsExW,
        EnumDateFormatsExA,
        FindNLSStringEx,
        FindNLSString,
        FindStringOrdinal,
        GetUserDefaultLangID,
        GetUserDefaultUILanguage,
        GetThreadUILanguage,
        SetThreadUILanguage,
        SetThreadLocale,
        GetUserDefaultLCID,
        GetSystemDefaultLCID,
        GetSystemDefaultUILanguage,
        GetUserDefaultLocaleName,
        GetSystemDefaultLocaleName,
        EnumSystemLocalesEx,
        GetStringTypeExW,
        GetStringTypeExA,
        GetStringTypeA,
    ]
}
