//! Number conversion (convert contract): strtol/strtod and their wide and
//! 64-bit forms with the C grammar, overflow (ERANGE) and base rules;
//! decimal floating point is rounded correctly (core's decimal parser),
//! hexadecimal floating point exactly here; and the `_ltoa_s` family.

use super::*;
use alloc::string::String;

/// A code unit of a narrow or wide string, read as a code point.
trait Unit: Copy {
    fn cp(self) -> u32;
}
impl Unit for u8 {
    fn cp(self) -> u32 {
        self as u32
    }
}
impl Unit for u16 {
    fn cp(self) -> u32 {
        self as u32
    }
}

fn at<T: Unit>(s: *const T, i: usize) -> u32 {
    // SAFETY: callers only read up to and including the terminator.
    unsafe { (*s.add(i)).cp() }
}

fn is_space(c: u32) -> bool {
    c == b' ' as u32 || (9..=13).contains(&c)
}

fn digit(c: u32) -> Option<u32> {
    match c {
        0x30..=0x39 => Some(c - 0x30),
        0x41..=0x5A => Some(c - 0x41 + 10),
        0x61..=0x7A => Some(c - 0x61 + 10),
        _ => None,
    }
}

fn set_end<T>(end: *mut *const T, p: *const T) {
    if !end.is_null() {
        // SAFETY: the caller's out pointer.
        unsafe { *end = p };
    }
}

/// The strtol family. `max` is the type's largest magnitude for positive
/// results; signed types allow max + 1 when negative.
fn parse_int<T: Unit>(s: *const T, end: *mut *const T, base: i32, signed: bool, max: u64) -> u64 {
    set_end(end, s);
    validate!(!s.is_null(), EINVAL, 0);
    validate!(base == 0 || (2..=36).contains(&base), EINVAL, 0);
    let mut i = 0;
    while is_space(at(s, i)) {
        i += 1;
    }
    let neg = at(s, i) == b'-' as u32;
    if neg || at(s, i) == b'+' as u32 {
        i += 1;
    }
    let mut base = base as u32;
    let hex_prefix = at(s, i) == b'0' as u32 && (at(s, i + 1) | 0x20) == b'x' as u32;
    if (base == 0 || base == 16) && hex_prefix {
        // The UCRT converts nothing from a prefix without hex digits ("0x").
        if !digit(at(s, i + 2)).is_some_and(|d| d < 16) {
            return 0;
        }
        base = 16;
        i += 2;
    } else if base == 0 {
        base = if at(s, i) == b'0' as u32 { 8 } else { 10 };
    }
    let limit = if signed && neg { max + 1 } else { max };
    let (mut v, mut any, mut over) = (0u64, false, false);
    while let Some(d) = digit(at(s, i)).filter(|&d| d < base) {
        any = true;
        match v.checked_mul(base as u64).and_then(|x| x.checked_add(d as u64)) {
            Some(x) if x <= limit => v = x,
            _ => over = true,
        }
        i += 1;
    }
    if !any {
        return 0;
    }
    // SAFETY: `i` is within the string.
    set_end(end, unsafe { s.add(i) });
    if over {
        set_errno(ERANGE);
        return if !signed {
            max
        } else if neg {
            (max + 1).wrapping_neg()
        } else {
            max
        };
    }
    if neg {
        v.wrapping_neg()
    } else {
        v
    }
}

extern "win64" fn strtol(s: *const u8, e: *mut *const u8, b: i32) -> i32 {
    parse_int(s, e, b, true, i32::MAX as u64) as i32
}
extern "win64" fn strtoul(s: *const u8, e: *mut *const u8, b: i32) -> u32 {
    parse_int(s, e, b, false, u32::MAX as u64) as u32
}
extern "win64" fn strtoll(s: *const u8, e: *mut *const u8, b: i32) -> i64 {
    parse_int(s, e, b, true, i64::MAX as u64) as i64
}
extern "win64" fn strtoull(s: *const u8, e: *mut *const u8, b: i32) -> u64 {
    parse_int(s, e, b, false, u64::MAX)
}
extern "win64" fn wcstol(s: *const u16, e: *mut *const u16, b: i32) -> i32 {
    parse_int(s, e, b, true, i32::MAX as u64) as i32
}
extern "win64" fn wcstoul(s: *const u16, e: *mut *const u16, b: i32) -> u32 {
    parse_int(s, e, b, false, u32::MAX as u64) as u32
}
extern "win64" fn wcstoll(s: *const u16, e: *mut *const u16, b: i32) -> i64 {
    parse_int(s, e, b, true, i64::MAX as u64) as i64
}
extern "win64" fn wcstoull(s: *const u16, e: *mut *const u16, b: i32) -> u64 {
    parse_int(s, e, b, false, u64::MAX)
}
extern "win64" fn atoi(s: *const u8) -> i32 {
    strtol(s, core::ptr::null_mut(), 10)
}
extern "win64" fn atol(s: *const u8) -> i32 {
    strtol(s, core::ptr::null_mut(), 10)
}
extern "win64" fn atoll(s: *const u8) -> i64 {
    strtoll(s, core::ptr::null_mut(), 10)
}
extern "win64" fn _wtoi(s: *const u16) -> i32 {
    wcstol(s, core::ptr::null_mut(), 10)
}
extern "win64" fn _wtol(s: *const u16) -> i32 {
    wcstol(s, core::ptr::null_mut(), 10)
}
extern "win64" fn _wtoll(s: *const u16) -> i64 {
    wcstoll(s, core::ptr::null_mut(), 10)
}

// ---- floating point -------------------------------------------------------------------

/// Builds the nearest float of `m * 2^e2` (`sticky`: nonzero bits below
/// m), rounding to nearest even into the precision and exponent range of
/// f64 or f32 (subnormals included). Returns the value as f64 (exact for
/// f32 results too).
fn compose(m: u64, sticky: bool, e2: i64, f32: bool) -> f64 {
    let (mant, emin, emax) = if f32 { (24i64, -126i64, 127i64) } else { (53, -1022, 1023) };
    if m == 0 {
        return 0.0;
    }
    let bits = 64 - m.leading_zeros() as i64;
    let top = e2 + bits - 1; // exponent of the leading bit
    if top > emax + 1 {
        return f64::INFINITY;
    }
    // Significand bits available at this magnitude (fewer when subnormal).
    let keep = if top < emin { mant - (emin - top) } else { mant };
    let shift = bits - keep;
    let (q, e) = if shift <= 0 {
        (m << -shift, e2 + shift)
    } else if shift > 65 {
        return 0.0; // below half the smallest subnormal
    } else {
        let mm = m as u128;
        let q = mm >> shift;
        let rem = mm & ((1u128 << shift) - 1);
        let half = 1u128 << (shift - 1);
        let up = rem > half || (rem == half && (sticky || q & 1 == 1));
        ((q + up as u128) as u64, e2 + shift)
    };
    if q == 0 {
        return 0.0;
    }
    if e + (64 - q.leading_zeros() as i64) - 1 > emax {
        return f64::INFINITY;
    }
    // q * 2^e is exact in f64 now; scale in steps clear of the limits.
    let mut v = q as f64;
    let mut e = e;
    while e != 0 {
        let s = e.clamp(-1000, 1000);
        v *= pow2(s as i32);
        e -= s;
    }
    v
}
/// 2^k for -1022 <= k <= 1023 (and k in [-1074, -1023] as subnormals).
fn pow2(k: i32) -> f64 {
    if k >= -1022 {
        f64::from_bits(((k + 1023) as u64) << 52)
    } else {
        f64::from_bits(1u64 << (k + 1074))
    }
}

struct Parsed {
    value: f64,
    /// Units consumed (0: no conversion).
    len: usize,
    range: bool,
}

/// Convert the complete, NUL-terminated token collected by scanf. The
/// scanner handles the input-item grammar and never reads past its width.
pub(super) fn scan_float(token: &[u8], single: bool) -> Option<f64> {
    let p = parse_float(token.as_ptr(), single);
    if p.len == 0 || p.len + 1 != token.len() {
        return None;
    }
    if p.range {
        set_errno(ERANGE);
    }
    Some(p.value)
}

/// Parses the C floating-point grammar at `s` (after white space).
fn parse_float<T: Unit>(s: *const T, f32: bool) -> Parsed {
    let none = Parsed { value: 0.0, len: 0, range: false };
    let mut i = 0;
    while is_space(at(s, i)) {
        i += 1;
    }
    let neg = at(s, i) == b'-' as u32;
    if neg || at(s, i) == b'+' as u32 {
        i += 1;
    }
    let lc = |k: usize| at(s, k) | 0x20;
    let word = |k: usize, w: &str| w.bytes().enumerate().all(|(j, b)| lc(k + j) == b as u32);
    let signed = |v: f64| if neg { -v } else { v };
    // inf / infinity / nan / nan(chars)
    if word(i, "inf") {
        let n = if word(i, "infinity") { 8 } else { 3 };
        return Parsed { value: signed(f64::INFINITY), len: i + n, range: false };
    }
    if word(i, "nan") {
        let mut n = i + 3;
        if at(s, n) == b'(' as u32 {
            let mut k = n + 1;
            while digit(at(s, k)).is_some() || at(s, k) == b'_' as u32 {
                k += 1;
            }
            if at(s, k) == b')' as u32 {
                n = k + 1;
            }
        }
        return Parsed { value: signed(f64::NAN), len: n, range: false };
    }
    // Hexadecimal.
    if at(s, i) == b'0' as u32 && lc(i + 1) == b'x' as u32 {
        let mut k = i + 2;
        let (mut m, mut sticky, mut e2, mut any) = (0u64, false, 0i64, false);
        let mut frac = false;
        loop {
            let c = at(s, k);
            if c == b'.' as u32 && !frac {
                frac = true;
            } else if let Some(d) = digit(c).filter(|&d| d < 16) {
                any = true;
                if m >> 60 == 0 {
                    m = m << 4 | d as u64;
                    if frac {
                        e2 -= 4;
                    }
                } else {
                    sticky |= d != 0;
                    if !frac {
                        e2 += 4;
                    }
                }
            } else {
                break;
            }
            k += 1;
        }
        if !any {
            // Just the "0".
            return Parsed { value: signed(0.0), len: i + 1, range: false };
        }
        if lc(k) == b'p' as u32 {
            let mut j = k + 1;
            let eneg = at(s, j) == b'-' as u32;
            if eneg || at(s, j) == b'+' as u32 {
                j += 1;
            }
            if digit(at(s, j)).is_some_and(|d| d < 10) {
                let mut x: i64 = 0;
                while let Some(d) = digit(at(s, j)).filter(|&d| d < 10) {
                    x = (x * 10 + d as i64).min(1 << 40);
                    j += 1;
                }
                e2 += if eneg { -x } else { x };
                k = j;
            }
        }
        let v = compose(m, sticky, e2, f32);
        let range = m != 0 && (v == 0.0 || v.is_infinite());
        return Parsed { value: signed(v), len: k, range };
    }
    // Decimal.
    let mut digits = String::new();
    let mut k = i;
    let (mut any, mut frac, mut scale) = (false, false, 0i64);
    loop {
        let c = at(s, k);
        if c == b'.' as u32 && !frac {
            frac = true;
        } else if (0x30..=0x39).contains(&c) {
            any = true;
            if !(digits.is_empty() && c == 0x30) {
                digits.push(c as u8 as char);
            }
            if frac {
                scale -= 1;
            }
        } else {
            break;
        }
        k += 1;
    }
    if !any {
        return none;
    }
    if lc(k) == b'e' as u32 {
        let mut j = k + 1;
        let eneg = at(s, j) == b'-' as u32;
        if eneg || at(s, j) == b'+' as u32 {
            j += 1;
        }
        if (0x30..=0x39).contains(&at(s, j)) {
            let mut x: i64 = 0;
            while (0x30..=0x39).contains(&at(s, j)) {
                x = (x * 10 + (at(s, j) - 0x30) as i64).min(1 << 40);
                j += 1;
            }
            scale += if eneg { -x } else { x };
            k = j;
        }
    }
    while digits.ends_with('0') {
        digits.pop();
        scale += 1;
    }
    if digits.is_empty() {
        return Parsed { value: signed(0.0), len: k, range: false };
    }
    // Magnitude is about 10^(len + scale): settle far-out values directly.
    let mag = digits.len() as i64 + scale;
    let (hi, lo) = if f32 { (40, -48) } else { (310, -326) };
    let v = if mag > hi {
        f64::INFINITY
    } else if mag < lo {
        0.0
    } else {
        let text = alloc::format!("{digits}e{scale}");
        if f32 {
            text.parse::<f32>().map(|x| x as f64).unwrap_or(f64::NAN)
        } else {
            text.parse::<f64>().unwrap_or(f64::NAN)
        }
    };
    Parsed { value: signed(v), len: k, range: v == 0.0 || v.is_infinite() }
}

fn strto_float<T: Unit>(s: *const T, end: *mut *const T, f32: bool) -> f64 {
    set_end(end, s);
    validate!(!s.is_null(), EINVAL, 0.0);
    let p = parse_float(s, f32);
    if p.len == 0 {
        return 0.0;
    }
    // SAFETY: within the string.
    set_end(end, unsafe { s.add(p.len) });
    if p.range {
        set_errno(ERANGE);
    }
    p.value
}

extern "win64" fn strtod_soft(s: *const u8, e: *mut *const u8) -> f64 {
    strto_float(s, e, false)
}
extern "win64" fn strtof_soft(s: *const u8, e: *mut *const u8) -> f32 {
    strto_float(s, e, true) as f32
}
extern "win64" fn strtold_soft(s: *const u8, e: *mut *const u8) -> f64 {
    strto_float(s, e, false)
}
extern "win64" fn wcstod_soft(s: *const u16, e: *mut *const u16) -> f64 {
    strto_float(s, e, false)
}
extern "win64" fn wcstof_soft(s: *const u16, e: *mut *const u16) -> f32 {
    strto_float(s, e, true) as f32
}
extern "win64" fn wcstold_soft(s: *const u16, e: *mut *const u16) -> f64 {
    strto_float(s, e, false)
}
extern "win64" fn atof_soft(s: *const u8) -> f64 {
    strto_float(s, core::ptr::null_mut(), false)
}
extern "win64" fn _wtof_soft(s: *const u16) -> f64 {
    strto_float(s, core::ptr::null_mut(), false)
}

// ---- integer to string ------------------------------------------------------------------

/// Digits of `v` (negative only in radix 10, as the UCRT does; other
/// radixes see the two's complement value of the `bits`-wide type).
fn int_text(v: i64, bits: u32, radix: u32, signed: bool) -> Vec<u8> {
    let neg = signed && radix == 10 && v < 0;
    let mut u = if neg { (v as i128).unsigned_abs() as u64 } else { v as u64 };
    if bits < 64 {
        u &= (1u64 << bits) - 1;
    }
    let mut out = Vec::new();
    loop {
        let d = (u % radix as u64) as u8;
        out.push(if d < 10 { b'0' + d } else { b'a' + d - 10 });
        u /= radix as u64;
        if u == 0 {
            break;
        }
    }
    if neg {
        out.push(b'-');
    }
    out.reverse();
    out
}

/// The `_xtoa_s` contract.
fn to_text_s<T: From<u8> + Copy>(v: i64, bits: u32, signed: bool, buf: *mut T, size: usize, radix: i32) -> i32 {
    validate!(!buf.is_null() && size > 0, EINVAL, EINVAL);
    // SAFETY: validated non-empty buffer.
    unsafe { *buf = T::from(0) };
    validate!((2..=36).contains(&radix), EINVAL, EINVAL);
    let t = int_text(v, bits, radix as u32, signed);
    validate!(t.len() < size, ERANGE, ERANGE);
    for (i, &c) in t.iter().enumerate() {
        // SAFETY: t.len() + 1 <= size.
        unsafe { *buf.add(i) = T::from(c) };
    }
    // SAFETY: as above.
    unsafe { *buf.add(t.len()) = T::from(0) };
    0
}

/// The unchecked `_xtoa` forms (the caller guarantees room: 33/65 units).
fn to_text<T: From<u8> + Copy>(v: i64, bits: u32, signed: bool, buf: *mut T, radix: i32) -> *mut T {
    to_text_s(v, bits, signed, buf, 66, radix);
    buf
}

extern "win64" fn _itoa_s(v: i32, b: *mut u8, n: usize, r: i32) -> i32 {
    to_text_s(v as i64, 32, true, b, n, r)
}
extern "win64" fn _ltoa_s(v: i32, b: *mut u8, n: usize, r: i32) -> i32 {
    to_text_s(v as i64, 32, true, b, n, r)
}
extern "win64" fn _ultoa_s(v: u32, b: *mut u8, n: usize, r: i32) -> i32 {
    to_text_s(v as i64, 32, false, b, n, r)
}
extern "win64" fn _i64toa_s(v: i64, b: *mut u8, n: usize, r: i32) -> i32 {
    to_text_s(v, 64, true, b, n, r)
}
extern "win64" fn _ui64toa_s(v: u64, b: *mut u8, n: usize, r: i32) -> i32 {
    to_text_s(v as i64, 64, false, b, n, r)
}
extern "win64" fn _itow_s(v: i32, b: *mut u16, n: usize, r: i32) -> i32 {
    to_text_s(v as i64, 32, true, b, n, r)
}
extern "win64" fn _ltow_s(v: i32, b: *mut u16, n: usize, r: i32) -> i32 {
    to_text_s(v as i64, 32, true, b, n, r)
}
extern "win64" fn _ultow_s(v: u32, b: *mut u16, n: usize, r: i32) -> i32 {
    to_text_s(v as i64, 32, false, b, n, r)
}
extern "win64" fn _i64tow_s(v: i64, b: *mut u16, n: usize, r: i32) -> i32 {
    to_text_s(v, 64, true, b, n, r)
}
extern "win64" fn _ui64tow_s(v: u64, b: *mut u16, n: usize, r: i32) -> i32 {
    to_text_s(v as i64, 64, false, b, n, r)
}
extern "win64" fn _itoa(v: i32, b: *mut u8, r: i32) -> *mut u8 {
    to_text(v as i64, 32, true, b, r)
}
extern "win64" fn _ltoa(v: i32, b: *mut u8, r: i32) -> *mut u8 {
    to_text(v as i64, 32, true, b, r)
}
extern "win64" fn _ultoa(v: u32, b: *mut u8, r: i32) -> *mut u8 {
    to_text(v as i64, 32, false, b, r)
}
extern "win64" fn _i64toa(v: i64, b: *mut u8, r: i32) -> *mut u8 {
    to_text(v, 64, true, b, r)
}
extern "win64" fn _ui64toa(v: u64, b: *mut u8, r: i32) -> *mut u8 {
    to_text(v as i64, 64, false, b, r)
}
extern "win64" fn _itow(v: i32, b: *mut u16, r: i32) -> *mut u16 {
    to_text(v as i64, 32, true, b, r)
}
extern "win64" fn _ltow(v: i32, b: *mut u16, r: i32) -> *mut u16 {
    to_text(v as i64, 32, true, b, r)
}
extern "win64" fn _i64tow(v: i64, b: *mut u16, r: i32) -> *mut u16 {
    to_text(v, 64, true, b, r)
}

// ---- additional conversion entry points ---------------------------------------------

extern "win64" fn _ultow(v: u32, b: *mut u16, r: i32) -> *mut u16 {
    to_text(v as i64, 32, false, b, r)
}

extern "win64" fn _ui64tow(v: u64, b: *mut u16, r: i32) -> *mut u16 {
    to_text(v as i64, 64, false, b, r)
}

extern "win64" fn _strtol_l(s: *const u8, e: *mut *const u8, b: i32, _loc: u64) -> i32 {
    strtol(s, e, b)
}

extern "win64" fn _strtoul_l(s: *const u8, e: *mut *const u8, b: i32, _loc: u64) -> u32 {
    strtoul(s, e, b)
}

extern "win64" fn _strtoll_l(s: *const u8, e: *mut *const u8, b: i32, _loc: u64) -> i64 {
    strtoll(s, e, b)
}

extern "win64" fn _strtoull_l(s: *const u8, e: *mut *const u8, b: i32, _loc: u64) -> u64 {
    strtoull(s, e, b)
}

extern "win64" fn _wcstol_l(s: *const u16, e: *mut *const u16, b: i32, _loc: u64) -> i32 {
    wcstol(s, e, b)
}

extern "win64" fn _wcstoul_l(s: *const u16, e: *mut *const u16, b: i32, _loc: u64) -> u32 {
    wcstoul(s, e, b)
}

extern "win64" fn _wcstoll_l(s: *const u16, e: *mut *const u16, b: i32, _loc: u64) -> i64 {
    wcstoll(s, e, b)
}

extern "win64" fn _wcstoull_l(s: *const u16, e: *mut *const u16, b: i32, _loc: u64) -> u64 {
    wcstoull(s, e, b)
}

extern "win64" fn strtoimax(s: *const u8, e: *mut *const u8, b: i32) -> i64 {
    strtoll(s, e, b)
}

extern "win64" fn strtoumax(s: *const u8, e: *mut *const u8, b: i32) -> u64 {
    strtoull(s, e, b)
}

extern "win64" fn wcstoimax(s: *const u16, e: *mut *const u16, b: i32) -> i64 {
    wcstoll(s, e, b)
}

extern "win64" fn wcstoumax(s: *const u16, e: *mut *const u16, b: i32) -> u64 {
    wcstoull(s, e, b)
}

extern "win64" fn _strtoi64_l(s: *const u8, e: *mut *const u8, b: i32, _loc: u64) -> i64 {
    strtoll(s, e, b)
}

extern "win64" fn _strtoui64_l(s: *const u8, e: *mut *const u8, b: i32, _loc: u64) -> u64 {
    strtoull(s, e, b)
}

extern "win64" fn _wcstoi64_l(s: *const u16, e: *mut *const u16, b: i32, _loc: u64) -> i64 {
    wcstoll(s, e, b)
}

extern "win64" fn _wcstoui64_l(s: *const u16, e: *mut *const u16, b: i32, _loc: u64) -> u64 {
    wcstoull(s, e, b)
}

extern "win64" fn _strtoimax_l(s: *const u8, e: *mut *const u8, b: i32, _loc: u64) -> i64 {
    strtoll(s, e, b)
}

extern "win64" fn _strtoumax_l(s: *const u8, e: *mut *const u8, b: i32, _loc: u64) -> u64 {
    strtoull(s, e, b)
}

extern "win64" fn _wcstoimax_l(s: *const u16, e: *mut *const u16, b: i32, _loc: u64) -> i64 {
    wcstoll(s, e, b)
}

extern "win64" fn _wcstoumax_l(s: *const u16, e: *mut *const u16, b: i32, _loc: u64) -> u64 {
    wcstoull(s, e, b)
}

extern "win64" fn _atoi_l(s: *const u8, _loc: u64) -> i32 {
    strtol(s, core::ptr::null_mut(), 10)
}

extern "win64" fn _atol_l(s: *const u8, _loc: u64) -> i32 {
    strtol(s, core::ptr::null_mut(), 10)
}

extern "win64" fn _atoll_l(s: *const u8, _loc: u64) -> i64 {
    strtoll(s, core::ptr::null_mut(), 10)
}

extern "win64" fn _atoi64_l(s: *const u8, _loc: u64) -> i64 {
    strtoll(s, core::ptr::null_mut(), 10)
}

extern "win64" fn _wtoi_l(s: *const u16, _loc: u64) -> i32 {
    wcstol(s, core::ptr::null_mut(), 10)
}

extern "win64" fn _wtol_l(s: *const u16, _loc: u64) -> i32 {
    wcstol(s, core::ptr::null_mut(), 10)
}

extern "win64" fn _wtoll_l(s: *const u16, _loc: u64) -> i64 {
    wcstoll(s, core::ptr::null_mut(), 10)
}

extern "win64" fn _wtoi64_l(s: *const u16, _loc: u64) -> i64 {
    wcstoll(s, core::ptr::null_mut(), 10)
}

extern "win64" fn strtod_l_soft(s: *const u8, e: *mut *const u8, _loc: u64) -> f64 {
    strto_float(s, e, false)
}

extern "win64" fn strtof_l_soft(s: *const u8, e: *mut *const u8, _loc: u64) -> f32 {
    strto_float(s, e, true) as f32
}

extern "win64" fn strtold_l_soft(s: *const u8, e: *mut *const u8, _loc: u64) -> f64 {
    strto_float(s, e, false)
}

extern "win64" fn wcstod_l_soft(s: *const u16, e: *mut *const u16, _loc: u64) -> f64 {
    strto_float(s, e, false)
}

extern "win64" fn wcstof_l_soft(s: *const u16, e: *mut *const u16, _loc: u64) -> f32 {
    strto_float(s, e, true) as f32
}

extern "win64" fn wcstold_l_soft(s: *const u16, e: *mut *const u16, _loc: u64) -> f64 {
    strto_float(s, e, false)
}

extern "win64" fn _atof_l_soft(s: *const u8, _loc: u64) -> f64 {
    strto_float(s, core::ptr::null_mut(), false)
}

extern "win64" fn _wtof_l_soft(s: *const u16, _loc: u64) -> f64 {
    strto_float(s, core::ptr::null_mut(), false)
}

#[repr(C)]
struct CrtDouble {
    x: f64,
}

#[repr(C)]
struct CrtFloat {
    f: f32,
}

extern "win64" fn _atodbl_soft(out: *mut CrtDouble, s: *mut u8) -> i32 {
    if out.is_null() || s.is_null() {
        return 1;
    }
    let mut end = core::ptr::null();
    let v = strto_float(s as *const u8, &mut end, false);
    // SAFETY: validated output.
    unsafe { *out = CrtDouble { x: v } };
    if end == s as *const u8 {
        1
    } else {
        0
    }
}

extern "win64" fn _atodbl_l_soft(out: *mut CrtDouble, s: *mut u8, _loc: u64) -> i32 {
    _atodbl_soft(out, s)
}

extern "win64" fn _atoflt_soft(out: *mut CrtFloat, s: *mut u8) -> i32 {
    if out.is_null() || s.is_null() {
        return 1;
    }
    let mut end = core::ptr::null();
    let v = strto_float(s as *const u8, &mut end, true) as f32;
    // SAFETY: validated output.
    unsafe { *out = CrtFloat { f: v } };
    if end == s as *const u8 {
        1
    } else {
        0
    }
}

extern "win64" fn _atoflt_l_soft(out: *mut CrtFloat, s: *mut u8, _loc: u64) -> i32 {
    _atoflt_soft(out, s)
}

// ---- ecvt / fcvt / gcvt --------------------------------------------------------------

fn format_e_parts(ax: f64, prec: usize) -> (Vec<u8>, i32) {
    let fmt = alloc::format!("%.{}e", prec);
    let args = [ax.to_bits()];
    let Some(s) = super::printf::format_narrow(0, fmt.as_bytes(), &args) else {
        return (alloc::vec![b'0'; prec + 1], 0);
    };
    let (mant, exp) = s.split_once(|c| c == 'e' || c == 'E').unwrap_or((&s, "0"));
    let mut digits: Vec<u8> = mant.bytes().filter(|b| b.is_ascii_digit()).collect();
    digits.resize(prec + 1, b'0');
    digits.truncate(prec + 1);
    (digits, exp.parse().unwrap_or(0))
}

fn ecvt_parts(value: f64, digits: i32) -> (Vec<u8>, i32, i32) {
    let sign = (value.to_bits() >> 63 != 0) as i32;
    let ax = f64::from_bits(value.to_bits() & !(1u64 << 63));
    let nd = digits.max(0) as usize;
    if !ax.is_finite() || ax == 0.0 {
        return (alloc::vec![b'0'; nd.max(1)], 1, sign);
    }
    if nd == 0 {
        let (_, exp) = format_e_parts(ax, 0);
        return (Vec::new(), exp + 1, sign);
    }
    let (d, exp) = format_e_parts(ax, nd - 1);
    (d, exp + 1, sign)
}

fn fcvt_parts(value: f64, ndigits: i32) -> (Vec<u8>, i32, i32) {
    let sign = (value.to_bits() >> 63 != 0) as i32;
    let ax = f64::from_bits(value.to_bits() & !(1u64 << 63));
    let nd = ndigits.max(0) as usize;
    if !ax.is_finite() || ax == 0.0 {
        return (alloc::vec![b'0'; nd + 1], 1, sign);
    }
    let (_, first_exp) = format_e_parts(ax, nd);
    let decpt = first_exp + 1;
    let count = decpt + nd as i32;
    if count <= 0 {
        return (alloc::vec![b'0'], decpt, sign);
    }
    let (d, _) = format_e_parts(ax, (count - 1) as usize);
    (d, decpt, sign)
}

extern "win64" fn _ecvt_soft(value: f64, digits: i32, decpt: *mut i32, sign: *mut i32) -> *mut u8 {
    validate!(digits >= 0, EINVAL, core::ptr::null_mut());
    let (d, dp, sg) = ecvt_parts(value, digits);
    let b = &mut ptd().convert_text;
    b.clear();
    b.extend_from_slice(&d);
    b.push(0);
    if !decpt.is_null() {
        // SAFETY: caller's out pointer.
        unsafe { *decpt = dp };
    }
    if !sign.is_null() {
        // SAFETY: caller's out pointer.
        unsafe { *sign = sg };
    }
    b.as_mut_ptr()
}

extern "win64" fn _fcvt_soft(value: f64, ndigits: i32, decpt: *mut i32, sign: *mut i32) -> *mut u8 {
    let (d, dp, sg) = fcvt_parts(value, ndigits);
    let b = &mut ptd().convert_text;
    b.clear();
    b.extend_from_slice(&d);
    b.push(0);
    if !decpt.is_null() {
        // SAFETY: caller's out pointer.
        unsafe { *decpt = dp };
    }
    if !sign.is_null() {
        // SAFETY: caller's out pointer.
        unsafe { *sign = sg };
    }
    b.as_mut_ptr()
}

extern "win64" fn _gcvt_soft(value: f64, digits: i32, buffer: *mut u8) -> *mut u8 {
    validate!(!buffer.is_null() && digits >= 0, EINVAL, core::ptr::null_mut());
    let fmt = alloc::format!("%.{}g", digits.max(1));
    let args = [value.to_bits()];
    let text =
        super::printf::format_narrow(0, fmt.as_bytes(), &args).unwrap_or_else(|| alloc::string::String::from("0"));
    // SAFETY: caller's buffer is large enough for the result.
    unsafe {
        core::ptr::copy_nonoverlapping(text.as_ptr(), buffer, text.len());
        *buffer.add(text.len()) = 0;
    }
    buffer
}

extern "win64" fn ecvt_s_soft(
    buffer: *mut u8,
    size: usize,
    value: f64,
    digits: i32,
    decpt: *mut i32,
    sign: *mut i32,
) -> i32 {
    validate!(!buffer.is_null() && size > 0 && !decpt.is_null() && !sign.is_null(), EINVAL, EINVAL);
    validate!(digits >= 0, EINVAL, EINVAL);
    let (d, dp, sg) = ecvt_parts(value, digits);
    if d.len() + 1 > size {
        // SAFETY: size > 0.
        unsafe { *buffer = 0 };
        set_errno(ERANGE);
        return ERANGE;
    }
    // SAFETY: validated buffer with room for d + NUL.
    unsafe {
        core::ptr::copy_nonoverlapping(d.as_ptr(), buffer, d.len());
        *buffer.add(d.len()) = 0;
        *decpt = dp;
        *sign = sg;
    }
    0
}

extern "win64" fn fcvt_s_soft(
    buffer: *mut u8,
    size: usize,
    value: f64,
    ndigits: i32,
    decpt: *mut i32,
    sign: *mut i32,
) -> i32 {
    validate!(!buffer.is_null() && size > 0 && !decpt.is_null() && !sign.is_null(), EINVAL, EINVAL);
    let (d, dp, sg) = fcvt_parts(value, ndigits);
    if d.len() + 1 > size {
        // SAFETY: size > 0.
        unsafe { *buffer = 0 };
        set_errno(ERANGE);
        return ERANGE;
    }
    // SAFETY: validated buffer with room for d + NUL.
    unsafe {
        core::ptr::copy_nonoverlapping(d.as_ptr(), buffer, d.len());
        *buffer.add(d.len()) = 0;
        *decpt = dp;
        *sign = sg;
    }
    0
}

extern "win64" fn gcvt_s_soft(buffer: *mut u8, size: usize, value: f64, digits: i32) -> i32 {
    validate!(!buffer.is_null() && size > 0 && digits >= 0, EINVAL, EINVAL);
    let fmt = alloc::format!("%.{}g", digits.max(1));
    let args = [value.to_bits()];
    let text =
        super::printf::format_narrow(0, fmt.as_bytes(), &args).unwrap_or_else(|| alloc::string::String::from("0"));
    if text.len() + 1 > size {
        // SAFETY: size > 0.
        unsafe { *buffer = 0 };
        set_errno(ERANGE);
        return ERANGE;
    }
    // SAFETY: validated buffer with room for text + NUL.
    unsafe {
        core::ptr::copy_nonoverlapping(text.as_ptr(), buffer, text.len());
        *buffer.add(text.len()) = 0;
    }
    0
}

#[unsafe(naked)]
extern "win64" fn _ecvt_s() {
    core::arch::naked_asm!(
        "mov rax, [rsp + 40]",
        "mov r10, [rsp + 48]",
        "movq r8, xmm2",
        "sub rsp, 0x38",
        "mov [rsp + 32], rax",
        "mov [rsp + 40], r10",
        "call {imp}",
        "add rsp, 0x38",
        "ret",
        imp = sym ecvt_s_soft,
    )
}

#[unsafe(naked)]
extern "win64" fn _fcvt_s() {
    core::arch::naked_asm!(
        "mov rax, [rsp + 40]",
        "mov r10, [rsp + 48]",
        "movq r8, xmm2",
        "sub rsp, 0x38",
        "mov [rsp + 32], rax",
        "mov [rsp + 40], r10",
        "call {imp}",
        "add rsp, 0x38",
        "ret",
        imp = sym fcvt_s_soft,
    )
}

pub fn exports() -> Vec<(&'static str, u64)> {
    let mut v = export_table![
        strtol,
        strtoul,
        strtoll,
        strtoull,
        wcstol,
        wcstoul,
        wcstoll,
        wcstoull,
        atoi,
        atol,
        atoll,
        _wtoi,
        _wtol,
        _wtoll,
        strtod,
        strtof,
        strtold,
        wcstod,
        wcstof,
        wcstold,
        atof,
        _wtof,
        _itoa_s,
        _ltoa_s,
        _ultoa_s,
        _i64toa_s,
        _ui64toa_s,
        _itow_s,
        _ltow_s,
        _ultow_s,
        _i64tow_s,
        _ui64tow_s,
        _itoa,
        _ltoa,
        _ultoa,
        _i64toa,
        _ui64toa,
        _itow,
        _ltow,
        _i64tow,
        _ultow,
        _ui64tow,
        _strtol_l,
        _strtoul_l,
        _strtoll_l,
        _strtoull_l,
        _wcstol_l,
        _wcstoul_l,
        _wcstoll_l,
        _wcstoull_l,
        _strtoi64_l,
        _strtoui64_l,
        _wcstoi64_l,
        _wcstoui64_l,
        _strtoimax_l,
        _strtoumax_l,
        _wcstoimax_l,
        _wcstoumax_l,
        _atoi_l,
        _atol_l,
        _atoll_l,
        _atoi64_l,
        _wtoi_l,
        _wtol_l,
        _wtoll_l,
        _wtoi64_l,
        _atodbl,
        _atodbl_l,
        _atoflt,
        _atoflt_l,
        _strtod_l,
        _strtof_l,
        _strtold_l,
        _wcstod_l,
        _wcstof_l,
        _wcstold_l,
        _atof_l,
        _wtof_l,
        _ecvt,
        _fcvt,
        _gcvt,
        _ecvt_s,
        _fcvt_s,
        _gcvt_s,
        strtoimax,
        strtoumax,
        wcstoimax,
        wcstoumax,
    ];
    // The 64-bit names of the same functions.
    v.extend([
        ("_strtoi64", strtoll as *const () as u64),
        ("_strtoui64", strtoull as *const () as u64),
        ("_wcstoi64", wcstoll as *const () as u64),
        ("_wcstoui64", wcstoull as *const () as u64),
        ("_atoi64", atoll as *const () as u64),
        ("_wtoi64", _wtoll as *const () as u64),
    ]);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cstr_test(s: &[u8]) -> alloc::vec::Vec<u8> {
        let mut v = s.to_vec();
        v.push(0);
        v
    }

    fn parse(s: &[u8]) -> (Option<f64>, usize, bool) {
        let v = cstr_test(s);
        let p = parse_float(v.as_ptr(), false);
        let ok = p.len > 0 && p.len + 1 == v.len();
        (ok.then_some(p.value), p.len, p.range)
    }

    #[test]
    fn decimal_float_parsing() {
        assert_eq!(parse(b"1.25").0, Some(1.25));
        assert_eq!(parse(b"-0x1.8p+2").0, Some(-6.0));
        assert_eq!(parse(b"0x1p-1074").0, Some(f64::from_bits(1)));
        assert_eq!(parse(b"1e2").0, Some(100.0));
        let (v, len, range) = parse(b"1e400");
        assert!(v.unwrap().is_infinite() && range);
        let (v, _, range) = parse(b"1e-400");
        assert!(v.unwrap() == 0.0 && range);
        // An incomplete exponent is not a complete scanf item.
        let v = cstr_test(b"1e+");
        assert!(scan_float(&v, false).is_none());
        // Leading/intra fractional zeros keep the exponent right.
        assert_eq!(parse(b"0.0012").0, Some(0.0012));
        assert_eq!(parse(b"00012.50").0, Some(12.5));
        assert_eq!(parse(b".5").0, Some(0.5));
    }

    #[test]
    fn integer_to_text_and_ranges() {
        let mut buf = [0u8; 66];
        assert_eq!(to_text_s(-42, 32, true, buf.as_mut_ptr(), buf.len(), 10), 0);
        assert_eq!(&buf[..4], b"-42\0");
        assert_eq!(to_text_s(-1, 32, true, buf.as_mut_ptr(), buf.len(), 16), 0);
        assert_eq!(&buf[..9], b"ffffffff\0");
        let mut small = [1u8; 2];
        assert_eq!(to_text_s(1234, 32, true, small.as_mut_ptr(), 2, 10), ERANGE);
        assert_eq!(&int_text(255, 32, 16, false)[..], b"ff");
    }

    #[test]
    fn ecvt_fcvt_gcvt() {
        let mut dp = 0;
        let mut sg = 0;
        let p = _ecvt_soft(123.456, 5, &mut dp, &mut sg);
        assert_eq!(unsafe { cstr(p) }, b"12346");
        assert_eq!((dp, sg), (3, 0));
        let p = _ecvt_soft(0.0, 4, &mut dp, &mut sg);
        assert_eq!(unsafe { cstr(p) }, b"0000");
        assert_eq!((dp, sg), (1, 0));
        let p = _ecvt_soft(-0.00123, 3, &mut dp, &mut sg);
        assert_eq!(unsafe { cstr(p) }, b"123");
        assert_eq!((dp, sg), (-2, 1));
        let p = _fcvt_soft(123.456, 2, &mut dp, &mut sg);
        assert_eq!(unsafe { cstr(p) }, b"12346");
        assert_eq!((dp, sg), (3, 0));
        let p = _fcvt_soft(0.0, 3, &mut dp, &mut sg);
        assert_eq!(unsafe { cstr(p) }, b"0000");
        let p = _fcvt_soft(0.00123, 6, &mut dp, &mut sg);
        assert_eq!(unsafe { cstr(p) }, b"1230");
        assert_eq!(dp, -2);
        let mut b = [0u8; 32];
        assert_eq!(_gcvt_soft(123.456, 5, b.as_mut_ptr()), b.as_mut_ptr());
        assert_eq!(unsafe { cstr(b.as_ptr()) }, b"123.46");
        assert_eq!(_gcvt_soft(1.0, 6, b.as_mut_ptr()), b.as_mut_ptr());
        assert_eq!(unsafe { cstr(b.as_ptr()) }, b"1");
        let mut small = [0u8; 3];
        assert_eq!(ecvt_s_soft(b.as_mut_ptr(), b.len(), 123.456, 5, &mut dp, &mut sg), 0);
        assert_eq!(unsafe { cstr(b.as_ptr()) }, b"12346");
        assert_eq!(ecvt_s_soft(small.as_mut_ptr(), small.len(), 123.456, 5, &mut dp, &mut sg), ERANGE);
        assert_eq!(small[0], 0);
        assert_eq!(gcvt_s_soft(b.as_mut_ptr(), b.len(), 123.456, 5), 0);
        assert_eq!(unsafe { cstr(b.as_ptr()) }, b"123.46");
        let ecvt_s: extern "win64" fn(*mut u8, usize, f64, i32, *mut i32, *mut i32) -> i32 =
            unsafe { core::mem::transmute(_ecvt_s as *const () as usize) };
        let mut b2 = [0u8; 32];
        assert_eq!(ecvt_s(b2.as_mut_ptr(), b2.len(), 123.456, 5, &mut dp, &mut sg), 0);
        assert_eq!(unsafe { cstr(b2.as_ptr()) }, b"12346");
        assert_eq!((dp, sg), (3, 0));
    }

    #[test]
    fn strtol_and_float_locale_aliases() {
        let a = cstr_test(b"-42");
        let mut end = core::ptr::null();
        let v = strtol(a.as_ptr(), &mut end, 0);
        assert_eq!(v, -42);
        assert_eq!(end as usize, a.as_ptr() as usize + 3);
        let w = [b'4' as u16, b'2' as u16, 0];
        assert_eq!(wcstol(w.as_ptr(), core::ptr::null_mut(), 10), 42);
    }
}

xmm_abi! {
    strtod => strtod_soft [] "movq xmm0, rax";
    strtof => strtof_soft [] "movd xmm0, eax";
    strtold => strtold_soft [] "movq xmm0, rax";
    wcstod => wcstod_soft [] "movq xmm0, rax";
    wcstof => wcstof_soft [] "movd xmm0, eax";
    wcstold => wcstold_soft [] "movq xmm0, rax";
    atof => atof_soft [] "movq xmm0, rax";
    _wtof => _wtof_soft [] "movq xmm0, rax";
    _strtod_l => strtod_l_soft [] "movq xmm0, rax";
    _strtof_l => strtof_l_soft [] "movd xmm0, eax";
    _strtold_l => strtold_l_soft [] "movq xmm0, rax";
    _wcstod_l => wcstod_l_soft [] "movq xmm0, rax";
    _wcstof_l => wcstof_l_soft [] "movd xmm0, eax";
    _wcstold_l => wcstold_l_soft [] "movq xmm0, rax";
    _atof_l => _atof_l_soft [] "movq xmm0, rax";
    _wtof_l => _wtof_l_soft [] "movq xmm0, rax";
    _atodbl => _atodbl_soft [] "";
    _atodbl_l => _atodbl_l_soft [] "";
    _atoflt => _atoflt_soft [] "";
    _atoflt_l => _atoflt_l_soft [] "";
    _ecvt => _ecvt_soft ["movq rcx, xmm0"] "";
    _fcvt => _fcvt_soft ["movq rcx, xmm0"] "";
    _gcvt => _gcvt_soft ["movq rcx, xmm0"] "";
    _gcvt_s => gcvt_s_soft ["movq r8, xmm2"] "";
}
