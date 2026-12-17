//! Multibyte cursor movement and conversions for the supported C and
//! C.UTF-8 locales: stateless and restartable conversions, mbstate_t
//! handling, and the legacy _mb* helpers.

use super::locale::{self, Locale, LC_CTYPE};
use super::*;

fn decode(p: *const u8) -> Option<(u32, usize)> {
    let mut bytes = [0u8; 4];
    // SAFETY: the caller supplies a NUL-terminated multibyte string.
    bytes[0] = unsafe { *p };
    if !locale::ctype_utf8() || bytes[0] < 128 {
        return locale::mb_char(&bytes[..1]);
    }
    let n = match bytes[0] {
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => return None,
    };
    for (i, b) in bytes.iter_mut().enumerate().take(n).skip(1) {
        // SAFETY: stop at NUL before advancing again.
        *b = unsafe { *p.add(i) };
        if *b == 0 {
            return None;
        }
    }
    locale::mb_char(&bytes[..n])
}

extern "win64" fn _mbsinc(p: *const u8) -> *const u8 {
    validate!(!p.is_null(), EINVAL, core::ptr::null());
    let n = decode(p).map_or(1, |(_, n)| n.max(1));
    // SAFETY: decoded one character, or one byte on an invalid byte.
    unsafe { p.add(n) }
}

fn mbsinc_loc(loc: Locale, p: *const u8) -> *const u8 {
    if p.is_null() {
        return core::ptr::null();
    }
    let n = if loc.utf8(LC_CTYPE) { decode_loc_utf8(p).map_or(1, |(_, n)| n.max(1)) } else { 1 };
    // SAFETY: decoded one character, or one byte on an invalid byte.
    unsafe { p.add(n) }
}

fn decode_loc_utf8(p: *const u8) -> Option<(u32, usize)> {
    let mut bytes = [0u8; 4];
    // SAFETY: a NUL-terminated multibyte string.
    bytes[0] = unsafe { *p };
    if bytes[0] < 128 {
        return Some((bytes[0] as u32, if bytes[0] == 0 { 0 } else { 1 }));
    }
    let n = match bytes[0] {
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => return None,
    };
    for (i, b) in bytes.iter_mut().enumerate().take(n).skip(1) {
        // SAFETY: stop at NUL before advancing again.
        *b = unsafe { *p.add(i) };
        if *b == 0 {
            return None;
        }
    }
    locale::mb_char_loc(Locale::C_UTF8, &bytes[..n])
}

extern "win64" fn _mbsinc_l(p: *const u8, loc: u64) -> *const u8 {
    validate!(!p.is_null(), EINVAL, core::ptr::null());
    mbsinc_loc(locale::from_ptr(loc), p)
}

fn mbsdec_loc(loc: Locale, start: *const u8, current: *const u8) -> *const u8 {
    if start.is_null() || current.is_null() || start >= current {
        return core::ptr::null();
    }
    let mut p = start;
    while p < current {
        // SAFETY: the caller supplies current within the same string.
        if unsafe { *p } == 0 {
            return core::ptr::null();
        }
        let next = mbsinc_loc(loc, p);
        if next >= current {
            return p;
        }
        p = next;
    }
    core::ptr::null()
}

extern "win64" fn _mbsdec(start: *const u8, current: *const u8) -> *const u8 {
    validate!(!start.is_null() && !current.is_null(), EINVAL, core::ptr::null());
    mbsdec_loc(locale::mb_locale(), start, current)
}

extern "win64" fn _mbsdec_l(start: *const u8, current: *const u8, loc: u64) -> *const u8 {
    validate!(!start.is_null() && !current.is_null(), EINVAL, core::ptr::null());
    mbsdec_loc(locale::from_ptr(loc), start, current)
}

extern "win64" fn _mbclen(p: *const u8) -> i32 {
    validate!(!p.is_null(), EINVAL, 1);
    decode(p).map_or(1, |(_, n)| n.max(1) as i32)
}

extern "win64" fn _mbclen_l(p: *const u8, loc: u64) -> i32 {
    validate!(!p.is_null(), EINVAL, 1);
    let loc = locale::from_ptr(loc);
    if !loc.utf8(LC_CTYPE) {
        return 1;
    }
    decode_loc_utf8(p).map_or(1, |(_, n)| n.max(2) as i32).min(4)
}

extern "win64" fn _mbslen(p: *const u8) -> usize {
    if p.is_null() {
        return 0;
    }
    let mut n = 0usize;
    let mut q = p;
    loop {
        // SAFETY: NUL-terminated string.
        if unsafe { *q } == 0 {
            return n;
        }
        let step = decode(q).map_or(1, |(_, k)| k.max(1));
        // SAFETY: step stays at or before the terminator.
        q = unsafe { q.add(step) };
        n += 1;
    }
}

extern "win64" fn _mbslen_l(p: *const u8, loc: u64) -> usize {
    if p.is_null() {
        return 0;
    }
    let loc = locale::from_ptr(loc);
    let mut n = 0usize;
    let mut q = p;
    loop {
        if unsafe { *q } == 0 {
            return n;
        }
        q = mbsinc_loc(loc, q);
        n += 1;
    }
}

extern "win64" fn _mbstrlen(p: *const u8) -> usize {
    _mbslen(p)
}

extern "win64" fn _mbstrlen_l(p: *const u8, loc: u64) -> usize {
    _mbslen_l(p, loc)
}

extern "win64" fn _mbstrnlen(p: *const u8, max: usize) -> usize {
    if p.is_null() {
        return 0;
    }
    let mut n = 0usize;
    let mut q = p;
    while n < max {
        if unsafe { *q } == 0 {
            break;
        }
        let step = decode(q).map_or(1, |(_, k)| k.max(1));
        q = unsafe { q.add(step) };
        n += 1;
    }
    n
}

extern "win64" fn _mbstrnlen_l(p: *const u8, max: usize, loc: u64) -> usize {
    if p.is_null() {
        return 0;
    }
    let loc = locale::from_ptr(loc);
    let mut n = 0usize;
    let mut q = p;
    while n < max {
        if unsafe { *q } == 0 {
            break;
        }
        q = mbsinc_loc(loc, q);
        n += 1;
    }
    n
}

extern "win64" fn _mbsnextc(p: *const u8) -> u32 {
    if p.is_null() {
        return 0;
    }
    unsafe { *p as u32 }
}

extern "win64" fn _mbsnextc_l(p: *const u8, _loc: u64) -> u32 {
    _mbsnextc(p)
}

extern "win64" fn _mbsninc(p: *const u8, n: usize) -> *const u8 {
    if p.is_null() {
        return core::ptr::null();
    }
    let mut q = p;
    for _ in 0..n {
        if unsafe { *q } == 0 {
            return q;
        }
        q = _mbsinc(q);
    }
    q
}

extern "win64" fn _mbsninc_l(p: *const u8, n: usize, loc: u64) -> *const u8 {
    if p.is_null() {
        return core::ptr::null();
    }
    let loc = locale::from_ptr(loc);
    let mut q = p;
    for _ in 0..n {
        if unsafe { *q } == 0 {
            return q;
        }
        q = mbsinc_loc(loc, q);
    }
    q
}

// ---- mbstate_t ----------------------------------------------------------------------

const KIND_PARTIAL: u64 = 1;
const KIND_LOW: u64 = 2;
const KIND_HIGH: u64 = 3;

fn ps_ptr(ps: *mut u64) -> *mut u64 {
    if ps.is_null() {
        // SAFETY: per-thread Ptd is private to this thread.
        let p = ptd();
        &raw mut (*p).mbstate
    } else {
        ps
    }
}

fn ps_load(p: *mut u64) -> u64 {
    // SAFETY: caller's mbstate_t or our thread-local state.
    unsafe { core::ptr::read_unaligned(p) }
}

fn ps_store(p: *mut u64, v: u64) {
    // SAFETY: as above.
    unsafe { core::ptr::write_unaligned(p, v) }
}

fn st_partial(expected: usize, count: usize, bytes: &[u8; 3]) -> u64 {
    KIND_PARTIAL
        | ((expected as u64) << 8)
        | ((count as u64) << 16)
        | ((bytes[0] as u64) << 24)
        | ((bytes[1] as u64) << 32)
        | ((bytes[2] as u64) << 40)
}

fn utf8_expected(b: u8) -> Option<usize> {
    Some(match b {
        0x00..=0x7f => 1,
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => return None,
    })
}

fn invalid_utf8(ps: *mut u64) -> usize {
    ps_store(ps, 0);
    set_errno(EILSEQ);
    usize::MAX
}

/// mbrtowc/mbrtoc16 core: 16-bit wchar_t output. Returns the standard
/// mbrtowc result (0, bytes consumed, -2 or -1), except that a 4-byte
/// UTF-8 character is split across calls the way Windows does: three bytes
/// produce the high surrogate and the fourth produces the low surrogate.
fn mb_decode(loc: Locale, pwc: *mut u16, s: *const u8, n: usize, ps: *mut u64) -> usize {
    let p = ps_ptr(ps);
    if s.is_null() {
        ps_store(p, 0);
        return 0;
    }
    if n == 0 {
        return usize::MAX - 1; // (size_t)-2
    }
    if !loc.utf8(LC_CTYPE) {
        // SAFETY: s has at least one byte.
        let b = unsafe { *s };
        if b == 0 {
            if !pwc.is_null() {
                // SAFETY: caller's wchar_t.
                unsafe { *pwc = 0 };
            }
            return 0;
        }
        if !pwc.is_null() {
            unsafe { *pwc = b as u16 };
        }
        return 1;
    }
    let st = ps_load(p);
    if st & 0xff == KIND_LOW {
        // The fourth byte of a 4-byte character completes the low surrogate.
        // SAFETY: s has at least one byte.
        let b3 = unsafe { *s };
        if !(0x80..=0xbf).contains(&b3) {
            return invalid_utf8(p);
        }
        let b2 = ((st >> 8) & 0xff) as u32;
        let low = 0xDC00 | ((b2 & 0x0f) << 6) | (b3 as u32 & 0x3f);
        if !pwc.is_null() {
            // SAFETY: caller's wchar_t.
            unsafe { *pwc = low as u16 };
        }
        ps_store(p, 0);
        return 1;
    }
    let mut buf = [0u8; 4];
    let mut have;
    let expected;
    let mut consumed;
    if st & 0xff == KIND_PARTIAL {
        expected = ((st >> 8) & 0xff) as usize;
        have = ((st >> 16) & 0xff) as usize;
        buf[0] = ((st >> 24) & 0xff) as u8;
        buf[1] = ((st >> 32) & 0xff) as u8;
        buf[2] = ((st >> 40) & 0xff) as u8;
        consumed = 0usize;
    } else {
        // SAFETY: s[0] is readable (n > 0).
        let b0 = unsafe { *s };
        if b0 == 0 {
            if !pwc.is_null() {
                // SAFETY: caller's wchar_t.
                unsafe { *pwc = 0 };
            }
            ps_store(p, 0);
            return 0;
        }
        let Some(e) = utf8_expected(b0) else { return invalid_utf8(p) };
        if e == 1 {
            if !pwc.is_null() {
                // SAFETY: caller's wchar_t.
                unsafe { *pwc = b0 as u16 };
            }
            return 1;
        }
        expected = e;
        buf[0] = b0;
        have = 1;
        consumed = 1;
    }
    while have < expected {
        if consumed >= n || have >= 4 {
            ps_store(p, st_partial(expected, have, &[buf[0], buf[1], buf[2]]));
            return usize::MAX - 1;
        }
        // SAFETY: consumed < n.
        let b = unsafe { *s.add(consumed) };
        if (b & 0xc0) != 0x80 {
            return invalid_utf8(p);
        }
        if have == 1 {
            // Second-byte range restrictions for overlongs and surrogates.
            let ok = match (expected, buf[0]) {
                (3, 0xe0) => (0xa0..=0xbf).contains(&b),
                (3, 0xed) => (0x80..=0x9f).contains(&b),
                (4, 0xf0) => (0x90..=0xbf).contains(&b),
                (4, 0xf4) => (0x80..=0x8f).contains(&b),
                _ => true,
            };
            if !ok {
                return invalid_utf8(p);
            }
        }
        buf[have] = b;
        have += 1;
        consumed += 1;
        if expected == 4 && have == 3 {
            let prefix =
                (((buf[0] & 0x07) as u32) << 18) | (((buf[1] & 0x3f) as u32) << 12) | (((buf[2] & 0x3f) as u32) << 6);
            if !(0x10000..=0x10ffc0).contains(&prefix) {
                return invalid_utf8(p);
            }
            let high = 0xd800 + ((prefix - 0x10000) >> 10);
            if !pwc.is_null() {
                // SAFETY: caller's wchar_t.
                unsafe { *pwc = high as u16 };
            }
            ps_store(p, KIND_LOW | ((buf[2] as u64) << 8));
            return consumed;
        }
    }
    let s_str = match core::str::from_utf8(&buf[..expected]) {
        Ok(s) => s,
        Err(_) => return invalid_utf8(p),
    };
    let ch = match s_str.chars().next() {
        Some(c) => c as u32,
        None => return invalid_utf8(p),
    };
    if !pwc.is_null() {
        // SAFETY: caller's wchar_t.
        unsafe { *pwc = ch as u16 };
    }
    ps_store(p, 0);
    consumed
}

extern "win64" fn mbrtowc(pwc: *mut u16, s: *const u8, n: usize, ps: *mut u64) -> usize {
    mb_decode(locale::mb_locale(), pwc, s, n, ps)
}

extern "win64" fn mbrlen(s: *const u8, n: usize, ps: *mut u64) -> usize {
    mb_decode(locale::mb_locale(), core::ptr::null_mut(), s, n, ps)
}

extern "win64" fn _mbrtowc_l(pwc: *mut u16, s: *const u8, n: usize, ps: *mut u64, loc: u64) -> usize {
    mb_decode(locale::from_ptr(loc), pwc, s, n, ps)
}

extern "win64" fn _mbrlen_l(s: *const u8, n: usize, ps: *mut u64, loc: u64) -> usize {
    mb_decode(locale::from_ptr(loc), core::ptr::null_mut(), s, n, ps)
}

fn decode_one_bounded(loc: Locale, p: *const u8, n: usize) -> Option<(u32, usize)> {
    if n == 0 {
        return None;
    }
    // SAFETY: n > 0.
    let b0 = unsafe { *p };
    if !loc.utf8(LC_CTYPE) || b0 < 0x80 {
        return Some((b0 as u32, if b0 == 0 { 0 } else { 1 }));
    }
    let expected = utf8_expected(b0)?;
    if expected == 1 {
        return Some((b0 as u32, 1));
    }
    if n < expected {
        return None;
    }
    // SAFETY: n >= expected bytes.
    let bytes = unsafe { core::slice::from_raw_parts(p, expected) };
    let s = core::str::from_utf8(bytes).ok()?;
    Some((s.chars().next()? as u32, expected))
}

extern "win64" fn mbtowc(pwc: *mut u16, s: *const u8, n: usize) -> i32 {
    if s.is_null() {
        let p = ps_ptr(core::ptr::null_mut());
        ps_store(p, 0);
        return 0;
    }
    if n == 0 {
        set_errno(EILSEQ);
        return -1;
    }
    let loc = locale::mb_locale();
    let Some((cp, len)) = decode_one_bounded(loc, s, n) else {
        set_errno(EILSEQ);
        return -1;
    };
    if cp == 0 {
        if !pwc.is_null() {
            unsafe { *pwc = 0 };
        }
        return 0;
    }
    if cp > 0xffff {
        set_errno(EILSEQ);
        return -1;
    }
    if !pwc.is_null() {
        // SAFETY: caller's wchar_t.
        unsafe { *pwc = cp as u16 };
    }
    len as i32
}

extern "win64" fn _mbtowc_l(pwc: *mut u16, s: *const u8, n: usize, loc: u64) -> i32 {
    if s.is_null() {
        return 0;
    }
    if n == 0 {
        set_errno(EILSEQ);
        return -1;
    }
    let loc = locale::from_ptr(loc);
    let Some((cp, len)) = decode_one_bounded(loc, s, n) else {
        set_errno(EILSEQ);
        return -1;
    };
    if cp == 0 {
        if !pwc.is_null() {
            unsafe { *pwc = 0 };
        }
        return 0;
    }
    if cp > 0xffff {
        set_errno(EILSEQ);
        return -1;
    }
    if !pwc.is_null() {
        unsafe { *pwc = cp as u16 };
    }
    len as i32
}

extern "win64" fn mblen(s: *const u8, n: usize) -> i32 {
    mbtowc(core::ptr::null_mut(), s, n)
}

extern "win64" fn _mblen_l(s: *const u8, n: usize, loc: u64) -> i32 {
    _mbtowc_l(core::ptr::null_mut(), s, n, loc)
}

fn encode_char(loc: Locale, wc: u16, out: &mut [u8; 4]) -> Option<usize> {
    if loc.utf8(LC_CTYPE) {
        if (0xd800..=0xdfff).contains(&wc) {
            return None;
        }
        let ch = char::from_u32(wc as u32)?;
        let s = ch.encode_utf8(out);
        Some(s.len())
    } else {
        out[0] = u8::try_from(wc).ok()?;
        Some(1)
    }
}

fn mb_encode(loc: Locale, s: *mut u8, wc: u16, ps: *mut u64) -> usize {
    let p = ps_ptr(ps);
    if s.is_null() {
        ps_store(p, 0);
        return 1;
    }
    let st = ps_load(p);
    if st & 0xff == KIND_HIGH {
        let high = ((st >> 8) & 0xffff) as u16;
        if !(0xdc00..=0xdfff).contains(&wc) || !loc.utf8(LC_CTYPE) {
            ps_store(p, 0);
            set_errno(EILSEQ);
            return usize::MAX;
        }
        let cp = 0x10000u32 + (((high as u32 - 0xd800) << 10) | (wc as u32 - 0xdc00));
        let Some(ch) = char::from_u32(cp) else {
            ps_store(p, 0);
            set_errno(EILSEQ);
            return usize::MAX;
        };
        let mut buf = [0u8; 4];
        let bytes = ch.encode_utf8(&mut buf).as_bytes();
        // SAFETY: caller's buffer has room for one character.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), s, bytes.len()) };
        ps_store(p, 0);
        return bytes.len();
    }
    if loc.utf8(LC_CTYPE) && (0xd800..=0xdbff).contains(&wc) {
        ps_store(p, KIND_HIGH | ((wc as u64) << 8));
        return 0;
    }
    if loc.utf8(LC_CTYPE) && (0xdc00..=0xdfff).contains(&wc) {
        ps_store(p, 0);
        set_errno(EILSEQ);
        return usize::MAX;
    }
    let mut buf = [0u8; 4];
    let Some(n) = encode_char(loc, wc, &mut buf) else {
        ps_store(p, 0);
        set_errno(EILSEQ);
        return usize::MAX;
    };
    // SAFETY: caller's buffer has room for one character.
    unsafe { core::ptr::copy_nonoverlapping(buf.as_ptr(), s, n) };
    ps_store(p, 0);
    n
}

extern "win64" fn wcrtomb(s: *mut u8, wc: u16, ps: *mut u64) -> usize {
    mb_encode(locale::mb_locale(), s, wc, ps)
}

extern "win64" fn _wcrtomb_l(s: *mut u8, wc: u16, ps: *mut u64, loc: u64) -> usize {
    mb_encode(locale::from_ptr(loc), s, wc, ps)
}

extern "win64" fn c16rtomb(s: *mut u8, c16: u16, ps: *mut u64) -> usize {
    mb_encode(locale::mb_locale(), s, c16, ps)
}

const KIND_C16_LOW: u64 = 4;

enum Decode {
    Bytes(usize, u32),
    Nul,
    Incomplete,
    Invalid,
}

fn decode_complete(loc: Locale, s: *const u8, n: usize, p: *mut u64) -> Decode {
    if n == 0 {
        return Decode::Incomplete;
    }
    if !loc.utf8(LC_CTYPE) {
        // SAFETY: n > 0.
        let b = unsafe { *s };
        if b == 0 {
            ps_store(p, 0);
            return Decode::Nul;
        }
        return Decode::Bytes(1, b as u32);
    }
    let st = ps_load(p);
    let mut buf = [0u8; 4];
    let mut have;
    let expected;
    let mut consumed;
    if st & 0xff == KIND_PARTIAL {
        expected = ((st >> 8) & 0xff) as usize;
        have = ((st >> 16) & 0xff) as usize;
        buf[0] = ((st >> 24) & 0xff) as u8;
        buf[1] = ((st >> 32) & 0xff) as u8;
        buf[2] = ((st >> 40) & 0xff) as u8;
        consumed = 0usize;
    } else {
        // SAFETY: n > 0.
        let b0 = unsafe { *s };
        if b0 == 0 {
            ps_store(p, 0);
            return Decode::Nul;
        }
        let Some(e) = utf8_expected(b0) else { return Decode::Invalid };
        if e == 1 {
            ps_store(p, 0);
            return Decode::Bytes(1, b0 as u32);
        }
        expected = e;
        buf[0] = b0;
        have = 1;
        consumed = 1;
    }
    while have < expected {
        if consumed >= n {
            ps_store(p, st_partial(expected, have, &[buf[0], buf[1], buf[2]]));
            return Decode::Incomplete;
        }
        // SAFETY: consumed < n.
        let b = unsafe { *s.add(consumed) };
        if (b & 0xc0) != 0x80 {
            return Decode::Invalid;
        }
        if have == 1 {
            let ok = match (expected, buf[0]) {
                (3, 0xe0) => (0xa0..=0xbf).contains(&b),
                (3, 0xed) => (0x80..=0x9f).contains(&b),
                (4, 0xf0) => (0x90..=0xbf).contains(&b),
                (4, 0xf4) => (0x80..=0x8f).contains(&b),
                _ => true,
            };
            if !ok {
                return Decode::Invalid;
            }
        }
        buf[have] = b;
        have += 1;
        consumed += 1;
    }
    let matched = match core::str::from_utf8(&buf[..expected]) {
        Ok(s) => s,
        Err(_) => return Decode::Invalid,
    };
    let Some(ch) = matched.chars().next() else { return Decode::Invalid };
    ps_store(p, 0);
    Decode::Bytes(consumed, ch as u32)
}

extern "win64" fn mbrtoc16(pc16: *mut u16, s: *const u8, n: usize, ps: *mut u64) -> usize {
    let p = ps_ptr(ps);
    let st = ps_load(p);
    if st & 0xff == KIND_C16_LOW {
        if !pc16.is_null() {
            // SAFETY: caller's char16_t.
            unsafe { *pc16 = ((st >> 8) & 0xffff) as u16 };
        }
        ps_store(p, 0);
        return usize::MAX - 2; // (size_t)-3
    }
    if s.is_null() {
        ps_store(p, 0);
        return 0;
    }
    if n == 0 {
        return usize::MAX - 1;
    }
    match decode_complete(locale::mb_locale(), s, n, p) {
        Decode::Nul => {
            if !pc16.is_null() {
                unsafe { *pc16 = 0 };
            }
            0
        }
        Decode::Bytes(consumed, cp) => {
            if cp <= 0xffff {
                if !pc16.is_null() {
                    unsafe { *pc16 = cp as u16 };
                }
            } else {
                let v = cp - 0x10000;
                let high = (0xd800 + (v >> 10)) as u16;
                let low = (0xdc00 + (v & 0x3ff)) as u16;
                if !pc16.is_null() {
                    unsafe { *pc16 = high };
                }
                ps_store(p, KIND_C16_LOW | ((low as u64) << 8));
            }
            consumed
        }
        Decode::Incomplete => usize::MAX - 1,
        Decode::Invalid => invalid_utf8(p),
    }
}

extern "win64" fn wctomb(s: *mut u8, wc: u16) -> i32 {
    if s.is_null() {
        return 0;
    }
    let mut buf = [0u8; 4];
    let Some(n) = encode_char(locale::mb_locale(), wc, &mut buf) else {
        set_errno(EILSEQ);
        return -1;
    };
    // SAFETY: caller's buffer has room for one character.
    unsafe { core::ptr::copy_nonoverlapping(buf.as_ptr(), s, n) };
    n as i32
}

extern "win64" fn _wctomb_l(s: *mut u8, wc: u16, loc: u64) -> i32 {
    if s.is_null() {
        return 0;
    }
    let mut buf = [0u8; 4];
    let Some(n) = encode_char(locale::from_ptr(loc), wc, &mut buf) else {
        set_errno(EILSEQ);
        return -1;
    };
    unsafe { core::ptr::copy_nonoverlapping(buf.as_ptr(), s, n) };
    n as i32
}

fn wctomb_s_impl(out_len: *mut i32, s: *mut u8, size: usize, wc: u16, loc: Locale) -> i32 {
    if !out_len.is_null() {
        // SAFETY: caller's output.
        unsafe { *out_len = 0 };
    }
    validate!(!s.is_null() && size > 0, EINVAL, EINVAL);
    let mut buf = [0u8; 4];
    let Some(n) = encode_char(loc, wc, &mut buf) else {
        set_errno(EILSEQ);
        return EILSEQ;
    };
    if n > size {
        // SAFETY: size > 0.
        unsafe { *s = 0 };
        set_errno(ERANGE);
        return ERANGE;
    }
    // SAFETY: n <= size.
    unsafe {
        core::ptr::copy_nonoverlapping(buf.as_ptr(), s, n);
        if !out_len.is_null() {
            *out_len = n as i32;
        }
    }
    0
}

extern "win64" fn wctomb_s(out_len: *mut i32, s: *mut u8, size: usize, wc: u16) -> i32 {
    wctomb_s_impl(out_len, s, size, wc, locale::mb_locale())
}

extern "win64" fn _wctomb_s_l(out_len: *mut i32, s: *mut u8, size: usize, wc: u16, loc: u64) -> i32 {
    wctomb_s_impl(out_len, s, size, wc, locale::from_ptr(loc))
}

extern "win64" fn wcrtomb_s(out_len: *mut usize, s: *mut u8, size: usize, wc: u16, ps: *mut u64) -> i32 {
    if !out_len.is_null() {
        // SAFETY: caller's output.
        unsafe { *out_len = 0 };
    }
    validate!(!s.is_null() && size > 0, EINVAL, EINVAL);
    let p = ps_ptr(ps);
    let saved = ps_load(p);
    let mut tmp = [0u8; 4];
    let n = mb_encode(locale::mb_locale(), tmp.as_mut_ptr(), wc, p);
    if n == usize::MAX {
        return EILSEQ;
    }
    if n > size {
        ps_store(p, saved);
        // SAFETY: size > 0.
        unsafe { *s = 0 };
        set_errno(ERANGE);
        return ERANGE;
    }
    // SAFETY: n <= size.
    unsafe {
        core::ptr::copy_nonoverlapping(tmp.as_ptr(), s, n);
        if !out_len.is_null() {
            *out_len = n;
        }
    }
    0
}

extern "win64" fn btowc(c: i32) -> i32 {
    if c == -1 {
        return 0xffff;
    }
    let b = (c as u32 & 0xff) as u8;
    let loc = locale::mb_locale();
    if !loc.utf8(LC_CTYPE) {
        return b as i32;
    }
    if b < 0x80 {
        return b as i32;
    }
    0xffff
}

extern "win64" fn wctob(c: u16) -> i32 {
    if c < 0x80 {
        return c as i32;
    }
    let loc = locale::mb_locale();
    if !loc.utf8(LC_CTYPE) && c <= 0xff {
        c as i32
    } else {
        -1
    }
}

// ---- string conversions -------------------------------------------------------------

extern "win64" fn mbsrtowcs(out: *mut u16, source: *mut *const u8, cap: usize, state: *mut u64) -> usize {
    validate!(!source.is_null(), EINVAL, usize::MAX);
    // SAFETY: source is a validated pointer to the caller's cursor.
    let mut p = unsafe { *source };
    validate!(!p.is_null(), EINVAL, usize::MAX);
    if !state.is_null() && unsafe { state.read_unaligned() } != 0 {
        // Only initial mbstate_t is supported here (a split UTF-8 character
        // cannot be passed through the source cursor).
        set_errno(EILSEQ);
        return usize::MAX;
    }
    let mut count = 0usize;
    while out.is_null() || count < cap {
        let Some((c, bytes)) = decode(p) else {
            if !out.is_null() {
                // SAFETY: source is the caller's writable cursor.
                unsafe { *source = p };
            }
            set_errno(EILSEQ);
            return usize::MAX;
        };
        if c == 0 {
            if !out.is_null() {
                // SAFETY: count < cap, and source was validated.
                unsafe {
                    *out.add(count) = 0;
                    *source = core::ptr::null();
                }
            }
            return count;
        }
        let Some(ch) = char::from_u32(c) else {
            set_errno(EILSEQ);
            return usize::MAX;
        };
        let mut units = [0u16; 2];
        let units = ch.encode_utf16(&mut units);
        if !out.is_null() {
            if units.len() > cap - count {
                break;
            }
            // SAFETY: count + units.len() <= cap.
            unsafe {
                core::ptr::copy_nonoverlapping(units.as_ptr(), out.add(count), units.len());
            }
        }
        count += units.len();
        // SAFETY: bytes covers the complete decoded non-NUL character.
        p = unsafe { p.add(bytes) };
    }
    // SAFETY: source is a validated caller cursor; size-query mode has
    // already returned and does not change it.
    unsafe { *source = p };
    count
}

extern "win64" fn _mbstowcs_l(out: *mut u16, s: *const u8, n: usize, loc: u64) -> usize {
    mbstowcs_loc(locale::from_ptr(loc), out, s, n)
}

extern "win64" fn _wcstombs_l(out: *mut u8, s: *const u16, n: usize, loc: u64) -> usize {
    wcstombs_loc(locale::from_ptr(loc), out, s, n)
}

fn mbstowcs_loc(loc: Locale, out: *mut u16, src: *const u8, cap: usize) -> usize {
    if out.is_null() {
        let mut p = src;
        let mut total = 0usize;
        loop {
            let Some((cp, n)) = mb_next(loc, &mut p) else {
                set_errno(EILSEQ);
                return usize::MAX;
            };
            if cp == 0 {
                return total;
            }
            if cp > 0xffff {
                total += 2;
            } else {
                total += 1;
            }
            let _ = n;
        }
    }
    let mut p = src;
    let mut written = 0usize;
    while written < cap {
        let Some((cp, _)) = mb_next(loc, &mut p) else {
            set_errno(EILSEQ);
            return usize::MAX;
        };
        if cp == 0 {
            // SAFETY: written < cap.
            unsafe { *out.add(written) = 0 };
            return written;
        }
        if cp > 0xffff {
            if written + 2 > cap {
                break;
            }
            let v = cp - 0x10000;
            // SAFETY: room for two units checked.
            unsafe {
                *out.add(written) = (0xd800 + (v >> 10)) as u16;
                *out.add(written + 1) = (0xdc00 + (v & 0x3ff)) as u16;
            }
            written += 2;
        } else {
            // SAFETY: written < cap.
            unsafe { *out.add(written) = cp as u16 };
            written += 1;
        }
    }
    written
}

fn mb_next(loc: Locale, p: &mut *const u8) -> Option<(u32, usize)> {
    let (cp, n) = if loc.utf8(LC_CTYPE) {
        decode_bounded_slice(*p)?
    } else {
        // SAFETY: NUL-terminated string.
        let b = unsafe { **p };
        (b as u32, if b == 0 { 0 } else { 1 })
    };
    // SAFETY: n bytes belong to the character (or NUL).
    *p = unsafe { p.add(n) };
    Some((cp, n))
}

fn decode_bounded_slice(p: *const u8) -> Option<(u32, usize)> {
    let mut bytes = [0u8; 4];
    // SAFETY: caller supplies a NUL-terminated string.
    bytes[0] = unsafe { *p };
    if bytes[0] < 0x80 {
        return Some((bytes[0] as u32, if bytes[0] == 0 { 0 } else { 1 }));
    }
    let n = match bytes[0] {
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => return None,
    };
    for (i, b) in bytes.iter_mut().enumerate().take(n).skip(1) {
        *b = unsafe { *p.add(i) };
        if *b == 0 {
            return None;
        }
    }
    let s = core::str::from_utf8(&bytes[..n]).ok()?;
    Some((s.chars().next()? as u32, n))
}

extern "win64" fn mbstowcs(out: *mut u16, s: *const u8, n: usize) -> usize {
    mbstowcs_loc(locale::mb_locale(), out, s, n)
}

extern "win64" fn mbstowcs_s(pret: *mut usize, out: *mut u16, size: usize, s: *const u8, count: usize) -> i32 {
    if !pret.is_null() {
        // SAFETY: caller's output.
        unsafe { *pret = 0 };
    }
    validate!(!s.is_null(), EINVAL, EINVAL);
    if out.is_null() {
        validate!(size == 0, EINVAL, EINVAL);
    } else {
        validate!(size > 0, EINVAL, EINVAL);
    }
    let limit = if count == usize::MAX { size } else { count.min(size) };
    if out.is_null() {
        let mut p = s;
        let mut total = 0usize;
        loop {
            let Some((cp, _)) = mb_next(locale::mb_locale(), &mut p) else {
                set_errno(EILSEQ);
                return EILSEQ;
            };
            if cp == 0 {
                break;
            }
            total += if cp > 0xffff { 2 } else { 1 };
        }
        if !pret.is_null() {
            unsafe { *pret = total + 1 };
        }
        return 0;
    }
    let cap = if count == usize::MAX { size } else { limit.saturating_add(1).min(size) };
    let written = mbstowcs_loc(locale::mb_locale(), out, s, cap);
    if written == usize::MAX {
        // SAFETY: size > 0.
        unsafe { *out = 0 };
        return EILSEQ;
    }
    let terminated = written < cap && unsafe { *out.add(written) } == 0;
    if !terminated {
        if count == usize::MAX {
            let mut keep = written.min(size);
            if keep >= size {
                keep = size - 1;
            }
            if keep > 0 && (0xd800..=0xdbff).contains(&unsafe { *out.add(keep - 1) }) {
                keep -= 1;
            }
            // SAFETY: keep < size.
            unsafe { *out.add(keep) = 0 };
            if !pret.is_null() {
                unsafe { *pret = keep + 1 };
            }
            return 0;
        }
        // SAFETY: size > 0.
        unsafe { *out = 0 };
        set_errno(ERANGE);
        return ERANGE;
    }
    if !pret.is_null() {
        unsafe { *pret = written + 1 };
    }
    0
}

extern "win64" fn _mbstowcs_s_l(
    pret: *mut usize,
    out: *mut u16,
    size: usize,
    s: *const u8,
    count: usize,
    loc: u64,
) -> i32 {
    if !pret.is_null() {
        unsafe { *pret = 0 };
    }
    validate!(!s.is_null(), EINVAL, EINVAL);
    let loc = locale::from_ptr(loc);
    if out.is_null() {
        validate!(size == 0, EINVAL, EINVAL);
        let mut p = s;
        let mut total = 0usize;
        loop {
            let Some((cp, _)) = mb_next(loc, &mut p) else {
                set_errno(EILSEQ);
                return EILSEQ;
            };
            if cp == 0 {
                break;
            }
            total += if cp > 0xffff { 2 } else { 1 };
        }
        if !pret.is_null() {
            unsafe { *pret = total + 1 };
        }
        return 0;
    }
    validate!(size > 0, EINVAL, EINVAL);
    let limit = if count == usize::MAX { size } else { count.min(size) };
    let cap = if count == usize::MAX { size } else { limit.saturating_add(1).min(size) };
    let written = mbstowcs_loc(loc, out, s, cap);
    if written == usize::MAX {
        unsafe { *out = 0 };
        return EILSEQ;
    }
    let terminated = written < cap && unsafe { *out.add(written) } == 0;
    if !terminated {
        if count == usize::MAX {
            let mut keep = written.min(size);
            if keep >= size {
                keep = size - 1;
            }
            if keep > 0 && (0xd800..=0xdbff).contains(&unsafe { *out.add(keep - 1) }) {
                keep -= 1;
            }
            unsafe { *out.add(keep) = 0 };
            if !pret.is_null() {
                unsafe { *pret = keep + 1 };
            }
            return 0;
        }
        unsafe { *out = 0 };
        set_errno(ERANGE);
        return ERANGE;
    }
    if !pret.is_null() {
        unsafe { *pret = written + 1 };
    }
    0
}

fn encode_wide_unit(loc: Locale, w0: u16, out: &mut [u8; 4]) -> Result<usize, ()> {
    if loc.utf8(LC_CTYPE) {
        if (0xd800..=0xdbff).contains(&w0) {
            return Err(());
        }
        let ch = char::from_u32(w0 as u32).ok_or(())?;
        Ok(ch.encode_utf8(out).len())
    } else {
        out[0] = u8::try_from(w0).map_err(|_| ())?;
        Ok(1)
    }
}

fn encode_wide_pair(loc: Locale, w0: u16, w1: u16, out: &mut [u8; 4]) -> Result<usize, ()> {
    if loc.utf8(LC_CTYPE) {
        let cp = 0x10000u32 + (((w0 as u32 - 0xd800) << 10) | (w1 as u32 - 0xdc00));
        let ch = char::from_u32(cp).ok_or(())?;
        Ok(ch.encode_utf8(out).len())
    } else {
        let _ = w1;
        encode_wide_unit(loc, w0, out)
    }
}

fn wcstombs_loc(loc: Locale, out: *mut u8, src: *const u16, cap: usize) -> usize {
    let mut p = src;
    let mut written = 0usize;
    loop {
        // SAFETY: NUL-terminated wide string.
        let w0 = unsafe { *p };
        if w0 == 0 {
            if out.is_null() {
                return written;
            }
            if written < cap {
                // SAFETY: written < cap.
                unsafe { *out.add(written) = 0 };
            }
            return written;
        }
        let mut buf = [0u8; 4];
        let n = if loc.utf8(LC_CTYPE) && (0xd800..=0xdbff).contains(&w0) {
            let w1 = unsafe { *p.add(1) };
            match encode_wide_pair(loc, w0, w1, &mut buf) {
                Ok(n) => {
                    if !out.is_null() && written + n > cap {
                        return written;
                    }
                    p = unsafe { p.add(2) };
                    n
                }
                Err(()) => {
                    set_errno(EILSEQ);
                    return usize::MAX;
                }
            }
        } else {
            match encode_wide_unit(loc, w0, &mut buf) {
                Ok(n) => {
                    if !out.is_null() && written + n > cap {
                        return written;
                    }
                    p = unsafe { p.add(1) };
                    n
                }
                Err(()) => {
                    set_errno(EILSEQ);
                    return usize::MAX;
                }
            }
        };
        if !out.is_null() {
            // SAFETY: capacity checked above.
            unsafe { core::ptr::copy_nonoverlapping(buf.as_ptr(), out.add(written), n) };
            written += n;
        } else {
            written += n;
        }
    }
}

extern "win64" fn wcstombs(out: *mut u8, s: *const u16, n: usize) -> usize {
    wcstombs_loc(locale::mb_locale(), out, s, n)
}

fn truncate_mb(loc: Locale, out: *mut u8, size: usize, written: usize) -> usize {
    let mut keep = written.min(size);
    if keep == size {
        keep = size - 1;
        if loc.utf8(LC_CTYPE) {
            // Removing the last byte must not leave a partial UTF-8 sequence.
            while keep > 0 && (unsafe { *out.add(keep) } & 0xc0) == 0x80 {
                keep -= 1;
            }
        }
    }
    // SAFETY: keep < size.
    unsafe { *out.add(keep) = 0 };
    keep + 1
}

extern "win64" fn wcstombs_s(pret: *mut usize, out: *mut u8, size: usize, s: *const u16, count: usize) -> i32 {
    if !pret.is_null() {
        // SAFETY: caller's output.
        unsafe { *pret = 0 };
    }
    validate!(!s.is_null(), EINVAL, EINVAL);
    if out.is_null() {
        validate!(size == 0, EINVAL, EINVAL);
    } else {
        validate!(size > 0, EINVAL, EINVAL);
    }
    let limit = if count == usize::MAX { size } else { count.min(size) };
    let cap = if out.is_null() {
        0
    } else if count == usize::MAX {
        size
    } else {
        limit.saturating_add(1).min(size)
    };
    let written = wcstombs_loc(locale::mb_locale(), out, s, cap);
    if written == usize::MAX {
        if !out.is_null() && size > 0 {
            // SAFETY: size > 0.
            unsafe { *out = 0 };
        }
        return EILSEQ;
    }
    if !out.is_null() {
        let terminated = written < cap && unsafe { *out.add(written) } == 0;
        if !terminated {
            if count == usize::MAX {
                let stored = truncate_mb(locale::mb_locale(), out, size, written);
                if !pret.is_null() {
                    // SAFETY: caller's output.
                    unsafe { *pret = stored };
                }
                return 0;
            }
            // SAFETY: size > 0.
            unsafe { *out = 0 };
            set_errno(ERANGE);
            return ERANGE;
        }
    }
    if !pret.is_null() {
        // SAFETY: caller's output.
        unsafe { *pret = written + 1 };
    }
    0
}

extern "win64" fn _wcstombs_s_l(
    pret: *mut usize,
    out: *mut u8,
    size: usize,
    s: *const u16,
    count: usize,
    loc: u64,
) -> i32 {
    if !pret.is_null() {
        unsafe { *pret = 0 };
    }
    validate!(!s.is_null(), EINVAL, EINVAL);
    let loc = locale::from_ptr(loc);
    if out.is_null() {
        validate!(size == 0, EINVAL, EINVAL);
    } else {
        validate!(size > 0, EINVAL, EINVAL);
    }
    let limit = if count == usize::MAX { size } else { count.min(size) };
    let cap = if out.is_null() {
        0
    } else if count == usize::MAX {
        size
    } else {
        limit.saturating_add(1).min(size)
    };
    let written = wcstombs_loc(loc, out, s, cap);
    if written == usize::MAX {
        if !out.is_null() && size > 0 {
            unsafe { *out = 0 };
        }
        return EILSEQ;
    }
    if !out.is_null() {
        let terminated = written < cap && unsafe { *out.add(written) } == 0;
        if !terminated {
            if count == usize::MAX {
                let stored = truncate_mb(loc, out, size, written);
                if !pret.is_null() {
                    unsafe { *pret = stored };
                }
                return 0;
            }
            unsafe { *out = 0 };
            set_errno(ERANGE);
            return ERANGE;
        }
    }
    if !pret.is_null() {
        unsafe { *pret = written + 1 };
    }
    0
}

extern "win64" fn mbsrtowcs_s(
    pret: *mut usize,
    out: *mut u16,
    size: usize,
    source: *mut *const u8,
    count: usize,
    state: *mut u64,
) -> i32 {
    if !pret.is_null() {
        // SAFETY: caller's output.
        unsafe { *pret = 0 };
    }
    validate!(!source.is_null(), EINVAL, EINVAL);
    if out.is_null() {
        validate!(size == 0, EINVAL, EINVAL);
    } else {
        validate!(size > 0, EINVAL, EINVAL);
    }
    let limit = if count == usize::MAX { size } else { count.min(size) };
    let cap = if out.is_null() {
        0
    } else if count == usize::MAX {
        size
    } else {
        limit.saturating_add(1).min(size)
    };
    let n = if out.is_null() {
        // Query: use a temporary cursor, do not consume the caller's.
        let mut p = unsafe { *source };
        let tmp = &mut p as *mut *const u8;
        mbsrtowcs(core::ptr::null_mut(), tmp, 0, state)
    } else {
        mbsrtowcs(out, source, cap, state)
    };
    if n == usize::MAX {
        return EILSEQ;
    }
    if out.is_null() {
        if !pret.is_null() {
            unsafe { *pret = n + 1 };
        }
        return 0;
    }
    let terminated = n < cap && unsafe { *out.add(n) } == 0;
    if !terminated {
        if count == usize::MAX {
            let mut keep = n.min(size);
            if keep >= size {
                keep = size - 1;
            }
            if keep > 0 && (0xd800..=0xdbff).contains(&unsafe { *out.add(keep - 1) }) {
                keep -= 1;
            }
            // SAFETY: keep < size.
            unsafe { *out.add(keep) = 0 };
            if !pret.is_null() {
                unsafe { *pret = keep + 1 };
            }
            return 0;
        }
        // SAFETY: size > 0.
        unsafe { *out = 0 };
        set_errno(ERANGE);
        return ERANGE;
    }
    if !pret.is_null() {
        unsafe { *pret = n + 1 };
    }
    0
}

extern "win64" fn wcsrtombs(out: *mut u8, source: *mut *const u16, cap: usize, state: *mut u64) -> usize {
    validate!(!source.is_null(), EINVAL, usize::MAX);
    // SAFETY: caller's cursor.
    let mut p = unsafe { *source };
    validate!(!p.is_null(), EINVAL, usize::MAX);
    if !state.is_null() && unsafe { state.read_unaligned() } != 0 {
        set_errno(EILSEQ);
        return usize::MAX;
    }
    let loc = locale::mb_locale();
    let mut written = 0usize;
    loop {
        let w0 = unsafe { *p };
        if w0 == 0 {
            if !out.is_null() {
                if written >= cap {
                    break;
                }
                unsafe {
                    *out.add(written) = 0;
                    *source = core::ptr::null();
                }
                return written;
            }
            return written;
        }
        let mut buf = [0u8; 4];
        let (n, advance) = if loc.utf8(LC_CTYPE) && (0xd800..=0xdbff).contains(&w0) {
            let w1 = unsafe { *p.add(1) };
            match encode_wide_pair(loc, w0, w1, &mut buf) {
                Ok(n) => (n, 2),
                Err(()) => {
                    set_errno(EILSEQ);
                    return usize::MAX;
                }
            }
        } else {
            match encode_wide_unit(loc, w0, &mut buf) {
                Ok(n) => (n, 1),
                Err(()) => {
                    set_errno(EILSEQ);
                    return usize::MAX;
                }
            }
        };
        if !out.is_null() {
            if written + n > cap {
                break;
            }
            unsafe { core::ptr::copy_nonoverlapping(buf.as_ptr(), out.add(written), n) };
        }
        written += n;
        p = unsafe { p.add(advance) };
    }
    if !out.is_null() {
        unsafe { *source = p };
    }
    written
}

extern "win64" fn wcsrtombs_s(
    pret: *mut usize,
    out: *mut u8,
    size: usize,
    source: *mut *const u16,
    count: usize,
    state: *mut u64,
) -> i32 {
    if !pret.is_null() {
        // SAFETY: caller's output.
        unsafe { *pret = 0 };
    }
    validate!(!source.is_null(), EINVAL, EINVAL);
    if out.is_null() {
        validate!(size == 0, EINVAL, EINVAL);
    } else {
        validate!(size > 0, EINVAL, EINVAL);
    }
    let limit = if count == usize::MAX { size } else { count.min(size) };
    let cap = if out.is_null() {
        0
    } else if count == usize::MAX {
        size
    } else {
        limit.saturating_add(1).min(size)
    };
    let mut local = 0u64;
    let st = if out.is_null() {
        core::ptr::null_mut()
    } else if state.is_null() {
        &mut local
    } else {
        state
    };
    let n = wcsrtombs(out, source, cap, st);
    if n == usize::MAX {
        return EILSEQ;
    }
    if out.is_null() {
        if !pret.is_null() {
            unsafe { *pret = n + 1 };
        }
        return 0;
    }
    let terminated = n < cap && unsafe { *out.add(n) } == 0;
    if !terminated {
        if count == usize::MAX {
            let stored = truncate_mb(locale::mb_locale(), out, size, n);
            if !pret.is_null() {
                unsafe { *pret = stored };
            }
            return 0;
        }
        // SAFETY: size > 0.
        unsafe { *out = 0 };
        set_errno(ERANGE);
        return ERANGE;
    }
    if !pret.is_null() {
        unsafe { *pret = n + 1 };
    }
    0
}

extern "win64" fn mbrtoc32(pc32: *mut u32, s: *const u8, n: usize, ps: *mut u64) -> usize {
    let p = ps_ptr(ps);
    if s.is_null() {
        ps_store(p, 0);
        return 0;
    }
    if n == 0 {
        return usize::MAX - 1;
    }
    match decode_complete(locale::mb_locale(), s, n, p) {
        Decode::Nul => {
            if !pc32.is_null() {
                unsafe { *pc32 = 0 };
            }
            0
        }
        Decode::Bytes(consumed, cp) => {
            if !pc32.is_null() {
                unsafe { *pc32 = cp };
            }
            consumed
        }
        Decode::Incomplete => usize::MAX - 1,
        Decode::Invalid => invalid_utf8(p),
    }
}

extern "win64" fn c32rtomb(s: *mut u8, c32: u32, ps: *mut u64) -> usize {
    let p = ps_ptr(ps);
    ps_store(p, 0);
    if s.is_null() {
        return 1;
    }
    let loc = locale::mb_locale();
    let Some(ch) = char::from_u32(c32) else {
        set_errno(EILSEQ);
        return usize::MAX;
    };
    if loc.utf8(LC_CTYPE) {
        let mut buf = [0u8; 4];
        let bytes = ch.encode_utf8(&mut buf).as_bytes();
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), s, bytes.len()) };
        bytes.len()
    } else if c32 <= 0xff {
        unsafe { *s = c32 as u8 };
        1
    } else {
        set_errno(EILSEQ);
        usize::MAX
    }
}

// ---- string searches and comparisons -------------------------------------------------

const NLSCMPERROR: i32 = 0x7FFF_FFFF;

fn mbschr_loc(loc: Locale, s: *const u8, c: u32) -> *const u8 {
    let mut q = s;
    if !loc.utf8(LC_CTYPE) {
        // The single-byte locale compares the byte value of c, as strchr does.
        let target = c as u8;
        loop {
            // SAFETY: the caller supplies a NUL-terminated string.
            let b = unsafe { *q };
            if b == target {
                return q;
            }
            if b == 0 {
                return core::ptr::null();
            }
            // SAFETY: b was not the terminator.
            q = unsafe { q.add(1) };
        }
    }
    loop {
        // SAFETY: the caller supplies a NUL-terminated string.
        let b = unsafe { *q };
        if b == 0 {
            return if c == 0 { q } else { core::ptr::null() };
        }
        if b < 0x80 {
            if c == b as u32 {
                return q;
            }
            // SAFETY: b was not the terminator.
            q = unsafe { q.add(1) };
            continue;
        }
        match decode_loc_utf8(q) {
            Some((cp, n)) => {
                if c == cp || (c <= 0xff && c as u8 == b) {
                    return q;
                }
                // SAFETY: n bytes belong to the character (at least one).
                q = unsafe { q.add(n.max(1)) };
            }
            None => {
                if c == b as u32 || (c <= 0xff && c as u8 == b) {
                    return q;
                }
                // SAFETY: an invalid sequence advances one byte.
                q = unsafe { q.add(1) };
            }
        }
    }
}

extern "win64" fn _mbschr(s: *const u8, c: u32) -> *const u8 {
    validate!(!s.is_null(), EINVAL, core::ptr::null());
    mbschr_loc(locale::mb_locale(), s, c)
}

extern "win64" fn _mbschr_l(s: *const u8, c: u32, loc: u64) -> *const u8 {
    validate!(!s.is_null(), EINVAL, core::ptr::null());
    mbschr_loc(locale::from_ptr(loc), s, c)
}

fn mbs_lower(c: u8) -> u8 {
    if c.is_ascii_uppercase() {
        c + 32
    } else {
        c
    }
}

extern "win64" fn _mbsnbicmp_l(a: *const u8, b: *const u8, count: usize, _loc: u64) -> i32 {
    if count == 0 {
        return 0;
    }
    validate!(!a.is_null() && !b.is_null(), EINVAL, NLSCMPERROR);
    for i in 0..count {
        // SAFETY: both strings are readable up to count bytes or their NUL.
        let x = mbs_lower(unsafe { *a.add(i) });
        let y = mbs_lower(unsafe { *b.add(i) });
        if x != y {
            return if x < y { -1 } else { 1 };
        }
        if x == 0 {
            return 0;
        }
    }
    0
}

extern "win64" fn _mbsnbicmp(a: *const u8, b: *const u8, count: usize) -> i32 {
    _mbsnbicmp_l(a, b, count, 0)
}

fn mbsspn_loc(loc: Locale, s: *const u8, set: *const u8) -> usize {
    let utf8 = loc.utf8(LC_CTYPE);
    let mut q = s;
    loop {
        // SAFETY: the caller supplies a NUL-terminated string.
        let b = unsafe { *q };
        if b == 0 {
            return (q as usize) - (s as usize);
        }
        let (cp, n) = if utf8 && b >= 0x80 { decode_loc_utf8(q).unwrap_or((b as u32, 1)) } else { (b as u32, 1) };
        let mut p = set;
        let mut found = false;
        loop {
            // SAFETY: the caller supplies a NUL-terminated set.
            let pb = unsafe { *p };
            if pb == 0 {
                break;
            }
            let (pc, pn) = if utf8 && pb >= 0x80 {
                match decode_loc_utf8(p) {
                    Some(v) => v,
                    None => (pb as u32, 1),
                }
            } else {
                (pb as u32, 1)
            };
            if pc == cp && pn == n {
                found = true;
                break;
            }
            // SAFETY: pn bytes belong to the set character (at least one).
            p = unsafe { p.add(pn.max(1)) };
        }
        if !found {
            return (q as usize) - (s as usize);
        }
        // SAFETY: n bytes belong to the matched character (at least one).
        q = unsafe { q.add(n.max(1)) };
    }
}

extern "win64" fn _mbsspn(s: *const u8, set: *const u8) -> usize {
    validate!(!s.is_null() && !set.is_null(), EINVAL, 0);
    mbsspn_loc(locale::mb_locale(), s, set)
}

extern "win64" fn _mbsspn_l(s: *const u8, set: *const u8, loc: u64) -> usize {
    validate!(!s.is_null() && !set.is_null(), EINVAL, 0);
    mbsspn_loc(locale::from_ptr(loc), s, set)
}

fn mb_char_at(loc: Locale, p: *const u8) -> (u32, usize) {
    // SAFETY: callers pass a pointer inside a NUL-terminated string.
    let b = unsafe { *p };
    if b == 0 {
        return (0, 0);
    }
    if loc.utf8(LC_CTYPE) && b >= 0x80 {
        if let Some((cp, n)) = decode_loc_utf8(p) {
            return (cp, n.max(1));
        }
    }
    (b as u32, 1)
}

fn mb_fold(cp: u32) -> u32 {
    if (b'A' as u32..=b'Z' as u32).contains(&cp) {
        cp + 32
    } else {
        cp
    }
}

fn mb_compare(loc: Locale, a: *const u8, b: *const u8, mut limit: usize, ignore_case: bool) -> i32 {
    let mut x = a;
    let mut y = b;
    loop {
        if limit == 0 {
            return 0;
        }
        let (xc, xn) = mb_char_at(loc, x);
        let (yc, yn) = mb_char_at(loc, y);
        let (xc, yc) = if ignore_case { (mb_fold(xc), mb_fold(yc)) } else { (xc, yc) };
        if xc != yc {
            return if xc < yc { -1 } else { 1 };
        }
        if xc == 0 {
            return 0;
        }
        // SAFETY: the characters are before their terminators.
        x = unsafe { x.add(xn) };
        y = unsafe { y.add(yn) };
        limit -= 1;
    }
}

fn mbs_cmp_l(a: *const u8, b: *const u8, count: usize, ignore_case: bool, loc: u64) -> i32 {
    validate!(!a.is_null() && !b.is_null(), EINVAL, NLSCMPERROR);
    mb_compare(locale::from_ptr(loc), a, b, count, ignore_case)
}

extern "win64" fn _mbscmp(a: *const u8, b: *const u8) -> i32 {
    validate!(!a.is_null() && !b.is_null(), EINVAL, NLSCMPERROR);
    mb_compare(locale::mb_locale(), a, b, usize::MAX, false)
}

extern "win64" fn _mbscmp_l(a: *const u8, b: *const u8, loc: u64) -> i32 {
    mbs_cmp_l(a, b, usize::MAX, false, loc)
}

extern "win64" fn _mbsicmp(a: *const u8, b: *const u8) -> i32 {
    validate!(!a.is_null() && !b.is_null(), EINVAL, NLSCMPERROR);
    mb_compare(locale::mb_locale(), a, b, usize::MAX, true)
}

extern "win64" fn _mbsicmp_l(a: *const u8, b: *const u8, loc: u64) -> i32 {
    mbs_cmp_l(a, b, usize::MAX, true, loc)
}

extern "win64" fn _mbsncmp(a: *const u8, b: *const u8, count: usize) -> i32 {
    validate!(!a.is_null() && !b.is_null(), EINVAL, NLSCMPERROR);
    mb_compare(locale::mb_locale(), a, b, count, false)
}

extern "win64" fn _mbsncmp_l(a: *const u8, b: *const u8, count: usize, loc: u64) -> i32 {
    mbs_cmp_l(a, b, count, false, loc)
}

extern "win64" fn _mbsnicmp(a: *const u8, b: *const u8, count: usize) -> i32 {
    validate!(!a.is_null() && !b.is_null(), EINVAL, NLSCMPERROR);
    mb_compare(locale::mb_locale(), a, b, count, true)
}

extern "win64" fn _mbsnicmp_l(a: *const u8, b: *const u8, count: usize, loc: u64) -> i32 {
    mbs_cmp_l(a, b, count, true, loc)
}

fn mbsnbcmp_loc(a: *const u8, b: *const u8, count: usize, ignore_case: bool) -> i32 {
    for i in 0..count {
        // SAFETY: both strings are readable up to count bytes or their NUL.
        let mut x = unsafe { *a.add(i) };
        let mut y = unsafe { *b.add(i) };
        if ignore_case {
            x = mbs_lower(x);
            y = mbs_lower(y);
        }
        if x != y {
            return if x < y { -1 } else { 1 };
        }
        if x == 0 {
            return 0;
        }
    }
    0
}

extern "win64" fn _mbsnbcmp(a: *const u8, b: *const u8, count: usize) -> i32 {
    validate!(!a.is_null() && !b.is_null(), EINVAL, NLSCMPERROR);
    mbsnbcmp_loc(a, b, count, false)
}

extern "win64" fn _mbsnbcmp_l(a: *const u8, b: *const u8, count: usize, _loc: u64) -> i32 {
    validate!(!a.is_null() && !b.is_null(), EINVAL, NLSCMPERROR);
    mbsnbcmp_loc(a, b, count, false)
}

extern "win64" fn _mbsnlen(s: *const u8, max: usize) -> usize {
    if s.is_null() {
        return 0;
    }
    mbsnlen_loc(locale::mb_locale(), s, max)
}

extern "win64" fn _mbsnlen_l(s: *const u8, max: usize, loc: u64) -> usize {
    if s.is_null() {
        return 0;
    }
    mbsnlen_loc(locale::from_ptr(loc), s, max)
}

fn mbsnlen_loc(loc: Locale, s: *const u8, max: usize) -> usize {
    let mut q = s;
    let mut used = 0usize;
    let mut count = 0usize;
    while used < max {
        // SAFETY: caller buffer of max bytes.
        if unsafe { *q } == 0 {
            break;
        }
        let n = mb_char_at(loc, q).1.max(1);
        if n > max - used {
            break;
        }
        // SAFETY: n bytes belong to the character.
        q = unsafe { q.add(n) };
        used += n;
        count += 1;
    }
    count
}

extern "win64" fn _mbscpy(dst: *mut u8, src: *const u8) -> *mut u8 {
    mbscpy_loc(dst, src)
}

extern "win64" fn _mbscpy_l(dst: *mut u8, src: *const u8, _loc: u64) -> *mut u8 {
    mbscpy_loc(dst, src)
}

fn mbscpy_loc(dst: *mut u8, src: *const u8) -> *mut u8 {
    validate!(!dst.is_null() && !src.is_null(), EINVAL, core::ptr::null_mut());
    let mut i = 0usize;
    loop {
        // SAFETY: C contract: src is NUL-terminated, dst has room.
        unsafe {
            let b = *src.add(i);
            *dst.add(i) = b;
            if b == 0 {
                return dst;
            }
        }
        i += 1;
    }
}

extern "win64" fn _mbsncpy(dst: *mut u8, src: *const u8, count: usize) -> *mut u8 {
    validate!(!dst.is_null() && !src.is_null(), EINVAL, core::ptr::null_mut());
    mbsncpy_loc(locale::mb_locale(), dst, src, count)
}

extern "win64" fn _mbsncpy_l(dst: *mut u8, src: *const u8, count: usize, loc: u64) -> *mut u8 {
    validate!(!dst.is_null() && !src.is_null(), EINVAL, core::ptr::null_mut());
    mbsncpy_loc(locale::from_ptr(loc), dst, src, count)
}

fn mbsncpy_loc(loc: Locale, dst: *mut u8, src: *const u8, count: usize) -> *mut u8 {
    let mut d = dst;
    let mut s = src;
    let mut copied = 0usize;
    while copied < count {
        // SAFETY: both strings are caller buffers.
        if unsafe { *s } == 0 {
            break;
        }
        let (_, n) = mb_char_at(loc, s);
        let n = n.max(1);
        // SAFETY: d has room for the character; s has n bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(s, d, n);
            d = d.add(n);
            s = s.add(n);
        }
        copied += 1;
    }
    while copied < count {
        // SAFETY: destination has room for the padding NUL.
        unsafe {
            *d = 0;
            d = d.add(1);
        }
        copied += 1;
    }
    dst
}

extern "win64" fn _mbscat(dst: *mut u8, src: *const u8) -> *mut u8 {
    validate!(!dst.is_null() && !src.is_null(), EINVAL, core::ptr::null_mut());
    mbsncat_loc(locale::mb_locale(), dst, src, usize::MAX)
}

extern "win64" fn _mbscat_l(dst: *mut u8, src: *const u8, _loc: u64) -> *mut u8 {
    validate!(!dst.is_null() && !src.is_null(), EINVAL, core::ptr::null_mut());
    mbsncat_loc(locale::mb_locale(), dst, src, usize::MAX)
}

extern "win64" fn _mbsncat(dst: *mut u8, src: *const u8, count: usize) -> *mut u8 {
    validate!(!dst.is_null() && !src.is_null(), EINVAL, core::ptr::null_mut());
    mbsncat_loc(locale::mb_locale(), dst, src, count)
}

extern "win64" fn _mbsncat_l(dst: *mut u8, src: *const u8, count: usize, loc: u64) -> *mut u8 {
    validate!(!dst.is_null() && !src.is_null(), EINVAL, core::ptr::null_mut());
    mbsncat_loc(locale::from_ptr(loc), dst, src, count)
}

fn mbsncat_loc(loc: Locale, dst: *mut u8, src: *const u8, count: usize) -> *mut u8 {
    let mut end = dst;
    // SAFETY: dst is a NUL-terminated string.
    while unsafe { *end } != 0 {
        // SAFETY: not at the terminator.
        end = unsafe { end.add(1) };
    }
    let mut s = src;
    let mut copied = 0usize;
    while copied < count {
        // SAFETY: s is a NUL-terminated string.
        if unsafe { *s } == 0 {
            break;
        }
        let (_, n) = mb_char_at(loc, s);
        let n = n.max(1);
        // SAFETY: destination has room for the appended character.
        unsafe {
            core::ptr::copy_nonoverlapping(s, end, n);
            end = end.add(n);
            s = s.add(n);
        }
        copied += 1;
    }
    // SAFETY: destination has room for the terminator.
    unsafe { *end = 0 };
    dst
}

extern "win64" fn _mbsrchr(s: *const u8, c: u32) -> *const u8 {
    validate!(!s.is_null(), EINVAL, core::ptr::null());
    mbsrchr_loc(locale::mb_locale(), s, c)
}

extern "win64" fn _mbsrchr_l(s: *const u8, c: u32, loc: u64) -> *const u8 {
    validate!(!s.is_null(), EINVAL, core::ptr::null());
    mbsrchr_loc(locale::from_ptr(loc), s, c)
}

fn mbsrchr_loc(loc: Locale, s: *const u8, c: u32) -> *const u8 {
    let mut q = s;
    let mut found = core::ptr::null();
    loop {
        // SAFETY: the caller supplies a NUL-terminated string.
        let b = unsafe { *q };
        if b == 0 {
            return if c == 0 { q } else { found };
        }
        let (cp, n) = mb_char_at(loc, q);
        if cp == c || (c <= 0xff && c as u8 == b) {
            found = q;
        }
        // SAFETY: n is at least one and within the string.
        q = unsafe { q.add(n.max(1)) };
    }
}

extern "win64" fn _mbsstr(h: *const u8, n: *const u8) -> *const u8 {
    validate!(!h.is_null() && !n.is_null(), EINVAL, core::ptr::null());
    mbsstr_loc(locale::mb_locale(), h, n)
}

extern "win64" fn _mbsstr_l(h: *const u8, n: *const u8, loc: u64) -> *const u8 {
    validate!(!h.is_null() && !n.is_null(), EINVAL, core::ptr::null());
    mbsstr_loc(locale::from_ptr(loc), h, n)
}

fn mbsstr_loc(loc: Locale, h: *const u8, n: *const u8) -> *const u8 {
    if unsafe { *n } == 0 {
        return h;
    }
    let mut q = h;
    loop {
        // SAFETY: NUL-terminated haystack.
        let b = unsafe { *q };
        if b == 0 {
            return core::ptr::null();
        }
        let mut i = 0usize;
        let mut match_ = true;
        loop {
            // SAFETY: needle is NUL-terminated; haystack stops at NUL.
            let nb = unsafe { *n.add(i) };
            if nb == 0 {
                break;
            }
            if unsafe { *q.add(i) } != nb {
                match_ = false;
                break;
            }
            i += 1;
        }
        if match_ {
            return q;
        }
        let (_, step) = mb_char_at(loc, q);
        // SAFETY: step is at least one byte and within the string.
        q = unsafe { q.add(step.max(1)) };
    }
}

extern "win64" fn _mbsrev(s: *mut u8) -> *mut u8 {
    validate!(!s.is_null(), EINVAL, core::ptr::null_mut());
    mbsrev_loc(locale::mb_locale(), s)
}

extern "win64" fn _mbsrev_l(s: *mut u8, loc: u64) -> *mut u8 {
    validate!(!s.is_null(), EINVAL, core::ptr::null_mut());
    mbsrev_loc(locale::from_ptr(loc), s)
}

fn mbsrev_loc(loc: Locale, s: *mut u8) -> *mut u8 {
    let mut len = 0usize;
    // SAFETY: NUL-terminated string.
    while unsafe { *s.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: len bytes of the string.
    let orig = unsafe { core::slice::from_raw_parts(s, len) }.to_vec();
    let mut bounds = Vec::new();
    let mut at = 0usize;
    while at < len {
        let n = mb_char_at(loc, unsafe { s.add(at) }).1.max(1);
        let end = (at + n).min(len);
        bounds.push((at, end));
        at = end;
    }
    let mut out = 0usize;
    for &(a, b) in bounds.iter().rev() {
        // SAFETY: out + (b - a) <= len.
        unsafe {
            core::ptr::copy_nonoverlapping(orig.as_ptr().add(a), s.add(out), b - a);
        }
        out += b - a;
    }
    s
}

extern "win64" fn _mbslwr(s: *mut u8) -> *mut u8 {
    validate!(!s.is_null(), EINVAL, core::ptr::null_mut());
    mbs_case_loc(s, false)
}

extern "win64" fn _mbslwr_l(s: *mut u8, _loc: u64) -> *mut u8 {
    validate!(!s.is_null(), EINVAL, core::ptr::null_mut());
    mbs_case_loc(s, false)
}

extern "win64" fn _mbsupr(s: *mut u8) -> *mut u8 {
    validate!(!s.is_null(), EINVAL, core::ptr::null_mut());
    mbs_case_loc(s, true)
}

extern "win64" fn _mbsupr_l(s: *mut u8, _loc: u64) -> *mut u8 {
    validate!(!s.is_null(), EINVAL, core::ptr::null_mut());
    mbs_case_loc(s, true)
}

fn mbs_case_loc(s: *mut u8, upper: bool) -> *mut u8 {
    let mut p = s;
    loop {
        // SAFETY: NUL-terminated string.
        let b = unsafe { *p };
        if b == 0 {
            return s;
        }
        let mapped = if upper {
            if b.is_ascii_lowercase() {
                b - 32
            } else {
                b
            }
        } else if b.is_ascii_uppercase() {
            b + 32
        } else {
            b
        };
        // SAFETY: within the string.
        unsafe { *p = mapped };
        p = unsafe { p.add(1) };
    }
}

fn in_mb_set(loc: Locale, set: *const u8, cp: u32, n: usize) -> bool {
    let mut p = set;
    loop {
        // SAFETY: NUL-terminated set.
        let pb = unsafe { *p };
        if pb == 0 {
            return false;
        }
        let (pc, pn) = mb_char_at(loc, p);
        if pc == cp && pn == n {
            return true;
        }
        // SAFETY: pn is at least one and within the set.
        p = unsafe { p.add(pn.max(1)) };
    }
}

extern "win64" fn _mbspbrk(s: *const u8, set: *const u8) -> *const u8 {
    validate!(!s.is_null() && !set.is_null(), EINVAL, core::ptr::null());
    mbspbrk_loc(locale::mb_locale(), s, set)
}

extern "win64" fn _mbspbrk_l(s: *const u8, set: *const u8, loc: u64) -> *const u8 {
    validate!(!s.is_null() && !set.is_null(), EINVAL, core::ptr::null());
    mbspbrk_loc(locale::from_ptr(loc), s, set)
}

fn mbspbrk_loc(loc: Locale, s: *const u8, set: *const u8) -> *const u8 {
    let mut q = s;
    loop {
        // SAFETY: NUL-terminated string.
        let b = unsafe { *q };
        if b == 0 {
            return core::ptr::null();
        }
        let (cp, n) = mb_char_at(loc, q);
        if in_mb_set(loc, set, cp, n) {
            return q;
        }
        // SAFETY: n is at least one and within the string.
        q = unsafe { q.add(n.max(1)) };
    }
}

extern "win64" fn _mbscspn(s: *const u8, set: *const u8) -> usize {
    validate!(!s.is_null() && !set.is_null(), EINVAL, 0);
    mbscspn_loc(locale::mb_locale(), s, set)
}

extern "win64" fn _mbscspn_l(s: *const u8, set: *const u8, loc: u64) -> usize {
    validate!(!s.is_null() && !set.is_null(), EINVAL, 0);
    mbscspn_loc(locale::from_ptr(loc), s, set)
}

fn mbscspn_loc(loc: Locale, s: *const u8, set: *const u8) -> usize {
    let mut q = s;
    loop {
        // SAFETY: NUL-terminated string.
        let b = unsafe { *q };
        if b == 0 {
            return (q as usize) - (s as usize);
        }
        let (cp, n) = mb_char_at(loc, q);
        if in_mb_set(loc, set, cp, n) {
            return (q as usize) - (s as usize);
        }
        // SAFETY: n is at least one and within the string.
        q = unsafe { q.add(n.max(1)) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn locale_is(utf8: bool) {
        let p = ptd();
        p.own_locale = true;
        p.locale = if utf8 { locale::Locale::C_UTF8 } else { locale::Locale::C };
        p.mbstate = 0;
    }

    #[test]
    fn stateless_multibyte_c_and_utf8() {
        locale_is(false);
        let mut wc = 0u16;
        let byte = [0xE9u8, 0];
        assert_eq!(mbtowc(&mut wc, byte.as_ptr(), 1), 1);
        assert_eq!(wc, 0xE9);
        let mut out = [0u8; 4];
        assert_eq!(wctomb(out.as_mut_ptr(), 0xE9), 1);
        assert_eq!(out[0], 0xE9);
        assert_eq!(wctomb(out.as_mut_ptr(), 0x100), -1);
        assert_eq!(errno(), EILSEQ);
        assert_eq!(btowc(0xE9), 0xE9);
        assert_eq!(wctob(0xE9), 0xE9);

        locale_is(true);
        let z = [0xC5u8, 0xBC, 0];
        assert_eq!(mbtowc(&mut wc, z.as_ptr(), 2), 2);
        assert_eq!(wc, 0x017C);
        assert_eq!(mbtowc(&mut wc, z.as_ptr(), 1), -1);
        assert_eq!(btowc(0xE9), 0xffff);
        assert_eq!(wctob(0xE9), -1);
        assert_eq!(wctob(b'A' as u16), b'A' as i32);
    }

    #[test]
    fn restartable_mbrtowc_and_mbrlen() {
        locale_is(true);
        let mut st = 0u64;
        let mut wc = 0u16;
        let partial = [0xC5u8];
        assert_eq!(mbrtowc(&mut wc, partial.as_ptr(), 1, &mut st), usize::MAX - 1);
        let rest = [0xBCu8];
        assert_eq!(mbrtowc(&mut wc, rest.as_ptr(), 1, &mut st), 1);
        assert_eq!(wc, 0x017C);
        assert_eq!(st, 0);

        st = 0;
        let emoji = [0xF0u8, 0x9F, 0x98, 0x80];
        assert_eq!(mbrtowc(&mut wc, emoji.as_ptr(), 4, &mut st), 3);
        assert_eq!(wc, 0xD83D);
        assert_ne!(st, 0);
        assert_eq!(mbrtowc(&mut wc, unsafe { emoji.as_ptr().add(3) }, 1, &mut st), 1);
        assert_eq!(wc, 0xDE00);
        assert_eq!(st, 0);

        st = 0;
        assert_eq!(mbrlen(partial.as_ptr(), 1, &mut st), usize::MAX - 1);
        assert_eq!(mbrlen(rest.as_ptr(), 1, &mut st), 1);

        // Invalid overlong / continuation handling.
        st = 0;
        let bad = [0xE0u8, 0x80, 0x80];
        assert_eq!(mbrtowc(&mut wc, bad.as_ptr(), 3, &mut st), usize::MAX);
        assert_eq!(errno(), EILSEQ);
    }

    #[test]
    fn mbrtoc16_and_c16rtomb_surrogates() {
        locale_is(true);
        let mut st = 0u64;
        let mut c16 = 0u16;
        let emoji = [0xF0u8, 0x9F, 0x98, 0x80];
        assert_eq!(mbrtoc16(&mut c16, emoji.as_ptr(), 4, &mut st), 4);
        assert_eq!(c16, 0xD83D);
        assert_eq!(mbrtoc16(&mut c16, core::ptr::null(), 0, &mut st), usize::MAX - 2);
        assert_eq!(c16, 0xDE00);
        assert_eq!(st, 0);

        st = 0;
        let mut out = [0u8; 4];
        assert_eq!(c16rtomb(out.as_mut_ptr(), 0xD83D, &mut st), 0);
        assert_eq!(c16rtomb(out.as_mut_ptr(), 0xDE00, &mut st), 4);
        assert_eq!(out, emoji);

        // mbrtoc32/c32rtomb carry the full scalar value.
        st = 0;
        let mut c32 = 0u32;
        assert_eq!(mbrtoc32(&mut c32, emoji.as_ptr(), 4, &mut st), 4);
        assert_eq!(c32, 0x1F600);
        assert_eq!(c32rtomb(out.as_mut_ptr(), 0x1F600, &mut st), 4);
        assert_eq!(out, emoji);
    }

    #[test]
    fn string_conversions_and_bounds() {
        locale_is(true);
        let src = b"A\xC5\xBC\xF0\x9F\x98\x80\0";
        let mut wide = [0u16; 8];
        let n = mbstowcs(wide.as_mut_ptr(), src.as_ptr(), 8);
        assert_eq!(n, 4);
        assert_eq!(wide[0], b'A' as u16);
        assert_eq!(wide[1], 0x017C);
        assert_eq!(wide[2], 0xD83D);
        assert_eq!(wide[3], 0xDE00);
        assert_eq!(wide[4], 0);
        assert_eq!(mbstowcs(core::ptr::null_mut(), src.as_ptr(), 0), 4);

        let mut back = [0u8; 16];
        let m = wcstombs(back.as_mut_ptr(), wide.as_ptr(), 16);
        assert_eq!(&back[..m], b"A\xC5\xBC\xF0\x9F\x98\x80");

        let mut ret = 0usize;
        let mut buf = [0u16; 4];
        assert_eq!(mbstowcs_s(&mut ret, buf.as_mut_ptr(), 4, b"abc\0".as_ptr(), 3), 0);
        assert_eq!(ret, 4);
        assert_eq!(&buf[..4], &[b'a' as u16, b'b' as u16, b'c' as u16, 0]);
        assert_eq!(mbstowcs_s(&mut ret, buf.as_mut_ptr(), 2, b"abc\0".as_ptr(), 3), ERANGE);
        assert_eq!(buf[0], 0);

        let mut mret = 0usize;
        let mut mbuf = [0u8; 8];
        assert_eq!(wcstombs_s(&mut mret, mbuf.as_mut_ptr(), 8, wide.as_ptr(), 16), 0);
        assert_eq!(mret, 8);
        assert_eq!(&mbuf[..7], b"A\xC5\xBC\xF0\x9F\x98\x80");
        assert_eq!(mbuf[7], 0);

        let mut len = 0i32;
        let mut mb = [0u8; 4];
        assert_eq!(wctomb_s(&mut len, mb.as_mut_ptr(), 4, 0x017C), 0);
        assert_eq!(len, 2);
        assert_eq!(&mb[..2], &[0xC5, 0xBC]);

        let mut s2 = 0u64;
        let mut ret2 = 0usize;
        let mut dst = [0u8; 4];
        assert_eq!(wcrtomb_s(&mut ret2, dst.as_mut_ptr(), 4, 0x017C, &mut s2), 0);
        assert_eq!(ret2, 2);
    }

    #[test]
    fn cursor_helpers_utf8() {
        locale_is(true);
        let s = b"\xC5\xBC!\0";
        let p = _mbsinc(s.as_ptr());
        assert_eq!(p, unsafe { s.as_ptr().add(2) });
        assert_eq!(_mbsdec(s.as_ptr(), unsafe { s.as_ptr().add(2) }), s.as_ptr());
        assert_eq!(_mbslen(s.as_ptr()), 2);
        assert_eq!(_mbsnextc(s.as_ptr()), 0xC5);
    }

    #[test]
    fn multibyte_search_span_and_compare() {
        locale_is(false);
        let s = b"abcabc\0";
        assert_eq!(_mbschr(s.as_ptr(), b'b' as u32), unsafe { s.as_ptr().add(1) });
        assert_eq!(_mbschr(s.as_ptr(), 0), unsafe { s.as_ptr().add(6) });
        assert_eq!(_mbschr(s.as_ptr(), b'z' as u32), core::ptr::null());
        assert_eq!(_mbsspn(s.as_ptr(), b"ab\0".as_ptr()), 2);
        assert_eq!(_mbsnbicmp_l(b"AbC\0".as_ptr(), b"aBc\0".as_ptr(), 3, 0), 0);
        assert_eq!(_mbsnbicmp_l(b"abc\0".as_ptr(), b"abd\0".as_ptr(), 3, 0) < 0, true);
        assert_eq!(_mbsnbicmp_l(core::ptr::null(), core::ptr::null(), 0, 0), 0);
        assert_eq!(_mbsnbicmp_l(core::ptr::null(), b"a\0".as_ptr(), 1, 0), NLSCMPERROR);

        locale_is(true);
        let u = "A\u{17C}\u{1F600}B\0".as_bytes();
        assert_eq!(_mbschr(u.as_ptr(), 0x17C), unsafe { u.as_ptr().add(1) });
        assert_eq!(_mbschr(u.as_ptr(), 0x1F600), unsafe { u.as_ptr().add(3) });
        assert_eq!(_mbschr(u.as_ptr(), b'A' as u32), u.as_ptr());
        assert_eq!(_mbschr(u.as_ptr(), 0), unsafe { u.as_ptr().add(8) });
        let set = "\u{17C}A\0".as_bytes();
        assert_eq!(_mbsspn(u.as_ptr(), set.as_ptr()), 3);
        let set2 = "A\u{17C}\u{1F600}\0".as_bytes();
        assert_eq!(_mbsspn(u.as_ptr(), set2.as_ptr()), 7);
    }

    #[test]
    fn legacy_mbs_compare_copy_and_search() {
        locale_is(false);
        assert_eq!(_mbscmp(b"abc\0".as_ptr(), b"abd\0".as_ptr()) < 0, true);
        assert_eq!(_mbsicmp(b"AbC\0".as_ptr(), b"aBc\0".as_ptr()), 0);
        assert_eq!(_mbsncmp(b"abc\0".as_ptr(), b"abd\0".as_ptr(), 2), 0);
        assert_eq!(_mbsnicmp(b"ABx\0".as_ptr(), b"abX\0".as_ptr(), 3), 0);
        assert_eq!(_mbsnicmp(b"ABx\0".as_ptr(), b"aby\0".as_ptr(), 3) < 0, true);
        assert_eq!(_mbsnbcmp(b"abc\0".as_ptr(), b"abd\0".as_ptr(), 2), 0);
        assert_eq!(_mbsnlen(b"abcd\0".as_ptr(), 3), 3);
        let mut buf = [0u8; 16];
        assert_eq!(_mbscpy(buf.as_mut_ptr(), b"hi\0".as_ptr()), buf.as_mut_ptr());
        assert_eq!(&buf[..3], b"hi\0");
        _mbscat(buf.as_mut_ptr(), b"!\0".as_ptr());
        assert_eq!(&buf[..4], b"hi!\0");
        let mut pbuf = [b'X'; 8];
        _mbsncpy(pbuf.as_mut_ptr(), b"ab\0".as_ptr(), 4);
        assert_eq!(&pbuf[..4], &[b'a', b'b', 0, 0]);
        let mut catbuf = *b"a\0\0\0\0\0\0\0";
        _mbsncat(catbuf.as_mut_ptr(), b"bcde\0".as_ptr(), 2);
        assert_eq!(&catbuf[..4], b"abc\0");
        assert_eq!(_mbsrchr(b"abcabc\0".as_ptr(), b'b' as u32), unsafe { b"abcabc\0".as_ptr().add(4) });
        assert_eq!(_mbsrchr(b"abc\0".as_ptr(), 0), unsafe { b"abc\0".as_ptr().add(3) });
        assert_eq!(_mbsstr(b"abcabc\0".as_ptr(), b"cab\0".as_ptr()), unsafe { b"abcabc\0".as_ptr().add(2) });
        assert_eq!(_mbspbrk(b"abc\0".as_ptr(), b"xz\0".as_ptr()), core::ptr::null());
        assert_eq!(_mbspbrk(b"abc\0".as_ptr(), b"cb\0".as_ptr()), unsafe { b"abc\0".as_ptr().add(1) });
        assert_eq!(_mbscspn(b"abc\0".as_ptr(), b"cx\0".as_ptr()), 2);
        let mut rev = *b"abcde\0";
        _mbsrev(rev.as_mut_ptr());
        assert_eq!(&rev[..6], b"edcba\0");
        let mut case = *b"AbC\0";
        _mbslwr(case.as_mut_ptr());
        assert_eq!(&case[..4], b"abc\0");
        _mbsupr(case.as_mut_ptr());
        assert_eq!(&case[..4], b"ABC\0");

        locale_is(true);
        let multi = "\u{17C}a\u{17C}\0".as_bytes();
        assert_eq!(_mbscmp(multi.as_ptr(), multi.as_ptr()), 0);
        assert_eq!(_mbsnlen(multi.as_ptr(), 5), 3);
        assert_eq!(_mbsrchr(multi.as_ptr(), 0x17C), unsafe { multi.as_ptr().add(3) });
        // Reverse a two-byte character with an ASCII neighbour.
        let src = "\u{17C}a\0".as_bytes();
        let mut rbuf = [0u8; 8];
        rbuf[..src.len()].copy_from_slice(src);
        _mbsrev(rbuf.as_mut_ptr());
        assert_eq!(&rbuf[..src.len()], "a\u{17C}\0".as_bytes());
        let mut cbuf = [0u8; 8];
        _mbscpy(cbuf.as_mut_ptr(), "A\u{17C}\0".as_bytes().as_ptr());
        _mbslwr(cbuf.as_mut_ptr());
        assert_eq!(&cbuf[..4], "a\u{17C}\0".as_bytes());
    }
}

pub fn exports() -> Vec<(&'static str, u64)> {
    let v = export_table![
        _mbsinc,
        _mbsinc_l,
        _mbsdec,
        _mbsdec_l,
        _mbclen,
        _mbclen_l,
        _mbslen,
        _mbslen_l,
        _mbstrlen,
        _mbstrlen_l,
        _mbstrnlen,
        _mbstrnlen_l,
        _mbsnextc,
        _mbsnextc_l,
        _mbsninc,
        _mbsninc_l,
        _mbschr,
        _mbschr_l,
        _mbsnbicmp,
        _mbsnbicmp_l,
        _mbsspn,
        _mbsspn_l,
        _mbscmp,
        _mbscmp_l,
        _mbsicmp,
        _mbsicmp_l,
        _mbsncmp,
        _mbsncmp_l,
        _mbsnicmp,
        _mbsnicmp_l,
        _mbsnbcmp,
        _mbsnbcmp_l,
        _mbsnlen,
        _mbsnlen_l,
        _mbscpy,
        _mbscpy_l,
        _mbsncpy,
        _mbsncpy_l,
        _mbscat,
        _mbscat_l,
        _mbsncat,
        _mbsncat_l,
        _mbsrchr,
        _mbsrchr_l,
        _mbsstr,
        _mbsstr_l,
        _mbsrev,
        _mbsrev_l,
        _mbslwr,
        _mbslwr_l,
        _mbsupr,
        _mbsupr_l,
        _mbspbrk,
        _mbspbrk_l,
        _mbscspn,
        _mbscspn_l,
        mbsrtowcs,
        mbsrtowcs_s,
        mbstowcs,
        mbstowcs_s,
        _mbstowcs_l,
        _mbstowcs_s_l,
        wcstombs,
        wcstombs_s,
        _wcstombs_l,
        _wcstombs_s_l,
        wcsrtombs,
        wcsrtombs_s,
        mbtowc,
        _mbtowc_l,
        mblen,
        _mblen_l,
        mbrtowc,
        _mbrtowc_l,
        mbrlen,
        _mbrlen_l,
        wcrtomb,
        _wcrtomb_l,
        wcrtomb_s,
        wctomb,
        _wctomb_l,
        wctomb_s,
        _wctomb_s_l,
        btowc,
        wctob,
        mbrtoc16,
        c16rtomb,
        mbrtoc32,
        c32rtomb,
    ];
    v
}
