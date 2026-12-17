//! Additional string, memory, character-class, collation and wide
//! helpers of the string/utility contracts that modern MSVC programs import.

use super::locale::{self, ALPHA, BLANK, CONTROL, DIGIT, HEX, LOWER, PUNCT, SPACE, UPPER};
use super::*;

fn lower(c: i32) -> i32 {
    if (b'A' as i32..=b'Z' as i32).contains(&c) {
        c + 32
    } else {
        c
    }
}

fn upper(c: i32) -> i32 {
    if (b'a' as i32..=b'z' as i32).contains(&c) {
        c - 32
    } else {
        c
    }
}

// ---- raw memory ----------------------------------------------------------------------

extern "win64" fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    // SAFETY: caller provides non-overlapping buffers of n bytes.
    unsafe { core::ptr::copy_nonoverlapping(src, dst, n) };
    dst
}

extern "win64" fn memmove(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    // SAFETY: caller provides buffers of n bytes (overlap allowed).
    unsafe { core::ptr::copy(src, dst, n) };
    dst
}

extern "win64" fn memset(dst: *mut u8, c: i32, n: usize) -> *mut u8 {
    // SAFETY: caller provides a buffer of n bytes.
    unsafe { core::ptr::write_bytes(dst, c as u8, n) };
    dst
}

extern "win64" fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32 {
    for i in 0..n {
        // SAFETY: both buffers hold n bytes.
        let x = unsafe { *a.add(i) } as i32;
        let y = unsafe { *b.add(i) } as i32;
        if x != y {
            return x - y;
        }
    }
    0
}

extern "win64" fn _memccpy(dst: *mut u8, src: *const u8, c: i32, n: usize) -> *mut u8 {
    let target = c as u8;
    for i in 0..n {
        // SAFETY: both buffers hold n bytes.
        let b = unsafe { *src.add(i) };
        unsafe { *dst.add(i) = b };
        if b == target {
            // SAFETY: i + 1 <= n.
            return unsafe { dst.add(i + 1) };
        }
    }
    core::ptr::null_mut()
}

// ---- searching -----------------------------------------------------------------------

extern "win64" fn memchr(s: *const u8, c: i32, n: usize) -> *const u8 {
    for i in 0..n {
        // SAFETY: the caller's buffer of n bytes.
        if unsafe { *s.add(i) } == c as u8 {
            // SAFETY: i < n.
            return unsafe { s.add(i) };
        }
    }
    core::ptr::null()
}

extern "win64" fn strchr(s: *const u8, c: i32) -> *const u8 {
    if s.is_null() {
        return core::ptr::null();
    }
    let mut p = s;
    loop {
        // SAFETY: a NUL-terminated string.
        let ch = unsafe { *p };
        if ch == c as u8 {
            return p;
        }
        if ch == 0 {
            return core::ptr::null();
        }
        // SAFETY: not at the terminator.
        p = unsafe { p.add(1) };
    }
}

extern "win64" fn strrchr(s: *const u8, c: i32) -> *const u8 {
    if s.is_null() {
        return core::ptr::null();
    }
    let mut found = core::ptr::null();
    let mut p = s;
    loop {
        // SAFETY: a NUL-terminated string.
        let ch = unsafe { *p };
        if ch == c as u8 {
            found = p;
        }
        if ch == 0 {
            return found;
        }
        // SAFETY: not at the terminator.
        p = unsafe { p.add(1) };
    }
}

extern "win64" fn wcsrchr(s: *const u16, c: u16) -> *const u16 {
    if s.is_null() {
        return core::ptr::null();
    }
    let mut found = core::ptr::null();
    let mut p = s;
    loop {
        // SAFETY: a NUL-terminated string.
        let ch = unsafe { *p };
        if ch == c {
            found = p;
        }
        if ch == 0 {
            return found;
        }
        // SAFETY: not at the terminator.
        p = unsafe { p.add(1) };
    }
}

fn find_bytes(h: &[u8], n: &[u8]) -> Option<usize> {
    if n.is_empty() {
        return Some(0);
    }
    if n.len() > h.len() {
        return None;
    }
    (0..=h.len() - n.len()).find(|&i| &h[i..i + n.len()] == n)
}

extern "win64" fn strstr(h: *const u8, n: *const u8) -> *const u8 {
    if h.is_null() || n.is_null() {
        return core::ptr::null();
    }
    // SAFETY: NUL-terminated strings.
    let hs = unsafe { cstr(h) };
    let ns = unsafe { cstr(n) };
    find_bytes(hs, ns).map_or(core::ptr::null(), |i| unsafe { h.add(i) })
}

extern "win64" fn wcsstr(h: *const u16, n: *const u16) -> *const u16 {
    if h.is_null() || n.is_null() {
        return core::ptr::null();
    }
    // SAFETY: NUL-terminated strings.
    let hs = unsafe { wstr(h) };
    let ns = unsafe { wstr(n) };
    if ns.is_empty() {
        return h;
    }
    if ns.len() > hs.len() {
        return core::ptr::null();
    }
    for i in 0..=hs.len() - ns.len() {
        if hs[i..i + ns.len()] == *ns {
            return unsafe { h.add(i) };
        }
    }
    core::ptr::null()
}

// ---- transforms ----------------------------------------------------------------------

fn reverse<T: Copy + Default + PartialEq>(s: *mut T) -> *mut T {
    if s.is_null() {
        return s;
    }
    let mut n = 0usize;
    // SAFETY: a NUL-terminated string.
    while unsafe { *s.add(n) } != T::default() {
        n += 1;
    }
    for i in 0..n / 2 {
        // SAFETY: indices inside the string.
        unsafe { core::ptr::swap(s.add(i), s.add(n - 1 - i)) };
    }
    s
}

extern "win64" fn _strrev(s: *mut u8) -> *mut u8 {
    reverse(s)
}

extern "win64" fn _wcsrev(s: *mut u16) -> *mut u16 {
    reverse(s)
}

fn fill<T: Copy + PartialEq + Default>(s: *mut T, c: T, count: Option<usize>) -> *mut T {
    if s.is_null() {
        return s;
    }
    let mut i = 0usize;
    loop {
        // SAFETY: a NUL-terminated string, or bounded by count.
        let cur = unsafe { *s.add(i) };
        if cur == T::default() || count.is_some_and(|n| i >= n) {
            break;
        }
        unsafe { *s.add(i) = c };
        i += 1;
    }
    s
}

extern "win64" fn _strset(s: *mut u8, c: i32) -> *mut u8 {
    fill(s, c as u8, None)
}

extern "win64" fn _strnset(s: *mut u8, c: i32, n: usize) -> *mut u8 {
    fill(s, c as u8, Some(n))
}

extern "win64" fn _wcsset(s: *mut u16, c: u16) -> *mut u16 {
    fill(s, c, None)
}

extern "win64" fn _wcsnset(s: *mut u16, c: u16, n: usize) -> *mut u16 {
    fill(s, c, Some(n))
}

fn set_s<T: Copy + PartialEq + Default>(s: *mut T, size: usize, c: T, count: Option<usize>) -> i32 {
    validate!(!s.is_null() && size > 0, EINVAL, EINVAL);
    let mut len = 0usize;
    // SAFETY: bounded by the declared buffer size.
    while len < size && unsafe { *s.add(len) } != T::default() {
        len += 1;
    }
    if len == size {
        // SAFETY: size > 0.
        unsafe { *s = T::default() };
        return invalid(ERANGE, ERANGE);
    }
    let n = count.map_or(len, |n| n.min(len));
    for i in 0..n {
        // SAFETY: i < len < size.
        unsafe { *s.add(i) = c };
    }
    0
}

extern "win64" fn _strset_s(s: *mut u8, size: usize, c: i32) -> i32 {
    set_s(s, size, c as u8, None)
}

extern "win64" fn _strnset_s(s: *mut u8, size: usize, c: i32, n: usize) -> i32 {
    set_s(s, size, c as u8, Some(n))
}

extern "win64" fn _wcsset_s(s: *mut u16, size: usize, c: u16) -> i32 {
    set_s(s, size, c, None)
}

extern "win64" fn _wcsnset_s(s: *mut u16, size: usize, c: u16, n: usize) -> i32 {
    set_s(s, size, c, Some(n))
}

extern "win64" fn _swab(src: *const u8, dst: *mut u8, n: i32) {
    if src.is_null() || dst.is_null() || n <= 1 {
        return;
    }
    let pairs = (n / 2) as usize;
    for i in 0..pairs {
        // SAFETY: pairs cover n rounded down to an even count.
        unsafe {
            *dst.add(2 * i) = *src.add(2 * i + 1);
            *dst.add(2 * i + 1) = *src.add(2 * i);
        }
    }
}

fn memicmp(a: *const u8, b: *const u8, n: usize) -> i32 {
    for i in 0..n {
        // SAFETY: both buffers hold n bytes.
        let x = lower(unsafe { *a.add(i) } as i32);
        let y = lower(unsafe { *b.add(i) } as i32);
        if x != y {
            return x - y;
        }
    }
    0
}

extern "win64" fn _memicmp(a: *const u8, b: *const u8, n: usize) -> i32 {
    validate!(!a.is_null() && !b.is_null(), EINVAL, 0);
    memicmp(a, b, n)
}

extern "win64" fn _memicmp_l(a: *const u8, b: *const u8, n: usize, _loc: u64) -> i32 {
    _memicmp(a, b, n)
}

extern "win64" fn _mbsdup(s: *const u8) -> *mut u8 {
    if s.is_null() {
        return core::ptr::null_mut();
    }
    heap_cstr(unsafe { cstr(s) })
}

extern "win64" fn wmemcpy_s(dst: *mut u16, size: usize, src: *const u16, count: usize) -> i32 {
    if count == 0 {
        return 0;
    }
    validate!(!dst.is_null(), EINVAL, EINVAL);
    if src.is_null() || count > size {
        // SAFETY: dst holds size units (size > 0 validated after the null
        // check; guard the zero-size case separately).
        if size > 0 {
            unsafe { core::ptr::write_bytes(dst, 0, size) };
        }
        validate!(!src.is_null(), EINVAL, EINVAL);
        validate!(false, ERANGE, ERANGE);
    }
    // SAFETY: both buffers hold count units and do not overlap.
    unsafe { core::ptr::copy_nonoverlapping(src, dst, count) };
    0
}

extern "win64" fn wmemmove_s(dst: *mut u16, size: usize, src: *const u16, count: usize) -> i32 {
    if count == 0 {
        return 0;
    }
    validate!(!dst.is_null() && !src.is_null(), EINVAL, EINVAL);
    validate!(count <= size, ERANGE, ERANGE);
    // SAFETY: both buffers hold count units; overlap is allowed.
    unsafe { core::ptr::copy(src, dst, count) };
    0
}

// ---- collation and locale variants ---------------------------------------------------

fn compare_bytes(a: *const u8, b: *const u8, n: usize, ci: bool) -> i32 {
    for i in 0..n {
        // SAFETY: NUL-terminated strings.
        let x = unsafe { *a.add(i) } as i32;
        let y = unsafe { *b.add(i) } as i32;
        let (x, y) = if ci { (lower(x), lower(y)) } else { (x, y) };
        if x != y || x == 0 {
            return if x < y {
                -1
            } else if x > y {
                1
            } else {
                0
            };
        }
    }
    0
}

fn compare_wide(a: *const u16, b: *const u16, n: usize, ci: bool) -> i32 {
    for i in 0..n {
        // SAFETY: NUL-terminated strings.
        let x = unsafe { *a.add(i) } as i32;
        let y = unsafe { *b.add(i) } as i32;
        let (x, y) = if ci { (lower(x), lower(y)) } else { (x, y) };
        if x != y || x == 0 {
            return if x < y {
                -1
            } else if x > y {
                1
            } else {
                0
            };
        }
    }
    0
}

extern "win64" fn _stricmp_l(a: *const u8, b: *const u8, _loc: u64) -> i32 {
    validate!(!a.is_null() && !b.is_null(), EINVAL, 0x7FFF_FFFF);
    compare_bytes(a, b, usize::MAX, true)
}

extern "win64" fn _strnicmp_l(a: *const u8, b: *const u8, n: usize, _loc: u64) -> i32 {
    validate!(!a.is_null() && !b.is_null(), EINVAL, 0x7FFF_FFFF);
    compare_bytes(a, b, n, true)
}

extern "win64" fn _wcsicmp_l(a: *const u16, b: *const u16, _loc: u64) -> i32 {
    validate!(!a.is_null() && !b.is_null(), EINVAL, 0x7FFF_FFFF);
    compare_wide(a, b, usize::MAX, true)
}

extern "win64" fn _wcsnicmp_l(a: *const u16, b: *const u16, n: usize, _loc: u64) -> i32 {
    validate!(!a.is_null() && !b.is_null(), EINVAL, 0x7FFF_FFFF);
    compare_wide(a, b, n, true)
}

extern "win64" fn _strcoll(a: *const u8, b: *const u8) -> i32 {
    validate!(!a.is_null() && !b.is_null(), EINVAL, 0x7FFF_FFFF);
    compare_bytes(a, b, usize::MAX, false)
}

extern "win64" fn _stricoll(a: *const u8, b: *const u8) -> i32 {
    validate!(!a.is_null() && !b.is_null(), EINVAL, 0x7FFF_FFFF);
    compare_bytes(a, b, usize::MAX, true)
}

extern "win64" fn _strcoll_l(a: *const u8, b: *const u8, _loc: u64) -> i32 {
    _strcoll(a, b)
}

extern "win64" fn _stricoll_l(a: *const u8, b: *const u8, _loc: u64) -> i32 {
    _stricoll(a, b)
}

extern "win64" fn _strncoll(a: *const u8, b: *const u8, n: usize) -> i32 {
    validate!(!a.is_null() && !b.is_null(), EINVAL, 0x7FFF_FFFF);
    compare_bytes(a, b, n, false)
}

extern "win64" fn _strnicoll(a: *const u8, b: *const u8, n: usize) -> i32 {
    validate!(!a.is_null() && !b.is_null(), EINVAL, 0x7FFF_FFFF);
    compare_bytes(a, b, n, true)
}

extern "win64" fn _strncoll_l(a: *const u8, b: *const u8, n: usize, _loc: u64) -> i32 {
    _strncoll(a, b, n)
}

extern "win64" fn _strnicoll_l(a: *const u8, b: *const u8, n: usize, _loc: u64) -> i32 {
    _strnicoll(a, b, n)
}

extern "win64" fn _wcscoll(a: *const u16, b: *const u16) -> i32 {
    validate!(!a.is_null() && !b.is_null(), EINVAL, 0x7FFF_FFFF);
    compare_wide(a, b, usize::MAX, false)
}

extern "win64" fn _wcscoll_l(a: *const u16, b: *const u16, _loc: u64) -> i32 {
    _wcscoll(a, b)
}

extern "win64" fn _wcsicoll(a: *const u16, b: *const u16) -> i32 {
    validate!(!a.is_null() && !b.is_null(), EINVAL, 0x7FFF_FFFF);
    compare_wide(a, b, usize::MAX, true)
}

extern "win64" fn _wcsicoll_l(a: *const u16, b: *const u16, _loc: u64) -> i32 {
    _wcsicoll(a, b)
}

extern "win64" fn _wcsncoll(a: *const u16, b: *const u16, n: usize) -> i32 {
    validate!(!a.is_null() && !b.is_null(), EINVAL, 0x7FFF_FFFF);
    compare_wide(a, b, n, false)
}

extern "win64" fn _wcsncoll_l(a: *const u16, b: *const u16, n: usize, _loc: u64) -> i32 {
    _wcsncoll(a, b, n)
}

extern "win64" fn _wcsnicoll(a: *const u16, b: *const u16, n: usize) -> i32 {
    validate!(!a.is_null() && !b.is_null(), EINVAL, 0x7FFF_FFFF);
    compare_wide(a, b, n, true)
}

extern "win64" fn _wcsnicoll_l(a: *const u16, b: *const u16, n: usize, _loc: u64) -> i32 {
    _wcsnicoll(a, b, n)
}

fn case_bytes(s: *mut u8, size: usize, f: fn(i32) -> i32) -> i32 {
    validate!(!s.is_null(), EINVAL, EINVAL);
    let mut len = 0usize;
    while len < size && unsafe { *s.add(len) } != 0 {
        len += 1;
    }
    if len == size {
        if size > 0 {
            unsafe { *s = 0 };
        }
        return invalid(ERANGE, ERANGE);
    }
    for i in 0..len {
        unsafe { *s.add(i) = f((*s.add(i)) as i32) as u8 };
    }
    0
}

fn case_wide(s: *mut u16, size: usize, f: fn(i32) -> i32) -> i32 {
    validate!(!s.is_null(), EINVAL, EINVAL);
    let mut len = 0usize;
    while len < size && unsafe { *s.add(len) } != 0 {
        len += 1;
    }
    if len == size {
        if size > 0 {
            unsafe { *s = 0 };
        }
        return invalid(ERANGE, ERANGE);
    }
    for i in 0..len {
        unsafe { *s.add(i) = f((*s.add(i)) as i32) as u16 };
    }
    0
}

extern "win64" fn _strlwr_l(s: *mut u8, _loc: u64) -> *mut u8 {
    case_bytes(s, usize::MAX, lower);
    s
}

extern "win64" fn _strupr_l(s: *mut u8, _loc: u64) -> *mut u8 {
    case_bytes(s, usize::MAX, upper);
    s
}

extern "win64" fn _wcslwr_l(s: *mut u16, _loc: u64) -> *mut u16 {
    case_wide(s, usize::MAX, lower);
    s
}

extern "win64" fn _wcsupr_l(s: *mut u16, _loc: u64) -> *mut u16 {
    case_wide(s, usize::MAX, upper);
    s
}

extern "win64" fn _strlwr_s_l(s: *mut u8, size: usize, _loc: u64) -> i32 {
    case_bytes(s, size, lower)
}

extern "win64" fn _strupr_s_l(s: *mut u8, size: usize, _loc: u64) -> i32 {
    case_bytes(s, size, upper)
}

extern "win64" fn _wcslwr_s_l(s: *mut u16, size: usize, _loc: u64) -> i32 {
    case_wide(s, size, lower)
}

extern "win64" fn _wcsupr_s_l(s: *mut u16, size: usize, _loc: u64) -> i32 {
    case_wide(s, size, upper)
}

extern "win64" fn strcoll_l(a: *const u8, b: *const u8, _loc: u64) -> i32 {
    compare_bytes(a, b, usize::MAX, false)
}

extern "win64" fn wcscoll_l(a: *const u16, b: *const u16, _loc: u64) -> i32 {
    compare_wide(a, b, usize::MAX, false)
}

extern "win64" fn wcsxfrm(dst: *mut u16, src: *const u16, n: usize) -> usize {
    let len = unsafe { wstr(src) }.len();
    if !dst.is_null() && len < n {
        unsafe {
            core::ptr::copy_nonoverlapping(src, dst, len);
            *dst.add(len) = 0;
        }
    }
    len
}

extern "win64" fn _strxfrm_l(dst: *mut u8, src: *const u8, n: usize, _loc: u64) -> usize {
    let len = unsafe { cstr(src) }.len();
    if !dst.is_null() && len < n {
        unsafe {
            core::ptr::copy_nonoverlapping(src, dst, len);
            *dst.add(len) = 0;
        }
    }
    len
}

extern "win64" fn _wcsxfrm_l(dst: *mut u16, src: *const u16, n: usize, _loc: u64) -> usize {
    wcsxfrm(dst, src, n)
}

// ---- character conversion ------------------------------------------------------------

extern "win64" fn _tolower_l(c: i32, _loc: u64) -> i32 {
    c - b'A' as i32 + b'a' as i32
}

extern "win64" fn _toupper_l(c: i32, _loc: u64) -> i32 {
    c - b'a' as i32 + b'A' as i32
}

extern "win64" fn _towlower_l(c: u16, _loc: u64) -> u16 {
    lower(c as i32) as u16
}

extern "win64" fn _towupper_l(c: u16, _loc: u64) -> u16 {
    upper(c as i32) as u16
}

macro_rules! ctype_l {
    ($name:ident, $mask:expr) => {
        extern "win64" fn $name(c: i32, _loc: u64) -> i32 {
            (locale::ctype(c) & $mask) as i32
        }
    };
}

ctype_l!(_isalpha_l, ALPHA);
ctype_l!(_isupper_l, UPPER);
ctype_l!(_islower_l, LOWER);
ctype_l!(_isdigit_l, DIGIT);
ctype_l!(_isxdigit_l, HEX);
ctype_l!(_isspace_l, SPACE);
ctype_l!(_ispunct_l, PUNCT);
ctype_l!(_isalnum_l, ALPHA | DIGIT);
ctype_l!(_isprint_l, BLANK | PUNCT | ALPHA | DIGIT);
ctype_l!(_isgraph_l, PUNCT | ALPHA | DIGIT);
ctype_l!(_iscntrl_l, CONTROL);
ctype_l!(_isblank_l, BLANK);

extern "win64" fn _isleadbyte_l(c: i32, loc: u64) -> i32 {
    if locale::from_ptr(loc).utf8(locale::LC_CTYPE) && (0xC2..=0xF4).contains(&c) {
        1
    } else {
        0
    }
}

extern "win64" fn _isctype(c: i32, mask: i32) -> i32 {
    (locale::ctype(c) as i32) & mask
}

extern "win64" fn _isctype_l(c: i32, mask: i32, _loc: u64) -> i32 {
    _isctype(c, mask)
}

macro_rules! wctype_l {
    ($name:ident, $mask:expr) => {
        extern "win64" fn $name(c: u16, _loc: u64) -> i32 {
            if c < 256 {
                (locale::ctype(c as i32) & $mask) as i32
            } else {
                0
            }
        }
    };
}

wctype_l!(_iswalpha_l, ALPHA);
wctype_l!(_iswupper_l, UPPER);
wctype_l!(_iswlower_l, LOWER);
wctype_l!(_iswdigit_l, DIGIT);
wctype_l!(_iswxdigit_l, HEX);
wctype_l!(_iswspace_l, SPACE);
wctype_l!(_iswpunct_l, PUNCT);
wctype_l!(_iswalnum_l, ALPHA | DIGIT);
wctype_l!(_iswprint_l, BLANK | PUNCT | ALPHA | DIGIT);
wctype_l!(_iswgraph_l, PUNCT | ALPHA | DIGIT);
wctype_l!(_iswcntrl_l, CONTROL);
wctype_l!(_iswblank_l, BLANK);

extern "win64" fn iswblank(c: u16) -> i32 {
    if c == b'\t' as u16 {
        1
    } else if c < 256 {
        (locale::ctype(c as i32) & BLANK) as i32
    } else {
        0
    }
}

extern "win64" fn iswgraph(c: u16) -> i32 {
    if c < 256 {
        (locale::ctype(c as i32) & (PUNCT | ALPHA | DIGIT)) as i32
    } else {
        0
    }
}

extern "win64" fn iswprint(c: u16) -> i32 {
    if c < 256 {
        (locale::ctype(c as i32) & (BLANK | PUNCT | ALPHA | DIGIT)) as i32
    } else {
        0
    }
}

extern "win64" fn iswascii(c: u16) -> i32 {
    (c < 0x80) as i32
}

extern "win64" fn __isascii(c: i32) -> i32 {
    (0..=0x7f).contains(&c) as i32
}

extern "win64" fn __toascii(c: i32) -> i32 {
    c & 0x7f
}

fn is_csym(c: i32, first: bool) -> i32 {
    let mask = if first { ALPHA } else { ALPHA | DIGIT };
    let is_alpha = locale::ctype(c) & ALPHA != 0;
    let is_digit = locale::ctype(c) & DIGIT != 0;
    if c == b'_' as i32 || (is_alpha || (!first && is_digit)) {
        return 1;
    }
    let _ = mask;
    0
}

extern "win64" fn __iscsym(c: i32) -> i32 {
    is_csym(c, false)
}

extern "win64" fn __iscsymf(c: i32) -> i32 {
    is_csym(c, true)
}

extern "win64" fn __iswcsym(c: u16) -> i32 {
    __iscsym(c as i32)
}

extern "win64" fn __iswcsymf(c: u16) -> i32 {
    __iscsymf(c as i32)
}

extern "win64" fn _iswcsym_l(c: u16, _loc: u64) -> i32 {
    __iscsym(c as i32)
}

extern "win64" fn _iswcsymf_l(c: u16, _loc: u64) -> i32 {
    __iscsymf(c as i32)
}

extern "win64" fn _iswctype_l(c: u16, desc: i32, _loc: u64) -> i32 {
    if c < 256 && desc != 0 {
        ((locale::ctype(c as i32) as i32) & desc != 0) as i32
    } else {
        0
    }
}

fn eq_ci_ascii(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(&x, &y)| lower(x as i32) == lower(y as i32))
}

extern "win64" fn wctype(name: *const u8) -> i32 {
    if name.is_null() {
        return 0;
    }
    let s = unsafe { cstr(name) };
    let table: [(&[u8], u16); 12] = [
        (b"alnum", ALPHA | DIGIT),
        (b"alpha", ALPHA),
        (b"blank", BLANK),
        (b"cntrl", CONTROL),
        (b"digit", DIGIT),
        (b"graph", PUNCT | ALPHA | DIGIT),
        (b"lower", LOWER),
        (b"print", BLANK | PUNCT | ALPHA | DIGIT),
        (b"punct", PUNCT),
        (b"space", SPACE),
        (b"upper", UPPER),
        (b"xdigit", HEX),
    ];
    for (n, m) in table {
        if eq_ci_ascii(s, n) {
            return m as i32;
        }
    }
    0
}

extern "win64" fn _wctype(name: *const u8) -> i32 {
    wctype(name)
}

extern "win64" fn iswctype(c: u16, desc: i32) -> i32 {
    if c < 256 && desc != 0 {
        ((locale::ctype(c as i32) as i32) & desc != 0) as i32
    } else {
        0
    }
}

extern "win64" fn is_wctype(c: u16, desc: i32) -> i32 {
    iswctype(c, desc)
}

extern "win64" fn wctrans(name: *const u8) -> i32 {
    if name.is_null() {
        return 0;
    }
    let s = unsafe { cstr(name) };
    if eq_ci_ascii(s, b"tolower") {
        1
    } else if eq_ci_ascii(s, b"toupper") {
        2
    } else {
        0
    }
}

extern "win64" fn towctrans(c: u16, desc: i32) -> u16 {
    match desc {
        1 => lower(c as i32) as u16,
        2 => upper(c as i32) as u16,
        _ => c,
    }
}

extern "win64" fn isleadbyte(c: i32) -> i32 {
    if locale::ctype_utf8() && (0xC2..=0xF4).contains(&c) {
        1
    } else {
        0
    }
}

extern "win64" fn _ismbblead(c: u32) -> i32 {
    isleadbyte(c as i32)
}

extern "win64" fn _ismbblead_l(c: u32, loc: u64) -> i32 {
    if locale::from_ptr(loc).utf8(locale::LC_CTYPE) && (0xC2..=0xF4).contains(&c) {
        1
    } else {
        0
    }
}

extern "win64" fn _ismbbtrail(c: u32) -> i32 {
    if locale::ctype_utf8() && (0x80..=0xBF).contains(&c) {
        1
    } else {
        0
    }
}

extern "win64" fn _ismbbtrail_l(c: u32, loc: u64) -> i32 {
    if locale::from_ptr(loc).utf8(locale::LC_CTYPE) && (0x80..=0xBF).contains(&c) {
        1
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_and_memory() {
        let hay = b"hello world\0";
        let p = strchr(hay.as_ptr(), b'o' as i32);
        assert_eq!(p, unsafe { hay.as_ptr().add(4) });
        let q = strrchr(hay.as_ptr(), b'o' as i32);
        assert_eq!(q, unsafe { hay.as_ptr().add(7) });
        assert_eq!(strchr(hay.as_ptr(), 0), unsafe { hay.as_ptr().add(11) });
        assert_eq!(strstr(hay.as_ptr(), b"lo w\0".as_ptr()), unsafe { hay.as_ptr().add(3) });
        assert_eq!(strstr(hay.as_ptr(), b"xyz\0".as_ptr()), core::ptr::null());
        assert_eq!(memchr(hay.as_ptr(), b'w' as i32, 11), unsafe { hay.as_ptr().add(6) });
        let mut d = [0u8; 8];
        assert_eq!(memcpy(d.as_mut_ptr(), hay.as_ptr(), 5), d.as_mut_ptr());
        assert_eq!(&d[..5], b"hello");
        assert_eq!(memcmp(b"abc\0".as_ptr(), b"abd\0".as_ptr(), 3) < 0, true);
        let src = b"abcdef\0";
        let mut dst = [0u8; 6];
        let end = _memccpy(dst.as_mut_ptr(), src.as_ptr(), b'c' as i32, 6);
        assert_eq!(end, unsafe { dst.as_mut_ptr().add(3) });
        assert_eq!(&dst[..3], b"abc");
        let wsrc = [b'A' as u16, b'B' as u16, 0];
        let mut wdst = [0u16; 3];
        assert_eq!(wmemcpy_s(wdst.as_mut_ptr(), 3, wsrc.as_ptr(), 3), 0);
        assert_eq!(wdst, wsrc);
        assert_eq!(wmemcpy_s(wdst.as_mut_ptr(), 1, wsrc.as_ptr(), 2), ERANGE);
    }

    #[test]
    fn transforms_and_collation() {
        let mut s = *b"abc\0\0\0\0";
        assert_eq!(_strrev(s.as_mut_ptr()), s.as_mut_ptr());
        assert_eq!(&s[..4], b"cba\0");
        let mut t = *b"hello\0";
        _strset(t.as_mut_ptr(), b'x' as i32);
        assert_eq!(&t[..6], b"xxxxx\0");
        let mut t = *b"hello\0";
        _strnset(t.as_mut_ptr(), b'y' as i32, 2);
        assert_eq!(&t[..6], b"yyllo\0");
        let mut t = *b"hello\0";
        assert_eq!(_strupr_l(t.as_mut_ptr(), 0), t.as_mut_ptr());
        assert_eq!(&t[..6], b"HELLO\0");
        assert_eq!(_strnicmp_l(b"AbC\0".as_ptr(), b"aBd\0".as_ptr(), 3, 0) < 0, true);
        assert_eq!(_stricmp_l(b"abc\0".as_ptr(), b"ABC\0".as_ptr(), 0), 0);
        assert_eq!(strcoll_l(b"a\0".as_ptr(), b"b\0".as_ptr(), 0) < 0, true);
        let mut sw_src = b"12345".to_vec();
        let mut sw_dst = [0u8; 5];
        _swab(sw_src.as_mut_ptr(), sw_dst.as_mut_ptr(), 5);
        assert_eq!(&sw_dst[..4], b"2143");
        assert_eq!(_memicmp(b"AbC\0".as_ptr(), b"aBc\0".as_ptr(), 3), 0);
    }

    #[test]
    fn ctype_and_wide_classes() {
        assert_ne!(__isascii(b'A' as i32), 0);
        assert_eq!(__toascii(0x141), 0x41);
        assert_ne!(__iscsym(b'_' as i32), 0);
        assert_ne!(__iscsymf(b'_' as i32), 0);
        assert_eq!(__iscsymf(b'1' as i32), 0);
        let desc = wctype(b"alpha\0".as_ptr());
        assert_ne!(desc, 0);
        assert_ne!(iswctype(b'A' as u16, desc), 0);
        assert_eq!(iswctype(b'1' as u16, desc), 0);
        assert_ne!(iswctype(b'1' as u16, wctype(b"digit\0".as_ptr())), 0);
        assert_eq!(wctype(b"nope\0".as_ptr()), 0);
        assert_eq!(towctrans(b'a' as u16, wctrans(b"toupper\0".as_ptr())), b'A' as u16);
        assert_ne!(_isctype(b'A' as i32, UPPER as i32), 0);
        assert_ne!(_iswgraph_l(b'!' as u16, 0), 0);
        assert_ne!(iswblank(b' ' as u16), 0);
        assert_ne!(iswblank(b'\t' as u16), 0);
        let w = [b'X' as u16, b'y' as u16, 0];
        let mut d = [0u16; 3];
        assert_eq!(wcsxfrm(d.as_mut_ptr(), w.as_ptr(), 3), 2);
        assert_eq!(d, w);
    }
}

pub fn exports() -> Vec<(&'static str, u64)> {
    let v = export_table![
        memcpy,
        memmove,
        memset,
        memcmp,
        _memccpy,
        _iswctype_l,
        memchr,
        strchr,
        strrchr,
        strstr,
        wcsrchr,
        wcsstr,
        _strrev,
        _wcsrev,
        _strset,
        _strnset,
        _wcsset,
        _wcsnset,
        _strset_s,
        _strnset_s,
        _wcsset_s,
        _wcsnset_s,
        _swab,
        _memicmp,
        _memicmp_l,
        _mbsdup,
        wmemcpy_s,
        wmemmove_s,
        _stricmp_l,
        _strnicmp_l,
        _wcsicmp_l,
        _wcsnicmp_l,
        _stricoll,
        _strcoll_l,
        _stricoll_l,
        _strncoll,
        _strnicoll,
        _strncoll_l,
        _strnicoll_l,
        _wcscoll,
        _wcscoll_l,
        _wcsicoll,
        _wcsicoll_l,
        _wcsncoll,
        _wcsncoll_l,
        _wcsnicoll,
        _wcsnicoll_l,
        _strlwr_l,
        _strupr_l,
        _wcslwr_l,
        _wcsupr_l,
        _strlwr_s_l,
        _strupr_s_l,
        _wcslwr_s_l,
        _wcsupr_s_l,
        strcoll_l,
        wcscoll_l,
        wcsxfrm,
        _strxfrm_l,
        _wcsxfrm_l,
        _tolower_l,
        _toupper_l,
        _towlower_l,
        _towupper_l,
        _isalpha_l,
        _isupper_l,
        _islower_l,
        _isdigit_l,
        _isxdigit_l,
        _isspace_l,
        _ispunct_l,
        _isalnum_l,
        _isprint_l,
        _isgraph_l,
        _iscntrl_l,
        _isblank_l,
        _isleadbyte_l,
        _isctype,
        _isctype_l,
        _iswalpha_l,
        _iswupper_l,
        _iswlower_l,
        _iswdigit_l,
        _iswxdigit_l,
        _iswspace_l,
        _iswpunct_l,
        _iswalnum_l,
        _iswprint_l,
        _iswgraph_l,
        _iswcntrl_l,
        _iswblank_l,
        iswblank,
        iswgraph,
        iswprint,
        iswascii,
        __isascii,
        __toascii,
        __iscsym,
        __iscsymf,
        __iswcsym,
        __iswcsymf,
        _iswcsym_l,
        _iswcsymf_l,
        wctype,
        _wctype,
        iswctype,
        is_wctype,
        wctrans,
        towctrans,
        isleadbyte,
        _ismbblead,
        _ismbblead_l,
        _ismbbtrail,
        _ismbbtrail_l,
    ];
    v
}
