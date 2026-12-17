//! Utilities (utility contract): random numbers (`rand_s` from the FerNT
//! entropy device, `/dev/random`; it fails when the device is absent),
//! integer helpers, sorting and searching.

use super::*;

/// Reads `buf.len()` bytes from the kernel's random device.
pub(crate) fn entropy(buf: &mut [u8]) -> bool {
    let Ok(fd) = os_sys::open("/Device/random", fernt_abi::OPEN_READ, 0) else { return false };
    let mut done = 0;
    while done < buf.len() {
        match os_sys::read_raw(fd, buf[done..].as_mut_ptr() as usize, buf.len() - done) {
            Ok(0) | Err(_) => break,
            Ok(n) => done += n,
        }
    }
    let _ = os_sys::close(fd);
    done == buf.len()
}

extern "win64" fn rand_s(out: *mut u32) -> i32 {
    validate!(!out.is_null(), EINVAL, EINVAL);
    // SAFETY: validated.
    unsafe { *out = 0 };
    let mut b = [0u8; 4];
    if !entropy(&mut b) {
        set_errno(ENOMEM);
        return ENOMEM;
    }
    // SAFETY: validated.
    unsafe { *out = u32::from_le_bytes(b) };
    0
}

/// The UCRT's per-thread linear congruential generator.
extern "win64" fn rand() -> i32 {
    let p = ptd();
    p.rand_next = p.rand_next.wrapping_mul(214_013).wrapping_add(2_531_011);
    ((p.rand_next >> 16) & 0x7FFF) as i32
}

extern "win64" fn srand(seed: u32) {
    ptd().rand_next = seed;
}

extern "win64" fn abs(x: i32) -> i32 {
    x.wrapping_abs()
}

extern "win64" fn llabs(x: i64) -> i64 {
    x.wrapping_abs()
}

#[repr(C)]
struct DivT {
    quot: i32,
    rem: i32,
}

#[repr(C)]
struct LldivT {
    quot: i64,
    rem: i64,
}

extern "win64" fn div(a: i32, b: i32) -> DivT {
    DivT { quot: a.wrapping_div(b), rem: a.wrapping_rem(b) }
}

extern "win64" fn lldiv(a: i64, b: i64) -> LldivT {
    LldivT { quot: a.wrapping_div(b), rem: a.wrapping_rem(b) }
}

type Compare = extern "win64" fn(*const u8, *const u8) -> i32;

fn swap(base: *mut u8, width: usize, i: usize, j: usize) {
    if i != j {
        // SAFETY: both elements lie in the caller's array.
        unsafe { core::ptr::swap_nonoverlapping(base.add(i * width), base.add(j * width), width) };
    }
}

/// qsort: an in-place heap sort (no allocation, O(n log n)).
extern "win64" fn qsort(base: *mut u8, n: usize, width: usize, cmp: u64) {
    if (base.is_null() && n != 0) || width == 0 || cmp == 0 {
        set_errno(EINVAL);
        invalid_parameter();
        return;
    }
    if n < 2 {
        return;
    }
    // SAFETY: the program's comparison function.
    let cmp: Compare = unsafe { core::mem::transmute(cmp as usize) };
    // SAFETY: element addresses within the array.
    let at = |i: usize| unsafe { base.add(i * width) as *const u8 };
    let sift = |mut root: usize, end: usize| loop {
        let mut child = 2 * root + 1;
        if child >= end {
            break;
        }
        if child + 1 < end && cmp(at(child), at(child + 1)) < 0 {
            child += 1;
        }
        if cmp(at(root), at(child)) >= 0 {
            break;
        }
        swap(base, width, root, child);
        root = child;
    };
    for start in (0..n / 2).rev() {
        sift(start, n);
    }
    for end in (1..n).rev() {
        swap(base, width, 0, end);
        sift(0, end);
    }
}

extern "win64" fn bsearch(key: *const u8, base: *const u8, n: usize, width: usize, cmp: u64) -> *const u8 {
    validate!(!base.is_null() || n == 0, EINVAL, core::ptr::null());
    validate!(width > 0 && cmp != 0, EINVAL, core::ptr::null());
    // SAFETY: the program's comparison function.
    let cmp: Compare = unsafe { core::mem::transmute(cmp as usize) };
    let (mut lo, mut hi) = (0usize, n);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        // SAFETY: mid < n.
        let p = unsafe { base.add(mid * width) };
        match cmp(key, p) {
            0 => return p,
            r if r < 0 => hi = mid,
            _ => lo = mid + 1,
        }
    }
    core::ptr::null()
}

// ---- additional utility entry points -------------------------------------------------

extern "win64" fn _rotl(v: u32, shift: i32) -> u32 {
    v.rotate_left(shift as u32 & 31)
}

extern "win64" fn _rotr(v: u32, shift: i32) -> u32 {
    v.rotate_right(shift as u32 & 31)
}

extern "win64" fn _lrotl(v: u32, shift: i32) -> u32 {
    _rotl(v, shift)
}

extern "win64" fn _lrotr(v: u32, shift: i32) -> u32 {
    _rotr(v, shift)
}

extern "win64" fn _rotl64(v: u64, shift: i32) -> u64 {
    v.rotate_left(shift as u32 & 63)
}

extern "win64" fn _rotr64(v: u64, shift: i32) -> u64 {
    v.rotate_right(shift as u32 & 63)
}

extern "win64" fn _byteswap_ushort(v: u16) -> u16 {
    v.swap_bytes()
}

extern "win64" fn _byteswap_ulong(v: u32) -> u32 {
    v.swap_bytes()
}

extern "win64" fn _byteswap_uint64(v: u64) -> u64 {
    v.swap_bytes()
}

extern "win64" fn imaxabs(x: i64) -> i64 {
    x.wrapping_abs()
}

type CompareS = extern "win64" fn(u64, *const u8, *const u8) -> i32;

fn sort_impl(base: *mut u8, n: usize, width: usize, cmp: &mut dyn FnMut(*const u8, *const u8) -> i32) {
    if n < 2 {
        return;
    }
    let at = |i: usize| unsafe { base.add(i * width) as *const u8 };
    for start in (0..n / 2).rev() {
        let mut root = start;
        let mut end = n;
        loop {
            let mut child = 2 * root + 1;
            if child >= end {
                break;
            }
            if child + 1 < end && cmp(at(child), at(child + 1)) < 0 {
                child += 1;
            }
            if cmp(at(root), at(child)) >= 0 {
                break;
            }
            swap(base, width, root, child);
            root = child;
            end = n;
        }
    }
    for end in (1..n).rev() {
        swap(base, width, 0, end);
        let mut root = 0usize;
        loop {
            let mut child = 2 * root + 1;
            if child >= end {
                break;
            }
            if child + 1 < end && cmp(at(child), at(child + 1)) < 0 {
                child += 1;
            }
            if cmp(at(root), at(child)) >= 0 {
                break;
            }
            swap(base, width, root, child);
            root = child;
        }
    }
}

extern "win64" fn qsort_s(base: *mut u8, n: usize, width: usize, cmp: u64, context: u64) {
    if (base.is_null() && n != 0) || width == 0 || cmp == 0 {
        set_errno(EINVAL);
        invalid_parameter();
        return;
    }
    // SAFETY: the program's comparison function.
    let f: CompareS = unsafe { core::mem::transmute(cmp as usize) };
    let mut call = |a: *const u8, b: *const u8| f(context, a, b);
    sort_impl(base, n, width, &mut call);
}

extern "win64" fn bsearch_s(
    key: *const u8,
    base: *const u8,
    n: usize,
    width: usize,
    cmp: u64,
    context: u64,
) -> *const u8 {
    validate!(!base.is_null() || n == 0, EINVAL, core::ptr::null());
    validate!(width > 0 && cmp != 0, EINVAL, core::ptr::null());
    // SAFETY: the program's comparison function.
    let f: CompareS = unsafe { core::mem::transmute(cmp as usize) };
    let (mut lo, mut hi) = (0usize, n);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        // SAFETY: mid < n.
        let p = unsafe { base.add(mid * width) };
        match f(context, key, p) {
            0 => return p,
            r if r < 0 => hi = mid,
            _ => lo = mid + 1,
        }
    }
    core::ptr::null()
}

fn linear_search(
    key: *const u8,
    base: *const u8,
    num: *mut u32,
    width: u32,
    cmp: u64,
    context: Option<u64>,
    add: bool,
) -> *mut u8 {
    validate!(!num.is_null() && !key.is_null() && !base.is_null(), EINVAL, core::ptr::null_mut());
    validate!(width > 0 && cmp != 0, EINVAL, core::ptr::null_mut());
    let n = unsafe { *num } as usize;
    let w = width as usize;
    for i in 0..n {
        // SAFETY: i < n elements in the caller's array.
        let p = unsafe { base.add(i * w) };
        let r = match context {
            Some(c) => {
                // SAFETY: comparator with context.
                let f: CompareS = unsafe { core::mem::transmute(cmp as usize) };
                f(c, key, p)
            }
            None => {
                // SAFETY: comparator without context.
                let f: Compare = unsafe { core::mem::transmute(cmp as usize) };
                f(key, p)
            }
        };
        if r == 0 {
            return p as *mut u8;
        }
    }
    if !add {
        return core::ptr::null_mut();
    }
    validate!(n < u32::MAX as usize, EINVAL, core::ptr::null_mut());
    // SAFETY: caller guarantees room for one more element at base[n].
    let dst = unsafe { (base as *mut u8).add(n * w) };
    unsafe {
        core::ptr::copy_nonoverlapping(key, dst, w);
        *num = (n + 1) as u32;
    }
    dst
}

extern "win64" fn _lfind(key: *const u8, base: *const u8, num: *mut u32, width: u32, cmp: u64) -> *mut u8 {
    linear_search(key, base, num, width, cmp, None, false)
}

extern "win64" fn _lsearch(key: *const u8, base: *mut u8, num: *mut u32, width: u32, cmp: u64) -> *mut u8 {
    linear_search(key, base, num, width, cmp, None, true)
}

extern "win64" fn _lfind_s(
    key: *const u8,
    base: *const u8,
    num: *mut u32,
    width: usize,
    cmp: u64,
    context: u64,
) -> *mut u8 {
    validate!(width <= u32::MAX as usize, EINVAL, core::ptr::null_mut());
    linear_search(key, base, num, width as u32, cmp, Some(context), false)
}

extern "win64" fn _lsearch_s(
    key: *const u8,
    base: *mut u8,
    num: *mut u32,
    width: usize,
    cmp: u64,
    context: u64,
) -> *mut u8 {
    validate!(width <= u32::MAX as usize, EINVAL, core::ptr::null_mut());
    linear_search(key, base, num, width as u32, cmp, Some(context), true)
}

pub fn exports() -> Vec<(&'static str, u64)> {
    let mut v = export_table![
        rand_s,
        rand,
        srand,
        abs,
        llabs,
        div,
        lldiv,
        qsort,
        bsearch,
        qsort_s,
        bsearch_s,
        _lfind,
        _lsearch,
        _lfind_s,
        _lsearch_s,
        _rotl,
        _rotr,
        _lrotl,
        _lrotr,
        _rotl64,
        _rotr64,
        _byteswap_ushort,
        _byteswap_ulong,
        _byteswap_uint64,
        imaxabs,
    ];
    v.extend([
        ("labs", abs as *const () as u64),
        ("_abs64", llabs as *const () as u64),
        ("ldiv", div as *const () as u64),
        ("imaxdiv", lldiv as *const () as u64),
    ]);
    v
}
