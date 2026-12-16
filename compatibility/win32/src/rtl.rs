//! NT runtime library pieces (ntdll `Rtl*`, `mem*`) and the kernel32 calls
//! that share them: heap access, counted strings, interlocked singly linked
//! lists, pointer encoding. Heaps are the one process allocator
//! (kernel32's `heap_*`); SRW locks, run-once and condition variables are
//! kernel32's implementations under their NT names and NTSTATUS results.
#![allow(non_snake_case)]
use crate::{
    error::*,
    kernel32::{self, fail},
    objects, synch,
};
use alloc::vec::Vec;
use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};

const STATUS_BUFFER_OVERFLOW: NtStatus = 0x8000_0005;
const STATUS_BUFFER_TOO_SMALL: NtStatus = 0xC000_0023;
const HEAP_ZERO_MEMORY: u32 = 0x8;
const HEAP_REALLOC_IN_PLACE_ONLY: u32 = 0x10;

// ---- heap ---------------------------------------------------------------------

extern "win64" fn RtlAllocateHeap(heap: u64, flags: u32, size: usize) -> u64 {
    if crate::heaps::is_private(heap) {
        return crate::heaps::alloc(heap, flags, size);
    }
    kernel32::heap_alloc(size, flags & HEAP_ZERO_MEMORY != 0).unwrap_or(0)
}

extern "win64" fn RtlFreeHeap(heap: u64, flags: u32, p: u64) -> u8 {
    if crate::heaps::is_private(heap) {
        return u8::from(crate::heaps::free(heap, flags, p) != 0);
    }
    u8::from(kernel32::heap_free(p))
}

/// Blocks never grow in place (one allocator, exact-size blocks), so
/// HEAP_REALLOC_IN_PLACE_ONLY succeeds only when shrinking or equal.
extern "win64" fn RtlReAllocateHeap(heap: u64, flags: u32, p: u64, size: usize) -> u64 {
    if crate::heaps::is_private(heap) {
        return crate::heaps::realloc(heap, flags, p, size);
    }
    if p == 0 {
        return 0;
    }
    let old = kernel32::heap_size(p);
    if flags & HEAP_REALLOC_IN_PLACE_ONLY != 0 {
        // The header's size also frees the block, so it stays as it is;
        // the block still holds at least `size` bytes.
        return if size > old { 0 } else { p };
    }
    let Some(n) = kernel32::heap_alloc(size, flags & HEAP_ZERO_MEMORY != 0) else { return 0 };
    // SAFETY: both blocks are valid for min(old, size) bytes.
    unsafe { core::ptr::copy_nonoverlapping(p as *const u8, n as *mut u8, old.min(size)) };
    kernel32::heap_free(p);
    n
}

// ---- counted strings ----------------------------------------------------------

/// UNICODE_STRING / ANSI_STRING: lengths in bytes, then the buffer.
#[repr(C)]
struct Counted<T> {
    len: u16,
    max: u16,
    buffer: *mut T,
}

extern "win64" fn RtlInitUnicodeString(dst: *mut Counted<u16>, src: *const u16) {
    let mut n = 0usize;
    if !src.is_null() {
        // SAFETY: a NUL-terminated string.
        while unsafe { *src.add(n) } != 0 {
            n += 1;
        }
    }
    let bytes = (n * 2).min(0xfffc) as u16;
    // SAFETY: the caller's structure.
    unsafe {
        *dst = Counted { len: bytes, max: if src.is_null() { 0 } else { bytes + 2 }, buffer: src as *mut u16 };
    }
}

extern "win64" fn RtlInitAnsiString(dst: *mut Counted<u8>, src: *const u8) {
    let mut n = 0usize;
    if !src.is_null() {
        // SAFETY: a NUL-terminated string.
        while unsafe { *src.add(n) } != 0 {
            n += 1;
        }
    }
    let bytes = n.min(0xfffe) as u16;
    // SAFETY: the caller's structure.
    unsafe {
        *dst = Counted { len: bytes, max: if src.is_null() { 0 } else { bytes + 1 }, buffer: src as *mut u8 };
    }
}

/// Converts with the process ANSI code page (UTF-8 on FerNT, see path.rs).
extern "win64" fn RtlAnsiStringToUnicodeString(
    dst: *mut Counted<u16>,
    src: *const Counted<u8>,
    allocate: u8,
) -> NtStatus {
    if dst.is_null() || src.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: the caller's structures and their buffers.
    let bytes = unsafe { core::slice::from_raw_parts((*src).buffer, (*src).len as usize) };
    let text = match core::str::from_utf8(bytes) {
        Ok(s) => alloc::string::String::from(s),
        Err(_) => bytes.iter().map(|&b| b as char).collect(),
    };
    let units: Vec<u16> = text.encode_utf16().collect();
    let need = units.len() * 2;
    if need > 0xfffc {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: as above.
    unsafe {
        if allocate != 0 {
            let Some(p) = kernel32::heap_alloc(need + 2, false) else { return STATUS_NO_MEMORY };
            (*dst).buffer = p as *mut u16;
            (*dst).max = need as u16 + 2;
        } else if need + 2 > (*dst).max as usize {
            // ntdll always writes the terminator, so it needs the extra unit.
            return STATUS_BUFFER_OVERFLOW;
        }
        core::ptr::copy_nonoverlapping(units.as_ptr(), (*dst).buffer, units.len());
        *(*dst).buffer.add(units.len()) = 0;
        (*dst).len = need as u16;
    }
    STATUS_SUCCESS
}

const DUPLICATE_NULL_TERMINATE: u32 = 1;
const DUPLICATE_ALLOCATE_NULL_STRING: u32 = 2;

extern "win64" fn RtlDuplicateUnicodeString(flags: u32, src: *const Counted<u16>, dst: *mut Counted<u16>) -> NtStatus {
    if dst.is_null() || flags & !3 != 0 || (!src.is_null() && unsafe { !(*src).len.is_multiple_of(2) }) {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: the caller's structures.
    let len = if src.is_null() { 0 } else { unsafe { (*src).len as usize } };
    let terminate = flags & DUPLICATE_NULL_TERMINATE != 0;
    if len == 0 && flags & DUPLICATE_ALLOCATE_NULL_STRING == 0 {
        // SAFETY: as above.
        unsafe { *dst = Counted { len: 0, max: 0, buffer: core::ptr::null_mut() } };
        return STATUS_SUCCESS;
    }
    let size = len + if terminate { 2 } else { 0 };
    if size > 0xffff {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(p) = kernel32::heap_alloc(size.max(2), false) else { return STATUS_NO_MEMORY };
    // SAFETY: `p` holds `size` bytes; the source holds `len`.
    unsafe {
        if len > 0 {
            core::ptr::copy_nonoverlapping((*src).buffer as *const u8, p as *mut u8, len);
        }
        if terminate || len == 0 {
            *((p as usize + len) as *mut u16) = 0;
        }
        *dst = Counted { len: len as u16, max: size.max(2) as u16, buffer: p as *mut u16 };
    }
    STATUS_SUCCESS
}

extern "win64" fn RtlFreeUnicodeString(s: *mut Counted<u16>) {
    if s.is_null() {
        return;
    }
    // SAFETY: a string allocated by the Rtl functions above.
    unsafe {
        if !(*s).buffer.is_null() {
            kernel32::heap_free((*s).buffer as u64);
        }
        *s = Counted { len: 0, max: 0, buffer: core::ptr::null_mut() };
    }
}

fn upcase(c: u16) -> u16 {
    match char::from_u32(c as u32) {
        Some(ch) => {
            let mut up = ch.to_uppercase();
            match (up.next(), up.next()) {
                (Some(u), None) if (u as u32) < 0x10000 => u as u16,
                _ => c,
            }
        }
        None => c,
    }
}

/// # Safety
/// `s` must be a valid UNICODE_STRING.
unsafe fn units<'a>(s: *const Counted<u16>) -> &'a [u16] {
    // SAFETY: the caller's guarantee.
    unsafe {
        if (*s).len == 0 {
            &[]
        } else {
            core::slice::from_raw_parts((*s).buffer, (*s).len as usize / 2)
        }
    }
}

fn downcase(c: u16) -> u16 {
    match char::from_u32(c as u32) {
        Some(ch) => {
            let mut low = ch.to_lowercase();
            match (low.next(), low.next()) {
                (Some(d), None) if (d as u32) < 0x10000 => d as u16,
                _ => c,
            }
        }
        None => c,
    }
}

extern "win64" fn RtlUpcaseUnicodeChar(c: u16) -> u16 {
    upcase(c)
}

extern "win64" fn RtlDowncaseUnicodeChar(c: u16) -> u16 {
    downcase(c)
}

extern "win64" fn RtlCompareUnicodeString(a: *const Counted<u16>, b: *const Counted<u16>, ci: u8) -> i32 {
    // SAFETY: the caller's strings.
    let (x, y) = unsafe { (units(a), units(b)) };
    for (&p, &q) in x.iter().zip(y) {
        let (p, q) = if ci != 0 { (upcase(p), upcase(q)) } else { (p, q) };
        if p != q {
            return p as i32 - q as i32;
        }
    }
    x.len() as i32 - y.len() as i32
}

extern "win64" fn RtlEqualUnicodeString(a: *const Counted<u16>, b: *const Counted<u16>, ci: u8) -> u8 {
    // SAFETY: the caller's strings.
    let same_len = unsafe { (*a).len == (*b).len };
    u8::from(same_len && RtlCompareUnicodeString(a, b, ci) == 0)
}

/// Copies `src` into the caller's `dst` buffer (which must hold it) and
/// takes over its length; no terminator is added.
extern "win64" fn RtlCopyUnicodeString(dst: *mut Counted<u16>, src: *const Counted<u16>) {
    if dst.is_null() || src.is_null() {
        return;
    }
    // SAFETY: both counted strings and the destination buffer per contract.
    unsafe {
        core::ptr::copy_nonoverlapping((*src).buffer, (*dst).buffer, (*src).len as usize / 2);
        (*dst).len = (*src).len;
    }
}

extern "win64" fn RtlCopyString(dst: *mut Counted<u8>, src: *const Counted<u8>) {
    if dst.is_null() || src.is_null() {
        return;
    }
    // SAFETY: as above.
    unsafe {
        core::ptr::copy_nonoverlapping((*src).buffer, (*dst).buffer, (*src).len as usize);
        (*dst).len = (*src).len;
    }
}

/// Appends the counted `src` to `dst` when its buffer has the room.
extern "win64" fn RtlAppendUnicodeStringToString(dst: *mut Counted<u16>, src: *const Counted<u16>) -> NtStatus {
    if dst.is_null() || src.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: the caller's strings.
    unsafe {
        let room = (*dst).max.saturating_sub((*dst).len) as usize;
        if room < (*src).len as usize {
            return STATUS_BUFFER_TOO_SMALL;
        }
        let at = (*dst).buffer.add((*dst).len as usize / 2);
        core::ptr::copy_nonoverlapping((*src).buffer, at, (*src).len as usize / 2);
        (*dst).len += (*src).len;
    }
    STATUS_SUCCESS
}

extern "win64" fn RtlAppendStringToString(dst: *mut Counted<u8>, src: *const Counted<u8>) -> NtStatus {
    if dst.is_null() || src.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: as above.
    unsafe {
        let room = (*dst).max.saturating_sub((*dst).len) as usize;
        if room < (*src).len as usize {
            return STATUS_BUFFER_TOO_SMALL;
        }
        let at = (*dst).buffer.add((*dst).len as usize);
        core::ptr::copy_nonoverlapping((*src).buffer, at, (*src).len as usize);
        (*dst).len += (*src).len;
    }
    STATUS_SUCCESS
}

/// The length of a NUL-terminated wide string in bytes (without the NUL).
fn wide_bytes(p: *const u16) -> u16 {
    let mut n = 0usize;
    // SAFETY: a NUL-terminated string.
    while unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    (n * 2).min(0xfffc) as u16
}

extern "win64" fn RtlAppendUnicodeToString(dst: *mut Counted<u16>, src: *const u16) -> NtStatus {
    if dst.is_null() || src.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let extra = wide_bytes(src);
    // SAFETY: the caller's destination string.
    let room = unsafe { (*dst).max.saturating_sub((*dst).len) };
    if room < extra {
        return STATUS_BUFFER_TOO_SMALL;
    }
    // SAFETY: the buffer has the room checked above; `src` is terminated.
    unsafe {
        let at = (*dst).buffer.add((*dst).len as usize / 2);
        core::ptr::copy_nonoverlapping(src, at, extra as usize / 2);
        (*dst).len += extra;
    }
    STATUS_SUCCESS
}

extern "win64" fn RtlAppendAsciizToString(dst: *mut Counted<u8>, src: *const u8) -> NtStatus {
    if dst.is_null() || src.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: a NUL-terminated string.
    let extra = unsafe { core::ffi::CStr::from_ptr(src.cast()).to_bytes().len().min(0xfffe) };
    // SAFETY: the caller's destination string.
    let room = unsafe { (*dst).max.saturating_sub((*dst).len) as usize };
    if room < extra {
        return STATUS_BUFFER_TOO_SMALL;
    }
    // SAFETY: the buffer has the room checked above.
    unsafe {
        let at = (*dst).buffer.add((*dst).len as usize);
        core::ptr::copy_nonoverlapping(src, at, extra);
        (*dst).len += extra as u16;
    }
    STATUS_SUCCESS
}

/// Converts with the process ANSI code page (UTF-8 on FerNT, see path.rs),
/// the mirror of RtlAnsiStringToUnicodeString above.
extern "win64" fn RtlUnicodeStringToAnsiString(
    dst: *mut Counted<u8>,
    src: *const Counted<u16>,
    allocate: u8,
) -> NtStatus {
    if dst.is_null() || src.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: the caller's strings.
    let text: alloc::string::String =
        char::decode_utf16(unsafe { units(src) }.iter().copied()).map(|r| r.unwrap_or('\u{FFFD}')).collect();
    let bytes = text.as_bytes();
    let need = bytes.len();
    if need > 0xfffe {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: as above.
    unsafe {
        if allocate != 0 {
            let Some(p) = kernel32::heap_alloc(need + 1, false) else { return STATUS_NO_MEMORY };
            (*dst).buffer = p as *mut u8;
            (*dst).max = (need + 1) as u16;
        } else if need > (*dst).max as usize {
            return STATUS_BUFFER_OVERFLOW;
        }
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), (*dst).buffer, need);
        if need + 1 <= (*dst).max as usize {
            *(*dst).buffer.add(need) = 0;
        }
        (*dst).len = need as u16;
    }
    STATUS_SUCCESS
}

extern "win64" fn RtlFreeAnsiString(s: *mut Counted<u8>) {
    if s.is_null() {
        return;
    }
    // SAFETY: a string allocated by the Rtl functions above.
    unsafe {
        if !(*s).buffer.is_null() {
            kernel32::heap_free((*s).buffer as u64);
        }
        *s = Counted { len: 0, max: 0, buffer: core::ptr::null_mut() };
    }
}

/// Buffer sizes the conversions above need, terminator included, under
/// FerNT's ANSI code page (UTF-8 with Latin-1 fallback).
extern "win64" fn RtlAnsiStringToUnicodeSize(src: *const Counted<u8>) -> u32 {
    if src.is_null() {
        return 0;
    }
    // SAFETY: the caller's counted string.
    let bytes = unsafe { core::slice::from_raw_parts((*src).buffer, (*src).len as usize) };
    let text = match core::str::from_utf8(bytes) {
        Ok(s) => alloc::string::String::from(s),
        Err(_) => bytes.iter().map(|&b| b as char).collect(),
    };
    (text.encode_utf16().count() as u32 + 1) * 2
}

extern "win64" fn RtlUnicodeStringToAnsiSize(src: *const Counted<u16>) -> u32 {
    if src.is_null() {
        return 0;
    }
    // SAFETY: the caller's counted string.
    let text: alloc::string::String =
        char::decode_utf16(unsafe { units(src) }.iter().copied()).map(|r| r.unwrap_or('\u{FFFD}')).collect();
    text.len() as u32 + 1
}

const STATUS_INVALID_PARAMETER_4: NtStatus = 0xC000_00F2;
const STATUS_INVALID_PARAMETER_5: NtStatus = 0xC000_00F3;
const STATUS_SOME_NOT_MAPPED: NtStatus = 0x0000_0107;

/// Decodes one UTF-8 scalar from `bytes` at `*i`, advancing past it.
/// Malformed input yields U+FFFD and sets the flag.
fn next_utf8(bytes: &[u8], i: &mut usize) -> (u32, bool) {
    let b0 = bytes[*i];
    if b0 < 0x80 {
        *i += 1;
        return (b0 as u32, false);
    }
    let (need, mut cp, min) = if (0xC2..=0xDF).contains(&b0) {
        (1usize, (b0 & 0x1F) as u32, 0x80u32)
    } else if (0xE0..=0xEF).contains(&b0) {
        (2, (b0 & 0x0F) as u32, 0x800u32)
    } else if (0xF0..=0xF4).contains(&b0) {
        (3, (b0 & 0x07) as u32, 0x10000u32)
    } else {
        *i += 1;
        return (0xFFFD, true);
    };
    if *i + need >= bytes.len() {
        *i += 1;
        return (0xFFFD, true);
    }
    for j in 0..need {
        let b = bytes[*i + 1 + j];
        if b & 0xC0 != 0x80 {
            *i += 1;
            return (0xFFFD, true);
        }
        cp = (cp << 6) | (b & 0x3F) as u32;
    }
    if cp < min || cp > 0x10FFFF || (0xD800..=0xDFFF).contains(&cp) {
        *i += 1;
        return (0xFFFD, true);
    }
    *i += need + 1;
    (cp, false)
}

/// Decodes one UTF-16 scalar from `units` at `*i`, replacing unpaired
/// surrogates with U+FFFD.
fn next_utf16(units: &[u16], i: &mut usize) -> (u32, bool) {
    let u = units[*i];
    if (0xD800..=0xDBFF).contains(&u) {
        if *i + 1 < units.len() && (0xDC00..=0xDFFF).contains(&units[*i + 1]) {
            let low = units[*i + 1] as u32 - 0xDC00;
            *i += 2;
            (0x10000 + (((u as u32) - 0xD800) << 10) + low, false)
        } else {
            *i += 1;
            (0xFFFD, true)
        }
    } else if (0xDC00..=0xDFFF).contains(&u) {
        *i += 1;
        (0xFFFD, true)
    } else {
        *i += 1;
        (u as u32, false)
    }
}

fn utf16_units(cp: u32, out: &mut [u16; 2]) -> usize {
    if cp >= 0x10000 {
        let v = cp - 0x10000;
        out[0] = (0xD800 + ((v >> 10) & 0x3FF)) as u16;
        out[1] = (0xDC00 + (v & 0x3FF)) as u16;
        2
    } else {
        out[0] = cp as u16;
        1
    }
}

fn utf8_bytes(cp: u32, out: &mut [u8; 4]) -> usize {
    if cp < 0x80 {
        out[0] = cp as u8;
        1
    } else if cp < 0x800 {
        out[0] = 0xC0 | (cp >> 6) as u8;
        out[1] = 0x80 | (cp & 0x3F) as u8;
        2
    } else if cp < 0x10000 {
        out[0] = 0xE0 | (cp >> 12) as u8;
        out[1] = 0x80 | ((cp >> 6) & 0x3F) as u8;
        out[2] = 0x80 | (cp & 0x3F) as u8;
        3
    } else {
        out[0] = 0xF0 | (cp >> 18) as u8;
        out[1] = 0x80 | ((cp >> 12) & 0x3F) as u8;
        out[2] = 0x80 | ((cp >> 6) & 0x3F) as u8;
        out[3] = 0x80 | (cp & 0x3F) as u8;
        4
    }
}

fn count_utf16_units(bytes: &[u8]) -> usize {
    let mut i = 0;
    let mut n = 0;
    while i < bytes.len() {
        let (cp, _) = next_utf8(bytes, &mut i);
        n += if cp >= 0x10000 { 2 } else { 1 };
    }
    n
}

fn count_utf8_bytes(units: &[u16]) -> usize {
    let mut i = 0;
    let mut n = 0;
    while i < units.len() {
        let (cp, _) = next_utf16(units, &mut i);
        n += if cp < 0x80 {
            1
        } else if cp < 0x800 {
            2
        } else if cp < 0x10000 {
            3
        } else {
            4
        };
    }
    n
}

extern "win64" fn RtlUnicodeToUTF8N(
    dest: *mut u8,
    max: u32,
    written: *mut u32,
    src: *const u16,
    src_bytes: u32,
) -> NtStatus {
    if src.is_null() {
        return STATUS_INVALID_PARAMETER_4;
    }
    if written.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if !dest.is_null() && src_bytes % 2 != 0 {
        return STATUS_INVALID_PARAMETER_5;
    }
    // SAFETY: the caller's wide buffer holds `src_bytes` bytes.
    let units = unsafe { core::slice::from_raw_parts(src, src_bytes as usize / 2) };
    let cap = max as usize;
    let mut i = 0usize;
    let mut n = 0usize;
    let mut bad = false;
    let mut too_small = false;
    while i < units.len() {
        let (cp, b) = next_utf16(units, &mut i);
        bad |= b;
        let mut tmp = [0u8; 4];
        let len = utf8_bytes(cp, &mut tmp);
        if dest.is_null() {
            n += len;
        } else if n + len <= cap {
            // SAFETY: the caller's buffer holds `max` bytes.
            unsafe { core::ptr::copy_nonoverlapping(tmp.as_ptr(), dest.add(n), len) };
            n += len;
        } else {
            too_small = true;
            break;
        }
    }
    // SAFETY: the caller's out pointer.
    unsafe { *written = n as u32 };
    if too_small {
        STATUS_BUFFER_TOO_SMALL
    } else if bad {
        STATUS_SOME_NOT_MAPPED
    } else {
        STATUS_SUCCESS
    }
}

extern "win64" fn RtlUTF8ToUnicodeN(
    dest: *mut u16,
    max_bytes: u32,
    written: *mut u32,
    src: *const u8,
    src_bytes: u32,
) -> NtStatus {
    if src.is_null() {
        return STATUS_INVALID_PARAMETER_4;
    }
    if dest.is_null() && written.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: the caller's byte buffer holds `src_bytes` bytes.
    let bytes = unsafe { core::slice::from_raw_parts(src, src_bytes as usize) };
    let cap = max_bytes as usize / 2;
    let mut i = 0usize;
    let mut n = 0usize;
    let mut bad = false;
    let mut too_small = false;
    while i < bytes.len() {
        let (cp, b) = next_utf8(bytes, &mut i);
        bad |= b;
        let mut tmp = [0u16; 2];
        let len = utf16_units(cp, &mut tmp);
        if dest.is_null() {
            n += len;
            continue;
        }
        for &u in &tmp[..len] {
            if n < cap {
                // SAFETY: the caller's buffer holds `max_bytes` bytes.
                unsafe { *dest.add(n) = u };
                n += 1;
            } else {
                too_small = true;
                break;
            }
        }
        if too_small {
            break;
        }
    }
    if !written.is_null() {
        // SAFETY: the caller's out pointer.
        unsafe { *written = (n * 2) as u32 };
    }
    if too_small {
        STATUS_BUFFER_TOO_SMALL
    } else if bad {
        STATUS_SOME_NOT_MAPPED
    } else {
        STATUS_SUCCESS
    }
}

extern "win64" fn RtlMultiByteToUnicodeN(
    dest: *mut u16,
    max_bytes: u32,
    written: *mut u32,
    src: *const u8,
    src_bytes: u32,
) -> NtStatus {
    if src.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: the caller's byte buffer.
    let bytes = unsafe { core::slice::from_raw_parts(src, src_bytes as usize) };
    let cap = max_bytes as usize / 2;
    let mut i = 0usize;
    let mut n = 0usize;
    while i < bytes.len() {
        let (cp, _) = next_utf8(bytes, &mut i);
        let mut tmp = [0u16; 2];
        let len = utf16_units(cp, &mut tmp);
        if dest.is_null() {
            n += len;
            continue;
        }
        for &u in &tmp[..len] {
            if n >= cap {
                // Stop at the first unit that does not fit.
                i = bytes.len();
                break;
            }
            // SAFETY: the caller's buffer holds `max_bytes` bytes.
            unsafe { *dest.add(n) = u };
            n += 1;
        }
        if !dest.is_null() && n >= cap {
            break;
        }
    }
    if !written.is_null() {
        // SAFETY: the caller's out pointer.
        unsafe { *written = (n * 2) as u32 };
    }
    STATUS_SUCCESS
}

extern "win64" fn RtlMultiByteToUnicodeSize(out: *mut u32, src: *const u8, src_bytes: u32) -> NtStatus {
    if out.is_null() || src.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: the caller's byte buffer.
    let bytes = unsafe { core::slice::from_raw_parts(src, src_bytes as usize) };
    // SAFETY: the caller's out pointer.
    unsafe { *out = (count_utf16_units(bytes) * 2) as u32 };
    STATUS_SUCCESS
}

extern "win64" fn RtlUnicodeToMultiByteN(
    dest: *mut u8,
    max_bytes: u32,
    written: *mut u32,
    src: *const u16,
    src_bytes: u32,
) -> NtStatus {
    if src.is_null() || src_bytes % 2 != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: the caller's wide buffer.
    let units = unsafe { core::slice::from_raw_parts(src, src_bytes as usize / 2) };
    let cap = max_bytes as usize;
    let mut i = 0usize;
    let mut n = 0usize;
    while i < units.len() {
        let (cp, _) = next_utf16(units, &mut i);
        let mut tmp = [0u8; 4];
        let len = utf8_bytes(cp, &mut tmp);
        if dest.is_null() || n + len > cap {
            break;
        }
        // SAFETY: the caller's buffer holds `max_bytes` bytes.
        unsafe { core::ptr::copy_nonoverlapping(tmp.as_ptr(), dest.add(n), len) };
        n += len;
    }
    if !written.is_null() {
        // SAFETY: the caller's out pointer.
        unsafe { *written = n as u32 };
    }
    STATUS_SUCCESS
}

extern "win64" fn RtlUnicodeToMultiByteSize(out: *mut u32, src: *const u16, src_bytes: u32) -> NtStatus {
    if out.is_null() || src.is_null() || src_bytes % 2 != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: the caller's wide buffer.
    let units = unsafe { core::slice::from_raw_parts(src, src_bytes as usize / 2) };
    // SAFETY: the caller's out pointer.
    unsafe { *out = count_utf8_bytes(units) as u32 };
    STATUS_SUCCESS
}

extern "win64" fn RtlInitUTF8String(dst: *mut Counted<u8>, src: *const u8) {
    RtlInitAnsiString(dst, src)
}

extern "win64" fn RtlInitUTF8StringEx(dst: *mut Counted<u8>, src: *const u8) -> NtStatus {
    RtlInitAnsiStringEx(dst, src)
}

extern "win64" fn RtlFreeUTF8String(s: *mut Counted<u8>) {
    RtlFreeAnsiString(s)
}

extern "win64" fn RtlUTF8StringToUnicodeString(
    dst: *mut Counted<u16>,
    src: *const Counted<u8>,
    allocate: u8,
) -> NtStatus {
    if dst.is_null() || src.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: the caller's counted strings.
    let bytes = unsafe { core::slice::from_raw_parts((*src).buffer, (*src).len as usize) };
    let need = count_utf16_units(bytes) * 2;
    if need + 2 > 0xffff {
        return STATUS_INVALID_PARAMETER;
    }
    let mut i = 0usize;
    let mut n = 0usize;
    let mut bad = false;
    // SAFETY: as above; the destination buffer was checked or allocated.
    unsafe {
        if allocate != 0 {
            let Some(p) = kernel32::heap_alloc(need + 2, false) else { return STATUS_NO_MEMORY };
            (*dst).buffer = p as *mut u16;
            (*dst).max = (need + 2) as u16;
        } else if need + 2 > (*dst).max as usize {
            return STATUS_BUFFER_OVERFLOW;
        }
        while i < bytes.len() {
            let (cp, b) = next_utf8(bytes, &mut i);
            bad |= b;
            let mut tmp = [0u16; 2];
            let len = utf16_units(cp, &mut tmp);
            for &u in &tmp[..len] {
                *(*dst).buffer.add(n) = u;
                n += 1;
            }
        }
        *(*dst).buffer.add(n) = 0;
        (*dst).len = need as u16;
    }
    if bad {
        STATUS_SOME_NOT_MAPPED
    } else {
        STATUS_SUCCESS
    }
}

extern "win64" fn RtlUnicodeStringToUTF8String(
    dst: *mut Counted<u8>,
    src: *const Counted<u16>,
    allocate: u8,
) -> NtStatus {
    if dst.is_null() || src.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: the caller's counted strings.
    let units = unsafe { units(src) };
    let need = count_utf8_bytes(units);
    if need + 1 > 0xffff {
        return STATUS_INVALID_PARAMETER;
    }
    let mut i = 0usize;
    let mut n = 0usize;
    let mut bad = false;
    let mut overflow = false;
    // SAFETY: as above.
    unsafe {
        let cap = if allocate != 0 {
            let Some(p) = kernel32::heap_alloc(need + 1, false) else { return STATUS_NO_MEMORY };
            (*dst).buffer = p as *mut u8;
            (*dst).max = (need + 1) as u16;
            need + 1
        } else {
            let cap = (*dst).max as usize;
            if cap == 0 {
                return STATUS_BUFFER_OVERFLOW;
            }
            cap
        };
        let limit = cap - 1;
        while i < units.len() {
            let (cp, b) = next_utf16(units, &mut i);
            bad |= b;
            let mut tmp = [0u8; 4];
            let len = utf8_bytes(cp, &mut tmp);
            if n + len > limit {
                overflow = true;
                break;
            }
            core::ptr::copy_nonoverlapping(tmp.as_ptr(), (*dst).buffer.add(n), len);
            n += len;
        }
        *(*dst).buffer.add(n) = 0;
        (*dst).len = n as u16;
    }
    if overflow {
        STATUS_BUFFER_OVERFLOW
    } else if bad {
        STATUS_SOME_NOT_MAPPED
    } else {
        STATUS_SUCCESS
    }
}

extern "win64" fn RtlCreateUnicodeString(dst: *mut Counted<u16>, src: *const u16) -> u8 {
    if dst.is_null() || src.is_null() {
        return 0;
    }
    let bytes = wide_bytes(src) as usize;
    let size = bytes + 2;
    if size > 0xffff {
        return 0;
    }
    let Some(p) = kernel32::heap_alloc(size, false) else { return 0 };
    // SAFETY: the new block holds `size` bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(src, p as *mut u16, size / 2);
        *dst = Counted { len: bytes as u16, max: size as u16, buffer: p as *mut u16 };
    }
    1
}

extern "win64" fn RtlCreateUnicodeStringFromAsciiz(dst: *mut Counted<u16>, src: *const u8) -> u8 {
    if dst.is_null() || src.is_null() {
        return 0;
    }
    // SAFETY: a NUL-terminated string.
    let bytes = unsafe { core::ffi::CStr::from_ptr(src.cast()).to_bytes() };
    let need = count_utf16_units(bytes) * 2;
    if need + 2 > 0xffff {
        return 0;
    }
    let Some(p) = kernel32::heap_alloc(need + 2, false) else { return 0 };
    // SAFETY: the new block holds `need + 2` bytes.
    unsafe {
        let mut i = 0usize;
        let mut n = 0usize;
        while i < bytes.len() {
            let (cp, _) = next_utf8(bytes, &mut i);
            let mut tmp = [0u16; 2];
            let len = utf16_units(cp, &mut tmp);
            for &u in &tmp[..len] {
                *(p as *mut u16).add(n) = u;
                n += 1;
            }
        }
        *(p as *mut u16).add(n) = 0;
        *dst = Counted { len: need as u16, max: (need + 2) as u16, buffer: p as *mut u16 };
    }
    1
}

extern "win64" fn RtlEraseUnicodeString(s: *mut Counted<u16>) {
    if s.is_null() {
        return;
    }
    // SAFETY: the caller's counted string.
    unsafe {
        if !(*s).buffer.is_null() && (*s).max != 0 {
            core::ptr::write_bytes((*s).buffer, 0, (*s).max as usize);
            (*s).len = 0;
        }
    }
}

extern "win64" fn RtlUpperChar(c: u8) -> u8 {
    if c.is_ascii_lowercase() {
        c - 32
    } else {
        c
    }
}

/// Copies min(src.Length, dst.MaximumLength) bytes, upper-cased.
extern "win64" fn RtlUpperString(dst: *mut Counted<u8>, src: *const Counted<u8>) {
    if dst.is_null() || src.is_null() {
        return;
    }
    // SAFETY: the caller's counted strings.
    unsafe {
        let n = (*src).len.min((*dst).max) as usize;
        for i in 0..n {
            *(*dst).buffer.add(i) = RtlUpperChar(*(*src).buffer.add(i));
        }
        (*dst).len = n as u16;
    }
}

extern "win64" fn RtlCompareMemoryUlong(src: *const u8, len: usize, pattern: u32) -> usize {
    let words = len / 4;
    let mut i = 0usize;
    while i < words {
        // SAFETY: the caller's buffer holds `len` bytes.
        let w = unsafe { core::ptr::read_unaligned(src.add(i * 4).cast::<u32>()) };
        if w != pattern {
            break;
        }
        i += 1;
    }
    i * 4
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Luid {
    low: u32,
    high: u32,
}

extern "win64" fn RtlCopyLuid(dst: *mut Luid, src: *const Luid) {
    if !dst.is_null() && !src.is_null() {
        // SAFETY: the caller's LUIDs.
        unsafe { *dst = *src };
    }
}

extern "win64" fn RtlEqualLuid(a: *const Luid, b: *const Luid) -> u8 {
    if a.is_null() || b.is_null() {
        return 0;
    }
    // SAFETY: the caller's LUIDs.
    let (a, b) = unsafe { (*a, *b) };
    u8::from(a.low == b.low && a.high == b.high)
}

fn digit_value(c: u16) -> Option<u32> {
    match c {
        0x30..=0x39 => Some((c - 0x30) as u32),
        0x41..=0x5a => Some((c - 0x41 + 10) as u32),
        0x61..=0x7a => Some((c - 0x61 + 10) as u32),
        _ => None,
    }
}

/// Parses an unsigned integer from wide units; base 0 means `0x`
/// hexadecimal, a leading `0` octal, else decimal. Conversion stops at
/// the first character the base rejects; with no digits at all, or a
/// value past 32 bits, it fails.
fn parse_integer(rest: &[u16], base: u32) -> Result<u32, NtStatus> {
    if base != 0 && !(2..=36).contains(&base) {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut i = 0usize;
    while i < rest.len() && matches!(rest[i], 0x20 | 0x09) {
        i += 1;
    }
    let mut negative = false;
    if i < rest.len() && (rest[i] == b'-' as u16 || rest[i] == b'+' as u16) {
        negative = rest[i] == b'-' as u16;
        i += 1;
    }
    let mut radix = base;
    if radix == 0 {
        if rest.len() >= i + 2 && rest[i] == b'0' as u16 && matches!(rest[i + 1], 0x78 | 0x58) {
            radix = 16;
            i += 2;
        } else if i < rest.len() && rest[i] == b'0' as u16 {
            radix = 8;
        } else {
            radix = 10;
        }
    }
    let mut acc: u64 = 0;
    let mut any = false;
    while i < rest.len() {
        let Some(d) = digit_value(rest[i]) else { break };
        if d >= radix {
            break;
        }
        acc = acc * radix as u64 + d as u64;
        if acc > u32::MAX as u64 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        any = true;
        i += 1;
    }
    if !any {
        return Err(STATUS_INVALID_PARAMETER);
    }
    Ok(if negative { 0u32.wrapping_sub(acc as u32) } else { acc as u32 })
}

/// `RtlCharToInteger`: the ANSI-string form (digits are single bytes in
/// the process code page, as one wide unit each here).
extern "win64" fn RtlCharToInteger(src: *const u8, base: u32, value: *mut u32) -> NtStatus {
    if src.is_null() || value.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: a NUL-terminated string.
    let bytes = unsafe { core::ffi::CStr::from_ptr(src.cast()).to_bytes() };
    let units: Vec<u16> = bytes.iter().map(|&b| b as u16).collect();
    match parse_integer(&units, base) {
        Ok(v) => {
            // SAFETY: the caller's out pointer.
            unsafe { *value = v };
            STATUS_SUCCESS
        }
        Err(s) => s,
    }
}

/// `RtlUnicodeStringToInteger`: the counted wide-string form.
extern "win64" fn RtlUnicodeStringToInteger(src: *const Counted<u16>, base: u32, value: *mut u32) -> NtStatus {
    if src.is_null() || value.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: the caller's counted string.
    match parse_integer(unsafe { units(src) }, base) {
        Ok(v) => {
            // SAFETY: the caller's out pointer.
            unsafe { *value = v };
            STATUS_SUCCESS
        }
        Err(s) => s,
    }
}

// ---- counted-string initialisation and integer formatting -----------------------

const STATUS_NAME_TOO_LONG: NtStatus = 0xC000_0106;

/// `RtlInitString`: the STRING alias of RtlInitAnsiString.
extern "win64" fn RtlInitString(dst: *mut Counted<u8>, src: *const u8) {
    RtlInitAnsiString(dst, src)
}

/// The Ex forms refuse names that do not fit the 16-bit lengths instead of
/// truncating them, and report which.
extern "win64" fn RtlInitAnsiStringEx(dst: *mut Counted<u8>, src: *const u8) -> NtStatus {
    if dst.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mut n = 0usize;
    if !src.is_null() {
        // SAFETY: a NUL-terminated string.
        while unsafe { *src.add(n) } != 0 {
            n += 1;
        }
        if n > u16::MAX as usize - 1 {
            // SAFETY: the caller's structure.
            unsafe {
                *dst = Counted { len: 0, max: 0, buffer: src as *mut u8 };
            }
            return STATUS_NAME_TOO_LONG;
        }
    }
    // SAFETY: the caller's structure.
    unsafe {
        *dst = Counted { len: n as u16, max: if src.is_null() { 0 } else { n as u16 + 1 }, buffer: src as *mut u8 };
    }
    STATUS_SUCCESS
}

extern "win64" fn RtlInitStringEx(dst: *mut Counted<u8>, src: *const u8) -> NtStatus {
    RtlInitAnsiStringEx(dst, src)
}

extern "win64" fn RtlInitUnicodeStringEx(dst: *mut Counted<u16>, src: *const u16) -> NtStatus {
    if dst.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if src.is_null() {
        // SAFETY: the caller's structure.
        unsafe { *dst = Counted { len: 0, max: 0, buffer: core::ptr::null_mut() } };
        return STATUS_SUCCESS;
    }
    let mut n = 0usize;
    // SAFETY: a NUL-terminated string.
    while unsafe { *src.add(n) } != 0 {
        n += 1;
    }
    if n * 2 > 0xfffc {
        return STATUS_NAME_TOO_LONG;
    }
    // SAFETY: the caller's structure.
    unsafe {
        *dst = Counted { len: (n * 2) as u16, max: (n * 2 + 2) as u16, buffer: src as *mut u16 };
    }
    STATUS_SUCCESS
}

fn check_base(base: u32) -> Option<u32> {
    let base = if base == 0 { 10 } else { base };
    matches!(base, 2 | 8 | 10 | 16).then_some(base)
}

/// Formats into a caller byte buffer of `length`; the NUL terminator is
/// written only when it fits. An exact fit is not an error.
fn integer_to_char(mut value: u64, base: u32, length: u32, out: *mut u8) -> NtStatus {
    let Some(base) = check_base(base) else { return STATUS_INVALID_PARAMETER };
    if out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mut digits = [0u8; 65];
    let mut pos = 64;
    loop {
        pos -= 1;
        let d = (value % base as u64) as u8;
        digits[pos] = if d < 10 { b'0' + d } else { b'A' + d - 10 };
        value /= base as u64;
        if value == 0 {
            break;
        }
    }
    let n = 64 - pos;
    if n > length as usize {
        return STATUS_BUFFER_OVERFLOW;
    }
    let write = if n < length as usize { n + 1 } else { n };
    // SAFETY: the caller's buffer holds `length` bytes, at least `write`.
    unsafe {
        core::ptr::copy_nonoverlapping(digits.as_ptr().add(pos), out, n);
        if write > n {
            *out.add(n) = 0;
        }
    }
    STATUS_SUCCESS
}

extern "win64" fn RtlIntegerToChar(value: u32, base: u32, length: u32, out: *mut u8) -> NtStatus {
    integer_to_char(value as u64, base, length, out)
}

extern "win64" fn RtlLargeIntegerToChar(value: *const i64, base: u32, length: u32, out: *mut u8) -> NtStatus {
    if value.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: the caller's value.
    integer_to_char(unsafe { *value } as u64, base, length, out)
}

fn integer_to_unicode(value: u64, base: u32, dst: *mut Counted<u16>) -> NtStatus {
    let Some(base) = check_base(base) else { return STATUS_INVALID_PARAMETER };
    if dst.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mut digits = [0u8; 65];
    let mut pos = 64;
    let mut v = value;
    loop {
        pos -= 1;
        let d = (v % base as u64) as u8;
        digits[pos] = if d < 10 { b'0' + d } else { b'A' + d - 10 };
        v /= base as u64;
        if v == 0 {
            break;
        }
    }
    let n = 64 - pos;
    // SAFETY: the caller's counted string, with its buffer at least
    // `MaximumLength` bytes (the caller's contract). The terminator is
    // always written, so a buffer that only fits the digits is too small.
    unsafe {
        if n * 2 + 2 > (*dst).max as usize {
            return STATUS_BUFFER_OVERFLOW;
        }
        for i in 0..n {
            *(*dst).buffer.add(i) = digits[pos + i] as u16;
        }
        *(*dst).buffer.add(n) = 0;
        (*dst).len = (n * 2) as u16;
    }
    STATUS_SUCCESS
}

extern "win64" fn RtlIntegerToUnicodeString(value: u32, base: u32, dst: *mut Counted<u16>) -> NtStatus {
    integer_to_unicode(value as u64, base, dst)
}

extern "win64" fn RtlInt64ToUnicodeString(value: u64, base: u32, dst: *mut Counted<u16>) -> NtStatus {
    integer_to_unicode(value, base, dst)
}

// ---- comparisons of counted strings ---------------------------------------------

extern "win64" fn RtlCompareString(a: *const Counted<u8>, b: *const Counted<u8>, ci: u8) -> i32 {
    if a.is_null() || b.is_null() {
        return 0;
    }
    // SAFETY: the caller's strings.
    let (x, y) = unsafe {
        (
            core::slice::from_raw_parts((*a).buffer, (*a).len as usize),
            core::slice::from_raw_parts((*b).buffer, (*b).len as usize),
        )
    };
    for (&p, &q) in x.iter().zip(y) {
        let (p, q) = if ci != 0 { (p.to_ascii_uppercase(), q.to_ascii_uppercase()) } else { (p, q) };
        if p != q {
            // CHAR is signed on Windows, so high bytes compare below ASCII.
            return p as i8 as i32 - q as i8 as i32;
        }
    }
    x.len() as i32 - y.len() as i32
}

extern "win64" fn RtlEqualString(a: *const Counted<u8>, b: *const Counted<u8>, ci: u8) -> u8 {
    if a.is_null() || b.is_null() {
        return 0;
    }
    // SAFETY: the caller's strings.
    let same = unsafe { (*a).len == (*b).len };
    u8::from(same && RtlCompareString(a, b, ci) == 0)
}

extern "win64" fn RtlCompareUnicodeStrings(a: *const u16, alen: usize, b: *const u16, blen: usize, ci: u8) -> i32 {
    if a.is_null() || b.is_null() {
        return 0;
    }
    // SAFETY: the caller's buffers hold the given numbers of wide units.
    let (x, y) = unsafe { (core::slice::from_raw_parts(a, alen), core::slice::from_raw_parts(b, blen)) };
    for (&p, &q) in x.iter().zip(y) {
        let (p, q) = if ci != 0 { (upcase(p), upcase(q)) } else { (p, q) };
        if p != q {
            return p as i32 - q as i32;
        }
    }
    (alen as i64 - blen as i64) as i32
}

extern "win64" fn RtlPrefixString(a: *const Counted<u8>, b: *const Counted<u8>, ci: u8) -> u8 {
    if a.is_null() || b.is_null() {
        return 0;
    }
    // SAFETY: the caller's strings.
    unsafe {
        if (*b).len < (*a).len {
            return 0;
        }
        for i in 0..(*a).len as usize {
            let p = *(*a).buffer.add(i);
            let q = *(*b).buffer.add(i);
            let (p, q) = if ci != 0 { (p.to_ascii_uppercase(), q.to_ascii_uppercase()) } else { (p, q) };
            if p != q {
                return 0;
            }
        }
    }
    1
}

extern "win64" fn RtlPrefixUnicodeString(a: *const Counted<u16>, b: *const Counted<u16>, ci: u8) -> u8 {
    if a.is_null() || b.is_null() {
        return 0;
    }
    // SAFETY: the caller's strings.
    let (p, s) = unsafe { (units(a), units(b)) };
    if s.len() < p.len() {
        return 0;
    }
    for (&x, &y) in p.iter().zip(s) {
        let (x, y) = if ci != 0 { (upcase(x), upcase(y)) } else { (x, y) };
        if x != y {
            return 0;
        }
    }
    1
}

const HASH_STRING_ALGORITHM_X65599: u32 = 1;

/// RtlHashUnicodeString: the x65599 hash over the counted units.
extern "win64" fn RtlHashUnicodeString(s: *const Counted<u16>, ci: u8, algorithm: u32, out: *mut u32) -> NtStatus {
    if s.is_null() || out.is_null() || algorithm > HASH_STRING_ALGORITHM_X65599 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: the caller's string and out pointer.
    unsafe {
        let mut hash = 0u32;
        for &c in units(s) {
            let c = if ci != 0 { upcase(c) } else { c };
            hash = 65599u32.wrapping_mul(hash).wrapping_add(c as u32);
        }
        *out = hash;
    }
    STATUS_SUCCESS
}

// ---- case mapping of counted strings ----------------------------------------------

/// Copies `src` into `dst` upper-casing each character. With allocation
/// the destination gets a fresh buffer of exactly the source length (no
/// terminator is written); without, a too-small buffer fails.
extern "win64" fn RtlUpcaseUnicodeString(dst: *mut Counted<u16>, src: *const Counted<u16>, allocate: u8) -> NtStatus {
    if dst.is_null() || src.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: the caller's counted strings.
    unsafe {
        if allocate != 0 {
            let len = (*src).len;
            if len == 0 {
                *dst = Counted { len: 0, max: 0, buffer: core::ptr::null_mut() };
                return STATUS_SUCCESS;
            }
            let Some(p) = kernel32::heap_alloc(len as usize, false) else {
                return STATUS_NO_MEMORY;
            };
            (*dst).buffer = p as *mut u16;
            (*dst).max = len;
        } else if (*src).len > (*dst).max {
            return STATUS_BUFFER_OVERFLOW;
        }
        let n = (*src).len as usize / 2;
        for i in 0..n {
            let c = *(*src).buffer.add(i);
            *(*dst).buffer.add(i) = upcase(c);
        }
        (*dst).len = (*src).len;
    }
    STATUS_SUCCESS
}

extern "win64" fn RtlDowncaseUnicodeString(dst: *mut Counted<u16>, src: *const Counted<u16>, allocate: u8) -> NtStatus {
    if dst.is_null() || src.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: as above.
    unsafe {
        if allocate != 0 {
            let len = (*src).len;
            if len == 0 {
                *dst = Counted { len: 0, max: 0, buffer: core::ptr::null_mut() };
                return STATUS_SUCCESS;
            }
            let Some(p) = kernel32::heap_alloc(len as usize, false) else {
                return STATUS_NO_MEMORY;
            };
            (*dst).buffer = p as *mut u16;
            (*dst).max = len;
        } else if (*src).len > (*dst).max {
            return STATUS_BUFFER_OVERFLOW;
        }
        let n = (*src).len as usize / 2;
        for i in 0..n {
            let c = *(*src).buffer.add(i);
            *(*dst).buffer.add(i) = downcase(c);
        }
        (*dst).len = (*src).len;
    }
    STATUS_SUCCESS
}

// ---- time fields ---------------------------------------------------------------------

/// TIME_FIELDS: eight 16-bit fields; Weekday is Sunday=0.
#[repr(C)]
#[derive(Clone, Copy)]
struct TimeFields {
    year: i16,
    month: i16,
    day: i16,
    hour: i16,
    minute: i16,
    second: i16,
    milliseconds: i16,
    weekday: i16,
}

const TICKS_PER_SEC: i64 = 10_000_000;

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn month_len(y: i64, m: i64) -> i64 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap(y) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Leap years in [1, y), for y >= 1.
fn leaps_before(y: i64) -> i64 {
    let n = y - 1;
    n / 4 - n / 100 + n / 400
}

/// Days from 1601-01-01 to `year`-01-01 (the FILETIME epoch).
fn days_since_1601(year: i64) -> i64 {
    (year - 1601) * 365 + (leaps_before(year) - leaps_before(1601))
}

fn ticks_to_jan1(year: i64) -> i64 {
    (days_since_1601(year) as i128 * 86_400 * TICKS_PER_SEC as i128) as i64
}

extern "win64" fn RtlTimeFieldsToTime(fields: *const TimeFields, out: *mut i64) -> u8 {
    if fields.is_null() || out.is_null() {
        return 0;
    }
    // SAFETY: the caller's structure (16 bytes).
    let f = unsafe { *fields };
    let (year, month, day) = (f.year as i64, f.month as i64, f.day as i64);
    if !(0..=999).contains(&f.milliseconds)
        || !(0..=59).contains(&f.second)
        || !(0..=59).contains(&f.minute)
        || !(0..=23).contains(&f.hour)
        || !(1..=12).contains(&f.month)
        || day < 1
        || day > month_len(year, month)
        || year < 1601
    {
        return 0;
    }
    let mut days = days_since_1601(year) + day - 1;
    for m in 1..month {
        days += month_len(year, m);
    }
    let secs = days as i128 * 86_400 + f.hour as i128 * 3_600 + f.minute as i128 * 60 + f.second as i128;
    let ticks = secs * TICKS_PER_SEC as i128 + f.milliseconds as i128 * 10_000;
    if ticks > i64::MAX as i128 {
        return 0;
    }
    // SAFETY: the caller's out pointer.
    unsafe { *out = ticks as i64 };
    1
}

extern "win64" fn RtlTimeToTimeFields(time: *const i64, fields: *mut TimeFields) {
    if time.is_null() || fields.is_null() {
        return;
    }
    // SAFETY: the caller's pointers.
    let raw = unsafe { *time };
    if raw < 0 {
        unsafe {
            *fields =
                TimeFields { year: 0, month: 0, day: 0, hour: 0, minute: 0, second: 0, milliseconds: 0, weekday: 0 }
        };
        return;
    }
    let ms = ((raw % TICKS_PER_SEC) / 10_000) as i16;
    let secs = raw / TICKS_PER_SEC;
    let days = secs / 86_400;
    let sod = secs % 86_400;
    // 1601-01-01 was a Monday (weekday 1, Sunday is 0).
    let weekday = ((1 + days) % 7) as i16;
    // Whole 400-year cycles (146097 days), then at most 399 years.
    let cycles = days / 146_097;
    let mut year = 1601 + cycles * 400;
    let mut rem = days - cycles * 146_097;
    loop {
        let len = if is_leap(year) { 366 } else { 365 };
        if rem < len {
            break;
        }
        rem -= len;
        year += 1;
    }
    let mut month = 1i64;
    while rem >= month_len(year, month) {
        rem -= month_len(year, month);
        month += 1;
    }
    // SAFETY: the caller's structure.
    unsafe {
        *fields = TimeFields {
            year: year as i16,
            month: month as i16,
            day: (rem + 1) as i16,
            hour: (sod / 3_600) as i16,
            minute: ((sod % 3_600) / 60) as i16,
            second: (sod % 60) as i16,
            milliseconds: ms,
            weekday,
        };
    }
}

/// Seconds from `year`-01-01 to a FILETIME, as an unsigned 32-bit count:
/// fails before that year or past the count's range (the quotient of the
/// difference by TICKS_PER_SEC, truncated toward zero as in C).
fn time_to_seconds_since(time: *const i64, out: *mut u32, year: i64) -> u8 {
    if time.is_null() || out.is_null() {
        return 0;
    }
    // SAFETY: the caller's pointers.
    let diff = match unsafe { *time }.checked_sub(ticks_to_jan1(year)) {
        Some(d) => d,
        None => return 0,
    };
    let q = diff / TICKS_PER_SEC;
    if q < 0 || q > u32::MAX as i64 {
        return 0;
    }
    // SAFETY: as above.
    unsafe { *out = q as u32 };
    1
}

extern "win64" fn RtlTimeToSecondsSince1970(time: *const i64, out: *mut u32) -> u8 {
    time_to_seconds_since(time, out, 1970)
}

extern "win64" fn RtlTimeToSecondsSince1980(time: *const i64, out: *mut u32) -> u8 {
    time_to_seconds_since(time, out, 1980)
}

extern "win64" fn RtlSecondsSince1970ToTime(secs: u32, out: *mut i64) {
    if !out.is_null() {
        // SAFETY: the caller's out pointer.
        unsafe { *out = secs as i64 * TICKS_PER_SEC + ticks_to_jan1(1970) };
    }
}

extern "win64" fn RtlSecondsSince1980ToTime(secs: u32, out: *mut i64) {
    if !out.is_null() {
        // SAFETY: the caller's out pointer.
        unsafe { *out = secs as i64 * TICKS_PER_SEC + ticks_to_jan1(1980) };
    }
}

extern "win64" fn RtlCompareMemory(a: *const u8, b: *const u8, len: usize) -> usize {
    let mut i = 0;
    // SAFETY: both ranges are readable for `len` bytes.
    while i < len && unsafe { *a.add(i) == *b.add(i) } {
        i += 1;
    }
    i
}

/// Reflected CRC: start from the inverted initial value, fold each byte
/// in low-first with `poly`, invert again at the end. Bitwise, so no
/// table is needed.
fn crc32_reflected(data: *const u8, len: usize, initial: u32, poly: u32) -> u32 {
    let mut crc = !initial;
    for i in 0..len {
        // SAFETY: the caller's buffer holds `len` bytes.
        crc ^= unsafe { *data.add(i) } as u32;
        for _ in 0..8 {
            crc = (crc >> 1) ^ (poly & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

extern "win64" fn RtlComputeCrc32(initial: u32, data: *const u8, len: u32) -> u32 {
    crc32_reflected(data, len as usize, initial, 0xEDB8_8320)
}

extern "win64" fn RtlCrc32(buffer: *const u8, size: usize, initial: u32) -> u32 {
    // CRC-32C (Castagnoli), the polynomial of RtlCrc32.
    crc32_reflected(buffer, size, initial, 0x82F6_3B78)
}

extern "win64" fn RtlCrc64(buffer: *const u8, size: usize, initial: u64) -> u64 {
    let mut crc = !initial;
    for i in 0..size {
        // SAFETY: the caller's buffer holds `size` bytes.
        crc ^= unsafe { *buffer.add(i) } as u64;
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0x9A6C_9329_AC4B_C9B5 & 0u64.wrapping_sub(crc & 1));
        }
    }
    !crc
}

// The Windows memory primitives live in shared/fastmem.rs as SSE2 assembly
// (os-std links it into winrun); these declarations use the Microsoft ABI.
extern "win64" {
    #[link_name = "fernt_win_memcmp"]
    fn memcmp(a: *const u8, b: *const u8, len: usize) -> i32;
    #[link_name = "fernt_win_memcpy"]
    fn memcpy(d: *mut u8, s: *const u8, len: usize) -> *mut u8;
    #[link_name = "fernt_win_memmove"]
    fn memmove(d: *mut u8, s: *const u8, len: usize) -> *mut u8;
    #[link_name = "fernt_win_memset"]
    fn memset(d: *mut u8, c: i32, len: usize) -> *mut u8;
}

// The kernel32 names of the memory primitives (the headers turn them into
// macros; the DLL exports them as well). Each returns its destination.
extern "win64" fn RtlCopyMemory(d: *mut u8, s: *const u8, len: usize) -> *mut u8 {
    // SAFETY: the caller's buffers hold `len` bytes.
    unsafe { memcpy(d, s, len) }
}

extern "win64" fn RtlMoveMemory(d: *mut u8, s: *const u8, len: usize) -> *mut u8 {
    // SAFETY: the caller's buffers hold `len` bytes.
    unsafe { memmove(d, s, len) }
}

extern "win64" fn RtlFillMemory(d: *mut u8, len: usize, fill: u8) -> *mut u8 {
    // SAFETY: the caller's buffer holds `len` bytes.
    unsafe { memset(d, fill as i32, len) }
}

extern "win64" fn RtlZeroMemory(d: *mut u8, len: usize) -> *mut u8 {
    // SAFETY: the caller's buffer holds `len` bytes.
    unsafe { memset(d, 0, len) }
}

/// x86 keeps instruction fetch coherent with stores; changing protection
/// to executable already went through the kernel. Only this process.
extern "win64" fn FlushInstructionCache(process: u64, _addr: u64, _len: usize) -> i32 {
    if process != objects::CURRENT_PROCESS {
        return fail(ERROR_INVALID_HANDLE, 0);
    }
    1
}

extern "win64" fn NtFlushInstructionCache(process: u64, _addr: u64, _len: usize) -> NtStatus {
    if process != objects::CURRENT_PROCESS {
        STATUS_INVALID_HANDLE
    } else {
        STATUS_SUCCESS
    }
}

// ---- bitmaps ------------------------------------------------------------------

/// RTL_BITMAP: a bit count and the words holding the bits, LSB first.
#[repr(C)]
struct BitMap {
    size: u32,
    buffer: *mut u32,
}

extern "win64" fn RtlInitializeBitMap(bm: *mut BitMap, buffer: *mut u32, size: u32) {
    if bm.is_null() {
        return;
    }
    // SAFETY: the caller's header.
    unsafe { *bm = BitMap { size, buffer } };
}

fn bit_word(bm: *const BitMap, index: u32) -> Option<(*mut u32, u32)> {
    if bm.is_null() || index >= unsafe { (*bm).size } || unsafe { (*bm).buffer.is_null() } {
        return None;
    }
    // SAFETY: the header is valid and the index is inside the bitmap.
    Some((unsafe { (*bm).buffer.add((index / 32) as usize) }, index % 32))
}

extern "win64" fn RtlSetBit(bm: *const BitMap, index: u32) {
    if let Some((w, bit)) = bit_word(bm, index) {
        // SAFETY: the word holds the bit.
        unsafe { *w |= 1 << bit };
    }
}

extern "win64" fn RtlClearBit(bm: *const BitMap, index: u32) {
    if let Some((w, bit)) = bit_word(bm, index) {
        // SAFETY: the word holds the bit.
        unsafe { *w &= !(1 << bit) };
    }
}

extern "win64" fn RtlTestBit(bm: *const BitMap, index: u32) -> u8 {
    match bit_word(bm, index) {
        // SAFETY: the word holds the bit.
        Some((w, bit)) => u8::from(unsafe { *w } >> bit & 1 != 0),
        None => 0,
    }
}

fn words(size: u32) -> usize {
    size.div_ceil(32) as usize
}

extern "win64" fn RtlSetAllBits(bm: *const BitMap) {
    if bm.is_null() || unsafe { (*bm).buffer.is_null() } {
        return;
    }
    // SAFETY: the caller's buffer holds ceil(size/32) words.
    unsafe { core::ptr::write_bytes((*bm).buffer, 0xff, words((*bm).size)) };
}

extern "win64" fn RtlClearAllBits(bm: *const BitMap) {
    if bm.is_null() || unsafe { (*bm).buffer.is_null() } {
        return;
    }
    // SAFETY: as above.
    unsafe { core::ptr::write_bytes((*bm).buffer, 0, words((*bm).size)) };
}

fn bit_range(bm: *const BitMap, start: u32, len: u32) -> Option<u32> {
    if bm.is_null() {
        return None;
    }
    // SAFETY: the caller's header.
    let end = start.checked_add(len)?;
    (end <= unsafe { (*bm).size } && unsafe { !(*bm).buffer.is_null() }).then_some(end)
}

fn mask32(count: u32) -> u32 {
    match count {
        0 => 0,
        32 => u32::MAX,
        n => ((1u64 << n) - 1) as u32,
    }
}

fn mask_between32(lo: u32, hi: u32) -> u32 {
    (((1u64 << (hi - lo + 1)) - 1) << lo) as u32
}

/// Applies a set/clear to `[start, start+len)` by masking whole words.
fn write_range32(buffer: *mut u32, start: u32, len: u32, set: bool) {
    if len == 0 {
        return;
    }
    let end = start + len - 1;
    let first = start / 32;
    let last = end / 32;
    for wi in first..=last {
        let lo = if wi == first { start % 32 } else { 0 };
        let hi = if wi == last { end % 32 } else { 31 };
        let mask = mask_between32(lo, hi);
        // SAFETY: the caller's buffer holds the words covering the range.
        let p = unsafe { buffer.add(wi as usize) };
        unsafe {
            if set {
                *p |= mask;
            } else {
                *p &= !mask;
            }
        }
    }
}

/// Counts set bits in `[start, start+len)` by masking whole words.
fn count_range32(buffer: *const u32, start: u32, len: u32) -> u32 {
    if len == 0 {
        return 0;
    }
    let end = start + len - 1;
    let first = start / 32;
    let last = end / 32;
    let mut n = 0u32;
    for wi in first..=last {
        let lo = if wi == first { start % 32 } else { 0 };
        let hi = if wi == last { end % 32 } else { 31 };
        let mask = mask_between32(lo, hi);
        // SAFETY: the caller's buffer holds the words covering the range.
        let word = unsafe { *buffer.add(wi as usize) };
        n += (word & mask).count_ones();
    }
    n
}

extern "win64" fn RtlSetBits(bm: *const BitMap, start: u32, len: u32) {
    if let Some(_) = bit_range(bm, start, len) {
        // SAFETY: bit_range validated the span and buffer.
        write_range32(unsafe { (*bm).buffer }, start, len, true);
    }
}

extern "win64" fn RtlClearBits(bm: *const BitMap, start: u32, len: u32) {
    if let Some(_) = bit_range(bm, start, len) {
        // SAFETY: bit_range validated the span and buffer.
        write_range32(unsafe { (*bm).buffer }, start, len, false);
    }
}

/// A zero-length range or one past the end is not "all set", as in ntdll.
extern "win64" fn RtlAreBitsSet(bm: *const BitMap, start: u32, len: u32) -> u8 {
    let Some(_) = bit_range(bm, start, len) else { return 0 };
    if len == 0 {
        return 0;
    }
    // SAFETY: bit_range validated the span and buffer.
    u8::from(count_range32(unsafe { (*bm).buffer }, start, len) == len)
}

extern "win64" fn RtlAreBitsClear(bm: *const BitMap, start: u32, len: u32) -> u8 {
    let Some(_) = bit_range(bm, start, len) else { return 0 };
    if len == 0 {
        return 0;
    }
    // SAFETY: bit_range validated the span and buffer.
    u8::from(count_range32(unsafe { (*bm).buffer }, start, len) == 0)
}

extern "win64" fn RtlNumberOfSetBits(bm: *const BitMap) -> u32 {
    if bm.is_null() || unsafe { (*bm).buffer.is_null() } {
        return 0;
    }
    // SAFETY: the caller's buffer holds ceil(size/32) words.
    let size = unsafe { (*bm).size };
    let full = (size / 32) as usize;
    let rem = size % 32;
    let buffer = unsafe { (*bm).buffer };
    let mut n = 0u32;
    for w in 0..full {
        n += unsafe { *buffer.add(w) }.count_ones();
    }
    if rem != 0 {
        let last = unsafe { *buffer.add(full) };
        n += (last & mask32(rem)).count_ones();
    }
    n
}

extern "win64" fn RtlNumberOfClearBits(bm: *const BitMap) -> u32 {
    if bm.is_null() {
        return 0;
    }
    // SAFETY: the caller's header.
    unsafe { (*bm).size - RtlNumberOfSetBits(bm) }
}

/// RTL_BITMAP_EX: 64-bit bit count and 64-bit words, LSB first.
#[repr(C)]
struct BitMapEx {
    size: u64,
    buffer: *mut u64,
}

extern "win64" fn RtlInitializeBitMapEx(bm: *mut BitMapEx, buffer: *mut u64, size: u64) {
    if bm.is_null() {
        return;
    }
    // SAFETY: the caller's header.
    unsafe { *bm = BitMapEx { size, buffer } };
}

fn bit_word_ex(bm: *const BitMapEx, index: u64) -> Option<(*mut u64, u32)> {
    if bm.is_null() || index >= unsafe { (*bm).size } || unsafe { (*bm).buffer.is_null() } {
        return None;
    }
    // SAFETY: the header is valid and the index is inside the bitmap.
    Some((unsafe { (*bm).buffer.add((index / 64) as usize) }, (index % 64) as u32))
}

extern "win64" fn RtlSetBitEx(bm: *const BitMapEx, index: u64) {
    if let Some((w, bit)) = bit_word_ex(bm, index) {
        // SAFETY: the word holds the bit.
        unsafe { *w |= 1u64 << bit };
    }
}

extern "win64" fn RtlClearBitEx(bm: *const BitMapEx, index: u64) {
    if let Some((w, bit)) = bit_word_ex(bm, index) {
        // SAFETY: the word holds the bit.
        unsafe { *w &= !(1u64 << bit) };
    }
}

extern "win64" fn RtlTestBitEx(bm: *const BitMapEx, index: u64) -> u8 {
    match bit_word_ex(bm, index) {
        // SAFETY: the word holds the bit.
        Some((w, bit)) => u8::from(unsafe { *w } >> bit & 1 != 0),
        None => 0,
    }
}

fn words_ex(size: u64) -> usize {
    size.div_ceil(64) as usize
}

extern "win64" fn RtlSetAllBitsEx(bm: *const BitMapEx) {
    if bm.is_null() || unsafe { (*bm).buffer.is_null() } {
        return;
    }
    // SAFETY: the buffer holds ceil(size/64) words.
    unsafe { core::ptr::write_bytes((*bm).buffer, 0xff, words_ex((*bm).size)) };
}

extern "win64" fn RtlClearAllBitsEx(bm: *const BitMapEx) {
    if bm.is_null() || unsafe { (*bm).buffer.is_null() } {
        return;
    }
    // SAFETY: as above.
    unsafe { core::ptr::write_bytes((*bm).buffer, 0, words_ex((*bm).size)) };
}

fn bit_range_ex(bm: *const BitMapEx, start: u64, len: u64) -> Option<u64> {
    if bm.is_null() {
        return None;
    }
    // SAFETY: the caller's header.
    let end = start.checked_add(len)?;
    (end <= unsafe { (*bm).size } && unsafe { !(*bm).buffer.is_null() }).then_some(end)
}

fn mask64(count: u32) -> u64 {
    match count {
        0 => 0,
        64 => u64::MAX,
        n => (1u64 << n) - 1,
    }
}

fn mask_between64(lo: u32, hi: u32) -> u64 {
    (((1u128 << (hi - lo + 1)) - 1) << lo) as u64
}

fn write_range64(buffer: *mut u64, start: u64, len: u64, set: bool) {
    if len == 0 {
        return;
    }
    let end = start + len - 1;
    let first = start / 64;
    let last = end / 64;
    for wi in first..=last {
        let lo = if wi == first { (start % 64) as u32 } else { 0 };
        let hi = if wi == last { (end % 64) as u32 } else { 63 };
        let mask = mask_between64(lo, hi);
        // SAFETY: the caller's buffer holds the words covering the range.
        let p = unsafe { buffer.add(wi as usize) };
        unsafe {
            if set {
                *p |= mask;
            } else {
                *p &= !mask;
            }
        }
    }
}

fn count_range64(buffer: *const u64, start: u64, len: u64) -> u64 {
    if len == 0 {
        return 0;
    }
    let end = start + len - 1;
    let first = start / 64;
    let last = end / 64;
    let mut n = 0u64;
    for wi in first..=last {
        let lo = if wi == first { (start % 64) as u32 } else { 0 };
        let hi = if wi == last { (end % 64) as u32 } else { 63 };
        let mask = mask_between64(lo, hi);
        // SAFETY: the caller's buffer holds the words covering the range.
        let word = unsafe { *buffer.add(wi as usize) };
        n += (word & mask).count_ones() as u64;
    }
    n
}

extern "win64" fn RtlSetBitsEx(bm: *const BitMapEx, start: u64, len: u64) {
    if let Some(_) = bit_range_ex(bm, start, len) {
        // SAFETY: bit_range_ex validated the span and buffer.
        write_range64(unsafe { (*bm).buffer }, start, len, true);
    }
}

extern "win64" fn RtlClearBitsEx(bm: *const BitMapEx, start: u64, len: u64) {
    if let Some(_) = bit_range_ex(bm, start, len) {
        // SAFETY: bit_range_ex validated the span and buffer.
        write_range64(unsafe { (*bm).buffer }, start, len, false);
    }
}

extern "win64" fn RtlAreBitsSetEx(bm: *const BitMapEx, start: u64, len: u64) -> u8 {
    let Some(_) = bit_range_ex(bm, start, len) else { return 0 };
    if len == 0 {
        return 0;
    }
    // SAFETY: bit_range_ex validated the span and buffer.
    u8::from(count_range64(unsafe { (*bm).buffer }, start, len) == len)
}

extern "win64" fn RtlAreBitsClearEx(bm: *const BitMapEx, start: u64, len: u64) -> u8 {
    let Some(_) = bit_range_ex(bm, start, len) else { return 0 };
    if len == 0 {
        return 0;
    }
    // SAFETY: bit_range_ex validated the span and buffer.
    u8::from(count_range64(unsafe { (*bm).buffer }, start, len) == 0)
}

extern "win64" fn RtlNumberOfSetBitsEx(bm: *const BitMapEx) -> u64 {
    if bm.is_null() || unsafe { (*bm).buffer.is_null() } {
        return 0;
    }
    // SAFETY: the buffer holds ceil(size/64) words.
    let size = unsafe { (*bm).size };
    let full = (size / 64) as usize;
    let rem = (size % 64) as u32;
    let buffer = unsafe { (*bm).buffer };
    let mut n = 0u64;
    for w in 0..full {
        n += unsafe { *buffer.add(w) }.count_ones() as u64;
    }
    if rem != 0 {
        let last = unsafe { *buffer.add(full) };
        n += (last & mask64(rem)).count_ones() as u64;
    }
    n
}

extern "win64" fn RtlNumberOfClearBitsEx(bm: *const BitMapEx) -> u64 {
    if bm.is_null() {
        return 0;
    }
    // SAFETY: the caller's header.
    unsafe { (*bm).size - RtlNumberOfSetBitsEx(bm) }
}

/// Counts set bits in `[start, start+len)`; an empty or out-of-range span
/// reports MAXULONG.
extern "win64" fn RtlNumberOfSetBitsInRange(bm: *const BitMap, start: u32, len: u32) -> u32 {
    if bm.is_null() || len == 0 || start >= unsafe { (*bm).size } || len > unsafe { (*bm).size } - start {
        return u32::MAX;
    }
    // SAFETY: the span was validated against the header.
    count_range32(unsafe { (*bm).buffer }, start, len)
}

extern "win64" fn RtlNumberOfClearBitsInRange(bm: *const BitMap, start: u32, len: u32) -> u32 {
    if bm.is_null() || len == 0 || start >= unsafe { (*bm).size } || len > unsafe { (*bm).size } - start {
        return u32::MAX;
    }
    // SAFETY: the span was validated against the header.
    len - count_range32(unsafe { (*bm).buffer }, start, len)
}

extern "win64" fn RtlFindMostSignificantBit(value: u64) -> i8 {
    if value == 0 {
        -1
    } else {
        (63 - value.leading_zeros()) as i8
    }
}

extern "win64" fn RtlFindLeastSignificantBit(value: u64) -> i8 {
    if value == 0 {
        -1
    } else {
        value.trailing_zeros() as i8
    }
}

/// Finds a run of `number` bits equal to `want` inside `[from, to)`, scanning
/// whole words and skipping zero runs with trailing-bit counts.
fn find_run32(buffer: *const u32, from: u32, to: u32, number: u32, want: bool) -> Option<u32> {
    let mut pos = from;
    let mut run = 0u32;
    while pos < to {
        let wi = pos / 32;
        let bit_off = pos % 32;
        let avail = (32 - bit_off).min(to - pos);
        // SAFETY: the caller's range lies inside the bitmap buffer.
        let word = unsafe { *buffer.add(wi as usize) };
        let x = if want { word } else { !word };
        let mut rem = (x >> bit_off) & mask32(avail);
        let mut left = avail;
        while left > 0 {
            if rem == mask32(left) {
                if run + left >= number {
                    return Some(pos - run);
                }
                run += left;
                pos += left;
                break;
            }
            let t = rem.trailing_ones().min(left);
            if run + t >= number {
                return Some(pos - run);
            }
            if t > 0 {
                run += t;
                pos += t;
                left -= t;
                rem >>= t;
            }
            if left == 0 {
                break;
            }
            let z = (!rem).trailing_ones().min(left);
            pos += z;
            left -= z;
            rem >>= z;
            run = 0;
        }
    }
    None
}

/// Finds the first run of `number` bits equal to `want`, starting at
/// `hint` and wrapping once. A zero-length request returns the hint
/// rounded down to a byte boundary.
fn find_bits(bm: *const BitMap, number: u32, hint: u32, want: bool) -> u32 {
    if bm.is_null() {
        return u32::MAX;
    }
    // SAFETY: the caller's header.
    let (size, buffer) = unsafe { ((*bm).size, (*bm).buffer) };
    if buffer.is_null() || number > size {
        return u32::MAX;
    }
    let start_hint = if hint >= size { 0 } else { hint };
    if number == 0 {
        return start_hint & !7;
    }
    if let Some(p) = find_run32(buffer, start_hint, size, number, want) {
        return p;
    }
    if start_hint != 0 {
        let margin = (start_hint + number).min(size);
        if let Some(p) = find_run32(buffer, 0, margin, number, want) {
            return p;
        }
    }
    u32::MAX
}

extern "win64" fn RtlFindSetBits(bm: *const BitMap, number: u32, hint: u32) -> u32 {
    find_bits(bm, number, hint, true)
}

extern "win64" fn RtlFindClearBits(bm: *const BitMap, number: u32, hint: u32) -> u32 {
    find_bits(bm, number, hint, false)
}

extern "win64" fn RtlFindSetBitsAndClear(bm: *const BitMap, number: u32, hint: u32) -> u32 {
    let pos = RtlFindSetBits(bm, number, hint);
    if pos != u32::MAX {
        RtlClearBits(bm, pos, number);
    }
    pos
}

extern "win64" fn RtlFindClearBitsAndSet(bm: *const BitMap, number: u32, hint: u32) -> u32 {
    let pos = RtlFindClearBits(bm, number, hint);
    if pos != u32::MAX {
        RtlSetBits(bm, pos, number);
    }
    pos
}

fn find_run64(buffer: *const u64, from: u64, to: u64, number: u64, want: bool) -> Option<u64> {
    let mut pos = from;
    let mut run = 0u64;
    while pos < to {
        let wi = pos / 64;
        let bit_off = (pos % 64) as u32;
        let avail = (64 - bit_off) as u64;
        let avail = avail.min(to - pos) as u32;
        // SAFETY: the caller's range lies inside the bitmap buffer.
        let word = unsafe { *buffer.add(wi as usize) };
        let x = if want { word } else { !word };
        let mut rem = (x >> bit_off) & mask64(avail);
        let mut left = avail;
        while left > 0 {
            if rem == mask64(left) {
                if run + left as u64 >= number {
                    return Some(pos - run);
                }
                run += left as u64;
                pos += left as u64;
                break;
            }
            let t = rem.trailing_ones().min(left);
            if run + t as u64 >= number {
                return Some(pos - run);
            }
            if t > 0 {
                run += t as u64;
                pos += t as u64;
                left -= t;
                rem >>= t;
            }
            if left == 0 {
                break;
            }
            let z = (!rem).trailing_ones().min(left);
            pos += z as u64;
            left -= z;
            rem >>= z;
            run = 0;
        }
    }
    None
}

fn find_bits_ex(bm: *const BitMapEx, number: u64, hint: u64, want: bool) -> u64 {
    if bm.is_null() {
        return u64::MAX;
    }
    // SAFETY: the caller's header.
    let (size, buffer) = unsafe { ((*bm).size, (*bm).buffer) };
    if buffer.is_null() || number > size {
        return u64::MAX;
    }
    let start_hint = if hint >= size { 0 } else { hint };
    if number == 0 {
        return start_hint & !7;
    }
    if let Some(p) = find_run64(buffer, start_hint, size, number, want) {
        return p;
    }
    if start_hint != 0 {
        let margin = (start_hint + number).min(size);
        if let Some(p) = find_run64(buffer, 0, margin, number, want) {
            return p;
        }
    }
    u64::MAX
}

extern "win64" fn RtlFindSetBitsEx(bm: *const BitMapEx, number: u64, hint: u64) -> u64 {
    find_bits_ex(bm, number, hint, true)
}

extern "win64" fn RtlFindClearBitsEx(bm: *const BitMapEx, number: u64, hint: u64) -> u64 {
    find_bits_ex(bm, number, hint, false)
}

/// Copies the source map into the destination starting at `target`,
/// copying backwards when the spans overlap with a shifted alignment.
extern "win64" fn RtlCopyBitMap(src: *const BitMap, dst: *mut BitMap, target: u32) {
    if src.is_null() || dst.is_null() {
        return;
    }
    // SAFETY: the caller's headers.
    unsafe {
        if target >= (*dst).size {
            return;
        }
        let n = (*src).size.min((*dst).size - target);
        if n == 0 {
            return;
        }
        let backward = (*src).buffer == (*dst).buffer && target != 0;
        if backward {
            for i in (0..n).rev() {
                if RtlTestBit(src, i) != 0 {
                    RtlSetBit(dst, target + i);
                } else {
                    RtlClearBit(dst, target + i);
                }
            }
        } else {
            for i in 0..n {
                if RtlTestBit(src, i) != 0 {
                    RtlSetBit(dst, target + i);
                } else {
                    RtlClearBit(dst, target + i);
                }
            }
        }
    }
}

extern "win64" fn RtlExtractBitMap(src: *const BitMap, dst: *mut BitMap, target: u32, bits: u32) {
    if src.is_null() || dst.is_null() {
        return;
    }
    // SAFETY: the caller's headers.
    unsafe {
        let n = bits.min((*src).size.saturating_sub(target)).min((*dst).size);
        for i in 0..n {
            if RtlTestBit(src, target + i) != 0 {
                RtlSetBit(dst, i);
            } else {
                RtlClearBit(dst, i);
            }
        }
    }
}

// ---- image helpers ------------------------------------------------------------

const STATUS_INVALID_IMAGE_FORMAT: NtStatus = 0xC000_007B;
const RTL_IMAGE_NT_HEADER_EX_FLAG_NO_RANGE_CHECK: u32 = 1;

fn read_u16(p: *const u8, off: usize) -> u16 {
    // SAFETY: the caller validated the range containing `off`.
    unsafe { core::ptr::read_unaligned(p.add(off).cast::<u16>()) }
}

fn read_u32(p: *const u8, off: usize) -> u32 {
    // SAFETY: as above.
    unsafe { core::ptr::read_unaligned(p.add(off).cast::<u32>()) }
}

/// Validates the DOS and NT signatures and returns the NT header pointer.
unsafe fn image_nt_header(base: *const u8, check: bool, size: u64) -> Result<*const u8, NtStatus> {
    if base.is_null() || base as usize == usize::MAX {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if check && size < 64 {
        return Err(STATUS_INVALID_IMAGE_FORMAT);
    }
    if unsafe { read_u16(base, 0) } != 0x5A4D {
        return Err(STATUS_INVALID_IMAGE_FORMAT);
    }
    let off = unsafe { read_u32(base, 0x3C) };
    if off >= 256 * 1024 * 1024 {
        return Err(STATUS_INVALID_IMAGE_FORMAT);
    }
    if check && off as u64 + 24 > size {
        return Err(STATUS_INVALID_IMAGE_FORMAT);
    }
    let nt = unsafe { base.add(off as usize) };
    if unsafe { read_u32(nt, 0) } != 0x0000_4550 {
        return Err(STATUS_INVALID_IMAGE_FORMAT);
    }
    Ok(nt)
}

extern "win64" fn RtlImageNtHeaderEx(flags: u32, base: *const u8, size: u64, out: *mut *mut u8) -> NtStatus {
    if out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: the caller's out pointer.
    unsafe { *out = core::ptr::null_mut() };
    if flags & !RTL_IMAGE_NT_HEADER_EX_FLAG_NO_RANGE_CHECK != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    match unsafe { image_nt_header(base, flags & RTL_IMAGE_NT_HEADER_EX_FLAG_NO_RANGE_CHECK == 0, size) } {
        Ok(nt) => {
            // SAFETY: the caller's out pointer.
            unsafe { *out = nt as *mut u8 };
            STATUS_SUCCESS
        }
        Err(s) => s,
    }
}

extern "win64" fn RtlImageNtHeader(base: *const u8) -> *mut u8 {
    let mut out: *mut u8 = core::ptr::null_mut();
    if RtlImageNtHeaderEx(RTL_IMAGE_NT_HEADER_EX_FLAG_NO_RANGE_CHECK, base, 0, &mut out) == STATUS_SUCCESS {
        out
    } else {
        core::ptr::null_mut()
    }
}

extern "win64" fn RtlImageRvaToSection(nt: *const u8, _base: *const u8, rva: u32) -> *const u8 {
    if nt.is_null() {
        return core::ptr::null();
    }
    // SAFETY: the caller's NT header.
    unsafe {
        let count = read_u16(nt, 6) as usize;
        let opt_size = read_u16(nt, 20) as usize;
        let mut sec = nt.add(24 + opt_size);
        for _ in 0..count {
            let va = read_u32(sec, 12);
            let raw = read_u32(sec, 16);
            if va <= rva && (rva as u64) < va as u64 + raw as u64 {
                return sec;
            }
            sec = sec.add(40);
        }
    }
    core::ptr::null()
}

extern "win64" fn RtlImageRvaToVa(nt: *const u8, base: *mut u8, rva: u32, section: *mut *const u8) -> *mut u8 {
    if nt.is_null() || base.is_null() {
        return core::ptr::null_mut();
    }
    let mut sec = if section.is_null() {
        core::ptr::null()
    } else {
        // SAFETY: the caller's optional cache pointer.
        unsafe { *section }
    };
    let valid = !sec.is_null()
        && unsafe {
            let va = read_u32(sec, 12);
            let raw = read_u32(sec, 16);
            rva >= va && (rva as u64) < va as u64 + raw as u64
        };
    if !valid {
        sec = RtlImageRvaToSection(nt, base, rva);
        if sec.is_null() {
            return core::ptr::null_mut();
        }
        if !section.is_null() {
            // SAFETY: the caller's cache pointer.
            unsafe { *section = sec };
        }
    }
    // SAFETY: `sec` points into the image's section table.
    let va = unsafe { read_u32(sec, 12) };
    let raw_off = unsafe { read_u32(sec, 20) };
    // SAFETY: arithmetic on the mapped image base.
    unsafe { base.add((rva as i64 + raw_off as i64 - va as i64) as usize) }
}

extern "win64" fn RtlAddressInSectionTable(nt: *const u8, base: *mut u8, rva: u32) -> *mut u8 {
    RtlImageRvaToVa(nt, base, rva, core::ptr::null_mut())
}

extern "win64" fn RtlImageDirectoryEntryToData(
    base: *mut u8,
    mapped_as_image: u8,
    directory: u16,
    size: *mut u32,
) -> *mut u8 {
    let mut mapped = mapped_as_image != 0;
    let mut b = base as usize;
    if b & 1 != 0 {
        mapped = false;
    }
    b &= !3;
    let base = b as *mut u8;
    let nt = RtlImageNtHeader(base);
    if nt.is_null() || size.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: `nt` was validated by RtlImageNtHeader.
    unsafe {
        let magic = read_u16(nt, 24);
        let (num_off, dir_off) = match magic {
            0x10B => (92usize, 96usize),
            0x20B => (108usize, 112usize),
            _ => return core::ptr::null_mut(),
        };
        if directory as u32 >= read_u32(nt, 24 + num_off) {
            return core::ptr::null_mut();
        }
        let entry = nt.add(24 + dir_off + directory as usize * 8);
        let rva = read_u32(entry, 0);
        if rva == 0 {
            return core::ptr::null_mut();
        }
        *size = read_u32(entry, 4);
        let size_of_headers = read_u32(nt, 24 + 60);
        if mapped || rva < size_of_headers {
            base.add(rva as usize)
        } else {
            RtlImageRvaToVa(nt, base, rva, core::ptr::null_mut())
        }
    }
}

// ---- IP and Ethernet address strings -------------------------------------------

fn push_byte(buf: &mut [u8], pos: &mut usize, b: u8) {
    if *pos < buf.len() {
        buf[*pos] = b;
        *pos += 1;
    }
}

fn push_slice(buf: &mut [u8], pos: &mut usize, bytes: &[u8]) {
    for &b in bytes {
        push_byte(buf, pos, b);
    }
}

fn push_dec(buf: &mut [u8], pos: &mut usize, mut v: u32) {
    let mut digits = [0u8; 10];
    let mut n = 0usize;
    loop {
        digits[n] = b'0' + (v % 10) as u8;
        n += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    while n > 0 {
        n -= 1;
        push_byte(buf, pos, digits[n]);
    }
}

fn push_hex_group(buf: &mut [u8], pos: &mut usize, v: u16) {
    let mut digits = [0u8; 4];
    let mut n = 0usize;
    let mut x = v;
    loop {
        let d = (x & 0xF) as u8;
        digits[n] = if d < 10 { b'0' + d } else { b'a' + d - 10 };
        n += 1;
        x >>= 4;
        if x == 0 {
            break;
        }
    }
    while n > 0 {
        n -= 1;
        push_byte(buf, pos, digits[n]);
    }
}

fn format_ipv4(addr: *const u8, port: u16, buf: &mut [u8]) -> usize {
    // SAFETY: the caller's 4-byte address.
    let b = unsafe { core::slice::from_raw_parts(addr, 4) };
    let mut pos = 0usize;
    push_dec(buf, &mut pos, b[0] as u32);
    push_byte(buf, &mut pos, b'.');
    push_dec(buf, &mut pos, b[1] as u32);
    push_byte(buf, &mut pos, b'.');
    push_dec(buf, &mut pos, b[2] as u32);
    push_byte(buf, &mut pos, b'.');
    push_dec(buf, &mut pos, b[3] as u32);
    if port != 0 {
        push_byte(buf, &mut pos, b':');
        push_dec(buf, &mut pos, u16::from_be(port) as u32);
    }
    pos
}

fn format_only_ipv4(addr: *const u8, buf: &mut [u8]) -> usize {
    format_ipv4(addr, 0, buf)
}

fn copy_result_a(dst: *mut u8, buf: &[u8], len: usize) -> *mut u8 {
    // SAFETY: the caller's output buffer holds the formatted address + NUL.
    unsafe {
        core::ptr::copy_nonoverlapping(buf.as_ptr(), dst, len);
        *dst.add(len) = 0;
        dst.add(len)
    }
}

fn copy_result_w(dst: *mut u16, buf: &[u8], len: usize) -> *mut u16 {
    // SAFETY: the caller's output buffer holds the formatted address + NUL.
    unsafe {
        for i in 0..len {
            *dst.add(i) = buf[i] as u16;
        }
        *dst.add(len) = 0;
        dst.add(len)
    }
}

fn copy_ex_a(dst: *mut u8, length: *mut u32, buf: &[u8], len: usize) -> NtStatus {
    if dst.is_null() || length.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: the caller's in/out length and output buffer.
    unsafe {
        if *length > len as u32 {
            core::ptr::copy_nonoverlapping(buf.as_ptr(), dst, len);
            *dst.add(len) = 0;
            *length = len as u32 + 1;
            STATUS_SUCCESS
        } else {
            *length = len as u32 + 1;
            STATUS_INVALID_PARAMETER
        }
    }
}

fn copy_ex_w(dst: *mut u16, length: *mut u32, buf: &[u8], len: usize) -> NtStatus {
    if dst.is_null() || length.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: the caller's in/out length and output buffer.
    unsafe {
        if *length > len as u32 {
            for i in 0..len {
                *dst.add(i) = buf[i] as u16;
            }
            *dst.add(len) = 0;
            *length = len as u32 + 1;
            STATUS_SUCCESS
        } else {
            *length = len as u32 + 1;
            STATUS_INVALID_PARAMETER
        }
    }
}

extern "win64" fn RtlIpv4AddressToStringA(addr: *const u8, s: *mut u8) -> *mut u8 {
    if addr.is_null() || s.is_null() {
        return usize::MAX as *mut u8;
    }
    let mut buf = [0u8; 32];
    let len = format_only_ipv4(addr, &mut buf);
    copy_result_a(s, &buf, len)
}

extern "win64" fn RtlIpv4AddressToStringW(addr: *const u8, s: *mut u16) -> *mut u16 {
    if addr.is_null() || s.is_null() {
        return usize::MAX as *mut u16;
    }
    let mut buf = [0u8; 32];
    let len = format_only_ipv4(addr, &mut buf);
    copy_result_w(s, &buf, len)
}

extern "win64" fn RtlIpv4AddressToStringExA(addr: *const u8, port: u16, s: *mut u8, len: *mut u32) -> NtStatus {
    if addr.is_null() || s.is_null() || len.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mut buf = [0u8; 32];
    let n = format_ipv4(addr, port, &mut buf);
    copy_ex_a(s, len, &buf, n)
}

extern "win64" fn RtlIpv4AddressToStringExW(addr: *const u8, port: u16, s: *mut u16, len: *mut u32) -> NtStatus {
    if addr.is_null() || s.is_null() || len.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mut buf = [0u8; 32];
    let n = format_ipv4(addr, port, &mut buf);
    copy_ex_w(s, len, &buf, n)
}

fn units_from_ascii_z(p: *const u8) -> Vec<u16> {
    let mut out = Vec::new();
    if p.is_null() {
        return out;
    }
    let mut i = 0usize;
    // SAFETY: a NUL-terminated string.
    unsafe {
        while *p.add(i) != 0 {
            out.push(*p.add(i) as u16);
            i += 1;
        }
    }
    out
}

fn units_from_wide_z(p: *const u16) -> Vec<u16> {
    let mut out = Vec::new();
    if p.is_null() {
        return out;
    }
    let mut i = 0usize;
    // SAFETY: a NUL-terminated string.
    unsafe {
        while *p.add(i) != 0 {
            out.push(*p.add(i));
            i += 1;
        }
    }
    out
}

/// Parses an IPv4 part with base detection (0x hex, leading-0 octal);
/// Strict accepts decimal only and rejects those prefixes.
fn parse_ipv4_number(s: &[u16], pos: &mut usize, strict: bool, out: &mut u32) -> NtStatus {
    let mut i = *pos;
    let mut base = 10u32;
    if i < s.len() && s[i] == b'0' as u16 {
        if i + 1 < s.len() && (s[i + 1] == b'x' as u16 || s[i + 1] == b'X' as u16) {
            if strict {
                *pos = i + 2;
                return STATUS_INVALID_PARAMETER;
            }
            i += 2;
            base = 16;
        } else if i + 1 < s.len() && (b'0' as u16..=b'9' as u16).contains(&s[i + 1]) {
            if strict {
                *pos = i + 1;
                return STATUS_INVALID_PARAMETER;
            }
            i += 1;
            base = 8;
        }
    }
    let mut val: u64 = 0;
    let mut any = false;
    while i < s.len() {
        let c = s[i];
        let d = if (b'0' as u16..=b'9' as u16).contains(&c) {
            (c - b'0' as u16) as u32
        } else if (b'a' as u16..=b'f' as u16).contains(&c) {
            (c - b'a' as u16 + 10) as u32
        } else if (b'A' as u16..=b'F' as u16).contains(&c) {
            (c - b'A' as u16 + 10) as u32
        } else {
            break;
        };
        if d >= base {
            break;
        }
        val = val * base as u64 + d as u64;
        if val > u32::MAX as u64 {
            *pos = i;
            return STATUS_INVALID_PARAMETER;
        }
        any = true;
        i += 1;
    }
    *pos = i;
    if !any {
        return STATUS_INVALID_PARAMETER;
    }
    *out = val as u32;
    STATUS_SUCCESS
}

fn parse_ipv4_units(s: &[u16], strict: bool, term: &mut usize, out: &mut [u8; 4]) -> NtStatus {
    let mut pos = 0usize;
    let mut values = [0u32; 4];
    let mut parts = 0usize;
    let mut status;
    loop {
        let mut v = 0u32;
        status = parse_ipv4_number(s, &mut pos, strict, &mut v);
        if status != STATUS_SUCCESS {
            break;
        }
        values[parts] = v;
        parts += 1;
        if pos >= s.len() || s[pos] != b'.' as u16 {
            break;
        }
        if parts == 4 {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        pos += 1;
    }
    *term = pos;
    if status != STATUS_SUCCESS {
        return status;
    }
    if strict && parts < 4 {
        return STATUS_INVALID_PARAMETER;
    }
    let mut result = values[parts - 1];
    for i in 0..parts - 1 {
        let shift = 8 * (3 - i) as u32;
        if values[i] > 0xFF || (result & (0xFFu32 << shift)) != 0 {
            return STATUS_INVALID_PARAMETER;
        }
        result |= values[i] << shift;
    }
    *out = result.to_be_bytes();
    STATUS_SUCCESS
}

extern "win64" fn RtlIpv4StringToAddressA(s: *const u8, strict: u8, term: *mut *const u8, addr: *mut u8) -> NtStatus {
    if s.is_null() || term.is_null() || addr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let units = units_from_ascii_z(s);
    let mut tpos = 0usize;
    let mut out = [0u8; 4];
    let status = parse_ipv4_units(&units, strict != 0, &mut tpos, &mut out);
    // SAFETY: the caller's out pointers.
    unsafe {
        *term = s.add(tpos.min(units.len()));
        if status == STATUS_SUCCESS {
            core::ptr::copy_nonoverlapping(out.as_ptr(), addr, 4);
        }
    }
    status
}

extern "win64" fn RtlIpv4StringToAddressW(s: *const u16, strict: u8, term: *mut *const u16, addr: *mut u8) -> NtStatus {
    if s.is_null() || term.is_null() || addr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let units = units_from_wide_z(s);
    let mut tpos = 0usize;
    let mut out = [0u8; 4];
    let status = parse_ipv4_units(&units, strict != 0, &mut tpos, &mut out);
    // SAFETY: the caller's out pointers.
    unsafe {
        *term = s.add(tpos.min(units.len()));
        if status == STATUS_SUCCESS {
            core::ptr::copy_nonoverlapping(out.as_ptr(), addr, 4);
        }
    }
    status
}

fn parse_ipv4_ex_units(s: &[u16], strict: bool, addr: *mut u8, port: *mut u16) -> NtStatus {
    let mut tpos = 0usize;
    let mut out = [0u8; 4];
    let status = parse_ipv4_units(s, strict, &mut tpos, &mut out);
    if status != STATUS_SUCCESS {
        return status;
    }
    let mut host_port = 0u32;
    if tpos < s.len() {
        if s[tpos] != b':' as u16 {
            return STATUS_INVALID_PARAMETER;
        }
        tpos += 1;
        let st = parse_ipv4_number(s, &mut tpos, false, &mut host_port);
        if st != STATUS_SUCCESS {
            return st;
        }
        if tpos != s.len() || host_port == 0 || host_port > 0xffff {
            return STATUS_INVALID_PARAMETER;
        }
    }
    // SAFETY: the caller's out pointers.
    unsafe {
        core::ptr::copy_nonoverlapping(out.as_ptr(), addr, 4);
        core::ptr::write_unaligned(port, (host_port as u16).to_be());
    }
    STATUS_SUCCESS
}

extern "win64" fn RtlIpv4StringToAddressExA(s: *const u8, strict: u8, addr: *mut u8, port: *mut u16) -> NtStatus {
    if s.is_null() || addr.is_null() || port.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let units = units_from_ascii_z(s);
    parse_ipv4_ex_units(&units, strict != 0, addr, port)
}

extern "win64" fn RtlIpv4StringToAddressExW(s: *const u16, strict: u8, addr: *mut u8, port: *mut u16) -> NtStatus {
    if s.is_null() || addr.is_null() || port.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let units = units_from_wide_z(s);
    parse_ipv4_ex_units(&units, strict != 0, addr, port)
}

fn format_ipv6_into(addr: *const u8, buf: &mut [u8], pos: &mut usize) {
    // SAFETY: the caller's 16-byte address.
    let b = unsafe { core::slice::from_raw_parts(addr, 16) };
    let mut g = [0u16; 8];
    for i in 0..8 {
        g[i] = u16::from_be_bytes([b[i * 2], b[i * 2 + 1]]);
    }
    // Windows prints the IPv4-compatible/mapped forms with a dotted tail.
    let first_zero = b[0..8].iter().all(|&x| x == 0);
    let tail_nonzero = b[12..16].iter().any(|&x| x != 0);
    if first_zero && tail_nonzero {
        let prefix: &[u8] = if b[8..12] == [0, 0, 0xff, 0xff] {
            b"::ffff:"
        } else if b[8..12] == [0xff, 0xff, 0, 0] {
            b"::ffff:0:"
        } else if b[8..12] == [0, 0, 0, 0] {
            b"::"
        } else {
            b""
        };
        if !prefix.is_empty() {
            push_slice(buf, pos, prefix);
            push_dec(buf, pos, b[12] as u32);
            push_byte(buf, pos, b'.');
            push_dec(buf, pos, b[13] as u32);
            push_byte(buf, pos, b'.');
            push_dec(buf, pos, b[14] as u32);
            push_byte(buf, pos, b'.');
            push_dec(buf, pos, b[15] as u32);
            return;
        }
    }
    // Longest run of zero groups (first one on ties), only if at least two.
    let mut best_start = 0usize;
    let mut best_len = 0usize;
    let mut i = 0usize;
    while i < 8 {
        if g[i] == 0 {
            let start = i;
            while i < 8 && g[i] == 0 {
                i += 1;
            }
            let len = i - start;
            if len > best_len {
                best_len = len;
                best_start = start;
            }
        } else {
            i += 1;
        }
    }
    let compress = best_len >= 2;
    let mut i = 0usize;
    while i < 8 {
        if compress && i == best_start {
            push_byte(buf, pos, b':');
            push_byte(buf, pos, b':');
            i += best_len;
        } else {
            if *pos > 0 && buf[*pos - 1] != b':' {
                push_byte(buf, pos, b':');
            }
            push_hex_group(buf, pos, g[i]);
            i += 1;
        }
    }
}

extern "win64" fn RtlIpv6AddressToStringA(addr: *const u8, s: *mut u8) -> *mut u8 {
    if addr.is_null() || s.is_null() {
        return usize::MAX as *mut u8;
    }
    let mut buf = [0u8; 64];
    let mut len = 0usize;
    format_ipv6_into(addr, &mut buf, &mut len);
    copy_result_a(s, &buf, len)
}

extern "win64" fn RtlIpv6AddressToStringW(addr: *const u8, s: *mut u16) -> *mut u16 {
    if addr.is_null() || s.is_null() {
        return usize::MAX as *mut u16;
    }
    let mut buf = [0u8; 64];
    let mut len = 0usize;
    format_ipv6_into(addr, &mut buf, &mut len);
    copy_result_w(s, &buf, len)
}

fn format_ipv6_ex(addr: *const u8, scope: u32, port: u16, buf: &mut [u8]) -> usize {
    let mut pos = 0usize;
    if port != 0 {
        push_byte(buf, &mut pos, b'[');
    }
    format_ipv6_into(addr, buf, &mut pos);
    if scope != 0 {
        push_byte(buf, &mut pos, b'%');
        push_dec(buf, &mut pos, scope);
    }
    if port != 0 {
        push_byte(buf, &mut pos, b']');
        push_byte(buf, &mut pos, b':');
        push_dec(buf, &mut pos, u16::from_be(port) as u32);
    }
    pos
}

extern "win64" fn RtlIpv6AddressToStringExA(
    addr: *const u8,
    scope: u32,
    port: u16,
    s: *mut u8,
    len: *mut u32,
) -> NtStatus {
    if addr.is_null() || s.is_null() || len.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mut buf = [0u8; 128];
    let n = format_ipv6_ex(addr, scope, port, &mut buf);
    copy_ex_a(s, len, &buf, n)
}

extern "win64" fn RtlIpv6AddressToStringExW(
    addr: *const u8,
    scope: u32,
    port: u16,
    s: *mut u16,
    len: *mut u32,
) -> NtStatus {
    if addr.is_null() || s.is_null() || len.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mut buf = [0u8; 128];
    let n = format_ipv6_ex(addr, scope, port, &mut buf);
    copy_ex_w(s, len, &buf, n)
}

fn hex_digit16(c: u16) -> Option<u32> {
    if (b'0' as u16..=b'9' as u16).contains(&c) {
        Some((c - b'0' as u16) as u32)
    } else if (b'a' as u16..=b'f' as u16).contains(&c) {
        Some((c - b'a' as u16 + 10) as u32)
    } else if (b'A' as u16..=b'F' as u16).contains(&c) {
        Some((c - b'A' as u16 + 10) as u32)
    } else {
        None
    }
}

fn parse_hex_group(s: &[u16], pos: &mut usize) -> Option<u16> {
    let mut i = *pos;
    let mut v = 0u32;
    let mut n = 0usize;
    while i < s.len() {
        let Some(d) = hex_digit16(s[i]) else { break };
        v = v * 16 + d;
        n += 1;
        i += 1;
    }
    if n == 0 || n > 4 {
        return None;
    }
    *pos = i;
    Some(v as u16)
}

fn is_ipv4_candidate(s: &[u16], pos: usize) -> bool {
    let mut p = pos;
    while p < s.len() && (b'0' as u16..=b'9' as u16).contains(&s[p]) {
        p += 1;
    }
    p > pos && p < s.len() && s[p] == b'.' as u16
}

fn parse_ipv4_quad_units(s: &[u16], pos: &mut usize, out: &mut [u8; 4]) -> Option<()> {
    let mut p = *pos;
    for (i, slot) in out.iter_mut().enumerate() {
        let start = p;
        let mut v = 0u32;
        while p < s.len() && (b'0' as u16..=b'9' as u16).contains(&s[p]) {
            v = v * 10 + (s[p] - b'0' as u16) as u32;
            p += 1;
            if v > 255 {
                return None;
            }
        }
        if p == start || p - start > 3 {
            return None;
        }
        *slot = v as u8;
        if i < 3 {
            if p >= s.len() || s[p] != b'.' as u16 {
                return None;
            }
            p += 1;
        }
    }
    *pos = p;
    Some(())
}

/// Parses an IPv6 address at the start of `s`, stopping before any
/// non-address character and returning that position in `end`.
fn parse_ipv6_addr(s: &[u16], end: &mut usize, out: &mut [u8; 16]) -> NtStatus {
    let mut pos = 0usize;
    let mut groups = [0u16; 8];
    let mut count = 0usize;
    let mut gap: Option<usize> = None;
    let mut stop = false;
    // Leading "::".
    if pos + 1 < s.len() && s[pos] == b':' as u16 && s[pos + 1] == b':' as u16 {
        gap = Some(0);
        pos += 2;
        if pos < s.len() && hex_digit16(s[pos]).is_none() {
            stop = true;
        }
    } else if pos < s.len() && s[pos] == b':' as u16 {
        *end = pos;
        return STATUS_INVALID_PARAMETER;
    }
    while !stop && pos < s.len() {
        if is_ipv4_candidate(s, pos) {
            if count + 2 > 8 {
                *end = pos;
                return STATUS_INVALID_PARAMETER;
            }
            let mut q = [0u8; 4];
            if parse_ipv4_quad_units(s, &mut pos, &mut q).is_none() {
                *end = pos;
                return STATUS_INVALID_PARAMETER;
            }
            groups[count] = u16::from_be_bytes([q[0], q[1]]);
            groups[count + 1] = u16::from_be_bytes([q[2], q[3]]);
            count += 2;
        } else {
            if count >= 8 {
                *end = pos;
                return STATUS_INVALID_PARAMETER;
            }
            let Some(v) = parse_hex_group(s, &mut pos) else {
                *end = pos;
                return STATUS_INVALID_PARAMETER;
            };
            groups[count] = v;
            count += 1;
        }
        // The ntdll parser stops once the address has consumed its eight
        // groups (seven plus a "::" gap) and leaves the rest as terminator.
        if (gap.is_none() && count == 8) || (gap.is_some() && count == 7) {
            break;
        }
        if pos >= s.len() {
            break;
        }
        if s[pos] != b':' as u16 {
            break;
        }
        if pos + 1 < s.len() && s[pos + 1] == b':' as u16 {
            if gap.is_some() || count >= 8 {
                break;
            }
            gap = Some(count);
            pos += 2;
            if pos >= s.len() {
                break;
            }
            if hex_digit16(s[pos]).is_none() {
                break;
            }
        } else {
            pos += 1;
            if pos >= s.len() {
                *end = pos;
                return STATUS_INVALID_PARAMETER;
            }
        }
    }
    *end = pos;
    if let Some(g) = gap {
        if count >= 8 {
            return STATUS_INVALID_PARAMETER;
        }
        let zeros = 8 - count;
        for i in (g..count).rev() {
            groups[i + zeros] = groups[i];
        }
        for slot in &mut groups[g..g + zeros] {
            *slot = 0;
        }
    } else if count != 8 {
        return STATUS_INVALID_PARAMETER;
    }
    for i in 0..8 {
        let bytes = groups[i].to_be_bytes();
        out[i * 2] = bytes[0];
        out[i * 2 + 1] = bytes[1];
    }
    STATUS_SUCCESS
}

extern "win64" fn RtlIpv6StringToAddressA(s: *const u8, term: *mut *const u8, addr: *mut u8) -> NtStatus {
    if s.is_null() || term.is_null() || addr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let units = units_from_ascii_z(s);
    let mut end = 0usize;
    let mut out = [0u8; 16];
    let status = parse_ipv6_addr(&units, &mut end, &mut out);
    // SAFETY: the caller's out pointers.
    unsafe {
        *term = s.add(end.min(units.len()));
        if status == STATUS_SUCCESS {
            core::ptr::copy_nonoverlapping(out.as_ptr(), addr, 16);
        }
    }
    status
}

extern "win64" fn RtlIpv6StringToAddressW(s: *const u16, term: *mut *const u16, addr: *mut u8) -> NtStatus {
    if s.is_null() || term.is_null() || addr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let units = units_from_wide_z(s);
    let mut end = 0usize;
    let mut out = [0u8; 16];
    let status = parse_ipv6_addr(&units, &mut end, &mut out);
    // SAFETY: the caller's out pointers.
    unsafe {
        *term = s.add(end.min(units.len()));
        if status == STATUS_SUCCESS {
            core::ptr::copy_nonoverlapping(out.as_ptr(), addr, 16);
        }
    }
    status
}

fn parse_ipv6_ex_units(s: &[u16], addr: *mut u8, scope: *mut u32, port: *mut u16) -> NtStatus {
    let mut pos = 0usize;
    let mut bracketed = false;
    if pos < s.len() && s[pos] == b'[' as u16 {
        bracketed = true;
        pos += 1;
    }
    let rest = &s[pos..];
    let mut end = 0usize;
    let mut out = [0u8; 16];
    let status = parse_ipv6_addr(rest, &mut end, &mut out);
    if status != STATUS_SUCCESS {
        return status;
    }
    pos += end;
    let mut scope_val = 0u32;
    if pos < s.len() && s[pos] == b'%' as u16 {
        pos += 1;
        let start = pos;
        let mut v: u64 = 0;
        while pos < s.len() && (b'0' as u16..=b'9' as u16).contains(&s[pos]) {
            v = v * 10 + (s[pos] - b'0' as u16) as u64;
            if v > u32::MAX as u64 {
                return STATUS_INVALID_PARAMETER;
            }
            pos += 1;
        }
        if pos == start {
            return STATUS_INVALID_PARAMETER;
        }
        scope_val = v as u32;
    }
    let mut port_val = 0u16;
    if bracketed {
        if pos >= s.len() || s[pos] != b']' as u16 {
            return STATUS_INVALID_PARAMETER;
        }
        pos += 1;
        if pos < s.len() && s[pos] == b':' as u16 {
            pos += 1;
            let start = pos;
            let mut v: u64 = 0;
            while pos < s.len() && (b'0' as u16..=b'9' as u16).contains(&s[pos]) {
                v = v * 10 + (s[pos] - b'0' as u16) as u64;
                if v > 0xffff {
                    return STATUS_INVALID_PARAMETER;
                }
                pos += 1;
            }
            if pos == start || v == 0 {
                return STATUS_INVALID_PARAMETER;
            }
            port_val = (v as u16).to_be();
        }
    }
    if pos != s.len() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: the caller's out pointers.
    unsafe {
        core::ptr::copy_nonoverlapping(out.as_ptr(), addr, 16);
        *scope = scope_val;
        core::ptr::write_unaligned(port, port_val);
    }
    STATUS_SUCCESS
}

extern "win64" fn RtlIpv6StringToAddressExA(s: *const u8, addr: *mut u8, scope: *mut u32, port: *mut u16) -> NtStatus {
    if s.is_null() || addr.is_null() || scope.is_null() || port.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let units = units_from_ascii_z(s);
    parse_ipv6_ex_units(&units, addr, scope, port)
}

extern "win64" fn RtlIpv6StringToAddressExW(s: *const u16, addr: *mut u8, scope: *mut u32, port: *mut u16) -> NtStatus {
    if s.is_null() || addr.is_null() || scope.is_null() || port.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let units = units_from_wide_z(s);
    parse_ipv6_ex_units(&units, addr, scope, port)
}

fn format_ethernet(addr: *const u8, buf: &mut [u8]) -> usize {
    // SAFETY: the caller's 6-byte address.
    let b = unsafe { core::slice::from_raw_parts(addr, 6) };
    let hex = b"0123456789ABCDEF";
    let mut pos = 0usize;
    for (i, &byte) in b.iter().enumerate() {
        push_byte(buf, &mut pos, hex[(byte >> 4) as usize]);
        push_byte(buf, &mut pos, hex[(byte & 0xF) as usize]);
        if i != 5 {
            push_byte(buf, &mut pos, b'-');
        }
    }
    pos
}

extern "win64" fn RtlEthernetAddressToStringA(addr: *const u8, s: *mut u8) -> *mut u8 {
    if addr.is_null() || s.is_null() {
        return usize::MAX as *mut u8;
    }
    let mut buf = [0u8; 32];
    let len = format_ethernet(addr, &mut buf);
    copy_result_a(s, &buf, len)
}

extern "win64" fn RtlEthernetAddressToStringW(addr: *const u8, s: *mut u16) -> *mut u16 {
    if addr.is_null() || s.is_null() {
        return usize::MAX as *mut u16;
    }
    let mut buf = [0u8; 32];
    let len = format_ethernet(addr, &mut buf);
    copy_result_w(s, &buf, len)
}

fn parse_ethernet_units(s: &[u16], term: &mut usize, addr: *mut u8) -> NtStatus {
    let mut p = 0usize;
    let mut bytes = [0u8; 6];
    for (i, slot) in bytes.iter_mut().enumerate() {
        let Some(hi) = s.get(p).and_then(|&c| hex_digit16(c)) else {
            *term = p;
            return STATUS_INVALID_PARAMETER;
        };
        p += 1;
        if let Some(lo) = s.get(p).and_then(|&c| hex_digit16(c)) {
            *slot = ((hi << 4) | lo) as u8;
            p += 1;
        } else {
            *slot = hi as u8;
        }
        if i != 5 {
            if p < s.len() && (s[p] == b'-' as u16 || s[p] == b':' as u16) {
                p += 1;
            } else {
                *term = p;
                return STATUS_INVALID_PARAMETER;
            }
        }
    }
    *term = p;
    // SAFETY: the caller's 6-byte output.
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), addr, 6) };
    STATUS_SUCCESS
}

extern "win64" fn RtlEthernetStringToAddressA(s: *const u8, term: *mut *const u8, addr: *mut u8) -> NtStatus {
    if s.is_null() || addr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let units = units_from_ascii_z(s);
    let mut tpos = 0usize;
    let status = parse_ethernet_units(&units, &mut tpos, addr);
    if !term.is_null() {
        // SAFETY: the caller's terminator pointer.
        unsafe { *term = s.add(tpos.min(units.len())) };
    }
    status
}

extern "win64" fn RtlEthernetStringToAddressW(s: *const u16, term: *mut *const u16, addr: *mut u8) -> NtStatus {
    if s.is_null() || addr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let units = units_from_wide_z(s);
    let mut tpos = 0usize;
    let status = parse_ethernet_units(&units, &mut tpos, addr);
    if !term.is_null() {
        // SAFETY: the caller's terminator pointer.
        unsafe { *term = s.add(tpos.min(units.len())) };
    }
    status
}

// ---- GUID strings -------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

fn hex_value(c: u16) -> Option<u8> {
    match c as u8 {
        b'0'..=b'9' => Some(c as u8 - b'0'),
        b'a'..=b'f' => Some(c as u8 - b'a' + 10),
        b'A'..=b'F' => Some(c as u8 - b'A' + 10),
        _ => None,
    }
}

/// `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}`, the only form ntdll reads.
extern "win64" fn RtlGUIDFromString(s: *const Counted<u16>, out: *mut Guid) -> NtStatus {
    if s.is_null() || out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: the caller's string.
    let text = unsafe { units(s) };
    if text.len() < 38 {
        return STATUS_INVALID_PARAMETER;
    }
    let mut digits = [0u8; 32];
    let mut n = 0;
    for (i, &c) in text[..38].iter().enumerate() {
        let want = match i {
            0 => c == b'{' as u16,
            37 => c == b'}' as u16,
            9 | 14 | 19 | 24 => c == b'-' as u16,
            _ => match hex_value(c) {
                Some(v) => {
                    digits[n] = v;
                    n += 1;
                    true
                }
                None => false,
            },
        };
        if !want || n > 32 {
            return STATUS_INVALID_PARAMETER;
        }
    }
    if n != 32 {
        return STATUS_INVALID_PARAMETER;
    }
    let mut bytes = [0u8; 16];
    for i in 0..16 {
        bytes[i] = digits[i * 2] << 4 | digits[i * 2 + 1];
    }
    // SAFETY: the caller's out pointer.
    unsafe {
        *out = Guid {
            data1: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            data2: u16::from_le_bytes([bytes[4], bytes[5]]),
            data3: u16::from_le_bytes([bytes[6], bytes[7]]),
            data4: [bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]],
        };
    }
    STATUS_SUCCESS
}

extern "win64" fn RtlStringFromGUID(guid: *const Guid, out: *mut Counted<u16>) -> NtStatus {
    if guid.is_null() || out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: the caller's GUID.
    let g = unsafe { *guid };
    let mut text = [0u16; 38];
    text[0] = b'{' as u16;
    text[9] = b'-' as u16;
    text[14] = b'-' as u16;
    text[19] = b'-' as u16;
    text[24] = b'-' as u16;
    text[37] = b'}' as u16;
    let hex = |v: u8| -> u16 {
        if v < 10 {
            b'0' as u16 + v as u16
        } else {
            b'A' as u16 + v as u16 - 10
        }
    };
    for i in 0..4 {
        let b = (g.data1 >> (24 - 8 * i)) as u8;
        text[1 + i * 2] = hex(b >> 4);
        text[2 + i * 2] = hex(b & 0xf);
    }
    for i in 0..2 {
        let b = (g.data2 >> (8 - 8 * i)) as u8;
        text[10 + i * 2] = hex(b >> 4);
        text[11 + i * 2] = hex(b & 0xf);
        let b = (g.data3 >> (8 - 8 * i)) as u8;
        text[15 + i * 2] = hex(b >> 4);
        text[16 + i * 2] = hex(b & 0xf);
    }
    for i in 0..8 {
        let at = if i < 2 { 20 + i * 2 } else { 25 + (i - 2) * 2 };
        text[at] = hex(g.data4[i] >> 4);
        text[at + 1] = hex(g.data4[i] & 0xf);
    }
    let Some(p) = kernel32::heap_alloc(78, false) else { return STATUS_NO_MEMORY };
    // SAFETY: the fresh block holds 78 bytes; 39 wide units fit.
    unsafe {
        core::ptr::copy_nonoverlapping(text.as_ptr(), p as *mut u16, 38);
        *((p as usize + 76) as *mut u16) = 0;
        *out = Counted { len: 76, max: 78, buffer: p as *mut u16 };
    }
    STATUS_SUCCESS
}

// ---- version and random -------------------------------------------------------

extern "win64" fn RtlGetNtVersionNumbers(major: *mut u32, minor: *mut u32, build: *mut u32) {
    let (maj, min, bld) = crate::sysext::windows_version();
    // SAFETY: each pointer is either null or the caller's out slot.
    unsafe {
        if !major.is_null() {
            *major = maj;
        }
        if !minor.is_null() {
            *minor = min;
        }
        if !build.is_null() {
            // Windows marks the build so callers do not depend on it.
            *build = 0xF000_0000 | bld;
        }
    }
}

const NTPRODUCT_WIN_NT: u32 = 1;

extern "win64" fn RtlGetNtProductType(product: *mut u32) -> u8 {
    if product.is_null() {
        return 0;
    }
    // SAFETY: the caller's out slot.
    unsafe { *product = NTPRODUCT_WIN_NT };
    1
}

const LCG_A: u64 = 0x7FFF_FFED;
const LCG_C: u64 = 0x7FFF_FFC3;
const LCG_M: u64 = 0x7FFF_FFFF;

/// RtlUniform: the documented linear congruential generator over MAXLONG.
extern "win64" fn RtlUniform(seed: *mut u32) -> u32 {
    if seed.is_null() {
        return 0;
    }
    // SAFETY: the caller's seed.
    let next = (unsafe { *seed } as u64 * LCG_A + LCG_C) % LCG_M;
    // SAFETY: as above.
    unsafe { *seed = next as u32 };
    next as u32
}

// ---- NT names of kernel32 synchronisation ---------------------------------------

extern "win64" fn RtlAcquireSRWLockExclusive(l: u64) {
    kernel32::AcquireSRWLockExclusive(l)
}
extern "win64" fn RtlReleaseSRWLockExclusive(l: u64) {
    kernel32::ReleaseSRWLockExclusive(l)
}
extern "win64" fn RtlAcquireSRWLockShared(l: u64) {
    kernel32::AcquireSRWLockShared(l)
}
extern "win64" fn RtlReleaseSRWLockShared(l: u64) {
    kernel32::ReleaseSRWLockShared(l)
}
extern "win64" fn RtlRunOnceInitialize(once: u64) {
    synch::InitOnceInitialize(once)
}
extern "win64" fn RtlRunOnceExecuteOnce(once: u64, callback: u64, parameter: u64, context: *mut u64) -> NtStatus {
    if synch::InitOnceExecuteOnce(once, callback, parameter, context) != 0 {
        STATUS_SUCCESS
    } else {
        STATUS_UNSUCCESSFUL
    }
}
extern "win64" fn RtlWakeAllConditionVariable(cv: u64) {
    synch::WakeAllConditionVariable(cv)
}
extern "win64" fn RtlWakeConditionVariable(cv: u64) {
    synch::WakeConditionVariable(cv)
}

/// LARGE_INTEGER timeout: NULL waits forever, negative is relative and
/// positive absolute, in 100 ns units.
fn timeout_ms(timeout: *const i64) -> u32 {
    if timeout.is_null() {
        return u32::MAX;
    }
    // SAFETY: the caller's LARGE_INTEGER.
    let t = unsafe { core::ptr::read_unaligned(timeout) };
    let units = if t < 0 {
        t.unsigned_abs()
    } else {
        let now = kernel32::filetime(os_sys::clock(fernt_abi::CLOCK_REALTIME).unwrap_or(0) as i64);
        (t as u64).saturating_sub(now)
    };
    units.div_ceil(10_000).min(u32::MAX as u64 - 1) as u32
}

extern "win64" fn RtlSleepConditionVariableSRW(cv: u64, lock: u64, timeout: *const i64, flags: u32) -> NtStatus {
    if synch::SleepConditionVariableSRW(cv, lock, timeout_ms(timeout), flags) != 0 {
        STATUS_SUCCESS
    } else if crate::teb::last_error() == ERROR_TIMEOUT {
        STATUS_TIMEOUT
    } else {
        STATUS_INVALID_PARAMETER
    }
}

extern "win64" fn RtlQueryPerformanceCounter(out: *mut i64) -> u8 {
    if out.is_null() {
        return 0;
    }
    // SAFETY: the caller's out pointer.
    unsafe { *out = os_sys::clock(fernt_abi::CLOCK_MONOTONIC).unwrap_or(0) as i64 };
    1
}

extern "win64" fn RtlQueryPerformanceFrequency(out: *mut i64) -> u8 {
    if out.is_null() {
        return 0;
    }
    // SAFETY: the caller's out pointer.
    unsafe { *out = 1_000_000_000 };
    1
}

// ---- pointer encoding -----------------------------------------------------------

static COOKIE: AtomicU64 = AtomicU64::new(0);

/// A per-process secret from the kernel entropy device; without one the
/// clocks and process id are mixed in (the encoding still round-trips).
fn cookie() -> u64 {
    let c = COOKIE.load(Ordering::Relaxed);
    if c != 0 {
        return c;
    }
    let mut bytes = [0u8; 8];
    let fresh = match os_sys::open("/Device/random", fernt_abi::OPEN_READ, 0) {
        Ok(fd) => {
            let ok = os_sys::read_raw(fd, bytes.as_mut_ptr() as usize, 8) == Ok(8);
            let _ = os_sys::close(fd);
            ok
        }
        Err(_) => false,
    };
    let mut c = u64::from_le_bytes(bytes);
    if !fresh {
        c = os_sys::clock(fernt_abi::CLOCK_MONOTONIC).unwrap_or(0).rotate_left(29)
            ^ os_sys::clock(fernt_abi::CLOCK_REALTIME).unwrap_or(0)
            ^ kernel32::pid().wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }
    let c = c | 1;
    match COOKIE.compare_exchange(0, c, Ordering::Relaxed, Ordering::Relaxed) {
        Ok(_) => c,
        Err(existing) => existing,
    }
}

pub(crate) extern "win64" fn EncodePointer(p: u64) -> u64 {
    let c = cookie();
    (p ^ c).rotate_right((c & 63) as u32)
}

pub(crate) extern "win64" fn DecodePointer(p: u64) -> u64 {
    let c = cookie();
    p.rotate_left((c & 63) as u32) ^ c
}

// ---- interlocked singly linked lists ----------------------------------------------
//
// SLIST_HEADER (x64): word 0 = Depth:16 | Sequence:48; word 1 =
// HeaderType:1 | Init:1 | Reserved:2 | NextEntry:60 (entry address, which
// is 16-byte aligned, in bits 4..63). Updates are one CMPXCHG16B.

/// # Safety
/// `p` is a 16-byte aligned SLIST_HEADER.
unsafe fn cas16(p: *mut u64, old: [u64; 2], new: [u64; 2]) -> bool {
    let ok: u8;
    // SAFETY: the caller's header; RBX is saved around the instruction.
    // Every scratch register is explicit: an unconstrained byte output
    // may be BL, whose SETE result would be overwritten by restoring RBX.
    // The address must not be allocated in RBX either, since we exchange it.
    unsafe {
        asm!(
            "xchg r9, rbx",
            "lock cmpxchg16b [r8]",
            "sete r11b",
            "mov rbx, r9",
            in("r8") p,
            inout("r9") new[0] => _,
            out("r11b") ok,
            inout("rax") old[0] => _,
            inout("rdx") old[1] => _,
            in("rcx") new[1],
        );
    }
    ok != 0
}

/// # Safety
/// As for `cas16`.
unsafe fn load16(p: *mut u64) -> [u64; 2] {
    // SAFETY: the header is readable; a torn read just fails the CAS.
    unsafe { [core::ptr::read_volatile(p), core::ptr::read_volatile(p.add(1))] }
}

fn header(h: u64) -> Option<*mut u64> {
    (h != 0 && h.is_multiple_of(16)).then_some(h as *mut u64)
}

extern "win64" fn InitializeSListHead(h: u64) {
    if let Some(p) = header(h) {
        // SAFETY: the caller's header.
        unsafe {
            *p = 0;
            *p.add(1) = 1; // HeaderType: x64 layout
        }
    }
}

extern "win64" fn InterlockedPushEntrySList(h: u64, entry: u64) -> u64 {
    let Some(p) = header(h) else { return 0 };
    loop {
        // SAFETY: the caller's header and 16-byte aligned entry.
        let old = unsafe { load16(p) };
        let first = old[1] & !0xf;
        unsafe { *(entry as *mut u64) = first };
        let depth = (old[0] & 0xffff) + 1;
        let seq = ((old[0] >> 16) + 1) & 0xffff_ffff_ffff;
        let new = [depth & 0xffff | seq << 16, (entry & !0xf) | (old[1] & 0xf)];
        if unsafe { cas16(p, old, new) } {
            return first;
        }
    }
}

extern "win64" fn InterlockedPopEntrySList(h: u64) -> u64 {
    let Some(p) = header(h) else { return 0 };
    loop {
        // SAFETY: as above.
        let old = unsafe { load16(p) };
        let first = old[1] & !0xf;
        if first == 0 {
            return 0;
        }
        let next = unsafe { core::ptr::read_volatile(first as *const u64) };
        let depth = (old[0] & 0xffff).wrapping_sub(1) & 0xffff;
        let seq = ((old[0] >> 16) + 1) & 0xffff_ffff_ffff;
        let new = [depth | seq << 16, (next & !0xf) | (old[1] & 0xf)];
        if unsafe { cas16(p, old, new) } {
            return first;
        }
    }
}

extern "win64" fn InterlockedFlushSList(h: u64) -> u64 {
    let Some(p) = header(h) else { return 0 };
    loop {
        // SAFETY: as above.
        let old = unsafe { load16(p) };
        let first = old[1] & !0xf;
        if first == 0 {
            return 0;
        }
        let seq = ((old[0] >> 16) + 1) & 0xffff_ffff_ffff;
        if unsafe { cas16(p, old, [seq << 16, old[1] & 0xf]) } {
            return first;
        }
    }
}

extern "win64" fn QueryDepthSList(h: u64) -> u16 {
    // SAFETY: the caller's header.
    header(h).map_or(0, |p| unsafe { (load16(p)[0] & 0xffff) as u16 })
}

extern "win64" fn RtlFirstEntrySList(h: u64) -> u64 {
    // SAFETY: the caller's header.
    header(h).map_or(0, |p| unsafe { load16(p)[1] & !0xf })
}

pub fn ntdll_exports() -> Vec<(&'static str, u64)> {
    let mut e = export_table![
        RtlAllocateHeap,
        RtlFreeHeap,
        RtlReAllocateHeap,
        RtlInitUnicodeString,
        RtlInitUnicodeStringEx,
        RtlInitAnsiString,
        RtlInitAnsiStringEx,
        RtlInitString,
        RtlInitStringEx,
        RtlAnsiStringToUnicodeString,
        RtlDuplicateUnicodeString,
        RtlFreeUnicodeString,
        RtlCompareUnicodeString,
        RtlEqualUnicodeString,
        RtlCompareUnicodeStrings,
        RtlCompareString,
        RtlEqualString,
        RtlPrefixString,
        RtlPrefixUnicodeString,
        RtlHashUnicodeString,
        RtlIntegerToChar,
        RtlLargeIntegerToChar,
        RtlIntegerToUnicodeString,
        RtlInt64ToUnicodeString,
        RtlCopyUnicodeString,
        RtlCopyString,
        RtlAppendUnicodeStringToString,
        RtlAppendStringToString,
        RtlAppendUnicodeToString,
        RtlAppendAsciizToString,
        RtlUnicodeStringToAnsiString,
        RtlFreeAnsiString,
        RtlAnsiStringToUnicodeSize,
        RtlUnicodeStringToAnsiSize,
        RtlCharToInteger,
        RtlUnicodeStringToInteger,
        RtlUpcaseUnicodeString,
        RtlDowncaseUnicodeString,
        RtlTimeFieldsToTime,
        RtlTimeToTimeFields,
        RtlTimeToSecondsSince1970,
        RtlSecondsSince1970ToTime,
        RtlTimeToSecondsSince1980,
        RtlSecondsSince1980ToTime,
        RtlComputeCrc32,
        RtlCrc32,
        RtlCrc64,
        RtlUpcaseUnicodeChar,
        RtlDowncaseUnicodeChar,
        RtlInitializeBitMap,
        RtlSetBit,
        RtlClearBit,
        RtlTestBit,
        RtlSetAllBits,
        RtlClearAllBits,
        RtlSetBits,
        RtlClearBits,
        RtlAreBitsSet,
        RtlAreBitsClear,
        RtlNumberOfSetBits,
        RtlNumberOfClearBits,
        RtlGUIDFromString,
        RtlStringFromGUID,
        RtlGetNtVersionNumbers,
        RtlGetNtProductType,
        RtlUniform,
        RtlCompareMemory,
        memcmp,
        memcpy,
        memmove,
        memset,
        NtFlushInstructionCache,
        RtlAcquireSRWLockExclusive,
        RtlReleaseSRWLockExclusive,
        RtlAcquireSRWLockShared,
        RtlReleaseSRWLockShared,
        RtlRunOnceInitialize,
        RtlRunOnceExecuteOnce,
        RtlWakeAllConditionVariable,
        RtlWakeConditionVariable,
        RtlSleepConditionVariableSRW,
        RtlQueryPerformanceCounter,
        RtlQueryPerformanceFrequency,
        RtlFirstEntrySList,
        RtlUnicodeToUTF8N,
        RtlUTF8ToUnicodeN,
        RtlMultiByteToUnicodeN,
        RtlMultiByteToUnicodeSize,
        RtlUnicodeToMultiByteN,
        RtlUnicodeToMultiByteSize,
        RtlInitUTF8String,
        RtlInitUTF8StringEx,
        RtlFreeUTF8String,
        RtlUTF8StringToUnicodeString,
        RtlUnicodeStringToUTF8String,
        RtlCreateUnicodeString,
        RtlCreateUnicodeStringFromAsciiz,
        RtlEraseUnicodeString,
        RtlUpperChar,
        RtlUpperString,
        RtlCompareMemoryUlong,
        RtlCopyLuid,
        RtlEqualLuid,
        RtlInitializeBitMapEx,
        RtlSetBitEx,
        RtlClearBitEx,
        RtlTestBitEx,
        RtlSetAllBitsEx,
        RtlClearAllBitsEx,
        RtlSetBitsEx,
        RtlClearBitsEx,
        RtlAreBitsSetEx,
        RtlAreBitsClearEx,
        RtlNumberOfSetBitsEx,
        RtlNumberOfClearBitsEx,
        RtlNumberOfSetBitsInRange,
        RtlNumberOfClearBitsInRange,
        RtlFindMostSignificantBit,
        RtlFindLeastSignificantBit,
        RtlFindSetBits,
        RtlFindClearBits,
        RtlFindSetBitsAndClear,
        RtlFindClearBitsAndSet,
        RtlFindSetBitsEx,
        RtlFindClearBitsEx,
        RtlCopyBitMap,
        RtlExtractBitMap,
        RtlImageNtHeaderEx,
        RtlImageNtHeader,
        RtlImageRvaToSection,
        RtlImageRvaToVa,
        RtlAddressInSectionTable,
        RtlImageDirectoryEntryToData,
        RtlIpv4AddressToStringA,
        RtlIpv4AddressToStringW,
        RtlIpv4AddressToStringExA,
        RtlIpv4AddressToStringExW,
        RtlIpv4StringToAddressA,
        RtlIpv4StringToAddressW,
        RtlIpv4StringToAddressExA,
        RtlIpv4StringToAddressExW,
        RtlIpv6AddressToStringA,
        RtlIpv6AddressToStringW,
        RtlIpv6AddressToStringExA,
        RtlIpv6AddressToStringExW,
        RtlIpv6StringToAddressA,
        RtlIpv6StringToAddressW,
        RtlIpv6StringToAddressExA,
        RtlIpv6StringToAddressExW,
        RtlEthernetAddressToStringA,
        RtlEthernetAddressToStringW,
        RtlEthernetStringToAddressA,
        RtlEthernetStringToAddressW,
    ];
    e.extend([
        ("RtlEncodePointer", EncodePointer as *const () as u64),
        ("RtlDecodePointer", DecodePointer as *const () as u64),
        ("RtlInitializeSListHead", InitializeSListHead as *const () as u64),
        ("RtlInterlockedPushEntrySList", InterlockedPushEntrySList as *const () as u64),
        ("RtlInterlockedPopEntrySList", InterlockedPopEntrySList as *const () as u64),
        ("RtlInterlockedFlushSList", InterlockedFlushSList as *const () as u64),
        ("RtlQueryDepthSList", QueryDepthSList as *const () as u64),
        ("RtlCopyMemory", RtlCopyMemory as *const () as u64),
        ("RtlMoveMemory", RtlMoveMemory as *const () as u64),
        ("RtlFillMemory", RtlFillMemory as *const () as u64),
        ("RtlZeroMemory", RtlZeroMemory as *const () as u64),
    ]);
    e
}

pub fn kernel32_exports() -> Vec<(&'static str, u64)> {
    export_table![
        EncodePointer,
        DecodePointer,
        FlushInstructionCache,
        InitializeSListHead,
        InterlockedPushEntrySList,
        InterlockedPopEntrySList,
        InterlockedFlushSList,
        QueryDepthSList,
        RtlCompareMemory,
        RtlCopyMemory,
        RtlMoveMemory,
        RtlFillMemory,
        RtlZeroMemory,
    ]
}
