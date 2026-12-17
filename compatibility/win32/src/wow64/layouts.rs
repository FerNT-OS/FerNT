//! Host functions for 32-bit callers whose arguments or results have a
//! different layout than the Win64 implementation expects: pointer-sized
//! fields, arrays of pointers, and structures that hold them. Bound
//! through `host_override`.
//!
//! It also holds the x86 structured exception dispatch: RaiseException and
//! RtlUnwind for 32-bit code walk the frame-based handler chain at
//! `fs:[0]` and call each handler as 32-bit code, as Windows does on x86.
#![allow(non_snake_case)]
use super::{call32, current_teb32, invoke_host};
use crate::error::*;
use crate::kernel32::fail;
use crate::teb;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

// ---- pointer encoding ---------------------------------------------------------------

/// The per-process secret EncodePointer mixes in, kept to 32 bits so an
/// encoded 32-bit pointer still fits a 32-bit variable.
fn cookie32() -> u32 {
    static COOKIE: AtomicU32 = AtomicU32::new(0);
    let c = COOKIE.load(Ordering::Relaxed);
    if c != 0 {
        return c;
    }
    let fresh = (crate::rtl::EncodePointer(0) as u32) | 1;
    match COOKIE.compare_exchange(0, fresh, Ordering::Relaxed, Ordering::Relaxed) {
        Ok(_) => fresh,
        Err(other) => other,
    }
}

/// DestroyPrivateObjectSecurity for a 32-bit caller: the pointer variable
/// is 4 bytes, so the host's 64-bit read/write would miss it.
pub(super) extern "win64" fn DestroyPrivateObjectSecurity32(sd: *mut u32) -> i32 {
    if sd.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: the caller's pointer variable.
    let p = unsafe { core::ptr::read_unaligned(sd) } as u64;
    if p != 0 {
        let _ = crate::kernel32::heap_free(p);
        // SAFETY: as above.
        unsafe { core::ptr::write_unaligned(sd, 0) };
    }
    1
}

pub(super) extern "win64" fn EncodePointer32(p: u64) -> u64 {
    let c = cookie32();
    ((p as u32 ^ c).rotate_right(c & 31)) as u64
}

pub(super) extern "win64" fn DecodePointer32(p: u64) -> u64 {
    let c = cookie32();
    ((p as u32).rotate_left(c & 31) ^ c) as u64
}

// ---- interlocked singly linked lists -----------------------------------------------------
//
// SLIST_HEADER (x86, 8 bytes): Next (4) | Depth (2) | Sequence (2). Updates
// are one 8-byte compare-exchange.

fn slist(h: u64) -> Option<&'static AtomicU64> {
    // SAFETY: the caller's 8-byte aligned SLIST_HEADER.
    (h != 0 && h.is_multiple_of(8)).then(|| unsafe { &*(h as *const AtomicU64) })
}

pub(super) extern "win64" fn InitializeSListHead32(h: u64) {
    if let Some(a) = slist(h) {
        a.store(0, Ordering::Relaxed);
    }
}

pub(super) extern "win64" fn InterlockedPushEntrySList32(h: u64, entry: u64) -> u64 {
    let Some(a) = slist(h) else { return 0 };
    loop {
        let old = a.load(Ordering::Acquire);
        let first = old as u32;
        // SAFETY: the caller's SLIST_ENTRY (its Next field).
        unsafe { core::ptr::write_volatile(entry as *mut u32, first) };
        let depth = ((old >> 32) as u16).wrapping_add(1);
        let seq = ((old >> 48) as u16).wrapping_add(1);
        let new = entry as u32 as u64 | (depth as u64) << 32 | (seq as u64) << 48;
        if a.compare_exchange(old, new, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            return first as u64;
        }
    }
}

pub(super) extern "win64" fn InterlockedPopEntrySList32(h: u64) -> u64 {
    let Some(a) = slist(h) else { return 0 };
    loop {
        let old = a.load(Ordering::Acquire);
        let first = old as u32;
        if first == 0 {
            return 0;
        }
        // SAFETY: the first entry of the list.
        let next = unsafe { core::ptr::read_volatile(first as u64 as *const u32) };
        let depth = ((old >> 32) as u16).wrapping_sub(1);
        let seq = ((old >> 48) as u16).wrapping_add(1);
        let new = next as u64 | (depth as u64) << 32 | (seq as u64) << 48;
        if a.compare_exchange(old, new, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            return first as u64;
        }
    }
}

pub(super) extern "win64" fn InterlockedFlushSList32(h: u64) -> u64 {
    let Some(a) = slist(h) else { return 0 };
    loop {
        let old = a.load(Ordering::Acquire);
        let seq = ((old >> 48) as u16).wrapping_add(1);
        if a.compare_exchange(old, (seq as u64) << 48, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            return old as u32 as u64;
        }
    }
}

pub(super) extern "win64" fn QueryDepthSList32(h: u64) -> u32 {
    slist(h).map_or(0, |a| (a.load(Ordering::Acquire) >> 32) as u16 as u32)
}

// ---- memory and system ------------------------------------------------------------------

/// VirtualQuery: MEMORY_BASIC_INFORMATION of 28 bytes (4-byte pointers
/// and SIZE_T).
pub(super) extern "win64" fn VirtualQuery32(addr: u64, out: *mut u8, len: usize) -> usize {
    if out.is_null() || len < 28 {
        return fail(ERROR_INSUFFICIENT_BUFFER, 0);
    }
    let mut wide = [0u8; 48];
    if crate::kernel32::VirtualQuery(addr, wide.as_mut_ptr(), 48) == 0 {
        return 0;
    }
    let q = |o: usize| u64::from_le_bytes(wide[o..o + 8].try_into().unwrap()) as u32;
    let d = |o: usize| u32::from_le_bytes(wide[o..o + 4].try_into().unwrap());
    // SAFETY: the caller's 28-byte structure.
    unsafe {
        let p = out as u64;
        teb::put(p, 0, q(0));
        teb::put(p, 4, q(8));
        teb::put(p, 8, d(16));
        teb::put(p, 12, q(24));
        teb::put(p, 16, d(32));
        teb::put(p, 20, d(36));
        teb::put(p, 24, d(40));
    }
    28
}

/// VirtualQueryEx: this process only, as [`VirtualQuery32`] (other
/// processes' address spaces cannot be queried on FerNT).
pub(super) extern "win64" fn VirtualQueryEx32(process: u64, addr: u64, out: *mut u8, len: usize) -> usize {
    if process != crate::objects::CURRENT_PROCESS {
        return fail(ERROR_ACCESS_DENIED, 0);
    }
    VirtualQuery32(addr, out, len)
}

/// GetSystemInfo: the 36-byte x86 SYSTEM_INFO of a 32-bit process on a
/// 64-bit system (as GetSystemInfo reports under WoW64): x86 architecture,
/// the 2 GiB user range.
pub(super) extern "win64" fn GetSystemInfo32(out: *mut u8) {
    if out.is_null() {
        return;
    }
    let mut wide = [0u8; 48];
    crate::kernel32::GetSystemInfo(wide.as_mut_ptr());
    let count = u32::from_le_bytes(wide[32..36].try_into().unwrap());
    // SAFETY: the caller's 36-byte SYSTEM_INFO.
    unsafe {
        let p = out as u64;
        core::ptr::write_bytes(out, 0, 36);
        teb::put(p, 0, 0u16); // PROCESSOR_ARCHITECTURE_INTEL
        teb::put(p, 4, 4096u32);
        teb::put(p, 8, 0x1_0000u32);
        teb::put(p, 12, 0x7FFE_FFFFu32);
        teb::put(p, 16, if count >= 32 { u32::MAX } else { (1u32 << count) - 1 });
        teb::put(p, 20, count);
        teb::put(p, 24, 586u32); // PROCESSOR_INTEL_PENTIUM
        teb::put(p, 28, 0x1_0000u32);
        teb::put(p, 32, 6u16); // wProcessorLevel
    }
}

// ---- strings ------------------------------------------------------------------------------

/// CommandLineToArgvW: one LocalAlloc block of 4-byte pointers followed by
/// the strings, freed by the caller with LocalFree.
pub(super) extern "win64" fn CommandLineToArgvW32(cmdline: *const u16, count: *mut i32) -> u64 {
    let wide = crate::shell32::CommandLineToArgvW(cmdline, count);
    if wide == 0 {
        return 0;
    }
    // SAFETY: the count CommandLineToArgvW stored.
    let n = unsafe { *count }.max(0) as usize;
    let mut args: Vec<Vec<u16>> = Vec::with_capacity(n);
    for i in 0..n {
        // SAFETY: the array of `n` string pointers just returned.
        let s = unsafe { teb::get::<u64>(wide, 8 * i) } as *const u16;
        let mut v = Vec::new();
        let mut k = 0;
        // SAFETY: NUL-terminated strings of that array.
        while unsafe { *s.add(k) } != 0 {
            v.push(unsafe { *s.add(k) });
            k += 1;
        }
        v.push(0);
        args.push(v);
    }
    crate::kernel32::heap_free(wide);
    let table = 4 * n;
    let total = table + args.iter().map(|a| a.len() * 2).sum::<usize>();
    let Some(block) = crate::kernel32::heap_alloc(total, true) else { return fail(ERROR_NOT_ENOUGH_MEMORY, 0) };
    let mut at = block + table as u64;
    for (i, a) in args.iter().enumerate() {
        // SAFETY: the fresh block of `total` bytes.
        unsafe {
            teb::put(block, 4 * i, at as u32);
            core::ptr::copy_nonoverlapping(a.as_ptr(), at as *mut u16, a.len());
        }
        at += a.len() as u64 * 2;
    }
    block
}

/// ReportEventW: the string array holds 4-byte pointers.
#[allow(clippy::too_many_arguments)] // the Win32 signature
pub(super) extern "win64" fn ReportEventW32(
    h: u64,
    kind: u16,
    category: u16,
    id: u32,
    user: *const u8,
    count: u16,
    size: u32,
    strings: *const u32,
    data: *const u8,
) -> i32 {
    let wide: Vec<u64> = if strings.is_null() {
        Vec::new()
    } else {
        // SAFETY: the caller's array of `count` pointers.
        (0..count as usize).map(|i| unsafe { *strings.add(i) } as u64).collect()
    };
    let p = if strings.is_null() { core::ptr::null() } else { wide.as_ptr() };
    crate::eventlog::ReportEventW(h, kind, category, id, user, count, size, p, data)
}

// ---- Winsock ------------------------------------------------------------------------------

/// getaddrinfo: the result list is rebuilt with the 32-byte x86 ADDRINFOA
/// (flags, family, socktype, protocol, addrlen, canonname, addr, next),
/// each node followed by its address. freeaddrinfo32 frees it.
pub(super) extern "win64" fn getaddrinfo32(
    node: *const u8,
    service: *const u8,
    hints: *const u8,
    res: *mut u32,
) -> i32 {
    if res.is_null() {
        return 10014; // WSAEFAULT
    }
    let mut list = 0u64;
    let r = crate::ws2_32::getaddrinfo(node, service, hints, &mut list);
    if r != 0 {
        return r;
    }
    let (mut head, mut tail) = (0u32, 0u64);
    let mut p = list;
    while p != 0 {
        // SAFETY: a node of the list getaddrinfo built (64-bit layout).
        let (flags, family, socktype, protocol, addrlen, addr, next) = unsafe {
            (
                teb::get::<i32>(p, 0),
                teb::get::<i32>(p, 4),
                teb::get::<i32>(p, 8),
                teb::get::<i32>(p, 12),
                teb::get::<u64>(p, 16) as usize,
                teb::get::<u64>(p, 32),
                teb::get::<u64>(p, 40),
            )
        };
        let Some(block) = crate::kernel32::heap_alloc(32 + addrlen, true) else { break };
        // SAFETY: the fresh node and the source address of `addrlen` bytes.
        unsafe {
            teb::put(block, 0, flags);
            teb::put(block, 4, family);
            teb::put(block, 8, socktype);
            teb::put(block, 12, protocol);
            teb::put(block, 16, addrlen as u32);
            if addr != 0 {
                core::ptr::copy_nonoverlapping(addr as *const u8, (block + 32) as *mut u8, addrlen);
                teb::put(block, 24, (block + 32) as u32);
            }
            if tail != 0 {
                teb::put(tail, 28, block as u32);
            } else {
                head = block as u32;
            }
        }
        tail = block;
        p = next;
    }
    crate::ws2_32::freeaddrinfo(list);
    // SAFETY: the caller's out pointer.
    unsafe { *res = head };
    0
}

pub(super) extern "win64" fn freeaddrinfo32(p: u64) {
    let mut p = p as u32 as u64;
    while p != 0 {
        // SAFETY: a node made by getaddrinfo32 (ai_next at 28).
        let next = unsafe { teb::get::<u32>(p, 28) } as u64;
        crate::kernel32::heap_free(p);
        p = next;
    }
}

/// x86 WSABUF arrays (length, 4-byte pointer) as the 16-byte x64 ones.
fn wsabufs(bufs: *const u8, count: u32) -> Vec<u64> {
    let mut out = Vec::with_capacity(2 * count as usize);
    for i in 0..count as usize {
        // SAFETY: the caller's array of `count` 8-byte WSABUFs.
        let (len, p) = unsafe { (teb::get::<u32>(bufs as u64, 8 * i), teb::get::<u32>(bufs as u64, 8 * i + 4)) };
        out.push(len as u64);
        out.push(p as u64);
    }
    out
}

pub(super) extern "win64" fn WSARecv32(
    s: u64,
    bufs: *const u8,
    count: u32,
    got: *mut u32,
    f: *mut u32,
    ov: *mut u8,
    cr: u64,
) -> i32 {
    let b = wsabufs(bufs, count);
    crate::ws2_32::WSARecv(s, b.as_ptr() as *const u8, count, got, f, ov, cr)
}

pub(super) extern "win64" fn WSASend32(
    s: u64,
    bufs: *const u8,
    count: u32,
    sent: *mut u32,
    f: u32,
    ov: *mut u8,
    cr: u64,
) -> i32 {
    let b = wsabufs(bufs, count);
    crate::ws2_32::WSASend(s, b.as_ptr() as *const u8, count, sent, f, ov, cr)
}

#[allow(clippy::too_many_arguments)] // the Win32 signature
pub(super) extern "win64" fn WSARecvFrom32(
    s: u64,
    bufs: *const u8,
    count: u32,
    got: *mut u32,
    f: *mut u32,
    from: *mut u8,
    fromlen: *mut i32,
    ov: *mut u8,
    cr: u64,
) -> i32 {
    let b = wsabufs(bufs, count);
    crate::ws2_32::WSARecvFrom(s, b.as_ptr() as *const u8, count, got, f, from, fromlen, ov, cr)
}

#[allow(clippy::too_many_arguments)] // the Win32 signature
pub(super) extern "win64" fn WSASendTo32(
    s: u64,
    bufs: *const u8,
    count: u32,
    sent: *mut u32,
    f: u32,
    to: *const u8,
    tolen: i32,
    ov: *mut u8,
    cr: u64,
) -> i32 {
    let b = wsabufs(bufs, count);
    crate::ws2_32::WSASendTo(s, b.as_ptr() as *const u8, count, sent, f, to, tolen, ov, cr)
}

/// x86 fd_set { u32 count; u32 sockets[64] } as the x64 one (8-byte
/// SOCKETs), and back.
fn fd_set64(p: *mut u8) -> Option<[u64; 65]> {
    if p.is_null() {
        return None;
    }
    let mut out = [0u64; 65];
    // SAFETY: the caller's fd_set.
    unsafe {
        let n: u32 = teb::get(p as u64, 0);
        out[0] = n.min(64) as u64;
        for i in 0..n.min(64) as usize {
            out[1 + i] = teb::get::<u32>(p as u64, 4 + 4 * i) as i32 as i64 as u64;
        }
    }
    Some(out)
}

fn fd_set32(p: *mut u8, wide: &[u64; 65]) {
    // SAFETY: the caller's fd_set; the x64 copy's count (low word).
    unsafe {
        let n = (wide[0] as u32).min(64);
        teb::put(p as u64, 0, n);
        for i in 0..n as usize {
            teb::put(p as u64, 4 + 4 * i, wide[1 + i] as u32);
        }
    }
}

pub(super) extern "win64" fn select32(nfds: i32, rd: *mut u8, wr: *mut u8, ex: *mut u8, timeout: *const i32) -> i32 {
    let (mut r, mut w, mut e) = (fd_set64(rd), fd_set64(wr), fd_set64(ex));
    let p = |s: &mut Option<[u64; 65]>| s.as_mut().map_or(core::ptr::null_mut(), |a| a.as_mut_ptr() as *mut u8);
    let n = crate::ws2_32::select(nfds, p(&mut r), p(&mut w), p(&mut e), timeout);
    for (user, wide) in [(rd, &r), (wr, &w), (ex, &e)] {
        if let Some(a) = wide {
            fd_set32(user, a);
        }
    }
    n
}

pub(super) extern "win64" fn WSAFDIsSet32(s: u64, set: *const u8) -> i32 {
    match fd_set64(set as *mut u8) {
        Some(a) => crate::ws2_32::__WSAFDIsSet(s, a.as_ptr() as *const u8),
        None => 0,
    }
}

/// WSAStartup: the x86 WSADATA (400 bytes) keeps the strings before the
/// counts: wVersion, wHighVersion, szDescription[257], szSystemStatus[129],
/// iMaxSockets, iMaxUdpDg, lpVendorInfo.
pub(super) extern "win64" fn WSAStartup32(version: u16, data: *mut u8) -> i32 {
    let mut wide = [0u8; 408];
    let r = crate::ws2_32::WSAStartup(version, if data.is_null() { core::ptr::null_mut() } else { wide.as_mut_ptr() });
    if r == 0 && !data.is_null() {
        // SAFETY: the caller's 400-byte WSADATA.
        unsafe {
            core::ptr::write_bytes(data, 0, 400);
            core::ptr::copy_nonoverlapping(wide.as_ptr(), data, 4);
            core::ptr::copy_nonoverlapping(wide.as_ptr().add(16), data.add(4), 257 + 129);
            core::ptr::copy_nonoverlapping(wide.as_ptr().add(4), data.add(390), 4);
        }
    }
    r
}

// ---- x86 structured exception handling ---------------------------------------------------------

/// The 32-bit top-level filter (SetUnhandledExceptionFilter of a 32-bit
/// program); called as 32-bit code when no frame handles an exception.
static FILTER32: AtomicU32 = AtomicU32::new(0);

pub(super) extern "win64" fn SetUnhandledExceptionFilter32(f: u64) -> u64 {
    FILTER32.swap(f as u32, Ordering::SeqCst) as u64
}

const EXCEPTION_NONCONTINUABLE: u32 = 1;
const EXCEPTION_UNWINDING: u32 = 2;
const EXCEPTION_EXIT_UNWIND: u32 = 4;
const END_OF_CHAIN: u32 = u32::MAX;
/// EXCEPTION_RECORD (x86): code, flags, record, address, count, 15 args.
const RECORD32: usize = 80;
/// CONTEXT (x86).
const CONTEXT32: usize = 716;
const CONTEXT_I386_CONTROL: u32 = 0x0001_0001;
/// The MSVC thread-naming exception, which only a debugger handles.
const MS_VC_THREAD_NAME: u32 = 0x406D_1388;

/// Memory for an exception record and context that 32-bit code can address.
fn low_block(size: usize) -> Option<u64> {
    crate::kernel32::heap_alloc(size, true).filter(|&p| p + (size as u64) < 1 << 32)
}

fn exception_list(teb32: u32) -> u32 {
    // SAFETY: NT_TIB.ExceptionList of the calling thread's TEB32.
    unsafe { core::ptr::read_volatile(teb32 as u64 as *const u32) }
}

fn set_exception_list(teb32: u32, frame: u32) {
    // SAFETY: as above.
    unsafe { core::ptr::write_volatile(teb32 as u64 as *mut u32, frame) };
}

/// Calls the handler of every frame on the chain, innermost first, until
/// one continues execution (true) or the chain ends (false). A handler
/// that executes an __except block or a catch does not return here: it
/// unwinds (RtlUnwind) and resumes the program in that frame.
fn dispatch32(record: u64, context: u64) -> bool {
    let Some(teb32) = current_teb32() else { return false };
    if vectored32(record, context) {
        return true;
    }
    let mut frame = exception_list(teb32);
    while frame != END_OF_CHAIN && frame != 0 {
        // SAFETY: an EXCEPTION_REGISTRATION_RECORD on the 32-bit stack.
        let (next, handler) = unsafe { (teb::get::<u32>(frame as u64, 0), teb::get::<u32>(frame as u64, 4)) };
        // ExceptionContinueExecution 0, ExceptionContinueSearch 1.
        match call32(handler, &[record as u32, frame, context as u32, 0]) {
            0 => return true,
            _ => frame = next,
        }
    }
    false
}

/// Vectored handlers of 32-bit code (AddVectoredExceptionHandler), in
/// call order: (id, handler).
static VECTORED32: os_std::sync::Mutex<Vec<(u64, u32)>> = os_std::sync::Mutex::new(Vec::new());
static NEXT_VECTORED32: AtomicU64 = AtomicU64::new(1);

/// AddVectoredExceptionHandler for 32-bit code: the handler is called as
/// 32-bit code with an x86 EXCEPTION_POINTERS before the frame handlers.
/// Returns the registration (a nonzero id) that removes it again.
pub(super) extern "win64" fn AddVectoredExceptionHandler32(first: u32, handler: u64) -> u64 {
    if handler == 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // Ids stay below 2^31: the 32-bit caller keeps the low half.
    let id = NEXT_VECTORED32.fetch_add(1, Ordering::Relaxed) << 4;
    let mut list = VECTORED32.lock().unwrap();
    if first != 0 {
        list.insert(0, (id, handler as u32));
    } else {
        list.push((id, handler as u32));
    }
    id
}

pub(super) extern "win64" fn RemoveVectoredExceptionHandler32(id: u64) -> u32 {
    let mut list = VECTORED32.lock().unwrap();
    match list.iter().position(|e| e.0 == id as u32 as u64) {
        Some(at) => {
            list.remove(at);
            1
        }
        None => 0,
    }
}

/// Runs the vectored handlers; true when one returned
/// EXCEPTION_CONTINUE_EXECUTION (-1).
fn vectored32(record: u64, context: u64) -> bool {
    let handlers: Vec<u32> = VECTORED32.lock().unwrap().iter().map(|e| e.1).collect();
    if handlers.is_empty() {
        return false;
    }
    let Some(pointers) = low_block(8) else { return false };
    // SAFETY: the fresh EXCEPTION_POINTERS.
    unsafe {
        teb::put(pointers, 0, record as u32);
        teb::put(pointers, 4, context as u32);
    }
    let resumed = handlers.into_iter().any(|h| call32(h, &[pointers as u32]) as i32 == -1);
    crate::kernel32::heap_free(pointers);
    resumed
}

/// GetThreadContext for 32-bit code. Only the calling thread can be read
/// (FerNT cannot stop a running thread and read its registers); its x86
/// context then has the control registers of the call: EIP is the return
/// address, ESP the stack pointer after it, and the flat segments.
/// ContextFlags reports CONTEXT_CONTROL | CONTEXT_SEGMENTS: the gate does
/// not keep the integer registers.
pub(super) extern "win64" fn GetThreadContext32(thread: u64, ctx: u64) -> i32 {
    let own = thread == crate::objects::CURRENT_THREAD
        || matches!(crate::objects::get(thread), Some(crate::objects::Object::Thread(t)) if t.tid.load(Ordering::SeqCst) as u64 == os_sys::gettid());
    if ctx == 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    if !own {
        return fail(ERROR_NOT_SUPPORTED, 0);
    }
    let Some((esp, eip)) = super::caller_frame32() else { return fail(ERROR_INVALID_PARAMETER, 0) };
    let fs: u16;
    // SAFETY: reads the FS selector, which both modes share.
    unsafe { core::arch::asm!("mov {0:x}, fs", out(reg) fs) };
    let (cs, ds) = (fernt_abi::wow64::USER_CS32 as u32, fernt_abi::wow64::USER_DS as u32);
    // SAFETY: the caller's x86 CONTEXT (716 bytes).
    unsafe {
        teb::put(ctx, 0x8C, 0u32); // SegGs
        teb::put(ctx, 0x90, fs as u32); // SegFs
        teb::put(ctx, 0x94, ds); // SegEs
        teb::put(ctx, 0x98, ds); // SegDs
        teb::put(ctx, 0xB8, eip);
        teb::put(ctx, 0xBC, cs); // SegCs
        teb::put(ctx, 0xC0, fernt_abi::wow64::ENTRY_RFLAGS as u32); // EFlags
        teb::put(ctx, 0xC4, esp + 12); // after `ret 8`
        teb::put(ctx, 0xC8, ds); // SegSs
        teb::put(ctx, 0, 0x0001_0005u32);
    }
    1
}

/// RaiseException for 32-bit code: builds the x86 EXCEPTION_RECORD and
/// CONTEXT and dispatches to the frame-based handlers. Unhandled, the
/// 32-bit top-level filter runs and the process ends with the code.
pub(super) extern "win64" fn RaiseException32(code: u32, flags: u32, count: u32, args: *const u32) {
    if code == MS_VC_THREAD_NAME {
        return; // no debugger: the program's own __except ignores it
    }
    let (Some(record), Some(context)) = (low_block(RECORD32), low_block(CONTEXT32)) else {
        crate::kernel32::ExitProcess(code);
    };
    let n = count.min(15);
    let (esp, eip) = super::caller_frame32().unwrap_or((0, 0));
    // SAFETY: the fresh blocks; the caller's `count` arguments.
    unsafe {
        teb::put(record, 0, code);
        teb::put(record, 4, flags & EXCEPTION_NONCONTINUABLE);
        teb::put(record, 12, eip);
        teb::put(record, 16, n);
        for i in 0..n as usize {
            teb::put(record, 20 + 4 * i, *args.add(i));
        }
        teb::put(context, 0, CONTEXT_I386_CONTROL);
        teb::put(context, 0xB8, eip); // Eip
        teb::put(context, 0xC4, esp + 4); // Esp after the return
    }
    if dispatch32(record, context) && flags & EXCEPTION_NONCONTINUABLE == 0 {
        crate::kernel32::heap_free(record);
        crate::kernel32::heap_free(context);
        return;
    }
    let filter = FILTER32.load(Ordering::SeqCst);
    if filter != 0 {
        if let Some(pointers) = low_block(8) {
            // SAFETY: the fresh EXCEPTION_POINTERS.
            unsafe {
                teb::put(pointers, 0, record as u32);
                teb::put(pointers, 4, context as u32);
            }
            // EXCEPTION_CONTINUE_EXECUTION (-1) resumes the caller.
            if call32(filter, &[pointers as u32]) as i32 == -1 {
                return;
            }
        }
    }
    os_std::eprintln!("winrun: unhandled 32-bit exception {code:#x} raised at {eip:#x}");
    crate::kernel32::ExitProcess(code);
}

/// RtlUnwind for 32-bit code: calls the handlers of the frames above
/// `target` with EXCEPTION_UNWINDING, removes them from the chain and
/// returns to the caller (which continues at its `TargetIp` label). A null
/// target unwinds the whole chain (exit unwind).
pub(super) extern "win64" fn RtlUnwind32(target: u64, _ip: u64, record: u64, _value: u64) {
    let Some(teb32) = current_teb32() else { return };
    let target = target as u32;
    let own = if record as u32 == 0 { low_block(RECORD32) } else { None };
    let record = own.unwrap_or(record as u32 as u64);
    let flags = EXCEPTION_UNWINDING | if target == 0 { EXCEPTION_EXIT_UNWIND } else { 0 };
    // SAFETY: the caller's (or our fresh) EXCEPTION_RECORD.
    unsafe {
        if own.is_some() {
            teb::put(record, 0, 0xC000_0027u32); // STATUS_UNWIND
        }
        let old: u32 = teb::get(record, 4);
        teb::put(record, 4, old | flags);
    }
    let context = low_block(CONTEXT32).unwrap_or(0);
    let mut frame = exception_list(teb32);
    while frame != END_OF_CHAIN && frame != 0 && frame != target {
        // SAFETY: an EXCEPTION_REGISTRATION_RECORD on the 32-bit stack.
        let (next, handler) = unsafe { (teb::get::<u32>(frame as u64, 0), teb::get::<u32>(frame as u64, 4)) };
        call32(handler, &[record as u32, frame, context as u32, 0]);
        set_exception_list(teb32, next);
        frame = next;
    }
    if target == 0 {
        set_exception_list(teb32, END_OF_CHAIN);
    }
    if context != 0 {
        crate::kernel32::heap_free(context);
    }
    if let Some(p) = own {
        crate::kernel32::heap_free(p);
    }
}

// ---- host layout adapters for API-specific 32-bit structures ------------------------

/// RtlFirstEntrySList: x86 SLIST_HEADER holds the first entry in its low word.
pub(super) extern "win64" fn FirstEntrySList32(h: u64) -> u64 {
    slist(h).map_or(0, |a| (a.load(Ordering::Acquire) as u32) as u64)
}

/// Reads a NULL-terminated x86 array of 4-byte pointers as an x64 pointer array.
fn widen_ptr_array(ptr: u64) -> Vec<u64> {
    let mut out = Vec::new();
    if ptr == 0 {
        return out;
    }
    for i in 0..4096u64 {
        // SAFETY: the guest supplied a NUL-terminated pointer array.
        let p = unsafe { core::ptr::read_unaligned((ptr + 4 * i) as *const u32) } as u64;
        if p == 0 {
            break;
        }
        out.push(p);
    }
    out.push(0);
    out
}

/// ReportEventA: the strings argument is an array of 4-byte ANSI pointers.
#[allow(non_snake_case, clippy::too_many_arguments)]
pub(super) extern "win64" fn ReportEventA32(
    h: u64,
    kind: u16,
    category: u16,
    id: u32,
    user: u64,
    count: u16,
    size: u32,
    strings: u64,
    data: u64,
    orig: u64,
) -> i32 {
    let widened: Vec<u64> = if strings == 0 {
        Vec::new()
    } else {
        (0..count as usize)
            .map(|i| {
                // SAFETY: the caller's array of count 4-byte string pointers.
                (unsafe { core::ptr::read_unaligned((strings + 4 * i as u64) as *const u32) }) as u64
            })
            .collect()
    };
    let p = if strings == 0 { 0 } else { widened.as_ptr() as u64 };
    super::invoke_host(orig, &[h, kind as u64, category as u64, id as u64, user, count as u64, size as u64, p, data])
        as i32
}

/// wvsprintfW/A: format directly from the x86 variadic argument pointer.
pub(super) extern "win64" fn WvsprintfW32(out: u64, fmt: u64, args: u64) -> i32 {
    crate::user32::wsprintf32(true, out as u32, fmt as u32, args as u32 as *const u32)
}

pub(super) extern "win64" fn WvsprintfA32(out: u64, fmt: u64, args: u64) -> i32 {
    crate::user32::wsprintf32(false, out as u32, fmt as u32, args as u32 as *const u32)
}

/// PathFindOnPathW/A: dirs is an x86 NULL-terminated array of 4-byte string pointers.
pub(super) extern "win64" fn PathFindOnPathW32(file: u64, dirs: u64, orig: u64) -> i32 {
    let widened = widen_ptr_array(dirs);
    let p = if dirs == 0 { 0 } else { widened.as_ptr() as u64 };
    super::invoke_host(orig, &[file, p]) as i32
}

pub(super) extern "win64" fn PathFindOnPathA32(file: u64, dirs: u64, orig: u64) -> i32 {
    let widened = widen_ptr_array(dirs);
    let p = if dirs == 0 { 0 } else { widened.as_ptr() as u64 };
    super::invoke_host(orig, &[file, p]) as i32
}

/// HttpOpenRequestW/A: the accept argument is an x86 array of 4-byte string pointers.
#[allow(non_snake_case, clippy::too_many_arguments)]
pub(super) extern "win64" fn HttpOpenRequestW32(
    connect: u64,
    verb: u64,
    object: u64,
    version: u64,
    referrer: u64,
    accept: u64,
    flags: u32,
    context: u64,
    orig: u64,
) -> u64 {
    let widened = widen_ptr_array(accept);
    let p = if accept == 0 { 0 } else { widened.as_ptr() as u64 };
    super::invoke_host(orig, &[connect, verb, object, version, referrer, p, flags as u64, context])
}

#[allow(non_snake_case, clippy::too_many_arguments)]
pub(super) extern "win64" fn HttpOpenRequestA32(
    connect: u64,
    verb: u64,
    object: u64,
    version: u64,
    referrer: u64,
    accept: u64,
    flags: u32,
    context: u64,
    orig: u64,
) -> u64 {
    let widened = widen_ptr_array(accept);
    let p = if accept == 0 { 0 } else { widened.as_ptr() as u64 };
    super::invoke_host(orig, &[connect, verb, object, version, referrer, p, flags as u64, context])
}

fn widen_handle_list(count: u32, handles: u64) -> (Vec<u64>, u64) {
    if count == 0 || handles == 0 {
        return (Vec::new(), handles);
    }
    let mut out = Vec::with_capacity(count as usize);
    for i in 0..count as usize {
        // SAFETY: the caller's array of count 4-byte handles.
        let h = unsafe { core::ptr::read_unaligned((handles + 4 * i as u64) as *const u32) };
        out.push((h as i32) as i64 as u64);
    }
    let p = out.as_ptr() as u64;
    (out, p)
}

/// CoWaitForMultipleHandles/Objects: the handles array is an x86 handle array.
#[allow(non_snake_case)]
pub(super) extern "win64" fn CoWaitForMultipleHandles32(
    flags: u32,
    timeout: u32,
    count: u32,
    handles: u64,
    index_out: u64,
    orig: u64,
) -> u32 {
    let (wide, p) = widen_handle_list(count, handles);
    let _ = &wide;
    super::invoke_host(orig, &[flags as u64, timeout as u64, count as u64, p, index_out]) as u32
}

#[allow(non_snake_case)]
pub(super) extern "win64" fn CoWaitForMultipleObjects32(
    flags: u32,
    timeout: u32,
    count: u32,
    handles: u64,
    index_out: u64,
    orig: u64,
) -> u32 {
    let (wide, p) = widen_handle_list(count, handles);
    let _ = &wide;
    super::invoke_host(orig, &[flags as u64, timeout as u64, count as u64, p, index_out]) as u32
}

/// GetWriteWatch: addresses is an x86 array of 4-byte page addresses.
#[allow(non_snake_case)]
pub(super) extern "win64" fn GetWriteWatch32(
    flags: u32,
    base: u64,
    size: usize,
    addresses: u64,
    count: u64,
    granularity: u64,
    orig: u64,
) -> u32 {
    if count == 0 {
        return super::invoke_host(orig, &[flags as u64, base, size as u64, addresses, count, granularity]) as u32;
    }
    // SAFETY: count points at the OutWide temporary initialized from the guest.
    let cap = unsafe { core::ptr::read_unaligned(count as *const u64) } as usize;
    let mut wide = if addresses != 0 { alloc::vec![0u64; cap] } else { Vec::new() };
    let a_ptr = if addresses != 0 { wide.as_mut_ptr() as u64 } else { 0 };
    let r = super::invoke_host(orig, &[flags as u64, base, size as u64, a_ptr, count, granularity]) as u32;
    if r == 0 && addresses != 0 {
        // SAFETY: count points at the OutWide temporary; the host wrote up to cap entries.
        let n = (unsafe { core::ptr::read_unaligned(count as *const u64) } as usize).min(cap);
        for i in 0..n {
            // SAFETY: the caller's array of cap 4-byte addresses.
            unsafe { core::ptr::write_unaligned((addresses + 4 * i as u64) as *mut u32, wide[i] as u32) };
        }
    }
    r
}

/// NtWaitForMultipleObjects/ZwWaitForMultipleObjects: x86 handle array.
pub(super) extern "win64" fn NtWaitForMultipleObjects32(
    count: u32,
    handles: u64,
    wait_type: u32,
    alertable: u8,
    timeout: u64,
    orig: u64,
) -> u32 {
    let (wide, p) = widen_handle_list(count, handles);
    let _ = &wide;
    super::invoke_host(orig, &[count as u64, p, wait_type as u64, alertable as u64, timeout]) as u32
}

/// WSAWaitForMultipleEvents: the events array is an x86 handle array.
pub(super) extern "win64" fn WSAWaitForMultipleEvents32(
    n: u32,
    events: u64,
    all: i32,
    ms: u32,
    alertable: i32,
    orig: u64,
) -> u32 {
    let (wide, p) = widen_handle_list(n, events);
    let _ = &wide;
    super::invoke_host(orig, &[n as u64, p, all as i64 as u64, ms as u64, alertable as i64 as u64]) as u32
}

/// SHGetStockIconInfo: SHSTOCKICONINFO is 544 bytes on x64 (hIcon at 8,
/// indices at 16/20, path at 24) and 536 bytes on x86 (hIcon at 4,
/// indices at 8/12, path at 16).
pub(super) extern "win64" fn SHGetStockIconInfo32(id: i32, flags: u32, info: u64, orig: u64) -> u32 {
    const E_INVALIDARG: u32 = 0x8007_0057;
    const X86_SIZE: u32 = 536;
    const X64_SIZE: u32 = 544;
    if info == 0 {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's SHSTOCKICONINFO starts with cbSize.
    if unsafe { core::ptr::read_unaligned(info as *const u32) } != X86_SIZE {
        return E_INVALIDARG;
    }
    let mut wide = [0u8; X64_SIZE as usize];
    wide[..4].copy_from_slice(&X64_SIZE.to_le_bytes());
    let r = super::invoke_host(orig, &[id as i64 as u64, flags as u64, wide.as_mut_ptr() as u64]) as u32;
    if r == 0 {
        // SAFETY: the caller's 536-byte SHSTOCKICONINFO.
        unsafe {
            core::ptr::write_unaligned(info as *mut u32, X86_SIZE);
            let hicon = u32::from_le_bytes(wide[8..12].try_into().unwrap());
            core::ptr::write_unaligned((info + 4) as *mut u32, hicon);
            let sys = i32::from_le_bytes(wide[16..20].try_into().unwrap());
            core::ptr::write_unaligned((info + 8) as *mut i32, sys);
            let icon = i32::from_le_bytes(wide[20..24].try_into().unwrap());
            core::ptr::write_unaligned((info + 12) as *mut i32, icon);
            core::ptr::copy_nonoverlapping(wide[24..].as_ptr(), (info + 16) as *mut u8, 520);
        }
    }
    r
}

/// GetMenuBarInfo: guest MENUBARINFO is 36 bytes (hMenu at 20, hwndMenu
/// at 24, flags at 28/32); host uses 48 bytes (hMenu at 24, hwndMenu at
/// 32, flags at 40/44).
#[allow(non_snake_case)]
pub(super) extern "win64" fn GetMenuBarInfo32(hwnd: u64, id_object: i32, id_item: i32, mbi: u64, orig: u64) -> i32 {
    if mbi == 0 {
        return super::invoke_host(orig, &[hwnd, id_object as i64 as u64, id_item as i64 as u64, 0]) as i32;
    }
    // SAFETY: the caller's MENUBARINFO starts with cbSize.
    let cb = unsafe { core::ptr::read_unaligned(mbi as *const u32) };
    if cb < 36 {
        return super::invoke_host(orig, &[hwnd, id_object as i64 as u64, id_item as i64 as u64, mbi]) as i32;
    }
    let mut wide = [0u8; 48];
    wide[0..4].copy_from_slice(&48u32.to_le_bytes());
    let r = super::invoke_host(orig, &[hwnd, id_object as i64 as u64, id_item as i64 as u64, wide.as_mut_ptr() as u64])
        as i32;
    if r != 0 {
        let rd32 = |off: usize| u32::from_le_bytes(wide[off..off + 4].try_into().unwrap());
        // SAFETY: the caller's MENUBARINFO has at least 36 bytes (cbSize).
        unsafe {
            core::ptr::copy_nonoverlapping(wide.as_ptr().add(4), (mbi + 4) as *mut u8, 16);
            core::ptr::write_unaligned((mbi + 20) as *mut u32, rd32(24));
            core::ptr::write_unaligned((mbi + 24) as *mut u32, rd32(32));
            core::ptr::write_unaligned((mbi + 28) as *mut u32, rd32(40));
            core::ptr::write_unaligned((mbi + 32) as *mut u32, rd32(44));
        }
    }
    r
}

// ---- URL_COMPONENTS / INTERNET_BUFFERS (WinINet) ------------------------------------

/// x86 URL_COMPONENTS(W/A) is 60 bytes with 4-byte pointers; the host's
/// x64 layout is 104 bytes with 8-byte pointers.
fn url_components32_to64(src: u64) -> [u8; 104] {
    let mut b = [0u8; 104];
    b[0..4].copy_from_slice(&104u32.to_le_bytes());
    let rd32 = |o: u64| unsafe { teb::get::<u32>(src, o as usize) };
    let mut put32 = |dst: usize, v: u32| b[dst..dst + 4].copy_from_slice(&v.to_le_bytes());
    put32(16, rd32(8)); // dwSchemeLength
    put32(20, rd32(12)); // nScheme
    put32(32, rd32(20)); // dwHostNameLength
    put32(36, rd32(24)); // nPort
    put32(48, rd32(32)); // dwUserNameLength
    put32(64, rd32(40)); // dwPasswordLength
    put32(80, rd32(48)); // dwUrlPathLength
    put32(96, rd32(56)); // dwExtraInfoLength
    for (dst, src_off) in [(8usize, 4u64), (24, 16), (40, 28), (56, 36), (72, 44), (88, 52)] {
        let p = rd32(src_off) as u64;
        b[dst..dst + 8].copy_from_slice(&p.to_le_bytes());
    }
    b
}

fn url_components64_to32(dst: u64, src: &[u8]) {
    let rd32 = |o: usize| u32::from_le_bytes(src[o..o + 4].try_into().unwrap());
    let rd64 = |o: usize| u64::from_le_bytes(src[o..o + 8].try_into().unwrap()) as u32;
    // SAFETY: caller's 60-byte URL_COMPONENTS.
    unsafe {
        for (s, d) in [(8usize, 4usize), (24, 16), (40, 28), (56, 36), (72, 44), (88, 52)] {
            teb::put(dst, d, rd64(s));
        }
        for (s, d) in [(16usize, 8usize), (20, 12), (32, 20), (36, 24), (48, 32), (64, 40), (80, 48), (96, 56)] {
            teb::put(dst, d, rd32(s));
        }
    }
}

pub(super) extern "win64" fn InternetCrackUrlW32(url: u64, len: u32, flags: u32, out: u64, orig: u64) -> i32 {
    if out == 0 {
        return invoke_host(orig, &[url, len as u64, flags as u64, 0]) as i32;
    }
    let mut wide = url_components32_to64(out);
    let r = invoke_host(orig, &[url, len as u64, flags as u64, wide.as_mut_ptr() as u64]) as i32;
    if r != 0 {
        url_components64_to32(out, &wide);
    }
    r
}

pub(super) extern "win64" fn InternetCrackUrlA32(url: u64, len: u32, flags: u32, out: u64, orig: u64) -> i32 {
    if out == 0 {
        return invoke_host(orig, &[url, len as u64, flags as u64, 0]) as i32;
    }
    let mut wide = url_components32_to64(out);
    let r = invoke_host(orig, &[url, len as u64, flags as u64, wide.as_mut_ptr() as u64]) as i32;
    if r != 0 {
        url_components64_to32(out, &wide);
    }
    r
}

/// x86 INTERNET_BUFFERS is 40 bytes with 4-byte pointers; x64 is 56.
fn internet_buffers32_to64(src: u64) -> [u8; 56] {
    let mut b = [0u8; 56];
    b[0..4].copy_from_slice(&56u32.to_le_bytes());
    let rd32 = |o: u64| unsafe { teb::get::<u32>(src, o as usize) };
    for (src_off, dst) in [(12u64, 24usize), (16, 28), (24, 40), (28, 44), (32, 48), (36, 52)] {
        b[dst..dst + 4].copy_from_slice(&rd32(src_off).to_le_bytes());
    }
    for (src_off, dst) in [(4u64, 8usize), (8, 16), (20, 32)] {
        let p = rd32(src_off) as u64;
        b[dst..dst + 8].copy_from_slice(&p.to_le_bytes());
    }
    b
}

fn internet_buffers64_to32(dst: u64, src: &[u8]) {
    let rd32 = |o: usize| u32::from_le_bytes(src[o..o + 4].try_into().unwrap());
    let rd64 = |o: usize| u64::from_le_bytes(src[o..o + 8].try_into().unwrap()) as u32;
    // SAFETY: caller's 40-byte INTERNET_BUFFERS.
    unsafe {
        for (s, d) in [(8usize, 4usize), (16, 8), (32, 20)] {
            teb::put(dst, d, rd64(s));
        }
        for (s, d) in [(24usize, 12usize), (28, 16), (40, 24), (44, 28), (48, 32), (52, 36)] {
            teb::put(dst, d, rd32(s));
        }
    }
}

pub(super) extern "win64" fn HttpSendRequestExW32(
    h: u64,
    buffers: u64,
    out: u64,
    flags: u32,
    context: u64,
    orig: u64,
) -> i32 {
    if buffers == 0 {
        return invoke_host(orig, &[h, 0, out, flags as u64, context]) as i32;
    }
    let mut wide = internet_buffers32_to64(buffers);
    invoke_host(orig, &[h, wide.as_mut_ptr() as u64, out, flags as u64, context]) as i32
}

pub(super) extern "win64" fn HttpSendRequestExA32(
    h: u64,
    buffers: u64,
    out: u64,
    flags: u32,
    context: u64,
    orig: u64,
) -> i32 {
    if buffers == 0 {
        return invoke_host(orig, &[h, 0, out, flags as u64, context]) as i32;
    }
    let mut wide = internet_buffers32_to64(buffers);
    invoke_host(orig, &[h, wide.as_mut_ptr() as u64, out, flags as u64, context]) as i32
}

pub(super) extern "win64" fn InternetReadFileExW32(h: u64, buffers: u64, flags: u32, context: u64, orig: u64) -> i32 {
    if buffers == 0 {
        return invoke_host(orig, &[h, 0, flags as u64, context]) as i32;
    }
    let mut wide = internet_buffers32_to64(buffers);
    let r = invoke_host(orig, &[h, wide.as_mut_ptr() as u64, flags as u64, context]) as i32;
    if r != 0 {
        internet_buffers64_to32(buffers, &wide);
    }
    r
}

pub(super) extern "win64" fn InternetReadFileExA32(h: u64, buffers: u64, flags: u32, context: u64, orig: u64) -> i32 {
    InternetReadFileExW32(h, buffers, flags, context, orig)
}

// ---- DATA_BLOB (DPAPI) ---------------------------------------------------------------

fn data_blob32_to64(src: u64) -> [u8; 16] {
    let mut b = [0u8; 16];
    // SAFETY: caller's x86 DATA_BLOB (8 bytes).
    let (len, data) = unsafe { (teb::get::<u32>(src, 0), teb::get::<u32>(src, 4) as u64) };
    b[0..4].copy_from_slice(&len.to_le_bytes());
    b[8..16].copy_from_slice(&data.to_le_bytes());
    b
}

fn data_blob64_to32(dst: u64, src: &[u8]) {
    let len = u32::from_le_bytes(src[0..4].try_into().unwrap());
    let data = u64::from_le_bytes(src[8..16].try_into().unwrap()) as u32;
    // SAFETY: caller's x86 DATA_BLOB.
    unsafe {
        teb::put(dst, 0, len);
        teb::put(dst, 4, data);
    }
}

pub(super) extern "win64" fn CryptProtectData32(
    input: u64,
    desc: u64,
    entropy: u64,
    reserved: u64,
    prompt: u64,
    flags: u32,
    out: u64,
    orig: u64,
) -> i32 {
    if input == 0 || out == 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let mut inb = data_blob32_to64(input);
    let mut entb = if entropy != 0 { Some(data_blob32_to64(entropy)) } else { None };
    let entp = entb.as_mut().map_or(0, |b| b.as_mut_ptr() as u64);
    let mut outb = [0u8; 16];
    let r = invoke_host(
        orig,
        &[inb.as_mut_ptr() as u64, desc, entp, reserved, prompt, flags as u64, outb.as_mut_ptr() as u64],
    ) as i32;
    if r != 0 {
        data_blob64_to32(out, &outb);
    }
    r
}

pub(super) extern "win64" fn CryptUnprotectData32(
    input: u64,
    desc: u64,
    entropy: u64,
    reserved: u64,
    prompt: u64,
    flags: u32,
    out: u64,
    orig: u64,
) -> i32 {
    if input == 0 || out == 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let mut inb = data_blob32_to64(input);
    let mut entb = if entropy != 0 { Some(data_blob32_to64(entropy)) } else { None };
    let entp = entb.as_mut().map_or(0, |b| b.as_mut_ptr() as u64);
    let mut outb = [0u8; 16];
    let mut wide_desc = 0u64;
    let desc_arg = if desc != 0 { &mut wide_desc as *mut u64 as u64 } else { 0 };
    let r = invoke_host(
        orig,
        &[inb.as_mut_ptr() as u64, desc_arg, entp, reserved, prompt, flags as u64, outb.as_mut_ptr() as u64],
    ) as i32;
    if r != 0 {
        data_blob64_to32(out, &outb);
        if desc != 0 {
            // SAFETY: caller's x86 LPWSTR out slot.
            unsafe { teb::put(desc, 0, wide_desc as u32) };
        }
    }
    r
}

// ---- ADDRINFOW (x86 32-byte nodes) ---------------------------------------------------

fn wide_z_len(p: u64) -> usize {
    if p == 0 {
        return 0;
    }
    let mut n = 0usize;
    // SAFETY: caller's NUL-terminated UTF-16 string.
    while unsafe { teb::get::<u16>(p, 2 * n) } != 0 {
        n += 1;
        if n >= 4096 {
            break;
        }
    }
    n + 1
}

fn free_wide_list(mut p: u64) {
    while p != 0 {
        // SAFETY: node made by GetAddrInfoW32 (ai_next at 28).
        let next = unsafe { teb::get::<u32>(p, 28) } as u64;
        crate::kernel32::heap_free(p);
        p = next;
    }
}

pub(super) extern "win64" fn GetAddrInfoW32(node: u64, service: u64, hints: u64, res: u64, orig: u64) -> i32 {
    if res == 0 {
        return 10014; // WSAEFAULT
    }
    let mut list = 0u64;
    let r = invoke_host(orig, &[node, service, hints, &mut list as *mut u64 as u64]) as i32;
    if r != 0 {
        return r;
    }
    let (mut head, mut tail) = (0u32, 0u64);
    let mut p = list;
    while p != 0 {
        // SAFETY: an x64 ADDRINFOW node (flags..next at 0..40).
        let (flags, family, socktype, proto, addrlen, canon, addr, next) = unsafe {
            (
                teb::get::<i32>(p, 0),
                teb::get::<i32>(p, 4),
                teb::get::<i32>(p, 8),
                teb::get::<i32>(p, 12),
                teb::get::<u64>(p, 16) as usize,
                teb::get::<u64>(p, 24),
                teb::get::<u64>(p, 32),
                teb::get::<u64>(p, 40),
            )
        };
        let canon_units = wide_z_len(canon);
        let total = 32 + addrlen + canon_units * 2;
        let Some(block) = crate::kernel32::heap_alloc(total, true) else {
            free_wide_list(head as u64);
            crate::ws2_32::freeaddrinfo(list);
            return 10055; // WSAENOBUFS
        };
        // SAFETY: fresh 32 + addrlen + canon bytes; source fields are valid.
        unsafe {
            teb::put(block, 0, flags);
            teb::put(block, 4, family);
            teb::put(block, 8, socktype);
            teb::put(block, 12, proto);
            teb::put(block, 16, addrlen as u32);
            if addrlen > 0 && addr != 0 {
                core::ptr::copy_nonoverlapping(addr as *const u8, (block + 32) as *mut u8, addrlen);
                teb::put(block, 24, (block + 32) as u32);
            }
            if canon_units > 1 {
                let at = (block + 32 + addrlen as u64) as *mut u16;
                core::ptr::copy_nonoverlapping(canon as *const u16, at, canon_units);
                teb::put(block, 20, at as u32);
            }
            if tail != 0 {
                teb::put(tail, 28, block as u32);
            } else {
                head = block as u32;
            }
        }
        tail = block;
        p = next;
    }
    crate::ws2_32::freeaddrinfo(list);
    if head == 0 {
        return 11001; // WSAHOST_NOT_FOUND
    }
    // SAFETY: caller's ADDRINFOW** out slot.
    unsafe { teb::put(res, 0, head) };
    0
}

pub(super) extern "win64" fn FreeAddrInfoW32(p: u64) {
    free_wide_list(p as u32 as u64);
}
