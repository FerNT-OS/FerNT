//! dbghelp: symbol handling for this process from what its modules carry.
//!
//! FerNT has no PDB reader, so symbols are the modules' exports, the way
//! dbghelp reports them for a module without debug information
//! (SymExport): an address resolves to the nearest export at or below it
//! in the module containing it, with the displacement. Built-in modules'
//! exports are winrun functions and resolve only at their exact address.
//! There is no source line information. Only the calling process can be
//! inspected (FerNT gives no access to other processes' memory).
#![allow(non_snake_case)]
use crate::{
    error::*,
    kernel32::{self, fail},
    loader::{self, ModuleInfo},
    objects::{self, Object},
    path,
};
use alloc::{collections::BTreeMap, string::String, vec::Vec};
use os_std::sync::Mutex;

const ERROR_INVALID_ADDRESS: u32 = 487;
const SYMOPT_UNDNAME: u32 = 0x2;
const SYMOPT_DEFERRED_LOADS: u32 = 0x4;
const SYM_EXPORT: u32 = 4;
const SYMFLAG_EXPORT: u32 = 0x200;
const SYM_TAG_PUBLIC_SYMBOL: u32 = 10;
const IMAGE_FILE_MACHINE_AMD64: u32 = 0x8664;

static OPTIONS: Mutex<u32> = Mutex::new(SYMOPT_UNDNAME | SYMOPT_DEFERRED_LOADS);
/// Initialised sessions by process handle: the modules loaded into each
/// (name, base).
static SESSIONS: Mutex<BTreeMap<u64, Vec<(String, u64)>>> = Mutex::new(BTreeMap::new());
/// The symbol search path of each session. With no PDB reader nothing is
/// searched for; the path is kept so it reads back.
static SEARCH_PATHS: Mutex<BTreeMap<u64, Vec<u16>>> = Mutex::new(BTreeMap::new());

/// Whether `h` is the calling process.
fn this_process(h: u64) -> bool {
    h == objects::CURRENT_PROCESS || matches!(objects::get(h), Some(Object::Process(p)) if p.pid == kernel32::pid())
}

/// A session's search path: the one given, else the current directory
/// and the _NT_SYMBOL_PATH and _NT_ALT_SYMBOL_PATH variables, as dbghelp
/// builds it.
fn initial_search(search: Option<String>) -> Vec<u16> {
    let path = search.unwrap_or_else(|| {
        let mut p = String::from(".");
        for v in ["_NT_SYMBOL_PATH", "_NT_ALT_SYMBOL_PATH"] {
            if let Ok(x) = os_std::env::var(v) {
                p.push(';');
                p.push_str(&x);
            }
        }
        p
    });
    path.encode_utf16().collect()
}

fn initialize(h: u64, search: Option<String>, invade: i32) -> i32 {
    if !this_process(h) {
        return fail(ERROR_ACCESS_DENIED, 0);
    }
    let mut s = SESSIONS.lock().unwrap();
    if s.contains_key(&h) {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let modules =
        if invade != 0 { loader::modules().into_iter().map(|m| (m.name, m.base)).collect() } else { Vec::new() };
    s.insert(h, modules);
    SEARCH_PATHS.lock().unwrap().insert(h, initial_search(search));
    1
}

extern "win64" fn SymInitializeW(h: u64, search: *const u16, invade: i32) -> i32 {
    // SAFETY: NULL or the caller's NUL-terminated path.
    initialize(h, unsafe { path::wide_to_string(search) }, invade)
}

extern "win64" fn SymInitialize(h: u64, search: *const u8, invade: i32) -> i32 {
    // SAFETY: as above.
    initialize(h, unsafe { path::ansi_to_string(search) }, invade)
}

extern "win64" fn SymCleanup(h: u64) -> i32 {
    SEARCH_PATHS.lock().unwrap().remove(&h);
    match SESSIONS.lock().unwrap().remove(&h) {
        Some(_) => 1,
        None => fail(ERROR_INVALID_HANDLE, 0),
    }
}

extern "win64" fn SymSetSearchPathW(h: u64, search: *const u16) -> i32 {
    // SAFETY: NULL or the caller's NUL-terminated path.
    let path = unsafe { path::wide_to_string(search) };
    match SEARCH_PATHS.lock().unwrap().get_mut(&h) {
        Some(p) => {
            *p = initial_search(path);
            1
        }
        None => fail(ERROR_INVALID_HANDLE, 0),
    }
}

extern "win64" fn SymGetSearchPathW(h: u64, out: *mut u16, len: u32) -> i32 {
    let paths = SEARCH_PATHS.lock().unwrap();
    let Some(p) = paths.get(&h) else { return fail(ERROR_INVALID_HANDLE, 0) };
    if out.is_null() || p.len() >= len as usize {
        return fail(ERROR_INSUFFICIENT_BUFFER, 0);
    }
    // SAFETY: the caller's buffer of `len` units.
    unsafe {
        core::ptr::copy_nonoverlapping(p.as_ptr(), out, p.len());
        *out.add(p.len()) = 0;
    }
    1
}

/// The RUNTIME_FUNCTION of the code at `addr` in this process.
extern "win64" fn SymFunctionTableAccess64(h: u64, addr: u64) -> u64 {
    if !this_process(h) {
        return fail(ERROR_ACCESS_DENIED, 0);
    }
    crate::unwind::lookup(addr).map_or_else(|| fail(ERROR_MOD_NOT_FOUND, 0), |(e, _)| e)
}

/// The base of the module containing `addr`: one of the session's, else
/// any image loaded in this process.
extern "win64" fn SymGetModuleBase64(h: u64, addr: u64) -> u64 {
    if !this_process(h) {
        return fail(ERROR_ACCESS_DENIED, 0);
    }
    match module_at(h, addr) {
        Ok(m) => m.base,
        Err(_) => loader::image_containing(addr).map_or_else(|| fail(ERROR_MOD_NOT_FOUND, 0), |(b, _)| b),
    }
}

// CONTEXT (x64) fields StackWalk64 reads and moves.
const CTX_RSP: usize = 0x98;
const CTX_RIP: usize = 0xF8;
const CONTEXT_SIZE: usize = 0x4D0;

/// Whether 8 bytes at `addr` can be read.
fn readable(addr: u64) -> bool {
    addr != 0
        && crate::mem::virtual_query(addr)
            .is_some_and(|i| i.state == crate::mem::MEM_COMMIT && i.protect & 0x101 == 0 && addr + 8 <= i.base + i.size)
}

/// Unwinds `ctx` one frame: through the function's unwind data, or, for
/// a leaf function without any, by popping the return address.
fn unwind_frame(ctx: u64) -> bool {
    // SAFETY: the caller's CONTEXT.
    let (rip, rsp): (u64, u64) = unsafe { (crate::teb::get(ctx, CTX_RIP), crate::teb::get(ctx, CTX_RSP)) };
    if rip == 0 || !readable(rsp) {
        return false;
    }
    match crate::unwind::lookup(rip) {
        Some((entry, base)) => {
            let (mut data, mut frame) = (0u64, 0u64);
            crate::unwind::virtual_unwind(0, base, rip, entry, ctx, &mut data, &mut frame, 0);
        }
        // SAFETY: a readable stack slot; the caller's CONTEXT.
        None => unsafe {
            crate::teb::put(ctx, CTX_RIP, crate::teb::get::<u64>(rsp, 0));
            crate::teb::put(ctx, CTX_RSP, rsp + 8);
        },
    }
    true
}

/// STACKFRAME64: AddrPC, AddrReturn, AddrFrame, AddrStack (ADDRESS64:
/// offset, segment, mode), AddrBStore, FuncTableEntry, Params[4], Far,
/// Virtual, Reserved[3], KdHelp.
const SF_PC: usize = 0;
const SF_RETURN: usize = 16;
const SF_FRAME: usize = 32;
const SF_STACK: usize = 48;
const SF_FUNCTION: usize = 80;
const SF_PARAMS: usize = 88;
const SF_VIRTUAL: usize = 124;
const SF_RESERVED: usize = 128;
const ADDR_MODE_FLAT: u32 = 3;

/// StackWalk64 for x64 code of this process, from the CONTEXT given (which
/// it moves up a frame per call, as dbghelp does). The first call reports
/// the frame the context is in; each later one the caller's. Memory is
/// read directly (only this process can be inspected), so the read,
/// function-table, module-base and address-translation routines are not
/// needed.
#[allow(clippy::too_many_arguments)]
extern "win64" fn StackWalk64(
    machine: u32,
    process: u64,
    _thread: u64,
    frame: u64,
    ctx: u64,
    _read: u64,
    _table: u64,
    _base: u64,
    _translate: u64,
) -> i32 {
    if machine != IMAGE_FILE_MACHINE_AMD64 || frame == 0 || ctx == 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    if !this_process(process) {
        return fail(ERROR_ACCESS_DENIED, 0);
    }
    use crate::teb::{get, put};
    // SAFETY: the caller's STACKFRAME64 and CONTEXT.
    unsafe {
        // Reserved[0] marks a walk under way.
        let started: u64 = get(frame, SF_RESERVED);
        if started == 0 {
            let pc: u64 = get(frame, SF_PC);
            if pc != 0 {
                put(ctx, CTX_RIP, pc);
            }
        } else if !unwind_frame(ctx) {
            return 0;
        }
        let (rip, rsp): (u64, u64) = (get(ctx, CTX_RIP), get(ctx, CTX_RSP));
        if rip == 0 {
            return 0;
        }
        // The return address: where the frame above resumes.
        // CONTEXT is 16-byte aligned (its XMM registers).
        #[repr(C, align(16))]
        struct Context([u8; CONTEXT_SIZE]);
        let mut above = Context([0u8; CONTEXT_SIZE]);
        core::ptr::copy_nonoverlapping(ctx as *const u8, above.0.as_mut_ptr(), CONTEXT_SIZE);
        let ret =
            if unwind_frame(above.0.as_mut_ptr() as u64) { get::<u64>(above.0.as_ptr() as u64, CTX_RIP) } else { 0 };
        for (at, v) in [
            (SF_PC, rip),
            (SF_RETURN, ret),
            (SF_FRAME, if started == 0 && get::<u64>(frame, SF_FRAME) != 0 { get(frame, SF_FRAME) } else { rsp }),
            (SF_STACK, rsp),
        ] {
            put(frame, at, v);
            put(frame, at + 8, 0u16);
            put(frame, at + 12, ADDR_MODE_FLAT);
        }
        put(frame, SF_FUNCTION, crate::unwind::lookup(rip).map_or(0, |(e, _)| e));
        // The four argument home slots of the frame's caller.
        let caller_rsp: u64 = get(above.0.as_ptr() as u64, CTX_RSP);
        for i in 0..4u64 {
            let slot = caller_rsp + 8 * i;
            put(frame, SF_PARAMS + 8 * i as usize, if readable(slot) { get::<u64>(slot, 0) } else { 0 });
        }
        put(frame, SF_VIRTUAL, 1u32);
        put(frame, SF_RESERVED, 1u64);
    }
    1
}

extern "win64" fn SymSetOptions(options: u32) -> u32 {
    *OPTIONS.lock().unwrap() = options;
    options
}

extern "win64" fn SymGetOptions() -> u32 {
    *OPTIONS.lock().unwrap()
}

/// The loaded module containing `addr`, among a session's modules.
fn module_at(h: u64, addr: u64) -> Result<ModuleInfo, u32> {
    let s = SESSIONS.lock().unwrap();
    let Some(list) = s.get(&h) else { return Err(ERROR_INVALID_HANDLE) };
    let list = list.clone();
    drop(s);
    loader::modules()
        .into_iter()
        .find(|m| {
            list.iter().any(|(n, b)| *n == m.name && *b == m.base)
                && (addr >= m.base && addr < m.base + m.size || m.symbols.iter().any(|s| s.0 == addr))
        })
        .ok_or(ERROR_MOD_NOT_FOUND)
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn SymLoadModule64(
    h: u64,
    _file: u64,
    image: *const u8,
    module: *const u8,
    base: u64,
    _size: u32,
) -> u64 {
    // SAFETY: NULL or NUL-terminated names.
    let (image, module) = unsafe { (path::ansi_to_string(image), path::ansi_to_string(module)) };
    let wanted =
        module.or(image).map(|n| String::from(n.rsplit(['\\', '/']).next().unwrap_or(&n)).to_ascii_lowercase());
    let found = loader::modules().into_iter().find(|m| {
        (base != 0 && m.base == base)
            || (base == 0 && wanted.as_deref().is_some_and(|w| m.name == w || m.name.strip_suffix(".dll") == Some(w)))
    });
    let Some(m) = found else { return fail(ERROR_MOD_NOT_FOUND, 0) };
    let mut s = SESSIONS.lock().unwrap();
    let Some(list) = s.get_mut(&h) else { return fail(ERROR_INVALID_HANDLE, 0) };
    if list.iter().any(|(n, b)| *n == m.name && *b == m.base) {
        return fail(ERROR_SUCCESS, 0); // already loaded
    }
    list.push((m.name, m.base));
    m.base
}

/// Copies `s` into a CHAR array of `cap` bytes at `p`, NUL-terminated.
unsafe fn put_ansi(p: *mut u8, cap: usize, s: &str) {
    let n = s.len().min(cap.saturating_sub(1));
    unsafe {
        core::ptr::copy_nonoverlapping(s.as_ptr(), p, n);
        *p.add(n) = 0;
    }
}

extern "win64" fn SymGetModuleInfo64(h: u64, addr: u64, info: *mut u8) -> i32 {
    if info.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: the caller's IMAGEHLP_MODULE64, SizeOfStruct bytes.
    let size = unsafe { *(info as *const u32) } as usize;
    if size < 584 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let m = match module_at(h, addr) {
        Ok(m) => m,
        Err(e) => return fail(e, 0),
    };
    let module = m.name.strip_suffix(".dll").or(m.name.strip_suffix(".exe")).unwrap_or(&m.name);
    // SAFETY: as above; every field written lies below `size`.
    unsafe {
        core::ptr::write_bytes(info.add(4), 0, size - 4);
        let put32 = |at: usize, v: u32| core::ptr::write_unaligned(info.add(at) as *mut u32, v);
        core::ptr::write_unaligned(info.add(8) as *mut u64, m.base);
        put32(16, m.size as u32);
        put32(20, m.time_date_stamp);
        put32(24, m.checksum);
        put32(28, m.symbols.len() as u32);
        put32(32, SYM_EXPORT);
        put_ansi(info.add(36), 32, module);
        put_ansi(info.add(68), 256, &m.path);
        put_ansi(info.add(324), 256, &m.path);
        if size >= 1676 {
            put32(1672, IMAGE_FILE_MACHINE_AMD64);
        }
    }
    1
}

extern "win64" fn SymFromAddr(h: u64, addr: u64, displacement: *mut u64, info: *mut u8) -> i32 {
    if info.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let m = match module_at(h, addr) {
        Ok(m) => m,
        Err(e) => return fail(e, 0),
    };
    let inside = addr >= m.base && addr < m.base + m.size;
    let found = if inside {
        m.symbols.iter().rev().find(|s| s.0 <= addr && s.0 >= m.base)
    } else {
        m.symbols.iter().find(|s| s.0 == addr)
    };
    let Some((at, name)) = found else { return fail(ERROR_INVALID_ADDRESS, 0) };
    // SAFETY: the caller's SYMBOL_INFO with MaxNameLen bytes of Name.
    unsafe {
        let max = *(info.add(80) as *const u32) as usize;
        let put32 = |off: usize, v: u32| core::ptr::write_unaligned(info.add(off) as *mut u32, v);
        put32(4, 0);
        core::ptr::write_bytes(info.add(8), 0, 16);
        put32(24, 0);
        // Size: up to the next export, if known.
        let next = m.symbols.iter().find(|s| s.0 > *at).map_or(0, |s| (s.0 - at).min(u32::MAX as u64) as u32);
        put32(28, if inside { next } else { 0 });
        core::ptr::write_unaligned(info.add(32) as *mut u64, m.base);
        put32(40, SYMFLAG_EXPORT);
        core::ptr::write_unaligned(info.add(48) as *mut u64, 0);
        core::ptr::write_unaligned(info.add(56) as *mut u64, *at);
        put32(64, 0);
        put32(68, 0);
        put32(72, SYM_TAG_PUBLIC_SYMBOL);
        put32(76, name.len() as u32);
        if max > 0 {
            put_ansi(info.add(84), max, name);
        }
        if !displacement.is_null() {
            *displacement = addr - at;
        }
    }
    1
}

extern "win64" fn SymGetLineFromAddr64(h: u64, addr: u64, _displacement: *mut u32, line: *mut u8) -> i32 {
    if line.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    if let Err(e) = module_at(h, addr) {
        return fail(e, 0);
    }
    fail(ERROR_INVALID_ADDRESS, 0) // no line information without PDBs
}

type EnumCallback = extern "win64" fn(*const u8, u64, u32, u64) -> i32;

extern "win64" fn EnumerateLoadedModules64(h: u64, callback: u64, context: u64) -> i32 {
    if !this_process(h) {
        return fail(ERROR_ACCESS_DENIED, 0);
    }
    if callback == 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: the caller's PENUMLOADED_MODULES_CALLBACK64.
    let f: EnumCallback = unsafe { core::mem::transmute(callback as usize) };
    for m in loader::modules() {
        let mut name = m.path.into_bytes();
        name.push(0);
        if f(name.as_ptr(), m.base, m.size as u32, context) == 0 {
            break;
        }
    }
    1
}

/// Copies `s` into a UTF-16 array of `cap` units at `p`, NUL-terminated.
unsafe fn put_wide(p: *mut u8, cap: usize, s: &str) {
    if cap == 0 {
        return;
    }
    let units: Vec<u16> = s.encode_utf16().take(cap - 1).collect();
    // SAFETY: the caller's WCHAR array of cap units.
    unsafe {
        if !units.is_empty() {
            core::ptr::copy_nonoverlapping(units.as_ptr() as *const u8, p, units.len() * 2);
        }
        core::ptr::write_unaligned(p.add(units.len() * 2) as *mut u16, 0);
    }
}

fn resolve_symbol(h: u64, addr: u64) -> Result<(ModuleInfo, u64, String, bool), u32> {
    let m = module_at(h, addr)?;
    let inside = addr >= m.base && addr < m.base + m.size;
    let (at, name) = {
        let found = if inside {
            m.symbols.iter().rev().find(|s| s.0 <= addr && s.0 >= m.base)
        } else {
            m.symbols.iter().find(|s| s.0 == addr)
        };
        let Some((a, n)) = found else { return Err(ERROR_INVALID_ADDRESS) };
        (*a, n.clone())
    };
    Ok((m, at, name, inside))
}

extern "win64" fn SymFromAddrW(h: u64, addr: u64, displacement: *mut u64, info: *mut u8) -> i32 {
    if info.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let (m, at, name, inside) = match resolve_symbol(h, addr) {
        Ok(v) => v,
        Err(e) => return fail(e, 0),
    };
    // SAFETY: the caller's SYMBOL_INFOW with MaxNameLen WCHARs of Name.
    unsafe {
        let max = *(info.add(80) as *const u32) as usize;
        let put32 = |off: usize, v: u32| core::ptr::write_unaligned(info.add(off) as *mut u32, v);
        put32(4, 0);
        core::ptr::write_bytes(info.add(8), 0, 16);
        put32(24, 0);
        let next = m.symbols.iter().find(|s| s.0 > at).map_or(0, |s| (s.0 - at).min(u32::MAX as u64) as u32);
        put32(28, if inside { next } else { 0 });
        core::ptr::write_unaligned(info.add(32) as *mut u64, m.base);
        put32(40, SYMFLAG_EXPORT);
        core::ptr::write_unaligned(info.add(48) as *mut u64, 0);
        core::ptr::write_unaligned(info.add(56) as *mut u64, at);
        put32(64, 0);
        put32(68, 0);
        put32(72, SYM_TAG_PUBLIC_SYMBOL);
        let units = name.encode_utf16().count();
        put32(76, units as u32);
        if max > 0 {
            put_wide(info.add(84), max, &name);
        }
        if !displacement.is_null() {
            *displacement = addr - at;
        }
    }
    1
}

extern "win64" fn SymGetModuleInfoW64(h: u64, addr: u64, info: *mut u8) -> i32 {
    if info.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: the caller's IMAGEHLP_MODULEW64 starts with SizeOfStruct.
    let size = unsafe { *(info as *const u32) } as usize;
    if size < 100 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let m = match module_at(h, addr) {
        Ok(m) => m,
        Err(e) => return fail(e, 0),
    };
    let module = m.name.strip_suffix(".dll").or(m.name.strip_suffix(".exe")).unwrap_or(&m.name);
    // SAFETY: every field written lies below size.
    unsafe {
        core::ptr::write_bytes(info.add(4), 0, size - 4);
        let put32 = |at: usize, v: u32| core::ptr::write_unaligned(info.add(at) as *mut u32, v);
        core::ptr::write_unaligned(info.add(8) as *mut u64, m.base);
        put32(16, m.size as u32);
        put32(20, m.time_date_stamp);
        put32(24, m.checksum);
        put32(28, m.symbols.len() as u32);
        put32(32, SYM_EXPORT);
        put_wide(info.add(36), 32, module);
        put_wide(info.add(100), 256, &m.path);
        put_wide(info.add(612), 256, &m.path);
        if size >= 3256 {
            put32(3252, IMAGE_FILE_MACHINE_AMD64);
        }
    }
    1
}

extern "win64" fn SymGetLineFromAddrW64(h: u64, addr: u64, _displacement: *mut u32, line: *mut u8) -> i32 {
    if line.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    if let Err(e) = module_at(h, addr) {
        return fail(e, 0);
    }
    fail(ERROR_INVALID_ADDRESS, 0)
}

extern "win64" fn SymSetSearchPath(h: u64, search: *const u8) -> i32 {
    // SAFETY: NULL or NUL-terminated search path.
    let path = unsafe { path::ansi_to_string(search) };
    match SEARCH_PATHS.lock().unwrap().get_mut(&h) {
        Some(p) => {
            *p = initial_search(path);
            1
        }
        None => fail(ERROR_INVALID_HANDLE, 0),
    }
}

extern "win64" fn SymGetSearchPath(h: u64, out: *mut u8, len: u32) -> i32 {
    let paths = SEARCH_PATHS.lock().unwrap();
    let Some(p) = paths.get(&h) else { return fail(ERROR_INVALID_HANDLE, 0) };
    // Convert the stored UTF-16 path to the process ANSI (UTF-8) code page.
    let units: Vec<u16> = p.iter().copied().take_while(|&u| u != 0).collect();
    let text = String::from_utf16_lossy(&units);
    if out.is_null() || text.len() >= len as usize {
        return fail(ERROR_INSUFFICIENT_BUFFER, 0);
    }
    // SAFETY: caller's buffer of len bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(text.as_ptr(), out, text.len());
        *out.add(text.len()) = 0;
    }
    1
}

fn load_module_names(h: u64, image: Option<String>, module: Option<String>, base: u64) -> u64 {
    let wanted =
        module.or(image).map(|n| String::from(n.rsplit(['\\', '/']).next().unwrap_or(&n)).to_ascii_lowercase());
    let found = loader::modules().into_iter().find(|m| {
        (base != 0 && m.base == base)
            || (base == 0 && wanted.as_deref().is_some_and(|w| m.name == w || m.name.strip_suffix(".dll") == Some(w)))
    });
    let Some(m) = found else { return fail(ERROR_MOD_NOT_FOUND, 0) };
    let mut s = SESSIONS.lock().unwrap();
    let Some(list) = s.get_mut(&h) else { return fail(ERROR_INVALID_HANDLE, 0) };
    if list.iter().any(|(n, b)| *n == m.name && *b == m.base) {
        return fail(ERROR_SUCCESS, 0);
    }
    list.push((m.name, m.base));
    m.base
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn SymLoadModuleExW(
    h: u64,
    _file: u64,
    image: *const u16,
    module: *const u16,
    base: u64,
    _size: u32,
    _modinfo: u64,
    _flags: u32,
) -> u64 {
    // SAFETY: NULL or NUL-terminated names.
    let (image, module) = unsafe { (path::wide_to_string(image), path::wide_to_string(module)) };
    load_module_names(h, image, module, base)
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn SymLoadModuleEx(
    h: u64,
    _file: u64,
    image: *const u8,
    module: *const u8,
    base: u64,
    _size: u32,
    _modinfo: u64,
    _flags: u32,
) -> u64 {
    // SAFETY: NULL or NUL-terminated names.
    let (image, module) = unsafe { (path::ansi_to_string(image), path::ansi_to_string(module)) };
    load_module_names(h, image, module, base)
}

extern "win64" fn SymUnloadModule64(h: u64, base: u64) -> i32 {
    let mut s = SESSIONS.lock().unwrap();
    let Some(list) = s.get_mut(&h) else { return fail(ERROR_INVALID_HANDLE, 0) };
    let before = list.len();
    list.retain(|(_, b)| *b != base);
    if list.len() != before {
        1
    } else {
        fail(ERROR_MOD_NOT_FOUND, 0)
    }
}

extern "win64" fn SymRefreshModuleList(h: u64) -> i32 {
    let mut s = SESSIONS.lock().unwrap();
    let Some(list) = s.get_mut(&h) else { return fail(ERROR_INVALID_HANDLE, 0) };
    *list = loader::modules().into_iter().map(|m| (m.name, m.base)).collect();
    1
}

type EnumCallbackW = extern "win64" fn(*const u16, u64, u32, u64) -> i32;

extern "win64" fn EnumerateLoadedModulesW64(h: u64, callback: u64, context: u64) -> i32 {
    if !this_process(h) {
        return fail(ERROR_ACCESS_DENIED, 0);
    }
    if callback == 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: caller's PENUMLOADED_MODULES_CALLBACKW64.
    let f: EnumCallbackW = unsafe { core::mem::transmute(callback as usize) };
    for m in loader::modules() {
        let mut name: Vec<u16> = m.path.encode_utf16().collect();
        name.push(0);
        if f(name.as_ptr(), m.base, m.size as u32, context) == 0 {
            break;
        }
    }
    1
}

extern "win64" fn SymRegisterCallback64(h: u64, _callback: u64, _context: u64) -> i32 {
    if SESSIONS.lock().unwrap().contains_key(&h) {
        1
    } else {
        fail(ERROR_INVALID_HANDLE, 0)
    }
}

extern "win64" fn SymRegisterFunctionTableCallback(h: u64, _callback: u64) -> i32 {
    if SESSIONS.lock().unwrap().contains_key(&h) {
        1
    } else {
        fail(ERROR_INVALID_HANDLE, 0)
    }
}

extern "win64" fn SymSetExtendedOption(_option: u32, _value: u32) -> i32 {
    1
}

extern "win64" fn SymGetExtendedOption(_option: u32) -> i32 {
    0
}

/// Basic C decoration stripping; full MSVC C++ name demangling is not
/// implemented, so C++ mangled names are copied unchanged.
fn undecorate(input: &str) -> String {
    let mut s = input;
    if let Some(rest) = s.strip_prefix('_') {
        if !rest.starts_with('_') && !rest.starts_with('?') && !rest.is_empty() {
            s = rest;
        }
    } else if let Some(rest) = s.strip_prefix('@') {
        if !rest.is_empty() {
            s = rest;
        }
    }
    if let Some(pos) = s.rfind('@') {
        if pos > 0 && s[pos + 1..].chars().all(|c| c.is_ascii_digit()) && !s[pos + 1..].is_empty() {
            s = &s[..pos];
        }
    }
    String::from(s)
}

extern "win64" fn UnDecorateSymbolName(name: *const u8, out: *mut u8, max: u32, _flags: u32) -> u32 {
    if name.is_null() || out.is_null() || max == 0 {
        return 0;
    }
    // SAFETY: caller's NUL-terminated name.
    let text = match unsafe { path::ansi_to_string(name) } {
        Some(t) => t,
        None => return 0,
    };
    let d = undecorate(&text);
    let bytes = d.as_bytes();
    let n = bytes.len().min(max as usize - 1);
    // SAFETY: out holds max bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), out, n);
        *out.add(n) = 0;
    }
    n as u32
}

extern "win64" fn UnDecorateSymbolNameW(name: *const u16, out: *mut u16, max: u32, _flags: u32) -> u32 {
    if name.is_null() || out.is_null() || max == 0 {
        return 0;
    }
    // SAFETY: caller's NUL-terminated wide name.
    let Some(text) = (unsafe { path::wide_to_string(name) }) else { return 0 };
    let d = undecorate(&text);
    let units: Vec<u16> = d.encode_utf16().collect();
    let n = units.len().min(max as usize - 1);
    // SAFETY: out holds max wide units.
    unsafe {
        core::ptr::copy_nonoverlapping(units.as_ptr(), out, n);
        *out.add(n) = 0;
    }
    n as u32
}

extern "win64" fn SymGetSymFromAddr64(h: u64, addr: u64, displacement: *mut u64, symbol: *mut u8) -> i32 {
    if symbol.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let (m, at, name, inside) = match resolve_symbol(h, addr) {
        Ok(v) => v,
        Err(e) => return fail(e, 0),
    };
    // SAFETY: the caller's IMAGEHLP_SYMBOL64 (SizeOfStruct at 0,
    // Address@8, Size@16, Flags@20, MaxNameLength@24, Name@28).
    unsafe {
        let max = *(symbol.add(24) as *const u32) as usize;
        core::ptr::write_unaligned(symbol.add(8) as *mut u64, at);
        let next = m.symbols.iter().find(|s| s.0 > at).map_or(0, |s| (s.0 - at).min(u32::MAX as u64) as u32);
        core::ptr::write_unaligned(symbol.add(16) as *mut u32, if inside { next } else { 0 });
        core::ptr::write_unaligned(symbol.add(20) as *mut u32, SYMFLAG_EXPORT);
        let bytes = name.as_bytes();
        let n = bytes.len().min(max.saturating_sub(1));
        if max > 0 {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), symbol.add(28), n);
            *symbol.add(28 + n) = 0;
        }
        if !displacement.is_null() {
            *displacement = addr - at;
        }
    }
    1
}

fn md_put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn md_put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn md_put64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

fn md_align(b: &mut Vec<u8>) {
    while b.len() % 4 != 0 {
        b.push(0);
    }
}

/// MiniDumpWriteDump: writes a minimal but structurally valid minidump
/// (MDMP header, system info, thread list, module list and an empty memory
/// list) for the calling process. No memory ranges or register contexts
/// are captured; other processes are refused.
extern "win64" fn MiniDumpWriteDump(
    hprocess: u64,
    pid: u32,
    hfile: u64,
    _dump_type: u32,
    _exception_param: *const u8,
    _user_stream_param: *const u8,
    _callback_param: *const u8,
) -> i32 {
    if hfile == 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    if !this_process(hprocess) {
        return fail(ERROR_ACCESS_DENIED, 0);
    }
    if pid != 0 && pid as u64 != kernel32::pid() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    const THREAD_LIST_STREAM: u32 = 3;
    const MODULE_LIST_STREAM: u32 = 4;
    const MEMORY_LIST_STREAM: u32 = 5;
    const SYSTEM_INFO_STREAM: u32 = 7;

    let mut directory: Vec<(u32, u32, u32)> = Vec::new();
    let mut out = alloc::vec![0u8; 32 + 12 * 4];

    // SystemInfoStream (MINIDUMP_SYSTEM_INFO, 56 bytes).
    let mut sys = alloc::vec![0u8; 56];
    md_put16(&mut sys, 0, 9); // PROCESSOR_ARCHITECTURE_AMD64
    md_put16(&mut sys, 2, 6); // ProcessorLevel
    md_put16(&mut sys, 4, 0); // ProcessorRevision
    let cpus = os_sys::cpu_info().map_or(1, |(c, _)| c).clamp(1, 255) as u8;
    sys[6] = cpus; // NumberOfProcessors
    sys[7] = 1; // VER_NT_WORKSTATION
    md_put32(&mut sys, 8, 10); // MajorVersion
    md_put32(&mut sys, 12, 0); // MinorVersion
    md_put32(&mut sys, 16, 19041); // BuildNumber
    md_put32(&mut sys, 20, 2); // VER_PLATFORM_WIN32_NT
    md_put32(&mut sys, 24, 0); // CSDVersionRva (none)
    md_put16(&mut sys, 28, 0); // SuiteMask
    md_put16(&mut sys, 30, 0); // Reserved2

    // ThreadListStream (MINIDUMP_THREAD_LIST: count + one MINIDUMP_THREAD).
    let mut threads = alloc::vec![0u8; 4 + 48];
    md_put32(&mut threads, 0, 1);
    md_put32(&mut threads, 4, crate::teb::current_tid() as u32);
    md_put32(&mut threads, 8, 0); // SuspendCount
    md_put32(&mut threads, 12, 0x20); // PriorityClass
    md_put32(&mut threads, 16, 0); // Priority
    md_put64(&mut threads, 20, crate::teb::current()); // Teb
                                                       // Stack descriptor at 28 (StartOfMemoryRange, MemoryLocation) all zero,
                                                       // ThreadContext at 44 all zero: no stack/context capture.

    // ModuleListStream (MINIDUMP_MODULE_LIST: count + MINIDUMP_MODULE * n + names).
    let modules = loader::modules();
    let mut module_list = alloc::vec![0u8; 4 + 112 * modules.len()];
    md_put32(&mut module_list, 0, modules.len() as u32);
    let mut name_fixups: Vec<(usize, usize)> = Vec::new();
    for (i, m) in modules.iter().enumerate() {
        let at = 4 + i * 112;
        let name = if m.path.is_empty() { &m.name } else { &m.path };
        md_put64(&mut module_list, at, m.base);
        md_put32(&mut module_list, at + 8, m.size.min(u32::MAX as u64) as u32);
        md_put32(&mut module_list, at + 12, m.checksum);
        md_put32(&mut module_list, at + 16, m.time_date_stamp);
        // VS_FIXEDFILEINFO signature/version, rest zero.
        md_put32(&mut module_list, at + 24, 0xfeef_04bd);
        md_put32(&mut module_list, at + 28, 0x0001_0000);
        while module_list.len() % 4 != 0 {
            module_list.push(0);
        }
        let name_off = module_list.len();
        name_fixups.push((at + 20, name_off));
        let units: Vec<u16> = name.encode_utf16().collect();
        let len = (units.len() * 2) as u32;
        module_list.extend_from_slice(&len.to_le_bytes());
        for u in &units {
            module_list.extend_from_slice(&u.to_le_bytes());
        }
        module_list.extend_from_slice(&0u16.to_le_bytes());
        module_list.extend_from_slice(&0u16.to_le_bytes()); // padding
    }

    // MemoryListStream: no memory ranges.
    let memory_list = alloc::vec![0u8; 4];

    let mut add_stream = |ty: u32, mut data: Vec<u8>, fixups: &[(usize, usize)]| {
        md_align(&mut out);
        let rva = out.len() as u32;
        for &(field, local) in fixups {
            md_put32(&mut data, field, rva + local as u32);
        }
        let size = data.len() as u32;
        out.extend_from_slice(&data);
        directory.push((ty, size, rva));
    };
    add_stream(SYSTEM_INFO_STREAM, sys, &[]);
    add_stream(THREAD_LIST_STREAM, threads, &[]);
    add_stream(MODULE_LIST_STREAM, module_list, &name_fixups);
    add_stream(MEMORY_LIST_STREAM, memory_list, &[]);

    md_put32(&mut out, 0, 0x504d_444d); // MDMP signature
    md_put32(&mut out, 4, 0x0000_a793); // MINIDUMP_VERSION
    md_put32(&mut out, 8, directory.len() as u32);
    md_put32(&mut out, 12, 32); // StreamDirectoryRva
    md_put32(&mut out, 16, 0); // CheckSum
    let unix_secs = crate::sysext::now_filetime().saturating_div(10_000_000).saturating_sub(11_644_473_600);
    md_put32(&mut out, 20, unix_secs as u32);
    md_put64(&mut out, 24, 0); // Flags
    for (i, &(ty, size, rva)) in directory.iter().enumerate() {
        let at = 32 + i * 12;
        md_put32(&mut out, at, ty);
        md_put32(&mut out, at + 4, size);
        md_put32(&mut out, at + 8, rva);
    }
    if out.len() > u32::MAX as usize {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    match kernel32::write_handle(hfile, out.as_ptr(), out.len() as u32, Some(0)) {
        Ok(_) => 1,
        Err(e) => fail(e, 0),
    }
}

// ---- symbol lookup by name, enumeration and compatibility aliases ----------------

/// The session's modules, in loader order.
fn session_modules(h: u64) -> Result<Vec<ModuleInfo>, u32> {
    let s = SESSIONS.lock().unwrap();
    let Some(list) = s.get(&h) else { return Err(ERROR_INVALID_HANDLE) };
    let list = list.clone();
    drop(s);
    let mut out = Vec::new();
    for m in loader::modules() {
        if list.iter().any(|(n, b)| *n == m.name && *b == m.base) {
            out.push(m);
        }
    }
    Ok(out)
}

fn symbol_name_matches(symbol: &str, query: &str, options: u32) -> bool {
    symbol == query || (options & SYMOPT_UNDNAME != 0 && undecorate(symbol) == query)
}

/// Finds a symbol by name, optionally prefixed with `module!symbol`.
fn resolve_symbol_name(h: u64, query: &str) -> Result<(ModuleInfo, u64, String), u32> {
    let options = *OPTIONS.lock().unwrap();
    let (module_filter, symbol_query) = match query.split_once('!') {
        Some((m, s)) if !m.is_empty() && !s.is_empty() => (Some(m), s),
        _ => (None, query),
    };
    let modules = session_modules(h)?;
    for m in modules {
        if let Some(filter) = module_filter {
            let want = filter.to_ascii_lowercase();
            let have = m.name.to_ascii_lowercase();
            let want_stem = want.strip_suffix(".dll").unwrap_or(&want);
            let have_stem = have.strip_suffix(".dll").unwrap_or(&have);
            if have != want && have_stem != want_stem {
                continue;
            }
        }
        let mut found = None;
        for (addr, symbol) in &m.symbols {
            if symbol_name_matches(symbol, symbol_query, options) {
                found = Some((*addr, symbol.clone()));
                break;
            }
        }
        if let Some((addr, symbol)) = found {
            return Ok((m, addr, symbol));
        }
    }
    Err(if module_filter.is_some() { ERROR_MOD_NOT_FOUND } else { ERROR_INVALID_ADDRESS })
}

/// Writes SYMBOL_INFO / SYMBOL_INFOW fields for an exported symbol.
fn write_symbol_info(info: *mut u8, m: &ModuleInfo, at: u64, name: &str, inside: bool, wide: bool) {
    // SAFETY: the caller's SYMBOL_INFO with MaxNameLen units/bytes of Name.
    unsafe {
        let max = *(info.add(80) as *const u32) as usize;
        let put32 = |off: usize, v: u32| core::ptr::write_unaligned(info.add(off) as *mut u32, v);
        put32(4, 0);
        core::ptr::write_bytes(info.add(8), 0, 16);
        put32(24, 0);
        let next = m.symbols.iter().find(|s| s.0 > at).map_or(0, |s| (s.0 - at).min(u32::MAX as u64) as u32);
        put32(28, if inside { next } else { 0 });
        core::ptr::write_unaligned(info.add(32) as *mut u64, m.base);
        put32(40, SYMFLAG_EXPORT);
        core::ptr::write_unaligned(info.add(48) as *mut u64, 0);
        core::ptr::write_unaligned(info.add(56) as *mut u64, at);
        put32(64, 0);
        put32(68, 0);
        put32(72, SYM_TAG_PUBLIC_SYMBOL);
        if wide {
            let units = name.encode_utf16().count();
            put32(76, units as u32);
            if max > 0 {
                put_wide(info.add(84), max, name);
            }
        } else {
            put32(76, name.len() as u32);
            if max > 0 {
                put_ansi(info.add(84), max, name);
            }
        }
    }
}

/// Writes IMAGEHLP_SYMBOL64 fields for an exported symbol.
fn write_symbol64(symbol: *mut u8, m: &ModuleInfo, at: u64, name: &str, inside: bool) {
    // SAFETY: the caller's IMAGEHLP_SYMBOL64 with MaxNameLength bytes of Name.
    unsafe {
        let max = *(symbol.add(24) as *const u32) as usize;
        core::ptr::write_unaligned(symbol.add(8) as *mut u64, at);
        let next = m.symbols.iter().find(|s| s.0 > at).map_or(0, |s| (s.0 - at).min(u32::MAX as u64) as u32);
        core::ptr::write_unaligned(symbol.add(16) as *mut u32, if inside { next } else { 0 });
        core::ptr::write_unaligned(symbol.add(20) as *mut u32, SYMFLAG_EXPORT);
        let bytes = name.as_bytes();
        let n = bytes.len().min(max.saturating_sub(1));
        if max > 0 {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), symbol.add(28), n);
            *symbol.add(28 + n) = 0;
        }
    }
}

extern "win64" fn SymFromName(h: u64, name: *const u8, info: *mut u8) -> i32 {
    if info.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: NULL or the caller's NUL-terminated ANSI name.
    let Some(text) = (unsafe { path::ansi_to_string(name) }) else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    match resolve_symbol_name(h, &text) {
        Ok((m, at, symbol)) => {
            write_symbol_info(info, &m, at, &symbol, true, false);
            1
        }
        Err(e) => fail(e, 0),
    }
}

extern "win64" fn SymFromNameW(h: u64, name: *const u16, info: *mut u8) -> i32 {
    if info.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: NULL or the caller's NUL-terminated wide name.
    let Some(text) = (unsafe { path::wide_to_string(name) }) else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    match resolve_symbol_name(h, &text) {
        Ok((m, at, symbol)) => {
            write_symbol_info(info, &m, at, &symbol, true, true);
            1
        }
        Err(e) => fail(e, 0),
    }
}

extern "win64" fn SymGetSymFromName64(h: u64, name: *const u8, symbol: *mut u8) -> i32 {
    if symbol.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: NULL or the caller's NUL-terminated ANSI name.
    let Some(text) = (unsafe { path::ansi_to_string(name) }) else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    match resolve_symbol_name(h, &text) {
        Ok((m, at, found)) => {
            write_symbol64(symbol, &m, at, &found, true);
            1
        }
        Err(e) => fail(e, 0),
    }
}

extern "win64" fn SymGetSymFromName(h: u64, name: *const u8, symbol: *mut u8) -> i32 {
    SymGetSymFromName64(h, name, symbol)
}

fn wildcard_match(text: &str, pattern: &str, case_sensitive: bool) -> bool {
    let t: Vec<char> = text.chars().collect();
    let p: Vec<char> = pattern.chars().collect();
    let eq = |a: char, b: char| if case_sensitive { a == b } else { a.to_ascii_lowercase() == b.to_ascii_lowercase() };
    let (mut ti, mut pi, mut star, mut mark) = (0usize, 0usize, None::<usize>, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || eq(t[ti], p[pi])) {
            ti += 1;
            pi += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            pi += 1;
            mark = ti;
        } else if let Some(si) = star {
            pi = si + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

extern "win64" fn SymMatchString(string: *const u8, expression: *const u8, case_sensitive: i32) -> i32 {
    if string.is_null() || expression.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: NULL or the caller's NUL-terminated ANSI strings.
    let Some(s) = (unsafe { path::ansi_to_string(string) }) else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    let Some(e) = (unsafe { path::ansi_to_string(expression) }) else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    wildcard_match(&s, &e, case_sensitive != 0) as i32
}

extern "win64" fn SymMatchStringA(string: *const u8, expression: *const u8, case_sensitive: i32) -> i32 {
    SymMatchString(string, expression, case_sensitive)
}

extern "win64" fn SymMatchStringW(string: *const u16, expression: *const u16, case_sensitive: i32) -> i32 {
    if string.is_null() || expression.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: NULL or the caller's NUL-terminated wide strings.
    let Some(s) = (unsafe { path::wide_to_string(string) }) else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    let Some(e) = (unsafe { path::wide_to_string(expression) }) else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    wildcard_match(&s, &e, case_sensitive != 0) as i32
}

fn enum_symbols(h: u64, base: u64, mask: &str, callback: u64, context: u64, wide: bool) -> i32 {
    if callback == 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let modules = match session_modules(h) {
        Ok(m) => m,
        Err(e) => return fail(e, 0),
    };
    let modules: Vec<ModuleInfo> = if base == 0 {
        modules
    } else {
        let found: Vec<ModuleInfo> = modules.into_iter().filter(|m| m.base == base).collect();
        if found.is_empty() {
            return fail(ERROR_MOD_NOT_FOUND, 0);
        }
        found
    };
    // SAFETY: the caller's enumeration callback of the Win64 ABI.
    let callback_fn: extern "win64" fn(u64, u32, u64) -> i32 = unsafe { core::mem::transmute(callback as usize) };
    for m in modules {
        for (at, name) in &m.symbols {
            if !wildcard_match(name, mask, true) {
                continue;
            }
            let at = *at;
            let next = m.symbols.iter().find(|s| s.0 > at).map_or(0, |s| (s.0 - at).min(u32::MAX as u64) as u32);
            let max_len = if wide { name.encode_utf16().count() + 1 } else { name.len() + 1 };
            let name_bytes = if wide { max_len * 2 } else { max_len };
            let words = (88 + name_bytes + 7) / 8;
            let mut buffer = alloc::vec![0u64; words];
            let ptr = buffer.as_mut_ptr() as *mut u8;
            // SAFETY: the freshly allocated buffer has room for the header and name.
            unsafe {
                core::ptr::write_unaligned(ptr as *mut u32, 88);
                core::ptr::write_unaligned(ptr.add(80) as *mut u32, max_len as u32);
            }
            write_symbol_info(ptr, &m, at, name, true, wide);
            if callback_fn(ptr as u64, next, context) == 0 {
                return 1;
            }
        }
    }
    1
}

extern "win64" fn SymEnumSymbols(h: u64, base: u64, mask: *const u8, callback: u64, context: u64) -> i32 {
    // SAFETY: NULL or the caller's NUL-terminated ANSI mask.
    let Some(mask) = (unsafe { path::ansi_to_string(mask) }) else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    enum_symbols(h, base, &mask, callback, context, false)
}

extern "win64" fn SymEnumSymbolsW(h: u64, base: u64, mask: *const u16, callback: u64, context: u64) -> i32 {
    // SAFETY: NULL or the caller's NUL-terminated wide mask.
    let Some(mask) = (unsafe { path::wide_to_string(mask) }) else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    enum_symbols(h, base, &mask, callback, context, true)
}

extern "win64" fn SymEnumerateModules64(h: u64, callback: u64, context: u64) -> i32 {
    if callback == 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let modules = match session_modules(h) {
        Ok(m) => m,
        Err(e) => return fail(e, 0),
    };
    // SAFETY: the caller's PENUMMODULECALLBACK64.
    let f: extern "win64" fn(*const u8, u64, u64) -> i32 = unsafe { core::mem::transmute(callback as usize) };
    for m in modules {
        let base = m.base;
        let text = if m.path.is_empty() { m.name } else { m.path };
        let mut name = text.into_bytes();
        name.push(0);
        if f(name.as_ptr(), base, context) == 0 {
            break;
        }
    }
    1
}

extern "win64" fn SymEnumerateModulesW64(h: u64, callback: u64, context: u64) -> i32 {
    if callback == 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let modules = match session_modules(h) {
        Ok(m) => m,
        Err(e) => return fail(e, 0),
    };
    // SAFETY: the caller's PENUMMODULECALLBACKW64.
    let f: extern "win64" fn(*const u16, u64, u64) -> i32 = unsafe { core::mem::transmute(callback as usize) };
    for m in modules {
        let base = m.base;
        let text = if m.path.is_empty() { m.name } else { m.path };
        let name: Vec<u16> = text.encode_utf16().chain(core::iter::once(0)).collect();
        if f(name.as_ptr(), base, context) == 0 {
            break;
        }
    }
    1
}

extern "win64" fn SymEnumerateModules(h: u64, callback: u64, context: u64) -> i32 {
    SymEnumerateModules64(h, callback, context)
}

extern "win64" fn SymGetModuleBase(h: u64, addr: u64) -> u64 {
    SymGetModuleBase64(h, addr)
}

extern "win64" fn SymFunctionTableAccess(h: u64, addr: u64) -> u64 {
    SymFunctionTableAccess64(h, addr)
}

extern "win64" fn SymGetModuleInfo(h: u64, addr: u64, info: *mut u8) -> i32 {
    SymGetModuleInfo64(h, addr, info)
}

extern "win64" fn SymGetModuleInfoW(h: u64, addr: u64, info: *mut u8) -> i32 {
    SymGetModuleInfoW64(h, addr, info)
}

extern "win64" fn SymGetLineFromAddr(h: u64, addr: u64, displacement: *mut u32, line: *mut u8) -> i32 {
    SymGetLineFromAddr64(h, addr, displacement, line)
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn SymLoadModule(h: u64, file: u64, image: *const u8, module: *const u8, base: u64, size: u32) -> u64 {
    SymLoadModule64(h, file, image, module, base, size)
}

extern "win64" fn SymUnloadModule(h: u64, base: u64) -> i32 {
    SymUnloadModule64(h, base)
}

extern "win64" fn SymGetSymFromAddr(h: u64, addr: u64, displacement: *mut u64, symbol: *mut u8) -> i32 {
    SymGetSymFromAddr64(h, addr, displacement, symbol)
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn StackWalk(
    machine: u32,
    process: u64,
    thread: u64,
    frame: u64,
    ctx: u64,
    read: u64,
    table: u64,
    base: u64,
    translate: u64,
) -> i32 {
    StackWalk64(machine, process, thread, frame, ctx, read, table, base, translate)
}

extern "win64" fn SymRegisterCallback(h: u64, callback: u64, context: u64) -> i32 {
    SymRegisterCallback64(h, callback, context)
}

extern "win64" fn ImageDirectoryEntryToDataEx(
    base: *mut u8,
    mapped_as_image: u8,
    directory: u16,
    size: *mut u32,
    header: *mut *const u8,
) -> *mut u8 {
    crate::imagehlp::ImageDirectoryEntryToDataEx(base, mapped_as_image, directory, size, header)
}

pub fn exports() -> Vec<(&'static str, u64)> {
    export_table![
        SymInitializeW,
        SymInitialize,
        SymCleanup,
        SymSetOptions,
        SymGetOptions,
        SymLoadModule64,
        SymGetModuleInfo64,
        SymFromAddr,
        SymGetLineFromAddr64,
        EnumerateLoadedModules64,
        SymSetSearchPathW,
        SymGetSearchPathW,
        SymFunctionTableAccess64,
        SymGetModuleBase64,
        StackWalk64,
        SymFromAddrW,
        SymGetModuleInfoW64,
        SymGetLineFromAddrW64,
        SymSetSearchPath,
        SymGetSearchPath,
        SymLoadModuleExW,
        SymLoadModuleEx,
        SymUnloadModule64,
        SymRefreshModuleList,
        EnumerateLoadedModulesW64,
        SymRegisterCallback64,
        SymRegisterFunctionTableCallback,
        SymSetExtendedOption,
        SymGetExtendedOption,
        UnDecorateSymbolName,
        UnDecorateSymbolNameW,
        SymGetSymFromAddr64,
        MiniDumpWriteDump,
        SymFromName,
        SymFromNameW,
        SymGetSymFromName64,
        SymGetSymFromName,
        SymMatchString,
        SymMatchStringA,
        SymMatchStringW,
        SymEnumSymbols,
        SymEnumSymbolsW,
        SymEnumerateModules64,
        SymEnumerateModulesW64,
        SymEnumerateModules,
        SymGetModuleBase,
        SymFunctionTableAccess,
        SymGetModuleInfo,
        SymGetModuleInfoW,
        SymGetLineFromAddr,
        SymLoadModule,
        SymUnloadModule,
        SymGetSymFromAddr,
        StackWalk,
        SymRegisterCallback,
        ImageDirectoryEntryToDataEx,
    ]
}
