// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Windows activation contexts (kernel32): CreateActCtxW/A, ActivateActCtx,
//! DeactivateActCtx, AddRefActCtx/ReleaseActCtx, GetCurrentActCtx,
//! QueryActCtxW and FindActCtxSection*. Manifests are accepted and tracked
//! per handle and per thread; COM class/section redirection is not parsed.

#![allow(non_snake_case)]

use crate::error::{ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_HANDLE, ERROR_INVALID_PARAMETER};
use crate::kernel32::fail;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use os_std::sync::Mutex;

const INVALID_HANDLE_VALUE: u64 = u64::MAX;
const ERROR_SECTION_NOT_FOUND: u32 = 1515;
const ERROR_NOT_SUPPORTED: u32 = 50;
const DEACTIVATE_FORCE_EARLY: u32 = 1;
const ACTCTX_FLAG_RESOURCE_NAME_VALID: u32 = 0x0000_0008;

struct Context {
    refs: u32,
    flags: u32,
    source: Option<String>,
    assembly_dir: Option<String>,
    resource_name: Option<String>,
    application_name: Option<String>,
    module_name: Option<String>,
    hmodule: u64,
    manifest: Vec<u8>,
    manifest_path: Option<String>,
}

struct State {
    contexts: BTreeMap<u64, Context>,
    next_handle: u64,
    next_cookie: u64,
    /// Active activation contexts per thread id: (handle, cookie).
    stacks: BTreeMap<u32, Vec<(u64, u64)>>,
    default_context: Option<u64>,
}

static STATE: Mutex<State> = Mutex::new(State {
    contexts: BTreeMap::new(),
    next_handle: 0x4000_0000,
    next_cookie: 1,
    stacks: BTreeMap::new(),
    default_context: None,
});

fn narrow() -> bool {
    crate::wow64::is_active()
}

fn read_ptr(base: *const u8, offset: usize, narrow: bool) -> u64 {
    if base.is_null() {
        return 0;
    }
    // SAFETY: caller-provided EXE structure; pointer width chosen by process mode.
    unsafe {
        if narrow {
            core::ptr::read_unaligned(base.add(offset) as *const u32) as u64
        } else {
            core::ptr::read_unaligned(base.add(offset) as *const u64)
        }
    }
}

fn write_ptr(out: *mut u8, value: u64, narrow: bool) -> bool {
    if out.is_null() {
        return false;
    }
    // SAFETY: caller-provided out pointer.
    unsafe {
        if narrow {
            core::ptr::write_unaligned(out as *mut u32, value as u32);
        } else {
            core::ptr::write_unaligned(out as *mut u64, value);
        }
    }
    true
}

fn read_size(ptr: *mut u8, narrow: bool) -> bool {
    ptr.is_null() || narrow && unsafe { core::ptr::read_unaligned(ptr as *const u32) != 0 }
}

fn write_size(out: *mut u8, value: usize, narrow: bool) {
    if out.is_null() {
        return;
    }
    // SAFETY: SIZE_T* out pointer.
    unsafe {
        if narrow {
            core::ptr::write_unaligned(out as *mut u32, value as u32);
        } else {
            core::ptr::write_unaligned(out as *mut usize, value);
        }
    }
}

fn wide_at(ptr: u64) -> Option<String> {
    if ptr == 0 {
        return None;
    }
    // SAFETY: NUL-terminated UTF-16 string from the caller.
    unsafe { crate::path::wide_to_string(ptr as *const u16) }
}

fn ansi_at(ptr: u64) -> Option<String> {
    if ptr == 0 {
        return None;
    }
    // SAFETY: NUL-terminated ANSI string from the caller.
    unsafe { crate::path::ansi_to_string(ptr as *const u8) }
}

fn read_manifest(
    source: &Option<String>,
    assembly_dir: &Option<String>,
    exe_dir: Option<&str>,
) -> (Vec<u8>, Option<String>) {
    let try_path = |raw: &str| -> Option<(Vec<u8>, String)> {
        let resolved = if raw.contains('/') || raw.contains('\\') {
            crate::kernel32::locate(raw).ok().map(|(p, _)| p)
        } else {
            let name = raw.trim_matches('"');
            let mut candidates = Vec::new();
            if let Some(dir) = exe_dir {
                candidates.push(alloc::format!("{dir}/{name}"));
            }
            if let Some(dir) = assembly_dir {
                candidates.push(alloc::format!("{dir}/{name}"));
            }
            candidates.push(String::from(name));
            candidates.into_iter().find_map(|p| crate::kernel32::locate(&p).ok().map(|(p, _)| p))
        };
        let path = resolved?;
        let data = os_std::fs::read(&path).ok()?;
        Some((data, path))
    };
    if let Some(src) = source {
        if let Some((data, path)) = try_path(src) {
            return (data, Some(path));
        }
    }
    (Vec::new(), None)
}

fn create_context(wide: bool, ptr: *const u8) -> u64 {
    if ptr.is_null() {
        return fail(ERROR_INVALID_PARAMETER, INVALID_HANDLE_VALUE);
    }
    let nar = narrow();
    let cb_size = unsafe { core::ptr::read_unaligned(ptr as *const u32) } as usize;
    let (flags, src_off, asm_off, res_off, app_off, mod_off, hm_off, min_size) = if nar {
        (unsafe { core::ptr::read_unaligned(ptr.add(4) as *const u32) }, 8, 16, 20, 24, 28, 32, 36)
    } else {
        (unsafe { core::ptr::read_unaligned(ptr.add(4) as *const u32) }, 8, 24, 32, 40, 48, 56, 64)
    };
    if cb_size < min_size.min(36) {
        return fail(ERROR_INVALID_PARAMETER, INVALID_HANDLE_VALUE);
    }
    let str_at = |off: usize| -> Option<String> {
        if cb_size < off + if nar { 4 } else { 8 } {
            return None;
        }
        let p = read_ptr(ptr, off, nar);
        if p == 0 {
            return None;
        }
        if wide {
            wide_at(p)
        } else {
            ansi_at(p)
        }
    };
    let source = str_at(src_off);
    let assembly_dir = str_at(asm_off);
    let resource_name = if flags & ACTCTX_FLAG_RESOURCE_NAME_VALID != 0 || cb_size >= res_off + if nar { 4 } else { 8 }
    {
        str_at(res_off)
    } else {
        None
    };
    let application_name = str_at(app_off);
    let module_name = str_at(mod_off);
    let hmodule = if cb_size >= hm_off + if nar { 4 } else { 8 } { read_ptr(ptr, hm_off, nar) } else { 0 };
    let exe_dir = application_name
        .as_deref()
        .and_then(|p| p.rsplit_once('/').map(|(d, _)| d).or_else(|| p.rsplit_once('\\').map(|(d, _)| d)));
    let (manifest, manifest_path) = read_manifest(&source, &assembly_dir, exe_dir);
    let mut state = STATE.lock().unwrap();
    while state.contexts.contains_key(&state.next_handle) {
        state.next_handle = state.next_handle.wrapping_add(4).max(0x4000_0000);
    }
    let handle = state.next_handle;
    state.next_handle = state.next_handle.wrapping_add(4);
    state.contexts.insert(
        handle,
        Context {
            refs: 1,
            flags,
            source,
            assembly_dir,
            resource_name,
            application_name,
            module_name,
            hmodule,
            manifest,
            manifest_path,
        },
    );
    crate::teb::set_last_error(0);
    handle
}

extern "win64" fn CreateActCtxW(ptr: *const u8) -> u64 {
    create_context(true, ptr)
}

extern "win64" fn CreateActCtxA(ptr: *const u8) -> u64 {
    create_context(false, ptr)
}

extern "win64" fn AddRefActCtx(h: u64) {
    if let Some(ctx) = STATE.lock().unwrap().contexts.get_mut(&h) {
        ctx.refs = ctx.refs.saturating_add(1);
    }
}

extern "win64" fn ReleaseActCtx(h: u64) {
    let mut state = STATE.lock().unwrap();
    let remove = if let Some(ctx) = state.contexts.get_mut(&h) {
        ctx.refs = ctx.refs.saturating_sub(1);
        ctx.refs == 0
    } else {
        false
    };
    if remove {
        state.contexts.remove(&h);
        if state.default_context == Some(h) {
            state.default_context = None;
        }
        for stack in state.stacks.values_mut() {
            stack.retain(|(h2, _)| *h2 != h);
        }
    }
}

extern "win64" fn ZombifyActCtx(h: u64) -> i32 {
    let ok = STATE.lock().unwrap().contexts.contains_key(&h);
    if ok {
        crate::teb::set_last_error(0);
        1
    } else {
        fail(ERROR_INVALID_HANDLE, 0)
    }
}

extern "win64" fn ActivateActCtx(h: u64, cookie_out: *mut u8) -> i32 {
    if cookie_out.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let mut state = STATE.lock().unwrap();
    if !state.contexts.contains_key(&h) {
        return fail(ERROR_INVALID_HANDLE, 0);
    }
    let cookie = state.next_cookie;
    state.next_cookie = state.next_cookie.saturating_add(1);
    let tid = os_sys::gettid() as u32;
    state.stacks.entry(tid).or_default().push((h, cookie));
    drop(state);
    if !write_ptr(cookie_out, cookie, narrow()) {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    crate::teb::set_last_error(0);
    1
}

extern "win64" fn DeactivateActCtx(flags: u32, cookie: u64) -> i32 {
    let tid = os_sys::gettid() as u32;
    let mut state = STATE.lock().unwrap();
    let Some(stack) = state.stacks.get_mut(&tid) else { return fail(ERROR_INVALID_PARAMETER, 0) };
    if flags & !DEACTIVATE_FORCE_EARLY != 0 || stack.is_empty() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let pos = if flags & DEACTIVATE_FORCE_EARLY != 0 {
        stack.iter().rposition(|&(_, c)| c == cookie)
    } else if stack.last().is_some_and(|&(_, c)| c == cookie) {
        Some(stack.len() - 1)
    } else {
        None
    };
    let Some(pos) = pos else { return fail(ERROR_INVALID_PARAMETER, 0) };
    stack.remove(pos);
    if stack.is_empty() {
        state.stacks.remove(&tid);
    }
    crate::teb::set_last_error(0);
    1
}

extern "win64" fn GetCurrentActCtx(out: *mut u8) -> i32 {
    if out.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let tid = os_sys::gettid() as u32;
    let mut state = STATE.lock().unwrap();
    let handle = if let Some(h) = state.stacks.get(&tid).and_then(|s| s.last().map(|&(h, _)| h)) {
        h
    } else {
        if state.default_context.is_none() {
            let h = loop {
                let candidate = state.next_handle;
                state.next_handle = state.next_handle.wrapping_add(4).max(0x4000_0000);
                if !state.contexts.contains_key(&candidate) {
                    break candidate;
                }
            };
            state.contexts.insert(
                h,
                Context {
                    refs: 1,
                    flags: 0,
                    source: None,
                    assembly_dir: None,
                    resource_name: None,
                    application_name: None,
                    module_name: None,
                    hmodule: 0,
                    manifest: Vec::new(),
                    manifest_path: None,
                },
            );
            state.default_context = Some(h);
        }
        state.default_context.unwrap()
    };
    if let Some(ctx) = state.contexts.get_mut(&handle) {
        ctx.refs = ctx.refs.saturating_add(1);
    }
    drop(state);
    if !write_ptr(out, handle, narrow()) {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    crate::teb::set_last_error(0);
    1
}

extern "win64" fn QueryActCtxW(
    _flags: u32,
    h: u64,
    _sub_instance: u64,
    class: u32,
    buffer: *mut u8,
    cb: usize,
    written_out: *mut u8,
) -> i32 {
    let nar = narrow();
    let (handle, manifest_len) = {
        let state = STATE.lock().unwrap();
        match state.contexts.get(&h) {
            Some(ctx) => (h, ctx.manifest.len()),
            None => return fail(ERROR_INVALID_HANDLE, 0),
        }
    };
    match class {
        // ActivationContextBasicInformation: HANDLE hActCtx, DWORD dwFlags.
        1 => {
            let size = if nar { 8 } else { 16 };
            write_size(written_out, size, nar);
            if buffer.is_null() || cb < size {
                return fail(ERROR_INSUFFICIENT_BUFFER, 0);
            }
            // SAFETY: buffer holds at least size bytes.
            unsafe {
                core::ptr::write_bytes(buffer, 0, size);
            }
            if !write_ptr(buffer, handle, nar) {
                return fail(ERROR_INVALID_PARAMETER, 0);
            }
            1
        }
        // ActivationContextManifestResourceName: return the manifest source string.
        7 => {
            let text = {
                let state = STATE.lock().unwrap();
                state
                    .contexts
                    .get(&h)
                    .and_then(|c| c.manifest_path.clone().or_else(|| c.source.clone()))
                    .unwrap_or_default()
            };
            let units: Vec<u16> = text.encode_utf16().chain(core::iter::once(0)).collect();
            let bytes = units.len() * 2;
            write_size(written_out, bytes, nar);
            if buffer.is_null() || cb < bytes {
                return fail(ERROR_INSUFFICIENT_BUFFER, 0);
            }
            // SAFETY: buffer has bytes length.
            unsafe { core::ptr::copy_nonoverlapping(units.as_ptr() as *const u8, buffer, bytes) };
            1
        }
        // ActivationContextDetailedInformation: only report zero assemblies and manifest size.
        2 => {
            let size = if nar { 24 } else { 48 };
            write_size(written_out, size, nar);
            if buffer.is_null() || cb < size {
                return fail(ERROR_INSUFFICIENT_BUFFER, 0);
            }
            // SAFETY: zero the fixed output header.
            unsafe { core::ptr::write_bytes(buffer, 0, size) };
            unsafe {
                if nar {
                    core::ptr::write_unaligned(buffer.add(0) as *mut u32, 1);
                    core::ptr::write_unaligned(buffer.add(4) as *mut u32, manifest_len as u32);
                } else {
                    core::ptr::write_unaligned(buffer.add(0) as *mut u32, 1);
                    core::ptr::write_unaligned(buffer.add(4) as *mut u32, manifest_len as u32);
                }
            }
            1
        }
        _ => fail(ERROR_INVALID_PARAMETER, 0),
    }
}

extern "win64" fn QueryActCtxSettingsW(
    _flags: u32,
    h: u64,
    _settings_name: *const u16,
    _namespace: *const u16,
    _buffer: *mut u8,
    _size: usize,
    written_out: *mut u8,
) -> i32 {
    write_size(written_out, 0, narrow());
    if STATE.lock().unwrap().contexts.contains_key(&h) {
        fail(ERROR_NOT_SUPPORTED, 0)
    } else {
        fail(ERROR_INVALID_HANDLE, 0)
    }
}

extern "win64" fn FindActCtxSectionStringW(
    _flags: u32,
    _ext_guid: *const u8,
    _section_id: u32,
    _string: *const u16,
    _out: *mut u8,
) -> i32 {
    fail(ERROR_SECTION_NOT_FOUND, 0)
}

extern "win64" fn FindActCtxSectionStringA(
    _flags: u32,
    _ext_guid: *const u8,
    _section_id: u32,
    _string: *const u8,
    _out: *mut u8,
) -> i32 {
    fail(ERROR_SECTION_NOT_FOUND, 0)
}

extern "win64" fn FindActCtxSectionGuid(
    _flags: u32,
    _ext_guid: *const u8,
    _section_id: u32,
    _guid: *const u8,
    _out: *mut u8,
) -> i32 {
    fail(ERROR_SECTION_NOT_FOUND, 0)
}

pub fn kernel32_exports() -> Vec<(&'static str, u64)> {
    alloc::vec![
        ("CreateActCtxW", CreateActCtxW as *const () as u64),
        ("CreateActCtxA", CreateActCtxA as *const () as u64),
        ("AddRefActCtx", AddRefActCtx as *const () as u64),
        ("ReleaseActCtx", ReleaseActCtx as *const () as u64),
        ("ZombifyActCtx", ZombifyActCtx as *const () as u64),
        ("ActivateActCtx", ActivateActCtx as *const () as u64),
        ("DeactivateActCtx", DeactivateActCtx as *const () as u64),
        ("GetCurrentActCtx", GetCurrentActCtx as *const () as u64),
        ("QueryActCtxW", QueryActCtxW as *const () as u64),
        ("QueryActCtxSettingsW", QueryActCtxSettingsW as *const () as u64),
        ("FindActCtxSectionStringW", FindActCtxSectionStringW as *const () as u64),
        ("FindActCtxSectionStringA", FindActCtxSectionStringA as *const () as u64),
        ("FindActCtxSectionGuid", FindActCtxSectionGuid as *const () as u64),
    ]
}
