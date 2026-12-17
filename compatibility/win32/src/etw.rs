//! Event Tracing for Windows, provider side. FerNT has no trace sessions:
//! a provider registers and its events are accepted and dropped, which is
//! what Windows does when no session has enabled the provider (EventWrite
//! succeeds). The enable callback is therefore never called, and classic
//! TraceEvent has no session handle to write to.
#![allow(non_snake_case)]
use crate::{error::*, kernel32::fail};
use alloc::{collections::BTreeMap, vec::Vec};
use os_std::sync::Mutex;

/// Registered providers by handle: their GUIDs.
static PROVIDERS: Mutex<BTreeMap<u64, [u8; 16]>> = Mutex::new(BTreeMap::new());
static NEXT: Mutex<u64> = Mutex::new(0x0e70_0001);

fn register(guid: *const u8) -> Result<u64, u32> {
    if guid.is_null() {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let mut g = [0u8; 16];
    // SAFETY: the caller's GUID.
    unsafe { core::ptr::copy_nonoverlapping(guid, g.as_mut_ptr(), 16) };
    let mut n = NEXT.lock().unwrap();
    let h = *n;
    *n += 2;
    PROVIDERS.lock().unwrap().insert(h, g);
    Ok(h)
}

extern "win64" fn EventRegister(guid: *const u8, _callback: u64, _context: u64, out: *mut u64) -> u32 {
    if out.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    match register(guid) {
        Ok(h) => {
            // SAFETY: the caller's REGHANDLE.
            unsafe { *out = h };
            ERROR_SUCCESS
        }
        Err(e) => e,
    }
}

extern "win64" fn EventUnregister(h: u64) -> u32 {
    if PROVIDERS.lock().unwrap().remove(&h).is_some() {
        ERROR_SUCCESS
    } else {
        ERROR_INVALID_HANDLE
    }
}

fn known(h: u64) -> u32 {
    if PROVIDERS.lock().unwrap().contains_key(&h) {
        ERROR_SUCCESS
    } else {
        ERROR_INVALID_HANDLE
    }
}

/// EventProviderSetTraits (2) and EventProviderUseDescriptorType (3) are
/// accepted; binary tracking (1) and the rest are not offered.
extern "win64" fn EventSetInformation(h: u64, class: u32, info: *const u8, len: u32) -> u32 {
    let e = known(h);
    if e != ERROR_SUCCESS {
        return e;
    }
    match class {
        2 | 3 if !info.is_null() && len > 0 => ERROR_SUCCESS,
        2 | 3 => ERROR_INVALID_PARAMETER,
        _ => ERROR_NOT_SUPPORTED,
    }
}

extern "win64" fn EventWrite(h: u64, desc: *const u8, _count: u32, _data: *const u8) -> u32 {
    if desc.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    known(h)
}

extern "win64" fn EventWriteEx(
    h: u64,
    desc: *const u8,
    _flags: u32,
    _activity: *const u8,
    _related: *const u8,
    _count: u32,
    _data: *const u8,
) -> u32 {
    if desc.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    known(h)
}

extern "win64" fn EventWriteString(h: u64, level: u8, keyword: u64, text: *const u16) -> u32 {
    if text.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let e = known(h);
    if e != ERROR_SUCCESS {
        return e;
    }
    if crate::VERBOSE.load(core::sync::atomic::Ordering::Relaxed) {
        let s = unsafe { crate::path::wide_to_string(text) }.unwrap_or_default();
        os_std::eprintln!("[etw] level={level} keyword={keyword:#x}: {s}");
    }
    ERROR_SUCCESS
}

extern "win64" fn EventEnabled(h: u64, desc: *const u8) -> i32 {
    if desc.is_null() {
        return 0;
    }
    if known(h) != ERROR_SUCCESS {
        return 0;
    }
    0
}

extern "win64" fn EventProviderEnabled(h: u64, _level: u8, _keyword: u64) -> i32 {
    if PROVIDERS.lock().unwrap().contains_key(&h) {
        0
    } else {
        0
    }
}

static ACTIVITY_ID: Mutex<[u8; 16]> = Mutex::new([0; 16]);

extern "win64" fn EventActivityIdControl(code: u32, activity: *mut u8) -> u32 {
    const EVENT_ACTIVITY_CTRL_GET_ID: u32 = 1;
    const EVENT_ACTIVITY_CTRL_SET_ID: u32 = 2;
    const EVENT_ACTIVITY_CTRL_CREATE_ID: u32 = 3;
    const EVENT_ACTIVITY_CTRL_GET_SET_ID: u32 = 4;
    const EVENT_ACTIVITY_CTRL_CREATE_SET_ID: u32 = 5;
    if activity.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let mut g = ACTIVITY_ID.lock().unwrap();
    match code {
        EVENT_ACTIVITY_CTRL_GET_ID => {
            // SAFETY: caller's GUID.
            unsafe { core::ptr::copy_nonoverlapping(g.as_ptr(), activity, 16) };
            ERROR_SUCCESS
        }
        EVENT_ACTIVITY_CTRL_SET_ID => {
            // SAFETY: caller's GUID.
            unsafe { core::ptr::copy_nonoverlapping(activity as *const u8, g.as_mut_ptr(), 16) };
            ERROR_SUCCESS
        }
        EVENT_ACTIVITY_CTRL_CREATE_ID | EVENT_ACTIVITY_CTRL_GET_SET_ID | EVENT_ACTIVITY_CTRL_CREATE_SET_ID => {
            for i in 0..16 {
                g[i] = g[i].wrapping_add((os_sys::clock(fernt_abi::CLOCK_MONOTONIC).unwrap_or(0) >> (i % 8)) as u8);
            }
            // SAFETY: caller's GUID.
            unsafe { core::ptr::copy_nonoverlapping(g.as_ptr(), activity, 16) };
            ERROR_SUCCESS
        }
        _ => ERROR_INVALID_PARAMETER,
    }
}

extern "win64" fn EventWriteStartScenario(
    h: u64,
    desc: *const u8,
    _activity: *const u8,
    _count: u32,
    _data: *const u8,
) -> u32 {
    if desc.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    known(h)
}

extern "win64" fn EventWriteEndScenario(
    h: u64,
    desc: *const u8,
    _activity: *const u8,
    _count: u32,
    _data: *const u8,
) -> u32 {
    if desc.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    known(h)
}

extern "win64" fn RegisterTraceGuidsA(
    callback: u64,
    context: u64,
    guid: *const u8,
    count: u32,
    guids: u64,
    mof_path: *const u8,
    mof_resource: *const u8,
    out: *mut u64,
) -> u32 {
    let _ = mof_path;
    let _ = mof_resource;
    RegisterTraceGuidsW(callback, context, guid, count, guids, core::ptr::null(), core::ptr::null(), out)
}

extern "win64" fn EventWriteTransfer(
    h: u64,
    desc: *const u8,
    _activity: *const u8,
    _related: *const u8,
    _count: u32,
    _data: *const u8,
) -> u32 {
    if desc.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    known(h)
}

/// Classic (MOF) providers register the same way.
#[allow(clippy::too_many_arguments)]
extern "win64" fn RegisterTraceGuidsW(
    _callback: u64,
    _context: u64,
    guid: *const u8,
    _count: u32,
    _guids: u64,
    _mof_path: *const u16,
    _mof_resource: *const u16,
    out: *mut u64,
) -> u32 {
    if out.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    match register(guid) {
        Ok(h) => {
            // SAFETY: the caller's TRACEHANDLE.
            unsafe { *out = h };
            ERROR_SUCCESS
        }
        Err(e) => e,
    }
}

extern "win64" fn UnregisterTraceGuids(h: u64) -> u32 {
    EventUnregister(h)
}

/// TraceMessage is a variadic WPP logging entry point. Only the fixed
/// header arguments are read here; no session exists to receive the
/// argument list, so it logs the header under -v and reports invalid handle.
extern "win64" fn TraceMessage(handle: u64, flags: u32, guid: *const u8, number: u16) -> u32 {
    if guid.is_null() && flags & 0x6 != 0 {
        return ERROR_INVALID_PARAMETER;
    }
    if crate::VERBOSE.load(core::sync::atomic::Ordering::Relaxed) {
        if !guid.is_null() && !crate::sysext::is_bad_read(guid as u64, 16) {
            let mut g = [0u8; 16];
            // SAFETY: readable 16-byte GUID from the caller.
            unsafe { core::ptr::copy_nonoverlapping(guid, g.as_mut_ptr(), 16) };
            os_std::eprintln!("[etw] TraceMessage handle={handle:#x} flags={flags:#x} number={number} guid={g:02x?}");
        } else {
            os_std::eprintln!("[etw] TraceMessage handle={handle:#x} flags={flags:#x} number={number}");
        }
    }
    ERROR_INVALID_HANDLE
}

/// Session handles come from the enable callback, which no session calls.
extern "win64" fn TraceEvent(_session: u64, header: *const u8) -> u32 {
    if header.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    ERROR_INVALID_HANDLE
}

extern "win64" fn GetTraceLoggerHandle(_buffer: *const u8) -> u64 {
    fail(ERROR_INVALID_HANDLE, u64::MAX)
}

/// Logger handles come only from GetTraceLoggerHandle, which has none.
extern "win64" fn GetTraceEnableFlags(_logger: u64) -> u32 {
    fail(ERROR_INVALID_HANDLE, 0)
}

extern "win64" fn GetTraceEnableLevel(_logger: u64) -> u8 {
    fail(ERROR_INVALID_HANDLE, 0)
}

const ERROR_WMI_INSTANCE_NOT_FOUND: u32 = 4201;

/// FerNT has no ETW sessions to start: a controller cannot create one.
extern "win64" fn StartTraceW(handle: *mut u64, _name: *const u16, props: *mut u8) -> u32 {
    if handle.is_null() || props.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    ERROR_NOT_SUPPORTED
}

/// No session exists for ControlTraceW to query, update, flush or stop.
extern "win64" fn ControlTraceW(_handle: u64, _name: *const u16, props: *mut u8, _code: u32) -> u32 {
    if props.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    ERROR_WMI_INSTANCE_NOT_FOUND
}

/// A consumer finds neither a real-time session nor log file support.
extern "win64" fn OpenTraceW(logfile: *mut u8) -> u64 {
    if logfile.is_null() {
        return fail(ERROR_INVALID_PARAMETER, u64::MAX);
    }
    fail(ERROR_WMI_INSTANCE_NOT_FOUND, u64::MAX)
}

extern "win64" fn ProcessTrace(_handles: *const u64, _count: u32, _start: *const u64, _end: *const u64) -> u32 {
    ERROR_INVALID_HANDLE
}

extern "win64" fn CloseTrace(_handle: u64) -> u32 {
    ERROR_INVALID_HANDLE
}

pub fn exports() -> Vec<(&'static str, u64)> {
    export_table![
        EventRegister,
        EventUnregister,
        EventSetInformation,
        EventWrite,
        EventWriteEx,
        EventWriteString,
        EventEnabled,
        EventProviderEnabled,
        EventActivityIdControl,
        EventWriteStartScenario,
        EventWriteEndScenario,
        EventWriteTransfer,
        RegisterTraceGuidsW,
        RegisterTraceGuidsA,
        UnregisterTraceGuids,
        TraceMessage,
        TraceEvent,
        GetTraceLoggerHandle,
        GetTraceEnableFlags,
        GetTraceEnableLevel,
        StartTraceW,
        ControlTraceW,
        OpenTraceW,
        ProcessTrace,
        CloseTrace,
    ]
}
