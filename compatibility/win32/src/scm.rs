// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Service Control Manager (SCM) APIs in `advapi32.dll`, backed by
//! `/ProgramData/FerNT/Run/services/*.service` and `HKLM\SYSTEM\CurrentControlSet\Services`.

#![allow(non_snake_case)]

use crate::error::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_HANDLE,
    ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED,
};

const ERROR_SERVICE_ALREADY_RUNNING: u32 = 1056;
const ERROR_SERVICE_DOES_NOT_EXIST: u32 = 1060;
const ERROR_SERVICE_NOT_ACTIVE: u32 = 1062;
use crate::kernel32::fail;
use crate::path;
use crate::sysdrv;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};
use os_std::sync::Mutex;

const SVC_DIR: &str = "/ProgramData/FerNT/Run/services";
const SERVICE_KERNEL_DRIVER: u32 = 1;
const SERVICE_WIN32_OWN_PROCESS: u32 = 0x10;
const SERVICE_STOPPED: u32 = 1;
const SERVICE_RUNNING: u32 = 4;
const SERVICE_PAUSED: u32 = 7;

const SERVICE_CONTROL_STOP: u32 = 1;
const SERVICE_CONTROL_PAUSE: u32 = 2;
const SERVICE_CONTROL_CONTINUE: u32 = 3;
const SERVICE_CONTROL_INTERROGATE: u32 = 4;

#[derive(Clone)]
struct ServiceRecord {
    name: String,
    display_name: String,
    bin_path: String,
    start_type: u32,
    service_type: u32,
    error_control: u32,
    state: u32,
    pid: u32,
}

impl ServiceRecord {
    fn to_text(&self) -> String {
        format!(
            "name={}\ndisplay={}\nbin={}\nstart={}\ntype={}\nerror={}\nstate={}\npid={}\n",
            self.name,
            self.display_name,
            self.bin_path,
            self.start_type,
            self.service_type,
            self.error_control,
            self.state,
            self.pid
        )
    }

    fn from_text(text: &str) -> Option<Self> {
        let get =
            |k: &str| text.lines().find_map(|l| l.split_once('=').filter(|(key, _)| *key == k).map(|(_, v)| v.trim()));
        let name = String::from(get("name")?);
        Some(Self {
            display_name: String::from(get("display").unwrap_or(&name)),
            name,
            bin_path: String::from(get("bin").unwrap_or("")),
            start_type: get("start").and_then(|v| v.parse().ok()).unwrap_or(3),
            service_type: get("type").and_then(|v| v.parse().ok()).unwrap_or(SERVICE_WIN32_OWN_PROCESS),
            error_control: get("error").and_then(|v| v.parse().ok()).unwrap_or(1),
            state: get("state").and_then(|v| v.parse().ok()).unwrap_or(SERVICE_STOPPED),
            pid: get("pid").and_then(|v| v.parse().ok()).unwrap_or(0),
        })
    }
}

fn svc_path(name: &str) -> String {
    format!("{SVC_DIR}/{}.service", name.to_ascii_lowercase())
}

fn load_service(name: &str) -> Option<ServiceRecord> {
    if let Ok(text) = os_std::fs::read_to_string(&svc_path(name)) {
        if let Some(mut rec) = ServiceRecord::from_text(&text) {
            // The registry is the source of truth for a kernel driver's
            // ImagePath/Start/Type; the .service file keeps its runtime state.
            if rec.service_type == SERVICE_KERNEL_DRIVER {
                if let Some(cfg) = sysdrv::registry_load_driver_service(name) {
                    rec.display_name = cfg.display_name;
                    rec.bin_path = cfg.image_path;
                    rec.start_type = cfg.start_type;
                    rec.service_type = cfg.service_type;
                    rec.error_control = cfg.error_control;
                }
            }
            return Some(rec);
        }
    }
    // Kernel driver services live in the Windows registry even before they
    // are started; runtime state is kept in the .service record.
    let cfg = sysdrv::registry_load_driver_service(name)?;
    Some(ServiceRecord {
        name: cfg.name,
        display_name: cfg.display_name,
        bin_path: cfg.image_path,
        start_type: cfg.start_type,
        service_type: cfg.service_type,
        error_control: cfg.error_control,
        state: SERVICE_STOPPED,
        pid: 0,
    })
}

fn save_service(rec: &ServiceRecord) -> bool {
    let _ = os_std::fs::create_dir_all(SVC_DIR);
    os_std::fs::write(&svc_path(&rec.name), rec.to_text().as_bytes()).is_ok()
}

fn list_services() -> Vec<ServiceRecord> {
    let mut out = Vec::new();
    if let Ok(entries) = os_std::fs::read_dir(SVC_DIR) {
        for entry in entries {
            let name = entry.file_name();
            if name.ends_with(".service") {
                if let Ok(text) = os_std::fs::read_to_string(format!("{SVC_DIR}/{name}")) {
                    if let Some(rec) = ServiceRecord::from_text(&text) {
                        out.push(rec);
                    }
                }
            }
        }
    }
    for cfg in sysdrv::registry_list_driver_services() {
        if !out.iter().any(|r| r.name.eq_ignore_ascii_case(&cfg.name)) {
            out.push(ServiceRecord {
                name: cfg.name,
                display_name: cfg.display_name,
                bin_path: cfg.image_path,
                start_type: cfg.start_type,
                service_type: cfg.service_type,
                error_control: cfg.error_control,
                state: SERVICE_STOPPED,
                pid: 0,
            });
        }
    }
    out
}

#[derive(Clone)]
enum ScHandle {
    Manager,
    Service(String),
}

static HANDLES: Mutex<BTreeMap<u64, ScHandle>> = Mutex::new(BTreeMap::new());
static NEXT_HANDLE: AtomicU32 = AtomicU32::new(0x5c00);

fn alloc_handle(kind: ScHandle) -> u64 {
    let h = NEXT_HANDLE.fetch_add(4, Ordering::Relaxed) as u64;
    HANDLES.lock().unwrap().insert(h, kind);
    h
}

fn get_service_name(h: u64) -> Option<String> {
    match HANDLES.lock().unwrap().get(&h) {
        Some(ScHandle::Service(name)) => Some(name.clone()),
        _ => None,
    }
}

fn write_status(out: *mut u8, rec: &ServiceRecord) {
    if out.is_null() {
        return;
    }
    // SERVICE_STATUS: 7 u32s (28 bytes)
    let words = [rec.service_type, rec.state, 0x05, 0, 0, 0, 0];
    unsafe {
        core::ptr::copy_nonoverlapping(words.as_ptr() as *const u8, out, 28);
    }
}

extern "win64" fn OpenSCManagerW(machine: *const u16, database: *const u16, _access: u32) -> u64 {
    let (m, d) = unsafe { (path::wide_to_string(machine), path::wide_to_string(database)) };
    if m.is_some_and(|m| !m.is_empty()) {
        return fail(ERROR_NOT_SUPPORTED, 0);
    }
    if d.is_some_and(|d| !d.is_empty() && d != "ServicesActive") {
        return fail(1065, 0);
    }
    alloc_handle(ScHandle::Manager)
}

extern "win64" fn OpenSCManagerA(machine: *const u8, database: *const u8, access: u32) -> u64 {
    let (m, d) = unsafe { (path::ansi_to_wide(machine), path::ansi_to_wide(database)) };
    OpenSCManagerW(
        m.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
        d.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
        access,
    )
}

extern "win64" fn CloseServiceHandle(h: u64) -> i32 {
    if HANDLES.lock().unwrap().remove(&h).is_some() {
        1
    } else {
        fail(ERROR_INVALID_HANDLE, 0)
    }
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn CreateServiceW(
    manager: u64,
    name: *const u16,
    display: *const u16,
    _access: u32,
    service_type: u32,
    start_type: u32,
    error_ctrl: u32,
    bin_path: *const u16,
    _load_group: *const u16,
    _tag_id: *mut u32,
    _deps: *const u16,
    _user: *const u16,
    _pass: *const u16,
) -> u64 {
    if !matches!(HANDLES.lock().unwrap().get(&manager), Some(ScHandle::Manager)) {
        return fail(ERROR_INVALID_HANDLE, 0);
    }
    let Some(name) = (unsafe { path::wide_to_string(name) }) else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    if name.is_empty() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let display_name = unsafe { path::wide_to_string(display) }.unwrap_or_else(|| name.clone());
    let bin_path = unsafe { path::wide_to_string(bin_path) }.unwrap_or_default();
    let service_type = if service_type == 0 { SERVICE_WIN32_OWN_PROCESS } else { service_type };
    if service_type == SERVICE_KERNEL_DRIVER {
        if let Err(e) = sysdrv::registry_create_driver_service(&name, &display_name, &bin_path, start_type, error_ctrl)
        {
            return fail(e, 0);
        }
    }
    let rec = ServiceRecord {
        name: name.clone(),
        display_name,
        bin_path,
        start_type,
        service_type,
        error_control: error_ctrl,
        state: SERVICE_STOPPED,
        pid: 0,
    };
    if !save_service(&rec) {
        if service_type == SERVICE_KERNEL_DRIVER {
            let _ = sysdrv::registry_delete_driver_service(&name);
        }
        return fail(ERROR_ACCESS_DENIED, 0);
    }
    alloc_handle(ScHandle::Service(name))
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn CreateServiceA(
    manager: u64,
    name: *const u8,
    display: *const u8,
    access: u32,
    service_type: u32,
    start_type: u32,
    error_ctrl: u32,
    bin_path: *const u8,
    load_group: *const u8,
    tag_id: *mut u32,
    deps: *const u8,
    user: *const u8,
    pass: *const u8,
) -> u64 {
    let (n, d, b) = unsafe { (path::ansi_to_wide(name), path::ansi_to_wide(display), path::ansi_to_wide(bin_path)) };
    let _ = (load_group, deps, user, pass);
    CreateServiceW(
        manager,
        n.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
        d.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
        access,
        service_type,
        start_type,
        error_ctrl,
        b.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
        core::ptr::null(),
        tag_id,
        core::ptr::null(),
        core::ptr::null(),
        core::ptr::null(),
    )
}

extern "win64" fn OpenServiceW(manager: u64, name: *const u16, _access: u32) -> u64 {
    if !matches!(HANDLES.lock().unwrap().get(&manager), Some(ScHandle::Manager)) {
        return fail(ERROR_INVALID_HANDLE, 0);
    }
    let Some(name) = (unsafe { path::wide_to_string(name) }) else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    if load_service(&name).is_none() {
        return fail(ERROR_SERVICE_DOES_NOT_EXIST, 0);
    }
    alloc_handle(ScHandle::Service(name))
}

extern "win64" fn OpenServiceA(manager: u64, name: *const u8, access: u32) -> u64 {
    let n = unsafe { path::ansi_to_wide(name) };
    OpenServiceW(manager, n.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()), access)
}

extern "win64" fn DeleteService(h: u64) -> i32 {
    let Some(name) = get_service_name(h) else {
        return fail(ERROR_INVALID_HANDLE, 0);
    };
    let rec = load_service(&name);
    if rec.as_ref().is_some_and(|r| r.service_type == SERVICE_KERNEL_DRIVER && r.state == SERVICE_RUNNING) {
        if let Err(e) = sysdrv::stop_driver(&name) {
            return fail(e.win32(), 0);
        }
    }
    let mut removed = false;
    if rec.is_some_and(|r| r.service_type == SERVICE_KERNEL_DRIVER) {
        let e = sysdrv::registry_delete_driver_service(&name);
        if e == 0 {
            removed = true;
        } else if e != ERROR_FILE_NOT_FOUND {
            return fail(e, 0);
        }
    }
    if os_std::fs::remove_file(&svc_path(&name)).is_ok() {
        removed = true;
    }
    if removed {
        1
    } else {
        fail(ERROR_SERVICE_DOES_NOT_EXIST, 0)
    }
}

extern "win64" fn StartServiceW(h: u64, _argc: u32, _argv: *const u64) -> i32 {
    let Some(name) = get_service_name(h) else {
        return fail(ERROR_INVALID_HANDLE, 0);
    };
    let Some(mut rec) = load_service(&name) else {
        return fail(ERROR_SERVICE_DOES_NOT_EXIST, 0);
    };
    if rec.state == SERVICE_RUNNING {
        return fail(ERROR_SERVICE_ALREADY_RUNNING, 0);
    }
    if rec.start_type == 4 {
        return fail(1058, 0); // ERROR_SERVICE_DISABLED
    }
    if rec.bin_path.is_empty() {
        return fail(ERROR_FILE_NOT_FOUND, 0);
    }
    if rec.service_type == SERVICE_KERNEL_DRIVER {
        if let Err(e) = sysdrv::start_driver(&name, &rec.bin_path) {
            if crate::VERBOSE.load(core::sync::atomic::Ordering::Relaxed) {
                os_std::eprintln!("winrun: driver {name}: {} (NTSTATUS {:#010x})", e.describe(), e.status());
            }
            return fail(e.win32(), 0);
        }
        rec.pid = 0;
        rec.state = SERVICE_RUNNING;
        save_service(&rec);
        return 1;
    }
    let fernt = match crate::kernel32::locate(&rec.bin_path) {
        Ok((fernt, true)) => fernt,
        _ => return fail(ERROR_FILE_NOT_FOUND, 0),
    };
    let mut cmd = os_std::process::Command::new(if fernt.to_ascii_lowercase().ends_with(".exe") {
        "/FerNT/System32/winrun"
    } else {
        &fernt
    });
    if fernt.to_ascii_lowercase().ends_with(".exe") {
        cmd.arg(&fernt);
    }
    match cmd.spawn() {
        Ok(child) => rec.pid = child.id() as u32,
        Err(_) => return fail(ERROR_ACCESS_DENIED, 0),
    }
    rec.state = SERVICE_RUNNING;
    save_service(&rec);
    1
}

extern "win64" fn StartServiceA(h: u64, argc: u32, argv: *const u64) -> i32 {
    StartServiceW(h, argc, argv)
}

extern "win64" fn ControlService(h: u64, control: u32, status: *mut u8) -> i32 {
    let Some(name) = get_service_name(h) else {
        return fail(ERROR_INVALID_HANDLE, 0);
    };
    let Some(mut rec) = load_service(&name) else {
        return fail(ERROR_SERVICE_DOES_NOT_EXIST, 0);
    };
    match control {
        SERVICE_CONTROL_STOP => {
            if rec.state == SERVICE_STOPPED {
                return fail(ERROR_SERVICE_NOT_ACTIVE, 0);
            }
            if rec.service_type == SERVICE_KERNEL_DRIVER {
                if let Err(e) = sysdrv::stop_driver(&name) {
                    return fail(e.win32(), 0);
                }
            } else if rec.pid != 0 {
                let _ = os_sys::kill(rec.pid as u64);
                rec.pid = 0;
            }
            rec.pid = 0;
            rec.state = SERVICE_STOPPED;
            save_service(&rec);
        }
        SERVICE_CONTROL_PAUSE | SERVICE_CONTROL_CONTINUE => {
            if rec.service_type == SERVICE_KERNEL_DRIVER {
                return fail(ERROR_NOT_SUPPORTED, 0);
            }
            rec.state = if control == SERVICE_CONTROL_PAUSE { SERVICE_PAUSED } else { SERVICE_RUNNING };
            save_service(&rec);
        }
        SERVICE_CONTROL_INTERROGATE => {}
        _ => return fail(ERROR_INVALID_PARAMETER, 0),
    }
    write_status(status, &rec);
    1
}

extern "win64" fn QueryServiceStatus(h: u64, status: *mut u8) -> i32 {
    let Some(name) = get_service_name(h) else {
        return fail(ERROR_INVALID_HANDLE, 0);
    };
    let Some(rec) = load_service(&name) else {
        return fail(ERROR_SERVICE_DOES_NOT_EXIST, 0);
    };
    write_status(status, &rec);
    1
}

extern "win64" fn QueryServiceStatusEx(h: u64, level: u32, buf: *mut u8, size: u32, needed: *mut u32) -> i32 {
    if level != 0 {
        return fail(124, 0); // ERROR_INVALID_LEVEL
    }
    if !needed.is_null() {
        unsafe { *needed = 36 };
    }
    if buf.is_null() || size < 36 {
        return fail(122, 0); // ERROR_INSUFFICIENT_BUFFER
    }
    let Some(name) = get_service_name(h) else {
        return fail(ERROR_INVALID_HANDLE, 0);
    };
    let Some(rec) = load_service(&name) else {
        return fail(ERROR_SERVICE_DOES_NOT_EXIST, 0);
    };
    write_status(buf, &rec);
    unsafe {
        *(buf.add(28) as *mut u32) = rec.pid;
        *(buf.add(32) as *mut u32) = 0; // ServiceFlags
    }
    1
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn ChangeServiceConfigW(
    h: u64,
    service_type: u32,
    start_type: u32,
    error_ctrl: u32,
    bin_path: *const u16,
    _group: *const u16,
    _tag: *mut u32,
    _deps: *const u16,
    _user: *const u16,
    _pass: *const u16,
    display: *const u16,
) -> i32 {
    let Some(name) = get_service_name(h) else {
        return fail(ERROR_INVALID_HANDLE, 0);
    };
    let Some(mut rec) = load_service(&name) else {
        return fail(ERROR_SERVICE_DOES_NOT_EXIST, 0);
    };
    if rec.service_type == SERVICE_KERNEL_DRIVER && service_type != 0xFFFF_FFFF && service_type != SERVICE_KERNEL_DRIVER
    {
        return fail(ERROR_NOT_SUPPORTED, 0);
    }
    if start_type != 0xFFFF_FFFF {
        rec.start_type = start_type;
    }
    if let Some(b) = unsafe { path::wide_to_string(bin_path) } {
        if !b.is_empty() {
            rec.bin_path = b;
        }
    }
    if let Some(d) = unsafe { path::wide_to_string(display) } {
        if !d.is_empty() {
            rec.display_name = d;
        }
    }
    if error_ctrl != 0xFFFF_FFFF {
        rec.error_control = error_ctrl;
    }
    if rec.service_type == SERVICE_KERNEL_DRIVER {
        if let Err(e) = sysdrv::registry_create_driver_service(
            &rec.name,
            &rec.display_name,
            &rec.bin_path,
            rec.start_type,
            rec.error_control,
        ) {
            return fail(e, 0);
        }
    }
    if save_service(&rec) {
        1
    } else {
        fail(ERROR_ACCESS_DENIED, 0)
    }
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn ChangeServiceConfigA(
    h: u64,
    service_type: u32,
    start_type: u32,
    error_ctrl: u32,
    bin_path: *const u8,
    group: *const u8,
    tag: *mut u32,
    deps: *const u8,
    user: *const u8,
    pass: *const u8,
    display: *const u8,
) -> i32 {
    let _ = (group, deps, user, pass);
    let (b, d) = unsafe { (path::ansi_to_wide(bin_path), path::ansi_to_wide(display)) };
    ChangeServiceConfigW(
        h,
        service_type,
        start_type,
        error_ctrl,
        b.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
        core::ptr::null(),
        tag,
        core::ptr::null(),
        core::ptr::null(),
        core::ptr::null(),
        d.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
    )
}

fn put_u32(p: *mut u8, off: usize, v: u32) {
    // SAFETY: caller checked the output buffer bounds.
    unsafe { core::ptr::write_unaligned(p.add(off) as *mut u32, v) };
}

fn put_ptr(p: *mut u8, off: usize, value: u64, narrow: bool) {
    if narrow {
        // SAFETY: as above; a 32-bit caller's pointer fits in a DWORD.
        unsafe { core::ptr::write_unaligned(p.add(off) as *mut u32, value as u32) };
    } else {
        // SAFETY: as above.
        unsafe { core::ptr::write_unaligned(p.add(off) as *mut u64, value) };
    }
}

fn string_bytes(s: &str, wide: bool) -> usize {
    if wide {
        (s.encode_utf16().count() + 1) * 2
    } else {
        s.as_bytes().len() + 1
    }
}

/// Writes a NUL-terminated UTF-16 or ANSI string at `at` and returns its start.
fn write_c_string(at: *mut u8, s: &str, wide: bool) -> *mut u8 {
    let start = at;
    let mut p = at;
    if wide {
        for u in s.encode_utf16().chain(core::iter::once(0)) {
            // SAFETY: caller reserved string_bytes(s, true) bytes at at.
            unsafe { core::ptr::write_unaligned(p as *mut u16, u) };
            p = unsafe { p.add(2) };
        }
    } else {
        for b in s.as_bytes().iter().copied().chain(core::iter::once(0)) {
            // SAFETY: caller reserved string_bytes(s, false) bytes at at.
            unsafe { *p = b };
            p = unsafe { p.add(1) };
        }
    }
    start
}

fn query_service_config(h: u64, config: *mut u8, size: u32, needed: *mut u32, wide: bool) -> i32 {
    let Some(name) = get_service_name(h) else {
        return fail(ERROR_INVALID_HANDLE, 0);
    };
    let Some(rec) = load_service(&name) else {
        return fail(ERROR_SERVICE_DOES_NOT_EXIST, 0);
    };
    let narrow = crate::wow64::is_active();
    let fixed = if narrow { 36usize } else { 64usize };
    let bin_bytes = string_bytes(&rec.bin_path, wide);
    let disp_bytes = string_bytes(&rec.display_name, wide);
    let needed_bytes = fixed + bin_bytes + disp_bytes;
    if !needed.is_null() {
        // SAFETY: caller's out pointer.
        unsafe { *needed = needed_bytes as u32 };
    }
    if config.is_null() || (size as usize) < needed_bytes {
        return fail(ERROR_INSUFFICIENT_BUFFER, 0);
    }
    put_u32(config, 0, rec.service_type);
    put_u32(config, 4, rec.start_type);
    put_u32(config, 8, rec.error_control);
    if !narrow {
        put_u32(config, 12, 0);
    }
    let field = |i: usize| if narrow { 12 + i * 4 } else { 16 + i * 8 };
    put_ptr(config, field(1), 0, narrow); // lpLoadOrderGroup
    put_ptr(config, field(2), 0, narrow); // lpdwTagId
    put_ptr(config, field(3), 0, narrow); // lpDependencies
    put_ptr(config, field(4), 0, narrow); // lpServiceStartName
                                          // SAFETY: config is non-null and the caller's buffer holds needed_bytes.
    let mut cursor = unsafe { config.add(fixed) };
    let bin_ptr = write_c_string(cursor, &rec.bin_path, wide) as u64;
    cursor = unsafe { cursor.add(bin_bytes) };
    let disp_ptr = write_c_string(cursor, &rec.display_name, wide) as u64;
    put_ptr(config, field(0), bin_ptr, narrow); // lpBinaryPathName
    put_ptr(config, field(5), disp_ptr, narrow); // lpDisplayName
    1
}

extern "win64" fn QueryServiceConfigW(h: u64, config: *mut u8, size: u32, needed: *mut u32) -> i32 {
    query_service_config(h, config, size, needed, true)
}

extern "win64" fn QueryServiceConfigA(h: u64, config: *mut u8, size: u32, needed: *mut u32) -> i32 {
    query_service_config(h, config, size, needed, false)
}

fn enum_services_status_ex(
    manager: u64,
    buf: *mut u8,
    buf_size: u32,
    bytes_needed: *mut u32,
    services_returned: *mut u32,
    wide: bool,
) -> i32 {
    if !matches!(HANDLES.lock().unwrap().get(&manager), Some(ScHandle::Manager)) {
        return fail(ERROR_INVALID_HANDLE, 0);
    }
    let svcs = list_services();
    let narrow = crate::wow64::is_active();
    let ptr_size = if narrow { 4usize } else { 8usize };
    let entry_size = if narrow { 44usize } else { 56usize };
    let status_off = ptr_size * 2;
    let total_structs = svcs.len() * entry_size;
    let total_strings: usize =
        svcs.iter().map(|s| string_bytes(&s.name, wide) + string_bytes(&s.display_name, wide)).sum();
    let needed = (total_structs + total_strings) as u32;
    if !bytes_needed.is_null() {
        // SAFETY: caller's out pointer.
        unsafe { *bytes_needed = needed };
    }
    if !services_returned.is_null() {
        // SAFETY: as above.
        unsafe { *services_returned = 0 };
    }
    if buf.is_null() || buf_size < needed {
        return fail(234, 0); // ERROR_MORE_DATA
    }
    // SAFETY: buf is non-null and holds at least needed bytes (checked).
    let mut str_cursor = unsafe { buf.add(total_structs) };
    for (i, s) in svcs.iter().enumerate() {
        // SAFETY: i * entry_size < total_structs <= buf_size.
        let base = unsafe { buf.add(i * entry_size) };
        let name_ptr = write_c_string(str_cursor, &s.name, wide) as u64;
        str_cursor = unsafe { str_cursor.add(string_bytes(&s.name, wide)) };
        let disp_ptr = write_c_string(str_cursor, &s.display_name, wide) as u64;
        str_cursor = unsafe { str_cursor.add(string_bytes(&s.display_name, wide)) };
        put_ptr(base, 0, name_ptr, narrow);
        put_ptr(base, ptr_size, disp_ptr, narrow);
        // SAFETY: SERVICE_STATUS_PROCESS starts at status_off inside base.
        write_status(unsafe { base.add(status_off) }, s);
        put_u32(base, status_off + 28, s.pid);
        put_u32(base, status_off + 32, 0); // ServiceFlags
    }
    if !services_returned.is_null() {
        // SAFETY: as above.
        unsafe { *services_returned = svcs.len() as u32 };
    }
    1
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn EnumServicesStatusExW(
    manager: u64,
    _info_level: u32,
    _service_type: u32,
    _service_state: u32,
    buf: *mut u8,
    buf_size: u32,
    bytes_needed: *mut u32,
    services_returned: *mut u32,
    _resume_handle: *mut u32,
    _group: *const u16,
) -> i32 {
    enum_services_status_ex(manager, buf, buf_size, bytes_needed, services_returned, true)
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn EnumServicesStatusExA(
    manager: u64,
    _info_level: u32,
    _service_type: u32,
    _service_state: u32,
    buf: *mut u8,
    buf_size: u32,
    bytes_needed: *mut u32,
    services_returned: *mut u32,
    _resume_handle: *mut u32,
    _group: *const u8,
) -> i32 {
    enum_services_status_ex(manager, buf, buf_size, bytes_needed, services_returned, false)
}

extern "win64" fn RegisterServiceCtrlHandlerW(name: *const u16, handler: u64) -> u64 {
    RegisterServiceCtrlHandlerExW(name, handler, 0)
}

extern "win64" fn RegisterServiceCtrlHandlerExW(name: *const u16, _handler: u64, _ctx: u64) -> u64 {
    let Some(name) = (unsafe { path::wide_to_string(name) }) else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    alloc_handle(ScHandle::Service(name))
}

extern "win64" fn SetServiceStatus(h: u64, status: *const u8) -> i32 {
    if status.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let Some(name) = get_service_name(h) else {
        return fail(ERROR_INVALID_HANDLE, 0);
    };
    if let Some(mut rec) = load_service(&name) {
        rec.service_type = unsafe { *(status as *const u32) };
        rec.state = unsafe { *(status.add(4) as *const u32) };
        save_service(&rec);
    }
    1
}

pub fn exports() -> Vec<(&'static str, u64)> {
    export_table![
        OpenSCManagerW,
        OpenSCManagerA,
        CloseServiceHandle,
        CreateServiceW,
        CreateServiceA,
        OpenServiceW,
        OpenServiceA,
        DeleteService,
        StartServiceW,
        StartServiceA,
        ControlService,
        QueryServiceStatus,
        QueryServiceStatusEx,
        QueryServiceConfigW,
        QueryServiceConfigA,
        ChangeServiceConfigW,
        ChangeServiceConfigA,
        EnumServicesStatusExW,
        EnumServicesStatusExA,
        RegisterServiceCtrlHandlerW,
        RegisterServiceCtrlHandlerExW,
        SetServiceStatus,
    ]
}
