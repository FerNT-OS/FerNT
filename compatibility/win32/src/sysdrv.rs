// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Windows kernel driver (`.sys`) host: PE32+ validation, the isolated
//! user-mode driver shim host, DriverEntry invocation, a tiny kernel import
//! surface (I/O objects, IRPs and pool memory), and the driver service
//! registry keys under `HKLM\SYSTEM\CurrentControlSet\Services`.
//!
//! FerNT has no NT kernel ABI in ring 0: this host runs a tightly bounded
//! native-subsystem PE32+ driver in the winrun process with real Windows x64
//! object layouts and ABI calls. It only loads images whose imports all
//! resolve to the explicit shim table below; real drivers importing
//! `ntoskrnl` exports or WDF/KMDF that FerNT does not provide are rejected
//! with an explicit status before any driver code executes.

#![allow(non_snake_case)]

use crate::error::*;
use crate::mem::{self, Prot};
use crate::registry;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::arch::global_asm;
use core::sync::atomic::{AtomicU64, Ordering};
use fernt_win_sysdrv::abi;
use fernt_win_sysdrv::service as drvsvc;
use fernt_win_sysdrv::{
    import_status, resolve_imports, validate, write_import, DriverError as ImageError, ImportError, KernelApi,
};
use os_std::sync::Mutex;

const HKLM: u64 = 0xFFFF_FFFF_8000_0002;
const KEY_QUERY_VALUE: u32 = 0x1;
const KEY_SET_VALUE: u32 = 0x2;
const KEY_CREATE_SUB_KEY: u32 = 0x4;
const KEY_ENUMERATE_SUB_KEYS: u32 = 0x8;
const KEY_ALL_ACCESS: u32 = 0x000f_003f;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_DWORD: u32 = 4;

const ERROR_SERVICE_ALREADY_RUNNING: u32 = 1056;
const ERROR_SERVICE_NOT_ACTIVE: u32 = 1062;
const STATUS_CONFLICTING_ADDRESSES: u32 = 0xC000_0018;

/// `SeLoadDriverPrivilege` LUID in FerNT's token model (admin/root).
const SE_LOAD_DRIVER_PRIVILEGE: u32 = 10;
const MAX_STACK: usize = 4 << 20;
const MIN_STACK: usize = 256 << 10;
const DRIVER_OBJECT_PAGE: usize = 4096;
const MAX_DEVICE_EXTENSION: usize = 1 << 20;
const MAX_POOL_ALLOCATION: usize = 64 << 20;
const DRIVER_OBJECT_EXT_OFFSET: usize = 0x200;
const DRIVER_NAME_BUFFER_OFFSET: usize = 0x700;
const REGISTRY_PATH_BUFFER_OFFSET: usize = 0x400;
const MAX_REGISTRY_PATH_UNITS: usize = 255;

/// A driver load/start failure with both NTSTATUS and Win32 error mappings.
#[derive(Clone, Debug)]
pub enum DriverError {
    Privilege,
    NotFound,
    Io(String),
    InvalidImage(ImageError),
    Import(ImportError),
    NoMemory,
    Conflict,
    EntryFailed(u32),
    AlreadyLoaded,
    NotLoaded,
    NoDevice,
    InvalidRequest,
    BadConfig(u32),
}

impl DriverError {
    pub fn status(&self) -> u32 {
        match self {
            DriverError::Privilege => STATUS_ACCESS_DENIED,
            DriverError::NotFound => STATUS_OBJECT_NAME_NOT_FOUND,
            DriverError::Io(_) => STATUS_UNSUCCESSFUL,
            DriverError::InvalidImage(e) => e.status(),
            DriverError::Import(e) => import_status(e),
            DriverError::NoMemory => abi::STATUS_INSUFFICIENT_RESOURCES,
            DriverError::Conflict => STATUS_CONFLICTING_ADDRESSES,
            DriverError::EntryFailed(s) => *s,
            DriverError::AlreadyLoaded => STATUS_OBJECT_NAME_COLLISION,
            DriverError::NotLoaded => STATUS_UNSUCCESSFUL,
            DriverError::NoDevice | DriverError::InvalidRequest => abi::STATUS_INVALID_DEVICE_REQUEST,
            DriverError::BadConfig(_) => STATUS_INVALID_PARAMETER,
        }
    }

    pub fn win32(&self) -> u32 {
        match self {
            DriverError::Privilege => ERROR_ACCESS_DENIED,
            DriverError::NotFound => ERROR_FILE_NOT_FOUND,
            DriverError::Io(_) => ERROR_GEN_FAILURE,
            DriverError::InvalidImage(e) => status_to_win32(e.status()),
            DriverError::Import(e) => status_to_win32(import_status(e)),
            DriverError::NoMemory => ERROR_NOT_ENOUGH_MEMORY,
            DriverError::Conflict => ERROR_INVALID_ADDRESS,
            DriverError::EntryFailed(s) => status_to_win32(*s),
            DriverError::AlreadyLoaded => ERROR_SERVICE_ALREADY_RUNNING,
            DriverError::NotLoaded => ERROR_SERVICE_NOT_ACTIVE,
            DriverError::NoDevice | DriverError::InvalidRequest => ERROR_GEN_FAILURE,
            DriverError::BadConfig(e) => *e,
        }
    }

    pub fn describe(&self) -> String {
        match self {
            DriverError::Privilege => String::from("requires SeLoadDriverPrivilege (administrator)"),
            DriverError::NotFound => String::from("driver image not found"),
            DriverError::Io(e) => format!("driver I/O error: {e}"),
            DriverError::InvalidImage(e) => e.to_string(),
            DriverError::Import(e) => e.to_string(),
            DriverError::NoMemory => String::from("out of memory for driver image"),
            DriverError::Conflict => String::from("driver fixed image base is already in use"),
            DriverError::EntryFailed(s) => format!("DriverEntry returned NTSTATUS {s:#010x}"),
            DriverError::AlreadyLoaded => String::from("driver service is already loaded"),
            DriverError::NotLoaded => String::from("driver service is not loaded"),
            DriverError::NoDevice => String::from("driver has no device object"),
            DriverError::InvalidRequest => String::from("invalid driver request or dispatch pointer"),
            DriverError::BadConfig(e) => format!("invalid driver service configuration (win32 {e})"),
        }
    }
}

/// Configuration read from `HKLM\SYSTEM\CurrentControlSet\Services\<name>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriverServiceConfig {
    pub name: String,
    pub display_name: String,
    pub image_path: String,
    pub service_type: u32,
    pub start_type: u32,
    pub error_control: u32,
}

struct DeviceRecord {
    driver: u64,
    block_base: u64,
    block_size: usize,
    /// Canonical device name (lower-case, leading backslash), when named.
    name: Option<String>,
}

struct SymlinkRecord {
    /// Canonical target (lower-case, leading backslash).
    target: String,
    driver: u64,
}

struct DriverRecord {
    name: String,
    base: u64,
    size: usize,
    driver_object: u64,
    stack_base: u64,
    stack_size: usize,
    stack_top: u64,
    devices: Vec<u64>,
    allocations: Vec<(u64, usize)>,
    started: bool,
}

struct HostState {
    /// Driver object address -> loaded driver.
    drivers: BTreeMap<u64, DriverRecord>,
    /// Lower-case service name -> driver object address.
    by_name: BTreeMap<String, u64>,
    /// Device object address -> record.
    devices: BTreeMap<u64, DeviceRecord>,
    /// Canonical device name -> device object address.
    by_device: BTreeMap<String, u64>,
    /// In-memory symbolic-link namespace (lower-case link -> target/owner).
    symlinks: BTreeMap<String, SymlinkRecord>,
    /// Pool allocations made by driver shims: address -> mapped bytes.
    allocations: BTreeMap<u64, usize>,
    /// IRPs completed through IofCompleteRequest.
    completed_irps: BTreeMap<u64, bool>,
}

static HOST: Mutex<HostState> = Mutex::new(HostState {
    drivers: BTreeMap::new(),
    by_name: BTreeMap::new(),
    devices: BTreeMap::new(),
    by_device: BTreeMap::new(),
    symlinks: BTreeMap::new(),
    allocations: BTreeMap::new(),
    completed_irps: BTreeMap::new(),
});

/// Driver object whose shim call is currently executing (for pool accounting).
static ACTIVE_DRIVER: AtomicU64 = AtomicU64::new(0);

global_asm!(
    r#"
    .global fernt_drv_call
fernt_drv_call:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12, rsp
    mov rsp, rcx
    and rsp, -16
    sub rsp, 32
    mov rcx, rsi
    cld
    call rdi
    mov rsp, r12
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
"#
);

extern "sysv64" {
    /// Calls a Windows x64 two-argument function on `stack_top`:
    /// `func(arg1, arg2)` (fernt_drv_call(func, arg1, arg2, stack_top)).
    fn fernt_drv_call(func: u64, arg1: u64, arg2: u64, stack_top: u64) -> u64;
}

fn with_active<T>(driver_object: u64, f: impl FnOnce() -> T) -> T {
    let prev = ACTIVE_DRIVER.swap(driver_object, Ordering::Relaxed);
    let r = f();
    ACTIVE_DRIVER.store(prev, Ordering::Relaxed);
    r
}

fn require_load_privilege() -> Result<(), DriverError> {
    if crate::tokens::process_data().privileges.iter().any(|&(luid, _)| luid == SE_LOAD_DRIVER_PRIVILEGE) {
        Ok(())
    } else {
        Err(DriverError::Privilege)
    }
}

// ---- raw object field helpers ------------------------------------------------

// SAFETY: callers pass addresses of live driver-host allocations.
unsafe fn w16(p: u64, off: usize, v: u16) {
    unsafe { core::ptr::write_unaligned((p + off as u64) as *mut u16, v) }
}
unsafe fn w32(p: u64, off: usize, v: u32) {
    unsafe { core::ptr::write_unaligned((p + off as u64) as *mut u32, v) }
}
unsafe fn w64(p: u64, off: usize, v: u64) {
    unsafe { core::ptr::write_unaligned((p + off as u64) as *mut u64, v) }
}
unsafe fn r16(p: u64, off: usize) -> u16 {
    unsafe { core::ptr::read_unaligned((p + off as u64) as *const u16) }
}
unsafe fn r32(p: u64, off: usize) -> u32 {
    unsafe { core::ptr::read_unaligned((p + off as u64) as *const u32) }
}
unsafe fn r64(p: u64, off: usize) -> u64 {
    unsafe { core::ptr::read_unaligned((p + off as u64) as *const u64) }
}

// ---- kernel shim implementations --------------------------------------------

fn read_unicode_string(p: u64) -> Option<String> {
    if p == 0 {
        return None;
    }
    // SAFETY: driver passes a UNICODE_STRING in its own address space.
    let (len, buf) = unsafe { (r16(p, abi::STRING_LENGTH) as usize, r64(p, abi::STRING_BUFFER)) };
    if len % 2 != 0 || len > 0xFFFE || (buf == 0 && len != 0) {
        return None;
    }
    if len == 0 {
        return Some(String::new());
    }
    // SAFETY: bounded by the UNICODE_STRING Length field (at most 32767 units).
    let units = unsafe { core::slice::from_raw_parts(buf as *const u16, len / 2) };
    Some(String::from_utf16_lossy(units))
}

fn write_unicode_struct(dest: u64, source: u64, len_bytes: usize) {
    if dest == 0 {
        return;
    }
    let max = (len_bytes + 2).min(0xFFFE);
    if source == 0 {
        // SAFETY: dest is a caller-owned UNICODE_STRING/ANSI_STRING.
        unsafe {
            w16(dest, abi::STRING_LENGTH, 0);
            w16(dest, abi::STRING_MAXIMUM_LENGTH, 0);
            w64(dest, abi::STRING_BUFFER, 0);
        }
        return;
    }
    // SAFETY: as above.
    unsafe {
        w16(dest, abi::STRING_LENGTH, len_bytes as u16);
        w16(dest, abi::STRING_MAXIMUM_LENGTH, max as u16);
        w64(dest, abi::STRING_BUFFER, source);
    }
}

extern "win64" fn DbgPrint(fmt: *const u8) -> u32 {
    if fmt.is_null() {
        return 0;
    }
    let mut len = 0usize;
    while len < 512 {
        // SAFETY: driver-provided NUL-terminated string, probed up to 512 bytes.
        let b = unsafe { *fmt.add(len) };
        if b == 0 {
            break;
        }
        len += 1;
    }
    // SAFETY: the bytes read above.
    let bytes = unsafe { core::slice::from_raw_parts(fmt, len) };
    os_std::eprintln!("driver: {}", String::from_utf8_lossy(bytes).trim_end());
    0
}

extern "win64" fn DbgPrintEx(_component: u32, _level: u32, fmt: *const u8) -> u32 {
    DbgPrint(fmt)
}

extern "win64" fn KeGetCurrentIrql() -> u8 {
    0
}

extern "win64" fn RtlZeroMemory(dest: u64, len: usize) {
    if dest != 0 && len != 0 {
        // SAFETY: driver asks to clear its own buffer.
        unsafe { core::ptr::write_bytes(dest as *mut u8, 0, len) };
    }
}

extern "win64" fn RtlFillMemory(dest: u64, len: usize, fill: u8) {
    if dest != 0 && len != 0 {
        // SAFETY: driver asks to fill its own buffer.
        unsafe { core::ptr::write_bytes(dest as *mut u8, fill, len) };
    }
}

extern "win64" fn RtlCopyMemory(dest: u64, src: u64, len: usize) {
    if dest != 0 && src != 0 && len != 0 {
        // SAFETY: driver-provided non-overlapping buffers.
        unsafe { core::ptr::copy_nonoverlapping(src as *const u8, dest as *mut u8, len) };
    }
}

extern "win64" fn RtlMoveMemory(dest: u64, src: u64, len: usize) {
    if dest != 0 && src != 0 && len != 0 {
        // SAFETY: driver-provided buffers; memmove semantics.
        unsafe { core::ptr::copy(src as *const u8, dest as *mut u8, len) };
    }
}

extern "win64" fn RtlInitUnicodeString(dest: u64, source: *const u16) {
    if dest == 0 {
        return;
    }
    if source.is_null() {
        write_unicode_struct(dest, 0, 0);
        return;
    }
    let mut units = 0usize;
    while units < 32767 {
        // SAFETY: driver-provided NUL-terminated UTF-16 string.
        if unsafe { *source.add(units) } == 0 {
            break;
        }
        units += 1;
    }
    write_unicode_struct(dest, source as u64, units * 2);
}

extern "win64" fn RtlInitAnsiString(dest: u64, source: *const u8) {
    if dest == 0 {
        return;
    }
    if source.is_null() {
        write_unicode_struct(dest, 0, 0);
        return;
    }
    let mut len = 0usize;
    while len < 32767 {
        // SAFETY: driver-provided NUL-terminated ANSI string.
        if unsafe { *source.add(len) } == 0 {
            break;
        }
        len += 1;
    }
    write_unicode_struct(dest, source as u64, len);
}

fn allocate_pool(bytes: usize) -> u64 {
    if bytes == 0 || bytes > MAX_POOL_ALLOCATION {
        return 0;
    }
    let size = bytes.next_multiple_of(mem::PAGE);
    let Some(ptr) = mem::alloc_pages(size, Prot::ReadWrite) else { return 0 };
    let driver_object = ACTIVE_DRIVER.load(Ordering::Relaxed);
    let mut h = HOST.lock().unwrap();
    h.allocations.insert(ptr, size);
    if let Some(d) = h.drivers.get_mut(&driver_object) {
        d.allocations.push((ptr, size));
    }
    ptr
}

extern "win64" fn ExAllocatePoolWithTag(_pool_type: u32, bytes: usize, _tag: u32) -> u64 {
    allocate_pool(bytes)
}

extern "win64" fn ExAllocatePool2(_flags: u32, bytes: usize, _tag: u32) -> u64 {
    allocate_pool(bytes)
}

fn free_pool(ptr: u64) {
    if ptr == 0 {
        return;
    }
    let size = HOST.lock().unwrap().allocations.remove(&ptr);
    if let Some(size) = size {
        mem::free_pages(ptr, size);
    }
}

extern "win64" fn ExFreePool(ptr: u64) {
    free_pool(ptr);
}

extern "win64" fn ExFreePoolWithTag(ptr: u64, _tag: u32) {
    free_pool(ptr);
}

/// Canonical object-namespace name used by the in-memory device and
/// symbolic-link maps: lower-case, one leading backslash, Win32/NT prefixes
/// (\\.\, \\?\GLOBALROOT\, \??\, \DosDevices\) removed.
fn canonical_namespace_name(raw: &str) -> Option<String> {
    let raw = raw.trim_matches('\0');
    if raw.is_empty() {
        return None;
    }
    let mut lower = raw.replace('/', "\\").to_ascii_lowercase();
    while lower.len() > 1 && lower.ends_with('\\') {
        lower.pop();
    }
    loop {
        if let Some(rest) = lower.strip_prefix("\\\\?\\globalroot\\") {
            lower = if rest.starts_with('\\') { String::from(rest) } else { format!("\\{rest}") };
            continue;
        }
        if lower == "\\\\?\\globalroot" {
            return None;
        }
        break;
    }
    if let Some(rest) = lower.strip_prefix("\\\\.\\") {
        lower = if rest.starts_with('\\') { String::from(rest) } else { format!("\\{rest}") };
    } else if let Some(rest) = lower.strip_prefix("\\??\\") {
        lower = if rest.starts_with('\\') { String::from(rest) } else { format!("\\{rest}") };
    } else if let Some(rest) = lower.strip_prefix("\\dosdevices\\") {
        lower = if rest.starts_with('\\') { String::from(rest) } else { format!("\\{rest}") };
    } else if !lower.starts_with('\\') {
        return None;
    }
    while lower.len() > 1 && lower.ends_with('\\') {
        lower.pop();
    }
    if matches!(lower.as_str(), "\\" | "\\." | "\\?" | "\\??" | "\\dosdevices") {
        return None;
    }
    Some(lower)
}

/// Whether `path` uses a device namespace form that CreateFile should
/// resolve through the loaded driver host before ordinary file lookup.
pub fn is_device_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.starts_with("\\\\.\\")
        || lower.starts_with("\\\\?\\globalroot\\")
        || lower.starts_with("\\??\\")
        || lower.starts_with("\\dosdevices\\")
        || lower.starts_with("\\device\\")
}

fn service_for_driver(h: &HostState, driver_object: u64) -> Result<String, DriverError> {
    let Some(d) = h.drivers.get(&driver_object) else {
        return Err(DriverError::NotFound);
    };
    if !d.started {
        return Err(DriverError::NotLoaded);
    }
    if d.devices.is_empty() {
        return Err(DriverError::NoDevice);
    }
    Ok(d.name.clone())
}

fn resolve_driver_for_canonical(h: &HostState, canonical: &str) -> Result<String, DriverError> {
    let mut current = String::from(canonical);
    for _ in 0..8 {
        if let Some(&dev_obj) = h.by_device.get(&current) {
            let driver = h.devices.get(&dev_obj).map(|d| d.driver).ok_or(DriverError::NotFound)?;
            return service_for_driver(h, driver);
        }
        let Some(link) = h.symlinks.get(&current) else {
            return Err(DriverError::NotFound);
        };
        let target = &link.target;
        if let Some(&dev_obj) = h.by_device.get(target) {
            let driver = h.devices.get(&dev_obj).map(|d| d.driver).ok_or(DriverError::NotFound)?;
            return service_for_driver(h, driver);
        }
        if target.starts_with("\\device\\") {
            // A driver may have created its device without a name; the link
            // owner's device is still the target of the link.
            return service_for_driver(h, link.driver);
        }
        if target == &current {
            return Err(DriverError::NotFound);
        }
        current = target.clone();
    }
    Err(DriverError::NotFound)
}

/// Resolves a Win32/NT device path (`\\.\Link`,
/// `\\?\GLOBALROOT\Device\Name`, ...) to the loaded driver service name.
/// Returns NotFound when no symbolic link/device exists and NotLoaded when
/// the owning driver is not started.
pub fn device_driver(path: &str) -> Result<String, DriverError> {
    let canonical = canonical_namespace_name(path).ok_or(DriverError::NotFound)?;
    let h = HOST.lock().unwrap();
    resolve_driver_for_canonical(&h, &canonical)
}

extern "win64" fn IoCreateDevice(
    driver_object: u64,
    extension_size: u32,
    device_name: u64,
    device_type: u32,
    characteristics: u32,
    _exclusive: u8,
    out_device: *mut u64,
) -> u32 {
    if driver_object == 0 || out_device.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let device_name = if device_name == 0 {
        None
    } else {
        match read_unicode_string(device_name) {
            Some(s) if !s.is_empty() => match canonical_namespace_name(&s) {
                Some(name) => Some(name),
                None => return STATUS_OBJECT_NAME_INVALID,
            },
            Some(_) => None,
            None => return STATUS_INVALID_PARAMETER,
        }
    };
    let ext_size = extension_size as usize;
    if ext_size > MAX_DEVICE_EXTENSION {
        return abi::STATUS_INSUFFICIENT_RESOURCES;
    }
    {
        let h = HOST.lock().unwrap();
        if !h.drivers.contains_key(&driver_object) {
            return STATUS_INVALID_PARAMETER;
        }
        if let Some(name) = &device_name {
            if h.by_device.contains_key(name) {
                return STATUS_OBJECT_NAME_COLLISION;
            }
        }
    }
    let ext_offset = (abi::DEVICE_OBJECT_SIZE + 15) & !15;
    let total = ext_offset + ext_size;
    let block_size = total.max(1).next_multiple_of(mem::PAGE);
    let Some(block) = mem::alloc_pages(block_size, Prot::ReadWrite) else {
        return abi::STATUS_INSUFFICIENT_RESOURCES;
    };
    {
        let mut h = HOST.lock().unwrap();
        {
            let Some(d) = h.drivers.get_mut(&driver_object) else {
                drop(h);
                mem::free_pages(block, block_size);
                return STATUS_INVALID_PARAMETER;
            };
            // SAFETY: block is a fresh zeroed driver-host allocation.
            unsafe {
                w16(block, abi::DEVICE_OBJECT_TYPE, abi::IO_TYPE_DEVICE_OBJECT);
                w16(block, abi::DEVICE_OBJECT_SIZE_FIELD, abi::DEVICE_OBJECT_SIZE as u16);
                w32(block, abi::DEVICE_OBJECT_REFERENCE_COUNT, 1);
                w64(block, abi::DEVICE_OBJECT_DRIVER_OBJECT, driver_object);
                w32(block, abi::DEVICE_OBJECT_FLAGS, abi::DO_DEVICE_INITIALIZING);
                w32(block, abi::DEVICE_OBJECT_CHARACTERISTICS, characteristics);
                w64(block, abi::DEVICE_OBJECT_DEVICE_EXTENSION, block + ext_offset as u64);
                w32(block, abi::DEVICE_OBJECT_DEVICE_TYPE, device_type);
                // StackSize: one location for the driver's own dispatch.
                *((block + abi::DEVICE_OBJECT_STACK_SIZE as u64) as *mut i8) = 1;
                let old = r64(driver_object, abi::DRIVER_OBJECT_DEVICE_OBJECT);
                w64(block, abi::DEVICE_OBJECT_NEXT_DEVICE, old);
                w64(driver_object, abi::DRIVER_OBJECT_DEVICE_OBJECT, block);
                // SAFETY: out pointer was checked non-null and is caller-provided.
                *out_device = block;
            }
            d.devices.push(block);
        }
        let rec_name = device_name.clone();
        if let Some(name) = device_name {
            h.by_device.insert(name, block);
        }
        h.devices.insert(block, DeviceRecord { driver: driver_object, block_base: block, block_size, name: rec_name });
    }
    STATUS_SUCCESS
}

extern "win64" fn IoDeleteDevice(device_object: u64) {
    if device_object == 0 {
        return;
    }
    let removed = {
        let mut h = HOST.lock().unwrap();
        let Some(dev) = h.devices.remove(&device_object) else { return };
        let driver_object = dev.driver;
        if let Some(name) = &dev.name {
            if h.by_device.get(name) == Some(&device_object) {
                h.by_device.remove(name);
            }
        }
        if let Some(d) = h.drivers.get_mut(&driver_object) {
            d.devices.retain(|&p| p != device_object);
            // Unlink from DriverObject.DeviceObject singly linked list.
            // SAFETY: driver_object is a driver-host allocation.
            let mut cur = unsafe { r64(driver_object, abi::DRIVER_OBJECT_DEVICE_OBJECT) };
            if cur == device_object {
                // SAFETY: device_object is a driver-host allocation.
                let next = unsafe { r64(device_object, abi::DEVICE_OBJECT_NEXT_DEVICE) };
                unsafe { w64(driver_object, abi::DRIVER_OBJECT_DEVICE_OBJECT, next) };
            } else {
                let mut guard = 0;
                while cur != 0 && guard < 4096 {
                    // SAFETY: chained driver-host device objects.
                    let next = unsafe { r64(cur, abi::DEVICE_OBJECT_NEXT_DEVICE) };
                    if next == device_object {
                        // SAFETY: next is device_object.
                        let after = unsafe { r64(device_object, abi::DEVICE_OBJECT_NEXT_DEVICE) };
                        unsafe { w64(cur, abi::DEVICE_OBJECT_NEXT_DEVICE, after) };
                        break;
                    }
                    cur = next;
                    guard += 1;
                }
            }
        }
        dev
    };
    mem::free_pages(removed.block_base, removed.block_size);
}

extern "win64" fn IoCreateSymbolicLink(link: u64, target: u64) -> u32 {
    let Some(link_name) = read_unicode_string(link) else { return STATUS_INVALID_PARAMETER };
    let Some(target_name) = read_unicode_string(target) else { return STATUS_INVALID_PARAMETER };
    if link_name.is_empty() || target_name.is_empty() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(key) = canonical_namespace_name(&link_name) else { return STATUS_OBJECT_NAME_INVALID };
    let Some(target) = canonical_namespace_name(&target_name) else { return STATUS_OBJECT_NAME_INVALID };
    let owner = ACTIVE_DRIVER.load(Ordering::Relaxed);
    let mut h = HOST.lock().unwrap();
    if h.symlinks.contains_key(&key) {
        return STATUS_OBJECT_NAME_COLLISION;
    }
    h.symlinks.insert(key, SymlinkRecord { target, driver: owner });
    STATUS_SUCCESS
}

extern "win64" fn IoDeleteSymbolicLink(link: u64) -> u32 {
    let Some(link_name) = read_unicode_string(link) else { return STATUS_INVALID_PARAMETER };
    let Some(key) = canonical_namespace_name(&link_name) else { return STATUS_OBJECT_NAME_INVALID };
    if HOST.lock().unwrap().symlinks.remove(&key).is_some() {
        STATUS_SUCCESS
    } else {
        STATUS_OBJECT_NAME_NOT_FOUND
    }
}

fn dispatch_for_device(device_object: u64, major: usize) -> Result<(u64, u64), DriverError> {
    if major >= abi::DRIVER_OBJECT_MAJOR_FUNCTION_COUNT {
        return Err(DriverError::InvalidRequest);
    }
    let h = HOST.lock().unwrap();
    let dev = h.devices.get(&device_object).ok_or(DriverError::InvalidRequest)?;
    let driver_object = dev.driver;
    let d = h.drivers.get(&driver_object).ok_or(DriverError::InvalidRequest)?;
    // SAFETY: driver object is a live driver-host allocation.
    let fp = unsafe { r64(driver_object, abi::DRIVER_OBJECT_MAJOR_FUNCTION + major * core::mem::size_of::<u64>()) };
    if fp == 0 || fp < d.base || fp >= d.base + d.size as u64 {
        return Err(DriverError::InvalidRequest);
    }
    Ok((fp, driver_object))
}

extern "win64" fn IoCallDriver(device_object: u64, irp: u64) -> u32 {
    if device_object == 0 || irp == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // Current stack location at IRP+0xB8 selects the major function.
    // SAFETY: driver-provided IRP.
    let stack = unsafe { r64(irp, abi::IRP_CURRENT_STACK_LOCATION) };
    if stack == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: stack location belongs to the IRP.
    let major = unsafe { *((stack + abi::IO_STACK_MAJOR_FUNCTION as u64) as *const u8) as usize };
    let (fp, driver_object) = match dispatch_for_device(device_object, major) {
        Ok(v) => v,
        Err(_) => return abi::STATUS_INVALID_DEVICE_REQUEST,
    };
    // We are already on a Windows x64 stack inside a driver call.
    let f: extern "win64" fn(u64, u64) -> u32 = unsafe { core::mem::transmute(fp as usize) };
    with_active(driver_object, || f(device_object, irp))
}

extern "win64" fn IofCompleteRequest(irp: u64, _priority_boost: u8) {
    if irp != 0 {
        HOST.lock().unwrap().completed_irps.insert(irp, true);
    }
}

fn shim_address(api: KernelApi) -> u64 {
    match api {
        KernelApi::DbgPrint => DbgPrint as *const () as u64,
        KernelApi::DbgPrintEx => DbgPrintEx as *const () as u64,
        KernelApi::IoCreateDevice => IoCreateDevice as *const () as u64,
        KernelApi::IoDeleteDevice => IoDeleteDevice as *const () as u64,
        KernelApi::IoCallDriver => IoCallDriver as *const () as u64,
        KernelApi::IoCompleteRequest => IofCompleteRequest as *const () as u64,
        KernelApi::IoCreateSymbolicLink => IoCreateSymbolicLink as *const () as u64,
        KernelApi::IoDeleteSymbolicLink => IoDeleteSymbolicLink as *const () as u64,
        KernelApi::ExAllocatePoolWithTag => ExAllocatePoolWithTag as *const () as u64,
        KernelApi::ExAllocatePool2 => ExAllocatePool2 as *const () as u64,
        KernelApi::ExFreePool => ExFreePool as *const () as u64,
        KernelApi::ExFreePoolWithTag => ExFreePoolWithTag as *const () as u64,
        KernelApi::RtlZeroMemory => RtlZeroMemory as *const () as u64,
        KernelApi::RtlCopyMemory => RtlCopyMemory as *const () as u64,
        KernelApi::RtlMoveMemory => RtlMoveMemory as *const () as u64,
        KernelApi::RtlFillMemory => RtlFillMemory as *const () as u64,
        KernelApi::RtlInitUnicodeString => RtlInitUnicodeString as *const () as u64,
        KernelApi::RtlInitAnsiString => RtlInitAnsiString as *const () as u64,
        KernelApi::KeGetCurrentIrql => KeGetCurrentIrql as *const () as u64,
    }
}

fn write_utf16_units(dest: u64, units: &[u16]) {
    // SAFETY: dest is a driver-host object page with room checked by caller.
    unsafe {
        for (i, &u) in units.iter().enumerate() {
            *((dest + (i * 2) as u64) as *mut u16) = u;
        }
    }
}

fn free_device_and_driver_state(driver_object: u64) {
    let (record, device_blocks, allocation_ptrs) = {
        let mut h = HOST.lock().unwrap();
        let Some(record) = h.drivers.remove(&driver_object) else { return };
        let key = record.name.to_ascii_lowercase();
        if h.by_name.get(&key) == Some(&driver_object) {
            h.by_name.remove(&key);
        }
        let mut blocks = Vec::new();
        for dev in &record.devices {
            if let Some(d) = h.devices.remove(dev) {
                if let Some(name) = &d.name {
                    if h.by_device.get(name) == Some(dev) {
                        h.by_device.remove(name);
                    }
                }
                blocks.push((d.block_base, d.block_size));
            }
        }
        let mut allocs = Vec::new();
        for (ptr, size) in &record.allocations {
            if let Some(s) = h.allocations.remove(ptr) {
                allocs.push((*ptr, s));
            }
            let _ = size;
        }
        h.symlinks.retain(|_, link| link.driver != driver_object);
        (record, blocks, allocs)
    };
    for (base, size) in device_blocks {
        mem::free_pages(base, size);
    }
    for (ptr, size) in allocation_ptrs {
        mem::free_pages(ptr, size);
    }
    mem::free_pages(record.driver_object, DRIVER_OBJECT_PAGE);
    mem::free_stack(record.stack_base, record.stack_size);
    mem::free_pages(record.base, record.size);
}

/// Loads the driver image at `image_path` and invokes its DriverEntry.
///
/// Requires `SeLoadDriverPrivilege` (FerNT administrator token). All image
/// validation and import resolution happens before any driver code runs.
pub fn start_driver(name: &str, image_path: &str) -> Result<(), DriverError> {
    require_load_privilege()?;
    if !drvsvc::valid_service_name(name) {
        return Err(DriverError::BadConfig(ERROR_INVALID_PARAMETER));
    }
    let key = name.to_ascii_lowercase();
    {
        let h = HOST.lock().unwrap();
        if h.by_name.contains_key(&key) {
            return Err(DriverError::AlreadyLoaded);
        }
    }
    let win = drvsvc::expand_image_path(image_path);
    let (fernt, exists) = crate::kernel32::locate(&win).map_err(|_| DriverError::NotFound)?;
    if !exists {
        return Err(DriverError::NotFound);
    }
    let bytes = os_std::fs::read(&fernt).map_err(|e| DriverError::Io(format!("{fernt}: {e}")))?;
    let info = validate(&bytes).map_err(DriverError::InvalidImage)?;
    let registry_path = format!("\\Registry\\Machine\\System\\CurrentControlSet\\Services\\{name}");
    if registry_path.encode_utf16().count() > MAX_REGISTRY_PATH_UNITS {
        return Err(DriverError::BadConfig(ERROR_INVALID_PARAMETER));
    }

    let image_size = info.size_of_image as usize;
    let base = if info.fixed_base {
        mem::alloc_fixed(info.image_base, image_size, Prot::ReadWrite).ok_or(DriverError::Conflict)?
    } else {
        mem::alloc_pages(image_size, Prot::ReadWrite).ok_or(DriverError::NoMemory)?
    };
    let mapped = match fernt_win_sysdrv::map_image(&bytes, base) {
        Ok(m) => m,
        Err(e) => {
            mem::free_pages(base, image_size);
            return Err(DriverError::InvalidImage(e));
        }
    };
    let resolved = match resolve_imports(&mapped.driver.imports) {
        Ok(r) => r,
        Err(e) => {
            mem::free_pages(base, image_size);
            return Err(DriverError::Import(e));
        }
    };
    let mut image = mapped.image;
    for r in &resolved {
        if !write_import(&mut image, r.iat_rva, shim_address(r.api)) {
            mem::free_pages(base, image_size);
            return Err(DriverError::InvalidImage(ImageError::BadImport(fernt_pe::PeError::BadImport {
                reason: "IAT slot outside image",
            })));
        }
    }
    // SAFETY: base is a freshly mapped writable image buffer of image_size bytes.
    unsafe { core::ptr::copy_nonoverlapping(image.as_ptr(), base as *mut u8, image.len()) };
    for p in &mapped.protections {
        let prot = if p.execute {
            Prot::ExecuteRead
        } else if p.write {
            Prot::ReadWrite
        } else {
            Prot::ReadOnly
        };
        if mem::protect(base + p.rva as u64, p.size as usize, prot).is_err() {
            mem::free_pages(base, image_size);
            return Err(DriverError::NoMemory);
        }
    }

    let stack_size = (mapped.driver.stack_reserve as usize).clamp(MIN_STACK, MAX_STACK);
    let stack_base = match mem::alloc_stack(stack_size) {
        Some(b) => b,
        None => {
            mem::free_pages(base, image_size);
            return Err(DriverError::NoMemory);
        }
    };
    let stack_top = stack_base + stack_size as u64;
    let obj = match mem::alloc_pages(DRIVER_OBJECT_PAGE, Prot::ReadWrite) {
        Some(p) => p,
        None => {
            mem::free_stack(stack_base, stack_size);
            mem::free_pages(base, image_size);
            return Err(DriverError::NoMemory);
        }
    };
    let driver_name = format!("\\Driver\\{name}");
    let driver_name_units: Vec<u16> = driver_name.encode_utf16().collect();
    let registry_units: Vec<u16> = registry_path.encode_utf16().chain(core::iter::once(0)).collect();
    if DRIVER_NAME_BUFFER_OFFSET + driver_name_units.len() * 2 > DRIVER_OBJECT_PAGE
        || REGISTRY_PATH_BUFFER_OFFSET + registry_units.len() * 2 > DRIVER_NAME_BUFFER_OFFSET
    {
        mem::free_pages(obj, DRIVER_OBJECT_PAGE);
        mem::free_stack(stack_base, stack_size);
        mem::free_pages(base, image_size);
        return Err(DriverError::BadConfig(ERROR_INVALID_PARAMETER));
    }
    // SAFETY: obj is a fresh zeroed driver-host allocation.
    unsafe {
        w16(obj, abi::DRIVER_OBJECT_TYPE, abi::IO_TYPE_DRIVER_OBJECT);
        w16(obj, abi::DRIVER_OBJECT_SIZE_FIELD, abi::DRIVER_OBJECT_SIZE as u16);
        w64(obj, abi::DRIVER_OBJECT_DRIVER_START, base);
        w32(obj, abi::DRIVER_OBJECT_DRIVER_SIZE, mapped.driver.size_of_image);
        w64(obj, abi::DRIVER_OBJECT_DRIVER_EXTENSION, obj + DRIVER_OBJECT_EXT_OFFSET as u64);
        // DriverName UNICODE_STRING at DriverObject+0x38.
        w16(obj, abi::DRIVER_OBJECT_DRIVER_NAME + abi::STRING_LENGTH, (driver_name_units.len() * 2) as u16);
        w16(obj, abi::DRIVER_OBJECT_DRIVER_NAME + abi::STRING_MAXIMUM_LENGTH, (driver_name_units.len() * 2 + 2) as u16);
        w64(obj, abi::DRIVER_OBJECT_DRIVER_NAME + abi::STRING_BUFFER, obj + DRIVER_NAME_BUFFER_OFFSET as u64);
        // DriverExtension + ServiceKeyName UNICODE_STRING.
        let ext = obj + DRIVER_OBJECT_EXT_OFFSET as u64;
        w64(ext, abi::DRIVER_EXTENSION_DRIVER_OBJECT, obj);
        w32(ext, abi::DRIVER_EXTENSION_COUNT, 0);
        let skn = ext + abi::DRIVER_EXTENSION_SERVICE_KEY_NAME as u64;
        w16(skn, abi::STRING_LENGTH, ((registry_units.len() - 1) * 2) as u16);
        w16(skn, abi::STRING_MAXIMUM_LENGTH, (registry_units.len() * 2) as u16);
        w64(skn, abi::STRING_BUFFER, obj + REGISTRY_PATH_BUFFER_OFFSET as u64);
    }
    write_utf16_units(obj + DRIVER_NAME_BUFFER_OFFSET as u64, &driver_name_units);
    write_utf16_units(obj + REGISTRY_PATH_BUFFER_OFFSET as u64, &registry_units);

    {
        let mut h = HOST.lock().unwrap();
        h.drivers.insert(
            obj,
            DriverRecord {
                name: String::from(name),
                base,
                size: image_size,
                driver_object: obj,
                stack_base,
                stack_size,
                stack_top,
                devices: Vec::new(),
                allocations: Vec::new(),
                started: false,
            },
        );
        h.by_name.insert(key, obj);
    }
    let entry = base + mapped.driver.entry_rva as u64;
    let registry_string = obj + DRIVER_OBJECT_EXT_OFFSET as u64 + abi::DRIVER_EXTENSION_SERVICE_KEY_NAME as u64;
    let status = with_active(obj, || unsafe { fernt_drv_call(entry, obj, registry_string, stack_top) as u32 });
    if !abi::nt_success(status) {
        free_device_and_driver_state(obj);
        return Err(DriverError::EntryFailed(status));
    }
    if let Some(d) = HOST.lock().unwrap().drivers.get_mut(&obj) {
        d.started = true;
    }
    Ok(())
}

/// Unloads a running driver: calls DriverUnload (when present) and releases
/// its devices, pool allocations, object page, stack and image mapping.
pub fn stop_driver(name: &str) -> Result<(), DriverError> {
    require_load_privilege()?;
    let key = name.to_ascii_lowercase();
    let (driver_object, unload, stack_top) = {
        let h = HOST.lock().unwrap();
        let &obj = h.by_name.get(&key).ok_or(DriverError::NotLoaded)?;
        let d = h.drivers.get(&obj).ok_or(DriverError::NotLoaded)?;
        // SAFETY: driver object is a live driver-host allocation.
        let unload = unsafe { r64(obj, abi::DRIVER_OBJECT_DRIVER_UNLOAD) };
        if unload != 0 && (unload < d.base || unload >= d.base + d.size as u64) {
            return Err(DriverError::InvalidRequest);
        }
        (obj, unload, d.stack_top)
    };
    if unload != 0 {
        with_active(driver_object, || unsafe {
            fernt_drv_call(unload, driver_object, 0, stack_top);
        });
    }
    free_device_and_driver_state(driver_object);
    Ok(())
}

/// One synchronous `IRP_MJ_DEVICE_CONTROL` sent to a driver's first device.
#[allow(dead_code)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriverIoctlResult {
    pub status: u32,
    pub information: usize,
    pub output: Vec<u8>,
}

/// Sends a synthetic METHOD_BUFFERED-style IRP_MJ_DEVICE_CONTROL to the first
/// device of service `name`. Output comes from the shared system buffer.
#[allow(dead_code)]
pub fn driver_ioctl(name: &str, code: u32, input: &[u8], output_len: usize) -> Result<DriverIoctlResult, DriverError> {
    let key = name.to_ascii_lowercase();
    let (driver_object, stack_top, device) = {
        let h = HOST.lock().unwrap();
        let &obj = h.by_name.get(&key).ok_or(DriverError::NotLoaded)?;
        let d = h.drivers.get(&obj).ok_or(DriverError::NotLoaded)?;
        if !d.started {
            return Err(DriverError::NotLoaded);
        }
        let device = *(d.devices.first().ok_or(DriverError::NoDevice)?);
        (obj, d.stack_top, device)
    };
    let (fp, _) = dispatch_for_device(device, abi::IRP_MJ_DEVICE_CONTROL)?;
    let buf_size = input.len().max(output_len).max(1).next_multiple_of(mem::PAGE);
    if buf_size > MAX_POOL_ALLOCATION {
        return Err(DriverError::NoMemory);
    }
    let io_buf = mem::alloc_pages(buf_size, Prot::ReadWrite).ok_or(DriverError::NoMemory)?;
    if !input.is_empty() {
        // SAFETY: io_buf holds buf_size >= input.len() bytes.
        unsafe { core::ptr::copy_nonoverlapping(input.as_ptr(), io_buf as *mut u8, input.len()) };
    }
    let irp = match mem::alloc_pages(mem::PAGE, Prot::ReadWrite) {
        Some(p) => p,
        None => {
            mem::free_pages(io_buf, buf_size);
            return Err(DriverError::NoMemory);
        }
    };
    let stack = irp + abi::IRP_SIZE as u64;
    // SAFETY: fresh zeroed IRP + one IO_STACK_LOCATION page.
    unsafe {
        w16(irp, abi::IRP_TYPE, abi::IO_TYPE_IRP);
        w16(irp, abi::IRP_SIZE_FIELD, abi::IRP_SIZE as u16);
        w64(irp, abi::IRP_SYSTEM_BUFFER, io_buf);
        w64(irp, abi::IRP_USER_BUFFER, io_buf);
        *((irp + abi::IRP_STACK_COUNT as u64) as *mut u8) = 1;
        *((irp + abi::IRP_CURRENT_LOCATION as u64) as *mut u8) = 1;
        w64(irp, abi::IRP_CURRENT_STACK_LOCATION, stack);
        *((stack + abi::IO_STACK_MAJOR_FUNCTION as u64) as *mut u8) = abi::IRP_MJ_DEVICE_CONTROL as u8;
        w32(stack, abi::IOCTL_STACK_OUTPUT_BUFFER_LENGTH, output_len as u32);
        w32(stack, abi::IOCTL_STACK_INPUT_BUFFER_LENGTH, input.len() as u32);
        w32(stack, abi::IOCTL_STACK_IO_CONTROL_CODE, code);
        w64(stack, abi::IOCTL_STACK_TYPE3_INPUT_BUFFER, 0);
        w64(stack, abi::IO_STACK_DEVICE_OBJECT, device);
    }
    let ret = with_active(driver_object, || unsafe { fernt_drv_call(fp, device, irp, stack_top) as u32 });
    let completed = HOST.lock().unwrap().completed_irps.remove(&irp).unwrap_or(false);
    // SAFETY: driver-host IRP page still mapped.
    let (io_status, information) =
        unsafe { (r32(irp, abi::IRP_IO_STATUS_STATUS), r64(irp, abi::IRP_IO_STATUS_INFORMATION) as usize) };
    let status = if ret == abi::STATUS_PENDING && completed {
        io_status
    } else if ret != 0 {
        ret
    } else {
        io_status
    };
    let mut output = Vec::new();
    if status != abi::STATUS_PENDING || completed {
        let n = information.min(output_len).min(buf_size);
        output.resize(n, 0);
        if n != 0 {
            // SAFETY: io_buf holds buf_size bytes and output has n <= buf_size.
            unsafe { core::ptr::copy_nonoverlapping(io_buf as *const u8, output.as_mut_ptr(), n) };
        }
        mem::free_pages(irp, mem::PAGE);
        mem::free_pages(io_buf, buf_size);
    }
    // A pending, not completed IRP may still be referenced by the driver:
    // the buffer and IRP pages are intentionally left mapped (FerNT's host
    // has no asynchronous completion queue yet).
    Ok(DriverIoctlResult { status, information, output })
}

// ---- driver service registry -------------------------------------------------

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}

fn reg_set_sz(key: u64, name: &str, value: &str) -> u32 {
    let bytes: Vec<u8> = value.encode_utf16().chain(core::iter::once(0)).flat_map(|u| u.to_le_bytes()).collect();
    let n = wide(name);
    // SAFETY: wide strings and bytes are live for the call.
    registry::RegSetValueExW(key, n.as_ptr(), 0, REG_SZ, bytes.as_ptr(), bytes.len() as u32)
}

fn reg_set_dword(key: u64, name: &str, value: u32) -> u32 {
    let n = wide(name);
    let bytes = value.to_le_bytes();
    // SAFETY: as above.
    registry::RegSetValueExW(key, n.as_ptr(), 0, REG_DWORD, bytes.as_ptr(), 4)
}

fn reg_query(key: u64, name: &str) -> Result<(u32, Vec<u8>), u32> {
    let n = wide(name);
    let mut kind = 0u32;
    let mut size = 0u32;
    // SAFETY: registry query with null buffer asks for the size.
    let e = registry::RegQueryValueExW(key, n.as_ptr(), core::ptr::null(), &mut kind, core::ptr::null_mut(), &mut size);
    if e != ERROR_SUCCESS {
        return Err(e);
    }
    let mut data = alloc::vec![0u8; size as usize];
    let mut got = size;
    let buf = if data.is_empty() { core::ptr::null_mut() } else { data.as_mut_ptr() };
    // SAFETY: data has got bytes.
    let e = registry::RegQueryValueExW(key, n.as_ptr(), core::ptr::null(), &mut kind, buf, &mut got);
    if e != ERROR_SUCCESS {
        return Err(e);
    }
    data.truncate(got as usize);
    Ok((kind, data))
}

fn reg_query_dword(key: u64, name: &str) -> Result<u32, u32> {
    let (kind, data) = reg_query(key, name)?;
    if kind != REG_DWORD || data.len() != 4 {
        return Err(ERROR_INVALID_PARAMETER);
    }
    Ok(u32::from_le_bytes([data[0], data[1], data[2], data[3]]))
}

fn decode_sz(data: &[u8]) -> String {
    let units: Vec<u16> =
        data.as_chunks::<2>().0.iter().map(|&c| u16::from_le_bytes(c)).take_while(|&u| u != 0).collect();
    String::from_utf16_lossy(&units)
}

fn reg_query_sz(key: u64, name: &str) -> Result<String, u32> {
    let (kind, data) = reg_query(key, name)?;
    if kind != REG_SZ && kind != REG_EXPAND_SZ {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let s = decode_sz(&data);
    Ok(if kind == REG_EXPAND_SZ { registry::expand_env(&s) } else { s })
}

/// Creates/updates `HKLM\SYSTEM\CurrentControlSet\Services\<name>` with
/// ImagePath, DisplayName, Type=SERVICE_KERNEL_DRIVER, Start and ErrorControl.
pub fn registry_create_driver_service(
    name: &str,
    display_name: &str,
    image_path: &str,
    start_type: u32,
    error_control: u32,
) -> Result<(), u32> {
    require_load_privilege().map_err(|e| e.win32())?;
    if !drvsvc::valid_service_name(name)
        || !drvsvc::valid_kernel_driver_config(drvsvc::SERVICE_KERNEL_DRIVER, start_type, error_control, image_path)
    {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let sub = format!("SYSTEM\\CurrentControlSet\\Services\\{name}");
    let subw = wide(&sub);
    let mut key = 0u64;
    // SAFETY: strings live for the calls; disposition is optional.
    let e = registry::RegCreateKeyExW(
        HKLM,
        subw.as_ptr(),
        0,
        core::ptr::null(),
        0,
        KEY_CREATE_SUB_KEY | KEY_SET_VALUE | KEY_QUERY_VALUE,
        0,
        &mut key,
        core::ptr::null_mut(),
    );
    if e != ERROR_SUCCESS {
        return Err(e);
    }
    let display = if display_name.is_empty() { name } else { display_name };
    let mut err = reg_set_sz(key, "ImagePath", image_path);
    if err == ERROR_SUCCESS {
        err = reg_set_sz(key, "DisplayName", display);
    }
    if err == ERROR_SUCCESS {
        err = reg_set_dword(key, "Type", drvsvc::SERVICE_KERNEL_DRIVER);
    }
    if err == ERROR_SUCCESS {
        err = reg_set_dword(key, "Start", start_type);
    }
    if err == ERROR_SUCCESS {
        err = reg_set_dword(key, "ErrorControl", error_control);
    }
    registry::close_key(key);
    if err == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(err)
    }
}

/// Reads a kernel driver service from
/// `HKLM\SYSTEM\CurrentControlSet\Services\<name>`. Returns None when the
/// key is absent or not Type=SERVICE_KERNEL_DRIVER.
pub fn registry_load_driver_service(name: &str) -> Option<DriverServiceConfig> {
    if !drvsvc::valid_service_name(name) {
        return None;
    }
    let sub = format!("SYSTEM\\CurrentControlSet\\Services\\{name}");
    let subw = wide(&sub);
    let mut key = 0u64;
    // SAFETY: subw lives for the call.
    let e = registry::RegOpenKeyExW(HKLM, subw.as_ptr(), 0, KEY_QUERY_VALUE, &mut key);
    if e != ERROR_SUCCESS {
        return None;
    }
    let service_type = match reg_query_dword(key, "Type") {
        Ok(t) => t,
        Err(_) => {
            registry::close_key(key);
            return None;
        }
    };
    if service_type != drvsvc::SERVICE_KERNEL_DRIVER {
        registry::close_key(key);
        return None;
    }
    let image_path = match reg_query_sz(key, "ImagePath") {
        Ok(s) if !s.is_empty() => s,
        _ => {
            registry::close_key(key);
            return None;
        }
    };
    let start_type = reg_query_dword(key, "Start").unwrap_or(drvsvc::SERVICE_DEMAND_START);
    let error_control = reg_query_dword(key, "ErrorControl").unwrap_or(drvsvc::SERVICE_ERROR_NORMAL);
    let display_name = reg_query_sz(key, "DisplayName").unwrap_or_else(|_| String::from(name));
    registry::close_key(key);
    Some(DriverServiceConfig {
        name: String::from(name),
        display_name,
        image_path,
        service_type,
        start_type,
        error_control,
    })
}

/// Enumerates all kernel driver services in the Services registry key.
pub fn registry_list_driver_services() -> Vec<DriverServiceConfig> {
    let mut out = Vec::new();
    let subw = wide("SYSTEM\\CurrentControlSet\\Services");
    let mut key = 0u64;
    // SAFETY: subw lives for the call.
    let e = registry::RegOpenKeyExW(HKLM, subw.as_ptr(), 0, KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS, &mut key);
    if e != ERROR_SUCCESS {
        return out;
    }
    let mut index = 0u32;
    let mut buf = [0u16; 512];
    loop {
        let mut len = buf.len() as u32;
        // SAFETY: buf holds 512 UTF-16 units.
        let e = registry::RegEnumKeyExW(
            key,
            index,
            buf.as_mut_ptr(),
            &mut len,
            core::ptr::null(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
        if e != ERROR_SUCCESS {
            break;
        }
        if let Ok(name) = String::from_utf16(&buf[..len as usize]) {
            if let Some(cfg) = registry_load_driver_service(&name) {
                out.push(cfg);
            }
        }
        index += 1;
        if index >= 1024 {
            break;
        }
    }
    registry::close_key(key);
    out
}

/// Deletes `HKLM\SYSTEM\CurrentControlSet\Services\<name>`.
pub fn registry_delete_driver_service(name: &str) -> u32 {
    if let Err(e) = require_load_privilege() {
        return e.win32();
    }
    if !drvsvc::valid_service_name(name) {
        return ERROR_INVALID_PARAMETER;
    }
    let sub = format!("SYSTEM\\CurrentControlSet\\Services\\{name}");
    let subw = wide(&sub);
    let mut key = 0u64;
    // SAFETY: subw lives for the calls.
    let e = registry::RegOpenKeyExW(HKLM, subw.as_ptr(), 0, KEY_ALL_ACCESS, &mut key);
    if e != ERROR_SUCCESS {
        return e;
    }
    let e = registry::delete_key(key);
    registry::close_key(key);
    e
}
