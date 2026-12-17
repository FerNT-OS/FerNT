//! SetupAPI: device inventory and enumeration, device registry properties
//! and keys, device interfaces, and INF file reading. The inventory comes
//! from the kernel's PCI/USB/input device list. Device registry keys are
//! volatile synthetic keys under HKLM\System\CurrentControlSet\Enum.
#![allow(non_snake_case)]
use crate::{
    error::*,
    kernel32::{fail, out_w},
    path, registry, teb,
};
use alloc::{collections::BTreeMap, format, string::String, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};
use fernt_abi::ipc::DeviceInfo;
use os_std::{sync::Mutex, system};

use alloc::string::ToString;

#[derive(Clone, Default)]
struct DeviceSet {
    devices: Vec<DeviceInfo>,
    /// Values written with SetupDiSetDeviceRegistryPropertyW.
    overrides: BTreeMap<(usize, u32), (u32, Vec<u8>)>,
}

static SETS: Mutex<BTreeMap<u64, DeviceSet>> = Mutex::new(BTreeMap::new());
static NEXT: AtomicU64 = AtomicU64::new(0x4000_0000);

/// SP_DEVINFO_DATA / SP_DEVICE_INTERFACE_DATA end with a ULONG_PTR: 28
/// bytes for a 32-bit (WoW64) caller, 32 for a 64-bit one.
fn data_size() -> u32 {
    if crate::wow64::is_active() {
        28
    } else {
        32
    }
}

/// SP_DEVICE_INTERFACE_DETAIL_DATA_W is 6 bytes for 32-bit callers and 8
/// for 64-bit callers (the ANSI form is 5 for 32-bit).
fn detail_cb_size(wide: bool) -> u32 {
    if crate::wow64::is_active() {
        if wide {
            6
        } else {
            5
        }
    } else {
        8
    }
}

/// # Safety
/// data must be the caller's SP_DEVINFO_DATA.
unsafe fn reserved(data: u64) -> u64 {
    // SAFETY: as documented.
    unsafe {
        if crate::wow64::is_active() {
            teb::get::<u32>(data, 24) as u64
        } else {
            teb::get::<u64>(data, 24)
        }
    }
}

/// # Safety
/// As reserved.
unsafe fn set_reserved(data: u64, v: u64) {
    // SAFETY: as documented.
    unsafe {
        if crate::wow64::is_active() {
            teb::put(data, 24, v as u32)
        } else {
            teb::put(data, 24, v)
        }
    }
}

fn read_guid(ptr: u64) -> Option<[u8; 16]> {
    if ptr == 0 {
        return None;
    }
    let mut g = [0u8; 16];
    for i in 0..4 {
        // SAFETY: the caller's GUID pointer.
        let v = unsafe { teb::get::<u32>(ptr, i * 4) };
        g[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
    }
    Some(g)
}

const CLASSES: &[(&str, [u8; 16])] = &[
    ("Display", guid(0x4d36e968, 0xe325, 0x11ce, [0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18])),
    ("Keyboard", guid(0x4d36e96b, 0xe325, 0x11ce, [0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18])),
    ("Mouse", guid(0x4d36e96f, 0xe325, 0x11ce, [0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18])),
    ("Net", guid(0x4d36e972, 0xe325, 0x11ce, [0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18])),
    ("Media", guid(0x4d36e96c, 0xe325, 0x11ce, [0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18])),
    ("DiskDrive", guid(0x4d36e967, 0xe325, 0x11ce, [0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18])),
    ("Ports", guid(0x4d36e978, 0xe325, 0x11ce, [0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18])),
    ("System", guid(0x4d36e97d, 0xe325, 0x11ce, [0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18])),
    ("Monitor", guid(0x4d36e96e, 0xe325, 0x11ce, [0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18])),
    ("USB", guid(0x36fc9e60, 0xc465, 0x11cf, [0x80, 0x56, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00])),
    ("HIDClass", guid(0x745a17a0, 0x74d3, 0x11d0, [0xb6, 0xfe, 0x00, 0xa0, 0xc9, 0x0f, 0x57, 0xda])),
    ("Bluetooth", guid(0xe0cbf06c, 0xcd8b, 0x4647, [0xbb, 0x8a, 0x26, 0x3b, 0x43, 0xf0, 0xf9, 0x74])),
    ("AudioEndpoint", guid(0xc166523c, 0xfe0c, 0x4a94, [0xa5, 0x86, 0xf1, 0xa8, 0x0c, 0xfb, 0xbf, 0x3e])),
];

const fn guid(a: u32, b: u16, c: u16, d: [u8; 8]) -> [u8; 16] {
    let a = a.to_le_bytes();
    let b = b.to_le_bytes();
    let c = c.to_le_bytes();
    [a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]
}

fn class_guid(class: &str) -> [u8; 16] {
    for (name, g) in CLASSES {
        if name.eq_ignore_ascii_case(class) {
            return *g;
        }
    }
    if class.eq_ignore_ascii_case("Wireless") {
        return CLASSES.iter().find(|(n, _)| *n == "Net").map(|(_, g)| *g).unwrap_or([0; 16]);
    }
    CLASSES.iter().find(|(n, _)| *n == "System").map(|(_, g)| *g).unwrap_or([0; 16])
}

const IFACE_DISK: [u8; 16] = guid(0x53f56307, 0xb6bf, 0x11d0, [0x94, 0xf2, 0x00, 0xa0, 0xc9, 0x1e, 0xfb, 0x8b]);
const IFACE_VOLUME: [u8; 16] = guid(0x53f5630d, 0xb6bf, 0x11d0, [0x94, 0xf2, 0x00, 0xa0, 0xc9, 0x1e, 0xfb, 0x8b]);
const IFACE_USB: [u8; 16] = guid(0xa5dcbf10, 0x6530, 0x11d2, [0x90, 0x1f, 0x00, 0xc0, 0x4f, 0xb9, 0x51, 0xed]);
const IFACE_NET: [u8; 16] = guid(0xcac88484, 0x7515, 0x4c03, [0x82, 0xe6, 0x71, 0xa8, 0x7a, 0xba, 0xc3, 0x61]);
const IFACE_HID: [u8; 16] = guid(0x4d1e55b2, 0xf16f, 0x11cf, [0x88, 0xcb, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30]);
const IFACE_MONITOR: [u8; 16] = guid(0xe6f07b5f, 0xee97, 0x4a90, [0xb0, 0x76, 0x33, 0xf5, 0x7b, 0xf4, 0xea, 0xa7]);
const IFACE_BLUETOOTH: [u8; 16] = guid(0x0850302a, 0xb344, 0x4fda, [0x9b, 0xe9, 0x90, 0x57, 0x6b, 0x8d, 0x46, 0xf0]);

fn interface_path(d: &DeviceInfo, index: usize, iface: &[u8; 16]) -> Option<String> {
    let class = system::field_str(&d.class);
    let hw = system::field_str(&d.hardware_id);
    let prefix = hw.split('\\').next().unwrap_or("").to_ascii_uppercase();
    let tag = if iface == &IFACE_DISK || iface == &IFACE_VOLUME {
        if class == "Storage" || prefix == "NVME" || prefix == "SCSI" || prefix == "IDE" {
            "STORAGE"
        } else {
            return None;
        }
    } else if iface == &IFACE_USB {
        if class == "USB" || prefix == "USB" || class == "Bluetooth" {
            "USB"
        } else {
            return None;
        }
    } else if iface == &IFACE_NET {
        if class == "Net" || class == "Wireless" {
            "NET"
        } else {
            return None;
        }
    } else if iface == &IFACE_HID {
        if class == "Keyboard" || class == "Mouse" || class == "HIDClass" || prefix == "HID" {
            "HID"
        } else {
            return None;
        }
    } else if iface == &IFACE_MONITOR {
        if class == "Display" {
            "DISPLAY"
        } else {
            return None;
        }
    } else if iface == &IFACE_BLUETOOTH {
        if class == "Bluetooth" {
            "BTHENUM"
        } else {
            return None;
        }
    } else {
        return None;
    };
    Some(format!("\\\\?\\{}#{}#{}", tag, hw.replace('\\', "#"), index + 1))
}

fn interfaces_for(list: &[DeviceInfo], iface: &[u8; 16], only: Option<usize>) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for (i, d) in list.iter().enumerate() {
        if only.is_some_and(|o| o != i) {
            continue;
        }
        if let Some(p) = interface_path(d, i, iface) {
            out.push((i, p));
        }
    }
    out
}

fn enumerator_matches(d: &DeviceInfo, enumerator: &str) -> bool {
    let class = system::field_str(&d.class);
    let hw = system::field_str(&d.hardware_id);
    let prefix = hw.split('\\').next().unwrap_or("");
    let e = enumerator.trim();
    if e.is_empty() || e == "*" || e.eq_ignore_ascii_case("ALL") {
        return true;
    }
    if e.eq_ignore_ascii_case("USB") {
        return class == "USB" || prefix.eq_ignore_ascii_case("USB");
    }
    if e.eq_ignore_ascii_case("HID") {
        return class == "Keyboard" || class == "Mouse" || prefix.eq_ignore_ascii_case("HID");
    }
    if e.eq_ignore_ascii_case("DISPLAY") || e.eq_ignore_ascii_case("MONITOR") {
        return class == "Display";
    }
    if e.eq_ignore_ascii_case("NET") {
        return class == "Net" || class == "Wireless";
    }
    prefix.eq_ignore_ascii_case(e)
}

pub(crate) extern "win64" fn SetupDiGetClassDevsW(guid: u64, enumerator: u64, _parent: u64, flags: u32) -> u64 {
    const DIGCF_DEFAULT: u32 = 1;
    const DIGCF_PRESENT: u32 = 2;
    const DIGCF_ALLCLASSES: u32 = 4;
    const DIGCF_DEVICEINTERFACE: u32 = 0x10;
    let allowed = DIGCF_DEFAULT | DIGCF_PRESENT | DIGCF_ALLCLASSES | DIGCF_DEVICEINTERFACE;
    if flags & !allowed != 0 {
        return fail(ERROR_INVALID_PARAMETER, u64::MAX);
    }
    if flags & DIGCF_ALLCLASSES == 0 && flags & DIGCF_DEVICEINTERFACE == 0 && guid == 0 {
        return fail(ERROR_INVALID_PARAMETER, u64::MAX);
    }
    let class_filter = if guid != 0 && flags & DIGCF_DEVICEINTERFACE == 0 { read_guid(guid) } else { None };
    let iface_filter = if guid != 0 && flags & DIGCF_DEVICEINTERFACE != 0 { read_guid(guid) } else { None };
    // SAFETY: NULL or a NUL-terminated string.
    let enum_name = unsafe { path::wide_to_string(enumerator as *const u16) };
    match system::devices() {
        Ok(list) => {
            let devices: Vec<DeviceInfo> = list
                .into_iter()
                .filter(|d| {
                    if let Some(g) = class_filter {
                        if class_guid(system::field_str(&d.class)) != g {
                            return false;
                        }
                    }
                    if let Some(g) = iface_filter {
                        if interface_path(d, 0, &g).is_none()
                            && interfaces_for(core::slice::from_ref(d), &g, Some(0)).is_empty()
                        {
                            return false;
                        }
                    }
                    if let Some(e) = enum_name.as_deref() {
                        if !enumerator_matches(d, e) {
                            return false;
                        }
                    }
                    true
                })
                .collect();
            let h = NEXT.fetch_add(4, Ordering::Relaxed);
            SETS.lock().unwrap().insert(h, DeviceSet { devices, overrides: BTreeMap::new() });
            h
        }
        Err(_) => fail(ERROR_GEN_FAILURE, u64::MAX),
    }
}

fn fill_devinfo(data: u64, index: usize, class: &str) {
    // SAFETY: the caller's SP_DEVINFO_DATA of data_size bytes.
    unsafe {
        core::ptr::write_bytes((data + 4) as *mut u8, 0, data_size() as usize - 4);
        let cg = class_guid(class);
        core::ptr::copy_nonoverlapping(cg.as_ptr(), (data + 4) as *mut u8, 16);
        teb::put(data, 20, index as u32 + 1);
        set_reserved(data, index as u64);
    }
}

extern "win64" fn SetupDiEnumDeviceInfo(set: u64, index: u32, data: u64) -> i32 {
    if data == 0 || unsafe { teb::get::<u32>(data, 0) } != data_size() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let sets = SETS.lock().unwrap();
    let Some(s) = sets.get(&set) else {
        return fail(ERROR_INVALID_HANDLE, 0);
    };
    let Some(d) = s.devices.get(index as usize) else {
        return fail(ERROR_NO_MORE_ITEMS, 0);
    };
    fill_devinfo(data, index as usize, system::field_str(&d.class));
    1
}

fn utf16z(s: &str) -> Vec<u8> {
    s.encode_utf16().chain(core::iter::once(0)).flat_map(u16::to_le_bytes).collect()
}

fn utf16_list(s: &str) -> Vec<u8> {
    let mut out = utf16z(s);
    out.extend_from_slice(&[0, 0]);
    out
}

fn device_property(d: &DeviceInfo, prop: u32) -> Result<(u32, Vec<u8>), u32> {
    const REG_SZ: u32 = 1;
    const REG_BINARY: u32 = 3;
    const REG_DWORD: u32 = 4;
    const REG_MULTI_SZ: u32 = 7;
    let text = |s: &str| (REG_SZ, utf16z(s));
    match prop {
        0 | 11 | 12 => Ok(text(system::field_str(&d.description))),
        1 => Ok((REG_MULTI_SZ, utf16_list(system::field_str(&d.hardware_id)))),
        2 => Ok((REG_MULTI_SZ, utf16_list(system::field_str(&d.hardware_id)))),
        7 => Ok(text(system::field_str(&d.class))),
        8 => Ok((REG_BINARY, class_guid(system::field_str(&d.class)).to_vec())),
        13 => Ok(text(system::field_str(&d.location))),
        15 => Ok((REG_DWORD, 0u32.to_le_bytes().to_vec())),
        20 => Ok((REG_DWORD, 0u32.to_le_bytes().to_vec())),
        21 => Ok((REG_DWORD, 0u32.to_le_bytes().to_vec())),
        22 => {
            let hw = system::field_str(&d.hardware_id);
            Ok(text(hw.split('\\').next().unwrap_or(hw)))
        }
        _ => Err(ERROR_NOT_SUPPORTED),
    }
}

fn write_prop_bytes(kind_value: u32, data: &[u8], kind: *mut u32, buf: *mut u8, bytes: u32, required: *mut u32) -> i32 {
    // SAFETY: the caller's out pointers.
    unsafe {
        if !required.is_null() {
            *required = data.len() as u32;
        }
        if !kind.is_null() {
            *kind = kind_value;
        }
    }
    if buf.is_null() || bytes < data.len() as u32 {
        return fail(ERROR_INSUFFICIENT_BUFFER, 0);
    }
    // SAFETY: the caller's buffer of bytes bytes.
    unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), buf, data.len()) };
    1
}

pub(crate) extern "win64" fn SetupDiGetDeviceRegistryPropertyW(
    set: u64,
    data: u64,
    prop: u32,
    kind: *mut u32,
    buf: *mut u16,
    bytes: u32,
    required: *mut u32,
) -> i32 {
    if data == 0 || unsafe { teb::get::<u32>(data, 0) } != data_size() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let sets = SETS.lock().unwrap();
    let Some(s) = sets.get(&set) else {
        return fail(ERROR_INVALID_HANDLE, 0);
    };
    let index = unsafe { reserved(data) } as usize;
    let Some(d) = s.devices.get(index) else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    if let Some((k, v)) = s.overrides.get(&(index, prop)) {
        return write_prop_bytes(*k, v, kind, buf as *mut u8, bytes, required);
    }
    let (k, v) = match device_property(d, prop) {
        Ok(v) => v,
        Err(e) => return fail(e, 0),
    };
    write_prop_bytes(k, &v, kind, buf as *mut u8, bytes, required)
}

extern "win64" fn SetupDiSetDeviceRegistryPropertyW(
    set: u64,
    data: u64,
    prop: u32,
    kind: u32,
    buf: *const u8,
    bytes: u32,
) -> i32 {
    if data == 0
        || unsafe { teb::get::<u32>(data, 0) } != data_size()
        || (buf.is_null() && bytes != 0)
        || bytes > 0x10000
    {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let index = unsafe { reserved(data) } as usize;
    let mut sets = SETS.lock().unwrap();
    let Some(s) = sets.get_mut(&set) else { return fail(ERROR_INVALID_HANDLE, 0) };
    if index >= s.devices.len() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: the caller's buffer of bytes bytes.
    let v = if bytes == 0 { Vec::new() } else { unsafe { core::slice::from_raw_parts(buf, bytes as usize) }.to_vec() };
    let k = if kind != 0 {
        kind
    } else if matches!(prop, 1 | 2) {
        7
    } else if prop == 8 {
        3
    } else if matches!(prop, 15 | 20 | 21) {
        4
    } else {
        1
    };
    s.overrides.insert((index, prop), (k, v));
    1
}

extern "win64" fn SetupDiDestroyDeviceInfoList(set: u64) -> i32 {
    if SETS.lock().unwrap().remove(&set).is_some() {
        1
    } else {
        fail(ERROR_INVALID_HANDLE, 0)
    }
}

extern "win64" fn SetupDiEnumDeviceInterfaces(set: u64, dev: u64, guid: u64, index: u32, data: u64) -> i32 {
    if guid == 0 || data == 0 || unsafe { teb::get::<u32>(data, 0) } != data_size() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let iface = match read_guid(guid) {
        Some(g) => g,
        None => return fail(ERROR_INVALID_PARAMETER, 0),
    };
    let sets = SETS.lock().unwrap();
    let Some(s) = sets.get(&set) else {
        return fail(ERROR_INVALID_HANDLE, 0);
    };
    let only = if dev != 0 {
        if unsafe { teb::get::<u32>(dev, 0) } != data_size() {
            return fail(ERROR_INVALID_PARAMETER, 0);
        }
        let i = unsafe { reserved(dev) } as usize;
        if i >= s.devices.len() {
            return fail(ERROR_INVALID_PARAMETER, 0);
        }
        Some(i)
    } else {
        None
    };
    let list = interfaces_for(&s.devices, &iface, only);
    let Some((dev_index, _)) = list.get(index as usize) else { return fail(ERROR_NO_MORE_ITEMS, 0) };
    // SAFETY: the caller's SP_DEVICE_INTERFACE_DATA.
    unsafe {
        core::ptr::write_bytes((data + 4) as *mut u8, 0, data_size() as usize - 4);
        core::ptr::copy_nonoverlapping(iface.as_ptr(), (data + 4) as *mut u8, 16);
        teb::put(data, 20, 1u32);
        set_reserved(data, ((*dev_index as u64) << 16) | ((index as u64) & 0xffff));
    }
    1
}

fn interface_detail(
    set: u64,
    iface_data: u64,
    detail: u64,
    detail_size: u32,
    required: *mut u32,
    dev_data: u64,
    wide: bool,
) -> i32 {
    if iface_data == 0 || unsafe { teb::get::<u32>(iface_data, 0) } != data_size() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let guid = match read_guid(iface_data + 4) {
        Some(g) => g,
        None => return fail(ERROR_INVALID_PARAMETER, 0),
    };
    let encoded = unsafe { reserved(iface_data) };
    let dev_index = (encoded >> 16) as usize;
    let sets = SETS.lock().unwrap();
    let Some(s) = sets.get(&set) else { return fail(ERROR_INVALID_HANDLE, 0) };
    let Some(d) = s.devices.get(dev_index) else { return fail(ERROR_INVALID_PARAMETER, 0) };
    let Some(wide_path) = interface_path(d, dev_index, &guid) else { return fail(ERROR_NO_MORE_ITEMS, 0) };
    let bytes = if wide {
        let mut v: Vec<u8> = wide_path.encode_utf16().flat_map(u16::to_le_bytes).collect();
        v.extend_from_slice(&[0, 0]);
        v
    } else {
        let mut v = wide_path.into_bytes();
        v.push(0);
        v
    };
    let need = 4 + bytes.len() as u32;
    if !required.is_null() {
        // SAFETY: the caller's out pointer.
        unsafe { *required = need };
    }
    if detail == 0 || detail_size < need {
        return fail(ERROR_INSUFFICIENT_BUFFER, 0);
    }
    // SAFETY: the caller's detail buffer of detail_size bytes.
    unsafe {
        let cb = detail_cb_size(wide);
        *(detail as *mut u32) = cb;
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), (detail + 4) as *mut u8, bytes.len());
    }
    if dev_data != 0 {
        if unsafe { teb::get::<u32>(dev_data, 0) } != data_size() {
            return fail(ERROR_INVALID_PARAMETER, 0);
        }
        fill_devinfo(dev_data, dev_index, system::field_str(&d.class));
    }
    1
}

extern "win64" fn SetupDiGetDeviceInterfaceDetailW(
    set: u64,
    iface_data: u64,
    detail: u64,
    detail_size: u32,
    required: *mut u32,
    dev_data: u64,
) -> i32 {
    interface_detail(set, iface_data, detail, detail_size, required, dev_data, true)
}

extern "win64" fn SetupDiGetDeviceInterfaceDetailA(
    set: u64,
    iface_data: u64,
    detail: u64,
    detail_size: u32,
    required: *mut u32,
    dev_data: u64,
) -> i32 {
    interface_detail(set, iface_data, detail, detail_size, required, dev_data, false)
}

fn devprop_bytes(d: &DeviceInfo, index: usize, key: &[u8; 20]) -> Option<(u32, Vec<u8>)> {
    const DEVICE_GUID: [u8; 16] = guid(0xa45c254e, 0xdf1c, 0x4efd, [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0]);
    const INSTANCE_GUID: [u8; 16] = guid(0x78c34fc8, 0x104a, 0x4aca, [0x9e, 0xa4, 0x52, 0x4d, 0x52, 0x99, 0x6e, 0x57]);
    let pid = u32::from_le_bytes([key[16], key[17], key[18], key[19]]);
    let fmtid: [u8; 16] = key[..16].try_into().ok()?;
    const DEVPROP_TYPE_STRING: u32 = 0x0000_0012;
    const DEVPROP_TYPE_STRING_LIST: u32 = 0x0000_2012;
    const DEVPROP_TYPE_GUID: u32 = 0x0000_000D;
    if fmtid == INSTANCE_GUID && pid == 256 {
        let hw = system::field_str(&d.hardware_id);
        return Some((DEVPROP_TYPE_STRING, utf16z(&format!("{}\\{}", hw.to_uppercase(), index + 1))));
    }
    if fmtid != DEVICE_GUID {
        return None;
    }
    match pid {
        2 | 11 | 12 => Some((DEVPROP_TYPE_STRING, utf16z(system::field_str(&d.description)))),
        3 | 4 => Some((DEVPROP_TYPE_STRING_LIST, utf16_list(system::field_str(&d.hardware_id)))),
        8 => Some((DEVPROP_TYPE_STRING, utf16z(system::field_str(&d.class)))),
        9 => Some((DEVPROP_TYPE_GUID, class_guid(system::field_str(&d.class)).to_vec())),
        14 => Some((DEVPROP_TYPE_STRING, utf16z(system::field_str(&d.location)))),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn SetupDiGetDevicePropertyW(
    set: u64,
    data: u64,
    key: u64,
    prop_type: *mut u32,
    buf: *mut u8,
    size: u32,
    required: *mut u32,
    flags: u32,
) -> i32 {
    if data == 0 || unsafe { teb::get::<u32>(data, 0) } != data_size() || key == 0 || prop_type.is_null() || flags != 0
    {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let mut pk = [0u8; 20];
    for i in 0..5 {
        // SAFETY: the caller's DEVPROPKEY.
        let v = unsafe { teb::get::<u32>(key, i * 4) };
        pk[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
    }
    let sets = SETS.lock().unwrap();
    let Some(s) = sets.get(&set) else {
        return fail(ERROR_INVALID_HANDLE, 0);
    };
    let index = unsafe { reserved(data) } as usize;
    let Some(d) = s.devices.get(index) else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    let Some((ty, bytes)) = devprop_bytes(d, index, &pk) else { return fail(ERROR_NOT_FOUND, 0) };
    // SAFETY: the caller's out pointers.
    unsafe {
        *prop_type = ty;
        if !required.is_null() {
            *required = bytes.len() as u32;
        }
    }
    if buf.is_null() || size < bytes.len() as u32 {
        return fail(ERROR_INSUFFICIENT_BUFFER, 0);
    }
    // SAFETY: the caller's buffer of size bytes.
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, bytes.len()) };
    1
}

extern "win64" fn SetupDiOpenDevRegKey(
    set: u64,
    data: u64,
    scope: u32,
    _hw_profile: u32,
    key_type: u32,
    sam: u32,
) -> u64 {
    if data == 0 || unsafe { teb::get::<u32>(data, 0) } != data_size() {
        return fail(ERROR_INVALID_PARAMETER, u64::MAX);
    }
    if !matches!(scope, 1 | 2) || !matches!(key_type, 1 | 2) {
        return fail(ERROR_INVALID_PARAMETER, u64::MAX);
    }
    let sets = SETS.lock().unwrap();
    let Some(s) = sets.get(&set) else { return fail(ERROR_INVALID_HANDLE, u64::MAX) };
    let index = unsafe { reserved(data) } as usize;
    let Some(d) = s.devices.get(index) else { return fail(ERROR_INVALID_PARAMETER, u64::MAX) };
    let sub = if key_type == 1 { "Device Parameters" } else { "Driver" };
    let hw = system::field_str(&d.hardware_id);
    let win = format!("System\\CurrentControlSet\\Enum\\{}\\{}\\{}", hw, index + 1, sub);
    let wide: Vec<u16> = win.encode_utf16().chain(core::iter::once(0)).collect();
    let mut out = 0u64;
    let root = 0xFFFF_FFFF_8000_0002u64;
    let e = registry::RegCreateKeyExW(
        root,
        wide.as_ptr(),
        0,
        core::ptr::null(),
        1, // REG_OPTION_VOLATILE
        sam,
        0,
        &mut out,
        core::ptr::null_mut(),
    );
    if e != ERROR_SUCCESS {
        return fail(e, u64::MAX);
    }
    out
}

extern "win64" fn SetupDiGetClassDevsA(guid: u64, enumerator: *const u8, parent: u64, flags: u32) -> u64 {
    // SAFETY: NULL or a NUL-terminated name.
    let e = unsafe { crate::path::ansi_to_wide(enumerator) };
    SetupDiGetClassDevsW(guid, e.as_ref().map_or(0, |e| e.as_ptr() as u64), parent, flags)
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn SetupDiGetDeviceRegistryPropertyA(
    set: u64,
    data: u64,
    prop: u32,
    kind: *mut u32,
    buf: *mut u8,
    bytes: u32,
    required: *mut u32,
) -> i32 {
    let mut need = 0u32;
    let mut t = 0u32;
    let first = SetupDiGetDeviceRegistryPropertyW(set, data, prop, &mut t, core::ptr::null_mut(), 0, &mut need);
    if first == 0 && teb::last_error() != ERROR_INSUFFICIENT_BUFFER {
        return 0;
    }
    let mut w = alloc::vec![0u8; need as usize];
    if SetupDiGetDeviceRegistryPropertyW(
        set,
        data,
        prop,
        &mut t,
        if need == 0 { core::ptr::null_mut() } else { w.as_mut_ptr() as *mut u16 },
        need,
        &mut need,
    ) == 0
    {
        return 0;
    }
    let a: Vec<u8> = if t == 7 {
        let units: Vec<u16> = w.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        let mut out = Vec::new();
        let mut i = 0usize;
        while i < units.len() && units[i] != 0 {
            let start = i;
            while i < units.len() && units[i] != 0 {
                i += 1;
            }
            let text = String::from_utf16_lossy(&units[start..i]);
            out.extend_from_slice(text.as_bytes());
            out.push(0);
            i += 1;
        }
        out.push(0);
        out
    } else if matches!(t, 1 | 2) {
        let units: Vec<u16> = w.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        let text = String::from_utf16_lossy(&units);
        let mut out = text.trim_end_matches('\0').as_bytes().to_vec();
        out.push(0);
        out
    } else {
        w
    };
    // SAFETY: the caller's out values and buffer.
    unsafe {
        if !kind.is_null() {
            *kind = t;
        }
        if !required.is_null() {
            *required = a.len() as u32;
        }
        if buf.is_null() || bytes < a.len() as u32 {
            return fail(ERROR_INSUFFICIENT_BUFFER, 0);
        }
        core::ptr::copy_nonoverlapping(a.as_ptr(), buf, a.len());
    }
    1
}

/// The device instance ID of a device: its hardware ID and its position
/// among the devices ("PCI\VEN_8086&DEV_100E\1").
fn instance_id(set: u64, data: u64) -> Result<String, u32> {
    if data == 0 || unsafe { teb::get::<u32>(data, 0) } != data_size() {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let sets = SETS.lock().unwrap();
    let s = sets.get(&set).ok_or(ERROR_INVALID_HANDLE)?;
    // SAFETY: the SP_DEVINFO_DATA of the size just checked.
    let index = unsafe { reserved(data) } as usize;
    let d = s.devices.get(index).ok_or(ERROR_INVALID_PARAMETER)?;
    Ok(format!("{}\\{}", system::field_str(&d.hardware_id).to_uppercase(), index + 1))
}

extern "win64" fn SetupDiGetDeviceInstanceIdW(
    set: u64,
    data: u64,
    out: *mut u16,
    size: u32,
    required: *mut u32,
) -> i32 {
    let id = match instance_id(set, data) {
        Ok(s) => s,
        Err(e) => return fail(e, 0),
    };
    let n = id.encode_utf16().count() as u32 + 1;
    if !required.is_null() {
        // SAFETY: the caller's out value.
        unsafe { *required = n };
    }
    if out.is_null() || size < n {
        return fail(ERROR_INSUFFICIENT_BUFFER, 0);
    }
    out_w(&id, out, size);
    1
}

extern "win64" fn SetupDiGetDeviceInstanceIdA(set: u64, data: u64, out: *mut u8, size: u32, required: *mut u32) -> i32 {
    let id = match instance_id(set, data) {
        Ok(s) => s,
        Err(e) => return fail(e, 0),
    };
    let n = id.len() as u32 + 1;
    if !required.is_null() {
        // SAFETY: the caller's out value.
        unsafe { *required = n };
    }
    if out.is_null() || size < n {
        return fail(ERROR_INSUFFICIENT_BUFFER, 0);
    }
    crate::kernel32::out_a(&id, out, size);
    1
}

/// SetupDiClassGuidsFromNameA/W: the GUIDs of the setup classes with that
/// name (one at most here); required is how many there are.
fn class_guids(name: Option<String>, out: *mut u8, size: u32, required: *mut u32) -> i32 {
    let Some(name) = name else { return fail(ERROR_INVALID_PARAMETER, 0) };
    let found: Vec<&[u8; 16]> = CLASSES.iter().filter(|c| c.0.eq_ignore_ascii_case(&name)).map(|c| &c.1).collect();
    if !required.is_null() {
        // SAFETY: the caller's out value.
        unsafe { *required = found.len() as u32 };
    }
    if (size as usize) < found.len() * 16 {
        return fail(ERROR_INSUFFICIENT_BUFFER, 0);
    }
    if found.is_empty() && out.is_null() {
        return 1;
    }
    for (i, g) in found.iter().enumerate() {
        // SAFETY: the caller's array of GUIDs.
        unsafe { core::ptr::copy_nonoverlapping(g.as_ptr(), out.add(16 * i), 16) };
    }
    1
}

extern "win64" fn SetupDiClassGuidsFromNameA(name: *const u8, out: *mut u8, size: u32, required: *mut u32) -> i32 {
    // SAFETY: a NUL-terminated name.
    class_guids(unsafe { crate::path::ansi_to_string(name) }, out, size, required)
}

extern "win64" fn SetupDiClassGuidsFromNameW(name: *const u16, out: *mut u8, size: u32, required: *mut u32) -> i32 {
    // SAFETY: a NUL-terminated name.
    class_guids(unsafe { crate::path::wide_to_string(name) }, out, size, required)
}

extern "win64" fn CM_Get_DevNode_Status(status: *mut u32, problem: *mut u32, devinst: u32, flags: u32) -> u32 {
    const CR_SUCCESS: u32 = 0;
    const CR_INVALID_POINTER: u32 = 0x3;
    const CR_INVALID_FLAG: u32 = 0x4;
    const CR_NO_SUCH_DEVNODE: u32 = 0xD;
    if status.is_null() || problem.is_null() {
        return CR_INVALID_POINTER;
    }
    if flags != 0 {
        return CR_INVALID_FLAG;
    }
    let count = system::devices().map_or(0, |l| l.len());
    if devinst != ROOT_DEVNODE && (devinst == 0 || devinst as usize > count) {
        return CR_NO_SUCH_DEVNODE;
    }
    // SAFETY: the caller's out values.
    unsafe {
        *status = 0x2 | 0x8;
        *problem = 0;
    }
    CR_SUCCESS
}

/// The root of the device tree (HTREE\ROOT\0).
const ROOT_DEVNODE: u32 = 0x7FFF_FFFF;

/// CM_Locate_DevNode: the device node of a device instance ID as
/// SetupDiGetDeviceInstanceId gives it ("HARDWARE_ID\n"); none (or the
/// root's own ID) is the root of the tree.
fn locate(id: Option<String>, out: *mut u32, flags: u32) -> u32 {
    const CR_SUCCESS: u32 = 0;
    const CR_INVALID_POINTER: u32 = 0x3;
    const CR_INVALID_FLAG: u32 = 0x4;
    const CR_NO_SUCH_DEVNODE: u32 = 0xD;
    if out.is_null() {
        return CR_INVALID_POINTER;
    }
    if flags & !0x7 != 0 {
        return CR_INVALID_FLAG;
    }
    let node = match id.as_deref().map(str::trim) {
        None | Some("") => ROOT_DEVNODE,
        Some(r) if r.eq_ignore_ascii_case("HTREE\\ROOT\\0") => ROOT_DEVNODE,
        Some(want) => {
            let list = system::devices().unwrap_or_default();
            match list.iter().enumerate().position(|(i, d)| {
                format!("{}\\{}", system::field_str(&d.hardware_id), i + 1).eq_ignore_ascii_case(want)
            }) {
                Some(i) => i as u32 + 1,
                None => return CR_NO_SUCH_DEVNODE,
            }
        }
    };
    // SAFETY: the caller's out value.
    unsafe { *out = node };
    CR_SUCCESS
}

extern "win64" fn CM_Locate_DevNodeA(out: *mut u32, id: *const u8, flags: u32) -> u32 {
    // SAFETY: NULL or a NUL-terminated ID.
    locate(unsafe { crate::path::ansi_to_string(id) }, out, flags)
}

extern "win64" fn CM_Locate_DevNodeW(out: *mut u32, id: *const u16, flags: u32) -> u32 {
    // SAFETY: NULL or a NUL-terminated ID.
    locate(unsafe { crate::path::wide_to_string(id) }, out, flags)
}

// ---- INF files --------------------------------------------------------------------

const ERROR_SECTION_NOT_FOUND: u32 = 0xE000_0101;
const ERROR_LINE_NOT_FOUND: u32 = 0xE000_0102;
const ERROR_INVALID_FIELD: u32 = 1610;
const INVALID_HANDLE_VALUE: u64 = u64::MAX;

#[derive(Clone, Default)]
struct InfSection {
    name: String,
    lines: Vec<String>,
}

#[derive(Clone, Default)]
struct InfFile {
    sections: Vec<InfSection>,
}

static INFS: Mutex<BTreeMap<u64, InfFile>> = Mutex::new(BTreeMap::new());
static NEXT_INF: AtomicU64 = AtomicU64::new(0x5000_0000);

fn decode_inf(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = bytes[2..].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        return String::from_utf16_lossy(&units);
    }
    let b = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    match core::str::from_utf8(b) {
        Ok(s) => String::from(s),
        Err(_) => b.iter().map(|&c| c as char).collect(),
    }
}

fn parse_inf(text: &str) -> InfFile {
    let mut inf = InfFile::default();
    let mut current = 0usize;
    let mut in_section = false;
    let mut pending = String::new();
    for raw in text.lines() {
        let t = raw.trim();
        if t.is_empty() || (t.starts_with(';') && pending.is_empty()) {
            continue;
        }
        let cont = t.ends_with('\\');
        let body = if cont { t[..t.len() - 1].trim_end() } else { t };
        if !pending.is_empty() {
            pending.push_str(body);
        } else {
            pending.push_str(body);
        }
        if cont {
            continue;
        }
        let line = core::mem::take(&mut pending);
        if let Some(name) = line.strip_prefix('[').and_then(|r| r.split_once(']')).map(|(n, _)| n.trim()) {
            inf.sections.push(InfSection { name: String::from(name), lines: Vec::new() });
            current = inf.sections.len() - 1;
            in_section = true;
            continue;
        }
        if in_section {
            let trimmed = line.trim();
            if !trimmed.is_empty() && !trimmed.starts_with(';') {
                inf.sections[current].lines.push(String::from(trimmed));
            }
        }
    }
    inf
}

fn open_inf_path(win: &str) -> Result<u64, u32> {
    let mut located = crate::kernel32::locate(win);
    if !win.contains(['\\', '/', ':']) && !matches!(located, Ok((_, true))) {
        located = crate::kernel32::locate(&format!("C:\\FerNT\\Inf\\{win}"));
    }
    let (fernt, exists) = match located {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    if !exists {
        return Err(ERROR_FILE_NOT_FOUND);
    }
    let bytes = os_std::fs::read(&fernt).map_err(|e| {
        if e.kind() == os_std::error::ErrorKind::PermissionDenied {
            ERROR_ACCESS_DENIED
        } else {
            ERROR_FILE_NOT_FOUND
        }
    })?;
    let inf = parse_inf(&decode_inf(&bytes));
    let h = NEXT_INF.fetch_add(4, Ordering::Relaxed);
    INFS.lock().unwrap().insert(h, inf);
    Ok(h)
}

extern "win64" fn SetupOpenInfFileW(
    file: *const u16,
    _inf_class: *const u16,
    inf_style: u32,
    error_line: *mut u32,
) -> u64 {
    if !error_line.is_null() {
        // SAFETY: the caller's out pointer.
        unsafe { *error_line = 0 };
    }
    if inf_style > 1 {
        return fail(ERROR_INVALID_PARAMETER, INVALID_HANDLE_VALUE);
    }
    // SAFETY: NULL or a NUL-terminated string.
    let Some(name) = (unsafe { path::wide_to_string(file) }) else {
        return fail(ERROR_INVALID_PARAMETER, INVALID_HANDLE_VALUE);
    };
    match open_inf_path(&name) {
        Ok(h) => h,
        Err(e) => fail(e, INVALID_HANDLE_VALUE),
    }
}

extern "win64" fn SetupOpenInfFileA(
    file: *const u8,
    inf_class: *const u8,
    inf_style: u32,
    error_line: *mut u32,
) -> u64 {
    // SAFETY: NULL or a NUL-terminated string.
    let w = unsafe { path::ansi_to_wide(file) };
    let c = unsafe { path::ansi_to_wide(inf_class) };
    SetupOpenInfFileW(
        w.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
        c.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
        inf_style,
        error_line,
    )
}

extern "win64" fn SetupOpenAppendInfFileW(file: *const u16, hinf: u64, error_line: *mut u32) -> i32 {
    if !error_line.is_null() {
        // SAFETY: the caller's out pointer.
        unsafe { *error_line = 0 };
    }
    let new = if file.is_null() {
        match open_inf_path("") {
            Ok(h) => h,
            Err(e) => return fail(e, 0),
        }
    } else {
        // SAFETY: NULL or a NUL-terminated string.
        let Some(name) = (unsafe { path::wide_to_string(file) }) else { return fail(ERROR_INVALID_PARAMETER, 0) };
        match open_inf_path(&name) {
            Ok(h) => h,
            Err(e) => return fail(e, 0),
        }
    };
    let append = INFS.lock().unwrap().remove(&new).unwrap_or_default();
    let mut map = INFS.lock().unwrap();
    let Some(dst) = map.get_mut(&hinf) else {
        drop(map);
        return fail(ERROR_INVALID_HANDLE, 0);
    };
    for sec in append.sections {
        if let Some(existing) = dst.sections.iter_mut().find(|s| s.name.eq_ignore_ascii_case(&sec.name)) {
            existing.lines.extend(sec.lines);
        } else {
            dst.sections.push(sec);
        }
    }
    1
}

extern "win64" fn SetupOpenAppendInfFileA(file: *const u8, hinf: u64, error_line: *mut u32) -> i32 {
    // SAFETY: NULL or a NUL-terminated string.
    let w = unsafe { path::ansi_to_wide(file) };
    SetupOpenAppendInfFileW(w.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()), hinf, error_line)
}

extern "win64" fn SetupCloseInfFile(hinf: u64) {
    INFS.lock().unwrap().remove(&hinf);
}

fn context_offsets() -> (usize, usize) {
    if crate::wow64::is_active() {
        (8, 12)
    } else {
        (16, 20)
    }
}

fn write_context(ctx: u64, hinf: u64, section: usize, line: usize) {
    if ctx == 0 {
        return;
    }
    let (so, lo) = context_offsets();
    // SAFETY: the caller's INFCONTEXT.
    unsafe {
        if crate::wow64::is_active() {
            teb::put(ctx, 0, hinf as u32);
            teb::put(ctx, 4, 0u32);
        } else {
            teb::put(ctx, 0, hinf);
            teb::put(ctx, 8, 0u64);
        }
        teb::put(ctx, so, section as u32);
        teb::put(ctx, lo, line as u32);
    }
}

fn read_context(ctx: u64) -> Option<(u64, usize, usize)> {
    if ctx == 0 {
        return None;
    }
    let (so, lo) = context_offsets();
    // SAFETY: the caller's INFCONTEXT.
    Some(unsafe {
        let hinf = if crate::wow64::is_active() { teb::get::<u32>(ctx, 0) as u64 } else { teb::get::<u64>(ctx, 0) };
        (hinf, teb::get::<u32>(ctx, so) as usize, teb::get::<u32>(ctx, lo) as usize)
    })
}

fn section_of<'a>(inf: &'a InfFile, section: &str) -> Option<&'a InfSection> {
    inf.sections.iter().find(|s| s.name.eq_ignore_ascii_case(section))
}

fn line_key(line: &str) -> &str {
    match line.split_once('=') {
        Some((k, _)) => k.trim(),
        None => line.trim(),
    }
}

fn line_value(line: &str) -> &str {
    match line.split_once('=') {
        Some((_, v)) => v.trim(),
        None => "",
    }
}

fn line_matches(line: &str, key: Option<&str>) -> bool {
    match key.filter(|k| !k.is_empty()) {
        None => true,
        Some(k) => line_key(line).eq_ignore_ascii_case(k),
    }
}

fn context_line(ctx: u64) -> Result<(u64, usize, usize, String), u32> {
    let (hinf, sec, line) = read_context(ctx).ok_or(ERROR_INVALID_PARAMETER)?;
    let map = INFS.lock().unwrap();
    let inf = map.get(&hinf).ok_or(ERROR_INVALID_HANDLE)?;
    let l = inf.sections.get(sec).and_then(|s| s.lines.get(line)).cloned().ok_or(ERROR_LINE_NOT_FOUND)?;
    Ok((hinf, sec, line, l))
}

extern "win64" fn SetupFindFirstLineW(hinf: u64, section: *const u16, key: *const u16, context: u64) -> i32 {
    if context == 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: NULL or NUL-terminated strings.
    let (section, key) = unsafe { (path::wide_to_string(section), path::wide_to_string(key)) };
    let Some(section) = section else { return fail(ERROR_INVALID_PARAMETER, 0) };
    let map = INFS.lock().unwrap();
    let Some(inf) = map.get(&hinf) else { return fail(ERROR_INVALID_HANDLE, 0) };
    let Some((si, sec)) = inf.sections.iter().enumerate().find(|(_, s)| s.name.eq_ignore_ascii_case(&section)) else {
        return fail(ERROR_SECTION_NOT_FOUND, 0);
    };
    let Some((li, _)) = sec.lines.iter().enumerate().find(|(_, l)| line_matches(l, key.as_deref())) else {
        return fail(ERROR_LINE_NOT_FOUND, 0);
    };
    drop(map);
    write_context(context, hinf, si, li);
    1
}

extern "win64" fn SetupFindFirstLineA(hinf: u64, section: *const u8, key: *const u8, context: u64) -> i32 {
    // SAFETY: NULL or NUL-terminated strings.
    let (s, k) = unsafe { (path::ansi_to_wide(section), path::ansi_to_wide(key)) };
    SetupFindFirstLineW(
        hinf,
        s.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
        k.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
        context,
    )
}

extern "win64" fn SetupFindNextLine(context_in: u64, context_out: u64) -> i32 {
    if context_out == 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let (hinf, sec, line) = match read_context(context_in) {
        Some(v) => v,
        None => return fail(ERROR_INVALID_PARAMETER, 0),
    };
    let map = INFS.lock().unwrap();
    let Some(len) = map.get(&hinf).and_then(|i| i.sections.get(sec)).map(|s| s.lines.len()) else {
        return fail(ERROR_INVALID_HANDLE, 0);
    };
    if line + 1 >= len {
        return fail(ERROR_LINE_NOT_FOUND, 0);
    }
    drop(map);
    write_context(context_out, hinf, sec, line + 1);
    1
}

extern "win64" fn SetupFindNextMatchLineW(context_in: u64, key: *const u16, context_out: u64) -> i32 {
    if context_out == 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: NULL or NUL-terminated string.
    let key = unsafe { path::wide_to_string(key) };
    let (hinf, sec, line) = match read_context(context_in) {
        Some(v) => v,
        None => return fail(ERROR_INVALID_PARAMETER, 0),
    };
    let map = INFS.lock().unwrap();
    let Some(s) = map.get(&hinf).and_then(|i| i.sections.get(sec)) else {
        return fail(ERROR_INVALID_HANDLE, 0);
    };
    let found =
        s.lines.iter().enumerate().skip(line + 1).find(|(_, l)| line_matches(l, key.as_deref())).map(|(i, _)| i);
    drop(map);
    match found {
        Some(i) => {
            write_context(context_out, hinf, sec, i);
            1
        }
        None => fail(ERROR_LINE_NOT_FOUND, 0),
    }
}

extern "win64" fn SetupFindNextMatchLineA(context_in: u64, key: *const u8, context_out: u64) -> i32 {
    // SAFETY: NULL or NUL-terminated string.
    let k = unsafe { path::ansi_to_wide(key) };
    SetupFindNextMatchLineW(context_in, k.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()), context_out)
}

fn split_fields(value: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    for c in value.chars() {
        if c == '"' {
            quoted = !quoted;
            continue;
        }
        if c == ',' && !quoted {
            out.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(c);
        }
    }
    out.push(cur.trim().to_string());
    out
}

fn field_of(line: &str, field: u32) -> Option<String> {
    if field == 0 {
        return Some(String::from(line_key(line)));
    }
    if line.split_once('=').is_none() {
        return None;
    }
    let fields = split_fields(line_value(line));
    fields.get(field as usize - 1).cloned().or_else(|| {
        if field as usize == fields.len() + 1 {
            Some(String::new())
        } else {
            None
        }
    })
}

extern "win64" fn SetupGetFieldCount(context: u64) -> u32 {
    match context_line(context) {
        Ok((_, _, _, line)) => {
            if line.split_once('=').is_none() {
                0
            } else {
                split_fields(line_value(&line)).len() as u32
            }
        }
        Err(_) => 0,
    }
}

extern "win64" fn SetupGetStringFieldW(context: u64, field: u32, buf: *mut u16, size: u32, required: *mut u32) -> i32 {
    let line = match context_line(context) {
        Ok((_, _, _, l)) => l,
        Err(e) => return fail(e, 0),
    };
    let Some(text) = field_of(&line, field) else { return fail(ERROR_INVALID_FIELD, 0) };
    let units: Vec<u16> = text.encode_utf16().collect();
    let need = units.len() as u32 + 1;
    if !required.is_null() {
        // SAFETY: caller's out pointer.
        unsafe { *required = need };
    }
    if buf.is_null() || size < need {
        return fail(ERROR_INSUFFICIENT_BUFFER, 0);
    }
    // SAFETY: caller's buffer size chars.
    unsafe {
        core::ptr::copy_nonoverlapping(units.as_ptr(), buf, units.len());
        *buf.add(units.len()) = 0;
    }
    1
}

extern "win64" fn SetupGetStringFieldA(context: u64, field: u32, buf: *mut u8, size: u32, required: *mut u32) -> i32 {
    let line = match context_line(context) {
        Ok((_, _, _, l)) => l,
        Err(e) => return fail(e, 0),
    };
    let Some(text) = field_of(&line, field) else { return fail(ERROR_INVALID_FIELD, 0) };
    let bytes = text.as_bytes();
    let need = bytes.len() as u32 + 1;
    if !required.is_null() {
        // SAFETY: caller's out pointer.
        unsafe { *required = need };
    }
    if buf.is_null() || size < need {
        return fail(ERROR_INSUFFICIENT_BUFFER, 0);
    }
    // SAFETY: caller's buffer size bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, bytes.len());
        *buf.add(bytes.len()) = 0;
    }
    1
}

extern "win64" fn SetupGetIntField(context: u64, field: u32, out: *mut i32) -> i32 {
    if out.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let line = match context_line(context) {
        Ok((_, _, _, l)) => l,
        Err(e) => return fail(e, 0),
    };
    let Some(text) = field_of(&line, field) else { return fail(ERROR_INVALID_FIELD, 0) };
    let t = text.trim();
    let (neg, t) = match t.as_bytes().first() {
        Some(b'-') => (true, &t[1..]),
        Some(b'+') => (false, &t[1..]),
        _ => (false, t),
    };
    let (radix, digits) =
        if let Some(rest) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) { (16, rest) } else { (10, t) };
    let end = digits.find(|c: char| c.to_digit(radix).is_none()).unwrap_or(digits.len());
    if end == 0 {
        return fail(ERROR_INVALID_FIELD, 0);
    }
    let Ok(mut v) = i32::from_str_radix(&digits[..end], radix) else { return fail(ERROR_INVALID_FIELD, 0) };
    if neg {
        v = -v;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = v };
    1
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn SetupGetLineTextW(
    context: u64,
    inf_handle: u64,
    section: *const u16,
    key: *const u16,
    buf: *mut u16,
    size: u32,
    required: *mut u32,
) -> i32 {
    let line = if context != 0 {
        match context_line(context) {
            Ok((_, _, _, l)) => l,
            Err(e) => return fail(e, 0),
        }
    } else {
        // SAFETY: NULL or NUL-terminated strings.
        let (section, key) = unsafe { (path::wide_to_string(section), path::wide_to_string(key)) };
        let Some(section) = section else { return fail(ERROR_INVALID_PARAMETER, 0) };
        let map = INFS.lock().unwrap();
        let Some(inf) = map.get(&inf_handle) else { return fail(ERROR_INVALID_HANDLE, 0) };
        let Some(sec) = section_of(inf, &section) else { return fail(ERROR_SECTION_NOT_FOUND, 0) };
        let Some(l) = sec.lines.iter().find(|l| line_matches(l, key.as_deref())) else {
            return fail(ERROR_LINE_NOT_FOUND, 0);
        };
        l.clone()
    };
    let units: Vec<u16> = line.encode_utf16().collect();
    let need = units.len() as u32 + 1;
    if !required.is_null() {
        // SAFETY: caller's out pointer.
        unsafe { *required = need };
    }
    if buf.is_null() || size < need {
        return fail(ERROR_INSUFFICIENT_BUFFER, 0);
    }
    // SAFETY: caller's buffer size chars.
    unsafe {
        core::ptr::copy_nonoverlapping(units.as_ptr(), buf, units.len());
        *buf.add(units.len()) = 0;
    }
    1
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn SetupGetLineTextA(
    context: u64,
    inf_handle: u64,
    section: *const u8,
    key: *const u8,
    buf: *mut u8,
    size: u32,
    required: *mut u32,
) -> i32 {
    // Convert through the wide form to keep one line-selection implementation.
    let (s, k) = unsafe { (path::ansi_to_wide(section), path::ansi_to_wide(key)) };
    let mut w = alloc::vec![0u16; 4096];
    let mut n = 0u32;
    if SetupGetLineTextW(
        context,
        inf_handle,
        s.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
        k.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
        w.as_mut_ptr(),
        w.len() as u32,
        &mut n,
    ) == 0
    {
        return 0;
    }
    let text = String::from_utf16_lossy(&w[..n.saturating_sub(1) as usize]);
    let bytes = text.as_bytes();
    let need = bytes.len() as u32 + 1;
    if !required.is_null() {
        // SAFETY: caller's out pointer.
        unsafe { *required = need };
    }
    if buf.is_null() || size < need {
        return fail(ERROR_INSUFFICIENT_BUFFER, 0);
    }
    // SAFETY: caller's buffer size bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, bytes.len());
        *buf.add(bytes.len()) = 0;
    }
    1
}

extern "win64" fn SetupGetLineCountW(hinf: u64, section: *const u16) -> i32 {
    // SAFETY: NULL or NUL-terminated string.
    let Some(section) = (unsafe { path::wide_to_string(section) }) else {
        return fail(ERROR_INVALID_PARAMETER, -1);
    };
    let map = INFS.lock().unwrap();
    let Some(inf) = map.get(&hinf) else { return fail(ERROR_INVALID_HANDLE, -1) };
    match section_of(inf, &section) {
        Some(s) => s.lines.len() as i32,
        None => fail(ERROR_SECTION_NOT_FOUND, -1),
    }
}

extern "win64" fn SetupGetLineCountA(hinf: u64, section: *const u8) -> i32 {
    // SAFETY: NULL or NUL-terminated string.
    let s = unsafe { path::ansi_to_wide(section) };
    SetupGetLineCountW(hinf, s.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()))
}

extern "win64" fn SetupGetLineByIndexW(hinf: u64, section: *const u16, index: u32, context: u64) -> i32 {
    if context == 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: NULL or NUL-terminated string.
    let Some(section) = (unsafe { path::wide_to_string(section) }) else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    let map = INFS.lock().unwrap();
    let Some(inf) = map.get(&hinf) else { return fail(ERROR_INVALID_HANDLE, 0) };
    let Some((si, sec)) = inf.sections.iter().enumerate().find(|(_, s)| s.name.eq_ignore_ascii_case(&section)) else {
        return fail(ERROR_SECTION_NOT_FOUND, 0);
    };
    if index as usize >= sec.lines.len() {
        return fail(ERROR_LINE_NOT_FOUND, 0);
    }
    drop(map);
    write_context(context, hinf, si, index as usize);
    1
}

extern "win64" fn SetupGetLineByIndexA(hinf: u64, section: *const u8, index: u32, context: u64) -> i32 {
    // SAFETY: NULL or NUL-terminated string.
    let s = unsafe { path::ansi_to_wide(section) };
    SetupGetLineByIndexW(hinf, s.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()), index, context)
}

extern "win64" fn SetupInstallFileW(
    _inf: u64,
    context: u64,
    source: *const u16,
    source_path: *const u16,
    dest_path: *const u16,
    copy_flags: u32,
    _handler: u64,
    _context_ptr: u64,
) -> i32 {
    let source_name = if !source.is_null() {
        // SAFETY: NUL-terminated string.
        unsafe { path::wide_to_string(source) }
    } else {
        context_line(context).ok().and_then(|(_, _, _, line)| field_of(&line, 0))
    };
    let Some(source_name) = source_name.filter(|s| !s.is_empty()) else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    let src_dir = if source_path.is_null() {
        String::new()
    } else {
        // SAFETY: NUL-terminated string.
        unsafe { path::wide_to_string(source_path) }.unwrap_or_default()
    };
    let dst_dir = if dest_path.is_null() {
        String::new()
    } else {
        // SAFETY: NUL-terminated string.
        unsafe { path::wide_to_string(dest_path) }.unwrap_or_default()
    };
    let leaf = source_name.rsplit(['\\', '/']).next().unwrap_or(&source_name);
    let src_win = if src_dir.is_empty() { String::from(&source_name) } else { join_win(&src_dir, &source_name) };
    let dst_win = if dst_dir.is_empty() { String::from(leaf) } else { join_win(&dst_dir, leaf) };
    let (src, src_exists) = crate::kernel32::locate(&src_win).unwrap_or_else(|_| (String::new(), false));
    if !src_exists {
        return fail(ERROR_FILE_NOT_FOUND, 0);
    }
    let (_, dst_exists) = crate::kernel32::locate(&dst_win).unwrap_or_else(|_| (String::new(), false));
    if dst_exists && copy_flags & 8 != 0 {
        return fail(ERROR_FILE_EXISTS, 0);
    }
    if !dst_dir.is_empty() {
        let _ = ensure_win_dir(&dst_dir);
    }
    let cwd = crate::kernel32::cwd_win();
    let dst = match path::to_fernt(&dst_win, &cwd) {
        Ok(p) => p,
        Err(e) => return fail(e, 0),
    };
    match os_std::fs::read(&src).and_then(|bytes| os_std::fs::write(&dst, bytes)) {
        Ok(()) => 1,
        Err(e) if e.kind() == os_std::error::ErrorKind::PermissionDenied => fail(ERROR_ACCESS_DENIED, 0),
        Err(_) => fail(ERROR_GEN_FAILURE, 0),
    }
}

extern "win64" fn SetupInstallFileA(
    inf: u64,
    context: u64,
    source: *const u8,
    source_path: *const u8,
    dest_path: *const u8,
    copy_flags: u32,
    handler: u64,
    context_ptr: u64,
) -> i32 {
    // SAFETY: NULL or NUL-terminated strings.
    let (s, sp, dp) =
        unsafe { (path::ansi_to_wide(source), path::ansi_to_wide(source_path), path::ansi_to_wide(dest_path)) };
    SetupInstallFileW(
        inf,
        context,
        s.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
        sp.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
        dp.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
        copy_flags,
        handler,
        context_ptr,
    )
}

fn ensure_win_dir(win: &str) -> Result<(), u32> {
    let cwd = crate::kernel32::cwd_win();
    let fernt = path::to_fernt(win, &cwd)?;
    os_std::fs::create_dir_all(&fernt).map_err(|_| ERROR_GEN_FAILURE)
}

fn join_win(base: &str, leaf: &str) -> String {
    if base.is_empty() {
        return String::from(leaf);
    }
    if leaf.contains(['\\', '/', ':']) || leaf.starts_with('\\') {
        return String::from(leaf);
    }
    format!("{}\\{}", base.trim_end_matches('\\'), leaf)
}

// ---- class name/description, INF class and extra setup helpers -----------------------------

const ERROR_CLASS_DOES_NOT_EXIST: u32 = 1411;

fn find_class_guid(name: &str) -> Option<[u8; 16]> {
    if let Some((_, g)) = CLASSES.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)) {
        return Some(*g);
    }
    if name.eq_ignore_ascii_case("Wireless") {
        return CLASSES.iter().find(|(n, _)| *n == "Net").map(|(_, g)| *g);
    }
    None
}

fn class_name_by_guid(guid: &[u8; 16]) -> Option<&'static str> {
    CLASSES.iter().find(|(_, g)| g == guid).map(|(n, _)| *n)
}

fn guid_to_string(g: &[u8; 16]) -> String {
    let a = u32::from_le_bytes([g[0], g[1], g[2], g[3]]);
    let b = u16::from_le_bytes([g[4], g[5]]);
    let c = u16::from_le_bytes([g[6], g[7]]);
    format!(
        "{{{a:08X}-{b:04X}-{c:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]
    )
}

fn parse_guid_text(text: &str) -> Option<[u8; 16]> {
    let t = text.trim().trim_matches('"').trim();
    let t = t.strip_prefix('{').and_then(|x| x.strip_suffix('}')).unwrap_or(t);
    let p: Vec<&str> = t.split('-').collect();
    if p.len() != 5 || p[0].len() != 8 || p[1].len() != 4 || p[2].len() != 4 || p[3].len() != 4 || p[4].len() != 12 {
        return None;
    }
    let a = u32::from_str_radix(p[0], 16).ok()?;
    let b = u16::from_str_radix(p[1], 16).ok()?;
    let c = u16::from_str_radix(p[2], 16).ok()?;
    let mut g = [0u8; 16];
    g[0..4].copy_from_slice(&a.to_le_bytes());
    g[4..6].copy_from_slice(&b.to_le_bytes());
    g[6..8].copy_from_slice(&c.to_le_bytes());
    for i in 0..2 {
        g[8 + i] = u8::from_str_radix(&p[3][i * 2..i * 2 + 2], 16).ok()?;
    }
    for i in 0..6 {
        g[10 + i] = u8::from_str_radix(&p[4][i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(g)
}

fn put_setup_w(s: &str, out: *mut u16, size: u32, required: *mut u32) -> i32 {
    let n = s.encode_utf16().count() as u32 + 1;
    if !required.is_null() {
        // SAFETY: caller's out pointer.
        unsafe { *required = n };
    }
    if out.is_null() || size < n {
        return fail(ERROR_INSUFFICIENT_BUFFER, 0);
    }
    out_w(s, out, size);
    1
}

fn put_setup_a(s: &str, out: *mut u8, size: u32, required: *mut u32) -> i32 {
    let n = s.as_bytes().len() as u32 + 1;
    if !required.is_null() {
        // SAFETY: caller's out pointer.
        unsafe { *required = n };
    }
    if out.is_null() || size < n {
        return fail(ERROR_INSUFFICIENT_BUFFER, 0);
    }
    crate::kernel32::out_a(s, out, size);
    1
}

extern "win64" fn SetupDiClassNameFromGuidW(guid: u64, out: *mut u16, size: u32, required: *mut u32) -> i32 {
    let Some(g) = read_guid(guid) else { return fail(ERROR_INVALID_PARAMETER, 0) };
    let Some(name) = class_name_by_guid(&g) else { return fail(ERROR_CLASS_DOES_NOT_EXIST, 0) };
    put_setup_w(name, out, size, required)
}

extern "win64" fn SetupDiClassNameFromGuidA(guid: u64, out: *mut u8, size: u32, required: *mut u32) -> i32 {
    let Some(g) = read_guid(guid) else { return fail(ERROR_INVALID_PARAMETER, 0) };
    let Some(name) = class_name_by_guid(&g) else { return fail(ERROR_CLASS_DOES_NOT_EXIST, 0) };
    put_setup_a(name, out, size, required)
}

fn class_description(g: &[u8; 16]) -> Option<String> {
    let name = class_name_by_guid(g)?;
    let path = format!("System\\CurrentControlSet\\Control\\Class\\{}", guid_to_string(g));
    for (k, v) in registry::machine_strings(&path) {
        if (k.is_empty() || k.eq_ignore_ascii_case("Class")) && !v.is_empty() {
            return Some(v);
        }
    }
    Some(String::from(name))
}

extern "win64" fn SetupDiGetClassDescriptionW(guid: u64, out: *mut u16, size: u32, required: *mut u32) -> i32 {
    let Some(g) = read_guid(guid) else { return fail(ERROR_INVALID_PARAMETER, 0) };
    let Some(desc) = class_description(&g) else { return fail(ERROR_CLASS_DOES_NOT_EXIST, 0) };
    put_setup_w(&desc, out, size, required)
}

extern "win64" fn SetupDiGetClassDescriptionA(guid: u64, out: *mut u8, size: u32, required: *mut u32) -> i32 {
    let Some(g) = read_guid(guid) else { return fail(ERROR_INVALID_PARAMETER, 0) };
    let Some(desc) = class_description(&g) else { return fail(ERROR_CLASS_DOES_NOT_EXIST, 0) };
    put_setup_a(&desc, out, size, required)
}

fn inf_read_version_value(inf: &InfFile, key: &str) -> Option<String> {
    let sec = inf.sections.iter().find(|s| s.name.eq_ignore_ascii_case("Version"))?;
    for line in &sec.lines {
        if line_key(line).eq_ignore_ascii_case(key) {
            let v = line_value(line).trim().trim_matches('"').trim();
            return Some(String::from(v));
        }
    }
    None
}

extern "win64" fn SetupDiGetINFClassW(
    inf_name: *const u16,
    class_guid: *mut u8,
    class_name: *mut u16,
    class_name_size: u32,
    required: *mut u32,
) -> i32 {
    if inf_name.is_null() || class_guid.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: caller's NUL-terminated INF path.
    let Some(name) = (unsafe { path::wide_to_string(inf_name) }) else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    if name.is_empty() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let h = match open_inf_path(&name) {
        Ok(h) => h,
        Err(e) => return fail(e, 0),
    };
    let inf = INFS.lock().unwrap().get(&h).cloned().unwrap_or_default();
    INFS.lock().unwrap().remove(&h);
    let Some(class) = inf_read_version_value(&inf, "Class") else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    if class.is_empty() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let guid = match inf_read_version_value(&inf, "ClassGuid").and_then(|s| parse_guid_text(&s)) {
        Some(g) => g,
        None => match find_class_guid(&class) {
            Some(g) => g,
            None => return fail(ERROR_CLASS_DOES_NOT_EXIST, 0),
        },
    };
    // SAFETY: caller's GUID output.
    unsafe { core::ptr::copy_nonoverlapping(guid.as_ptr(), class_guid, 16) };
    put_setup_w(&class, class_name, class_name_size, required)
}

extern "win64" fn SetupDiGetINFClassA(
    inf_name: *const u8,
    class_guid: *mut u8,
    class_name: *mut u8,
    class_name_size: u32,
    required: *mut u32,
) -> i32 {
    if inf_name.is_null() || class_guid.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: caller's NUL-terminated INF path.
    let Some(name) = (unsafe { path::ansi_to_string(inf_name) }) else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    let wide: Vec<u16> = name.encode_utf16().chain(core::iter::once(0)).collect();
    let h = match open_inf_path(&name) {
        Ok(h) => h,
        Err(e) => return fail(e, 0),
    };
    let inf = INFS.lock().unwrap().get(&h).cloned().unwrap_or_default();
    INFS.lock().unwrap().remove(&h);
    let Some(class) = inf_read_version_value(&inf, "Class") else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    if class.is_empty() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let guid = match inf_read_version_value(&inf, "ClassGuid").and_then(|s| parse_guid_text(&s)) {
        Some(g) => g,
        None => match find_class_guid(&class) {
            Some(g) => g,
            None => return fail(ERROR_CLASS_DOES_NOT_EXIST, 0),
        },
    };
    // SAFETY: caller's GUID output.
    unsafe { core::ptr::copy_nonoverlapping(guid.as_ptr(), class_guid, 16) };
    let _ = wide;
    put_setup_a(&class, class_name, class_name_size, required)
}

extern "win64" fn SetupDiSetDeviceRegistryPropertyA(
    set: u64,
    data: u64,
    prop: u32,
    kind: u32,
    buf: *const u8,
    bytes: u32,
) -> i32 {
    if data == 0
        || unsafe { teb::get::<u32>(data, 0) } != data_size()
        || (buf.is_null() && bytes != 0)
        || bytes > 0x10000
    {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let eff_kind = if kind != 0 {
        kind
    } else if matches!(prop, 1 | 2) {
        7
    } else if prop == 8 {
        3
    } else if matches!(prop, 15 | 20 | 21) {
        4
    } else {
        1
    };
    if buf.is_null() || bytes == 0 {
        return SetupDiSetDeviceRegistryPropertyW(set, data, prop, eff_kind, buf, bytes);
    }
    // SAFETY: caller's buffer of bytes bytes.
    let raw = unsafe { core::slice::from_raw_parts(buf, bytes as usize) };
    let converted: Vec<u8> = match eff_kind {
        1 | 2 => {
            let text = String::from_utf8_lossy(raw);
            let text = text.trim_end_matches('\0');
            text.encode_utf16().chain(core::iter::once(0)).flat_map(u16::to_le_bytes).collect()
        }
        7 => {
            let mut out = Vec::new();
            let mut i = 0usize;
            while i < raw.len() && raw[i] != 0 {
                let start = i;
                while i < raw.len() && raw[i] != 0 {
                    i += 1;
                }
                let text = String::from_utf8_lossy(&raw[start..i]);
                out.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
                out.extend_from_slice(&[0, 0]);
                i += 1;
            }
            out.extend_from_slice(&[0, 0]);
            out
        }
        _ => raw.to_vec(),
    };
    SetupDiSetDeviceRegistryPropertyW(set, data, prop, eff_kind, converted.as_ptr(), converted.len() as u32)
}

extern "win64" fn SetupDiGetDevicePropertyKeys(
    set: u64,
    data: u64,
    keys: *mut u8,
    key_count: u32,
    required: *mut u32,
    flags: u32,
) -> i32 {
    if data == 0 || unsafe { teb::get::<u32>(data, 0) } != data_size() || flags != 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    const DEVICE_GUID: [u8; 16] = guid(0xa45c254e, 0xdf1c, 0x4efd, [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0]);
    const INSTANCE_GUID: [u8; 16] = guid(0x78c34fc8, 0x104a, 0x4aca, [0x9e, 0xa4, 0x52, 0x4d, 0x52, 0x99, 0x6e, 0x57]);
    let sets = SETS.lock().unwrap();
    let Some(s) = sets.get(&set) else { return fail(ERROR_INVALID_HANDLE, 0) };
    let index = unsafe { reserved(data) } as usize;
    let Some(d) = s.devices.get(index) else { return fail(ERROR_INVALID_PARAMETER, 0) };
    let mut list: Vec<[u8; 20]> = Vec::new();
    for pid in [2u32, 3, 4, 8, 9, 11, 12, 14] {
        let mut k = [0u8; 20];
        k[..16].copy_from_slice(&DEVICE_GUID);
        k[16..].copy_from_slice(&pid.to_le_bytes());
        if devprop_bytes(d, index, &k).is_some() {
            list.push(k);
        }
    }
    let mut k = [0u8; 20];
    k[..16].copy_from_slice(&INSTANCE_GUID);
    k[16..].copy_from_slice(&256u32.to_le_bytes());
    if devprop_bytes(d, index, &k).is_some() {
        list.push(k);
    }
    if !required.is_null() {
        // SAFETY: caller's out pointer.
        unsafe { *required = list.len() as u32 };
    }
    if keys.is_null() || key_count < list.len() as u32 {
        return fail(ERROR_INSUFFICIENT_BUFFER, 0);
    }
    for (i, k) in list.iter().enumerate() {
        // SAFETY: caller's array of key_count DEVPROPKEYs.
        unsafe { core::ptr::copy_nonoverlapping(k.as_ptr(), keys.add(i * 20), 20) };
    }
    1
}

pub fn exports() -> Vec<(&'static str, u64)> {
    export_table![
        CM_Locate_DevNodeA,
        CM_Locate_DevNodeW,
        SetupDiGetClassDevsA,
        SetupDiClassNameFromGuidW,
        SetupDiClassNameFromGuidA,
        SetupDiGetClassDescriptionW,
        SetupDiGetClassDescriptionA,
        SetupDiGetINFClassW,
        SetupDiGetINFClassA,
        SetupDiSetDeviceRegistryPropertyA,
        SetupDiGetDevicePropertyKeys,
        SetupDiGetDeviceInterfaceDetailA,
        SetupDiGetDeviceRegistryPropertyA,
        SetupDiGetDeviceInstanceIdW,
        SetupDiGetDeviceInstanceIdA,
        SetupDiClassGuidsFromNameA,
        SetupDiClassGuidsFromNameW,
        CM_Get_DevNode_Status,
        SetupDiGetClassDevsW,
        SetupDiEnumDeviceInfo,
        SetupDiEnumDeviceInterfaces,
        SetupDiGetDeviceInterfaceDetailW,
        SetupDiGetDeviceRegistryPropertyW,
        SetupDiSetDeviceRegistryPropertyW,
        SetupDiGetDevicePropertyW,
        SetupDiOpenDevRegKey,
        SetupDiDestroyDeviceInfoList,
        SetupOpenInfFileW,
        SetupOpenInfFileA,
        SetupOpenAppendInfFileW,
        SetupOpenAppendInfFileA,
        SetupCloseInfFile,
        SetupFindFirstLineW,
        SetupFindFirstLineA,
        SetupFindNextLine,
        SetupFindNextMatchLineW,
        SetupFindNextMatchLineA,
        SetupGetFieldCount,
        SetupGetStringFieldW,
        SetupGetStringFieldA,
        SetupGetIntField,
        SetupGetLineTextW,
        SetupGetLineTextA,
        SetupGetLineCountW,
        SetupGetLineCountA,
        SetupGetLineByIndexW,
        SetupGetLineByIndexA,
        SetupInstallFileW,
        SetupInstallFileA
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inf_sections_and_fields() {
        let inf = parse_inf(
            "[Version]\r\nSignature=\"$CHICAGO$\"\r\n[DefaultInstall]\r\nCopyFiles=Files,Sys\r\nAddReg=Reg\r\n",
        );
        assert_eq!(inf.sections.len(), 2);
        assert_eq!(inf.sections[0].name, "Version");
        assert_eq!(inf.sections[1].lines.len(), 2);
        assert_eq!(field_of("CopyFiles=Files,Sys", 0).as_deref(), Some("CopyFiles"));
        assert_eq!(field_of("CopyFiles=Files,Sys", 1).as_deref(), Some("Files"));
        assert_eq!(field_of("CopyFiles=Files,Sys", 2).as_deref(), Some("Sys"));
        let f = split_fields("a, \"b,c\", d");
        assert_eq!(f, alloc::vec![String::from("a"), String::from("b,c"), String::from("d")]);
    }

    #[test]
    fn class_guid_lookup() {
        assert_eq!(class_guid("Display"), CLASSES[0].1);
        assert_eq!(class_guid("usb"), CLASSES.iter().find(|c| c.0 == "USB").unwrap().1);
        assert_eq!(class_guid("Wireless"), CLASSES.iter().find(|c| c.0 == "Net").unwrap().1);
    }
}
