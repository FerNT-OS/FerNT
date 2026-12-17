//! Small system DLLs xul.dll links against: rpcrt4 (UUID strings),
//! cfgmgr32 (device interfaces and notifications), ktmw32 (transactions),
//! windowscodecs (format conversion), bcryptprimitives (the process
//! random generator) and shcore (monitor scaling).
//!
//! FerNT has one display at 96 DPI and 100% scale, exposes no Windows
//! device interfaces (lists are empty and no device arrival is ever
//! reported to a registered notification), has no Kernel Transaction
//! Manager, and no WIC codecs.
#![allow(non_snake_case)]
use crate::{error::*, kernel32::fail, path, teb};
use alloc::{boxed::Box, string::String, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};
use os_std::io::{Read as _, Seek as _, SeekFrom};
use os_std::sync::Mutex;

// ---- rpcrt4 ------------------------------------------------------------------------

const RPC_S_OK: u32 = 0;
const RPC_S_OUT_OF_MEMORY: u32 = 14;
const RPC_S_INVALID_STRING_UUID: u32 = 1705;

/// GUID { Data1 u32, Data2 u16, Data3 u16, Data4 [u8; 8] } as text.
fn uuid_text(u: *const u8) -> String {
    // SAFETY: the caller's 16-byte UUID.
    let (d1, d2, d3, d4) = unsafe {
        (
            teb::get::<u32>(u as u64, 0),
            teb::get::<u16>(u as u64, 4),
            teb::get::<u16>(u as u64, 6),
            teb::get::<[u8; 8]>(u as u64, 8),
        )
    };
    alloc::format!(
        "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        d4[0],
        d4[1],
        d4[2],
        d4[3],
        d4[4],
        d4[5],
        d4[6],
        d4[7]
    )
}

/// A random (version 4) UUID; RPC_S_OK.
extern "win64" fn UuidCreate(out: *mut u8) -> u32 {
    if out.is_null() {
        return 87; // RPC_S_INVALID_ARG
    }
    let mut u = [0u8; 16];
    if !crate::ucrt::entropy(&mut u) {
        return 1739; // RPC_S_UUID_NO_ADDRESS: no source of uniqueness
    }
    // Data3's high nibble is the version; Data4[0]'s top bits the variant.
    u[7] = (u[7] & 0x0f) | 0x40;
    u[8] = (u[8] & 0x3f) | 0x80;
    // SAFETY: the caller's 16-byte UUID.
    unsafe { core::ptr::copy_nonoverlapping(u.as_ptr(), out, 16) };
    0
}

extern "win64" fn UuidToStringA(u: *const u8, out: *mut u64) -> u32 {
    if u.is_null() || out.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let t = uuid_text(u);
    let Some(p) = crate::kernel32::heap_alloc(t.len() + 1, true) else { return RPC_S_OUT_OF_MEMORY };
    // SAFETY: a fresh zeroed block with room for the NUL.
    unsafe {
        core::ptr::copy_nonoverlapping(t.as_ptr(), p as *mut u8, t.len());
        *out = p;
    }
    RPC_S_OK
}

extern "win64" fn UuidToStringW(u: *const u8, out: *mut u64) -> u32 {
    if u.is_null() || out.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let w: Vec<u16> = uuid_text(u).encode_utf16().chain(core::iter::once(0)).collect();
    let Some(p) = crate::kernel32::heap_alloc(w.len() * 2, false) else { return RPC_S_OUT_OF_MEMORY };
    // SAFETY: a fresh block of w.len() units.
    unsafe {
        core::ptr::copy_nonoverlapping(w.as_ptr(), p as *mut u16, w.len());
        *out = p;
    }
    RPC_S_OK
}

fn parse_uuid(t: Option<&str>, out: *mut u8) -> u32 {
    if out.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let mut bytes = [0u8; 16];
    if let Some(t) = t {
        let t = t.strip_prefix('{').and_then(|s| s.strip_suffix('}')).unwrap_or(t);
        let parts: Vec<&str> = t.split('-').collect();
        let lens = [8, 4, 4, 4, 12];
        if parts.len() != 5
            || parts.iter().zip(lens).any(|(p, l)| p.len() != l || !p.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return RPC_S_INVALID_STRING_UUID;
        }
        let hex = |s: &str| u64::from_str_radix(s, 16).unwrap_or(0);
        bytes[0..4].copy_from_slice(&(hex(parts[0]) as u32).to_le_bytes());
        bytes[4..6].copy_from_slice(&(hex(parts[1]) as u16).to_le_bytes());
        bytes[6..8].copy_from_slice(&(hex(parts[2]) as u16).to_le_bytes());
        bytes[8..10].copy_from_slice(&(hex(parts[3]) as u16).to_be_bytes());
        bytes[10..16].copy_from_slice(&hex(parts[4]).to_be_bytes()[2..]);
    }
    // SAFETY: the caller's 16-byte UUID.
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), out, 16) };
    RPC_S_OK
}

/// NULL gives the nil UUID, as on Windows.
extern "win64" fn UuidFromStringW(s: *const u16, out: *mut u8) -> u32 {
    // SAFETY: NULL or a NUL-terminated string.
    let text = unsafe { path::wide_to_string(s) };
    parse_uuid(text.as_deref(), out)
}

extern "win64" fn UuidFromStringA(s: *const u8, out: *mut u8) -> u32 {
    if out.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    // SAFETY: NULL or a NUL-terminated ANSI string.
    let text = unsafe { path::ansi_to_string(s) };
    parse_uuid(text.as_deref(), out)
}

extern "win64" fn UuidCreateNil(out: *mut u8) -> u32 {
    if out.is_null() {
        return 87;
    }
    // SAFETY: the caller's 16-byte UUID.
    unsafe { core::ptr::write_bytes(out, 0, 16) };
    RPC_S_OK
}

extern "win64" fn UuidCreateSequential(out: *mut u8) -> u32 {
    let r = UuidCreate(out);
    if r == RPC_S_OK {
        // Mark it as a version 1 UUID; uniqueness still comes from the RNG.
        // SAFETY: the caller's 16-byte UUID.
        unsafe {
            *out.add(7) = (*out.add(7) & 0x0f) | 0x10;
        }
    }
    r
}

extern "win64" fn UuidCompare(a: *const u8, b: *const u8, status: *mut i32) -> i32 {
    if !status.is_null() {
        // SAFETY: optional caller status.
        unsafe { *status = RPC_S_OK as i32 };
    }
    if a.is_null() || b.is_null() {
        return 0;
    }
    // SAFETY: two 16-byte UUIDs.
    let (x, y) = unsafe { (core::slice::from_raw_parts(a, 16), core::slice::from_raw_parts(b, 16)) };
    let ord = x.cmp(y);
    match ord {
        core::cmp::Ordering::Less => -1,
        core::cmp::Ordering::Equal => 0,
        core::cmp::Ordering::Greater => 1,
    }
}

extern "win64" fn UuidEqual(a: *const u8, b: *const u8, status: *mut i32) -> i32 {
    (UuidCompare(a, b, status) == 0) as i32
}

extern "win64" fn UuidIsNil(a: *const u8, status: *mut i32) -> i32 {
    if !status.is_null() {
        // SAFETY: optional caller status.
        unsafe { *status = RPC_S_OK as i32 };
    }
    if a.is_null() {
        return 1;
    }
    // SAFETY: a 16-byte UUID.
    unsafe { core::slice::from_raw_parts(a, 16).iter().all(|&b| b == 0) as i32 }
}

extern "win64" fn UuidHash(a: *const u8, status: *mut i32) -> u16 {
    if !status.is_null() {
        // SAFETY: optional caller status.
        unsafe { *status = RPC_S_OK as i32 };
    }
    if a.is_null() {
        return 0;
    }
    // SAFETY: a 16-byte UUID.
    let bytes = unsafe { core::slice::from_raw_parts(a, 16) };
    let mut h: u32 = 0x811c_9dc5;
    for &b in bytes {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    (h ^ (h >> 16)) as u16
}

fn rpc_alloc_string_w(s: &str) -> Option<u64> {
    let w: Vec<u16> = s.encode_utf16().chain(core::iter::once(0)).collect();
    let p = crate::kernel32::heap_alloc(w.len() * 2, true)?;
    // SAFETY: fresh block of w.len() units.
    unsafe { core::ptr::copy_nonoverlapping(w.as_ptr(), p as *mut u16, w.len()) };
    Some(p)
}

fn rpc_alloc_string_a(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    let p = crate::kernel32::heap_alloc(b.len() + 1, true)?;
    // SAFETY: fresh block of b.len() + 1 bytes.
    unsafe { core::ptr::copy_nonoverlapping(b.as_ptr(), p as *mut u8, b.len()) };
    Some(p)
}

fn compose_binding(
    obj: Option<&str>,
    prot: Option<&str>,
    net: Option<&str>,
    ep: Option<&str>,
    opt: Option<&str>,
) -> String {
    let mut s = String::new();
    if let Some(o) = obj.filter(|o| !o.is_empty()) {
        s.push_str(o);
        s.push('@');
    }
    if let Some(p) = prot {
        s.push_str(p);
    }
    s.push(':');
    if let Some(n) = net {
        s.push_str(n);
    }
    if let Some(e) = ep.filter(|e| !e.is_empty()) {
        s.push('[');
        s.push_str(e);
        if let Some(o) = opt.filter(|o| !o.is_empty()) {
            s.push(',');
            s.push_str(o);
        }
        s.push(']');
    } else if let Some(o) = opt.filter(|o| !o.is_empty()) {
        s.push_str("[,");
        s.push_str(o);
        s.push(']');
    }
    s
}

fn binding_w(arg: *const u16) -> Option<String> {
    // SAFETY: NULL or NUL-terminated string.
    unsafe { path::wide_to_string(arg) }
}

extern "win64" fn RpcStringBindingComposeW(
    obj: *const u16,
    prot: *const u16,
    net: *const u16,
    ep: *const u16,
    opt: *const u16,
    out: *mut u64,
) -> u32 {
    if out.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let s = compose_binding(
        binding_w(obj).as_deref(),
        binding_w(prot).as_deref(),
        binding_w(net).as_deref(),
        binding_w(ep).as_deref(),
        binding_w(opt).as_deref(),
    );
    match rpc_alloc_string_w(&s) {
        Some(p) => {
            // SAFETY: caller's out pointer.
            unsafe { *out = p };
            RPC_S_OK
        }
        None => RPC_S_OUT_OF_MEMORY,
    }
}

extern "win64" fn RpcStringBindingComposeA(
    obj: *const u8,
    prot: *const u8,
    net: *const u8,
    ep: *const u8,
    opt: *const u8,
    out: *mut u64,
) -> u32 {
    if out.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    // SAFETY: NULL or NUL-terminated strings.
    let s = compose_binding(
        unsafe { path::ansi_to_string(obj) }.as_deref(),
        unsafe { path::ansi_to_string(prot) }.as_deref(),
        unsafe { path::ansi_to_string(net) }.as_deref(),
        unsafe { path::ansi_to_string(ep) }.as_deref(),
        unsafe { path::ansi_to_string(opt) }.as_deref(),
    );
    match rpc_alloc_string_a(&s) {
        Some(p) => {
            // SAFETY: caller's out pointer.
            unsafe { *out = p };
            RPC_S_OK
        }
        None => RPC_S_OUT_OF_MEMORY,
    }
}

fn store_part_w(p: *mut u64, s: &str) -> bool {
    if p.is_null() {
        return true;
    }
    match rpc_alloc_string_w(s) {
        Some(v) => {
            // SAFETY: caller's out pointer.
            unsafe { *p = v };
            true
        }
        None => false,
    }
}

fn store_part_a(p: *mut u64, s: &str) -> bool {
    if p.is_null() {
        return true;
    }
    match rpc_alloc_string_a(s) {
        Some(v) => {
            // SAFETY: caller's out pointer.
            unsafe { *p = v };
            true
        }
        None => false,
    }
}

fn split_binding(s: &str) -> (String, String, String, String, String) {
    let (obj, rest) = match s.find('@') {
        Some(i) => (String::from(&s[..i]), &s[i + 1..]),
        None => (String::new(), s),
    };
    let (prot, rest) = match rest.find(':') {
        Some(i) => (String::from(&rest[..i]), &rest[i + 1..]),
        None => (String::from(rest), ""),
    };
    let (net, bracket) = match rest.find('[') {
        Some(i) => (String::from(&rest[..i]), &rest[i + 1..]),
        None => (String::from(rest), ""),
    };
    let (ep, opt) = if bracket.is_empty() {
        (String::new(), String::new())
    } else {
        let inner = bracket.strip_suffix(']').unwrap_or(bracket);
        match inner.find(',') {
            Some(i) => (String::from(&inner[..i]), String::from(&inner[i + 1..])),
            None => (String::from(inner), String::new()),
        }
    };
    (obj, prot, net, ep, opt)
}

extern "win64" fn RpcStringBindingParseW(
    binding: *const u16,
    obj: *mut u64,
    prot: *mut u64,
    net: *mut u64,
    ep: *mut u64,
    opt: *mut u64,
) -> u32 {
    let Some(b) = binding_w(binding) else { return RPC_S_INVALID_STRING_BINDING };
    let (o, p, n, e, x) = split_binding(&b);
    if !(store_part_w(obj, &o)
        && store_part_w(prot, &p)
        && store_part_w(net, &n)
        && store_part_w(ep, &e)
        && store_part_w(opt, &x))
    {
        return RPC_S_OUT_OF_MEMORY;
    }
    RPC_S_OK
}

extern "win64" fn RpcStringBindingParseA(
    binding: *const u8,
    obj: *mut u64,
    prot: *mut u64,
    net: *mut u64,
    ep: *mut u64,
    opt: *mut u64,
) -> u32 {
    // SAFETY: NULL or NUL-terminated string.
    let Some(b) = (unsafe { path::ansi_to_string(binding) }) else { return RPC_S_INVALID_STRING_BINDING };
    let (o, p, n, e, x) = split_binding(&b);
    if !(store_part_a(obj, &o)
        && store_part_a(prot, &p)
        && store_part_a(net, &n)
        && store_part_a(ep, &e)
        && store_part_a(opt, &x))
    {
        return RPC_S_OUT_OF_MEMORY;
    }
    RPC_S_OK
}

const RPC_S_INVALID_STRING_BINDING: u32 = 1700;

extern "win64" fn DceErrorInqTextW(code: u32, out: *mut u16) -> u32 {
    if out.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let text = alloc::format!("RPC error {code}");
    let w: Vec<u16> = text.encode_utf16().chain(core::iter::once(0)).collect();
    // SAFETY: caller's buffer of at least text length + 1.
    unsafe { core::ptr::copy_nonoverlapping(w.as_ptr(), out, w.len()) };
    RPC_S_OK
}

extern "win64" fn DceErrorInqTextA(code: u32, out: *mut u8) -> u32 {
    if out.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let text = alloc::format!("RPC error {code}");
    let b = text.as_bytes();
    // SAFETY: caller's buffer.
    unsafe {
        core::ptr::copy_nonoverlapping(b.as_ptr(), out, b.len());
        *out.add(b.len()) = 0;
    }
    RPC_S_OK
}

fn string_free(p: *mut u64) -> u32 {
    if p.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    // SAFETY: the caller's string pointer.
    unsafe {
        if *p != 0 {
            crate::kernel32::heap_free(*p);
        }
        *p = 0;
    }
    RPC_S_OK
}

extern "win64" fn RpcStringFreeA(p: *mut u64) -> u32 {
    string_free(p)
}

extern "win64" fn RpcStringFreeW(p: *mut u64) -> u32 {
    string_free(p)
}

pub fn rpcrt4_exports() -> Vec<(&'static str, u64)> {
    let mut e = export_table![
        UuidCreate,
        UuidCreateSequential,
        UuidCreateNil,
        UuidToStringA,
        UuidToStringW,
        UuidFromStringA,
        UuidFromStringW,
        UuidCompare,
        UuidEqual,
        UuidIsNil,
        UuidHash,
        RpcStringFreeA,
        RpcStringFreeW,
        RpcStringBindingComposeA,
        RpcStringBindingComposeW,
        RpcStringBindingParseA,
        RpcStringBindingParseW,
        DceErrorInqTextA,
        DceErrorInqTextW
    ];
    e.extend(crate::ndr::exports());
    e
}

// ---- cfgmgr32 --------------------------------------------------------------------------

const CR_SUCCESS: u32 = 0;
const CR_INVALID_POINTER: u32 = 3;
const CR_INVALID_FLAG: u32 = 4;
const CR_INVALID_DEVNODE: u32 = 5;
const CR_INVALID_DATA: u32 = 31;

/// No Windows device instances exist, so no DEVINST is valid.
extern "win64" fn CM_Get_Device_IDW(_devinst: u32, buf: *mut u16, _len: u32, flags: u32) -> u32 {
    if buf.is_null() {
        return CR_INVALID_POINTER;
    }
    if flags != 0 {
        return CR_INVALID_FLAG;
    }
    CR_INVALID_DEVNODE
}

/// Interface lists are empty: one NUL closes the empty multi-string.
extern "win64" fn CM_Get_Device_Interface_List_SizeW(
    len: *mut u32,
    class: *const u8,
    _device: *const u16,
    flags: u32,
) -> u32 {
    if len.is_null() || class.is_null() {
        return CR_INVALID_POINTER;
    }
    if flags & !1 != 0 {
        return CR_INVALID_FLAG;
    }
    // SAFETY: the caller's out length.
    unsafe { *len = 1 };
    CR_SUCCESS
}

static NOTIFICATIONS: AtomicU64 = AtomicU64::new(0x0c3f_0000);
static OPEN_NOTIFICATIONS: os_std::sync::Mutex<Vec<u64>> = os_std::sync::Mutex::new(Vec::new());

/// CM_NOTIFY_FILTER: registration succeeds; no device event is delivered.
extern "win64" fn CM_Register_Notification(filter: *const u8, _context: u64, callback: u64, out: *mut u64) -> u32 {
    if filter.is_null() || callback == 0 || out.is_null() {
        return CR_INVALID_POINTER;
    }
    // SAFETY: the filter's cbSize.
    if unsafe { teb::get::<u32>(filter as u64, 0) } < 8 {
        return CR_INVALID_DATA;
    }
    let h = NOTIFICATIONS.fetch_add(4, Ordering::Relaxed);
    OPEN_NOTIFICATIONS.lock().unwrap().push(h);
    // SAFETY: the caller's out pointer.
    unsafe { *out = h };
    CR_SUCCESS
}

extern "win64" fn CM_Unregister_Notification(h: u64) -> u32 {
    let mut open = OPEN_NOTIFICATIONS.lock().unwrap();
    match open.iter().position(|&x| x == h) {
        Some(i) => {
            open.remove(i);
            CR_SUCCESS
        }
        None => CR_INVALID_DATA,
    }
}

// Additional cfgmgr32 entry points: no device nodes or interfaces exist,
// so enumeration lists are empty and every DEVINST is invalid.
const CR_NO_SUCH_DEVNODE: u32 = 0x0d;
const CR_BUFFER_SMALL: u32 = 0x1a;

extern "win64" fn CM_Get_Device_IDA(_devinst: u32, buf: *mut u8, _len: u32, flags: u32) -> u32 {
    if buf.is_null() {
        return CR_INVALID_POINTER;
    }
    if flags != 0 {
        return CR_INVALID_FLAG;
    }
    CR_INVALID_DEVNODE
}

extern "win64" fn CM_Get_Device_ID_Size(len: *mut u32, _devinst: u32, flags: u32) -> u32 {
    if len.is_null() {
        return CR_INVALID_POINTER;
    }
    if flags != 0 {
        return CR_INVALID_FLAG;
    }
    // SAFETY: caller's out length.
    unsafe { *len = 0 };
    CR_NO_SUCH_DEVNODE
}

extern "win64" fn CM_Get_Device_ID_List_SizeW(len: *mut u32, _filter: *const u16, flags: u32) -> u32 {
    if len.is_null() {
        return CR_INVALID_POINTER;
    }
    if flags & !0x7 != 0 {
        return CR_INVALID_FLAG;
    }
    // SAFETY: caller's out length.
    unsafe { *len = 1 };
    CR_SUCCESS
}

extern "win64" fn CM_Get_Device_ID_List_SizeA(len: *mut u32, _filter: *const u8, flags: u32) -> u32 {
    CM_Get_Device_ID_List_SizeW(len, core::ptr::null(), flags)
}

extern "win64" fn CM_Get_Device_ID_ListW(_filter: *const u16, buf: *mut u16, len: u32, flags: u32) -> u32 {
    if buf.is_null() {
        return CR_INVALID_POINTER;
    }
    if flags & !0x7 != 0 {
        return CR_INVALID_FLAG;
    }
    if len < 1 {
        return CR_BUFFER_SMALL;
    }
    // SAFETY: buffer has at least one unit.
    unsafe { *buf = 0 };
    CR_SUCCESS
}

extern "win64" fn CM_Get_Device_ID_ListA(_filter: *const u8, buf: *mut u8, len: u32, flags: u32) -> u32 {
    if buf.is_null() {
        return CR_INVALID_POINTER;
    }
    if flags & !0x7 != 0 {
        return CR_INVALID_FLAG;
    }
    if len < 1 {
        return CR_BUFFER_SMALL;
    }
    // SAFETY: buffer has at least one byte.
    unsafe { *buf = 0 };
    CR_SUCCESS
}

extern "win64" fn CM_Get_Device_Interface_List_SizeA(
    len: *mut u32,
    class: *const u8,
    _device: *const u8,
    flags: u32,
) -> u32 {
    if len.is_null() || class.is_null() {
        return CR_INVALID_POINTER;
    }
    if flags & !1 != 0 {
        return CR_INVALID_FLAG;
    }
    // SAFETY: caller's out length.
    unsafe { *len = 1 };
    CR_SUCCESS
}

extern "win64" fn CM_Get_Device_Interface_ListW(
    class: *const u8,
    _device: *const u16,
    buf: *mut u16,
    len: u32,
    flags: u32,
) -> u32 {
    if class.is_null() || buf.is_null() {
        return CR_INVALID_POINTER;
    }
    if flags & !1 != 0 {
        return CR_INVALID_FLAG;
    }
    if len < 1 {
        return CR_BUFFER_SMALL;
    }
    // SAFETY: buffer has at least one unit.
    unsafe { *buf = 0 };
    CR_SUCCESS
}

extern "win64" fn CM_Get_Device_Interface_ListA(
    class: *const u8,
    _device: *const u8,
    buf: *mut u8,
    len: u32,
    flags: u32,
) -> u32 {
    if class.is_null() || buf.is_null() {
        return CR_INVALID_POINTER;
    }
    if flags & !1 != 0 {
        return CR_INVALID_FLAG;
    }
    if len < 1 {
        return CR_BUFFER_SMALL;
    }
    // SAFETY: buffer has at least one byte.
    unsafe { *buf = 0 };
    CR_SUCCESS
}

extern "win64" fn CM_Locate_DevNodeW(out: *mut u32, _id: *const u16, flags: u32) -> u32 {
    if out.is_null() {
        return CR_INVALID_POINTER;
    }
    if flags > 3 {
        return CR_INVALID_FLAG;
    }
    CR_NO_SUCH_DEVNODE
}

extern "win64" fn CM_Locate_DevNodeA(out: *mut u32, _id: *const u8, flags: u32) -> u32 {
    if out.is_null() {
        return CR_INVALID_POINTER;
    }
    if flags > 3 {
        return CR_INVALID_FLAG;
    }
    CR_NO_SUCH_DEVNODE
}

extern "win64" fn CM_Get_Parent(out: *mut u32, _devinst: u32, flags: u32) -> u32 {
    if out.is_null() {
        return CR_INVALID_POINTER;
    }
    if flags != 0 {
        return CR_INVALID_FLAG;
    }
    CR_NO_SUCH_DEVNODE
}

extern "win64" fn CM_Get_Child(out: *mut u32, _devinst: u32, flags: u32) -> u32 {
    CM_Get_Parent(out, 0, flags)
}

extern "win64" fn CM_Get_Sibling(out: *mut u32, _devinst: u32, flags: u32) -> u32 {
    CM_Get_Parent(out, 0, flags)
}

extern "win64" fn CM_Get_Depth(out: *mut u32, _devinst: u32, flags: u32) -> u32 {
    CM_Get_Parent(out, 0, flags)
}

extern "win64" fn CM_Get_DevNode_Status(status: *mut u32, problem: *mut u32, _devinst: u32, flags: u32) -> u32 {
    if status.is_null() || problem.is_null() {
        return CR_INVALID_POINTER;
    }
    if flags != 0 {
        return CR_INVALID_FLAG;
    }
    CR_NO_SUCH_DEVNODE
}

extern "win64" fn CM_Get_Version() -> u16 {
    0x0a00
}

extern "win64" fn CM_Get_Version_Ex(_machine: u64) -> u16 {
    0x0a00
}

extern "win64" fn CM_Get_Device_Interface_AliasW(
    _class: *const u8,
    _device: *const u16,
    buf: *mut u16,
    _len: u32,
    _flags: u32,
) -> u32 {
    if buf.is_null() {
        return CR_INVALID_POINTER;
    }
    0x37 // CR_NO_SUCH_DEVICE_INTERFACE
}

extern "win64" fn CM_Get_Device_Interface_AliasA(
    _class: *const u8,
    _device: *const u8,
    buf: *mut u8,
    _len: u32,
    _flags: u32,
) -> u32 {
    if buf.is_null() {
        return CR_INVALID_POINTER;
    }
    0x37
}

extern "win64" fn CM_MapCrToWin32Err(cr: u32, default_err: u32) -> u32 {
    match cr {
        0 => 0,
        2 => 8,                              // ERROR_NOT_ENOUGH_MEMORY
        3 => 1784,                           // ERROR_INVALID_USER_BUFFER
        4 => 1004,                           // ERROR_INVALID_FLAGS
        5 | 0x1e | 0x2f | 0x35 | 0x38 => 13, // ERROR_INVALID_DATA
        13 | 0x25 | 0x37 => 1168,            // ERROR_NOT_FOUND
        0x10 => 183,                         // ERROR_ALREADY_EXISTS
        0x1a => 122,                         // ERROR_INSUFFICIENT_BUFFER
        0x1c => 6,                           // ERROR_INVALID_HANDLE
        0x1d => 1015,                        // ERROR_REGISTRY_CORRUPT
        0x2e => 2,                           // ERROR_FILE_NOT_FOUND
        0x30 | 0x31 | 0x32 => 1062,          // ERROR_SERVICE_NOT_ACTIVE
        0x33 => 5,                           // ERROR_ACCESS_DENIED
        0x34 => 120,                         // ERROR_CALL_NOT_IMPLEMENTED
        _ => default_err,
    }
}

// _Ex variants with a machine handle use the local machine.
extern "win64" fn CM_Get_Device_ID_ExW(devinst: u32, buf: *mut u16, len: u32, flags: u32, _m: u64) -> u32 {
    CM_Get_Device_IDW(devinst, buf, len, flags)
}
extern "win64" fn CM_Get_Device_ID_ExA(devinst: u32, buf: *mut u8, len: u32, flags: u32, _m: u64) -> u32 {
    CM_Get_Device_IDA(devinst, buf, len, flags)
}
extern "win64" fn CM_Get_Device_ID_List_Size_ExW(len: *mut u32, filter: *const u16, flags: u32, _m: u64) -> u32 {
    CM_Get_Device_ID_List_SizeW(len, filter, flags)
}
extern "win64" fn CM_Get_Device_ID_List_Size_ExA(len: *mut u32, filter: *const u8, flags: u32, _m: u64) -> u32 {
    CM_Get_Device_ID_List_SizeA(len, filter, flags)
}
extern "win64" fn CM_Get_Device_ID_List_ExW(filter: *const u16, buf: *mut u16, len: u32, flags: u32, _m: u64) -> u32 {
    CM_Get_Device_ID_ListW(filter, buf, len, flags)
}
extern "win64" fn CM_Get_Device_ID_List_ExA(filter: *const u8, buf: *mut u8, len: u32, flags: u32, _m: u64) -> u32 {
    CM_Get_Device_ID_ListA(filter, buf, len, flags)
}
extern "win64" fn CM_Get_Device_Interface_List_Size_ExW(
    len: *mut u32,
    class: *const u8,
    device: *const u16,
    flags: u32,
    _m: u64,
) -> u32 {
    CM_Get_Device_Interface_List_SizeW(len, class, device, flags)
}
extern "win64" fn CM_Get_Device_Interface_List_Size_ExA(
    len: *mut u32,
    class: *const u8,
    device: *const u8,
    flags: u32,
    _m: u64,
) -> u32 {
    CM_Get_Device_Interface_List_SizeA(len, class, device, flags)
}
extern "win64" fn CM_Get_Device_Interface_List_ExW(
    class: *const u8,
    device: *const u16,
    buf: *mut u16,
    len: u32,
    flags: u32,
    _m: u64,
) -> u32 {
    CM_Get_Device_Interface_ListW(class, device, buf, len, flags)
}
extern "win64" fn CM_Get_Device_Interface_List_ExA(
    class: *const u8,
    device: *const u8,
    buf: *mut u8,
    len: u32,
    flags: u32,
    _m: u64,
) -> u32 {
    CM_Get_Device_Interface_ListA(class, device, buf, len, flags)
}
extern "win64" fn CM_Locate_DevNode_ExW(out: *mut u32, id: *const u16, flags: u32, _m: u64) -> u32 {
    CM_Locate_DevNodeW(out, id, flags)
}
extern "win64" fn CM_Locate_DevNode_ExA(out: *mut u32, id: *const u8, flags: u32, _m: u64) -> u32 {
    CM_Locate_DevNodeA(out, id, flags)
}

pub fn cfgmgr32_exports() -> Vec<(&'static str, u64)> {
    export_table![
        CM_Get_Device_IDW,
        CM_Get_Device_IDA,
        CM_Get_Device_ID_Size,
        CM_Get_Device_ID_List_SizeW,
        CM_Get_Device_ID_List_SizeA,
        CM_Get_Device_ID_ListW,
        CM_Get_Device_ID_ListA,
        CM_Get_Device_ID_List_Size_ExW,
        CM_Get_Device_ID_List_Size_ExA,
        CM_Get_Device_ID_List_ExW,
        CM_Get_Device_ID_List_ExA,
        CM_Get_Device_Interface_List_SizeW,
        CM_Get_Device_Interface_List_SizeA,
        CM_Get_Device_Interface_List_Size_ExW,
        CM_Get_Device_Interface_List_Size_ExA,
        CM_Get_Device_Interface_ListW,
        CM_Get_Device_Interface_ListA,
        CM_Get_Device_Interface_List_ExW,
        CM_Get_Device_Interface_List_ExA,
        CM_Locate_DevNodeW,
        CM_Locate_DevNodeA,
        CM_Locate_DevNode_ExW,
        CM_Locate_DevNode_ExA,
        CM_Get_Parent,
        CM_Get_Child,
        CM_Get_Sibling,
        CM_Get_Depth,
        CM_Get_DevNode_Status,
        CM_Get_Version,
        CM_Get_Version_Ex,
        CM_Get_Device_Interface_AliasW,
        CM_Get_Device_Interface_AliasA,
        CM_MapCrToWin32Err,
        CM_Get_Device_ID_ExW,
        CM_Get_Device_ID_ExA,
        CM_Register_Notification,
        CM_Unregister_Notification
    ]
}

// ---- ktmw32 ------------------------------------------------------------------------------

pub fn ktmw32_exports() -> Vec<(&'static str, u64)> {
    crate::ktm::exports()
}

// ---- windowscodecs -------------------------------------------------------------------------

/// No WIC components are installed to convert with.
extern "win64" fn WICConvertBitmapSource(_format: *const u8, source: u64, out: *mut u64) -> u32 {
    if source == 0 || out.is_null() {
        return 0x8007_0057; // E_INVALIDARG
    }
    // SAFETY: the caller's out pointer.
    unsafe { *out = 0 };
    0x8898_2F50 // WINCODEC_ERR_COMPONENTNOTFOUND
}

extern "win64" fn WICCreateImagingFactory_Proxy(_sdk: u32, out: *mut u64) -> u32 {
    if !out.is_null() {
        // SAFETY: caller's out pointer.
        unsafe { *out = 0 };
    }
    0x8000_4005 // E_FAIL: no WIC codecs are installed
}

extern "win64" fn DllCanUnloadNow_com() -> u32 {
    1 // S_FALSE
}

extern "win64" fn DllGetClassObject_com(_clsid: *const u8, _iid: *const u8, out: *mut u64) -> u32 {
    if !out.is_null() {
        // SAFETY: caller's out pointer.
        unsafe { *out = 0 };
    }
    0x8004_0111 // CLASS_E_CLASSNOTAVAILABLE
}

pub fn windowscodecs_exports() -> Vec<(&'static str, u64)> {
    let mut e = export_table![WICConvertBitmapSource, WICCreateImagingFactory_Proxy];
    e.push(("DllCanUnloadNow", DllCanUnloadNow_com as *const () as u64));
    e.push(("DllGetClassObject", DllGetClassObject_com as *const () as u64));
    e
}

// ---- uxtheme ---------------------------------------------------------------------------------

/// Visual styles are off: the desktop draws its own widgets, so there is no
/// theme to hand out and every query says so. Programs then take the classic
/// drawing path, which is the one FerNT implements (user32/gdi32), instead of
/// asking for theme parts FerNT cannot draw.
extern "win64" fn IsThemeActive() -> u8 {
    0
}

extern "win64" fn IsAppThemed() -> u8 {
    0
}

extern "win64" fn OpenThemeData(_wnd: u64, _classes: *const u16) -> u64 {
    0 // no theme: callers fall back to classic drawing
}

extern "win64" fn CloseThemeData(theme: u64) -> u32 {
    if theme == 0 {
        E_INVALIDARG
    } else {
        0 // S_OK
    }
}

extern "win64" fn GetThemeColor(theme: u64, _part: i32, _state: i32, _property: i32, out: *mut u32) -> u32 {
    if theme == 0 || out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's COLORREF.
    unsafe { *out = 0 };
    E_INVALIDARG // no theme colours exist without a theme
}

/// Touch panning feedback needs a themed window manager.
extern "win64" fn BeginPanningFeedback(_wnd: u64) -> i32 {
    crate::kernel32::fail(crate::error::ERROR_NOT_SUPPORTED, 0)
}

extern "win64" fn UpdatePanningFeedback(_wnd: u64, _x: i32, _y: i32, _overshoot: i32) -> i32 {
    crate::kernel32::fail(crate::error::ERROR_NOT_SUPPORTED, 0)
}

extern "win64" fn EndPanningFeedback(_wnd: u64, _animate: i32) -> i32 {
    crate::kernel32::fail(crate::error::ERROR_NOT_SUPPORTED, 0)
}

const E_PROP_ID_UNSUPPORTED: u32 = 0x8007_0490;

extern "win64" fn SetWindowTheme(_wnd: u64, _app: *const u16, _cls: *const u16) -> u32 {
    0
}

extern "win64" fn OpenThemeDataEx(_wnd: u64, _classes: *const u16, _flags: u32) -> u64 {
    0
}

extern "win64" fn OpenThemeDataForDpi(_wnd: u64, _classes: *const u16, _dpi: u32) -> u64 {
    0
}

extern "win64" fn DrawThemeBackground(theme: u64, _hdc: u64, _part: i32, _state: i32, _rect: u64, _clip: u64) -> u32 {
    if theme == 0 {
        E_INVALIDARG
    } else {
        0
    }
}

extern "win64" fn DrawThemeBackgroundEx(theme: u64, _hdc: u64, _part: i32, _state: i32, _rect: u64, _opts: u64) -> u32 {
    if theme == 0 {
        E_INVALIDARG
    } else {
        0
    }
}

extern "win64" fn DrawThemeText(
    theme: u64,
    _hdc: u64,
    _part: i32,
    _state: i32,
    _text: *const u16,
    _len: i32,
    _flags: u32,
    _flags2: u32,
    _rect: u64,
) -> u32 {
    if theme == 0 {
        E_INVALIDARG
    } else {
        0
    }
}

extern "win64" fn DrawThemeTextEx(
    theme: u64,
    _hdc: u64,
    _part: i32,
    _state: i32,
    _text: *const u16,
    _len: i32,
    _flags: u32,
    _rect: u64,
    _opts: u64,
) -> u32 {
    if theme == 0 {
        E_INVALIDARG
    } else {
        0
    }
}

extern "win64" fn DrawThemeEdge(
    theme: u64,
    _hdc: u64,
    _part: i32,
    _state: i32,
    _rect: u64,
    _edge: u32,
    _flags: u32,
    _out: u64,
) -> u32 {
    if theme == 0 {
        E_INVALIDARG
    } else {
        0
    }
}

extern "win64" fn DrawThemeIcon(
    theme: u64,
    _hdc: u64,
    _part: i32,
    _state: i32,
    _rect: u64,
    _image: u64,
    _image_state: i32,
) -> u32 {
    if theme == 0 {
        E_INVALIDARG
    } else {
        0
    }
}

extern "win64" fn DrawThemeParentBackground(_wnd: u64, _hdc: u64, _rect: u64) -> u32 {
    0
}

extern "win64" fn DrawThemeParentBackgroundEx(_wnd: u64, _hdc: u64, _flags: u32, _rect: u64) -> u32 {
    0
}

fn theme_get(theme: u64, out: u64) -> u32 {
    if theme == 0 || out == 0 {
        E_INVALIDARG
    } else {
        E_PROP_ID_UNSUPPORTED
    }
}

extern "win64" fn GetThemeInt(theme: u64, _part: i32, _state: i32, _prop: i32, out: *mut i32) -> u32 {
    theme_get(theme, out as u64)
}
extern "win64" fn GetThemeBool(theme: u64, _part: i32, _state: i32, _prop: i32, out: *mut i32) -> u32 {
    theme_get(theme, out as u64)
}
extern "win64" fn GetThemeEnumValue(theme: u64, _part: i32, _state: i32, _prop: i32, out: *mut i32) -> u32 {
    theme_get(theme, out as u64)
}
extern "win64" fn GetThemePosition(theme: u64, _part: i32, _state: i32, _prop: i32, out: *mut u8) -> u32 {
    theme_get(theme, out as u64)
}
extern "win64" fn GetThemeMargins(
    theme: u64,
    _hdc: u64,
    _part: i32,
    _state: i32,
    _prop: i32,
    _rect: u64,
    out: *mut u8,
) -> u32 {
    theme_get(theme, out as u64)
}
extern "win64" fn GetThemeRect(theme: u64, _part: i32, _state: i32, _prop: i32, out: *mut u8) -> u32 {
    theme_get(theme, out as u64)
}
extern "win64" fn GetThemeFont(theme: u64, _hdc: u64, _part: i32, _state: i32, _prop: i32, out: *mut u8) -> u32 {
    theme_get(theme, out as u64)
}
extern "win64" fn GetThemeIntList(theme: u64, _part: i32, _state: i32, _prop: i32, out: *mut u8) -> u32 {
    theme_get(theme, out as u64)
}
extern "win64" fn GetThemeString(theme: u64, _part: i32, _state: i32, _prop: i32, out: *mut u16, len: u32) -> u32 {
    theme_get(theme, out as u64).min(if len == 0 { E_INVALIDARG } else { E_PROP_ID_UNSUPPORTED })
}
extern "win64" fn GetThemeFilename(theme: u64, _part: i32, _state: i32, _prop: i32, out: *mut u16, len: u32) -> u32 {
    GetThemeString(theme, 0, 0, 0, out, len)
}
extern "win64" fn GetThemeMetric(theme: u64, _hdc: u64, _part: i32, _state: i32, _prop: i32, out: *mut i32) -> u32 {
    theme_get(theme, out as u64)
}
extern "win64" fn GetThemeBitmap(theme: u64, _part: i32, _state: i32, _prop: i32, _flags: u32, out: *mut u64) -> u32 {
    theme_get(theme, out as u64)
}
extern "win64" fn GetThemeStream(
    theme: u64,
    _part: i32,
    _state: i32,
    _prop: i32,
    out: *mut u64,
    len: *mut u32,
    _hinst: u64,
) -> u32 {
    let _ = len;
    theme_get(theme, out as u64)
}
extern "win64" fn GetThemePartSize(
    theme: u64,
    _hdc: u64,
    _part: i32,
    _state: i32,
    _rect: u64,
    _kind: u32,
    out: *mut u8,
) -> u32 {
    theme_get(theme, out as u64)
}
extern "win64" fn GetThemeTextExtent(
    theme: u64,
    _hdc: u64,
    _part: i32,
    _state: i32,
    _text: *const u16,
    _len: i32,
    _flags: u32,
    _rect: u64,
    out: *mut u8,
) -> u32 {
    theme_get(theme, out as u64)
}
extern "win64" fn GetThemeTextMetrics(theme: u64, _hdc: u64, _part: i32, _state: i32, out: *mut u8) -> u32 {
    theme_get(theme, out as u64)
}
extern "win64" fn GetThemeBackgroundContentRect(
    theme: u64,
    _hdc: u64,
    _part: i32,
    _state: i32,
    rect: *const u8,
    out: *mut u8,
) -> u32 {
    if theme == 0 || rect.is_null() || out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: two RECTs from the caller.
    unsafe { core::ptr::copy_nonoverlapping(rect, out, 16) };
    0
}
extern "win64" fn GetThemeBackgroundExtent(
    theme: u64,
    _hdc: u64,
    _part: i32,
    _state: i32,
    rect: *const u8,
    out: *mut u8,
) -> u32 {
    GetThemeBackgroundContentRect(theme, 0, 0, 0, rect, out)
}
extern "win64" fn GetThemeBackgroundRegion(
    theme: u64,
    _hdc: u64,
    _part: i32,
    _state: i32,
    _rect: u64,
    out: *mut u64,
) -> u32 {
    theme_get(theme, out as u64)
}
extern "win64" fn GetThemePropertyOrigin(theme: u64, _part: i32, _state: i32, _prop: i32, out: *mut u32) -> u32 {
    theme_get(theme, out as u64)
}
extern "win64" fn IsThemePartDefined(_theme: u64, _part: i32, _state: i32) -> i32 {
    0
}
extern "win64" fn IsThemeBackgroundPartiallyTransparent(_theme: u64, _part: i32, _state: i32) -> i32 {
    0
}
extern "win64" fn GetThemeSysColor(_theme: u64, _color: i32) -> u32 {
    0
}
extern "win64" fn GetThemeSysColorBrush(_theme: u64, _color: i32) -> u64 {
    0
}
extern "win64" fn GetThemeSysBool(_theme: u64, _id: i32) -> i32 {
    0
}
extern "win64" fn GetThemeSysInt(_theme: u64, _id: i32, out: *mut i32) -> u32 {
    theme_get(1, out as u64)
}
extern "win64" fn GetThemeSysFont(_theme: u64, _id: i32, out: *mut u8) -> u32 {
    theme_get(1, out as u64)
}
extern "win64" fn GetThemeSysSize(_theme: u64, _id: i32) -> i32 {
    0
}
extern "win64" fn GetThemeSysString(_theme: u64, _id: i32, out: *mut u16, len: u32) -> u32 {
    if out.is_null() || len == 0 {
        E_INVALIDARG
    } else {
        E_PROP_ID_UNSUPPORTED
    }
}
extern "win64" fn EnableThemeDialogTexture(_wnd: u64, _flags: u32) -> u32 {
    0
}
extern "win64" fn IsThemeDialogTextureEnabled(_wnd: u64) -> i32 {
    0
}
extern "win64" fn IsCompositionActive() -> i32 {
    0
}
extern "win64" fn GetThemeAppProperties() -> u32 {
    0
}
extern "win64" fn SetThemeAppProperties(_flags: u32) {}
extern "win64" fn EnableTheming(_enable: i32) -> u32 {
    0
}
extern "win64" fn GetCurrentThemeName(
    theme: *mut u16,
    theme_len: i32,
    color: *mut u16,
    color_len: i32,
    size: *mut u16,
    size_len: i32,
) -> u32 {
    for (p, l) in [(theme, theme_len), (color, color_len), (size, size_len)] {
        if !p.is_null() && l > 0 {
            // SAFETY: caller's string buffer.
            unsafe { *p = 0 };
        }
    }
    0
}
extern "win64" fn BufferedPaintInit() -> u32 {
    0
}
extern "win64" fn BufferedPaintUnInit() -> u32 {
    0
}
extern "win64" fn BeginBufferedPaint(hdc: u64, _rect: u64, _format: u32, _params: u64, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = hdc };
    0
}
extern "win64" fn EndBufferedPaint(paint: u64, _update: i32) -> u32 {
    if paint == 0 {
        E_INVALIDARG
    } else {
        0
    }
}
extern "win64" fn GetBufferedPaintDC(paint: u64) -> u64 {
    paint
}
extern "win64" fn GetBufferedPaintTargetDC(paint: u64) -> u64 {
    paint
}
extern "win64" fn BufferedPaintClear(paint: u64, _rect: u64) -> u32 {
    if paint == 0 {
        E_INVALIDARG
    } else {
        0
    }
}
extern "win64" fn BufferedPaintSetAlpha(paint: u64, _rect: u64, _alpha: u8) -> u32 {
    if paint == 0 {
        E_INVALIDARG
    } else {
        0
    }
}
extern "win64" fn BufferedPaintStopAllAnimations(_wnd: u64) -> u32 {
    0
}
extern "win64" fn SetWindowThemeAttribute(_wnd: u64, _attr: u32, _data: u64, _size: u32) -> u32 {
    0
}
extern "win64" fn GetThemeAnimationProperty(_theme: u64, _part: i32, _state: i32, _prop: i32, out: *mut u8) -> u32 {
    theme_get(_theme, out as u64)
}
extern "win64" fn GetThemeTransitionDuration(
    _theme: u64,
    _part: i32,
    _state1: i32,
    _state2: i32,
    _prop: i32,
    out: *mut u32,
) -> u32 {
    theme_get(_theme, out as u64)
}

extern "win64" fn GetWindowTheme(_wnd: u64) -> u64 {
    0
}
extern "win64" fn GetColorFromPreference(_pref: u32, _index: u32) -> u32 {
    0
}
extern "win64" fn GetImmersiveColorFromColorSetEx(_set: u32, _color: u32, _flags: u32, _reserved: u32) -> u32 {
    0
}
extern "win64" fn GetImmersiveUserColorSetPreference(_force: u32, _reserved: u32) -> u32 {
    0
}
extern "win64" fn GetUserColorPreference(_pref: *mut u8, _force: i32) -> u32 {
    0
}
extern "win64" fn GetThemeDocumentationProperty(_theme: u64, prop: *const u16, out: *mut u16, len: u32) -> u32 {
    if prop.is_null() || out.is_null() || len == 0 {
        return E_INVALIDARG;
    }
    // SAFETY: caller's buffer of len units.
    unsafe { *out = 0 };
    E_PROP_ID_UNSUPPORTED
}
extern "win64" fn GetThemeTimingFunction(
    _theme: u64,
    _hdc: u64,
    _part: i32,
    _state: i32,
    _prop: i32,
    out: *mut u8,
) -> u32 {
    theme_get(1, out as u64)
}
extern "win64" fn GetThemeAnimationTransform(_theme: u64, _part: i32, _state: i32, _index: u32, out: *mut u8) -> u32 {
    theme_get(1, out as u64)
}
extern "win64" fn GetBufferedPaintBits(paint: u64, bits: *mut u64, stride: *mut u32, height: *mut u32) -> u32 {
    if paint == 0 || bits.is_null() || stride.is_null() || height.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's out pointers.
    unsafe {
        *bits = 0;
        *stride = 0;
        *height = 0;
    }
    E_PROP_ID_UNSUPPORTED
}
extern "win64" fn GetBufferedPaintTargetRect(paint: u64, rect: *mut u8) -> u32 {
    if paint == 0 || rect.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's RECT.
    unsafe { core::ptr::write_bytes(rect, 0, 16) };
    0
}
extern "win64" fn BeginBufferedAnimation(
    _hwnd: u64,
    _hdc: u64,
    _rect: u64,
    _fmt: u32,
    _params: u64,
    _from: u64,
    _to: u64,
    out: *mut u64,
) -> u32 {
    if !out.is_null() {
        // SAFETY: caller's out pointer.
        unsafe { *out = 0 };
    }
    0x8000_4001 // E_NOTIMPL
}
extern "win64" fn BufferedPaintRenderAnimation(_hwnd: u64, _hdc: u64) -> i32 {
    0
}
extern "win64" fn EndBufferedAnimation(_paint: u64, _update: i32) -> u32 {
    0
}
extern "win64" fn HitTestThemeBackground(
    _theme: u64,
    _hdc: u64,
    _part: i32,
    _state: i32,
    _dpi: u32,
    _rect: u64,
    _region: u64,
    _pt: u64,
    out: *mut u32,
) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    0
}
extern "win64" fn ThemeInitApiHook() -> u32 {
    0
}

pub fn uxtheme_exports() -> Vec<(&'static str, u64)> {
    export_table![
        IsThemeActive,
        IsAppThemed,
        OpenThemeData,
        CloseThemeData,
        GetThemeColor,
        BeginPanningFeedback,
        UpdatePanningFeedback,
        EndPanningFeedback,
        SetWindowTheme,
        OpenThemeDataEx,
        OpenThemeDataForDpi,
        DrawThemeBackground,
        DrawThemeBackgroundEx,
        DrawThemeText,
        DrawThemeTextEx,
        DrawThemeEdge,
        DrawThemeIcon,
        DrawThemeParentBackground,
        DrawThemeParentBackgroundEx,
        GetThemeInt,
        GetThemeBool,
        GetThemeEnumValue,
        GetThemePosition,
        GetThemeMargins,
        GetThemeRect,
        GetThemeFont,
        GetThemeIntList,
        GetThemeString,
        GetThemeFilename,
        GetThemeMetric,
        GetThemeBitmap,
        GetThemeStream,
        GetThemePartSize,
        GetThemeTextExtent,
        GetThemeTextMetrics,
        GetThemeBackgroundContentRect,
        GetThemeBackgroundExtent,
        GetThemeBackgroundRegion,
        GetThemePropertyOrigin,
        IsThemePartDefined,
        IsThemeBackgroundPartiallyTransparent,
        GetThemeSysColor,
        GetThemeSysColorBrush,
        GetThemeSysBool,
        GetThemeSysInt,
        GetThemeSysFont,
        GetThemeSysSize,
        GetThemeSysString,
        EnableThemeDialogTexture,
        IsThemeDialogTextureEnabled,
        IsCompositionActive,
        GetThemeAppProperties,
        SetThemeAppProperties,
        EnableTheming,
        GetCurrentThemeName,
        BufferedPaintInit,
        BufferedPaintUnInit,
        BeginBufferedPaint,
        EndBufferedPaint,
        GetBufferedPaintDC,
        GetBufferedPaintTargetDC,
        BufferedPaintClear,
        BufferedPaintSetAlpha,
        BufferedPaintStopAllAnimations,
        SetWindowThemeAttribute,
        GetThemeAnimationProperty,
        GetThemeTransitionDuration,
        GetWindowTheme,
        GetColorFromPreference,
        GetImmersiveColorFromColorSetEx,
        GetImmersiveUserColorSetPreference,
        GetUserColorPreference,
        GetThemeDocumentationProperty,
        GetThemeTimingFunction,
        GetThemeAnimationTransform,
        GetBufferedPaintBits,
        GetBufferedPaintTargetRect,
        BeginBufferedAnimation,
        BufferedPaintRenderAnimation,
        EndBufferedAnimation,
        HitTestThemeBackground,
        ThemeInitApiHook
    ]
}

// ---- bcryptprimitives ------------------------------------------------------------------------

/// Fills `buf` from the kernel's CSPRNG (/dev/random). Windows documents
/// ProcessPrng as never failing; if the device is unreadable FerNT has no
/// safe answer, so the process ends rather than use predictable bytes.
extern "win64" fn ProcessPrng(buf: *mut u8, len: usize) -> i32 {
    if len == 0 {
        return 1;
    }
    // SAFETY: the caller's buffer of `len` bytes.
    let out = unsafe { core::slice::from_raw_parts_mut(buf, len) };
    if !crate::ucrt::entropy(out) {
        os_std::process::exit(0x4000_0000 | 0xC000_0001u32 as i32 & 0x0FFF_FFFF);
    }
    1
}

extern "win64" fn ProcessPrngGuid(buf: *mut u8, len: usize) -> i32 {
    ProcessPrng(buf, len)
}

pub fn bcryptprimitives_exports() -> Vec<(&'static str, u64)> {
    export_table![ProcessPrng, ProcessPrngGuid]
}

// ---- shcore ------------------------------------------------------------------------------------

/// The one monitor's handle (MonitorFromWindow and friends return it).
pub const PRIMARY_MONITOR: u64 = 0x0001_0001;
const E_INVALIDARG: u32 = 0x8007_0057;
/// HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE): not a monitor handle.
const E_HANDLE: u32 = 0x8007_0006;

extern "win64" fn GetDpiForMonitor(monitor: u64, kind: u32, x: *mut u32, y: *mut u32) -> u32 {
    if monitor != PRIMARY_MONITOR {
        return E_HANDLE;
    }
    if kind > 2 || x.is_null() || y.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's out pointers.
    unsafe {
        *x = 96;
        *y = 96;
    }
    0
}

extern "win64" fn GetScaleFactorForMonitor(monitor: u64, scale: *mut u32) -> u32 {
    if monitor != PRIMARY_MONITOR {
        return E_HANDLE;
    }
    if scale.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's out pointer.
    unsafe { *scale = 100 }; // SCALE_100_PERCENT
    0
}

const E_ACCESSDENIED: u32 = 0x8007_0005;

extern "win64" fn SetProcessDpiAwareness(level: u32) -> u32 {
    if level > 2 {
        return E_INVALIDARG;
    }
    if crate::user32::client::set_process_dpi_awareness(level) {
        0
    } else {
        E_ACCESSDENIED
    }
}

/// Any process's awareness is this one's: the others run in their own
/// winrun and are asked there.
extern "win64" fn GetProcessDpiAwareness(_process: u64, out: *mut u32) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's out pointer.
    unsafe { *out = crate::user32::client::process_dpi_awareness() };
    0
}

extern "win64" fn GetScaleFactorForDevice(_device: u32) -> u32 {
    100
}

extern "win64" fn RegisterScaleChangeEvent(_event: u64, cookie: *mut u64) -> u32 {
    if cookie.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's cookie.
    unsafe { *cookie = 1 };
    0
}

extern "win64" fn UnregisterScaleChangeEvent(_cookie: u64) -> u32 {
    0
}

extern "win64" fn RegisterScaleChangeNotifications(_display: u32, _hwnd: u64, _msg: u32, cookie: *mut u32) -> u32 {
    if cookie.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's cookie.
    unsafe { *cookie = 1 };
    0
}

extern "win64" fn RevokeScaleChangeNotifications(_display: u32, _cookie: u32) -> u32 {
    0
}

extern "win64" fn GetFeatureEnabledState(_feature: u32, _change: u32) -> u32 {
    0 // FeatureStateDisabled
}

extern "win64" fn GetFeatureVariant(_feature: u32, _change: u32, variant: *mut u32, has: *mut i32) -> u32 {
    if !variant.is_null() {
        // SAFETY: caller's out pointer.
        unsafe { *variant = 0 };
    }
    if !has.is_null() {
        // SAFETY: caller's out pointer.
        unsafe { *has = 0 };
    }
    0
}

extern "win64" fn RecordFeatureUsage(_feature: u32, _change: u32, _kind: u32, _count: u32) -> u32 {
    0
}

extern "win64" fn RecordFeatureError(_feature: u32, _error: u32) -> u32 {
    0
}

extern "win64" fn SubscribeFeatureStateChangeNotification(_callback: u64, _context: u64, _out: *mut u64) -> u32 {
    0
}

extern "win64" fn UnsubscribeFeatureStateChangeNotification(_callback: u64, _context: u64) -> u32 {
    0
}

extern "win64" fn GetProcessReference(out: *mut u64) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    0
}

extern "win64" fn SetProcessReference(_punk: u64) {}

extern "win64" fn IsProcessInIsolatedContainer(out: *mut i32) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    0
}

extern "win64" fn IsProcessInWDAGContainer(out: *mut i32) -> u32 {
    IsProcessInIsolatedContainer(out)
}

extern "win64" fn DllCanUnloadNow() -> u32 {
    1 // S_FALSE
}

extern "win64" fn DllGetClassObject(_clsid: *const u8, _iid: *const u8, out: *mut u64) -> u32 {
    if !out.is_null() {
        // SAFETY: caller's out pointer.
        unsafe { *out = 0 };
    }
    0x8004_0111 // CLASS_E_CLASSNOTAVAILABLE
}

extern "win64" fn DllGetActivationFactory(_class: u64, out: *mut u64) -> u32 {
    if !out.is_null() {
        // SAFETY: caller's out pointer.
        unsafe { *out = 0 };
    }
    0x8004_0111
}

pub fn shcore_exports() -> Vec<(&'static str, u64)> {
    let mut e = export_table![
        GetDpiForMonitor,
        GetScaleFactorForMonitor,
        GetScaleFactorForDevice,
        SetProcessDpiAwareness,
        GetProcessDpiAwareness,
        RegisterScaleChangeEvent,
        UnregisterScaleChangeEvent,
        RegisterScaleChangeNotifications,
        RevokeScaleChangeNotifications,
        GetFeatureEnabledState,
        GetFeatureVariant,
        RecordFeatureUsage,
        RecordFeatureError,
        SubscribeFeatureStateChangeNotification,
        UnsubscribeFeatureStateChangeNotification,
        GetProcessReference,
        SetProcessReference,
        IsProcessInIsolatedContainer,
        IsProcessInWDAGContainer,
        DllCanUnloadNow,
        DllGetClassObject,
        DllGetActivationFactory
    ];
    e.extend(crate::shlwapi::iunknown_exports());
    e.push(("CommandLineToArgvW", crate::shell32::CommandLineToArgvW as *const () as u64));
    e
}

// ---- powrprof ----------------------------------------------------------------------------------

const STATUS_SUCCESS_P: u32 = 0;
const STATUS_BUFFER_TOO_SMALL_P: u32 = 0xC000_0023;
const STATUS_INVALID_PARAMETER_P: u32 = 0xC000_000D;

/// SYSTEM_BATTERY_STATE for a battery state: AcOnLine, BatteryPresent,
/// Charging, Discharging, Spare1[3], Tag, MaxCapacity and
/// RemainingCapacity (mWh), Rate (mW, negative while discharging),
/// EstimatedTime (seconds, -1 unknown), DefaultAlert1 and 2 (mWh).
fn battery_state(battery: Option<fernt_abi::battery::Status>) -> [u8; 32] {
    use fernt_abi::battery::State;
    let mut out = [0u8; 32];
    let put = |out: &mut [u8; 32], at: usize, v: u32| out[at..at + 4].copy_from_slice(&v.to_le_bytes());
    put(&mut out, 20, u32::MAX);
    let Some(b) = battery.filter(|b| b.present()) else {
        // No battery (or no report yet): a machine on AC power.
        out[0] = 1;
        return out;
    };
    out[0] = b.ac as u8;
    out[1] = 1;
    out[2] = (b.state == State::Charging) as u8;
    out[3] = (b.state == State::Discharging) as u8;
    let capacity = b.capacity_mwh.unwrap_or(0);
    put(&mut out, 8, capacity);
    put(&mut out, 12, b.energy_mwh.unwrap_or(0));
    let rate = b.rate_mw.unwrap_or(0) as i32;
    put(&mut out, 16, if b.state == State::Discharging { rate.wrapping_neg() as u32 } else { rate as u32 });
    if let (State::Discharging, Some(minutes)) = (b.state, b.minutes_to_empty) {
        put(&mut out, 20, minutes.saturating_mul(60));
    }
    // The alerts Windows derives from the capacity: low at 10 %, warning at 5 %... of it.
    put(&mut out, 24, capacity / 10);
    put(&mut out, 28, capacity / 20);
    out
}

/// SYSTEM_POWER_CAPABILITIES (76 bytes): a power button, soft off (S5), no
/// sleep states; the lid and thermal control when the firmware has them;
/// the processor is not throttled; batteries as the firmware reports.
fn power_capabilities() -> [u8; 76] {
    let mut c = [0u8; 76];
    c[0] = 1; // PowerButtonPresent
    c[2] = os_std::fs::metadata(fernt_abi::LID_STATUS_PATH).is_ok() as u8; // LidPresent
    c[7] = 1; // SystemS5
    c[13] = os_std::fs::metadata(fernt_abi::THERMAL_STATUS_PATH).is_ok() as u8; // ThermalControl
    c[15] = 100; // ProcessorMinThrottle
    c[16] = 100; // ProcessorMaxThrottle
    c[30] = crate::procinfo::battery().is_some_and(|b| b.present()) as u8; // SystemBatteriesPresent
    c
}

/// CallNtPowerInformation: the processors' power information (11: per CPU
/// the number, maximum and current MHz from the measured TSC rate, the
/// limit, idle states), the battery state (5: from the firmware's battery),
/// the system power capabilities (4) and the execution state (16: nothing
/// requested).
extern "win64" fn CallNtPowerInformation(
    level: u32,
    _input: *const u8,
    _in_len: u32,
    out: *mut u8,
    out_len: u32,
) -> u32 {
    let data: Vec<u8> = match level {
        11 => {
            let cpus = os_sys::cpu_info().map_or(1, |(c, _)| c as u32);
            let mhz = (crate::procinfo::tsc_hz() / 1_000_000) as u32;
            (0..cpus).flat_map(|n| [n, mhz, mhz, mhz, 1, 0].into_iter().flat_map(u32::to_le_bytes)).collect()
        }
        4 => power_capabilities().to_vec(),
        5 => battery_state(crate::procinfo::battery()).to_vec(),
        16 => 0u32.to_le_bytes().to_vec(),
        _ => return STATUS_INVALID_PARAMETER_P,
    };
    if out.is_null() || (out_len as usize) < data.len() {
        return STATUS_BUFFER_TOO_SMALL_P;
    }
    // SAFETY: the caller's buffer of `out_len` bytes.
    unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), out, data.len()) };
    STATUS_SUCCESS_P
}

/// GetPwrCapabilities: the same structure as power information level 4.
extern "win64" fn GetPwrCapabilities(out: *mut u8) -> u8 {
    if out.is_null() {
        return 0;
    }
    let c = power_capabilities();
    // SAFETY: the caller's SYSTEM_POWER_CAPABILITIES.
    unsafe { core::ptr::copy_nonoverlapping(c.as_ptr(), out, c.len()) };
    1
}

/// PlatformRoleMobile (2) for a computer with a battery, PlatformRoleDesktop
/// (1) otherwise; version 1 and 2 of the enumeration agree on both.
extern "win64" fn PowerDeterminePlatformRoleEx(version: u32) -> u32 {
    if version != 1 && version != 2 {
        return 0;
    }
    if crate::procinfo::battery().is_some_and(|b| b.present()) {
        2
    } else {
        1
    }
}

extern "win64" fn PowerDeterminePlatformRole() -> u32 {
    PowerDeterminePlatformRoleEx(1)
}

/// The Balanced scheme {381b4222-f694-41f0-9685-ff5bb260df2e}, the one
/// scheme here; LocalFree releases it.
extern "win64" fn PowerGetActiveScheme(_root: u64, out: *mut u64) -> u32 {
    const BALANCED: [u8; 16] =
        [0x22, 0x42, 0x1b, 0x38, 0x94, 0xf6, 0xf0, 0x41, 0x96, 0x85, 0xff, 0x5b, 0xb2, 0x60, 0xdf, 0x2e];
    if out.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let Some(p) = crate::kernel32::heap_alloc(16, false) else { return 8 };
    // SAFETY: a fresh 16-byte block; the caller's out pointer.
    unsafe {
        core::ptr::copy_nonoverlapping(BALANCED.as_ptr(), p as *mut u8, 16);
        *out = p;
    }
    ERROR_SUCCESS
}

/// The scheme has no stored setting values: FerNT's power policy is the
/// scheduler's, not per-setting.
extern "win64" fn PowerReadACValue(
    _root: u64,
    _scheme: u64,
    _subgroup: u64,
    _setting: u64,
    _kind: *mut u32,
    _buf: *mut u8,
    _size: *mut u32,
) -> u32 {
    ERROR_FILE_NOT_FOUND_P
}

extern "win64" fn PowerReadDCValue(
    _root: u64,
    _scheme: u64,
    _subgroup: u64,
    _setting: u64,
    _kind: *mut u32,
    _buf: *mut u8,
    _size: *mut u32,
) -> u32 {
    ERROR_FILE_NOT_FOUND_P
}

const ERROR_FILE_NOT_FOUND_P: u32 = 2;

pub fn powrprof_exports() -> Vec<(&'static str, u64)> {
    export_table![
        CallNtPowerInformation,
        GetPwrCapabilities,
        PowerDeterminePlatformRole,
        PowerDeterminePlatformRoleEx,
        PowerGetActiveScheme,
        PowerReadACValue,
        PowerReadDCValue
    ]
}

// ---- wininet -----------------------------------------------------------------------------------

/// Networking here is plain sockets over the emulated LAN, so the Internet
/// connection is always up; Gecko only asks wininet whether it is.
const INTERNET_CONNECTION_LAN: u32 = 0x02;
const INTERNET_CONNECTION_CONFIGURED: u32 = 0x04;

extern "win64" fn InternetGetConnectedState(flags: *mut u32, _reserved: u32) -> crate::kernel32::Bool {
    if !flags.is_null() {
        // SAFETY: the caller's out pointer.
        unsafe { *flags = INTERNET_CONNECTION_LAN | INTERNET_CONNECTION_CONFIGURED };
    }
    crate::kernel32::TRUE
}

extern "win64" fn InternetGetConnectedStateExW(
    flags: *mut u32,
    name: *mut u16,
    name_len: u32,
    _reserved: u32,
) -> crate::kernel32::Bool {
    if !flags.is_null() {
        // SAFETY: the caller's out pointer.
        unsafe { *flags = INTERNET_CONNECTION_LAN | INTERNET_CONNECTION_CONFIGURED };
    }
    if !name.is_null() && name_len > 1 {
        // SAFETY: room for name_len UTF-16 units, as the caller promises.
        unsafe {
            *name = b'L' as u16;
            *name.add(1) = 0;
        }
    }
    crate::kernel32::TRUE
}

extern "win64" fn InternetGetConnectedStateExA(
    flags: *mut u32,
    name: *mut u8,
    name_len: u32,
    _reserved: u32,
) -> crate::kernel32::Bool {
    if !flags.is_null() {
        // SAFETY: the caller's out pointer.
        unsafe { *flags = INTERNET_CONNECTION_LAN | INTERNET_CONNECTION_CONFIGURED };
    }
    if !name.is_null() && name_len > 1 {
        // SAFETY: room for name_len bytes, as the caller promises.
        unsafe {
            *name = b'L';
            *name.add(1) = 0;
        }
    }
    crate::kernel32::TRUE
}

/// Whether the system has a network connection: an adapter with an
/// address. FLAG_ICC_FORCE_CONNECTION (a connection attempt to the URL) is
/// not supported.
extern "win64" fn InternetCheckConnectionW(_url: *const u16, flags: u32, reserved: u32) -> crate::kernel32::Bool {
    if reserved != 0 || flags & !1 != 0 {
        return crate::kernel32::fail(ERROR_INVALID_PARAMETER, crate::kernel32::FALSE);
    }
    if flags & 1 != 0 {
        return crate::kernel32::fail(crate::error::ERROR_NOT_SUPPORTED, crate::kernel32::FALSE);
    }
    if crate::iphlpapi::has_connectivity() {
        crate::kernel32::TRUE
    } else {
        crate::kernel32::fail(12163, crate::kernel32::FALSE) // ERROR_INTERNET_DISCONNECTED
    }
}

/// ERROR_SUCCESS when a network adapter has an address, otherwise
/// ERROR_INTERNET_DISCONNECTED.
extern "win64" fn InternetAttemptConnect(reserved: u32) -> u32 {
    if reserved != 0 {
        return ERROR_INVALID_PARAMETER;
    }
    if crate::iphlpapi::has_connectivity() {
        ERROR_SUCCESS
    } else {
        12163
    }
}

/// There is no WinINet session state to query; callers fall back to a
/// direct connection.
extern "win64" fn InternetQueryOptionW(
    _session: u64,
    _option: u32,
    _buffer: *mut u8,
    _len: *mut u32,
) -> crate::kernel32::Bool {
    crate::kernel32::fail(ERROR_INVALID_PARAMETER, crate::kernel32::FALSE)
}

/// The process-wide options (handle NULL) INTERNET_OPTION_REFRESH (37)
/// and INTERNET_OPTION_SETTINGS_CHANGED (39) have no cached proxy or
/// settings state to refresh. On a session, connection or request
/// (winhttp.rs) the timeouts can be set.
extern "win64" fn InternetSetOptionW(session: u64, option: u32, buffer: *const u8, len: u32) -> crate::kernel32::Bool {
    if session != 0 {
        if !crate::winhttp::is_handle(session) {
            return crate::kernel32::fail(ERROR_INVALID_HANDLE, crate::kernel32::FALSE);
        }
        if buffer.is_null() || len < 4 {
            return crate::kernel32::fail(ERROR_INVALID_PARAMETER, crate::kernel32::FALSE);
        }
        // SAFETY: the caller's DWORD option value.
        let value = unsafe { core::ptr::read_unaligned(buffer as *const u32) };
        return match crate::winhttp::set_option(session, option, value) {
            None => crate::kernel32::fail(ERROR_INVALID_HANDLE, crate::kernel32::FALSE),
            Some(false) => crate::kernel32::fail(12009, crate::kernel32::FALSE),
            Some(true) => crate::kernel32::TRUE,
        };
    }
    match option {
        37 | 39 => crate::kernel32::TRUE,
        _ => crate::kernel32::fail(12009, crate::kernel32::FALSE), // ERROR_INTERNET_INVALID_OPTION
    }
}

/// Closes a session, connection or request (winhttp.rs).
extern "win64" fn InternetCloseHandle(h: u64) -> crate::kernel32::Bool {
    if crate::winhttp::close(h) {
        crate::kernel32::TRUE
    } else {
        crate::kernel32::fail(ERROR_INVALID_HANDLE, crate::kernel32::FALSE)
    }
}

/// winrun's wininet keeps no URL cache: every lookup finds no entry.
#[allow(clippy::too_many_arguments)]
extern "win64" fn GetUrlCacheEntryInfoExW(
    url: *const u16,
    _info: *mut u8,
    _size: *mut u32,
    _redirect: *mut u16,
    _redirect_size: *mut u32,
    _reserved: u64,
    _flags: u32,
) -> i32 {
    if url.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    fail(ERROR_FILE_NOT_FOUND, 0)
}

pub fn wininet_exports() -> Vec<(&'static str, u64)> {
    let mut e = crate::winhttp::wininet_exports();
    e.extend(export_table![
        GetUrlCacheEntryInfoExW,
        InternetGetConnectedState,
        InternetGetConnectedStateExW,
        InternetGetConnectedStateExA,
        InternetCheckConnectionW,
        InternetAttemptConnect,
        InternetQueryOptionW,
        InternetSetOptionW,
        InternetCloseHandle,
    ]);
    e
}

// ---- wintrust -----------------------------------------------------------------------

// WINTRUST_DATA and WINTRUST_FILE_INFO field offsets, x86-64.
const WTD_UNION_CHOICE: usize = 32;
const WTD_FILE_INFO: usize = 40;
const WTD_STATE_ACTION: usize = 48;
const WTD_STATE_DATA: usize = 56;
const WTD_MIN_CB: u32 = 64;
const WTFI_PATH: usize = 8;
const WTFI_MIN_CB: u32 = 24;

const WTD_STATEACTION_VERIFY: u32 = 1;
const WTD_STATEACTION_CLOSE: u32 = 2;
const WTD_CHOICE_FILE: u32 = 1;

/// WINTRUST_ACTION_GENERIC_VERIFY_V2, the only action FerNT implements.
const WINTRUST_ACTION_GENERIC_VERIFY_V2: [u8; 16] =
    [0x6b, 0xc5, 0xaa, 0x00, 0x44, 0xcd, 0xd0, 0x11, 0x8c, 0xc2, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee];

const TRUST_E_SUBJECT_FORM_UNKNOWN: u32 = 0x800b_0003;
const TRUST_E_NOSIGNATURE: u32 = 0x800b_0100;
const TRUST_E_BAD_DIGEST: u32 = 0x8009_6010;
const HRESULT_FILE_NOT_FOUND: u32 = 0x8007_0002;

/// sizeof(CRYPT_PROVIDER_DATA); callers read csSigners at offset 120.
const PROVIDER_DATA_SIZE: usize = 224;
/// A PKCS#7 blob in a certificate table is a few tens of kilobytes.
const SIGNATURE_MAX: u64 = 4 << 20;

/// Live CRYPT_PROVIDER_DATA blocks, keyed by the handle returned to callers.
static PROVIDER_STATES: Mutex<Vec<u64>> = Mutex::new(Vec::new());

enum PeSignature {
    /// No Authenticode signature, or the file is not a PE image.
    None,
    /// A certificate table or PKCS#7 signature that cannot be decoded.
    Malformed,
    Signed,
}

fn read_at(f: &mut os_std::fs::File, at: u64, buf: &mut [u8]) -> bool {
    f.seek(SeekFrom::Start(at)).is_ok() && f.read_exact(buf).is_ok()
}

/// Finds and decodes the PKCS#7 signature in the image's certificate table
/// (data directory 4). The file is read in place: only the headers and the
/// signature blob, never the whole image.
fn pe_signature(f: &mut os_std::fs::File) -> PeSignature {
    let mut dos = [0u8; 64];
    if !read_at(f, 0, &mut dos) || &dos[..2] != b"MZ" {
        return PeSignature::None;
    }
    let e_lfanew = u32::from_le_bytes([dos[0x3c], dos[0x3d], dos[0x3e], dos[0x3f]]) as u64;
    let mut coff = [0u8; 24];
    if !read_at(f, e_lfanew, &mut coff) || &coff[..4] != b"PE\0\0" {
        return PeSignature::None;
    }
    let opt_size = u16::from_le_bytes([coff[20], coff[21]]) as u64;
    let opt = e_lfanew + 24;
    let mut magic = [0u8; 2];
    if !read_at(f, opt, &mut magic) {
        return PeSignature::None;
    }
    let dirs = match u16::from_le_bytes(magic) {
        0x10b => 96,  // PE32
        0x20b => 112, // PE32+
        _ => return PeSignature::None,
    };
    let mut directory = [0u8; 8];
    if opt_size < dirs + 5 * 8 || !read_at(f, opt + dirs + 4 * 8, &mut directory) {
        return PeSignature::None;
    }
    let offset = u32::from_le_bytes([directory[0], directory[1], directory[2], directory[3]]) as u64;
    let size = u32::from_le_bytes([directory[4], directory[5], directory[6], directory[7]]) as u64;
    if size == 0 {
        return PeSignature::None;
    }
    let Ok(meta) = f.metadata() else { return PeSignature::None };
    if offset.checked_add(size).is_none_or(|end| end > meta.len() || offset < opt + opt_size || size < 8) {
        return PeSignature::Malformed;
    }
    let mut at = 0;
    while at + 8 <= size {
        let mut header = [0u8; 8];
        if !read_at(f, offset + at, &mut header) {
            return PeSignature::Malformed;
        }
        let len = u32::from_le_bytes([header[0], header[1], header[2], header[3]]) as u64;
        let kind = u16::from_le_bytes([header[6], header[7]]);
        if len < 8 || at + len > size || len > SIGNATURE_MAX {
            return PeSignature::Malformed;
        }
        if kind == 2 {
            // WIN_CERT_TYPE_PKCS_SIGNED_DATA
            let mut der = alloc::vec![0u8; (len - 8) as usize];
            if !read_at(f, offset + at + 8, &mut der) {
                return PeSignature::Malformed;
            }
            return if crate::crypt32::authenticode_has_signer(&der) {
                PeSignature::Signed
            } else {
                PeSignature::Malformed
            };
        }
        at += (len + 7) & !7;
    }
    PeSignature::None
}

/// Checks the WINTRUST_DATA of a WTD_STATEACTION_VERIFY call and, when the
/// file carries a decodable Authenticode signature, records provider state.
/// FerNT has no trust store: the signature's chain and digest are not
/// evaluated, so this is a structural check, not a trust decision.
fn verify_authenticode(wtd: *mut u8) -> Result<(), u32> {
    let choice = unsafe { teb::get::<u32>(wtd as u64, WTD_UNION_CHOICE) };
    if choice != WTD_CHOICE_FILE {
        return Err(TRUST_E_SUBJECT_FORM_UNKNOWN);
    }
    let info = unsafe { teb::get::<u64>(wtd as u64, WTD_FILE_INFO) };
    if info == 0 || unsafe { teb::get::<u32>(info, 0) } < WTFI_MIN_CB {
        return Err(E_INVALIDARG);
    }
    let path_ptr = unsafe { teb::get::<u64>(info, WTFI_PATH) };
    let Some(win) = (unsafe { path::wide_to_string(path_ptr as *const u16) }) else {
        return Err(E_INVALIDARG);
    };
    let Ok(os) = path::to_fernt(&win, &crate::kernel32::cwd_win()) else {
        return Err(HRESULT_FILE_NOT_FOUND);
    };
    let Ok(mut file) = os_std::fs::File::open(&os) else {
        return Err(HRESULT_FILE_NOT_FOUND);
    };
    match pe_signature(&mut file) {
        PeSignature::Signed => {
            provider_state(wtd);
            Ok(())
        }
        PeSignature::None => Err(TRUST_E_NOSIGNATURE),
        PeSignature::Malformed => Err(TRUST_E_BAD_DIGEST),
    }
}

/// Allocates and registers the zeroed CRYPT_PROVIDER_DATA handed back as
/// hWVTStateData. csSigners stays 0, so callers skip chain processing but
/// still close the state afterwards.
fn provider_state(wtd: *mut u8) {
    let block = Box::into_raw(Box::new([0u8; PROVIDER_DATA_SIZE]));
    let at = block as u64;
    // SAFETY: `block` is a live PROVIDER_DATA_SIZE-byte allocation and
    // `wtd` points at a writable WINTRUST_DATA (cbStruct was checked).
    unsafe {
        teb::put::<u32>(at, 0, PROVIDER_DATA_SIZE as u32);
        teb::put::<u64>(at, 8, wtd as u64); // pWintrustData
        teb::put::<u64>(wtd as u64, WTD_STATE_DATA, at);
    }
    PROVIDER_STATES.lock().unwrap().push(at);
}

extern "win64" fn WinVerifyTrust(_hwnd: u64, action: *const u8, data: *mut u8) -> i32 {
    if action.is_null() || data.is_null() {
        return E_INVALIDARG as i32;
    }
    // SAFETY: per the API contract `action` is a GUID and `data` a
    // WINTRUST_DATA; their cbStruct fields are checked below.
    let act = unsafe { teb::get::<[u8; 16]>(action as u64, 0) };
    if act != WINTRUST_ACTION_GENERIC_VERIFY_V2 {
        return TRUST_E_SUBJECT_FORM_UNKNOWN as i32;
    }
    if unsafe { teb::get::<u32>(data as u64, 0) } < WTD_MIN_CB {
        return E_INVALIDARG as i32;
    }
    let state_action = unsafe { teb::get::<u32>(data as u64, WTD_STATE_ACTION) };
    let state = unsafe { teb::get::<u64>(data as u64, WTD_STATE_DATA) };
    match state_action {
        WTD_STATEACTION_CLOSE => {
            if state != 0 {
                let mut states = PROVIDER_STATES.lock().unwrap();
                let Some(i) = states.iter().position(|&s| s == state) else {
                    return E_INVALIDARG as i32;
                };
                states.remove(i);
                drop(states);
                // SAFETY: only blocks allocated by provider_state are registered.
                drop(unsafe { Box::from_raw(state as *mut [u8; PROVIDER_DATA_SIZE]) });
                // SAFETY: the state field was writable for the VERIFY call.
                unsafe { teb::put::<u64>(data as u64, WTD_STATE_DATA, 0) };
            }
            0
        }
        WTD_STATEACTION_VERIFY => {
            if state != 0 && PROVIDER_STATES.lock().unwrap().contains(&state) {
                return 0; // an already verified state is reused as on Windows
            }
            match verify_authenticode(data) {
                Ok(()) => 0,
                Err(e) => e as i32,
            }
        }
        _ => E_INVALIDARG as i32,
    }
}

extern "win64" fn WTHelperProvDataFromStateData(state: u64) -> *mut u8 {
    if state == 0 || !PROVIDER_STATES.lock().unwrap().contains(&state) {
        return core::ptr::null_mut();
    }
    state as *mut u8
}

// CRYPT_PROVIDER_DATA: csSigners at 120, pasSigners at 128.
const CPD_SIGNER_COUNT: usize = 120;
const CPD_SIGNERS: usize = 128;
// CRYPT_PROVIDER_SGNR (64 bytes): csCertChain at 12, pasCertChain at 16,
// csCounterSigners at 44, pasCounterSigners at 48.
const SGNR_SIZE: u64 = 64;

/// Signer `index` (or its counter-signer `counter`) of verified provider
/// data. A state FerNT made has no signers, so this finds none there.
extern "win64" fn WTHelperGetProvSignerFromChain(data: u64, index: u32, counter_signer: i32, counter: u32) -> u64 {
    if data == 0 || !PROVIDER_STATES.lock().unwrap().contains(&data) {
        return 0;
    }
    // SAFETY: a CRYPT_PROVIDER_DATA made by provider_state, and the signer
    // array its counts describe.
    unsafe {
        if index >= teb::get::<u32>(data, CPD_SIGNER_COUNT) {
            return 0;
        }
        let signer = teb::get::<u64>(data, CPD_SIGNERS) + index as u64 * SGNR_SIZE;
        if counter_signer == 0 {
            return signer;
        }
        if counter >= teb::get::<u32>(signer, 44) {
            return 0;
        }
        teb::get::<u64>(signer, 48) + counter as u64 * SGNR_SIZE
    }
}

/// Certificate `index` of a signer's chain (CRYPT_PROVIDER_CERT entries,
/// each as large as its cbStruct says).
extern "win64" fn WTHelperGetProvCertFromChain(signer: u64, index: u32) -> u64 {
    if signer == 0 {
        return 0;
    }
    // SAFETY: the caller's CRYPT_PROVIDER_SGNR and its certificate array.
    unsafe {
        if index >= teb::get::<u32>(signer, 12) {
            return 0;
        }
        let certs = teb::get::<u64>(signer, 16);
        certs + index as u64 * teb::get::<u32>(certs, 0) as u64
    }
}

// ---- catalog administration ------------------------------------------------------------
//
// FerNT installs no security catalogs, so no file hash is ever found in
// one: catalog contexts exist and hashes are computed, but enumeration
// finds nothing and there is never catalog info to read.

const ERROR_NOT_FOUND: u32 = 1168;
const ERROR_READ_FAULT: u32 = 30;

/// Catalog admin contexts handed out, by handle.
static CAT_ADMINS: Mutex<Vec<u64>> = Mutex::new(Vec::new());
static NEXT_CAT_ADMIN: AtomicU64 = AtomicU64::new(0x5ca0_0010);

extern "win64" fn CryptCATAdminAcquireContext(out: *mut u64, _subsystem: *const u8, flags: u32) -> i32 {
    if out.is_null() || flags != 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let h = NEXT_CAT_ADMIN.fetch_add(0x10, Ordering::Relaxed);
    CAT_ADMINS.lock().unwrap().push(h);
    // SAFETY: the caller's out pointer.
    unsafe { *out = h };
    1
}

extern "win64" fn CryptCATAdminReleaseContext(h: u64, _flags: u32) -> i32 {
    let mut admins = CAT_ADMINS.lock().unwrap();
    match admins.iter().position(|&a| a == h) {
        Some(i) => {
            admins.remove(i);
            1
        }
        None => fail(ERROR_INVALID_PARAMETER, 0),
    }
}

/// The SHA-1 a catalog lists a file by: the Authenticode digest of a PE
/// image (everything but the checksum, the certificate table entry and
/// the certificate table), the plain digest of any other file.
fn catalog_hash(f: &mut os_std::fs::File) -> Option<[u8; 20]> {
    use sha1::Digest as _;
    let len = f.metadata().ok()?.len();
    // Ranges of the file to leave out.
    let mut skip: Vec<(u64, u64)> = Vec::new();
    let mut dos = [0u8; 64];
    if read_at(f, 0, &mut dos) && &dos[..2] == b"MZ" {
        let pe = u32::from_le_bytes([dos[0x3c], dos[0x3d], dos[0x3e], dos[0x3f]]) as u64;
        let mut head = [0u8; 26];
        if read_at(f, pe, &mut head) && &head[..4] == b"PE\0\0" {
            let opt = pe + 24;
            let dirs = match u16::from_le_bytes([head[24], head[25]]) {
                0x10b => Some(96),
                0x20b => Some(112),
                _ => None,
            };
            if let Some(dirs) = dirs {
                let cert_entry = opt + dirs + 4 * 8;
                let mut d = [0u8; 8];
                skip.push((opt + 64, 4));
                skip.push((cert_entry, 8));
                if read_at(f, cert_entry, &mut d) {
                    let (at, size) = (
                        u32::from_le_bytes([d[0], d[1], d[2], d[3]]) as u64,
                        u32::from_le_bytes([d[4], d[5], d[6], d[7]]) as u64,
                    );
                    if size != 0 && at.checked_add(size).is_some_and(|e| e <= len) {
                        skip.push((at, size));
                    }
                }
            }
        }
    }
    skip.sort_unstable();
    let mut h = sha1::Sha1::new();
    let mut buf = alloc::vec![0u8; 64 * 1024];
    let mut at = 0u64;
    let mut ranges = skip.into_iter().peekable();
    while at < len {
        let mut end = len;
        if let Some(&(s, n)) = ranges.peek() {
            if at >= s {
                at = at.max(s + n);
                ranges.next();
                continue;
            }
            end = end.min(s);
        }
        let n = ((end - at) as usize).min(buf.len());
        if !read_at(f, at, &mut buf[..n]) {
            return None;
        }
        h.update(&buf[..n]);
        at += n as u64;
    }
    Some(h.finalize().into())
}

extern "win64" fn CryptCATAdminCalcHashFromFileHandle(file: u64, size: *mut u32, hash: *mut u8, flags: u32) -> i32 {
    if size.is_null() || flags != 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: the caller's in/out size.
    if hash.is_null() || unsafe { *size } < 20 {
        unsafe { *size = 20 };
        return fail(ERROR_INSUFFICIENT_BUFFER, 0);
    }
    let f = match crate::objects::file(file) {
        Ok(f) if !f.path.is_empty() && !f.is_dir => f,
        Ok(_) => return fail(ERROR_INVALID_PARAMETER, 0),
        Err(e) => return fail(e, 0),
    };
    let Ok(mut file) = os_std::fs::File::open(&f.path) else { return fail(ERROR_INVALID_HANDLE, 0) };
    let Some(digest) = catalog_hash(&mut file) else { return fail(ERROR_READ_FAULT, 0) };
    // SAFETY: the caller's buffer of at least 20 bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(digest.as_ptr(), hash, 20);
        *size = 20;
    }
    1
}

extern "win64" fn CryptCATAdminEnumCatalogFromHash(
    admin: u64,
    hash: *const u8,
    len: u32,
    _flags: u32,
    _prev: *mut u64,
) -> u64 {
    if !CAT_ADMINS.lock().unwrap().contains(&admin) || hash.is_null() || len == 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    fail(ERROR_NOT_FOUND, 0)
}

/// No catalog info is ever handed out, so none can be released or read.
extern "win64" fn CryptCATAdminReleaseCatalogContext(_admin: u64, _info: u64, _flags: u32) -> i32 {
    fail(ERROR_INVALID_PARAMETER, 0)
}

extern "win64" fn CryptCATCatalogInfoFromContext(_info: u64, _out: *mut u8, _flags: u32) -> i32 {
    fail(ERROR_INVALID_PARAMETER, 0)
}

pub fn wintrust_exports() -> Vec<(&'static str, u64)> {
    export_table![
        WinVerifyTrust,
        WTHelperProvDataFromStateData,
        WTHelperGetProvSignerFromChain,
        WTHelperGetProvCertFromChain,
        CryptCATAdminAcquireContext,
        CryptCATAdminReleaseContext,
        CryptCATAdminCalcHashFromFileHandle,
        CryptCATAdminEnumCatalogFromHash,
        CryptCATAdminReleaseCatalogContext,
        CryptCATCatalogInfoFromContext,
    ]
}

// ---- avrt ----------------------------------------------------------------------------

/// Pseudo handle for a thread's multimedia class registration.
const AVRT_HANDLE: u64 = 0xA7A7;

/// avrt.dll (MMCSS). Windows always has it, and audio code (cubeb's WASAPI
/// backend) calls it from its audio thread; without it a function pointer
/// stayed null there. FerNT has no multimedia scheduling classes, so
/// registering succeeds without changing the thread's priority.
pub fn avrt_exports() -> Vec<(&'static str, u64)> {
    export_table![
        AvSetMmThreadCharacteristicsW,
        AvSetMmThreadCharacteristicsA,
        AvSetMmMaxThreadCharacteristicsW,
        AvSetMmMaxThreadCharacteristicsA,
        AvRevertMmThreadCharacteristics,
        AvSetMmThreadPriority,
    ]
}

/// MMCSS task names that ask for audio-grade scheduling; others ("Games",
/// "Capture", ...) get above-normal priority.
fn avrt_level(task: &str) -> u64 {
    match task.to_ascii_lowercase().as_str() {
        "pro audio" | "audio" | "playback" | "window manager" => fernt_abi::priority::REALTIME,
        _ => fernt_abi::priority::ABOVE_NORMAL,
    }
}

fn avrt_register(task: Option<String>, task_index: *mut u32) -> u64 {
    let level = task.as_deref().map_or(fernt_abi::priority::ABOVE_NORMAL, avrt_level);
    let _ = os_sys::thread_priority(0, level);
    if !task_index.is_null() {
        // SAFETY: the caller's task index out parameter.
        unsafe { *task_index = 1 };
    }
    AVRT_HANDLE
}

extern "win64" fn AvSetMmThreadCharacteristicsW(task: *const u16, task_index: *mut u32) -> u64 {
    avrt_register(unsafe { path::wide_to_string(task) }, task_index)
}

extern "win64" fn AvSetMmThreadCharacteristicsA(task: *const u8, task_index: *mut u32) -> u64 {
    avrt_register(unsafe { path::ansi_to_string(task) }, task_index)
}

extern "win64" fn AvSetMmMaxThreadCharacteristicsW(
    first: *const u16,
    _second: *const u16,
    task_index: *mut u32,
) -> u64 {
    avrt_register(unsafe { path::wide_to_string(first) }, task_index)
}

extern "win64" fn AvSetMmMaxThreadCharacteristicsA(first: *const u8, _second: *const u8, task_index: *mut u32) -> u64 {
    avrt_register(unsafe { path::ansi_to_string(first) }, task_index)
}

extern "win64" fn AvRevertMmThreadCharacteristics(handle: u64) -> i32 {
    if handle == AVRT_HANDLE {
        let _ = os_sys::thread_priority(0, fernt_abi::priority::NORMAL);
        1
    } else {
        fail(ERROR_INVALID_HANDLE, 0)
    }
}

extern "win64" fn AvSetMmThreadPriority(handle: u64, _priority: i32) -> i32 {
    if handle == AVRT_HANDLE {
        1
    } else {
        fail(ERROR_INVALID_HANDLE, 0)
    }
}
