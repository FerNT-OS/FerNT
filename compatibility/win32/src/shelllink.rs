//! Shell links: `IShellLink` and `IPersistFile` of `CLSID_ShellLink`.
//!
//! Installers make their Start Menu and desktop icons with this object
//! (NSIS `CreateShortCut`): create it, set the target path, arguments,
//! working directory, description and icon, then `IPersistFile::Save` a
//! `.lnk` file. The file is a real Shell Link (MS-SHLLINK): the shell of
//! FerNT reads the target back to list the program and to show its icon on
//! the desktop.
//!
//! One heap block holds both interfaces: slot 0 is the `IShellLinkW` vtable
//! pointer, slot 8 the `IPersistFile` one (its interface pointer is the block
//! plus 8). The state lives in a table keyed by the block, so a 32-bit
//! caller only ever sees two pointers. For a PE32 program the vtables hold
//! bridge gates (`wow64::import_active`), four bytes per entry.

use crate::{kernel32, path, wow64};
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use os_std::sync::Mutex;

const S_OK: u32 = 0;
const S_FALSE: u32 = 1;
const E_NOTIMPL: u32 = 0x8000_4001;
const E_NOINTERFACE: u32 = 0x8000_4002;
const E_POINTER: u32 = 0x8000_4003;
const E_FAIL: u32 = 0x8000_4005;
const E_OUTOFMEMORY: u32 = 0x8007_000E;
const E_INVALIDARG: u32 = 0x8007_0057;
const HRESULT_FILE_NOT_FOUND: u32 = 0x8007_0002;

/// {00021401-0000-0000-C000-000000000046}
pub(crate) const CLSID_SHELLLINK: [u8; 16] = [0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46];
const IID_IUNKNOWN: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46];
/// {000214F9-0000-0000-C000-000000000046}
const IID_ISHELLLINKW: [u8; 16] = [0xF9, 0x14, 0x02, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46];
/// {0000010B-0000-0000-C000-000000000046}
const IID_IPERSISTFILE: [u8; 16] = [0x0B, 0x01, 0, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46];
/// {0000010C-0000-0000-C000-000000000046}
const IID_IPERSIST: [u8; 16] = [0x0C, 0x01, 0, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46];

/// What a shell link says (the fields `IShellLinkW` sets and gets).
#[derive(Default)]
struct Link {
    /// Windows path of the target.
    path: String,
    description: String,
    relative_path: String,
    arguments: String,
    working_dir: String,
    icon: String,
    icon_index: i32,
    show: i32,
    hotkey: u16,
    /// FILE_ATTRIBUTE_* of the target; 0 keeps FILE_ATTRIBUTE_ARCHIVE.
    attributes: u32,
    /// The file last saved or loaded (Windows path).
    file: String,
    refs: u32,
}

static LINKS: Mutex<BTreeMap<u64, Link>> = Mutex::new(BTreeMap::new());
/// The two vtables, built on first use: (IShellLinkW, IPersistFile).
static TABLES: Mutex<Option<(u64, u64)>> = Mutex::new(None);

fn with_link<R>(object: u64, f: impl FnOnce(&mut Link) -> R) -> Option<R> {
    LINKS.lock().unwrap().get_mut(&object).map(f)
}

/// The object an `IPersistFile` pointer belongs to.
fn of_file(this: u64) -> u64 {
    this.wrapping_sub(8)
}

/// A vtable of `entries`: host functions for a 64-bit program, bridge gates
/// for a 32-bit one.
fn build_table(entries: &[(&str, u64)]) -> Option<u64> {
    if wow64::is_active() {
        let mut gates: Vec<u32> = Vec::with_capacity(entries.len());
        for (name, host) in entries {
            gates.push(wow64::import_active(name, *host)?);
        }
        Some(Box::leak(gates.into_boxed_slice()).as_ptr() as u64)
    } else {
        let table: Vec<u64> = entries.iter().map(|(_, host)| *host).collect();
        Some(Box::leak(table.into_boxed_slice()).as_ptr() as u64)
    }
}

macro_rules! entry {
    ($f:ident) => {
        (stringify!($f), $f as *const () as u64)
    };
}

fn tables() -> Option<(u64, u64)> {
    let mut slot = TABLES.lock().unwrap();
    if slot.is_none() {
        let link = build_table(&[
            entry!(ShellLinkW_QueryInterface),
            entry!(ShellLinkW_AddRef),
            entry!(ShellLinkW_Release),
            entry!(ShellLinkW_GetPath),
            entry!(ShellLinkW_GetIDList),
            entry!(ShellLinkW_SetIDList),
            entry!(ShellLinkW_GetDescription),
            entry!(ShellLinkW_SetDescription),
            entry!(ShellLinkW_GetWorkingDirectory),
            entry!(ShellLinkW_SetWorkingDirectory),
            entry!(ShellLinkW_GetArguments),
            entry!(ShellLinkW_SetArguments),
            entry!(ShellLinkW_GetHotkey),
            entry!(ShellLinkW_SetHotkey),
            entry!(ShellLinkW_GetShowCmd),
            entry!(ShellLinkW_SetShowCmd),
            entry!(ShellLinkW_GetIconLocation),
            entry!(ShellLinkW_SetIconLocation),
            entry!(ShellLinkW_SetRelativePath),
            entry!(ShellLinkW_Resolve),
            entry!(ShellLinkW_SetPath),
        ])?;
        let file = build_table(&[
            entry!(PersistFile_QueryInterface),
            entry!(PersistFile_AddRef),
            entry!(PersistFile_Release),
            entry!(PersistFile_GetClassID),
            entry!(PersistFile_IsDirty),
            entry!(PersistFile_Load),
            entry!(PersistFile_Save),
            entry!(PersistFile_SaveCompleted),
            entry!(PersistFile_GetCurFile),
        ])?;
        *slot = Some((link, file));
    }
    *slot
}

/// `CoCreateInstance(CLSID_ShellLink, ..., iid, out)`.
///
/// # Safety
/// `iid` points at a GUID and `out` at a pointer-sized slot.
pub(crate) unsafe fn create(iid: *const u8, out: *mut u64) -> u32 {
    let Some((link_table, file_table)) = tables() else { return E_FAIL };
    let Some(object) = kernel32::heap_alloc(32, true) else { return E_OUTOFMEMORY };
    // SAFETY: a fresh 32-byte block; slot 0 and slot 8 are the vtable pointers.
    unsafe {
        *(object as *mut u64) = link_table;
        *((object + 8) as *mut u64) = file_table;
    }
    LINKS.lock().unwrap().insert(object, Link { show: 1, attributes: 0x20, refs: 1, ..Link::default() });
    let hr = query(object, iid, out);
    release(object); // the caller's reference is the one query() added
    hr
}

fn query(object: u64, riid: *const u8, out: *mut u64) -> u32 {
    if out.is_null() || riid.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's IID.
    let iid: [u8; 16] = unsafe { *(riid as *const [u8; 16]) };
    let interface = if iid == IID_IUNKNOWN || iid == IID_ISHELLLINKW {
        object
    } else if iid == IID_IPERSISTFILE || iid == IID_IPERSIST {
        object + 8
    } else {
        // SAFETY: the caller's out pointer.
        unsafe { *out = 0 };
        return E_NOINTERFACE;
    };
    with_link(object, |l| l.refs += 1);
    // SAFETY: the caller's out pointer.
    unsafe { *out = interface };
    S_OK
}

fn add_ref(object: u64) -> u32 {
    with_link(object, |l| {
        l.refs += 1;
        l.refs
    })
    .unwrap_or(0)
}

fn release(object: u64) -> u32 {
    let left = with_link(object, |l| {
        l.refs = l.refs.saturating_sub(1);
        l.refs
    })
    .unwrap_or(0);
    if left == 0 && LINKS.lock().unwrap().remove(&object).is_some() {
        kernel32::heap_free(object);
    }
    left
}

/// Copies `text` into the caller's buffer of `cch` UTF-16 units, cut and
/// terminated if it does not fit.
fn put_wide(dst: *mut u16, cch: i32, text: &str) -> u32 {
    if dst.is_null() || cch <= 0 {
        return E_INVALIDARG;
    }
    let units: Vec<u16> = text.encode_utf16().collect();
    let n = units.len().min(cch as usize - 1);
    // SAFETY: the caller's buffer of `cch` units.
    unsafe {
        core::ptr::copy_nonoverlapping(units.as_ptr(), dst, n);
        *dst.add(n) = 0;
    }
    S_OK
}

fn read_wide(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    // SAFETY: a NUL-terminated string.
    unsafe { path::wide_to_string(p) }.unwrap_or_default()
}

fn text_getter(object: u64, buf: *mut u16, cch: i32, field: impl FnOnce(&Link) -> String) -> u32 {
    match with_link(object, |l| field(l)) {
        Some(text) => put_wide(buf, cch, &text),
        None => E_FAIL,
    }
}

fn text_setter(object: u64, text: *const u16, set: impl FnOnce(&mut Link, String)) -> u32 {
    let text = read_wide(text);
    match with_link(object, |l| set(l, text)) {
        Some(()) => S_OK,
        None => E_FAIL,
    }
}

// ---- IShellLinkW ------------------------------------------------------------------------

#[allow(non_snake_case)]
extern "win64" fn ShellLinkW_QueryInterface(this: u64, riid: *const u8, out: *mut u64) -> u32 {
    query(this, riid, out)
}
#[allow(non_snake_case)]
extern "win64" fn ShellLinkW_AddRef(this: u64) -> u32 {
    add_ref(this)
}
#[allow(non_snake_case)]
extern "win64" fn ShellLinkW_Release(this: u64) -> u32 {
    release(this)
}
#[allow(non_snake_case)]
extern "win64" fn ShellLinkW_GetPath(this: u64, buf: *mut u16, cch: i32, find: *mut u8, _flags: u32) -> u32 {
    if !find.is_null() {
        // SAFETY: a WIN32_FIND_DATAW (592 bytes, the same for 32 and 64 bits).
        unsafe { core::ptr::write_bytes(find, 0, 592) };
    }
    text_getter(this, buf, cch, |l| l.path.clone())
}
#[allow(non_snake_case)]
extern "win64" fn ShellLinkW_GetIDList(_this: u64, pidl: *mut u64) -> u32 {
    if !pidl.is_null() {
        // SAFETY: the caller's out pointer.
        unsafe { *pidl = 0 };
    }
    S_FALSE // no item ID list: the link names its target by path
}
#[allow(non_snake_case)]
extern "win64" fn ShellLinkW_SetIDList(_this: u64, _pidl: *const u8) -> u32 {
    E_NOTIMPL
}
#[allow(non_snake_case)]
extern "win64" fn ShellLinkW_GetDescription(this: u64, buf: *mut u16, cch: i32) -> u32 {
    text_getter(this, buf, cch, |l| l.description.clone())
}
#[allow(non_snake_case)]
extern "win64" fn ShellLinkW_SetDescription(this: u64, text: *const u16) -> u32 {
    text_setter(this, text, |l, t| l.description = t)
}
#[allow(non_snake_case)]
extern "win64" fn ShellLinkW_GetWorkingDirectory(this: u64, buf: *mut u16, cch: i32) -> u32 {
    text_getter(this, buf, cch, |l| l.working_dir.clone())
}
#[allow(non_snake_case)]
extern "win64" fn ShellLinkW_SetWorkingDirectory(this: u64, text: *const u16) -> u32 {
    text_setter(this, text, |l, t| l.working_dir = t)
}
#[allow(non_snake_case)]
extern "win64" fn ShellLinkW_GetArguments(this: u64, buf: *mut u16, cch: i32) -> u32 {
    text_getter(this, buf, cch, |l| l.arguments.clone())
}
#[allow(non_snake_case)]
extern "win64" fn ShellLinkW_SetArguments(this: u64, text: *const u16) -> u32 {
    text_setter(this, text, |l, t| l.arguments = t)
}
#[allow(non_snake_case)]
extern "win64" fn ShellLinkW_GetHotkey(this: u64, out: *mut u16) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    match with_link(this, |l| l.hotkey) {
        Some(key) => {
            // SAFETY: the caller's WORD.
            unsafe { *out = key };
            S_OK
        }
        None => E_FAIL,
    }
}
#[allow(non_snake_case)]
extern "win64" fn ShellLinkW_SetHotkey(this: u64, key: u32) -> u32 {
    with_link(this, |l| l.hotkey = key as u16).map_or(E_FAIL, |_| S_OK)
}
#[allow(non_snake_case)]
extern "win64" fn ShellLinkW_GetShowCmd(this: u64, out: *mut i32) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    match with_link(this, |l| l.show) {
        Some(show) => {
            // SAFETY: the caller's int.
            unsafe { *out = show };
            S_OK
        }
        None => E_FAIL,
    }
}
#[allow(non_snake_case)]
extern "win64" fn ShellLinkW_SetShowCmd(this: u64, show: i32) -> u32 {
    with_link(this, |l| l.show = show).map_or(E_FAIL, |_| S_OK)
}
#[allow(non_snake_case)]
extern "win64" fn ShellLinkW_GetIconLocation(this: u64, buf: *mut u16, cch: i32, index: *mut i32) -> u32 {
    if index.is_null() {
        return E_POINTER;
    }
    let Some(i) = with_link(this, |l| l.icon_index) else { return E_FAIL };
    // SAFETY: the caller's int.
    unsafe { *index = i };
    text_getter(this, buf, cch, |l| l.icon.clone())
}
#[allow(non_snake_case)]
extern "win64" fn ShellLinkW_SetIconLocation(this: u64, text: *const u16, index: i32) -> u32 {
    let text = read_wide(text);
    with_link(this, |l| {
        l.icon = text;
        l.icon_index = index;
    })
    .map_or(E_FAIL, |_| S_OK)
}
#[allow(non_snake_case)]
extern "win64" fn ShellLinkW_SetRelativePath(this: u64, text: *const u16, _reserved: u32) -> u32 {
    if text.is_null() {
        return E_INVALIDARG;
    }
    text_setter(this, text, |l, t| l.relative_path = t)
}
#[allow(non_snake_case)]
extern "win64" fn ShellLinkW_Resolve(_this: u64, _hwnd: u64, _flags: u32) -> u32 {
    S_OK // a path target is already resolved
}
#[allow(non_snake_case)]
extern "win64" fn ShellLinkW_SetPath(this: u64, text: *const u16) -> u32 {
    if text.is_null() {
        return E_INVALIDARG;
    }
    text_setter(this, text, |l, t| l.path = t)
}

// ---- IPersistFile -----------------------------------------------------------------------

#[allow(non_snake_case)]
extern "win64" fn PersistFile_QueryInterface(this: u64, riid: *const u8, out: *mut u64) -> u32 {
    query(of_file(this), riid, out)
}
#[allow(non_snake_case)]
extern "win64" fn PersistFile_AddRef(this: u64) -> u32 {
    add_ref(of_file(this))
}
#[allow(non_snake_case)]
extern "win64" fn PersistFile_Release(this: u64) -> u32 {
    release(of_file(this))
}
#[allow(non_snake_case)]
extern "win64" fn PersistFile_GetClassID(_this: u64, out: *mut u8) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's CLSID.
    unsafe { core::ptr::copy_nonoverlapping(CLSID_SHELLLINK.as_ptr(), out, 16) };
    S_OK
}
#[allow(non_snake_case)]
extern "win64" fn PersistFile_IsDirty(_this: u64) -> u32 {
    S_FALSE
}
#[allow(non_snake_case)]
extern "win64" fn PersistFile_Load(this: u64, file: *const u16, _mode: u32) -> u32 {
    let win = read_wide(file);
    let Ok(fernt) = path::to_fernt(&win, &kernel32::cwd_win()) else { return HRESULT_FILE_NOT_FOUND };
    let Ok(data) = os_std::fs::read(&fernt) else { return HRESULT_FILE_NOT_FOUND };
    let Some(mut link) = parse(&data) else { return E_FAIL };
    link.file = win;
    with_link(of_file(this), |l| {
        link.refs = l.refs;
        *l = link;
    })
    .map_or(E_FAIL, |_| S_OK)
}
#[allow(non_snake_case)]
extern "win64" fn PersistFile_Save(this: u64, file: *const u16, _remember: i32) -> u32 {
    let object = of_file(this);
    let Some((bytes, current)) = with_link(object, |l| (build(l), l.file.clone())) else { return E_FAIL };
    let win = if file.is_null() { current } else { read_wide(file) };
    if win.is_empty() {
        return E_INVALIDARG;
    }
    let Ok(fernt) = path::to_fernt(&win, &kernel32::cwd_win()) else { return E_FAIL };
    if let Some((dir, _)) = fernt.rsplit_once('/') {
        if !dir.is_empty() && os_std::fs::create_dir_all(dir).is_err() {
            return E_FAIL;
        }
    }
    if os_std::fs::write(&fernt, bytes).is_err() {
        return E_FAIL;
    }
    with_link(object, |l| l.file = win);
    S_OK
}
#[allow(non_snake_case)]
extern "win64" fn PersistFile_SaveCompleted(_this: u64, _file: *const u16) -> u32 {
    S_OK
}
#[allow(non_snake_case)]
extern "win64" fn PersistFile_GetCurFile(this: u64, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    let Some(file) = with_link(of_file(this), |l| l.file.clone()) else { return E_FAIL };
    let units: Vec<u16> = file.encode_utf16().chain(core::iter::once(0)).collect();
    let Some(block) = kernel32::heap_alloc(units.len() * 2, false) else { return E_OUTOFMEMORY };
    // SAFETY: a fresh block of the right size (CoTaskMemFree frees it).
    unsafe {
        core::ptr::copy_nonoverlapping(units.as_ptr(), block as *mut u16, units.len());
        *out = block;
    }
    if file.is_empty() {
        S_FALSE
    } else {
        S_OK
    }
}

// ---- the .lnk file ----------------------------------------------------------------------

/// The fields the shell reads from a Shell Link file.
pub(crate) struct LinkSummary {
    pub(crate) target: String,
    pub(crate) arguments: String,
    pub(crate) working_dir: String,
    pub(crate) icon: Option<(String, i32)>,
    pub(crate) icon_index: i32,
}

const HAS_LINK_INFO: u32 = 0x02;
const HAS_NAME: u32 = 0x04;
const HAS_RELATIVE_PATH: u32 = 0x08;
const HAS_WORKING_DIR: u32 = 0x10;
const HAS_ARGUMENTS: u32 = 0x20;
const HAS_ICON_LOCATION: u32 = 0x40;
const IS_UNICODE: u32 = 0x80;
const FORCE_NO_LINK_TRACK: u32 = 0x10_0000;

fn ansi_path(text: &str) -> Vec<u8> {
    // Match filekit's lnk.rs and scripts/gen-shortcuts.py: the ANSI path is
    // ASCII-only and the Unicode offsets carry the real path.
    text.as_bytes().iter().map(|&b| if b < 0x80 { b } else { b'?' }).collect()
}

fn wide_path(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(&[0, 0]);
    out
}

/// A Shell Link file: header, a LinkInfo block with ANSI and Unicode local
/// base paths, and the Unicode string data (name, relative path, working
/// directory, arguments, icon location), followed by the TerminalBlock.
fn build(l: &Link) -> Vec<u8> {
    let strings: [(u32, &str); 5] = [
        (HAS_NAME, &l.description),
        (HAS_RELATIVE_PATH, &l.relative_path),
        (HAS_WORKING_DIR, &l.working_dir),
        (HAS_ARGUMENTS, &l.arguments),
        (HAS_ICON_LOCATION, &l.icon),
    ];
    let mut flags = IS_UNICODE | FORCE_NO_LINK_TRACK;
    if !l.path.is_empty() {
        flags |= HAS_LINK_INFO;
    }
    for (bit, text) in strings {
        if !text.is_empty() {
            flags |= bit;
        }
    }
    let mut out = Vec::new();
    out.extend_from_slice(&0x4Cu32.to_le_bytes());
    out.extend_from_slice(&[
        0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
    ]);
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&if l.attributes == 0 { 0x20u32 } else { l.attributes }.to_le_bytes());
    out.extend_from_slice(&[0u8; 24]); // creation, access and write times
    out.extend_from_slice(&0u32.to_le_bytes()); // target size
    out.extend_from_slice(&l.icon_index.to_le_bytes());
    out.extend_from_slice(&(if l.show <= 0 { 1 } else { l.show } as u32).to_le_bytes());
    out.extend_from_slice(&l.hotkey.to_le_bytes());
    out.extend_from_slice(&[0u8; 10]); // reserved
    if flags & HAS_LINK_INFO != 0 {
        let mut ansi = ansi_path(&l.path);
        ansi.push(0);
        let wide = wide_path(&l.path);
        let mut volume = [0u8; 17];
        volume[0..4].copy_from_slice(&17u32.to_le_bytes()); // VolumeIDSize
        volume[4..8].copy_from_slice(&3u32.to_le_bytes()); // DRIVE_FIXED
        volume[8..12].copy_from_slice(&0x1234_5678u32.to_le_bytes()); // drive serial
        volume[12..16].copy_from_slice(&16u32.to_le_bytes()); // empty label at offset 16
        let header_size = 0x24u32;
        let vol_off = header_size as usize;
        let base_off = vol_off + volume.len();
        let common_off = base_off + ansi.len();
        let base_u_off = common_off + 1;
        let common_u_off = base_u_off + wide.len();
        let size = common_u_off + 2;
        out.extend_from_slice(&(size as u32).to_le_bytes());
        out.extend_from_slice(&header_size.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes()); // VolumeIDAndLocalBasePath
        out.extend_from_slice(&(vol_off as u32).to_le_bytes());
        out.extend_from_slice(&(base_off as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // CommonNetworkRelativeLinkOffset
        out.extend_from_slice(&(common_off as u32).to_le_bytes());
        out.extend_from_slice(&(base_u_off as u32).to_le_bytes());
        out.extend_from_slice(&(common_u_off as u32).to_le_bytes());
        out.extend_from_slice(&volume);
        out.extend_from_slice(&ansi);
        out.push(0); // empty ANSI CommonPathSuffix
        out.extend_from_slice(&wide);
        out.extend_from_slice(&[0, 0]); // empty Unicode CommonPathSuffix
    }
    for (_, text) in strings {
        if text.is_empty() {
            continue;
        }
        let units: Vec<u16> = text.encode_utf16().collect();
        out.extend_from_slice(&(units.len().min(0xFFFF) as u16).to_le_bytes());
        for unit in units.iter().take(0xFFFF) {
            out.extend_from_slice(&unit.to_le_bytes());
        }
    }
    out.extend_from_slice(&0u32.to_le_bytes()); // TerminalBlock
    out
}

fn read_ansi_at(data: &[u8], base: usize, offset: usize, end: usize) -> Option<String> {
    let start = base.checked_add(offset)?;
    if start >= end || end > data.len() {
        return None;
    }
    let bytes = data.get(start..end)?;
    let nul = bytes.iter().position(|&b| b == 0)?;
    Some(String::from_utf8_lossy(&bytes[..nul]).into_owned())
}

fn read_wide_at(data: &[u8], base: usize, offset: usize, end: usize) -> Option<String> {
    let start = base.checked_add(offset)?;
    if start >= end || end > data.len() {
        return None;
    }
    let bytes = data.get(start..end)?;
    let mut units = Vec::new();
    let mut i = 0;
    while i + 2 <= bytes.len() {
        let unit = u16::from_le_bytes([bytes[i], bytes[i + 1]]);
        if unit == 0 {
            return Some(String::from_utf16_lossy(&units));
        }
        units.push(unit);
        i += 2;
    }
    None
}

/// The fields of a Shell Link file.
fn parse(data: &[u8]) -> Option<Link> {
    let u16_at = |at: usize| data.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize);
    let u32_at = |at: usize| data.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize);
    if u32_at(0)? != 0x4C {
        return None;
    }
    let flags = u32_at(0x14)? as u32;
    let mut link = Link {
        show: u32_at(0x3C)? as i32,
        icon_index: u32_at(0x38)? as i32,
        hotkey: u16_at(0x40)? as u16,
        attributes: u32_at(0x18)? as u32,
        ..Link::default()
    };
    let mut at: usize = 0x4C;
    if flags & 0x01 != 0 {
        at = at.checked_add(2 + u16_at(at)?)?;
    }
    if flags & HAS_LINK_INFO != 0 {
        let base = at;
        let size = u32_at(base)?;
        let end = base.checked_add(size)?;
        if size < 0x1C || end > data.len() {
            return None;
        }
        if u32_at(base + 8)? & 1 != 0 {
            let mut target = None;
            if u32_at(base + 4)? >= 0x24 {
                let base_u = u32_at(base + 0x1C)?;
                let common_u = u32_at(base + 0x20)?;
                if base_u != 0 {
                    if let Some(mut path) = read_wide_at(data, base, base_u, end) {
                        if !path.is_empty() {
                            if common_u != 0 {
                                if let Some(tail) = read_wide_at(data, base, common_u, end) {
                                    if !tail.is_empty() {
                                        if !path.ends_with('\\') {
                                            path.push('\\');
                                        }
                                        path.push_str(&tail);
                                    }
                                }
                            }
                            target = Some(path);
                        }
                    }
                }
            }
            if target.is_none() {
                let base_off = u32_at(base + 0x10)?;
                let mut path = read_ansi_at(data, base, base_off, end)?;
                if let Some(common_off) = u32_at(base + 0x18) {
                    if let Some(tail) = read_ansi_at(data, base, common_off, end) {
                        if !tail.is_empty() {
                            if !path.ends_with('\\') {
                                path.push('\\');
                            }
                            path.push_str(&tail);
                        }
                    }
                }
                target = Some(path);
            }
            link.path = target.unwrap_or_default();
        }
        at = end;
    }
    let unicode = flags & IS_UNICODE != 0;
    for bit in [HAS_NAME, HAS_RELATIVE_PATH, HAS_WORKING_DIR, HAS_ARGUMENTS, HAS_ICON_LOCATION] {
        if flags & bit == 0 {
            continue;
        }
        let count = u16_at(at)?;
        at = at.checked_add(2)?;
        let bytes = if unicode { count.checked_mul(2)? } else { count };
        let raw = data.get(at..at.checked_add(bytes)?)?;
        at += bytes;
        let text = if unicode {
            char::decode_utf16((0..raw.len() / 2).map(|i| u16::from_le_bytes([raw[2 * i], raw[2 * i + 1]])))
                .map(|c| c.unwrap_or('\u{FFFD}'))
                .collect::<String>()
        } else {
            String::from_utf8_lossy(raw).into_owned()
        };
        match bit {
            HAS_NAME => link.description = text,
            HAS_RELATIVE_PATH => link.relative_path = text,
            HAS_WORKING_DIR => link.working_dir = text,
            HAS_ARGUMENTS => link.arguments = text,
            HAS_ICON_LOCATION => link.icon = text,
            _ => {}
        }
    }
    if link.path.is_empty() && link.relative_path.contains(":\\") {
        link.path = link.relative_path.clone();
    }
    Some(link)
}

/// Reads a Shell Link file for the shell (no COM instance needed).
pub(crate) fn read_file(win: &str) -> Option<LinkSummary> {
    let fernt = path::to_fernt(win, &kernel32::cwd_win()).ok()?;
    let data = os_std::fs::read(&fernt).ok()?;
    let link = parse(&data)?;
    let target = if !link.path.is_empty() {
        link.path
    } else if link.relative_path.contains(":\\") {
        link.relative_path
    } else {
        String::new()
    };
    let icon = if link.icon.is_empty() { None } else { Some((link.icon, link.icon_index)) };
    Some(LinkSummary {
        target,
        arguments: link.arguments,
        working_dir: link.working_dir,
        icon,
        icon_index: link.icon_index,
    })
}

/// Builds a Shell Link file without a COM instance (SHAddToRecentDocs).
pub(crate) fn encode_shortcut(
    name: &str,
    target: &str,
    arguments: &str,
    working_dir: &str,
    icon: &str,
    icon_index: i32,
) -> Vec<u8> {
    encode_shortcut_with_attributes(name, target, arguments, working_dir, icon, icon_index, 0x20)
}

/// The same with explicit FILE_ATTRIBUTE_* for the target (0x10 for a
/// directory shortcut).
pub(crate) fn encode_shortcut_with_attributes(
    name: &str,
    target: &str,
    arguments: &str,
    working_dir: &str,
    icon: &str,
    icon_index: i32,
    attributes: u32,
) -> Vec<u8> {
    let link = Link {
        path: String::from(target),
        description: String::from(name),
        arguments: String::from(arguments),
        working_dir: String::from(working_dir),
        icon: String::from(icon),
        icon_index,
        show: 1,
        attributes,
        ..Link::default()
    };
    build(&link)
}
