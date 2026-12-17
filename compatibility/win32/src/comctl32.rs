//! Common-control class registration, image list wrappers, subclassing,
//! dynamic pointer/struct arrays, MRU lists and small common-control helpers.
#![allow(non_snake_case)]
use crate::path;
use alloc::{boxed::Box, collections::BTreeMap, string::String, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};
use os_std::sync::Mutex;

const S_OK: u32 = 0;
const TRUE: i32 = 1;
const FALSE: i32 = 0;
const DA_LAST: i32 = 0x7fff_ffff;

// ---- user32 export lookup ---------------------------------------------------------------

static USER32_CACHE: Mutex<BTreeMap<&'static str, u64>> = Mutex::new(BTreeMap::new());

fn user32_proc(name: &'static str) -> u64 {
    let cached = USER32_CACHE.lock().unwrap().get(name).copied();
    if let Some(p) = cached {
        return p;
    }
    let p = crate::user32::exports().into_iter().find(|(n, _)| *n == name).map_or(0, |(_, p)| p);
    USER32_CACHE.lock().unwrap().insert(name, p);
    p
}

fn wide_z(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}

/// A gdi32 export by name (for ImageList bitmap copying and cleanup). The
/// host tests compile this module without the gdi32 module, so they get 0 and
/// fall back to the caller-owned bitmap handles.
#[cfg(not(test))]
fn gdi_proc(name: &'static str) -> u64 {
    static GDI_CACHE: Mutex<BTreeMap<&'static str, u64>> = Mutex::new(BTreeMap::new());
    if let Some(p) = GDI_CACHE.lock().unwrap().get(name).copied() {
        return p;
    }
    let p = crate::user32::gdi_exports().into_iter().find(|(n, _)| *n == name).map_or(0, |(_, p)| p);
    GDI_CACHE.lock().unwrap().insert(name, p);
    p
}

#[cfg(test)]
fn gdi_proc(_name: &'static str) -> u64 {
    0
}

fn copy_bitmap(bitmap: u64) -> u64 {
    if bitmap == 0 {
        return 0;
    }
    let p = user32_proc("CopyImage");
    if p == 0 {
        return 0;
    }
    // SAFETY: user32 CopyImage(HANDLE, UINT, int, int, UINT).
    let f: extern "win64" fn(u64, u32, i32, i32, u32) -> u64 = unsafe { core::mem::transmute(p) };
    f(bitmap, 0, 0, 0, 0) // IMAGE_BITMAP
}

fn delete_object(obj: u64) {
    if obj == 0 {
        return;
    }
    let p = gdi_proc("DeleteObject");
    if p == 0 {
        return;
    }
    // SAFETY: gdi32 DeleteObject(HGDIOBJ).
    let f: extern "win64" fn(u64) -> i32 = unsafe { core::mem::transmute(p) };
    let _ = f(obj);
}

fn bitmap_size(bitmap: u64) -> Option<(i32, i32)> {
    if bitmap == 0 {
        return None;
    }
    let p = gdi_proc("GetObjectW");
    if p == 0 {
        return None;
    }
    // SAFETY: gdi32 GetObjectW(HGDIOBJ, int, LPVOID) with x64 BITMAP (32 bytes).
    let f: extern "win64" fn(u64, i32, *mut u8) -> i32 = unsafe { core::mem::transmute(p) };
    let mut b = [0u8; 32];
    if f(bitmap, 32, b.as_mut_ptr()) < 12 {
        return None;
    }
    let w = i32::from_le_bytes(b[4..8].try_into().ok()?);
    let h = i32::from_le_bytes(b[8..12].try_into().ok()?);
    (w > 0 && h > 0).then_some((w, h))
}

// ---- extra common-control classes -------------------------------------------------------
//
// user32 registers progress, list view, tree view and rich edit classes.
// The other standard comctl32 classes are registered here with DefWindowProc
// so windows can be created and messages sent to them.

static EXTRA_REGISTERED: Mutex<bool> = Mutex::new(false);

fn extra_classes() -> [&'static str; 12] {
    [
        "msctls_statusbar32",
        "SysTabControl32",
        "ToolbarWindow32",
        "msctls_updown32",
        "msctls_trackbar32",
        "msctls_hotkey32",
        "SysHeader32",
        "SysAnimate32",
        "SysMonthCal32",
        "SysDateTimePick32",
        "SysIPAddress32",
        "SysLink",
    ]
}

pub(crate) fn register_extra_classes() {
    let mut done = EXTRA_REGISTERED.lock().unwrap();
    if *done {
        return;
    }
    *done = true;
    drop(done);
    crate::user32::register_common_controls();
    let def = user32_proc("DefWindowProcW");
    let reg = user32_proc("RegisterClassW");
    if def == 0 || reg == 0 {
        return;
    }
    // SAFETY: exported user32 functions with documented WNDCLASS layout.
    let register: extern "win64" fn(*const u8) -> u16 = unsafe { core::mem::transmute(reg) };
    let mut wc = [0u8; 72];
    wc[0..4].copy_from_slice(&0u32.to_le_bytes()); // style
    wc[8..16].copy_from_slice(&def.to_le_bytes()); // lpfnWndProc
    for name in extra_classes() {
        let units = wide_z(name);
        wc[24..32].copy_from_slice(&0u64.to_le_bytes()); // hInstance
        wc[48..56].copy_from_slice(&0u64.to_le_bytes()); // no background brush
        wc[64..72].copy_from_slice(&(units.as_ptr() as u64).to_le_bytes()); // lpszClassName
                                                                            // SAFETY: wc is a valid WNDCLASSW; units stays alive for the call.
        let _ = register(wc.as_ptr());
    }
}

// ---- ImageList --------------------------------------------------------------------------

#[derive(Clone)]
struct ImageMeta {
    cx: i32,
    cy: i32,
    count: i32,
    bk: u32,
    flags: u32,
    /// Source bitmap, mask colour and whether comctl owns a private copy.
    bitmaps: Vec<(u64, u32, bool)>,
}

static IMAGE_LISTS: Mutex<BTreeMap<u64, ImageMeta>> = Mutex::new(BTreeMap::new());

extern "win64" fn ImageList_Create(cx: i32, cy: i32, flags: u32, initial: i32, grow: i32) -> u64 {
    let h = crate::user32::image_list_create(cx, cy, initial, grow);
    if h != 0 {
        let meta = ImageMeta { cx, cy, count: 0, bk: 0xffff_ffff, flags, bitmaps: Vec::new() };
        IMAGE_LISTS.lock().unwrap().insert(h, meta);
    }
    h
}

extern "win64" fn ImageList_Destroy(list: u64) -> i32 {
    let meta = IMAGE_LISTS.lock().unwrap().remove(&list);
    if let Some(meta) = meta {
        for (bitmap, _, owned) in meta.bitmaps {
            if owned {
                delete_object(bitmap);
            }
        }
    }
    crate::user32::image_list_destroy(list)
}

extern "win64" fn ImageList_AddMasked(list: u64, bitmap: u64, mask: u32) -> i32 {
    let index = crate::user32::image_list_add_masked(list, bitmap, mask);
    if index >= 0 {
        let copy = copy_bitmap(bitmap);
        let stored = if copy != 0 { (copy, mask, true) } else { (bitmap, mask, false) };
        let size = bitmap_size(bitmap);
        let mut lists = IMAGE_LISTS.lock().unwrap();
        if let Some(m) = lists.get_mut(&list) {
            let added = match size {
                Some((w, _)) if m.cx > 0 && w % m.cx == 0 => (w / m.cx).max(1),
                _ => 1,
            };
            m.count = m.count.max(index + added);
            m.bitmaps.push(stored);
        } else if stored.2 {
            drop(lists);
            delete_object(stored.0);
        }
    }
    index
}

extern "win64" fn ImageList_Add(list: u64, bitmap: u64, _mask_bitmap: u64) -> i32 {
    ImageList_AddMasked(list, bitmap, 0)
}

/// ImageList_Duplicate: a new list with the same geometry, metadata and a
/// copy of every stored bitmap strip.
#[cfg_attr(test, allow(dead_code))]
extern "win64" fn ImageList_Duplicate(list: u64) -> u64 {
    let Some(src) = IMAGE_LISTS.lock().unwrap().get(&list).cloned() else { return 0 };
    let new_list = ImageList_Create(src.cx, src.cy, src.flags, src.count.max(1), 1);
    if new_list == 0 {
        return 0;
    }
    for (bitmap, mask, _) in &src.bitmaps {
        if ImageList_AddMasked(new_list, *bitmap, *mask) < 0 {
            ImageList_Destroy(new_list);
            return 0;
        }
    }
    if let Some(dst) = IMAGE_LISTS.lock().unwrap().get_mut(&new_list) {
        dst.count = src.count;
        dst.bk = src.bk;
        dst.flags = src.flags;
    }
    new_list
}

/// ImageList_LoadImageW: load a bitmap strip with user32's LoadImage and add
/// it with the requested mask colour. Non-bitmap image types are not
/// supported (0).
#[allow(clippy::too_many_arguments)]
extern "win64" fn ImageList_LoadImageW(
    inst: u64,
    name: u64,
    cx: i32,
    grow: i32,
    mask: u32,
    kind: u32,
    flags: u32,
) -> u64 {
    if cx <= 0 || kind != 0 {
        return 0;
    }
    let p = user32_proc("LoadImageW");
    if p == 0 {
        return 0;
    }
    // SAFETY: user32 LoadImageW(HINSTANCE, LPCWSTR, UINT, int, int, UINT).
    let load: extern "win64" fn(u64, u64, u32, i32, i32, u32) -> u64 = unsafe { core::mem::transmute(p) };
    let bitmap = load(inst, name, 0, 0, 0, flags);
    if bitmap == 0 {
        return 0;
    }
    let cy = bitmap_size(bitmap).map_or(cx, |(_, h)| h);
    let list = ImageList_Create(cx, cy, if mask == u32::MAX { 0 } else { 1 }, 1, grow.max(1));
    if list == 0 {
        delete_object(bitmap);
        return 0;
    }
    let added = ImageList_AddMasked(list, bitmap, mask);
    delete_object(bitmap);
    if added < 0 {
        ImageList_Destroy(list);
        return 0;
    }
    list
}

extern "win64" fn ImageList_LoadImageA(
    inst: u64,
    name: u64,
    cx: i32,
    grow: i32,
    mask: u32,
    kind: u32,
    flags: u32,
) -> u64 {
    if name < 0x10000 {
        return ImageList_LoadImageW(inst, name, cx, grow, mask, kind, flags);
    }
    let Some(s) = (unsafe { path::ansi_to_string(name as *const u8) }) else { return 0 };
    let units = wide_z(&s);
    ImageList_LoadImageW(inst, units.as_ptr() as u64, cx, grow, mask, kind, flags)
}

extern "win64" fn ImageList_AddIcon(list: u64, _icon: u64) -> i32 {
    if IMAGE_LISTS.lock().unwrap().contains_key(&list) {
        -1
    } else {
        -1
    }
}

extern "win64" fn ImageList_ReplaceIcon(list: u64, index: i32, _icon: u64) -> i32 {
    if IMAGE_LISTS.lock().unwrap().contains_key(&list) {
        if index < 0 {
            return -1;
        }
        index
    } else {
        -1
    }
}

extern "win64" fn ImageList_GetImageCount(list: u64) -> i32 {
    IMAGE_LISTS.lock().unwrap().get(&list).map_or(0, |m| m.count)
}

extern "win64" fn ImageList_GetIconSize(list: u64, cx: *mut i32, cy: *mut i32) -> i32 {
    let lists = IMAGE_LISTS.lock().unwrap();
    let Some(m) = lists.get(&list) else { return FALSE };
    if !cx.is_null() {
        unsafe { *cx = m.cx };
    }
    if !cy.is_null() {
        unsafe { *cy = m.cy };
    }
    TRUE
}

extern "win64" fn ImageList_SetIconSize(list: u64, cx: i32, cy: i32) -> i32 {
    let mut lists = IMAGE_LISTS.lock().unwrap();
    let Some(m) = lists.get_mut(&list) else { return FALSE };
    m.cx = cx;
    m.cy = cy;
    TRUE
}

extern "win64" fn ImageList_GetBkColor(list: u64) -> u32 {
    IMAGE_LISTS.lock().unwrap().get(&list).map_or(0xffff_ffff, |m| m.bk)
}

extern "win64" fn ImageList_SetBkColor(list: u64, color: u32) -> u32 {
    let mut lists = IMAGE_LISTS.lock().unwrap();
    let Some(m) = lists.get_mut(&list) else { return 0xffff_ffff };
    core::mem::replace(&mut m.bk, color)
}

extern "win64" fn ImageList_GetFlags(list: u64) -> u32 {
    IMAGE_LISTS.lock().unwrap().get(&list).map_or(0, |m| m.flags)
}

extern "win64" fn ImageList_SetFlags(list: u64, flags: u32) -> u32 {
    let mut lists = IMAGE_LISTS.lock().unwrap();
    let Some(m) = lists.get_mut(&list) else { return 0 };
    core::mem::replace(&mut m.flags, flags)
}

extern "win64" fn ImageList_SetOverlayImage(list: u64, _image: i32, _overlay: i32) -> i32 {
    IMAGE_LISTS.lock().unwrap().contains_key(&list) as i32
}

extern "win64" fn ImageList_Remove(list: u64, index: i32) -> i32 {
    let mut lists = IMAGE_LISTS.lock().unwrap();
    let Some(m) = lists.get_mut(&list) else { return FALSE };
    if index < 0 {
        m.count = 0;
    } else if index < m.count {
        m.count -= 1;
    }
    TRUE
}

extern "win64" fn ImageList_RemoveAll(list: u64) -> i32 {
    ImageList_Remove(list, -1)
}

extern "win64" fn ImageList_Replace(list: u64, _image: i32, _bitmap: u64, _mask: u64) -> i32 {
    IMAGE_LISTS.lock().unwrap().contains_key(&list) as i32
}

extern "win64" fn ImageList_Copy(_dst: u64, _di: i32, _src: u64, _si: i32, _flags: u32) -> i32 {
    FALSE
}

extern "win64" fn ImageList_Draw(_list: u64, _index: i32, _dc: u64, _x: i32, _y: i32, _style: u32) -> i32 {
    FALSE
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn ImageList_DrawEx(
    _list: u64,
    _index: i32,
    _dc: u64,
    _x: i32,
    _y: i32,
    _dx: i32,
    _dy: i32,
    _bg: u32,
    _fg: u32,
    _style: u32,
) -> i32 {
    FALSE
}

extern "win64" fn ImageList_DrawIndirect(_params: u64) -> i32 {
    FALSE
}

// ---- DPA / DSA dynamic arrays -----------------------------------------------------------
//
// The layout matches the common commctrl.h macros: count at offset 0 and,
// for DPA, the item pointer array at offset sizeof(void*) (8 on x64).

#[repr(C)]
struct Dpa {
    count: i32,
    grow: i32,
    ptrs: *mut u64,
    items: Vec<u64>,
}

fn dpa<'a>(h: u64) -> Option<&'a mut Dpa> {
    if h == 0 {
        return None;
    }
    Some(unsafe { &mut *(h as *mut Dpa) })
}

fn dpa_sync(d: &mut Dpa) {
    d.count = d.items.len() as i32;
    d.ptrs = d.items.as_mut_ptr();
}

extern "win64" fn DPA_Create(grow: i32) -> u64 {
    let d = Box::new(Dpa { count: 0, grow: grow.max(1), ptrs: core::ptr::null_mut(), items: Vec::new() });
    Box::into_raw(d) as u64
}

extern "win64" fn DPA_CreateEx(grow: i32, _heap: u64) -> u64 {
    DPA_Create(grow)
}

extern "win64" fn DPA_Destroy(h: u64) -> i32 {
    if h == 0 {
        return FALSE;
    }
    drop(unsafe { Box::from_raw(h as *mut Dpa) });
    TRUE
}

extern "win64" fn DPA_Clone(h: u64, new_h: u64) -> u64 {
    let Some(src) = dpa(h) else { return 0 };
    let items = src.items.clone();
    if new_h != 0 {
        if let Some(dst) = dpa(new_h) {
            dst.items = items;
            dpa_sync(dst);
            return new_h;
        }
    }
    let mut d = Box::new(Dpa { count: 0, grow: src.grow, ptrs: core::ptr::null_mut(), items });
    dpa_sync(&mut d);
    Box::into_raw(d) as u64
}

extern "win64" fn DPA_Grow(h: u64, _cp: i32) -> i32 {
    if dpa(h).is_some() {
        TRUE
    } else {
        FALSE
    }
}

extern "win64" fn DPA_InsertPtr(h: u64, i: i32, p: u64) -> i32 {
    let Some(d) = dpa(h) else { return -1 };
    if i == DA_LAST || i < 0 {
        d.items.push(p);
        let idx = d.items.len() as i32 - 1;
        dpa_sync(d);
        return idx;
    }
    if i as usize > d.items.len() {
        return -1;
    }
    d.items.insert(i as usize, p);
    dpa_sync(d);
    i
}

extern "win64" fn DPA_DeletePtr(h: u64, i: i32) -> u64 {
    let Some(d) = dpa(h) else { return 0 };
    if i < 0 || i as usize >= d.items.len() {
        return 0;
    }
    let v = d.items.remove(i as usize);
    dpa_sync(d);
    v
}

extern "win64" fn DPA_DeleteAllPtrs(h: u64) -> i32 {
    let Some(d) = dpa(h) else { return FALSE };
    d.items.clear();
    dpa_sync(d);
    TRUE
}

extern "win64" fn DPA_GetPtr(h: u64, i: i64) -> u64 {
    let Some(d) = dpa(h) else { return 0 };
    if i < 0 || i as usize >= d.items.len() {
        return 0;
    }
    d.items[i as usize]
}

extern "win64" fn DPA_GetPtrIndex(h: u64, p: u64) -> i32 {
    let Some(d) = dpa(h) else { return -1 };
    d.items.iter().position(|&x| x == p).map_or(-1, |i| i as i32)
}

extern "win64" fn DPA_SetPtr(h: u64, i: i32, p: u64) -> i32 {
    let Some(d) = dpa(h) else { return FALSE };
    if i < 0 || i as usize >= d.items.len() {
        return FALSE;
    }
    d.items[i as usize] = p;
    dpa_sync(d);
    TRUE
}

fn dpa_compare(cb: u64, a: u64, b: u64, lparam: i64) -> i32 {
    if cb == 0 {
        return if a < b {
            -1
        } else if a > b {
            1
        } else {
            0
        };
    }
    // SAFETY: PFNDACOMPARE callback.
    let f: extern "win64" fn(u64, u64, i64) -> i32 = unsafe { core::mem::transmute(cb) };
    f(a, b, lparam)
}

extern "win64" fn DPA_Sort(h: u64, cb: u64, lparam: i64) -> i32 {
    let Some(d) = dpa(h) else { return FALSE };
    let mut items = core::mem::take(&mut d.items);
    // Insertion sort is stable and safe with arbitrary comparator callbacks.
    for i in 1..items.len() {
        let mut j = i;
        while j > 0 && dpa_compare(cb, items[j - 1], items[j], lparam) > 0 {
            items.swap(j - 1, j);
            j -= 1;
        }
    }
    d.items = items;
    dpa_sync(d);
    TRUE
}

extern "win64" fn DPA_Search(h: u64, find: u64, start: i32, cb: u64, lparam: i64, _options: u32) -> i32 {
    let Some(d) = dpa(h) else { return -1 };
    let n = d.items.len();
    if n == 0 {
        return -1;
    }
    let start_idx = if start < 0 || start as usize >= n { n - 1 } else { start as usize };
    if start >= 0 && (start as usize) < n {
        for i in start_idx..n {
            if dpa_compare(cb, d.items[i], find, lparam) == 0 {
                return i as i32;
            }
        }
    } else {
        for i in (0..=start_idx).rev() {
            if dpa_compare(cb, d.items[i], find, lparam) == 0 {
                return i as i32;
            }
        }
    }
    -1
}

extern "win64" fn DPA_EnumCallback(h: u64, cb: u64, data: u64) {
    let Some(d) = dpa(h) else { return };
    if cb == 0 {
        return;
    }
    // SAFETY: PFNDAENUMCALLBACK callback (p, pData) -> BOOL.
    let f: extern "win64" fn(u64, u64) -> i32 = unsafe { core::mem::transmute(cb) };
    for &item in &d.items {
        if f(item, data) == 0 {
            break;
        }
    }
}

extern "win64" fn DPA_DestroyCallback(h: u64, cb: u64, data: u64) {
    if h == 0 {
        return;
    }
    DPA_EnumCallback(h, cb, data);
    let _ = DPA_Destroy(h);
}

extern "win64" fn DPA_LoadStream(_out: u64, _pfn: u64, _stm: u64, _data: u64) -> u32 {
    0x8000_4001 // E_NOTIMPL
}

extern "win64" fn DPA_SaveStream(_h: u64, _pfn: u64, _stm: u64, _data: u64) -> u32 {
    0x8000_4001
}

extern "win64" fn DPA_Merge(_dest: u64, _src: u64, _flags: u32, _cmp: u64, _merge: u64, _lparam: i64) -> i32 {
    FALSE
}

#[repr(C)]
struct Dsa {
    count: i32,
    grow: i32,
    cb: u32,
    ptr: *mut u8,
    data: Vec<u8>,
}

fn dsa<'a>(h: u64) -> Option<&'a mut Dsa> {
    if h == 0 {
        return None;
    }
    Some(unsafe { &mut *(h as *mut Dsa) })
}

fn dsa_sync(d: &mut Dsa) {
    d.count = if d.cb == 0 { 0 } else { (d.data.len() / d.cb as usize) as i32 };
    d.ptr = d.data.as_mut_ptr();
}

extern "win64" fn DSA_Create(cb: i32, grow: i32) -> u64 {
    if cb <= 0 {
        return 0;
    }
    let mut d =
        Box::new(Dsa { count: 0, grow: grow.max(1), cb: cb as u32, ptr: core::ptr::null_mut(), data: Vec::new() });
    // Give ptr a valid non-null pointer.
    d.data.reserve(d.cb as usize);
    dsa_sync(&mut d);
    Box::into_raw(d) as u64
}

extern "win64" fn DSA_Destroy(h: u64) -> i32 {
    if h == 0 {
        return FALSE;
    }
    drop(unsafe { Box::from_raw(h as *mut Dsa) });
    TRUE
}

extern "win64" fn DSA_GetSize(h: u64) -> u64 {
    let Some(d) = dsa(h) else { return 0 };
    d.data.len() as u64
}

extern "win64" fn DSA_Clone(h: u64) -> u64 {
    let Some(src) = dsa(h) else { return 0 };
    let data = src.data.clone();
    let cb = src.cb;
    let grow = src.grow;
    let mut d = Box::new(Dsa { count: 0, grow, cb, ptr: core::ptr::null_mut(), data });
    dsa_sync(&mut d);
    Box::into_raw(d) as u64
}

extern "win64" fn DSA_GetItemPtr(h: u64, i: i32) -> u64 {
    let Some(d) = dsa(h) else { return 0 };
    if i < 0 || i as usize >= d.count as usize {
        return 0;
    }
    (d.data.as_mut_ptr() as u64).wrapping_add((i as usize * d.cb as usize) as u64)
}

extern "win64" fn DSA_GetItem(h: u64, i: i32, out: *mut u8) -> i32 {
    let Some(d) = dsa(h) else { return FALSE };
    if out.is_null() || i < 0 || i as usize >= d.count as usize {
        return FALSE;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(d.data.as_ptr().add(i as usize * d.cb as usize), out, d.cb as usize);
    }
    TRUE
}

extern "win64" fn DSA_SetItem(h: u64, i: i32, item: *const u8) -> i32 {
    let Some(d) = dsa(h) else { return FALSE };
    if item.is_null() || i < 0 || i as usize >= d.count as usize {
        return FALSE;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(item, d.data.as_mut_ptr().add(i as usize * d.cb as usize), d.cb as usize);
    }
    TRUE
}

extern "win64" fn DSA_InsertItem(h: u64, i: i32, item: *const u8) -> i32 {
    let Some(d) = dsa(h) else { return -1 };
    if item.is_null() {
        return -1;
    }
    let count = d.count as usize;
    let idx = if i == DA_LAST || i < 0 {
        count
    } else if (i as usize) <= count {
        i as usize
    } else {
        return -1;
    };
    let cb = d.cb as usize;
    let mut bytes = alloc::vec![0u8; cb];
    // SAFETY: bytes has cb writable bytes and item points to cb bytes.
    unsafe { core::ptr::copy_nonoverlapping(item, bytes.as_mut_ptr(), cb) };
    d.data.splice(idx * cb..idx * cb, bytes);
    dsa_sync(d);
    idx as i32
}

extern "win64" fn DSA_DeleteItem(h: u64, i: i32) -> i32 {
    let Some(d) = dsa(h) else { return FALSE };
    if i < 0 || i as usize >= d.count as usize {
        return FALSE;
    }
    let cb = d.cb as usize;
    d.data.drain(i as usize * cb..(i as usize + 1) * cb);
    dsa_sync(d);
    TRUE
}

extern "win64" fn DSA_DeleteAllItems(h: u64) -> i32 {
    let Some(d) = dsa(h) else { return FALSE };
    d.data.clear();
    dsa_sync(d);
    TRUE
}

extern "win64" fn DSA_EnumCallback(h: u64, cb: u64, data: u64) {
    let Some(d) = dsa(h) else { return };
    if cb == 0 {
        return;
    }
    // SAFETY: PFNDAENUMCALLBACK callback receives a pointer to the item.
    let f: extern "win64" fn(u64, u64) -> i32 = unsafe { core::mem::transmute(cb) };
    let cb_size = d.cb as usize;
    let ptr = d.data.as_mut_ptr();
    for i in 0..d.count as usize {
        let item = unsafe { ptr.add(i * cb_size) } as u64;
        if f(item, data) == 0 {
            break;
        }
    }
}

extern "win64" fn DSA_DestroyCallback(h: u64, cb: u64, data: u64) {
    if h == 0 {
        return;
    }
    DSA_EnumCallback(h, cb, data);
    let _ = DSA_Destroy(h);
}

extern "win64" fn DSA_Sort(h: u64, cb: u64, lparam: i64) -> i32 {
    let Some(d) = dsa(h) else { return FALSE };
    let mut items: Vec<u64> = (0..d.count as usize)
        .map(|i| {
            let mut p = 0u64;
            if d.cb as usize >= 8 {
                p = unsafe { core::ptr::read_unaligned(d.data.as_ptr().add(i * d.cb as usize) as *const u64) };
            } else {
                for j in 0..d.cb as usize {
                    p |= unsafe { *d.data.as_ptr().add(i * d.cb as usize + j) } as u64;
                }
            }
            p
        })
        .collect();
    let mut order: Vec<usize> = (0..items.len()).collect();
    for i in 1..order.len() {
        let mut j = i;
        while j > 0 && dpa_compare(cb, items[order[j - 1]], items[order[j]], lparam) > 0 {
            order.swap(j - 1, j);
            j -= 1;
        }
    }
    let mut new_data = Vec::with_capacity(d.data.len());
    for &idx in &order {
        let start = idx * d.cb as usize;
        new_data.extend_from_slice(&d.data[start..start + d.cb as usize]);
    }
    d.data = new_data;
    dsa_sync(d);
    let _ = &mut items;
    TRUE
}

// ---- MRU lists ---------------------------------------------------------------------------

static NEXT_MRU: AtomicU64 = AtomicU64::new(0x4d52_5500);
static MRU_LISTS: Mutex<BTreeMap<u64, Vec<String>>> = Mutex::new(BTreeMap::new());

extern "win64" fn CreateMRUListW(_info: u64) -> u64 {
    let h = NEXT_MRU.fetch_add(1, Ordering::Relaxed);
    MRU_LISTS.lock().unwrap().insert(h, Vec::new());
    h
}

extern "win64" fn AddMRUStringW(h: u64, s: *const u16) -> i32 {
    if s.is_null() {
        return -1;
    }
    let text = unsafe { path::wide_to_string(s) }.unwrap_or_default();
    let mut lists = MRU_LISTS.lock().unwrap();
    let Some(list) = lists.get_mut(&h) else { return -1 };
    if let Some(i) = list.iter().position(|x| *x == text) {
        list.remove(i);
    }
    list.insert(0, text);
    if list.len() > 16 {
        list.truncate(16);
    }
    0
}

extern "win64" fn EnumMRUListW(h: u64, item: i32, data: *mut u8, len: u32) -> i32 {
    let lists = MRU_LISTS.lock().unwrap();
    let Some(list) = lists.get(&h) else { return 0 };
    if item < 0 {
        return list.len() as i32;
    }
    let Some(text) = list.get(item as usize) else { return 0 };
    let units: Vec<u16> = text.encode_utf16().chain(core::iter::once(0)).collect();
    let bytes = units.len() * 2;
    if data.is_null() || len < bytes as u32 {
        return bytes as i32;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(units.as_ptr() as *const u8, data, bytes);
    }
    bytes as i32
}

extern "win64" fn FreeMRUList(h: u64) {
    MRU_LISTS.lock().unwrap().remove(&h);
}

// ---- subclassing ------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct SubclassEntry {
    id: u64,
    proc_: u64,
    data: u64,
}

struct SubclassChain {
    original: u64,
    entries: Vec<SubclassEntry>,
}

static SUBCLASSES: Mutex<BTreeMap<u64, SubclassChain>> = Mutex::new(BTreeMap::new());
static SUBCLASS_FRAMES: Mutex<BTreeMap<u64, Vec<usize>>> = Mutex::new(BTreeMap::new());

fn call_window_proc(proc_: u64, hwnd: u64, msg: u32, wparam: u64, lparam: i64) -> i64 {
    if proc_ == 0 {
        return 0;
    }
    let call = user32_proc("CallWindowProcW");
    if call == 0 {
        return 0;
    }
    // SAFETY: CallWindowProcW(proc, hwnd, msg, wp, lp).
    let f: extern "win64" fn(u64, u64, u32, u64, i64) -> i64 = unsafe { core::mem::transmute(call) };
    f(proc_, hwnd, msg, wparam, lparam)
}

fn call_subclass(proc_: u64, hwnd: u64, msg: u32, wparam: u64, lparam: i64, id: u64, data: u64) -> i64 {
    if proc_ == 0 {
        return 0;
    }
    // SAFETY: SUBCLASSPROC(hwnd, msg, wp, lp, id, data).
    let f: extern "win64" fn(u64, u32, u64, i64, u64, u64) -> i64 = unsafe { core::mem::transmute(proc_) };
    f(hwnd, msg, wparam, lparam, id, data)
}

extern "win64" fn common_subclass_proc(hwnd: u64, msg: u32, wparam: u64, lparam: i64) -> i64 {
    let (last, entry, original) = {
        let map = SUBCLASSES.lock().unwrap();
        let Some(chain) = map.get(&hwnd) else { return 0 };
        if chain.entries.is_empty() {
            let original = chain.original;
            drop(map);
            return call_window_proc(original, hwnd, msg, wparam, lparam);
        }
        let last = chain.entries.len() - 1;
        (last, chain.entries[last], chain.original)
    };
    SUBCLASS_FRAMES.lock().unwrap().entry(hwnd).or_default().push(last);
    let result = if entry.proc_ != 0 {
        call_subclass(entry.proc_, hwnd, msg, wparam, lparam, entry.id, entry.data)
    } else {
        call_window_proc(original, hwnd, msg, wparam, lparam)
    };
    let mut frames = SUBCLASS_FRAMES.lock().unwrap();
    if let Some(stack) = frames.get_mut(&hwnd) {
        stack.pop();
        if stack.is_empty() {
            frames.remove(&hwnd);
        }
    }
    result
}

extern "win64" fn SetWindowSubclass(hwnd: u64, proc_: u64, id: u64, data: u64) -> i32 {
    if hwnd == 0 || proc_ == 0 {
        return FALSE;
    }
    let get_long = user32_proc("GetWindowLongPtrW");
    let set_long = user32_proc("SetWindowLongPtrW");
    if get_long == 0 || set_long == 0 {
        return FALSE;
    }
    // SAFETY: user32's GetWindowLongPtrW/SetWindowLongPtrW have this shape.
    let get: extern "win64" fn(u64, i32) -> i64 = unsafe { core::mem::transmute(get_long) };
    let set: extern "win64" fn(u64, i32, i64) -> i64 = unsafe { core::mem::transmute(set_long) };
    let mut map = SUBCLASSES.lock().unwrap();
    if let Some(chain) = map.get_mut(&hwnd) {
        if let Some(e) = chain.entries.iter_mut().find(|e| e.id == id) {
            e.proc_ = proc_;
            e.data = data;
            return TRUE;
        }
        chain.entries.push(SubclassEntry { id, proc_, data });
        return TRUE;
    }
    let original = get(hwnd, -4) as u64;
    if original == 0 {
        return FALSE;
    }
    map.insert(hwnd, SubclassChain { original, entries: alloc::vec![SubclassEntry { id, proc_, data }] });
    set(hwnd, -4, common_subclass_proc as *const () as usize as i64);
    TRUE
}

extern "win64" fn RemoveWindowSubclass(hwnd: u64, proc_: u64, id: u64) -> i32 {
    let mut map = SUBCLASSES.lock().unwrap();
    let Some(chain) = map.get_mut(&hwnd) else { return FALSE };
    let Some(pos) = chain.entries.iter().position(|e| e.id == id && (proc_ == 0 || e.proc_ == proc_)) else {
        return FALSE;
    };
    chain.entries.remove(pos);
    if chain.entries.is_empty() {
        let original = chain.original;
        map.remove(&hwnd);
        drop(map);
        let set_long = user32_proc("SetWindowLongPtrW");
        if set_long != 0 {
            // SAFETY: restore the original window procedure.
            let set: extern "win64" fn(u64, i32, i64) -> i64 = unsafe { core::mem::transmute(set_long) };
            set(hwnd, -4, original as i64);
        }
    }
    TRUE
}

extern "win64" fn GetWindowSubclass(hwnd: u64, proc_: u64, id: u64, out_data: *mut u64) -> i32 {
    let map = SUBCLASSES.lock().unwrap();
    let Some(chain) = map.get(&hwnd) else { return FALSE };
    let found = chain.entries.iter().find(|e| e.id == id && (proc_ == 0 || e.proc_ == proc_));
    match found {
        Some(e) => {
            if !out_data.is_null() {
                unsafe { *out_data = e.data };
            }
            TRUE
        }
        None => FALSE,
    }
}

extern "win64" fn DefSubclassProc(hwnd: u64, msg: u32, wparam: u64, lparam: i64) -> i64 {
    let current = {
        let frames = SUBCLASS_FRAMES.lock().unwrap();
        frames.get(&hwnd).and_then(|s| s.last().copied())
    };
    let Some(current) = current else {
        // Not in a subclass call: pass to the original window procedure.
        let map = SUBCLASSES.lock().unwrap();
        return match map.get(&hwnd) {
            Some(chain) => call_window_proc(chain.original, hwnd, msg, wparam, lparam),
            None => 0,
        };
    };
    if current == 0 {
        let original = {
            let map = SUBCLASSES.lock().unwrap();
            map.get(&hwnd).map_or(0, |c| c.original)
        };
        return call_window_proc(original, hwnd, msg, wparam, lparam);
    }
    let next = current - 1;
    let entry = {
        let map = SUBCLASSES.lock().unwrap();
        match map.get(&hwnd).and_then(|c| c.entries.get(next).copied()) {
            Some(e) => e,
            None => return 0,
        }
    };
    SUBCLASS_FRAMES.lock().unwrap().entry(hwnd).or_default().push(next);
    let result =
        if entry.proc_ != 0 { call_subclass(entry.proc_, hwnd, msg, wparam, lparam, entry.id, entry.data) } else { 0 };
    let mut frames = SUBCLASS_FRAMES.lock().unwrap();
    if let Some(stack) = frames.get_mut(&hwnd) {
        stack.pop();
        if stack.is_empty() {
            frames.remove(&hwnd);
        }
    }
    result
}

// ---- property sheets / toolbar / status helpers -----------------------------------------

extern "win64" fn CreateStatusWindowW(style: u32, text: *const u16, parent: u64, id: u32) -> u64 {
    register_extra_classes();
    let create = user32_proc("CreateWindowExW");
    if create == 0 {
        return 0;
    }
    // SAFETY: CreateWindowExW with the documented argument order.
    let f: extern "win64" fn(u32, *const u16, *const u16, u32, i32, i32, i32, i32, u64, u64, u64, u64) -> u64 =
        unsafe { core::mem::transmute(create) };
    let class = wide_z("msctls_statusbar32");
    const WS_CHILD: u32 = 0x4000_0000;
    const WS_VISIBLE: u32 = 0x1000_0000;
    f(0, class.as_ptr(), text, style | WS_CHILD | WS_VISIBLE, 0, 0, 0, 0, parent, id as u64, 0, 0)
}

extern "win64" fn CreateStatusWindowA(style: u32, text: *const u8, parent: u64, id: u32) -> u64 {
    let wide = if text.is_null() {
        None
    } else {
        let s = unsafe { path::ansi_to_string(text) }.unwrap_or_default();
        Some(wide_z(&s))
    };
    let ptr = wide.as_ref().map_or(core::ptr::null(), |w| w.as_ptr());
    CreateStatusWindowW(style, ptr, parent, id)
}

extern "win64" fn PropertySheetW(_header: u64) -> i64 {
    -1
}

extern "win64" fn PropertySheetA(_header: u64) -> i64 {
    -1
}

extern "win64" fn CreatePropertySheetPageW(_page: u64) -> u64 {
    0
}

extern "win64" fn CreatePropertySheetPageA(_page: u64) -> u64 {
    0
}

extern "win64" fn DestroyPropertySheetPage(_page: u64) {}

fn create_control_window(class: &str, style: u32, x: i32, y: i32, cx: i32, cy: i32, parent: u64, id: u64) -> u64 {
    register_extra_classes();
    let create = user32_proc("CreateWindowExW");
    if create == 0 {
        return 0;
    }
    // SAFETY: CreateWindowExW with documented argument order.
    let f: extern "win64" fn(u32, *const u16, *const u16, u32, i32, i32, i32, i32, u64, u64, u64, u64) -> u64 =
        unsafe { core::mem::transmute(create) };
    let class = wide_z(class);
    let title = wide_z("");
    const WS_CHILD: u32 = 0x4000_0000;
    const WS_VISIBLE: u32 = 0x1000_0000;
    f(0, class.as_ptr(), title.as_ptr(), style | WS_CHILD | WS_VISIBLE, x, y, cx, cy, parent, id, 0, 0)
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn CreateUpDownControl(
    style: u32,
    x: i32,
    y: i32,
    cx: i32,
    cy: i32,
    parent: u64,
    id: i32,
    _inst: u64,
    _buddy: u64,
    _upper: i32,
    _lower: i32,
    _pos: i32,
) -> u64 {
    create_control_window("msctls_updown32", style, x, y, cx, cy, parent, id as u64)
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn CreateToolbarEx(
    parent: u64,
    style: u32,
    id: u32,
    _n_bitmaps: i32,
    _bm_inst: u64,
    _bm_id: u32,
    _buttons: u64,
    _num_buttons: i32,
    _dx_button: i32,
    _dy_button: i32,
    _dx_bitmap: i32,
    _dy_bitmap: i32,
    _struct_size: u32,
) -> u64 {
    create_control_window("ToolbarWindow32", style, 0, 0, 0, 0, parent, id as u64)
}

extern "win64" fn CreateToolbar(_hwnd_parent: u64) -> u64 {
    0
}

extern "win64" fn CreateMappedBitmap(_inst: u64, _id: u64, _flags: u32, _color_map: u64, _num_colors: i32) -> u64 {
    0
}

extern "win64" fn MakeDragList(_list: u64) -> i32 {
    FALSE
}

extern "win64" fn DrawInsert(_parent: u64, _list: u64, _index: i32) {}

extern "win64" fn LBItemFromPt(_list: u64, _pt: u64, _auto_scroll: i32) -> i32 {
    -1
}

extern "win64" fn _TrackMouseEvent(tme: u64) -> i32 {
    let p = user32_proc("TrackMouseEvent");
    if p == 0 {
        return FALSE;
    }
    // SAFETY: user32 TrackMouseEvent takes TRACKMOUSEEVENT*.
    let f: extern "win64" fn(u64) -> i32 = unsafe { core::mem::transmute(p) };
    f(tme)
}

extern "win64" fn InitCommonControls() {
    register_extra_classes();
}

pub(crate) fn init_address() -> u64 {
    InitCommonControls as *const () as u64
}

// ---- additional common-control and FlatSB exports ---------------------------------------

extern "win64" fn ImageList_BeginDrag(_list: u64, _track: i32, _hot_x: i32, _hot_y: i32) -> i32 {
    FALSE
}
extern "win64" fn ImageList_EndDrag() {}
extern "win64" fn ImageList_DragEnter(_hwnd: u64, _x: i32, _y: i32) -> i32 {
    FALSE
}
extern "win64" fn ImageList_DragLeave(_hwnd: u64) -> i32 {
    FALSE
}
extern "win64" fn ImageList_DragMove(_x: i32, _y: i32) -> i32 {
    FALSE
}
extern "win64" fn ImageList_DragShowNolock(_show: i32) -> i32 {
    FALSE
}
extern "win64" fn ImageList_GetDragImage(_pt: u64, _hot: u64) -> u64 {
    0
}
extern "win64" fn ImageList_SetDragCursorImage(_list: u64, _index: i32, _hot_x: i32, _hot_y: i32) -> i32 {
    FALSE
}
extern "win64" fn ImageList_GetIcon(_list: u64, _index: i32, _flags: u32) -> u64 {
    0
}
extern "win64" fn ImageList_GetImageInfo(_list: u64, _index: i32, _info: u64) -> i32 {
    FALSE
}
extern "win64" fn ImageList_GetImageRect(_list: u64, _index: i32, _rect: u64) -> i32 {
    FALSE
}

extern "win64" fn ImageList_Merge(_list1: u64, _i1: i32, _list2: u64, _i2: i32, _dx: i32, _dy: i32) -> u64 {
    0
}
extern "win64" fn ImageList_Read(_stream: u64) -> u64 {
    0
}
extern "win64" fn ImageList_Write(_list: u64, _stream: u64) -> i32 {
    FALSE
}
extern "win64" fn ImageList_SetImageCount(list: u64, count: u32) -> i32 {
    let mut lists = IMAGE_LISTS.lock().unwrap();
    let Some(m) = lists.get_mut(&list) else { return FALSE };
    m.count = count as i32;
    TRUE
}
extern "win64" fn ImageList_SetFilter(_list: u64, _filter: u32) -> i32 {
    FALSE
}

extern "win64" fn InitializeFlatSB(_hwnd: u64) -> i32 {
    0
}
extern "win64" fn UninitializeFlatSB(_hwnd: u64) -> i32 {
    0
}
extern "win64" fn FlatSB_EnableScrollBar(_hwnd: u64, _flags: u32) -> i32 {
    FALSE
}
extern "win64" fn FlatSB_ShowScrollBar(_hwnd: u64, _bar: i32, _show: i32) -> i32 {
    FALSE
}
extern "win64" fn FlatSB_GetScrollRange(_hwnd: u64, _bar: i32, _lo: u64, _hi: u64) -> i32 {
    FALSE
}
extern "win64" fn FlatSB_SetScrollRange(_hwnd: u64, _bar: i32, _lo: i32, _hi: i32) -> i32 {
    FALSE
}
extern "win64" fn FlatSB_GetScrollInfo(_hwnd: u64, _bar: i32, _info: u64) -> i32 {
    FALSE
}
extern "win64" fn FlatSB_SetScrollInfo(_hwnd: u64, _bar: i32, _info: u64, _redraw: i32) -> i32 {
    FALSE
}
extern "win64" fn FlatSB_GetScrollPos(_hwnd: u64, _bar: i32) -> i32 {
    0
}
extern "win64" fn FlatSB_SetScrollPos(_hwnd: u64, _bar: i32, _pos: i32, _redraw: i32) -> i32 {
    0
}
extern "win64" fn FlatSB_GetScrollProp(_hwnd: u64, _prop: i32, _value: u64) -> i32 {
    FALSE
}
extern "win64" fn FlatSB_SetScrollProp(_hwnd: u64, _prop: u32, _value: i64, _redraw: i32) -> i32 {
    FALSE
}
extern "win64" fn FlatSB_GetScrollPropPtr(_hwnd: u64, _prop: i32, _value: u64) -> i32 {
    FALSE
}

extern "win64" fn GetEffectiveClientRect(_hwnd: u64, _rect: u64, _info: u64) {}
/// DrawStatusTextW: draw the status-bar text in one line, vertically
/// centred, through user32 DrawTextW. The sunken border is purely decorative
/// and is not drawn.
extern "win64" fn DrawStatusTextW(dc: u64, rect: u64, text: u64, _flags: u32) {
    let p = user32_proc("DrawTextW");
    if p == 0 || dc == 0 || rect == 0 || text == 0 {
        return;
    }
    // SAFETY: user32 DrawTextW(HDC, LPCWSTR, int, LPRECT, UINT).
    let draw: extern "win64" fn(u64, u64, i32, u64, u32) -> i32 = unsafe { core::mem::transmute(p) };
    let _ = draw(dc, text, -1, rect, 0x20 | 0x4 | 0x8000); // DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX
}

extern "win64" fn DrawStatusTextA(dc: u64, rect: u64, text: u64, flags: u32) {
    if text == 0 {
        return;
    }
    let Some(s) = (unsafe { path::ansi_to_string(text as *const u8) }) else { return };
    let units = wide_z(&s);
    DrawStatusTextW(dc, rect, units.as_ptr() as u64, flags);
}

/// DllGetVersion for comctl32: reports version 6.10 of the common controls.
extern "win64" fn DllGetVersion(version: *mut u8) -> u32 {
    if version.is_null() {
        return 0x8007_0057; // E_INVALIDARG
    }
    let p = version as u64;
    // SAFETY: the caller's DLLVERSIONINFO starts with cbSize.
    if unsafe { core::ptr::read_unaligned(version as *const u32) } != 20 {
        return 0x8007_0057;
    }
    // SAFETY: the caller's 20-byte DLLVERSIONINFO.
    unsafe {
        core::ptr::write_unaligned((p + 4) as *mut u32, 6); // dwMajorVersion
        core::ptr::write_unaligned((p + 8) as *mut u32, 10); // dwMinorVersion
        core::ptr::write_unaligned((p + 12) as *mut u32, 0); // dwBuildNumber
        core::ptr::write_unaligned((p + 16) as *mut u32, 2); // dwPlatformID (Win32 NT)
    }
    0
}

// Undocumented legacy names exported by comctl32: the ANSI forms.
extern "win64" fn CreateStatusWindowLegacy(style: u32, text: *const u8, parent: u64, id: u32) -> u64 {
    CreateStatusWindowA(style, text, parent, id)
}
extern "win64" fn DrawStatusTextLegacy(dc: u64, rect: u64, text: u64, flags: u32) {
    DrawStatusTextA(dc, rect, text, flags)
}
extern "win64" fn PropertySheetLegacy(header: u64) -> i64 {
    PropertySheetA(header)
}
extern "win64" fn CreatePropertySheetPageLegacy(page: u64) -> u64 {
    CreatePropertySheetPageA(page)
}
extern "win64" fn MenuHelp(_msg: u32, _wparam: u64, _lparam: i64, _main: u64, _inst: u64, _help: u64) {}
extern "win64" fn ShowHideMenuCtl(_hwnd: u64, _flags: u64, _info: u64) -> i32 {
    FALSE
}
extern "win64" fn GetMUILanguage() -> u16 {
    0x0409
}
extern "win64" fn InitMUILanguage(_lang: u16) {}
extern "win64" fn RegisterClassNameW(_inst: u64, _name: *const u16) -> i32 {
    FALSE
}
extern "win64" fn Str_SetPtrW(ppsz: *mut u64, psz: *const u16) -> i32 {
    if ppsz.is_null() {
        return FALSE;
    }
    let new = if psz.is_null() {
        0
    } else {
        let s = unsafe { path::wide_to_string(psz) }.unwrap_or_default();
        let units = wide_z(&s);
        let p = crate::ole32::CoTaskMemAlloc(units.len() * 2);
        if p == 0 {
            return FALSE;
        }
        unsafe { core::ptr::copy_nonoverlapping(units.as_ptr(), p as *mut u16, units.len()) };
        p
    };
    let old = unsafe { core::mem::replace(&mut *ppsz, new) };
    if old != 0 {
        crate::ole32::CoTaskMemFree(old);
    }
    TRUE
}
extern "win64" fn DPA_GetSize(h: u64) -> u64 {
    let Some(d) = dpa(h) else { return 0 };
    (d.ptrs as usize + d.items.capacity() * 8) as u64
}

// ---- exports ----------------------------------------------------------------------------

pub fn exports() -> Vec<(&'static str, u64)> {
    export_table![
        ImageList_Create,
        ImageList_AddMasked,
        ImageList_Add,
        ImageList_AddIcon,
        ImageList_ReplaceIcon,
        ImageList_Destroy,
        ImageList_Duplicate,
        ImageList_GetImageCount,
        ImageList_GetIconSize,
        ImageList_SetIconSize,
        ImageList_GetBkColor,
        ImageList_SetBkColor,
        ImageList_GetFlags,
        ImageList_SetFlags,
        ImageList_SetOverlayImage,
        ImageList_Remove,
        ImageList_RemoveAll,
        ImageList_Replace,
        ImageList_Copy,
        ImageList_Draw,
        ImageList_DrawEx,
        ImageList_DrawIndirect,
        InitCommonControls,
        CreateStatusWindowW,
        CreateStatusWindowA,
        PropertySheetW,
        PropertySheetA,
        CreatePropertySheetPageW,
        CreatePropertySheetPageA,
        DestroyPropertySheetPage,
        CreateUpDownControl,
        CreateToolbarEx,
        CreateToolbar,
        CreateMappedBitmap,
        MakeDragList,
        DrawInsert,
        LBItemFromPt,
        _TrackMouseEvent,
        DPA_Create,
        DPA_CreateEx,
        DPA_Destroy,
        DPA_Clone,
        DPA_Grow,
        DPA_InsertPtr,
        DPA_DeletePtr,
        DPA_DeleteAllPtrs,
        DPA_GetPtr,
        DPA_GetPtrIndex,
        DPA_SetPtr,
        DPA_Sort,
        DPA_Search,
        DPA_EnumCallback,
        DPA_DestroyCallback,
        DPA_LoadStream,
        DPA_SaveStream,
        DPA_Merge,
        DSA_Create,
        DSA_Destroy,
        DSA_GetSize,
        DSA_Clone,
        DSA_GetItemPtr,
        DSA_GetItem,
        DSA_SetItem,
        DSA_InsertItem,
        DSA_DeleteItem,
        DSA_DeleteAllItems,
        DSA_EnumCallback,
        DSA_DestroyCallback,
        DSA_Sort,
        CreateMRUListW,
        AddMRUStringW,
        EnumMRUListW,
        FreeMRUList,
        SetWindowSubclass,
        RemoveWindowSubclass,
        GetWindowSubclass,
        DefSubclassProc,
        ImageList_BeginDrag,
        ImageList_EndDrag,
        ImageList_DragEnter,
        ImageList_DragLeave,
        ImageList_DragMove,
        ImageList_DragShowNolock,
        ImageList_GetDragImage,
        ImageList_SetDragCursorImage,
        ImageList_GetIcon,
        ImageList_GetImageInfo,
        ImageList_GetImageRect,
        ImageList_LoadImageW,
        ImageList_LoadImageA,
        ImageList_Merge,
        ImageList_Read,
        ImageList_Write,
        ImageList_SetImageCount,
        ImageList_SetFilter,
        InitializeFlatSB,
        UninitializeFlatSB,
        FlatSB_EnableScrollBar,
        FlatSB_ShowScrollBar,
        FlatSB_GetScrollRange,
        FlatSB_SetScrollRange,
        FlatSB_GetScrollInfo,
        FlatSB_SetScrollInfo,
        FlatSB_GetScrollPos,
        FlatSB_SetScrollPos,
        FlatSB_GetScrollProp,
        FlatSB_SetScrollProp,
        FlatSB_GetScrollPropPtr,
        GetEffectiveClientRect,
        DrawStatusTextW,
        DrawStatusTextA,
        MenuHelp,
        ShowHideMenuCtl,
        GetMUILanguage,
        InitMUILanguage,
        RegisterClassNameW,
        Str_SetPtrW,
        DPA_GetSize,
        DllGetVersion,
    ]
    .into_iter()
    .chain([
        ("ImageList_LoadImage", ImageList_LoadImageA as *const () as usize as u64),
        ("CreateStatusWindow", CreateStatusWindowLegacy as *const () as usize as u64),
        ("DrawStatusText", DrawStatusTextLegacy as *const () as usize as u64),
        ("PropertySheet", PropertySheetLegacy as *const () as usize as u64),
        ("CreatePropertySheetPage", CreatePropertySheetPageLegacy as *const () as usize as u64),
    ])
    .collect()
}

pub fn ordinals() -> Vec<(u16, u64)> {
    alloc::vec![(17, init_address())]
}
