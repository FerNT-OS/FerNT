//! Additional user32 helpers used by real applications: menu queries and
//! modifications, dialog button helpers, DPI context queries, scroll-bar
//! ranges and clipboard format helpers.
#![allow(non_snake_case)]

use super::*;

const MF_BYPOSITION: u32 = 0x400;
const MF_POPUP: u32 = 0x10;
const MF_BITMAP: u32 = 0x4;
const MF_OWNERDRAW: u32 = 0x100;
const MF_SEPARATOR: u32 = 0x800;
const MF_CHECKED: u32 = 0x8;
const MF_RADIOCHECK: u32 = 0x200;
const MF_DEFAULT: u32 = 0x1000;
const ERROR_INVALID_MENU_HANDLE: u32 = 1401;
const ERROR_MENU_ITEM_NOT_FOUND: u32 = 1456;
const ERROR_MOD_NOT_FOUND: u32 = 126;

fn is_text_item(flags: u32) -> bool {
    if flags & MF_SEPARATOR != 0 {
        return false;
    }
    if flags & (MF_BITMAP | MF_OWNERDRAW) != 0 && flags & MF_POPUP == 0 {
        return false;
    }
    true
}

// ---- menus ---------------------------------------------------------------------------------

extern "win64" fn GetSubMenu(menu: u64, position: i32) -> u64 {
    if position < 0 {
        return 0;
    }
    with(|g| {
        let Some(m) = g.menus.get(&menu) else { return fail(ERROR_INVALID_MENU_HANDLE, 0) };
        match m.items.get(position as usize) {
            Some(it) if it.flags & MF_POPUP != 0 => it.id,
            _ => 0,
        }
    })
}

extern "win64" fn GetMenuItemID(menu: u64, position: i32) -> u32 {
    if position < 0 {
        return u32::MAX;
    }
    with(|g| {
        let Some(m) = g.menus.get(&menu) else { return fail(ERROR_INVALID_MENU_HANDLE, u32::MAX) };
        match m.items.get(position as usize) {
            Some(it) if it.flags & (MF_POPUP | MF_SEPARATOR) == 0 => it.id as u32,
            _ => u32::MAX,
        }
    })
}

fn menu_string(menu: u64, item: u32, flags: u32) -> Option<String> {
    with(|g| -> Result<Option<String>, u32> {
        if !g.menus.contains_key(&menu) {
            return Err(ERROR_INVALID_MENU_HANDLE);
        }
        let Some((handle, index)) = menu_item(g, menu, item, flags & MF_BYPOSITION != 0, 0) else {
            return Err(ERROR_MENU_ITEM_NOT_FOUND);
        };
        let it = &g.menus.get(&handle).ok_or(ERROR_INVALID_MENU_HANDLE)?.items[index];
        if it.flags & (MF_SEPARATOR | MF_BITMAP | MF_OWNERDRAW) != 0 {
            Ok(None)
        } else {
            Ok(Some(it.text.clone().unwrap_or_default()))
        }
    })
    .ok()
    .flatten()
}

extern "win64" fn GetMenuStringW(menu: u64, item: u32, buf: *mut u16, max: i32, flags: u32) -> i32 {
    let text = match menu_string(menu, item, flags) {
        Some(t) => t,
        None => {
            // Validate the handle / item for the documented last error.
            let err = with(|g| {
                if !g.menus.contains_key(&menu) {
                    Some(ERROR_INVALID_MENU_HANDLE)
                } else if menu_item(g, menu, item, flags & MF_BYPOSITION != 0, 0).is_none() {
                    Some(ERROR_MENU_ITEM_NOT_FOUND)
                } else {
                    None
                }
            });
            if let Some(e) = err {
                return fail(e, 0);
            }
            return 0;
        }
    };
    let units: Vec<u16> = text.encode_utf16().collect();
    if buf.is_null() {
        return units.len() as i32;
    }
    if max <= 0 {
        return 0;
    }
    let n = units.len().min(max as usize - 1);
    // SAFETY: the caller's buffer of max UTF-16 units.
    unsafe {
        core::ptr::copy_nonoverlapping(units.as_ptr(), buf, n);
        *buf.add(n) = 0;
    }
    n as i32
}

extern "win64" fn GetMenuStringA(menu: u64, item: u32, buf: *mut u8, max: i32, flags: u32) -> i32 {
    let text = match menu_string(menu, item, flags) {
        Some(t) => t,
        None => {
            let err = with(|g| {
                if !g.menus.contains_key(&menu) {
                    Some(ERROR_INVALID_MENU_HANDLE)
                } else if menu_item(g, menu, item, flags & MF_BYPOSITION != 0, 0).is_none() {
                    Some(ERROR_MENU_ITEM_NOT_FOUND)
                } else {
                    None
                }
            });
            if let Some(e) = err {
                return fail(e, 0);
            }
            return 0;
        }
    };
    let bytes = text.as_bytes();
    if buf.is_null() {
        return bytes.len() as i32;
    }
    if max <= 0 {
        return 0;
    }
    let n = bytes.len().min(max as usize - 1);
    // SAFETY: the caller's buffer of max bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, n);
        *buf.add(n) = 0;
    }
    n as i32
}

extern "win64" fn ModifyMenuW(menu: u64, position: u32, flags: u32, id: u64, item: *const u16) -> Bool {
    let (text, data) = if !is_text_item(flags) {
        (None, if flags & (MF_BITMAP | MF_OWNERDRAW) != 0 { item as u64 } else { 0 })
    } else {
        match wide(item) {
            Some(s) => (Some(s), 0),
            None => return fail(ERROR_INVALID_PARAMETER, FALSE),
        }
    };
    with(|g| {
        if !g.menus.contains_key(&menu) {
            return fail(ERROR_INVALID_MENU_HANDLE, FALSE);
        }
        let found = if flags & MF_BYPOSITION != 0 {
            g.menus.get(&menu).and_then(|m| ((position as usize) < m.items.len()).then_some((menu, position as usize)))
        } else {
            menu_item(g, menu, position, false, 0)
        };
        let Some((handle, index)) = found else { return fail(ERROR_MENU_ITEM_NOT_FOUND, FALSE) };
        if flags & MF_POPUP != 0 {
            if id == handle || !g.menus.contains_key(&id) || menu_contains(g, id, handle, 0) {
                return fail(ERROR_INVALID_PARAMETER, FALSE);
            }
            let shared = g.menus.iter().any(|(&mh, m)| {
                m.items
                    .iter()
                    .enumerate()
                    .any(|(i, it)| it.flags & MF_POPUP != 0 && it.id == id && !(mh == handle && i == index))
            });
            if shared {
                return fail(ERROR_INVALID_PARAMETER, FALSE);
            }
        }
        let old = g.menus.get(&handle).expect("located menu").items[index].clone();
        let old_popup = if old.flags & MF_POPUP != 0 { old.id } else { 0 };
        g.menus.get_mut(&handle).expect("located menu").items[index] = MenuItem { id, flags, text, data };
        if old_popup != 0 && !(flags & MF_POPUP != 0 && id == old_popup) {
            destroy_menu(g, old_popup);
        }
        TRUE
    })
}

extern "win64" fn ModifyMenuA(menu: u64, position: u32, flags: u32, id: u64, item: *const u8) -> Bool {
    if !is_text_item(flags) {
        return ModifyMenuW(menu, position, flags, id, item as *const u16);
    }
    let converted = if item.is_null() {
        None
    } else {
        match unsafe { path::ansi_to_string(item) } {
            Some(s) => Some(s.encode_utf16().chain(core::iter::once(0)).collect::<Vec<u16>>()),
            None => return fail(ERROR_INVALID_PARAMETER, FALSE),
        }
    };
    let ptr = converted.as_ref().map_or(core::ptr::null(), |v| v.as_ptr());
    ModifyMenuW(menu, position, flags, id, ptr)
}

extern "win64" fn RemoveMenu(menu: u64, position: u32, flags: u32) -> Bool {
    with(|g| {
        if !g.menus.contains_key(&menu) {
            return fail(ERROR_INVALID_MENU_HANDLE, FALSE);
        }
        let Some((handle, index)) = menu_item(g, menu, position, flags & MF_BYPOSITION != 0, 0) else {
            return fail(ERROR_MENU_ITEM_NOT_FOUND, FALSE);
        };
        g.menus.get_mut(&handle).expect("located menu").items.remove(index);
        TRUE
    })
}

extern "win64" fn CheckMenuRadioItem(menu: u64, first: u32, last: u32, check: u32, flags: u32) -> Bool {
    let by_pos = flags & MF_BYPOSITION != 0;
    with(|g| {
        let Some(m) = g.menus.get(&menu) else { return fail(ERROR_INVALID_MENU_HANDLE, FALSE) };
        let (first_i, last_i, check_i) = if by_pos {
            let (a, b, c) = (first as usize, last as usize, check as usize);
            if a > b || b >= m.items.len() || c < a || c > b {
                return fail(ERROR_MENU_ITEM_NOT_FOUND, FALSE);
            }
            (a, b, c)
        } else {
            let find = |id: u32| m.items.iter().position(|it| it.flags & MF_POPUP == 0 && it.id == id as u64);
            let (Some(a), Some(b), Some(c)) = (find(first), find(last), find(check)) else {
                return fail(ERROR_MENU_ITEM_NOT_FOUND, FALSE);
            };
            if a > b || c < a || c > b {
                return fail(ERROR_MENU_ITEM_NOT_FOUND, FALSE);
            }
            (a, b, c)
        };
        let m = g.menus.get_mut(&menu).expect("located menu");
        for i in first_i..=last_i {
            let it = &mut m.items[i];
            if i == check_i {
                it.flags |= MF_CHECKED | MF_RADIOCHECK;
            } else {
                it.flags &= !(MF_CHECKED | MF_RADIOCHECK);
            }
        }
        TRUE
    })
}

extern "win64" fn GetMenuDefaultItem(menu: u64, by_pos: u32, flags: u32) -> u32 {
    with(|g| {
        let Some(m) = g.menus.get(&menu) else { return fail(ERROR_INVALID_MENU_HANDLE, u32::MAX) };
        let disabled_ok = flags & 1 != 0; // GMDI_USEDISABLED
        for (i, it) in m.items.iter().enumerate() {
            if it.flags & MF_DEFAULT == 0 {
                continue;
            }
            if !disabled_ok && it.flags & 3 != 0 {
                continue;
            }
            return if by_pos != 0 { i as u32 } else { it.id as u32 };
        }
        u32::MAX
    })
}

/// GetMenuItemInfoA: the ANSI form of the MENUITEMINFO query. Layout is the
/// same as MENUITEMINFOW; only dwTypeData is an ANSI string and cch counts
/// its characters (bytes here).
extern "win64" fn GetMenuItemInfoA(menu: u64, item: u32, by_pos: Bool, info: *mut u8) -> Bool {
    const MIIM_STATE: u32 = 0x1;
    const MIIM_ID: u32 = 0x2;
    const MIIM_SUBMENU: u32 = 0x4;
    const MIIM_CHECKMARKS: u32 = 0x8;
    const MIIM_TYPE: u32 = 0x10;
    const MIIM_DATA: u32 = 0x20;
    const MIIM_STRING: u32 = 0x40;
    const MIIM_BITMAP: u32 = 0x80;
    const MIIM_FTYPE: u32 = 0x100;
    let (size, sub_at, data_at, text_at, cch_at, bmp_at) = client::menuiteminfo();
    if info.is_null() || unsafe { teb::get::<u32>(info as u64, 0) } != size {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    let p = info as u64;
    // SAFETY: a MENUITEMINFOA of the size just checked.
    let mask = unsafe { teb::get::<u32>(p, 4) };
    let found = with(|g| {
        let (handle, index) = menu_item(g, menu, item, by_pos != 0, 0)?;
        g.menus.get(&handle)?.items.get(index).cloned()
    });
    let Some(it) = found else {
        return if with(|g| g.menus.contains_key(&menu)) {
            fail(ERROR_MENU_ITEM_NOT_FOUND, FALSE)
        } else {
            fail(ERROR_INVALID_MENU_HANDLE, FALSE)
        };
    };
    let popup = it.flags & MF_POPUP != 0;
    let kind = it.flags & (MF_SEPARATOR | MF_BITMAP | MF_OWNERDRAW | 0x200 | 0x20 | 0x40 | 0x4000);
    // SAFETY: as above.
    unsafe {
        if mask & MIIM_STATE != 0 {
            teb::put(p, 12, it.flags & (0x1 | 0x2 | 0x8 | 0x80 | 0x1000));
        }
        if mask & MIIM_ID != 0 {
            teb::put(p, 16, it.id as u32);
        }
        if mask & MIIM_SUBMENU != 0 {
            client::put_ptr(p, sub_at, if popup { it.id } else { 0 });
        }
        if mask & MIIM_CHECKMARKS != 0 {
            let (checked, unchecked) = if crate::wow64::is_active() { (24, 28) } else { (32, 40) };
            client::put_ptr(p, checked, 0);
            client::put_ptr(p, unchecked, 0);
        }
        if mask & (MIIM_TYPE | MIIM_FTYPE) != 0 {
            teb::put(p, 8, kind);
        }
        if mask & MIIM_DATA != 0 {
            client::put_ptr(p, data_at, it.data);
        }
        if mask & MIIM_BITMAP != 0 {
            client::put_ptr(p, bmp_at, if it.flags & MF_BITMAP != 0 { it.data } else { 0 });
        }
        if mask & (MIIM_STRING | MIIM_TYPE) != 0 && it.flags & (MF_SEPARATOR | MF_BITMAP | MF_OWNERDRAW) == 0 {
            let bytes = it.text.as_deref().unwrap_or("").as_bytes();
            let buf = client::get_ptr(p, text_at) as *mut u8;
            let cap = teb::get::<u32>(p, cch_at as usize) as usize;
            if !buf.is_null() && cap > 0 {
                let n = bytes.len().min(cap - 1);
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, n);
                *buf.add(n) = 0;
                teb::put(p, cch_at as usize, n as u32);
            } else {
                teb::put(p, cch_at as usize, bytes.len() as u32);
            }
        }
    }
    TRUE
}

extern "win64" fn SetMenuItemInfoA(menu: u64, item: u32, by_pos: Bool, info: *const u8) -> Bool {
    const MIIM_TYPE: u32 = 0x10;
    const MIIM_STRING: u32 = 0x40;
    let (size, _, _, text_at, _, _) = client::menuiteminfo();
    if info.is_null() || unsafe { teb::get::<u32>(info as u64, 0) } != size {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    #[repr(align(8))]
    struct Aligned([u8; 80]);
    let mut temp = Aligned([0; 80]);
    // SAFETY: the caller's MENUITEMINFOA of the checked size, at most 80 bytes.
    unsafe { core::ptr::copy_nonoverlapping(info, temp.0.as_mut_ptr(), size as usize) };
    let base = info as u64;
    let mask = unsafe { teb::get::<u32>(base, 4) };
    let kind = unsafe { teb::get::<u32>(base, 8) };
    let text_ptr = unsafe { client::get_ptr(base, text_at) };
    let wide_units = if mask & (MIIM_STRING | MIIM_TYPE) != 0
        && (mask & MIIM_STRING != 0 || kind & MF_SEPARATOR == 0)
        && text_ptr != 0
    {
        match unsafe { path::ansi_to_string(text_ptr as *const u8) } {
            Some(s) => {
                let units: Vec<u16> = s.encode_utf16().chain(core::iter::once(0)).collect();
                Some(units)
            }
            None => return fail(ERROR_INVALID_PARAMETER, FALSE),
        }
    } else {
        None
    };
    if let Some(units) = &wide_units {
        // SAFETY: the aligned local MENUITEMINFO copy is writable.
        unsafe { client::put_ptr(temp.0.as_mut_ptr() as u64, text_at, units.as_ptr() as u64) };
    }
    super::SetMenuItemInfoW(menu, item, by_pos, temp.0.as_ptr())
}

// ---- dialogs -------------------------------------------------------------------------------

extern "win64" fn GetDlgItemTextA(dialog: u64, id: i32, buf: *mut u8, max: i32) -> u32 {
    let item = GetDlgItem(dialog, id);
    if item == 0 {
        0
    } else {
        GetWindowTextA(item, buf, max) as u32
    }
}

extern "win64" fn IsDlgButtonChecked(dialog: u64, id: i32) -> u32 {
    let item = GetDlgItem(dialog, id);
    if item == 0 {
        return 0;
    }
    with(|g| g.windows.get(&item).map_or(0, |w| w.check_state & 3))
}

extern "win64" fn CheckRadioButton(dialog: u64, first: i32, last: i32, check: i32) -> Bool {
    if check < first || check > last {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    if !is_window(dialog) {
        return fail(ERROR_INVALID_WINDOW_HANDLE, FALSE);
    }
    let children: Vec<(u64, i32)> = with(|g| {
        g.windows
            .iter()
            .filter_map(|(&h, w)| {
                (w.style & WS_CHILD != 0
                    && w.owner == dialog
                    && w.control_id as i32 >= first
                    && w.control_id as i32 <= last)
                    .then_some((h, w.control_id as i32))
            })
            .collect()
    });
    for (h, id) in children {
        SendMessageW(h, 0x00F1, if id == check { 1 } else { 0 }, 0); // BM_SETCHECK
    }
    TRUE
}

fn dlg_children(dialog: u64) -> Vec<u64> {
    let mut kids: Vec<(u64, u64)> = with(|g| {
        g.windows.iter().filter(|(_, w)| w.style & WS_CHILD != 0 && w.owner == dialog).map(|(&h, w)| (w.z, h)).collect()
    });
    kids.sort_by_key(|&(_, h)| h);
    kids.into_iter().map(|(_, h)| h).collect()
}

fn tab_stops(dialog: u64) -> Vec<u64> {
    let kids = dlg_children(dialog);
    with(|g| {
        kids.into_iter()
            .filter(|h| {
                g.windows.get(h).is_some_and(|w| {
                    w.style & 0x0001_0000 != 0 // WS_TABSTOP
                        && w.visible
                        && w.style & 0x0800_0000 == 0 // WS_DISABLED
                })
            })
            .collect()
    })
}

extern "win64" fn GetNextDlgTabItem(dialog: u64, ctl: u64, previous: Bool) -> u64 {
    if !is_window(dialog) {
        return fail(ERROR_INVALID_WINDOW_HANDLE, 0);
    }
    let stops = tab_stops(dialog);
    if stops.is_empty() {
        return 0;
    }
    let next = if ctl == 0 {
        if previous != 0 {
            stops[stops.len() - 1]
        } else {
            stops[0]
        }
    } else if let Some(i) = stops.iter().position(|&h| h == ctl) {
        if previous != 0 {
            stops[(i + stops.len() - 1) % stops.len()]
        } else {
            stops[(i + 1) % stops.len()]
        }
    } else if previous != 0 {
        stops[stops.len() - 1]
    } else {
        stops[0]
    };
    next
}

extern "win64" fn GetNextDlgGroupItem(dialog: u64, ctl: u64, previous: Bool) -> u64 {
    if !is_window(dialog) {
        return fail(ERROR_INVALID_WINDOW_HANDLE, 0);
    }
    let kids = dlg_children(dialog);
    let usable: Vec<u64> = with(|g| {
        kids.into_iter()
            .filter(|h| {
                g.windows.get(h).is_some_and(|w| w.style & 0x0001_0000 != 0 && w.visible && w.style & 0x0800_0000 == 0)
            })
            .collect()
    });
    if usable.is_empty() {
        return 0;
    }
    if ctl == 0 {
        return if previous != 0 { usable[usable.len() - 1] } else { usable[0] };
    }
    let Some(pos) = usable.iter().position(|&h| h == ctl) else {
        return if previous != 0 { usable[usable.len() - 1] } else { usable[0] };
    };
    // WS_GROUP (0x00020000) starts a new group. Move within the group and
    // wrap to the first/last control of the group.
    let group = with(|g| {
        let mut members = Vec::new();
        let start = usable.iter().rposition(|&h| g.windows.get(&h).is_some_and(|w| w.style & 0x0002_0000 != 0));
        let begin = start.filter(|&s| s <= pos).unwrap_or(0);
        for &h in &usable[begin..] {
            members.push(h);
            if h != ctl && g.windows.get(&h).is_some_and(|w| w.style & 0x0002_0000 != 0) {
                members.pop();
                break;
            }
        }
        members
    });
    if group.is_empty() {
        return ctl;
    }
    let i = group.iter().position(|&h| h == ctl).unwrap_or(0);
    if previous != 0 {
        group[(i + group.len() - 1) % group.len()]
    } else {
        group[(i + 1) % group.len()]
    }
}

fn related_to_dialog(dialog: u64, hwnd: u64) -> bool {
    if hwnd == dialog {
        return true;
    }
    with(|g| {
        let mut cur = hwnd;
        for _ in 0..=g.windows.len() {
            let Some(w) = g.windows.get(&cur) else { return false };
            if w.style & WS_CHILD == 0 {
                return false;
            }
            if w.owner == dialog {
                return true;
            }
            cur = w.owner;
        }
        false
    })
}

fn button_is_push(style: u32) -> bool {
    style & 0xF == 0 || style & 0xF == 1 // BS_PUSHBUTTON or BS_DEFPUSHBUTTON
}

fn find_dialog_button(dialog: u64, focus: u64) -> u64 {
    with(|g| {
        let class_is_button =
            |h: u64| g.windows.get(&h).is_some_and(|w| g.classes[w.class].name.eq_ignore_ascii_case("BUTTON"));
        let usable = |h: u64| g.windows.get(&h).is_some_and(|w| w.visible && w.style & 0x0800_0000 == 0);
        if focus != 0 && class_is_button(focus) && usable(focus) {
            if let Some(w) = g.windows.get(&focus) {
                if button_is_push(w.style) {
                    return focus;
                }
            }
        }
        g.windows
            .iter()
            .find_map(|(&h, w)| {
                (w.style & WS_CHILD != 0
                    && w.owner == dialog
                    && w.visible
                    && w.style & 0x0800_0000 == 0
                    && class_is_button(h)
                    && w.style & 0xF == 1)
                    .then_some(h)
            })
            .unwrap_or(0)
    })
}

pub(super) fn is_dialog_message_w(dialog: u64, msg: *const u8) -> Bool {
    if msg.is_null() || !is_window(dialog) {
        return fail(ERROR_INVALID_WINDOW_HANDLE, FALSE);
    }
    let m = read_msg(msg);
    if m.hwnd == 0 || !related_to_dialog(dialog, m.hwnd) {
        return FALSE;
    }
    if m.msg != 0x0100 && m.msg != 0x0104 {
        // WM_KEYDOWN / WM_SYSKEYDOWN
        return FALSE;
    }
    let vk = m.wparam as u32;
    match vk {
        0x09 => {
            // VK_TAB
            let shift = super::GetKeyState(0x10) < 0;
            let focus = with(|g| g.focus);
            let ctl = if focus != 0 && related_to_dialog(dialog, focus) { focus } else { 0 };
            let next = GetNextDlgTabItem(dialog, ctl, shift as Bool);
            if next != 0 && next != focus {
                super::SetFocus(next);
            }
            TRUE
        }
        0x0D => {
            // VK_RETURN: click the focused push button, else the default button.
            let focus = with(|g| g.focus);
            let button = find_dialog_button(dialog, focus);
            if button != 0 {
                SendMessageW(button, 0x00F5, 0, 0); // BM_CLICK
            } else {
                SendMessageW(dialog, WM_COMMAND, 1, 0); // IDOK
            }
            TRUE
        }
        0x1B => {
            // VK_ESCAPE
            SendMessageW(dialog, WM_COMMAND, 2, 0); // IDCANCEL
            TRUE
        }
        _ => FALSE,
    }
}

extern "win64" fn IsDialogMessageA(dialog: u64, msg: *const u8) -> Bool {
    is_dialog_message_w(dialog, msg)
}

extern "win64" fn IsDialogMessage(dialog: u64, msg: *const u8) -> Bool {
    is_dialog_message_w(dialog, msg)
}

// ---- window queries ------------------------------------------------------------------------

fn class_arg_wide(class: *const u16) -> Result<Option<String>, u32> {
    if class.is_null() {
        return Ok(None);
    }
    if (class as u64) < 0x10000 {
        let atom = class as usize;
        return match with(|g| atom.checked_sub(0xC001).and_then(|i| g.classes.get(i)).map(|k| k.name.clone())) {
            Some(name) => Ok(Some(name)),
            None => Err(1407), // ERROR_CANNOT_FIND_WND_CLASS
        };
    }
    match wide(class) {
        Some(name) => Ok(Some(name)),
        None => Err(ERROR_INVALID_PARAMETER),
    }
}

pub(super) fn find_window_ex_w(parent: u64, after: u64, class: *const u16, title: *const u16) -> u64 {
    if !title.is_null() && (title as u64) < 0x10000 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let want_class = match class_arg_wide(class) {
        Ok(c) => c,
        Err(e) => return fail(e, 0),
    };
    let want_title = wide(title);
    with(|g| {
        if parent != 0 && !g.windows.contains_key(&parent) {
            return fail(ERROR_INVALID_WINDOW_HANDLE, 0);
        }
        let mut candidates: Vec<(u64, u64)> = g
            .windows
            .iter()
            .filter(|(_, w)| if parent == 0 { is_top_level(w) } else { w.style & WS_CHILD != 0 && w.owner == parent })
            .map(|(&h, w)| (w.z, h))
            .collect();
        candidates.sort_by(|a, b| b.0.cmp(&a.0));
        let order: Vec<u64> = candidates.into_iter().map(|(_, h)| h).collect();
        let start = if after != 0 { order.iter().position(|&h| h == after).map_or(0, |i| i + 1) } else { 0 };
        for &h in &order[start.min(order.len())..] {
            let Some(w) = g.windows.get(&h) else { continue };
            let class_ok = want_class
                .as_ref()
                .is_none_or(|want| g.classes.get(w.class).is_some_and(|k| k.name.eq_ignore_ascii_case(want)));
            let title_ok = want_title.as_ref().is_none_or(|want| w.title.to_lowercase() == want.to_lowercase());
            if class_ok && title_ok {
                return h;
            }
        }
        0
    })
}

fn ansi_or_id(p: u64) -> Result<Option<Vec<u16>>, ()> {
    if p == 0 {
        return Ok(None);
    }
    if p < 0x10000 {
        return Ok(None);
    }
    match unsafe { path::ansi_to_wide(p as *const u8) } {
        Some(mut w) => {
            if w.last() != Some(&0) {
                w.push(0);
            }
            Ok(Some(w))
        }
        None => Err(()),
    }
}

extern "win64" fn FindWindowExA(parent: u64, after: u64, class: u64, title: u64) -> u64 {
    let (Ok(c), Ok(t)) = (ansi_or_id(class), ansi_or_id(title)) else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    let cptr = c.as_ref().map_or(class, |w| w.as_ptr() as u64) as *const u16;
    let tptr = t.as_ref().map_or(title, |w| w.as_ptr() as u64) as *const u16;
    find_window_ex_w(parent, after, cptr, tptr)
}

fn window_module_name(hwnd: u64, wide_out: bool, buf: u64, cch: u32) -> u32 {
    if !is_window(hwnd) {
        return fail(ERROR_INVALID_WINDOW_HANDLE, 0);
    }
    if let Some(pid) = window_process(hwnd) {
        if pid != crate::kernel32::pid() {
            return fail(ERROR_ACCESS_DENIED, 0);
        }
    }
    let Some(name) = crate::kernel32::module_name(0) else { return fail(ERROR_MOD_NOT_FOUND, 0) };
    if buf == 0 || cch == 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    if wide_out {
        let units: Vec<u16> = name.encode_utf16().collect();
        let n = units.len().min(cch as usize - 1);
        // SAFETY: the caller's buffer of cch UTF-16 units.
        unsafe {
            core::ptr::copy_nonoverlapping(units.as_ptr(), buf as *mut u16, n);
            *(buf as *mut u16).add(n) = 0;
        }
        n as u32
    } else {
        let bytes = name.as_bytes();
        let n = bytes.len().min(cch as usize - 1);
        // SAFETY: the caller's buffer of cch bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf as *mut u8, n);
            *(buf as *mut u8).add(n) = 0;
        }
        n as u32
    }
}

extern "win64" fn GetWindowModuleFileNameW(hwnd: u64, buf: *mut u16, cch: u32) -> u32 {
    window_module_name(hwnd, true, buf as u64, cch)
}

extern "win64" fn GetWindowModuleFileNameA(hwnd: u64, buf: *mut u8, cch: u32) -> u32 {
    window_module_name(hwnd, false, buf as u64, cch)
}

extern "win64" fn GetWindowModuleFileName(hwnd: u64, buf: *mut u8, cch: u32) -> u32 {
    GetWindowModuleFileNameA(hwnd, buf, cch)
}

extern "win64" fn PostThreadMessageA(tid: u32, msg: u32, w: u64, l: i64) -> Bool {
    super::PostThreadMessageW(tid, msg, w, l)
}

extern "win64" fn GetClassInfoExA(inst: u64, name: *const u8, out: *mut u8) -> Bool {
    if name.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY: NULL or the caller's NUL-terminated class name.
    let Some(w) = (unsafe { path::ansi_to_wide(name) }) else {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    };
    super::GetClassInfoExW(inst, w.as_ptr(), out)
}

// ---- DPI -----------------------------------------------------------------------------------

extern "win64" fn GetDpiForSystem() -> u32 {
    96
}

extern "win64" fn GetWindowDpiAwarenessContext(hwnd: u64) -> u64 {
    if !is_window(hwnd) {
        return fail(ERROR_INVALID_WINDOW_HANDLE, 0);
    }
    super::GetThreadDpiAwarenessContext()
}

extern "win64" fn GetDpiFromDpiAwarenessContext(ctx: u64) -> u32 {
    if !super::valid_dpi_context(ctx) {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    96
}

extern "win64" fn GetSystemDpiForProcess(process: u64) -> u32 {
    if process == 0 || process == crate::objects::CURRENT_PROCESS {
        return 96;
    }
    match crate::objects::get(process) {
        Some(crate::objects::Object::Process(_)) => 96,
        _ => fail(ERROR_INVALID_HANDLE, 0),
    }
}

// ---- scroll bars ---------------------------------------------------------------------------

const SIF_RANGE: u32 = 0x1;
const SIF_PAGE: u32 = 0x2;
const SIF_POS: u32 = 0x4;
const SIF_TRACKPOS: u32 = 0x10;
const SCROLLINFO_SIZE: u32 = 28;

fn scroll_bar_index(bar: i32) -> Option<usize> {
    (0..=2).contains(&bar).then_some(bar as usize)
}

extern "win64" fn SetScrollInfo(hwnd: u64, bar: i32, info: *const u8, redraw: i32) -> i32 {
    let Some(bi) = scroll_bar_index(bar) else { return fail(ERROR_INVALID_PARAMETER, 0) };
    if info.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let p = info as u64;
    // SAFETY: the caller's SCROLLINFO begins with cbSize.
    let (size, mask, min, max, page, pos) = unsafe {
        (
            teb::get::<u32>(p, 0),
            teb::get::<u32>(p, 4),
            teb::get::<i32>(p, 8),
            teb::get::<i32>(p, 12),
            teb::get::<u32>(p, 16),
            teb::get::<i32>(p, 20),
        )
    };
    if size != SCROLLINFO_SIZE {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    if mask & SIF_RANGE != 0 && max < min {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let old = with(|g| {
        let Some(w) = g.windows.get_mut(&hwnd) else { return fail(ERROR_INVALID_WINDOW_HANDLE, 0) };
        let old = w.scroll_pos[bi];
        if mask & SIF_RANGE != 0 {
            w.scroll_min[bi] = min;
            w.scroll_max[bi] = max;
        }
        if mask & SIF_PAGE != 0 {
            w.scroll_page[bi] = page;
        }
        if mask & SIF_POS != 0 {
            w.scroll_pos[bi] = pos;
        }
        let lo = w.scroll_min[bi];
        let hi = w.scroll_max[bi];
        let pg = w.scroll_page[bi];
        let max_pos = if pg > 1 { hi.saturating_sub(pg as i32 - 1) } else { hi };
        w.scroll_pos[bi] = w.scroll_pos[bi].clamp(lo, max_pos.max(lo));
        old
    });
    if redraw != 0 && is_window(hwnd) {
        InvalidateRect(hwnd, core::ptr::null(), FALSE);
    }
    old
}

extern "win64" fn GetScrollInfo(hwnd: u64, bar: i32, info: *mut u8) -> Bool {
    let Some(bi) = scroll_bar_index(bar) else { return fail(ERROR_INVALID_PARAMETER, FALSE) };
    if info.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    let p = info as u64;
    // SAFETY: the caller's SCROLLINFO begins with cbSize.
    let (size, mask) = unsafe { (teb::get::<u32>(p, 0), teb::get::<u32>(p, 4)) };
    if size != SCROLLINFO_SIZE {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    let state = with(|g| {
        let w = g.windows.get(&hwnd)?;
        Some((w.scroll_min[bi], w.scroll_max[bi], w.scroll_page[bi], w.scroll_pos[bi]))
    });
    let Some((min, max, page, pos)) = state else {
        return fail(ERROR_INVALID_WINDOW_HANDLE, FALSE);
    };
    // SAFETY: the caller's SCROLLINFO of 28 bytes.
    unsafe {
        if mask & SIF_RANGE != 0 {
            teb::put(p, 8, min);
            teb::put(p, 12, max);
        }
        if mask & SIF_PAGE != 0 {
            teb::put(p, 16, page);
        }
        if mask & SIF_POS != 0 {
            teb::put(p, 20, pos);
        }
        if mask & SIF_TRACKPOS != 0 {
            teb::put(p, 24, pos);
        }
    }
    TRUE
}

extern "win64" fn GetScrollRange(hwnd: u64, bar: i32, min: *mut i32, max: *mut i32) -> Bool {
    let Some(bi) = scroll_bar_index(bar) else { return fail(ERROR_INVALID_PARAMETER, FALSE) };
    if min.is_null() || max.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    let range = with(|g| g.windows.get(&hwnd).map(|w| (w.scroll_min[bi], w.scroll_max[bi])));
    let Some((lo, hi)) = range else { return fail(ERROR_INVALID_WINDOW_HANDLE, FALSE) };
    // SAFETY: the caller's out pointers.
    unsafe {
        *min = lo;
        *max = hi;
    }
    TRUE
}

extern "win64" fn SetScrollRange(hwnd: u64, bar: i32, min: i32, max: i32, redraw: Bool) -> Bool {
    let Some(bi) = scroll_bar_index(bar) else { return fail(ERROR_INVALID_PARAMETER, FALSE) };
    if max < min {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    let ok = with(|g| {
        let Some(w) = g.windows.get_mut(&hwnd) else { return fail(ERROR_INVALID_WINDOW_HANDLE, FALSE) };
        w.scroll_min[bi] = min;
        w.scroll_max[bi] = max;
        let pg = w.scroll_page[bi];
        let max_pos = if pg > 1 { max.saturating_sub(pg as i32 - 1) } else { max };
        w.scroll_pos[bi] = w.scroll_pos[bi].clamp(min, max_pos.max(min));
        TRUE
    });
    if ok != 0 && redraw != 0 {
        InvalidateRect(hwnd, core::ptr::null(), FALSE);
    }
    ok
}

extern "win64" fn ShowScrollBar(hwnd: u64, bar: i32, show: Bool) -> Bool {
    if !is_window(hwnd) {
        return fail(ERROR_INVALID_WINDOW_HANDLE, FALSE);
    }
    let bars: &[usize] = match bar {
        0 => &[0],
        1 => &[1],
        2 => &[2],
        3 => &[0, 1],
        _ => return fail(ERROR_INVALID_PARAMETER, FALSE),
    };
    with(|g| {
        let Some(w) = g.windows.get_mut(&hwnd) else { return fail(ERROR_INVALID_WINDOW_HANDLE, FALSE) };
        for &b in bars {
            w.scroll_show[b] = show != 0;
        }
        TRUE
    });
    InvalidateRect(hwnd, core::ptr::null(), FALSE);
    TRUE
}

// ---- clipboard helpers ---------------------------------------------------------------------

extern "win64" fn CountClipboardFormats() -> i32 {
    let mut count = 0i32;
    let mut next = 0u32;
    loop {
        next = EnumClipboardFormats(next);
        if next == 0 {
            break;
        }
        count += 1;
        if count > 4096 {
            break;
        }
    }
    count
}

extern "win64" fn GetPriorityClipboardFormat(list: *const u32, count: i32) -> i32 {
    if list.is_null() || count <= 0 || count > 4096 {
        return fail(ERROR_INVALID_PARAMETER, -1);
    }
    for i in 0..count as usize {
        // SAFETY: the caller's array of count format identifiers.
        let format = unsafe { *list.add(i) };
        if IsClipboardFormatAvailable(format) != 0 {
            return format as i32;
        }
    }
    0
}

pub(super) fn exports() -> Vec<(&'static str, u64)> {
    export_table![
        GetSubMenu,
        GetMenuItemID,
        GetMenuStringW,
        GetMenuStringA,
        ModifyMenuW,
        ModifyMenuA,
        RemoveMenu,
        CheckMenuRadioItem,
        GetMenuDefaultItem,
        GetMenuItemInfoA,
        SetMenuItemInfoA,
        GetDlgItemTextA,
        IsDlgButtonChecked,
        CheckRadioButton,
        GetNextDlgTabItem,
        GetNextDlgGroupItem,
        IsDialogMessageA,
        IsDialogMessage,
        FindWindowExA,
        GetWindowModuleFileNameW,
        GetWindowModuleFileNameA,
        GetWindowModuleFileName,
        PostThreadMessageA,
        GetClassInfoExA,
        GetDpiForSystem,
        GetWindowDpiAwarenessContext,
        GetDpiFromDpiAwarenessContext,
        GetSystemDpiForProcess,
        SetScrollInfo,
        GetScrollInfo,
        GetScrollRange,
        SetScrollRange,
        ShowScrollBar,
        CountClipboardFormats,
        GetPriorityClipboardFormat,
    ]
}
