// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Native PE32+ GUI window (`fernt-pe-gui.exe`) using `user32.dll` and `gdi32.dll`.

#![no_std]
#![no_main]

use pe_rt::gui::{
    BeginPaint, CreateWindowExW, DefWindowProcW, DispatchMessageW, EndPaint, GetMessageW, Msg, PaintStruct,
    PostQuitMessage, RegisterClassW, ShowWindow, TextOutW, TranslateMessage, WndClassW, COLOR_WINDOW, CW_USEDEFAULT,
    SW_SHOWDEFAULT, WM_DESTROY, WM_PAINT, WS_OVERLAPPEDWINDOW,
};
use pe_rt::{exit, utf16_nul};

unsafe extern "system" fn wnd_proc(hwnd: usize, msg: u32, wp: usize, lp: isize) -> isize {
    match msg {
        WM_PAINT => {
            let mut ps = PaintStruct::default();
            let hdc = unsafe { BeginPaint(hwnd, &mut ps) };
            let text: [u16; 21] = [
                b'F' as u16,
                b'e' as u16,
                b'r' as u16,
                b'N' as u16,
                b'T' as u16,
                b' ' as u16,
                b'P' as u16,
                b'E' as u16,
                b'3' as u16,
                b'2' as u16,
                b'+' as u16,
                b' ' as u16,
                b'W' as u16,
                b'i' as u16,
                b'n' as u16,
                b'd' as u16,
                b'o' as u16,
                b'w' as u16,
                b'!' as u16,
                b' ' as u16,
                0,
            ];
            unsafe { TextOutW(hdc, 24, 24, text.as_ptr(), 19) };
            unsafe { EndPaint(hwnd, &ps) };
            0
        }
        WM_DESTROY => {
            unsafe { PostQuitMessage(0) };
            0
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wp, lp) },
    }
}

#[no_mangle]
pub extern "C" fn mainCRTStartup() -> ! {
    let class = utf16_nul("FerNTPeGui");
    let title = utf16_nul("FerNT PE32+");
    let wc = WndClassW {
        style: 0,
        lpfn_wnd_proc: wnd_proc,
        cb_cls_extra: 0,
        cb_wnd_extra: 0,
        h_instance: 0,
        h_icon: 0,
        h_cursor: 0,
        hbr_background: COLOR_WINDOW as usize,
        lpsz_menu_name: core::ptr::null(),
        lpsz_class_name: class.as_ptr(),
    };
    unsafe {
        if RegisterClassW(&wc) == 0 {
            exit(1);
        }
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPEDWINDOW,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            480,
            240,
            0,
            0,
            0,
            core::ptr::null_mut(),
        );
        if hwnd == 0 {
            exit(1);
        }
        ShowWindow(hwnd, SW_SHOWDEFAULT);
        let mut msg = Msg::default();
        while GetMessageW(&mut msg, 0, 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    exit(0);
}
