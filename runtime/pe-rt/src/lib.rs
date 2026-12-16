// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Minimal `no_std` PE32+ runtime for native FerNT programs compiled for
//! `x86_64-pc-windows-gnullvm` and executed under `winrun` / `kernel32.dll`.
//!
//! Uses Rust's `#[link(name = "kernel32", kind = "raw-dylib")]` so binaries
//! import `kernel32.dll` directly without external MinGW import libraries.

#![no_std]

extern crate alloc;
#[cfg(not(target_os = "windows"))]
extern crate std;

use alloc::string::String;
use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::fmt::{self, Write};

pub const STD_INPUT_HANDLE: i32 = -10;
pub const STD_OUTPUT_HANDLE: i32 = -11;
pub const STD_ERROR_HANDLE: i32 = -12;
pub const INVALID_HANDLE_VALUE: isize = -1;

pub const GENERIC_READ: u32 = 0x8000_0000;
pub const GENERIC_WRITE: u32 = 0x4000_0000;
pub const FILE_SHARE_READ: u32 = 1;
pub const FILE_SHARE_WRITE: u32 = 2;
pub const CREATE_ALWAYS: u32 = 2;
pub const OPEN_EXISTING: u32 = 3;
pub const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
pub const INFINITE: u32 = 0xFFFF_FFFF;

#[repr(C)]
#[derive(Default)]
pub struct StartupInfoW {
    pub cb: u32,
    pub reserved: usize,
    pub desktop: usize,
    pub title: usize,
    pub x: u32,
    pub y: u32,
    pub x_size: u32,
    pub y_size: u32,
    pub x_count_chars: u32,
    pub y_count_chars: u32,
    pub fill_attribute: u32,
    pub flags: u32,
    pub show_window: u16,
    pub cb_reserved2: u16,
    pub lp_reserved2: usize,
    pub std_input: isize,
    pub std_output: isize,
    pub std_error: isize,
}

#[repr(C)]
#[derive(Default)]
pub struct ProcessInformation {
    pub process: isize,
    pub thread: isize,
    pub process_id: u32,
    pub thread_id: u32,
}

#[cfg(target_os = "windows")]
#[link(name = "kernel32", kind = "raw-dylib")]
extern "system" {
    pub fn ExitProcess(uExitCode: u32) -> !;
    pub fn GetStdHandle(nStdHandle: i32) -> isize;
    pub fn CreateFileW(
        lpFileName: *const u16,
        dwDesiredAccess: u32,
        dwShareMode: u32,
        lpSecurityAttributes: *mut core::ffi::c_void,
        dwCreationDisposition: u32,
        dwFlagsAndAttributes: u32,
        hTemplateFile: isize,
    ) -> isize;
    pub fn ReadFile(
        hFile: isize,
        lpBuffer: *mut u8,
        nNumberOfBytesToRead: u32,
        lpNumberOfBytesRead: *mut u32,
        lpOverlapped: *mut core::ffi::c_void,
    ) -> i32;
    pub fn WriteFile(
        hFile: isize,
        lpBuffer: *const u8,
        nNumberOfBytesToWrite: u32,
        lpNumberOfBytesWritten: *mut u32,
        lpOverlapped: *mut core::ffi::c_void,
    ) -> i32;
    pub fn CloseHandle(hObject: isize) -> i32;
    pub fn GetFileSizeEx(hFile: isize, lpFileSize: *mut i64) -> i32;
    pub fn DeleteFileW(lpFileName: *const u16) -> i32;
    pub fn CreateDirectoryW(lpPathName: *const u16, lpSecurityAttributes: *mut core::ffi::c_void) -> i32;
    pub fn GetCurrentDirectoryW(nBufferLength: u32, lpBuffer: *mut u16) -> u32;
    pub fn SetCurrentDirectoryW(lpPathName: *const u16) -> i32;
    pub fn GetCommandLineW() -> *const u16;
    pub fn CreateProcessW(
        lpApplicationName: *const u16,
        lpCommandLine: *mut u16,
        lpProcessAttributes: *mut core::ffi::c_void,
        lpThreadAttributes: *mut core::ffi::c_void,
        bInheritHandles: i32,
        dwCreationFlags: u32,
        lpEnvironment: *mut core::ffi::c_void,
        lpCurrentDirectory: *const u16,
        lpStartupInfo: *mut StartupInfoW,
        lpProcessInformation: *mut ProcessInformation,
    ) -> i32;
    pub fn WaitForSingleObject(hHandle: isize, dwMilliseconds: u32) -> u32;
    pub fn GetExitCodeProcess(hProcess: isize, lpExitCode: *mut u32) -> i32;
    pub fn GetProcessHeap() -> isize;
    pub fn HeapAlloc(hHeap: isize, dwFlags: u32, dwBytes: usize) -> *mut u8;
    pub fn HeapFree(hHeap: isize, dwFlags: u32, lpMem: *mut u8) -> i32;
    pub fn HeapReAlloc(hHeap: isize, dwFlags: u32, lpMem: *mut u8, dwBytes: usize) -> *mut u8;
    pub fn Sleep(dwMilliseconds: u32);
    pub fn GetTickCount64() -> u64;
}

/// Process-heap allocator backed by `GetProcessHeap` / `HeapAlloc` / `HeapFree`.
pub struct HeapAllocator;

#[cfg(target_os = "windows")]
unsafe impl GlobalAlloc for HeapAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let heap = unsafe { GetProcessHeap() };
        if heap == 0 {
            return core::ptr::null_mut();
        }
        unsafe { HeapAlloc(heap, 0, layout.size().max(1)) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        if !ptr.is_null() {
            let heap = unsafe { GetProcessHeap() };
            if heap != 0 {
                unsafe { HeapFree(heap, 0, ptr) };
            }
        }
    }

    unsafe fn realloc(&self, ptr: *mut u8, _layout: Layout, new_size: usize) -> *mut u8 {
        let heap = unsafe { GetProcessHeap() };
        if heap == 0 {
            return core::ptr::null_mut();
        }
        unsafe { HeapReAlloc(heap, 0, ptr, new_size.max(1)) }
    }
}

#[cfg(not(target_os = "windows"))]
unsafe impl GlobalAlloc for HeapAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { std::alloc::System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { std::alloc::System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        unsafe { std::alloc::System.realloc(ptr, layout, new_size) }
    }
}

#[cfg(target_os = "windows")]
#[global_allocator]
static ALLOCATOR: HeapAllocator = HeapAllocator;

pub fn utf16_nul(s: &str) -> Vec<u16> {
    let mut v: Vec<u16> = s.encode_utf16().collect();
    v.push(0);
    v
}

/// Parses a Windows command line string into UTF-8 arguments (matching
/// `CommandLineToArgvW` quoting and backslash rules).
pub fn parse_cmdline(cmd: &str) -> Vec<String> {
    let mut args = Vec::new();
    let bytes = cmd.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let mut arg = Vec::new();
        let mut in_quotes = false;
        while i < bytes.len() {
            let b = bytes[i];
            if !in_quotes && (b == b' ' || b == b'\t') {
                break;
            }
            if b == b'\\' {
                let mut slashes = 0;
                while i < bytes.len() && bytes[i] == b'\\' {
                    slashes += 1;
                    i += 1;
                }
                if i < bytes.len() && bytes[i] == b'"' {
                    for _ in 0..(slashes / 2) {
                        arg.push(b'\\');
                    }
                    if slashes % 2 == 1 {
                        arg.push(b'"');
                        i += 1;
                    } else {
                        in_quotes = !in_quotes;
                        i += 1;
                    }
                } else {
                    for _ in 0..slashes {
                        arg.push(b'\\');
                    }
                }
            } else if b == b'"' {
                in_quotes = !in_quotes;
                i += 1;
            } else {
                arg.push(b);
                i += 1;
            }
        }
        args.push(String::from_utf8_lossy(&arg).into_owned());
    }
    args
}

pub mod env {
    use super::*;

    pub fn args() -> Vec<String> {
        #[cfg(target_os = "windows")]
        unsafe {
            let ptr = GetCommandLineW();
            if ptr.is_null() {
                return Vec::new();
            }
            let mut len = 0usize;
            while *ptr.add(len) != 0 {
                len += 1;
            }
            let s = String::from_utf16_lossy(core::slice::from_raw_parts(ptr, len));
            parse_cmdline(&s)
        }
        #[cfg(not(target_os = "windows"))]
        {
            std::env::args().collect()
        }
    }

    pub fn current_dir() -> Option<String> {
        #[cfg(target_os = "windows")]
        unsafe {
            let mut buf = [0u16; 512];
            let n = GetCurrentDirectoryW(buf.len() as u32, buf.as_mut_ptr()) as usize;
            if n == 0 || n >= buf.len() {
                return None;
            }
            Some(String::from_utf16_lossy(&buf[..n]))
        }
        #[cfg(not(target_os = "windows"))]
        {
            std::env::current_dir().ok().map(|p| String::from(p.to_string_lossy()))
        }
    }

    pub fn set_current_dir(path: &str) -> bool {
        #[cfg(target_os = "windows")]
        unsafe {
            let w = utf16_nul(path);
            SetCurrentDirectoryW(w.as_ptr()) != 0
        }
        #[cfg(not(target_os = "windows"))]
        {
            std::env::set_current_dir(path).is_ok()
        }
    }
}

pub mod fs {
    use super::*;

    pub fn read(path: &str) -> Option<Vec<u8>> {
        #[cfg(target_os = "windows")]
        unsafe {
            let w = utf16_nul(path);
            let h = CreateFileW(
                w.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                core::ptr::null_mut(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                0,
            );
            if h == 0 || h == INVALID_HANDLE_VALUE {
                return None;
            }
            let mut size = 0i64;
            if GetFileSizeEx(h, &mut size) == 0 || size < 0 || size > (64 << 20) {
                CloseHandle(h);
                return None;
            }
            let mut out = alloc::vec![0u8; size as usize];
            let mut done = 0usize;
            while done < out.len() {
                let want = (out.len() - done).min(64 * 1024) as u32;
                let mut got = 0u32;
                if ReadFile(h, out.as_mut_ptr().add(done), want, &mut got, core::ptr::null_mut()) == 0 {
                    CloseHandle(h);
                    return None;
                }
                if got == 0 {
                    break;
                }
                done += got as usize;
            }
            out.truncate(done);
            CloseHandle(h);
            Some(out)
        }
        #[cfg(not(target_os = "windows"))]
        {
            std::fs::read(path).ok()
        }
    }

    pub fn read_to_string(path: &str) -> Option<String> {
        read(path).and_then(|b| String::from_utf8(b).ok())
    }

    pub fn write(path: &str, data: &[u8]) -> bool {
        #[cfg(target_os = "windows")]
        unsafe {
            let w = utf16_nul(path);
            let h = CreateFileW(
                w.as_ptr(),
                GENERIC_WRITE,
                0,
                core::ptr::null_mut(),
                CREATE_ALWAYS,
                FILE_ATTRIBUTE_NORMAL,
                0,
            );
            if h == 0 || h == INVALID_HANDLE_VALUE {
                return false;
            }
            let mut done = 0usize;
            while done < data.len() {
                let want = (data.len() - done).min(64 * 1024) as u32;
                let mut written = 0u32;
                if WriteFile(h, data.as_ptr().add(done), want, &mut written, core::ptr::null_mut()) == 0 || written == 0
                {
                    CloseHandle(h);
                    return false;
                }
                done += written as usize;
            }
            CloseHandle(h);
            true
        }
        #[cfg(not(target_os = "windows"))]
        {
            std::fs::write(path, data).is_ok()
        }
    }

    pub fn remove_file(path: &str) -> bool {
        #[cfg(target_os = "windows")]
        unsafe {
            let w = utf16_nul(path);
            DeleteFileW(w.as_ptr()) != 0
        }
        #[cfg(not(target_os = "windows"))]
        {
            std::fs::remove_file(path).is_ok()
        }
    }

    pub fn create_dir(path: &str) -> bool {
        #[cfg(target_os = "windows")]
        unsafe {
            let w = utf16_nul(path);
            CreateDirectoryW(w.as_ptr(), core::ptr::null_mut()) != 0
        }
        #[cfg(not(target_os = "windows"))]
        {
            std::fs::create_dir(path).is_ok()
        }
    }
}

pub mod process {
    use super::*;

    /// Runs `cmdline` via `CreateProcessW`, waits for completion, and returns its exit code.
    pub fn run(cmdline: &str) -> Option<u32> {
        #[cfg(target_os = "windows")]
        unsafe {
            let mut cmd = utf16_nul(cmdline);
            let mut si = StartupInfoW { cb: core::mem::size_of::<StartupInfoW>() as u32, ..Default::default() };
            let mut pi = ProcessInformation::default();
            if CreateProcessW(
                core::ptr::null(),
                cmd.as_mut_ptr(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                1,
                0,
                core::ptr::null_mut(),
                core::ptr::null(),
                &mut si,
                &mut pi,
            ) == 0
            {
                return None;
            }
            WaitForSingleObject(pi.process, INFINITE);
            let mut code = 0u32;
            let ok = GetExitCodeProcess(pi.process, &mut code) != 0;
            CloseHandle(pi.thread);
            CloseHandle(pi.process);
            ok.then_some(code)
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = cmdline;
            None
        }
    }
}

pub mod net {
    use super::*;

    pub const AF_INET: i32 = 2;
    pub const SOCK_STREAM: i32 = 1;
    pub const IPPROTO_TCP: i32 = 6;

    #[repr(C)]
    pub struct WsaData {
        pub data: [u8; 408],
    }

    #[repr(C)]
    pub struct AddrInfoA {
        pub ai_flags: i32,
        pub ai_family: i32,
        pub ai_socktype: i32,
        pub ai_protocol: i32,
        pub ai_addrlen: usize,
        pub ai_canonname: *mut i8,
        pub ai_addr: *mut u8,
        pub ai_next: *mut AddrInfoA,
    }

    #[cfg(target_os = "windows")]
    #[link(name = "ws2_32", kind = "raw-dylib")]
    extern "system" {
        pub fn WSAStartup(wVersionRequested: u16, lpWSAData: *mut WsaData) -> i32;
        pub fn WSACleanup() -> i32;
        pub fn socket(af: i32, kind: i32, protocol: i32) -> usize;
        pub fn closesocket(s: usize) -> i32;
        pub fn connect(s: usize, name: *const u8, namelen: i32) -> i32;
        pub fn send(s: usize, buf: *const u8, len: i32, flags: i32) -> i32;
        pub fn recv(s: usize, buf: *mut u8, len: i32, flags: i32) -> i32;
        pub fn htons(hostshort: u16) -> u16;
        pub fn getaddrinfo(
            pNodeName: *const u8,
            pServiceName: *const u8,
            pHints: *const AddrInfoA,
            ppResult: *mut *mut AddrInfoA,
        ) -> i32;
        pub fn freeaddrinfo(pAddrInfo: *mut AddrInfoA);
    }

    pub fn init() -> bool {
        #[cfg(target_os = "windows")]
        unsafe {
            let mut wsa = WsaData { data: [0u8; 408] };
            WSAStartup(0x0202, &mut wsa) == 0
        }
        #[cfg(not(target_os = "windows"))]
        {
            true
        }
    }

    /// Resolves `host` and `port` via `ws2_32::getaddrinfo`, returning true if
    /// at least one IPv4 address was returned.
    pub fn can_resolve(host: &str, port: &str) -> bool {
        #[cfg(target_os = "windows")]
        unsafe {
            let mut h = Vec::from(host.as_bytes());
            h.push(0);
            let mut p = Vec::from(port.as_bytes());
            p.push(0);
            let hints = AddrInfoA {
                ai_flags: 0,
                ai_family: AF_INET,
                ai_socktype: SOCK_STREAM,
                ai_protocol: IPPROTO_TCP,
                ai_addrlen: 0,
                ai_canonname: core::ptr::null_mut(),
                ai_addr: core::ptr::null_mut(),
                ai_next: core::ptr::null_mut(),
            };
            let mut res: *mut AddrInfoA = core::ptr::null_mut();
            if getaddrinfo(h.as_ptr(), p.as_ptr(), &hints, &mut res) != 0 || res.is_null() {
                return false;
            }
            freeaddrinfo(res);
            true
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (host, port);
            false
        }
    }
}

pub mod gui {
    use super::*;

    pub const WS_OVERLAPPEDWINDOW: u32 = 0x00CF_0000;
    pub const CW_USEDEFAULT: i32 = 0x8000_0000u32 as i32;
    pub const SW_SHOWDEFAULT: i32 = 10;
    pub const WM_DESTROY: u32 = 0x0002;
    pub const WM_PAINT: u32 = 0x000F;
    pub const COLOR_WINDOW: isize = 6;

    #[repr(C)]
    pub struct WndClassW {
        pub style: u32,
        pub lpfn_wnd_proc: unsafe extern "system" fn(usize, u32, usize, isize) -> isize,
        pub cb_cls_extra: i32,
        pub cb_wnd_extra: i32,
        pub h_instance: usize,
        pub h_icon: usize,
        pub h_cursor: usize,
        pub hbr_background: usize,
        pub lpsz_menu_name: *const u16,
        pub lpsz_class_name: *const u16,
    }

    #[repr(C)]
    #[derive(Default)]
    pub struct Point {
        pub x: i32,
        pub y: i32,
    }

    #[repr(C)]
    #[derive(Default)]
    pub struct Msg {
        pub hwnd: usize,
        pub message: u32,
        pub w_param: usize,
        pub l_param: isize,
        pub time: u32,
        pub pt: Point,
    }

    #[repr(C)]
    #[derive(Default)]
    pub struct Rect {
        pub left: i32,
        pub top: i32,
        pub right: i32,
        pub bottom: i32,
    }

    #[repr(C)]
    pub struct PaintStruct {
        pub hdc: usize,
        pub f_erase: i32,
        pub rc_paint: Rect,
        pub f_restore: i32,
        pub f_inc_update: i32,
        pub rgb_reserved: [u8; 32],
    }

    impl Default for PaintStruct {
        fn default() -> Self {
            Self {
                hdc: 0,
                f_erase: 0,
                rc_paint: Rect::default(),
                f_restore: 0,
                f_inc_update: 0,
                rgb_reserved: [0u8; 32],
            }
        }
    }

    #[cfg(target_os = "windows")]
    #[link(name = "user32", kind = "raw-dylib")]
    extern "system" {
        pub fn RegisterClassW(lpWndClass: *const WndClassW) -> u16;
        pub fn CreateWindowExW(
            dwExStyle: u32,
            lpClassName: *const u16,
            lpWindowName: *const u16,
            dwStyle: u32,
            X: i32,
            Y: i32,
            nWidth: i32,
            nHeight: i32,
            hWndParent: usize,
            hMenu: usize,
            hInstance: usize,
            lpParam: *mut core::ffi::c_void,
        ) -> usize;
        pub fn ShowWindow(hWnd: usize, nCmdShow: i32) -> i32;
        pub fn GetMessageW(lpMsg: *mut Msg, hWnd: usize, wMsgFilterMin: u32, wMsgFilterMax: u32) -> i32;
        pub fn TranslateMessage(lpMsg: *const Msg) -> i32;
        pub fn DispatchMessageW(lpMsg: *const Msg) -> isize;
        pub fn DefWindowProcW(hWnd: usize, Msg: u32, wParam: usize, lParam: isize) -> isize;
        pub fn PostQuitMessage(nExitCode: i32);
        pub fn BeginPaint(hWnd: usize, lpPaint: *mut PaintStruct) -> usize;
        pub fn EndPaint(hWnd: usize, lpPaint: *const PaintStruct) -> i32;
        pub fn MessageBoxW(hWnd: usize, lpText: *const u16, lpCaption: *const u16, uType: u32) -> i32;
    }

    #[cfg(target_os = "windows")]
    #[link(name = "gdi32", kind = "raw-dylib")]
    extern "system" {
        pub fn TextOutW(hdc: usize, x: i32, y: i32, lpString: *const u16, c: i32) -> i32;
    }

    pub fn message_box(title: &str, text: &str) -> i32 {
        #[cfg(target_os = "windows")]
        unsafe {
            let t = utf16_nul(title);
            let m = utf16_nul(text);
            MessageBoxW(0, m.as_ptr(), t.as_ptr(), 0)
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (title, text);
            0
        }
    }
}
pub fn exit(code: u32) -> ! {
    #[cfg(target_os = "windows")]
    unsafe {
        ExitProcess(code)
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::process::exit(code as i32)
    }
}

pub fn sleep_ms(ms: u32) {
    #[cfg(target_os = "windows")]
    unsafe {
        Sleep(ms)
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::thread::sleep(std::time::Duration::from_millis(u64::from(ms)))
    }
}

pub fn tick_count_ms() -> u64 {
    #[cfg(target_os = "windows")]
    unsafe {
        GetTickCount64()
    }
    #[cfg(not(target_os = "windows"))]
    {
        0
    }
}

pub fn write_std(handle_id: i32, bytes: &[u8]) {
    #[cfg(target_os = "windows")]
    unsafe {
        let h = GetStdHandle(handle_id);
        if h != 0 && h != INVALID_HANDLE_VALUE {
            let mut written = 0u32;
            WriteFile(h, bytes.as_ptr(), bytes.len() as u32, &mut written, core::ptr::null_mut());
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        use std::io::Write as _;
        if handle_id == STD_ERROR_HANDLE {
            let _ = std::io::stderr().write_all(bytes);
        } else {
            let _ = std::io::stdout().write_all(bytes);
        }
    }
}

pub struct StdWriter(pub i32);

impl Write for StdWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        write_std(self.0, s.as_bytes());
        Ok(())
    }
}

pub fn _print(args: fmt::Arguments<'_>) {
    let _ = StdWriter(STD_OUTPUT_HANDLE).write_fmt(args);
}

pub fn _eprint(args: fmt::Arguments<'_>) {
    let _ = StdWriter(STD_ERROR_HANDLE).write_fmt(args);
}

#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => ($crate::_print(format_args!($($arg)*)));
}

#[macro_export]
macro_rules! println {
    () => ($crate::print!("\n"));
    ($($arg:tt)*) => ($crate::print!("{}\n", format_args!($($arg)*)));
}

#[macro_export]
macro_rules! eprintln {
    () => ($crate::_eprint(format_args!("\n")));
    ($($arg:tt)*) => ($crate::_eprint(format_args!("{}\n", format_args!($($arg)*))));
}

#[cfg(target_os = "windows")]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    eprintln!("fernt-pe panic: {info}");
    exit(101)
}

#[cfg(target_os = "windows")]
mod crt_shims {
    use core::ffi::c_void;

    #[no_mangle]
    pub unsafe extern "C" fn memcpy(dst: *mut c_void, src: *const c_void, n: usize) -> *mut c_void {
        let d = dst as *mut u8;
        let s = src as *const u8;
        let mut i = 0;
        while i < n {
            unsafe { *d.add(i) = *s.add(i) };
            i += 1;
        }
        dst
    }

    #[no_mangle]
    pub unsafe extern "C" fn memmove(dst: *mut c_void, src: *const c_void, n: usize) -> *mut c_void {
        let d = dst as *mut u8;
        let s = src as *const u8;
        if (d as usize) <= (s as usize) {
            let mut i = 0;
            while i < n {
                unsafe { *d.add(i) = *s.add(i) };
                i += 1;
            }
        } else {
            let mut i = n;
            while i > 0 {
                i -= 1;
                unsafe { *d.add(i) = *s.add(i) };
            }
        }
        dst
    }

    #[no_mangle]
    pub unsafe extern "C" fn memset(dst: *mut c_void, c: i32, n: usize) -> *mut c_void {
        let d = dst as *mut u8;
        let mut i = 0;
        while i < n {
            unsafe { *d.add(i) = c as u8 };
            i += 1;
        }
        dst
    }

    #[no_mangle]
    pub unsafe extern "C" fn memcmp(a: *const c_void, b: *const c_void, n: usize) -> i32 {
        let x = a as *const u8;
        let y = b as *const u8;
        let mut i = 0;
        while i < n {
            let bx = unsafe { *x.add(i) };
            let by = unsafe { *y.add(i) };
            if bx != by {
                return (bx as i32) - (by as i32);
            }
            i += 1;
        }
        0
    }

    #[no_mangle]
    pub unsafe extern "C" fn strlen(s: *const i8) -> usize {
        let p = s as *const u8;
        let mut i = 0;
        while unsafe { *p.add(i) } != 0 {
            i += 1;
        }
        i
    }

    #[no_mangle]
    pub unsafe extern "C" fn wcslen(s: *const u16) -> usize {
        let mut i = 0;
        while unsafe { core::ptr::read_volatile(s.add(i)) } != 0 {
            i += 1;
        }
        i
    }

    #[no_mangle]
    pub extern "C" fn _Unwind_Resume(_obj: *mut c_void) -> ! {
        super::exit(101)
    }

    #[no_mangle]
    pub extern "C" fn rust_eh_personality() -> i32 {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    #[test]
    fn formatting_works_in_no_std_writer() {
        let mut s = String::new();
        core::fmt::write(&mut s, format_args!("pe-rt {}", 42)).unwrap();
        assert_eq!(s, "pe-rt 42");
        assert_eq!(format!("ok-{}", 1), "ok-1");
    }

    #[test]
    fn cmdline_parser_handles_quotes_and_escapes() {
        assert_eq!(
            parse_cmdline(r#""C:\FerNT\System32\fernt-pe-probe.exe" one "two three" \"four\""#),
            ["C:\\FerNT\\System32\\fernt-pe-probe.exe", "one", "two three", "\"four\""]
        );
        assert_eq!(parse_cmdline("   "), Vec::<String>::new());
    }

    #[test]
    fn utf16_nul_terminates() {
        assert_eq!(utf16_nul("AB"), [65, 66, 0]);
    }
}
