//! kernel32.dll / kernelbase.dll: an original implementation of the Win32
//! base API on FerNT. Every function is backed by an FerNT facility (VFS,
//! threads, futexes, memory mappings, the clock); calls that cannot be
//! honoured fail with a Windows error code rather than pretending.

#![allow(non_snake_case)]

use crate::error::*;
use crate::ini::{GetPrivateProfileIntA, GetPrivateProfileIntW, GetPrivateProfileStringW, WritePrivateProfileStringW};
use crate::objects::{self, Console, EventObj, FileObj, MutexObj, Object, SemaphoreObj, ThreadObj};
use crate::{loader, mem, path, teb};
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use fernt_abi::Errno;
use fernt_pe_loader::link::Symbol;
use os_std::sync::Mutex;

pub type Bool = i32;
pub const TRUE: Bool = 1;
pub const FALSE: Bool = 0;
pub const INVALID_HANDLE_VALUE: u64 = u64::MAX;

/// Sets the thread's last error and returns `v`.
#[track_caller]
pub fn fail<T>(err: u32, v: T) -> T {
    teb::set_last_error(err);
    // FERNT_WINRUN_FAILTRACE sets TRACE without -v: it prints each failure.
    if crate::VERBOSE.load(Ordering::Relaxed) || TRACE.load(Ordering::Relaxed) {
        note_failure(core::panic::Location::caller(), err);
    }
    v
}

/// The last API failures (under -v): the implementing source location,
/// and the error and thread packed together. Lock-free, since `fail` runs
/// everywhere, including with locks held.
const FAILURES: usize = 32;
static FAILURE_AT: [AtomicU64; FAILURES] = [const { AtomicU64::new(0) }; FAILURES];
static FAILURE_WHAT: [AtomicU64; FAILURES] = [const { AtomicU64::new(0) }; FAILURES];
static FAILURE_NEXT: AtomicU64 = AtomicU64::new(0);

/// FERNT_WINRUN_TRACE=1: every failure is also printed as it happens,
/// except the routine ones (timeouts, pending I/O, buffer-size queries).
pub(crate) static TRACE: AtomicBool = AtomicBool::new(false);

fn note_failure(at: &'static core::panic::Location<'static>, err: u32) {
    if TRACE.load(Ordering::Relaxed) && !matches!(err, 258 | 997 | 234 | 122 | 111 | 259) {
        os_std::eprintln!("winrun: failure: error {err} in thread {} at {}:{}", os_sys::gettid(), at.file(), at.line());
    }
    let i = (FAILURE_NEXT.fetch_add(1, Ordering::Relaxed) as usize) % FAILURES;
    FAILURE_AT[i].store(at as *const _ as u64, Ordering::Relaxed);
    FAILURE_WHAT[i].store(((os_sys::gettid() as u64) << 32) | err as u64, Ordering::Relaxed);
}

/// Prints the recorded failures, oldest first (for crash reports).
pub(crate) fn print_failures() {
    let next = FAILURE_NEXT.load(Ordering::Relaxed) as usize;
    for k in next.saturating_sub(FAILURES)..next {
        let i = k % FAILURES;
        let at = FAILURE_AT[i].load(Ordering::Relaxed);
        if at == 0 {
            continue;
        }
        // SAFETY: stored from a &'static Location by note_failure.
        let loc = unsafe { &*(at as *const core::panic::Location<'static>) };
        let what = FAILURE_WHAT[i].load(Ordering::Relaxed);
        os_std::eprintln!(
            "winrun:   recent failure: error {} in thread {} at {}:{}",
            what as u32,
            what >> 32,
            loc.file(),
            loc.line()
        );
    }
}

fn b(ok: bool) -> Bool {
    ok as Bool
}

/// Copies `s` as an ANSI string into `buf` (`size` chars). Windows rule:
/// returns the length without NUL if it fits, else the size needed with NUL.
pub fn out_a(s: &str, buf: *mut u8, size: u32) -> u32 {
    let bytes = s.as_bytes();
    if buf.is_null() || bytes.len() + 1 > size as usize {
        return bytes.len() as u32 + 1;
    }
    // SAFETY: the caller's buffer holds `size` bytes (checked above).
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, bytes.len());
        *buf.add(bytes.len()) = 0;
    }
    bytes.len() as u32
}

/// As [`out_a`] for UTF-16.
pub fn out_w(s: &str, buf: *mut u16, size: u32) -> u32 {
    let units: Vec<u16> = s.encode_utf16().collect();
    if buf.is_null() || units.len() + 1 > size as usize {
        return units.len() as u32 + 1;
    }
    // SAFETY: as above.
    unsafe {
        core::ptr::copy_nonoverlapping(units.as_ptr(), buf, units.len());
        *buf.add(units.len()) = 0;
    }
    units.len() as u32
}

/// # Safety
/// `p` must be NULL or a readable NUL-terminated string.
unsafe fn sa(p: *const u8) -> Option<String> {
    // SAFETY: forwarded.
    unsafe { path::ansi_to_string(p) }
}

/// # Safety
/// As [`sa`] for UTF-16.
pub(crate) unsafe fn sw(p: *const u16) -> Option<String> {
    // SAFETY: forwarded.
    unsafe { path::wide_to_string(p) }
}

// ---- process-wide state ------------------------------------------------------

pub struct ProcessState {
    pub exe_path: String,
    pub command_line_a: u64,
    pub command_line_w: u64,
    pub std: [u64; 3],
    pub env: Vec<(String, String)>,
    pub console_title: String,
}

static PROCESS: Mutex<Option<ProcessState>> = Mutex::new(None);
static HEAP: AtomicU64 = AtomicU64::new(0);

pub fn with_process<R>(f: impl FnOnce(&mut ProcessState) -> R) -> R {
    f(PROCESS.lock().unwrap().as_mut().expect("process initialised"))
}

/// Sets up the console handles, command line and environment.
pub fn init_process(exe_path: &str, command_line: &str, env: Vec<(String, String)>, std_override: [Option<u64>; 3]) {
    crate::sysext::mark_start();
    let mut std = [
        objects::insert(Object::Console(Console::In)),
        objects::insert(Object::Console(Console::Out)),
        objects::insert(Object::Console(Console::Err)),
    ];
    for (i, value) in std_override.into_iter().enumerate() {
        if let Some(value) = value {
            std[i] = value;
        }
    }
    let a = mem::arena_alloc(command_line.len() + 1, 8);
    let units: Vec<u16> = command_line.encode_utf16().chain(core::iter::once(0)).collect();
    let w = mem::arena_alloc(units.len() * 2, 8);
    // SAFETY: both buffers were just allocated with these sizes.
    unsafe {
        core::ptr::copy_nonoverlapping(command_line.as_ptr(), a as *mut u8, command_line.len());
        core::ptr::copy_nonoverlapping(units.as_ptr(), w as *mut u16, units.len());
    }
    let title = exe_path.rsplit(['\\', '/']).next().unwrap_or(exe_path).to_string();
    *PROCESS.lock().unwrap() = Some(ProcessState {
        exe_path: exe_path.to_string(),
        command_line_a: a,
        command_line_w: w,
        std,
        env,
        console_title: title,
    });
}

/// The process heap handle (an opaque value; all heaps share one allocator).
pub fn process_heap() -> u64 {
    let h = HEAP.load(Ordering::Relaxed);
    if h != 0 {
        return h;
    }
    let h = mem::arena_alloc(16, 16);
    HEAP.store(h, Ordering::Relaxed);
    h
}

pub(crate) fn cwd_win() -> String {
    os_std::env::current_dir().map(|p| path::to_windows(p.as_str())).unwrap_or_else(|_| String::from("C:\\"))
}

/// Windows path → canonical FerNT path and whether it exists.
pub(crate) fn locate(win: &str) -> Result<(String, bool), u32> {
    let p = path::to_fernt(win, &cwd_win())?;
    path::resolve(&p)
}

// ---- errors ----------------------------------------------------------------------

extern "win64" fn GetLastError() -> u32 {
    teb::last_error()
}

extern "win64" fn SetLastError(e: u32) {
    teb::set_last_error(e)
}

extern "win64" fn IsDebuggerPresent() -> Bool {
    FALSE
}

/// No process is debugged: FerNT has no debugger attach for Windows
/// processes.
extern "win64" fn CheckRemoteDebuggerPresent(h: u64, present: *mut Bool) -> Bool {
    if h != objects::CURRENT_PROCESS && !matches!(objects::get(h), Some(Object::Process(_))) {
        return fail(ERROR_INVALID_HANDLE, FALSE);
    }
    if present.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY: the caller's out pointer.
    unsafe { *present = FALSE };
    TRUE
}

extern "win64" fn OutputDebugStringA(s: *const u8) {
    // SAFETY: the caller passes a NUL-terminated string.
    if let Some(s) = unsafe { sa(s) } {
        os_std::eprintln!("[debug] {}", s.trim_end());
    }
}

extern "win64" fn OutputDebugStringW(s: *const u16) {
    // SAFETY: as above.
    if let Some(s) = unsafe { sw(s) } {
        os_std::eprintln!("[debug] {}", s.trim_end());
    }
}

extern "win64" fn SetUnhandledExceptionFilter(f: u64) -> u64 {
    crate::exceptions::set_filter(f)
}

use crate::exceptions::RaiseException;

// ---- console and standard handles ----------------------------------------------

const STD_INPUT_HANDLE: u32 = -10i32 as u32;
const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
const STD_ERROR_HANDLE: u32 = -12i32 as u32;

extern "win64" fn GetStdHandle(which: u32) -> u64 {
    let i = match which {
        STD_INPUT_HANDLE => 0,
        STD_OUTPUT_HANDLE => 1,
        STD_ERROR_HANDLE => 2,
        _ => return fail(ERROR_INVALID_HANDLE, INVALID_HANDLE_VALUE),
    };
    with_process(|p| p.std[i])
}

extern "win64" fn SetStdHandle(which: u32, h: u64) -> Bool {
    let i = match which {
        STD_INPUT_HANDLE => 0,
        STD_OUTPUT_HANDLE => 1,
        STD_ERROR_HANDLE => 2,
        _ => return fail(ERROR_INVALID_HANDLE, FALSE),
    };
    with_process(|p| p.std[i] = h);
    TRUE
}

/// Whether the process is attached to its console. The console is the
/// process's standard streams; detaching and reattaching is tracked so
/// AllocConsole has the Windows result for a process that already has one.
static CONSOLE_ATTACHED: AtomicBool = AtomicBool::new(true);

/// A process has a console when it starts (its standard streams);
/// AllocConsole succeeds only after FreeConsole detached it.
extern "win64" fn AllocConsole() -> Bool {
    if CONSOLE_ATTACHED.swap(true, Ordering::SeqCst) {
        return fail(ERROR_ACCESS_DENIED, FALSE);
    }
    TRUE
}

/// Detaches this process from its console; the stream handles stay valid,
/// as Windows leaves them for the process to close.
extern "win64" fn FreeConsole() -> Bool {
    CONSOLE_ATTACHED.store(false, Ordering::SeqCst);
    TRUE
}

/// The console is a window-less text stream, never full screen.
extern "win64" fn GetConsoleDisplayMode(flags: *mut u32) -> Bool {
    if flags.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY: the caller's out pointer.
    unsafe { *flags = 0 };
    TRUE
}

/// Text attributes are kept and reported, not rendered: the console is a
/// byte stream (often a serial line) without colour.
static CONSOLE_ATTRIBUTE: AtomicU32 = AtomicU32::new(7);
/// Console mode words: input (line/echo/processed/...) and output
/// (processed/wrap/VT processing).
static CONSOLE_INPUT_MODE: AtomicU32 = AtomicU32::new(0x7);
static CONSOLE_OUTPUT_MODE: AtomicU32 = AtomicU32::new(0x3);
/// Cursor position in the 80x300 text buffer.
static CONSOLE_CURSOR: AtomicU32 = AtomicU32::new(0);
static CONSOLE_CURSOR_SIZE: AtomicU32 = AtomicU32::new(25);
static CONSOLE_CURSOR_VISIBLE: AtomicBool = AtomicBool::new(true);
/// Screen buffer size in character cells: (columns, rows).
static CONSOLE_BUFFER_SIZE: AtomicU32 = AtomicU32::new((80u32 << 16) | 300);

fn console_out(h: u64) -> bool {
    matches!(objects::get(h), Some(Object::Console(Console::Out | Console::Err)))
}

fn console_coord(v: u32) -> (i16, i16) {
    (v as u16 as i16, (v >> 16) as u16 as i16)
}

/// CONSOLE_SCREEN_BUFFER_INFO for the text console: 80 columns on a 300-row
/// buffer with a 80x25 window, the stored cursor and current attributes.
extern "win64" fn GetConsoleScreenBufferInfo(h: u64, out: *mut u8) -> Bool {
    if !console_out(h) {
        return fail(ERROR_INVALID_HANDLE, FALSE);
    }
    if out.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    let size = CONSOLE_BUFFER_SIZE.load(Ordering::Relaxed);
    let lines = (size >> 16) as i16;
    let cols = size as u16 as i16;
    // SAFETY: the caller's 22-byte structure.
    unsafe {
        core::ptr::write_bytes(out, 0, 22);
        let p = out as u64;
        teb::put(p, 0, [cols, lines]); // dwSize
        teb::put(p, 4, CONSOLE_CURSOR.load(Ordering::Relaxed)); // dwCursorPosition
        teb::put(p, 8, CONSOLE_ATTRIBUTE.load(Ordering::Relaxed) as u16);
        teb::put(p, 10, [0i16, 0, cols - 1, (lines.min(25) - 1).max(0)]); // srWindow
        teb::put(p, 18, [cols, lines.min(25).max(1)]); // dwMaximumWindowSize
    }
    TRUE
}

extern "win64" fn SetConsoleCursorPosition(h: u64, pos: u32) -> Bool {
    if !console_out(h) {
        return fail(ERROR_INVALID_HANDLE, FALSE);
    }
    let (x, y) = console_coord(pos);
    let size = CONSOLE_BUFFER_SIZE.load(Ordering::Relaxed);
    if x < 0 || y < 0 || x >= (size as u16 as i16) || y >= ((size >> 16) as i16) {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    CONSOLE_CURSOR.store(pos, Ordering::Relaxed);
    TRUE
}

extern "win64" fn GetConsoleCursorInfo(h: u64, out: *mut u8) -> Bool {
    if !console_out(h) {
        return fail(ERROR_INVALID_HANDLE, FALSE);
    }
    if out.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY: the caller's CONSOLE_CURSOR_INFO (8 bytes).
    unsafe {
        teb::put(out as u64, 0, CONSOLE_CURSOR_SIZE.load(Ordering::Relaxed));
        teb::put(out as u64, 4, b(CONSOLE_CURSOR_VISIBLE.load(Ordering::Relaxed)));
    }
    TRUE
}

extern "win64" fn SetConsoleCursorInfo(h: u64, info: *const u8) -> Bool {
    if !console_out(h) {
        return fail(ERROR_INVALID_HANDLE, FALSE);
    }
    if info.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY: the caller's CONSOLE_CURSOR_INFO.
    let (size, visible) = unsafe { (teb::get::<u32>(info as u64, 0), teb::get::<u32>(info as u64, 4)) };
    if size == 0 || size > 100 {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    CONSOLE_CURSOR_SIZE.store(size, Ordering::Relaxed);
    CONSOLE_CURSOR_VISIBLE.store(visible != 0, Ordering::Relaxed);
    TRUE
}

extern "win64" fn GetLargestConsoleWindowSize(h: u64) -> u32 {
    if !console_out(h) {
        return fail(ERROR_INVALID_HANDLE, 0);
    }
    // COORD { Width, Height } in the low and high halves of the result.
    80 | (25 << 16)
}

extern "win64" fn SetConsoleScreenBufferSize(h: u64, size: u32) -> Bool {
    if !console_out(h) {
        return fail(ERROR_INVALID_HANDLE, FALSE);
    }
    let (cols, rows) = console_coord(size);
    if cols < 1 || rows < 1 || cols as u32 * rows as u32 > 0xFFFF {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    CONSOLE_BUFFER_SIZE.store((cols as u16 as u32) | ((rows as u16 as u32) << 16), Ordering::Relaxed);
    let (cx, cy) = console_coord(CONSOLE_CURSOR.load(Ordering::Relaxed));
    if cx >= cols || cy >= rows {
        let nx = cx.min(cols - 1).max(0) as u16;
        let ny = cy.min(rows - 1).max(0) as u16;
        CONSOLE_CURSOR.store(nx as u32 | ((ny as u32) << 16), Ordering::Relaxed);
    }
    TRUE
}

extern "win64" fn SetConsoleWindowInfo(h: u64, _absolute: Bool, rect: *const u8) -> Bool {
    if !console_out(h) {
        return fail(ERROR_INVALID_HANDLE, FALSE);
    }
    if rect.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY: the caller's SMALL_RECT of four i16 coordinates.
    let r = unsafe {
        [
            teb::get::<i16>(rect as u64, 0),
            teb::get::<i16>(rect as u64, 2),
            teb::get::<i16>(rect as u64, 4),
            teb::get::<i16>(rect as u64, 6),
        ]
    };
    let size = CONSOLE_BUFFER_SIZE.load(Ordering::Relaxed);
    let cols = size as u16 as i16;
    let lines = (size >> 16) as i16;
    if r[0] < 0 || r[1] < 0 || r[2] < r[0] || r[3] < r[1] || r[2] >= cols || r[3] >= lines {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    TRUE
}

extern "win64" fn GetConsoleProcessList(list: *mut u32, count: u32) -> u32 {
    if list.is_null() || count == 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: the caller's buffer of `count` DWORDs.
    unsafe { *list = pid() as u32 };
    1
}

/// Text attributes are kept and reported, not rendered.
extern "win64" fn SetConsoleTextAttribute(h: u64, attr: u16) -> Bool {
    if !console_out(h) {
        return fail(ERROR_INVALID_HANDLE, FALSE);
    }
    CONSOLE_ATTRIBUTE.store(attr as u32, Ordering::Relaxed);
    TRUE
}

extern "win64" fn SetConsoleTitleW(title: *const u16) -> Bool {
    // SAFETY: a NUL-terminated title string.
    let Some(t) = (unsafe { sw(title) }) else { return fail(ERROR_INVALID_PARAMETER, FALSE) };
    if t.encode_utf16().count() >= 65535 {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    with_process(|p| p.console_title = t);
    TRUE
}

extern "win64" fn SetConsoleTitleA(title: *const u8) -> Bool {
    // SAFETY: a NUL-terminated title string.
    let Some(t) = (unsafe { sa(title) }) else { return fail(ERROR_INVALID_PARAMETER, FALSE) };
    if t.encode_utf16().count() >= 65535 {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    with_process(|p| p.console_title = t);
    TRUE
}

fn get_console_title(buf: *mut u16, size: u32) -> u32 {
    if size == 0 || buf.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let title = with_process(|p| p.console_title.clone());
    let units: Vec<u16> = title.encode_utf16().collect();
    if units.len() + 1 > size as usize {
        return fail(ERROR_INSUFFICIENT_BUFFER, 0);
    }
    // SAFETY: the caller's buffer of `size` UTF-16 units.
    unsafe {
        core::ptr::copy_nonoverlapping(units.as_ptr(), buf, units.len());
        *buf.add(units.len()) = 0;
    }
    units.len() as u32
}

extern "win64" fn GetConsoleTitleW(buf: *mut u16, size: u32) -> u32 {
    get_console_title(buf, size)
}

extern "win64" fn GetConsoleOriginalTitleW(buf: *mut u16, size: u32) -> u32 {
    get_console_title(buf, size)
}

extern "win64" fn GetConsoleTitleA(buf: *mut u8, size: u32) -> u32 {
    if size == 0 || buf.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let title = with_process(|p| p.console_title.clone());
    let r = out_a(&title, buf, size);
    if r >= size {
        fail(ERROR_INSUFFICIENT_BUFFER, 0)
    } else {
        r
    }
}

extern "win64" fn GetConsoleOriginalTitleA(buf: *mut u8, size: u32) -> u32 {
    GetConsoleTitleA(buf, size)
}

/// The console has no PRISM window of its own (it is the process's text
/// streams), so there is no console window handle to return.
extern "win64" fn GetConsoleWindow() -> u64 {
    0
}

// Serial ports: FerNT exposes none, so no handle is a communications device.
extern "win64" fn GetCommState(h: u64, _dcb: *mut u8) -> Bool {
    comm(h)
}

extern "win64" fn SetCommState(h: u64, _dcb: *const u8) -> Bool {
    comm(h)
}

extern "win64" fn SetCommTimeouts(h: u64, _t: *const u8) -> Bool {
    comm(h)
}

extern "win64" fn ClearCommError(h: u64, _errors: *mut u32, _stat: *mut u8) -> Bool {
    comm(h)
}

extern "win64" fn EscapeCommFunction(h: u64, _function: u32) -> Bool {
    comm(h)
}

extern "win64" fn GetCommModemStatus(h: u64, _status: *mut u32) -> Bool {
    comm(h)
}

extern "win64" fn PurgeComm(h: u64, _flags: u32) -> Bool {
    comm(h)
}

fn comm(h: u64) -> Bool {
    if objects::get(h).is_none() {
        return fail(ERROR_INVALID_HANDLE, FALSE);
    }
    fail(ERROR_INVALID_FUNCTION, FALSE)
}

extern "win64" fn GetConsoleModeW(h: u64, mode: *mut u32) -> Bool {
    GetConsoleMode(h, mode)
}

extern "win64" fn SetConsoleModeW(h: u64, mode: u32) -> Bool {
    SetConsoleMode(h, mode)
}

extern "win64" fn GetConsoleScreenBufferInfoW(h: u64, out: *mut u8) -> Bool {
    GetConsoleScreenBufferInfo(h, out)
}

extern "win64" fn GetConsoleMode(h: u64, mode: *mut u32) -> Bool {
    let current = match objects::get(h) {
        Some(Object::Console(c)) => {
            let fd = match c {
                Console::In => 0,
                Console::Out => 1,
                Console::Err => 2,
            };
            if !console_fd_tty(fd) {
                return fail(ERROR_INVALID_HANDLE, FALSE);
            }
            match c {
                Console::In => CONSOLE_INPUT_MODE.load(Ordering::Relaxed),
                Console::Out | Console::Err => CONSOLE_OUTPUT_MODE.load(Ordering::Relaxed),
            }
        }
        _ => return fail(ERROR_INVALID_HANDLE, FALSE),
    };
    if mode.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY: the caller's out pointer.
    unsafe { *mode = current };
    TRUE
}

/// SetConsoleMode: input and output mode words keep the flags programs set
/// (processed/line/echo input, processed/wrap/VT-processing output). The
/// console is a UTF-8 stream, so mode bits do not change line endings, but
/// they read back exactly as set.
extern "win64" fn SetConsoleMode(h: u64, mode: u32) -> Bool {
    match objects::get(h) {
        Some(Object::Console(Console::In)) => {
            const KNOWN: u32 = 0x1FF | 0x200; // line, echo, window, mouse, VT input
            if mode & !KNOWN != 0 {
                return fail(ERROR_INVALID_PARAMETER, FALSE);
            }
            CONSOLE_INPUT_MODE.store(mode, Ordering::Relaxed);
            TRUE
        }
        Some(Object::Console(Console::Out | Console::Err)) => {
            const KNOWN: u32 = 0x1F; // processed, wrap, VT processing, no auto CR, LVB
            if mode & !KNOWN != 0 {
                return fail(ERROR_INVALID_PARAMETER, FALSE);
            }
            CONSOLE_OUTPUT_MODE.store(mode, Ordering::Relaxed);
            TRUE
        }
        _ => fail(ERROR_INVALID_HANDLE, FALSE),
    }
}

extern "win64" fn GetConsoleCP() -> u32 {
    65001
}

extern "win64" fn GetConsoleOutputCP() -> u32 {
    65001
}

/// The FerNT console is UTF-8 only.
extern "win64" fn SetConsoleCP(cp: u32) -> Bool {
    if cp == 65001 {
        TRUE
    } else {
        fail(ERROR_NOT_SUPPORTED, FALSE)
    }
}

/// The FerNT console is UTF-8 only.
extern "win64" fn SetConsoleOutputCP(cp: u32) -> Bool {
    if cp == 65001 {
        TRUE
    } else {
        fail(ERROR_NOT_SUPPORTED, FALSE)
    }
}

/// Whether a standard output descriptor is the FerNT character console
/// (CRLF is translated to LF there); redirected files and pipes receive the
/// exact bytes, as with WriteFile.
static CONSOLE_FD_TTY: [core::sync::atomic::AtomicU8; 3] = [const { core::sync::atomic::AtomicU8::new(0) }; 3];

fn console_fd_tty(fd: u64) -> bool {
    if fd >= 3 {
        return true;
    }
    let slot = &CONSOLE_FD_TTY[fd as usize];
    match slot.load(Ordering::Relaxed) {
        1 => true,
        2 => false,
        _ => {
            let tty = os_sys::fstat(fd).map_or(true, |s| s.kind == fernt_abi::KIND_CHAR_DEVICE);
            slot.store(if tty { 1 } else { 2 }, Ordering::Relaxed);
            tty
        }
    }
}

fn console_write(c: Console, bytes: &[u8]) -> Result<usize, u32> {
    let fd = match c {
        Console::Out => 1,
        Console::Err => 2,
        Console::In => return Err(ERROR_ACCESS_DENIED),
    };
    // Windows programs end lines with CRLF; the FerNT character console
    // wants LF. Redirected streams keep the bytes unchanged.
    let text: Vec<u8> =
        if console_fd_tty(fd) { bytes.iter().copied().filter(|&b| b != b'\r').collect() } else { bytes.to_vec() };
    os_sys::write(fd, &text).map(|_| bytes.len()).map_err(errno_to_win32)
}

extern "win64" fn WriteConsoleA(h: u64, buf: *const u8, n: u32, written: *mut u32, _r: u64) -> Bool {
    let Some(Object::Console(c)) = objects::get(h) else { return fail(ERROR_INVALID_HANDLE, FALSE) };
    // SAFETY: the caller's buffer of `n` bytes.
    let bytes = unsafe { core::slice::from_raw_parts(buf, n as usize) };
    match console_write(c, bytes) {
        Ok(k) => {
            if !written.is_null() {
                // SAFETY: the caller's out pointer.
                unsafe { *written = k as u32 };
            }
            TRUE
        }
        Err(e) => fail(e, FALSE),
    }
}

extern "win64" fn WriteConsoleW(h: u64, buf: *const u16, n: u32, written: *mut u32, _r: u64) -> Bool {
    let Some(Object::Console(c)) = objects::get(h) else { return fail(ERROR_INVALID_HANDLE, FALSE) };
    // SAFETY: the caller's buffer of `n` UTF-16 units.
    let units = unsafe { core::slice::from_raw_parts(buf, n as usize) };
    let s: String = char::decode_utf16(units.iter().copied()).map(|c| c.unwrap_or('\u{FFFD}')).collect();
    match console_write(c, s.as_bytes()) {
        Ok(_) => {
            if !written.is_null() {
                // SAFETY: the caller's out pointer.
                unsafe { *written = n };
            }
            TRUE
        }
        Err(e) => fail(e, FALSE),
    }
}

fn console_fill(h: u64, bytes: &[u8], n: u32, written: *mut u32) -> Bool {
    let Some(Object::Console(c)) = objects::get(h) else { return fail(ERROR_INVALID_HANDLE, FALSE) };
    if c == Console::In || n > 0 && bytes.is_empty() {
        return fail(if c == Console::In { ERROR_ACCESS_DENIED } else { ERROR_INVALID_PARAMETER }, FALSE);
    }
    let mut left = n as usize;
    while left > 0 {
        let k = left.min(bytes.len());
        if let Err(e) = console_write(c, &bytes[..k]) {
            return fail(e, FALSE);
        }
        left -= k;
    }
    if !written.is_null() {
        // SAFETY: the caller's out pointer.
        unsafe { *written = n };
    }
    TRUE
}

/// FillConsoleOutputCharacter: the console is a stream, so the repeated
/// character is written to the output stream and the count is reported.
extern "win64" fn FillConsoleOutputCharacterW(h: u64, ch: u16, n: u32, _coord: u32, written: *mut u32) -> Bool {
    let mut tmp = [0u8; 4];
    let s = char::decode_utf16(core::iter::once(ch)).next().and_then(|r| r.ok()).unwrap_or('\u{FFFD}');
    let text = s.encode_utf8(&mut tmp);
    console_fill(h, text.as_bytes(), n, written)
}

extern "win64" fn FillConsoleOutputCharacterA(h: u64, ch: u8, n: u32, coord: u32, written: *mut u32) -> Bool {
    let _ = coord;
    console_fill(h, &[ch], n, written)
}

/// The console has no per-cell colour attributes; filling cells with an
/// attribute reports the count, as the attribute is not rendered.
extern "win64" fn FillConsoleOutputAttribute(h: u64, attr: u16, n: u32, _coord: u32, written: *mut u32) -> Bool {
    if !console_out(h) {
        return fail(ERROR_INVALID_HANDLE, FALSE);
    }
    let _ = attr;
    if !written.is_null() {
        // SAFETY: the caller's out pointer.
        unsafe { *written = n };
    }
    TRUE
}

extern "win64" fn WriteConsoleOutputCharacterW(
    h: u64,
    buf: *const u16,
    n: u32,
    _coord: u32,
    written: *mut u32,
) -> Bool {
    let Some(Object::Console(c)) = objects::get(h) else { return fail(ERROR_INVALID_HANDLE, FALSE) };
    if buf.is_null() && n > 0 {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY: the caller's buffer of `n` UTF-16 units.
    let units = unsafe { core::slice::from_raw_parts(buf, n as usize) };
    let s: String = char::decode_utf16(units.iter().copied()).map(|c| c.unwrap_or('\u{FFFD}')).collect();
    match console_write(c, s.as_bytes()) {
        Ok(_) => {
            if !written.is_null() {
                // SAFETY: the caller's out pointer.
                unsafe { *written = n };
            }
            TRUE
        }
        Err(e) => fail(e, FALSE),
    }
}

extern "win64" fn WriteConsoleOutputCharacterA(h: u64, buf: *const u8, n: u32, coord: u32, written: *mut u32) -> Bool {
    let Some(Object::Console(c)) = objects::get(h) else { return fail(ERROR_INVALID_HANDLE, FALSE) };
    if buf.is_null() && n > 0 {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY: the caller's buffer of `n` bytes.
    let bytes = unsafe { core::slice::from_raw_parts(buf, n as usize) };
    let _ = coord;
    match console_write(c, bytes) {
        Ok(_) => {
            if !written.is_null() {
                // SAFETY: the caller's out pointer.
                unsafe { *written = n };
            }
            TRUE
        }
        Err(e) => fail(e, FALSE),
    }
}

// ---- files --------------------------------------------------------------------------

const CREATE_NEW: u32 = 1;
const CREATE_ALWAYS: u32 = 2;
pub(crate) const OPEN_EXISTING: u32 = 3;
const OPEN_ALWAYS: u32 = 4;
const TRUNCATE_EXISTING: u32 = 5;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;
pub const FILE_ATTRIBUTE_READONLY: u32 = 0x1;
pub const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
pub const FILE_ATTRIBUTE_SYSTEM: u32 = 0x4;
pub const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
pub const FILE_ATTRIBUTE_ARCHIVE: u32 = 0x20;
pub const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
pub const FILE_ATTRIBUTE_TEMPORARY: u32 = 0x100;
pub const FILE_ATTRIBUTE_SPARSE_FILE: u32 = 0x200;
pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
pub const FILE_ATTRIBUTE_COMPRESSED: u32 = 0x800;
pub const FILE_ATTRIBUTE_OFFLINE: u32 = 0x1000;
pub const FILE_ATTRIBUTE_NOT_CONTENT_INDEXED: u32 = 0x2000;
pub const FILE_ATTRIBUTE_ENCRYPTED: u32 = 0x4000;
const INVALID_FILE_ATTRIBUTES: u32 = u32::MAX;

pub fn attributes(st: &fernt_abi::FileStat) -> u32 {
    let mut a = if st.attributes != 0 {
        st.attributes
    } else if st.kind == fernt_abi::KIND_DIR {
        FILE_ATTRIBUTE_DIRECTORY
    } else {
        FILE_ATTRIBUTE_ARCHIVE
    };
    if st.kind == fernt_abi::KIND_DIR {
        a |= FILE_ATTRIBUTE_DIRECTORY;
    } else {
        a &= !FILE_ATTRIBUTE_DIRECTORY;
    }
    if st.kind == fernt_abi::KIND_SYMLINK {
        a |= FILE_ATTRIBUTE_REPARSE_POINT;
    }
    if st.mode & 0o200 == 0 {
        a |= FILE_ATTRIBUTE_READONLY;
    }
    a
}

/// CreateFile core shared with NtCreateFile. Returns the handle and
/// whether an existing file was opened (for ERROR_ALREADY_EXISTS).
pub fn create_file(name: &str, access: u32, share: u32, disposition: u32, flags: u32) -> Result<(u64, bool), u32> {
    if let Some(pipe) = crate::pipes::pipe_name(name) {
        if disposition != OPEN_EXISTING {
            return Err(ERROR_INVALID_PARAMETER);
        }
        return crate::pipes::open_client(pipe, flags, access).map(|h| (h, true));
    }
    match path::special(name) {
        Some(path::Special::Null) => return Ok((objects::insert(Object::Null), true)),
        Some(path::Special::ConsoleOut) => return Ok((objects::insert(Object::Console(Console::Out)), true)),
        Some(path::Special::ConsoleIn) => return Ok((objects::insert(Object::Console(Console::In)), true)),
        None => {}
    }
    if crate::sysdrv::is_device_path(name) {
        if disposition != OPEN_EXISTING || flags & FILE_FLAG_DELETE_ON_CLOSE != 0 {
            return Err(ERROR_INVALID_PARAMETER);
        }
        if access & objects::DELETE != 0 {
            return Err(ERROR_ACCESS_DENIED);
        }
        let service = crate::sysdrv::device_driver(name).map_err(|e| e.win32())?;
        let dev = objects::DriverDeviceObj { service, access };
        return Ok((objects::insert(Object::DriverDevice(Arc::new(dev))), true));
    }
    if !(CREATE_NEW..=TRUNCATE_EXISTING).contains(&disposition) {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let (p, exists) = locate(name)?;
    let rights = objects::rights(access);
    if exists {
        if disposition == CREATE_NEW {
            return Err(ERROR_FILE_EXISTS);
        }
    } else if disposition == OPEN_EXISTING || disposition == TRUNCATE_EXISTING {
        return Err(ERROR_FILE_NOT_FOUND);
    }
    let st = if exists {
        Some({
            path::note_stat(&p, "create");
            os_sys::stat(&p).map_err(errno_to_win32)?
        })
    } else {
        None
    };
    let is_dir = st.is_some_and(|s| s.kind == fernt_abi::KIND_DIR);
    if is_dir && flags & FILE_FLAG_BACKUP_SEMANTICS == 0 {
        return Err(ERROR_ACCESS_DENIED);
    }
    // FILE_ATTRIBUTE_READONLY (no owner write bit) refuses writing even
    // to root, which the kernel's permission check would let through.
    let truncating = disposition == CREATE_ALWAYS || disposition == TRUNCATE_EXISTING;
    if st.is_some_and(|s| !is_dir && (s.mode & 0o200 == 0 || s.attributes & FILE_ATTRIBUTE_READONLY != 0))
        && (rights.1 || truncating)
    {
        return Err(ERROR_ACCESS_DENIED);
    }
    // Sharing is checked before anything changes on disk.
    let pre = match st {
        Some(s) => Some(objects::share_open((s.dev, s.ino), rights, share)?),
        None => None,
    };
    let mut oflags = 0;
    if rights.0 || !rights.1 {
        oflags |= fernt_abi::OPEN_READ;
    }
    if rights.1 && !is_dir {
        oflags |= fernt_abi::OPEN_WRITE;
    }
    if is_dir {
        oflags = fernt_abi::OPEN_READ | fernt_abi::OPEN_DIRECTORY;
    }
    if !exists {
        oflags |= fernt_abi::OPEN_CREATE | fernt_abi::OPEN_EXCLUSIVE | fernt_abi::OPEN_WRITE;
    } else if disposition == CREATE_ALWAYS || disposition == TRUNCATE_EXISTING {
        oflags |= fernt_abi::OPEN_TRUNCATE | fernt_abi::OPEN_WRITE;
    }
    let fd = match os_sys::open(&p, oflags, 0o644) {
        Ok(fd) => fd,
        Err(e) => {
            if let (Some(id), Some(s)) = (pre, st) {
                // Undo the sharing record of the failed open.
                drop(FileObj::new(u64::MAX, String::new(), rights, (s.dev, s.ino), id, false, false, false));
            }
            return Err(errno_to_win32(e));
        }
    };
    let (key, id) = match (pre, st) {
        (Some(id), Some(s)) => ((s.dev, s.ino), id),
        _ => {
            let s = os_sys::fstat(fd).map_err(errno_to_win32)?;
            ((s.dev, s.ino), objects::share_open((s.dev, s.ino), rights, share)?)
        }
    };
    let f = FileObj::new(
        fd,
        p,
        rights,
        key,
        id,
        is_dir,
        flags & FILE_FLAG_DELETE_ON_CLOSE != 0,
        access & objects::FILE_APPEND_DATA != 0 && access & objects::FILE_WRITE_DATA == 0,
    );
    Ok((objects::insert(Object::File(Arc::new(f))), exists))
}

const CREATABLE_ATTRIBUTES: u32 = FILE_ATTRIBUTE_READONLY
    | FILE_ATTRIBUTE_HIDDEN
    | FILE_ATTRIBUTE_SYSTEM
    | FILE_ATTRIBUTE_ARCHIVE
    | FILE_ATTRIBUTE_NORMAL
    | FILE_ATTRIBUTE_TEMPORARY
    | FILE_ATTRIBUTE_OFFLINE
    | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED;

fn apply_creation_attributes(h: u64, flags: u32) {
    let mut attrs = flags & CREATABLE_ATTRIBUTES;
    if attrs & !FILE_ATTRIBUTE_NORMAL != 0 {
        attrs &= !FILE_ATTRIBUTE_NORMAL;
    }
    if attrs == 0 || attrs == FILE_ATTRIBUTE_NORMAL {
        return;
    }
    let Ok(f) = objects::file(h) else { return };
    match os_sys::set_attributes(&f.path, attrs) {
        Ok(()) => {}
        Err(Errno::NotSupported | Errno::Unsupported) => {
            if attrs & FILE_ATTRIBUTE_READONLY != 0 {
                let _ = os_sys::chmod(&f.path, 0o444);
            }
        }
        Err(_) => {}
    }
}

pub(crate) fn create_file_common(name: Option<String>, access: u32, share: u32, disposition: u32, flags: u32) -> u64 {
    let Some(name) = name else { return fail(ERROR_INVALID_PARAMETER, INVALID_HANDLE_VALUE) };
    match create_file(&name, access, share, disposition, flags) {
        Ok((h, existed)) => {
            if !existed {
                apply_creation_attributes(h, flags);
            }
            let opening = disposition == CREATE_ALWAYS || disposition == OPEN_ALWAYS;
            teb::set_last_error(if existed && opening { ERROR_ALREADY_EXISTS } else { ERROR_SUCCESS });
            h
        }
        Err(e) => fail(e, INVALID_HANDLE_VALUE),
    }
}

extern "win64" fn CreateFileA(
    name: *const u8,
    access: u32,
    share: u32,
    attributes: u64,
    disposition: u32,
    flags: u32,
    template: u64,
) -> u64 {
    let inherit = match crate::security::validate_inheritable(attributes) {
        Ok(i) => i,
        Err(e) => return fail(e, INVALID_HANDLE_VALUE),
    };
    let template_attrs = if template != 0 {
        match crate::files::template_attributes(template) {
            Ok(a) => Some(a),
            Err(e) => return fail(e, INVALID_HANDLE_VALUE),
        }
    } else {
        None
    };
    // SAFETY: the caller passes a NUL-terminated name.
    let h = create_file_common(unsafe { sa(name) }, access, share, disposition, flags);
    if h != INVALID_HANDLE_VALUE {
        if inherit {
            objects::set_inheritable(h, true);
        }
        if let Some(attrs) = template_attrs {
            if attrs != 0
                && teb::last_error() != ERROR_ALREADY_EXISTS
                && matches!(objects::get(h), Some(Object::File(_)))
            {
                if let Err(e) = crate::files::set_handle_attributes(h, attrs) {
                    objects::close(h);
                    return fail(e, INVALID_HANDLE_VALUE);
                }
            }
        }
    }
    h
}

extern "win64" fn CreateFileW(
    name: *const u16,
    access: u32,
    share: u32,
    attributes: u64,
    disposition: u32,
    flags: u32,
    template: u64,
) -> u64 {
    // An inheritable file handle is marked so (CreateProcess does not pass
    // files on: see inherit.rs).
    let inherit = match crate::security::validate_inheritable(attributes) {
        Ok(i) => i,
        Err(e) => return fail(e, INVALID_HANDLE_VALUE),
    };
    let template_attrs = if template != 0 {
        match crate::files::template_attributes(template) {
            Ok(a) => Some(a),
            Err(e) => return fail(e, INVALID_HANDLE_VALUE),
        }
    } else {
        None
    };
    // SAFETY: as above.
    let path = unsafe { sw(name) };
    let traced = TRACE.load(Ordering::Relaxed).then(|| path.clone()).flatten();
    let h = create_file_common(path, access, share, disposition, flags);
    if h != INVALID_HANDLE_VALUE {
        if inherit {
            objects::set_inheritable(h, true);
        }
        if let Some(attrs) = template_attrs {
            if attrs != 0
                && teb::last_error() != ERROR_ALREADY_EXISTS
                && matches!(objects::get(h), Some(Object::File(_)))
            {
                if let Err(e) = crate::files::set_handle_attributes(h, attrs) {
                    objects::close(h);
                    return fail(e, INVALID_HANDLE_VALUE);
                }
            }
        }
    }
    if let Some(p) = traced {
        let result = if h == INVALID_HANDLE_VALUE {
            alloc::format!("failed: {}", teb::last_error())
        } else {
            alloc::format!("{h:#x}")
        };
        os_std::eprintln!("winrun: CreateFileW({p}, access {access:#x}, share {share:#x}, disposition {disposition}, flags {flags:#x}) {result}");
    }
    h
}

/// OVERLAPPED: Internal, InternalHigh (ULONG_PTR), Offset, OffsetHigh,
/// hEvent. x64: 0, 8, 16, 20, 24; x86 (a 32-bit program): 0, 4, 8, 12, 16.
pub(crate) mod overlapped {
    fn narrow() -> bool {
        crate::wow64::is_active()
    }

    /// Internal: the NTSTATUS of the operation (STATUS_PENDING while it runs).
    ///
    /// # Safety
    /// `ov` must be the caller's OVERLAPPED.
    pub(crate) unsafe fn status(ov: u64) -> u64 {
        // SAFETY: as documented; a helper thread may complete it.
        unsafe {
            if narrow() {
                core::ptr::read_volatile(ov as *const u32) as u64
            } else {
                core::ptr::read_volatile(ov as *const u64)
            }
        }
    }

    /// # Safety
    /// As [`status`].
    pub(crate) unsafe fn set_status(ov: u64, v: u64) {
        // SAFETY: as documented.
        unsafe {
            if narrow() {
                core::ptr::write_volatile(ov as *mut u32, v as u32)
            } else {
                core::ptr::write_volatile(ov as *mut u64, v)
            }
        }
    }

    /// InternalHigh: the bytes transferred.
    ///
    /// # Safety
    /// As [`status`].
    pub(crate) unsafe fn bytes(ov: u64) -> u64 {
        // SAFETY: as documented.
        unsafe {
            if narrow() {
                core::ptr::read_volatile((ov + 4) as *const u32) as u64
            } else {
                core::ptr::read_volatile((ov + 8) as *const u64)
            }
        }
    }

    /// # Safety
    /// As [`status`].
    pub(crate) unsafe fn set_bytes(ov: u64, v: u64) {
        // SAFETY: as documented.
        unsafe {
            if narrow() {
                core::ptr::write_volatile((ov + 4) as *mut u32, v as u32)
            } else {
                core::ptr::write_volatile((ov + 8) as *mut u64, v)
            }
        }
    }

    /// Offset | OffsetHigh << 32.
    ///
    /// # Safety
    /// As [`status`].
    pub(crate) unsafe fn offset(ov: u64) -> u64 {
        let at = if narrow() { 8 } else { 16 };
        // SAFETY: as documented.
        unsafe { core::ptr::read_unaligned((ov + at) as *const u64) }
    }

    /// hEvent, sign-extended for a 32-bit caller (its low bit suppresses
    /// the completion packet).
    ///
    /// # Safety
    /// As [`status`].
    pub(crate) unsafe fn event(ov: u64) -> u64 {
        // SAFETY: as documented.
        unsafe {
            if narrow() {
                core::ptr::read_volatile((ov + 16) as *const u32) as i32 as i64 as u64
            } else {
                core::ptr::read_volatile((ov + 24) as *const u64)
            }
        }
    }
}

pub(crate) fn overlapped_offset(ov: *const u8) -> Option<u64> {
    if ov.is_null() {
        return None;
    }
    // SAFETY: the caller's OVERLAPPED structure.
    unsafe { Some(overlapped::offset(ov as u64)) }
}

pub fn read_handle(h: u64, buf: *mut u8, n: u32, offset: Option<u64>) -> Result<u32, u32> {
    match objects::get(h) {
        Some(Object::Console(Console::In)) => {
            os_sys::read_raw(0, buf as usize, n as usize).map(|k| k as u32).map_err(errno_to_win32)
        }
        Some(Object::Null) => Ok(0),
        Some(Object::File(f)) => {
            if !f.access.0 {
                return Err(ERROR_ACCESS_DENIED);
            }
            if f.key.0 == objects::PIPE_DEV {
                let mut peeked = f.peeked.lock().unwrap();
                if !peeked.is_empty() {
                    let k = (n as usize).min(peeked.len());
                    // SAFETY: the caller's buffer of `n` bytes.
                    unsafe { core::ptr::copy_nonoverlapping(peeked.as_ptr(), buf, k) };
                    peeked.drain(..k);
                    return Ok(k as u32);
                }
            }
            if let Some(o) = offset {
                os_sys::seek(f.fd, o as i64, fernt_abi::SEEK_SET).map_err(errno_to_win32)?;
            }
            let at = io_trace(&f.path).then(|| os_sys::seek(f.fd, 0, fernt_abi::SEEK_CUR).unwrap_or(u64::MAX));
            let r = read_all(f.fd, buf, n);
            if let Some(at) = at {
                trace_io('R', &f.path, at, n, &r, buf);
            }
            r
        }
        Some(Object::DriverDevice(d)) => {
            if objects::rights(d.access).0 {
                Err(ERROR_INVALID_FUNCTION)
            } else {
                Err(ERROR_ACCESS_DENIED)
            }
        }
        _ => Err(ERROR_INVALID_HANDLE),
    }
}

/// `FERNT_WINRUN_IOTRACE=<text>`: file reads and writes on paths containing
/// `<text>` (any path for `1`) are logged with their position, size,
/// result and an FNV-1a hash of the bytes, to compare a program's file
/// traffic with a reference.
fn io_trace(path: &str) -> bool {
    static FILTER: Mutex<Option<Option<String>>> = Mutex::new(None);
    let mut filter = FILTER.lock().unwrap();
    let filter = filter.get_or_insert_with(|| os_std::env::var("FERNT_WINRUN_IOTRACE").ok().filter(|v| !v.is_empty()));
    match filter.as_deref() {
        None => false,
        Some("1") => true,
        Some(text) => path.contains(text),
    }
}

fn trace_io(kind: char, path: &str, at: u64, want: u32, result: &Result<u32, u32>, buf: *const u8) {
    match result {
        Ok(k) => {
            // SAFETY: the call just moved `k` bytes through the caller's buffer.
            let bytes = unsafe { core::slice::from_raw_parts(buf, *k as usize) };
            let hash = bytes.iter().fold(0x811c_9dc5u32, |h, &b| (h ^ b as u32).wrapping_mul(0x0100_0193));
            os_std::eprintln!("winrun: io {kind} {path} at {at} want {want} got {k} fnv {hash:08x}");
        }
        Err(e) => os_std::eprintln!("winrun: io {kind} {path} at {at} want {want} error {e}"),
    }
}

/// ReadFile on a file returns everything asked for up to the end of the
/// file. The kernel hands out at most `MAX_READ` bytes per call and, like
/// any POSIX read, may return fewer, so the request is read in pieces until
/// it is complete or the file ends (a read of 0). A short read from a pipe
/// or device ends the call, as a single read would: those return what is
/// there.
fn read_all(fd: u64, buf: *mut u8, n: u32) -> Result<u32, u32> {
    let n = n as usize;
    let mut done = 0;
    let mut regular = None;
    loop {
        let want = (n - done).min(fernt_abi::MAX_READ);
        match os_sys::read_raw(fd, buf as usize + done, want) {
            Ok(k) => {
                done += k;
                if k == 0 || done == n {
                    return Ok(done as u32);
                }
                if k < want
                    && !*regular
                        .get_or_insert_with(|| os_sys::fstat(fd).is_ok_and(|st| st.kind == fernt_abi::KIND_FILE))
                {
                    return Ok(done as u32);
                }
            }
            Err(e) if done == 0 => return Err(errno_to_win32(e)),
            Err(_) => return Ok(done as u32),
        }
    }
}

/// WriteFile writes the whole buffer; the kernel takes at most `MAX_WRITE`
/// bytes per call (and refuses larger ones), so it goes in pieces.
fn write_all(fd: u64, buf: *const u8, n: u32) -> Result<u32, u32> {
    let n = n as usize;
    let mut done = 0;
    loop {
        let want = (n - done).min(fernt_abi::MAX_WRITE);
        match os_sys::write_raw(fd, buf as usize + done, want) {
            Ok(k) => {
                done += k;
                if k < want || done == n {
                    return Ok(done as u32);
                }
            }
            Err(e) if done == 0 => return Err(errno_to_win32(e)),
            Err(_) => return Ok(done as u32),
        }
    }
}

pub fn write_handle(h: u64, buf: *const u8, n: u32, offset: Option<u64>) -> Result<u32, u32> {
    match objects::get(h) {
        Some(Object::Console(c)) => {
            // SAFETY: the caller's buffer of `n` bytes.
            let bytes = unsafe { core::slice::from_raw_parts(buf, n as usize) };
            console_write(c, bytes).map(|k| k as u32)
        }
        Some(Object::Null) => Ok(n),
        Some(Object::File(f)) => {
            if !f.access.1 {
                return Err(ERROR_ACCESS_DENIED);
            }
            if f.append {
                os_sys::seek(f.fd, 0, fernt_abi::SEEK_END).map_err(errno_to_win32)?;
            } else if let Some(o) = offset {
                os_sys::seek(f.fd, o as i64, fernt_abi::SEEK_SET).map_err(errno_to_win32)?;
            }
            crate::path::note_write(&f.path, n as usize);
            let at = io_trace(&f.path).then(|| os_sys::seek(f.fd, 0, fernt_abi::SEEK_CUR).unwrap_or(u64::MAX));
            let r = write_all(f.fd, buf, n);
            if let Some(at) = at {
                trace_io('W', &f.path, at, n, &r, buf);
            }
            r
        }
        Some(Object::DriverDevice(d)) => {
            if objects::rights(d.access).1 {
                Err(ERROR_INVALID_FUNCTION)
            } else {
                Err(ERROR_ACCESS_DENIED)
            }
        }
        _ => Err(ERROR_INVALID_HANDLE),
    }
}

/// Every FerNT I/O completes synchronously. With an OVERLAPPED it is
/// recorded there as completed (Internal = STATUS_SUCCESS, InternalHigh =
/// bytes) and its event is signaled, as Windows does for I/O that
/// finishes at once; GetOverlappedResult then reports it.
fn complete_overlapped(ov: *const u8, n: u32) {
    if ov.is_null() {
        return;
    }
    // SAFETY: the caller's OVERLAPPED structure.
    let event: u64 = unsafe {
        overlapped::set_status(ov as u64, 0);
        overlapped::set_bytes(ov as u64, n as u64);
        overlapped::event(ov as u64)
    };
    if event != 0 {
        SetEvent(event);
    }
}

pub(crate) extern "win64" fn ReadFile(h: u64, buf: *mut u8, n: u32, read: *mut u32, ov: *const u8) -> Bool {
    if let Some(Object::Pipe(p)) = objects::get(h) {
        return crate::pipes::read_file(p, buf, n, read, ov as u64);
    }
    let r = read_handle(h, buf, n, overlapped_offset(ov));
    trace_file_io(h, "read", overlapped_offset(ov), n, &r);
    match r {
        Ok(k) => {
            if !read.is_null() {
                // SAFETY: the caller's out pointer.
                unsafe { *read = k };
            }
            complete_overlapped(ov, k);
            TRUE
        }
        Err(e) => fail(e, FALSE),
    }
}

/// FERNT_WINRUN_TRACE_FILES=<part>[;<part>...]: each ReadFile and WriteFile
/// on a file whose path contains one of the parts (ignoring case) is logged
/// with its offset, size and result.
fn trace_file_io(h: u64, what: &str, offset: Option<u64>, n: u32, r: &Result<u32, u32>) {
    static PARTS: Mutex<Option<Vec<String>>> = Mutex::new(None);
    let mut parts = PARTS.lock().unwrap();
    let parts = parts.get_or_insert_with(|| {
        os_std::env::var("FERNT_WINRUN_TRACE_FILES")
            .map(|v| v.split(';').filter(|p| !p.is_empty()).map(|p| p.to_ascii_lowercase()).collect())
            .unwrap_or_default()
    });
    if parts.is_empty() {
        return;
    }
    let Some(Object::File(f)) = objects::get(h) else { return };
    let path = f.path.to_ascii_lowercase();
    if parts.iter().any(|p| path.contains(p.as_str())) {
        os_std::eprintln!("winrun: {what} {h:#x} {} at {offset:?}, {n} byte(s): {r:?}", f.path);
    }
}

/// FERNT_WINRUN_ECHO_FILES=<part>[;<part>...]: what the program writes to a
/// file whose path contains one of the parts (ignoring case) is copied to
/// stderr, for logs a program keeps in files inside the guest (Chromium's
/// --log-file, for one).
fn echo_write(h: u64, buf: *const u8, n: u32) {
    static PARTS: Mutex<Option<Vec<String>>> = Mutex::new(None);
    if n == 0 || buf.is_null() {
        return;
    }
    let mut parts = PARTS.lock().unwrap();
    let parts = parts.get_or_insert_with(|| {
        os_std::env::var("FERNT_WINRUN_ECHO_FILES")
            .map(|v| v.split(';').filter(|p| !p.is_empty()).map(|p| p.to_ascii_lowercase()).collect())
            .unwrap_or_default()
    });
    if parts.is_empty() {
        return;
    }
    let Some(Object::File(f)) = objects::get(h) else { return };
    let path = f.path.to_ascii_lowercase();
    if !parts.iter().any(|p| path.contains(p.as_str())) {
        return;
    }
    // SAFETY: the `n` bytes the write just took from the caller's buffer.
    let bytes = unsafe { core::slice::from_raw_parts(buf, n as usize) };
    for line in String::from_utf8_lossy(bytes).lines().filter(|l| !l.is_empty()) {
        os_std::eprintln!("winrun: [{}] {line}", f.path.rsplit('/').next().unwrap_or(""));
    }
}

pub(crate) extern "win64" fn WriteFile(h: u64, buf: *const u8, n: u32, written: *mut u32, ov: *const u8) -> Bool {
    if let Some(Object::Pipe(p)) = objects::get(h) {
        return crate::pipes::write_file(p, buf, n, written, ov as u64);
    }
    let r = write_handle(h, buf, n, overlapped_offset(ov));
    trace_file_io(h, "write", overlapped_offset(ov), n, &r);
    match r {
        Ok(k) => {
            echo_write(h, buf, k);
            if !written.is_null() {
                // SAFETY: the caller's out pointer.
                unsafe { *written = k };
            }
            complete_overlapped(ov, k);
            TRUE
        }
        Err(e) => fail(e, FALSE),
    }
}

/// The bytes a read would return, without consuming them (a pipe only).
/// Named pipes keep their own message model (pipes.rs); an anonymous pipe is
/// a plain descriptor, so the available bytes move to a per-handle buffer
/// that the next read drains first.
extern "win64" fn PeekNamedPipe(h: u64, buf: *mut u8, n: u32, read: *mut u32, avail: *mut u32, left: *mut u32) -> Bool {
    const ERROR_BROKEN_PIPE: u32 = 109;
    const PEEK_CHUNK: usize = 64 * 1024;
    match objects::get(h) {
        Some(Object::Pipe(p)) => crate::pipes::peek_file(&p, buf, n, read, avail, left),
        Some(Object::File(f)) if f.key.0 == objects::PIPE_DEV => {
            if !f.access.0 {
                return fail(ERROR_ACCESS_DENIED, FALSE);
            }
            let mut queued = f.peeked.lock().unwrap();
            if queued.is_empty() {
                let mut items = [fernt_abi::ipc::WaitItem {
                    handle: f.fd,
                    events: fernt_abi::ipc::WAIT_READABLE | fernt_abi::ipc::WAIT_HANGUP,
                    revents: 0,
                }];
                let ready = matches!(os_sys::wait_handles(&mut items, 0), Ok(n) if n > 0 && items[0].revents != 0);
                if ready {
                    let mut scratch = alloc::vec![0u8; PEEK_CHUNK];
                    match os_sys::read_raw(f.fd, scratch.as_mut_ptr() as usize, scratch.len()) {
                        Ok(0) => return fail(ERROR_BROKEN_PIPE, FALSE),
                        Ok(k) => {
                            scratch.truncate(k);
                            *queued = scratch;
                        }
                        Err(e) => return fail(errno_to_win32(e), FALSE),
                    }
                }
            }
            let len = queued.len();
            let k = if buf.is_null() { 0 } else { len.min(n as usize) };
            // SAFETY: the caller's buffer of `n` bytes.
            unsafe {
                if k > 0 {
                    core::ptr::copy_nonoverlapping(queued.as_ptr(), buf, k);
                }
                if !read.is_null() {
                    *read = k as u32;
                }
                if !avail.is_null() {
                    *avail = len as u32;
                }
                if !left.is_null() {
                    *left = 0;
                }
            }
            TRUE
        }
        _ => fail(ERROR_INVALID_HANDLE, FALSE),
    }
}

const STATUS_PENDING: u64 = 0x103;
const ERROR_IO_PENDING: u32 = 997;

/// Pending operations are those of overlapped pipe handles (pipes.rs);
/// waiting uses the OVERLAPPED's event, or polls without one.
extern "win64" fn GetOverlappedResult(h: u64, ov: *const u8, n: *mut u32, wait: Bool) -> Bool {
    if objects::get(h).is_none() {
        return fail(ERROR_INVALID_HANDLE, FALSE);
    }
    if ov.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY (all three): the caller's OVERLAPPED; a helper thread may complete it.
    let status = || unsafe { overlapped::status(ov as u64) };
    while status() == STATUS_PENDING {
        if wait == 0 {
            return fail(ERROR_IO_INCOMPLETE, FALSE);
        }
        match unsafe { overlapped::event(ov as u64) } & !1 {
            0 => os_std::thread::sleep(core::time::Duration::from_millis(1)),
            event => {
                let _ = objects::wait(&[event], false, 10);
            }
        }
    }
    let (status, bytes) = (status(), unsafe { overlapped::bytes(ov as u64) });
    if !n.is_null() {
        // SAFETY: the caller's out pointer.
        unsafe { *n = bytes as u32 };
    }
    if status != 0 {
        return fail(crate::pipes::error_of(status), FALSE);
    }
    TRUE
}

/// GetOverlappedResultEx: GetOverlappedResult with a timeout and alertable
/// wait. An APC that runs while the operation is still pending returns
/// FALSE with ERROR_IO_PENDING, as Windows does.
extern "win64" fn GetOverlappedResultEx(h: u64, ov: *const u8, n: *mut u32, ms: u32, alertable: Bool) -> Bool {
    if objects::get(h).is_none() {
        return fail(ERROR_INVALID_HANDLE, FALSE);
    }
    if ov.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY (all three): the caller's OVERLAPPED; a helper thread may complete it.
    let status = || unsafe { overlapped::status(ov as u64) };
    let deadline =
        (ms != objects::INFINITE).then(|| os_std::time::Instant::now() + core::time::Duration::from_millis(ms as u64));
    while status() == STATUS_PENDING {
        if alertable != 0 && crate::apc::before_wait(true).is_some() {
            return fail(ERROR_IO_PENDING, FALSE);
        }
        if deadline.is_some_and(|d| os_std::time::Instant::now() >= d) {
            return fail(ERROR_IO_INCOMPLETE, FALSE);
        }
        let slice = deadline.map_or(10, |d| d.duration_since(os_std::time::Instant::now()).as_millis().min(10) as u32);
        match unsafe { overlapped::event(ov as u64) } & !1 {
            0 => os_std::thread::sleep(core::time::Duration::from_millis(slice.max(1) as u64)),
            event => {
                let _ = objects::wait(&[event], false, slice);
            }
        }
    }
    let (status, bytes) = (status(), unsafe { overlapped::bytes(ov as u64) });
    if !n.is_null() {
        // SAFETY: the caller's out pointer.
        unsafe { *n = bytes as u32 };
    }
    if status != 0 {
        return fail(crate::pipes::error_of(status), FALSE);
    }
    TRUE
}

/// Pipe operations, directory watches and socket receives can be pending;
/// with nothing to cancel, as on Windows, the result is ERROR_NOT_FOUND.
extern "win64" fn CancelIoEx(h: u64, ov: *const u8) -> Bool {
    match objects::get(h) {
        None if crate::ws2_32::is_socket(h) => {
            if crate::ws2_32::cancel_socket_io(h, ov as u64, false) {
                TRUE
            } else {
                fail(ERROR_NOT_FOUND, FALSE)
            }
        }
        None => fail(ERROR_INVALID_HANDLE, FALSE),
        Some(Object::Pipe(p)) if crate::pipes::cancel(&p) => TRUE,
        Some(Object::File(_)) if crate::client64::cancel_dir_watch(h) => TRUE,
        Some(_) => fail(ERROR_NOT_FOUND, FALSE),
    }
}

/// A thread blocked in a synchronous kernel call cannot be interrupted
/// from another thread on FerNT.
extern "win64" fn CancelSynchronousIo(h: u64) -> Bool {
    if GetThreadId(h) == 0 {
        return FALSE;
    }
    fail(ERROR_NOT_SUPPORTED, FALSE)
}

/// Checks that `[addr, addr + len)` is committed, accessible caller memory
/// (writable when `write` is set) before a driver I/O copies through it.
fn user_range_committed(addr: u64, len: usize, write: bool) -> bool {
    if len == 0 {
        return true;
    }
    if addr == 0 {
        return false;
    }
    let Some(end) = addr.checked_add(len as u64) else { return false };
    let mut at = addr;
    while at < end {
        let Some(info) = mem::virtual_query(at) else { return false };
        if info.state != mem::MEM_COMMIT || info.protect & (mem::PAGE_NOACCESS | mem::PAGE_GUARD) != 0 {
            return false;
        }
        if write {
            let prot = info.protect & !mem::PAGE_GUARD;
            if !matches!(
                prot,
                mem::PAGE_READWRITE | mem::PAGE_WRITECOPY | mem::PAGE_EXECUTE_READWRITE | mem::PAGE_EXECUTE_WRITECOPY
            ) {
                return false;
            }
        }
        let Some(next) = info.base.checked_add(info.size).filter(|&n| n > at) else { return false };
        at = next.min(end);
    }
    true
}

fn device_ioctl_error(status: u32) -> u32 {
    match status {
        0xC000_0010 => ERROR_INVALID_FUNCTION,    // STATUS_INVALID_DEVICE_REQUEST
        0xC000_0023 => ERROR_INSUFFICIENT_BUFFER, // STATUS_BUFFER_TOO_SMALL
        0x8000_0005 => ERROR_MORE_DATA,           // STATUS_BUFFER_OVERFLOW
        _ => status_to_win32(status),
    }
}

/// DeviceIoControl for driver-device handles: input/output/returned pointers
/// are validated, the call runs as one synchronous METHOD_BUFFERED
/// IRP_MJ_DEVICE_CONTROL through the driver host, and NTSTATUS values map to
/// Win32 errors. Other FerNT files report ERROR_INVALID_FUNCTION.
#[allow(clippy::too_many_arguments)]
extern "win64" fn DeviceIoControl(
    h: u64,
    code: u32,
    input: u64,
    input_len: u32,
    output: u64,
    output_len: u32,
    returned: *mut u32,
    ov: u64,
) -> Bool {
    let Some(Object::DriverDevice(dev)) = objects::get(h) else {
        return fail(if objects::get(h).is_none() { ERROR_INVALID_HANDLE } else { ERROR_INVALID_FUNCTION }, FALSE);
    };
    const MAX_IOCTL_BYTES: usize = 64 << 20;
    if input_len as usize > MAX_IOCTL_BYTES || output_len as usize > MAX_IOCTL_BYTES {
        return fail(ERROR_NOT_ENOUGH_MEMORY, FALSE);
    }
    if input_len != 0 && !user_range_committed(input, input_len as usize, false) {
        return fail(ERROR_NOACCESS, FALSE);
    }
    if output_len != 0 && !user_range_committed(output, output_len as usize, true) {
        return fail(ERROR_NOACCESS, FALSE);
    }
    if !returned.is_null() && !user_range_committed(returned as u64, 4, true) {
        return fail(ERROR_NOACCESS, FALSE);
    }
    if ov != 0 {
        let ov_size = if crate::wow64::is_active() { 20 } else { 32 };
        if !user_range_committed(ov, ov_size, true) {
            return fail(ERROR_NOACCESS, FALSE);
        }
    }
    let mut input_buf = Vec::new();
    if input_len != 0 {
        input_buf.resize(input_len as usize, 0);
        // SAFETY: the input range was checked as committed caller memory.
        unsafe { core::ptr::copy_nonoverlapping(input as *const u8, input_buf.as_mut_ptr(), input_len as usize) };
    }
    let result = match crate::sysdrv::driver_ioctl(&dev.service, code, &input_buf, output_len as usize) {
        Ok(r) => r,
        Err(e) => {
            if !returned.is_null() {
                // SAFETY: validated writable above.
                unsafe { *returned = 0 };
            }
            return fail(e.win32(), FALSE);
        }
    };
    if result.status == STATUS_PENDING as u32 {
        if !returned.is_null() {
            // SAFETY: validated writable above.
            unsafe { *returned = 0 };
        }
        return fail(ERROR_IO_PENDING, FALSE);
    }
    if (result.status as i32) < 0 {
        if !returned.is_null() {
            // SAFETY: validated writable above.
            unsafe { *returned = 0 };
        }
        return fail(device_ioctl_error(result.status), FALSE);
    }
    let out_len = result.output.len().min(output_len as usize);
    if out_len != 0 {
        // SAFETY: the output range was checked as committed writable memory
        // and result.output holds out_len <= output_len bytes.
        unsafe { core::ptr::copy_nonoverlapping(result.output.as_ptr(), output as *mut u8, out_len) };
    }
    let bytes = out_len as u32;
    if !returned.is_null() {
        // SAFETY: validated writable above.
        unsafe { *returned = bytes };
    }
    if ov != 0 {
        complete_overlapped(ov as *const u8, bytes);
    }
    TRUE
}

/// Cancels the handle's pending operations (pipes, directory watches,
/// socket receives); a valid handle with none succeeds too.
extern "win64" fn CancelIo(h: u64) -> Bool {
    match objects::get(h) {
        // CancelIo cancels the calling thread's operations only.
        None if crate::ws2_32::is_socket(h) => {
            crate::ws2_32::cancel_socket_io(h, 0, true);
            TRUE
        }
        None => fail(ERROR_INVALID_HANDLE, FALSE),
        Some(Object::Pipe(p)) => {
            crate::pipes::cancel(&p);
            TRUE
        }
        Some(Object::File(_)) => {
            crate::client64::cancel_dir_watch(h);
            TRUE
        }
        Some(_) => TRUE,
    }
}

/// An anonymous pipe over a kernel pipe; `size` is a hint Windows may
/// ignore too. A SECURITY_ATTRIBUTES with bInheritHandle marks both ends
/// inheritable, so a child process can receive them.
extern "win64" fn CreatePipe(read: *mut u64, write: *mut u64, attributes: u64, _size: u32) -> Bool {
    if read.is_null() || write.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    let inherit = match crate::security::validate_inheritable(attributes) {
        Ok(i) => i,
        Err(e) => return fail(e, FALSE),
    };
    let (r, w) = match os_sys::pipe() {
        Ok(p) => p,
        Err(e) => return fail(errno_to_win32(e), FALSE),
    };
    let end = |fd: u64, access: (bool, bool, bool)| {
        let h = objects::insert(Object::File(Arc::new(FileObj::new(
            fd,
            String::new(),
            access,
            (objects::PIPE_DEV, fd),
            0,
            false,
            false,
            false,
        ))));
        if inherit {
            objects::set_inheritable(h, true);
        }
        h
    };
    // SAFETY: the caller's out pointers.
    unsafe {
        *read = end(r, (true, false, false));
        *write = end(w, (false, true, false));
    }
    TRUE
}

pub(crate) fn file_stat(h: u64) -> Result<fernt_abi::FileStat, u32> {
    let f = objects::file(h)?;
    os_sys::fstat(f.fd).map_err(errno_to_win32)
}

extern "win64" fn GetFileSize(h: u64, high: *mut u32) -> u32 {
    match file_stat(h) {
        Ok(s) => {
            if !high.is_null() {
                // SAFETY: the caller's out pointer.
                unsafe { *high = (s.size >> 32) as u32 };
            }
            teb::set_last_error(ERROR_SUCCESS);
            s.size as u32
        }
        Err(e) => fail(e, u32::MAX),
    }
}

extern "win64" fn GetFileSizeEx(h: u64, size: *mut i64) -> Bool {
    match file_stat(h) {
        Ok(s) if !size.is_null() => {
            // SAFETY: the caller's out pointer.
            unsafe { *size = s.size as i64 };
            TRUE
        }
        Ok(_) => fail(ERROR_INVALID_PARAMETER, FALSE),
        Err(e) => fail(e, FALSE),
    }
}

fn seek_handle(h: u64, offset: i64, method: u32) -> Result<u64, u32> {
    let f = objects::file(h)?;
    let whence = match method {
        0 => fernt_abi::SEEK_SET,
        1 => fernt_abi::SEEK_CUR,
        2 => fernt_abi::SEEK_END,
        _ => return Err(ERROR_INVALID_PARAMETER),
    };
    os_sys::seek(f.fd, offset, whence).map_err(|e| if e == Errno::InvalidArgument { 131 } else { errno_to_win32(e) })
    // ERROR_NEGATIVE_SEEK
}

extern "win64" fn SetFilePointer(h: u64, lo: i32, hi: *mut i32, method: u32) -> u32 {
    let off = if hi.is_null() {
        lo as i64
    } else {
        // SAFETY: the caller's in/out pointer.
        ((unsafe { *hi } as i64) << 32) | (lo as u32 as i64)
    };
    match seek_handle(h, off, method) {
        Ok(p) => {
            if !hi.is_null() {
                // SAFETY: as above.
                unsafe { *hi = (p >> 32) as i32 };
            }
            teb::set_last_error(ERROR_SUCCESS);
            p as u32
        }
        Err(e) => fail(e, u32::MAX),
    }
}

extern "win64" fn SetFilePointerEx(h: u64, off: i64, newpos: *mut i64, method: u32) -> Bool {
    match seek_handle(h, off, method) {
        Ok(p) => {
            if !newpos.is_null() {
                // SAFETY: the caller's out pointer.
                unsafe { *newpos = p as i64 };
            }
            TRUE
        }
        Err(e) => fail(e, FALSE),
    }
}

/// A file with mapped views may grow; cutting into a view fails with
/// ERROR_USER_MAPPED_FILE, as on Windows.
extern "win64" fn SetEndOfFile(h: u64) -> Bool {
    let r = (|| {
        let f = objects::file(h)?;
        let pos = os_sys::seek(f.fd, 0, fernt_abi::SEEK_CUR).map_err(errno_to_win32)?;
        os_sys::ftruncate(f.fd, pos).map_err(|e| {
            if e == fernt_abi::Errno::Busy {
                ERROR_USER_MAPPED_FILE
            } else {
                errno_to_win32(e)
            }
        })
    })();
    r.map_or_else(|e| fail(e, FALSE), |_| TRUE)
}

extern "win64" fn FlushFileBuffers(h: u64) -> Bool {
    match objects::get(h) {
        Some(Object::File(f)) => os_sys::fsync(f.fd).map_or_else(|e| fail(errno_to_win32(e), FALSE), |_| TRUE),
        Some(Object::Console(_)) => TRUE,
        _ => fail(ERROR_INVALID_HANDLE, FALSE),
    }
}

const FILE_TYPE_DISK: u32 = 1;
const FILE_TYPE_CHAR: u32 = 2;
const FILE_TYPE_PIPE: u32 = 3;

extern "win64" fn GetFileType(h: u64) -> u32 {
    match objects::get(h) {
        Some(Object::File(f)) if f.key.0 == objects::PIPE_DEV => FILE_TYPE_PIPE,
        Some(Object::Pipe(_)) => FILE_TYPE_PIPE,
        Some(Object::File(_)) => FILE_TYPE_DISK,
        Some(Object::DriverDevice(_)) => FILE_TYPE_CHAR,
        Some(Object::Console(c)) => {
            let fd = match c {
                Console::In => 0,
                Console::Out => 1,
                Console::Err => 2,
            };
            if console_fd_tty(fd) {
                FILE_TYPE_CHAR
            } else {
                match os_sys::fstat(fd) {
                    Ok(s) if s.kind == fernt_abi::KIND_CHAR_DEVICE => FILE_TYPE_CHAR,
                    Ok(_) => FILE_TYPE_DISK,
                    Err(_) => FILE_TYPE_CHAR,
                }
            }
        }
        Some(Object::Null) => FILE_TYPE_CHAR,
        _ => fail(ERROR_INVALID_HANDLE, 0),
    }
}

/// Nanoseconds since 1970 → FILETIME (100 ns units since 1601).
pub fn filetime(ns: i64) -> u64 {
    (ns / 100 + 116_444_736_000_000_000) as u64
}

pub(crate) extern "win64" fn GetFileInformationByHandle(h: u64, out: *mut u8) -> Bool {
    let s = match file_stat(h) {
        Ok(s) => s,
        Err(e) => return fail(e, FALSE),
    };
    if out.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    let v: [u32; 13] = [
        attributes(&s),
        filetime(s.ctime_ns) as u32,
        (filetime(s.ctime_ns) >> 32) as u32,
        filetime(s.atime_ns) as u32,
        (filetime(s.atime_ns) >> 32) as u32,
        filetime(s.mtime_ns) as u32,
        (filetime(s.mtime_ns) >> 32) as u32,
        s.dev as u32,
        (s.size >> 32) as u32,
        s.size as u32,
        s.nlink,
        (s.ino >> 32) as u32,
        s.ino as u32,
    ];
    // SAFETY: BY_HANDLE_FILE_INFORMATION is 52 bytes of DWORDs.
    unsafe { core::ptr::copy_nonoverlapping(v.as_ptr() as *const u8, out, 52) };
    TRUE
}

fn get_attributes(name: Option<String>) -> u32 {
    let Some(name) = name else { return fail(ERROR_INVALID_PARAMETER, INVALID_FILE_ATTRIBUTES) };
    static ATTRS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    let n = ATTRS.fetch_add(1, Ordering::Relaxed) + 1;
    if n.is_multiple_of(200) && crate::EVENTS.load(Ordering::Relaxed) {
        os_std::eprintln!("winrun: attributes n={n} tid={} path={name}", os_sys::gettid());
    }
    match locate(&name) {
        Ok((p, true)) => {
            path::note_stat(&p, "attrs");
            match os_sys::lstat(&p) {
                Ok(s) => {
                    let mut a = attributes(&s);
                    if s.kind == fernt_abi::KIND_SYMLINK {
                        // A directory symbolic link is both a directory and a
                        // reparse point to Windows callers.
                        if os_sys::stat(&p).is_ok_and(|t| t.kind == fernt_abi::KIND_DIR) {
                            a |= FILE_ATTRIBUTE_DIRECTORY;
                        }
                    }
                    a
                }
                Err(e) => fail(errno_to_win32(e), INVALID_FILE_ATTRIBUTES),
            }
        }
        Ok((_, false)) => fail(ERROR_FILE_NOT_FOUND, INVALID_FILE_ATTRIBUTES),
        Err(e) => fail(e, INVALID_FILE_ATTRIBUTES),
    }
}

extern "win64" fn GetFileAttributesA(name: *const u8) -> u32 {
    // SAFETY: NUL-terminated name.
    get_attributes(unsafe { sa(name) })
}

extern "win64" fn GetFileAttributesW(name: *const u16) -> u32 {
    // SAFETY: NUL-terminated name.
    get_attributes(unsafe { sw(name) })
}

/// SECURITY_ATTRIBUTES of a new file or directory: its descriptor, if any.
/// bInheritHandle is meaningless here (no handle is returned).
fn new_file_attributes(attributes: u64) -> Result<u64, u32> {
    if attributes == 0 {
        return Ok(0);
    }
    if crate::wow64::is_active() {
        // SAFETY: the caller's 32-bit SECURITY_ATTRIBUTES (12 bytes).
        let (len, sd) = unsafe { (*(attributes as *const u32), *((attributes + 4) as *const u32)) };
        if len != 12 {
            return Err(ERROR_INVALID_PARAMETER);
        }
        return Ok(sd as u64);
    }
    // SAFETY: the caller's SECURITY_ATTRIBUTES (24 bytes).
    let (len, sd) = unsafe { (*(attributes as *const u32), *((attributes + 8) as *const u64)) };
    if len != 24 {
        Err(ERROR_INVALID_PARAMETER)
    } else {
        Ok(sd)
    }
}

fn create_directory(name: Option<String>, attributes: u64) -> Bool {
    if TRACE.load(Ordering::Relaxed) {
        os_std::eprintln!("winrun: CreateDirectory({})", name.as_deref().unwrap_or(""));
    }
    let sd = match new_file_attributes(attributes) {
        Ok(sd) => sd,
        Err(e) => return fail(e, FALSE),
    };
    let Some(name) = name else { return fail(ERROR_INVALID_PARAMETER, FALSE) };
    match locate(&name) {
        Ok((_, true)) => fail(ERROR_ALREADY_EXISTS, FALSE),
        Ok((p, false)) => {
            if let Err(e) = os_sys::mkdir(&p, 0o755) {
                return fail(errno_to_win32(e), FALSE);
            }
            if sd != 0 {
                if let Err(e) = crate::objsec::apply_new_file_sd(&p, sd) {
                    // Windows creates nothing when the descriptor is refused.
                    let _ = os_sys::rmdir(&p);
                    return fail(e, FALSE);
                }
            }
            TRUE
        }
        Err(e) => fail(e, FALSE),
    }
}

extern "win64" fn CreateDirectoryA(name: *const u8, attributes: u64) -> Bool {
    // SAFETY: NUL-terminated name.
    create_directory(unsafe { sa(name) }, attributes)
}

extern "win64" fn CreateDirectoryW(name: *const u16, attributes: u64) -> Bool {
    // SAFETY: NUL-terminated name.
    create_directory(unsafe { sw(name) }, attributes)
}

/// CreateDirectoryEx: creates the directory with the template directory's
/// attributes (and the caller's security attributes for its descriptor).
fn create_directory_ex(template: Option<String>, name: Option<String>, attributes: u64) -> Bool {
    let (Some(template), Some(name)) = (template, name) else { return fail(ERROR_INVALID_PARAMETER, FALSE) };
    let tpath = match locate(&template) {
        Ok((p, true)) => p,
        Ok((_, false)) => return fail(ERROR_FILE_NOT_FOUND, FALSE),
        Err(e) => return fail(e, FALSE),
    };
    let tstat = match os_sys::stat(&tpath) {
        Ok(s) if s.kind == fernt_abi::KIND_DIR => s,
        Ok(_) => return fail(ERROR_DIRECTORY, FALSE),
        Err(e) => return fail(errno_to_win32(e), FALSE),
    };
    if create_directory(Some(name.clone()), attributes) == FALSE {
        return FALSE;
    }
    if let Ok((p, true)) = locate(&name) {
        if tstat.attributes != 0 {
            let _ = os_sys::set_attributes(&p, tstat.attributes);
        }
        if tstat.mode & 0o200 == 0 {
            let _ = os_sys::chmod(&p, tstat.mode);
        }
    }
    TRUE
}

extern "win64" fn CreateDirectoryExW(template: *const u16, name: *const u16, attributes: u64) -> Bool {
    // SAFETY: NUL-terminated names.
    create_directory_ex(unsafe { sw(template) }, unsafe { sw(name) }, attributes)
}

extern "win64" fn CreateDirectoryExA(template: *const u8, name: *const u8, attributes: u64) -> Bool {
    // SAFETY: NULL or NUL-terminated names.
    create_directory_ex(unsafe { sa(template) }, unsafe { sa(name) }, attributes)
}

fn remove_directory(name: Option<String>) -> Bool {
    let Some(name) = name else { return fail(ERROR_INVALID_PARAMETER, FALSE) };
    match locate(&name) {
        Ok((p, true)) => os_sys::rmdir(&p).map_or_else(|e| fail(errno_to_win32(e), FALSE), |_| TRUE),
        Ok((_, false)) => fail(ERROR_FILE_NOT_FOUND, FALSE),
        Err(e) => fail(e, FALSE),
    }
}

extern "win64" fn RemoveDirectoryA(name: *const u8) -> Bool {
    // SAFETY: NUL-terminated name.
    remove_directory(unsafe { sa(name) })
}

extern "win64" fn RemoveDirectoryW(name: *const u16) -> Bool {
    // SAFETY: NUL-terminated name.
    remove_directory(unsafe { sw(name) })
}

pub(crate) fn delete_file(name: Option<String>) -> Bool {
    let Some(name) = name else { return fail(ERROR_INVALID_PARAMETER, FALSE) };
    let p = match locate(&name) {
        Ok((p, true)) => p,
        Ok((_, false)) => return fail(ERROR_FILE_NOT_FOUND, FALSE),
        Err(e) => return fail(e, FALSE),
    };
    let s = match os_sys::lstat(&p) {
        Ok(s) => s,
        Err(e) => return fail(errno_to_win32(e), FALSE),
    };
    if s.kind == fernt_abi::KIND_DIR {
        return fail(ERROR_ACCESS_DENIED, FALSE);
    }
    // A read-only file cannot be deleted until its attribute is cleared.
    if s.attributes & FILE_ATTRIBUTE_READONLY != 0 || (s.attributes == 0 && s.mode & 0o200 == 0) {
        return fail(ERROR_ACCESS_DENIED, FALSE);
    }
    if objects::delete_blocked((s.dev, s.ino)) {
        return fail(ERROR_SHARING_VIOLATION, FALSE);
    }
    os_sys::unlink(&p).map_or_else(|e| fail(errno_to_win32(e), FALSE), |_| TRUE)
}

extern "win64" fn DeleteFileA(name: *const u8) -> Bool {
    // SAFETY: NUL-terminated name.
    delete_file(unsafe { sa(name) })
}

extern "win64" fn DeleteFileW(name: *const u16) -> Bool {
    // SAFETY: NUL-terminated name.
    delete_file(unsafe { sw(name) })
}

const MOVEFILE_REPLACE_EXISTING: u32 = 1;
const MOVEFILE_COPY_ALLOWED: u32 = 2;
const MOVEFILE_DELAY_UNTIL_REBOOT: u32 = 4;
const MOVEFILE_WRITE_THROUGH: u32 = 8;
const MOVEFILE_CREATE_DIRECTORY: u32 = 0x10;
const MOVEFILE_FAIL_IF_NOT_TRACKABLE: u32 = 0x20;
const MOVEFILE_KNOWN: u32 = MOVEFILE_REPLACE_EXISTING
    | MOVEFILE_COPY_ALLOWED
    | MOVEFILE_DELAY_UNTIL_REBOOT
    | MOVEFILE_WRITE_THROUGH
    | MOVEFILE_CREATE_DIRECTORY
    | MOVEFILE_FAIL_IF_NOT_TRACKABLE;

pub(crate) fn move_file(from: Option<String>, to: Option<String>, flags: u32) -> Bool {
    if flags & !MOVEFILE_KNOWN != 0 {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    if flags & MOVEFILE_DELAY_UNTIL_REBOOT != 0 {
        return fail(ERROR_NOT_SUPPORTED, FALSE);
    }
    let (Some(from), Some(to)) = (from, to) else { return fail(ERROR_INVALID_PARAMETER, FALSE) };
    let src = match locate(&from) {
        Ok((p, true)) => p,
        Ok((_, false)) => return fail(ERROR_FILE_NOT_FOUND, FALSE),
        Err(e) => return fail(e, FALSE),
    };
    let (dst, exists) = match locate(&to) {
        Ok(x) => x,
        Err(e) => return fail(e, FALSE),
    };
    if exists && flags & MOVEFILE_REPLACE_EXISTING == 0 {
        return fail(ERROR_ALREADY_EXISTS, FALSE);
    }
    let src_stat = match os_sys::lstat(&src) {
        Ok(s) => s,
        Err(e) => return fail(errno_to_win32(e), FALSE),
    };
    if objects::delete_blocked((src_stat.dev, src_stat.ino)) {
        return fail(ERROR_SHARING_VIOLATION, FALSE);
    }
    if exists {
        if let Ok(d) = os_sys::lstat(&dst) {
            if d.attributes & FILE_ATTRIBUTE_READONLY != 0 || (d.attributes == 0 && d.mode & 0o200 == 0) {
                return fail(ERROR_ACCESS_DENIED, FALSE);
            }
        }
    }
    match os_sys::rename(&src, &dst) {
        Ok(()) => TRUE,
        Err(Errno::CrossDevice) if flags & MOVEFILE_COPY_ALLOWED != 0 => {
            if src_stat.kind == fernt_abi::KIND_DIR {
                return fail(ERROR_NOT_SAME_DEVICE, FALSE);
            }
            match crate::files::copy(&from, &to, false).and_then(|()| os_sys::unlink(&src).map_err(errno_to_win32)) {
                Ok(()) => TRUE,
                Err(e) => fail(e, FALSE),
            }
        }
        Err(e) => fail(if e == Errno::CrossDevice { ERROR_NOT_SAME_DEVICE } else { errno_to_win32(e) }, FALSE),
    }
}

extern "win64" fn MoveFileA(from: *const u8, to: *const u8) -> Bool {
    // SAFETY: NUL-terminated names.
    move_file(unsafe { sa(from) }, unsafe { sa(to) }, 0)
}

extern "win64" fn MoveFileW(from: *const u16, to: *const u16) -> Bool {
    // SAFETY: NUL-terminated names.
    move_file(unsafe { sw(from) }, unsafe { sw(to) }, 0)
}

extern "win64" fn MoveFileExA(from: *const u8, to: *const u8, flags: u32) -> Bool {
    // SAFETY: NUL-terminated names.
    move_file(unsafe { sa(from) }, unsafe { sa(to) }, flags)
}

extern "win64" fn MoveFileExW(from: *const u16, to: *const u16, flags: u32) -> Bool {
    // SAFETY: NUL-terminated names.
    move_file(unsafe { sw(from) }, unsafe { sw(to) }, flags)
}

/// MoveFileWithProgress: the move plus one CALLBACK_CHUNK_FINISHED progress
/// notification when the routine is non-NULL.
extern "win64" fn MoveFileWithProgressW(from: *const u16, to: *const u16, progress: u64, data: u64, flags: u32) -> i32 {
    // SAFETY: NUL-terminated names.
    let (Some(f), Some(t)) = (unsafe { sw(from) }, unsafe { sw(to) }) else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    if move_file(Some(f.clone()), Some(t.clone()), flags) == 0 {
        return 0;
    }
    if progress != 0 {
        let size = locate(&t)
            .ok()
            .and_then(|(p, exists)| exists.then(|| os_sys::stat(&p).ok()).flatten())
            .map_or(0, |s| s.size as i64);
        let action = if crate::wow64::is_active() {
            let (lo, hi) = (size as u64 & 0xFFFF_FFFF, size as u64 >> 32);
            crate::wow64::callback(progress, &[lo, hi, lo, hi, lo, hi, lo, hi, 1, 0, 0, 0, data]) as u32
        } else {
            type Progress = extern "win64" fn(i64, i64, i64, i64, u32, u32, u64, u64, u64) -> u32;
            // SAFETY: the caller's LPPROGRESS_ROUTINE.
            let func: Progress = unsafe { core::mem::transmute(progress as usize) };
            func(size, size, size, size, 1, 0, 0, 0, data)
        };
        if matches!(action, 1 | 2) {
            return fail(ERROR_REQUEST_ABORTED, 0);
        }
    }
    1
}

extern "win64" fn MoveFileWithProgressA(from: *const u8, to: *const u8, progress: u64, data: u64, flags: u32) -> i32 {
    // SAFETY: NULL or NUL-terminated ANSI names.
    let (Some(f), Some(t)) = (ansi_to_wide(from), ansi_to_wide(to)) else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    MoveFileWithProgressW(f.as_ptr(), t.as_ptr(), progress, data, flags)
}

/// ReOpenFile: another handle to the same file with new access, sharing
/// and flags. The path is opened again under the usual sharing rules.
extern "win64" fn ReOpenFile(h: u64, access: u32, share: u32, flags: u32) -> u64 {
    let f = match objects::file(h) {
        Ok(f) if !f.path.is_empty() && f.key.0 != objects::PIPE_DEV => f,
        Ok(_) => return fail(ERROR_INVALID_FUNCTION, INVALID_HANDLE_VALUE),
        Err(e) => return fail(e, INVALID_HANDLE_VALUE),
    };
    let win = path::to_windows(&f.path);
    create_file_common(Some(win), access, share, OPEN_EXISTING, flags)
}

// ---- legacy HFILE APIs ---------------------------------------------------------------

const OF_WRITE: u32 = 1;
const OF_READWRITE: u32 = 2;
const OF_SHARE_EXCLUSIVE: u32 = 0x10;
const OF_SHARE_DENY_WRITE: u32 = 0x20;
const OF_SHARE_DENY_READ: u32 = 0x30;
const OF_SHARE_DENY_NONE: u32 = 0x40;
const OF_DELETE: u32 = 0x200;
const OF_CREATE: u32 = 0x1000;

/// _lopen: the old HFILE integer handle API over CreateFileA.
extern "win64" fn _lopen(path_a: *const u8, flags: u32) -> i32 {
    // SAFETY: NULL or a NUL-terminated name.
    let Some(win) = (unsafe { sa(path_a) }) else { return fail(ERROR_INVALID_PARAMETER, -1) };
    let access = match flags & 3 {
        OF_WRITE => objects::GENERIC_WRITE,
        OF_READWRITE => objects::GENERIC_READ | objects::GENERIC_WRITE,
        _ => objects::GENERIC_READ,
    } | if flags & OF_DELETE != 0 { objects::DELETE } else { 0 };
    let share = match flags & 0x70 {
        OF_SHARE_EXCLUSIVE => 0,
        OF_SHARE_DENY_WRITE => objects::FILE_SHARE_READ,
        OF_SHARE_DENY_READ => objects::FILE_SHARE_WRITE,
        OF_SHARE_DENY_NONE => objects::FILE_SHARE_READ | objects::FILE_SHARE_WRITE | objects::FILE_SHARE_DELETE,
        _ => objects::FILE_SHARE_READ | objects::FILE_SHARE_WRITE,
    };
    let disposition = if flags & OF_CREATE != 0 { CREATE_ALWAYS } else { OPEN_EXISTING };
    let h = create_file_common(Some(win), access, share, disposition, 0);
    if h == INVALID_HANDLE_VALUE || h > i32::MAX as u64 {
        if h != INVALID_HANDLE_VALUE {
            objects::close(h);
            fail(ERROR_NOT_ENOUGH_MEMORY, -1)
        } else {
            -1
        }
    } else {
        h as i32
    }
}

extern "win64" fn _lcreat(path_a: *const u8, _attributes: u32) -> i32 {
    // SAFETY: NULL or a NUL-terminated name.
    let Some(win) = (unsafe { sa(path_a) }) else { return fail(ERROR_INVALID_PARAMETER, -1) };
    let h = create_file_common(Some(win), objects::GENERIC_READ | objects::GENERIC_WRITE, 0, CREATE_ALWAYS, 0);
    if h == INVALID_HANDLE_VALUE || h > i32::MAX as u64 {
        if h != INVALID_HANDLE_VALUE {
            objects::close(h);
            fail(ERROR_NOT_ENOUGH_MEMORY, -1)
        } else {
            -1
        }
    } else {
        h as i32
    }
}

extern "win64" fn _lread(h: i32, buf: *mut u8, n: u32) -> i32 {
    if h < 0 {
        return fail(ERROR_INVALID_HANDLE, -1);
    }
    let mut got = 0u32;
    if ReadFile(h as u32 as u64, buf, n, &mut got, core::ptr::null()) == FALSE {
        return -1;
    }
    got.min(i32::MAX as u32) as i32
}

extern "win64" fn _lwrite(h: i32, buf: *const u8, n: u32) -> i32 {
    if h < 0 {
        return fail(ERROR_INVALID_HANDLE, -1);
    }
    let mut put = 0u32;
    if WriteFile(h as u32 as u64, buf, n, &mut put, core::ptr::null()) == FALSE {
        return -1;
    }
    put.min(i32::MAX as u32) as i32
}

extern "win64" fn _hread(h: i32, buf: *mut u8, n: i32) -> i32 {
    if n < 0 {
        return fail(ERROR_INVALID_PARAMETER, -1);
    }
    _lread(h, buf, n as u32)
}

extern "win64" fn _hwrite(h: i32, buf: *const u8, n: i32) -> i32 {
    if n < 0 {
        return fail(ERROR_INVALID_PARAMETER, -1);
    }
    _lwrite(h, buf, n as u32)
}

extern "win64" fn _lclose(h: i32) -> i32 {
    if h < 0 {
        return fail(ERROR_INVALID_HANDLE, -1);
    }
    if CloseHandle(h as u32 as u64) == FALSE {
        -1
    } else {
        0
    }
}

extern "win64" fn _llseek(h: i32, offset: i32, origin: u32) -> i32 {
    if h < 0 {
        return fail(ERROR_INVALID_HANDLE, -1);
    }
    match seek_handle(h as u32 as u64, offset as i64, origin) {
        Ok(p) if p <= i32::MAX as u64 => p as i32,
        Ok(_) => fail(ERROR_INVALID_PARAMETER, -1),
        Err(e) => fail(e, -1),
    }
}

extern "win64" fn GetCurrentDirectoryA(size: u32, buf: *mut u8) -> u32 {
    out_a(&cwd_win(), buf, size)
}

extern "win64" fn GetCurrentDirectoryW(size: u32, buf: *mut u16) -> u32 {
    out_w(&cwd_win(), buf, size)
}

fn set_current_directory(name: Option<String>) -> Bool {
    let Some(name) = name else { return fail(ERROR_INVALID_PARAMETER, FALSE) };
    match locate(&name) {
        Ok((p, true)) => os_std::env::set_current_dir(&p).map_or_else(|_| fail(ERROR_DIRECTORY, FALSE), |_| TRUE),
        Ok((_, false)) => fail(ERROR_FILE_NOT_FOUND, FALSE),
        Err(e) => fail(e, FALSE),
    }
}

extern "win64" fn SetCurrentDirectoryA(name: *const u8) -> Bool {
    // SAFETY: NUL-terminated name.
    set_current_directory(unsafe { sa(name) })
}

extern "win64" fn SetCurrentDirectoryW(name: *const u16) -> Bool {
    // SAFETY: NUL-terminated name.
    set_current_directory(unsafe { sw(name) })
}

pub(crate) fn full_path(name: Option<String>) -> Result<String, u32> {
    let name = name.ok_or(ERROR_INVALID_PARAMETER)?;
    Ok(path::to_windows(&path::to_fernt(&name, &cwd_win())?))
}

extern "win64" fn GetFullPathNameA(name: *const u8, size: u32, buf: *mut u8, file_part: *mut *mut u8) -> u32 {
    // SAFETY: NUL-terminated name.
    match full_path(unsafe { sa(name) }) {
        Ok(p) => {
            let n = out_a(&p, buf, size);
            if !file_part.is_null() && n < size {
                let i = p.rfind('\\').map_or(0, |i| i + 1);
                // SAFETY: `buf` holds `p` (it fit); the caller's out pointer.
                unsafe { *file_part = buf.add(i) };
            }
            n
        }
        Err(e) => fail(e, 0),
    }
}

extern "win64" fn GetFullPathNameW(name: *const u16, size: u32, buf: *mut u16, file_part: *mut *mut u16) -> u32 {
    // SAFETY: NUL-terminated name.
    match full_path(unsafe { sw(name) }) {
        Ok(p) => {
            let n = out_w(&p, buf, size);
            if !file_part.is_null() && n < size {
                let i = p.rfind('\\').map_or(0, |i| i + 1);
                // SAFETY: as above (ASCII-only prefix positions match).
                unsafe { *file_part = buf.add(p[..i].encode_utf16().count()) };
            }
            n
        }
        Err(e) => fail(e, 0),
    }
}

/// GetTempPath: TMP, TEMP, USERPROFILE (in that Windows order) when the
/// directory exists on FerNT, otherwise the system temporary directory.
fn temp_path_str() -> String {
    for name in ["TMP", "TEMP", "USERPROFILE"] {
        if let Some(v) = env_get(name) {
            if v.is_empty() {
                continue;
            }
            if let Ok((p, true)) = locate(&v) {
                if os_sys::stat(&p).is_ok_and(|s| s.kind == fernt_abi::KIND_DIR) {
                    let mut w = path::to_windows(&p);
                    if !w.ends_with('\\') {
                        w.push('\\');
                    }
                    return w;
                }
            }
        }
    }
    String::from("C:\\tmp\\")
}

extern "win64" fn GetTempPathA(size: u32, buf: *mut u8) -> u32 {
    let p = temp_path_str();
    let r = out_a(&p, buf, size);
    if r >= size {
        fail(ERROR_INSUFFICIENT_BUFFER, r)
    } else {
        r
    }
}

/// GetTempPath2W: for a process not running as SYSTEM, GetTempPathW's.
extern "win64" fn GetTempPath2W(size: u32, buf: *mut u16) -> u32 {
    GetTempPathW(size, buf)
}

extern "win64" fn GetTempPath2A(size: u32, buf: *mut u8) -> u32 {
    GetTempPathA(size, buf)
}

extern "win64" fn GetTempPathW(size: u32, buf: *mut u16) -> u32 {
    let p = temp_path_str();
    let r = out_w(&p, buf, size);
    if r >= size {
        fail(ERROR_INSUFFICIENT_BUFFER, r)
    } else {
        r
    }
}

fn ansi_to_wide(p: *const u8) -> Option<Vec<u16>> {
    // SAFETY: NULL or a NUL-terminated ANSI string from the caller.
    unsafe { path::ansi_to_wide(p) }
}

/// `<dir>\<up to 3 prefix chars><hex>.TMP`; with `unique` 0 a new number
/// is chosen and the file created (empty), as on Windows.
pub(crate) extern "win64" fn GetTempFileNameW(dir: *const u16, prefix: *const u16, unique: u32, out: *mut u16) -> u32 {
    // SAFETY: NUL-terminated strings (prefix may be NULL).
    let (Some(dir), prefix) = (unsafe { sw(dir) }, unsafe { sw(prefix) }.unwrap_or_default()) else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    if out.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let prefix: String = prefix.chars().take(3).collect();
    let name = |n: u32| alloc::format!("{}\\{prefix}{:X}.TMP", dir.trim_end_matches('\\'), n & 0xffff);
    let mut chosen = unique & 0xffff;
    if unique == 0 {
        let start = ((now_ns() / 1000) as u32 & 0xffff).max(1);
        let mut n = start;
        loop {
            match create_file(&name(n), objects::GENERIC_WRITE, 0, CREATE_NEW, 0) {
                Ok((h, _)) => {
                    objects::close(h);
                    chosen = n;
                    break;
                }
                Err(ERROR_FILE_EXISTS) => {}
                Err(e) => return fail(e, 0),
            }
            n = if n == 0xffff { 1 } else { n + 1 };
            if n == start {
                return fail(ERROR_FILE_EXISTS, 0);
            }
        }
    }
    let w: Vec<u16> = name(chosen).encode_utf16().chain([0]).collect();
    if w.len() > 260 {
        return fail(ERROR_FILENAME_EXCED_RANGE, 0);
    }
    // SAFETY: the caller's MAX_PATH buffer.
    unsafe { core::ptr::copy_nonoverlapping(w.as_ptr(), out, w.len()) };
    chosen
}

// ---- handles ------------------------------------------------------------------------

pub(crate) extern "win64" fn CloseHandle(h: u64) -> Bool {
    if h == objects::CURRENT_PROCESS || h == objects::CURRENT_THREAD {
        return TRUE;
    }
    if objects::close(h) {
        TRUE
    } else {
        fail(ERROR_INVALID_HANDLE, FALSE)
    }
}

/// DuplicateHandle; a failure across processes is reported (which
/// processes, which handle, what object), since programs that talk through
/// duplicated handles fail in ways hard to trace back.
extern "win64" fn DuplicateHandle(
    src_process: u64,
    src: u64,
    dst_process: u64,
    dst: *mut u64,
    access: u32,
    inherit: Bool,
    options: u32,
) -> Bool {
    let ok = duplicate_handle(src_process, src, dst_process, dst, access, inherit, options);
    let other = |p: u64| crate::process::other_pid(p).ok().flatten();
    if ok == FALSE && (other(src_process).is_some() || other(dst_process).is_some()) {
        let what = objects::get(src).map_or("not a handle here", |o| objects::kind_name(&o));
        os_std::eprintln!(
            "winrun: DuplicateHandle({:?}:{src:#x} -> {:?}) failed with {} ({what}, options {options:#x})",
            other(src_process),
            other(dst_process),
            teb::last_error()
        );
    }
    ok
}

#[allow(clippy::too_many_arguments)]
fn duplicate_handle(
    src_process: u64,
    src: u64,
    dst_process: u64,
    dst: *mut u64,
    access: u32,
    inherit: Bool,
    options: u32,
) -> Bool {
    // Another process's handles go through its handle service.
    let other = |p: u64| crate::process::other_pid(p);
    match (other(src_process), other(dst_process)) {
        (Err(e), _) | (_, Err(e)) => return fail(e, FALSE),
        (Ok(Some(src_pid)), Ok(Some(dst_pid))) => {
            if dst.is_null() {
                return fail(ERROR_INVALID_PARAMETER, FALSE);
            }
            // Take the object from the source process, then offer it to the
            // destination's handle table; neither process is the caller.
            let h = match crate::inherit::take(src_pid, src, options & 1 != 0) {
                Ok(h) => h,
                Err(e) => return fail(e, FALSE),
            };
            let out = match crate::inherit::put(dst_pid, h) {
                Ok(out) => out,
                Err(e) => return fail(e, FALSE),
            };
            if out == 0 {
                return fail(ERROR_NOT_SUPPORTED, FALSE);
            }
            // The object now lives in the destination; drop our temporary.
            objects::close(h);
            let _ = inherit;
            // SAFETY: the caller's out pointer.
            unsafe { *dst = out };
            return TRUE;
        }
        (Ok(None), Ok(Some(pid))) => {
            if dst.is_null() {
                return fail(ERROR_INVALID_PARAMETER, FALSE);
            }
            return match crate::inherit::put(pid, src) {
                Ok(h) => {
                    if options & 1 != 0 {
                        crate::inherit::close_moved(src); // DUPLICATE_CLOSE_SOURCE
                    }
                    // SAFETY: the caller's out pointer.
                    unsafe { *dst = h };
                    TRUE
                }
                Err(e) => fail(e, FALSE),
            };
        }
        (Ok(Some(pid)), Ok(None)) => {
            return match crate::inherit::take(pid, src, options & 1 != 0) {
                Ok(h) => {
                    if inherit != 0 {
                        objects::set_inheritable(h, true);
                    }
                    if dst.is_null() {
                        objects::close(h);
                    } else {
                        // SAFETY: the caller's out pointer.
                        unsafe { *dst = h };
                    }
                    TRUE
                }
                Err(e) => fail(e, FALSE),
            };
        }
        (Ok(None), Ok(None)) => {}
    }
    // GetCurrentThread and GetCurrentProcess are pseudo-handles: they name an
    // object but are not handles, and Windows lets a program duplicate them
    // (NSPR does exactly that to attach a thread).
    let mut o = match src {
        objects::CURRENT_THREAD => {
            let tid = teb::current_tid() as u32;
            match thread_object(tid) {
                Some(t) => Object::Thread(t),
                // Windows threads have one (the main thread's is made at
                // start-up); a helper thread of winrun's own that runs a
                // Windows callback gets one now, found again by its id.
                None => {
                    let t = Arc::new(ThreadObj {
                        tid: AtomicU32::new(tid),
                        done: AtomicBool::new(false),
                        exit_code: AtomicU32::new(259), // STILL_ACTIVE
                        suspended: AtomicU32::new(0),
                        teb: AtomicU64::new(teb::current()),
                        created_ns: AtomicU64::new(os_sys::clock(fernt_abi::CLOCK_REALTIME).unwrap_or(0)),
                        exited_ns: AtomicU64::new(0),
                        final_ticks: AtomicU64::new(0),
                    });
                    register_thread(tid, &t);
                    Object::Thread(t)
                }
            }
        }
        // A process handle to this process: an open one's object, or a new
        // one (as OpenProcess makes for its own id).
        objects::CURRENT_PROCESS => {
            let id = pid();
            match objects::find(|o| matches!(o, Object::Process(p) if p.pid == id)) {
                Some(o) => o,
                None => match crate::process::process_for_pid(id) {
                    Some(p) => Object::Process(p),
                    None => return fail(ERROR_INVALID_HANDLE, FALSE),
                },
            }
        }
        _ => match objects::get(src) {
            Some(o) => o,
            None => return fail(ERROR_INVALID_HANDLE, FALSE),
        },
    };
    if let Object::Token(token) = &o {
        if inherit != 0 {
            return fail(ERROR_NOT_SUPPORTED, FALSE);
        }
        if options & !3 != 0 || dst.is_null() {
            return fail(ERROR_INVALID_PARAMETER, FALSE);
        }
        let rights = if options & 2 != 0 {
            token.access
        } else {
            match crate::security::token_access(access) {
                Ok(a) => a,
                Err(e) => return fail(e, FALSE),
            }
        };
        if rights & !token.access != 0 {
            return fail(ERROR_ACCESS_DENIED, FALSE);
        }
        o = Object::Token(Arc::new(crate::security::Token { access: rights, ..(**token).clone() }));
    }
    // A section handle gets the rights asked for, never more than the
    // source handle has (DUPLICATE_SAME_ACCESS: the same).
    let section_rights = match &o {
        Object::Section(_) => {
            let have = objects::section_access(src).unwrap_or(objects::SECTION_ALL_ACCESS);
            let want = if options & 2 != 0 {
                have
            } else if access & 0x0200_0000 != 0 {
                have // MAXIMUM_ALLOWED
            } else {
                crate::objsec::map_generic(access, &crate::objsec::SECTION) & objects::SECTION_ALL_ACCESS
            };
            if want & !have != 0 {
                if TRACE.load(Ordering::Relaxed) {
                    os_std::eprintln!("winrun: DuplicateHandle of section {src:#x}: rights {want:#x} (asked {access:#x}, options {options:#x}) exceed the handle's {have:#x}");
                }
                return fail(ERROR_ACCESS_DENIED, FALSE);
            }
            Some(want)
        }
        _ => None,
    };
    let h = objects::insert(o);
    if let Some(r) = section_rights {
        objects::set_section_access(h, r);
    }
    if inherit != 0 {
        objects::set_inheritable(h, true);
    }
    if options & 1 != 0 {
        objects::close(src); // DUPLICATE_CLOSE_SOURCE
    }
    if !dst.is_null() {
        // SAFETY: the caller's out pointer.
        unsafe { *dst = h };
    }
    TRUE
}

// ---- processes and threads -----------------------------------------------------------

extern "win64" fn GetCurrentProcess() -> u64 {
    objects::CURRENT_PROCESS
}

extern "win64" fn GetCurrentThread() -> u64 {
    objects::CURRENT_THREAD
}

/// This process's id.
pub fn pid() -> u64 {
    os_std::process::id().unwrap_or(0)
}

extern "win64" fn GetCurrentProcessId() -> u32 {
    pid() as u32
}

extern "win64" fn GetCurrentThreadId() -> u32 {
    teb::current_tid() as u32
}

/// Ends the process: DLL_PROCESS_DETACH notifications, then exit.
pub extern "win64" fn ExitProcess(code: u32) -> ! {
    // A failing exit is always reported, with where it was called from.
    if crate::VERBOSE.load(Ordering::Relaxed) || code != 0 {
        os_std::eprintln!("winrun: ExitProcess({code:#x}) in thread {}", os_sys::gettid());
        if code != 0 {
            crate::exceptions::trace_current();
        }
    }
    crate::fls::thread_exit();
    loader::notify_process_detach();
    crate::winsta::clear_markers();
    os_std::process::exit(code as i32)
}

extern "win64" fn TerminateProcess(h: u64, code: u32) -> Bool {
    if h == objects::CURRENT_PROCESS {
        if crate::VERBOSE.load(Ordering::Relaxed) || code != 0 {
            os_std::eprintln!("winrun: TerminateProcess(current, {code:#x}) in thread {}", os_sys::gettid());
            if code != 0 {
                crate::exceptions::trace_current();
            }
        }
        os_std::process::exit(code as i32);
    }
    match objects::get(h) {
        Some(Object::Process(p)) => crate::process::terminate(&p, code).map_or_else(|e| fail(e, FALSE), |()| TRUE),
        _ => fail(ERROR_INVALID_HANDLE, FALSE),
    }
}

pub(crate) extern "win64" fn GetExitCodeProcess(h: u64, code: *mut u32) -> Bool {
    if h == objects::CURRENT_PROCESS && !code.is_null() {
        // SAFETY: the caller's out pointer.
        unsafe { *code = 259 }; // STILL_ACTIVE
        return TRUE;
    }
    match objects::get(h) {
        Some(Object::Process(p)) if !code.is_null() => {
            // SAFETY: the caller's out pointer.
            unsafe { *code = crate::process::exit_code(&p) };
            TRUE
        }
        _ => fail(ERROR_INVALID_HANDLE, FALSE),
    }
}

const CREATE_SUSPENDED: u32 = 4;
const STACK_SIZE_PARAM_IS_A_RESERVATION: u32 = 0x10000;
pub const DEFAULT_STACK: usize = 1 << 20;
/// The program's SizeOfStackReserve: the stack a thread gets by default,
/// as on Windows (set by the loader; stack pages cost memory only when used).
pub static EXE_STACK_RESERVE: AtomicUsize = AtomicUsize::new(DEFAULT_STACK);

/// A thread's reserve: `size` itself with STACK_SIZE_PARAM_IS_A_RESERVATION;
/// otherwise `size` is the initial commit and the reserve is the program's
/// default, grown to a 1 MiB multiple of a larger commit.
pub fn stack_reserve(size: usize, is_reservation: bool) -> usize {
    let default = EXE_STACK_RESERVE.load(Ordering::Relaxed);
    match (size, is_reservation) {
        (0, _) => default,
        (s, true) => s,
        (s, false) => default.max(s.next_multiple_of(1 << 20)),
    }
}

/// The object of every thread of this process by id, whether or not a
/// handle to it is still open: CreateThread's caller often closes its
/// handle at once, and a later DuplicateHandle(GetCurrentThread()) or
/// OpenThread must still name the same object, the one marked done when
/// the thread ends. A second object would never be signalled, so a wait
/// on it would last forever (the Steam updater hung this way, at random,
/// while extracting its package).
static THREADS: Mutex<alloc::collections::BTreeMap<u32, alloc::sync::Weak<ThreadObj>>> =
    Mutex::new(alloc::collections::BTreeMap::new());
/// The main thread's object, owned here (a spawned thread owns its own
/// until it ends): the registry only holds weak references.
static MAIN_THREAD: Mutex<Option<Arc<ThreadObj>>> = Mutex::new(None);

/// The object of thread `tid` of this process, if it has one.
pub(crate) fn thread_object(tid: u32) -> Option<Arc<ThreadObj>> {
    THREADS.lock().unwrap().get(&tid).and_then(alloc::sync::Weak::upgrade)
}

/// Makes the calling thread's object, owned for the process lifetime: the
/// program's main thread, which did not start through [`spawn_thread`].
/// Called when its TEB is installed, so DuplicateHandle(GetCurrentThread())
/// and OpenThread find it from the first instruction on.
pub(crate) fn register_main_thread() {
    let tid = teb::current_tid() as u32;
    let t = Arc::new(ThreadObj {
        tid: AtomicU32::new(tid),
        done: AtomicBool::new(false),
        exit_code: AtomicU32::new(259), // STILL_ACTIVE
        suspended: AtomicU32::new(0),
        teb: AtomicU64::new(teb::current()),
        created_ns: AtomicU64::new(crate::sysext::process_start_ns()),
        exited_ns: AtomicU64::new(0),
        final_ticks: AtomicU64::new(0),
    });
    register_thread(tid, &t);
    *MAIN_THREAD.lock().unwrap() = Some(t);
}

/// Held while a thread's TEB is written by another thread (LoadLibrary
/// filling TLS slots) and while an ending thread retires its TEB, so a TEB
/// is never written after it is freed (its pages may hold the heap by then).
pub(crate) static TEB_LIFETIME: Mutex<()> = Mutex::new(());

/// The live Windows threads of this process: (thread id, TEB; 0 once the
/// thread has retired it).
pub(crate) fn thread_list() -> Vec<(u32, u64)> {
    THREADS
        .lock()
        .unwrap()
        .iter()
        .filter_map(|(&tid, w)| {
            w.upgrade().filter(|t| !t.done.load(Ordering::SeqCst)).map(|t| (tid, t.teb.load(Ordering::SeqCst)))
        })
        .collect()
}

/// Records a thread's object by id, so later lookups find the same one.
pub(crate) fn register_thread(tid: u32, obj: &Arc<ThreadObj>) {
    let mut threads = THREADS.lock().unwrap();
    threads.retain(|_, w| w.strong_count() > 0);
    threads.insert(tid, Arc::downgrade(obj));
}

/// Starts a Windows thread running `start(param)`; returns its object.
pub fn spawn_thread(start: u64, param: u64, stack_size: usize, suspended: bool) -> Result<Arc<ThreadObj>, u32> {
    let obj = Arc::new(ThreadObj {
        tid: AtomicU32::new(0),
        done: AtomicBool::new(false),
        exit_code: AtomicU32::new(259),
        suspended: AtomicU32::new(suspended as u32),
        teb: AtomicU64::new(0),
        created_ns: AtomicU64::new(os_sys::clock(fernt_abi::CLOCK_REALTIME).unwrap_or(0)),
        exited_ns: AtomicU64::new(0),
        final_ticks: AtomicU64::new(0),
    });
    let size = stack_size.clamp(64 << 10, 64 << 20).next_multiple_of(mem::GRANULARITY);
    let me = obj.clone();
    let pid = pid();
    os_std::thread::Builder::new()
        .stack_size(128 << 10)
        .spawn(move || {
            let stack = match mem::alloc_stack(size) {
                Some(s) => s,
                None => {
                    me.exit_code.store(ERROR_NOT_ENOUGH_MEMORY, Ordering::SeqCst);
                    me.tid.store(u32::MAX, Ordering::SeqCst);
                    me.done.store(true, Ordering::SeqCst);
                    objects::signal_all();
                    return;
                }
            };
            let tid = os_sys::gettid();
            let t = teb::create_teb(stack + size as u64, stack, pid, tid);
            teb::install(t);
            me.teb.store(t, Ordering::SeqCst);
            if crate::VERBOSE.load(Ordering::Relaxed) || crate::EVENTS.load(Ordering::Relaxed) {
                // Which module starts this thread, for crash reports that
                // name only the thread id.
                let at = match loader::where_is(start) {
                    Some((module, offset)) => alloc::format!("{module}+{offset:#x}"),
                    None => alloc::format!("{start:#x} (no module)"),
                };
                os_std::eprintln!("winrun: thread {tid} start {at} stack {stack:#x}..{:#x}", stack + size as u64);
            }
            loader::setup_thread_tls(t);
            register_thread(tid as u32, &me);
            me.tid.store(tid as u32, Ordering::SeqCst);
            while me.suspended.load(Ordering::SeqCst) > 0 {
                let _ = crate::objects::futex_sleep(me.suspended.as_ptr(), me.suspended.load(Ordering::SeqCst), 0);
            }
            // DllMain, the start routine and DLL_THREAD_DETACH are Windows
            // code: they run on the thread's Windows stack, not this one.
            let env = loader::ThreadStart { start, param };
            let code = loader::run_thread(&env, stack + size as u64) as u32;
            let _ = os_sys::set_gs_base(0);
            mem::free_stack(stack, size);
            {
                let _alive = TEB_LIFETIME.lock().unwrap();
                me.teb.store(0, Ordering::SeqCst);
            }
            mem::free_pages(t, teb::TEB_SIZE);
            me.exit_code.store(code, Ordering::SeqCst);
            me.final_ticks.store(os_sys::thread_times(0).unwrap_or(0), Ordering::SeqCst);
            me.exited_ns.store(os_sys::clock(fernt_abi::CLOCK_REALTIME).unwrap_or(1).max(1), Ordering::SeqCst);
            me.done.store(true, Ordering::SeqCst);
            objects::signal_all();
            THREADS.lock().unwrap().remove(&(tid as u32));
        })
        .map_err(|_| ERROR_NOT_ENOUGH_MEMORY)?;
    while obj.tid.load(Ordering::SeqCst) == 0 {
        os_std::thread::yield_now();
    }
    if obj.tid.load(Ordering::SeqCst) == u32::MAX {
        return Err(ERROR_NOT_ENOUGH_MEMORY);
    }
    Ok(obj)
}

pub(crate) extern "win64" fn CreateThread(
    attributes: u64,
    stack: usize,
    start: u64,
    param: u64,
    flags: u32,
    tid: *mut u32,
) -> u64 {
    let inherit = match crate::security::validate_inheritable(attributes) {
        Ok(i) => i,
        Err(e) => return fail(e, 0),
    };
    if start == 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let size = stack_reserve(stack, flags & STACK_SIZE_PARAM_IS_A_RESERVATION != 0);
    match spawn_thread(start, param, size, flags & CREATE_SUSPENDED != 0) {
        Ok(t) => {
            if !tid.is_null() {
                // SAFETY: the caller's out pointer.
                unsafe { *tid = t.tid.load(Ordering::SeqCst) };
            }
            let h = objects::insert(Object::Thread(t));
            if inherit {
                objects::set_inheritable(h, true);
            }
            h
        }
        Err(e) => fail(e, 0),
    }
}

/// The suspend count of Windows is the sum of the two holds a thread can be
/// under: CREATE_SUSPENDED (`ThreadObj::suspended`, the start waits on it)
/// and SuspendThread (the kernel's per-thread count, which stops the thread
/// at its next return to user mode).
fn kernel_suspend_count(tid: u32) -> u64 {
    os_sys::thread_suspend(tid as u64, fernt_abi::suspend::QUERY).unwrap_or(0)
}

const ERROR_SIGNAL_REFUSED_W: u32 = 156;

pub(crate) extern "win64" fn ResumeThread(h: u64) -> u32 {
    match objects::get(h) {
        Some(Object::Thread(t)) => {
            let tid = t.tid.load(Ordering::SeqCst);
            let created = t.suspended.load(Ordering::SeqCst);
            let held = if t.done.load(Ordering::SeqCst) { 0 } else { kernel_suspend_count(tid) };
            if held > 0 {
                let _ = os_sys::thread_suspend(tid as u64, fernt_abi::suspend::RESUME);
            } else if created > 0 {
                t.suspended.fetch_sub(1, Ordering::SeqCst);
                os_sys::futex_wake(t.suspended.as_ptr(), u32::MAX);
            }
            (created as u64 + held) as u32
        }
        Some(Object::Process(p)) => match crate::process::resume_primary(&p) {
            Ok(count) => count,
            Err(e) => fail(e, u32::MAX),
        },
        _ => fail(ERROR_INVALID_HANDLE, u32::MAX),
    }
}

/// SuspendThread: raises the thread's suspend count and returns the previous
/// one. It stops at its next return to user mode (see the kernel's
/// `thread_suspend`); a thread waiting inside the kernel stops when its wait
/// ends. At the maximum count of 127 it fails with ERROR_SIGNAL_REFUSED, and
/// a thread that has ended with ERROR_ACCESS_DENIED.
///
/// A thread is not left stopped inside winrun while it holds one of
/// winrun's locks or the heap: the suspender (a stack sampler calling
/// VirtualQuery, say) and every other thread would wait for it, while
/// Windows never suspends a thread inside a kernel lock. The thread runs on
/// to a point where it holds none (half a second at most) before the call
/// returns.
extern "win64" fn SuspendThread(h: u64) -> u32 {
    let (tid, created) = match objects::get(h) {
        Some(Object::Thread(t)) => {
            if t.done.load(Ordering::SeqCst) {
                return fail(ERROR_ACCESS_DENIED, u32::MAX);
            }
            (t.tid.load(Ordering::SeqCst), t.suspended.load(Ordering::SeqCst) as u64)
        }
        _ if h == objects::CURRENT_THREAD => (teb::current_tid() as u32, 0),
        _ => return fail(ERROR_INVALID_HANDLE, u32::MAX),
    };
    let me = tid == teb::current_tid() as u32;
    let started = os_std::time::Instant::now();
    loop {
        let previous = match os_sys::thread_suspend(tid as u64, fernt_abi::suspend::SUSPEND) {
            Ok(p) => p,
            Err(fernt_abi::Errno::Busy) => return fail(ERROR_SIGNAL_REFUSED_W, u32::MAX),
            Err(fernt_abi::Errno::NotFound) => return fail(ERROR_ACCESS_DENIED, u32::MAX),
            Err(e) => return fail(errno_to_win32(e), u32::MAX),
        };
        // Already stopped (at such a point), or the caller itself (it stops
        // on its way back to the program).
        let safe = os_std::sync::locks_held_by(tid as u64) == 0 && !os_std::sync::allocator_busy();
        if me || previous > 0 || safe || started.elapsed() >= core::time::Duration::from_millis(500) {
            return (previous + created) as u32;
        }
        let _ = os_sys::thread_suspend(tid as u64, fernt_abi::suspend::RESUME);
        os_std::thread::sleep(core::time::Duration::from_millis(1));
    }
}

pub(crate) extern "win64" fn ExitThread(code: u32) -> ! {
    loader::exit_thread(code)
}

extern "win64" fn GetExitCodeThread(h: u64, code: *mut u32) -> Bool {
    match objects::get(h) {
        Some(Object::Thread(t)) if !code.is_null() => {
            // SAFETY: the caller's out pointer.
            unsafe { *code = if t.done.load(Ordering::SeqCst) { t.exit_code.load(Ordering::SeqCst) } else { 259 } };
            TRUE
        }
        _ => fail(ERROR_INVALID_HANDLE, FALSE),
    }
}

pub(crate) extern "win64" fn GetThreadId(h: u64) -> u32 {
    match objects::get(h) {
        Some(Object::Thread(t)) => t.tid.load(Ordering::SeqCst),
        _ if h == objects::CURRENT_THREAD => teb::current_tid() as u32,
        _ => fail(ERROR_INVALID_HANDLE, 0),
    }
}

/// Thread priorities of the calling process, by thread id, as set (so
/// GetThreadPriority reports exactly that). Each also goes to the FerNT
/// scheduler through [`apply_priority`].
static PRIORITIES: Mutex<alloc::collections::BTreeMap<u32, i32>> = Mutex::new(alloc::collections::BTreeMap::new());
const THREAD_MODE_BACKGROUND_BEGIN: i32 = 0x10000;
const THREAD_MODE_BACKGROUND_END: i32 = 0x20000;

extern "win64" fn SetThreadPriority(h: u64, priority: i32) -> Bool {
    let tid = GetThreadId(h);
    if tid == 0 {
        return FALSE;
    }
    match priority {
        -15 | -2..=2 | 15 => {
            PRIORITIES.lock().unwrap().insert(tid, priority);
            apply_priority(tid as u64, priority);
            TRUE
        }
        THREAD_MODE_BACKGROUND_BEGIN | THREAD_MODE_BACKGROUND_END if h == objects::CURRENT_THREAD => {
            let level = if priority == THREAD_MODE_BACKGROUND_BEGIN {
                fernt_abi::priority::LOW
            } else {
                fernt_abi::priority::NORMAL
            };
            let _ = os_sys::thread_priority(tid as u64, level);
            TRUE
        }
        _ => fail(ERROR_INVALID_PARAMETER, FALSE),
    }
}

/// Gives the FerNT scheduler the level of a Windows thread priority:
/// IDLE, LOWEST, BELOW_NORMAL, NORMAL, ABOVE_NORMAL, HIGHEST, TIME_CRITICAL
/// map one to one onto `fernt_abi::priority`.
pub(crate) fn apply_priority(tid: u64, priority: i32) {
    use fernt_abi::priority as p;
    let level = match priority {
        -15 => p::IDLE,
        -2 => p::LOW,
        -1 => p::BELOW_NORMAL,
        0 => p::NORMAL,
        1 => p::ABOVE_NORMAL,
        2 => p::HIGH,
        _ => p::REALTIME,
    };
    let _ = os_sys::thread_priority(tid, level);
}

/// FerNT extension (not a Windows API): the scheduler's view of thread
/// `tid` of this process, `fernt_abi::priority::INFO` (own priority, the
/// effective one, boost and inherited priority, one byte each); 0 if there
/// is no such thread. Tests look it up with GetProcAddress.
extern "win64" fn FerNTThreadPriorityInfo(tid: u32) -> u64 {
    os_sys::thread_priority(tid as u64, fernt_abi::priority::INFO).unwrap_or(0)
}

pub(crate) extern "win64" fn GetThreadPriority(h: u64) -> i32 {
    let tid = GetThreadId(h);
    if tid == 0 {
        return 0x7FFF_FFFF; // THREAD_PRIORITY_ERROR_RETURN
    }
    PRIORITIES.lock().unwrap().get(&tid).copied().unwrap_or(0)
}

/// Threads whose dynamic priority boost is disabled, by thread id. FerNT's
/// scheduler boosts waking threads itself; the setting is kept so it reads
/// back.
static BOOST_DISABLED: Mutex<alloc::collections::BTreeSet<u32>> = Mutex::new(alloc::collections::BTreeSet::new());

extern "win64" fn SetThreadPriorityBoost(h: u64, disable: Bool) -> Bool {
    let tid = GetThreadId(h);
    if tid == 0 {
        return FALSE;
    }
    let mut set = BOOST_DISABLED.lock().unwrap();
    if disable != FALSE {
        set.insert(tid);
    } else {
        set.remove(&tid);
    }
    TRUE
}

extern "win64" fn GetThreadPriorityBoost(h: u64, disabled: *mut Bool) -> Bool {
    let tid = GetThreadId(h);
    if tid == 0 {
        return FALSE;
    }
    if disabled.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY: the caller's out pointer.
    unsafe { *disabled = b(BOOST_DISABLED.lock().unwrap().contains(&tid)) };
    TRUE
}

/// A 64-bit thread has no WOW64 context: this process runs x64 code on its
/// own threads (32-bit code runs through crate::wow64, not as a WOW64
/// thread of another process).
extern "win64" fn Wow64GetThreadContext(h: u64, ctx: *mut u8) -> Bool {
    if GetThreadId(h) == 0 {
        return FALSE;
    }
    if ctx.is_null() {
        return fail(ERROR_NOACCESS, FALSE);
    }
    fail(ERROR_INVALID_PARAMETER, FALSE)
}

const ALL_PROCESSOR_GROUPS: u16 = 0xFFFF;

/// The CPUs FerNT schedules on, all in group 0.
fn processor_count() -> u32 {
    os_sys::cpu_info().map_or(1, |(count, _)| count as u32)
}

extern "win64" fn GetActiveProcessorCount(group: u16) -> u32 {
    match group {
        0 | ALL_PROCESSOR_GROUPS => processor_count(),
        _ => fail(ERROR_INVALID_PARAMETER, 0),
    }
}

extern "win64" fn GetMaximumProcessorCount(group: u16) -> u32 {
    GetActiveProcessorCount(group)
}

extern "win64" fn GetActiveProcessorGroupCount() -> u16 {
    1
}

extern "win64" fn GetMaximumProcessorGroupCount() -> u16 {
    1
}

/// DEP is always enforced by FerNT's W^X memory protection; the system
/// policy is therefore AlwaysOn.
extern "win64" fn GetSystemDEPPolicy() -> u32 {
    1 // AlwaysOn
}

extern "win64" fn GetProcessDEPPolicy(h: u64, flags: *mut u32, permanent: *mut Bool) -> Bool {
    match objects::get(h) {
        Some(Object::Process(_)) => {}
        _ if h == objects::CURRENT_PROCESS => {}
        _ => return fail(ERROR_INVALID_HANDLE, FALSE),
    }
    if flags.is_null() || permanent.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY: the caller's out pointers.
    unsafe {
        *flags = 1; // PROCESS_DEP_ENABLE
        *permanent = TRUE;
    }
    TRUE
}

/// DEP cannot be turned off on FerNT (no-execute memory is always enforced).
extern "win64" fn SetProcessDEPPolicy(policy: u32) -> Bool {
    if policy & !3 != 0 {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    if policy & 1 != 0 {
        teb::set_last_error(ERROR_SUCCESS);
        TRUE
    } else {
        fail(ERROR_NOT_SUPPORTED, FALSE)
    }
}

/// FerNT boots through UEFI only.
extern "win64" fn GetFirmwareType(kind: *mut u32) -> Bool {
    if kind.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY: the caller's out pointer.
    unsafe { *kind = 2 }; // FirmwareTypeUefi
    TRUE
}

/// DiscardVirtualMemory: the contents of committed private pages are no
/// longer needed. The frames go back to the system and the pages stay
/// committed; a later access sees zeros. Returns a Win32 error code.
extern "win64" fn DiscardVirtualMemory(addr: u64, size: usize) -> u32 {
    let page = mem::PAGE as u64;
    if addr == 0 || size == 0 || addr % page != 0 {
        return ERROR_INVALID_PARAMETER;
    }
    // A range that wraps the address space is invalid.
    let Some(end) = addr.checked_add(size as u64).and_then(|e| e.checked_next_multiple_of(page)) else {
        return ERROR_INVALID_PARAMETER;
    };
    let mut at = addr;
    while at < end {
        match mem::virtual_query(at) {
            Some(i) if i.state == mem::MEM_COMMIT && i.kind == mem::MEM_PRIVATE => at = i.base + i.size,
            _ => return ERROR_INVALID_PARAMETER,
        }
    }
    // SAFETY: committed private pages whose contents the caller discards.
    match unsafe { os_sys::discard(addr as *mut u8, (end - addr) as usize) } {
        Ok(()) => ERROR_SUCCESS,
        Err(e) => errno_to_win32(e),
    }
}

/// FerNT never pages memory out, so every committed page is resident and
/// there is nothing to read ahead.
extern "win64" fn PrefetchVirtualMemory(process: u64, count: usize, entries: *const u8, _flags: u32) -> Bool {
    if process != objects::CURRENT_PROCESS && !matches!(objects::get(process), Some(Object::Process(_))) {
        return fail(ERROR_INVALID_HANDLE, FALSE);
    }
    if count == 0 || entries.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    TRUE
}

/// Thread descriptions (SetThreadDescription) by thread id, as UTF-16.
static DESCRIPTIONS: Mutex<alloc::collections::BTreeMap<u32, Vec<u16>>> =
    Mutex::new(alloc::collections::BTreeMap::new());
const E_INVALIDARG: u32 = 0x8007_0057;
const E_OUTOFMEMORY: u32 = 0x8007_000E;
const E_HANDLE: u32 = 0x8007_0006; // HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE)

/// SetThreadDescription. With FERNT_WINRUN_MODULES=1 (profiling) the name
/// also goes to the log, so profiler samples by thread id get a name.
/// The name SetThreadDescription gave thread `tid`, if any.
pub(crate) fn thread_description(tid: u32) -> Option<String> {
    DESCRIPTIONS
        .lock()
        .unwrap()
        .get(&tid)
        .map(|u| char::decode_utf16(u.iter().copied()).map(|c| c.unwrap_or('\u{FFFD}')).collect())
}

extern "win64" fn SetThreadDescription(h: u64, desc: *const u16) -> u32 {
    let tid = GetThreadId(h);
    if tid == 0 {
        return E_HANDLE;
    }
    if desc.is_null() {
        return E_INVALIDARG;
    }
    let mut units = Vec::new();
    // SAFETY: the caller's NUL-terminated string; a UNICODE_STRING holds
    // at most 32767 characters.
    while units.len() <= 32767 {
        let c = unsafe { *desc.add(units.len()) };
        if c == 0 {
            break;
        }
        units.push(c);
    }
    if units.len() > 32767 {
        return E_INVALIDARG;
    }
    if os_std::env::var("FERNT_WINRUN_MODULES").is_ok_and(|v| v == "1") {
        // One log line per name: line breaks are escaped.
        let name: String = char::decode_utf16(units.iter().copied())
            .map(|c| c.unwrap_or('\u{FFFD}'))
            .collect::<String>()
            .replace('\r', "\\r")
            .replace('\n', "\\n");
        os_std::eprintln!("winrun: thread {tid} name {name}");
    }
    DESCRIPTIONS.lock().unwrap().insert(tid, units);
    0
}

/// GetThreadDescription: a LocalAlloc'd copy (empty when none was set)
/// the caller frees with LocalFree.
extern "win64" fn GetThreadDescription(h: u64, out: *mut u64) -> u32 {
    let tid = GetThreadId(h);
    if tid == 0 {
        return E_HANDLE;
    }
    if out.is_null() {
        return E_INVALIDARG;
    }
    let units = DESCRIPTIONS.lock().unwrap().get(&tid).cloned().unwrap_or_default();
    let p = LocalAlloc(0, (units.len() + 1) * 2);
    if p == 0 {
        return E_OUTOFMEMORY;
    }
    // SAFETY: a fresh allocation of len + 1 units; `out` is the caller's.
    unsafe {
        core::ptr::copy_nonoverlapping(units.as_ptr(), p as *mut u16, units.len());
        *(p as *mut u16).add(units.len()) = 0;
        *out = p;
    }
    0
}

extern "win64" fn Sleep(ms: u32) {
    if ms == 0 {
        os_std::thread::yield_now();
        return;
    }
    let _blocked = crate::stall::waiting("Sleep", ms as u64, 0);
    if ms == u32::MAX {
        loop {
            os_std::thread::sleep(core::time::Duration::from_secs(3600));
        }
    } else {
        os_std::thread::sleep(core::time::Duration::from_millis(ms as u64));
    }
}

/// SleepEx: an alertable sleep ends early, with WAIT_IO_COMPLETION, when
/// queued APCs ran.
extern "win64" fn SleepEx(ms: u32, alertable: Bool) -> u32 {
    if alertable == 0 {
        Sleep(ms);
        return 0;
    }
    crate::apc::alertable_wait(ms, 0, |slice| {
        Sleep(slice);
        0
    })
}

extern "win64" fn SwitchToThread() -> Bool {
    os_std::thread::yield_now();
    TRUE
}

/// The calling thread's stack bounds from its TEB (low limit, high base).
extern "win64" fn GetCurrentThreadStackLimits(low: *mut u64, high: *mut u64) {
    if low.is_null() || high.is_null() {
        return;
    }
    let t = teb::current();
    // SAFETY: the current thread's TEB.
    let (base, limit) = unsafe { (teb::get::<u64>(t, teb::TEB_STACK_BASE), teb::get::<u64>(t, teb::TEB_STACK_LIMIT)) };
    // SAFETY: the caller's out pointers.
    unsafe {
        *low = limit;
        *high = base;
    }
}

extern "win64" fn GetCommandLineA() -> u64 {
    with_process(|p| p.command_line_a)
}

extern "win64" fn GetCommandLineW() -> u64 {
    with_process(|p| p.command_line_w)
}

/// STARTUPINFO: everything zero except `cb` (the default for a console process).
extern "win64" fn GetStartupInfoA(si: *mut u8) {
    if !si.is_null() && crate::wow64::is_active() {
        // SAFETY: STARTUPINFO is 68 bytes for a 32-bit caller.
        unsafe {
            core::ptr::write_bytes(si, 0, 68);
            *(si as *mut u32) = 68;
        }
    } else if !si.is_null() {
        // SAFETY: STARTUPINFOA is 104 bytes.
        unsafe {
            core::ptr::write_bytes(si, 0, 104);
            *(si as *mut u32) = 104;
        }
    }
}

extern "win64" fn GetStartupInfoW(si: *mut u8) {
    GetStartupInfoA(si)
}

// ---- environment ---------------------------------------------------------------------

pub(crate) fn env_get(name: &str) -> Option<String> {
    with_process(|p| p.env.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.clone()))
}

/// The Win32 environment, including SetEnvironmentVariable changes.
pub(crate) fn env_vars() -> Vec<(String, String)> {
    with_process(|p| p.env.clone())
}

fn env_set(name: &str, value: Option<String>) {
    with_process(|p| {
        p.env.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
        if let Some(v) = value {
            p.env.push((name.to_string(), v));
        }
    })
}

extern "win64" fn GetEnvironmentVariableA(name: *const u8, buf: *mut u8, size: u32) -> u32 {
    // SAFETY: NUL-terminated name.
    match unsafe { sa(name) }.and_then(|n| env_get(&n)) {
        Some(v) => out_a(&v, buf, size),
        None => fail(ERROR_ENVVAR_NOT_FOUND, 0),
    }
}

extern "win64" fn GetEnvironmentVariableW(name: *const u16, buf: *mut u16, size: u32) -> u32 {
    // SAFETY: NUL-terminated name.
    match unsafe { sw(name) }.and_then(|n| env_get(&n)) {
        Some(v) => out_w(&v, buf, size),
        None => fail(ERROR_ENVVAR_NOT_FOUND, 0),
    }
}

extern "win64" fn SetEnvironmentVariableA(name: *const u8, value: *const u8) -> Bool {
    // SAFETY: NUL-terminated strings (value may be NULL: delete).
    let (Some(n), v) = (unsafe { sa(name) }, unsafe { sa(value) }) else { return fail(ERROR_INVALID_PARAMETER, FALSE) };
    env_set(&n, v);
    TRUE
}

extern "win64" fn SetEnvironmentVariableW(name: *const u16, value: *const u16) -> Bool {
    // SAFETY: as above.
    let (Some(n), v) = (unsafe { sw(name) }, unsafe { sw(value) }) else { return fail(ERROR_INVALID_PARAMETER, FALSE) };
    env_set(&n, v);
    TRUE
}

/// A NAME=value\0...\0\0 block in UTF-16, freed by FreeEnvironmentStringsW.
extern "win64" fn GetEnvironmentStringsW() -> u64 {
    let mut units: Vec<u16> = Vec::new();
    with_process(|p| {
        for (k, v) in &p.env {
            units.extend(k.encode_utf16());
            units.push(b'=' as u16);
            units.extend(v.encode_utf16());
            units.push(0);
        }
    });
    units.push(0);
    heap_alloc(units.len() * 2, false).map_or(0, |p| {
        // SAFETY: `p` holds `units.len()` u16s.
        unsafe { core::ptr::copy_nonoverlapping(units.as_ptr(), p as *mut u16, units.len()) };
        p
    })
}

extern "win64" fn FreeEnvironmentStringsW(p: u64) -> Bool {
    b(heap_free(p))
}

/// GetEnvironmentStrings (the ANSI block has no -A suffix): as above in
/// the ANSI code page (UTF-8).
extern "win64" fn GetEnvironmentStrings() -> u64 {
    let mut bytes: Vec<u8> = Vec::new();
    with_process(|p| {
        for (k, v) in &p.env {
            bytes.extend(k.bytes());
            bytes.push(b'=');
            bytes.extend(v.bytes());
            bytes.push(0);
        }
    });
    bytes.push(0);
    heap_alloc(bytes.len(), false).map_or(0, |p| {
        // SAFETY: `p` holds `bytes.len()` bytes.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), p as *mut u8, bytes.len()) };
        p
    })
}

extern "win64" fn FreeEnvironmentStringsA(p: u64) -> Bool {
    b(heap_free(p))
}

/// GetEnvironmentStringsA is the same ANSI (UTF-8) block as the
/// unsuffixed GetEnvironmentStrings.
extern "win64" fn GetEnvironmentStringsA() -> u64 {
    GetEnvironmentStrings()
}

/// Replaces the process environment from a double-NUL-terminated block.
/// Entries need the form NAME=VALUE with a non-empty name; a malformed
/// block leaves the old environment untouched.
extern "win64" fn SetEnvironmentStringsW(block: *const u16) -> Bool {
    if block.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    let mut vars: Vec<(String, String)> = Vec::new();
    let mut at = block as u64;
    loop {
        // SAFETY: a double-NUL-terminated block from the caller.
        let s = unsafe { path::wide_to_string(at as *const u16) };
        let Some(s) = s else { return fail(ERROR_INVALID_PARAMETER, FALSE) };
        if s.is_empty() {
            break;
        }
        let Some((k, v)) = s.split_once('=') else { return fail(ERROR_INVALID_PARAMETER, FALSE) };
        // Hidden per-drive variables start with '=' (e.g. =C:=C:\dir);
        // FerNT has one drive and does not keep them.
        if !k.is_empty() {
            vars.retain(|(old, _)| !old.eq_ignore_ascii_case(k));
            vars.push((k.to_string(), v.to_string()));
        }
        at += ((s.encode_utf16().count() + 1) * 2) as u64;
    }
    with_process(|p| p.env = vars);
    TRUE
}

extern "win64" fn SetEnvironmentStringsA(block: *const u8) -> Bool {
    // SAFETY: NULL or the caller's double-NUL-terminated ANSI block.
    let Some(w) = (unsafe { wide_from_ansi_block(block) }) else {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    };
    SetEnvironmentStringsW(w.as_ptr())
}

/// Converts a double-NUL-terminated ANSI environment block to UTF-16.
///
/// # Safety
/// `block` must be NULL or a readable double-NUL-terminated block.
unsafe fn wide_from_ansi_block(block: *const u8) -> Option<Vec<u16>> {
    if block.is_null() {
        return None;
    }
    let mut out = Vec::new();
    let mut at = block;
    loop {
        // SAFETY: forwarded from the caller's block.
        let raw = unsafe { core::ffi::CStr::from_ptr(at.cast()) }.to_bytes();
        if raw.is_empty() {
            out.push(0);
            return Some(out);
        }
        let s = match core::str::from_utf8(raw) {
            Ok(s) => String::from(s),
            Err(_) => raw.iter().map(|&b| b as char).collect(),
        };
        out.extend(s.encode_utf16());
        out.push(0);
        // SAFETY: `raw` reached the terminator within the block.
        at = unsafe { at.add(raw.len() + 1) };
    }
}

// ---- synchronisation ---------------------------------------------------------------

// CRITICAL_SECTION: DebugInfo, LockCount (i32, the futex word here: 0 free,
// 1 held, 2 held with waiters), RecursionCount, OwningThread, LockSemaphore,
// SpinCount. 40 bytes for 64-bit callers (fields at 8, 12, 16), 24 bytes for
// 32-bit callers under WoW64 (fields at 4, 8, 12).
struct CsLayout {
    lock: usize,
    recursion: usize,
    owner: usize,
    size: usize,
}

fn cs_layout() -> CsLayout {
    if crate::wow64::is_active() {
        CsLayout { lock: 4, recursion: 8, owner: 12, size: 24 }
    } else {
        CsLayout { lock: 8, recursion: 12, owner: 16, size: 40 }
    }
}

fn cs_word(cs: u64) -> &'static AtomicU32 {
    // SAFETY: the caller's CRITICAL_SECTION outlives every use (Windows
    // contract); the field is 4-byte aligned in the structure.
    unsafe { &*((cs as usize + cs_layout().lock) as *const AtomicU32) }
}

fn cs_owner(cs: u64) -> u64 {
    let l = cs_layout();
    // SAFETY: the caller's CRITICAL_SECTION.
    unsafe {
        if l.size == 24 {
            teb::get::<u32>(cs, l.owner) as u64
        } else {
            teb::get::<u64>(cs, l.owner)
        }
    }
}

fn cs_set_owner(cs: u64, tid: u64) {
    let l = cs_layout();
    // SAFETY: the caller's CRITICAL_SECTION.
    unsafe {
        if l.size == 24 {
            teb::put(cs, l.owner, tid as u32)
        } else {
            teb::put(cs, l.owner, tid)
        }
    }
}

fn cs_recursion(cs: u64) -> i32 {
    // SAFETY: the caller's CRITICAL_SECTION.
    unsafe { teb::get::<i32>(cs, cs_layout().recursion) }
}

fn cs_set_recursion(cs: u64, n: i32) {
    // SAFETY: the caller's CRITICAL_SECTION.
    unsafe { teb::put(cs, cs_layout().recursion, n) }
}

extern "win64" fn InitializeCriticalSection(cs: u64) {
    // SAFETY: the caller's CRITICAL_SECTION of the caller's size.
    unsafe { core::ptr::write_bytes(cs as *mut u8, 0, cs_layout().size) };
}

extern "win64" fn InitializeCriticalSectionAndSpinCount(cs: u64, _spin: u32) -> Bool {
    InitializeCriticalSection(cs);
    TRUE
}

extern "win64" fn InitializeCriticalSectionEx(cs: u64, _spin: u32, _flags: u32) -> Bool {
    InitializeCriticalSection(cs);
    TRUE
}

/// The structure holds no kernel object, so deleting it means waking any
/// thread still waiting on it (a caller bug, but it must not sleep forever)
/// and clearing it, as Windows does.
extern "win64" fn DeleteCriticalSection(cs: u64) {
    if cs == 0 {
        return;
    }
    let w = cs_word(cs);
    if w.load(Ordering::Acquire) == 2 {
        os_sys::futex_wake(w.as_ptr(), u32::MAX);
    }
    // SAFETY: the caller's CRITICAL_SECTION of the caller's size.
    unsafe { core::ptr::write_bytes(cs as *mut u8, 0, cs_layout().size) };
}

pub(crate) extern "win64" fn EnterCriticalSection(cs: u64) {
    let me = teb::current_tid();
    if cs_owner(cs) == me {
        cs_set_recursion(cs, cs_recursion(cs) + 1);
        return;
    }
    let w = cs_word(cs);
    if w.compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed).is_err() {
        while w.swap(2, Ordering::Acquire) != 0 {
            // The holder (an FerNT thread id, as in the TEB) inherits this
            // thread's priority while it waits.
            let _blocked = crate::stall::waiting("EnterCriticalSection", cs, cs_owner(cs) as u64);
            let _ = os_sys::futex_wait_owned(w.as_ptr(), 2, 0, cs_owner(cs));
        }
    }
    // We own the section now.
    cs_set_owner(cs, me);
    cs_set_recursion(cs, 1);
}

extern "win64" fn TryEnterCriticalSection(cs: u64) -> Bool {
    let me = teb::current_tid();
    if cs_owner(cs) == me {
        cs_set_recursion(cs, cs_recursion(cs) + 1);
        return TRUE;
    }
    if cs_word(cs).compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed).is_ok() {
        cs_set_owner(cs, me);
        cs_set_recursion(cs, 1);
        TRUE
    } else {
        FALSE
    }
}

pub(crate) extern "win64" fn LeaveCriticalSection(cs: u64) {
    let r = cs_recursion(cs) - 1;
    cs_set_recursion(cs, r);
    if r > 0 {
        return;
    }
    cs_set_owner(cs, 0);
    let w = cs_word(cs);
    if w.swap(0, Ordering::Release) == 2 {
        os_sys::futex_wake(w.as_ptr(), 1);
    }
}

// SRWLOCK: high bit = exclusive owner, remaining bits = shared readers.
const SRW_WRITER: u32 = 1 << 31;
fn srw_word(l: u64) -> &'static AtomicU32 {
    // SAFETY: the caller's SRWLOCK (8 bytes, aligned).
    unsafe { &*(l as usize as *const AtomicU32) }
}

extern "win64" fn InitializeSRWLock(l: u64) {
    srw_word(l).store(0, Ordering::Relaxed);
}

pub(crate) extern "win64" fn AcquireSRWLockExclusive(l: u64) {
    let w = srw_word(l);
    loop {
        if w.compare_exchange(0, SRW_WRITER, Ordering::Acquire, Ordering::Relaxed).is_ok() {
            return;
        }
        let old = w.load(Ordering::Relaxed);
        if old != 0 {
            let _blocked = crate::stall::waiting("AcquireSRWLockExclusive", l, old as u64);
            let _ = crate::objects::futex_sleep(w.as_ptr(), old, 0);
        }
    }
}

pub(crate) extern "win64" fn ReleaseSRWLockExclusive(l: u64) {
    let w = srw_word(l);
    w.store(0, Ordering::Release);
    os_sys::futex_wake(w.as_ptr(), u32::MAX);
}

extern "win64" fn TryAcquireSRWLockExclusive(l: u64) -> u8 {
    srw_word(l).compare_exchange(0, SRW_WRITER, Ordering::Acquire, Ordering::Relaxed).is_ok() as u8
}

extern "win64" fn TryAcquireSRWLockShared(l: u64) -> u8 {
    let w = srw_word(l);
    loop {
        let old = w.load(Ordering::Relaxed);
        if old >= SRW_WRITER - 1 {
            return 0;
        }
        if w.compare_exchange_weak(old, old + 1, Ordering::Acquire, Ordering::Relaxed).is_ok() {
            return 1;
        }
    }
}
pub(crate) extern "win64" fn AcquireSRWLockShared(l: u64) {
    let w = srw_word(l);
    while TryAcquireSRWLockShared(l) == 0 {
        let old = w.load(Ordering::Relaxed);
        if old & SRW_WRITER != 0 {
            let _blocked = crate::stall::waiting("AcquireSRWLockShared", l, old as u64);
            let _ = crate::objects::futex_sleep(w.as_ptr(), old, 0);
        }
    }
}
pub(crate) extern "win64" fn ReleaseSRWLockShared(l: u64) {
    let w = srw_word(l);
    if w.fetch_sub(1, Ordering::Release) == 1 {
        os_sys::futex_wake(w.as_ptr(), u32::MAX);
    }
}

/// An unnamed event, for objects that are waitable events on Windows too.
pub(crate) fn new_event(manual: bool, initial: bool) -> u64 {
    objects::insert(Object::Event(EventObj::new(initial, manual, None)))
}

/// The SECURITY_ATTRIBUTES of a new event, mutex or semaphore: whether its
/// handle is inheritable, and the descriptor it keeps (objsec.rs reports
/// it back; these objects live in this process, so a descriptor that
/// restricts other users has no one else to restrict).
///
/// Opening an existing named object ignores the descriptor, as on Windows.
pub(crate) fn sync_attributes(
    attributes: u64,
    mapping: &crate::objsec::Mapping,
    name: Option<&str>,
) -> Result<(bool, Option<crate::objsec::Sd>), u32> {
    let inherit = crate::security::inherit_flag(attributes);
    if name.is_some_and(|n| objects::find_named(n).is_some()) {
        return Ok((inherit, None));
    }
    let sd = crate::objsec::initial_sd(attributes, mapping)?;
    Ok((inherit, sd))
}

/// Applies the attributes to a new object's handle `h`: a named object
/// that already existed keeps its own descriptor, as on Windows.
pub(crate) fn finish_sync(h: u64, inherit: bool, sd: Option<crate::objsec::Sd>) -> u64 {
    if h != 0 {
        if teb::last_error() != ERROR_ALREADY_EXISTS {
            crate::objsec::set_initial(h, sd);
        }
        if inherit {
            objects::set_inheritable(h, true);
        }
    }
    h
}

pub(crate) fn create_event(manual: bool, initial: bool, name: Option<String>) -> u64 {
    if let Some(o @ Object::Event(_)) = name.as_deref().and_then(objects::find_named) {
        teb::set_last_error(ERROR_ALREADY_EXISTS);
        return objects::insert(o);
    }
    // A name another process holds: the same event (the object namespace
    // spans processes, as on Windows).
    if let Some(n) = name.as_deref() {
        if let Some(h) = crate::namespace::open(n, crate::namespace::Kind::Event) {
            teb::set_last_error(ERROR_ALREADY_EXISTS);
            return h;
        }
        if crate::namespace::taken_by_other_kind(n, crate::namespace::Kind::Event) {
            return fail(ERROR_INVALID_HANDLE, 0);
        }
    }
    teb::set_last_error(ERROR_SUCCESS);
    let h = objects::insert(Object::Event(EventObj::new(initial, manual, name.clone())));
    if let Some(n) = name.as_deref() {
        crate::namespace::register(n, crate::namespace::Kind::Event, h);
    }
    h
}

/// Opens a named object: this process's own, or for the kinds that can be
/// shared (`kind`), one another process holds under the name.
fn open_named_kind(
    name: Option<String>,
    inherit: bool,
    want: fn(&Object) -> bool,
    kind: Option<crate::namespace::Kind>,
) -> u64 {
    let Some(name) = name else { return fail(ERROR_INVALID_PARAMETER, 0) };
    let h = match objects::find_named(&name) {
        Some(o) if want(&o) => objects::insert(o),
        Some(_) => return fail(ERROR_INVALID_HANDLE, 0),
        None => match kind.and_then(|k| crate::namespace::open(&name, k)) {
            Some(h) => h,
            None => return fail(ERROR_FILE_NOT_FOUND, 0),
        },
    };
    if inherit {
        objects::set_inheritable(h, true);
    }
    h
}

extern "win64" fn OpenEventA(_access: u32, inherit: Bool, name: *const u8) -> u64 {
    // SAFETY: a NUL-terminated name.
    open_named_kind(
        unsafe { sa(name) },
        inherit != 0,
        |o| matches!(o, Object::Event(_)),
        Some(crate::namespace::Kind::Event),
    )
}

extern "win64" fn OpenEventW(_access: u32, inherit: Bool, name: *const u16) -> u64 {
    // SAFETY: a NUL-terminated name.
    open_named_kind(
        unsafe { sw(name) },
        inherit != 0,
        |o| matches!(o, Object::Event(_)),
        Some(crate::namespace::Kind::Event),
    )
}

pub(crate) extern "win64" fn OpenMutexW(_access: u32, inherit: Bool, name: *const u16) -> u64 {
    // SAFETY: a NUL-terminated name.
    open_named_kind(
        unsafe { sw(name) },
        inherit != 0,
        |o| matches!(o, Object::Mutex(_)),
        Some(crate::namespace::Kind::Mutex),
    )
}

pub(crate) extern "win64" fn OpenFileMappingW(_access: u32, inherit: Bool, name: *const u16) -> u64 {
    // SAFETY: a NUL-terminated name.
    open_named_kind(
        unsafe { sw(name) },
        inherit != 0,
        |o| matches!(o, Object::Section(_)),
        Some(crate::namespace::Kind::Section),
    )
}

extern "win64" fn OpenFileMappingA(_access: u32, inherit: Bool, name: *const u8) -> u64 {
    // SAFETY: a NUL-terminated name.
    open_named_kind(
        unsafe { sa(name) },
        inherit != 0,
        |o| matches!(o, Object::Section(_)),
        Some(crate::namespace::Kind::Section),
    )
}

extern "win64" fn CreateEventA(attributes: u64, manual: Bool, initial: Bool, name: *const u8) -> u64 {
    // SAFETY: NULL or NUL-terminated name.
    let name = unsafe { sa(name) };
    let (inherit, sd) = match sync_attributes(attributes, &crate::objsec::EVENT, name.as_deref()) {
        Ok(v) => v,
        Err(e) => return fail(e, 0),
    };
    finish_sync(create_event(manual != 0, initial != 0, name), inherit, sd)
}

extern "win64" fn CreateEventW(attributes: u64, manual: Bool, initial: Bool, name: *const u16) -> u64 {
    // SAFETY: as above.
    let name = unsafe { sw(name) };
    let (inherit, sd) = match sync_attributes(attributes, &crate::objsec::EVENT, name.as_deref()) {
        Ok(v) => v,
        Err(e) => return fail(e, 0),
    };
    finish_sync(create_event(manual != 0, initial != 0, name), inherit, sd)
}

extern "win64" fn CreateEventExW(attributes: u64, name: *const u16, flags: u32, _access: u32) -> u64 {
    if flags & !3 != 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: as above.
    let name = unsafe { sw(name) };
    let (inherit, sd) = match sync_attributes(attributes, &crate::objsec::EVENT, name.as_deref()) {
        Ok(v) => v,
        Err(e) => return fail(e, 0),
    };
    finish_sync(create_event(flags & 1 != 0, flags & 2 != 0, name), inherit, sd)
}

extern "win64" fn CreateEventExA(attributes: u64, name: *const u8, flags: u32, access: u32) -> u64 {
    // SAFETY: NULL or a NUL-terminated name.
    let Some(name) = ansi_to_wide(name) else {
        return if name.is_null() {
            CreateEventExW(attributes, core::ptr::null(), flags, access)
        } else {
            fail(ERROR_INVALID_PARAMETER, 0)
        };
    };
    CreateEventExW(attributes, name.as_ptr(), flags, access)
}

/// Signals an event for code that is not a Windows caller (registry
/// change notifications).
pub(crate) fn set_event(h: u64) {
    event_op(h, true);
}

pub(crate) fn reset_event(h: u64) {
    event_op(h, false);
}

fn event_op(h: u64, set: bool) -> Bool {
    match objects::get(h) {
        Some(Object::Event(e)) => {
            e.set(set);
            TRUE
        }
        _ => fail(ERROR_INVALID_HANDLE, FALSE),
    }
}

pub(crate) extern "win64" fn SetEvent(h: u64) -> Bool {
    event_op(h, true)
}

pub(crate) extern "win64" fn ResetEvent(h: u64) -> Bool {
    event_op(h, false)
}

/// PulseEvent: signal, let waiters run, then reset. A waiter that does
/// not run between the two steps misses the pulse, as on Windows.
pub(crate) extern "win64" fn PulseEvent(h: u64) -> Bool {
    match objects::get(h) {
        Some(Object::Event(e)) => {
            e.set(true);
            e.set(false);
            TRUE
        }
        _ => fail(ERROR_INVALID_HANDLE, FALSE),
    }
}

pub(crate) fn create_mutex(owned: bool, name: Option<String>) -> u64 {
    if let Some(o @ Object::Mutex(_)) = name.as_deref().and_then(objects::find_named) {
        teb::set_last_error(ERROR_ALREADY_EXISTS);
        return objects::insert(o);
    }
    // A name another process holds: the same mutex (bInitialOwner does not
    // apply to an existing one, as on Windows).
    if let Some(n) = name.as_deref() {
        if let Some(h) = crate::namespace::open(n, crate::namespace::Kind::Mutex) {
            teb::set_last_error(ERROR_ALREADY_EXISTS);
            return h;
        }
        if crate::namespace::taken_by_other_kind(n, crate::namespace::Kind::Mutex) {
            return fail(ERROR_INVALID_HANDLE, 0);
        }
    }
    teb::set_last_error(ERROR_SUCCESS);
    let owner = if owned { (teb::current_tid() as u32, 1) } else { (0, 0) };
    let h = objects::insert(Object::Mutex(MutexObj::new(owner, name.clone())));
    // Other processes find a named mutex through the namespace.
    if let Some(n) = name.as_deref() {
        crate::namespace::register(n, crate::namespace::Kind::Mutex, h);
    }
    h
}

extern "win64" fn CreateMutexA(attributes: u64, owned: Bool, name: *const u8) -> u64 {
    // SAFETY: NULL or NUL-terminated name.
    let name = unsafe { sa(name) };
    let (inherit, sd) = match sync_attributes(attributes, &crate::objsec::MUTEX, name.as_deref()) {
        Ok(v) => v,
        Err(e) => return fail(e, 0),
    };
    finish_sync(create_mutex(owned != 0, name), inherit, sd)
}

extern "win64" fn CreateMutexW(attributes: u64, owned: Bool, name: *const u16) -> u64 {
    // SAFETY: as above.
    let name = unsafe { sw(name) };
    let (inherit, sd) = match sync_attributes(attributes, &crate::objsec::MUTEX, name.as_deref()) {
        Ok(v) => v,
        Err(e) => return fail(e, 0),
    };
    finish_sync(create_mutex(owned != 0, name), inherit, sd)
}

extern "win64" fn CreateMutexExW(attributes: u64, name: *const u16, flags: u32, _access: u32) -> u64 {
    if flags & !1 != 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: NULL or a NUL-terminated name.
    let name = unsafe { sw(name) };
    let (inherit, sd) = match sync_attributes(attributes, &crate::objsec::MUTEX, name.as_deref()) {
        Ok(v) => v,
        Err(e) => return fail(e, 0),
    };
    finish_sync(create_mutex(flags & 1 != 0, name), inherit, sd)
}

extern "win64" fn CreateMutexExA(attributes: u64, name: *const u8, flags: u32, access: u32) -> u64 {
    if name.is_null() {
        return CreateMutexExW(attributes, core::ptr::null(), flags, access);
    }
    // SAFETY: a NUL-terminated name.
    let Some(name) = ansi_to_wide(name) else { return fail(ERROR_INVALID_PARAMETER, 0) };
    CreateMutexExW(attributes, name.as_ptr(), flags, access)
}

extern "win64" fn ReleaseMutex(h: u64) -> Bool {
    let Some(Object::Mutex(m)) = objects::get(h) else { return fail(ERROR_INVALID_HANDLE, FALSE) };
    let me = teb::current_tid() as u32;
    if m.release(me).is_err() {
        return fail(288, FALSE); // ERROR_NOT_OWNER
    }
    objects::signal_all();
    TRUE
}

pub(crate) extern "win64" fn CreateSemaphoreA(attributes: u64, initial: i32, max: i32, _name: *const u8) -> u64 {
    let (inherit, sd) = match sync_attributes(attributes, &crate::objsec::EVENT, None) {
        Ok(v) => v,
        Err(e) => return fail(e, 0),
    };
    if max <= 0 || initial < 0 || initial > max {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    teb::set_last_error(ERROR_SUCCESS);
    finish_sync(
        objects::insert(Object::Semaphore(Arc::new(SemaphoreObj { count: Mutex::new(initial), max }))),
        inherit,
        sd,
    )
}

extern "win64" fn CreateSemaphoreW(sa_: u64, initial: i32, max: i32, _name: *const u16) -> u64 {
    CreateSemaphoreA(sa_, initial, max, core::ptr::null())
}

/// Semaphores are not registered under names (CreateSemaphore keeps
/// none), so no name can be opened.
extern "win64" fn OpenSemaphoreA(_access: u32, _inherit: Bool, name: *const u8) -> u64 {
    if name.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    fail(ERROR_FILE_NOT_FOUND, 0)
}

extern "win64" fn OpenSemaphoreW(_access: u32, _inherit: Bool, name: *const u16) -> u64 {
    if name.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    fail(ERROR_FILE_NOT_FOUND, 0)
}

extern "win64" fn CreateSemaphoreExA(
    attributes: u64,
    initial: i32,
    max: i32,
    name: *const u8,
    flags: u32,
    access: u32,
) -> u64 {
    if name.is_null() {
        return CreateSemaphoreEx_common(attributes, initial, max, flags, access);
    }
    // Named semaphores are not offered (see CreateSemaphoreExW).
    fail(ERROR_NOT_SUPPORTED, 0)
}

fn CreateSemaphoreEx_common(attributes: u64, initial: i32, max: i32, flags: u32, _access: u32) -> u64 {
    if flags != 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    CreateSemaphoreA(attributes, initial, max, core::ptr::null())
}

extern "win64" fn ReleaseSemaphore(h: u64, n: i32, prev: *mut i32) -> Bool {
    let Some(Object::Semaphore(s)) = objects::get(h) else { return fail(ERROR_INVALID_HANDLE, FALSE) };
    {
        let mut c = s.count.lock().unwrap();
        if n <= 0 || *c + n > s.max {
            return fail(298, FALSE); // ERROR_TOO_MANY_POSTS
        }
        if !prev.is_null() {
            // SAFETY: the caller's out pointer.
            unsafe { *prev = *c };
        }
        *c += n;
    }
    objects::signal_all();
    TRUE
}

pub(crate) extern "win64" fn WaitForSingleObject(h: u64, ms: u32) -> u32 {
    objects::wait(&[h], false, ms).unwrap_or_else(|e| fail(e, objects::WAIT_FAILED))
}

/// SignalObjectAndWait: signals `signal` (an event is set, a semaphore
/// released by one, a mutex released) and then waits for `wait`. A signal
/// that fails (a mutex not owned, a semaphore at its maximum) fails the
/// call before any wait.
extern "win64" fn SignalObjectAndWait(signal: u64, wait: u64, ms: u32, alertable: Bool) -> u32 {
    let signalled = match objects::get(signal) {
        Some(Object::Event(_)) => SetEvent(signal),
        Some(Object::Semaphore(_)) => ReleaseSemaphore(signal, 1, core::ptr::null_mut()),
        Some(Object::Mutex(_)) => ReleaseMutex(signal),
        Some(_) => return fail(ERROR_INVALID_HANDLE, objects::WAIT_FAILED),
        None => return fail(ERROR_INVALID_HANDLE, objects::WAIT_FAILED),
    };
    if signalled == FALSE {
        return objects::WAIT_FAILED;
    }
    WaitForSingleObjectEx(wait, ms, alertable)
}

extern "win64" fn WaitForSingleObjectEx(h: u64, ms: u32, alertable: Bool) -> u32 {
    if alertable == 0 {
        return WaitForSingleObject(h, ms);
    }
    crate::apc::alertable_wait(ms, objects::WAIT_TIMEOUT, |slice| WaitForSingleObject(h, slice))
}

pub(crate) extern "win64" fn WaitForMultipleObjects(n: u32, hs: *const u64, all: Bool, ms: u32) -> u32 {
    if hs.is_null() || n == 0 || n > 64 {
        return fail(ERROR_INVALID_PARAMETER, objects::WAIT_FAILED);
    }
    // SAFETY: the caller's array of `n` handles.
    let list = unsafe { core::slice::from_raw_parts(hs, n as usize) };
    objects::wait(list, all != 0, ms).unwrap_or_else(|e| fail(e, objects::WAIT_FAILED))
}

pub(crate) extern "win64" fn WaitForMultipleObjectsEx(
    n: u32,
    hs: *const u64,
    all: Bool,
    ms: u32,
    alertable: Bool,
) -> u32 {
    if alertable == 0 {
        return WaitForMultipleObjects(n, hs, all, ms);
    }
    crate::apc::alertable_wait(ms, objects::WAIT_TIMEOUT, |slice| WaitForMultipleObjects(n, hs, all, slice))
}

// TLS slots (TlsAlloc): 64 in the TEB, 1024 more in an expansion array.
static TLS_USED: Mutex<[u64; (teb::TLS_MINIMUM_AVAILABLE + teb::TLS_EXPANSION_SLOTS) / 64]> = Mutex::new([0; 17]);

extern "win64" fn TlsAlloc() -> u32 {
    let mut used = TLS_USED.lock().unwrap();
    for (w, word) in used.iter_mut().enumerate() {
        if *word != u64::MAX {
            let bit = (!*word).trailing_zeros();
            *word |= 1 << bit;
            return (w * 64) as u32 + bit;
        }
    }
    if crate::VERBOSE.load(Ordering::Relaxed) {
        os_std::eprintln!("winrun: TlsAlloc: no index left");
    }
    fail(ERROR_NO_MORE_ITEMS, u32::MAX)
}

extern "win64" fn TlsFree(i: u32) -> Bool {
    let mut used = TLS_USED.lock().unwrap();
    if i as usize >= teb::TLS_MINIMUM_AVAILABLE + teb::TLS_EXPANSION_SLOTS
        || used[i as usize / 64] & (1 << (i % 64)) == 0
    {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    used[i as usize / 64] &= !(1 << (i % 64));
    TRUE
}

/// Address of TLS slot `i` of the current thread (allocating the
/// expansion array on first use).
fn tls_slot(i: u32) -> Option<*mut u64> {
    let t = teb::current();
    let i = i as usize;
    if i < teb::TLS_MINIMUM_AVAILABLE {
        return Some((t as usize + teb::TEB_TLS_SLOTS + i * 8) as *mut u64);
    }
    let j = i - teb::TLS_MINIMUM_AVAILABLE;
    if j >= teb::TLS_EXPANSION_SLOTS {
        return None;
    }
    // SAFETY: the current thread's TEB.
    let mut exp: u64 = unsafe { teb::get(t, teb::TEB_TLS_EXPANSION) };
    if exp == 0 {
        exp = mem::alloc_pages(teb::TLS_EXPANSION_SLOTS * 8, mem::Prot::ReadWrite)?;
        // SAFETY: as above.
        unsafe { teb::put(t, teb::TEB_TLS_EXPANSION, exp) };
    }
    Some((exp as usize + j * 8) as *mut u64)
}

extern "win64" fn TlsGetValue(i: u32) -> u64 {
    match tls_slot(i) {
        Some(p) => {
            teb::set_last_error(ERROR_SUCCESS);
            // SAFETY: a slot of this thread's TEB or expansion array.
            unsafe { *p }
        }
        None => {
            if crate::VERBOSE.load(Ordering::Relaxed) {
                os_std::eprintln!("winrun: TlsGetValue({i}): no such slot");
            }
            fail(ERROR_INVALID_PARAMETER, 0)
        }
    }
}

extern "win64" fn TlsSetValue(i: u32, v: u64) -> Bool {
    match tls_slot(i) {
        Some(p) => {
            // SAFETY: as above.
            unsafe { *p = v };
            TRUE
        }
        None => {
            if crate::VERBOSE.load(Ordering::Relaxed) {
                os_std::eprintln!("winrun: TlsSetValue({i}): no such slot");
            }
            fail(ERROR_INVALID_PARAMETER, FALSE)
        }
    }
}

// ---- memory -----------------------------------------------------------------------

extern "win64" fn VirtualAlloc(addr: u64, size: usize, kind: u32, protect: u32) -> u64 {
    match mem::virtual_alloc(addr, size, kind, protect) {
        Ok(p) => p,
        Err(s) => {
            if crate::VERBOSE.load(Ordering::Relaxed) {
                os_std::eprintln!("winrun: VirtualAlloc({addr:#x}, {size:#x}, {kind:#x}, {protect:#x}) failed: {s:?}");
            }
            fail(status_to_win32(s), 0)
        }
    }
}

extern "win64" fn VirtualFree(addr: u64, size: usize, kind: u32) -> Bool {
    mem::virtual_free(addr, size, kind).map_or_else(|s| fail(status_to_win32(s), FALSE), |_| TRUE)
}

/// VirtualAlloc2: the VirtualAlloc arguments plus MEM_EXTENDED_PARAMETERs.
/// Address requirements with an alignment up to the 64 KiB allocation
/// granularity are honoured; NUMA node 0 and attribute flags are accepted
/// (one node, no special memory attributes). Other parameters and placeholder
/// ranges are refused with ERROR_INVALID_PARAMETER, as Windows does for an
/// unsupported combination.
extern "win64" fn VirtualAlloc2(
    process: u64,
    base: u64,
    size: usize,
    kind: u32,
    protect: u32,
    params: *const u8,
    count: u32,
) -> u64 {
    match crate::process::other_pid(process) {
        Ok(None) => {}
        Ok(Some(_)) => return fail(ERROR_ACCESS_DENIED, 0),
        Err(e) => return fail(e, 0),
    }
    let mut lowest = 0u64;
    let mut highest = 0u64;
    let mut align = 0u64;
    if count > 0 && params.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    for i in 0..count as usize {
        let at = params as u64 + (i * 16) as u64;
        // SAFETY: the caller's MEM_EXTENDED_PARAMETER array.
        let ty = unsafe { teb::get::<u64>(at, 0) } & 0xFF;
        let value = unsafe { teb::get::<u64>(at, 8) };
        match ty {
            0 => {
                // MEM_ADDRESS_REQUIREMENTS { LowestStartingAddress, HighestEndingAddress, Alignment }
                if value == 0 {
                    return fail(ERROR_INVALID_PARAMETER, 0);
                }
                // SAFETY: the caller's structure.
                let (l, h, a) = unsafe {
                    if crate::wow64::is_active() {
                        (
                            teb::get::<u32>(value, 0) as u64,
                            teb::get::<u32>(value, 4) as u64,
                            teb::get::<u32>(value, 8) as u64,
                        )
                    } else {
                        (teb::get::<u64>(value, 0), teb::get::<u64>(value, 8), teb::get::<u64>(value, 16))
                    }
                };
                if a != 0 && (!a.is_power_of_two() || a > mem::GRANULARITY as u64) {
                    return fail(ERROR_INVALID_PARAMETER, 0);
                }
                lowest = l;
                highest = h;
                align = a;
            }
            1 => {
                // MemExtendedParameterNumaNode
                if value > u16::MAX as u64 {
                    return fail(ERROR_INVALID_PARAMETER, 0);
                }
            }
            4 => {} // MemExtendedParameterAttributeFlags: no special memory
            _ => return fail(ERROR_INVALID_PARAMETER, 0),
        }
    }
    if base == 0 && lowest != 0 {
        let a = align.max(mem::GRANULARITY as u64);
        let candidate = lowest.next_multiple_of(a);
        if highest != 0 && candidate.checked_add(size as u64).is_none_or(|e| e > highest) {
            return fail(ERROR_INVALID_PARAMETER, 0);
        }
        match mem::virtual_alloc(candidate, size, kind, protect) {
            Ok(p) => return p,
            Err(s) => return fail(status_to_win32(s), 0),
        }
    }
    if highest != 0 && lowest == 0 && base == 0 {
        // An upper bound without a lower one: allocation anywhere is fine
        // only if the result stays below it.
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    match mem::virtual_alloc(base, size, kind, protect) {
        Ok(p) => p,
        Err(s) => fail(status_to_win32(s), 0),
    }
}

extern "win64" fn VirtualAlloc2FromApp(
    process: u64,
    base: u64,
    size: usize,
    kind: u32,
    protect: u32,
    params: *const u8,
    count: u32,
) -> u64 {
    VirtualAlloc2(process, base, size, kind, protect, params, count)
}

/// VirtualAllocFromApp is VirtualAlloc for app-container processes; FerNT
/// enforces the same W^X protections for all processes.
extern "win64" fn VirtualAllocFromApp(base: u64, size: usize, kind: u32, protect: u32) -> u64 {
    VirtualAlloc(base, size, kind, protect)
}

extern "win64" fn VirtualProtectFromApp(addr: u64, size: usize, protect: u32, old: *mut u32) -> Bool {
    VirtualProtect(addr, size, protect, old)
}

/// GetWriteWatch: FerNT does not track hardware dirty bits, so every page
/// of the watched range is reported as written (conservative for garbage
/// collectors: they simply rescan all pages) and ResetWriteWatch starts a
/// fresh interval whose first report is again the whole range.
extern "win64" fn GetWriteWatch(
    flags: u32,
    base: u64,
    size: usize,
    addresses: *mut u64,
    count: *mut usize,
    granularity: *mut u32,
) -> u32 {
    if flags & !1 != 0 || base == 0 || size == 0 || count.is_null() {
        return fail(ERROR_INVALID_PARAMETER, u32::MAX);
    }
    let commit = mem::virtual_query(base);
    if !commit.is_some_and(|i| i.state == mem::MEM_COMMIT) {
        return fail(ERROR_INVALID_PARAMETER, u32::MAX);
    }
    let page = mem::PAGE as u64;
    let Some(end) = base.checked_add(size as u64).and_then(|e| e.checked_next_multiple_of(page)) else {
        return fail(ERROR_INVALID_PARAMETER, u32::MAX);
    };
    let start = base & !(page - 1);
    let pages = ((end - start) / page) as usize;
    if !granularity.is_null() {
        // SAFETY: the caller's out pointer.
        unsafe { *granularity = page as u32 };
    }
    // SAFETY: the caller's in/out count pointer.
    if addresses.is_null() || unsafe { *count } < pages {
        // SAFETY: as above.
        unsafe { *count = pages };
        return fail(ERROR_INVALID_PARAMETER, u32::MAX);
    }
    // SAFETY: the caller's array of `pages` entries.
    unsafe {
        for i in 0..pages {
            *addresses.add(i) = start + i as u64 * page;
        }
        *count = pages;
    }
    0
}

extern "win64" fn ResetWriteWatch(base: u64, size: usize) -> u32 {
    if base == 0 || size == 0 {
        return fail(ERROR_INVALID_PARAMETER, u32::MAX);
    }
    0
}

extern "win64" fn VirtualProtect(addr: u64, size: usize, protect: u32, old: *mut u32) -> Bool {
    match mem::virtual_protect(addr, size, protect) {
        Ok(o) => {
            if !old.is_null() {
                // SAFETY: the caller's out pointer.
                unsafe { *old = o };
            }
            TRUE
        }
        Err(s) => fail(status_to_win32(s), FALSE),
    }
}

/// MEMORY_BASIC_INFORMATION (48 bytes).
pub fn write_mbi(out: *mut u8, i: &mem::Info) {
    // SAFETY: the caller checked the 48-byte buffer.
    unsafe {
        teb::put(out as u64, 0, i.base);
        teb::put(out as u64, 8, i.allocation_base);
        teb::put(out as u64, 16, i.allocation_protect);
        teb::put(out as u64, 24, i.size);
        teb::put(out as u64, 32, i.state);
        teb::put(out as u64, 36, i.protect);
        teb::put(out as u64, 40, i.kind);
    }
}

/// Locked ranges (base, size): FerNT never pages memory out, so a lock
/// only has to be remembered for VirtualUnlock's ERROR_NOT_LOCKED.
static LOCKED: Mutex<Vec<(u64, usize)>> = Mutex::new(Vec::new());

extern "win64" fn VirtualLock(addr: u64, size: usize) -> Bool {
    if addr == 0 || size == 0 {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    let Some(end) = addr.checked_add(size as u64) else { return fail(ERROR_INVALID_PARAMETER, FALSE) };
    let (base, end) = (addr & !(mem::PAGE as u64 - 1), end.next_multiple_of(mem::PAGE as u64));
    // Every page in the range must be committed; FerNT never pages memory
    // out, so locking only means remembering the range for VirtualUnlock.
    let mut at = base;
    while at < end {
        let mut info = [0u8; 48];
        if VirtualQuery(at, info.as_mut_ptr(), 48) == 0 {
            return fail(ERROR_NOACCESS, FALSE);
        }
        let state = u32::from_le_bytes(info[32..36].try_into().unwrap());
        let region_end =
            u64::from_le_bytes(info[0..8].try_into().unwrap()) + u64::from_le_bytes(info[24..32].try_into().unwrap());
        if state != mem::MEM_COMMIT {
            return fail(ERROR_NOACCESS, FALSE);
        }
        at = region_end.min(end);
        if at <= base || at > end {
            return fail(ERROR_NOACCESS, FALSE);
        }
    }
    let mut l = LOCKED.lock().unwrap();
    let span = (end - base) as usize;
    if !l.iter().any(|&(b, n)| b < end && b + n as u64 > base) {
        l.push((base, span));
    }
    TRUE
}

extern "win64" fn VirtualUnlock(addr: u64, size: usize) -> Bool {
    if addr == 0 || size == 0 {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    let Some(end) = addr.checked_add(size as u64) else { return fail(ERROR_INVALID_PARAMETER, FALSE) };
    let base = addr & !(mem::PAGE as u64 - 1);
    let end = end.next_multiple_of(mem::PAGE as u64);
    let mut l = LOCKED.lock().unwrap();
    match l.iter().position(|&(b, n)| b == base && b + n as u64 == end) {
        Some(i) => {
            l.remove(i);
            TRUE
        }
        None => fail(ERROR_NOT_LOCKED, FALSE),
    }
}

pub(crate) extern "win64" fn VirtualQuery(addr: u64, out: *mut u8, len: usize) -> usize {
    if out.is_null() || len < 48 {
        return fail(ERROR_INSUFFICIENT_BUFFER, 0);
    }
    match mem::virtual_query(addr) {
        Some(i) => {
            write_mbi(out, &i);
            48
        }
        None => fail(ERROR_INVALID_PARAMETER, 0),
    }
}

// Heaps: one allocator (the runtime's); a 16-byte header keeps the size.
const HEAP_ZERO_MEMORY: u32 = 0x8;

pub fn heap_alloc(size: usize, zero: bool) -> Option<u64> {
    crate::heaps::gate_process();
    heap_alloc_for(0, size, zero)
}

/// Heap blocks carry a 32-byte header, keeping the pointer 16-byte aligned:
/// capacity at p-32 (the allocator's layout size), the logical Windows size
/// at p-24 (what HeapSize/GlobalSize report) and the owner at p-16. The
/// capacity lets a block shrink or grow in place within its allocation
/// without changing the layout deallocation uses.
const HEAP_HEADER: usize = 32;

/// A block owned by heap `owner` (0: the process heap); see heaps.rs.
pub fn heap_alloc_for(owner: u64, size: usize, zero: bool) -> Option<u64> {
    let layout = core::alloc::Layout::from_size_align(size.checked_add(HEAP_HEADER)?, 16).ok()?;
    // SAFETY: a non-zero-sized layout.
    let p = unsafe {
        // 32-bit programs get zeroed memory whatever they asked for: they
        // were written for a system whose fresh heap pages are zero, and some
        // (NSIS installers) read what they never wrote.
        if zero || crate::wow64::is_active() {
            alloc::alloc::alloc_zeroed(layout)
        } else {
            alloc::alloc::alloc(layout)
        }
    };
    if p.is_null() {
        return None;
    }
    // SAFETY: `p` has room for the header.
    unsafe {
        *(p as *mut usize) = size;
        *(p.add(8) as *mut usize) = size;
        *(p.add(16) as *mut u64) = owner;
    }
    Some(p as u64 + HEAP_HEADER as u64)
}

/// The heap that owns block `p` (0: the process heap).
pub fn heap_owner(p: u64) -> u64 {
    // SAFETY: `p` came from `heap_alloc_for`.
    unsafe { *((p - 16) as *const u64) }
}

/// The block's logical size (Windows HeapSize/GlobalSize).
pub fn heap_size(p: u64) -> usize {
    // SAFETY: `p` came from `heap_alloc` (Windows contract).
    unsafe { *((p - 24) as *const usize) }
}

fn heap_capacity(p: u64) -> usize {
    // SAFETY: `p` came from `heap_alloc_for`.
    unsafe { *((p - 32) as *const usize) }
}

/// Sets the logical size of a live block; its capacity is unchanged.
fn heap_set_size(p: u64, size: usize) {
    // SAFETY: `p` came from `heap_alloc_for`.
    unsafe { *((p - 24) as *mut usize) = size };
}

pub fn heap_free(p: u64) -> bool {
    if p == 0 {
        return true;
    }
    if heap_owner(p) == 0 {
        crate::heaps::gate_process();
    }
    let capacity = heap_capacity(p);
    // SAFETY: as allocated in `heap_alloc_for`.
    unsafe {
        alloc::alloc::dealloc(
            (p - HEAP_HEADER as u64) as *mut u8,
            core::alloc::Layout::from_size_align_unchecked(capacity + HEAP_HEADER, 16),
        )
    };
    true
}

// Interlocked operations on 32-bit and 64-bit values, as exported by kernel32
// (compilers inline them for 64-bit callers; 32-bit programs may import them).
fn atomic32<'a>(p: *mut i32) -> &'a core::sync::atomic::AtomicI32 {
    // SAFETY: the caller's aligned 32-bit variable.
    unsafe { &*(p as *const core::sync::atomic::AtomicI32) }
}

extern "win64" fn InterlockedIncrement(p: *mut i32) -> i32 {
    atomic32(p).fetch_add(1, Ordering::SeqCst).wrapping_add(1)
}

extern "win64" fn InterlockedDecrement(p: *mut i32) -> i32 {
    atomic32(p).fetch_sub(1, Ordering::SeqCst).wrapping_sub(1)
}

extern "win64" fn InterlockedExchange(p: *mut i32, value: i32) -> i32 {
    atomic32(p).swap(value, Ordering::SeqCst)
}

extern "win64" fn InterlockedExchangeAdd(p: *mut i32, value: i32) -> i32 {
    atomic32(p).fetch_add(value, Ordering::SeqCst)
}

extern "win64" fn InterlockedCompareExchange(p: *mut i32, exchange: i32, comparand: i32) -> i32 {
    match atomic32(p).compare_exchange(comparand, exchange, Ordering::SeqCst, Ordering::SeqCst) {
        Ok(v) | Err(v) => v,
    }
}

extern "win64" fn InterlockedCompareExchange64(p: *mut i64, exchange: i64, comparand: i64) -> i64 {
    // SAFETY: the caller's 8-byte aligned variable.
    let a = unsafe { &*(p as *const core::sync::atomic::AtomicI64) };
    match a.compare_exchange(comparand, exchange, Ordering::SeqCst, Ordering::SeqCst) {
        Ok(v) | Err(v) => v,
    }
}

extern "win64" fn GetProcessHeap() -> u64 {
    process_heap()
}

extern "win64" fn HeapCreate(opts: u32, initial: usize, max: usize) -> u64 {
    crate::heaps::create(opts, initial, max)
}

extern "win64" fn HeapDestroy(h: u64) -> Bool {
    crate::heaps::destroy(h)
}

extern "win64" fn HeapAlloc(h: u64, flags: u32, size: usize) -> u64 {
    crate::heaps::alloc(h, flags, size)
}

extern "win64" fn HeapFree(h: u64, flags: u32, p: u64) -> Bool {
    crate::heaps::free(h, flags, p)
}

extern "win64" fn HeapSize(h: u64, flags: u32, p: u64) -> usize {
    crate::heaps::size(h, flags, p)
}

extern "win64" fn HeapReAlloc(h: u64, flags: u32, p: u64, size: usize) -> u64 {
    crate::heaps::realloc(h, flags, p, size)
}

extern "win64" fn HeapValidate(h: u64, flags: u32, p: u64) -> Bool {
    crate::heaps::validate(h, flags, p)
}

/// The shared allocator neither coalesces on request nor reports its
/// largest free block: 0 with NO_ERROR means "no figure", as SQLite and
/// other callers accept.
extern "win64" fn HeapCompact(_h: u64, _flags: u32) -> usize {
    teb::set_last_error(0);
    0
}

// lstr* string calls. Like Windows they do not fault on bad pointers in
// spirit, but FerNT has no SEH guard here: invalid pointers are the
// caller's error.

fn wlen(p: *const u16) -> usize {
    // SAFETY: a NUL-terminated string.
    (0..).take_while(|&i| unsafe { *p.add(i) } != 0).count()
}

extern "win64" fn lstrcpyW(dst: *mut u16, src: *const u16) -> *mut u16 {
    if dst.is_null() || src.is_null() {
        return core::ptr::null_mut();
    }
    let n = wlen(src);
    // SAFETY: the caller's buffers; the copy includes the NUL.
    unsafe { core::ptr::copy(src, dst, n + 1) };
    dst
}

/// Copies at most `max - 1` units and always terminates.
extern "win64" fn lstrcpynW(dst: *mut u16, src: *const u16, max: i32) -> *mut u16 {
    if dst.is_null() || src.is_null() || max <= 0 {
        return if max == 0 { dst } else { core::ptr::null_mut() };
    }
    let n = (0..(max - 1) as usize).take_while(|&i| unsafe { *src.add(i) } != 0).count();
    // SAFETY: as above, within `max` units.
    unsafe {
        core::ptr::copy(src, dst, n);
        *dst.add(n) = 0;
    }
    dst
}

extern "win64" fn lstrcatW(dst: *mut u16, src: *const u16) -> *mut u16 {
    if dst.is_null() || src.is_null() {
        return core::ptr::null_mut();
    }
    let at = wlen(dst);
    // SAFETY: the caller's buffer has room for both strings.
    unsafe { core::ptr::copy(src, dst.add(at), wlen(src) + 1) };
    dst
}

/// Case-insensitive comparison in the user locale (CompareString order).
extern "win64" fn lstrcmpiW(a: *const u16, b: *const u16) -> i32 {
    match (a.is_null(), b.is_null()) {
        (true, true) => 0,
        (true, false) => -1,
        (false, true) => 1,
        _ => crate::locale::compare_wide(a, b, true) as i32,
    }
}

pub(crate) extern "win64" fn lstrcmpW(a: *const u16, b: *const u16) -> i32 {
    match (a.is_null(), b.is_null()) {
        (true, true) => 0,
        (true, false) => -1,
        (false, true) => 1,
        _ => crate::locale::compare_wide(a, b, false) as i32,
    }
}

extern "win64" fn lstrcmpiA(a: *const u8, b: *const u8) -> i32 {
    match (a.is_null(), b.is_null()) {
        (true, true) => 0,
        (true, false) => -1,
        (false, true) => 1,
        _ => crate::locale::compare_ansi(a, b, true) as i32,
    }
}

extern "win64" fn lstrcpyA(dst: *mut u8, src: *const u8) -> *mut u8 {
    if dst.is_null() || src.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: Windows contract: `src` is NUL-terminated, `dst` holds it.
    unsafe {
        let n = core::ffi::CStr::from_ptr(src.cast()).to_bytes_with_nul().len();
        core::ptr::copy(src, dst, n);
    }
    dst
}

extern "win64" fn lstrcatA(dst: *mut u8, src: *const u8) -> *mut u8 {
    if dst.is_null() || src.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: the caller's NUL-terminated strings; dst has room for both.
    unsafe {
        let at = core::ffi::CStr::from_ptr(dst.cast()).to_bytes().len();
        let n = core::ffi::CStr::from_ptr(src.cast()).to_bytes_with_nul().len();
        core::ptr::copy(src, dst.add(at), n);
    }
    dst
}

/// Copies at most `max - 1` bytes and always terminates, as lstrcpynW.
extern "win64" fn lstrcpynA(dst: *mut u8, src: *const u8, max: i32) -> *mut u8 {
    if dst.is_null() || src.is_null() || max <= 0 {
        return if max == 0 { dst } else { core::ptr::null_mut() };
    }
    // SAFETY: within `max` bytes of the caller's buffers.
    unsafe {
        let bytes = core::ffi::CStr::from_ptr(src.cast()).to_bytes();
        let n = bytes.len().min((max - 1) as usize);
        core::ptr::copy(src, dst, n);
        *dst.add(n) = 0;
    }
    dst
}

/// `a * b / c` with a 64-bit intermediate, rounded half away from zero;
/// -1 when `c` is 0 or the result does not fit.
extern "win64" fn MulDiv(a: i32, b: i32, c: i32) -> i32 {
    if c == 0 {
        return -1;
    }
    let p = a as i64 * b as i64;
    let (q, r) = (p / c as i64, p % c as i64);
    let q = if 2 * r.abs() >= (c as i64).abs() { q + if (p < 0) != (c < 0) { -1 } else { 1 } } else { q };
    i32::try_from(q).unwrap_or(-1)
}

// Global memory is always fixed: like 32- and 64-bit Windows, GMEM_MOVEABLE
// does not produce movable blocks, so a handle is the block's address and is
// never locked.

extern "win64" fn GlobalLock(h: u64) -> u64 {
    if h == 0 {
        return fail(ERROR_INVALID_HANDLE, 0);
    }
    h
}

/// A fixed block has no lock count; Windows reports TRUE for it.
extern "win64" fn GlobalUnlock(h: u64) -> Bool {
    if h == 0 {
        return fail(ERROR_INVALID_HANDLE, FALSE);
    }
    TRUE
}

pub(crate) extern "win64" fn GlobalSize(h: u64) -> usize {
    if h == 0 {
        return fail(ERROR_INVALID_HANDLE, 0);
    }
    heap_size(h)
}

const GMEM_MOVEABLE: u32 = 0x2;
const GMEM_ZEROINIT: u32 = 0x40;
const GMEM_MODIFY: u32 = 0x80;

/// Shrinks or grows in place when the block's capacity allows; a fixed
/// block cannot move, so growth beyond its capacity fails as on Windows.
fn global_realloc(h: u64, size: usize, flags: u32) -> u64 {
    if h == 0 {
        return fail(ERROR_INVALID_HANDLE, 0);
    }
    if flags & GMEM_MODIFY != 0 {
        return h;
    }
    let old = heap_size(h);
    if size <= heap_capacity(h) {
        if flags & GMEM_ZEROINIT != 0 && size > old {
            // SAFETY: bytes old..size lie within the block's capacity.
            unsafe { core::ptr::write_bytes((h + old as u64) as *mut u8, 0, size - old) };
        }
        heap_set_size(h, size);
        return h;
    }
    if flags & GMEM_MOVEABLE == 0 {
        return fail(ERROR_NOT_ENOUGH_MEMORY, 0);
    }
    let Some(n) = heap_alloc(size, flags & GMEM_ZEROINIT != 0) else { return fail(ERROR_NOT_ENOUGH_MEMORY, 0) };
    // SAFETY: both blocks hold at least `old.min(size)` bytes.
    unsafe { core::ptr::copy_nonoverlapping(h as *const u8, n as *mut u8, old.min(size)) };
    heap_free(h);
    n
}

extern "win64" fn GlobalReAlloc(h: u64, size: usize, flags: u32) -> u64 {
    global_realloc(h, size, flags)
}

extern "win64" fn LocalReAlloc(h: u64, size: usize, flags: u32) -> u64 {
    global_realloc(h, size, flags)
}

extern "win64" fn GlobalHandle(p: u64) -> u64 {
    if p == 0 {
        return fail(ERROR_INVALID_HANDLE, 0);
    }
    p
}

/// Fixed blocks report GMEM_FIXED (0) and have no movable state.
extern "win64" fn GlobalFlags(h: u64) -> u32 {
    if h == 0 {
        return fail(ERROR_INVALID_HANDLE, 0x8000); // GMEM_INVALID_HANDLE
    }
    0
}

extern "win64" fn LocalFlags(h: u64) -> u32 {
    GlobalFlags(h)
}

extern "win64" fn LocalSize(h: u64) -> usize {
    GlobalSize(h)
}

extern "win64" fn LocalLock(h: u64) -> u64 {
    GlobalLock(h)
}

/// A fixed block has no lock count; Windows reports TRUE for it.
extern "win64" fn LocalUnlock(h: u64) -> Bool {
    GlobalUnlock(h)
}

extern "win64" fn HeapLock(h: u64) -> Bool {
    crate::heaps::lock(h)
}

extern "win64" fn HeapUnlock(h: u64) -> Bool {
    crate::heaps::unlock(h)
}

/// Private heaps keep their block list and can be walked (heaps.rs).
pub(crate) extern "win64" fn HeapWalk(h: u64, entry: *mut u8) -> Bool {
    crate::heaps::walk(h, entry)
}

extern "win64" fn LocalAlloc(flags: u32, size: usize) -> u64 {
    heap_alloc(size, flags & HEAP_ZERO_MEMORY != 0).unwrap_or_else(|| fail(ERROR_NOT_ENOUGH_MEMORY, 0))
}

extern "win64" fn LocalFree(p: u64) -> u64 {
    heap_free(p);
    0
}

/// GMEM_MOVEABLE is accepted and ignored, as on 32/64-bit Windows: the
/// block is fixed and the returned handle is its address.
extern "win64" fn GlobalAlloc(flags: u32, size: usize) -> u64 {
    LocalAlloc(flags, size)
}

pub(crate) fn global_free(p: u64) {
    LocalFree(p);
}

extern "win64" fn GlobalFree(p: u64) -> u64 {
    LocalFree(p)
}

/// SYSTEM_INFO (48 bytes).
pub(crate) extern "win64" fn GetSystemInfo(out: *mut u8) {
    if out.is_null() {
        return;
    }
    // SAFETY: the caller's 48-byte SYSTEM_INFO.
    unsafe {
        core::ptr::write_bytes(out, 0, 48);
        teb::put(out as u64, 0, 9u16); // PROCESSOR_ARCHITECTURE_AMD64
        teb::put(out as u64, 4, 4096u32);
        teb::put(out as u64, 8, 0x10000u64);
        teb::put(out as u64, 16, 0x7FFF_FFFE_FFFFu64);
        let count = os_sys::cpu_info().map_or(1, |(count, _)| count);
        teb::put(out as u64, 24, (1u64 << count) - 1);
        teb::put(out as u64, 32, count);
        teb::put(out as u64, 36, 8664u32); // PROCESSOR_AMD_X8664
        teb::put(out as u64, 40, 0x10000u32);
        teb::put(out as u64, 44, 6u16);
    }
}

/// The user address range GetSystemInfo reports.
const USER_VIRTUAL: u64 = 0x7FFF_FFFE_FFFF - 0x10000 + 1;

/// MEMORYSTATUSEX (64 bytes) from the kernel's memory counters. FerNT does
/// not page, so the commit limit is physical memory; address-space use is
/// not tracked, so all of the user range is reported available.
extern "win64" fn GlobalMemoryStatusEx(out: *mut u8) -> Bool {
    // SAFETY: the caller's structure; dwLength says how large it is.
    if out.is_null() || unsafe { teb::get::<u32>(out as u64, 0) } != 64 {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    let s = match os_sys::sysinfo() {
        Ok(s) => s,
        Err(e) => return fail(errno_to_win32(e), FALSE),
    };
    let load = ((s.total_memory - s.free_memory.min(s.total_memory)) * 100).checked_div(s.total_memory).unwrap_or(0);
    // SAFETY: as above.
    unsafe {
        let p = out as u64;
        teb::put(p, 4, load as u32);
        teb::put(p, 8, s.total_memory);
        teb::put(p, 16, s.free_memory);
        teb::put(p, 24, s.total_memory);
        teb::put(p, 32, s.free_memory);
        teb::put(p, 40, USER_VIRTUAL);
        teb::put(p, 48, USER_VIRTUAL);
        teb::put(p, 56, 0u64);
    }
    TRUE
}

/// MEMORYSTATUS (56 bytes): GlobalMemoryStatusEx's numbers in the older
/// layout.
extern "win64" fn GlobalMemoryStatus(out: *mut u8) {
    if out.is_null() {
        return;
    }
    let mut ex = [0u8; 64];
    ex[0] = 64;
    if GlobalMemoryStatusEx(ex.as_mut_ptr()) == FALSE {
        return;
    }
    // SAFETY: the caller's MEMORYSTATUS.
    unsafe {
        teb::put(out as u64, 0, 56u32);
        core::ptr::copy_nonoverlapping(ex.as_ptr().add(4), out.add(4), 4);
        core::ptr::copy_nonoverlapping(ex.as_ptr().add(8), out.add(8), 48);
    }
}

extern "win64" fn GetNativeSystemInfo(out: *mut u8) {
    GetSystemInfo(out)
}

// ---- time -------------------------------------------------------------------------

pub(crate) fn now_ns() -> u64 {
    os_sys::clock(fernt_abi::CLOCK_MONOTONIC).unwrap_or(0)
}

pub(crate) fn tick_ms() -> u32 {
    (now_ns() / 1_000_000) as u32
}

extern "win64" fn GetTickCount() -> u32 {
    tick_ms()
}

extern "win64" fn GetTickCount64() -> u64 {
    now_ns() / 1_000_000
}

extern "win64" fn QueryPerformanceCounter(out: *mut i64) -> Bool {
    if out.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY: the caller's out pointer.
    unsafe { *out = now_ns() as i64 };
    TRUE
}

extern "win64" fn QueryPerformanceFrequency(out: *mut i64) -> Bool {
    if out.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY: the caller's out pointer.
    unsafe { *out = 1_000_000_000 };
    TRUE
}

/// GetSystemTimes: the idle, kernel and user times in 100 ns units. FerNT's
/// kernel does not export system-wide CPU counters, so the idle time is the
/// uptime since boot minus the CPU samples of this process's threads, kernel
/// time is reported as the idle time (Windows' kernel time includes idle)
/// and user time is the CPU samples of this process. All three are real,
/// monotonically nondecreasing counters from the scheduler and clock.
extern "win64" fn GetSystemTimes(idle: *mut u64, kernel: *mut u64, user: *mut u64) -> Bool {
    static LAST_IDLE: AtomicU64 = AtomicU64::new(0);
    static LAST_USER: AtomicU64 = AtomicU64::new(0);
    if idle.is_null() || kernel.is_null() || user.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    let cpus = processor_count() as u64;
    let uptime_ms = now_ns() / 1_000_000 * cpus;
    let busy_ms: u64 = thread_list().iter().map(|&(tid, _)| os_sys::thread_times(tid as u64).unwrap_or(0)).sum();
    let busy = busy_ms.min(uptime_ms);
    let to_filetime = |ms: u64| ms.saturating_mul(10_000);
    let user_now = to_filetime(busy);
    let user_ft = LAST_USER.fetch_max(user_now, Ordering::Relaxed).max(user_now);
    let raw_idle = to_filetime(uptime_ms.saturating_sub(busy));
    let idle_ft = LAST_IDLE.fetch_max(raw_idle, Ordering::Relaxed).max(raw_idle);
    // SAFETY: the caller's out pointers.
    unsafe {
        *idle = idle_ft;
        *kernel = idle_ft;
        *user = user_ft;
    }
    TRUE
}

/// The process working set limits: FerNT never pages, so both are the
/// process's resident frame size.
fn working_set_bounds(h: u64) -> Result<u64, u32> {
    let pid = crate::process::handle_pid(h).ok_or(ERROR_INVALID_HANDLE)?;
    let info = os_sys::proc_info(pid).map_err(errno_to_win32)?;
    Ok(info.frames.saturating_mul(mem::PAGE as u64))
}

extern "win64" fn GetProcessWorkingSetSize(h: u64, min: *mut usize, max: *mut usize) -> Bool {
    if min.is_null() || max.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    match working_set_bounds(h) {
        Ok(bytes) => {
            // SAFETY: the caller's out pointers.
            unsafe {
                *min = bytes as usize;
                *max = bytes as usize;
            }
            TRUE
        }
        Err(e) => fail(e, FALSE),
    }
}

extern "win64" fn GetProcessWorkingSetSizeEx(h: u64, min: *mut usize, max: *mut usize, flags: *mut u32) -> Bool {
    if flags.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    if GetProcessWorkingSetSize(h, min, max) == FALSE {
        return FALSE;
    }
    // SAFETY: the caller's out pointer.
    unsafe { *flags = 0 };
    TRUE
}

extern "win64" fn SetProcessWorkingSetSize(h: u64, min: usize, max: usize) -> Bool {
    if working_set_bounds(h).is_err() {
        return fail(ERROR_INVALID_HANDLE, FALSE);
    }
    let trim = min == usize::MAX || max == usize::MAX;
    if !trim && min > max {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    // FerNT memory is always resident; changing the limits has no paging
    // effect, but a successful call is still the documented result.
    TRUE
}

extern "win64" fn SetProcessWorkingSetSizeEx(h: u64, min: usize, max: usize, flags: u32) -> Bool {
    if flags & !0x3 != 0 {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    SetProcessWorkingSetSize(h, min, max)
}

extern "win64" fn GetSystemTimeAsFileTime(out: *mut u64) {
    let ns = os_sys::clock(fernt_abi::CLOCK_REALTIME).unwrap_or(0) as i64;
    if !out.is_null() {
        // SAFETY: the caller's FILETIME.
        unsafe { core::ptr::write_unaligned(out, filetime(ns)) };
    }
}

extern "win64" fn GetSystemTimePreciseAsFileTime(out: *mut u64) {
    GetSystemTimeAsFileTime(out)
}

// ---- modules ------------------------------------------------------------------------

extern "win64" fn GetModuleHandleA(name: *const u8) -> u64 {
    // SAFETY: NULL or a NUL-terminated name.
    let n = unsafe { sa(name) };
    module_handle_or_trace(n)
}

extern "win64" fn GetModuleHandleW(name: *const u16) -> u64 {
    // SAFETY: as above.
    let n = unsafe { sw(name) };
    module_handle_or_trace(n)
}

/// A module that is not loaded is named under FAILTRACE: programs probe
/// for DLLs this way before choosing a path.
fn module_handle_or_trace(n: Option<String>) -> u64 {
    loader::get_module_handle(n.as_deref()).unwrap_or_else(|| {
        if TRACE.load(Ordering::Relaxed) {
            os_std::eprintln!("winrun: GetModuleHandle({}) found no module", n.as_deref().unwrap_or("NULL"));
        }
        fail(ERROR_MOD_NOT_FOUND, 0)
    })
}

pub(crate) extern "win64" fn GetModuleHandleExW(flags: u32, name: *const u16, out: *mut u64) -> Bool {
    const PIN: u32 = 1;
    const UNCHANGED_REFCOUNT: u32 = 2;
    const FROM_ADDRESS: u32 = 4;
    if out.is_null()
        || flags & !(PIN | UNCHANGED_REFCOUNT | FROM_ADDRESS) != 0
        || flags & PIN != 0 && flags & UNCHANGED_REFCOUNT != 0
    {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    let h = if flags & FROM_ADDRESS != 0 {
        match loader::module_from_address(name as u64) {
            Some(h) => h,
            None => {
                // SAFETY: the caller's out pointer.
                unsafe { *out = 0 };
                return fail(ERROR_MOD_NOT_FOUND, FALSE);
            }
        }
    } else {
        GetModuleHandleW(name)
    };
    if h != 0 && flags & UNCHANGED_REFCOUNT == 0 {
        loader::add_module_reference(h, flags & PIN != 0);
    }
    // SAFETY: the caller's out pointer.
    unsafe { *out = h };
    b(h != 0)
}

pub(crate) fn module_name(h: u64) -> Option<String> {
    let exe = with_process(|p| p.exe_path.clone());
    loader::module_file_name(if h == 0 { None } else { Some(h) }, &exe)
}

extern "win64" fn GetModuleFileNameA(h: u64, buf: *mut u8, size: u32) -> u32 {
    match module_name(h) {
        Some(n) => {
            let r = out_a(&n, buf, size);
            if r >= size {
                // Truncated: Windows copies what fits and reports the size.
                if size > 0 {
                    let k = (size - 1) as usize;
                    // SAFETY: the caller's buffer of `size` bytes.
                    unsafe {
                        core::ptr::copy_nonoverlapping(n.as_ptr(), buf, k);
                        *buf.add(k) = 0;
                    }
                }
                return fail(ERROR_INSUFFICIENT_BUFFER, size);
            }
            r
        }
        None => fail(ERROR_MOD_NOT_FOUND, 0),
    }
}

pub(crate) extern "win64" fn GetModuleFileNameW(h: u64, buf: *mut u16, size: u32) -> u32 {
    match module_name(h) {
        Some(n) => {
            let r = out_w(&n, buf, size);
            if r >= size {
                return fail(ERROR_INSUFFICIENT_BUFFER, size);
            }
            r
        }
        None => fail(ERROR_MOD_NOT_FOUND, 0),
    }
}

/// SetFileCompletionNotificationModes: FILE_SKIP_COMPLETION_PORT_ON_SUCCESS
/// (1) and FILE_SKIP_SET_EVENT_ON_HANDLE (2). Sockets honour the first (an
/// operation that completes in the call queues no packet); handles whose
/// I/O completes synchronously have no packets to skip.
extern "win64" fn SetFileCompletionNotificationModes(h: u64, flags: u8) -> Bool {
    if flags & !3 != 0 {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    if crate::ws2_32::is_socket(h) {
        // A mode once set stays set: a later call without it changes nothing.
        if flags & 1 != 0 {
            crate::ws2_32::set_skip_on_success(h);
        }
        return TRUE;
    }
    if objects::get(h).is_none() {
        return fail(ERROR_INVALID_HANDLE, FALSE);
    }
    TRUE
}

/// CompareObjectHandles: whether two handles name the same kernel object.
/// A pseudo-handle names this process or thread: a real handle to it is
/// the same object.
extern "win64" fn CompareObjectHandles(first: u64, second: u64) -> Bool {
    let me = |h: u64| -> Option<bool> {
        match h {
            objects::CURRENT_PROCESS => Some(true),
            objects::CURRENT_THREAD => Some(false),
            _ => None,
        }
    };
    let names_me = |pseudo: bool, h: u64| match objects::get(h) {
        Some(Object::Process(p)) if pseudo => p.pid == pid(),
        Some(Object::Thread(t)) if !pseudo => t.tid.load(Ordering::SeqCst) as u64 == teb::current_tid(),
        _ => false,
    };
    match (me(first), me(second)) {
        (Some(a), Some(c)) => b(a == c),
        (Some(a), None) => b(names_me(a, second)),
        (None, Some(c)) => b(names_me(c, first)),
        (None, None) => objects::same_object(first, second).map_or(FALSE, b),
    }
}

/// Failed lookups are reported (the first few): a missing function makes
/// delay-loading callers crash far from the cause.
static PROC_MISSES: AtomicU32 = AtomicU32::new(0);

extern "win64" fn GetProcAddress(h: u64, name: *const u8) -> u64 {
    let sym_name;
    let sym = if (name as u64) < 0x10000 {
        Symbol::Ordinal(name as u64 as u16)
    } else {
        // SAFETY: a NUL-terminated name.
        sym_name = match unsafe { sa(name) } {
            Some(s) => s,
            None => return fail(ERROR_INVALID_PARAMETER, 0),
        };
        Symbol::Name(&sym_name)
    };
    loader::get_proc_address(h, sym).unwrap_or_else(|e| {
        if crate::VERBOSE.load(Ordering::Relaxed) || PROC_MISSES.fetch_add(1, Ordering::Relaxed) < 32 {
            let module = loader::where_is(h).map_or_else(|| alloc::format!("{h:#x}"), |(m, _)| m);
            match sym {
                Symbol::Name(n) => os_std::eprintln!("winrun: GetProcAddress({module}, {n}) failed"),
                Symbol::Ordinal(o) => os_std::eprintln!("winrun: GetProcAddress({module}, #{o}) failed"),
            }
        }
        fail(e, 0)
    })
}

fn load_library(name: Option<String>) -> u64 {
    let Some(n) = name else { return fail(ERROR_INVALID_PARAMETER, 0) };
    loader::load_library(&n).unwrap_or_else(|e| fail(e, 0))
}

extern "win64" fn LoadLibraryA(name: *const u8) -> u64 {
    // SAFETY: a NUL-terminated name.
    load_library(unsafe { sa(name) })
}

extern "win64" fn LoadLibraryW(name: *const u16) -> u64 {
    // SAFETY: a NUL-terminated name.
    load_library(unsafe { sw(name) })
}

extern "win64" fn LoadLibraryExA(name: *const u8, _file: u64, _flags: u32) -> u64 {
    LoadLibraryA(name)
}

extern "win64" fn LoadLibraryExW(name: *const u16, _file: u64, _flags: u32) -> u64 {
    LoadLibraryW(name)
}

pub(crate) extern "win64" fn FreeLibrary(h: u64) -> Bool {
    loader::free_library(h).map_or_else(|e| fail(e, FALSE), |_| TRUE)
}

extern "win64" fn DisableThreadLibraryCalls(h: u64) -> Bool {
    loader::disable_thread_calls(h).map_or_else(|e| fail(e, FALSE), |_| TRUE)
}

// ---- strings and code pages ---------------------------------------------------------

extern "win64" fn lstrlenA(s: *const u8) -> i32 {
    // SAFETY: a NUL-terminated string (or NULL).
    unsafe { sa(s) }.map_or(0, |s| s.len() as i32)
}

extern "win64" fn lstrlenW(s: *const u16) -> i32 {
    // SAFETY: as above.
    unsafe { sw(s) }.map_or(0, |s| s.encode_utf16().count() as i32)
}

extern "win64" fn GetACP() -> u32 {
    65001
}

extern "win64" fn GetOEMCP() -> u32 {
    65001
}

/// CP_ACP / CP_OEMCP / CP_UTF8 are all UTF-8 on FerNT.
extern "win64" fn MultiByteToWideChar(cp: u32, _flags: u32, src: *const u8, len: i32, dst: *mut u16, cap: i32) -> i32 {
    if !matches!(cp, 0 | 1 | 65001) {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let bytes = if len < 0 {
        // SAFETY: NUL-terminated input; the terminator is converted too.
        let s = match unsafe { sa(src) } {
            Some(s) => s,
            None => return fail(ERROR_INVALID_PARAMETER, 0),
        };
        let mut v = s.into_bytes();
        v.push(0);
        v
    } else {
        // SAFETY: the caller's buffer of `len` bytes.
        unsafe { core::slice::from_raw_parts(src, len as usize) }.to_vec()
    };
    let text = String::from_utf8_lossy(&bytes);
    let units: Vec<u16> = text.encode_utf16().collect();
    if cap == 0 {
        return units.len() as i32;
    }
    if (cap as usize) < units.len() {
        return fail(ERROR_INSUFFICIENT_BUFFER, 0);
    }
    // SAFETY: the caller's buffer of `cap` units.
    unsafe { core::ptr::copy_nonoverlapping(units.as_ptr(), dst, units.len()) };
    units.len() as i32
}

extern "win64" fn WideCharToMultiByte(
    cp: u32,
    _flags: u32,
    src: *const u16,
    len: i32,
    dst: *mut u8,
    cap: i32,
    _def: *const u8,
    used_def: *mut Bool,
) -> i32 {
    if !matches!(cp, 0 | 1 | 65001) {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let units: Vec<u16> = if len < 0 {
        // SAFETY: NUL-terminated input; the terminator is converted too.
        match unsafe { sw(src) } {
            Some(s) => s.encode_utf16().chain(core::iter::once(0)).collect(),
            None => return fail(ERROR_INVALID_PARAMETER, 0),
        }
    } else {
        // SAFETY: the caller's buffer of `len` units.
        unsafe { core::slice::from_raw_parts(src, len as usize) }.to_vec()
    };
    let s: String = char::decode_utf16(units).map(|c| c.unwrap_or('\u{FFFD}')).collect();
    if !used_def.is_null() {
        // SAFETY: the caller's out pointer.
        unsafe { *used_def = FALSE };
    }
    if cap == 0 {
        return s.len() as i32;
    }
    if (cap as usize) < s.len() {
        return fail(ERROR_INSUFFICIENT_BUFFER, 0);
    }
    // SAFETY: the caller's buffer of `cap` bytes.
    unsafe { core::ptr::copy_nonoverlapping(s.as_ptr(), dst, s.len()) };
    s.len() as i32
}

// ---- version ------------------------------------------------------------------------

/// The Windows version the compatibility layer presents: 10.0.19041.
extern "win64" fn GetVersion() -> u32 {
    10 | (19041 << 16)
}

extern "win64" fn GetVersionExA(info: *mut u8) -> Bool {
    if info.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY: OSVERSIONINFOA starts with its size; the fields written lie
    // within the 148-byte structure.
    unsafe {
        let size: u32 = teb::get(info as u64, 0);
        if size < 148 {
            return fail(ERROR_INSUFFICIENT_BUFFER, FALSE);
        }
        teb::put(info as u64, 4, 10u32);
        teb::put(info as u64, 8, 0u32);
        teb::put(info as u64, 12, 19041u32);
        teb::put(info as u64, 16, 2u32);
    }
    TRUE
}

extern "win64" fn GetVersionExW(info: *mut u8) -> Bool {
    if info.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY: as above for the 276-byte OSVERSIONINFOW.
    unsafe {
        let size: u32 = teb::get(info as u64, 0);
        if size < 276 {
            return fail(ERROR_INSUFFICIENT_BUFFER, FALSE);
        }
        teb::put(info as u64, 4, 10u32);
        teb::put(info as u64, 8, 0u32);
        teb::put(info as u64, 12, 19041u32);
        teb::put(info as u64, 16, 2u32);
    }
    TRUE
}

// ---- extended CPU, topology, atom, SList and delay-load helpers -------------------------

const ERROR_SEM_TIMEOUT: u32 = 121;
const DBG_CONTINUE: u32 = 0x0001_0002;
const DBG_EXCEPTION_NOT_HANDLED: u32 = 0x8001_0001;

fn thread_tid_for_call(h: u64) -> Result<u32, u32> {
    if h == objects::CURRENT_THREAD {
        return Ok(teb::current_tid() as u32);
    }
    match objects::get(h) {
        Some(Object::Thread(t)) if !t.done.load(Ordering::SeqCst) => Ok(t.tid.load(Ordering::SeqCst)),
        Some(Object::Thread(_)) => Err(ERROR_ACCESS_DENIED),
        _ => Err(ERROR_INVALID_HANDLE),
    }
}

/// GROUP_AFFINITY { KAFFINITY Mask; WORD Group; WORD Reserved[3] }.
extern "win64" fn SetThreadGroupAffinity(h: u64, affinity: *const u8, previous: *mut u8) -> Bool {
    let tid = match thread_tid_for_call(h) {
        Ok(t) => t,
        Err(e) => return fail(e, FALSE),
    };
    if affinity.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    let (mask, group) = unsafe {
        (core::ptr::read_unaligned(affinity as *const u64), core::ptr::read_unaligned(affinity.add(8) as *const u16))
    };
    let active = processor_count();
    let active_mask = if active >= 64 { u64::MAX } else { (1u64 << active) - 1 };
    if group != 0 || mask == 0 || mask & !active_mask != 0 {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    let old = os_sys::thread_affinity(tid as u64, 0).unwrap_or(active_mask);
    if !previous.is_null() {
        unsafe {
            core::ptr::write_bytes(previous, 0, 16);
            core::ptr::write_unaligned(previous as *mut u64, old);
        }
    }
    match os_sys::thread_affinity(tid as u64, mask) {
        Ok(_) => TRUE,
        Err(e) => fail(errno_to_win32(e), FALSE),
    }
}

/// PROCESSOR_NUMBER { WORD Group; BYTE Number; BYTE Reserved }.
fn write_processor_number(out: *mut u8, number: u8) {
    if out.is_null() {
        return;
    }
    unsafe {
        core::ptr::write_bytes(out, 0, 4);
        core::ptr::write_unaligned(out.add(2), number);
    }
}

static IDEAL_PROCESSORS: Mutex<alloc::collections::BTreeMap<u32, u8>> = Mutex::new(alloc::collections::BTreeMap::new());

extern "win64" fn SetThreadIdealProcessorEx(h: u64, ideal: *const u8, previous: *mut u8) -> Bool {
    let tid = match thread_tid_for_call(h) {
        Ok(t) => t,
        Err(e) => return fail(e, FALSE),
    };
    if ideal.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    let (group, number) =
        unsafe { (core::ptr::read_unaligned(ideal as *const u16), core::ptr::read_unaligned(ideal.add(2))) };
    if group != 0 || number as u32 >= processor_count() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    let prev = IDEAL_PROCESSORS.lock().unwrap().insert(tid, number).unwrap_or(0);
    write_processor_number(previous, prev);
    TRUE
}

extern "win64" fn GetThreadIdealProcessorEx(h: u64, out: *mut u8) -> Bool {
    let tid = match thread_tid_for_call(h) {
        Ok(t) => t,
        Err(e) => return fail(e, FALSE),
    };
    if out.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    let number = IDEAL_PROCESSORS.lock().unwrap().get(&tid).copied().unwrap_or(0);
    write_processor_number(out, number);
    TRUE
}

/// All CPUs of this process are in processor group 0.
extern "win64" fn GetProcessGroupAffinity(h: u64, count: *mut u16, groups: *mut u16) -> Bool {
    if crate::process::handle_pid(h).is_none() {
        return fail(ERROR_INVALID_HANDLE, FALSE);
    }
    if count.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    let capacity = unsafe { *count } as usize;
    unsafe { *count = 1 };
    if capacity < 1 || groups.is_null() {
        return fail(ERROR_INSUFFICIENT_BUFFER, FALSE);
    }
    unsafe { *groups = 0 };
    TRUE
}

/// One NUMA node (node 0) holds every processor and all memory.
extern "win64" fn GetNumaProcessorNodeEx(processor: *const u8, node: *mut u16) -> Bool {
    if processor.is_null() || node.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    let (group, number) =
        unsafe { (core::ptr::read_unaligned(processor as *const u16), core::ptr::read_unaligned(processor.add(2))) };
    if group != 0 || number as u32 >= processor_count() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    unsafe { *node = 0 };
    TRUE
}

/// FerNT does not provide MEM_LARGE_PAGES, but the architecture's minimum
/// large-page size is the x64 2 MiB page size.
extern "win64" fn GetLargePageMinimum() -> usize {
    2 * 1024 * 1024
}

/// The scheduler tick is 15.625 ms (156250 in 100 ns units), and the system
/// uses that default increment without dynamic adjustment.
extern "win64" fn GetSystemTimeAdjustment(adjustment: *mut u32, increment: *mut u32, disabled: *mut Bool) -> Bool {
    if adjustment.is_null() || increment.is_null() || disabled.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    unsafe {
        *adjustment = 156_250;
        *increment = 156_250;
        *disabled = TRUE;
    }
    TRUE
}

/// XCR0 is the enabled-feature mask the kernel programs for this CPU; only
/// x87, SSE and AVX are enabled on FerNT.
fn enabled_xstate_features() -> u64 {
    let ecx = core::arch::x86_64::__cpuid(1).ecx;
    if ecx & (1 << 27) == 0 {
        return 0;
    }
    let (lo, hi): (u32, u32);
    // SAFETY: OSXSAVE is set, so XGETBV is available and reads XCR0.
    unsafe {
        core::arch::asm!(
            "xgetbv",
            in("ecx") 0u32,
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags)
        );
    }
    ((hi as u64) << 32) | lo as u64
}

extern "win64" fn GetEnabledXStateFeatures() -> u64 {
    enabled_xstate_features()
}

const CONTEXT_AMD64: u32 = 0x0010_0000;
const CONTEXT_XSTATE: u32 = 0x0010_0040;
const CONTEXT_FLOATING_POINT: u32 = 0x0010_0008;
const CONTEXT_FLAGS_OFFSET: u64 = 0x30;
const CONTEXT_SIZE: usize = 0x4d0;
const CONTEXT_EX_SIZE: usize = 0x20;
const XSAVE_HEADER_SIZE: usize = 0x40;
const XSTATE_FEATURE_AVX_OFFSET: usize = 0x40;
const XSTATE_FEATURE_AVX_SIZE: usize = 0x100;

fn xstate_area_len(enabled: u64) -> u32 {
    if enabled & (1 << 2) != 0 {
        (XSAVE_HEADER_SIZE + XSTATE_FEATURE_AVX_SIZE) as u32
    } else {
        XSAVE_HEADER_SIZE as u32
    }
}

/// Returns the XSAVE area (the XSAVE_AREA_HEADER onward, without the
/// 512-byte legacy region) and its length from a CONTEXT_EX context.
fn context_xstate_area(ctx: u64) -> Option<(u64, u32)> {
    let flags = unsafe { core::ptr::read_unaligned((ctx + CONTEXT_FLAGS_OFFSET) as *const u32) };
    if flags & CONTEXT_AMD64 == 0 || flags & CONTEXT_XSTATE != CONTEXT_XSTATE {
        return None;
    }
    let ext = ctx.checked_add(CONTEXT_SIZE as u64)?;
    let off = unsafe { core::ptr::read_unaligned((ext + 16) as *const i32) };
    let len = unsafe { core::ptr::read_unaligned((ext + 20) as *const u32) };
    if off < 0 || len < XSAVE_HEADER_SIZE as u32 {
        return None;
    }
    let xh = ext.checked_add(off as u64)?;
    Some((xh, len))
}

extern "win64" fn InitializeContext(buffer: *mut u8, flags: u32, context: *mut u64, length: *mut u32) -> Bool {
    const SUPPORTED: u32 = 0xd800_0000 | CONTEXT_AMD64 | 0x1f | 0x40;
    if flags & CONTEXT_AMD64 == 0 || flags & !SUPPORTED != 0 {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    if length.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    let enabled = enabled_xstate_features();
    let mut use_flags = flags;
    if use_flags & 0x40 != 0 && enabled == 0 {
        use_flags &= !0x40;
    }
    let has_xstate = use_flags & 0x40 != 0;
    let xlen = if has_xstate { xstate_area_len(enabled) } else { 0 };
    let needed = if has_xstate {
        (CONTEXT_SIZE + CONTEXT_EX_SIZE + 63) as u32 + xlen
    } else {
        (CONTEXT_SIZE + CONTEXT_EX_SIZE + 7) as u32
    };
    let original = unsafe { *length };
    unsafe { *length = needed };
    if buffer.is_null() || original < needed {
        return fail(ERROR_INSUFFICIENT_BUFFER, FALSE);
    }
    let buf = buffer as u64;
    let ctx = (buf + 15) & !15;
    let ext = ctx + CONTEXT_SIZE as u64;
    let xstate = (ext + CONTEXT_EX_SIZE as u64 + 63) & !63;
    let end = if has_xstate { xstate + xlen as u64 } else { ext + 24 };
    if end > buf + original as u64 {
        return fail(ERROR_INSUFFICIENT_BUFFER, FALSE);
    }
    // SAFETY: the caller supplied a buffer of at least needed bytes.
    unsafe {
        core::ptr::write_bytes(ctx as *mut u8, 0, CONTEXT_SIZE);
        core::ptr::write_unaligned((ctx + CONTEXT_FLAGS_OFFSET) as *mut u32, use_flags);
        let w32 = |off: usize, v: u32| core::ptr::write_unaligned((ext + off as u64) as *mut u32, v);
        let all_len = if has_xstate {
            (CONTEXT_SIZE + (xstate - ext) as usize + xlen as usize) as u32
        } else {
            (CONTEXT_SIZE + 24) as u32
        };
        w32(0, (-(CONTEXT_SIZE as i32)) as u32);
        w32(4, all_len);
        w32(8, (-(CONTEXT_SIZE as i32)) as u32);
        w32(12, CONTEXT_SIZE as u32);
        if has_xstate {
            w32(16, (xstate - ext) as u32);
            w32(20, xlen);
            core::ptr::write_bytes(xstate as *mut u8, 0, xlen as usize);
        } else {
            w32(16, 25);
            w32(20, 0);
        }
        if !context.is_null() {
            *context = ctx;
        }
    }
    TRUE
}

extern "win64" fn LocateXStateFeature(context: *mut u8, feature: u32, length: *mut u32) -> *mut u8 {
    if context.is_null() {
        return core::ptr::null_mut();
    }
    let ctx = context as u64;
    let flags = unsafe { core::ptr::read_unaligned((ctx + CONTEXT_FLAGS_OFFSET) as *const u32) };
    if flags & CONTEXT_AMD64 == 0 {
        return core::ptr::null_mut();
    }
    if feature < 2 {
        let base = ctx + 0x100;
        let (ptr, len) = if feature == 0 { (base, 0xa0u32) } else { (base + 0xa0, 0x100u32) };
        if !length.is_null() {
            unsafe { *length = len };
        }
        return ptr as *mut u8;
    }
    let Some((xh, xlen)) = context_xstate_area(ctx) else {
        return core::ptr::null_mut();
    };
    let enabled = enabled_xstate_features();
    if feature >= 64 || enabled & (1u64 << feature) == 0 {
        return core::ptr::null_mut();
    }
    if feature != 2 {
        return core::ptr::null_mut();
    }
    if XSTATE_FEATURE_AVX_OFFSET + XSTATE_FEATURE_AVX_SIZE > xlen as usize {
        return core::ptr::null_mut();
    }
    if !length.is_null() {
        unsafe { *length = XSTATE_FEATURE_AVX_SIZE as u32 };
    }
    (xh + XSTATE_FEATURE_AVX_OFFSET as u64) as *mut u8
}

extern "win64" fn SetXStateFeaturesMask(context: *mut u8, mask: u64) -> Bool {
    if context.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    let ctx = context as u64;
    let mut flags = unsafe { core::ptr::read_unaligned((ctx + CONTEXT_FLAGS_OFFSET) as *const u32) };
    if flags & CONTEXT_AMD64 == 0 {
        return fail(ERROR_NOT_SUPPORTED, FALSE);
    }
    if mask & 3 != 0 {
        flags |= 0x8;
        unsafe { core::ptr::write_unaligned((ctx + CONTEXT_FLAGS_OFFSET) as *mut u32, flags) };
    }
    if flags & CONTEXT_XSTATE != CONTEXT_XSTATE {
        return b(mask & !3 == 0);
    }
    let Some((xh, xlen)) = context_xstate_area(ctx) else { return FALSE };
    if xlen < XSAVE_HEADER_SIZE as u32 {
        return FALSE;
    }
    unsafe { core::ptr::write_unaligned(xh as *mut u64, mask & enabled_xstate_features() & !3) };
    TRUE
}

extern "win64" fn GetXStateFeaturesMask(context: *mut u8, mask: *mut u64) -> Bool {
    if context.is_null() || mask.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    let ctx = context as u64;
    let flags = unsafe { core::ptr::read_unaligned((ctx + CONTEXT_FLAGS_OFFSET) as *const u32) };
    if flags & CONTEXT_AMD64 == 0 {
        return fail(ERROR_NOT_SUPPORTED, FALSE);
    }
    let mut result = if flags & CONTEXT_FLOATING_POINT == CONTEXT_FLOATING_POINT { 3 } else { 0 };
    if flags & CONTEXT_XSTATE == CONTEXT_XSTATE {
        if let Some((xh, xlen)) = context_xstate_area(ctx) {
            if xlen >= XSAVE_HEADER_SIZE as u32 {
                let header = unsafe { core::ptr::read_unaligned(xh as *const u64) };
                result |= header & !3;
            }
        }
    }
    unsafe { *mask = result };
    TRUE
}

fn copy_context_range(dest: *mut u8, src: *const u8, from: usize, to: usize) {
    // SAFETY: both contexts are valid CONTEXT-sized buffers supplied by the caller.
    unsafe { core::ptr::copy_nonoverlapping(src.add(from), dest.add(from), to - from) };
}

extern "win64" fn CopyContext(dest: *mut u8, flags: u32, src: *const u8) -> Bool {
    if dest.is_null() || src.is_null() || flags & CONTEXT_AMD64 == 0 {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    let fields = flags & !CONTEXT_AMD64;
    if fields & 0x1 != 0 {
        copy_context_range(dest, src, 0x38, 0x48);
        copy_context_range(dest, src, 0x98, 0xa8);
        copy_context_range(dest, src, 0xf8, 0x100);
    }
    if fields & 0x2 != 0 {
        copy_context_range(dest, src, 0x78, 0xf8);
        copy_context_range(dest, src, 0x98, 0xa8);
    }
    if fields & 0x4 != 0 {
        copy_context_range(dest, src, 0x38, 0x44);
    }
    if fields & 0x8 != 0 {
        copy_context_range(dest, src, 0x34, 0x38);
        copy_context_range(dest, src, 0x100, 0x300);
        copy_context_range(dest, src, 0x300, 0x4a0);
    }
    if fields & 0x10 != 0 {
        copy_context_range(dest, src, 0x48, 0x78);
        copy_context_range(dest, src, 0x4a8, 0x4d0);
    }
    if flags & CONTEXT_XSTATE == CONTEXT_XSTATE {
        match (context_xstate_area(src as u64), context_xstate_area(dest as u64)) {
            (Some((sxh, slen)), Some((dxh, dlen))) => {
                let n = slen.min(dlen) as usize;
                // SAFETY: both validated XSAVE areas lie inside their contexts.
                unsafe { core::ptr::copy_nonoverlapping(sxh as *const u8, dxh as *mut u8, n) };
            }
            _ => return fail(ERROR_INVALID_PARAMETER, FALSE),
        }
    }
    TRUE
}

extern "win64" fn GetThreadIOPendingFlag(thread: u64, pending: *mut i32) -> Bool {
    if pending.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    if thread != 0 && crate::kernel32::thread_object(crate::kernel32::GetThreadId(thread) as u32).is_none() {
        return fail(ERROR_INVALID_HANDLE, FALSE);
    }
    // SAFETY: caller's BOOL out pointer.
    unsafe { *pending = 0 };
    TRUE
}

extern "win64" fn GetCurrentProcessorNumberEx(out: *mut u8) {
    if out.is_null() {
        return;
    }
    let cpu = os_sys::cpu_info().map_or(0, |(_, cpu)| cpu) as u8;
    // SAFETY: the caller's PROCESSOR_NUMBER (Group u16, Number u8, Reserved u8).
    unsafe {
        core::ptr::write_unaligned(out as *mut u16, 0);
        *out.add(2) = cpu;
        *out.add(3) = 0;
    }
}

// Lock-free SLIST operations (same x64 layout as rtl.rs): a header is two
// 64-bit words updated by one CMPXCHG16B.
//
// SAFETY: p is a 16-byte aligned SLIST_HEADER.
unsafe fn slist_cas16(p: *mut u64, old: [u64; 2], new: [u64; 2]) -> bool {
    let ok: u8;
    // SAFETY: the caller's header; RBX is saved around the instruction.
    unsafe {
        core::arch::asm!(
            "xchg r9, rbx",
            "lock cmpxchg16b [r8]",
            "sete r11b",
            "mov rbx, r9",
            in("r8") p,
            inout("r9") new[0] => _,
            out("r11b") ok,
            inout("rax") old[0] => _,
            inout("rdx") old[1] => _,
            in("rcx") new[1],
        );
    }
    ok != 0
}

unsafe fn slist_load16(p: *mut u64) -> [u64; 2] {
    // SAFETY: the header is readable; a torn read just fails the CAS.
    unsafe { [core::ptr::read_volatile(p), core::ptr::read_volatile(p.add(1))] }
}

extern "win64" fn InterlockedPushListSListEx(head: u64, list: u64, tail: u64, count: u32) -> u64 {
    if head == 0 || !head.is_multiple_of(16) {
        return 0;
    }
    let p = head as *mut u64;
    if count == 0 {
        return unsafe { slist_load16(p)[1] & !0xf };
    }
    if list == 0 || tail == 0 || !list.is_multiple_of(16) || !tail.is_multiple_of(16) {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    loop {
        let old = unsafe { slist_load16(p) };
        let first = old[1] & !0xf;
        // SAFETY: tail is a chain entry supplied by the caller.
        unsafe { core::ptr::write_volatile(tail as *mut u64, first) };
        let depth = (old[0] & 0xffff).wrapping_add(count as u64) & 0xffff;
        let seq = ((old[0] >> 16).wrapping_add(1)) & 0xffff_ffff_ffff;
        let new = [depth | seq << 16, (list & !0xf) | (old[1] & 0xf)];
        if unsafe { slist_cas16(p, old, new) } {
            return first;
        }
    }
}

// ---- global atom table ----------------------------------------------------------------

struct AtomEntry {
    text: String,
    refs: u32,
}

struct AtomTable {
    entries: alloc::collections::BTreeMap<u16, AtomEntry>,
    next: u16,
}

static ATOMS: Mutex<AtomTable> = Mutex::new(AtomTable { entries: alloc::collections::BTreeMap::new(), next: 0xc000 });

fn atom_integer(s: &str) -> Option<u16> {
    let digits = s.strip_prefix('#')?;
    if digits.is_empty() {
        return None;
    }
    let n: u32 = digits.parse().ok()?;
    (1..=0xbfff).contains(&n).then_some(n as u16)
}

fn atom_add(s: &str) -> Result<u16, u32> {
    if s.is_empty() || s.encode_utf16().count() > 255 {
        return Err(ERROR_INVALID_PARAMETER);
    }
    if s.starts_with('#') {
        return atom_integer(s).ok_or(ERROR_INVALID_PARAMETER);
    }
    let mut table = ATOMS.lock().unwrap();
    if let Some((&atom, _)) = table.entries.iter().find(|(_, e)| e.text.eq_ignore_ascii_case(s)) {
        if let Some(e) = table.entries.get_mut(&atom) {
            e.refs = e.refs.saturating_add(1);
        }
        return Ok(atom);
    }
    let start = table.next;
    let mut id = start;
    loop {
        if !table.entries.contains_key(&id) {
            table.entries.insert(id, AtomEntry { text: String::from(s), refs: 1 });
            table.next = if id == 0xffff { 0xc000 } else { id + 1 };
            return Ok(id);
        }
        id = if id == 0xffff { 0xc000 } else { id + 1 };
        if id == start {
            return Err(ERROR_NOT_ENOUGH_MEMORY);
        }
    }
}

fn atom_find(s: &str) -> Option<u16> {
    if s.starts_with('#') {
        return atom_integer(s);
    }
    let table = ATOMS.lock().unwrap();
    table.entries.iter().find(|(_, e)| e.text.eq_ignore_ascii_case(s)).map(|(&a, _)| a)
}

fn atom_text(atom: u16) -> Result<String, u32> {
    if atom < 0xc000 {
        return Err(ERROR_INVALID_HANDLE);
    }
    ATOMS.lock().unwrap().entries.get(&atom).map(|e| e.text.clone()).ok_or(ERROR_INVALID_HANDLE)
}

extern "win64" fn GlobalAddAtomW(s: *const u16) -> u16 {
    // SAFETY: the caller's NUL-terminated UTF-16 string.
    let Some(text) = (unsafe { sw(s) }) else { return fail(ERROR_INVALID_PARAMETER, 0) };
    match atom_add(&text) {
        Ok(a) => a,
        Err(e) => fail(e, 0),
    }
}

extern "win64" fn GlobalAddAtomA(s: *const u8) -> u16 {
    // SAFETY: the caller's NUL-terminated ANSI string.
    let Some(text) = (unsafe { sa(s) }) else { return fail(ERROR_INVALID_PARAMETER, 0) };
    match atom_add(&text) {
        Ok(a) => a,
        Err(e) => fail(e, 0),
    }
}

extern "win64" fn GlobalFindAtomW(s: *const u16) -> u16 {
    // SAFETY: the caller's NUL-terminated UTF-16 string.
    let Some(text) = (unsafe { sw(s) }) else { return fail(ERROR_INVALID_PARAMETER, 0) };
    atom_find(&text).unwrap_or_else(|| fail(ERROR_NOT_FOUND, 0))
}

extern "win64" fn GlobalFindAtomA(s: *const u8) -> u16 {
    // SAFETY: the caller's NUL-terminated ANSI string.
    let Some(text) = (unsafe { sa(s) }) else { return fail(ERROR_INVALID_PARAMETER, 0) };
    atom_find(&text).unwrap_or_else(|| fail(ERROR_NOT_FOUND, 0))
}

extern "win64" fn GlobalGetAtomNameW(atom: u16, buf: *mut u16, size: u32) -> u32 {
    let text = match atom_text(atom) {
        Ok(t) => t,
        Err(e) => return fail(e, 0),
    };
    let units: Vec<u16> = text.encode_utf16().collect();
    let need = units.len() as u32 + 1;
    if buf.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    if size < need {
        return fail(ERROR_MORE_DATA, need);
    }
    unsafe {
        core::ptr::copy_nonoverlapping(units.as_ptr(), buf, units.len());
        *buf.add(units.len()) = 0;
    }
    units.len() as u32
}

extern "win64" fn GlobalGetAtomNameA(atom: u16, buf: *mut u8, size: u32) -> u32 {
    let text = match atom_text(atom) {
        Ok(t) => t,
        Err(e) => return fail(e, 0),
    };
    let bytes = text.as_bytes();
    let need = bytes.len() as u32 + 1;
    if buf.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    if size < need {
        return fail(ERROR_MORE_DATA, need);
    }
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, bytes.len());
        *buf.add(bytes.len()) = 0;
    }
    bytes.len() as u32
}

/// Decrements a global string atom's reference count; always returns 0.
extern "win64" fn GlobalDeleteAtom(atom: u16) -> u16 {
    if atom < 0xc000 {
        teb::set_last_error(ERROR_SUCCESS);
        return 0;
    }
    let mut table = ATOMS.lock().unwrap();
    if let Some(entry) = table.entries.get_mut(&atom) {
        entry.refs = entry.refs.saturating_sub(1);
        if entry.refs == 0 {
            table.entries.remove(&atom);
        }
        teb::set_last_error(ERROR_SUCCESS);
    } else {
        teb::set_last_error(ERROR_INVALID_HANDLE);
    }
    0
}

// ---- debugging events -----------------------------------------------------------------

struct DebugState {
    pending: alloc::collections::BTreeMap<u32, u32>,
}

static DEBUG_STATE: Mutex<DebugState> = Mutex::new(DebugState { pending: alloc::collections::BTreeMap::new() });

/// FerNT exposes no Windows debug object, so no debug event can arrive.
/// A finite timeout sleeps and reports ERROR_SEM_TIMEOUT; an infinite wait
/// without a debug port fails at once with ERROR_INVALID_HANDLE.
extern "win64" fn WaitForDebugEvent(event: *mut u8, timeout_ms: u32) -> Bool {
    if event.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    if timeout_ms == u32::MAX {
        return fail(ERROR_INVALID_HANDLE, FALSE);
    }
    if timeout_ms > 0 {
        os_std::thread::sleep(core::time::Duration::from_millis(timeout_ms as u64));
    }
    let _ = DEBUG_STATE.lock().unwrap();
    fail(ERROR_SEM_TIMEOUT, FALSE)
}

extern "win64" fn ContinueDebugEvent(pid: u32, tid: u32, status: u32) -> Bool {
    if status != DBG_CONTINUE && status != DBG_EXCEPTION_NOT_HANDLED {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    let mut state = DEBUG_STATE.lock().unwrap();
    if state.pending.get(&tid).copied() == Some(pid) {
        state.pending.remove(&tid);
        TRUE
    } else {
        fail(ERROR_INVALID_PARAMETER, FALSE)
    }
}

// ---- fail-fast and printed-window function tables -------------------------------------

const STATUS_STACK_BUFFER_OVERRUN: u32 = 0xc000_0409;

/// Ends the process immediately, bypassing SEH and DLL detach, with the
/// exception record's code or STATUS_STACK_BUFFER_OVERRUN when none is given.
extern "win64" fn RaiseFailFastException(record: *const u8, _context: *const u8, flags: u32) -> ! {
    let code = if record.is_null() || crate::sysext::is_bad_read(record as u64, 4) {
        STATUS_STACK_BUFFER_OVERRUN
    } else {
        let c = unsafe { core::ptr::read_unaligned(record as *const u32) };
        if c == 0 {
            STATUS_STACK_BUFFER_OVERRUN
        } else {
            c
        }
    };
    if crate::VERBOSE.load(Ordering::Relaxed) || code != 0 {
        os_std::eprintln!("winrun: RaiseFailFastException({code:#x}, flags {flags:#x}) in thread {}", os_sys::gettid());
        crate::exceptions::trace_current();
    }
    os_std::process::exit(code as i32)
}

/// Registers a dynamic unwind callback for the range [base, base + length).
/// The two low bits of table must be set, as on Windows.
extern "win64" fn RtlInstallFunctionTableCallback(
    table: u64,
    base: u64,
    length: u32,
    callback: u64,
    context: u64,
    _out_of_process_dll: *const u16,
) -> u8 {
    crate::unwind::install_callback(table, base, length, callback, context) as u8
}

// ---- API-set query and delay-load helpers ---------------------------------------------

/// ApiSetQueryApiSetPresence: reports whether FerNT's API-set schema maps
/// the requested contract to a host DLL.
extern "win64" fn ApiSetQueryApiSetPresence(namespace: *const u8, present: *mut u8) -> Bool {
    if namespace.is_null() || present.is_null() {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    let narrow = crate::wow64::is_active();
    let len = unsafe { core::ptr::read_unaligned(namespace as *const u16) } as usize;
    let buf_off = if narrow { 4 } else { 8 };
    let buf = if narrow {
        unsafe { core::ptr::read_unaligned(namespace.add(buf_off) as *const u32) as u64 }
    } else {
        unsafe { core::ptr::read_unaligned(namespace.add(buf_off) as *const u64) }
    };
    if buf == 0 && len != 0 {
        return fail(ERROR_INVALID_PARAMETER, FALSE);
    }
    let mut units = Vec::with_capacity(len / 2);
    for i in 0..len / 2 {
        units.push(unsafe { core::ptr::read_unaligned((buf + (i * 2) as u64) as *const u16) });
    }
    let name: String = char::decode_utf16(units).map(|c| c.unwrap_or('\u{fffd}')).collect();
    let found = loader::api_set_present(&name);
    unsafe { *present = found as u8 };
    TRUE
}

#[repr(C)]
struct DelayLoadProc {
    import_by_name: u32,
    description: u64,
}

#[repr(C)]
struct DelayLoadInfo {
    cb: u32,
    pidd: u64,
    thunk_address: u64,
    sz_dll: u64,
    dlp: DelayLoadProc,
    hmod_cur: u64,
    pfn_cur: u64,
    last_error: u32,
}

fn delay_ptr_size() -> usize {
    if crate::wow64::is_active() {
        4
    } else {
        8
    }
}

fn delay_rd_ptr(addr: u64) -> u64 {
    if crate::wow64::is_active() {
        unsafe { core::ptr::read_unaligned(addr as *const u32) as u64 }
    } else {
        unsafe { core::ptr::read_unaligned(addr as *const u64) }
    }
}

fn delay_wr_ptr(addr: u64, value: u64) {
    if crate::wow64::is_active() {
        unsafe { core::ptr::write_unaligned(addr as *mut u32, value as u32) }
    } else {
        unsafe { core::ptr::write_unaligned(addr as *mut u64, value) }
    }
}

fn delay_rd32(addr: u64) -> u32 {
    unsafe { core::ptr::read_unaligned(addr as *const u32) }
}

fn delay_status(e: u32) -> u32 {
    match e {
        ERROR_MOD_NOT_FOUND => STATUS_DLL_NOT_FOUND,
        ERROR_PROC_NOT_FOUND => STATUS_ENTRYPOINT_NOT_FOUND,
        ERROR_NOT_ENOUGH_MEMORY => STATUS_NO_MEMORY,
        ERROR_INVALID_PARAMETER => STATUS_INVALID_PARAMETER,
        _ => STATUS_DLL_NOT_FOUND,
    }
}

#[allow(clippy::too_many_arguments)]
fn delay_failure(
    desc: u64,
    thunk: u64,
    dll: u64,
    by_name: bool,
    proc_desc: u64,
    hmod: u64,
    status: u32,
    dllhook: u64,
    syshook: u64,
    sys_name: *const u8,
    sys_proc: *const u8,
) -> u64 {
    let mut info = DelayLoadInfo {
        cb: core::mem::size_of::<DelayLoadInfo>() as u32,
        pidd: desc,
        thunk_address: thunk,
        sz_dll: dll,
        dlp: DelayLoadProc { import_by_name: by_name as u32, description: proc_desc },
        hmod_cur: hmod,
        pfn_cur: 0,
        last_error: status,
    };
    if dllhook != 0 {
        let hook: extern "win64" fn(u32, *mut u8) -> u64 = unsafe { core::mem::transmute(dllhook) };
        return hook(4, &mut info as *mut DelayLoadInfo as *mut u8);
    }
    let hook = if syshook != 0 { syshook } else { DelayLoadFailureHook as *const () as u64 };
    let f: extern "win64" fn(*const u8, *const u8) -> u64 = unsafe { core::mem::transmute(hook) };
    f(sys_name, sys_proc)
}

/// Default delay-load failure hook: raises ERROR_DELAY_LOAD_FAILED (0x505),
/// noncontinuable, with the DLL and procedure/ordinal as parameters.
extern "win64" fn DelayLoadFailureHook(dll: *const u8, function: *const u8) -> u64 {
    if crate::VERBOSE.load(Ordering::Relaxed) {
        let d = if dll.is_null() { String::new() } else { unsafe { sa(dll) }.unwrap_or_default() };
        if function as u64 >= 0x10000 {
            let p = unsafe { sa(function) }.unwrap_or_default();
            os_std::eprintln!("[delayload] failed {d}!{p}");
        } else {
            os_std::eprintln!("[delayload] failed {d}!#{}", function as u64);
        }
    }
    let args = [dll as u64, function as u64];
    unsafe { crate::exceptions::RaiseException(0x505, 1, 2, args.as_ptr()) };
    0
}

/// ResolveDelayLoadedAPI: loads the descriptor's DLL if needed, resolves
/// the IAT entry and updates it, or hands the failure to the DLL/system hook.
#[allow(clippy::too_many_arguments)]
extern "win64" fn ResolveDelayLoadedAPI(
    parent: u64,
    desc: *const u8,
    dllhook: u64,
    syshook: u64,
    thunk: *mut u8,
    flags: u32,
) -> u64 {
    if parent == 0 || desc.is_null() || thunk.is_null() || flags != 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let desc = desc as u64;
    if delay_rd32(desc) & 1 == 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let dll_rva = delay_rd32(desc + 4);
    let hmod_rva = delay_rd32(desc + 8);
    let iat_rva = delay_rd32(desc + 12);
    let int_rva = delay_rd32(desc + 16);
    if dll_rva == 0 || hmod_rva == 0 || iat_rva == 0 || int_rva == 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let dll_ptr = parent + dll_rva as u64;
    if crate::sysext::is_bad_read(dll_ptr, 1) {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let Some(dll_name) = (unsafe { sa(dll_ptr as *const u8) }) else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    let phmod = parent + hmod_rva as u64;
    let piat = parent + iat_rva as u64;
    let pint = parent + int_rva as u64;
    let addr = thunk as u64;
    let ptr = delay_ptr_size();
    if addr < piat || (addr - piat) % ptr as u64 != 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let id = (addr - piat) / ptr as u64;
    let int_entry_addr = pint + id * ptr as u64;
    let entry = delay_rd_ptr(int_entry_addr);
    let high = if ptr == 8 { 1u64 << 63 } else { 1u64 << 31 };
    let by_name = entry & high == 0;
    let (ordinal, proc_name_ptr, proc_name) = if by_name {
        let rva = entry as u32;
        if rva == 0 {
            return fail(ERROR_PROC_NOT_FOUND, 0);
        }
        let np = parent + rva as u64 + 2;
        if crate::sysext::is_bad_read(np, 1) {
            return fail(ERROR_INVALID_PARAMETER, 0);
        }
        let Some(s) = (unsafe { sa(np as *const u8) }) else {
            return fail(ERROR_INVALID_PARAMETER, 0);
        };
        (0u16, np, Some(s))
    } else {
        ((entry & 0xffff) as u16, 0u64, None)
    };
    let proc_desc = if by_name { proc_name_ptr } else { ordinal as u64 };
    let sys_proc = if by_name { proc_name_ptr as *const u8 } else { ordinal as u64 as *const u8 };
    let sys_name = dll_ptr as *const u8;

    let mut hmod = delay_rd_ptr(phmod);
    if hmod == 0 {
        match loader::load_library(&dll_name) {
            Ok(h) => {
                hmod = h;
                delay_wr_ptr(phmod, h);
            }
            Err(e) => {
                teb::set_last_error(e);
                return delay_failure(
                    desc,
                    addr,
                    dll_ptr,
                    by_name,
                    proc_desc,
                    0,
                    delay_status(e),
                    dllhook,
                    syshook,
                    sys_name,
                    sys_proc,
                );
            }
        }
    }
    let resolved = if let Some(ref name) = proc_name {
        loader::get_proc_address(hmod, Symbol::Name(name.as_str()))
    } else {
        loader::get_proc_address(hmod, Symbol::Ordinal(ordinal))
    };
    match resolved {
        Ok(fp) => {
            delay_wr_ptr(addr, fp);
            fp
        }
        Err(e) => {
            teb::set_last_error(e);
            delay_failure(
                desc,
                addr,
                dll_ptr,
                by_name,
                proc_desc,
                hmod,
                delay_status(e),
                dllhook,
                syshook,
                sys_name,
                sys_proc,
            )
        }
    }
}

pub fn exports() -> Vec<(&'static str, u64)> {
    let mut exports = export_table![
        GetLastError,
        SetLastError,
        IsDebuggerPresent,
        CheckRemoteDebuggerPresent,
        CompareObjectHandles,
        GetTempPath2W,
        SetFileCompletionNotificationModes,
        FreeConsole,
        GetConsoleDisplayMode,
        ClearCommError,
        EscapeCommFunction,
        GetCommModemStatus,
        PurgeComm,
        SetThreadPriorityBoost,
        GetThreadPriorityBoost,
        Wow64GetThreadContext,
        GetActiveProcessorCount,
        GetMaximumProcessorCount,
        GetActiveProcessorGroupCount,
        GetMaximumProcessorGroupCount,
        GetFirmwareType,
        DiscardVirtualMemory,
        PrefetchVirtualMemory,
        OutputDebugStringA,
        OutputDebugStringW,
        SetUnhandledExceptionFilter,
        RaiseException,
        GetStdHandle,
        SetStdHandle,
        GetConsoleMode,
        GetConsoleModeW,
        SetConsoleMode,
        SetConsoleModeW,
        GetConsoleCP,
        GetConsoleOutputCP,
        SetConsoleOutputCP,
        WriteConsoleA,
        WriteConsoleW,
        CreateFileA,
        CreateFileW,
        ReadFile,
        PeekNamedPipe,
        GetOverlappedResult,
        CancelIo,
        CancelIoEx,
        CancelSynchronousIo,
        DeviceIoControl,
        OpenEventA,
        OpenMutexW,
        OpenFileMappingW,
        OpenEventW,
        OpenFileMappingA,
        lstrcpyW,
        lstrcpyA,
        lstrcatA,
        lstrcpynA,
        lstrcmpW,
        GetPrivateProfileStringW,
        GetPrivateProfileIntW,
        GetPrivateProfileIntA,
        WritePrivateProfileStringW,
        lstrcmpiA,
        MulDiv,
        lstrcpynW,
        lstrcatW,
        lstrcmpiW,
        GlobalLock,
        GlobalUnlock,
        GlobalSize,
        GlobalReAlloc,
        HeapLock,
        HeapUnlock,
        HeapWalk,
        VirtualLock,
        VirtualUnlock,
        AllocConsole,
        GetConsoleScreenBufferInfo,
        GetConsoleScreenBufferInfoW,
        SetConsoleTextAttribute,
        GetCommState,
        SetCommState,
        SetCommTimeouts,
        CreatePipe,
        WriteFile,
        GetFileSize,
        GetFileSizeEx,
        SetFilePointer,
        SetFilePointerEx,
        SetEndOfFile,
        FlushFileBuffers,
        GetFileType,
        GetFileInformationByHandle,
        GetFileAttributesA,
        GetFileAttributesW,
        CreateDirectoryA,
        CreateDirectoryW,
        RemoveDirectoryA,
        RemoveDirectoryW,
        DeleteFileA,
        DeleteFileW,
        MoveFileA,
        MoveFileW,
        MoveFileExA,
        MoveFileExW,
        GetCurrentDirectoryA,
        GetCurrentDirectoryW,
        SetCurrentDirectoryA,
        SetCurrentDirectoryW,
        GetFullPathNameA,
        GetFullPathNameW,
        GetTempPathA,
        GetTempPathW,
        GetTempFileNameW,
        CloseHandle,
        DuplicateHandle,
        GetCurrentProcess,
        GetCurrentThread,
        GetCurrentProcessId,
        GetCurrentThreadId,
        ExitProcess,
        TerminateProcess,
        GetExitCodeProcess,
        CreateThread,
        ResumeThread,
        SuspendThread,
        ExitThread,
        GetExitCodeThread,
        GetThreadId,
        SetThreadDescription,
        GetThreadDescription,
        Sleep,
        SleepEx,
        SwitchToThread,
        GetCommandLineA,
        GetCommandLineW,
        GetStartupInfoA,
        GetStartupInfoW,
        GetEnvironmentVariableA,
        GetEnvironmentVariableW,
        SetEnvironmentVariableA,
        SetEnvironmentVariableW,
        GetEnvironmentStringsW,
        FreeEnvironmentStringsW,
        GetEnvironmentStrings,
        FreeEnvironmentStringsA,
        InitializeCriticalSection,
        InitializeCriticalSectionAndSpinCount,
        InitializeCriticalSectionEx,
        DeleteCriticalSection,
        InterlockedIncrement,
        InterlockedDecrement,
        InterlockedExchange,
        InterlockedExchangeAdd,
        InterlockedCompareExchange,
        InterlockedCompareExchange64,
        EnterCriticalSection,
        TryEnterCriticalSection,
        LeaveCriticalSection,
        InitializeSRWLock,
        AcquireSRWLockExclusive,
        ReleaseSRWLockExclusive,
        TryAcquireSRWLockExclusive,
        AcquireSRWLockShared,
        ReleaseSRWLockShared,
        TryAcquireSRWLockShared,
        CreateEventA,
        CreateEventW,
        CreateEventExW,
        SetEvent,
        ResetEvent,
        PulseEvent,
        CreateMutexA,
        CreateMutexW,
        ReleaseMutex,
        CreateSemaphoreA,
        OpenSemaphoreA,
        SetThreadPriority,
        FerNTThreadPriorityInfo,
        GetThreadPriority,
        CreateSemaphoreW,
        ReleaseSemaphore,
        WaitForSingleObject,
        WaitForSingleObjectEx,
        SignalObjectAndWait,
        WaitForMultipleObjects,
        WaitForMultipleObjectsEx,
        TlsAlloc,
        TlsFree,
        TlsGetValue,
        TlsSetValue,
        VirtualAlloc,
        VirtualFree,
        VirtualProtect,
        VirtualQuery,
        GetProcessHeap,
        HeapCreate,
        HeapDestroy,
        HeapAlloc,
        HeapFree,
        HeapSize,
        HeapValidate,
        HeapCompact,
        HeapReAlloc,
        LocalAlloc,
        LocalFree,
        GlobalAlloc,
        GlobalFree,
        GetSystemInfo,
        GlobalMemoryStatusEx,
        GlobalMemoryStatus,
        GetNativeSystemInfo,
        GetTickCount,
        GetTickCount64,
        QueryPerformanceCounter,
        QueryPerformanceFrequency,
        GetSystemTimeAsFileTime,
        GetSystemTimePreciseAsFileTime,
        GetModuleHandleA,
        GetModuleHandleW,
        GetModuleHandleExW,
        GetModuleFileNameA,
        GetModuleFileNameW,
        GetProcAddress,
        LoadLibraryA,
        LoadLibraryW,
        LoadLibraryExA,
        LoadLibraryExW,
        FreeLibrary,
        DisableThreadLibraryCalls,
        lstrlenA,
        lstrlenW,
        GetACP,
        GetOEMCP,
        MultiByteToWideChar,
        WideCharToMultiByte,
        GetVersion,
        GetVersionExA,
        GetVersionExW,
    ];
    exports.extend(export_table![
        SetConsoleCP,
        SetConsoleCursorPosition,
        GetConsoleCursorInfo,
        SetConsoleCursorInfo,
        GetLargestConsoleWindowSize,
        SetConsoleScreenBufferSize,
        SetConsoleWindowInfo,
        GetConsoleProcessList,
        SetConsoleTitleW,
        SetConsoleTitleA,
        GetConsoleTitleW,
        GetConsoleTitleA,
        GetConsoleOriginalTitleW,
        GetConsoleOriginalTitleA,
        GetConsoleWindow,
        FillConsoleOutputCharacterW,
        FillConsoleOutputCharacterA,
        FillConsoleOutputAttribute,
        WriteConsoleOutputCharacterW,
        WriteConsoleOutputCharacterA,
        GetOverlappedResultEx,
        VirtualAlloc2,
        VirtualAlloc2FromApp,
        VirtualAllocFromApp,
        VirtualProtectFromApp,
        GetWriteWatch,
        ResetWriteWatch,
        GlobalHandle,
        GlobalFlags,
        LocalFlags,
        LocalSize,
        LocalLock,
        LocalUnlock,
        LocalReAlloc,
        GetEnvironmentStringsA,
        SetEnvironmentStringsW,
        SetEnvironmentStringsA,
        GetTempPath2A,
        CreateEventExA,
        CreateMutexExW,
        CreateMutexExA,
        OpenSemaphoreW,
        CreateSemaphoreExA,
        GetSystemDEPPolicy,
        GetProcessDEPPolicy,
        SetProcessDEPPolicy,
        GetCurrentThreadStackLimits,
        GetSystemTimes,
        GetProcessWorkingSetSize,
        GetProcessWorkingSetSizeEx,
        SetProcessWorkingSetSize,
        SetProcessWorkingSetSizeEx,
        MoveFileWithProgressW,
        MoveFileWithProgressA,
        CreateDirectoryExW,
        CreateDirectoryExA,
        ReOpenFile,
        _lopen,
        _lcreat,
        _lread,
        _lwrite,
        _hread,
        _hwrite,
        _lclose,
        _llseek,
    ]);
    exports.extend(export_table![
        GetEnabledXStateFeatures,
        CopyContext,
        GetCurrentProcessorNumberEx,
        GetThreadIOPendingFlag,
        GetLargePageMinimum,
        GetNumaProcessorNodeEx,
        GetProcessGroupAffinity,
        GetSystemTimeAdjustment,
        GetThreadIdealProcessorEx,
        SetThreadGroupAffinity,
        SetThreadIdealProcessorEx,
        InitializeContext,
        LocateXStateFeature,
        SetXStateFeaturesMask,
        GetXStateFeaturesMask,
        InterlockedPushListSListEx,
        GlobalAddAtomW,
        GlobalAddAtomA,
        GlobalFindAtomW,
        GlobalFindAtomA,
        GlobalGetAtomNameW,
        GlobalGetAtomNameA,
        GlobalDeleteAtom,
        ContinueDebugEvent,
        WaitForDebugEvent,
        RaiseFailFastException,
        RtlInstallFunctionTableCallback,
        ApiSetQueryApiSetPresence,
        DelayLoadFailureHook,
        ResolveDelayLoadedAPI,
    ]);
    exports.extend(crate::volumes::exports());
    exports.extend(crate::synch::exports());
    exports.extend(crate::psapi::kernel_exports());
    exports.extend(crate::timers::exports());
    exports.extend(crate::exceptions::exports());
    exports.extend(crate::mapping::exports());
    exports.extend(crate::rtl::kernel32_exports());
    exports.extend(crate::unwind::kernel32_exports());
    exports.extend(crate::sysext::exports());
    exports.extend(crate::fls::exports());
    exports.extend(crate::fibers::exports());
    exports.extend(crate::files::exports());
    exports.extend(crate::locale::exports());
    exports.extend(crate::zone::exports());
    exports.extend(crate::nls::exports());
    exports.extend(crate::procinfo::exports());
    exports.extend(crate::pipes::exports());
    exports.push(("PathCchCanonicalize", crate::shlwapi::path_cch_canonicalize()));
    exports.extend(crate::threadpool::exports());
    exports.extend(crate::process::exports());
    exports.extend(crate::seh::ntdll_exports());
    exports.push(("OpenProcessToken", crate::tokens::OpenProcessToken as *const () as u64));
    exports.extend(crate::tokens::kernel32_exports());
    // The unsuffixed lstr* names are the ANSI ones in kernel32's table.
    for (name, f) in [
        ("lstrcpy", lstrcpyA as *const () as u64),
        ("lstrcat", lstrcatA as *const () as u64),
        ("lstrcmp", crate::clientapi::lstrcmpA as *const () as u64),
        ("lstrcpyn", lstrcpynA as *const () as u64),
        ("lstrlen", lstrlenA as *const () as u64),
    ] {
        exports.push((name, f));
    }
    exports
}
