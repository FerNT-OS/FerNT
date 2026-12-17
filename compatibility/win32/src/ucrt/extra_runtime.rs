//! Runtime helpers outside the core startup module: sleep, system and
//! related legacy calls.

use super::*;
use alloc::string::String;

k32fn!(fn sleep = "Sleep"(ms: u32) -> ());
k32fn!(fn load_library = "LoadLibraryA"(name: *const u8) -> u64);
k32fn!(fn free_library = "FreeLibrary"(h: u64) -> i32);
k32fn!(fn get_proc_address = "GetProcAddress"(h: u64, name: *const u8) -> u64);

extern "win64" fn _sleep(ms: u32) {
    sleep(ms);
}

/// _beep: a tone of the requested frequency and duration on the sound card.
/// Frequencies outside the PC speaker range and zero durations are silent,
/// as on Windows.
extern "win64" fn _beep(freq: u32, duration: u32) {
    if (37..=32767).contains(&freq) && duration > 0 {
        crate::winmm::play_tone(freq, duration);
    }
}

/// _loaddll: LoadLibraryA for the obsolete CRT loader API.
extern "win64" fn _loaddll(name: *const u8) -> i64 {
    validate!(!name.is_null(), EINVAL, 0);
    load_library(name) as i64
}

/// _unloaddll: FreeLibrary for the obsolete CRT loader API.
extern "win64" fn _unloaddll(handle: i64) -> i32 {
    if handle == 0 {
        return 0;
    }
    free_library(handle as u64)
}

/// _getdllprocaddr: GetProcAddress by name, or by ordinal when no name is
/// given (the ordinal goes in the low word of the name argument).
extern "win64" fn _getdllprocaddr(handle: i64, name: *const u8, ordinal: i64) -> u64 {
    if handle == 0 {
        return 0;
    }
    let arg = if name.is_null() { (ordinal as u64 & 0xffff) as usize as *const u8 } else { name };
    get_proc_address(handle as u64, arg)
}

fn run_command(cmd: &[u16]) -> i32 {
    let mut line: Vec<u16> = String::from("cmd.exe /c ").encode_utf16().collect();
    line.extend_from_slice(cmd);
    line.push(0);
    let mut startup = [0u64; 13];
    startup[0] = 104;
    let mut info = [0u64; 4];
    let ok = crate::process::CreateProcessW(
        core::ptr::null(),
        line.as_mut_ptr(),
        0,
        0,
        0,
        0,
        0,
        core::ptr::null(),
        startup.as_ptr() as *const u8,
        info.as_mut_ptr(),
    );
    if ok == 0 {
        dosmaperr(get_last_error());
        return -1;
    }
    let (process, thread) = (info[0], info[1]);
    crate::objects::close(thread);
    crate::kernel32::WaitForSingleObject(process, u32::MAX);
    let mut code = 0u32;
    let got = crate::kernel32::GetExitCodeProcess(process, &mut code);
    crate::objects::close(process);
    if got == 0 {
        dosmaperr(get_last_error());
        return -1;
    }
    code as i32
}

extern "win64" fn _wsystem(cmd: *const u16) -> i32 {
    if cmd.is_null() {
        return 1;
    }
    // SAFETY: NUL-terminated command line.
    let text = unsafe { wstr(cmd) };
    if text.is_empty() {
        return 0;
    }
    run_command(text)
}

extern "win64" fn system(cmd: *const u8) -> i32 {
    if cmd.is_null() {
        return 1;
    }
    // SAFETY: NUL-terminated command line.
    let bytes = unsafe { cstr(cmd) };
    if bytes.is_empty() {
        return 0;
    }
    let wide: Vec<u16> = String::from_utf8_lossy(bytes).encode_utf16().collect();
    run_command(&wide)
}

pub fn exports() -> Vec<(&'static str, u64)> {
    alloc::vec![
        ("_sleep", _sleep as *const () as u64),
        ("system", system as *const () as u64),
        ("_wsystem", _wsystem as *const () as u64),
        ("_beep", _beep as *const () as u64),
        ("_loaddll", _loaddll as *const () as u64),
        ("_unloaddll", _unloaddll as *const () as u64),
        ("_getdllprocaddr", _getdllprocaddr as *const () as u64),
    ]
}
