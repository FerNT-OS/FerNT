//! Runtime helpers outside the core startup module: sleep, system and
//! related legacy calls.

use super::*;
use alloc::string::String;

k32fn!(fn sleep = "Sleep"(ms: u32) -> ());

extern "win64" fn _sleep(ms: u32) {
    sleep(ms);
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
    ]
}
