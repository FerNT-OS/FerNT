// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Native PE32+ Task Manager & ACPI Power CLI/Monitor (`taskmgr.exe`).

#![no_std]
#![no_main]

use pe_rt::{env, eprintln, exit, println};

#[repr(C)]
#[derive(Default)]
struct SystemPowerStatus {
    ac_line_status: u8,
    battery_flag: u8,
    battery_life_percent: u8,
    system_status_flag: u8,
    battery_life_time: u32,
    battery_full_life_time: u32,
}

#[cfg(target_os = "windows")]
#[link(name = "kernel32", kind = "raw-dylib")]
extern "system" {
    fn GetSystemPowerStatus(lpSystemPowerStatus: *mut SystemPowerStatus) -> i32;
    fn OpenProcess(dwDesiredAccess: u32, bInheritHandle: i32, dwProcessId: u32) -> isize;
    fn TerminateProcess(hProcess: isize, uExitCode: u32) -> i32;
    fn CloseHandle(hObject: isize) -> i32;
}

#[cfg(target_os = "windows")]
#[link(name = "psapi", kind = "raw-dylib")]
extern "system" {
    fn EnumProcesses(lpidProcess: *mut u32, cb: u32, lpcbNeeded: *mut u32) -> i32;
}

fn parse_u32(s: &str) -> Option<u32> {
    let mut n = 0u32;
    if s.is_empty() {
        return None;
    }
    for b in s.bytes() {
        if !b.is_ascii_digit() {
            return None;
        }
        n = n.checked_mul(10)?.checked_add((b - b'0') as u32)?;
    }
    Some(n)
}

#[no_mangle]
pub extern "C" fn mainCRTStartup() -> ! {
    let args = env::args();
    if args.get(1).is_some_and(|a| a == "--kill") {
        let Some(pid) = args.get(2).and_then(|s| parse_u32(s)) else {
            eprintln!("taskmgr: usage: taskmgr.exe --kill <pid>");
            exit(2);
        };
        #[cfg(target_os = "windows")]
        unsafe {
            let h = OpenProcess(0x0001, 0, pid);
            if h == 0 {
                eprintln!("taskmgr: cannot open pid {pid}");
                exit(1);
            }
            let ok = TerminateProcess(h, 1) != 0;
            CloseHandle(h);
            if !ok {
                eprintln!("taskmgr: TerminateProcess failed for pid {pid}");
                exit(1);
            }
        }
        println!("taskmgr: terminated pid {pid}");
        exit(0);
    }

    let mut pwr = SystemPowerStatus::default();
    #[cfg(target_os = "windows")]
    unsafe {
        GetSystemPowerStatus(&mut pwr);
    }
    let ac = match pwr.ac_line_status {
        1 => "AC",
        0 => "Battery",
        _ => "Unknown",
    };
    println!("FerNT Task Manager | Power: {} ({}%)", ac, pwr.battery_life_percent);

    let mut pids = [0u32; 256];
    let mut needed = 0u32;
    #[cfg(target_os = "windows")]
    unsafe {
        if EnumProcesses(pids.as_mut_ptr(), (pids.len() * 4) as u32, &mut needed) != 0 {
            let count = (needed as usize / 4).min(pids.len());
            println!("Active processes: {count}");
            for &pid in &pids[..count] {
                println!("  PID {pid}");
            }
        }
    }
    exit(0);
}
