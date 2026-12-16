// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Native FerNT Service Control CLI (`sc.exe`).

#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use pe_rt::{env, eprintln, exit, println, utf16_nul};

#[repr(C)]
#[derive(Default)]
struct ServiceStatusProcess {
    service_type: u32,
    current_state: u32,
    controls_accepted: u32,
    win32_exit_code: u32,
    service_specific_exit_code: u32,
    check_point: u32,
    wait_hint: u32,
    process_id: u32,
    service_flags: u32,
}

#[repr(C)]
struct EnumServiceStatusProcessW {
    service_name: *const u16,
    display_name: *const u16,
    status: ServiceStatusProcess,
}

#[cfg(target_os = "windows")]
#[link(name = "advapi32", kind = "raw-dylib")]
extern "system" {
    fn OpenSCManagerW(lpMachineName: *const u16, lpDatabaseName: *const u16, dwDesiredAccess: u32) -> usize;
    fn OpenServiceW(hSCManager: usize, lpServiceName: *const u16, dwDesiredAccess: u32) -> usize;
    fn CreateServiceW(
        hSCManager: usize,
        lpServiceName: *const u16,
        lpDisplayName: *const u16,
        dwDesiredAccess: u32,
        dwServiceType: u32,
        dwStartType: u32,
        dwErrorControl: u32,
        lpBinaryPathName: *const u16,
        lpLoadOrderGroup: *const u16,
        lpdwTagId: *mut u32,
        lpDependencies: *const u16,
        lpServiceStartName: *const u16,
        lpPassword: *const u16,
    ) -> usize;
    fn DeleteService(hService: usize) -> i32;
    fn StartServiceW(hService: usize, dwNumServiceArgs: u32, lpServiceArgVectors: *const *const u16) -> i32;
    fn ControlService(hService: usize, dwControl: u32, lpServiceStatus: *mut ServiceStatusProcess) -> i32;
    fn QueryServiceStatusEx(
        hService: usize,
        infoLevel: u32,
        lpBuffer: *mut u8,
        cbBufSize: u32,
        pcbBytesNeeded: *mut u32,
    ) -> i32;
    fn ChangeServiceConfigW(
        hService: usize,
        dwServiceType: u32,
        dwStartType: u32,
        dwErrorControl: u32,
        lpBinaryPathName: *const u16,
        lpLoadOrderGroup: *const u16,
        lpdwTagId: *mut u32,
        lpDependencies: *const u16,
        lpServiceStartName: *const u16,
        lpPassword: *const u16,
        lpDisplayName: *const u16,
    ) -> i32;
    fn EnumServicesStatusExW(
        hSCManager: usize,
        infoLevel: u32,
        dwServiceType: u32,
        dwServiceState: u32,
        lpServices: *mut u8,
        cbBufSize: u32,
        pcbBytesNeeded: *mut u32,
        lpServicesReturned: *mut u32,
        lpResumeHandle: *mut u32,
        pszGroupName: *const u16,
    ) -> i32;
    fn CloseServiceHandle(hSCObject: usize) -> i32;
}

fn state_name(s: u32) -> &'static str {
    match s {
        1 => "STOPPED",
        2 => "START_PENDING",
        3 => "STOP_PENDING",
        4 => "RUNNING",
        5 => "CONTINUE_PENDING",
        6 => "PAUSE_PENDING",
        7 => "PAUSED",
        _ => "UNKNOWN",
    }
}

#[cfg(target_os = "windows")]
unsafe fn wide_to_string(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0;
    while unsafe { *p.add(len) } != 0 {
        len += 1;
    }
    String::from_utf16_lossy(unsafe { core::slice::from_raw_parts(p, len) })
}

#[no_mangle]
pub extern "C" fn mainCRTStartup() -> ! {
    let args = env::args();
    let Some(cmd) = args.get(1).map(|s| s.as_str()) else {
        println!("USAGE: sc <query|queryex|start|stop|create|config|delete> [service] [options]");
        exit(0);
    };
    #[cfg(target_os = "windows")]
    unsafe {
        let scm = OpenSCManagerW(core::ptr::null(), core::ptr::null(), 0x000F_003F);
        if scm == 0 {
            eprintln!("sc: OpenSCManagerW failed");
            exit(1);
        }
        let code = match cmd {
            "query" | "queryex" => {
                if let Some(name) = args.get(2) {
                    let w = utf16_nul(name);
                    let svc = OpenServiceW(scm, w.as_ptr(), 0x000F_01FF);
                    if svc == 0 {
                        eprintln!("sc: service '{name}' does not exist");
                        1
                    } else {
                        let mut st = ServiceStatusProcess::default();
                        let mut needed = 0u32;
                        if QueryServiceStatusEx(
                            svc,
                            0,
                            &mut st as *mut _ as *mut u8,
                            core::mem::size_of::<ServiceStatusProcess>() as u32,
                            &mut needed,
                        ) != 0
                        {
                            println!(
                                "SERVICE_NAME: {name}\n  STATE: {} ({})\n  PID: {}",
                                st.current_state,
                                state_name(st.current_state),
                                st.process_id
                            );
                        }
                        CloseServiceHandle(svc);
                        0
                    }
                } else {
                    let mut buf = alloc::vec![0u8; 8192];
                    let mut needed = 0u32;
                    let mut count = 0u32;
                    if EnumServicesStatusExW(
                        scm,
                        0,
                        0x30,
                        3,
                        buf.as_mut_ptr(),
                        buf.len() as u32,
                        &mut needed,
                        &mut count,
                        core::ptr::null_mut(),
                        core::ptr::null(),
                    ) != 0
                    {
                        let entries = core::slice::from_raw_parts(
                            buf.as_ptr() as *const EnumServiceStatusProcessW,
                            count as usize,
                        );
                        for e in entries {
                            let sname = wide_to_string(e.service_name);
                            let dname = wide_to_string(e.display_name);
                            println!(
                                "SERVICE_NAME: {sname} ({dname}) -> {} (PID {})",
                                state_name(e.status.current_state),
                                e.status.process_id
                            );
                        }
                    }
                    0
                }
            }
            "start" => {
                let Some(name) = args.get(2) else {
                    eprintln!("sc: missing service name");
                    exit(2);
                };
                let w = utf16_nul(name);
                let svc = OpenServiceW(scm, w.as_ptr(), 0x000F_01FF);
                if svc == 0 || StartServiceW(svc, 0, core::ptr::null()) == 0 {
                    eprintln!("sc: failed to start '{name}'");
                    if svc != 0 {
                        CloseServiceHandle(svc);
                    }
                    1
                } else {
                    println!("sc: started '{name}'");
                    CloseServiceHandle(svc);
                    0
                }
            }
            "stop" => {
                let Some(name) = args.get(2) else {
                    eprintln!("sc: missing service name");
                    exit(2);
                };
                let w = utf16_nul(name);
                let svc = OpenServiceW(scm, w.as_ptr(), 0x000F_01FF);
                let mut st = ServiceStatusProcess::default();
                if svc == 0 || ControlService(svc, 1, &mut st) == 0 {
                    eprintln!("sc: failed to stop '{name}'");
                    if svc != 0 {
                        CloseServiceHandle(svc);
                    }
                    1
                } else {
                    println!("sc: stopped '{name}'");
                    CloseServiceHandle(svc);
                    0
                }
            }
            "create" => {
                let Some(name) = args.get(2) else {
                    eprintln!("sc: missing service name");
                    exit(2);
                };
                let bin = args
                    .iter()
                    .position(|a| a.eq_ignore_ascii_case("binPath="))
                    .and_then(|i| args.get(i + 1))
                    .map(|s| s.as_str())
                    .unwrap_or("");
                let wn = utf16_nul(name);
                let wb = utf16_nul(bin);
                let svc = CreateServiceW(
                    scm,
                    wn.as_ptr(),
                    wn.as_ptr(),
                    0x000F_01FF,
                    0x10,
                    3,
                    1,
                    wb.as_ptr(),
                    core::ptr::null(),
                    core::ptr::null_mut(),
                    core::ptr::null(),
                    core::ptr::null(),
                    core::ptr::null(),
                );
                if svc == 0 {
                    eprintln!("sc: CreateServiceW failed for '{name}'");
                    1
                } else {
                    println!("sc: created '{name}'");
                    CloseServiceHandle(svc);
                    0
                }
            }
            "config" => {
                let Some(name) = args.get(2) else {
                    eprintln!("sc: missing service name");
                    exit(2);
                };
                let start_type = args
                    .iter()
                    .position(|a| a.eq_ignore_ascii_case("start="))
                    .and_then(|i| args.get(i + 1))
                    .map(|s| match s.to_ascii_lowercase().as_str() {
                        "auto" => 2,
                        "demand" => 3,
                        "disabled" => 4,
                        _ => 3,
                    })
                    .unwrap_or(0xFFFF_FFFF);
                let wn = utf16_nul(name);
                let svc = OpenServiceW(scm, wn.as_ptr(), 0x000F_01FF);
                if svc == 0
                    || ChangeServiceConfigW(
                        svc,
                        0xFFFF_FFFF,
                        start_type,
                        0xFFFF_FFFF,
                        core::ptr::null(),
                        core::ptr::null(),
                        core::ptr::null_mut(),
                        core::ptr::null(),
                        core::ptr::null(),
                        core::ptr::null(),
                        core::ptr::null(),
                    ) == 0
                {
                    eprintln!("sc: config failed for '{name}'");
                    if svc != 0 {
                        CloseServiceHandle(svc);
                    }
                    1
                } else {
                    println!("sc: configured '{name}'");
                    CloseServiceHandle(svc);
                    0
                }
            }
            "delete" => {
                let Some(name) = args.get(2) else {
                    eprintln!("sc: missing service name");
                    exit(2);
                };
                let wn = utf16_nul(name);
                let svc = OpenServiceW(scm, wn.as_ptr(), 0x000F_01FF);
                if svc == 0 || DeleteService(svc) == 0 {
                    eprintln!("sc: delete failed for '{name}'");
                    if svc != 0 {
                        CloseServiceHandle(svc);
                    }
                    1
                } else {
                    println!("sc: deleted '{name}'");
                    CloseServiceHandle(svc);
                    0
                }
            }
            _ => {
                eprintln!("sc: unknown command '{cmd}'");
                2
            }
        };
        CloseServiceHandle(scm);
        exit(code);
    }
    #[cfg(not(target_os = "windows"))]
    exit(0);
}
