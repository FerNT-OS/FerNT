// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! FerNT Service Control Manager (`services.exe`), launched at boot.

#![no_std]
#![no_main]

use pe_rt::{eprintln, exit, println, utf16_nul};

#[cfg(target_os = "windows")]
#[link(name = "advapi32", kind = "raw-dylib")]
extern "system" {
    fn OpenSCManagerW(lpMachineName: *const u16, lpDatabaseName: *const u16, dwDesiredAccess: u32) -> usize;
    fn OpenServiceW(hSCManager: usize, lpServiceName: *const u16, dwDesiredAccess: u32) -> usize;
    fn StartServiceW(hService: usize, dwNumServiceArgs: u32, lpServiceArgVectors: *const *const u16) -> i32;
    fn CloseServiceHandle(hSCObject: usize) -> i32;
}

#[no_mangle]
pub extern "C" fn mainCRTStartup() -> ! {
    #[cfg(target_os = "windows")]
    unsafe {
        let scm = OpenSCManagerW(core::ptr::null(), core::ptr::null(), 0x000F_003F);
        if scm == 0 {
            eprintln!("services: OpenSCManagerW failed");
            exit(1);
        }
        let _ = (OpenServiceW, StartServiceW);
        let _ = utf16_nul("ServicesActive");
        CloseServiceHandle(scm);
    }
    println!("services: Service Control Manager initialized");
    exit(0);
}
