// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Native PE32+ `whoami.exe` using `advapi32.dll` (`GetUserNameW`) and `kernel32.dll`.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use pe_rt::{exit, println};

#[cfg(target_os = "windows")]
#[link(name = "advapi32", kind = "raw-dylib")]
extern "system" {
    fn GetUserNameW(lpBuffer: *mut u16, pcbBuffer: *mut u32) -> i32;
}

#[cfg(target_os = "windows")]
#[link(name = "kernel32", kind = "raw-dylib")]
extern "system" {
    fn GetComputerNameW(lpBuffer: *mut u16, nSize: *mut u32) -> i32;
}

#[no_mangle]
pub extern "C" fn mainCRTStartup() -> ! {
    #[cfg(target_os = "windows")]
    unsafe {
        let mut host = [0u16; 128];
        let mut hlen = host.len() as u32;
        let comp = if GetComputerNameW(host.as_mut_ptr(), &mut hlen) != 0 && hlen > 0 {
            String::from_utf16_lossy(&host[..hlen as usize])
        } else {
            String::from("fernt")
        };
        let mut user = [0u16; 128];
        let mut ulen = user.len() as u32;
        let uname = if GetUserNameW(user.as_mut_ptr(), &mut ulen) != 0 && ulen > 1 {
            String::from_utf16_lossy(&user[..(ulen as usize - 1)])
        } else {
            String::from("user")
        };
        println!("{comp}\\{uname}");
    }
    exit(0);
}
