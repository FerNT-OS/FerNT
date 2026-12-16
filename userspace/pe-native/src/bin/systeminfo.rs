// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Native PE32+ `systeminfo.exe` using `kernel32.dll`.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use pe_rt::{exit, println};

#[repr(C)]
#[derive(Default)]
struct SystemInfo {
    arch: u16,
    reserved: u16,
    page_size: u32,
    min_app_addr: usize,
    max_app_addr: usize,
    active_proc_mask: usize,
    number_of_processors: u32,
    processor_type: u32,
    alloc_granularity: u32,
    processor_level: u16,
    processor_revision: u16,
}

#[repr(C)]
struct MemoryStatusEx {
    dw_length: u32,
    dw_memory_load: u32,
    ull_total_phys: u64,
    ull_avail_phys: u64,
    ull_total_page_file: u64,
    ull_avail_page_file: u64,
    ull_total_virtual: u64,
    ull_avail_virtual: u64,
    ull_avail_ext_virtual: u64,
}

#[repr(C)]
struct OsVersionInfoW {
    dw_os_version_info_size: u32,
    dw_major_version: u32,
    dw_minor_version: u32,
    dw_build_number: u32,
    dw_platform_id: u32,
    sz_csd_version: [u16; 128],
}

#[cfg(target_os = "windows")]
#[link(name = "kernel32", kind = "raw-dylib")]
extern "system" {
    fn GetComputerNameW(lpBuffer: *mut u16, nSize: *mut u32) -> i32;
    fn GetSystemInfo(lpSystemInfo: *mut SystemInfo);
    fn GlobalMemoryStatusEx(lpBuffer: *mut MemoryStatusEx) -> i32;
    fn GetVersionExW(lpVersionInformation: *mut OsVersionInfoW) -> i32;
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
        let mut si = SystemInfo::default();
        GetSystemInfo(&mut si);
        let mut mem = MemoryStatusEx {
            dw_length: core::mem::size_of::<MemoryStatusEx>() as u32,
            dw_memory_load: 0,
            ull_total_phys: 0,
            ull_avail_phys: 0,
            ull_total_page_file: 0,
            ull_avail_page_file: 0,
            ull_total_virtual: 0,
            ull_avail_virtual: 0,
            ull_avail_ext_virtual: 0,
        };
        GlobalMemoryStatusEx(&mut mem);
        let mut ver = OsVersionInfoW {
            dw_os_version_info_size: core::mem::size_of::<OsVersionInfoW>() as u32,
            dw_major_version: 0,
            dw_minor_version: 0,
            dw_build_number: 0,
            dw_platform_id: 0,
            sz_csd_version: [0; 128],
        };
        GetVersionExW(&mut ver);
        println!("Host Name:                 {comp}");
        println!(
            "OS Name:                   FerNT (NT {}.{} Build {})",
            ver.dw_major_version, ver.dw_minor_version, ver.dw_build_number
        );
        println!("System Type:               x64-based PC");
        println!("Processor(s):              {} logical processor(s)", si.number_of_processors);
        println!("Total Physical Memory:     {} MiB", mem.ull_total_phys >> 20);
        println!("Available Physical Memory: {} MiB", mem.ull_avail_phys >> 20);
    }
    exit(0);
}
