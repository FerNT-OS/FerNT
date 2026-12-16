// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Native PE32+ `ls.exe` using `kernel32.dll` (`FindFirstFileW` / `FindNextFileW`).

#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use pe_rt::{env, eprintln, exit, println, utf16_nul};

#[repr(C)]
struct Win32FindDataW {
    file_attributes: u32,
    creation_time: [u32; 2],
    last_access_time: [u32; 2],
    last_write_time: [u32; 2],
    file_size_high: u32,
    file_size_low: u32,
    reserved0: u32,
    reserved1: u32,
    file_name: [u16; 260],
    alternate_file_name: [u16; 14],
}

impl Default for Win32FindDataW {
    fn default() -> Self {
        Self {
            file_attributes: 0,
            creation_time: [0; 2],
            last_access_time: [0; 2],
            last_write_time: [0; 2],
            file_size_high: 0,
            file_size_low: 0,
            reserved0: 0,
            reserved1: 0,
            file_name: [0; 260],
            alternate_file_name: [0; 14],
        }
    }
}

#[cfg(target_os = "windows")]
#[link(name = "kernel32", kind = "raw-dylib")]
extern "system" {
    fn FindFirstFileW(lpFileName: *const u16, lpFindFileData: *mut Win32FindDataW) -> isize;
    fn FindNextFileW(hFindFile: isize, lpFindFileData: *mut Win32FindDataW) -> i32;
    fn FindClose(hFindFile: isize) -> i32;
}

fn wide_name(buf: &[u16]) -> String {
    let n = buf.iter().position(|&u| u == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..n])
}

#[no_mangle]
pub extern "C" fn mainCRTStartup() -> ! {
    let args = env::args();
    let dir = args.get(1).map(|s| s.as_str()).unwrap_or(".");
    let pattern = if dir.ends_with('\\') || dir.ends_with('/') { format!("{dir}*") } else { format!("{dir}\\*") };
    #[cfg(target_os = "windows")]
    unsafe {
        let w = utf16_nul(&pattern);
        let mut data = Win32FindDataW::default();
        let h = FindFirstFileW(w.as_ptr(), &mut data);
        if h == 0 || h == -1 {
            eprintln!("ls: cannot list '{dir}'");
            exit(1);
        }
        loop {
            let name = wide_name(&data.file_name);
            if name != "." && name != ".." {
                let is_dir = data.file_attributes & 0x10 != 0;
                let size = ((data.file_size_high as u64) << 32) | (data.file_size_low as u64);
                if is_dir {
                    println!("  <DIR>          {name}");
                } else {
                    println!("{size:>14}  {name}");
                }
            }
            if FindNextFileW(h, &mut data) == 0 {
                break;
            }
        }
        FindClose(h);
    }
    exit(0);
}
