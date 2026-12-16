// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Native PE32+ `ipconfig.exe` using `iphlpapi.dll` (`GetAdaptersInfo`).

#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use pe_rt::{eprintln, exit, println};

#[cfg(target_os = "windows")]
#[link(name = "iphlpapi", kind = "raw-dylib")]
extern "system" {
    fn GetAdaptersInfo(AdapterInfo: *mut u8, SizePointer: *mut u32) -> u32;
}

fn cstr(buf: &[u8]) -> String {
    let n = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

#[no_mangle]
pub extern "C" fn mainCRTStartup() -> ! {
    #[cfg(target_os = "windows")]
    unsafe {
        let mut len = 0u32;
        let _ = GetAdaptersInfo(core::ptr::null_mut(), &mut len);
        if len == 0 {
            println!("FerNT IP Configuration: no adapters");
            exit(0);
        }
        let mut buf = alloc::vec![0u8; len as usize];
        let st = GetAdaptersInfo(buf.as_mut_ptr(), &mut len);
        if st != 0 {
            eprintln!("ipconfig: GetAdaptersInfo failed ({st})");
            exit(1);
        }
        println!("FerNT IP Configuration");
        let mut cur = buf.as_ptr();
        while !cur.is_null() {
            // IP_ADAPTER_INFO (x64): Next@0(u64), AdapterName@12([u8;260]), Description@272([u8;132]),
            // IpAddressList@432 -> Next@0, IpAddress@8([u8;16]), IpMask@24([u8;16]), GatewayList@480
            let next = *(cur as *const usize);
            let name = cstr(core::slice::from_raw_parts(cur.add(12), 260));
            let desc = cstr(core::slice::from_raw_parts(cur.add(272), 132));
            let ip = cstr(core::slice::from_raw_parts(cur.add(440), 16));
            let mask = cstr(core::slice::from_raw_parts(cur.add(456), 16));
            let gw = cstr(core::slice::from_raw_parts(cur.add(488), 16));
            println!(
                "\nAdapter {name} ({desc}):\n  IPv4 Address : {ip}\n  Subnet Mask  : {mask}\n  Default GW   : {gw}"
            );
            cur = next as *const u8;
        }
    }
    exit(0);
}
