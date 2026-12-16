// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Native PE32+ `ping.exe` using `iphlpapi.dll` (`IcmpSendEcho`) and `ws2_32.dll`.

#![no_std]
#![no_main]

use pe_rt::{env, eprintln, exit, net, println};

#[repr(C)]
#[derive(Default)]
struct IcmpEchoReply {
    address: u32,
    status: u32,
    round_trip_time: u32,
    data_size: u16,
    reserved: u16,
    data: usize,
    options: [u8; 16],
}

#[cfg(target_os = "windows")]
#[link(name = "iphlpapi", kind = "raw-dylib")]
extern "system" {
    fn IcmpCreateFile() -> usize;
    fn IcmpCloseHandle(IcmpHandle: usize) -> i32;
    fn IcmpSendEcho(
        IcmpHandle: usize,
        DestinationAddress: u32,
        RequestData: *const u8,
        RequestSize: u16,
        RequestOptions: *const u8,
        ReplyBuffer: *mut u8,
        ReplySize: u32,
        Timeout: u32,
    ) -> u32;
}

fn parse_ipv4(s: &str) -> Option<u32> {
    let mut parts = [0u8; 4];
    let mut i = 0;
    for seg in s.split('.') {
        if i >= 4 {
            return None;
        }
        let v: u8 = seg.parse().ok()?;
        parts[i] = v;
        i += 1;
    }
    if i != 4 {
        return None;
    }
    Some(u32::from_le_bytes(parts))
}

#[no_mangle]
pub extern "C" fn mainCRTStartup() -> ! {
    let args = env::args();
    let Some(target) = args.get(1) else {
        println!("Usage: ping.exe <ipv4-or-host>");
        exit(0);
    };
    let _ = net::init();
    let Some(ip) = parse_ipv4(target) else {
        eprintln!("ping: invalid IPv4 address '{target}'");
        exit(2);
    };
    #[cfg(target_os = "windows")]
    unsafe {
        let h = IcmpCreateFile();
        if h == 0 || h == usize::MAX {
            eprintln!("ping: IcmpCreateFile failed");
            exit(1);
        }
        let payload = b"fernt-ping";
        let mut reply_buf = [0u8; 256];
        let mut ok = 0u32;
        for seq in 1..=4 {
            let n = IcmpSendEcho(
                h,
                ip,
                payload.as_ptr(),
                payload.len() as u16,
                core::ptr::null(),
                reply_buf.as_mut_ptr(),
                reply_buf.len() as u32,
                3000,
            );
            if n > 0 {
                let r = &*(reply_buf.as_ptr() as *const IcmpEchoReply);
                println!("Reply from {target}: seq={seq} time={}ms status={}", r.round_trip_time, r.status);
                ok += 1;
            } else {
                println!("Request timed out (seq={seq}).");
            }
            pe_rt::sleep_ms(500);
        }
        IcmpCloseHandle(h);
        exit(if ok > 0 { 0 } else { 1 });
    }
    #[cfg(not(target_os = "windows"))]
    exit(0);
}
