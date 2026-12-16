// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Native PE32+ network probe (`fernt-pe-net.exe`) using `ws2_32.dll`.

#![no_std]
#![no_main]

use pe_rt::{env, eprintln, exit, net, println};

#[no_mangle]
pub extern "C" fn mainCRTStartup() -> ! {
    if !net::init() {
        eprintln!("fernt-pe-net: WSAStartup failed");
        exit(1);
    }
    let args = env::args();
    let host = args.get(1).map(|s| s.as_str()).unwrap_or("example.com");
    let port = args.get(2).map(|s| s.as_str()).unwrap_or("80");
    if net::can_resolve(host, port) {
        println!("fernt-pe-net: resolved {host}:{port}");
        exit(0);
    } else {
        eprintln!("fernt-pe-net: failed to resolve {host}:{port}");
        exit(1);
    }
}
