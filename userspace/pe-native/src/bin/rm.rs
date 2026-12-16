// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Native PE32+ `rm.exe` using `pe_rt::fs::remove_file`.

#![no_std]
#![no_main]

use pe_rt::{env, eprintln, exit, fs};

#[no_mangle]
pub extern "C" fn mainCRTStartup() -> ! {
    let args = env::args();
    if args.len() < 2 {
        eprintln!("Usage: rm.exe <file>...");
        exit(2);
    }
    let mut code = 0u32;
    for path in &args[1..] {
        if !fs::remove_file(path) {
            eprintln!("rm: cannot remove '{path}'");
            code = 1;
        }
    }
    exit(code);
}
