// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Native PE32+ `cat.exe` using `pe_rt::fs`.

#![no_std]
#![no_main]

use pe_rt::{env, eprintln, exit, fs, print};

#[no_mangle]
pub extern "C" fn mainCRTStartup() -> ! {
    let args = env::args();
    if args.len() < 2 {
        eprintln!("Usage: cat.exe <file>...");
        exit(2);
    }
    let mut code = 0u32;
    for path in &args[1..] {
        match fs::read_to_string(path) {
            Some(text) => print!("{text}"),
            None => {
                eprintln!("cat: cannot read '{path}'");
                code = 1;
            }
        }
    }
    exit(code);
}
