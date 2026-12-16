// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Native PE32+ probe executable (`fernt-pe-probe.exe`), built with `pe-rt`
//! (`raw-dylib` imports from `kernel32.dll`) for `winrun`.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;
use pe_rt::{env, exit, fs, println, tick_count_ms};

#[no_mangle]
pub extern "C" fn mainCRTStartup() -> ! {
    let args = env::args();
    let cwd = env::current_dir().unwrap_or_default();
    let mut items = Vec::new();
    items.push("PE32+");
    items.push("kernel32.dll");
    let ms = tick_count_ms();
    println!("fernt-pe-probe: ok ({:?}, uptime={}ms, cwd={}, args={:?})", items, ms, cwd, args);
    if let Some(path) = args.get(1) {
        match fs::read_to_string(path) {
            Some(text) => println!("read {}: {} bytes", path, text.len()),
            None => {
                println!("cannot read {}", path);
                exit(1);
            }
        }
    }
    exit(0);
}
