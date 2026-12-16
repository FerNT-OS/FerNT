// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Native PE32+ command runner (`fernt-pe-sh.exe`) using `fernt-shell` and `pe-rt`.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use pe_rt::{env, eprintln, exit, fs, println, process};

#[no_mangle]
pub extern "C" fn mainCRTStartup() -> ! {
    let args = env::args();
    if args.len() < 2 {
        println!("usage: fernt-pe-sh.exe <command> | --script <path>");
        exit(0);
    }
    let line = if args[1] == "--script" {
        let Some(path) = args.get(2) else {
            eprintln!("fernt-pe-sh: missing script path");
            exit(2);
        };
        let Some(text) = fs::read_to_string(path) else {
            eprintln!("fernt-pe-sh: cannot read {path}");
            exit(1);
        };
        text
    } else {
        args[1..].join(" ")
    };

    for raw in line.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Ok(stages) = fernt_shell::parse(trimmed) else {
            eprintln!("fernt-pe-sh: syntax error: {trimmed}");
            exit(2);
        };
        for stage in stages {
            let cmd = stage.command.trim();
            if cmd == "pwd" {
                println!("{}", env::current_dir().unwrap_or_else(|| String::from("C:\\")));
            } else if let Some(rest) = cmd.strip_prefix("cd ") {
                if !env::set_current_dir(rest.trim()) {
                    eprintln!("fernt-pe-sh: cd failed: {}", rest.trim());
                    exit(1);
                }
            } else if let Some(rest) = cmd.strip_prefix("echo ") {
                println!("{rest}");
            } else if let Some(rest) = cmd.strip_prefix("cat ") {
                match fs::read_to_string(rest.trim()) {
                    Some(text) => pe_rt::print!("{text}"),
                    None => {
                        eprintln!("fernt-pe-sh: cannot read {}", rest.trim());
                        exit(1);
                    }
                }
            } else if let Some(rest) = cmd.strip_prefix("mkdir ") {
                if !fs::create_dir(rest.trim()) {
                    eprintln!("fernt-pe-sh: mkdir failed: {}", rest.trim());
                    exit(1);
                }
            } else if let Some(rest) = cmd.strip_prefix("rm ") {
                if !fs::remove_file(rest.trim()) {
                    eprintln!("fernt-pe-sh: rm failed: {}", rest.trim());
                    exit(1);
                }
            } else {
                match process::run(cmd) {
                    Some(0) => {}
                    Some(code) => exit(code),
                    None => {
                        eprintln!("fernt-pe-sh: cannot run {cmd}");
                        exit(127);
                    }
                }
            }
        }
    }
    exit(0);
}
