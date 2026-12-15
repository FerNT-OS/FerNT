// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
// Shared build-script helper that exposes the FerNT release channel as
// compile-time constants and diagnostics cfg flags.

fn fernt_channel_git_hash() -> String {
    std::env::var("FERNT_GIT_HASH")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::process::Command::new("git")
                .args(["rev-parse", "--short=7", "HEAD"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| String::from("unknown"))
}

fn fernt_channel_rerun_paths() {
    let Ok(manifest) = std::env::var("CARGO_MANIFEST_DIR") else { return };
    let dir = std::path::PathBuf::from(&manifest);
    let mut at = dir.as_path();
    while let Some(parent) = at.parent() {
        let helper = parent.join("build_support").join("channel.rs");
        if helper.is_file() {
            println!("cargo:rerun-if-changed={}", helper.display());
            let head = parent.join(".git").join("HEAD");
            if head.is_file() {
                println!("cargo:rerun-if-changed={}", head.display());
            }
            break;
        }
        at = parent;
    }
}

fn fernt_emit_channel_metadata() {
    println!("cargo:rerun-if-env-changed=FERNT_CHANNEL");
    println!("cargo:rerun-if-env-changed=FERNT_GIT_HASH");
    fernt_channel_rerun_paths();

    let raw = std::env::var("FERNT_CHANNEL").unwrap_or_default();
    let channel = raw.trim().to_ascii_lowercase();
    let channel = if channel.is_empty() { String::from("dev") } else { channel };
    let (title, tag_prefix, full, crash, minimal) = match channel.as_str() {
        "canary" => ("FerNT Canary", Some("Canary Build"), true, false, false),
        "dev" => ("FerNT Developer Edition", Some("Dev Build"), true, false, false),
        "beta" => ("FerNT Beta", Some("Beta Build"), false, true, false),
        "preview" => ("FerNT Release Preview", Some("Preview Build"), false, true, false),
        "release" => ("FerNT", None, false, false, true),
        other => panic!(
            "unsupported FERNT_CHANNEL {other:?}; expected canary, dev, beta, preview or release"
        ),
    };
    let version = std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| String::from("0.0.0"));
    let tag = match tag_prefix {
        Some(prefix) => format!("{prefix} {version}.{} (x86_64)", fernt_channel_git_hash()),
        None => format!("Build {version} (x86_64)"),
    };

    println!("cargo:rustc-env=FERNT_CHANNEL={channel}");
    println!("cargo:rustc-env=FERNT_CHANNEL_ID={channel}");
    println!("cargo:rustc-env=FERNT_EDITION_TITLE={title}");
    println!("cargo:rustc-env=FERNT_BUILD_TAG={tag}");
    println!("cargo:rustc-check-cfg=cfg(fernt_channel_full_diagnostics)");
    println!("cargo:rustc-check-cfg=cfg(fernt_channel_crash_dumps)");
    println!("cargo:rustc-check-cfg=cfg(fernt_channel_minimal)");
    if full {
        println!("cargo:rustc-cfg=fernt_channel_full_diagnostics");
    }
    if crash {
        println!("cargo:rustc-cfg=fernt_channel_crash_dumps");
    }
    if minimal {
        println!("cargo:rustc-cfg=fernt_channel_minimal");
    }
}
