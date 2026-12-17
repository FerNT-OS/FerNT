//! Host tests of the Windows path translation helpers in `path.rs`.
//!
//! `fernt-win32` is a freestanding no_std binary, so the module is included
//! with stubs for the VFS calls it touches (os_std_stub.rs, os_sys_stub.rs,
//! fernt_abi_stub.rs). The tests cover drive and relative path translation,
//! extended and UNC prefixes, device names and string conversion.

#![allow(dead_code)]
#![allow(unused_unsafe)]
extern crate alloc;
extern crate fernt_abi;
extern crate os_std;
extern crate os_sys;

mod error {
    pub const ERROR_INVALID_NAME: u32 = 123;
    pub const ERROR_PATH_NOT_FOUND: u32 = 3;
    pub const ERROR_FILENAME_EXCED_RANGE: u32 = 206;
}

static EVENTS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

#[path = "../../src/path.rs"]
mod path;

#[test]
fn translates_absolute_relative_and_extended_paths() {
    assert_eq!(path::to_fernt("C:\\Windows\\System32\\..\\file.txt", "C:\\").unwrap(), "/Windows/file.txt");
    assert_eq!(path::to_fernt("/foo//bar", "C:\\").unwrap(), "/foo/bar");
    assert_eq!(path::to_fernt("\\\\?\\C:\\x", "C:\\").unwrap(), "/x");
    assert_eq!(path::to_fernt("sub\\..\\x", "C:\\work").unwrap(), "/work/x");
    assert_eq!(path::to_fernt("C:sub\\x", "C:\\work").unwrap(), "/work/sub/x");
    assert_eq!(path::to_fernt("C:\\trail. ", "C:\\").unwrap(), "/trail");
    assert!(path::to_fernt("C:\\a<b", "C:\\").is_err());
    assert!(path::to_fernt("C:\\...", "C:\\").is_err());
    assert_eq!(path::to_fernt("C:\\file", "C:\\").unwrap(), "/file");
}

#[test]
fn rejects_unc_and_extended_unc() {
    assert_eq!(path::to_fernt("\\\\server\\share\\x", "C:\\"), Err(3));
    assert_eq!(path::to_fernt("\\\\?\\UNC\\server\\share\\x", "C:\\"), Err(3));
    assert_eq!(path::to_fernt("", "C:\\"), Err(123));
}

#[test]
fn renders_fernt_paths_as_drive_paths() {
    assert_eq!(path::to_windows("/"), "C:\\");
    assert_eq!(path::to_windows("/Program Files/App"), "C:\\Program Files\\App");
    assert_eq!(path::nt_path("C:\\Windows\\x"), "\\Device\\HarddiskVolume1\\Windows\\x");
}

#[test]
fn recognises_device_names() {
    assert_eq!(path::special("NUL"), Some(path::Special::Null));
    assert_eq!(path::special("C:\\dir\\nul.txt"), Some(path::Special::Null));
    assert_eq!(path::special("C:\\x\\CONOUT$"), Some(path::Special::ConsoleOut));
    assert_eq!(path::special("CON"), Some(path::Special::ConsoleOut));
    assert_eq!(path::special("CONIN$"), Some(path::Special::ConsoleIn));
    assert_eq!(path::special("normal.txt"), None);
}

#[test]
fn decodes_wide_and_ansi_strings() {
    let wide: Vec<u16> = "Caf\u{e9}\\x".encode_utf16().chain([0]).collect();
    assert_eq!(unsafe { path::wide_to_string(wide.as_ptr()) }.unwrap(), "Caf\u{e9}\\x");
    let ansi = b"C:\\x\0";
    assert_eq!(unsafe { path::ansi_to_string(ansi.as_ptr()) }.unwrap(), "C:\\x");
    assert!(unsafe { path::wide_to_string(std::ptr::null()) }.is_none());
    assert!(unsafe { path::ansi_to_string(std::ptr::null()) }.is_none());
}
