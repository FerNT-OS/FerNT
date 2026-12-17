//! Host tests of the MS-SHLLINK writer and reader in `shelllink.rs`.
//!
//! `fernt-win32` is a no_std freestanding binary, so this integration test
//! includes the module with minimal stubs for the two runtime calls that
//! touch FerNT paths. It checks the on-disk layout against the format
//! `userspace/filekit/src/lnk.rs` and `scripts/gen-shortcuts.py` use.

#![allow(dead_code)]
#![allow(unused_unsafe)]
extern crate alloc;

mod kernel32 {
    use alloc::string::String;
    pub fn cwd_win() -> String {
        String::from("C:\\")
    }
    pub fn heap_alloc(_size: usize, _zero: bool) -> Option<u64> {
        None
    }
    pub fn heap_free(_pointer: u64) {}
}

mod path {
    use alloc::string::String;
    pub fn wide_to_string(p: *const u16) -> Option<String> {
        if p.is_null() {
            return None;
        }
        let mut units = alloc::vec::Vec::new();
        let mut i = 0;
        loop {
            let u = unsafe { *p.add(i) };
            if u == 0 {
                break;
            }
            units.push(u);
            i += 1;
        }
        Some(String::from_utf16_lossy(&units))
    }
    pub fn to_fernt(win: &str, _cwd: &str) -> Result<String, u32> {
        let rest = win.strip_prefix("C:\\").ok_or(3u32)?;
        let mut p = std::env::temp_dir();
        p.push(rest.replace('\\', "/"));
        Ok(String::from(p.to_string_lossy().as_ref()))
    }
}

mod wow64 {
    pub fn is_active() -> bool {
        false
    }
    pub fn import_active(_name: &str, _host: u64) -> Option<u32> {
        None
    }
}

#[path = "../../../../userspace/filekit/src/lnk.rs"]
mod filekit_lnk;
#[path = "../../src/shelllink.rs"]
mod shelllink;

fn u32_at(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]])
}

#[test]
fn encode_shortcut_roundtrips_and_matches_filekit_layout() {
    let data = shelllink::encode_shortcut(
        "My App",
        "C:\\Program Files\\App\\app.exe",
        "-arg \"x\"",
        "C:\\Program Files\\App",
        "C:\\Program Files\\App\\app.exe",
        3,
    );
    assert_eq!(u32_at(&data, 0), 0x4C);
    assert_eq!(u32_at(&data, 0x14) & 0x0010_00F6, 0x0010_00F6);
    assert_eq!(u32_at(&data, 0x38), 3);
    assert_eq!(u32_at(&data, 0x3C), 1);
    // LinkInfo has the extended header with Unicode base path offsets.
    let info = 0x4C;
    assert_eq!(u32_at(&data, info + 4), 0x24);
    assert_eq!(u32_at(&data, info + 8), 1);
    assert!(u32_at(&data, info + 0x1C) != 0);
    assert!(u32_at(&data, info + 0x20) != 0);
    assert_eq!(&data[data.len() - 4..], &[0, 0, 0, 0]);

    let file = "C:\\shelllink-host-roundtrip.lnk";
    let fernt = path::to_fernt(file, "C:\\").unwrap();
    std::fs::write(&fernt, &data).unwrap();
    let link = shelllink::read_file(file).unwrap();
    assert_eq!(link.target, "C:\\Program Files\\App\\app.exe");
    assert_eq!(link.icon.as_ref().map(|(p, i)| (p.as_str(), *i)), Some(("C:\\Program Files\\App\\app.exe", 3)));
    let _ = std::fs::remove_file(&fernt);
}

#[test]
fn read_file_prefers_unicode_link_info_path() {
    // Same layout as scripts/gen-shortcuts.py: ANSI path is lossy, Unicode
    // path carries the full target.
    let target = "C:\\Program Files\\Caf\u{e9}\\app.exe";
    let ansi: Vec<u8> = target.chars().map(|c| if (c as u32) < 0x80 { c as u8 } else { b'?' }).collect();
    let mut ansi_z = ansi.clone();
    ansi_z.push(0);
    let wide: Vec<u8> = target.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let mut wide_z = wide.clone();
    wide_z.extend_from_slice(&[0, 0]);
    let volume_id = {
        let mut v = [0u8; 17];
        v[0..4].copy_from_slice(&17u32.to_le_bytes());
        v[4..8].copy_from_slice(&3u32.to_le_bytes());
        v[8..12].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        v[12..16].copy_from_slice(&16u32.to_le_bytes());
        v
    };
    let header_size = 0x24usize;
    let vol_off = header_size;
    let base_off = vol_off + volume_id.len();
    let common_off = base_off + ansi_z.len();
    let base_u_off = common_off + 1;
    let common_u_off = base_u_off + wide_z.len();
    let info_size = common_u_off + 2;
    let mut data = Vec::new();
    data.extend_from_slice(&0x4Cu32.to_le_bytes());
    data.extend_from_slice(&[
        0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
    ]);
    data.extend_from_slice(&(0x02u32 | 0x04 | 0x40 | 0x80 | 0x0010_0000).to_le_bytes());
    data.extend_from_slice(&0x20u32.to_le_bytes());
    data.extend_from_slice(&[0u8; 24]);
    data.extend_from_slice(&0u32.to_le_bytes());
    data.extend_from_slice(&0u32.to_le_bytes());
    data.extend_from_slice(&1u32.to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(&[0u8; 10]);
    data.extend_from_slice(&(info_size as u32).to_le_bytes());
    data.extend_from_slice(&(header_size as u32).to_le_bytes());
    data.extend_from_slice(&1u32.to_le_bytes());
    data.extend_from_slice(&(vol_off as u32).to_le_bytes());
    data.extend_from_slice(&(base_off as u32).to_le_bytes());
    data.extend_from_slice(&0u32.to_le_bytes());
    data.extend_from_slice(&(common_off as u32).to_le_bytes());
    data.extend_from_slice(&(base_u_off as u32).to_le_bytes());
    data.extend_from_slice(&(common_u_off as u32).to_le_bytes());
    data.extend_from_slice(&volume_id);
    data.extend_from_slice(&ansi_z);
    data.push(0);
    data.extend_from_slice(&wide_z);
    data.extend_from_slice(&[0, 0]);
    for text in ["Caf\u{e9} App", "C:\\Program Files\\Caf\u{e9}\\app.ico"] {
        let units: Vec<u16> = text.encode_utf16().collect();
        data.extend_from_slice(&(units.len() as u16).to_le_bytes());
        for unit in units {
            data.extend_from_slice(&unit.to_le_bytes());
        }
    }
    data.extend_from_slice(&0u32.to_le_bytes());
    let file = "C:\\shelllink-host-unicode.lnk";
    let fernt = path::to_fernt(file, "C:\\").unwrap();
    std::fs::write(&fernt, &data).unwrap();
    let link = shelllink::read_file(file).unwrap();
    assert_eq!(link.target, target);
    assert_eq!(link.icon.as_ref().map(|(p, i)| (p.as_str(), *i)), Some(("C:\\Program Files\\Caf\u{e9}\\app.ico", 0)));
    let _ = std::fs::remove_file(&fernt);
}

#[test]
fn generated_shortcut_is_readable_by_filekit_lnk_reader() {
    let data = shelllink::encode_shortcut(
        "Files",
        "C:\\FerNT\\System32\\files",
        "-x",
        "C:\\FerNT\\System32",
        "C:\\FerNT\\Share\\Icons\\files.ico",
        0,
    );
    let parsed = filekit_lnk::read(&data).expect("filekit reads shortcut");
    assert_eq!(parsed.name.as_deref(), Some("Files"));
    assert_eq!(parsed.target, "/FerNT/System32/files");
    assert_eq!(parsed.arguments, "-x");
    assert_eq!(parsed.working_dir, "/FerNT/System32");
    assert_eq!(parsed.icon, Some((alloc::string::String::from("/FerNT/Share/Icons/files.ico"), 0)));

    let unicode = shelllink::encode_shortcut("Caf\u{e9}", "C:\\Program Files\\Caf\u{e9}\\app.exe", "", "", "", 0);
    let parsed = filekit_lnk::read(&unicode).expect("filekit reads Unicode LinkInfo path");
    assert_eq!(parsed.target, "/Program Files/Caf\u{e9}/app.exe");
    let their_unicode = filekit_lnk::encode("Caf\u{e9}", "/Program Files/Caf\u{e9}/app.exe", "", "", None).unwrap();
    assert_eq!(unicode, their_unicode);
}

#[test]
fn read_file_parses_ansi_link_info_and_strings() {
    let target = "C:\\Apps\\Old.exe";
    let mut target_ansi = target.as_bytes().to_vec();
    target_ansi.push(0);
    let mut info = [0u8; 17];
    info[0..4].copy_from_slice(&17u32.to_le_bytes());
    info[4..8].copy_from_slice(&3u32.to_le_bytes());
    info[12..16].copy_from_slice(&16u32.to_le_bytes());
    let info_size = 0x1C + info.len() + target_ansi.len() + 1;
    let mut data = Vec::new();
    data.extend_from_slice(&0x4Cu32.to_le_bytes());
    data.extend_from_slice(&[
        0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
    ]);
    data.extend_from_slice(&(0x02u32 | 0x04 | 0x10 | 0x20 | 0x40).to_le_bytes());
    data.extend_from_slice(&0x20u32.to_le_bytes());
    data.extend_from_slice(&[0u8; 24]);
    data.extend_from_slice(&0u32.to_le_bytes());
    data.extend_from_slice(&2u32.to_le_bytes()); // icon index
    data.extend_from_slice(&1u32.to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(&[0u8; 10]);
    data.extend_from_slice(&(info_size as u32).to_le_bytes());
    data.extend_from_slice(&0x1Cu32.to_le_bytes());
    data.extend_from_slice(&1u32.to_le_bytes());
    data.extend_from_slice(&0x1Cu32.to_le_bytes());
    data.extend_from_slice(&((0x1C + info.len()) as u32).to_le_bytes());
    data.extend_from_slice(&0u32.to_le_bytes());
    data.extend_from_slice(&((0x1C + info.len() + target_ansi.len()) as u32).to_le_bytes());
    data.extend_from_slice(&info);
    data.extend_from_slice(&target_ansi);
    data.push(0);
    for text in ["Old App", "C:\\Apps", "/q", "C:\\Apps\\Old.exe"] {
        data.push(text.len() as u8);
        data.push(0); // ANSI string length is a u16
        let start = data.len() - 2;
        data[start] = text.len() as u8;
        data[start + 1] = 0;
        data.extend_from_slice(text.as_bytes());
    }
    data.extend_from_slice(&0u32.to_le_bytes());
    let file = "C:\\shelllink-host-ansi.lnk";
    let fernt = path::to_fernt(file, "C:\\").unwrap();
    std::fs::write(&fernt, &data).unwrap();
    let link = shelllink::read_file(file).unwrap();
    assert_eq!(link.target, target);
    assert_eq!(link.arguments, "/q");
    assert_eq!(link.working_dir, "C:\\Apps");
    assert_eq!(link.icon_index, 2);
    assert_eq!(link.icon.as_ref().map(|(p, i)| (p.as_str(), *i)), Some(("C:\\Apps\\Old.exe", 2)));
    let _ = std::fs::remove_file(&fernt);
}

#[test]
fn encode_shortcut_matches_filekit_encoder_bytes() {
    let ours = shelllink::encode_shortcut(
        "AXIS Terminal",
        "C:\\FerNT\\System32\\terminal",
        "-l /FerNT",
        "C:\\FerNT\\System32",
        "C:\\FerNT\\Share\\Icons\\terminal.ico",
        0,
    );
    let theirs = filekit_lnk::encode(
        "AXIS Terminal",
        "/FerNT/System32/terminal",
        "-l /FerNT",
        "/FerNT/System32",
        Some(("/FerNT/Share/Icons/terminal.ico", 0)),
    )
    .unwrap();
    assert_eq!(ours, theirs);

    let ours = shelllink::encode_shortcut(
        "PowerShell 7 (LTS)",
        "C:\\Program Files\\PowerShell\\7\\pwsh.exe",
        "-NoLogo",
        "C:\\Program Files\\PowerShell\\7",
        "C:\\Program Files\\PowerShell\\7\\pwsh.exe",
        3,
    );
    let theirs = filekit_lnk::encode(
        "PowerShell 7 (LTS)",
        "/Program Files/PowerShell/7/pwsh.exe",
        "-NoLogo",
        "/Program Files/PowerShell/7",
        Some(("/Program Files/PowerShell/7/pwsh.exe", 3)),
    )
    .unwrap();
    assert_eq!(ours, theirs);
}
