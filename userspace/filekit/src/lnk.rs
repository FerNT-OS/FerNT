//! Windows shell links (MS-SHLLINK): reading and writing .lnk files with a
//! target, arguments, working directory and icon location. Paths are FerNT
//! paths; the on-disk LinkInfo and icon strings use the Windows C: form.

use alloc::string::String;
use alloc::vec::Vec;

/// What the FerNT shell uses of a Shell Link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkData {
    pub name: Option<String>,
    pub target: String,
    pub arguments: String,
    pub working_dir: String,
    /// Icon file and index, if the link names one (FerNT path).
    pub icon: Option<(String, i32)>,
}

/// A Windows path (C:\a\b) as a FerNT path (/a/b); None for anything that
/// is not on drive C.
pub fn windows_to_fernt(win: &str) -> Option<String> {
    let bytes = win.as_bytes();
    if !matches!(bytes.first(), Some(b'C' | b'c')) || bytes.get(1) != Some(&b':') {
        return None;
    }
    Some(win.get(2..)?.replace('\\', "/"))
}

/// A FerNT absolute path as the Windows C: form stored in .lnk files.
pub fn fernt_to_windows(path: &str) -> Option<String> {
    if path.len() >= 2 && matches!(path.as_bytes()[0], b'C' | b'c') && path.as_bytes()[1] == b':' {
        return Some(path.replace('/', "\\"));
    }
    let rest = path.strip_prefix('/')?;
    Some(alloc::format!("C:\\{}", rest.replace('/', "\\")))
}

fn u16_at(data: &[u8], at: usize) -> Option<usize> {
    data.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize)
}

fn u32_at(data: &[u8], at: usize) -> Option<usize> {
    data.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
}

/// Parses a Shell Link: the local base path of its LinkInfo (else its
/// relative path string when that is a full path), the name/description,
/// working directory, arguments and icon location.
pub fn read(data: &[u8]) -> Option<LinkData> {
    if u32_at(data, 0)? != 0x4C {
        return None;
    }
    let flags = u32_at(data, 0x14)? as u32;
    let icon_index = u32_at(data, 0x38)? as u32 as i32;
    let unicode = flags & 0x80 != 0;
    let mut at = 0x4C;
    if flags & 0x01 != 0 {
        at += 2 + u16_at(data, at)?; // LinkTargetIDList
    }
    let mut target = None;
    if flags & 0x02 != 0 {
        let base = at;
        let size = u32_at(data, base)?;
        if u32_at(data, base + 8)? & 1 != 0 {
            let ansi = |from: usize| -> Option<String> {
                let bytes = data.get(from..)?;
                let end = bytes.iter().position(|&b| b == 0)?;
                Some(String::from_utf8_lossy(&bytes[..end]).into_owned())
            };
            let wide = |from: usize| -> Option<String> {
                let mut units = Vec::new();
                let mut at = from;
                loop {
                    let lo = *data.get(at)?;
                    let hi = *data.get(at + 1)?;
                    let unit = u16::from_le_bytes([lo, hi]);
                    if unit == 0 {
                        break;
                    }
                    units.push(unit);
                    at += 2;
                }
                Some(char::decode_utf16(units).map(|c| c.unwrap_or('\u{FFFD}')).collect())
            };
            let header_size = u32_at(data, base + 4)?;
            let ansi_base = u32_at(data, base + 0x10)?;
            let ansi_suffix = u32_at(data, base + 0x18)?;
            let wide_base = if header_size >= 0x24 { u32_at(data, base + 0x1C)? } else { 0 };
            let wide_suffix = if header_size >= 0x24 { u32_at(data, base + 0x20)? } else { 0 };
            let mut path = if wide_base != 0 { wide(base + wide_base)? } else { ansi(base + ansi_base)? };
            let tail = if wide_suffix != 0 {
                wide(base + wide_suffix).unwrap_or_default()
            } else if ansi_suffix != 0 {
                ansi(base + ansi_suffix).unwrap_or_default()
            } else {
                String::new()
            };
            if !tail.is_empty() {
                if !path.ends_with('\\') {
                    path.push('\\');
                }
                path.push_str(&tail);
            }
            target = Some(path);
        }
        at = base.checked_add(size)?;
    }
    // StringData in order: name, relative path, working directory, arguments, icon.
    let mut name = None;
    let (mut relative, mut working_dir, mut arguments, mut icon) = (None, String::new(), String::new(), String::new());
    for (i, bit) in [0x04u32, 0x08, 0x10, 0x20, 0x40].into_iter().enumerate() {
        if flags & bit == 0 {
            continue;
        }
        let count = u16_at(data, at)?;
        at += 2;
        let bytes = if unicode { count * 2 } else { count };
        let raw = data.get(at..at.checked_add(bytes)?)?;
        at += bytes;
        let text = if unicode {
            char::decode_utf16((0..raw.len() / 2).map(|j| u16::from_le_bytes([raw[2 * j], raw[2 * j + 1]])))
                .map(|c| c.unwrap_or('\u{FFFD}'))
                .collect::<String>()
        } else {
            String::from_utf8_lossy(raw).into_owned()
        };
        match (i, text.is_empty()) {
            (0, false) => name = Some(text),
            (1, _) => relative = Some(text),
            (2, false) => working_dir = text,
            (3, false) => arguments = text,
            (4, false) => icon = text,
            _ => {}
        }
    }
    let win = target.or(relative.filter(|r| r.contains(":\\")))?;
    let icon = if icon.is_empty() {
        None
    } else {
        // "C:\path\file.ico" or "C:\path\app.exe,3": the index may ride in the text.
        let (file, index) = match icon.rsplit_once(',') {
            Some((f, i)) if i.trim().parse::<i32>().is_ok() => (f, i.trim().parse().unwrap_or(0)),
            _ => (icon.as_str(), icon_index),
        };
        windows_to_fernt(file.trim_matches('"')).map(|f| (f, index))
    };
    Some(LinkData {
        name,
        target: windows_to_fernt(&win)?,
        arguments,
        working_dir: windows_to_fernt(&working_dir).unwrap_or_default(),
        icon,
    })
}

fn push_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_string(out: &mut Vec<u8>, text: &str) {
    let units: Vec<u16> = text.encode_utf16().collect();
    let count = units.len().min(u16::MAX as usize) as u16;
    push_u16(out, count);
    for unit in units.iter().take(count as usize) {
        push_u16(out, *unit);
    }
}

/// Builds a Unicode Shell Link (MS-SHLLINK) for a FerNT target, with the
/// optional icon location stored as a Windows path plus icon index.
pub fn encode(
    name: &str,
    target: &str,
    arguments: &str,
    working_dir: &str,
    icon: Option<(&str, i32)>,
) -> Option<Vec<u8>> {
    let target_win = fernt_to_windows(target)?;
    let mut flags = 0x02u32 | 0x80 | 0x0010_0000; // HasLinkInfo, IsUnicode, ForceNoLinkTrack
    if !name.is_empty() {
        flags |= 0x04;
    }
    if !working_dir.is_empty() {
        flags |= 0x10;
    }
    if !arguments.is_empty() {
        flags |= 0x20;
    }
    if icon.is_some() {
        flags |= 0x40;
    }

    let mut out = Vec::new();
    // ShellLinkHeader: 76 bytes.
    push_u32(&mut out, 0x4C);
    out.extend_from_slice(&[
        0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
    ]);
    push_u32(&mut out, flags);
    push_u32(&mut out, 0x20); // FILE_ATTRIBUTE_ARCHIVE
    out.extend_from_slice(&[0u8; 24]); // creation, access and write times
    push_u32(&mut out, 0); // file size
    push_u32(&mut out, icon.map_or(0, |(_, index)| index as u32));
    push_u32(&mut out, 1); // SW_SHOWNORMAL
    push_u16(&mut out, 0); // hot key
    push_u16(&mut out, 0); // reserved1
    push_u32(&mut out, 0); // reserved2
    push_u32(&mut out, 0); // reserved3
    debug_assert_eq!(out.len(), 0x4C);

    // LinkInfo: VolumeID + local base path (ANSI and Unicode) + empty suffix.
    let mut ansi: Vec<u8> = target_win.bytes().map(|b| if b < 0x80 { b } else { b'?' }).collect();
    ansi.push(0);
    let mut utf16 = Vec::new();
    for unit in target_win.encode_utf16() {
        utf16.extend_from_slice(&unit.to_le_bytes());
    }
    utf16.extend_from_slice(&[0, 0]);
    let volume_id: [u8; 17] = {
        let mut v = [0u8; 17];
        v[0..4].copy_from_slice(&17u32.to_le_bytes());
        v[4..8].copy_from_slice(&3u32.to_le_bytes()); // DRIVE_FIXED
        v[8..12].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        v[12..16].copy_from_slice(&16u32.to_le_bytes());
        v
    };
    let header_size = 0x24u32; // with Unicode offsets
    let vol_off = header_size as usize;
    let base_off = vol_off + volume_id.len();
    let common_off = base_off + ansi.len();
    let base_u_off = common_off + 1;
    let common_u_off = base_u_off + utf16.len();
    let info_size = common_u_off + 2;
    push_u32(&mut out, info_size as u32);
    push_u32(&mut out, header_size);
    push_u32(&mut out, 1); // VolumeIDAndLocalBasePath
    push_u32(&mut out, vol_off as u32);
    push_u32(&mut out, base_off as u32);
    push_u32(&mut out, 0); // CommonNetworkRelativeLinkOffset
    push_u32(&mut out, common_off as u32);
    push_u32(&mut out, base_u_off as u32);
    push_u32(&mut out, common_u_off as u32);
    out.extend_from_slice(&volume_id);
    out.extend_from_slice(&ansi);
    out.push(0); // empty CommonPathSuffix
    out.extend_from_slice(&utf16);
    out.extend_from_slice(&[0, 0]); // empty Unicode suffix

    if !name.is_empty() {
        push_string(&mut out, name);
    }
    if !working_dir.is_empty() {
        push_string(&mut out, &fernt_to_windows(working_dir).unwrap_or_else(|| String::from(working_dir)));
    }
    if !arguments.is_empty() {
        push_string(&mut out, arguments);
    }
    if let Some((file, _)) = icon {
        let icon_win = fernt_to_windows(file).unwrap_or_else(|| String::from(file));
        push_string(&mut out, &icon_win);
    }
    push_u32(&mut out, 0); // TerminalBlock
    Some(out)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::process::Command;

    fn from_hex(text: &str) -> Vec<u8> {
        let nibble = |b: u8| match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => panic!("bad hex"),
        };
        let bytes = text.trim().as_bytes();
        assert_eq!(bytes.len() % 2, 0);
        bytes.chunks(2).map(|pair| nibble(pair[0]) << 4 | nibble(pair[1])).collect()
    }

    #[test]
    fn python_generator_matches_encoder_and_decoder() {
        let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/gen-shortcuts.py");
        let output = Command::new("python3")
            .arg(&script)
            .arg("--compat-hex")
            .output()
            .expect("python3 runs scripts/gen-shortcuts.py");
        assert!(output.status.success(), "{}", std::string::String::from_utf8_lossy(&output.stderr));
        let stdout = std::string::String::from_utf8(output.stdout).expect("UTF-8 hex output");
        let lines: Vec<&str> = stdout.lines().collect();
        let cases = [
            (
                "AXIS Terminal",
                "/FerNT/System32/terminal",
                "-l /FerNT",
                "/FerNT/System32",
                "/FerNT/Share/Icons/terminal.ico",
                0,
            ),
            (
                "PowerShell 7 (LTS)",
                "/Program Files/PowerShell/7/pwsh.exe",
                "-NoLogo",
                "/Program Files/PowerShell/7",
                "/FerNT/Share/Icons/powershell.ico",
                0,
            ),
            (
                "Visual Studio Code",
                "/Program Files/VSCode/Code.exe",
                "",
                "/Program Files/VSCode",
                "/Program Files/VSCode/Code.exe",
                3,
            ),
            (
                "Łódź — notatki",
                "/Users/user/Documents/zażółć.txt",
                "",
                "/Users/user/Documents",
                "/FerNT/Share/Icons/program.ico",
                0,
            ),
        ];
        assert_eq!(lines.len(), cases.len());
        for (line, (name, target, arguments, working_dir, icon, index)) in lines.iter().zip(cases) {
            let python = from_hex(line);
            let rust = encode(name, target, arguments, working_dir, Some((icon, index))).unwrap();
            assert_eq!(python, rust, "Python and Rust encoders differ for {name}");
            let link = read(&python).expect("Rust decodes Python .lnk");
            assert_eq!(link.name.as_deref(), Some(name));
            assert_eq!(link.target, target);
            assert_eq!(link.arguments, arguments);
            assert_eq!(link.working_dir, working_dir);
            assert_eq!(link.icon, Some((String::from(icon), index)));
        }
    }

    #[test]
    fn paths_convert_between_fernt_and_windows() {
        assert_eq!(fernt_to_windows("/FerNT/System32/terminal").as_deref(), Some("C:\\FerNT\\System32\\terminal"));
        assert_eq!(windows_to_fernt("C:\\FerNT\\System32\\terminal").as_deref(), Some("/FerNT/System32/terminal"));
        assert_eq!(windows_to_fernt("D:\\x"), None);
        assert_eq!(fernt_to_windows("relative"), None);
    }

    #[test]
    fn encode_read_roundtrip_with_icon_and_name() {
        let data = encode(
            "AXIS Terminal",
            "/FerNT/System32/terminal",
            "-l /FerNT",
            "/FerNT/System32",
            Some(("/FerNT/Share/Icons/terminal.ico", 0)),
        )
        .unwrap();
        let link = read(&data).unwrap();
        assert_eq!(link.name.as_deref(), Some("AXIS Terminal"));
        assert_eq!(link.target, "/FerNT/System32/terminal");
        assert_eq!(link.arguments, "-l /FerNT");
        assert_eq!(link.working_dir, "/FerNT/System32");
        assert_eq!(link.icon, Some((String::from("/FerNT/Share/Icons/terminal.ico"), 0)));
    }

    #[test]
    fn exe_icon_index_and_damage() {
        let data = encode(
            "PowerShell 7 (LTS)",
            "/Program Files/PowerShell/7/pwsh.exe",
            "-NoLogo",
            "/Program Files/PowerShell/7",
            Some(("/Program Files/PowerShell/7/pwsh.exe", 3)),
        )
        .unwrap();
        let link = read(&data).unwrap();
        assert_eq!(link.target, "/Program Files/PowerShell/7/pwsh.exe");
        assert_eq!(link.icon, Some((String::from("/Program Files/PowerShell/7/pwsh.exe"), 3)));
        assert!(read(&data[..40]).is_none());
        assert!(read(b"not a link").is_none());
        let plain = encode("Plain", "/FerNT/System32/files", "", "", None).unwrap();
        let parsed = read(&plain).unwrap();
        assert_eq!(parsed.name.as_deref(), Some("Plain"));
        assert_eq!(parsed.icon, None);
        assert_eq!(parsed.arguments, "");
    }
}
