// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Firmware validation is not signature authentication; GPU initialization requires a reboot.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use crate::{amd, nvidia, Error};

/// Matches the kernel's per-image VFS/DMA limit.
pub const MAX_BLOB_BYTES: usize = 64 * 1024 * 1024;
pub const MIRRORS: [&str; 2] = [
    "https://gitlab.com/kernel-firmware/linux-firmware/-/raw/main",
    "https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git/plain",
];
const MAX_LINK_HOPS: usize = 8;
const MAX_LINK_BYTES: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Amd(fernt_amdgpu::FirmwareKind),
    Nvidia(fernt_nvidia::FirmwareKind),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Spec {
    pub path: &'static str,
    pub kind: Kind,
}

/// Sorted, unique union of the manifests used by the kernel drivers.
pub fn catalog() -> Vec<Spec> {
    let mut files = BTreeMap::new();
    for manifest in fernt_amdgpu::firmware_catalog() {
        for spec in *manifest {
            files.entry(spec.path).or_insert(Spec { path: spec.path, kind: Kind::Amd(spec.kind) });
        }
    }
    for manifest in fernt_nvidia::firmware_catalog() {
        for spec in *manifest {
            files.entry(spec.path).or_insert(Spec { path: spec.path, kind: Kind::Nvidia(spec.kind) });
        }
    }
    files.into_values().collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValidationError {
    Empty,
    Oversized,
    TextBody,
    Header(Error),
}

fn text_body(bytes: &[u8]) -> bool {
    let prefix = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    let prefix = prefix.trim_ascii_start();
    // Reject HTML/XML even if a response includes non-text bytes later on.
    if [b"<!doctype".as_slice(), b"<html", b"<?xml", b"<head", b"<body"]
        .iter()
        .any(|tag| prefix.get(..tag.len()).is_some_and(|p| p.eq_ignore_ascii_case(tag)))
    {
        return true;
    }
    core::str::from_utf8(bytes).is_ok_and(|s| s.chars().all(|c| !c.is_control() || c.is_whitespace()))
}

/// Validate a destination's declared kind, including binaries reached through symlinks.
/// Raw NVIDIA SEC2/FECS/GPCCS images and signatures have no universal container header;
/// do not interpret them as `nvfw_bin_hdr`. ELF and nvfw magic still require valid headers.
pub fn validate(spec: Spec, bytes: &[u8]) -> Result<(), ValidationError> {
    if bytes.is_empty() {
        return Err(ValidationError::Empty);
    }
    if bytes.len() > MAX_BLOB_BYTES {
        return Err(ValidationError::Oversized);
    }
    if text_body(bytes) {
        return Err(ValidationError::TextBody);
    }
    match spec.kind {
        Kind::Amd(kind) => validate_amd(kind, bytes),
        Kind::Nvidia(kind) => validate_nvidia(kind, bytes),
    }
    .map_err(ValidationError::Header)
}

fn validate_amd(kind: fernt_amdgpu::FirmwareKind, bytes: &[u8]) -> Result<(), Error> {
    use fernt_amdgpu::FirmwareKind as K;
    let common = amd::CommonFirmwareHeader::parse(bytes)?;
    let version = (common.header.header_version_major, common.header.header_version_minor);
    match kind {
        K::Psp => match version {
            (1, 0) => amd::PspFirmwareHeaderV1_0::parse(bytes).map(|_| ()),
            (1, 1) => amd::PspFirmwareHeaderV1_1::parse(bytes).map(|_| ()),
            (2, 0) => amd::PspFirmwareHeaderV2_0::parse(bytes).map(|_| ()),
            _ => Err(Error::UnsupportedVersion),
        },
        K::Sdma => match version.0 {
            1 => amd::SdmaFirmwareHeaderV1_0::parse(bytes).map(|_| ()),
            2 => amd::SdmaFirmwareHeaderV2_0::parse(bytes).map(|_| ()),
            _ => Err(Error::UnsupportedVersion),
        },
        K::Rlc => amd::RlcFirmwareHeaderV2_0::parse(bytes).map(|_| ()),
        K::Gfx => amd::GfxFirmwareHeaderV1_0::parse(bytes).map(|_| ()),
        K::Smc => amd::SmcFirmwareHeaderV1_0::parse(bytes).map(|_| ()),
        K::Mc => amd::McFirmwareHeaderV1_0::parse(bytes).map(|_| ()),
        K::Ta => match version {
            (1, 0) => amd::TaFirmwareHeaderV1_0::parse(bytes).map(|_| ()),
            (2, 0) => amd::TaFirmwareHeaderV2_0::parse(bytes).map(|_| ()),
            _ => Err(Error::UnsupportedVersion),
        },
        K::Common => Ok(()),
    }
}

fn validate_nvidia(kind: fernt_nvidia::FirmwareKind, bytes: &[u8]) -> Result<(), Error> {
    use fernt_nvidia::FirmwareKind as K;
    if bytes.starts_with(b"\x7fELF") {
        let class = bytes.get(4).copied().unwrap_or(0);
        let min_len = match class {
            1 => 52,
            2 => 64,
            _ => return Err(Error::UnsupportedVersion),
        };
        if bytes.len() < min_len || bytes.get(5) != Some(&1) {
            return Err(Error::UnsupportedVersion);
        }
        return Ok(());
    }
    if bytes.starts_with(&nvidia::FW_BIN_MAGIC.to_le_bytes()) || matches!(kind, K::Gsp | K::AcrUcode) {
        match nvidia::FwBinHeaderV1::parse(bytes) {
            Ok(_) => return Ok(()),
            Err(Error::SizeMismatch) if bytes.len() >= nvidia::FW_BIN_HEADER_BYTES => {
                let ver = crate::u32_at(bytes, 4)?;
                let bin_size = crate::u32_at(bytes, 8)? as usize;
                let hdr_off = crate::u32_at(bytes, 12)? as usize;
                let data_off = crate::u32_at(bytes, 16)? as usize;
                let data_size = crate::u32_at(bytes, 20)? as usize;
                let data_end = data_off.checked_add(data_size).ok_or(Error::InvalidBound)?;
                if ver == 1
                    && hdr_off >= nvidia::FW_BIN_HEADER_BYTES
                    && hdr_off <= data_off
                    && data_size > 0
                    && data_end == bytes.len()
                    && bin_size <= bytes.len().next_multiple_of(256)
                {
                    return Ok(());
                }
                return Err(Error::SizeMismatch);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Paths are relative to the firmware root. Reads must be bounded even if metadata lies.
/// `publish` must atomically replace a destination only after writing and syncing a
/// sibling staging file. On any error it must leave the previous destination intact.
pub trait Store {
    fn read(&mut self, path: &str, max_bytes: usize) -> Result<Option<Vec<u8>>, String>;
    fn publish(&mut self, path: &str, bytes: &[u8]) -> Result<(), String>;
}

/// Fetch only a bounded response body. Network, HTTP and size errors are ordinary failures.
pub trait Transport {
    fn fetch(&mut self, url: &str, max_bytes: usize) -> Result<Vec<u8>, String>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Installed,
    Reused,
    Failed(Vec<String>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileResult {
    pub path: &'static str,
    pub outcome: Outcome,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub installed: usize,
    pub reused: usize,
    pub failed: usize,
    pub files: Vec<FileResult>,
}

impl Report {
    /// Complete only when every unique catalog entry was validated and stored.
    pub fn complete(&self) -> bool {
        !self.files.is_empty()
            && self.failed == 0
            && self.files.len() == catalog().len()
            && self.installed + self.reused == self.files.len()
    }

    fn record(&mut self, spec: Spec, outcome: Outcome) {
        match &outcome {
            Outcome::Installed => self.installed += 1,
            Outcome::Reused => self.reused += 1,
            Outcome::Failed(_) => self.failed += 1,
        }
        self.files.push(FileResult { path: spec.path, outcome });
    }
}

/// Emitted before and after each file, including reused files and independent failures.
/// `outcome == None` means the current file is being checked/fetched.
pub struct Progress<'a> {
    pub path: &'static str,
    pub total: usize,
    pub installed: usize,
    pub reused: usize,
    pub failed: usize,
    pub outcome: Option<&'a Outcome>,
}

fn existing(store: &mut impl Store, spec: Spec) -> Result<bool, String> {
    match store.read(spec.path, MAX_BLOB_BYTES)? {
        Some(bytes) => validate(spec, &bytes).map(|_| true).map_err(|e| format!("existing: {e:?}")),
        None => Ok(false),
    }
}

/// Verify installed state once outside rendering. Missing/invalid files are not complete.
pub fn inspect(store: &mut impl Store) -> Report {
    let mut report = Report::default();
    for spec in catalog() {
        let outcome = match existing(store, spec) {
            Ok(true) => Outcome::Reused,
            Ok(false) => Outcome::Failed(vec![String::from("missing")]),
            Err(e) => Outcome::Failed(vec![e]),
        };
        report.record(spec, outcome);
    }
    report
}

/// Reuse valid files; repair missing/invalid ones independently across both vendors.
/// Retry both mirrors on transport, symlink or validation failure. Publication failure
/// is local, not a mirror failure. Never delete a destination before replacing it.
pub fn install(
    store: &mut impl Store,
    transport: &mut impl Transport,
    progress: &mut impl FnMut(Progress<'_>),
) -> Report {
    let files = catalog();
    let mut report = Report::default();
    for spec in &files {
        progress(Progress {
            path: spec.path,
            total: files.len(),
            installed: report.installed,
            reused: report.reused,
            failed: report.failed,
            outcome: None,
        });
        let outcome = repair(store, transport, *spec);
        report.record(*spec, outcome);
        progress(Progress {
            path: spec.path,
            total: files.len(),
            installed: report.installed,
            reused: report.reused,
            failed: report.failed,
            outcome: report.files.last().map(|f| &f.outcome),
        });
    }
    report
}

fn repair(store: &mut impl Store, transport: &mut impl Transport, spec: Spec) -> Outcome {
    let mut errors = Vec::new();
    match existing(store, spec) {
        Ok(true) => return Outcome::Reused,
        Ok(false) => {}
        Err(e) => errors.push(e),
    }
    for mirror in MIRRORS {
        match fetch_valid(transport, mirror, spec) {
            Ok(bytes) => {
                return match store.publish(spec.path, &bytes) {
                    Ok(()) => Outcome::Installed,
                    Err(e) => {
                        errors.push(format!("publish: {e}"));
                        Outcome::Failed(errors)
                    }
                };
            }
            Err(e) => errors.push(format!("{mirror}: {e}")),
        }
    }
    Outcome::Failed(errors)
}

fn fetch_valid(transport: &mut impl Transport, mirror: &str, spec: Spec) -> Result<Vec<u8>, String> {
    let mut path = spec.path.to_string();
    let mut seen = vec![path.clone()];
    for hop in 0..=MAX_LINK_HOPS {
        let bytes = transport.fetch(&format!("{mirror}/{path}"), MAX_BLOB_BYTES).map_err(|e| format!("{path}: {e}"))?;
        // Size is checked again: adapters, including test adapters, are not trusted validators.
        if !bytes.is_empty() && bytes.len() <= MAX_LINK_BYTES && text_body(&bytes) {
            let target = link_target(&path, &bytes).map_err(|e| format!("{path}: {e}"))?;
            if seen.contains(&target) {
                return Err(format!("{path}: symlink cycle"));
            }
            if hop == MAX_LINK_HOPS {
                return Err(format!("{path}: too many symlink hops"));
            }
            seen.push(target.clone());
            path = target;
            continue;
        }
        validate(spec, &bytes).map_err(|e| format!("{path}: validation {e:?}"))?;
        return Ok(bytes);
    }
    Err(String::from("too many symlink hops"))
}

/// Accept only relative ASCII .bin targets that normalize inside the same vendor tree.
/// Reject URLs, encoded traversal, whitespace, empty segments and escaping the vendor,
/// even if later segments would re-enter it. Targets are never installed as text.
fn link_target(path: &str, bytes: &[u8]) -> Result<String, &'static str> {
    let text = core::str::from_utf8(bytes).map_err(|_| "invalid symlink body")?;
    let text = text.strip_suffix('\n').unwrap_or(text);
    if text.is_empty()
        || text.len() > MAX_LINK_BYTES
        || text.starts_with('/')
        || !text.ends_with(".bin")
        || !text.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
    {
        return Err("not a safe relative .bin symlink");
    }
    let mut parts: Vec<&str> = path.split('/').collect();
    parts.pop();
    let vendor = parts.first().copied().ok_or("missing vendor tree")?;
    for part in text.split('/') {
        match part {
            "" => return Err("empty symlink segment"),
            "." => {}
            ".." => {
                if parts.len() <= 1 {
                    return Err("symlink escapes vendor tree");
                }
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    if parts.first().copied() != Some(vendor) || parts.len() < 2 {
        return Err("symlink escapes vendor tree");
    }
    let target = parts.join("/");
    if target.len() > MAX_LINK_BYTES {
        return Err("symlink path too long");
    }
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct MemoryStore {
        blobs: BTreeMap<String, Vec<u8>>,
        reads: usize,
        published: Vec<String>,
        fail_publish: Option<&'static str>,
        fail_read: Option<&'static str>,
    }

    impl Store for MemoryStore {
        fn read(&mut self, path: &str, max_bytes: usize) -> Result<Option<Vec<u8>>, String> {
            self.reads += 1;
            if self.fail_read == Some(path) {
                return Err(String::from("read denied"));
            }
            let bytes = self.blobs.get(path).cloned();
            if bytes.as_ref().is_some_and(|b| b.len() > max_bytes) {
                return Err(String::from("too large"));
            }
            Ok(bytes)
        }

        fn publish(&mut self, path: &str, bytes: &[u8]) -> Result<(), String> {
            if self.fail_publish == Some(path) {
                return Err(String::from("staging sync/rename failed"));
            }
            self.blobs.insert(path.to_string(), bytes.to_vec());
            self.published.push(path.to_string());
            Ok(())
        }
    }

    #[derive(Default)]
    struct MockTransport {
        responses: BTreeMap<String, Result<Vec<u8>, String>>,
        requests: Vec<String>,
    }

    impl MockTransport {
        fn respond(&mut self, mirror: usize, path: &str, response: Result<Vec<u8>, String>) {
            self.responses.insert(format!("{}/{path}", MIRRORS[mirror]), response);
        }

        fn all_valid() -> Self {
            let mut transport = Self::default();
            for spec in catalog() {
                transport.respond(0, spec.path, Ok(blob(spec)));
            }
            transport
        }
    }

    impl Transport for MockTransport {
        fn fetch(&mut self, url: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
            assert_eq!(max_bytes, MAX_BLOB_BYTES);
            self.requests.push(url.to_string());
            self.responses.get(url).cloned().unwrap_or_else(|| Err(String::from("HTTP 404")))
        }
    }

    fn put(bytes: &mut [u8], at: usize, value: u32) {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn blob(spec: Spec) -> Vec<u8> {
        match spec.kind {
            Kind::Amd(kind) => {
                use fernt_amdgpu::FirmwareKind as K;
                let header = match kind {
                    K::Psp | K::Gfx => 44,
                    K::Sdma => 48,
                    K::Rlc => 104,
                    K::Smc => 36,
                    K::Mc => 40,
                    K::Ta => 92,
                    K::Common => 32,
                };
                let mut bytes = vec![0; 192];
                put(&mut bytes, 0, 192);
                put(&mut bytes, 4, header);
                put(&mut bytes, 8, if kind == K::Rlc { 2 } else { 1 });
                put(&mut bytes, 20, 64);
                put(&mut bytes, 24, 128);
                bytes
            }
            Kind::Nvidia(kind) => {
                use fernt_nvidia::FirmwareKind as K;
                if matches!(kind, K::Gsp | K::AcrUcode) {
                    let mut bytes = vec![0; 128];
                    for (at, value) in [(0, nvidia::FW_BIN_MAGIC), (4, 1), (8, 128), (12, 24), (16, 64), (20, 64)] {
                        put(&mut bytes, at, value);
                    }
                    bytes
                } else {
                    vec![0x80, 0, 0xff, 1, 2, 3, 4, 5]
                }
            }
        }
    }

    fn run(store: &mut MemoryStore, transport: &mut MockTransport) -> Report {
        install(store, transport, &mut |_| {})
    }

    #[test]
    #[ignore = "requires a downloaded catalog in FERNT_FIRMWARE_TEST_ROOT"]
    fn validates_downloaded_catalog() {
        let root = std::env::var("FERNT_FIRMWARE_TEST_ROOT").expect("FERNT_FIRMWARE_TEST_ROOT");
        for spec in catalog() {
            let bytes = std::fs::read(format!("{root}/{}", spec.path)).expect(spec.path);
            assert_eq!(validate(spec, &bytes), Ok(()), "{}", spec.path);
        }
    }

    #[test]
    fn full_catalog_is_unique_and_uses_every_authoritative_manifest() {
        let files = catalog();
        assert_eq!(files.len(), 70);
        assert_eq!(files.iter().filter(|s| matches!(s.kind, Kind::Amd(_))).count(), 46);
        assert_eq!(files.iter().filter(|s| matches!(s.kind, Kind::Nvidia(_))).count(), 24);
        assert!(files.windows(2).all(|pair| pair[0].path < pair[1].path));
        for manifest in fernt_amdgpu::firmware_catalog() {
            for spec in *manifest {
                assert!(files.contains(&Spec { path: spec.path, kind: Kind::Amd(spec.kind) }));
            }
        }
        for manifest in fernt_nvidia::firmware_catalog() {
            for spec in *manifest {
                assert!(files.contains(&Spec { path: spec.path, kind: Kind::Nvidia(spec.kind) }));
            }
        }
        assert_eq!(files.iter().filter(|s| matches!(s.kind, Kind::Nvidia(fernt_nvidia::FirmwareKind::Gsp))).count(), 2);
        assert!(files.iter().filter(|s| matches!(s.kind, Kind::Nvidia(_))).all(|s| s.path.ends_with("-570.144.bin")));
        let mut store = MemoryStore::default();
        let mut transport = MockTransport::all_valid();
        let report = run(&mut store, &mut transport);
        assert_eq!((report.installed, report.reused, report.failed), (70, 0, 0));
        assert!(report.complete());
        assert_eq!(transport.requests.len(), 70);
        assert_eq!(store.published.len(), 70);
        assert!(inspect(&mut store).complete());
    }

    #[test]
    fn retries_network_and_malformed_body_failures_on_second_mirror() {
        let mut store = MemoryStore::default();
        let mut transport = MockTransport::all_valid();
        let files = catalog();
        for (spec, bad) in [
            (files[0], Err(String::from("network timeout"))),
            (files[1], Ok(b"<!DOCTYPE html><html>challenge</html>".to_vec())),
            (files[2], Ok(vec![0; 12])),
        ] {
            transport.respond(0, spec.path, bad);
            transport.respond(1, spec.path, Ok(blob(spec)));
        }
        let report = run(&mut store, &mut transport);
        assert!(report.complete());
        assert_eq!(transport.requests.len(), files.len() + 3);
        for spec in files.iter().take(3) {
            assert_eq!(store.blobs.get(spec.path), Some(&blob(*spec)));
            assert!(transport.requests.contains(&format!("{}/{}", MIRRORS[1], spec.path)));
        }
    }

    #[test]
    fn failures_are_independent_and_progress_covers_both_vendors() {
        let mut store = MemoryStore::default();
        let mut transport = MockTransport::default();
        let files = catalog();
        let amd = files[1];
        let nv = *files.last().unwrap();
        transport.respond(0, amd.path, Ok(blob(amd)));
        transport.respond(0, nv.path, Ok(blob(nv)));
        let mut starts = Vec::new();
        let mut finishes = Vec::new();
        let report = install(&mut store, &mut transport, &mut |p| {
            assert_eq!(p.total, files.len());
            if p.outcome.is_none() {
                starts.push(p.path);
            } else {
                finishes.push((p.path, p.installed + p.reused + p.failed));
            }
        });
        assert_eq!(starts, files.iter().map(|s| s.path).collect::<Vec<_>>());
        assert_eq!(finishes.len(), files.len());
        assert!(finishes.iter().enumerate().all(|(i, (_, count))| *count == i + 1));
        assert_eq!((report.installed, report.reused, report.failed), (2, 0, 68));
        assert!(!report.complete());
        assert!(store.blobs.contains_key(amd.path));
        assert!(store.blobs.contains_key(nv.path));
        assert!(matches!(&report.files[0].outcome, Outcome::Failed(errors) if errors.len() == 2));
        assert!(!inspect(&mut store).complete());
        let mut retry = MockTransport::all_valid();
        let repaired = run(&mut store, &mut retry);
        assert_eq!((repaired.installed, repaired.reused, repaired.failed), (68, 2, 0));
        assert!(repaired.complete());
        assert_eq!(retry.requests.len(), 68);
        assert!(!retry.requests.contains(&format!("{}/{}", MIRRORS[0], amd.path)));
        assert!(!retry.requests.contains(&format!("{}/{}", MIRRORS[0], nv.path)));
    }

    #[test]
    fn reuse_valid_files_and_retry_only_missing_or_invalid_files() {
        let files = catalog();
        let mut store = MemoryStore::default();
        for spec in &files {
            store.blobs.insert(spec.path.to_string(), blob(*spec));
        }
        let before = store.blobs.clone();
        let mut transport = MockTransport::default();
        let report = run(&mut store, &mut transport);
        assert!(report.complete());
        assert_eq!(report.reused, files.len());
        assert!(transport.requests.is_empty());
        assert!(store.published.is_empty());
        assert_eq!(store.blobs, before);
        store.blobs.remove(files[0].path);
        store.blobs.insert(files[1].path.to_string(), b"not firmware".to_vec());
        assert_eq!(inspect(&mut store).failed, 2);
        for spec in files.iter().take(2) {
            transport.respond(0, spec.path, Ok(blob(*spec)));
        }
        let repaired = run(&mut store, &mut transport);
        assert_eq!((repaired.installed, repaired.reused, repaired.failed), (2, 68, 0));
        assert!(repaired.complete());
        assert_eq!(transport.requests.len(), 2);
        assert_eq!(store.blobs, before);
    }

    #[test]
    fn failed_publication_and_download_preserve_old_destinations() {
        let files = catalog();
        let mut store = MemoryStore::default();
        let old = b"old invalid blob".to_vec();
        store.blobs.insert(files[0].path.to_string(), old.clone());
        store.blobs.insert(files[1].path.to_string(), old.clone());
        store.fail_publish = Some(files[0].path);
        let mut transport = MockTransport::default();
        transport.respond(0, files[0].path, Ok(blob(files[0])));
        let report = run(&mut store, &mut transport);
        assert!(!report.complete());
        assert_eq!(store.blobs.get(files[0].path), Some(&old));
        assert_eq!(store.blobs.get(files[1].path), Some(&old));
        assert!(matches!(&report.files[0].outcome, Outcome::Failed(e) if e.last().unwrap().starts_with("publish:")));
        assert!(store.published.is_empty());
    }

    #[test]
    fn read_failure_does_not_block_repair_or_other_files() {
        let mut store = MemoryStore::default();
        store.fail_read = Some(catalog()[0].path);
        let mut transport = MockTransport::all_valid();
        assert!(run(&mut store, &mut transport).complete());
    }

    #[test]
    fn follows_relative_symlinks_and_installs_binary_at_original_path() {
        let spec = catalog().into_iter().find(|s| s.path == "nvidia/tu116/gsp/booter_load-570.144.bin").unwrap();
        let target = "nvidia/tu102/gsp/booter_load-570.144.bin";
        let mut transport = MockTransport::all_valid();
        transport.respond(0, spec.path, Ok(b"../../tu102/gsp/booter_load-570.144.bin".to_vec()));
        transport.respond(0, target, Ok(b"booter_unload-570.144.bin\n".to_vec()));
        transport.respond(0, "nvidia/tu102/gsp/booter_unload-570.144.bin", Ok(blob(spec)));
        let mut store = MemoryStore::default();
        store.blobs.insert(spec.path.to_string(), b"../../tu102/gsp/booter_load-570.144.bin".to_vec());
        assert!(run(&mut store, &mut transport).complete());
        assert_eq!(store.blobs.get(spec.path), Some(&blob(spec)));
        assert_eq!(store.published.iter().filter(|p| p.as_str() == spec.path).count(), 1);
    }

    #[test]
    fn rejects_symlink_escape_urls_cycles_and_excessive_hops_with_fallback() {
        let spec = catalog()[0];
        for target in [
            "/amdgpu/other.bin",
            "../nvidia/other.bin",
            "../amdgpu/other.bin",
            "https://example.com/x.bin",
            "a//x.bin",
            "a/%2e%2e/x.bin",
            "a\\x.bin",
            "other.bin\nextra",
            "other.bin ",
        ] {
            assert!(link_target(spec.path, target.as_bytes()).is_err(), "{target}");
        }
        assert_eq!(link_target(spec.path, b"./other.bin"), Ok(String::from("amdgpu/other.bin")));
        for cycle in [true, false] {
            let mut transport = MockTransport::default();
            transport.respond(0, spec.path, Ok(b"link0.bin".to_vec()));
            for hop in 0..=MAX_LINK_HOPS {
                let body =
                    if cycle && hop == 1 { b"link0.bin".to_vec() } else { format!("link{}.bin", hop + 1).into_bytes() };
                transport.respond(0, &format!("amdgpu/link{hop}.bin"), Ok(body));
            }
            assert!(fetch_valid(&mut transport, MIRRORS[0], spec).is_err());
            assert!(transport.requests.len() <= MAX_LINK_HOPS + 1);
            transport.respond(1, spec.path, Ok(blob(spec)));
            let mut store = MemoryStore::default();
            assert_eq!(repair(&mut store, &mut transport, spec), Outcome::Installed);
            assert_eq!(store.blobs.get(spec.path), Some(&blob(spec)));
        }
    }

    #[test]
    fn broken_and_malformed_symlink_targets_retry_from_original_path() {
        let spec = catalog()[0];
        for target_response in [Err(String::from("network timeout")), Ok(vec![0; 12])] {
            let mut transport = MockTransport::default();
            transport.respond(0, spec.path, Ok(b"other.bin".to_vec()));
            transport.respond(0, "amdgpu/other.bin", target_response);
            transport.respond(1, spec.path, Ok(blob(spec)));
            let mut store = MemoryStore::default();
            assert_eq!(repair(&mut store, &mut transport, spec), Outcome::Installed);
            assert_eq!(store.blobs.get(spec.path), Some(&blob(spec)));
            assert_eq!(transport.requests.len(), 3);
            assert_eq!(transport.requests[2], format!("{}/{}", MIRRORS[1], spec.path));
        }
    }

    #[test]
    fn unsafe_or_broken_symlinks_never_publish_text() {
        let spec = catalog()[0];
        for body in [b"../nvidia/x.bin".as_slice(), b"missing.bin", b"<!DOCTYPE html>"] {
            let mut transport = MockTransport::default();
            transport.respond(0, spec.path, Ok(body.to_vec()));
            let mut store = MemoryStore::default();
            assert!(matches!(repair(&mut store, &mut transport, spec), Outcome::Failed(_)));
            assert!(store.blobs.is_empty());
            assert!(store.published.is_empty());
        }
    }

    #[test]
    fn validates_required_headers_but_accepts_raw_nvidia_subimages() {
        let files = catalog();
        let amd = files[0];
        let gsp = *files.iter().find(|s| matches!(s.kind, Kind::Nvidia(fernt_nvidia::FirmwareKind::Gsp))).unwrap();
        let raw =
            *files.iter().find(|s| matches!(s.kind, Kind::Nvidia(fernt_nvidia::FirmwareKind::Bootloader))).unwrap();
        assert_eq!(validate(raw, &blob(raw)), Ok(()));
        for spec in [amd, gsp, raw] {
            assert_eq!(validate(spec, b""), Err(ValidationError::Empty));
            assert_eq!(validate(spec, b"upstream error response"), Err(ValidationError::TextBody));
            assert_eq!(validate(spec, b"\xef\xbb\xbf <HTML>bad\0"), Err(ValidationError::TextBody));
        }
        assert!(validate(amd, &[0; 24]).is_err());
        assert!(validate(gsp, &blob(raw)).is_err());
        let mut invalid = blob(gsp);
        put(&mut invalid, 16, u32::MAX);
        assert_eq!(validate(gsp, &invalid), Err(ValidationError::Header(Error::InvalidBound)));
        assert_eq!(validate(raw, &invalid), Err(ValidationError::Header(Error::InvalidBound)));
        let mut elf = vec![0; 64];
        elf[..6].copy_from_slice(b"\x7fELF\x02\x01");
        assert_eq!(validate(gsp, &elf), Ok(()));
        assert!(validate(gsp, &elf[..63]).is_err());
        elf[5] = 2;
        assert!(validate(gsp, &elf).is_err());
        let oversized = vec![0; MAX_BLOB_BYTES + 1];
        assert_eq!(validate(raw, &oversized), Err(ValidationError::Oversized));
        let mut transport = MockTransport::default();
        transport.respond(0, raw.path, Ok(oversized));
        transport.respond(1, raw.path, Ok(blob(raw)));
        assert!(fetch_valid(&mut transport, MIRRORS[0], raw).unwrap_err().contains("Oversized"));
        assert_eq!(repair(&mut MemoryStore::default(), &mut transport, raw), Outcome::Installed);
    }
}
