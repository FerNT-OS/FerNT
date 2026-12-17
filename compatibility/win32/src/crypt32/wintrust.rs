//! wintrust.dll helpers that belong with crypt32's PE/hash code.
//!
//! WTHelperGetFileHash computes the file hash (the Authenticode digest for
//! PE images, skipping the checksum field and certificate table; the
//! plain SHA-256 of the content otherwise). Signature trust evaluation is
//! done by WinVerifyTrust, not by this helper.
use super::*;

const ERROR_MORE_DATA: u32 = 234;
const CALG_SHA_256: u32 = 0x800c;

fn pe_digest_ranges(data: &[u8]) -> Vec<(usize, usize)> {
    let mut skip = Vec::new();
    if data.len() < 0x40 || &data[..2] != b"MZ" {
        return skip;
    }
    let pe = u32::from_le_bytes([data[0x3c], data[0x3d], data[0x3e], data[0x3f]]) as usize;
    if pe + 24 > data.len() || &data[pe..pe + 4] != b"PE\0\0" {
        return skip;
    }
    let opt = pe + 24;
    let opt_size = u16::from_le_bytes([data[pe + 20], data[pe + 21]]) as usize;
    if opt_size < 2 || opt + 2 > data.len() {
        return skip;
    }
    let dirs = match u16::from_le_bytes([data[opt], data[opt + 1]]) {
        0x10b => 96usize,
        0x20b => 112usize,
        _ => return skip,
    };
    let cert_entry = opt + dirs + 4 * 8;
    if opt_size < dirs + 5 * 8 || cert_entry + 8 > data.len() {
        return skip;
    }
    skip.push((opt + 64, 4)); // OptionalHeader.CheckSum
    skip.push((cert_entry, 8)); // DataDirectory[SECURITY]
    let at = u32::from_le_bytes([data[cert_entry], data[cert_entry + 1], data[cert_entry + 2], data[cert_entry + 3]])
        as usize;
    let size =
        u32::from_le_bytes([data[cert_entry + 4], data[cert_entry + 5], data[cert_entry + 6], data[cert_entry + 7]])
            as usize;
    if size != 0 && at.checked_add(size).is_some_and(|end| end <= data.len()) {
        skip.push((at, size));
    }
    skip
}

fn file_hash(data: &[u8]) -> Vec<u8> {
    let skip = pe_digest_ranges(data);
    let mut h = <sha2::Sha256 as sha2::Digest>::new();
    if skip.is_empty() {
        sha2::Digest::update(&mut h, data);
    } else {
        let mut sorted = skip;
        sorted.sort_unstable();
        let mut at = 0usize;
        for (start, len) in sorted {
            if start > at {
                sha2::Digest::update(&mut h, &data[at..start]);
            }
            at = at.max(start.saturating_add(len));
        }
        if at < data.len() {
            sha2::Digest::update(&mut h, &data[at..]);
        }
    }
    sha2::Digest::finalize(h).to_vec()
}

/// WTHelperGetFileHash: hashes a file with SHA-256 (the Authenticode digest
/// for PE images) and writes the requested size / digest / ALG_ID.
extern "win64" fn WTHelperGetFileHash(
    filename: *const u16,
    flags: u32,
    _reserved: u64,
    hash: *mut u8,
    hash_size: *mut u32,
    hash_algid: *mut u32,
) -> i32 {
    if filename.is_null() || hash_size.is_null() || flags != 0 {
        return fail(ERROR_INVALID_PARAMETER, ERROR_INVALID_PARAMETER as i32);
    }
    // SAFETY: NULL or the caller's NUL-terminated UTF-16 path.
    let Some(win) = (unsafe { path::wide_to_string(filename) }) else {
        return fail(ERROR_INVALID_PARAMETER, ERROR_INVALID_PARAMETER as i32);
    };
    let Ok(os) = path::to_fernt(&win, &crate::kernel32::cwd_win()) else {
        return fail(ERROR_FILE_NOT_FOUND, ERROR_FILE_NOT_FOUND as i32);
    };
    let Ok(data) = os_std::fs::read(&os) else {
        return fail(ERROR_FILE_NOT_FOUND, ERROR_FILE_NOT_FOUND as i32);
    };
    let digest = file_hash(&data);
    // SAFETY: the caller's in/out hash size pointer.
    let cap = unsafe { *hash_size };
    // SAFETY: as above; report required size even when ERROR_MORE_DATA.
    unsafe { *hash_size = digest.len() as u32 };
    if !hash_algid.is_null() {
        // SAFETY: the caller's ALG_ID out pointer.
        unsafe { *hash_algid = CALG_SHA_256 };
    }
    if hash.is_null() {
        return 0;
    }
    if (cap as usize) < digest.len() {
        return fail(ERROR_MORE_DATA, ERROR_MORE_DATA as i32);
    }
    // SAFETY: the caller's buffer of at least digest.len() bytes.
    unsafe { core::ptr::copy_nonoverlapping(digest.as_ptr(), hash, digest.len()) };
    0
}

pub fn exports() -> Vec<(&'static str, u64)> {
    export_table![WTHelperGetFileHash]
}
