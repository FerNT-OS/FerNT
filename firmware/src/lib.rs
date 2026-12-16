// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Bounds-checked parsers for official AMD and NVIDIA GPU firmware headers.
//!
//! The structs mirror the binary layouts used by `linux-firmware`:
//!
//! * AMD: `common_firmware_header` and the PSP, SDMA, RLC and GFX sub-headers
//!   from `drivers/gpu/drm/amd/amdgpu/amdgpu_ucode.h`.
//! * NVIDIA: `nvfw_bin_hdr`, `nvfw_bl_desc`, the HS descriptors and Falcon
//!   context-switch bootloader descriptors used by Turing/Ampere/Ada images.
//!
//! Every field is read with checked little-endian helpers. The crate forbids
//! `unsafe` and never panics on malformed input: all lengths, offsets and
//! arithmetic are checked before slicing. Layout validation does not
//! authenticate a blob; the GPU's PSP/Falcon hardware verifies signatures.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(test)]
extern crate std;

pub mod amd;
pub mod install;
pub mod nvidia;

/// Parse failure shared by both firmware formats.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The buffer is shorter than a required header or field.
    Truncated,
    /// A vendor-defined signature or magic value did not match.
    BadMagic,
    /// The header names an unsupported format version.
    UnsupportedVersion,
    /// The declared total size does not match the bytes supplied.
    SizeMismatch,
    /// A header size, entry count or alignment field is invalid.
    InvalidHeaderSize,
    /// An offset/size pair leaves the buffer or overflows `usize`.
    InvalidBound,
    /// A field must be a multiple of four bytes.
    Unaligned,
    /// An entry count is too large to fit the bounded parser.
    TooManyEntries,
}

pub(crate) fn u16_at(bytes: &[u8], offset: usize) -> Result<u16, Error> {
    let end = offset.checked_add(2).ok_or(Error::InvalidBound)?;
    let raw = bytes.get(offset..end).ok_or(Error::Truncated)?;
    let raw: [u8; 2] = raw.try_into().map_err(|_| Error::Truncated)?;
    Ok(u16::from_le_bytes(raw))
}

pub(crate) fn u32_at(bytes: &[u8], offset: usize) -> Result<u32, Error> {
    let end = offset.checked_add(4).ok_or(Error::InvalidBound)?;
    let raw = bytes.get(offset..end).ok_or(Error::Truncated)?;
    let raw: [u8; 4] = raw.try_into().map_err(|_| Error::Truncated)?;
    Ok(u32::from_le_bytes(raw))
}

/// Checked `[offset, offset + len)` span inside `total` bytes.
pub(crate) fn checked_span(total: usize, offset: u32, len: u32) -> Result<core::ops::Range<usize>, Error> {
    let start = offset as usize;
    let end = start.checked_add(len as usize).ok_or(Error::InvalidBound)?;
    if start < offset as usize || end > total {
        return Err(Error::InvalidBound);
    }
    Ok(start..end)
}

/// Standard IEEE CRC-32 (reflected polynomial `0xEDB88320`), used to expose
/// the AMD header CRC for callers that choose to check it. This parser checks
/// sizes and bounds strictly but does not reject blobs on this field because
/// upstream's own loader only validates `size_bytes`.
pub fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_known_vectors() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32_ieee(b""), 0);
        assert_eq!(crc32_ieee(b"fernt"), 0x27CB_3DF3);
    }

    #[test]
    fn checked_span_rejects_overflow_and_escape() {
        assert_eq!(checked_span(64, 8, 16), Ok(8..24));
        assert_eq!(checked_span(16, 8, 8), Ok(8..16));
        assert_eq!(checked_span(16, 8, 9), Err(Error::InvalidBound));
        assert_eq!(checked_span(16, u32::MAX - 1, 8), Err(Error::InvalidBound));
    }
}
