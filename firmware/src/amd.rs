// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! AMD GPU firmware headers (`linux-firmware/amdgpu/*.bin`).
//!
//! Layouts follow `drivers/gpu/drm/amd/amdgpu/amdgpu_ucode.h`. The common
//! header is 32 bytes; feature headers extend it by a fixed number of little
//! endian fields. All parsers check the declared total size, header size,
//! payload range and any variable-length descriptor table before returning.

use crate::{checked_span, u16_at, u32_at, Error};

/// Size of `struct common_firmware_header`.
pub const COMMON_HEADER_BYTES: usize = 32;

/// `struct common_firmware_header` (version 1.x family used by the blobs
/// loaded here).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommonFirmwareHeader {
    /// Entire file size, including this header and all payloads.
    pub size_bytes: u32,
    /// Size of the header that precedes the payload.
    pub header_size_bytes: u32,
    pub header_version_major: u16,
    pub header_version_minor: u16,
    pub ip_version_major: u16,
    pub ip_version_minor: u16,
    pub ucode_version: u32,
    pub ucode_size_bytes: u32,
    pub ucode_array_offset_bytes: u32,
    pub crc32: u32,
}

/// A validated AMD firmware blob with checked views of its header and ucode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommonBlob<'a> {
    pub header: CommonFirmwareHeader,
    /// The complete file, truncated to `size_bytes` (which equals its length).
    pub raw: &'a [u8],
    /// Bytes after the common header up to `header_size_bytes`.
    pub subheader: &'a [u8],
    /// The primary microcode payload.
    pub ucode: &'a [u8],
}

impl CommonFirmwareHeader {
    /// Reads and validates `size_bytes == bytes.len()` plus all common bounds.
    pub fn parse<'a>(bytes: &'a [u8]) -> Result<CommonBlob<'a>, Error> {
        if bytes.len() < COMMON_HEADER_BYTES {
            return Err(Error::Truncated);
        }
        let size_bytes = u32_at(bytes, 0)?;
        let size = size_bytes as usize;
        if size != bytes.len() {
            return Err(Error::SizeMismatch);
        }
        let header_size_bytes = u32_at(bytes, 4)?;
        let header_size = header_size_bytes as usize;
        if header_size < COMMON_HEADER_BYTES || header_size > size || !header_size.is_multiple_of(4) {
            return Err(Error::InvalidHeaderSize);
        }
        let header = Self {
            size_bytes,
            header_size_bytes,
            header_version_major: u16_at(bytes, 8)?,
            header_version_minor: u16_at(bytes, 10)?,
            ip_version_major: u16_at(bytes, 12)?,
            ip_version_minor: u16_at(bytes, 14)?,
            ucode_version: u32_at(bytes, 16)?,
            ucode_size_bytes: u32_at(bytes, 20)?,
            ucode_array_offset_bytes: u32_at(bytes, 24)?,
            crc32: u32_at(bytes, 28)?,
        };
        if header.ucode_size_bytes == 0 {
            return Err(Error::InvalidBound);
        }
        let ucode_offset = header.ucode_array_offset_bytes as usize;
        let ucode_end = ucode_offset.checked_add(header.ucode_size_bytes as usize).ok_or(Error::InvalidBound)?;
        if ucode_offset < header_size || ucode_end > size {
            return Err(Error::InvalidBound);
        }
        let raw = bytes.get(..size).ok_or(Error::Truncated)?;
        let subheader = raw.get(COMMON_HEADER_BYTES..header_size).ok_or(Error::InvalidHeaderSize)?;
        let ucode = raw.get(ucode_offset..ucode_end).ok_or(Error::InvalidBound)?;
        Ok(CommonBlob { header, raw, subheader, ucode })
    }
}

/// A parsed feature header paired with the common blob it was read from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Parsed<'a, H> {
    pub header: H,
    pub blob: CommonBlob<'a>,
}

fn require_header(blob: &CommonBlob<'_>, bytes: usize) -> Result<(), Error> {
    if (blob.header.header_size_bytes as usize) < bytes {
        return Err(Error::InvalidHeaderSize);
    }
    Ok(())
}

fn read_sub<H: Copy>(
    blob: CommonBlob<'_>,
    build: impl FnOnce(&[u8]) -> Result<H, Error>,
) -> Result<Parsed<'_, H>, Error> {
    let header = build(blob.raw)?;
    Ok(Parsed { header, blob })
}

fn desc_at(bytes: &[u8], offset: usize) -> Result<PspLegacyBinDesc, Error> {
    let end = offset.checked_add(12).ok_or(Error::InvalidBound)?;
    if end > bytes.len() {
        return Err(Error::Truncated);
    }
    Ok(PspLegacyBinDesc {
        fw_version: u32_at(bytes, offset)?,
        offset_bytes: u32_at(bytes, offset + 4)?,
        size_bytes: u32_at(bytes, offset + 8)?,
    })
}

fn validate_desc(bytes: &[u8], desc: &PspLegacyBinDesc) -> Result<(), Error> {
    let _ = checked_span(bytes.len(), desc.offset_bytes, desc.size_bytes)?;
    Ok(())
}

/// `struct psp_fw_legacy_bin_desc`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PspLegacyBinDesc {
    pub fw_version: u32,
    pub offset_bytes: u32,
    pub size_bytes: u32,
}

/// `struct psp_fw_bin_desc` (used by variable-length PSP v2 tables).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PspFwBinDesc {
    pub fw_type: u32,
    pub fw_version: u32,
    pub offset_bytes: u32,
    pub size_bytes: u32,
}

impl PspFwBinDesc {
    pub fn parse(bytes: &[u8], offset: usize) -> Result<Self, Error> {
        let end = offset.checked_add(16).ok_or(Error::InvalidBound)?;
        if end > bytes.len() {
            return Err(Error::Truncated);
        }
        let desc = Self {
            fw_type: u32_at(bytes, offset)?,
            fw_version: u32_at(bytes, offset + 4)?,
            offset_bytes: u32_at(bytes, offset + 8)?,
            size_bytes: u32_at(bytes, offset + 12)?,
        };
        let _ = checked_span(bytes.len(), desc.offset_bytes, desc.size_bytes)?;
        Ok(desc)
    }
}

/// `struct psp_firmware_header_v1_0`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PspFirmwareHeaderV1_0 {
    pub header: CommonFirmwareHeader,
    pub sos: PspLegacyBinDesc,
}

impl PspFirmwareHeaderV1_0 {
    pub fn parse<'a>(bytes: &'a [u8]) -> Result<Parsed<'a, Self>, Error> {
        let blob = CommonFirmwareHeader::parse(bytes)?;
        require_header(&blob, 44)?;
        let sos = desc_at(blob.raw, 32)?;
        validate_desc(blob.raw, &sos)?;
        let header = Self { header: blob.header, sos };
        read_sub(blob, |_| Ok(header))
    }

    /// SOS payload described by this header.
    pub fn sos<'a>(&self, blob: &CommonBlob<'a>) -> Result<&'a [u8], Error> {
        let range = checked_span(blob.raw.len(), self.sos.offset_bytes, self.sos.size_bytes)?;
        blob.raw.get(range).ok_or(Error::InvalidBound)
    }
}

/// `struct psp_firmware_header_v1_1` (SOS plus TOC and KDB descriptors).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PspFirmwareHeaderV1_1 {
    pub v1_0: PspFirmwareHeaderV1_0,
    pub toc: PspLegacyBinDesc,
    pub kdb: PspLegacyBinDesc,
}

impl PspFirmwareHeaderV1_1 {
    pub fn parse<'a>(bytes: &'a [u8]) -> Result<Parsed<'a, Self>, Error> {
        let blob = CommonFirmwareHeader::parse(bytes)?;
        require_header(&blob, 68)?;
        let sos = desc_at(blob.raw, 32)?;
        let toc = desc_at(blob.raw, 44)?;
        let kdb = desc_at(blob.raw, 56)?;
        validate_desc(blob.raw, &sos)?;
        validate_desc(blob.raw, &toc)?;
        validate_desc(blob.raw, &kdb)?;
        let header = Self { v1_0: PspFirmwareHeaderV1_0 { header: blob.header, sos }, toc, kdb };
        read_sub(blob, |_| Ok(header))
    }

    pub fn sos<'a>(&self, blob: &CommonBlob<'a>) -> Result<&'a [u8], Error> {
        self.v1_0.sos(blob)
    }

    pub fn toc<'a>(&self, blob: &CommonBlob<'a>) -> Result<&'a [u8], Error> {
        let range = checked_span(blob.raw.len(), self.toc.offset_bytes, self.toc.size_bytes)?;
        blob.raw.get(range).ok_or(Error::InvalidBound)
    }

    pub fn kdb<'a>(&self, blob: &CommonBlob<'a>) -> Result<&'a [u8], Error> {
        let range = checked_span(blob.raw.len(), self.kdb.offset_bytes, self.kdb.size_bytes)?;
        blob.raw.get(range).ok_or(Error::InvalidBound)
    }
}

/// `struct psp_firmware_header_v2_0` (fixed prefix; descriptors follow).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PspFirmwareHeaderV2_0 {
    pub header: CommonFirmwareHeader,
    pub psp_fw_bin_count: u32,
}

impl PspFirmwareHeaderV2_0 {
    pub fn parse<'a>(bytes: &'a [u8]) -> Result<Parsed<'a, Self>, Error> {
        let blob = CommonFirmwareHeader::parse(bytes)?;
        require_header(&blob, 36)?;
        let count = u32_at(blob.raw, 32)?;
        if count == 0 {
            return Err(Error::InvalidBound);
        }
        let table_bytes = (count as usize).checked_mul(16).ok_or(Error::InvalidBound)?;
        let table_end = 36usize.checked_add(table_bytes).ok_or(Error::InvalidBound)?;
        if count > 1024 || table_end > blob.raw.len() {
            return Err(Error::TooManyEntries);
        }
        for index in 0..count {
            let offset = 36usize.checked_add(index as usize * 16).ok_or(Error::InvalidBound)?;
            let _ = PspFwBinDesc::parse(blob.raw, offset)?;
        }
        let header = Self { header: blob.header, psp_fw_bin_count: count };
        read_sub(blob, |_| Ok(header))
    }

    pub fn descriptor(&self, blob: &CommonBlob<'_>, index: u32) -> Result<PspFwBinDesc, Error> {
        if index >= self.psp_fw_bin_count {
            return Err(Error::InvalidBound);
        }
        let offset = 36usize.checked_add(index as usize * 16).ok_or(Error::InvalidBound)?;
        PspFwBinDesc::parse(blob.raw, offset)
    }
}

/// `struct gfx_firmware_header_v1_0` (PFP/ME/CE/MEC image container).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GfxFirmwareHeaderV1_0 {
    pub header: CommonFirmwareHeader,
    pub ucode_feature_version: u32,
    pub jt_offset: u32,
    pub jt_size: u32,
}

impl GfxFirmwareHeaderV1_0 {
    pub fn parse<'a>(bytes: &'a [u8]) -> Result<Parsed<'a, Self>, Error> {
        let blob = CommonFirmwareHeader::parse(bytes)?;
        require_header(&blob, 44)?;
        let header = Self {
            header: blob.header,
            ucode_feature_version: u32_at(blob.raw, 32)?,
            jt_offset: u32_at(blob.raw, 36)?,
            jt_size: u32_at(blob.raw, 40)?,
        };
        if header.jt_offset > 0 {
            let words = (blob.ucode.len() / 4) as u32;
            if header.jt_offset > words || header.jt_size > words.saturating_sub(header.jt_offset) {
                return Err(Error::InvalidBound);
            }
        }
        read_sub(blob, |_| Ok(header))
    }
}

/// `struct smc_firmware_header_v1_0` (Polaris/Vega SMU firmware container).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SmcFirmwareHeaderV1_0 {
    pub header: CommonFirmwareHeader,
    pub ucode_start_addr: u32,
}

impl SmcFirmwareHeaderV1_0 {
    pub fn parse<'a>(bytes: &'a [u8]) -> Result<Parsed<'a, Self>, Error> {
        let blob = CommonFirmwareHeader::parse(bytes)?;
        require_header(&blob, 36)?;
        let header = Self { header: blob.header, ucode_start_addr: u32_at(blob.raw, 32)? };
        read_sub(blob, |_| Ok(header))
    }
}

/// `struct mc_firmware_header_v1_0` (Polaris/GCN MC firmware container).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct McFirmwareHeaderV1_0 {
    pub header: CommonFirmwareHeader,
    pub io_debug_size_bytes: u32,
    pub io_debug_array_offset_bytes: u32,
}

impl McFirmwareHeaderV1_0 {
    pub fn parse<'a>(bytes: &'a [u8]) -> Result<Parsed<'a, Self>, Error> {
        let blob = CommonFirmwareHeader::parse(bytes)?;
        require_header(&blob, 40)?;
        let header = Self {
            header: blob.header,
            io_debug_size_bytes: u32_at(blob.raw, 32)?,
            io_debug_array_offset_bytes: u32_at(blob.raw, 36)?,
        };
        let _ = checked_span(blob.raw.len(), header.io_debug_array_offset_bytes, header.io_debug_size_bytes)?;
        read_sub(blob, |_| Ok(header))
    }
}

/// `struct ta_firmware_header_v1_0` (PSP trusted-application payloads).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaFirmwareHeaderV1_0 {
    pub header: CommonFirmwareHeader,
    pub xgmi: PspLegacyBinDesc,
    pub ras: PspLegacyBinDesc,
    pub hdcp: PspLegacyBinDesc,
    pub dtm: PspLegacyBinDesc,
    pub securedisplay: PspLegacyBinDesc,
}

impl TaFirmwareHeaderV1_0 {
    pub fn parse<'a>(bytes: &'a [u8]) -> Result<Parsed<'a, Self>, Error> {
        let blob = CommonFirmwareHeader::parse(bytes)?;
        require_header(&blob, 92)?;
        let xgmi = desc_at(blob.raw, 32)?;
        let ras = desc_at(blob.raw, 44)?;
        let hdcp = desc_at(blob.raw, 56)?;
        let dtm = desc_at(blob.raw, 68)?;
        let securedisplay = desc_at(blob.raw, 80)?;
        for desc in [&xgmi, &ras, &hdcp, &dtm, &securedisplay] {
            validate_desc(blob.raw, desc)?;
        }
        let header = Self { header: blob.header, xgmi, ras, hdcp, dtm, securedisplay };
        read_sub(blob, |_| Ok(header))
    }
}

/// `struct ta_firmware_header_v2_0` (fixed prefix; descriptors follow).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaFirmwareHeaderV2_0 {
    pub header: CommonFirmwareHeader,
    pub ta_fw_bin_count: u32,
}

impl TaFirmwareHeaderV2_0 {
    pub fn parse<'a>(bytes: &'a [u8]) -> Result<Parsed<'a, Self>, Error> {
        let blob = CommonFirmwareHeader::parse(bytes)?;
        require_header(&blob, 36)?;
        let count = u32_at(blob.raw, 32)?;
        if count == 0 || count > 1024 {
            return Err(Error::TooManyEntries);
        }
        let table_end = 36usize
            .checked_add((count as usize).checked_mul(16).ok_or(Error::InvalidBound)?)
            .ok_or(Error::InvalidBound)?;
        if table_end > blob.raw.len() {
            return Err(Error::InvalidBound);
        }
        for index in 0..count {
            let offset = 36usize.checked_add(index as usize * 16).ok_or(Error::InvalidBound)?;
            let _ = PspFwBinDesc::parse(blob.raw, offset)?;
        }
        let header = Self { header: blob.header, ta_fw_bin_count: count };
        read_sub(blob, |_| Ok(header))
    }

    pub fn descriptor(&self, blob: &CommonBlob<'_>, index: u32) -> Result<PspFwBinDesc, Error> {
        if index >= self.ta_fw_bin_count {
            return Err(Error::InvalidBound);
        }
        let offset = 36usize.checked_add(index as usize * 16).ok_or(Error::InvalidBound)?;
        PspFwBinDesc::parse(blob.raw, offset)
    }
}

/// `struct sdma_firmware_header_v1_0`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SdmaFirmwareHeaderV1_0 {
    pub header: CommonFirmwareHeader,
    pub ucode_feature_version: u32,
    pub ucode_change_version: u32,
    pub jt_offset: u32,
    pub jt_size: u32,
}

impl SdmaFirmwareHeaderV1_0 {
    pub fn parse<'a>(bytes: &'a [u8]) -> Result<Parsed<'a, Self>, Error> {
        let blob = CommonFirmwareHeader::parse(bytes)?;
        require_header(&blob, 48)?;
        let header = Self {
            header: blob.header,
            ucode_feature_version: u32_at(blob.raw, 32)?,
            ucode_change_version: u32_at(blob.raw, 36)?,
            jt_offset: u32_at(blob.raw, 40)?,
            jt_size: u32_at(blob.raw, 44)?,
        };
        check_jt(&blob, header.jt_offset, header.jt_size)?;
        read_sub(blob, |_| Ok(header))
    }
}

fn check_jt(blob: &CommonBlob<'_>, jt_offset: u32, jt_size: u32) -> Result<(), Error> {
    if jt_offset == 0 {
        return Ok(());
    }
    let words = (blob.ucode.len() / 4) as u32;
    if jt_offset > words || jt_size > words.saturating_sub(jt_offset) {
        return Err(Error::InvalidBound);
    }
    Ok(())
}

/// `struct sdma_firmware_header_v2_0`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SdmaFirmwareHeaderV2_0 {
    pub header: CommonFirmwareHeader,
    pub ucode_feature_version: u32,
    pub ctx_ucode_size_bytes: u32,
    pub ctx_jt_offset: u32,
    pub ctx_jt_size: u32,
    pub ctl_ucode_offset: u32,
    pub ctl_ucode_size_bytes: u32,
    pub ctl_jt_offset: u32,
    pub ctl_jt_size: u32,
}

impl SdmaFirmwareHeaderV2_0 {
    pub fn parse<'a>(bytes: &'a [u8]) -> Result<Parsed<'a, Self>, Error> {
        let blob = CommonFirmwareHeader::parse(bytes)?;
        require_header(&blob, 64)?;
        let header = Self {
            header: blob.header,
            ucode_feature_version: u32_at(blob.raw, 32)?,
            ctx_ucode_size_bytes: u32_at(blob.raw, 36)?,
            ctx_jt_offset: u32_at(blob.raw, 40)?,
            ctx_jt_size: u32_at(blob.raw, 44)?,
            ctl_ucode_offset: u32_at(blob.raw, 48)?,
            ctl_ucode_size_bytes: u32_at(blob.raw, 52)?,
            ctl_jt_offset: u32_at(blob.raw, 56)?,
            ctl_jt_size: u32_at(blob.raw, 60)?,
        };
        let _ = checked_span(blob.raw.len(), header.ctl_ucode_offset, header.ctl_ucode_size_bytes)?;
        check_jt(&blob, header.ctx_jt_offset, header.ctx_jt_size)?;
        check_jt(&blob, header.ctl_jt_offset, header.ctl_jt_size)?;
        read_sub(blob, |_| Ok(header))
    }
}

/// `struct rlc_firmware_header_v2_0` fixed prefix (v2.1+ appends fields; those
/// parse with the same prefix and are not lost by the bounds check).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RlcFirmwareHeaderV2_0 {
    pub header: CommonFirmwareHeader,
    pub ucode_feature_version: u32,
    pub jt_offset: u32,
    pub jt_size: u32,
    pub save_and_restore_offset: u32,
    pub clear_state_descriptor_offset: u32,
    pub avail_scratch_ram_locations: u32,
    pub reg_restore_list_size: u32,
    pub reg_list_format_start: u32,
    pub reg_list_format_separate_start: u32,
    pub starting_offsets_start: u32,
    pub reg_list_format_size_bytes: u32,
    pub reg_list_format_array_offset_bytes: u32,
    pub reg_list_size_bytes: u32,
    pub reg_list_array_offset_bytes: u32,
    pub reg_list_format_separate_size_bytes: u32,
    pub reg_list_format_separate_array_offset_bytes: u32,
    pub reg_list_separate_size_bytes: u32,
    pub reg_list_separate_array_offset_bytes: u32,
}

impl RlcFirmwareHeaderV2_0 {
    pub fn parse<'a>(bytes: &'a [u8]) -> Result<Parsed<'a, Self>, Error> {
        let blob = CommonFirmwareHeader::parse(bytes)?;
        require_header(&blob, 104)?;
        let header = Self {
            header: blob.header,
            ucode_feature_version: u32_at(blob.raw, 32)?,
            jt_offset: u32_at(blob.raw, 36)?,
            jt_size: u32_at(blob.raw, 40)?,
            save_and_restore_offset: u32_at(blob.raw, 44)?,
            clear_state_descriptor_offset: u32_at(blob.raw, 48)?,
            avail_scratch_ram_locations: u32_at(blob.raw, 52)?,
            reg_restore_list_size: u32_at(blob.raw, 56)?,
            reg_list_format_start: u32_at(blob.raw, 60)?,
            reg_list_format_separate_start: u32_at(blob.raw, 64)?,
            starting_offsets_start: u32_at(blob.raw, 68)?,
            reg_list_format_size_bytes: u32_at(blob.raw, 72)?,
            reg_list_format_array_offset_bytes: u32_at(blob.raw, 76)?,
            reg_list_size_bytes: u32_at(blob.raw, 80)?,
            reg_list_array_offset_bytes: u32_at(blob.raw, 84)?,
            reg_list_format_separate_size_bytes: u32_at(blob.raw, 88)?,
            reg_list_format_separate_array_offset_bytes: u32_at(blob.raw, 92)?,
            reg_list_separate_size_bytes: u32_at(blob.raw, 96)?,
            reg_list_separate_array_offset_bytes: u32_at(blob.raw, 100)?,
        };
        let _ =
            checked_span(blob.raw.len(), header.reg_list_format_array_offset_bytes, header.reg_list_format_size_bytes)?;
        let _ = checked_span(blob.raw.len(), header.reg_list_array_offset_bytes, header.reg_list_size_bytes)?;
        let _ = checked_span(
            blob.raw.len(),
            header.reg_list_format_separate_array_offset_bytes,
            header.reg_list_format_separate_size_bytes,
        )?;
        let _ = checked_span(
            blob.raw.len(),
            header.reg_list_separate_array_offset_bytes,
            header.reg_list_separate_size_bytes,
        )?;
        check_jt(&blob, header.jt_offset, header.jt_size)?;
        read_sub(blob, |_| Ok(header))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;
    use std::vec::Vec;

    fn must<T>(result: Result<T, Error>) -> T {
        match result {
            Ok(value) => value,
            Err(error) => panic!("unexpected parse error: {error:?}"),
        }
    }

    fn build_blob(header_size: usize, ucode_offset: usize, ucode_size: usize, version: (u16, u16)) -> Vec<u8> {
        let size = ucode_offset + ucode_size;
        let mut bytes = vec![0u8; size];
        bytes[0..4].copy_from_slice(&(size as u32).to_le_bytes());
        bytes[4..8].copy_from_slice(&(header_size as u32).to_le_bytes());
        bytes[8..10].copy_from_slice(&version.0.to_le_bytes());
        bytes[10..12].copy_from_slice(&version.1.to_le_bytes());
        bytes[12..14].copy_from_slice(&10u16.to_le_bytes());
        bytes[14..16].copy_from_slice(&1u16.to_le_bytes());
        bytes[16..20].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&(ucode_size as u32).to_le_bytes());
        bytes[24..28].copy_from_slice(&(ucode_offset as u32).to_le_bytes());
        let crc = crate::crc32_ieee(&bytes[32..]);
        bytes[28..32].copy_from_slice(&crc.to_le_bytes());
        bytes
    }

    fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
        if let Some(slot) = bytes.get_mut(offset..offset + 4) {
            slot.copy_from_slice(&value.to_le_bytes());
        }
    }

    #[test]
    fn common_header_parses_and_rejects_truncation() {
        let bytes = build_blob(44, 64, 16, (1, 0));
        let blob = must(CommonFirmwareHeader::parse(&bytes));
        assert_eq!(blob.header.size_bytes as usize, bytes.len());
        assert_eq!(blob.header.header_size_bytes, 44);
        assert_eq!(blob.header.ucode_version, 0x1234_5678);
        assert_eq!(blob.header.ucode_size_bytes, 16);
        assert_eq!(blob.ucode, &bytes[64..80]);
        assert_eq!(blob.header.crc32, crate::crc32_ieee(&bytes[32..]));
        for length in 0..bytes.len() {
            assert!(CommonFirmwareHeader::parse(&bytes[..length]).is_err());
        }
        let mut wrong_size = bytes.clone();
        put_u32(&mut wrong_size, 0, bytes.len() as u32 - 1);
        assert_eq!(CommonFirmwareHeader::parse(&wrong_size).err(), Some(Error::SizeMismatch));
        let mut bad_header = bytes.clone();
        put_u32(&mut bad_header, 4, 4);
        assert_eq!(CommonFirmwareHeader::parse(&bad_header).err(), Some(Error::InvalidHeaderSize));
        let mut bad_ucode = bytes.clone();
        put_u32(&mut bad_ucode, 24, (bytes.len() - 4) as u32);
        assert_eq!(CommonFirmwareHeader::parse(&bad_ucode).err(), Some(Error::InvalidBound));
    }

    #[test]
    fn psp_legacy_v1_0_v1_1_and_v2_tables() {
        let mut v1 = build_blob(44, 64, 16, (1, 0));
        put_u32(&mut v1, 32, 0x0100_0d50);
        put_u32(&mut v1, 36, 64);
        put_u32(&mut v1, 40, 16);
        let parsed = must(PspFirmwareHeaderV1_0::parse(&v1));
        assert_eq!(parsed.header.sos.fw_version, 0x0100_0d50);
        assert_eq!(must(parsed.header.sos(&parsed.blob)), &v1[64..80]);
        put_u32(&mut v1, 36, 80);
        put_u32(&mut v1, 40, 8);
        assert_eq!(PspFirmwareHeaderV1_0::parse(&v1).err(), Some(Error::InvalidBound));

        let mut v11 = build_blob(68, 128, 32, (1, 1));
        put_u32(&mut v11, 32, 1);
        put_u32(&mut v11, 36, 128);
        put_u32(&mut v11, 40, 16);
        put_u32(&mut v11, 44, 2);
        put_u32(&mut v11, 48, 96);
        put_u32(&mut v11, 52, 16);
        put_u32(&mut v11, 56, 3);
        put_u32(&mut v11, 60, 112);
        put_u32(&mut v11, 64, 16);
        let parsed = must(PspFirmwareHeaderV1_1::parse(&v11));
        assert_eq!(must(parsed.header.sos(&parsed.blob)), &v11[128..144]);
        assert_eq!(must(parsed.header.toc(&parsed.blob)), &v11[96..112]);
        assert_eq!(must(parsed.header.kdb(&parsed.blob)), &v11[112..128]);

        let mut v2 = build_blob(68, 128, 32, (2, 0));
        put_u32(&mut v2, 32, 2);
        put_u32(&mut v2, 36, 1);
        put_u32(&mut v2, 40, 0x11);
        put_u32(&mut v2, 44, 128);
        put_u32(&mut v2, 48, 16);
        put_u32(&mut v2, 52, 2);
        put_u32(&mut v2, 56, 0x22);
        put_u32(&mut v2, 60, 112);
        put_u32(&mut v2, 64, 16);
        let parsed = must(PspFirmwareHeaderV2_0::parse(&v2));
        let second = must(parsed.header.descriptor(&parsed.blob, 1));
        assert_eq!(second.fw_type, 2);
        assert_eq!(second.fw_version, 0x22);
        assert_eq!(parsed.header.descriptor(&parsed.blob, 2).err(), Some(Error::InvalidBound));
        put_u32(&mut v2, 32, 0xffff_ffff);
        assert_eq!(PspFirmwareHeaderV2_0::parse(&v2).err(), Some(Error::TooManyEntries));
    }

    #[test]
    fn gfx_rlc_and_sdma_headers() {
        let mut gfx = build_blob(44, 64, 32, (1, 0));
        put_u32(&mut gfx, 32, 0x55);
        put_u32(&mut gfx, 36, 2);
        put_u32(&mut gfx, 40, 2);
        let parsed = must(GfxFirmwareHeaderV1_0::parse(&gfx));
        assert_eq!(parsed.header.ucode_feature_version, 0x55);
        assert_eq!(parsed.header.jt_offset, 2);
        put_u32(&mut gfx, 36, 99);
        assert_eq!(GfxFirmwareHeaderV1_0::parse(&gfx).err(), Some(Error::InvalidBound));

        let mut sdma = build_blob(48, 64, 32, (1, 0));
        put_u32(&mut sdma, 32, 0x66);
        put_u32(&mut sdma, 36, 1);
        put_u32(&mut sdma, 40, 4);
        put_u32(&mut sdma, 44, 4);
        let parsed = must(SdmaFirmwareHeaderV1_0::parse(&sdma));
        assert_eq!(parsed.header.ucode_feature_version, 0x66);
        assert_eq!(parsed.header.jt_size, 4);
        put_u32(&mut sdma, 40, 9);
        assert_eq!(SdmaFirmwareHeaderV1_0::parse(&sdma).err(), Some(Error::InvalidBound));

        let mut sdma2 = build_blob(64, 128, 64, (2, 0));
        put_u32(&mut sdma2, 32, 0x77);
        put_u32(&mut sdma2, 36, 64);
        put_u32(&mut sdma2, 48, 128);
        put_u32(&mut sdma2, 52, 64);
        let parsed = must(SdmaFirmwareHeaderV2_0::parse(&sdma2));
        assert_eq!(parsed.header.ucode_feature_version, 0x77);
        assert_eq!(parsed.header.ctl_ucode_size_bytes, 64);
        put_u32(&mut sdma2, 52, 65);
        assert_eq!(SdmaFirmwareHeaderV2_0::parse(&sdma2).err(), Some(Error::InvalidBound));

        let mut rlc = build_blob(104, 128, 32, (2, 0));
        put_u32(&mut rlc, 32, 0x88);
        put_u32(&mut rlc, 72, 16);
        put_u32(&mut rlc, 76, 128);
        let parsed = must(RlcFirmwareHeaderV2_0::parse(&rlc));
        assert_eq!(parsed.header.ucode_feature_version, 0x88);
        assert_eq!(parsed.header.reg_list_format_size_bytes, 16);
        put_u32(&mut rlc, 76, 152);
        assert_eq!(RlcFirmwareHeaderV2_0::parse(&rlc).err(), Some(Error::InvalidBound));
    }
    #[test]
    fn smc_mc_and_ta_headers() {
        let mut smc = build_blob(36, 64, 16, (1, 0));
        put_u32(&mut smc, 32, 0x20000);
        let parsed = must(SmcFirmwareHeaderV1_0::parse(&smc));
        assert_eq!(parsed.header.ucode_start_addr, 0x20000);
        let mut mc = build_blob(40, 64, 16, (1, 0));
        put_u32(&mut mc, 32, 8);
        put_u32(&mut mc, 36, 60);
        let parsed = must(McFirmwareHeaderV1_0::parse(&mc));
        assert_eq!(parsed.header.io_debug_size_bytes, 8);
        put_u32(&mut mc, 36, 80);
        assert_eq!(McFirmwareHeaderV1_0::parse(&mc).err(), Some(Error::InvalidBound));

        let mut ta = build_blob(92, 160, 32, (1, 0));
        for (index, offset) in [32usize, 44, 56, 68, 80].into_iter().enumerate() {
            put_u32(&mut ta, offset, index as u32 + 1);
            put_u32(&mut ta, offset + 4, 160);
            put_u32(&mut ta, offset + 8, 8);
        }
        let parsed = must(TaFirmwareHeaderV1_0::parse(&ta));
        assert_eq!(parsed.header.xgmi.fw_version, 1);
        assert_eq!(parsed.header.securedisplay.fw_version, 5);
        put_u32(&mut ta, 80 + 8, 80);
        assert_eq!(TaFirmwareHeaderV1_0::parse(&ta).err(), Some(Error::InvalidBound));

        let mut ta2 = build_blob(68, 128, 32, (2, 0));
        put_u32(&mut ta2, 32, 1);
        put_u32(&mut ta2, 36, 3);
        put_u32(&mut ta2, 40, 0x44);
        put_u32(&mut ta2, 44, 128);
        put_u32(&mut ta2, 48, 16);
        let parsed = must(TaFirmwareHeaderV2_0::parse(&ta2));
        let desc = must(parsed.header.descriptor(&parsed.blob, 0));
        assert_eq!(desc.fw_type, 3);
        assert_eq!(desc.fw_version, 0x44);
        assert_eq!(parsed.header.descriptor(&parsed.blob, 1).err(), Some(Error::InvalidBound));
        put_u32(&mut ta2, 32, 0);
        assert_eq!(TaFirmwareHeaderV2_0::parse(&ta2).err(), Some(Error::TooManyEntries));
    }
}
