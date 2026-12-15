// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! NVIDIA firmware container and Falcon descriptor headers.
//!
//! Layouts follow the `nvfw_*` structures used by Linux `nouveau` and NVIDIA
//! `linux-firmware/nvidia/*` blobs:
//! `nvfw_bin_hdr` (`FwBinHeaderV1`), `nvfw_bl_desc` (`FwBlDesc`), HS headers,
//! HS load headers and the 16-byte Falcon context-switch bootloader
//! descriptor used by FECS/GPCCS images. All offsets are little endian and
//! checked before slicing.

use crate::{checked_span, u32_at, Error};

/// `nvfw_bin_hdr::bin_magic` for NVIDIA firmware containers.
pub const FW_BIN_MAGIC: u32 = 0x10de;
/// Size of `nvfw_bin_hdr`.
pub const FW_BIN_HEADER_BYTES: usize = 24;
/// Size of `nvfw_bl_desc`.
pub const FW_BL_DESC_BYTES: usize = 24;
/// Size of the Falcon context-switch descriptor prefix.
pub const FALCON_CTXSW_HEADER_BYTES: usize = 16;

/// `struct nvfw_bin_hdr` / `fw_bin_header_v1`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FwBinHeaderV1 {
    pub bin_magic: u32,
    pub bin_ver: u32,
    pub bin_size: u32,
    pub header_offset: u32,
    pub data_offset: u32,
    pub data_size: u32,
}

/// A validated NVIDIA container header and its header/data regions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FwBinFile<'a> {
    pub header: FwBinHeaderV1,
    /// File bytes up to `bin_size`.
    pub file: &'a [u8],
    /// Region between `header_offset` and `data_offset`.
    pub header_region: &'a [u8],
    /// Payload region described by `data_offset` and `data_size`.
    pub data: &'a [u8],
}

impl FwBinHeaderV1 {
    pub fn parse<'a>(bytes: &'a [u8]) -> Result<FwBinFile<'a>, Error> {
        if bytes.len() < FW_BIN_HEADER_BYTES {
            return Err(Error::Truncated);
        }
        let header = Self {
            bin_magic: u32_at(bytes, 0)?,
            bin_ver: u32_at(bytes, 4)?,
            bin_size: u32_at(bytes, 8)?,
            header_offset: u32_at(bytes, 12)?,
            data_offset: u32_at(bytes, 16)?,
            data_size: u32_at(bytes, 20)?,
        };
        if header.bin_magic != FW_BIN_MAGIC {
            return Err(Error::BadMagic);
        }
        if header.bin_ver != 1 {
            return Err(Error::UnsupportedVersion);
        }
        let size = header.bin_size as usize;
        if size < FW_BIN_HEADER_BYTES || size > bytes.len() {
            return Err(Error::SizeMismatch);
        }
        let header_offset = header.header_offset as usize;
        let data_offset = header.data_offset as usize;
        if header_offset < FW_BIN_HEADER_BYTES || header_offset > data_offset || data_offset > size {
            return Err(Error::InvalidBound);
        }
        if header.data_size == 0 {
            return Err(Error::InvalidBound);
        }
        let data_end = data_offset.checked_add(header.data_size as usize).ok_or(Error::InvalidBound)?;
        if data_end > size {
            return Err(Error::InvalidBound);
        }
        let file = bytes.get(..size).ok_or(Error::Truncated)?;
        let header_region = file.get(header_offset..data_offset).ok_or(Error::InvalidBound)?;
        let data = file.get(data_offset..data_end).ok_or(Error::InvalidBound)?;
        Ok(FwBinFile { header, file, header_region, data })
    }
}

/// `struct nvfw_bl_desc` (bootloader descriptor).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FwBlDesc {
    pub start_tag: u32,
    pub dmem_load_off: u32,
    pub code_off: u32,
    pub code_size: u32,
    pub data_off: u32,
    pub data_size: u32,
}

impl FwBlDesc {
    /// Reads a descriptor at `offset` and checks its code/data spans against
    /// `bytes.len()`. Offsets inside the descriptor are relative to the start
    /// of `bytes`.
    pub fn parse(bytes: &[u8], offset: usize) -> Result<Self, Error> {
        let end = offset.checked_add(FW_BL_DESC_BYTES).ok_or(Error::InvalidBound)?;
        if end > bytes.len() {
            return Err(Error::Truncated);
        }
        let desc = Self {
            start_tag: u32_at(bytes, offset)?,
            dmem_load_off: u32_at(bytes, offset + 4)?,
            code_off: u32_at(bytes, offset + 8)?,
            code_size: u32_at(bytes, offset + 12)?,
            data_off: u32_at(bytes, offset + 16)?,
            data_size: u32_at(bytes, offset + 20)?,
        };
        if desc.code_size == 0 || desc.data_size == 0 {
            return Err(Error::InvalidBound);
        }
        let _ = checked_span(bytes.len(), desc.code_off, desc.code_size)?;
        let _ = checked_span(bytes.len(), desc.data_off, desc.data_size)?;
        Ok(desc)
    }

    pub fn code<'a>(&self, bytes: &'a [u8]) -> Result<&'a [u8], Error> {
        let range = checked_span(bytes.len(), self.code_off, self.code_size)?;
        bytes.get(range).ok_or(Error::InvalidBound)
    }

    pub fn data<'a>(&self, bytes: &'a [u8]) -> Result<&'a [u8], Error> {
        let range = checked_span(bytes.len(), self.data_off, self.data_size)?;
        bytes.get(range).ok_or(Error::InvalidBound)
    }
}

/// `struct nvfw_hs_header`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FwHsHeader {
    pub sig_dbg_offset: u32,
    pub sig_dbg_size: u32,
    pub sig_prod_offset: u32,
    pub sig_prod_size: u32,
    pub patch_loc: u32,
    pub patch_sig: u32,
    pub hdr_offset: u32,
    pub hdr_size: u32,
}

impl FwHsHeader {
    pub fn parse(bytes: &[u8], offset: usize) -> Result<Self, Error> {
        let end = offset.checked_add(32).ok_or(Error::InvalidBound)?;
        if end > bytes.len() {
            return Err(Error::Truncated);
        }
        let header = Self {
            sig_dbg_offset: u32_at(bytes, offset)?,
            sig_dbg_size: u32_at(bytes, offset + 4)?,
            sig_prod_offset: u32_at(bytes, offset + 8)?,
            sig_prod_size: u32_at(bytes, offset + 12)?,
            patch_loc: u32_at(bytes, offset + 16)?,
            patch_sig: u32_at(bytes, offset + 20)?,
            hdr_offset: u32_at(bytes, offset + 24)?,
            hdr_size: u32_at(bytes, offset + 28)?,
        };
        let _ = checked_span(bytes.len(), header.sig_dbg_offset, header.sig_dbg_size)?;
        let _ = checked_span(bytes.len(), header.sig_prod_offset, header.sig_prod_size)?;
        let _ = checked_span(bytes.len(), header.hdr_offset, header.hdr_size)?;
        Ok(header)
    }

    pub fn sig_dbg<'a>(&self, bytes: &'a [u8]) -> Result<&'a [u8], Error> {
        let range = checked_span(bytes.len(), self.sig_dbg_offset, self.sig_dbg_size)?;
        bytes.get(range).ok_or(Error::InvalidBound)
    }

    pub fn sig_prod<'a>(&self, bytes: &'a [u8]) -> Result<&'a [u8], Error> {
        let range = checked_span(bytes.len(), self.sig_prod_offset, self.sig_prod_size)?;
        bytes.get(range).ok_or(Error::InvalidBound)
    }
}

/// `struct nvfw_hs_header_v2`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FwHsHeaderV2 {
    pub sig_prod_offset: u32,
    pub sig_prod_size: u32,
    pub patch_loc: u32,
    pub patch_sig: u32,
    pub meta_data_offset: u32,
    pub meta_data_size: u32,
    pub num_sig: u32,
    pub header_offset: u32,
    pub header_size: u32,
}

impl FwHsHeaderV2 {
    pub fn parse(bytes: &[u8], offset: usize) -> Result<Self, Error> {
        let end = offset.checked_add(36).ok_or(Error::InvalidBound)?;
        if end > bytes.len() {
            return Err(Error::Truncated);
        }
        let header = Self {
            sig_prod_offset: u32_at(bytes, offset)?,
            sig_prod_size: u32_at(bytes, offset + 4)?,
            patch_loc: u32_at(bytes, offset + 8)?,
            patch_sig: u32_at(bytes, offset + 12)?,
            meta_data_offset: u32_at(bytes, offset + 16)?,
            meta_data_size: u32_at(bytes, offset + 20)?,
            num_sig: u32_at(bytes, offset + 24)?,
            header_offset: u32_at(bytes, offset + 28)?,
            header_size: u32_at(bytes, offset + 32)?,
        };
        if header.num_sig == 0 || header.num_sig > 64 {
            return Err(Error::TooManyEntries);
        }
        let _ = checked_span(bytes.len(), header.sig_prod_offset, header.sig_prod_size)?;
        let _ = checked_span(bytes.len(), header.meta_data_offset, header.meta_data_size)?;
        let _ = checked_span(bytes.len(), header.header_offset, header.header_size)?;
        Ok(header)
    }
}

/// `struct nvfw_hs_load_header`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FwHsLoadHeader {
    pub non_sec_code_off: u32,
    pub non_sec_code_size: u32,
    pub data_dma_base: u32,
    pub data_size: u32,
    pub num_apps: u32,
    base: usize,
    apps_offset: usize,
}

impl FwHsLoadHeader {
    pub fn parse(bytes: &[u8], offset: usize) -> Result<Self, Error> {
        let end = offset.checked_add(20).ok_or(Error::InvalidBound)?;
        if end > bytes.len() {
            return Err(Error::Truncated);
        }
        let header = Self {
            non_sec_code_off: u32_at(bytes, offset)?,
            non_sec_code_size: u32_at(bytes, offset + 4)?,
            data_dma_base: u32_at(bytes, offset + 8)?,
            data_size: u32_at(bytes, offset + 12)?,
            num_apps: u32_at(bytes, offset + 16)?,
            base: 0,
            apps_offset: offset + 20,
        };
        if header.num_apps > 1024 {
            return Err(Error::TooManyEntries);
        }
        let table_bytes = (header.num_apps as usize).checked_mul(4).ok_or(Error::InvalidBound)?;
        let table_end = header.apps_offset.checked_add(table_bytes).ok_or(Error::InvalidBound)?;
        if table_end > bytes.len() {
            return Err(Error::InvalidBound);
        }
        let _ = checked_span(bytes.len(), header.non_sec_code_off, header.non_sec_code_size)?;
        Ok(Self { base: bytes.len(), ..header })
    }

    pub fn app(&self, bytes: &[u8], index: u32) -> Result<u32, Error> {
        self.check_buffer(bytes)?;
        if index >= self.num_apps {
            return Err(Error::InvalidBound);
        }
        let at = self.apps_offset.checked_add(index as usize * 4).ok_or(Error::InvalidBound)?;
        u32_at(bytes, at)
    }

    fn check_buffer(&self, bytes: &[u8]) -> Result<(), Error> {
        if bytes.len() != self.base {
            return Err(Error::InvalidBound);
        }
        Ok(())
    }
}

/// One app entry of `nvfw_hs_load_header_v2`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FwHsLoadApp {
    pub offset: u32,
    pub size: u32,
    pub data_offset: u32,
    pub data_size: u32,
}

/// Validated `nvfw_hs_load_header_v2` and its app table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FwHsLoadHeaderV2<'a> {
    pub os_code_offset: u32,
    pub os_code_size: u32,
    pub os_data_offset: u32,
    pub os_data_size: u32,
    pub num_apps: u32,
    apps: &'a [u8],
}

impl<'a> FwHsLoadHeaderV2<'a> {
    pub fn parse(bytes: &'a [u8], offset: usize) -> Result<Self, Error> {
        let end = offset.checked_add(20).ok_or(Error::InvalidBound)?;
        if end > bytes.len() {
            return Err(Error::Truncated);
        }
        let os_code_offset = u32_at(bytes, offset)?;
        let os_code_size = u32_at(bytes, offset + 4)?;
        let os_data_offset = u32_at(bytes, offset + 8)?;
        let os_data_size = u32_at(bytes, offset + 12)?;
        let num_apps = u32_at(bytes, offset + 16)?;
        if num_apps > 1024 {
            return Err(Error::TooManyEntries);
        }
        let table_bytes = (num_apps as usize).checked_mul(16).ok_or(Error::InvalidBound)?;
        let table_end = end.checked_add(table_bytes).ok_or(Error::InvalidBound)?;
        let apps = bytes.get(end..table_end).ok_or(Error::InvalidBound)?;
        let _ = checked_span(bytes.len(), os_code_offset, os_code_size)?;
        let _ = checked_span(bytes.len(), os_data_offset, os_data_size)?;
        for index in 0..num_apps {
            let at = index as usize * 16;
            let app = FwHsLoadApp {
                offset: u32_at(apps, at)?,
                size: u32_at(apps, at + 4)?,
                data_offset: u32_at(apps, at + 8)?,
                data_size: u32_at(apps, at + 12)?,
            };
            let _ = checked_span(bytes.len(), app.offset, app.size)?;
            let _ = checked_span(bytes.len(), app.data_offset, app.data_size)?;
        }
        Ok(Self { os_code_offset, os_code_size, os_data_offset, os_data_size, num_apps, apps })
    }

    pub fn app(&self, index: u32) -> Result<FwHsLoadApp, Error> {
        if index >= self.num_apps {
            return Err(Error::InvalidBound);
        }
        let at = index as usize * 16;
        Ok(FwHsLoadApp {
            offset: u32_at(self.apps, at)?,
            size: u32_at(self.apps, at + 4)?,
            data_offset: u32_at(self.apps, at + 8)?,
            data_size: u32_at(self.apps, at + 12)?,
        })
    }
}

/// `nvgpu_ctxsw_bootloader_desc` prefix used by FECS/GPCCS `.bin` images.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FalconCtxswDesc {
    pub start_offset: u32,
    pub size: u32,
    pub imem_offset: u32,
    pub entry_point: u32,
}

impl FalconCtxswDesc {
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() < FALCON_CTXSW_HEADER_BYTES {
            return Err(Error::Truncated);
        }
        let desc = Self {
            start_offset: u32_at(bytes, 0)?,
            size: u32_at(bytes, 4)?,
            imem_offset: u32_at(bytes, 8)?,
            entry_point: u32_at(bytes, 12)?,
        };
        if desc.size == 0 || !desc.size.is_multiple_of(4) {
            return Err(Error::InvalidHeaderSize);
        }
        let start = FALCON_CTXSW_HEADER_BYTES.checked_add(desc.start_offset as usize).ok_or(Error::InvalidBound)?;
        let end = start.checked_add(desc.size as usize).ok_or(Error::InvalidBound)?;
        if end > bytes.len() {
            return Err(Error::InvalidBound);
        }
        let imem_end = desc.imem_offset.checked_add(desc.size).ok_or(Error::InvalidBound)?;
        if desc.entry_point < desc.imem_offset || desc.entry_point >= imem_end {
            return Err(Error::InvalidBound);
        }
        Ok(desc)
    }

    pub fn bootloader<'a>(&self, bytes: &'a [u8]) -> Result<&'a [u8], Error> {
        let start = FALCON_CTXSW_HEADER_BYTES.checked_add(self.start_offset as usize).ok_or(Error::InvalidBound)?;
        let end = start.checked_add(self.size as usize).ok_or(Error::InvalidBound)?;
        bytes.get(start..end).ok_or(Error::InvalidBound)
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

    fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
        if let Some(slot) = bytes.get_mut(offset..offset + 4) {
            slot.copy_from_slice(&value.to_le_bytes());
        }
    }

    fn build_bin(bin_size: usize, header_offset: usize, data_offset: usize, data_size: usize) -> Vec<u8> {
        let mut bytes = vec![0u8; bin_size];
        for (offset, value) in [
            (0, FW_BIN_MAGIC),
            (4, 1),
            (8, bin_size as u32),
            (12, header_offset as u32),
            (16, data_offset as u32),
            (20, data_size as u32),
        ] {
            put_u32(&mut bytes, offset, value);
        }
        for (index, byte) in bytes.iter_mut().enumerate().skip(data_offset).take(data_size) {
            *byte = (index & 0xFF) as u8;
        }
        bytes
    }

    #[test]
    fn bin_header_parses_and_rejects_bad_bounds() {
        let bytes = build_bin(0x100, 0x20, 0x40, 0x30);
        let file = must(FwBinHeaderV1::parse(&bytes));
        assert_eq!(file.header.bin_magic, FW_BIN_MAGIC);
        assert_eq!(file.header.bin_ver, 1);
        assert_eq!(file.header_region.len(), 0x20);
        assert_eq!(file.data, &bytes[0x40..0x70]);
        assert_eq!(file.file.len(), 0x100);
        for length in 0..bytes.len() {
            assert!(FwBinHeaderV1::parse(&bytes[..length]).is_err());
        }
        let mut bad = bytes.clone();
        put_u32(&mut bad, 0, 0xCAFE);
        assert_eq!(FwBinHeaderV1::parse(&bad).err(), Some(Error::BadMagic));
        let mut bad = bytes.clone();
        put_u32(&mut bad, 4, 2);
        assert_eq!(FwBinHeaderV1::parse(&bad).err(), Some(Error::UnsupportedVersion));
        let mut bad = bytes.clone();
        put_u32(&mut bad, 8, 0x101);
        assert_eq!(FwBinHeaderV1::parse(&bad).err(), Some(Error::SizeMismatch));
        let mut bad = bytes.clone();
        put_u32(&mut bad, 12, 0x18);
        put_u32(&mut bad, 16, 0x10);
        assert_eq!(FwBinHeaderV1::parse(&bad).err(), Some(Error::InvalidBound));
        let mut bad = bytes.clone();
        put_u32(&mut bad, 20, 0x200);
        assert_eq!(FwBinHeaderV1::parse(&bad).err(), Some(Error::InvalidBound));
    }

    #[test]
    fn bl_desc_and_hs_headers_validate_spans() {
        let mut bytes = vec![0u8; 0x100];
        for (offset, value) in [(0, 0x1234), (4, 0x80), (8, 0x40), (12, 0x20), (16, 0x80), (20, 0x10)] {
            put_u32(&mut bytes, offset, value);
        }
        let desc = must(FwBlDesc::parse(&bytes, 0));
        assert_eq!(desc.start_tag, 0x1234);
        assert_eq!(desc.dmem_load_off, 0x80);
        assert_eq!(must(desc.code(&bytes)), &bytes[0x40..0x60]);
        assert_eq!(must(desc.data(&bytes)), &bytes[0x80..0x90]);
        assert_eq!(FwBlDesc::parse(&bytes[..23], 0).err(), Some(Error::Truncated));
        put_u32(&mut bytes, 8, 0xF0);
        assert_eq!(FwBlDesc::parse(&bytes, 0).err(), Some(Error::InvalidBound));

        let mut hs = vec![0u8; 0x100];
        for (index, value) in [0x10, 0x20, 0x40, 0x20, 0x80, 0x44, 0x20, 0x10].into_iter().enumerate() {
            put_u32(&mut hs, index * 4, value);
        }
        let header = must(FwHsHeader::parse(&hs, 0));
        assert_eq!(header.patch_loc, 0x80);
        assert_eq!(must(header.sig_prod(&hs)).len(), 0x20);
        assert_eq!(must(header.sig_dbg(&hs)).len(), 0x20);
        put_u32(&mut hs, 28, 0x200);
        assert_eq!(FwHsHeader::parse(&hs, 0).err(), Some(Error::InvalidBound));

        let mut hs2 = vec![0u8; 0x100];
        for (index, value) in [0x10, 0x20, 0x80, 0x44, 0x40, 0x10, 2, 0x60, 0x20].into_iter().enumerate() {
            put_u32(&mut hs2, index * 4, value);
        }
        let header2 = must(FwHsHeaderV2::parse(&hs2, 0));
        assert_eq!(header2.num_sig, 2);
        put_u32(&mut hs2, 24, 0);
        assert_eq!(FwHsHeaderV2::parse(&hs2, 0).err(), Some(Error::TooManyEntries));
    }

    #[test]
    fn load_headers_and_falcon_ctxsw_desc() {
        let mut load = vec![0u8; 0x40];
        for (offset, value) in [(0, 0x20), (4, 0x10), (8, 0x1000), (12, 0x20), (16, 2), (20, 0x80), (24, 0x90)] {
            put_u32(&mut load, offset, value);
        }
        let header = must(FwHsLoadHeader::parse(&load, 0));
        assert_eq!(header.num_apps, 2);
        assert_eq!(must(header.app(&load, 0)), 0x80);
        assert_eq!(must(header.app(&load, 1)), 0x90);
        assert_eq!(header.app(&load, 2).err(), Some(Error::InvalidBound));
        assert_eq!(header.app(&load[..0x10], 0).err(), Some(Error::InvalidBound));

        let mut load2 = vec![0u8; 0x80];
        for (index, value) in [0x20, 0x10, 0x40, 0x20, 1].into_iter().enumerate() {
            put_u32(&mut load2, index * 4, value);
        }
        for (offset, value) in [(20, 0x60), (24, 0x10), (28, 0x70), (32, 0x10)] {
            put_u32(&mut load2, offset, value);
        }
        let header2 = must(FwHsLoadHeaderV2::parse(&load2, 0));
        let app = must(header2.app(0));
        assert_eq!(app.offset, 0x60);
        assert_eq!(app.data_offset, 0x70);
        put_u32(&mut load2, 16, 0x401);
        assert_eq!(FwHsLoadHeaderV2::parse(&load2, 0).err(), Some(Error::TooManyEntries));

        let mut ctx = vec![0u8; 0x100];
        for (offset, value) in [(0, 0x10), (4, 0x20), (8, 0x100), (12, 0x110)] {
            put_u32(&mut ctx, offset, value);
        }
        let desc = must(FalconCtxswDesc::parse(&ctx));
        assert_eq!(desc.imem_offset, 0x100);
        assert_eq!(desc.entry_point, 0x110);
        assert_eq!(must(desc.bootloader(&ctx)).len(), 0x20);
        put_u32(&mut ctx, 12, 0x200);
        assert_eq!(FalconCtxswDesc::parse(&ctx).err(), Some(Error::InvalidBound));
        put_u32(&mut ctx, 12, 0x110);
        put_u32(&mut ctx, 4, 0x15);
        assert_eq!(FalconCtxswDesc::parse(&ctx).err(), Some(Error::InvalidHeaderSize));
    }
}
