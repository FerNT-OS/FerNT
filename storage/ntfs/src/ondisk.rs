use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::error::{FsError, Result};

pub const SECTOR_SIZE: usize = 512;
pub const CLUSTER_SIZE: u32 = 4096;
pub const SECTORS_PER_CLUSTER: u32 = CLUSTER_SIZE as u32 / SECTOR_SIZE as u32;
pub const MFT_RECORD_SIZE: usize = 1024;
pub const MFT_HEADER_SIZE: usize = 0x38;
pub const INDX_BLOCK_SIZE: usize = 4096;
pub const FILETIME_UNIX_DIFF: i64 = 116_444_736_000_000_000;

pub const FILE_MAGIC: u32 = u32::from_le_bytes(*b"FILE");
pub const INDX_MAGIC: u32 = u32::from_le_bytes(*b"INDX");
pub const ATTR_END: u32 = 0xFFFF_FFFF;

pub const MFT_RECORD_IN_USE: u16 = 0x0001;
pub const MFT_RECORD_IS_DIRECTORY: u16 = 0x0002;

pub const FILE_ATTR_READONLY: u32 = 0x0001;
pub const FILE_ATTR_HIDDEN: u32 = 0x0002;
pub const FILE_ATTR_SYSTEM: u32 = 0x0004;
pub const FILE_ATTR_DIRECTORY: u32 = 0x0010;
pub const FILE_ATTR_ARCHIVE: u32 = 0x0020;
pub const FILE_ATTR_NORMAL: u32 = 0x0080;
pub const FILE_ATTR_TEMPORARY: u32 = 0x0100;
pub const FILE_ATTR_SPARSE_FILE: u32 = 0x0200;
pub const FILE_ATTR_REPARSE_POINT: u32 = 0x0400;
pub const FILE_ATTR_COMPRESSED: u32 = 0x0800;
pub const FILE_ATTR_OFFLINE: u32 = 0x1000;
pub const FILE_ATTR_NOT_CONTENT_INDEXED: u32 = 0x2000;
pub const FILE_ATTR_ENCRYPTED: u32 = 0x4000;
pub const FILE_ATTR_I30_INDEX_PRESENT: u32 = 0x1000_0000;

pub const ATTR_FLAG_SPARSED: u16 = 0x8000;

pub const ATTR_SETTABLE_MASK: u32 = FILE_ATTR_READONLY
    | FILE_ATTR_HIDDEN
    | FILE_ATTR_SYSTEM
    | FILE_ATTR_ARCHIVE
    | FILE_ATTR_NORMAL
    | FILE_ATTR_TEMPORARY
    | FILE_ATTR_OFFLINE
    | FILE_ATTR_NOT_CONTENT_INDEXED;

pub const AT_STANDARD_INFORMATION: u32 = 0x10;
pub const AT_ATTRIBUTE_LIST: u32 = 0x20;
pub const AT_FILE_NAME: u32 = 0x30;
pub const AT_OBJECT_ID: u32 = 0x40;
pub const AT_SECURITY_DESCRIPTOR: u32 = 0x50;
pub const AT_VOLUME_NAME: u32 = 0x60;
pub const AT_VOLUME_INFORMATION: u32 = 0x70;
pub const AT_DATA: u32 = 0x80;
pub const AT_INDEX_ROOT: u32 = 0x90;
pub const AT_INDEX_ALLOCATION: u32 = 0xA0;
pub const AT_BITMAP: u32 = 0xB0;
pub const AT_REPARSE_POINT: u32 = 0xC0;

pub const VOLUME_IS_DIRTY: u16 = 0x0001;

pub const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
pub const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
pub const SYMLINK_FLAG_RELATIVE: u32 = 1;

pub const ROOT_INO: u64 = 5;
pub const SYSTEM_RECORDS: u32 = 12;

pub fn align8(n: usize) -> usize {
    (n + 7) & !7
}

pub fn rd16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

pub fn rd32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

pub fn rd64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3], b[off + 4], b[off + 5], b[off + 6], b[off + 7]])
}

pub fn wr16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

pub fn wr32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

pub fn wr64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

pub fn unix_ns_to_filetime(ns: i64) -> u64 {
    if ns <= 0 {
        return 0;
    }
    let ft = ns / 100 + FILETIME_UNIX_DIFF;
    if ft < 0 {
        0
    } else {
        ft as u64
    }
}

pub fn filetime_to_unix_ns(ft: u64) -> i64 {
    if ft == 0 {
        return 0;
    }
    let ticks = ft as i64 - FILETIME_UNIX_DIFF;
    if ticks <= 0 {
        0
    } else {
        ticks.saturating_mul(100)
    }
}

pub fn fold_utf16(units: &[u16]) -> Vec<u16> {
    units.iter().map(|&c| if c >= b'a' as u16 && c <= b'z' as u16 { c - 32 } else { c }).collect()
}

pub fn name_utf16(name: &str) -> Vec<u16> {
    name.encode_utf16().collect()
}

pub fn utf16_to_string(units: &[u16]) -> Result<String> {
    let mut s = String::new();
    for r in char::decode_utf16(units.iter().copied()) {
        let c = r.map_err(|_| FsError::InvalidUtf16)?;
        s.push(c);
    }
    Ok(s)
}

pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
        && name.encode_utf16().count() <= 255
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    pub lcn: Option<u64>,
    pub len: u64,
}

pub fn runs_clusters(runs: &[Run]) -> u64 {
    runs.iter().map(|r| r.len).sum()
}

pub fn runs_allocated(runs: &[Run]) -> u64 {
    runs.iter().filter(|r| r.lcn.is_some()).map(|r| r.len).sum()
}

pub fn run_lcn_at(runs: &[Run], vcn: u64) -> Option<Option<u64>> {
    let mut start = 0u64;
    for r in runs {
        if vcn >= start && vcn < start + r.len {
            return Some(r.lcn.map(|l| l + (vcn - start)));
        }
        start += r.len;
    }
    None
}

pub fn decode_runs(bytes: &[u8]) -> Result<Vec<Run>> {
    let mut pos = 0usize;
    let mut prev_lcn = 0i64;
    let mut runs = Vec::new();
    while pos < bytes.len() {
        let header = bytes[pos];
        pos += 1;
        if header == 0 {
            break;
        }
        let len_len = (header & 0x0F) as usize;
        let off_len = (header >> 4) as usize;
        if len_len == 0 || len_len > 8 || off_len > 8 {
            return Err(FsError::Corrupt("mapping pair header"));
        }
        if pos + len_len + off_len > bytes.len() {
            return Err(FsError::Corrupt("mapping pair truncated"));
        }
        let mut len = 0u64;
        for i in 0..len_len {
            len |= (bytes[pos + i] as u64) << (8 * i);
        }
        pos += len_len;
        if len == 0 {
            return Err(FsError::Corrupt("empty mapping pair run"));
        }
        let lcn = if off_len == 0 {
            None
        } else {
            let mut raw = 0i64;
            for i in 0..off_len {
                raw |= (bytes[pos + i] as i64) << (8 * i);
            }
            let shift = 64 - 8 * off_len;
            let delta = (raw << shift) >> shift;
            pos += off_len;
            prev_lcn = prev_lcn.checked_add(delta).ok_or(FsError::Corrupt("run delta"))?;
            if prev_lcn < 0 {
                return Err(FsError::Corrupt("negative LCN"));
            }
            Some(prev_lcn as u64)
        };
        runs.push(Run { lcn, len });
    }
    Ok(runs)
}

pub fn encode_runs(runs: &[Run]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut prev_lcn = 0i64;
    for run in runs {
        if run.len == 0 {
            continue;
        }
        let mut len_bytes = [0u8; 8];
        let mut len = run.len;
        let mut len_len = 0usize;
        while len > 0 {
            len_bytes[len_len] = (len & 0xFF) as u8;
            len >>= 8;
            len_len += 1;
        }
        let mut off_bytes = [0u8; 8];
        let off_len;
        match run.lcn {
            None => off_len = 0,
            Some(lcn) => {
                let delta = lcn as i64 - prev_lcn;
                prev_lcn = lcn as i64;
                let mut n = 1usize;
                loop {
                    let min = -(1i64 << (8 * n - 1));
                    let max = (1i64 << (8 * n - 1)) - 1;
                    if delta >= min && delta <= max {
                        break;
                    }
                    n += 1;
                    if n >= 8 {
                        break;
                    }
                }
                let bytes = delta.to_le_bytes();
                off_bytes[..n].copy_from_slice(&bytes[..n]);
                off_len = n;
            }
        }
        out.push(((off_len as u8) << 4) | (len_len as u8 & 0x0F));
        out.extend_from_slice(&len_bytes[..len_len]);
        if off_len > 0 {
            out.extend_from_slice(&off_bytes[..off_len]);
        }
    }
    out.push(0);
    out
}

#[derive(Debug, Clone)]
pub enum AttrData {
    Resident(Vec<u8>),
    NonResident {
        lowest_vcn: u64,
        highest_vcn: u64,
        allocated_size: u64,
        data_size: u64,
        initialized_size: u64,
        runs: Vec<Run>,
    },
}

#[derive(Debug, Clone)]
pub struct Attr {
    pub type_code: u32,
    pub name: String,
    pub flags: u16,
    pub data: AttrData,
}

impl Attr {
    pub fn resident(type_code: u32, name: &str, value: Vec<u8>) -> Self {
        Attr { type_code, name: name.into(), flags: 0, data: AttrData::Resident(value) }
    }

    pub fn non_resident(type_code: u32, name: &str, runs: Vec<Run>, data_size: u64) -> Self {
        let clusters = runs_clusters(&runs);
        let allocated = runs_allocated(&runs);
        Attr {
            type_code,
            name: name.into(),
            flags: 0,
            data: AttrData::NonResident {
                lowest_vcn: 0,
                highest_vcn: if clusters == 0 { 0 } else { clusters - 1 },
                allocated_size: allocated * CLUSTER_SIZE as u64,
                data_size,
                initialized_size: data_size,
                runs,
            },
        }
    }

    pub fn value_len(&self) -> u64 {
        match &self.data {
            AttrData::Resident(v) => v.len() as u64,
            AttrData::NonResident { data_size, .. } => *data_size,
        }
    }

    pub fn resident_value(&self) -> Option<&[u8]> {
        match &self.data {
            AttrData::Resident(v) => Some(v),
            _ => None,
        }
    }

    pub fn runs(&self) -> Option<&[Run]> {
        match &self.data {
            AttrData::NonResident { runs, .. } => Some(runs),
            _ => None,
        }
    }

    pub fn set_nonresident(&mut self, runs: Vec<Run>, data_size: u64) {
        let clusters = runs_clusters(&runs);
        let allocated = runs_allocated(&runs);
        self.flags = (self.flags & !ATTR_FLAG_SPARSED)
            | if runs.iter().any(|r| r.lcn.is_none()) { ATTR_FLAG_SPARSED } else { 0 };
        self.data = AttrData::NonResident {
            lowest_vcn: 0,
            highest_vcn: if clusters == 0 { 0 } else { clusters - 1 },
            allocated_size: allocated * CLUSTER_SIZE as u64,
            data_size,
            initialized_size: data_size,
            runs,
        };
    }
}

fn encode_attr(attr: &Attr, instance: u16) -> Result<Vec<u8>> {
    let units = name_utf16(&attr.name);
    if units.len() > 255 {
        return Err(FsError::InvalidName);
    }
    let name_bytes = units.len() * 2;
    match &attr.data {
        AttrData::Resident(value) => {
            let name_offset = 24usize;
            let value_offset = align8(name_offset + name_bytes);
            let total = align8(value_offset + value.len());
            let mut buf = vec![0u8; total];
            wr32(&mut buf, 0, attr.type_code);
            wr32(&mut buf, 4, total as u32);
            buf[8] = 0;
            buf[9] = units.len() as u8;
            wr16(&mut buf, 10, if name_bytes == 0 { 0 } else { name_offset as u16 });
            wr16(&mut buf, 12, attr.flags);
            wr16(&mut buf, 14, instance);
            wr32(&mut buf, 16, value.len() as u32);
            wr16(&mut buf, 20, value_offset as u16);
            buf[22] = 0;
            buf[23] = 0;
            if name_bytes > 0 {
                for (i, u) in units.iter().enumerate() {
                    wr16(&mut buf, name_offset + i * 2, *u);
                }
            }
            buf[value_offset..value_offset + value.len()].copy_from_slice(value);
            Ok(buf)
        }
        AttrData::NonResident { lowest_vcn, highest_vcn, allocated_size, data_size, initialized_size, runs } => {
            let name_offset = 64usize;
            let mp_offset = align8(name_offset + name_bytes);
            let mp = encode_runs(runs);
            let total = align8(mp_offset + mp.len());
            let mut buf = vec![0u8; total];
            wr32(&mut buf, 0, attr.type_code);
            wr32(&mut buf, 4, total as u32);
            buf[8] = 1;
            buf[9] = units.len() as u8;
            wr16(&mut buf, 10, if name_bytes == 0 { 0 } else { name_offset as u16 });
            wr16(&mut buf, 12, attr.flags);
            wr16(&mut buf, 14, instance);
            wr64(&mut buf, 16, *lowest_vcn);
            wr64(&mut buf, 24, *highest_vcn);
            wr16(&mut buf, 32, mp_offset as u16);
            buf[34] = 0;
            wr64(&mut buf, 40, *allocated_size);
            wr64(&mut buf, 48, *data_size);
            wr64(&mut buf, 56, *initialized_size);
            if name_bytes > 0 {
                for (i, u) in units.iter().enumerate() {
                    wr16(&mut buf, name_offset + i * 2, *u);
                }
            }
            buf[mp_offset..mp_offset + mp.len()].copy_from_slice(&mp);
            Ok(buf)
        }
    }
}

fn parse_attr(bytes: &[u8], off: usize) -> Result<(Attr, usize)> {
    if off + 24 > bytes.len() {
        return Err(FsError::Corrupt("attribute header truncated"));
    }
    let type_code = rd32(bytes, off);
    let len = rd32(bytes, off + 4) as usize;
    if len < 24 || len % 8 != 0 || off + len > bytes.len() {
        return Err(FsError::Corrupt("attribute length"));
    }
    let non_resident = bytes[off + 8] != 0;
    let name_len = bytes[off + 9] as usize;
    let name_off = rd16(bytes, off + 10) as usize;
    let flags = rd16(bytes, off + 12);
    let name = if name_len == 0 {
        String::new()
    } else {
        let start = off + name_off;
        let end = start + name_len * 2;
        if start < off || end > off + len {
            return Err(FsError::Corrupt("attribute name"));
        }
        let mut units = Vec::with_capacity(name_len);
        for i in 0..name_len {
            units.push(rd16(bytes, start + i * 2));
        }
        utf16_to_string(&units)?
    };
    let data = if !non_resident {
        if len < 24 {
            return Err(FsError::Corrupt("resident header"));
        }
        let value_len = rd32(bytes, off + 16) as usize;
        let value_off = rd16(bytes, off + 20) as usize;
        if value_off + value_len > len {
            return Err(FsError::Corrupt("resident value"));
        }
        AttrData::Resident(bytes[off + value_off..off + value_off + value_len].to_vec())
    } else {
        if len < 64 {
            return Err(FsError::Corrupt("non-resident header"));
        }
        let lowest_vcn = rd64(bytes, off + 16);
        let highest_vcn = rd64(bytes, off + 24);
        let mp_off = rd16(bytes, off + 32) as usize;
        if mp_off < 64 || mp_off > len {
            return Err(FsError::Corrupt("mapping pairs offset"));
        }
        let allocated_size = rd64(bytes, off + 40);
        let data_size = rd64(bytes, off + 48);
        let initialized_size = rd64(bytes, off + 56);
        let runs = decode_runs(&bytes[off + mp_off..off + len])?;
        AttrData::NonResident { lowest_vcn, highest_vcn, allocated_size, data_size, initialized_size, runs }
    };
    Ok((Attr { type_code, name, flags, data }, off + len))
}

#[derive(Debug, Clone)]
pub struct Record {
    pub usn: u16,
    pub sequence_number: u16,
    pub link_count: u16,
    pub flags: u16,
    pub base_mft_record: u64,
    pub next_attr_instance: u16,
    pub mft_record_number: u32,
    pub attrs: Vec<Attr>,
}

impl Record {
    pub fn new(mft_record_number: u32, sequence_number: u16) -> Self {
        Record {
            usn: 0,
            sequence_number,
            link_count: 1,
            flags: MFT_RECORD_IN_USE,
            base_mft_record: 0,
            next_attr_instance: 0,
            mft_record_number,
            attrs: Vec::new(),
        }
    }

    pub fn is_dir(&self) -> bool {
        self.flags & MFT_RECORD_IS_DIRECTORY != 0
    }

    pub fn is_in_use(&self) -> bool {
        self.flags & MFT_RECORD_IN_USE != 0
    }

    pub fn find_attr(&self, type_code: u32, name: &str) -> Option<usize> {
        self.attrs.iter().position(|a| a.type_code == type_code && a.name == name)
    }

    pub fn attr(&self, type_code: u32, name: &str) -> Option<&Attr> {
        self.find_attr(type_code, name).map(|i| &self.attrs[i])
    }

    pub fn attr_mut(&mut self, type_code: u32, name: &str) -> Option<&mut Attr> {
        let i = self.find_attr(type_code, name)?;
        Some(&mut self.attrs[i])
    }

    pub fn set_resident(&mut self, type_code: u32, name: &str, value: Vec<u8>) {
        if let Some(attr) = self.attr_mut(type_code, name) {
            attr.data = AttrData::Resident(value);
        } else {
            self.attrs.push(Attr::resident(type_code, name, value));
        }
    }

    pub fn remove_attr(&mut self, type_code: u32, name: &str) -> Option<Attr> {
        let i = self.find_attr(type_code, name)?;
        Some(self.attrs.remove(i))
    }

    pub fn standard_info_bytes(&mut self) -> Result<&mut [u8]> {
        let i = self.find_attr(AT_STANDARD_INFORMATION, "").ok_or(FsError::Corrupt("missing $STANDARD_INFORMATION"))?;
        match &mut self.attrs[i].data {
            AttrData::Resident(v) if v.len() >= 48 => Ok(&mut v[..48]),
            _ => Err(FsError::Corrupt("invalid $STANDARD_INFORMATION")),
        }
    }

    pub fn file_attributes(&self) -> u32 {
        self.attr(AT_STANDARD_INFORMATION, "")
            .and_then(|a| a.resident_value())
            .filter(|v| v.len() >= 36)
            .map(|v| rd32(v, 32))
            .unwrap_or(0)
    }

    pub fn set_file_attributes(&mut self, attrs: u32) -> Result<()> {
        let i = self.find_attr(AT_STANDARD_INFORMATION, "").ok_or(FsError::Corrupt("missing $STANDARD_INFORMATION"))?;
        match &mut self.attrs[i].data {
            AttrData::Resident(v) if v.len() >= 36 => {
                wr32(v, 32, attrs);
            }
            _ => return Err(FsError::Corrupt("invalid $STANDARD_INFORMATION")),
        }
        for a in &mut self.attrs {
            if a.type_code == AT_FILE_NAME {
                if let AttrData::Resident(v) = &mut a.data {
                    if v.len() >= 60 {
                        wr32(v, 56, attrs);
                    }
                }
            }
        }
        Ok(())
    }

    pub fn set_sparse_attribute(&mut self, sparse: bool) -> Result<()> {
        let attrs = self.file_attributes();
        let attrs = if sparse { attrs | FILE_ATTR_SPARSE_FILE } else { attrs & !FILE_ATTR_SPARSE_FILE };
        self.set_file_attributes(attrs)
    }

    pub fn times_ns(&self) -> (i64, i64, i64) {
        let Some(v) = self.attr(AT_STANDARD_INFORMATION, "").and_then(|a| a.resident_value()) else {
            return (0, 0, 0);
        };
        if v.len() < 32 {
            return (0, 0, 0);
        }
        (filetime_to_unix_ns(rd64(v, 8)), filetime_to_unix_ns(rd64(v, 16)), filetime_to_unix_ns(rd64(v, 24)))
    }

    pub fn all_times_ns(&self) -> (i64, i64, i64, i64) {
        let Some(v) = self.attr(AT_STANDARD_INFORMATION, "").and_then(|a| a.resident_value()) else {
            return (0, 0, 0, 0);
        };
        if v.len() < 32 {
            return (0, 0, 0, 0);
        }
        (
            filetime_to_unix_ns(rd64(v, 0)),
            filetime_to_unix_ns(rd64(v, 8)),
            filetime_to_unix_ns(rd64(v, 16)),
            filetime_to_unix_ns(rd64(v, 24)),
        )
    }

    pub fn created_ns(&self) -> i64 {
        self.attr(AT_STANDARD_INFORMATION, "")
            .and_then(|a| a.resident_value())
            .filter(|v| v.len() >= 8)
            .map(|v| filetime_to_unix_ns(rd64(v, 0)))
            .unwrap_or(0)
    }

    pub fn set_si_times(&mut self, created: Option<i64>, mtime: Option<i64>, ctime: Option<i64>, atime: Option<i64>) {
        if let Some(v) = self.attr(AT_STANDARD_INFORMATION, "").and_then(|a| a.resident_value()).map(|v| v.len()) {
            let _ = v;
        }
        let Some(i) = self.find_attr(AT_STANDARD_INFORMATION, "") else {
            return;
        };
        if let AttrData::Resident(ref mut v) = self.attrs[i].data {
            if v.len() >= 32 {
                if let Some(t) = created {
                    wr64(v, 0, unix_ns_to_filetime(t));
                }
                if let Some(t) = mtime {
                    wr64(v, 8, unix_ns_to_filetime(t));
                }
                if let Some(t) = ctime {
                    wr64(v, 16, unix_ns_to_filetime(t));
                }
                if let Some(t) = atime {
                    wr64(v, 24, unix_ns_to_filetime(t));
                }
            }
        }
    }
}

pub fn parse_record(raw: &[u8], record_size: usize) -> Result<Record> {
    if raw.len() < record_size || record_size < 512 || record_size % SECTOR_SIZE != 0 {
        return Err(FsError::Corrupt("MFT record size"));
    }
    if rd32(raw, 0) != FILE_MAGIC {
        return Err(FsError::Corrupt("MFT record magic"));
    }
    let mut buf = raw[..record_size].to_vec();
    let usa_off = rd16(&buf, 4) as usize;
    let usa_count = rd16(&buf, 6) as usize;
    if usa_count < 1 + record_size / SECTOR_SIZE || usa_off + usa_count * 2 > record_size {
        return Err(FsError::Corrupt("MFT update sequence array"));
    }
    let usn = rd16(&buf, usa_off);
    for i in 0..(usa_count - 1) {
        let sector_end = (i + 1) * SECTOR_SIZE - 2;
        if rd16(&buf, sector_end) != usn {
            return Err(FsError::Corrupt("MFT update sequence mismatch"));
        }
        let replacement = rd16(&buf, usa_off + (i + 1) * 2);
        wr16(&mut buf, sector_end, replacement);
    }
    let sequence_number = rd16(&buf, 16);
    let link_count = rd16(&buf, 18);
    let attrs_offset = rd16(&buf, 20) as usize;
    let flags = rd16(&buf, 22);
    let bytes_in_use = rd32(&buf, 24) as usize;
    let base_mft_record = rd64(&buf, 32);
    let next_attr_instance = rd16(&buf, 40);
    let mft_record_number = rd32(&buf, 44);
    if attrs_offset < 0x30 || attrs_offset > record_size || bytes_in_use > record_size {
        return Err(FsError::Corrupt("MFT record header"));
    }
    let limit = bytes_in_use.min(record_size);
    let mut attrs = Vec::new();
    let mut off = attrs_offset;
    while off + 4 <= limit {
        let ty = rd32(&buf, off);
        if ty == ATTR_END {
            break;
        }
        if off + 24 > limit {
            return Err(FsError::Corrupt("attribute truncated"));
        }
        let (attr, next) = parse_attr(&buf[..limit], off)?;
        attrs.push(attr);
        if next <= off {
            return Err(FsError::Corrupt("attribute loop"));
        }
        off = next;
    }
    Ok(Record {
        usn,
        sequence_number,
        link_count,
        flags,
        base_mft_record,
        next_attr_instance,
        mft_record_number,
        attrs,
    })
}

pub fn serialize_record(rec: &Record, record_size: usize, cluster_size: u32) -> Result<Vec<u8>> {
    if record_size % SECTOR_SIZE != 0 || record_size < 512 {
        return Err(FsError::Corrupt("record size"));
    }
    let usa_off = 0x30usize;
    let usa_count = 1 + record_size / SECTOR_SIZE;
    let mut encoded_attrs: Vec<Vec<u8>> = Vec::with_capacity(rec.attrs.len());
    let mut attrs_len = 0usize;
    for (i, attr) in rec.attrs.iter().enumerate() {
        let _ = cluster_size;
        let bytes = encode_attr(attr, i as u16)?;
        attrs_len += bytes.len();
        encoded_attrs.push(bytes);
    }
    let attrs_offset = align8(usa_off + usa_count * 2);
    let end_off = attrs_offset + attrs_len;
    let bytes_in_use = align8(end_off + 4);
    if bytes_in_use > record_size {
        return Err(FsError::NoSpace);
    }
    let mut buf = vec![0u8; record_size];
    wr32(&mut buf, 0, FILE_MAGIC);
    wr16(&mut buf, 4, usa_off as u16);
    wr16(&mut buf, 6, usa_count as u16);
    wr64(&mut buf, 8, 0);
    wr16(&mut buf, 16, rec.sequence_number);
    wr16(&mut buf, 18, rec.link_count);
    wr16(&mut buf, 20, attrs_offset as u16);
    wr16(&mut buf, 22, rec.flags);
    wr32(&mut buf, 24, bytes_in_use as u32);
    wr32(&mut buf, 28, record_size as u32);
    wr64(&mut buf, 32, rec.base_mft_record);
    wr16(&mut buf, 40, rec.next_attr_instance.max(rec.attrs.len() as u16 + 1));
    wr16(&mut buf, 42, 0);
    wr32(&mut buf, 44, rec.mft_record_number);
    let mut off = attrs_offset;
    for bytes in &encoded_attrs {
        buf[off..off + bytes.len()].copy_from_slice(bytes);
        off += bytes.len();
    }
    wr32(&mut buf, off, ATTR_END);
    let usn = if rec.usn == u16::MAX { 1 } else { rec.usn + 1 };
    wr16(&mut buf, usa_off, usn);
    for i in 0..(usa_count - 1) {
        let sector_end = (i + 1) * SECTOR_SIZE - 2;
        let original = rd16(&buf, sector_end);
        wr16(&mut buf, usa_off + (i + 1) * 2, original);
        wr16(&mut buf, sector_end, usn);
    }
    Ok(buf)
}
