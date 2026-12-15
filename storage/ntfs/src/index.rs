use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::error::{FsError, Result};
use crate::ondisk::*;

pub const INDEX_ENTRY_NODE: u16 = 0x0001;
pub const INDEX_ENTRY_END: u16 = 0x0002;

#[derive(Debug, Clone)]
pub struct FileNameKey {
    pub parent: u64,
    pub size: u64,
    pub allocated_size: u64,
    pub flags: u32,
    pub namespace: u8,
    pub name: String,
    pub raw: Vec<u8>,
}

impl FileNameKey {
    pub fn parse(raw: &[u8]) -> Result<Self> {
        if raw.len() < 66 {
            return Err(FsError::Corrupt("FILE_NAME key too short"));
        }
        let parent = rd64(raw, 0);
        let allocated_size = rd64(raw, 40);
        let size = rd64(raw, 48);
        let flags = rd32(raw, 56);
        let name_len = raw[64] as usize;
        let namespace = raw[65];
        let need = 66 + name_len * 2;
        if raw.len() < need {
            return Err(FsError::Corrupt("FILE_NAME key name truncated"));
        }
        let mut units = Vec::with_capacity(name_len);
        for i in 0..name_len {
            units.push(rd16(raw, 66 + i * 2));
        }
        let name = utf16_to_string(&units)?;
        Ok(FileNameKey { parent, size, allocated_size, flags, namespace, name, raw: raw[..need].to_vec() })
    }

    pub fn fold_name(&self) -> Vec<u16> {
        fold_utf16(&name_utf16(&self.name))
    }
}

pub fn build_file_name_key(
    parent_ref: u64,
    created: i64,
    mtime: i64,
    ctime: i64,
    atime: i64,
    allocated_size: u64,
    real_size: u64,
    flags: u32,
    reparse: u32,
    name: &str,
    namespace: u8,
) -> Result<Vec<u8>> {
    let units = name_utf16(name);
    if units.len() > 255 {
        return Err(FsError::InvalidName);
    }
    let mut raw = vec![0u8; 66 + units.len() * 2];
    wr64(&mut raw, 0, parent_ref);
    wr64(&mut raw, 8, unix_ns_to_filetime(created));
    wr64(&mut raw, 16, unix_ns_to_filetime(mtime));
    wr64(&mut raw, 24, unix_ns_to_filetime(ctime));
    wr64(&mut raw, 32, unix_ns_to_filetime(atime));
    wr64(&mut raw, 40, allocated_size);
    wr64(&mut raw, 48, real_size);
    wr32(&mut raw, 56, flags);
    wr32(&mut raw, 60, reparse);
    raw[64] = units.len() as u8;
    raw[65] = namespace;
    for (i, u) in units.iter().enumerate() {
        wr16(&mut raw, 66 + i * 2, *u);
    }
    Ok(raw)
}

pub fn key_cmp(a: &[u8], b: &[u8]) -> core::cmp::Ordering {
    let na = FileNameKey::parse(a).map(|k| k.fold_name()).unwrap_or_default();
    let nb = FileNameKey::parse(b).map(|k| k.fold_name()).unwrap_or_default();
    na.cmp(&nb)
}

#[derive(Debug, Clone)]
pub struct IndexEntry {
    pub file_ref: u64,
    pub key: Vec<u8>,
    pub node_vcn: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct IndexNode {
    pub entries: Vec<IndexEntry>,
    pub end_vcn: Option<u64>,
    pub large: bool,
}

pub fn mft_ref(record: u64, sequence: u16) -> u64 {
    (record & 0x0000_FFFF_FFFF_FFFF) | ((sequence as u64) << 48)
}

pub fn ref_record(file_ref: u64) -> u64 {
    file_ref & 0x0000_FFFF_FFFF_FFFF
}

fn parse_entries(buf: &[u8], start: usize, end: usize) -> Result<(Vec<IndexEntry>, Option<u64>)> {
    if start > end || end > buf.len() {
        return Err(FsError::Corrupt("index bounds"));
    }
    let mut entries = Vec::new();
    let mut off = start;
    while off + 16 <= end {
        let file_ref = rd64(buf, off);
        let length = rd16(buf, off + 8) as usize;
        let key_len = rd16(buf, off + 10) as usize;
        let flags = rd16(buf, off + 12);
        if length < 16 || length % 8 != 0 || off + length > end {
            return Err(FsError::Corrupt("index entry length"));
        }
        let has_node = flags & INDEX_ENTRY_NODE != 0;
        let node_size = if has_node { 8 } else { 0 };
        if 16 + key_len + node_size > length {
            return Err(FsError::Corrupt("index entry key length"));
        }
        let node_vcn = if has_node { Some(rd64(buf, off + length - 8)) } else { None };
        if flags & INDEX_ENTRY_END != 0 {
            return Ok((entries, node_vcn));
        }
        let key = buf[off + 16..off + 16 + key_len].to_vec();
        entries.push(IndexEntry { file_ref, key, node_vcn });
        off += length;
    }
    Err(FsError::Corrupt("index missing end entry"))
}

pub fn parse_root_index(value: &[u8]) -> Result<(IndexNode, u32)> {
    if value.len() < 32 {
        return Err(FsError::Corrupt("INDEX_ROOT too short"));
    }
    if rd32(value, 0) != AT_FILE_NAME {
        return Err(FsError::Corrupt("INDEX_ROOT type"));
    }
    let block_size = rd32(value, 8);
    if block_size == 0 {
        return Err(FsError::Corrupt("INDEX_ROOT block size"));
    }
    let entries_offset = rd32(value, 16) as usize;
    let index_length = rd32(value, 20) as usize;
    let flags = value[28];
    let entries_start = 16usize.checked_add(entries_offset).ok_or(FsError::Corrupt("INDEX_ROOT offset"))?;
    let entries_end = 16usize.checked_add(index_length).ok_or(FsError::Corrupt("INDEX_ROOT length"))?;
    if entries_start < 32 || entries_end > value.len() {
        return Err(FsError::Corrupt("INDEX_ROOT bounds"));
    }
    let (entries, end_vcn) = parse_entries(value, entries_start, entries_end)?;
    Ok((IndexNode { entries, end_vcn, large: flags & 0x01 != 0 }, block_size))
}

fn serialize_entries(entries: &[IndexEntry], end_vcn: Option<u64>) -> Vec<u8> {
    let mut out = Vec::new();
    for e in entries {
        let has_node = e.node_vcn.is_some();
        let len = align8(16 + e.key.len()) + if has_node { 8 } else { 0 };
        let start = out.len();
        out.resize(start + len, 0);
        wr64(&mut out, start, e.file_ref);
        wr16(&mut out, start + 8, len as u16);
        wr16(&mut out, start + 10, e.key.len() as u16);
        wr16(&mut out, start + 12, if has_node { INDEX_ENTRY_NODE } else { 0 });
        wr16(&mut out, start + 14, 0);
        out[start + 16..start + 16 + e.key.len()].copy_from_slice(&e.key);
        if let Some(vcn) = e.node_vcn {
            wr64(&mut out, start + len - 8, vcn);
        }
    }
    let has_end_node = end_vcn.is_some();
    let end_len = 16usize + if has_end_node { 8 } else { 0 };
    let start = out.len();
    out.resize(start + end_len, 0);
    wr64(&mut out, start, 0);
    wr16(&mut out, start + 8, end_len as u16);
    wr16(&mut out, start + 10, 0);
    wr16(&mut out, start + 12, INDEX_ENTRY_END | if has_end_node { INDEX_ENTRY_NODE } else { 0 });
    if let Some(vcn) = end_vcn {
        wr64(&mut out, start + end_len - 8, vcn);
    }
    out
}

pub fn serialize_root_index(node: &IndexNode, block_size: u32, clusters_per_index: i8) -> Result<Vec<u8>> {
    let entries_bytes = serialize_entries(&node.entries, node.end_vcn);
    let entries_offset = 16usize;
    let index_length = entries_offset + entries_bytes.len();
    let mut value = vec![0u8; 32 + entries_bytes.len()];
    // value header 16 bytes + INDEX_HEADER 16 bytes = 32
    let value_len = 32 + entries_bytes.len();
    value.truncate(value_len);
    wr32(&mut value, 0, AT_FILE_NAME);
    wr32(&mut value, 4, 1);
    wr32(&mut value, 8, block_size);
    value[12] = clusters_per_index as u8;
    value[13] = 0;
    value[14] = 0;
    value[15] = 0;
    wr32(&mut value, 16, entries_offset as u32);
    wr32(&mut value, 20, index_length as u32);
    wr32(&mut value, 24, index_length as u32);
    value[28] = if node.large { 1 } else { 0 };
    value[29] = 0;
    value[30] = 0;
    value[31] = 0;
    value[32..32 + entries_bytes.len()].copy_from_slice(&entries_bytes);
    Ok(value)
}

pub fn serialize_indx_block(vcn: u64, entries: &[IndexEntry], end_vcn: Option<u64>) -> Result<Vec<u8>> {
    let entries_bytes = serialize_entries(entries, end_vcn);
    let usa_off = 0x28usize;
    let usa_count = 1 + INDX_BLOCK_SIZE / SECTOR_SIZE;
    let entries_start = align8(usa_off + usa_count * 2);
    let entries_offset = entries_start - 0x18;
    let allocated_size = INDX_BLOCK_SIZE - 0x18;
    let index_length = entries_offset + entries_bytes.len();
    if index_length > allocated_size {
        return Err(FsError::NoSpace);
    }
    let mut buf = vec![0u8; INDX_BLOCK_SIZE];
    wr32(&mut buf, 0, INDX_MAGIC);
    wr16(&mut buf, 4, usa_off as u16);
    wr16(&mut buf, 6, usa_count as u16);
    wr64(&mut buf, 8, 0);
    wr64(&mut buf, 16, vcn);
    wr32(&mut buf, 0x18, entries_offset as u32);
    wr32(&mut buf, 0x1C, index_length as u32);
    wr32(&mut buf, 0x20, allocated_size as u32);
    buf[0x24] = if end_vcn.is_some() { 1 } else { 0 };
    buf[0x25] = 0;
    buf[0x26] = 0;
    buf[0x27] = 0;
    buf[entries_start..entries_start + entries_bytes.len()].copy_from_slice(&entries_bytes);
    let usn: u16 = 1;
    wr16(&mut buf, usa_off, usn);
    for i in 0..(usa_count - 1) {
        let sector_end = (i + 1) * SECTOR_SIZE - 2;
        let original = rd16(&buf, sector_end);
        wr16(&mut buf, usa_off + (i + 1) * 2, original);
        wr16(&mut buf, sector_end, usn);
    }
    Ok(buf)
}

pub fn parse_indx_block(raw: &[u8]) -> Result<(u64, IndexNode)> {
    if raw.len() < INDX_BLOCK_SIZE {
        return Err(FsError::Corrupt("INDX block truncated"));
    }
    let mut buf = raw[..INDX_BLOCK_SIZE].to_vec();
    if rd32(&buf, 0) != INDX_MAGIC {
        return Err(FsError::Corrupt("INDX magic"));
    }
    let usa_off = rd16(&buf, 4) as usize;
    let usa_count = rd16(&buf, 6) as usize;
    if usa_count < 1 + INDX_BLOCK_SIZE / SECTOR_SIZE || usa_off + usa_count * 2 > INDX_BLOCK_SIZE {
        return Err(FsError::Corrupt("INDX update sequence array"));
    }
    let usn = rd16(&buf, usa_off);
    for i in 0..(usa_count - 1) {
        let sector_end = (i + 1) * SECTOR_SIZE - 2;
        if rd16(&buf, sector_end) != usn {
            return Err(FsError::Corrupt("INDX update sequence mismatch"));
        }
        let replacement = rd16(&buf, usa_off + (i + 1) * 2);
        wr16(&mut buf, sector_end, replacement);
    }
    let vcn = rd64(&buf, 16);
    let entries_offset = rd32(&buf, 0x18) as usize;
    let index_length = rd32(&buf, 0x1C) as usize;
    let flags = buf[0x24];
    let entries_start = 0x18usize.checked_add(entries_offset).ok_or(FsError::Corrupt("INDX offset"))?;
    let entries_end = 0x18usize.checked_add(index_length).ok_or(FsError::Corrupt("INDX length"))?;
    if entries_start < 0x28 || entries_end > INDX_BLOCK_SIZE {
        return Err(FsError::Corrupt("INDX bounds"));
    }
    let (entries, end_vcn) = parse_entries(&buf, entries_start, entries_end)?;
    Ok((vcn, IndexNode { entries, end_vcn, large: flags & 0x01 != 0 }))
}

pub fn build_reparse_value(target: &str) -> Result<Vec<u8>> {
    let units = name_utf16(target);
    if units.len() > 255 {
        return Err(FsError::InvalidName);
    }
    let absolute = target.starts_with('/') || target.starts_with("C:\\") || target.starts_with("\\");
    let is_junction = absolute;
    let path_bytes = (units.len() * 2) as u16;
    let (tag, header_len, flags) = if is_junction {
        (IO_REPARSE_TAG_MOUNT_POINT, 8usize, 0u32)
    } else {
        (IO_REPARSE_TAG_SYMLINK, 12usize, SYMLINK_FLAG_RELATIVE)
    };
    let mut data = vec![0u8; header_len + units.len() * 2];
    wr16(&mut data, 0, 0);
    wr16(&mut data, 2, path_bytes);
    wr16(&mut data, 4, 0);
    wr16(&mut data, 6, path_bytes);
    if !is_junction {
        wr32(&mut data, 8, flags);
    }
    for (i, u) in units.iter().enumerate() {
        wr16(&mut data, header_len + i * 2, *u);
    }
    let mut value = vec![0u8; 8 + data.len()];
    wr32(&mut value, 0, tag);
    wr16(&mut value, 4, data.len() as u16);
    wr16(&mut value, 6, 0);
    value[8..].copy_from_slice(&data);
    Ok(value)
}

pub fn parse_reparse_target(value: &[u8]) -> Result<String> {
    if value.len() < 8 {
        return Err(FsError::Corrupt("reparse value short"));
    }
    let tag = rd32(value, 0);
    let data_len = rd16(value, 4) as usize;
    if 8 + data_len > value.len() {
        return Err(FsError::Corrupt("reparse data length"));
    }
    let data = &value[8..8 + data_len];
    let (header_len, _flags) = match tag {
        IO_REPARSE_TAG_MOUNT_POINT => {
            if data.len() < 8 {
                return Err(FsError::Corrupt("mount point header"));
            }
            (8usize, 0u32)
        }
        IO_REPARSE_TAG_SYMLINK => {
            if data.len() < 12 {
                return Err(FsError::Corrupt("symlink header"));
            }
            (12usize, rd32(data, 8))
        }
        _ => return Err(FsError::Unsupported("reparse tag")),
    };
    let subst_off = rd16(data, 0) as usize;
    let subst_len = rd16(data, 2) as usize;
    let start = header_len + subst_off;
    let end = start + subst_len;
    if end > data.len() || subst_len % 2 != 0 {
        return Err(FsError::Corrupt("reparse target bounds"));
    }
    let mut units = Vec::with_capacity(subst_len / 2);
    for i in 0..subst_len / 2 {
        units.push(rd16(data, start + i * 2));
    }
    let mut s = utf16_to_string(&units)?;
    if s.starts_with("\\??\\") {
        s = s[4..].into();
    }
    Ok(s)
}

pub fn attrdef_bytes() -> Vec<u8> {
    const DEFS: &[(u32, &str, u32, u32)] = &[
        (AT_STANDARD_INFORMATION, "$STANDARD_INFORMATION", 0, 48),
        (AT_ATTRIBUTE_LIST, "$ATTRIBUTE_LIST", 0, 0),
        (AT_FILE_NAME, "$FILE_NAME", 1, 66),
        (AT_OBJECT_ID, "$OBJECT_ID", 0, 0),
        (AT_SECURITY_DESCRIPTOR, "$SECURITY_DESCRIPTOR", 1, 0),
        (AT_VOLUME_NAME, "$VOLUME_NAME", 0, 0),
        (AT_VOLUME_INFORMATION, "$VOLUME_INFORMATION", 0, 12),
        (AT_DATA, "$DATA", 0, 0),
        (AT_INDEX_ROOT, "$INDEX_ROOT", 0, 0),
        (AT_INDEX_ALLOCATION, "$INDEX_ALLOCATION", 0, 0),
        (AT_BITMAP, "$BITMAP", 0, 0),
        (AT_REPARSE_POINT, "$REPARSE_POINT", 0, 0),
    ];
    let mut out = vec![0u8; DEFS.len() * 160];
    for (i, (ty, name, collation, min_size)) in DEFS.iter().enumerate() {
        let off = i * 160;
        let units = name_utf16(name);
        for (j, u) in units.iter().take(63).enumerate() {
            wr16(&mut out, off + j * 2, *u);
        }
        wr32(&mut out, off + 128, *ty);
        wr32(&mut out, off + 132, 0);
        wr32(&mut out, off + 136, *collation);
        wr32(&mut out, off + 140, 0);
        wr64(&mut out, off + 144, *min_size as u64);
        wr64(&mut out, off + 152, u64::MAX);
    }
    out
}

pub fn upcase_cluster_data(cluster_index: usize, clusters: usize) -> Vec<u8> {
    let start_char = cluster_index * (CLUSTER_SIZE as usize / 2);
    let chars_per_cluster = CLUSTER_SIZE as usize / 2;
    let total = clusters * chars_per_cluster;
    let mut out = vec![0u8; CLUSTER_SIZE as usize];
    for i in 0..chars_per_cluster {
        let c = start_char + i;
        if c >= 65536 || c >= total * chars_per_cluster {
            break;
        }
        let up = if c >= 'a' as usize && c <= 'z' as usize { (c - 32) as u16 } else { c as u16 };
        wr16(&mut out, i * 2, up);
    }
    out
}
