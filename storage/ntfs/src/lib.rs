#![no_std]

extern crate alloc;

mod error;
mod index;
mod ondisk;
mod ops;
mod ops2;

pub use error::{BlockDevice, FsError, Result};
pub use index::FileNameKey;
pub use ondisk::{
    CLUSTER_SIZE, FILE_ATTR_ARCHIVE, FILE_ATTR_COMPRESSED, FILE_ATTR_DIRECTORY, FILE_ATTR_ENCRYPTED, FILE_ATTR_HIDDEN,
    FILE_ATTR_NORMAL, FILE_ATTR_NOT_CONTENT_INDEXED, FILE_ATTR_OFFLINE, FILE_ATTR_READONLY, FILE_ATTR_REPARSE_POINT,
    FILE_ATTR_SPARSE_FILE, FILE_ATTR_SYSTEM, FILE_ATTR_TEMPORARY, ROOT_INO, SECTOR_SIZE,
};

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use index::*;
use ondisk::*;

const META_STREAM: &str = "fernt.meta";
const META_MAGIC: &[u8; 4] = b"FMT1";
const RESIDENT_DATA_MAX: usize = 512;
const MFT_BITMAP_RESIDENT_MAX: u64 = 512;

#[derive(Debug, Clone)]
pub struct FormatOptions<'a> {
    pub label: &'a str,
    pub serial: u64,
    pub time_ns: i64,
}

#[derive(Debug, Clone, Copy)]
pub struct Formatted {
    pub cluster_bytes: u32,
    pub clusters: u64,
    pub mft_records: u32,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct MountOptions {
    pub read_only: bool,
    pub clock: Option<fn() -> i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NewKind<'a> {
    File,
    Dir,
    Symlink(&'a str),
}

#[derive(Debug, Clone)]
pub struct Metadata {
    pub ino: u64,
    pub size: u64,
    pub allocated_size: u64,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u16,
    pub file_attributes: u32,
    pub creation_ns: i64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub atime_ns: i64,
}

#[derive(Debug, Clone)]
pub struct DirEntryInfo {
    pub ino: u64,
    pub name: String,
    pub is_dir: bool,
    pub is_symlink: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckReport {
    pub mft_records_used: u32,
    pub clusters_used: u64,
    pub clusters_free: u64,
    pub files: u64,
    pub dirs: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct Geometry {
    pub cluster_bytes: u32,
    pub sectors_per_cluster: u32,
    pub total_sectors: u64,
    pub total_clusters: u64,
    pub mft_lcn: u64,
    pub mftmirr_lcn: u64,
    pub mft_records: u32,
    pub record_size: usize,
    pub index_block_size: u32,
    pub clusters_per_index: i8,
    pub volume_serial: u64,
}

pub struct Ntfs<D: BlockDevice> {
    pub(crate) disk: D,
    pub(crate) geo: Geometry,
    pub(crate) read_only: bool,
    pub(crate) clock: Option<fn() -> i64>,
    pub(crate) open_counts: BTreeMap<u64, u32>,
    pub(crate) volume_label: String,
    pub(crate) mounted_dirty: bool,
    /// In-memory `$Bitmap` contents, loaded once and written through on every
    /// allocation change. The volume mutex makes it coherent with the disk.
    pub(crate) bitmap_cache: Option<Vec<u8>>,
    /// `$Bitmap` `$DATA` attribute, kept with the cache so saving the bitmap
    /// does not read and parse MFT record 6 again.
    pub(crate) bitmap_attr: Option<Attr>,
}

/// Finds the run holding vcn and returns its starting LCN (None for a
/// sparse run) plus how many clusters of that run remain from vcn on.
fn run_extent_at(runs: &[Run], vcn: u64) -> Option<(Option<u64>, u64)> {
    let mut start = 0u64;
    for run in runs {
        let end = start.checked_add(run.len)?;
        if vcn >= start && vcn < end {
            let lcn = match run.lcn {
                Some(l) => Some(l.checked_add(vcn - start)?),
                None => None,
            };
            return Some((lcn, end - vcn));
        }
        start = end;
    }
    None
}

fn set_bit(bits: &mut [u8], bit: u64) {
    let byte = (bit / 8) as usize;
    if byte < bits.len() {
        bits[byte] |= 1u8 << (bit % 8);
    }
}

fn clear_bit(bits: &mut [u8], bit: u64) {
    let byte = (bit / 8) as usize;
    if byte < bits.len() {
        bits[byte] &= !(1u8 << (bit % 8));
    }
}

fn bit_set(bits: &[u8], bit: u64) -> bool {
    let byte = (bit / 8) as usize;
    if byte >= bits.len() {
        return true;
    }
    bits[byte] & (1u8 << (bit % 8)) != 0
}

fn build_boot_sector(total_sectors: u64, mft_lcn: u64, mftmirr_lcn: u64, serial: u64) -> [u8; 512] {
    let mut b = [0u8; 512];
    b[0] = 0xEB;
    b[1] = 0x52;
    b[2] = 0x90;
    b[3..11].copy_from_slice(b"NTFS    ");
    wr16(&mut b, 0x0B, SECTOR_SIZE as u16);
    b[0x0D] = SECTORS_PER_CLUSTER as u8;
    b[0x15] = 0xF8;
    wr16(&mut b, 0x18, 63);
    wr16(&mut b, 0x1A, 255);
    b[0x24] = 0x80;
    b[0x26] = 0x80;
    wr64(&mut b, 0x28, total_sectors.saturating_sub(1));
    wr64(&mut b, 0x30, mft_lcn);
    wr64(&mut b, 0x38, mftmirr_lcn);
    b[0x40] = (-10i8) as u8;
    b[0x41] = 0;
    b[0x42] = 0;
    b[0x43] = 0;
    b[0x44] = 1;
    b[0x45] = 0;
    b[0x46] = 0;
    b[0x47] = 0;
    wr64(&mut b, 0x48, serial);
    wr16(&mut b, 0x1FE, 0xAA55);
    b
}

fn write_cluster_raw<D: BlockDevice>(disk: &mut D, lcn: u64, data: &[u8]) -> Result<()> {
    let lba = lcn * SECTORS_PER_CLUSTER as u64;
    if data.len() == CLUSTER_SIZE as usize {
        disk.write_sectors(lba, data)
    } else {
        let mut buf = vec![0u8; CLUSTER_SIZE as usize];
        let n = data.len().min(buf.len());
        buf[..n].copy_from_slice(&data[..n]);
        disk.write_sectors(lba, &buf)
    }
}

fn build_si(created_ns: i64, attrs: u32) -> Vec<u8> {
    let mut v = vec![0u8; 72];
    let ft = unix_ns_to_filetime(created_ns);
    wr64(&mut v, 0, ft);
    wr64(&mut v, 8, ft);
    wr64(&mut v, 16, ft);
    wr64(&mut v, 24, ft);
    wr32(&mut v, 32, attrs);
    v
}

fn build_meta(mode: u16, uid: u32, gid: u32) -> Vec<u8> {
    let mut v = vec![0u8; 16];
    v[0..4].copy_from_slice(META_MAGIC);
    wr16(&mut v, 4, mode);
    wr16(&mut v, 6, 0);
    wr32(&mut v, 8, uid);
    wr32(&mut v, 12, gid);
    v
}

fn parse_meta(meta: Option<&[u8]>, is_dir: bool, is_symlink: bool) -> (u16, u32, u32) {
    let default_mode = if is_dir {
        0o755
    } else if is_symlink {
        0o777
    } else {
        0o644
    };
    let Some(v) = meta else {
        return (default_mode, 0, 0);
    };
    if v.len() < 16 || &v[0..4] != META_MAGIC {
        return (default_mode, 0, 0);
    }
    (rd16(v, 4), rd32(v, 8), rd32(v, 12))
}

fn append_runs(dst: &mut Vec<Run>, src: &[Run]) {
    for run in src {
        if run.len == 0 {
            continue;
        }
        if let Some(last) = dst.last_mut() {
            if let (Some(a), Some(b)) = (last.lcn, run.lcn) {
                if a + last.len == b {
                    last.len += run.len;
                    continue;
                }
            } else if last.lcn.is_none() && run.lcn.is_none() {
                last.len += run.len;
                continue;
            }
        }
        dst.push(run.clone());
    }
}

fn split_runs(runs: &[Run], keep_clusters: u64) -> (Vec<Run>, Vec<Run>) {
    let mut kept = Vec::new();
    let mut freed = Vec::new();
    let mut remain = keep_clusters;
    for run in runs {
        if remain >= run.len {
            kept.push(run.clone());
            remain -= run.len;
        } else {
            if remain > 0 {
                kept.push(Run { lcn: run.lcn, len: remain });
                if let Some(l) = run.lcn {
                    freed.push(Run { lcn: Some(l + remain), len: run.len - remain });
                } else {
                    freed.push(Run { lcn: None, len: run.len - remain });
                }
                remain = 0;
            } else {
                freed.push(run.clone());
            }
        }
    }
    (kept, freed)
}

fn ceil_div(a: u64, b: u64) -> u64 {
    if a == 0 {
        0
    } else {
        (a + b - 1) / b
    }
}

fn make_base_record(
    ino: u32,
    sequence: u16,
    is_dir: bool,
    now_ns: i64,
    parent_ref: u64,
    name: &str,
    attrs: u32,
    link_count: u16,
) -> Result<Record> {
    let mut rec = Record::new(ino, sequence);
    rec.link_count = link_count;
    rec.flags = MFT_RECORD_IN_USE | if is_dir { MFT_RECORD_IS_DIRECTORY } else { 0 };
    rec.attrs.push(Attr::resident(AT_STANDARD_INFORMATION, "", build_si(now_ns, attrs)));
    let key = build_file_name_key(parent_ref, now_ns, now_ns, now_ns, now_ns, 0, 0, attrs, 0, name, 1)?;
    rec.attrs.push(Attr::resident(AT_FILE_NAME, "", key));
    Ok(rec)
}

fn empty_index_root_value() -> Result<Vec<u8>> {
    let node = IndexNode { entries: Vec::new(), end_vcn: None, large: false };
    serialize_root_index(&node, CLUSTER_SIZE, 1)
}

pub fn format<D: BlockDevice>(disk: &mut D, opts: &FormatOptions<'_>) -> Result<Formatted> {
    let total_sectors = disk.sector_count();
    if total_sectors < 2048 {
        return Err(FsError::NoSpace);
    }
    let total_clusters = total_sectors / SECTORS_PER_CLUSTER as u64;
    let records_raw = core::cmp::max(1024u64, total_clusters / 64);
    let mft_records = ((records_raw + 3) / 4 * 4) as u32;
    let mft_clusters = mft_records as u64 / 4;
    let mft_bits_len = ceil_div(mft_records as u64, 8);
    let mft_bits_nonresident = mft_bits_len > MFT_BITMAP_RESIDENT_MAX;
    let mft_bits_clusters = if mft_bits_nonresident { ceil_div(mft_bits_len, CLUSTER_SIZE as u64) } else { 0 };
    let mft_lcn = 4u64;
    let mftmirr_lcn = 1u64;
    let bitmap_lcn = mft_lcn + mft_clusters;
    let bitmap_bytes = ceil_div(total_clusters, 8);
    let bitmap_clusters = core::cmp::max(1, ceil_div(bitmap_bytes, CLUSTER_SIZE as u64));
    let log_lcn = bitmap_lcn + bitmap_clusters;
    let attrdef_lcn = log_lcn + 1;
    let upcase_lcn = attrdef_lcn + 1;
    let upcase_clusters = 32u64;
    let mft_bits_lcn = upcase_lcn + upcase_clusters;
    let reserved_end = mft_bits_lcn + mft_bits_clusters;
    if reserved_end + 16 > total_clusters {
        return Err(FsError::NoSpace);
    }
    let label_units = name_utf16(opts.label);
    if label_units.len() > 256 {
        return Err(FsError::InvalidName);
    }

    // Clear all reserved metadata clusters.
    let zeros = vec![0u8; CLUSTER_SIZE as usize];
    for cluster in 0..reserved_end {
        write_cluster_raw(disk, cluster, &zeros)?;
    }

    let boot = build_boot_sector(total_sectors, mft_lcn, mftmirr_lcn, opts.serial);
    disk.write_sectors(0, &boot)?;
    disk.write_sectors(total_sectors - 1, &boot)?;

    let bitmap_len = bitmap_clusters as usize * CLUSTER_SIZE as usize;
    let mut bitmap = vec![0u8; bitmap_len];
    for cluster in 0..reserved_end {
        set_bit(&mut bitmap, cluster);
    }
    disk.write_sectors(bitmap_lcn * SECTORS_PER_CLUSTER as u64, &bitmap)?;

    let mut log = vec![0u8; CLUSTER_SIZE as usize];
    log[0..4].copy_from_slice(b"RSTR");
    log[4..8].copy_from_slice(&1u32.to_le_bytes());
    write_cluster_raw(disk, log_lcn, &log)?;

    let attrdef = attrdef_bytes();
    write_cluster_raw(disk, attrdef_lcn, &attrdef)?;

    for i in 0..upcase_clusters as usize {
        let data = upcase_cluster_data(i, upcase_clusters as usize);
        write_cluster_raw(disk, upcase_lcn + i as u64, &data)?;
    }

    let mft_bits_buf_len =
        if mft_bits_nonresident { (mft_bits_clusters * CLUSTER_SIZE as u64) as usize } else { mft_bits_len as usize };
    let mut mft_bits = vec![0u8; mft_bits_buf_len];
    for bit in 0..16u64 {
        set_bit(&mut mft_bits, bit);
    }
    if mft_bits_nonresident {
        for i in 0..mft_bits_clusters {
            let start = i as usize * CLUSTER_SIZE as usize;
            write_cluster_raw(disk, mft_bits_lcn + i, &mft_bits[start..start + CLUSTER_SIZE as usize])?;
        }
    }

    let root_ref = mft_ref(ROOT_INO, 1);
    let system_flags = FILE_ATTR_HIDDEN | FILE_ATTR_SYSTEM;
    let dir_flags = system_flags | FILE_ATTR_I30_INDEX_PRESENT;

    let mut records: Vec<Record> = Vec::with_capacity(16);
    let mut push_record = |rec: Record| records.push(rec);

    // 0: $MFT
    let mut mft = make_base_record(0, 1, false, opts.time_ns, root_ref, "$MFT", system_flags, 1)?;
    mft.attrs.push(Attr::non_resident(
        AT_DATA,
        "",
        vec![Run { lcn: Some(mft_lcn), len: mft_clusters }],
        mft_records as u64 * MFT_RECORD_SIZE as u64,
    ));
    if mft_bits_nonresident {
        mft.attrs.push(Attr::non_resident(
            AT_BITMAP,
            "",
            vec![Run { lcn: Some(mft_bits_lcn), len: mft_bits_clusters }],
            mft_bits_len,
        ));
    } else {
        mft.attrs.push(Attr::resident(AT_BITMAP, "", mft_bits));
    }
    push_record(mft);

    // 1: $MFTMirr
    let mut mirr = make_base_record(1, 1, false, opts.time_ns, root_ref, "$MFTMirr", system_flags, 1)?;
    mirr.attrs.push(Attr::non_resident(AT_DATA, "", vec![Run { lcn: Some(mftmirr_lcn), len: 1 }], CLUSTER_SIZE as u64));
    push_record(mirr);

    // 2: $LogFile
    let mut logf = make_base_record(2, 1, false, opts.time_ns, root_ref, "$LogFile", system_flags, 1)?;
    logf.attrs.push(Attr::non_resident(AT_DATA, "", vec![Run { lcn: Some(log_lcn), len: 1 }], CLUSTER_SIZE as u64));
    push_record(logf);

    // 3: $Volume
    let mut vol = make_base_record(3, 1, false, opts.time_ns, root_ref, "$Volume", system_flags, 1)?;
    let mut label_val = vec![0u8; label_units.len() * 2];
    for (i, u) in label_units.iter().enumerate() {
        wr16(&mut label_val, i * 2, *u);
    }
    vol.attrs.push(Attr::resident(AT_VOLUME_NAME, "", label_val));
    let mut vol_info = vec![0u8; 12];
    vol_info[8] = 3;
    vol_info[9] = 1;
    wr16(&mut vol_info, 10, 0);
    vol.attrs.push(Attr::resident(AT_VOLUME_INFORMATION, "", vol_info));
    push_record(vol);

    // 4: $AttrDef
    let mut attrdef_rec = make_base_record(4, 1, false, opts.time_ns, root_ref, "$AttrDef", system_flags, 1)?;
    attrdef_rec.attrs.push(Attr::non_resident(
        AT_DATA,
        "",
        vec![Run { lcn: Some(attrdef_lcn), len: 1 }],
        attrdef.len() as u64,
    ));
    push_record(attrdef_rec);

    // 5: root directory
    let mut root = make_base_record(5, 1, true, opts.time_ns, root_ref, ".", dir_flags, 1)?;
    let root_key = root
        .attr(AT_FILE_NAME, "")
        .and_then(|a| a.resident_value())
        .ok_or(FsError::Corrupt("root FILE_NAME"))?
        .to_vec();
    let mut root_node = IndexNode {
        entries: vec![IndexEntry { file_ref: root_ref, key: root_key, node_vcn: None }],
        end_vcn: None,
        large: false,
    };
    let _ = &mut root_node;
    let root_index = serialize_root_index(&root_node, CLUSTER_SIZE, 1)?;
    root.attrs.push(Attr::resident(AT_INDEX_ROOT, "$I30", root_index));
    push_record(root);

    // 6: $Bitmap
    let mut bmp = make_base_record(6, 1, false, opts.time_ns, root_ref, "$Bitmap", system_flags, 1)?;
    bmp.attrs.push(Attr::non_resident(
        AT_DATA,
        "",
        vec![Run { lcn: Some(bitmap_lcn), len: bitmap_clusters }],
        bitmap_bytes,
    ));
    push_record(bmp);

    // 7: $Boot
    let mut boot_rec = make_base_record(7, 1, false, opts.time_ns, root_ref, "$Boot", system_flags, 1)?;
    boot_rec.attrs.push(Attr::non_resident(AT_DATA, "", vec![Run { lcn: Some(0), len: 1 }], CLUSTER_SIZE as u64));
    push_record(boot_rec);

    // 8: $BadClus
    let mut bad = make_base_record(8, 1, false, opts.time_ns, root_ref, "$BadClus", system_flags, 1)?;
    bad.attrs.push(Attr::resident(AT_DATA, "", Vec::new()));
    push_record(bad);

    // 9: $Secure
    let mut secure = make_base_record(9, 1, false, opts.time_ns, root_ref, "$Secure", system_flags, 1)?;
    secure.attrs.push(Attr::resident(AT_DATA, "", Vec::new()));
    push_record(secure);

    // 10: $UpCase
    let mut upcase = make_base_record(10, 1, false, opts.time_ns, root_ref, "$UpCase", system_flags, 1)?;
    upcase.attrs.push(Attr::non_resident(
        AT_DATA,
        "",
        vec![Run { lcn: Some(upcase_lcn), len: upcase_clusters }],
        upcase_clusters * CLUSTER_SIZE as u64,
    ));
    push_record(upcase);

    // 11: $Extend
    let mut extend = make_base_record(11, 1, true, opts.time_ns, root_ref, "$Extend", dir_flags, 1)?;
    extend.attrs.push(Attr::resident(AT_INDEX_ROOT, "$I30", empty_index_root_value()?));
    push_record(extend);

    // 12..15 reserved records
    for ino in 12u32..16 {
        let name = match ino {
            12 => "$Reserved12",
            13 => "$Reserved13",
            14 => "$Reserved14",
            _ => "$Reserved15",
        };
        let rec = make_base_record(ino, 1, false, opts.time_ns, root_ref, name, system_flags, 1)?;
        push_record(rec);
    }

    let mut encoded_first4 = vec![0u8; CLUSTER_SIZE as usize];
    for (ino, rec) in records.iter().enumerate() {
        let bytes = serialize_record(rec, MFT_RECORD_SIZE, CLUSTER_SIZE)?;
        let lba = mft_lcn * SECTORS_PER_CLUSTER as u64 + ino as u64 * 2;
        disk.write_sectors(lba, &bytes)?;
        if ino < 4 {
            encoded_first4[ino * MFT_RECORD_SIZE..(ino + 1) * MFT_RECORD_SIZE].copy_from_slice(&bytes);
        }
    }
    disk.write_sectors(mftmirr_lcn * SECTORS_PER_CLUSTER as u64, &encoded_first4)?;
    disk.flush()?;

    Ok(Formatted { cluster_bytes: CLUSTER_SIZE, clusters: total_clusters, mft_records })
}

impl<D: BlockDevice> Ntfs<D> {
    pub fn mount(disk: D, opts: MountOptions) -> Result<Self> {
        let mut disk = disk;
        let total_sectors = disk.sector_count();
        if total_sectors < 2048 {
            return Err(FsError::NoSpace);
        }
        let mut boot = [0u8; 512];
        disk.read_sectors(0, &mut boot)?;
        if &boot[3..11] != b"NTFS    " {
            return Err(FsError::Unsupported("not an NTFS volume"));
        }
        let bytes_per_sector = rd16(&boot, 0x0B) as u32;
        let spc = boot[0x0D] as u32;
        if bytes_per_sector != SECTOR_SIZE as u32 || spc == 0 {
            return Err(FsError::Unsupported("sector/cluster geometry"));
        }
        let cluster_bytes = bytes_per_sector * spc;
        if cluster_bytes != CLUSTER_SIZE {
            return Err(FsError::Unsupported("cluster size (expected 4096)"));
        }
        let mft_lcn = rd64(&boot, 0x30);
        let mftmirr_lcn = rd64(&boot, 0x38);
        let cpm = boot[0x40] as i8;
        let cpi = boot[0x44] as i8;
        let record_size = if cpm < 0 { 1usize << (-cpm) } else { cpm as usize * cluster_bytes as usize };
        let index_block_size = if cpi < 0 { 1u32 << (-cpi) } else { cpi as u32 * cluster_bytes };
        if record_size != MFT_RECORD_SIZE {
            return Err(FsError::Unsupported("MFT record size (expected 1024)"));
        }
        if index_block_size != INDX_BLOCK_SIZE as u32 {
            return Err(FsError::Unsupported("index block size (expected 4096)"));
        }
        let total_clusters = total_sectors / spc as u64;
        let volume_serial = rd64(&boot, 0x48);
        if mft_lcn >= total_clusters {
            return Err(FsError::Corrupt("MFT LCN out of range"));
        }
        let mut fs = Ntfs {
            disk,
            geo: Geometry {
                cluster_bytes,
                sectors_per_cluster: spc,
                total_sectors,
                total_clusters,
                mft_lcn,
                mftmirr_lcn,
                mft_records: u32::MAX,
                record_size,
                index_block_size,
                clusters_per_index: cpi,
                volume_serial,
            },
            read_only: opts.read_only,
            clock: opts.clock,
            open_counts: BTreeMap::new(),
            volume_label: String::new(),
            mounted_dirty: false,
            bitmap_cache: None,
            bitmap_attr: None,
        };
        let mft_rec = fs.read_record(0)?;
        let mft_attr = mft_rec.attr(AT_DATA, "").ok_or(FsError::Corrupt("$MFT has no $DATA"))?;
        let mft_data_size = mft_attr.value_len();
        let max_records = mft_data_size / MFT_RECORD_SIZE as u64;
        if max_records < 16 || max_records > u32::MAX as u64 {
            return Err(FsError::Corrupt("$MFT size"));
        }
        fs.geo.mft_records = max_records as u32;
        let vol_rec = fs.read_record(3)?;
        if let Some(v) = vol_rec.attr(AT_VOLUME_NAME, "").and_then(|a| a.resident_value()) {
            let mut units = Vec::with_capacity(v.len() / 2);
            for i in 0..v.len() / 2 {
                units.push(rd16(v, i * 2));
            }
            fs.volume_label = utf16_to_string(&units).unwrap_or_default();
        }
        fs.mounted_dirty = fs.vol_dirty()?;
        if !fs.read_only {
            fs.set_volume_dirty(true)?;
        }
        Ok(fs)
    }

    pub fn label(&self) -> &str {
        &self.volume_label
    }

    pub fn volume_serial(&self) -> u64 {
        self.geo.volume_serial
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Whether the volume had the dirty bit set when it was mounted.
    pub fn was_dirty(&self) -> bool {
        self.mounted_dirty
    }

    /// Whether the volume currently has the dirty bit set.
    pub fn is_dirty(&mut self) -> Result<bool> {
        self.vol_dirty()
    }

    pub fn unmount(&mut self) -> Result<()> {
        if !self.read_only {
            self.set_volume_dirty(false)?;
            self.sync_mirror()?;
            self.disk.flush()?;
        }
        Ok(())
    }

    pub fn into_disk(self) -> D {
        self.disk
    }

    pub fn sync(&mut self) -> Result<()> {
        if self.read_only {
            return Ok(());
        }
        self.sync_mirror()?;
        self.disk.flush()
    }

    pub(crate) fn ensure_writable(&self) -> Result<()> {
        if self.read_only {
            Err(FsError::ReadOnly)
        } else {
            Ok(())
        }
    }

    pub(crate) fn current_time(&self) -> i64 {
        self.clock.map(|f| f()).unwrap_or(0)
    }

    pub(crate) fn sync_mirror(&mut self) -> Result<()> {
        let mut buf = vec![0u8; CLUSTER_SIZE as usize];
        for ino in 0..4u64 {
            let rec = self.read_record(ino)?;
            let bytes = serialize_record(&rec, MFT_RECORD_SIZE, CLUSTER_SIZE)?;
            let start = ino as usize * MFT_RECORD_SIZE;
            buf[start..start + MFT_RECORD_SIZE].copy_from_slice(&bytes);
        }
        let lba = self.geo.mftmirr_lcn * self.geo.sectors_per_cluster as u64;
        self.disk.write_sectors(lba, &buf)
    }

    pub(crate) fn set_volume_dirty(&mut self, dirty: bool) -> Result<()> {
        let mut rec = self.read_record(3)?;
        let i =
            rec.find_attr(AT_VOLUME_INFORMATION, "").ok_or(FsError::Corrupt("$Volume has no volume information"))?;
        match &mut rec.attrs[i].data {
            AttrData::Resident(v) if v.len() >= 12 => {
                let mut flags = rd16(v, 10);
                if dirty {
                    flags |= VOLUME_IS_DIRTY;
                } else {
                    flags &= !VOLUME_IS_DIRTY;
                }
                wr16(v, 10, flags);
            }
            _ => return Err(FsError::Corrupt("invalid volume information")),
        }
        self.write_record(&rec)?;
        self.disk.flush()
    }

    pub(crate) fn vol_dirty(&mut self) -> Result<bool> {
        let rec = self.read_record(3)?;
        let Some(v) = rec.attr(AT_VOLUME_INFORMATION, "").and_then(|a| a.resident_value()) else {
            return Err(FsError::Corrupt("$Volume has no volume information"));
        };
        if v.len() < 12 {
            return Err(FsError::Corrupt("invalid volume information"));
        }
        Ok(rd16(v, 10) & VOLUME_IS_DIRTY != 0)
    }

    pub(crate) fn read_record(&mut self, ino: u64) -> Result<Record> {
        if ino >= self.geo.mft_records as u64 {
            return Err(FsError::NotFound);
        }
        let lba = self.geo.mft_lcn * self.geo.sectors_per_cluster as u64 + ino * 2;
        let mut raw = [0u8; MFT_RECORD_SIZE];
        self.disk.read_sectors(lba, &mut raw)?;
        parse_record(&raw, MFT_RECORD_SIZE)
    }

    pub(crate) fn write_record(&mut self, rec: &Record) -> Result<()> {
        let ino = rec.mft_record_number as u64;
        if ino >= self.geo.mft_records as u64 {
            return Err(FsError::NoSpace);
        }
        let bytes = serialize_record(rec, MFT_RECORD_SIZE, CLUSTER_SIZE)?;
        let lba = self.geo.mft_lcn * self.geo.sectors_per_cluster as u64 + ino * 2;
        self.disk.write_sectors(lba, &bytes)?;
        Ok(())
    }

    pub(crate) fn read_cluster(&mut self, lcn: u64) -> Result<Vec<u8>> {
        if lcn >= self.geo.total_clusters {
            return Err(FsError::Corrupt("cluster out of range"));
        }
        let mut buf = vec![0u8; CLUSTER_SIZE as usize];
        let lba = lcn * self.geo.sectors_per_cluster as u64;
        self.disk.read_sectors(lba, &mut buf)?;
        Ok(buf)
    }

    pub(crate) fn write_cluster(&mut self, lcn: u64, data: &[u8]) -> Result<()> {
        if lcn >= self.geo.total_clusters {
            return Err(FsError::Corrupt("cluster out of range"));
        }
        let lba = lcn * self.geo.sectors_per_cluster as u64;
        let mut buf = vec![0u8; CLUSTER_SIZE as usize];
        let n = data.len().min(buf.len());
        buf[..n].copy_from_slice(&data[..n]);
        self.disk.write_sectors(lba, &buf)
    }

    pub(crate) fn attr_read_data(&mut self, attr: &Attr, offset: u64, out: &mut [u8]) -> Result<usize> {
        match &attr.data {
            AttrData::Resident(v) => {
                if offset >= v.len() as u64 {
                    return Ok(0);
                }
                let start = offset as usize;
                let n = core::cmp::min(out.len(), v.len() - start);
                out[..n].copy_from_slice(&v[start..start + n]);
                Ok(n)
            }
            AttrData::NonResident { data_size, runs, .. } => {
                let data_size = *data_size;
                if offset >= data_size {
                    return Ok(0);
                }
                let want = core::cmp::min(out.len() as u64, data_size - offset) as usize;
                let mut done = 0usize;
                while done < want {
                    let pos = offset + done as u64;
                    let vcn = pos / CLUSTER_SIZE as u64;
                    let in_cluster = (pos % CLUSTER_SIZE as u64) as usize;
                    let (lcn, clusters) = run_extent_at(runs, vcn).ok_or(FsError::Corrupt("runlist gap"))?;
                    let available = clusters as usize * CLUSTER_SIZE as usize - in_cluster;
                    let take = core::cmp::min(want - done, available);
                    if let Some(lcn) = lcn {
                        let cluster_bytes = CLUSTER_SIZE as usize;
                        if in_cluster == 0 && take >= cluster_bytes {
                            // Whole clusters from one run go to the disk in one request.
                            let whole = take / cluster_bytes;
                            let bytes = whole * cluster_bytes;
                            if lcn.checked_add(whole as u64).map_or(true, |end| end > self.geo.total_clusters) {
                                return Err(FsError::Corrupt("cluster out of range"));
                            }
                            let lba = lcn * self.geo.sectors_per_cluster as u64;
                            self.disk.read_sectors(lba, &mut out[done..done + bytes])?;
                            done += bytes;
                        } else {
                            if lcn >= self.geo.total_clusters {
                                return Err(FsError::Corrupt("cluster out of range"));
                            }
                            let n = take.min(cluster_bytes - in_cluster);
                            let end_in_cluster = in_cluster + n;
                            let first_sector = in_cluster / SECTOR_SIZE;
                            let last_sector = (end_in_cluster - 1) / SECTOR_SIZE + 1;
                            let sector_bytes = (last_sector - first_sector) * SECTOR_SIZE;
                            let lba = lcn * self.geo.sectors_per_cluster as u64 + first_sector as u64;
                            let mut buf = vec![0u8; sector_bytes];
                            self.disk.read_sectors(lba, &mut buf)?;
                            let off = in_cluster % SECTOR_SIZE;
                            out[done..done + n].copy_from_slice(&buf[off..off + n]);
                            done += n;
                        }
                    } else {
                        out[done..done + take].fill(0);
                        done += take;
                    }
                }
                Ok(done)
            }
        }
    }

    pub(crate) fn attr_write_data(&mut self, attr: &Attr, offset: u64, data: &[u8]) -> Result<()> {
        let runs = match &attr.data {
            AttrData::NonResident { runs, .. } => runs.clone(),
            AttrData::Resident(_) => return Err(FsError::InvalidInput("resident attr write")),
        };
        let mut done = 0usize;
        while done < data.len() {
            let pos = offset + done as u64;
            let vcn = pos / CLUSTER_SIZE as u64;
            let in_cluster = (pos % CLUSTER_SIZE as u64) as usize;
            let (lcn, clusters) = run_extent_at(&runs, vcn).ok_or(FsError::Corrupt("runlist gap"))?;
            let lcn = lcn.ok_or(FsError::Unsupported("write to sparse run"))?;
            let available = clusters as usize * CLUSTER_SIZE as usize - in_cluster;
            let take = core::cmp::min(data.len() - done, available);
            let cluster_bytes = CLUSTER_SIZE as usize;
            if in_cluster == 0 && take >= cluster_bytes {
                // Whole clusters inside one run: one write request, no read-modify-write.
                let whole = take / cluster_bytes;
                let bytes = whole * cluster_bytes;
                if lcn.checked_add(whole as u64).map_or(true, |end| end > self.geo.total_clusters) {
                    return Err(FsError::Corrupt("cluster out of range"));
                }
                let lba = lcn * self.geo.sectors_per_cluster as u64;
                self.disk.write_sectors(lba, &data[done..done + bytes])?;
                done += bytes;
            } else {
                if lcn >= self.geo.total_clusters {
                    return Err(FsError::Corrupt("cluster out of range"));
                }
                let n = take.min(cluster_bytes - in_cluster);
                let end_in_cluster = in_cluster + n;
                let first_sector = in_cluster / SECTOR_SIZE;
                let last_sector = (end_in_cluster - 1) / SECTOR_SIZE + 1;
                let lba = lcn * self.geo.sectors_per_cluster as u64 + first_sector as u64;
                if in_cluster % SECTOR_SIZE == 0 && n % SECTOR_SIZE == 0 {
                    // Sector-aligned bytes replace whole disk sectors: no read needed.
                    self.disk.write_sectors(lba, &data[done..done + n])?;
                } else {
                    let sector_bytes = (last_sector - first_sector) * SECTOR_SIZE;
                    let mut buf = vec![0u8; sector_bytes];
                    self.disk.read_sectors(lba, &mut buf)?;
                    let off = in_cluster % SECTOR_SIZE;
                    buf[off..off + n].copy_from_slice(&data[done..done + n]);
                    self.disk.write_sectors(lba, &buf)?;
                }
                done += n;
            }
        }
        Ok(())
    }

    fn bitmap_read_disk(&mut self) -> Result<(Attr, Vec<u8>)> {
        let rec = self.read_record(6)?;
        let attr = rec.attr(AT_DATA, "").ok_or(FsError::Corrupt("$Bitmap $DATA missing"))?.clone();
        let len = attr.value_len() as usize;
        let mut bits = vec![0u8; len];
        self.attr_read_data(&attr, 0, &mut bits)?;
        Ok((attr, bits))
    }

    pub(crate) fn bitmap_load(&mut self) -> Result<Vec<u8>> {
        if let Some(bits) = &self.bitmap_cache {
            return Ok(bits.clone());
        }
        let (attr, bits) = self.bitmap_read_disk()?;
        self.bitmap_attr = Some(attr);
        self.bitmap_cache = Some(bits.clone());
        Ok(bits)
    }

    fn bitmap_take(&mut self) -> Result<Vec<u8>> {
        if let Some(bits) = self.bitmap_cache.take() {
            return Ok(bits);
        }
        let (attr, bits) = self.bitmap_read_disk()?;
        self.bitmap_attr = Some(attr);
        Ok(bits)
    }

    fn bitmap_store(&mut self, bits: Vec<u8>) -> Result<()> {
        if self.bitmap_attr.is_none() {
            let rec = self.read_record(6)?;
            let attr = rec.attr(AT_DATA, "").ok_or(FsError::Corrupt("$Bitmap $DATA missing"))?.clone();
            self.bitmap_attr = Some(attr);
        }
        let attr = self.bitmap_attr.clone().expect("bitmap attribute cached just above");
        self.attr_write_data(&attr, 0, &bits)?;
        self.bitmap_cache = Some(bits);
        Ok(())
    }

    fn write_zero_span(&mut self, mut lcn: u64, count: u64, zeros: &[u8]) -> Result<()> {
        if count == 0 {
            return Ok(());
        }
        let end = lcn.checked_add(count).ok_or(FsError::Corrupt("cluster out of range"))?;
        if end > self.geo.total_clusters {
            return Err(FsError::Corrupt("cluster out of range"));
        }
        const ZERO_CLUSTERS: u64 = 16;
        while lcn < end {
            let n = (end - lcn).min(ZERO_CLUSTERS) as usize;
            let bytes = n * CLUSTER_SIZE as usize;
            let lba = lcn * self.geo.sectors_per_cluster as u64;
            self.disk.write_sectors(lba, &zeros[..bytes])?;
            lcn += n as u64;
        }
        Ok(())
    }

    /// Clears `count` clusters starting at `lcn`, in 64 KiB batches.
    pub(crate) fn zero_clusters_at(&mut self, lcn: u64, count: u64) -> Result<()> {
        if count == 0 {
            return Ok(());
        }
        const ZERO_CLUSTERS: u64 = 16;
        let zeros = vec![0u8; (count.min(ZERO_CLUSTERS) * CLUSTER_SIZE as u64) as usize];
        self.write_zero_span(lcn, count, &zeros)
    }

    pub(crate) fn zero_runs(&mut self, runs: &[Run]) -> Result<()> {
        const ZERO_CLUSTERS: u64 = 16;
        let zeros = vec![0u8; (ZERO_CLUSTERS * CLUSTER_SIZE as u64) as usize];
        for run in runs {
            if let Some(lcn) = run.lcn {
                self.write_zero_span(lcn, run.len, &zeros)?;
            }
        }
        Ok(())
    }

    /// Allocates clusters and updates the on-disk bitmap without clearing the
    /// new clusters. Callers that overwrite every byte of a new cluster skip
    /// the duplicate zero write; cold paths use [`alloc_clusters`].
    pub(crate) fn alloc_clusters_raw(&mut self, n: u64) -> Result<Vec<Run>> {
        if n == 0 {
            return Ok(Vec::new());
        }
        let mut bits = self.bitmap_take()?;
        let total = self.geo.total_clusters;
        let mut runs = Vec::new();
        let mut need = n;
        let mut cursor = 0u64;
        while need > 0 {
            while cursor < total && bit_set(&bits, cursor) {
                cursor += 1;
            }
            if cursor >= total {
                self.bitmap_cache = Some(bits);
                return Err(FsError::NoSpace);
            }
            let start = cursor;
            let mut len = 0u64;
            while cursor < total && !bit_set(&bits, cursor) && len < need {
                len += 1;
                cursor += 1;
            }
            runs.push(Run { lcn: Some(start), len });
            need -= len;
        }
        for run in &runs {
            if let Some(l) = run.lcn {
                for c in l..l + run.len {
                    set_bit(&mut bits, c);
                }
            }
        }
        self.bitmap_store(bits)?;
        Ok(runs)
    }

    pub(crate) fn alloc_clusters(&mut self, n: u64) -> Result<Vec<Run>> {
        let runs = self.alloc_clusters_raw(n)?;
        self.zero_runs(&runs)?;
        Ok(runs)
    }

    pub(crate) fn free_runs(&mut self, runs: &[Run]) -> Result<()> {
        if runs.is_empty() {
            return Ok(());
        }
        let mut bits = self.bitmap_take()?;
        for run in runs {
            if let Some(l) = run.lcn {
                for c in l..l + run.len {
                    clear_bit(&mut bits, c);
                }
            }
        }
        self.bitmap_store(bits)
    }

    pub(crate) fn mft_bitmap_set(&mut self, ino: u32, used: bool) -> Result<()> {
        let mut rec0 = self.read_record(0)?;
        let i = rec0.find_attr(AT_BITMAP, "").ok_or(FsError::Corrupt("$MFT bitmap missing"))?;
        let attr = rec0.attrs[i].clone();
        let mut bits = vec![0u8; attr.value_len() as usize];
        self.attr_read_data(&attr, 0, &mut bits)?;
        let need = (ino as usize / 8) + 1;
        if bits.len() < need {
            bits.resize(need, 0);
        }
        if used {
            set_bit(&mut bits, ino as u64);
        } else {
            clear_bit(&mut bits, ino as u64);
        }
        if matches!(&rec0.attrs[i].data, AttrData::Resident(_)) {
            rec0.attrs[i].data = AttrData::Resident(bits);
            self.write_record(&rec0)
        } else {
            // The non-resident $MFT bitmap lives in its own clusters; record 0
            // itself is unchanged, so writing it back would only bump its USN.
            self.attr_write_data(&attr, 0, &bits)
        }
    }

    pub(crate) fn alloc_mft_record(&mut self) -> Result<(u32, u16)> {
        let mut rec0 = self.read_record(0)?;
        let i = rec0.find_attr(AT_BITMAP, "").ok_or(FsError::Corrupt("$MFT bitmap missing"))?;
        let attr = rec0.attrs[i].clone();
        let mut bits = vec![0u8; attr.value_len() as usize];
        self.attr_read_data(&attr, 0, &mut bits)?;
        let max = self.geo.mft_records;
        let mut found = None;
        for ino in 16..max {
            if !bit_set(&bits, ino as u64) {
                found = Some(ino);
                break;
            }
        }
        let ino = found.ok_or(FsError::NoSpace)?;
        if bits.len() < (ino as usize / 8) + 1 {
            bits.resize((ino as usize / 8) + 1, 0);
        }
        set_bit(&mut bits, ino as u64);
        if matches!(&rec0.attrs[i].data, AttrData::Resident(_)) {
            rec0.attrs[i].data = AttrData::Resident(bits);
            self.write_record(&rec0)?;
        } else {
            self.attr_write_data(&attr, 0, &bits)?;
        }
        Ok((ino, 1))
    }

    pub(crate) fn free_mft_record(&mut self, ino: u32) -> Result<()> {
        let mut rec = self.read_record(ino as u64).ok();
        if let Some(r) = rec.as_mut() {
            r.flags &= !MFT_RECORD_IN_USE;
            let _ = self.write_record(r);
        }
        self.mft_bitmap_set(ino, false)
    }

    pub(crate) fn data_attr<'a>(&self, rec: &'a Record) -> Option<&'a Attr> {
        rec.attr(AT_DATA, "")
    }

    pub(crate) fn record_meta(&self, rec: &Record) -> (u16, u32, u32) {
        let is_dir = rec.is_dir();
        let is_symlink = rec.attr(AT_REPARSE_POINT, "").is_some();
        let meta = rec.attr(AT_DATA, META_STREAM).and_then(|a| a.resident_value());
        parse_meta(meta, is_dir, is_symlink)
    }
}

pub fn windows_attributes(file_attributes: u32, is_dir: bool) -> u32 {
    let mut a = file_attributes
        & (FILE_ATTR_READONLY
            | FILE_ATTR_HIDDEN
            | FILE_ATTR_SYSTEM
            | FILE_ATTR_ARCHIVE
            | FILE_ATTR_NORMAL
            | FILE_ATTR_TEMPORARY
            | FILE_ATTR_SPARSE_FILE
            | FILE_ATTR_REPARSE_POINT
            | FILE_ATTR_COMPRESSED
            | FILE_ATTR_OFFLINE
            | FILE_ATTR_NOT_CONTENT_INDEXED
            | FILE_ATTR_ENCRYPTED);
    if is_dir {
        a |= FILE_ATTR_DIRECTORY;
    } else {
        a &= !FILE_ATTR_DIRECTORY;
    }
    a
}
