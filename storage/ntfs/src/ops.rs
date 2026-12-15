use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::error::{FsError, Result};
use crate::index::*;
use crate::ondisk::*;
use crate::{
    append_runs, bit_set, build_meta, ceil_div, split_runs, Attr, AttrData, BlockDevice, DirEntryInfo, IndexEntry,
    IndexNode, Metadata, NewKind, Ntfs, META_STREAM, RESIDENT_DATA_MAX,
};

fn fold_name_bytes(name: &str) -> Vec<u16> {
    fold_utf16(&name_utf16(name))
}

fn key_name_units(key: &[u8]) -> Option<Vec<u16>> {
    FileNameKey::parse(key).ok().map(|k| fold_utf16(&name_utf16(&k.name)))
}

fn key_name_eq(key: &[u8], name: &str) -> bool {
    key_name_units(key).as_deref() == Some(fold_name_bytes(name).as_slice())
}

fn choose_child_for_name(node: &IndexNode, name: &str) -> Result<(usize, u64)> {
    let target = fold_name_bytes(name);
    if !node.large {
        return Err(FsError::Corrupt("small index has no children"));
    }
    for (i, e) in node.entries.iter().enumerate() {
        let units = key_name_units(&e.key).ok_or(FsError::Corrupt("bad index key"))?;
        if target < units {
            let vcn = e.node_vcn.ok_or(FsError::Corrupt("index missing node vcn"))?;
            return Ok((i, vcn));
        }
    }
    let vcn = node.end_vcn.ok_or(FsError::Corrupt("index missing end vcn"))?;
    Ok((node.entries.len(), vcn))
}

impl<D: BlockDevice> Ntfs<D> {
    pub(crate) fn read_root_node(&self, rec: &Record) -> Result<IndexNode> {
        let attr = rec.attr(AT_INDEX_ROOT, "$I30").ok_or(FsError::NotADirectory)?;
        let value = attr.resident_value().ok_or(FsError::Corrupt("INDEX_ROOT not resident"))?;
        let (node, _) = parse_root_index(value)?;
        Ok(node)
    }

    pub(crate) fn set_root_node(&self, rec: &mut Record, node: &IndexNode) -> Result<()> {
        let value = serialize_root_index(node, self.geo.index_block_size, self.geo.clusters_per_index)?;
        let attr = rec.attr_mut(AT_INDEX_ROOT, "$I30").ok_or(FsError::Corrupt("INDEX_ROOT missing"))?;
        attr.data = AttrData::Resident(value);
        Ok(())
    }

    pub(crate) fn read_leaf(&mut self, alloc_attr: &Attr, vcn: u64) -> Result<IndexNode> {
        let mut buf = vec![0u8; CLUSTER_SIZE as usize];
        let got = self.attr_read_data(alloc_attr, vcn * CLUSTER_SIZE as u64, &mut buf)?;
        if got != CLUSTER_SIZE as usize {
            return Err(FsError::Corrupt("short index leaf read"));
        }
        let (parsed_vcn, node) = parse_indx_block(&buf)?;
        if parsed_vcn != vcn {
            return Err(FsError::Corrupt("index leaf VCN mismatch"));
        }
        Ok(node)
    }

    pub(crate) fn write_leaf(&mut self, alloc_attr: &Attr, vcn: u64, node: &IndexNode) -> Result<()> {
        let block = serialize_indx_block(vcn, &node.entries, node.end_vcn)?;
        self.attr_write_data(alloc_attr, vcn * CLUSTER_SIZE as u64, &block)
    }

    pub(crate) fn alloc_index_block(&mut self, rec: &mut Record) -> Result<u64> {
        let idx = rec.find_attr(AT_INDEX_ALLOCATION, "$I30").ok_or(FsError::Corrupt("INDEX_ALLOCATION missing"))?;
        let (mut runs, old_data_size) = match &rec.attrs[idx].data {
            AttrData::NonResident { runs, data_size, .. } => (runs.clone(), *data_size),
            _ => return Err(FsError::Corrupt("INDEX_ALLOCATION not non-resident")),
        };
        let blocks = old_data_size / CLUSTER_SIZE as u64;
        let new_vcn = blocks;
        let extra = self.alloc_clusters(1)?;
        append_runs(&mut runs, &extra);
        let new_data_size = (new_vcn + 1) * CLUSTER_SIZE as u64;
        rec.attrs[idx].set_nonresident(runs, new_data_size);
        let bmp_idx = rec.find_attr(AT_BITMAP, "$I30").ok_or(FsError::Corrupt("INDEX bitmap missing"))?;
        let mut bits = rec.attrs[bmp_idx].resident_value().unwrap_or(&[]).to_vec();
        let need = (new_vcn as usize / 8) + 1;
        if bits.len() < need {
            bits.resize(need, 0);
        }
        bits[(new_vcn / 8) as usize] |= 1u8 << (new_vcn % 8);
        rec.attrs[bmp_idx].data = AttrData::Resident(bits);
        Ok(new_vcn)
    }

    pub(crate) fn convert_dir_to_large(&mut self, rec: &mut Record, entries: Vec<IndexEntry>) -> Result<()> {
        if serialize_indx_block(0, &entries, None).is_err() {
            return Err(FsError::NoSpace);
        }
        let extra = self.alloc_clusters(1)?;
        let lcn = extra[0].lcn.ok_or(FsError::Corrupt("allocated sparse block"))?;
        let block = serialize_indx_block(0, &entries, None)?;
        self.write_cluster(lcn, &block)?;
        let runs = vec![Run { lcn: Some(lcn), len: 1 }];
        rec.attrs.retain(|a| {
            !(a.type_code == AT_INDEX_ALLOCATION && a.name == "$I30") && !(a.type_code == AT_BITMAP && a.name == "$I30")
        });
        rec.attrs.push(Attr::non_resident(AT_INDEX_ALLOCATION, "$I30", runs, CLUSTER_SIZE as u64));
        rec.attrs.push(Attr::resident(AT_BITMAP, "$I30", vec![1u8]));
        let node = IndexNode { entries: Vec::new(), end_vcn: Some(0), large: true };
        self.set_root_node(rec, &node)
    }

    fn insert_entry_sorted(entries: &mut Vec<IndexEntry>, entry: IndexEntry) -> Result<()> {
        let pos = entries.binary_search_by(|e| key_cmp(&e.key, &entry.key)).unwrap_or_else(|p| p);
        if pos < entries.len() && key_cmp(&entries[pos].key, &entry.key) == core::cmp::Ordering::Equal {
            return Err(FsError::AlreadyExists);
        }
        if pos > 0 && key_cmp(&entries[pos - 1].key, &entry.key) == core::cmp::Ordering::Equal {
            return Err(FsError::AlreadyExists);
        }
        entries.insert(pos, entry);
        Ok(())
    }

    fn choose_child_for_entry(&self, node: &IndexNode, key: &[u8]) -> Result<(usize, u64)> {
        if !node.large {
            return Err(FsError::Corrupt("small index has no children"));
        }
        for (i, e) in node.entries.iter().enumerate() {
            if key_cmp(key, &e.key) == core::cmp::Ordering::Less {
                let vcn = e.node_vcn.ok_or(FsError::Corrupt("index missing node vcn"))?;
                return Ok((i, vcn));
            }
        }
        let vcn = node.end_vcn.ok_or(FsError::Corrupt("index missing end vcn"))?;
        Ok((node.entries.len(), vcn))
    }

    fn alloc_attr_clone(&self, rec: &Record) -> Result<Attr> {
        rec.attr(AT_INDEX_ALLOCATION, "$I30").ok_or(FsError::Corrupt("INDEX_ALLOCATION missing")).cloned()
    }

    fn insert_into_block(
        &mut self,
        rec: &mut Record,
        vcn: u64,
        node: &mut IndexNode,
        entry: IndexEntry,
    ) -> Result<Option<(Vec<u8>, u64, u64)>> {
        if !node.large {
            Self::insert_entry_sorted(&mut node.entries, entry)?;
            match serialize_indx_block(vcn, &node.entries, None) {
                Ok(block) => {
                    let attr = self.alloc_attr_clone(rec)?;
                    self.attr_write_data(&attr, vcn * CLUSTER_SIZE as u64, &block)?;
                    Ok(None)
                }
                Err(FsError::NoSpace) => {
                    if node.entries.len() < 2 {
                        return Err(FsError::NoSpace);
                    }
                    let mid = node.entries.len() / 2;
                    let right_entries = node.entries.split_off(mid);
                    let promoted = right_entries[0].clone();
                    let new_vcn = self.alloc_index_block(rec)?;
                    let attr = self.alloc_attr_clone(rec)?;
                    let left_block = serialize_indx_block(vcn, &node.entries, None)?;
                    let right_block = serialize_indx_block(new_vcn, &right_entries, None)?;
                    self.attr_write_data(&attr, vcn * CLUSTER_SIZE as u64, &left_block)?;
                    self.attr_write_data(&attr, new_vcn * CLUSTER_SIZE as u64, &right_block)?;
                    Ok(Some((promoted.key, promoted.file_ref, new_vcn)))
                }
                Err(e) => Err(e),
            }
        } else {
            let (slot, child_vcn) = self.choose_child_for_entry(node, &entry.key)?;
            let attr = self.alloc_attr_clone(rec)?;
            let mut child = self.read_leaf(&attr, child_vcn)?;
            match self.insert_into_block(rec, child_vcn, &mut child, entry)? {
                None => Ok(None),
                Some((sep_key, sep_ref, new_vcn)) => {
                    if slot < node.entries.len() {
                        node.entries[slot].node_vcn = Some(new_vcn);
                        node.entries
                            .insert(slot, IndexEntry { file_ref: sep_ref, key: sep_key, node_vcn: Some(child_vcn) });
                    } else {
                        node.entries.push(IndexEntry { file_ref: sep_ref, key: sep_key, node_vcn: Some(child_vcn) });
                        node.end_vcn = Some(new_vcn);
                    }
                    let attr2 = self.alloc_attr_clone(rec)?;
                    match serialize_indx_block(vcn, &node.entries, node.end_vcn) {
                        Ok(block) => {
                            self.attr_write_data(&attr2, vcn * CLUSTER_SIZE as u64, &block)?;
                            Ok(None)
                        }
                        Err(FsError::NoSpace) => {
                            if node.entries.len() < 2 {
                                return Err(FsError::NoSpace);
                            }
                            let mid = node.entries.len() / 2;
                            let promoted = node.entries[mid].clone();
                            let right_entries = node.entries.split_off(mid + 1);
                            let left_end_vcn = promoted.node_vcn;
                            let right_end_vcn = node.end_vcn;
                            node.entries.pop();
                            node.end_vcn = left_end_vcn;
                            let new_vcn2 = self.alloc_index_block(rec)?;
                            let attr3 = self.alloc_attr_clone(rec)?;
                            let left_block = serialize_indx_block(vcn, &node.entries, node.end_vcn)?;
                            let right_block = serialize_indx_block(new_vcn2, &right_entries, right_end_vcn)?;
                            self.attr_write_data(&attr3, vcn * CLUSTER_SIZE as u64, &left_block)?;
                            self.attr_write_data(&attr3, new_vcn2 * CLUSTER_SIZE as u64, &right_block)?;
                            Ok(Some((promoted.key, promoted.file_ref, new_vcn2)))
                        }
                        Err(e) => Err(e),
                    }
                }
            }
        }
    }

    fn split_root_node(&mut self, rec: &mut Record, node: &IndexNode) -> Result<IndexNode> {
        if node.entries.len() < 2 {
            return Err(FsError::NoSpace);
        }
        let mid = node.entries.len() / 2;
        let promoted = node.entries[mid].clone();
        let left_entries = node.entries[..mid].to_vec();
        let right_entries = node.entries[mid + 1..].to_vec();
        let left_end_vcn = promoted.node_vcn;
        let right_end_vcn = node.end_vcn;
        let left_vcn = self.alloc_index_block(rec)?;
        let right_vcn = self.alloc_index_block(rec)?;
        let attr = self.alloc_attr_clone(rec)?;
        let left_block = serialize_indx_block(left_vcn, &left_entries, left_end_vcn)?;
        let right_block = serialize_indx_block(right_vcn, &right_entries, right_end_vcn)?;
        self.attr_write_data(&attr, left_vcn * CLUSTER_SIZE as u64, &left_block)?;
        self.attr_write_data(&attr, right_vcn * CLUSTER_SIZE as u64, &right_block)?;
        Ok(IndexNode {
            entries: vec![IndexEntry { file_ref: promoted.file_ref, key: promoted.key, node_vcn: Some(left_vcn) }],
            end_vcn: Some(right_vcn),
            large: true,
        })
    }

    pub(crate) fn insert_dir_entry(&mut self, dir: u64, entry: IndexEntry) -> Result<()> {
        let mut rec = self.read_record(dir)?;
        if !rec.is_dir() {
            return Err(FsError::NotADirectory);
        }
        let mut node = self.read_root_node(&rec)?;
        if !node.large {
            Self::insert_entry_sorted(&mut node.entries, entry)?;
            self.set_root_node(&mut rec, &node)?;
            match serialize_record(&rec, MFT_RECORD_SIZE, CLUSTER_SIZE) {
                Ok(_) => {
                    self.write_record(&rec)?;
                    Ok(())
                }
                Err(FsError::NoSpace) => {
                    let entries = node.entries.clone();
                    self.convert_dir_to_large(&mut rec, entries)?;
                    self.write_record(&rec)?;
                    Ok(())
                }
                Err(e) => Err(e),
            }
        } else {
            let (slot, vcn) = self.choose_child_for_entry(&node, &entry.key)?;
            let attr = self.alloc_attr_clone(&rec)?;
            let mut child = self.read_leaf(&attr, vcn)?;
            match self.insert_into_block(&mut rec, vcn, &mut child, entry)? {
                None => {
                    self.write_record(&rec)?;
                    Ok(())
                }
                Some((sep_key, sep_ref, new_vcn)) => {
                    if slot < node.entries.len() {
                        node.entries[slot].node_vcn = Some(new_vcn);
                        node.entries.insert(slot, IndexEntry { file_ref: sep_ref, key: sep_key, node_vcn: Some(vcn) });
                    } else {
                        node.entries.push(IndexEntry { file_ref: sep_ref, key: sep_key, node_vcn: Some(vcn) });
                        node.end_vcn = Some(new_vcn);
                    }
                    self.set_root_node(&mut rec, &node)?;
                    match serialize_record(&rec, MFT_RECORD_SIZE, CLUSTER_SIZE) {
                        Ok(_) => {
                            self.write_record(&rec)?;
                            Ok(())
                        }
                        Err(FsError::NoSpace) => {
                            let new_root = self.split_root_node(&mut rec, &node)?;
                            self.set_root_node(&mut rec, &new_root)?;
                            serialize_record(&rec, MFT_RECORD_SIZE, CLUSTER_SIZE)?;
                            self.write_record(&rec)?;
                            Ok(())
                        }
                        Err(e) => Err(e),
                    }
                }
            }
        }
    }

    fn first_entry_of_node(&mut self, alloc: &Attr, node: &IndexNode) -> Result<Option<IndexEntry>> {
        if !node.large {
            return Ok(node.entries.first().cloned());
        }
        let vcn = if let Some(e) = node.entries.first() {
            e.node_vcn.ok_or(FsError::Corrupt("index missing node vcn"))?
        } else {
            node.end_vcn.ok_or(FsError::Corrupt("index missing end vcn"))?
        };
        let child = self.read_leaf(alloc, vcn)?;
        self.first_entry_of_node(alloc, &child)
    }

    fn remove_from_node(&mut self, alloc: &Attr, node: &mut IndexNode, name: &str) -> Result<()> {
        if !node.large {
            let pos = node.entries.iter().position(|e| key_name_eq(&e.key, name)).ok_or(FsError::NotFound)?;
            node.entries.remove(pos);
            return Ok(());
        }
        let (slot, vcn) = choose_child_for_name(node, name)?;
        let mut child = self.read_leaf(alloc, vcn)?;
        self.remove_from_node(alloc, &mut child, name)?;
        self.write_leaf(alloc, vcn, &child)?;
        if slot > 0 {
            if let Some(first) = self.first_entry_of_node(alloc, &child)? {
                node.entries[slot - 1].key = first.key;
                node.entries[slot - 1].file_ref = first.file_ref;
            }
        }
        Ok(())
    }

    pub(crate) fn remove_dir_entry(&mut self, dir: u64, name: &str) -> Result<()> {
        let mut rec = self.read_record(dir)?;
        if !rec.is_dir() {
            return Err(FsError::NotADirectory);
        }
        let mut node = self.read_root_node(&rec)?;
        if !node.large {
            let pos = node.entries.iter().position(|e| key_name_eq(&e.key, name)).ok_or(FsError::NotFound)?;
            node.entries.remove(pos);
            self.set_root_node(&mut rec, &node)?;
            self.write_record(&rec)?;
            return Ok(());
        }
        let alloc = self.alloc_attr_clone(&rec)?;
        let (slot, vcn) = choose_child_for_name(&node, name)?;
        let mut child = self.read_leaf(&alloc, vcn)?;
        self.remove_from_node(&alloc, &mut child, name)?;
        self.write_leaf(&alloc, vcn, &child)?;
        if slot > 0 {
            if let Some(first) = self.first_entry_of_node(&alloc, &child)? {
                node.entries[slot - 1].key = first.key;
                node.entries[slot - 1].file_ref = first.file_ref;
            }
        }
        self.set_root_node(&mut rec, &node)?;
        self.write_record(&rec)?;
        Ok(())
    }

    fn entry_info(e: &IndexEntry) -> Option<DirEntryInfo> {
        let key = FileNameKey::parse(&e.key).ok()?;
        Some(DirEntryInfo {
            ino: ref_record(e.file_ref),
            name: key.name.clone(),
            is_dir: key.flags & FILE_ATTR_I30_INDEX_PRESENT != 0,
            is_symlink: key.flags & FILE_ATTR_REPARSE_POINT != 0,
        })
    }

    fn lookup_in_node(&mut self, alloc: Option<&Attr>, node: &IndexNode, name: &str) -> Result<Option<DirEntryInfo>> {
        if !node.large {
            for e in &node.entries {
                if key_name_eq(&e.key, name) {
                    return Ok(Self::entry_info(e));
                }
            }
            return Ok(None);
        }
        let (_, vcn) = choose_child_for_name(node, name)?;
        let attr = alloc.ok_or(FsError::Corrupt("missing index allocation"))?;
        let child = self.read_leaf(attr, vcn)?;
        self.lookup_in_node(Some(attr), &child, name)
    }

    pub(crate) fn lookup_entry(&mut self, dir: u64, name: &str) -> Result<DirEntryInfo> {
        let rec = self.read_record(dir)?;
        if !rec.is_dir() {
            return Err(FsError::NotADirectory);
        }
        let node = self.read_root_node(&rec)?;
        let alloc = if node.large { Some(self.alloc_attr_clone(&rec)?) } else { None };
        self.lookup_in_node(alloc.as_ref(), &node, name)?.ok_or(FsError::NotFound)
    }

    fn collect_node(&mut self, alloc: &Attr, node: &IndexNode, out: &mut Vec<DirEntryInfo>) -> Result<()> {
        if !node.large {
            for e in &node.entries {
                if let Some(info) = Self::entry_info(e) {
                    if info.name != "." && info.name != ".." {
                        out.push(info);
                    }
                }
            }
            return Ok(());
        }
        let mut vcns = Vec::new();
        for e in &node.entries {
            if let Some(v) = e.node_vcn {
                vcns.push(v);
            }
        }
        if let Some(v) = node.end_vcn {
            vcns.push(v);
        }
        for vcn in vcns {
            let child = self.read_leaf(alloc, vcn)?;
            self.collect_node(alloc, &child, out)?;
        }
        Ok(())
    }

    pub(crate) fn read_dir_entries(&mut self, dir: u64) -> Result<Vec<DirEntryInfo>> {
        let rec = self.read_record(dir)?;
        if !rec.is_dir() {
            return Err(FsError::NotADirectory);
        }
        let node = self.read_root_node(&rec)?;
        let mut out = Vec::new();
        if !node.large {
            for e in &node.entries {
                if let Some(info) = Self::entry_info(e) {
                    if info.name != "." && info.name != ".." {
                        out.push(info);
                    }
                }
            }
            return Ok(out);
        }
        let alloc = self.alloc_attr_clone(&rec)?;
        self.collect_node(&alloc, &node, &mut out)?;
        Ok(out)
    }

    pub fn metadata(&mut self, ino: u64) -> Result<Metadata> {
        let rec = self.read_record(ino)?;
        if !rec.is_in_use() {
            return Err(FsError::NotFound);
        }
        let is_dir = rec.is_dir();
        let is_symlink = rec.attr(AT_REPARSE_POINT, "").is_some();
        let raw_attrs = rec.file_attributes();
        let (mode, uid, gid) = self.record_meta(&rec);
        let (created, mtime, ctime, atime) = rec.all_times_ns();
        let (size, allocated_size) = if is_symlink {
            let len =
                rec.attr(AT_REPARSE_POINT, "").and_then(|a| a.resident_value()).map(|v| v.len() as u64).unwrap_or(0);
            (len, len)
        } else if let Some(attr) = rec.attr(AT_DATA, "") {
            let size = attr.value_len();
            let alloc = match &attr.data {
                AttrData::Resident(v) => v.len() as u64,
                AttrData::NonResident { allocated_size, .. } => *allocated_size,
            };
            (size, alloc)
        } else {
            (0, 0)
        };
        Ok(Metadata {
            ino,
            size,
            allocated_size,
            is_dir,
            is_symlink,
            mode,
            uid,
            gid,
            nlink: rec.link_count,
            file_attributes: raw_attrs,
            creation_ns: created,
            mtime_ns: mtime,
            ctime_ns: ctime,
            atime_ns: atime,
        })
    }

    pub fn lookup(&mut self, dir: u64, name: &str) -> Result<u64> {
        Ok(self.lookup_entry(dir, name)?.ino)
    }

    pub fn lookup_case_insensitive(&mut self, dir: u64, name: &str) -> Result<(u64, String)> {
        let e = self.lookup_entry(dir, name)?;
        Ok((e.ino, e.name))
    }

    pub fn read_dir(&mut self, dir: u64) -> Result<Vec<DirEntryInfo>> {
        self.read_dir_entries(dir)
    }

    pub fn readlink(&mut self, ino: u64) -> Result<String> {
        let rec = self.read_record(ino)?;
        let value = rec
            .attr(AT_REPARSE_POINT, "")
            .and_then(|a| a.resident_value())
            .ok_or(FsError::InvalidInput("not a reparse point"))?;
        parse_reparse_target(value)
    }

    pub fn read(&mut self, ino: u64, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let rec = self.read_record(ino)?;
        if !rec.is_in_use() {
            return Err(FsError::NotFound);
        }
        let Some(attr) = rec.attr(AT_DATA, "") else {
            return Ok(0);
        };
        let attr = attr.clone();
        self.attr_read_data(&attr, offset, buf)
    }
}
