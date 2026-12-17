use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::error::{FsError, Result};
use crate::index::*;
use crate::ondisk::*;
use crate::{
    append_runs, bit_set, build_meta, ceil_div, empty_index_root_value, make_base_record, mft_ref, set_bit, split_runs,
    Attr, AttrData, BlockDevice, CheckReport, DirEntryInfo, IndexEntry, Metadata, MountOptions, NewKind, Ntfs,
    META_STREAM, RESIDENT_DATA_MAX,
};

impl<D: BlockDevice> Ntfs<D> {
    pub fn create(&mut self, dir: u64, name: &str, kind: NewKind<'_>, mode: u16, uid: u32, gid: u32) -> Result<u64> {
        self.ensure_writable()?;
        if !valid_name(name) {
            return Err(FsError::InvalidName);
        }
        let parent_rec = self.read_record(dir)?;
        if !parent_rec.is_dir() {
            return Err(FsError::NotADirectory);
        }
        match self.lookup_entry(dir, name) {
            Ok(_) => return Err(FsError::AlreadyExists),
            Err(FsError::NotFound) => {}
            Err(e) => return Err(e),
        }
        let now = self.current_time();
        let (ino, seq) = self.alloc_mft_record()?;
        let parent_ref = mft_ref(dir, parent_rec.sequence_number);
        let is_dir = matches!(kind, NewKind::Dir);
        let raw_flags = match &kind {
            NewKind::File => FILE_ATTR_ARCHIVE,
            NewKind::Dir => FILE_ATTR_I30_INDEX_PRESENT,
            NewKind::Symlink(_) => FILE_ATTR_REPARSE_POINT | FILE_ATTR_ARCHIVE,
        };
        let mut rec = make_base_record(ino, seq, is_dir, now, parent_ref, name, raw_flags, 1)?;
        match &kind {
            NewKind::File => {
                rec.attrs.push(Attr::resident(AT_DATA, "", Vec::new()));
            }
            NewKind::Dir => {
                rec.attrs.push(Attr::resident(AT_INDEX_ROOT, "$I30", empty_index_root_value()?));
            }
            NewKind::Symlink(target) => {
                rec.attrs.push(Attr::resident(AT_REPARSE_POINT, "", build_reparse_value(target)?));
                rec.attrs.push(Attr::resident(AT_DATA, "", Vec::new()));
            }
        }
        rec.attrs.push(Attr::resident(AT_DATA, META_STREAM, build_meta(mode, uid, gid)));
        if let Err(e) = self.write_record(&rec) {
            let _ = self.free_mft_record(ino);
            return Err(e);
        }
        let key = rec
            .attr(AT_FILE_NAME, "")
            .and_then(|a| a.resident_value())
            .ok_or(FsError::Corrupt("new FILE_NAME missing"))?
            .to_vec();
        let entry = IndexEntry { file_ref: mft_ref(ino as u64, seq), key, node_vcn: None };
        if let Err(e) = self.insert_dir_entry(dir, entry) {
            let _ = self.free_mft_record(ino);
            return Err(e);
        }
        Ok(ino as u64)
    }

    fn ensure_allocated_runs(&mut self, runs: &mut Vec<Run>, start_vcn: u64, end_vcn: u64) -> Result<()> {
        let mut fresh = Vec::new();
        self.ensure_allocated_runs_inner(runs, start_vcn, end_vcn, true, &mut fresh)
    }

    /// Allocates clusters in sparse holes covering `start_vcn..end_vcn`.
    /// With `zero` false the new clusters are left uncleared and reported in
    /// `fresh` as `(vcn, run)` so a full-overwrite write can clear only the
    /// partial boundary clusters.
    fn ensure_allocated_runs_inner(
        &mut self,
        runs: &mut Vec<Run>,
        start_vcn: u64,
        end_vcn: u64,
        zero: bool,
        fresh: &mut Vec<(u64, Run)>,
    ) -> Result<()> {
        if start_vcn >= end_vcn {
            return Ok(());
        }
        let span = runs.iter().map(|r| r.len).sum::<u64>();
        if span < end_vcn {
            append_runs(runs, &[Run { lcn: None, len: end_vcn - span }]);
        }
        let mut out = Vec::new();
        let mut pos = 0u64;
        for run in runs.iter() {
            let run_start = pos;
            let run_end = pos + run.len;
            pos = run_end;
            let overlap_start = core::cmp::max(run_start, start_vcn);
            let overlap_end = core::cmp::min(run_end, end_vcn);
            if run.lcn.is_some() || overlap_start >= overlap_end {
                append_runs(&mut out, core::slice::from_ref(run));
                continue;
            }
            if overlap_start > run_start {
                append_runs(&mut out, &[Run { lcn: None, len: overlap_start - run_start }]);
            }
            let extra = if zero {
                self.alloc_clusters(overlap_end - overlap_start)?
            } else {
                self.alloc_clusters_raw(overlap_end - overlap_start)?
            };
            if !zero {
                let mut vcn = overlap_start;
                for r in &extra {
                    fresh.push((vcn, r.clone()));
                    vcn += r.len;
                }
            }
            append_runs(&mut out, &extra);
            if overlap_end < run_end {
                append_runs(&mut out, &[Run { lcn: None, len: run_end - overlap_end }]);
            }
        }
        *runs = out;
        Ok(())
    }

    pub fn write(&mut self, ino: u64, offset: u64, data: &[u8]) -> Result<usize> {
        self.ensure_writable()?;
        let mut rec = self.read_record(ino)?;
        if !rec.is_in_use() {
            return Err(FsError::NotFound);
        }
        if rec.is_dir() {
            return Err(FsError::IsADirectory);
        }
        if data.is_empty() {
            return Ok(0);
        }
        let end = offset.checked_add(data.len() as u64).ok_or(FsError::NoSpace)?;
        let idx = rec.find_attr(AT_DATA, "").ok_or(FsError::Corrupt("file has no $DATA"))?;
        let attr = rec.attrs[idx].clone();
        match attr.data {
            AttrData::Resident(v) => {
                if end <= RESIDENT_DATA_MAX as u64 {
                    let mut nv = v;
                    if nv.len() < end as usize {
                        nv.resize(end as usize, 0);
                    }
                    let start = offset as usize;
                    nv[start..start + data.len()].copy_from_slice(data);
                    rec.attrs[idx].data = AttrData::Resident(nv);
                } else {
                    let start_vcn = offset / CLUSTER_SIZE as u64;
                    let end_vcn = ceil_div(end, CLUSTER_SIZE as u64);
                    let mut runs = Vec::new();
                    self.ensure_allocated_runs(&mut runs, start_vcn, end_vcn)?;
                    if !v.is_empty() {
                        let old_end = ceil_div(v.len() as u64, CLUSTER_SIZE as u64);
                        self.ensure_allocated_runs(&mut runs, 0, old_end)?;
                    }
                    let mut new_attr = Attr {
                        type_code: AT_DATA,
                        name: String::new(),
                        flags: 0,
                        data: AttrData::Resident(Vec::new()),
                    };
                    new_attr.set_nonresident(runs, core::cmp::max(v.len() as u64, end));
                    if !v.is_empty() {
                        self.attr_write_data(&new_attr, 0, &v)?;
                    }
                    self.attr_write_data(&new_attr, offset, data)?;
                    let sparse = new_attr.flags & ATTR_FLAG_SPARSED != 0;
                    rec.attrs[idx] = new_attr;
                    if sparse {
                        rec.set_sparse_attribute(true)?;
                    }
                }
            }
            AttrData::NonResident { data_size, runs, .. } => {
                let old_size = data_size;
                let old_flags = attr.flags;
                let mut new_runs = runs;
                let start_vcn = offset / CLUSTER_SIZE as u64;
                let end_vcn = ceil_div(end, CLUSTER_SIZE as u64);
                let mut fresh: Vec<(u64, Run)> = Vec::new();
                self.ensure_allocated_runs_inner(&mut new_runs, start_vcn, end_vcn, false, &mut fresh)?;
                let new_size = core::cmp::max(old_size, end);
                let mut new_attr = Attr {
                    type_code: AT_DATA,
                    name: String::new(),
                    flags: old_flags & !ATTR_FLAG_SPARSED,
                    data: AttrData::Resident(Vec::new()),
                };
                new_attr.set_nonresident(new_runs, new_size);
                if old_size > 0 && old_size < new_size && offset > old_size {
                    let old_cluster_end = ceil_div(old_size, CLUSTER_SIZE as u64) * CLUSTER_SIZE as u64;
                    let gap_end = core::cmp::min(offset, old_cluster_end);
                    if gap_end > old_size {
                        let zeros = vec![0u8; (gap_end - old_size) as usize];
                        self.attr_write_data(&new_attr, old_size, &zeros)?;
                    }
                }
                // Clusters that this write fills completely are overwritten
                // without a prior zeroing pass. Only newly allocated partial
                // boundary clusters need clearing so stale freed-file bytes
                // cannot show through a later extend.
                let full_start_vcn = ceil_div(offset, CLUSTER_SIZE as u64);
                let full_end_vcn = end / CLUSTER_SIZE as u64;
                for (vcn_start, run) in &fresh {
                    let Some(lcn) = run.lcn else { continue };
                    let vcn_end = vcn_start + run.len;
                    if full_start_vcn >= full_end_vcn {
                        // The write covers no whole cluster: every new
                        // cluster is a partial boundary and needs clearing.
                        self.zero_clusters_at(lcn, run.len)?;
                        continue;
                    }
                    if *vcn_start < full_start_vcn {
                        let n = vcn_end.min(full_start_vcn) - *vcn_start;
                        self.zero_clusters_at(lcn, n)?;
                    }
                    if vcn_end > full_end_vcn {
                        let start = (*vcn_start).max(full_end_vcn);
                        let n = vcn_end - start;
                        self.zero_clusters_at(lcn + (start - *vcn_start), n)?;
                    }
                }
                self.attr_write_data(&new_attr, offset, data)?;
                let sparse = new_attr.flags & ATTR_FLAG_SPARSED != 0;
                rec.attrs[idx] = new_attr;
                if sparse {
                    rec.set_sparse_attribute(true)?;
                }
            }
        }
        let now = self.current_time();
        rec.set_si_times(None, Some(now), Some(now), Some(now));
        self.write_record(&rec)?;
        Ok(data.len())
    }

    pub fn truncate(&mut self, ino: u64, new_size: u64) -> Result<()> {
        self.ensure_writable()?;
        let mut rec = self.read_record(ino)?;
        if !rec.is_in_use() {
            return Err(FsError::NotFound);
        }
        if rec.is_dir() {
            return Err(FsError::IsADirectory);
        }
        let idx = rec.find_attr(AT_DATA, "").ok_or(FsError::Corrupt("file has no $DATA"))?;
        let attr = rec.attrs[idx].clone();
        let mut sparse = false;
        match attr.data {
            AttrData::Resident(v) => {
                if new_size <= RESIDENT_DATA_MAX as u64 {
                    let mut nv = v;
                    if new_size < nv.len() as u64 {
                        nv.truncate(new_size as usize);
                    } else if new_size > nv.len() as u64 {
                        nv.resize(new_size as usize, 0);
                    }
                    rec.attrs[idx].data = AttrData::Resident(nv);
                } else {
                    let needed = ceil_div(new_size, CLUSTER_SIZE as u64);
                    let mut runs = vec![Run { lcn: None, len: needed }];
                    if !v.is_empty() {
                        let old_end = ceil_div(v.len() as u64, CLUSTER_SIZE as u64);
                        self.ensure_allocated_runs(&mut runs, 0, old_end)?;
                    }
                    let mut new_attr = Attr {
                        type_code: AT_DATA,
                        name: String::new(),
                        flags: 0,
                        data: AttrData::Resident(Vec::new()),
                    };
                    new_attr.set_nonresident(runs, new_size);
                    if !v.is_empty() {
                        self.attr_write_data(&new_attr, 0, &v)?;
                    }
                    sparse = new_attr.flags & ATTR_FLAG_SPARSED != 0;
                    rec.attrs[idx] = new_attr;
                }
            }
            AttrData::NonResident { data_size, runs, .. } => {
                if new_size == data_size {
                    let now = self.current_time();
                    rec.set_si_times(None, Some(now), Some(now), Some(now));
                    self.write_record(&rec)?;
                    return Ok(());
                }
                if new_size < data_size {
                    if new_size == 0 {
                        if !runs.is_empty() {
                            self.free_runs(&runs)?;
                        }
                        rec.attrs[idx].data = AttrData::Resident(Vec::new());
                        sparse = false;
                    } else {
                        let needed = ceil_div(new_size, CLUSTER_SIZE as u64);
                        let (kept, freed) = split_runs(&runs, needed);
                        if !freed.is_empty() {
                            self.free_runs(&freed)?;
                        }
                        let mut new_attr = Attr {
                            type_code: AT_DATA,
                            name: String::new(),
                            flags: attr.flags & !ATTR_FLAG_SPARSED,
                            data: AttrData::Resident(Vec::new()),
                        };
                        new_attr.set_nonresident(kept.clone(), new_size);
                        let tail = needed * CLUSTER_SIZE as u64 - new_size;
                        if tail > 0 && run_lcn_at(&kept, needed - 1).and_then(|l| l).is_some() {
                            let zeros = vec![0u8; tail as usize];
                            self.attr_write_data(&new_attr, new_size, &zeros)?;
                        }
                        sparse = new_attr.flags & ATTR_FLAG_SPARSED != 0;
                        rec.attrs[idx] = new_attr;
                    }
                } else {
                    let needed = ceil_div(new_size, CLUSTER_SIZE as u64);
                    let mut new_runs = runs;
                    let span = new_runs.iter().map(|r| r.len).sum::<u64>();
                    if needed > span {
                        append_runs(&mut new_runs, &[Run { lcn: None, len: needed - span }]);
                    }
                    let mut new_attr = Attr {
                        type_code: AT_DATA,
                        name: String::new(),
                        flags: attr.flags & !ATTR_FLAG_SPARSED,
                        data: AttrData::Resident(Vec::new()),
                    };
                    new_attr.set_nonresident(new_runs, new_size);
                    sparse = new_attr.flags & ATTR_FLAG_SPARSED != 0;
                    rec.attrs[idx] = new_attr;
                }
            }
        }
        rec.set_sparse_attribute(sparse)?;
        let now = self.current_time();
        rec.set_si_times(None, Some(now), Some(now), Some(now));
        self.write_record(&rec)?;
        Ok(())
    }

    fn set_child_fn_name(
        &mut self,
        old_parent: u64,
        old_name: &str,
        new_parent: u64,
        new_name: &str,
        ino: u64,
    ) -> Result<()> {
        let mut rec = self.read_record(ino)?;
        let new_parent_rec = self.read_record(new_parent)?;
        let new_parent_ref = mft_ref(new_parent, new_parent_rec.sequence_number);
        let old_fold = fold_utf16(&name_utf16(old_name));
        let mut found = None;
        for i in 0..rec.attrs.len() {
            if rec.attrs[i].type_code == AT_FILE_NAME {
                if let Some(v) = rec.attrs[i].resident_value() {
                    if let Ok(key) = FileNameKey::parse(v) {
                        if ref_record(key.parent) == old_parent && key.fold_name() == old_fold {
                            found = Some((i, key));
                            break;
                        }
                    }
                }
            }
        }
        let (idx, key) = found.ok_or(FsError::Corrupt("source FILE_NAME missing"))?;
        let raw = &key.raw;
        let created = filetime_to_unix_ns(rd64(raw, 8));
        let mtime = filetime_to_unix_ns(rd64(raw, 16));
        let ctime = filetime_to_unix_ns(rd64(raw, 24));
        let atime = filetime_to_unix_ns(rd64(raw, 32));
        let allocated = rd64(raw, 40);
        let real = rd64(raw, 48);
        let flags = rd32(raw, 56);
        let reparse = rd32(raw, 60);
        let new_key = build_file_name_key(
            new_parent_ref,
            created,
            mtime,
            ctime,
            atime,
            allocated,
            real,
            flags,
            reparse,
            new_name,
            key.namespace,
        )?;
        rec.attrs[idx].data = AttrData::Resident(new_key);
        let now = self.current_time();
        rec.set_si_times(None, None, Some(now), None);
        self.write_record(&rec)
    }

    fn find_child_fn_key(rec: &Record, parent: u64, name: &str) -> Result<Vec<u8>> {
        let fold = fold_utf16(&name_utf16(name));
        for attr in &rec.attrs {
            if attr.type_code == AT_FILE_NAME {
                if let Some(v) = attr.resident_value() {
                    if let Ok(key) = FileNameKey::parse(v) {
                        if ref_record(key.parent) == parent && key.fold_name() == fold {
                            return Ok(v.to_vec());
                        }
                    }
                }
            }
        }
        Err(FsError::Corrupt("directory entry FILE_NAME missing"))
    }

    fn delete_inode_storage(&mut self, ino: u64) -> Result<()> {
        let rec = self.read_record(ino)?;
        let mut to_free = Vec::new();
        for attr in &rec.attrs {
            if attr.type_code == AT_DATA && attr.name.is_empty() {
                if let Some(runs) = attr.runs() {
                    to_free.extend_from_slice(runs);
                }
            } else if attr.type_code == AT_INDEX_ALLOCATION {
                if let Some(runs) = attr.runs() {
                    to_free.extend_from_slice(runs);
                }
            }
        }
        if !to_free.is_empty() {
            self.free_runs(&to_free)?;
        }
        self.free_mft_record(ino as u32)
    }

    pub fn unlink(&mut self, dir: u64, name: &str) -> Result<()> {
        self.ensure_writable()?;
        let entry = self.lookup_entry(dir, name)?;
        let ino = entry.ino;
        if self.open_counts.get(&ino).copied().unwrap_or(0) > 0 {
            return Err(FsError::Busy);
        }
        let child = self.read_record(ino)?;
        if child.is_dir() {
            return Err(FsError::IsADirectory);
        }
        self.remove_dir_entry(dir, name)?;
        if child.link_count > 1 {
            let mut rec = self.read_record(ino)?;
            let fold = fold_utf16(&name_utf16(&entry.name));
            let mut found = None;
            for i in 0..rec.attrs.len() {
                if rec.attrs[i].type_code == AT_FILE_NAME {
                    if let Some(v) = rec.attrs[i].resident_value() {
                        if let Ok(key) = FileNameKey::parse(v) {
                            if ref_record(key.parent) == dir && key.fold_name() == fold {
                                found = Some(i);
                                break;
                            }
                        }
                    }
                }
            }
            let idx = found.ok_or(FsError::Corrupt("link FILE_NAME missing"))?;
            rec.attrs.remove(idx);
            rec.link_count -= 1;
            self.write_record(&rec)?;
            return Ok(());
        }
        self.delete_inode_storage(ino)
    }

    pub fn rmdir(&mut self, dir: u64, name: &str) -> Result<()> {
        self.ensure_writable()?;
        let entry = self.lookup_entry(dir, name)?;
        let ino = entry.ino;
        if ino == ROOT_INO {
            return Err(FsError::InvalidInput("cannot remove root directory"));
        }
        if self.open_counts.get(&ino).copied().unwrap_or(0) > 0 {
            return Err(FsError::Busy);
        }
        let child = self.read_record(ino)?;
        if !child.is_dir() {
            return Err(FsError::NotADirectory);
        }
        if !self.read_dir_entries(ino)?.is_empty() {
            return Err(FsError::DirectoryNotEmpty);
        }
        self.remove_dir_entry(dir, name)?;
        self.delete_inode_storage(ino)
    }

    pub fn rename(&mut self, sdir: u64, sname: &str, ddir: u64, dname: &str) -> Result<()> {
        self.ensure_writable()?;
        if !valid_name(dname) {
            return Err(FsError::InvalidName);
        }
        let srec = self.read_record(sdir)?;
        if !srec.is_dir() {
            return Err(FsError::NotADirectory);
        }
        let drec = self.read_record(ddir)?;
        if !drec.is_dir() {
            return Err(FsError::NotADirectory);
        }
        let src = self.lookup_entry(sdir, sname)?;
        let src_meta = self.metadata(src.ino)?;
        if src_meta.is_dir && ddir == src.ino {
            return Err(FsError::InvalidInput("cannot move directory into itself"));
        }
        let existing = match self.lookup_entry(ddir, dname) {
            Ok(e) => Some(e),
            Err(FsError::NotFound) => None,
            Err(e) => return Err(e),
        };
        if let Some(target) = existing {
            if target.ino == src.ino {
                if sdir == ddir && src.name == dname {
                    return Ok(());
                }
                if sdir != ddir {
                    return Err(FsError::AlreadyExists);
                }
                self.remove_dir_entry(sdir, sname)?;
                self.set_child_fn_name(sdir, &src.name, ddir, dname, src.ino)?;
                let child = self.read_record(src.ino)?;
                let key = Self::find_child_fn_key(&child, ddir, dname)?;
                self.insert_dir_entry(
                    ddir,
                    IndexEntry { file_ref: mft_ref(src.ino, child.sequence_number), key, node_vcn: None },
                )?;
                return Ok(());
            }
            let target_meta = self.metadata(target.ino)?;
            if target_meta.is_dir {
                return Err(FsError::AlreadyExists);
            }
            if self.open_counts.get(&target.ino).copied().unwrap_or(0) > 0 {
                return Err(FsError::Busy);
            }
            self.remove_dir_entry(ddir, dname)?;
            self.delete_inode_storage(target.ino)?;
        }
        if sdir == ddir && src.name != dname && src.name.eq_ignore_ascii_case(dname) {
            self.remove_dir_entry(sdir, sname)?;
            self.set_child_fn_name(sdir, &src.name, ddir, dname, src.ino)?;
            let child = self.read_record(src.ino)?;
            let key = Self::find_child_fn_key(&child, ddir, dname)?;
            self.insert_dir_entry(
                ddir,
                IndexEntry { file_ref: mft_ref(src.ino, child.sequence_number), key, node_vcn: None },
            )?;
            return Ok(());
        }
        self.remove_dir_entry(sdir, sname)?;
        self.set_child_fn_name(sdir, &src.name, ddir, dname, src.ino)?;
        let child = self.read_record(src.ino)?;
        let key = Self::find_child_fn_key(&child, ddir, dname)?;
        self.insert_dir_entry(
            ddir,
            IndexEntry { file_ref: mft_ref(src.ino, child.sequence_number), key, node_vcn: None },
        )?;
        Ok(())
    }

    pub fn link(&mut self, dir: u64, name: &str, target_ino: u64) -> Result<()> {
        self.ensure_writable()?;
        if !valid_name(name) {
            return Err(FsError::InvalidName);
        }
        let drec = self.read_record(dir)?;
        if !drec.is_dir() {
            return Err(FsError::NotADirectory);
        }
        match self.lookup_entry(dir, name) {
            Ok(_) => return Err(FsError::AlreadyExists),
            Err(FsError::NotFound) => {}
            Err(e) => return Err(e),
        }
        let mut target = self.read_record(target_ino)?;
        if !target.is_in_use() {
            return Err(FsError::NotFound);
        }
        if target.is_dir() {
            return Err(FsError::IsADirectory);
        }
        let Some(orig_key_attr) = target.attr(AT_FILE_NAME, "") else {
            return Err(FsError::Corrupt("target FILE_NAME missing"));
        };
        let orig_key =
            orig_key_attr.resident_value().ok_or(FsError::Corrupt("target FILE_NAME not resident"))?.to_vec();
        let parsed = FileNameKey::parse(&orig_key)?;
        let raw = &parsed.raw;
        let created = filetime_to_unix_ns(rd64(raw, 8));
        let mtime = filetime_to_unix_ns(rd64(raw, 16));
        let ctime = filetime_to_unix_ns(rd64(raw, 24));
        let atime = filetime_to_unix_ns(rd64(raw, 32));
        let allocated = rd64(raw, 40);
        let real = rd64(raw, 48);
        let flags = rd32(raw, 56);
        let reparse = rd32(raw, 60);
        let new_parent_ref = mft_ref(dir, drec.sequence_number);
        let new_key = build_file_name_key(
            new_parent_ref,
            created,
            mtime,
            ctime,
            atime,
            allocated,
            real,
            flags,
            reparse,
            name,
            parsed.namespace,
        )?;
        target.attrs.push(Attr::resident(AT_FILE_NAME, "", new_key.clone()));
        target.link_count += 1;
        self.write_record(&target)?;
        let entry = IndexEntry { file_ref: mft_ref(target_ino, target.sequence_number), key: new_key, node_vcn: None };
        self.insert_dir_entry(dir, entry)
    }

    pub fn set_mode(&mut self, ino: u64, mode: u16) -> Result<()> {
        self.ensure_writable()?;
        let mut rec = self.read_record(ino)?;
        let (_, uid, gid) = self.record_meta(&rec);
        let val = build_meta(mode, uid, gid);
        if let Some(attr) = rec.attr_mut(AT_DATA, META_STREAM) {
            attr.data = AttrData::Resident(val);
        } else {
            rec.attrs.push(Attr::resident(AT_DATA, META_STREAM, val));
        }
        let now = self.current_time();
        rec.set_si_times(None, None, Some(now), None);
        self.write_record(&rec)
    }

    pub fn set_times(&mut self, ino: u64, atime_ns: Option<i64>, mtime_ns: Option<i64>) -> Result<()> {
        self.ensure_writable()?;
        let mut rec = self.read_record(ino)?;
        let now = self.current_time();
        rec.set_si_times(None, mtime_ns, Some(now), atime_ns);
        self.write_record(&rec)
    }

    pub fn set_attributes(&mut self, ino: u64, attrs: u32) -> Result<()> {
        self.ensure_writable()?;
        let mut rec = self.read_record(ino)?;
        let old = rec.file_attributes();
        let new_flags = (old & !ATTR_SETTABLE_MASK) | (attrs & ATTR_SETTABLE_MASK);
        rec.set_file_attributes(new_flags)?;
        let now = self.current_time();
        rec.set_si_times(None, None, Some(now), None);
        self.write_record(&rec)
    }

    pub fn open(&mut self, ino: u64) -> Result<()> {
        *self.open_counts.entry(ino).or_insert(0) += 1;
        Ok(())
    }

    pub fn release(&mut self, ino: u64) -> Result<()> {
        if let Some(n) = self.open_counts.get_mut(&ino) {
            if *n > 0 {
                *n -= 1;
            }
            if *n == 0 {
                self.open_counts.remove(&ino);
            }
        }
        Ok(())
    }

    pub fn usage(&mut self) -> Result<(u64, u64)> {
        let bits = self.bitmap_load()?;
        let total = self.geo.total_clusters;
        let mut used = 0u64;
        for c in 0..total {
            if bit_set(&bits, c) {
                used += 1;
            }
        }
        let total_bytes = total * self.geo.cluster_bytes as u64;
        let used_bytes = used * self.geo.cluster_bytes as u64;
        Ok((total_bytes, total_bytes.saturating_sub(used_bytes)))
    }

    pub fn check(&mut self) -> Result<CheckReport> {
        let bits = self.bitmap_load()?;
        let mft_rec0 = self.read_record(0)?;
        let mft_attr = mft_rec0.attr(AT_BITMAP, "").ok_or(FsError::Corrupt("$MFT bitmap missing"))?.clone();
        let mut mft_bits = vec![0u8; mft_attr.value_len() as usize];
        self.attr_read_data(&mft_attr, 0, &mut mft_bits)?;
        let mut records_used = 0u32;
        let mut files = 0u64;
        let mut dirs = 0u64;
        for ino in 0..self.geo.mft_records {
            if !bit_set(&mft_bits, ino as u64) {
                continue;
            }
            let rec = self.read_record(ino as u64)?;
            if !rec.is_in_use() {
                return Err(FsError::Corrupt("MFT bitmap marks unused record"));
            }
            records_used += 1;
            if ino >= 16 {
                if rec.is_dir() {
                    dirs += 1;
                } else {
                    files += 1;
                }
            }
            for attr in &rec.attrs {
                if let Some(runs) = attr.runs() {
                    for run in runs {
                        if let Some(l) = run.lcn {
                            if l + run.len > self.geo.total_clusters {
                                return Err(FsError::Corrupt("data run out of range"));
                            }
                            for c in l..l + run.len {
                                if !bit_set(&bits, c) {
                                    return Err(FsError::Corrupt("allocated cluster not in $Bitmap"));
                                }
                            }
                        }
                    }
                }
            }
        }
        let mut clusters_used = 0u64;
        for c in 0..self.geo.total_clusters {
            if bit_set(&bits, c) {
                clusters_used += 1;
            }
        }
        if clusters_used > self.geo.total_clusters {
            return Err(FsError::Corrupt("bitmap exceeds volume"));
        }
        Ok(CheckReport {
            mft_records_used: records_used,
            clusters_used,
            clusters_free: self.geo.total_clusters - clusters_used,
            files,
            dirs,
        })
    }
}
