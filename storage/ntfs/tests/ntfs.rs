use fernt_ntfs::{
    format, windows_attributes, BlockDevice, FormatOptions, FsError, MountOptions, NewKind, Ntfs, FILE_ATTR_ARCHIVE,
    FILE_ATTR_DIRECTORY, FILE_ATTR_HIDDEN, FILE_ATTR_READONLY, FILE_ATTR_REPARSE_POINT, FILE_ATTR_SYSTEM, ROOT_INO,
};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

fn test_clock() -> i64 {
    1_700_000_000_000_000_000
}

fn new_image(mib: u64) -> Vec<u8> {
    vec![0u8; (mib * 1024 * 1024) as usize]
}

fn mount_fs(mut image: Vec<u8>) -> Ntfs<Vec<u8>> {
    let opts = FormatOptions { label: "FerNT", serial: 0x1122334455667788, time_ns: test_clock() };
    let formatted = format(&mut image, &opts).expect("format");
    assert_eq!(formatted.cluster_bytes, 4096);
    Ntfs::mount(image, MountOptions { read_only: false, clock: Some(test_clock) }).expect("mount")
}

#[test]
fn format_mount_label_and_standard_layout() {
    let mut fs = mount_fs(new_image(16));
    assert_eq!(fs.label(), "FerNT");
    let meta = fs.metadata(ROOT_INO).unwrap();
    assert!(meta.is_dir);
    assert_eq!(meta.mode, 0o755);
    let report = fs.check().unwrap();
    assert_eq!(report.files, 0);
    assert_eq!(report.dirs, 0);
    // Root contains "." internally, hidden from read_dir.
    let entries = fs.read_dir(ROOT_INO).unwrap();
    assert!(entries.is_empty());
    assert_eq!(fs.lookup(ROOT_INO, ".").unwrap(), ROOT_INO);
    fs.unmount().unwrap();
}

#[test]
fn create_write_read_case_insensitive_and_persistence() {
    let mut fs = mount_fs(new_image(16));
    let dir = fs.create(ROOT_INO, "FerNT", NewKind::Dir, 0o750, 0, 100).unwrap();
    let file = fs.create(dir, "ReadMe.TXT", NewKind::File, 0o640, 1000, 1000).unwrap();
    assert_eq!(fs.lookup(dir, "readme.txt").unwrap(), file);
    assert_eq!(fs.lookup_case_insensitive(dir, "README.txt").unwrap(), (file, "ReadMe.TXT".into()));
    let small = b"hello resident ntfs";
    fs.write(file, 0, small).unwrap();
    let mut buf = vec![0u8; small.len()];
    assert_eq!(fs.read(file, 0, &mut buf).unwrap(), small.len());
    assert_eq!(&buf, small);
    let meta = fs.metadata(file).unwrap();
    assert_eq!(meta.size, small.len() as u64);
    assert_eq!(meta.mode, 0o640);
    assert_eq!(meta.uid, 1000);
    assert_eq!(meta.gid, 1000);
    assert_eq!(windows_attributes(meta.file_attributes, meta.is_dir) & FILE_ATTR_ARCHIVE, FILE_ATTR_ARCHIVE);
    assert_eq!(
        fs.create(dir, "readme.txt", NewKind::File, 0o644, 0, 0).unwrap_err(),
        fernt_ntfs::FsError::AlreadyExists
    );
    let entries = fs.read_dir(dir).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "ReadMe.TXT");
    fs.unmount().unwrap();
    let image = fs.into_disk();
    let mut fs = Ntfs::mount(image, MountOptions { read_only: false, clock: Some(test_clock) }).unwrap();
    assert_eq!(fs.lookup(dir, "readme.txt").unwrap(), file);
    let mut again = vec![0u8; small.len()];
    fs.read(file, 0, &mut again).unwrap();
    assert_eq!(&again, small);
    fs.check().unwrap();
}

#[test]
fn large_file_nonresident_sparse_gap_and_truncate() {
    let mut fs = mount_fs(new_image(16));
    let f = fs.create(ROOT_INO, "big.bin", NewKind::File, 0o644, 0, 0).unwrap();
    let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    fs.write(f, 0, &data).unwrap();
    let meta = fs.metadata(f).unwrap();
    assert_eq!(meta.size, data.len() as u64);
    assert!(meta.allocated_size >= data.len() as u64);
    let mut out = vec![0u8; data.len()];
    fs.read(f, 0, &mut out).unwrap();
    assert_eq!(out, data);
    // Partial read across cluster boundaries
    let mut part = vec![0u8; 5000];
    assert_eq!(fs.read(f, 3000, &mut part).unwrap(), 5000);
    assert_eq!(&part[..], &data[3000..8000]);
    // Extend with a gap; gap must read as zeroes.
    fs.write(f, 150_000, b"tail").unwrap();
    let mut gapbuf = vec![0u8; 50_000];
    fs.read(f, 100_000, &mut gapbuf).unwrap();
    assert!(gapbuf.iter().all(|&b| b == 0));
    let mut tail = [0u8; 4];
    fs.read(f, 150_000, &mut tail).unwrap();
    assert_eq!(&tail, b"tail");
    // Truncate shrink and grow
    fs.truncate(f, 1234).unwrap();
    assert_eq!(fs.metadata(f).unwrap().size, 1234);
    let mut head = vec![0u8; 1234];
    fs.read(f, 0, &mut head).unwrap();
    assert_eq!(&head[..], &data[..1234]);
    fs.truncate(f, 5000).unwrap();
    let mut grown = vec![1u8; 5000];
    fs.read(f, 0, &mut grown).unwrap();
    assert_eq!(&grown[..1234], &data[..1234]);
    assert!(grown[1234..].iter().all(|&b| b == 0));
    fs.truncate(f, 0).unwrap();
    assert_eq!(fs.metadata(f).unwrap().size, 0);
    fs.check().unwrap();
}

#[test]
fn directory_btree_growth_lookup_delete_and_remount() {
    let mut fs = mount_fs(new_image(24));
    let dir = fs.create(ROOT_INO, "many", NewKind::Dir, 0o755, 0, 0).unwrap();
    let mut inos = Vec::new();
    for i in 0..90 {
        let name = format!("File-{i:03}-LongNameForIndexSplit.dat");
        let ino = fs.create(dir, &name, NewKind::File, 0o644, 0, 0).unwrap();
        fs.write(ino, 0, format!("content {i}").as_bytes()).unwrap();
        inos.push((name, ino));
    }
    assert_eq!(fs.read_dir(dir).unwrap().len(), 90);
    for (name, ino) in &inos {
        assert_eq!(fs.lookup(dir, &name.to_uppercase()).unwrap(), *ino);
    }
    // Delete a mix including first keys of potential leaves and recreate.
    for i in (0..90).step_by(3) {
        let (name, ino) = &inos[i];
        fs.unlink(dir, name).unwrap();
        assert_eq!(fs.lookup(dir, name).unwrap_err(), fernt_ntfs::FsError::NotFound);
        let _ = ino;
    }
    assert_eq!(fs.read_dir(dir).unwrap().len(), 60);
    for i in (3..90).step_by(6) {
        let name = format!("New-{i:03}.bin");
        fs.create(dir, &name, NewKind::File, 0o644, 0, 0).unwrap();
    }
    assert_eq!(fs.read_dir(dir).unwrap().len(), 75);
    for i in (0..90).step_by(3) {
        let (name, _) = &inos[i];
        if let Ok(e) = fs.lookup_case_insensitive(dir, name) {
            // may exist as a different recreated? no, original name not recreated
            let _ = e;
            panic!("deleted entry came back: {name}");
        }
    }
    fs.unmount().unwrap();
    let image = fs.into_disk();
    let mut fs = Ntfs::mount(image, MountOptions { read_only: false, clock: Some(test_clock) }).unwrap();
    assert_eq!(fs.read_dir(dir).unwrap().len(), 75);
    for i in (0..90).step_by(3) {
        assert_eq!(fs.lookup(dir, &inos[i].0).unwrap_err(), fernt_ntfs::FsError::NotFound);
    }
    fs.check().unwrap();
}

#[test]
fn nested_dirs_rename_link_rmdir_and_open_busy() {
    let mut fs = mount_fs(new_image(16));
    let a = fs.create(ROOT_INO, "a", NewKind::Dir, 0o755, 0, 0).unwrap();
    let b = fs.create(a, "b", NewKind::Dir, 0o755, 0, 0).unwrap();
    let f = fs.create(b, "f.txt", NewKind::File, 0o600, 0, 0).unwrap();
    fs.write(f, 0, b"abc").unwrap();
    // rename across directories and case change
    let c = fs.create(ROOT_INO, "c", NewKind::Dir, 0o755, 0, 0).unwrap();
    fs.rename(b, "f.txt", c, "Renamed.Txt").unwrap();
    assert_eq!(fs.lookup(c, "renamed.txt").unwrap(), f);
    assert_eq!(fs.lookup(b, "f.txt").unwrap_err(), fernt_ntfs::FsError::NotFound);
    let mut buf = [0u8; 3];
    fs.read(f, 0, &mut buf).unwrap();
    assert_eq!(&buf, b"abc");
    // hard link
    fs.link(a, "hardlink.txt", f).unwrap();
    assert_eq!(fs.metadata(f).unwrap().nlink, 2);
    assert_eq!(fs.lookup(a, "HARDLINK.TXT").unwrap(), f);
    fs.unlink(a, "hardlink.txt").unwrap();
    assert_eq!(fs.metadata(f).unwrap().nlink, 1);
    assert_eq!(fs.read_dir(c).unwrap().len(), 1);
    // open busy unlink
    fs.open(f).unwrap();
    assert_eq!(fs.unlink(c, "Renamed.Txt").unwrap_err(), fernt_ntfs::FsError::Busy);
    fs.release(f).unwrap();
    // rmdir non-empty fails, then empty works
    assert_eq!(fs.rmdir(ROOT_INO, "c").unwrap_err(), fernt_ntfs::FsError::DirectoryNotEmpty);
    fs.unlink(c, "Renamed.Txt").unwrap();
    fs.rmdir(ROOT_INO, "c").unwrap();
    assert_eq!(fs.lookup(ROOT_INO, "c").unwrap_err(), fernt_ntfs::FsError::NotFound);
    fs.check().unwrap();
}

#[test]
fn reparse_symlink_and_junction_and_times_attrs() {
    let mut fs = mount_fs(new_image(16));
    let users = fs.create(ROOT_INO, "Users", NewKind::Dir, 0o755, 0, 0).unwrap();
    let all = fs.create(users, "All Users", NewKind::Symlink("/ProgramData"), 0o777, 0, 0).unwrap();
    assert_eq!(fs.readlink(all).unwrap(), "/ProgramData");
    let meta = fs.metadata(all).unwrap();
    assert!(meta.is_symlink);
    assert_eq!(
        windows_attributes(meta.file_attributes, meta.is_dir) & FILE_ATTR_REPARSE_POINT,
        FILE_ATTR_REPARSE_POINT
    );
    let rel = fs.create(ROOT_INO, "rel.lnk", NewKind::Symlink("target/file.txt"), 0o777, 0, 0).unwrap();
    assert_eq!(fs.readlink(rel).unwrap(), "target/file.txt");
    let f = fs.create(ROOT_INO, "attrs.bin", NewKind::File, 0o644, 0, 0).unwrap();
    fs.set_attributes(f, FILE_ATTR_READONLY | FILE_ATTR_HIDDEN | FILE_ATTR_SYSTEM).unwrap();
    let meta = fs.metadata(f).unwrap();
    assert_eq!(
        windows_attributes(meta.file_attributes, meta.is_dir),
        FILE_ATTR_READONLY | FILE_ATTR_HIDDEN | FILE_ATTR_SYSTEM
    );
    fs.set_attributes(f, FILE_ATTR_ARCHIVE).unwrap();
    assert_eq!(windows_attributes(fs.metadata(f).unwrap().file_attributes, false), FILE_ATTR_ARCHIVE);
    fs.set_mode(f, 0o600).unwrap();
    assert_eq!(fs.metadata(f).unwrap().mode, 0o600);
    fs.set_times(f, Some(1_000_000_000_000_000_000), Some(2_000_000_000_000_000_000)).unwrap();
    let meta = fs.metadata(f).unwrap();
    assert_eq!(meta.atime_ns, 1_000_000_000_000_000_000);
    assert_eq!(meta.mtime_ns, 2_000_000_000_000_000_000);
    fs.check().unwrap();
}

#[test]
fn read_only_mount_rejects_writes_and_clean_unmount_clears_dirty() {
    let mut fs = mount_fs(new_image(16));
    let f = fs.create(ROOT_INO, "x", NewKind::File, 0o644, 0, 0).unwrap();
    fs.write(f, 0, b"data").unwrap();
    assert!(!fs.is_read_only());
    fs.unmount().unwrap();
    let image = fs.into_disk();
    let mut ro = Ntfs::mount(image, MountOptions { read_only: true, clock: Some(test_clock) }).unwrap();
    assert!(ro.is_read_only());
    assert_eq!(ro.write(f, 0, b"no").unwrap_err(), fernt_ntfs::FsError::ReadOnly);
    assert_eq!(ro.create(ROOT_INO, "y", NewKind::File, 0o644, 0, 0).unwrap_err(), fernt_ntfs::FsError::ReadOnly);
    ro.unmount().unwrap();
    let image = ro.into_disk();
    let fs2 = Ntfs::mount(image, MountOptions { read_only: true, clock: None }).unwrap();
    assert!(fs2.is_read_only());
}

#[test]
fn windows_attribute_constants() {
    assert_eq!(FILE_ATTR_DIRECTORY, 0x10);
    assert_eq!(windows_attributes(0, true), FILE_ATTR_DIRECTORY);
    assert_eq!(windows_attributes(FILE_ATTR_ARCHIVE, true), FILE_ATTR_ARCHIVE | FILE_ATTR_DIRECTORY);
}

struct SparseDisk {
    sectors: u64,
    data: HashMap<u64, Box<[u8; 512]>>,
}

impl SparseDisk {
    fn new(bytes: u64) -> Self {
        SparseDisk { sectors: bytes / 512, data: HashMap::new() }
    }

    fn in_bounds(&self, lba: u64, len: usize) -> bool {
        len % 512 == 0 && lba.checked_add(len as u64 / 512).is_some_and(|end| end <= self.sectors)
    }
}

impl BlockDevice for SparseDisk {
    fn sector_count(&self) -> u64 {
        self.sectors
    }

    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> fernt_ntfs::Result<()> {
        if !self.in_bounds(lba, buf.len()) {
            return Err(FsError::Io);
        }
        for (i, chunk) in buf.chunks_exact_mut(512).enumerate() {
            match self.data.get(&(lba + i as u64)) {
                Some(sector) => chunk.copy_from_slice(&sector[..]),
                None => chunk.fill(0),
            }
        }
        Ok(())
    }

    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> fernt_ntfs::Result<()> {
        if !self.in_bounds(lba, buf.len()) {
            return Err(FsError::Io);
        }
        for (i, chunk) in buf.chunks_exact(512).enumerate() {
            let key = lba + i as u64;
            if chunk.iter().all(|&b| b == 0) {
                self.data.remove(&key);
            } else {
                let mut sector = Box::new([0u8; 512]);
                sector.copy_from_slice(chunk);
                self.data.insert(key, sector);
            }
        }
        Ok(())
    }

    fn flush(&mut self) -> fernt_ntfs::Result<()> {
        Ok(())
    }
}

#[test]
fn format_large_volume_with_non_resident_mft_bitmap() {
    let mut disk = SparseDisk::new(4096 << 20);
    let opts = FormatOptions { label: "FerNT", serial: 0x1122334455667788, time_ns: test_clock() };
    let formatted = format(&mut disk, &opts).expect("format 4 GiB volume");
    assert_eq!(formatted.clusters, 4096 << 20 >> 12);
    assert_eq!(formatted.mft_records, 16_384);
    let mut fs = Ntfs::mount(disk, MountOptions { read_only: false, clock: Some(test_clock) }).expect("mount");
    assert_eq!(fs.label(), "FerNT");
    let dir = fs.create(ROOT_INO, "many", NewKind::Dir, 0o755, 0, 0).unwrap();
    let mut inos = Vec::new();
    for i in 0..40 {
        let name = format!("file-{i}.bin");
        let ino = fs.create(dir, &name, NewKind::File, 0o644, 0, 0).unwrap();
        fs.write(ino, 0, format!("data {i}").as_bytes()).unwrap();
        inos.push(ino);
    }
    let mut unique = inos.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), inos.len());
    let report = fs.check().unwrap();
    assert_eq!(report.mft_records_used, 16 + 1 + 40);
    fs.unmount().unwrap();
    let disk = fs.into_disk();
    let mut fs = Ntfs::mount(disk, MountOptions { read_only: false, clock: Some(test_clock) }).unwrap();
    for (i, ino) in inos.iter().enumerate() {
        assert_eq!(fs.lookup(dir, &format!("file-{i}.bin")).unwrap(), *ino);
    }
    fs.check().unwrap();
}

#[derive(Default)]
struct IoLog {
    reads: Vec<(u64, usize)>,
    writes: Vec<(u64, usize)>,
    flushes: usize,
}

impl IoLog {
    fn reset(&mut self) {
        self.reads.clear();
        self.writes.clear();
        self.flushes = 0;
    }

    fn read_bytes(&self) -> usize {
        self.reads.iter().map(|&(_, n)| n).sum()
    }

    fn write_bytes(&self) -> usize {
        self.writes.iter().map(|&(_, n)| n).sum()
    }

    fn max_read(&self) -> usize {
        self.reads.iter().map(|&(_, n)| n).max().unwrap_or(0)
    }

    fn max_write(&self) -> usize {
        self.writes.iter().map(|&(_, n)| n).max().unwrap_or(0)
    }

    fn reads_of_len(&self, len: usize) -> usize {
        self.reads.iter().filter(|&&(_, n)| n == len).count()
    }

    fn writes_of_len(&self, len: usize) -> usize {
        self.writes.iter().filter(|&&(_, n)| n == len).count()
    }
}

struct CountingDisk {
    data: Vec<u8>,
    log: Arc<Mutex<IoLog>>,
}

impl CountingDisk {
    fn new_formatted(mib: u64) -> (Self, Arc<Mutex<IoLog>>) {
        let mut disk =
            CountingDisk { data: vec![0u8; (mib * 1024 * 1024) as usize], log: Arc::new(Mutex::new(IoLog::default())) };
        let opts = FormatOptions { label: "FerNT", serial: 0x1122334455667788, time_ns: test_clock() };
        format(&mut disk, &opts).expect("format");
        let log = disk.log.clone();
        (disk, log)
    }
}

impl BlockDevice for CountingDisk {
    fn sector_count(&self) -> u64 {
        (self.data.len() / 512) as u64
    }

    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> fernt_ntfs::Result<()> {
        let off = (lba as usize).checked_mul(512).ok_or(FsError::Io)?;
        let end = off.checked_add(buf.len()).ok_or(FsError::Io)?;
        if end > self.data.len() || buf.len() % 512 != 0 {
            return Err(FsError::Io);
        }
        self.log.lock().unwrap().reads.push((lba, buf.len()));
        buf.copy_from_slice(&self.data[off..end]);
        Ok(())
    }

    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> fernt_ntfs::Result<()> {
        let off = (lba as usize).checked_mul(512).ok_or(FsError::Io)?;
        let end = off.checked_add(buf.len()).ok_or(FsError::Io)?;
        if end > self.data.len() || buf.len() % 512 != 0 {
            return Err(FsError::Io);
        }
        self.log.lock().unwrap().writes.push((lba, buf.len()));
        self.data[off..end].copy_from_slice(buf);
        Ok(())
    }

    fn flush(&mut self) -> fernt_ntfs::Result<()> {
        self.log.lock().unwrap().flushes += 1;
        Ok(())
    }
}

fn mount_counting(disk: CountingDisk) -> Ntfs<CountingDisk> {
    Ntfs::mount(disk, MountOptions { read_only: false, clock: Some(test_clock) }).expect("mount")
}

#[test]
fn counting_disk_coalesces_large_io_and_sector_rmw() {
    let (disk, log) = CountingDisk::new_formatted(16);
    let mut fs = mount_counting(disk);
    let f = fs.create(ROOT_INO, "data.bin", NewKind::File, 0o644, 0, 0).unwrap();
    // Make the file non-resident with one cluster.
    fs.write(f, 0, &vec![0x5Au8; 4096]).unwrap();

    let data: Vec<u8> = (0..256 * 1024).map(|i| (i % 251) as u8).collect();
    log.lock().unwrap().reset();
    assert_eq!(fs.write(f, 4096, &data).unwrap(), data.len());
    {
        let l = log.lock().unwrap();
        assert!(l.max_write() >= 64 * 1024, "large write was not coalesced: {:?}", l.writes);
        assert!(
            l.write_bytes() < data.len() + 16 * 1024,
            "fresh full clusters were zeroed before writing: {} bytes written for {}",
            l.write_bytes(),
            data.len()
        );
    }

    log.lock().unwrap().reset();
    let mut got = vec![0u8; data.len()];
    assert_eq!(fs.read(f, 4096, &mut got).unwrap(), data.len());
    assert_eq!(got, data);
    {
        let l = log.lock().unwrap();
        assert!(l.max_read() >= 64 * 1024, "large read was not coalesced: {:?}", l.reads);
        assert!(l.read_bytes() <= 1024 + data.len(), "unexpected extra reads: {:?}", l.reads);
    }

    // A small unaligned read touches only the one sector it needs.
    log.lock().unwrap().reset();
    let mut small = [0u8; 100];
    assert_eq!(fs.read(f, 6000, &mut small).unwrap(), 100);
    assert_eq!(&small[..], &data[1904..2004]);
    {
        let l = log.lock().unwrap();
        assert_eq!(l.reads_of_len(512), 1, "reads {:?}", l.reads);
        assert_eq!(l.reads_of_len(4096), 0, "partial read read a full cluster: {:?}", l.reads);
        assert!(l.read_bytes() <= 1024 + 512, "reads {:?}", l.reads);
    }

    // A small unaligned write does a sector read-modify-write, not a cluster one.
    let patch: Vec<u8> = (0..100).map(|i| (i * 3) as u8).collect();
    log.lock().unwrap().reset();
    fs.write(f, 6000, &patch).unwrap();
    {
        let l = log.lock().unwrap();
        assert_eq!(l.reads_of_len(512), 1, "reads {:?}", l.reads);
        assert_eq!(l.writes_of_len(512), 1, "writes {:?}", l.writes);
        assert_eq!(l.writes_of_len(4096), 0, "partial write rewrote a full cluster: {:?}", l.writes);
        assert!(l.read_bytes() <= 1024 + 512, "reads {:?}", l.reads);
    }
    let mut around = vec![0u8; 200];
    fs.read(f, 5950, &mut around).unwrap();
    let mut expected = data.clone();
    expected[1904..2004].copy_from_slice(&patch);
    assert_eq!(&around[..], &expected[5950 - 4096..6150 - 4096]);

    // A sector-aligned partial write needs no read-modify-write at all.
    let patch2 = vec![0x77u8; 1024];
    log.lock().unwrap().reset();
    fs.write(f, 6144, &patch2).unwrap();
    {
        let l = log.lock().unwrap();
        assert!(l.reads.iter().all(|&(_, n)| n == 1024), "sector-aligned write read data: {:?}", l.reads);
        assert!(l.read_bytes() <= 1024, "reads {:?}", l.reads);
        assert_eq!(l.writes_of_len(1024), 2, "writes {:?}", l.writes);
        assert_eq!(l.writes_of_len(4096), 0, "writes {:?}", l.writes);
    }
    expected[6144 - 4096..6144 - 4096 + 1024].copy_from_slice(&patch2);
    let mut span = vec![0u8; 6144 + 1024 - 5950];
    fs.read(f, 5950, &mut span).unwrap();
    assert_eq!(&span[..], &expected[5950 - 4096..6144 + 1024 - 4096]);
    fs.check().unwrap();
}

#[test]
fn fresh_partial_cluster_tail_is_zeroed_without_leaking_freed_data() {
    let (disk, log) = CountingDisk::new_formatted(16);
    let mut fs = mount_counting(disk);
    let a = fs.create(ROOT_INO, "a.bin", NewKind::File, 0o644, 0, 0).unwrap();
    fs.write(a, 0, &vec![0xAAu8; 3 * 4096]).unwrap();
    fs.unlink(ROOT_INO, "a.bin").unwrap();

    let b = fs.create(ROOT_INO, "b.bin", NewKind::File, 0o644, 0, 0).unwrap();
    fs.write(b, 0, &vec![0x11u8; 4096]).unwrap();
    log.lock().unwrap().reset();
    fs.write(b, 4096, &vec![0x22u8; 300]).unwrap();
    assert_eq!(log.lock().unwrap().writes_of_len(4096), 1, "partial cluster cleared more than once");
    fs.truncate(b, 8192).unwrap();

    let mut got = vec![0u8; 8192];
    assert_eq!(fs.read(b, 0, &mut got).unwrap(), 8192);
    assert!(got[..4096].iter().all(|&x| x == 0x11));
    assert!(got[4096..4396].iter().all(|&x| x == 0x22));
    assert!(got[4396..].iter().all(|&x| x == 0), "freed-file bytes leaked into extended file");
    fs.check().unwrap();
    fs.unmount().unwrap();
    let disk = fs.into_disk();
    let mut fs = Ntfs::mount(disk, MountOptions { read_only: false, clock: Some(test_clock) }).unwrap();
    let mut again = vec![0u8; 8192];
    fs.read(b, 0, &mut again).unwrap();
    assert_eq!(again, got);
    fs.check().unwrap();
}

#[test]
fn fragmented_runs_coalesce_each_run_and_partial_crossing_writes() {
    let (disk, log) = CountingDisk::new_formatted(16);
    let mut fs = mount_counting(disk);
    let mut fillers = Vec::new();
    for i in 0..5 {
        let name = format!("f{i}.bin");
        let f = fs.create(ROOT_INO, &name, NewKind::File, 0o644, 0, 0).unwrap();
        fs.write(f, 0, &vec![i as u8 + 1; 600]).unwrap();
        fillers.push((name, f));
    }
    // Free clusters 0,1 and 3,4 of the fillers, leaving cluster 2 occupied.
    fs.unlink(ROOT_INO, &fillers[0].0).unwrap();
    fs.unlink(ROOT_INO, &fillers[1].0).unwrap();
    fs.unlink(ROOT_INO, &fillers[3].0).unwrap();
    fs.unlink(ROOT_INO, &fillers[4].0).unwrap();

    let t = fs.create(ROOT_INO, "t.bin", NewKind::File, 0o644, 0, 0).unwrap();
    let part_a: Vec<u8> = (0..8192).map(|i| (i % 101) as u8).collect();
    fs.write(t, 0, &part_a).unwrap();
    let part_b: Vec<u8> = (0..8192).map(|i| (i % 211) as u8).collect();
    log.lock().unwrap().reset();
    fs.write(t, 8192, &part_b).unwrap();
    {
        let l = log.lock().unwrap();
        assert!(l.max_write() >= 8192, "second fragmented run was not coalesced: {:?}", l.writes);
        assert!(l.write_bytes() < 8192 + 4 * 1024, "full fragmented run was zeroed before writing: {:?}", l.writes);
    }
    log.lock().unwrap().reset();
    let mut got_b = vec![0u8; 8192];
    assert_eq!(fs.read(t, 8192, &mut got_b).unwrap(), 8192);
    assert_eq!(got_b, part_b);
    {
        let l = log.lock().unwrap();
        assert!(l.max_read() >= 8192, "fragmented run read not coalesced: {:?}", l.reads);
        assert!(l.read_bytes() <= 1024 + 8192, "extra reads: {:?}", l.reads);
    }

    log.lock().unwrap().reset();
    let mut got_all = vec![0u8; 16384];
    assert_eq!(fs.read(t, 0, &mut got_all).unwrap(), 16384);
    assert_eq!(&got_all[..8192], &part_a[..]);
    assert_eq!(&got_all[8192..], &part_b[..]);
    {
        let l = log.lock().unwrap();
        assert_eq!(l.reads_of_len(8192), 2, "each run should be one request: {:?}", l.reads);
        assert_eq!(l.reads_of_len(1024), 1, "reads {:?}", l.reads);
    }

    let patch: Vec<u8> = (0..2500).map(|i| (i % 17) as u8).collect();
    fs.write(t, 7000, &patch).unwrap();
    let mut expected = got_all.clone();
    expected[7000..9500].copy_from_slice(&patch);
    let mut got_patch = vec![0u8; 16384];
    assert_eq!(fs.read(t, 0, &mut got_patch).unwrap(), 16384);
    assert_eq!(got_patch, expected);
    fs.check().unwrap();
}

#[test]
fn sequential_cluster_extends_use_cached_bitmap() {
    let (disk, log) = CountingDisk::new_formatted(16);
    let mut fs = mount_counting(disk);
    let f = fs.create(ROOT_INO, "grow.bin", NewKind::File, 0o644, 0, 0).unwrap();
    fs.write(f, 0, &vec![1u8; 4096]).unwrap();
    for i in 1..=8u64 {
        log.lock().unwrap().reset();
        fs.write(f, i * 4096, &vec![(i + 1) as u8; 4096]).unwrap();
        let l = log.lock().unwrap();
        assert!(l.reads.iter().all(|&(_, n)| n <= 1024), "extend {i} re-read the bitmap: {:?}", l.reads);
        assert!(l.read_bytes() <= 1024, "extend {i} read {} bytes", l.read_bytes());
        assert!(l.max_write() >= 4096, "extend {i} writes {:?}", l.writes);
    }
    let mut got = vec![0u8; 9 * 4096];
    fs.read(f, 0, &mut got).unwrap();
    for i in 0..9 {
        assert!(got[i * 4096..(i + 1) * 4096].iter().all(|&x| x == (i + 1) as u8));
    }
    fs.check().unwrap();
}

#[test]
fn full_cluster_beyond_sparse_gap_keeps_gap_zero() {
    let (disk, _log) = CountingDisk::new_formatted(16);
    let mut fs = mount_counting(disk);
    let f = fs.create(ROOT_INO, "gap.bin", NewKind::File, 0o644, 0, 0).unwrap();
    let head = vec![0x12u8; 4096];
    let tail = vec![0x34u8; 4096];
    fs.write(f, 0, &head).unwrap();
    fs.write(f, 4 * 4096, &tail).unwrap();
    let mut got = vec![0xFFu8; 5 * 4096];
    assert_eq!(fs.read(f, 0, &mut got).unwrap(), 5 * 4096);
    assert_eq!(&got[..4096], &head[..]);
    assert!(got[4096..4 * 4096].iter().all(|&x| x == 0), "sparse gap was not zero");
    assert_eq!(&got[4 * 4096..], &tail[..]);
    fs.check().unwrap();
}

#[test]
fn cold_allocation_zero_batch_is_coalesced() {
    let (disk, log) = CountingDisk::new_formatted(16);
    let mut fs = mount_counting(disk);
    let f = fs.create(ROOT_INO, "cold.bin", NewKind::File, 0o644, 0, 0).unwrap();
    let data = vec![0x3Cu8; 16 * 4096];
    log.lock().unwrap().reset();
    fs.write(f, 0, &data).unwrap();
    {
        let l = log.lock().unwrap();
        assert!(l.writes_of_len(64 * 1024) >= 2, "expected 64 KiB zero and data writes: {:?}", l.writes);
    }
    let mut got = vec![0u8; data.len()];
    fs.read(f, 0, &mut got).unwrap();
    assert_eq!(got, data);
    fs.check().unwrap();
}
