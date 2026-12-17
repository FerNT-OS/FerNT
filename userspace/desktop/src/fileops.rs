//! File operations of Files that touch many files: copy trees, pack into a
//! tar archive, unpack tar, zip and 7z archives. Pure archive formats are in
//! `fernt_filekit`; this is the part that talks to the file system.

use fernt_filekit::tar::{self, EntryKind};
use fernt_filekit::{classify, zip, Kind};
use os_std::fs;
use os_std::io::{Read, Write};
use os_std::prelude::*;

/// Archives larger than this are not unpacked from memory (tar, zip).
const ARCHIVE_LIMIT: u64 = 256 << 20;
const CHUNK: usize = 128 * 1024;
/// Largest result of decompressing a .gz or .tar.gz in memory.
const DECOMPRESSED_LIMIT: usize = 256 << 20;

fn join(dir: &str, name: &str) -> String {
    if dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    }
}

fn secs(m: &fs::Metadata) -> u64 {
    m.modified()
        .ok()
        .and_then(|t| t.duration_since(os_std::time::SystemTime::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs())
}

/// Copies a file or folder (symbolic links are skipped). Returns the
/// number of files copied.
pub fn copy_tree(from: &str, to: &str) -> Result<u64, String> {
    let m = fs::symlink_metadata(from).map_err(|e| format!("{from}: {e}"))?;
    if m.is_symlink() {
        return Ok(0);
    }
    if m.is_dir() {
        fs::create_dir(to).map_err(|e| format!("{to}: {e}"))?;
        let mut n = 0;
        for e in fs::read_dir(from).map_err(|e| format!("{from}: {e}"))? {
            let name = String::from(e.file_name());
            n += copy_tree(&join(from, &name), &join(to, &name))?;
        }
        Ok(n)
    } else {
        fs::copy(from, to).map_err(|e| format!("{from}: {e}"))?;
        Ok(1)
    }
}

const PACK_BUF: usize = 64 * 1024;

/// Small buffered writer for tar headers, payloads and padding, so packing
/// many small files does not issue a system call for every piece.
struct PackOut {
    file: fs::File,
    buf: Vec<u8>,
}

impl PackOut {
    fn new(file: fs::File) -> PackOut {
        PackOut { file, buf: Vec::with_capacity(PACK_BUF) }
    }

    fn flush(&mut self) -> Result<(), String> {
        if !self.buf.is_empty() {
            self.file.write_all(&self.buf).map_err(|e| format!("write: {e}"))?;
            self.buf.clear();
        }
        Ok(())
    }

    fn write_all(&mut self, data: &[u8]) -> Result<(), String> {
        if data.len() >= PACK_BUF {
            self.flush()?;
            self.file.write_all(data).map_err(|e| format!("write: {e}"))
        } else {
            if self.buf.len() + data.len() > PACK_BUF {
                self.flush()?;
            }
            self.buf.extend_from_slice(data);
            Ok(())
        }
    }

    fn zeros(&mut self, mut left: usize) -> Result<(), String> {
        const ZERO: [u8; 512] = [0; 512];
        while left > 0 {
            let n = left.min(ZERO.len());
            self.write_all(&ZERO[..n])?;
            left -= n;
        }
        Ok(())
    }

    fn finish(mut self, out: &str) -> Result<(), String> {
        self.flush()?;
        self.file.sync_all().map_err(|e| format!("{out}: {e}"))
    }
}

fn pack_entry(out: &mut PackOut, path: &str, rel: &str, count: &mut usize) -> Result<(), String> {
    let m = fs::symlink_metadata(path).map_err(|e| format!("{path}: {e}"))?;
    if m.is_symlink() {
        return Ok(());
    }
    let mode = m.permissions().mode();
    if m.is_dir() {
        out.write_all(&tar::header(rel, EntryKind::Dir, 0, mode, secs(&m))?)?;
        *count += 1;
        let mut names: Vec<String> =
            fs::read_dir(path).map_err(|e| format!("{path}: {e}"))?.map(|e| String::from(e.file_name())).collect();
        names.sort();
        for n in names {
            pack_entry(out, &join(path, &n), &format!("{rel}/{n}"), count)?;
        }
        return Ok(());
    }
    let size = m.len();
    out.write_all(&tar::header(rel, EntryKind::File, size, mode, secs(&m))?)?;
    let mut f = fs::File::open(path).map_err(|e| format!("{path}: {e}"))?;
    let mut buf = vec![0u8; CHUNK];
    let mut left = size;
    while left > 0 {
        let n = f.read(&mut buf[..(left as usize).min(CHUNK)]).map_err(|e| format!("{path}: {e}"))?;
        if n == 0 {
            // The file shrank while it was packed: keep the archive valid.
            out.zeros(left as usize)?;
            break;
        }
        out.write_all(&buf[..n])?;
        left -= n as u64;
    }
    out.zeros(tar::padding(size))?;
    *count += 1;
    Ok(())
}

/// Packs the entries `names` of folder `dir` into the tar archive `out`.
/// Returns the number of files and folders packed.
pub fn pack(dir: &str, names: &[String], out: &str) -> Result<usize, String> {
    let f = fs::File::create(out).map_err(|e| format!("{out}: {e}"))?;
    let mut out_file = PackOut::new(f);
    let mut count = 0;
    let r = names.iter().try_for_each(|n| pack_entry(&mut out_file, &join(dir, n), n, &mut count));
    let r = r.and_then(|_| out_file.write_all(&tar::END));
    match r {
        Ok(()) => match out_file.finish(out) {
            Ok(()) => Ok(count),
            Err(e) => {
                let _ = fs::remove_file(out);
                Err(e)
            }
        },
        Err(e) => {
            drop(out_file);
            let _ = fs::remove_file(out);
            Err(e)
        }
    }
}

/// Directories already created while extracting one archive: repeated
/// files in the same folder then skip the mkdir/stat syscalls create_dir_all
/// would do for every path component.
struct DirCache {
    known: BTreeSet<String>,
}

impl DirCache {
    fn new(dest: &str) -> DirCache {
        let mut known = BTreeSet::new();
        known.insert(String::from(dest));
        known.insert(String::from("/"));
        DirCache { known }
    }

    fn ensure(&mut self, dir: &str) -> Result<(), String> {
        if dir.is_empty() || self.known.contains(dir) {
            return Ok(());
        }
        fs::create_dir_all(dir).map_err(|e| format!("{dir}: {e}"))?;
        self.known.insert(String::from(dir));
        let mut cur = dir;
        while let Some((parent, _)) = cur.rsplit_once('/') {
            if parent.is_empty() {
                break;
            }
            self.known.insert(String::from(parent));
            cur = parent;
        }
        Ok(())
    }
}

fn write_file(dirs: &mut DirCache, dest: &str, rel: &str, data: &[u8], mode: u32) -> Result<(), String> {
    let target = join(dest, rel);
    if let Some((parent, _)) = target.rsplit_once('/') {
        dirs.ensure(parent)?;
    }
    fs::write(&target, data).map_err(|e| format!("{target}: {e}"))?;
    if mode & 0o111 != 0 {
        let _ = fs::set_permissions(&target, fs::Permissions::from_mode(mode & 0o777));
    }
    Ok(())
}

fn read_limited(path: &str) -> Result<Vec<u8>, String> {
    let mut f = fs::File::open(path).map_err(|e| format!("{path}: {e}"))?;
    let len = f.metadata().map_err(|e| format!("{path}: {e}"))?.len();
    if len > ARCHIVE_LIMIT {
        return Err(format!("{path} is larger than {} MiB: too big to unpack here", ARCHIVE_LIMIT >> 20));
    }
    let mut data = Vec::new();
    let _ = data.try_reserve_exact(len as usize);
    f.read_to_end(&mut data).map_err(|e| format!("{path}: {e}"))?;
    Ok(data)
}

struct SevenSource {
    file: fs::File,
    len: u64,
    pos: u64,
}

impl fernt_7z::Source for SevenSource {
    fn size(&self) -> u64 {
        self.len
    }
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> fernt_7z::Result<usize> {
        use os_std::io::{Seek, SeekFrom};
        if self.pos != offset {
            self.file.seek(SeekFrom::Start(offset)).map_err(|_| fernt_7z::Error::Io)?;
            self.pos = offset;
        }
        let mut done = 0;
        while done < buf.len() {
            let n = self.file.read(&mut buf[done..]).map_err(|_| fernt_7z::Error::Io)?;
            if n == 0 {
                break;
            }
            done += n;
            self.pos += n as u64;
        }
        Ok(done)
    }
}

struct SevenSink {
    dest: String,
    dirs: DirCache,
    file: Option<fs::File>,
    count: usize,
}

impl fernt_7z::Sink for SevenSink {
    fn dir(&mut self, path: &str) -> fernt_7z::Result<()> {
        if !tar::safe_path(path) {
            return Err(fernt_7z::Error::Sink);
        }
        let target = join(&self.dest, path);
        self.dirs.ensure(&target).map_err(|_| fernt_7z::Error::Sink)
    }
    fn file_start(&mut self, path: &str, _size: u64) -> fernt_7z::Result<()> {
        if !tar::safe_path(path) {
            return Err(fernt_7z::Error::Sink);
        }
        let target = join(&self.dest, path);
        if let Some((parent, _)) = target.rsplit_once('/') {
            self.dirs.ensure(parent).map_err(|_| fernt_7z::Error::Sink)?;
        }
        self.file = Some(fs::File::create(&target).map_err(|_| fernt_7z::Error::Sink)?);
        self.count += 1;
        Ok(())
    }
    fn file_data(&mut self, data: &[u8]) -> fernt_7z::Result<()> {
        match &mut self.file {
            Some(f) => f.write_all(data).map_err(|_| fernt_7z::Error::Sink),
            None => Ok(()),
        }
    }
    fn file_end(&mut self) -> fernt_7z::Result<()> {
        self.file = None;
        Ok(())
    }
}

/// Unpacks the archive `path` (tar, zip or 7z) into the new folder `dest`.
/// Returns the number of files written. Entries that would leave `dest`
/// (absolute paths, `..`) stop the extraction.
pub fn extract(path: &str, dest: &str) -> Result<usize, String> {
    let name = path.rsplit('/').next().unwrap_or(path);
    let fernt_filekit::Kind::Archive(kind) = classify(name) else { return Err(format!("{name} is not an archive")) };
    fs::create_dir(dest).map_err(|e| format!("{dest}: {e}"))?;
    let mut dirs = DirCache::new(dest);
    let result = (|| -> Result<usize, String> {
        match kind {
            fernt_filekit::kind::ArchiveKind::Gz => {
                let (data, stored) = fernt_filekit::gzip::decompress(&read_limited(path)?, DECOMPRESSED_LIMIT)?;
                let stem = name.rsplit_once('.').map_or(name, |(s, _)| s);
                let file = stored.filter(|n| tar::safe_path(n)).unwrap_or_else(|| String::from(stem));
                write_file(&mut dirs, dest, &file, &data, 0o644)?;
                Ok(1)
            }
            fernt_filekit::kind::ArchiveKind::Tar | fernt_filekit::kind::ArchiveKind::TarGz => {
                let raw = read_limited(path)?;
                let data = if kind == fernt_filekit::kind::ArchiveKind::TarGz {
                    let data = fernt_filekit::gzip::decompress(&raw, DECOMPRESSED_LIMIT)?.0;
                    // Keep only the decompressed tar while writing files.
                    drop(raw);
                    data
                } else {
                    raw
                };
                let entries = tar::parse(&data)?;
                let mut n = 0;
                for e in &entries {
                    if !tar::safe_path(&e.path) {
                        return Err(format!("{}: unsafe path in the archive", e.path));
                    }
                    match e.kind {
                        EntryKind::Dir => {
                            dirs.ensure(&join(dest, &e.path)).map_err(|er| format!("{}: {er}", e.path))?
                        }
                        EntryKind::File => {
                            write_file(&mut dirs, dest, &e.path, &data[e.data.clone()], e.mode)?;
                            n += 1;
                        }
                    }
                }
                Ok(n)
            }
            fernt_filekit::kind::ArchiveKind::Zip => {
                let data = read_limited(path)?;
                let entries = zip::list(&data)?;
                let mut n = 0;
                for e in &entries {
                    if !tar::safe_path(&e.path) {
                        return Err(format!("{}: unsafe path in the archive", e.path));
                    }
                    if e.is_dir {
                        dirs.ensure(&join(dest, &e.path)).map_err(|er| format!("{}: {er}", e.path))?;
                    } else {
                        write_file(&mut dirs, dest, &e.path, &zip::extract(&data, e)?, 0o644)?;
                        n += 1;
                    }
                }
                Ok(n)
            }
            fernt_filekit::kind::ArchiveKind::SevenZ => {
                let file = fs::File::open(path).map_err(|e| format!("{path}: {e}"))?;
                let len = file.metadata().map_err(|e| format!("{path}: {e}"))?.len();
                let mut src = SevenSource { file, len, pos: 0 };
                let base = fernt_7z::find(&mut src, 8 << 20).map_err(|e| format!("{name}: {e}"))?;
                let mut sink = SevenSink { dest: String::from(dest), dirs: DirCache::new(dest), file: None, count: 0 };
                fernt_7z::extract(src, base, &mut sink).map_err(|e| format!("{name}: {e}"))?;
                Ok(sink.count)
            }
        }
    })();
    if result.is_err() {
        // A half-unpacked folder is worse than none.
        let _ = fs::remove_dir_all(dest);
    }
    result
}

/// True for kinds Files unpacks.
pub fn is_archive(name: &str) -> bool {
    matches!(classify(name), Kind::Archive(_))
}

#[cfg(test)]
mod tests {
    use super::*;
    use fernt_filekit::tar::{self, EntryKind};

    fn scratch(name: &str) -> String {
        let p = format!("/t-fileops-{name}");
        let _ = fs::remove_dir_all(&p);
        p
    }

    fn tar_bytes(items: &[(&str, EntryKind, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (p, k, d) in items {
            out.extend_from_slice(&tar::header(p, *k, d.len() as u64, 0o644, 1_700_000_000).unwrap());
            out.extend_from_slice(d);
            out.extend_from_slice(&vec![0u8; tar::padding(d.len() as u64)]);
        }
        out.extend_from_slice(&tar::END);
        out
    }

    fn gz_bytes(data: &[u8], name: Option<&str>) -> Vec<u8> {
        let mut v = vec![0x1F, 0x8B, 8, if name.is_some() { 8 } else { 0 }, 0, 0, 0, 0, 0, 3];
        if let Some(n) = name {
            v.extend_from_slice(n.as_bytes());
            v.push(0);
        }
        v.extend_from_slice(&miniz_oxide::deflate::compress_to_vec(data, 6));
        v.extend_from_slice(&zip::crc32(data).to_le_bytes());
        v.extend_from_slice(&(data.len() as u32).to_le_bytes());
        v
    }

    fn local_header(name: &str, data: &[u8], method: u16, stored: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(b"PK\x03\x04");
        v.extend_from_slice(&[20, 0, 0, 0]);
        v.extend_from_slice(&method.to_le_bytes());
        v.extend_from_slice(&[0, 0, 0, 0]);
        v.extend_from_slice(&zip::crc32(data).to_le_bytes());
        v.extend_from_slice(&(stored.len() as u32).to_le_bytes());
        v.extend_from_slice(&(data.len() as u32).to_le_bytes());
        v.extend_from_slice(&(name.len() as u16).to_le_bytes());
        v.extend_from_slice(&[0, 0]);
        v.extend_from_slice(name.as_bytes());
        v.extend_from_slice(stored);
        v
    }

    fn zip_bytes(files: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, data, deflate) in files {
            let offset = out.len() as u32;
            let stored = if *deflate { miniz_oxide::deflate::compress_to_vec(data, 6) } else { data.to_vec() };
            let method = if *deflate { 8 } else { 0 };
            out.extend_from_slice(&local_header(name, data, method, &stored));
            central.extend_from_slice(b"PK\x01\x02");
            central.extend_from_slice(&[20, 0, 20, 0, 0, 0]);
            central.extend_from_slice(&method.to_le_bytes());
            central.extend_from_slice(&[0, 0, 0, 0]);
            central.extend_from_slice(&zip::crc32(data).to_le_bytes());
            central.extend_from_slice(&(stored.len() as u32).to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&[0; 12]);
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let dir_off = out.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(b"PK\x05\x06\0\0\0\0");
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&dir_off.to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        out
    }

    fn num(out: &mut Vec<u8>, v: u64) {
        let mut n = 0usize;
        while n < 8 && v >= (1u64 << (7 + 7 * n)) {
            n += 1;
        }
        if n == 8 {
            out.push(0xFF);
            out.extend_from_slice(&v.to_le_bytes());
            return;
        }
        if n == 0 {
            out.push(v as u8);
            return;
        }
        out.push((0xFFu8 << (8 - n)) | (v >> (8 * n)) as u8);
        for i in 0..n {
            out.push((v >> (8 * i)) as u8);
        }
    }

    /// A 7z archive with one Copy-coded folder per file (no network, no
    /// external tools), each folder carrying its own CRC.
    fn sevenz_copy_files(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut packed = Vec::new();
        let mut h = Vec::new();
        h.push(0x01);
        h.push(0x04);
        h.push(0x06);
        num(&mut h, 0);
        num(&mut h, files.len() as u64);
        h.push(0x09);
        for (_, data) in files {
            num(&mut h, data.len() as u64);
            packed.extend_from_slice(data);
        }
        h.push(0x00);
        h.push(0x07);
        h.push(0x0B);
        num(&mut h, files.len() as u64);
        h.push(0x00);
        for _ in files {
            num(&mut h, 1);
            h.push(0x01);
            h.push(0x00);
        }
        h.push(0x0C);
        for (_, data) in files {
            num(&mut h, data.len() as u64);
        }
        h.push(0x0A);
        h.push(0x01);
        for (_, data) in files {
            h.extend_from_slice(&fernt_7z::crc32(data).to_le_bytes());
        }
        h.push(0x00);
        h.push(0x00);
        h.push(0x05);
        num(&mut h, files.len() as u64);
        let mut names = vec![0u8];
        for (name, _) in files {
            for u in name.encode_utf16() {
                names.extend_from_slice(&u.to_le_bytes());
            }
            names.extend_from_slice(&[0, 0]);
        }
        h.push(0x11);
        num(&mut h, names.len() as u64);
        h.extend_from_slice(&names);
        h.push(0x00);
        h.push(0x00);
        let mut archive = Vec::new();
        archive.extend_from_slice(&[b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C, 0, 4]);
        let mut rest = [0u8; 20];
        rest[..8].copy_from_slice(&(packed.len() as u64).to_le_bytes());
        rest[8..16].copy_from_slice(&(h.len() as u64).to_le_bytes());
        rest[16..20].copy_from_slice(&fernt_7z::crc32(&h).to_le_bytes());
        archive.extend_from_slice(&fernt_7z::crc32(&rest).to_le_bytes());
        archive.extend_from_slice(&rest);
        archive.extend_from_slice(&packed);
        archive.extend_from_slice(&h);
        archive
    }

    #[test]
    fn extracts_tar_targz_gz_zip_and_7z() {
        let tar_data = tar_bytes(&[
            ("dir", EntryKind::Dir, b""),
            ("dir/a.txt", EntryKind::File, b"alpha"),
            ("dir/b.txt", EntryKind::File, b"beta beta beta"),
            ("dir/sub/c.txt", EntryKind::File, b"gamma"),
        ]);
        let tar_path = scratch("archive.tar");
        let out_tar = scratch("out-tar");
        fs::write(&tar_path, &tar_data).unwrap();
        assert_eq!(extract(&tar_path, &out_tar).unwrap(), 3);
        assert_eq!(fs::read(format!("{out_tar}/dir/a.txt")).unwrap(), b"alpha");
        assert_eq!(fs::read(format!("{out_tar}/dir/b.txt")).unwrap(), b"beta beta beta");
        assert_eq!(fs::read(format!("{out_tar}/dir/sub/c.txt")).unwrap(), b"gamma");
        assert!(fs::metadata(format!("{out_tar}/dir/sub")).unwrap().is_dir());

        let targz_path = scratch("archive.tar.gz");
        let out_targz = scratch("out-targz");
        fs::write(&targz_path, gz_bytes(&tar_data, None)).unwrap();
        assert_eq!(extract(&targz_path, &out_targz).unwrap(), 3);
        assert_eq!(fs::read(format!("{out_targz}/dir/a.txt")).unwrap(), b"alpha");
        assert_eq!(fs::read(format!("{out_targz}/dir/sub/c.txt")).unwrap(), b"gamma");
        let _ = fs::remove_dir_all(&out_tar);
        let _ = fs::remove_dir_all(&out_targz);
        let _ = fs::remove_file(&tar_path);
        let _ = fs::remove_file(&targz_path);

        let gz_path = scratch("one.gz");
        let out_gz = scratch("out-gz");
        fs::write(&gz_path, gz_bytes(b"gzip payload", Some("nested/renamed.txt"))).unwrap();
        assert_eq!(extract(&gz_path, &out_gz).unwrap(), 1);
        assert_eq!(fs::read(format!("{out_gz}/nested/renamed.txt")).unwrap(), b"gzip payload");
        let _ = fs::remove_dir_all(&out_gz);
        let _ = fs::remove_file(&gz_path);

        let zip_data = zip_bytes(&[
            ("dir/", b"", false),
            ("dir/one.txt", b"one one one", true),
            ("dir/two.txt", b"stored two", false),
            ("dir/sub/three.txt", b"three three three three", true),
        ]);
        let zip_path = scratch("archive.zip");
        let out_zip = scratch("out-zip");
        fs::write(&zip_path, &zip_data).unwrap();
        assert_eq!(extract(&zip_path, &out_zip).unwrap(), 3);
        assert_eq!(fs::read(format!("{out_zip}/dir/one.txt")).unwrap(), b"one one one");
        assert_eq!(fs::read(format!("{out_zip}/dir/two.txt")).unwrap(), b"stored two");
        assert_eq!(fs::read(format!("{out_zip}/dir/sub/three.txt")).unwrap(), b"three three three three");
        let _ = fs::remove_dir_all(&out_zip);
        let _ = fs::remove_file(&zip_path);

        let bad_zip = zip_bytes(&[("../escape.txt", b"no", false)]);
        let bad_path = scratch("bad.zip");
        let bad_out = scratch("out-bad");
        fs::write(&bad_path, &bad_zip).unwrap();
        assert!(extract(&bad_path, &bad_out).is_err());
        assert!(!fs::exists(&bad_out).unwrap(), "failed extraction removes its folder");
        let _ = fs::remove_file(&bad_path);

        let sz = sevenz_copy_files(&[("dir/a.txt", b"seven a"), ("dir/b.txt", b"seven b")]);
        let sz_path = scratch("archive.7z");
        let out_sz = scratch("out-7z");
        fs::write(&sz_path, &sz).unwrap();
        assert_eq!(extract(&sz_path, &out_sz).unwrap(), 2);
        assert_eq!(fs::read(format!("{out_sz}/dir/a.txt")).unwrap(), b"seven a");
        assert_eq!(fs::read(format!("{out_sz}/dir/b.txt")).unwrap(), b"seven b");
        let _ = fs::remove_dir_all(&out_sz);
        let _ = fs::remove_file(&sz_path);
    }

    #[test]
    fn packs_and_unpacks_a_tree() {
        let src = scratch("pack-src");
        fs::create_dir_all(format!("{src}/dir/sub")).unwrap();
        fs::write(format!("{src}/top.txt"), b"top").unwrap();
        fs::write(format!("{src}/dir/a.txt"), b"a").unwrap();
        fs::write(format!("{src}/dir/sub/b.txt"), b"b").unwrap();
        let tar_path = scratch("packed.tar");
        let count = pack(&src, &[String::from("dir"), String::from("top.txt")], &tar_path).unwrap();
        assert_eq!(count, 5);
        let out = scratch("pack-out");
        assert_eq!(extract(&tar_path, &out).unwrap(), 3);
        assert_eq!(fs::read(format!("{out}/top.txt")).unwrap(), b"top");
        assert_eq!(fs::read(format!("{out}/dir/a.txt")).unwrap(), b"a");
        assert_eq!(fs::read(format!("{out}/dir/sub/b.txt")).unwrap(), b"b");
        let _ = fs::remove_dir_all(&out);
        let _ = fs::remove_dir_all(&src);
        let _ = fs::remove_file(&tar_path);
    }
}
