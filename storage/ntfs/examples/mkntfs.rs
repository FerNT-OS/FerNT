use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use fernt_ntfs::{FormatOptions, MountOptions, NewKind, Ntfs, ROOT_INO};

fn now_ns() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as i64).unwrap_or(0)
}

#[cfg(unix)]
fn meta_info(md: &fs::Metadata) -> (u16, u32, u32) {
    use std::os::unix::fs::MetadataExt;
    ((md.mode() & 0o7777) as u16, md.uid(), md.gid())
}

#[cfg(not(unix))]
fn meta_info(_md: &fs::Metadata) -> (u16, u32, u32) {
    (0o644, 0, 0)
}

fn ensure_dir(fs: &mut Ntfs<Vec<u8>>, parent: u64, name: &str, mode: u16) -> Result<u64, String> {
    if let Ok((ino, _)) = fs.lookup_case_insensitive(parent, name) {
        return Ok(ino);
    }
    fs.create(parent, name, NewKind::Dir, mode, 0, 0).map_err(|e| format!("create dir {name}: {e}"))
}

fn ensure_link(fs: &mut Ntfs<Vec<u8>>, parent: u64, name: &str, target: &str) -> Result<(), String> {
    if fs.lookup_case_insensitive(parent, name).is_ok() {
        return Ok(());
    }
    fs.create(parent, name, NewKind::Symlink(target), 0o777, 0, 0)
        .map(|_| ())
        .map_err(|e| format!("create link {name} -> {target}: {e}"))
}

fn copy_dir(fs: &mut Ntfs<Vec<u8>>, parent_ino: u64, src: &Path) -> Result<(), String> {
    let entries = fs::read_dir(src).map_err(|e| format!("read_dir {}: {e}", src.display()))?;
    let mut names: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
    names.sort();
    for path in names {
        let name_os = path.file_name().ok_or_else(|| format!("invalid path {}", path.display()))?;
        let name = name_os.to_str().ok_or_else(|| format!("non-UTF-8 name {}", path.display()))?;
        let md = fs::symlink_metadata(&path).map_err(|e| format!("stat {}: {e}", path.display()))?;
        let (mut mode, uid, gid) = meta_info(&md);
        if md.file_type().is_symlink() {
            let target = fs::read_link(&path).map_err(|e| format!("readlink {}: {e}", path.display()))?;
            let target_str = target.to_str().ok_or_else(|| format!("non-UTF-8 link {}", path.display()))?;
            fs.create(parent_ino, name, NewKind::Symlink(target_str), 0o777, uid, gid)
                .map_err(|e| format!("create symlink {name}: {e}"))?;
        } else if md.is_dir() {
            if mode == 0 {
                mode = 0o755;
            }
            let ino = fs
                .create(parent_ino, name, NewKind::Dir, mode, uid, gid)
                .map_err(|e| format!("create dir {name}: {e}"))?;
            copy_dir(fs, ino, &path)?;
        } else {
            if mode == 0 {
                mode = 0o644;
            }
            let ino = fs
                .create(parent_ino, name, NewKind::File, mode, uid, gid)
                .map_err(|e| format!("create file {name}: {e}"))?;
            let mut f = fs::File::open(&path).map_err(|e| format!("open {}: {e}", path.display()))?;
            let total = f.metadata().map_err(|e| format!("stat {}: {e}", path.display()))?.len();
            let mut buf = vec![0u8; 1024 * 1024];
            let mut at = 0u64;
            while at < total {
                let want = (total - at).min(buf.len() as u64) as usize;
                let n = f.read(&mut buf[..want]).map_err(|e| format!("read {}: {e}", path.display()))?;
                if n == 0 {
                    return Err(format!("{name}: unexpected end of file at {at}"));
                }
                if buf[..n].iter().any(|&b| b != 0) {
                    fs.write(ino, at, &buf[..n]).map_err(|e| format!("write {name}: {e}"))?;
                }
                at += n as u64;
            }
            if total != 0 {
                fs.truncate(ino, total).map_err(|e| format!("size {name}: {e}"))?;
            }
        }
    }
    Ok(())
}

fn read_u8<R: Read>(r: &mut R) -> Result<u8, String> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b).map_err(|e| format!("archive read: {e}"))?;
    Ok(b[0])
}

fn read_u16<R: Read>(r: &mut R) -> Result<u16, String> {
    let mut b = [0u8; 2];
    r.read_exact(&mut b).map_err(|e| format!("archive read: {e}"))?;
    Ok(u16::from_le_bytes(b))
}

fn read_u32<R: Read>(r: &mut R) -> Result<u32, String> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b).map_err(|e| format!("archive read: {e}"))?;
    Ok(u32::from_le_bytes(b))
}

fn read_u64<R: Read>(r: &mut R) -> Result<u64, String> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b).map_err(|e| format!("archive read: {e}"))?;
    Ok(u64::from_le_bytes(b))
}

fn copy_archive(fs: &mut Ntfs<Vec<u8>>, path: &Path) -> Result<(), String> {
    let file = fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut r = BufReader::new(file);
    let mut magic = [0u8; 8];
    r.read_exact(&mut magic).map_err(|e| format!("archive header: {e}"))?;
    if &magic != b"FNTARC1\n" {
        return Err(format!("{}: not a FerNT rootfs archive", path.display()));
    }
    let count = read_u64(&mut r)?;
    let mut dirs: BTreeMap<String, u64> = BTreeMap::new();
    dirs.insert(String::new(), ROOT_INO);
    for _ in 0..count {
        let kind = read_u8(&mut r)?;
        let mode = read_u16(&mut r)?;
        let uid = read_u32(&mut r)?;
        let gid = read_u32(&mut r)?;
        let size = read_u64(&mut r)?;
        let path_len = read_u32(&mut r)? as usize;
        let target_len = read_u32(&mut r)? as usize;
        let mut pbytes = vec![0u8; path_len];
        r.read_exact(&mut pbytes).map_err(|e| format!("archive path: {e}"))?;
        let mut tbytes = vec![0u8; target_len];
        r.read_exact(&mut tbytes).map_err(|e| format!("archive target: {e}"))?;
        let rel = String::from_utf8(pbytes).map_err(|_| "archive path is not UTF-8".to_string())?;
        let target = String::from_utf8(tbytes).map_err(|_| "archive target is not UTF-8".to_string())?;
        let (parent_path, name) = match rel.rsplit_once('/') {
            Some((p, n)) => (p, n),
            None => ("", rel.as_str()),
        };
        let parent = *dirs
            .get(parent_path)
            .ok_or_else(|| format!("archive entry {rel}: parent {parent_path} not created yet"))?;
        match kind {
            0 => {
                let ino = fs
                    .create(parent, name, NewKind::Dir, mode, uid, gid)
                    .map_err(|e| format!("create dir {rel}: {e}"))?;
                dirs.insert(rel, ino);
            }
            1 => {
                let ino = fs
                    .create(parent, name, NewKind::File, mode, uid, gid)
                    .map_err(|e| format!("create file {rel}: {e}"))?;
                let mut written_end = 0u64;
                // The archive writer emits a chunk stream only for non-empty
                // files: an empty file has no terminator to read.
                if size != 0 {
                    loop {
                        let offset = read_u64(&mut r)?;
                        let len = read_u32(&mut r)? as usize;
                        if len == 0 {
                            break;
                        }
                        let mut buf = vec![0u8; len];
                        r.read_exact(&mut buf).map_err(|e| format!("archive data {rel}: {e}"))?;
                        if offset.checked_add(len as u64).is_none_or(|end| end > size) {
                            return Err(format!("{rel}: chunk outside file size {size}"));
                        }
                        let mut done = 0;
                        while done < len {
                            let n = fs
                                .write(ino, offset + done as u64, &buf[done..])
                                .map_err(|e| format!("write {rel}: {e}"))?;
                            if n == 0 {
                                return Err(format!("{rel}: short write"));
                            }
                            done += n;
                        }
                        written_end = written_end.max(offset + len as u64);
                    }
                    if written_end > size {
                        return Err(format!("{rel}: data beyond file size {size}"));
                    }
                    fs.truncate(ino, size).map_err(|e| format!("size {rel}: {e}"))?;
                }
            }
            2 => {
                fs.create(parent, name, NewKind::Symlink(&target), mode, uid, gid)
                    .map_err(|e| format!("create symlink {rel}: {e}"))?;
            }
            other => return Err(format!("archive entry {rel}: unknown kind {other}")),
        }
    }
    Ok(())
}

fn ensure_compat_layout(fs: &mut Ntfs<Vec<u8>>) -> Result<(), String> {
    let root = ROOT_INO;
    ensure_dir(fs, root, "FerNT", 0o755)?;
    ensure_dir(fs, root, "Program Files", 0o755)?;
    ensure_dir(fs, root, "ProgramData", 0o755)?;
    let users = ensure_dir(fs, root, "Users", 0o755)?;
    ensure_link(fs, users, "All Users", "/ProgramData")?;
    if let Ok((home, _)) = fs.lookup_case_insensitive(root, "home") {
        if fs.lookup_case_insensitive(home, "user").is_ok() {
            ensure_link(fs, users, "user", "/home/user")?;
        }
    }
    ensure_link(fs, root, "Documents and Settings", "/Users")?;
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 4 {
        eprintln!("usage: mkntfs <image> <size-MiB> <label> [source-dir-or-archive]");
        std::process::exit(2);
    }
    let image_path = &args[1];
    let size_mib: u64 = args[2].parse().expect("size MiB");
    let label = &args[3];
    let source = args.get(4).map(PathBuf::from);
    let size_bytes = size_mib * 1024 * 1024;
    let mut image = vec![0u8; size_bytes as usize];
    let serial = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(1);
    let opts = FormatOptions { label, serial, time_ns: now_ns() };
    let formatted = fernt_ntfs::format(&mut image, &opts).expect("format NTFS image");
    println!("formatted {} MiB NTFS, {} clusters, {} MFT records", size_mib, formatted.clusters, formatted.mft_records);
    let mut fs = Ntfs::mount(image, MountOptions { read_only: false, clock: Some(now_ns) }).expect("mount NTFS image");
    if let Some(src) = source {
        if src.is_dir() {
            copy_dir(&mut fs, ROOT_INO, &src).expect("copy source tree");
        } else if src.is_file() {
            copy_archive(&mut fs, &src).expect("copy source archive");
        } else {
            eprintln!("source is neither a directory nor an archive: {}", src.display());
            std::process::exit(1);
        }
    }
    ensure_compat_layout(&mut fs).expect("compatibility layout");
    let report = fs.check().expect("check NTFS image");
    println!(
        "check: records={} files={} dirs={} clusters used={} free={}",
        report.mft_records_used, report.files, report.dirs, report.clusters_used, report.clusters_free
    );
    fs.unmount().expect("unmount NTFS image");
    let image = fs.into_disk();
    let _ = fs::write(image_path, &image);
    println!("wrote {}", image_path);
}
