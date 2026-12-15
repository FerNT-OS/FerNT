//! VFS adapter for the native NTFS driver (`fernt-ntfs`): one sleeping
//! mutex per volume. MFT attributes and the `fernt.meta` stream hold the
//! Windows and POSIX file metadata.

use super::{Filesystem, Result};
use crate::block::{BlockDev, Disk};
use crate::sync::KMutex;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use fernt_abi::*;
use fernt_ntfs::{FsError, Metadata, MountOptions, NewKind, Ntfs};
use fernt_vfs::{Cred, DirEntry, FsUsage, NewNode};

pub fn errno(e: FsError) -> Errno {
    match e {
        FsError::Io => Errno::Io,
        FsError::NotFound => Errno::NotFound,
        FsError::AlreadyExists => Errno::AlreadyExists,
        FsError::NotADirectory => Errno::NotADirectory,
        FsError::IsADirectory => Errno::IsADirectory,
        FsError::DirectoryNotEmpty => Errno::DirectoryNotEmpty,
        FsError::InvalidName | FsError::InvalidInput(_) | FsError::InvalidUtf16 => Errno::InvalidArgument,
        FsError::NoSpace => Errno::NoSpace,
        FsError::Busy => Errno::Busy,
        FsError::ReadOnly => Errno::ReadOnly,
        FsError::Corrupt(what) => {
            crate::kprintln!("ntfs: corrupt: {what}");
            Errno::Io
        }
        FsError::Unsupported(_) => Errno::Unsupported,
    }
}

fn clock() -> i64 {
    crate::time::now_ns()
}

fn kind_of(md: &Metadata) -> u32 {
    if md.is_dir {
        KIND_DIR
    } else if md.is_symlink {
        KIND_SYMLINK
    } else {
        KIND_FILE
    }
}

pub struct NtfsVolume {
    fs: KMutex<Ntfs<Disk>>,
    device: String,
    label: String,
    read_only: bool,
}

impl NtfsVolume {
    pub fn mount(disk: Arc<dyn BlockDev>, read_only: bool) -> Result<NtfsVolume> {
        let device = disk.name().to_string();
        let read_only = read_only || disk.read_only();
        let fs = Ntfs::mount(Disk(disk), MountOptions { read_only, clock: Some(clock) }).map_err(|e| {
            crate::kprintln!("ntfs {device}: {e}");
            errno(e)
        })?;
        if fs.was_dirty() {
            crate::kprintln!("ntfs {device}: volume was not cleanly unmounted (dirty bit set)");
        }
        let label = fs.label().to_string();
        Ok(NtfsVolume { fs: KMutex::new(fs), device, label, read_only })
    }

    fn writable(&self) -> Result<()> {
        if self.read_only {
            Err(Errno::ReadOnly)
        } else {
            Ok(())
        }
    }
}

impl Filesystem for NtfsVolume {
    fn fs_type(&self) -> &'static str {
        "ntfs"
    }

    fn root(&self) -> u64 {
        fernt_ntfs::ROOT_INO
    }

    fn label(&self) -> String {
        self.label.clone()
    }

    fn lookup(&self, dir: u64, name: &str) -> Result<u64> {
        self.fs.lock().lookup(dir, name).map_err(errno)
    }

    fn lookup_case_insensitive(&self, dir: u64, name: &str) -> Result<(u64, String)> {
        self.fs.lock().lookup_case_insensitive(dir, name).map_err(errno)
    }

    fn stat(&self, ino: u64) -> Result<FileStat> {
        let md = self.fs.lock().metadata(ino).map_err(errno)?;
        Ok(FileStat {
            size: md.size,
            ino,
            blocks: md.allocated_size.div_ceil(512),
            atime_ns: md.atime_ns,
            mtime_ns: md.mtime_ns,
            ctime_ns: md.ctime_ns,
            kind: kind_of(&md),
            mode: md.mode as u32,
            uid: md.uid,
            gid: md.gid,
            nlink: md.nlink as u32,
            attributes: fernt_ntfs::windows_attributes(md.file_attributes, md.is_dir),
            ..Default::default()
        })
    }

    fn read_dir(&self, dir: u64) -> Result<Vec<DirEntry>> {
        let list = self.fs.lock().read_dir(dir).map_err(errno)?;
        Ok(list
            .into_iter()
            .map(|e| DirEntry {
                name: e.name,
                ino: e.ino,
                kind: if e.is_dir {
                    KIND_DIR
                } else if e.is_symlink {
                    KIND_SYMLINK
                } else {
                    KIND_FILE
                },
            })
            .collect())
    }

    fn readlink(&self, ino: u64) -> Result<String> {
        self.fs.lock().readlink(ino).map_err(errno)
    }

    fn read(&self, ino: u64, offset: u64, buf: &mut [u8]) -> Result<usize> {
        self.fs.lock().read(ino, offset, buf).map_err(errno)
    }

    fn write(&self, ino: u64, offset: u64, data: &[u8]) -> Result<usize> {
        self.writable()?;
        self.fs.lock().write(ino, offset, data).map_err(errno)
    }

    fn truncate(&self, ino: u64, size: u64) -> Result<()> {
        self.writable()?;
        self.fs.lock().truncate(ino, size).map_err(errno)
    }

    fn create(&self, dir: u64, name: &str, what: NewNode<'_>, mode: u32, cred: &Cred) -> Result<u64> {
        self.writable()?;
        let kind = match what {
            NewNode::File => NewKind::File,
            NewNode::Dir => NewKind::Dir,
            NewNode::Symlink(t) => NewKind::Symlink(t),
        };
        self.fs.lock().create(dir, name, kind, mode as u16, cred.uid, cred.gid).map_err(errno)
    }

    fn unlink(&self, dir: u64, name: &str) -> Result<()> {
        self.writable()?;
        self.fs.lock().unlink(dir, name).map_err(errno)
    }

    fn rmdir(&self, dir: u64, name: &str) -> Result<()> {
        self.writable()?;
        self.fs.lock().rmdir(dir, name).map_err(errno)
    }

    fn rename(&self, sdir: u64, sname: &str, ddir: u64, dname: &str) -> Result<()> {
        self.writable()?;
        self.fs.lock().rename(sdir, sname, ddir, dname).map_err(errno)
    }

    fn link(&self, dir: u64, name: &str, target: u64) -> Result<()> {
        self.writable()?;
        self.fs.lock().link(dir, name, target).map_err(errno)
    }

    fn set_mode(&self, ino: u64, mode: u32) -> Result<()> {
        self.writable()?;
        self.fs.lock().set_mode(ino, mode as u16).map_err(errno)
    }

    fn set_times(&self, ino: u64, atime_ns: Option<i64>, mtime_ns: Option<i64>) -> Result<()> {
        self.writable()?;
        self.fs.lock().set_times(ino, atime_ns, mtime_ns).map_err(errno)
    }

    fn set_attributes(&self, ino: u64, attrs: u32) -> Result<()> {
        self.writable()?;
        self.fs.lock().set_attributes(ino, attrs).map_err(errno)
    }

    fn open(&self, ino: u64) -> Result<()> {
        self.fs.lock().open(ino).map_err(errno)
    }

    fn release(&self, ino: u64) {
        if let Err(e) = self.fs.lock().release(ino) {
            crate::kprintln!("ntfs {}: releasing inode {ino}: {e}", self.device);
        }
    }

    fn sync(&self) -> Result<()> {
        if self.read_only {
            return Ok(());
        }
        self.fs.lock().sync().map_err(errno)
    }

    fn unmount(&self) -> Result<()> {
        if self.read_only {
            return Ok(());
        }
        self.fs.lock().unmount().map_err(errno)
    }

    fn usage(&self) -> FsUsage {
        let mut fs = self.fs.lock();
        let (total_bytes, free_bytes) = fs.usage().unwrap_or((0, 0));
        let block_size = fernt_ntfs::CLUSTER_SIZE as u64;
        FsUsage {
            block_size,
            total_blocks: total_bytes / block_size,
            free_blocks: free_bytes / block_size,
            total_inodes: 0,
            free_inodes: 0,
        }
    }

    fn fsck(&self) -> Option<core::result::Result<String, String>> {
        Some(self.fs.lock().check().map_err(|e| alloc::format!("{e}")).map(|r| {
            alloc::format!(
                "records={} files={} dirs={} clusters used={} free={}",
                r.mft_records_used,
                r.files,
                r.dirs,
                r.clusters_used,
                r.clusters_free
            )
        }))
    }

    fn backing_device(&self) -> Option<String> {
        Some(self.device.clone())
    }
}
