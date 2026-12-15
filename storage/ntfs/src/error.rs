use alloc::string::String;
use alloc::vec::Vec;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsError {
    Io,
    NotFound,
    AlreadyExists,
    NotADirectory,
    IsADirectory,
    DirectoryNotEmpty,
    InvalidName,
    NoSpace,
    Busy,
    ReadOnly,
    Corrupt(&'static str),
    Unsupported(&'static str),
    InvalidInput(&'static str),
    InvalidUtf16,
}

pub type Result<T> = core::result::Result<T, FsError>;

pub trait BlockDevice {
    fn sector_count(&self) -> u64;
    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> Result<()>;
    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> Result<()>;
    fn flush(&mut self) -> Result<()>;
}

impl BlockDevice for Vec<u8> {
    fn sector_count(&self) -> u64 {
        (self.len() / 512) as u64
    }

    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> Result<()> {
        let off = (lba as usize).checked_mul(512).ok_or(FsError::Io)?;
        let end = off.checked_add(buf.len()).ok_or(FsError::Io)?;
        if end > self.len() || buf.len() % 512 != 0 {
            return Err(FsError::Io);
        }
        buf.copy_from_slice(&self[off..end]);
        Ok(())
    }

    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> Result<()> {
        let off = (lba as usize).checked_mul(512).ok_or(FsError::Io)?;
        let end = off.checked_add(buf.len()).ok_or(FsError::Io)?;
        if end > self.len() || buf.len() % 512 != 0 {
            return Err(FsError::Io);
        }
        self[off..end].copy_from_slice(buf);
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        Ok(())
    }
}

impl core::fmt::Display for FsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            FsError::Io => f.write_str("I/O error"),
            FsError::NotFound => f.write_str("not found"),
            FsError::AlreadyExists => f.write_str("already exists"),
            FsError::NotADirectory => f.write_str("not a directory"),
            FsError::IsADirectory => f.write_str("is a directory"),
            FsError::DirectoryNotEmpty => f.write_str("directory not empty"),
            FsError::InvalidName => f.write_str("invalid name"),
            FsError::NoSpace => f.write_str("no space left on device"),
            FsError::Busy => f.write_str("resource busy"),
            FsError::ReadOnly => f.write_str("read-only file system"),
            FsError::Corrupt(what) => {
                f.write_str("corrupt NTFS: ")?;
                f.write_str(what)
            }
            FsError::Unsupported(what) => {
                f.write_str("unsupported NTFS feature: ")?;
                f.write_str(what)
            }
            FsError::InvalidInput(what) => f.write_str(what),
            FsError::InvalidUtf16 => f.write_str("invalid UTF-16"),
        }
    }
}

pub fn name_to_string(name: &str) -> String {
    name.into()
}
