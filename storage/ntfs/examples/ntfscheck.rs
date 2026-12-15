use std::env;
use std::fs::File;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::process::ExitCode;

use fernt_crypto::Sha256;
use fernt_ntfs::{BlockDevice, FsError, MountOptions, Ntfs, Result, ROOT_INO};

struct FileDevice {
    file: File,
    offset: u64,
    sectors: u64,
}

impl FileDevice {
    fn open(path: &str, offset: u64) -> std::io::Result<Self> {
        let file = File::open(path)?;
        let len = file.metadata()?.len();
        if offset >= len || (len - offset) % 512 != 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad image size or offset"));
        }
        Ok(FileDevice { file, offset, sectors: (len - offset) / 512 })
    }
}

impl BlockDevice for FileDevice {
    fn sector_count(&self) -> u64 {
        self.sectors
    }

    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> Result<()> {
        if buf.len() % 512 != 0 || lba.checked_add(buf.len() as u64 / 512).is_none_or(|end| end > self.sectors) {
            return Err(FsError::Io);
        }
        self.file.seek(SeekFrom::Start(self.offset + lba * 512)).map_err(|_| FsError::Io)?;
        self.file.read_exact(buf).map_err(|_| FsError::Io)
    }

    fn write_sectors(&mut self, _lba: u64, _buf: &[u8]) -> Result<()> {
        Err(FsError::ReadOnly)
    }

    fn flush(&mut self) -> Result<()> {
        Ok(())
    }
}

fn lookup_path<D: BlockDevice>(fs: &mut Ntfs<D>, path: &str) -> Result<u64> {
    let mut ino = ROOT_INO;
    for part in path.split('/').filter(|p| !p.is_empty()) {
        ino = fs.lookup(ino, part)?;
    }
    Ok(ino)
}

fn parse_offset(s: &str) -> Result<u64> {
    if let Some(hex) = s.strip_prefix("0x") {
        u64::from_str_radix(hex, 16).map_err(|_| FsError::InvalidInput("bad offset"))
    } else {
        s.parse::<u64>().map_err(|_| FsError::InvalidInput("bad offset"))
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn run(args: &[String]) -> std::result::Result<bool, String> {
    if args.len() < 4 {
        return Err(
            "usage: ntfscheck <image> <byte offset> check|cat <path>|info <path>|readlink <path>|ls <path>".into()
        );
    }
    let image = &args[1];
    let offset = parse_offset(&args[2]).map_err(|e| format!("{e}"))?;
    let device = FileDevice::open(image, offset).map_err(|e| format!("{image}: {e}"))?;
    let mut fs = Ntfs::mount(device, MountOptions { read_only: true, clock: None })
        .map_err(|e| format!("mount {image}: {e}"))?;
    match args[3].as_str() {
        "check" => {
            let dirty = fs.is_dirty().unwrap_or(false);
            match fs.check() {
                Ok(r) => {
                    println!("check=0");
                    println!("dirty={}", if dirty { 1 } else { 0 });
                    println!("label={}", fs.label());
                    println!(
                        "summary=records={} files={} dirs={} clusters used={} free={}",
                        r.mft_records_used, r.files, r.dirs, r.clusters_used, r.clusters_free
                    );
                    Ok(true)
                }
                Err(e) => {
                    println!("check=1");
                    println!("dirty={}", if dirty { 1 } else { 0 });
                    println!("label={}", fs.label());
                    println!("error={e}");
                    Ok(false)
                }
            }
        }
        "cat" => {
            let path = args.get(4).ok_or("missing path")?;
            let ino = lookup_path(&mut fs, path).map_err(|e| format!("{path}: {e}"))?;
            let md = fs.metadata(ino).map_err(|e| format!("{path}: {e}"))?;
            if md.is_dir {
                return Err(format!("{path}: is a directory"));
            }
            let out = std::io::stdout();
            let mut out = BufWriter::new(out.lock());
            let mut at = 0u64;
            let mut buf = vec![0u8; 64 * 1024];
            while at < md.size {
                let want = ((md.size - at) as usize).min(buf.len());
                let n = fs.read(ino, at, &mut buf[..want]).map_err(|e| format!("{path}: {e}"))?;
                if n == 0 {
                    return Err(format!("{path}: unexpected end of file at {at}"));
                }
                out.write_all(&buf[..n]).map_err(|e| e.to_string())?;
                at += n as u64;
            }
            out.flush().map_err(|e| e.to_string())?;
            Ok(true)
        }
        "info" => {
            let path = args.get(4).ok_or("missing path")?;
            let ino = match lookup_path(&mut fs, path) {
                Ok(i) => i,
                Err(FsError::NotFound) => {
                    println!("exists=0");
                    return Ok(true);
                }
                Err(e) => return Err(format!("{path}: {e}")),
            };
            let md = fs.metadata(ino).map_err(|e| format!("{path}: {e}"))?;
            println!("exists=1");
            println!(
                "kind={}",
                if md.is_dir {
                    "dir"
                } else if md.is_symlink {
                    "symlink"
                } else {
                    "file"
                }
            );
            println!("mode={:04o}", md.mode & 0o7777);
            println!("uid={}", md.uid);
            println!("gid={}", md.gid);
            println!("size={}", md.size);
            if md.is_symlink {
                let target = fs.readlink(ino).map_err(|e| format!("{path}: {e}"))?;
                println!("target={target}");
            } else if !md.is_dir {
                let mut h = Sha256::new();
                let mut at = 0u64;
                let mut buf = vec![0u8; 64 * 1024];
                while at < md.size {
                    let want = ((md.size - at) as usize).min(buf.len());
                    let n = fs.read(ino, at, &mut buf[..want]).map_err(|e| format!("{path}: {e}"))?;
                    if n == 0 {
                        return Err(format!("{path}: unexpected end of file at {at}"));
                    }
                    h.update(&buf[..n]);
                    at += n as u64;
                }
                println!("sha256={}", hex(&h.finish()));
            }
            Ok(true)
        }
        "ls" => {
            let path = args.get(4).ok_or("missing path")?;
            let ino = lookup_path(&mut fs, path).map_err(|e| format!("{path}: {e}"))?;
            let entries = fs.read_dir(ino).map_err(|e| format!("{path}: {e}"))?;
            for entry in entries {
                let suffix = if entry.is_dir { "/" } else { "" };
                println!("{}{suffix}", entry.name);
            }
            Ok(true)
        }
        "readlink" => {
            let path = args.get(4).ok_or("missing path")?;
            let ino = lookup_path(&mut fs, path).map_err(|e| format!("{path}: {e}"))?;
            let target = fs.readlink(ino).map_err(|e| format!("{path}: {e}"))?;
            println!("{target}");
            Ok(true)
        }
        other => Err(format!("unknown command: {other}")),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    match run(&args) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("ntfscheck: {e}");
            ExitCode::FAILURE
        }
    }
}
