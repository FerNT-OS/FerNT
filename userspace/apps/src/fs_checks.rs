//! File system checks run by `init`: FerNT Std `fs` through the system
//! calls into the kernel VFS and every mounted file system.
//!
//! Files left for the host to verify after QEMU exits:
//! * `/boot/fernt-out/*` on the FAT32 EFI partition (read with mtools);
//! * `/fernt-out/*` on the NTFS root, when the root is writable
//!   (read back with the native ntfscheck tool).

use super::{worker, Tests};
use os_std::error::ErrorKind;
use os_std::fs::{self, File, OpenOptions};
use os_std::io::SeekFrom;
use os_std::os::raw::{self, Errno};
use os_std::prelude::*;
use os_std::{env, os, thread};

pub const OUT_TEXT: &str = "Written by FerNT init through os_std::fs.\n";
pub const OUT_BIN_LEN: usize = 200_000;

pub fn out_byte(i: usize) -> u8 {
    (i * 31 + 5) as u8
}

fn kind_of<T>(r: os_std::error::Result<T>) -> Option<ErrorKind> {
    r.err().map(|e| e.kind())
}

fn fstype(path: &str) -> String {
    match os::statfs(path) {
        Ok(s) => {
            let end = s.fstype.iter().position(|&b| b == 0).unwrap_or(16);
            String::from_utf8_lossy(&s.fstype[..end]).into_owned()
        }
        Err(e) => format!("error: {e}"),
    }
}

fn fresh_dir(p: &str) -> bool {
    match fs::remove_dir_all(p) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => println!("removing {p}: {e}"),
    }
    fs::create_dir(p).is_ok()
}

pub fn run(t: &mut Tests) {
    t.check("fs: mounted tree (/, /boot, /tmp, /run, /dev)", || {
        let table: Vec<(&str, String)> =
            ["/", "/Boot", "/Temp", "/ProgramData/FerNT/Run", "/Device"].iter().map(|p| (*p, fstype(p))).collect();
        println!("mounts: {table:?}");
        table[0].1 == "ntfs"
            && table[1].1 == "fat32"
            && table[2].1 == "tmpfs"
            && table[3].1 == "tmpfs"
            && table[4].1 == "devfs"
    });
    t.check("fs: NTFS root: seeded files, owners, links, sparse", || {
        let pattern: Vec<u8> = (0..300_000usize).map(|i| ((i * 11 + 3) % 253) as u8).collect();
        let hello =
            fs::read_to_string("/fernt-seed/hello.txt").as_deref() == Ok("Hello from the FerNT root file system!\n");
        let bin = fs::read("/fernt-seed/pattern.bin").is_ok_and(|b| b == pattern);
        let link = fs::read_link("/fernt-seed/link").is_ok_and(|p| p == "hello.txt")
            && fs::read_to_string("/fernt-seed/link").is_ok_and(|s| s.starts_with("Hello"));
        let sparse = File::open("/fernt-seed/sparse.bin").is_ok_and(|mut f| {
            let mut end = [0u8; 3];
            let mut hole = [1u8; 64];
            f.metadata().is_ok_and(|m| m.len() == (5 << 30) + 3 && m.blocks() < 64)
                && f.seek(SeekFrom::Start(3 << 30)).is_ok()
                && f.read_exact(&mut hole).is_ok()
                && hole == [0; 64]
                && f.seek(SeekFrom::End(-3)).is_ok()
                && f.read_exact(&mut end).is_ok()
                && &end == b"end"
        });
        let owners = fs::metadata("/fernt-seed/secret").is_ok_and(|m| m.uid() == 0 && m.permissions().mode() == 0o600)
            && fs::metadata("/Users/user").is_ok_and(|m| m.uid() == 1000 && m.is_dir())
            && fs::metadata("/Temp").is_ok_and(|m| m.permissions().mode() == 0o1777);
        let programs =
            fs::metadata("/FerNT/System32/init").is_ok_and(|m| m.is_file() && m.permissions().mode() == 0o755);
        hello && bin && link && sparse && owners && programs
    });
    t.check("fs: NTFS root: write, rename, links, chmod; files for the host", || {
        if !fresh_dir("/fernt-out") {
            return false;
        }
        let data: Vec<u8> = (0..OUT_BIN_LEN).map(out_byte).collect();
        let bin = File::create("/fernt-out/pattern.bin")
            .is_ok_and(|mut f| data.chunks(7_000).all(|c| f.write_all(c).is_ok()) && f.sync_all().is_ok());
        let tree = fs::create_dir_all("/fernt-out/a/b/c").is_ok()
            && fs::write("/fernt-out/a/b/c/deep.txt", "deep\n").is_ok()
            && fs::rename("/fernt-out/a/b", "/fernt-out/moved").is_ok()
            && fs::symlink("moved/c/deep.txt", "/fernt-out/deep-link").is_ok()
            && fs::read_to_string("/fernt-out/deep-link").as_deref() == Ok("deep\n");
        let perm = fs::write("/fernt-out/private.txt", "640\n").is_ok()
            && fs::set_permissions("/fernt-out/private.txt", fs::Permissions::from_mode(0o640)).is_ok();
        let gone = fs::write("/fernt-out/temp.txt", "x").is_ok() && fs::remove_file("/fernt-out/temp.txt").is_ok();
        let child = matches!(worker(&["fs-write", "/fernt-out/from-worker.txt"]).status(), Ok(s) if s.success());
        let text = File::create("/fernt-out/hello-from-fernt.txt")
            .is_ok_and(|mut f| f.write_all(OUT_TEXT.as_bytes()).is_ok() && f.sync_all().is_ok());
        let back = fs::read("/fernt-out/pattern.bin").is_ok_and(|b| b == data);
        bin && tree && perm && gone && child && text && back
    });
    t.check("fs: the specification example on /tmp", || {
        fresh_dir("/Temp/example")
            && fs::write("/Temp/example/hello.txt", b"Hello FerNT!").is_ok()
            && fs::read("/Temp/example/hello.txt").is_ok_and(|d| d == b"Hello FerNT!")
            && fs::remove_dir_all("/Temp/example").is_ok()
    });
    t.check("fs: 200 KB file, seek and partial reads (tmpfs)", || {
        let data: Vec<u8> = (0..OUT_BIN_LEN).map(out_byte).collect();
        let written = File::create("/Temp/pattern.bin")
            .is_ok_and(|mut f| data.chunks(7_000).all(|c| f.write_all(c).is_ok()) && f.sync_all().is_ok());
        let Ok(mut f) = File::open("/Temp/pattern.bin") else { return false };
        let mut mid = [0u8; 1000];
        let seeked = f.seek(SeekFrom::Start(123_457)).ok() == Some(123_457)
            && f.read_exact(&mut mid).is_ok()
            && mid[..] == data[123_457..124_457]
            && f.seek(SeekFrom::Current(-1000)).ok() == Some(123_457)
            && f.seek(SeekFrom::End(-10)).ok() == Some(OUT_BIN_LEN as u64 - 10);
        let mut tail = Vec::new();
        let tail_ok = f.read_to_end(&mut tail).ok() == Some(10) && tail[..] == data[OUT_BIN_LEN - 10..];
        drop(f);
        written && seeked && tail_ok && fs::remove_file("/Temp/pattern.bin").is_ok()
    });
    t.check("fs: append, set_len and create_new", || {
        let p = "/Temp/log.txt";
        let _ = fs::remove_file(p);
        let created = File::create_new(p).is_ok_and(|mut f| f.write_all(b"one\n").is_ok());
        let appended = OpenOptions::new().append(true).open(p).is_ok_and(|mut f| {
            f.write_all(b"two\n").is_ok() && f.seek(SeekFrom::Start(0)).is_ok() && f.write_all(b"three\n").is_ok()
        });
        let text_ok = fs::read_to_string(p).as_deref() == Ok("one\ntwo\nthree\n");
        let grown = OpenOptions::new().read(true).write(true).open(p).is_ok_and(|f| {
            f.set_len(3).is_ok() && f.set_len(5000).is_ok() && f.metadata().is_ok_and(|m| m.len() == 5000)
        });
        let back = fs::read(p).unwrap_or_default();
        let zero_filled = back.len() == 5000 && &back[..3] == b"one" && back[3..].iter().all(|&b| b == 0);
        let dup = kind_of(File::create_new(p)) == Some(ErrorKind::AlreadyExists);
        created && appended && text_ok && grown && zero_filled && dup && fs::remove_file(p).is_ok()
    });
    t.check("fs: directories, rename and recursive removal", || {
        let made = fs::create_dir_all("/Temp/tree/a/b/c").is_ok()
            && fs::write("/Temp/tree/a/one.txt", "1").is_ok()
            && fs::write("/Temp/tree/a/b/A Longer Name.txt", "22").is_ok();
        let renamed = fs::rename("/Temp/tree/a/one.txt", "/Temp/tree/a/b/c/uno.txt").is_ok()
            && fs::rename("/Temp/tree/a/b", "/Temp/tree/moved").is_ok();
        let layout = !fs::exists("/Temp/tree/a/b").unwrap_or(true)
            && fs::read_to_string("/Temp/tree/moved/c/uno.txt").as_deref() == Ok("1")
            && fs::metadata("/Temp/tree/moved/A Longer Name.txt").is_ok_and(|m| m.len() == 2);
        let not_empty = kind_of(fs::remove_dir("/Temp/tree")) == Some(ErrorKind::DirectoryNotEmpty);
        let into_itself = fs::rename("/Temp/tree", "/Temp/tree/moved/inside").is_err();
        let cross = kind_of(fs::rename("/Temp/tree/moved/c/uno.txt", "/ProgramData/FerNT/Run/uno.txt"))
            == Some(ErrorKind::CrossesDevices);
        let removed = fs::remove_dir_all("/Temp/tree").is_ok() && !fs::exists("/Temp/tree").unwrap_or(true);
        made && renamed && layout && not_empty && into_itself && cross && removed
    });
    t.check("fs: errors map to the right kinds", || {
        kind_of(File::open("/Temp/missing.txt")) == Some(ErrorKind::NotFound)
            && kind_of(File::open("/no-dir/x.txt")) == Some(ErrorKind::NotFound)
            && kind_of(File::create("/Temp")) == Some(ErrorKind::IsADirectory)
            && kind_of(fs::read_dir("/Device/null")) == Some(ErrorKind::NotADirectory)
            && kind_of(fs::create_dir("/Temp")) == Some(ErrorKind::AlreadyExists)
            && kind_of(fs::remove_dir("/Temp")) == Some(ErrorKind::ResourceBusy)
            && kind_of(fs::remove_file("/ProgramData/FerNT/Run")) == Some(ErrorKind::ResourceBusy)
            && kind_of(fs::read("")) == Some(ErrorKind::InvalidInput)
            && kind_of(fs::write(format!("/Temp/{}", "n".repeat(300)), "x")) == Some(ErrorKind::InvalidInput)
    });
    t.check("fs: symbolic links, metadata and times", || {
        if !fresh_dir("/Temp/links") {
            return false;
        }
        let made = fs::write("/Temp/links/target.txt", "T!").is_ok()
            && fs::symlink("target.txt", "/Temp/links/rel").is_ok()
            && fs::symlink("/Device/zero", "/Temp/links/zero").is_ok()
            && fs::symlink("loop", "/Temp/links/loop").is_ok();
        let follow = fs::metadata("/Temp/links/rel").is_ok_and(|m| m.is_file() && m.len() == 2);
        let lmeta = fs::symlink_metadata("/Temp/links/rel").is_ok_and(|m| m.is_symlink());
        let target = fs::read_link("/Temp/links/rel").is_ok_and(|p| p == "target.txt");
        let dev = fs::metadata("/Temp/links/zero").is_ok_and(|m| m.file_type().is_char_device());
        let looped = kind_of(fs::metadata("/Temp/links/loop")) == Some(ErrorKind::FilesystemLoop);
        let listed = fs::read_dir("/Temp/links").is_ok_and(|d| d.filter(|e| e.file_type().is_symlink()).count() == 3);
        let m = fs::metadata("/Temp/links/target.txt");
        let times = m.is_ok_and(|m| {
            m.modified()
                .ok()
                .and_then(|t| t.duration_since(os_std::time::UNIX_EPOCH).ok())
                .is_some_and(|d| d.as_secs() > 1_577_836_800)
                && m.ino() != 0
                && m.permissions().mode() == 0o644
                && m.uid() == 0
        });
        let devs =
            fs::metadata("/Temp").ok().map(|m| m.dev()) != fs::metadata("/ProgramData/FerNT/Run").ok().map(|m| m.dev());
        let removed = fs::remove_dir_all("/Temp/links").is_ok();
        made && follow && lmeta && target && dev && looped && listed && times && devs && removed
    });
    t.check("fs: current directory, relative paths, inherited by children", || {
        let ok = fresh_dir("/Temp/cwd")
            && env::set_current_dir("/Temp/cwd").is_ok()
            && env::current_dir().is_ok_and(|p| p == "/Temp/cwd")
            && fs::create_dir("sub").is_ok()
            && fs::write("sub/rel.txt", "relative").is_ok()
            && fs::read_to_string("/Temp/cwd/sub/rel.txt").as_deref() == Ok("relative")
            && env::set_current_dir("sub/../sub").is_ok()
            && env::current_dir().is_ok_and(|p| p == "/Temp/cwd/sub")
            && matches!(worker(&["pwd", "/Temp/cwd/sub"]).status(), Ok(s) if s.success());
        let back = env::set_current_dir("/").is_ok();
        ok && back && fs::remove_dir_all("/Temp/cwd").is_ok()
    });
    t.check("fs: kernel validates handles and buffers", || {
        let Ok(h) = raw::open("/Device/zero", raw::OPEN_READ, 0) else { return false };
        let bad_path = raw::raw_syscall(16, 0xFFFF_8000_0000_0000, 4, raw::OPEN_READ) == Err(Errno::Fault);
        let bad_buf = raw::read_raw(h, 0xFFFF_8000_0000_0000, 16) == Err(Errno::Fault);
        let mut first = [0xFFu8; 5];
        let ok_read = raw::read(h, &mut first) == Ok(5) && first == [0; 5];
        let ro_write = raw::write(h, b"x") == Err(Errno::BadHandle);
        let closed = raw::close(h).is_ok() && raw::close(h) == Err(Errno::BadHandle);
        let stale = raw::read(h, &mut first) == Err(Errno::BadHandle);
        let console = raw::close(1) == Err(Errno::BadHandle);
        bad_path && bad_buf && ok_read && ro_write && closed && stale && console
    });
    t.check("fs: per-process handle limit", || {
        let mut open = Vec::new();
        let err = loop {
            match File::open("/Device/null") {
                Ok(f) => open.push(f),
                Err(e) => break e,
            }
            if open.len() > raw::MAX_HANDLES + 16 {
                return false;
            }
        };
        let n = open.len();
        open.clear();
        println!("opened {n} handles before {err}");
        n == raw::MAX_HANDLES && err.raw_os_error() == Some(Errno::TooManyHandles) && File::open("/Device/null").is_ok()
    });
    t.check("fs: 4 threads write their own files concurrently", || {
        let hs: Vec<_> = (0..4usize)
            .map(|k| {
                thread::spawn(move || {
                    let path = format!("/Temp/thread-{k}.bin");
                    let data: Vec<u8> = (0..40_000usize).map(|i| (i * (k + 3)) as u8).collect();
                    let w = File::create(&path).is_ok_and(|mut f| data.chunks(4096).all(|c| f.write_all(c).is_ok()));
                    w && fs::read(&path).is_ok_and(|b| b == data) && fs::remove_file(&path).is_ok()
                })
            })
            .collect();
        hs.into_iter().all(|h| h.join().unwrap_or(false))
    });
    t.check("fs: handles left open at exit are closed by the kernel", || {
        let ok = matches!(worker(&["fs-leak", "/Temp/leaked.txt"]).status(), Ok(s) if s.success());
        ok && fs::read_to_string("/Temp/leaked.txt").as_deref() == Ok("still here\n")
            && fs::remove_file("/Temp/leaked.txt").is_ok()
    });
    t.check("fs: /dev devices from user space", || {
        let null = File::options().read(true).write(true).open("/Device/null").is_ok_and(|mut f| {
            let mut b = [1u8; 4];
            f.read(&mut b).ok() == Some(0) && f.write(b"gone").ok() == Some(4)
        });
        let zero = File::open("/Device/zero").is_ok_and(|mut f| {
            let mut b = [1u8; 64];
            f.read_exact(&mut b).is_ok() && b == [0; 64]
        });
        let random = match File::open("/Device/random") {
            Ok(mut f) => {
                let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
                f.read_exact(&mut a).is_ok() && f.read_exact(&mut b).is_ok() && a != b && a != [0; 32]
            }
            Err(e) => {
                println!("/Device/random: {e}");
                false
            }
        };
        let console = File::options()
            .write(true)
            .open("/Device/console")
            .is_ok_and(|mut f| f.write_all(b"init writes to /dev/console\n").is_ok());
        let disks = fs::read_dir("/Device/disks").is_ok_and(|d| {
            let v: Vec<_> = d.collect();
            !v.is_empty() && v.iter().all(|e| e.file_type().is_block_device())
        });
        // The input core's seat stream; per-device nodes only for attached devices.
        let input = fs::metadata("/Device/input/seat0").is_ok_and(|m| m.file_type().is_char_device())
            && fs::read_dir("/Device/input")
                .is_ok_and(|mut d| d.all(|e| e.file_name() == "seat0" || e.file_name().starts_with("event")));
        null && zero && random && console && disks && input
    });
    t.check("fs: an unprivileged process is confined", || {
        let secret = File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open("/Temp/root-only")
            .is_ok_and(|mut f| f.write_all(b"secret").is_ok());
        let ok = matches!(worker(&["as-user", "1000"]).status(), Ok(s) if s.success());
        secret && ok && fs::remove_file("/Temp/root-only").is_ok() && fs::remove_file("/Temp/user-file").is_ok()
    });
    t.check("fs: mount and unmount a size-limited tmpfs", || {
        if !fresh_dir("/Temp/mnt") || os::mount("", "/Temp/mnt", "tmpfs", false, 128 * 1024).is_err() {
            return false;
        }
        let limited = os::statfs("/Temp/mnt").is_ok_and(|s| s.total_blocks * s.block_size == 128 * 1024);
        let mut f = match File::create("/Temp/mnt/fill") {
            Ok(f) => f,
            Err(_) => return false,
        };
        let chunk = vec![7u8; 32 * 1024];
        let mut written = 0;
        let full = loop {
            match f.write(&chunk) {
                Ok(n) => written += n,
                Err(e) => break e.kind() == ErrorKind::StorageFull,
            }
            if written > 256 * 1024 {
                break false;
            }
        };
        let busy = kind_of(os::unmount("/Temp/mnt")) == Some(ErrorKind::ResourceBusy);
        drop(f);
        let gone = os::unmount("/Temp/mnt").is_ok() && fs::read_dir("/Temp/mnt").is_ok_and(|d| d.count() == 0);
        limited && full && busy && gone && fs::remove_dir("/Temp/mnt").is_ok()
    });
    t.check("fs: Windows-style case-insensitive open", || {
        let made = fs::write("/ProgramData/FerNT/Run/MixedCase.Txt", "ci").is_ok();
        let exact = kind_of(File::open("/RUN/mixedcase.txt")) == Some(ErrorKind::NotFound);
        let ci = OpenOptions::new().read(true).case_insensitive(true).open("/RUN/mixedcase.txt").is_ok();
        made && exact && ci && fs::remove_file("/ProgramData/FerNT/Run/MixedCase.Txt").is_ok()
    });
    t.check("fs: FAT32 /boot: files for the host, case-insensitive names", || {
        if !fresh_dir("/Boot/fernt-out") {
            return false;
        }
        let data: Vec<u8> = (0..OUT_BIN_LEN).map(out_byte).collect();
        let bin = File::create("/Boot/fernt-out/pattern.bin")
            .is_ok_and(|mut f| data.chunks(7_000).all(|c| f.write_all(c).is_ok()) && f.sync_all().is_ok());
        let back = fs::read("/Boot/FERNT-OUT/PATTERN.BIN").is_ok_and(|b| b == data);
        let child = matches!(worker(&["fs-write", "/Boot/fernt-out/from-worker.txt"]).status(), Ok(s) if s.success());
        let text = File::create("/Boot/fernt-out/hello-from-fernt.txt")
            .is_ok_and(|mut f| f.write_all(OUT_TEXT.as_bytes()).is_ok() && f.sync_all().is_ok());
        let fat_meta =
            fs::metadata("/Boot/fernt-out/pattern.bin").is_ok_and(|m| m.uid() == 0 && m.attributes() & 0x20 != 0);
        let no_links = kind_of(fs::symlink("x", "/Boot/fernt-out/link")) == Some(ErrorKind::Unsupported);
        bin && back && child && text && fat_meta && no_links
    });
}
