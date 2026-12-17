//! FerNT App Installer (`/FerNT/System32/appstore`): in-system application
//! installer with live pipe-driven progress bar, ZIP/7z unpacking, and
//! registry integration for Zen Browser, VS Code, PowerShell 7 LTS, and
//! Microsoft Visual C++ Redistributable (x64, 2015-2026).

#![no_std]
#![no_main]

#[path = "../shell_common.rs"]
mod common;

use common::{run_app, App, Ctx};
use core::sync::atomic::{AtomicU64, Ordering};
use fernt_gfx::Rect;
use fernt_gpu_firmware::install as firmware;
use fernt_ui::widget::{Button, ButtonStyle};
use fernt_ui::{Event as Ui, FontKind, Painter, Response};
use os_std::io::{Read, Seek, SeekFrom, Write};
use os_std::ipc::{self, PipeReader, PipeWriter, WaitItem, WAIT_READABLE};
use os_std::prelude::*;
use os_std::sync::{Arc, Mutex};
use os_std::{fs, println, thread};
use prism_client::WindowSpec;

os_std::entry!(main);

const ZEN_VERSION: &str = "1.23.4b";
const ZEN_URL: &str = "https://github.com/zen-browser/desktop/releases/download/1.23.4b/zen.installer.exe";
const ZEN_SHA256: &str = "f8d6f7b52f5a08eb44ebc487fad2cf14c78887f38cd21552f0801e3e8f8269df";
const ZEN_CACHE: &str = "/ProgramData/FerNT/Cache/zen.installer.exe";
const ZEN_DIR: &str = "/Program Files/Zen";

const VSCODE_URL: &str = "https://code.visualstudio.com/sha/download?build=stable&os=win32-x64-archive";
const VSCODE_CACHE: &str = "/ProgramData/FerNT/Cache/vscode-win32-x64.zip";
const VSCODE_DIR: &str = "/Program Files/VSCode";

const PWSH_URL: &str =
    "https://github.com/PowerShell/PowerShell/releases/download/v7.6.11/PowerShell-7.6.11-win-x64.zip";
const PWSH_CACHE: &str = "/ProgramData/FerNT/Cache/PowerShell-7.6.11-win-x64.zip";
const PWSH_DIR: &str = "/Program Files/PowerShell/7";

const VCREDIST_URL: &str = "https://aka.ms/vs/17/release/vc_redist.x64.exe";
const VCREDIST_CACHE: &str = "/ProgramData/FerNT/Cache/vc_redist.x64.exe";

#[derive(Clone, Copy, PartialEq, Eq)]
enum AppId {
    Zen,
    VsCode,
    Pwsh,
    VcRedist,
    GpuFirmware,
}

#[derive(Clone, PartialEq, Eq)]
enum Stage {
    Idle,
    Downloading(AppId),
    Installing(AppId),
    Done(AppId),
    FirmwarePartial,
    Failed(String),
}

struct Shared {
    stage: Stage,
    done_bytes: u64,
    total_bytes: u64,
    files_unpacked: usize,
    firmware_complete: bool,
    firmware_path: String,
    firmware_errors: Vec<(&'static str, String)>,
    firmware_report: Option<firmware::Report>,
}

impl Shared {
    fn new(firmware_report: firmware::Report) -> Self {
        Self {
            stage: Stage::Idle,
            done_bytes: 0,
            total_bytes: 0,
            files_unpacked: firmware_report.installed + firmware_report.reused,
            firmware_complete: firmware_report.complete(),
            firmware_path: String::new(),
            firmware_errors: Vec::new(),
            firmware_report: Some(firmware_report),
        }
    }
}

struct Installer(fs::File, u64);

impl fernt_7z::Source for Installer {
    fn size(&self) -> u64 {
        self.1
    }
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> fernt_7z::Result<usize> {
        self.0.seek(SeekFrom::Start(offset)).map_err(|_| fernt_7z::Error::Io)?;
        let mut done = 0;
        while done < buf.len() {
            match self.0.read(&mut buf[done..]).map_err(|_| fernt_7z::Error::Io)? {
                0 => break,
                n => done += n,
            }
        }
        Ok(done)
    }
}

struct Unpack {
    root: String,
    file: Option<fs::File>,
    files: usize,
    bytes: u64,
}

impl fernt_7z::Sink for Unpack {
    fn dir(&mut self, path: &str) -> fernt_7z::Result<()> {
        let Some(rel) = path.strip_prefix("core/") else { return Ok(()) };
        if rel.is_empty() || rel.split('/').any(|p| p == "." || p == "..") {
            return Ok(());
        }
        fs::create_dir_all(format!("{}/{rel}", self.root)).map_err(|_| fernt_7z::Error::Sink)
    }
    fn file_start(&mut self, path: &str, _size: u64) -> fernt_7z::Result<()> {
        self.file = None;
        let Some(rel) = path.strip_prefix("core/") else { return Ok(()) };
        if rel.is_empty() || rel.split('/').any(|p| p.is_empty() || p == "." || p == "..") {
            return Err(fernt_7z::Error::Sink);
        }
        let target = format!("{}/{rel}", self.root);
        if let Some((parent, _)) = target.rsplit_once('/') {
            fs::create_dir_all(parent).map_err(|_| fernt_7z::Error::Sink)?;
        }
        let f = fs::File::create(&target).map_err(|_| fernt_7z::Error::Sink)?;
        self.file = Some(f);
        self.files += 1;
        Ok(())
    }
    fn file_data(&mut self, data: &[u8]) -> fernt_7z::Result<()> {
        if let Some(f) = &mut self.file {
            f.write_all(data).map_err(|_| fernt_7z::Error::Sink)?;
            self.bytes += data.len() as u64;
        }
        Ok(())
    }
    fn file_end(&mut self) -> fernt_7z::Result<()> {
        if let Some(f) = self.file.take() {
            f.sync_all().map_err(|_| fernt_7z::Error::Sink)?;
        }
        Ok(())
    }
}

fn unpack_zip(zip_path: &str, dest_dir: &str, on_progress: &mut dyn FnMut(usize, usize)) -> Result<usize, String> {
    let data = fs::read(zip_path).map_err(|e| format!("{zip_path}: {e}"))?;
    let entries = fernt_filekit::zip::list(&data)?;
    let total_files = entries.iter().filter(|e| !e.is_dir).count().max(1);
    let partial = format!("{dest_dir}.partial");
    let _ = fs::remove_dir_all(&partial);
    fs::create_dir_all(&partial).map_err(|e| format!("{partial}: {e}"))?;
    let mut dirs = BTreeSet::new();
    dirs.insert(partial.clone());
    let mut files = 0usize;
    for entry in &entries {
        if entry.path.is_empty() || entry.path.split('/').any(|p| p.is_empty() || p == "." || p == "..") {
            continue;
        }
        let target = format!("{partial}/{}", entry.path);
        if entry.is_dir {
            if dirs.insert(target.clone()) {
                fs::create_dir_all(&target).map_err(|e| format!("{target}: {e}"))?;
            }
            continue;
        }
        if let Some((parent, _)) = target.rsplit_once('/') {
            let p = String::from(parent);
            if dirs.insert(p) {
                fs::create_dir_all(parent).map_err(|e| format!("{parent}: {e}"))?;
            }
        }
        let bytes = fernt_filekit::zip::extract(&data, entry)?;
        fs::write(&target, &bytes).map_err(|e| format!("{target}: {e}"))?;
        if target.len() > 4 {
            let ext = &target[target.len() - 4..];
            if ext.eq_ignore_ascii_case(".exe") || ext.eq_ignore_ascii_case(".dll") {
                let _ = fs::set_permissions(&target, fs::Permissions::from_mode(0o755));
            }
        }
        files += 1;
        if files % 16 == 0 || files == total_files {
            on_progress(files, total_files);
        }
    }
    let _ = fs::remove_dir_all(dest_dir);
    if let Some((parent, _)) = dest_dir.rsplit_once('/') {
        let _ = fs::create_dir_all(parent);
    }
    fs::rename(&partial, dest_dir).map_err(|e| format!("{dest_dir}: {e}"))?;
    Ok(files)
}

fn zen_registry() -> String {
    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
    let mut lines: Vec<String> = Vec::new();
    let mut value = |path: &str, name: &str, text: &str| {
        let parts: Vec<&str> = path.split('\\').collect();
        for i in 1..=parts.len() {
            let k = format!("K\t{}", hex(parts[..i].join("\\").as_bytes()));
            if !lines.contains(&k) {
                lines.push(k);
            }
        }
        let data: Vec<u8> = text.encode_utf16().chain(core::iter::once(0)).flat_map(|u| u.to_le_bytes()).collect();
        lines.push(format!("V\t{}\t{}\t1\t{}", hex(path.as_bytes()), hex(name.as_bytes()), hex(&data)));
    };
    let command = r#""C:\FerNT\System32\zen" "%1""#;
    let classes = r"SOFTWARE\Classes";
    for scheme in ["http", "https"] {
        value(&format!(r"{classes}\{scheme}"), "", "URL:Zen Browser");
        value(&format!(r"{classes}\{scheme}"), "URL Protocol", "");
        value(&format!(r"{classes}\{scheme}\shell\open\command"), "", command);
    }
    value(&format!(r"{classes}\ZenHTML"), "", "Zen HTML Document");
    value(&format!(r"{classes}\ZenHTML\shell\open\command"), "", command);
    for ext in [".htm", ".html", ".xhtml"] {
        value(&format!(r"{classes}\{ext}"), "", "ZenHTML");
    }
    let client = r"SOFTWARE\Clients\StartMenuInternet";
    value(client, "", "Zen");
    value(&format!(r"{client}\Zen"), "", "Zen Browser");
    value(&format!(r"{client}\Zen\shell\open\command"), "", r#""C:\FerNT\System32\zen""#);
    let caps = format!(r"{client}\Zen\Capabilities");
    value(&caps, "ApplicationName", "Zen Browser");
    value(&caps, "ApplicationDescription", "Browse the web with Zen");
    for scheme in ["http", "https"] {
        value(&format!(r"{caps}\URLAssociations"), scheme, scheme);
    }
    for ext in [".htm", ".html", ".xhtml"] {
        value(&format!(r"{caps}\FileAssociations"), ext, "ZenHTML");
    }
    value(r"SOFTWARE\RegisteredApplications", "Zen Browser", &caps);
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

const FIRMWARE_ROOT: &str = "/FerNT/Firmware";
static FIRMWARE_STAGING_ID: AtomicU64 = AtomicU64::new(0);

struct FirmwareStore;

impl firmware::Store for FirmwareStore {
    fn read(&mut self, path: &str, max_bytes: usize) -> Result<Option<Vec<u8>>, String> {
        let destination = format!("{FIRMWARE_ROOT}/{path}");
        let mut file = match fs::File::open(&destination) {
            Ok(file) => file,
            Err(e) if e.kind() == os_std::error::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("{destination}: {e}")),
        };
        let metadata = file.metadata().map_err(|e| format!("{destination}: {e}"))?;
        if !metadata.is_file() || metadata.len() > max_bytes as u64 {
            return Err(format!("{destination}: not a bounded firmware file"));
        }
        let mut bytes = Vec::new();
        bytes.try_reserve(metadata.len() as usize).map_err(|_| String::from("firmware allocation failed"))?;
        let mut chunk = vec![0; 64 * 1024];
        loop {
            let n = file.read(&mut chunk).map_err(|e| format!("{destination}: {e}"))?;
            if n == 0 {
                break;
            }
            if bytes.len().checked_add(n).is_none_or(|len| len > max_bytes) {
                return Err(format!("{destination}: firmware exceeds size limit"));
            }
            bytes.try_reserve(n).map_err(|_| String::from("firmware allocation failed"))?;
            bytes.extend_from_slice(&chunk[..n]);
        }
        Ok(Some(bytes))
    }

    fn publish(&mut self, path: &str, bytes: &[u8]) -> Result<(), String> {
        let destination = format!("{FIRMWARE_ROOT}/{path}");
        let (parent, name) = destination.rsplit_once('/').ok_or_else(|| String::from("invalid firmware path"))?;
        fs::create_dir_all(parent).map_err(|e| format!("{parent}: {e}"))?;
        let pid = os_std::process::id().map_err(|e| format!("firmware staging pid: {e}"))?;
        let mut staging_file = None;
        for _ in 0..16 {
            let sequence = FIRMWARE_STAGING_ID.fetch_add(1, Ordering::Relaxed);
            let staging = format!("{parent}/.{name}.appstore-{pid}-{sequence}.part");
            match fs::File::create_new(&staging) {
                Ok(file) => {
                    staging_file = Some((staging, file));
                    break;
                }
                Err(e) if e.kind() == os_std::error::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(format!("{staging}: {e}")),
            }
        }
        let (staging, mut file) = staging_file.ok_or_else(|| String::from("firmware staging names exhausted"))?;
        let result = (|| {
            file.write_all(bytes).map_err(|e| format!("{staging}: write: {e}"))?;
            file.sync_all().map_err(|e| format!("{staging}: sync: {e}"))?;
            drop(file);
            // Same-directory rename publishes only the already validated and synced blob.
            // Never unlink or truncate the destination, including on failed replacements.
            fs::rename(&staging, &destination).map_err(|e| format!("{destination}: rename: {e}"))
        })();
        if let Err(error) = result {
            return match fs::remove_file(&staging) {
                Ok(()) => Err(error),
                Err(cleanup) => Err(format!("{error}; staging cleanup: {cleanup}")),
            };
        }
        Ok(())
    }
}

struct FirmwareTransport;

impl firmware::Transport for FirmwareTransport {
    fn fetch(&mut self, url: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
        struct Body {
            bytes: Vec<u8>,
            max_bytes: usize,
            expected: Option<u64>,
        }
        impl fernt_web::Sink for Body {
            fn start(&mut self, _url: &str, length: Option<u64>) -> Result<(), String> {
                if length.is_some_and(|len| len > self.max_bytes as u64) {
                    return Err(String::from("firmware Content-Length exceeds size limit"));
                }
                self.expected = length;
                Ok(())
            }
            fn data(&mut self, bytes: &[u8]) -> Result<(), String> {
                if self.bytes.len().checked_add(bytes.len()).is_none_or(|len| len > self.max_bytes) {
                    return Err(String::from("firmware body exceeds size limit"));
                }
                self.bytes.try_reserve(bytes.len()).map_err(|_| String::from("firmware allocation failed"))?;
                self.bytes.extend_from_slice(bytes);
                Ok(())
            }
        }
        let mut body = Body { bytes: Vec::new(), max_bytes, expected: None };
        let received = fernt_web::get(url, &mut body)?;
        if received != body.bytes.len() as u64 || body.expected.is_some_and(|len| len != received) {
            return Err(String::from("firmware response length mismatch"));
        }
        Ok(body.bytes)
    }
}

fn run_firmware_install(shared: Arc<Mutex<Shared>>, mut notify_tx: PipeWriter) {
    if let Ok(mut g) = shared.lock() {
        g.stage = Stage::Installing(AppId::GpuFirmware);
        g.done_bytes = 0;
        g.total_bytes = 0;
        g.firmware_path.clear();
        g.firmware_errors.clear();
        g.firmware_report = None;
    }
    let report = firmware::install(&mut FirmwareStore, &mut FirmwareTransport, &mut |progress| {
        if let Some(firmware::Outcome::Failed(errors)) = progress.outcome {
            for error in errors {
                println!("appstore: firmware {}: {error}", progress.path);
            }
        }
        if let Ok(mut g) = shared.lock() {
            g.done_bytes = (progress.installed + progress.reused + progress.failed) as u64;
            g.total_bytes = progress.total as u64;
            g.files_unpacked = progress.installed + progress.reused;
            g.firmware_path = String::from(progress.path);
            if let Some(firmware::Outcome::Failed(errors)) = progress.outcome {
                // Keep every per-path failure visible; full mirror diagnostics remain in the report/log.
                let error = errors.last().map(|e| e.rsplit_once(": ").map_or(e.as_str(), |(_, reason)| reason));
                g.firmware_errors.push((progress.path, String::from(error.unwrap_or("firmware failed"))));
            }
        }
        let _ = notify_tx.write(&[1]);
    });
    let complete = report.complete();
    println!(
        "appstore: firmware: {} installed, {} reused, {} failed; complete={complete}; reboot required; GPU acceleration unavailable",
        report.installed, report.reused, report.failed
    );
    if let Ok(mut g) = shared.lock() {
        // Cache the worker's verified result. Rendering must never re-read the catalog.
        g.firmware_complete = complete;
        g.stage = if complete { Stage::Done(AppId::GpuFirmware) } else { Stage::FirmwarePartial };
        g.firmware_report = Some(report);
    }
    let _ = notify_tx.write(&[1]);
}

fn run_install(id: AppId, shared: Arc<Mutex<Shared>>, mut notify_tx: PipeWriter) {
    // Firmware must not depend on an AMD download, application cache or archive setup.
    if id == AppId::GpuFirmware {
        run_firmware_install(shared, notify_tx);
        return;
    }
    let set_err = |msg: String, tx: &mut PipeWriter| {
        if let Ok(mut g) = shared.lock() {
            g.stage = Stage::Failed(msg);
        }
        let _ = tx.write(&[1]);
    };
    let (url, cache, sha, default_total) = match id {
        AppId::Zen => (ZEN_URL, ZEN_CACHE, Some(ZEN_SHA256), 118_361_088u64),
        AppId::VsCode => (VSCODE_URL, VSCODE_CACHE, None, 130_000_000u64),
        AppId::Pwsh => (PWSH_URL, PWSH_CACHE, None, 108_000_000u64),
        AppId::VcRedist => (VCREDIST_URL, VCREDIST_CACHE, None, 25_000_000u64),
        AppId::GpuFirmware => return,
    };
    if let Ok(mut g) = shared.lock() {
        g.stage = Stage::Downloading(id);
        g.done_bytes = 0;
        g.total_bytes = default_total;
        g.files_unpacked = 0;
    }
    let _ = notify_tx.write(&[1]);
    if let Err(e) = fs::create_dir_all("/ProgramData/FerNT/Cache") {
        set_err(format!("Cache dir: {e}"), &mut notify_tx);
        return;
    }
    let mut last_ping = 0u64;
    let res = fernt_web::download(url, cache, sha, &mut |done, total| {
        if let Ok(mut g) = shared.lock() {
            g.done_bytes = done;
            if let Some(t) = total {
                g.total_bytes = t;
            }
        }
        if done.saturating_sub(last_ping) >= 256 * 1024 {
            last_ping = done;
            let _ = notify_tx.write(&[1]);
        }
    });
    if let Err(e) = res {
        set_err(format!("Download failed: {e}"), &mut notify_tx);
        return;
    }

    if let Ok(mut g) = shared.lock() {
        g.stage = Stage::Installing(id);
    }
    let _ = notify_tx.write(&[1]);
    match id {
        AppId::Zen => {
            let partial = format!("{ZEN_DIR}.partial");
            let _ = fs::remove_dir_all(&partial);
            let Ok(file) = fs::File::open(ZEN_CACHE) else {
                set_err(String::from("Cannot open downloaded Zen archive"), &mut notify_tx);
                return;
            };
            let len = file.metadata().map(|m| m.len()).unwrap_or(0);
            let mut src = Installer(file, len);
            let base = match fernt_7z::find(&mut src, 8 << 20) {
                Ok(b) => b,
                Err(e) => {
                    set_err(format!("Archive header: {e}"), &mut notify_tx);
                    return;
                }
            };
            let mut sink = Unpack { root: partial.clone(), file: None, files: 0, bytes: 0 };
            if let Err(e) = fernt_7z::extract(src, base, &mut sink) {
                let _ = fs::remove_dir_all(&partial);
                let _ = fs::remove_file(ZEN_CACHE);
                set_err(format!("Unpack failed: {e}"), &mut notify_tx);
                return;
            }
            let exe = format!("{partial}/zen.exe");
            if fs::metadata(&exe).is_err() {
                set_err(String::from("Archive missing core/zen.exe"), &mut notify_tx);
                return;
            }
            let _ = fs::set_permissions(&partial, fs::Permissions::from_mode(0o755));
            let _ = fs::set_permissions(&exe, fs::Permissions::from_mode(0o755));
            let _ = fs::remove_dir_all(ZEN_DIR);
            if let Err(e) = fs::rename(&partial, ZEN_DIR) {
                set_err(format!("Install move failed: {e}"), &mut notify_tx);
                return;
            }
            let _ = fs::set_permissions(ZEN_DIR, fs::Permissions::from_mode(0o755));
            let _ = fs::remove_file(ZEN_CACHE);
            let entry =
                "Name=Zen Browser\nExec=/FerNT/System32/zen\nIcon=/FerNT/Share/Icons/zen.ico\nComment=Browse the web with Zen (default browser)\n";
            let _ = fs::write("/FerNT/Share/Applications/95-zen.app", entry.as_bytes());
            let _ = fs::write("/ProgramData/FerNT/default-browser", b"/FerNT/System32/zen\n");
            let _ = fs::remove_file("/Users/user/Desktop/95-zen.app");
            let _ = fs::remove_file("/Users/user/Desktop/95-zen.lnk");
            let _ = common::write_link_file(
                "/Users/user/Desktop/95-zen.lnk",
                "Zen Browser",
                "/FerNT/System32/zen",
                &[],
                "",
                Some("/FerNT/Share/Icons/zen.ico"),
            );
            let _ = fs::create_dir_all("/ProgramData/Microsoft/Windows/Start Menu/Programs");
            let _ = common::write_link_file(
                "/ProgramData/Microsoft/Windows/Start Menu/Programs/95-zen.lnk",
                "Zen Browser",
                "/FerNT/System32/zen",
                &[],
                "",
                Some("/FerNT/Share/Icons/zen.ico"),
            );
            let _ = fs::create_dir_all("/ProgramData/FerNT/Registry");
            if let Ok(mut f) =
                fs::OpenOptions::new().append(true).create(true).open("/ProgramData/FerNT/Registry/machine.reg")
            {
                let _ = f.write_all(zen_registry().as_bytes());
            }
            if let Ok(mut g) = shared.lock() {
                g.files_unpacked = sink.files;
            }
        }
        AppId::VsCode => match unpack_zip(VSCODE_CACHE, VSCODE_DIR, &mut |done_f, total_f| {
            if let Ok(mut g) = shared.lock() {
                g.done_bytes = done_f as u64;
                g.total_bytes = total_f as u64;
            }
            let _ = notify_tx.write(&[1]);
        }) {
            Ok(n) => {
                let _ = fs::remove_file(VSCODE_CACHE);
                let entry = "Name=Visual Studio Code\nExec=/Program Files/VSCode/Code.exe\nIcon=/FerNT/Share/Icons/vscode.ico\nComment=Code editing. Redefined.\n";
                let _ = fs::write("/FerNT/Share/Applications/96-vscode.app", entry.as_bytes());
                let _ = fs::remove_file("/Users/user/Desktop/96-vscode.app");
                let _ = fs::remove_file("/Users/user/Desktop/96-vscode.lnk");
                let _ = common::write_link_file(
                    "/Users/user/Desktop/96-vscode.lnk",
                    "Visual Studio Code",
                    "/Program Files/VSCode/Code.exe",
                    &[],
                    "/Program Files/VSCode",
                    Some("/FerNT/Share/Icons/vscode.ico"),
                );
                let _ = common::write_link_file(
                    "/ProgramData/Microsoft/Windows/Start Menu/Programs/96-vscode.lnk",
                    "Visual Studio Code",
                    "/Program Files/VSCode/Code.exe",
                    &[],
                    "/Program Files/VSCode",
                    Some("/FerNT/Share/Icons/vscode.ico"),
                );
                if let Ok(mut g) = shared.lock() {
                    g.files_unpacked = n;
                }
                println!("appstore: VS Code unpacked ({n} files) into {VSCODE_DIR}");
            }
            Err(e) => {
                set_err(format!("VS Code unpack failed: {e}"), &mut notify_tx);
                return;
            }
        },
        AppId::Pwsh => match unpack_zip(PWSH_CACHE, PWSH_DIR, &mut |done_f, total_f| {
            if let Ok(mut g) = shared.lock() {
                g.done_bytes = done_f as u64;
                g.total_bytes = total_f as u64;
            }
            let _ = notify_tx.write(&[1]);
        }) {
            Ok(n) => {
                let _ = fs::remove_file(PWSH_CACHE);
                let entry =
                    "Name=PowerShell 7 (LTS)\nExec=/Program Files/PowerShell/7/pwsh.exe\nIcon=/FerNT/Share/Icons/powershell.ico\nComment=PowerShell 7.6.11 LTS\n";
                let _ = fs::write("/FerNT/Share/Applications/97-pwsh.app", entry.as_bytes());
                let _ = fs::remove_file("/Users/user/Desktop/97-pwsh.app");
                let _ = fs::remove_file("/Users/user/Desktop/97-pwsh.lnk");
                let args = vec![String::from("-NoLogo")];
                let _ = common::write_link_file(
                    "/Users/user/Desktop/97-pwsh.lnk",
                    "PowerShell 7 (LTS)",
                    "/Program Files/PowerShell/7/pwsh.exe",
                    &args,
                    "/Program Files/PowerShell/7",
                    Some("/FerNT/Share/Icons/powershell.ico"),
                );
                let _ = common::write_link_file(
                    "/ProgramData/Microsoft/Windows/Start Menu/Programs/97-pwsh.lnk",
                    "PowerShell 7 (LTS)",
                    "/Program Files/PowerShell/7/pwsh.exe",
                    &args,
                    "/Program Files/PowerShell/7",
                    Some("/FerNT/Share/Icons/powershell.ico"),
                );
                if let Ok(mut g) = shared.lock() {
                    g.files_unpacked = n;
                }
                println!("appstore: PowerShell 7.6.11 LTS unpacked ({n} files) into {PWSH_DIR}");
            }
            Err(e) => {
                set_err(format!("PowerShell unpack failed: {e}"), &mut notify_tx);
                return;
            }
        },
        AppId::VcRedist => {
            let ok = os_std::process::Command::new("/FerNT/System32/winrun")
                .args([VCREDIST_CACHE, "/install", "/quiet", "/norestart"])
                .status()
                .is_ok_and(|s| s.success());
            if !ok {
                set_err(String::from("VC++ Redistributable install failed"), &mut notify_tx);
                return;
            }
            let _ = fs::write("/ProgramData/FerNT/vcredist.installed", b"1\n".as_slice());
            println!("appstore: VC++ Redistributable x64 setup finished");
        }
        AppId::GpuFirmware => return,
    }
    if let Ok(mut g) = shared.lock() {
        g.stage = Stage::Done(id);
    }
    let _ = notify_tx.write(&[1]);
}

struct AppStore {
    shared: Arc<Mutex<Shared>>,
    notify_rx: PipeReader,
    notify_tx: Option<PipeWriter>,
    zen_btn: Button,
    vscode_btn: Button,
    pwsh_btn: Button,
    vcredist_btn: Button,
    gpu_btn: Button,
    uninstall_zen: Button,
    uninstall_vscode: Button,
    uninstall_pwsh: Button,
    scroll: i32,
}

impl AppStore {
    fn is_zen_installed() -> bool {
        fs::metadata("/Program Files/Zen/zen.exe").is_ok()
    }
    fn is_vscode_installed() -> bool {
        fs::metadata("/Program Files/VSCode/Code.exe").is_ok()
    }
    fn is_pwsh_installed() -> bool {
        fs::metadata("/Program Files/PowerShell/7/pwsh.exe").is_ok()
    }
    fn is_vcredist_installed() -> bool {
        fs::metadata("/ProgramData/FerNT/vcredist.installed").is_ok()
    }
    fn start_install(&mut self, id: AppId) {
        let Ok(mut g) = self.shared.lock() else { return };
        if matches!(g.stage, Stage::Downloading(_) | Stage::Installing(_)) {
            return;
        }
        let Ok((rx, tx)) = ipc::pipe() else { return };
        // Mark busy before spawning: repeated clicks cannot start concurrent publishers.
        g.stage = if id == AppId::GpuFirmware { Stage::Installing(id) } else { Stage::Downloading(id) };
        drop(g);
        self.notify_rx = rx;
        let shared = self.shared.clone();
        let _ = thread::spawn(move || run_install(id, shared, tx));
    }
}

impl App for AppStore {
    fn layout(&mut self, w: u32, _h: u32, _cx: &mut Ctx) {
        let pad = 28i32;
        let x = w as i32 - pad - 180;
        let ux = x - 110;
        let off = self.scroll;
        self.zen_btn.rect = Rect::new(x, 114 - off, 160, 32);
        self.uninstall_zen.rect = Rect::new(ux, 114 - off, 96, 32);
        self.vscode_btn.rect = Rect::new(x, 214 - off, 160, 32);
        self.uninstall_vscode.rect = Rect::new(ux, 214 - off, 96, 32);
        self.pwsh_btn.rect = Rect::new(x, 314 - off, 160, 32);
        self.uninstall_pwsh.rect = Rect::new(ux, 314 - off, 96, 32);
        self.vcredist_btn.rect = Rect::new(x, 414 - off, 160, 32);
        self.gpu_btn.rect = Rect::new(x, 514 - off, 160, 32);
    }

    fn wait_items(&self) -> Vec<WaitItem> {
        vec![WaitItem { handle: self.notify_rx.handle(), events: WAIT_READABLE, revents: 0 }]
    }

    fn ready(&mut self, _items: &[WaitItem], _cx: &mut Ctx) -> bool {
        let mut buf = [0u8; 64];
        let _ = self.notify_rx.read(&mut buf);
        true
    }

    fn event(&mut self, ev: Ui, _cx: &mut Ctx) -> bool {
        if matches!(self.zen_btn.event(&ev, false), Response::Activated(_)) {
            self.start_install(AppId::Zen);
            return true;
        }
        if matches!(self.vscode_btn.event(&ev, false), Response::Activated(_)) {
            self.start_install(AppId::VsCode);
            return true;
        }
        if matches!(self.pwsh_btn.event(&ev, false), Response::Activated(_)) {
            self.start_install(AppId::Pwsh);
            return true;
        }
        if matches!(self.vcredist_btn.event(&ev, false), Response::Activated(_)) {
            self.start_install(AppId::VcRedist);
            return true;
        }
        if matches!(self.gpu_btn.event(&ev, false), Response::Activated(_)) {
            self.start_install(AppId::GpuFirmware);
            return true;
        }
        if Self::is_zen_installed() && matches!(self.uninstall_zen.event(&ev, false), Response::Activated(_)) {
            let _ = fs::remove_dir_all(ZEN_DIR);
            let _ = fs::remove_file("/FerNT/Share/Applications/95-zen.app");
            let _ = fs::remove_file("/Users/user/Desktop/95-zen.app");
            let _ = fs::remove_file("/Users/user/Desktop/95-zen.lnk");
            let _ = fs::remove_file("/ProgramData/Microsoft/Windows/Start Menu/Programs/95-zen.lnk");
            return true;
        }
        if Self::is_vscode_installed() && matches!(self.uninstall_vscode.event(&ev, false), Response::Activated(_)) {
            let _ = fs::remove_dir_all(VSCODE_DIR);
            let _ = fs::remove_file("/FerNT/Share/Applications/96-vscode.app");
            let _ = fs::remove_file("/Users/user/Desktop/96-vscode.app");
            let _ = fs::remove_file("/Users/user/Desktop/96-vscode.lnk");
            let _ = fs::remove_file("/ProgramData/Microsoft/Windows/Start Menu/Programs/96-vscode.lnk");
            return true;
        }
        if Self::is_pwsh_installed() && matches!(self.uninstall_pwsh.event(&ev, false), Response::Activated(_)) {
            let _ = fs::remove_dir_all(PWSH_DIR);
            let _ = fs::remove_file("/FerNT/Share/Applications/97-pwsh.app");
            let _ = fs::remove_file("/Users/user/Desktop/97-pwsh.app");
            let _ = fs::remove_file("/Users/user/Desktop/97-pwsh.lnk");
            let _ = fs::remove_file("/ProgramData/Microsoft/Windows/Start Menu/Programs/97-pwsh.lnk");
            return true;
        }
        if let Ui::Wheel { dy, .. } = ev {
            let errors = self.shared.lock().map(|g| g.firmware_errors.len()).unwrap_or(0);
            let next = (self.scroll - dy * 24).clamp(0, 160 + errors as i32 * 44);
            if next != self.scroll {
                // Move the buttons with the scroll until the next layout, so a
                // click right after the wheel still hits them.
                let d = self.scroll - next;
                for b in [
                    &mut self.zen_btn,
                    &mut self.uninstall_zen,
                    &mut self.vscode_btn,
                    &mut self.uninstall_vscode,
                    &mut self.pwsh_btn,
                    &mut self.uninstall_pwsh,
                    &mut self.vcredist_btn,
                    &mut self.gpu_btn,
                ] {
                    b.rect.y += d;
                }
                self.scroll = next;
            }
            return true;
        }
        false
    }

    fn draw(&mut self, p: &mut Painter, w: u32, h: u32, cx: &Ctx) {
        let t = &cx.theme;
        let pad = 28i32;
        p.text(FontKind::Bold, pad, 20, "FerNT App Installer", t.text);
        p.text(FontKind::Ui, pad, 46, "Download and install applications directly inside FerNT.", t.text_dim);

        let (stage, done, total, fw_complete, fw_path, fw_errors, fw_counts) = match self.shared.lock() {
            Ok(g) => (
                g.stage.clone(),
                g.done_bytes,
                g.total_bytes,
                g.firmware_complete,
                g.firmware_path.clone(),
                g.firmware_errors.clone(),
                g.firmware_report.as_ref().map(|r| (r.installed, r.reused, r.failed)),
            ),
            Err(_) => (Stage::Idle, 0, 1, false, String::new(), Vec::new(), None),
        };

        let items = [
            (
                AppId::Zen,
                "Zen Browser 1.23.4b",
                "Official x64 browser (SHA-256 & CRC32 verified)",
                Self::is_zen_installed(),
                88i32,
                &self.zen_btn,
            ),
            (
                AppId::VsCode,
                "Visual Studio Code (x64)",
                "Official Windows x64 ZIP -> C:\\Program Files\\VSCode",
                Self::is_vscode_installed(),
                188i32,
                &self.vscode_btn,
            ),
            (
                AppId::Pwsh,
                "PowerShell 7.6.11 LTS (x64)",
                "Official PowerShell 7 ZIP -> C:\\Program Files\\PowerShell\\7",
                Self::is_pwsh_installed(),
                288i32,
                &self.pwsh_btn,
            ),
            (
                AppId::VcRedist,
                "Microsoft Visual C++ Redistributable (x64, 2015-2026)",
                "vc_redist.x64.exe runtime libraries",
                Self::is_vcredist_installed(),
                388i32,
                &self.vcredist_btn,
            ),
            (
                AppId::GpuFirmware,
                "AMD & NVIDIA GPU Firmware (linux-firmware)",
                "Validated driver catalogs -> /FerNT/Firmware",
                fw_complete,
                488i32,
                &self.gpu_btn,
            ),
        ];

        for (id, title, desc, installed, y, btn) in items {
            let y = y - self.scroll;
            if y < 68 {
                continue;
            }
            let card =
                Rect::new(pad, y, w.saturating_sub(pad as u32 * 2), if id == AppId::GpuFirmware { 128 } else { 88 });
            p.card(card, 10, t.raised, t.border);
            p.text(FontKind::Bold, card.x + 16, card.y + 12, title, t.text);
            let sub = match &stage {
                Stage::Installing(AppId::GpuFirmware) if id == AppId::GpuFirmware => {
                    format!("Firmware: {done} / {total} files checked, {} failed", fw_errors.len())
                }
                Stage::FirmwarePartial if id == AppId::GpuFirmware => {
                    let (installed, reused, failed) = fw_counts.unwrap_or((0, 0, 0));
                    format!("Partial: {installed} installed, {reused} reused, {failed} failed. Retry repair.")
                }
                Stage::Done(AppId::GpuFirmware) if id == AppId::GpuFirmware => {
                    let (installed, reused, _) = fw_counts.unwrap_or((0, 0, 0));
                    format!("Complete: {installed} installed, {reused} reused. Reboot required.")
                }
                _ if id == AppId::GpuFirmware && installed => {
                    String::from("Status: Firmware verified; reboot required")
                }
                _ if id == AppId::GpuFirmware && fw_counts.is_some() => {
                    let (installed, reused, failed) = fw_counts.unwrap_or((0, 0, 0));
                    format!("Status: {} verified, {failed} missing/invalid. Install or repair.", installed + reused)
                }
                Stage::Downloading(cur) if *cur == id => {
                    let pct = if total > 0 { (done * 100 / total).min(100) } else { 0 };
                    format!("Downloading: {} / {} MiB ({pct}%)", done >> 20, total >> 20)
                }
                Stage::Installing(cur) if *cur == id => {
                    if total > 0 && done <= total && total < 100_000 {
                        format!("Unpacking: {done} / {total} files...")
                    } else {
                        String::from("Unpacking / Installing...")
                    }
                }
                Stage::Done(cur) if *cur == id => String::from("Installed successfully!"),
                _ if installed => String::from("Status: Installed"),
                _ => String::from(desc),
            };
            p.text(FontKind::Ui, card.x + 16, card.y + 38, &sub, t.text_dim);

            let bar = Rect::new(card.x + 16, card.y + 62, card.w.saturating_sub(200), 12);
            p.card(bar, 6, t.field, t.border);
            let fill_w = match &stage {
                Stage::FirmwarePartial if id == AppId::GpuFirmware => {
                    let (installed, reused, failed) = fw_counts.unwrap_or((0, 0, 0));
                    let count = installed + reused + failed;
                    if count > 0 {
                        (bar.w as u64 * (installed + reused) as u64 / count as u64) as u32
                    } else {
                        0
                    }
                }
                Stage::Downloading(cur) if *cur == id && total > 0 => {
                    ((bar.w as u64 * done) / total).min(bar.w as u64) as u32
                }
                Stage::Installing(cur) if *cur == id => {
                    if total > 0 && done <= total && total < 100_000 {
                        ((bar.w as u64 * done) / total).min(bar.w as u64) as u32
                    } else {
                        (bar.w * 90) / 100
                    }
                }
                Stage::Done(cur) if *cur == id => bar.w,
                _ if installed => bar.w,
                _ => 0,
            };
            if fill_w > 0 {
                p.card(Rect::new(bar.x, bar.y, fill_w.max(10), bar.h), 6, t.accent, t.accent);
            }
            if id == AppId::GpuFirmware {
                let text = if matches!(stage, Stage::Installing(AppId::GpuFirmware)) {
                    fw_path.as_str()
                } else {
                    "Reboot loads firmware. GPU acceleration is not implemented."
                };
                p.text(FontKind::Ui, card.x + 16, card.y + 84, text, t.text_dim);
            }
            btn.draw(p, false);
            match id {
                AppId::Zen if installed => self.uninstall_zen.draw(p, false),
                AppId::VsCode if installed => self.uninstall_vscode.draw(p, false),
                AppId::Pwsh if installed => self.uninstall_pwsh.draw(p, false),
                _ => {}
            }
        }

        for (index, (path, reason)) in fw_errors.iter().enumerate() {
            let y = 628 + index as i32 * 44 - self.scroll;
            if y < 68 || y >= h as i32 {
                continue;
            }
            let limit = w.saturating_sub(88) as usize / 8;
            let reason: String = reason.chars().take(limit).collect();
            p.text(FontKind::Ui, pad + 16, y, path, fernt_gfx::rgb(240, 120, 120));
            p.text(FontKind::Ui, pad + 16, y + 20, &reason, t.text_dim);
        }
        if let Stage::Failed(e) = &stage {
            let fy = h as i32 - 36;
            p.card(Rect::new(0, fy, w, 36), 0, t.raised, t.border);
            p.text(FontKind::Ui, pad, fy + 10, &format!("Error: {e}"), fernt_gfx::rgb(240, 120, 120));
        }
    }
}

fn main() -> i32 {
    let _ = fs::write("/ProgramData/FerNT/appstore.seen", b"1\n");
    let Ok((notify_rx, notify_tx)) = ipc::pipe() else { return 1 };
    // Verify the full catalog once at startup, never once per frame.
    let firmware_report = firmware::inspect(&mut FirmwareStore);
    let mut app = AppStore {
        shared: Arc::new(Mutex::new(Shared::new(firmware_report))),
        notify_rx,
        notify_tx: Some(notify_tx),
        zen_btn: Button::new(
            1,
            if AppStore::is_zen_installed() { "Reinstall" } else { "Install" },
            ButtonStyle::Primary,
        ),
        vscode_btn: Button::new(
            2,
            if AppStore::is_vscode_installed() { "Reinstall" } else { "Install" },
            ButtonStyle::Primary,
        ),
        pwsh_btn: Button::new(
            3,
            if AppStore::is_pwsh_installed() { "Reinstall" } else { "Install" },
            ButtonStyle::Primary,
        ),
        vcredist_btn: Button::new(
            4,
            if AppStore::is_vcredist_installed() { "Reinstall" } else { "Install" },
            ButtonStyle::Primary,
        ),
        gpu_btn: Button::new(5, "Install / Repair", ButtonStyle::Primary),
        uninstall_zen: Button::new(6, "Uninstall", ButtonStyle::Secondary),
        uninstall_vscode: Button::new(7, "Uninstall", ButtonStyle::Secondary),
        uninstall_pwsh: Button::new(8, "Uninstall", ButtonStyle::Secondary),
        scroll: 0,
    };
    let spec = WindowSpec::normal("FerNT App Installer", 760, 620);
    run_app("appstore", spec, &mut app)
}
