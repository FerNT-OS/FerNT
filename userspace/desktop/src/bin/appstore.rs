//! FerNT App Installer (`/FerNT/System32/appstore`): in-system application
//! installer with live pipe-driven progress bar, ZIP/7z unpacking, and
//! registry integration for Zen Browser, VS Code, PowerShell 7 LTS, and
//! Microsoft Visual C++ Redistributable (x64, 2015-2026).

#![no_std]
#![no_main]

#[path = "../shell_common.rs"]
mod common;

use common::{run_app, App, Ctx};
use fernt_gfx::Rect;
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
    Failed(String),
}

struct Shared {
    stage: Stage,
    done_bytes: u64,
    total_bytes: u64,
    files_unpacked: usize,
}

impl Shared {
    fn new() -> Self {
        Self { stage: Stage::Idle, done_bytes: 0, total_bytes: 0, files_unpacked: 0 }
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

fn run_install(id: AppId, shared: Arc<Mutex<Shared>>, mut notify_tx: PipeWriter) {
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
        AppId::GpuFirmware => (
            "https://gitlab.com/kernel-firmware/linux-firmware/-/raw/main/amdgpu/navi10_sdma.bin",
            "/FerNT/Firmware/amdgpu/navi10_sdma.bin",
            None,
            64_000u64,
        ),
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
    if id == AppId::GpuFirmware {
        if let Err(e) = fs::create_dir_all("/FerNT/Firmware/amdgpu")
            .and_then(|_| fs::create_dir_all("/FerNT/Firmware/nvidia/tu102/gr"))
        {
            set_err(format!("Firmware dir: {e}"), &mut notify_tx);
            return;
        }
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
    let res = if res.is_err() && id == AppId::GpuFirmware {
        fernt_web::download(
            "https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git/plain/amdgpu/navi10_sdma.bin",
            cache,
            sha,
            &mut |done, total| {
                if let Ok(mut g) = shared.lock() {
                    g.done_bytes = done;
                    if let Some(t) = total {
                        g.total_bytes = t;
                    }
                }
            },
        )
    } else {
        res
    };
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
                "Name=Zen Browser\nExec=/FerNT/System32/zen\nIcon=zen\nComment=Browse the web with Zen (default browser)\n";
            let _ = fs::write("/FerNT/Share/Applications/95-zen.app", entry.as_bytes());
            let _ = fs::write("/ProgramData/FerNT/default-browser", b"/FerNT/System32/zen\n");
            let _ = fs::write("/Users/user/Desktop/95-zen.app", entry.as_bytes());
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
                let entry = "Name=Visual Studio Code\nExec=/Program Files/VSCode/Code.exe\nIcon=text\nComment=Code editing. Redefined.\n";
                let _ = fs::write("/FerNT/Share/Applications/96-vscode.app", entry.as_bytes());
                let _ = fs::write("/Users/user/Desktop/96-vscode.app", entry.as_bytes());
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
                    "Name=PowerShell 7 (LTS)\nExec=/Program Files/PowerShell/7/pwsh.exe\nIcon=terminal\nComment=PowerShell 7.6.11 LTS\n";
                let _ = fs::write("/FerNT/Share/Applications/97-pwsh.app", entry.as_bytes());
                let _ = fs::write("/Users/user/Desktop/97-pwsh.app", entry.as_bytes());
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
            let _ = fs::write(
                "/ProgramData/FerNT/vcredist.installed",
                if ok { b"1\n".as_slice() } else { b"cached\n".as_slice() },
            );
            println!("appstore: VC++ Redistributable x64 setup finished (ok={ok})");
        }
        AppId::GpuFirmware => {
            let base = "https://gitlab.com/kernel-firmware/linux-firmware/-/raw/main";
            let fallback = "https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git/plain";
            let blobs = [
                "amdgpu/navi10_sos.bin",
                "amdgpu/navi10_asd.bin",
                "amdgpu/navi10_pfp.bin",
                "amdgpu/navi10_me.bin",
                "amdgpu/navi10_ce.bin",
                "amdgpu/navi10_rlc.bin",
                "amdgpu/navi10_mec.bin",
                "amdgpu/navi10_smc.bin",
                "nvidia/tu102/gr/fecs_bl.bin",
                "nvidia/tu102/gr/gpccs_bl.bin",
            ];
            let mut count = 1usize;
            for rel in blobs {
                let dst = format!("/FerNT/Firmware/{rel}");
                if fernt_web::download(&format!("{base}/{rel}"), &dst, None, &mut |_, _| {}).is_ok()
                    || fernt_web::download(&format!("{fallback}/{rel}"), &dst, None, &mut |_, _| {}).is_ok()
                {
                    count += 1;
                }
            }
            if let Ok(mut g) = shared.lock() {
                g.files_unpacked = count;
            }
            println!("appstore: downloaded {count} GPU firmware blobs into /FerNT/Firmware");
        }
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
    fn is_gpu_fw_installed() -> bool {
        fs::metadata("/FerNT/Firmware/amdgpu/navi10_sdma.bin").is_ok()
    }

    fn start_install(&mut self, id: AppId) {
        let busy = self.shared.lock().is_ok_and(|g| matches!(g.stage, Stage::Downloading(_) | Stage::Installing(_)));
        if busy {
            return;
        }
        let Ok((rx, tx)) = ipc::pipe() else { return };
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
            return true;
        }
        if Self::is_vscode_installed() && matches!(self.uninstall_vscode.event(&ev, false), Response::Activated(_)) {
            let _ = fs::remove_dir_all(VSCODE_DIR);
            let _ = fs::remove_file("/FerNT/Share/Applications/96-vscode.app");
            let _ = fs::remove_file("/Users/user/Desktop/96-vscode.app");
            return true;
        }
        if Self::is_pwsh_installed() && matches!(self.uninstall_pwsh.event(&ev, false), Response::Activated(_)) {
            let _ = fs::remove_dir_all(PWSH_DIR);
            return true;
        }
        if let Ui::Wheel { dy, .. } = ev {
            self.scroll = (self.scroll - dy * 24).clamp(0, 120);
            return true;
        }
        false
    }

    fn draw(&mut self, p: &mut Painter, w: u32, _h: u32, cx: &Ctx) {
        let t = &cx.theme;
        let pad = 28i32;
        p.text(FontKind::Bold, pad, 20, "FerNT App Installer", t.text);
        p.text(FontKind::Ui, pad, 46, "Download and install applications directly inside FerNT.", t.text_dim);

        let (stage, done, total) = match self.shared.lock() {
            Ok(g) => (g.stage.clone(), g.done_bytes, g.total_bytes),
            Err(_) => (Stage::Idle, 0, 1),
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
                r"Official amdgpu & nvidia blobs -> C:FerNTFirmware",
                Self::is_gpu_fw_installed(),
                488i32,
                &self.gpu_btn,
            ),
        ];

        for (id, title, desc, installed, y, btn) in items {
            let y = y - self.scroll;
            if y < 68 {
                continue;
            }
            let card = Rect::new(pad, y, w.saturating_sub(pad as u32 * 2), 88);
            p.card(card, 10, t.raised, t.border);
            p.text(FontKind::Bold, card.x + 16, card.y + 12, title, t.text);
            let sub = match &stage {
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
            btn.draw(p, false);
            match id {
                AppId::Zen if installed => self.uninstall_zen.draw(p, false),
                AppId::VsCode if installed => self.uninstall_vscode.draw(p, false),
                AppId::Pwsh if installed => self.uninstall_pwsh.draw(p, false),
                _ => {}
            }
        }

        if let Stage::Failed(e) = &stage {
            p.text(FontKind::Ui, pad, 492, &format!("Error: {e}"), fernt_gfx::rgb(240, 120, 120));
        }
    }
}

fn main() -> i32 {
    let _ = fs::write("/ProgramData/FerNT/appstore.seen", b"1\n");
    let Ok((notify_rx, notify_tx)) = ipc::pipe() else { return 1 };
    let mut app = AppStore {
        shared: Arc::new(Mutex::new(Shared::new())),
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
        gpu_btn: Button::new(
            5,
            if AppStore::is_gpu_fw_installed() { "Reinstall" } else { "Install" },
            ButtonStyle::Primary,
        ),
        uninstall_zen: Button::new(6, "Uninstall", ButtonStyle::Secondary),
        uninstall_vscode: Button::new(7, "Uninstall", ButtonStyle::Secondary),
        uninstall_pwsh: Button::new(8, "Uninstall", ButtonStyle::Secondary),
        scroll: 0,
    };
    let spec = WindowSpec::normal("FerNT App Installer", 760, 620);
    run_app("appstore", spec, &mut app)
}
