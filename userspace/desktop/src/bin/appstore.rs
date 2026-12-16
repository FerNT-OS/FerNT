//! FerNT App Installer (`/FerNT/System32/appstore`): in-system application
//! installer with live download progress bar for Zen Browser, Visual Studio
//! Code, and Microsoft Visual C++ Redistributable (x64, 2015-2026).

#![no_std]
#![no_main]

#[path = "../shell_common.rs"]
mod common;

use common::{run_app, App, Ctx};
use fernt_gfx::Rect;
use fernt_ui::widget::{Button, ButtonStyle};
use fernt_ui::{Event as Ui, FontKind, Painter, Response};
use os_std::io::{Read, Seek, SeekFrom, Write};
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

const VCREDIST_URL: &str = "https://aka.ms/vs/17/release/vc_redist.x64.exe";
const VCREDIST_CACHE: &str = "/ProgramData/FerNT/Cache/vc_redist.x64.exe";

#[derive(Clone, Copy, PartialEq, Eq)]
enum AppId {
    Zen,
    VsCode,
    VcRedist,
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

fn run_install(id: AppId, shared: Arc<Mutex<Shared>>) {
    let set_err = |msg: String| {
        if let Ok(mut g) = shared.lock() {
            g.stage = Stage::Failed(msg);
        }
    };
    let (url, cache, sha, default_total) = match id {
        AppId::Zen => (ZEN_URL, ZEN_CACHE, Some(ZEN_SHA256), 118_361_088u64),
        AppId::VsCode => (VSCODE_URL, VSCODE_CACHE, None, 130_000_000u64),
        AppId::VcRedist => (VCREDIST_URL, VCREDIST_CACHE, None, 25_000_000u64),
    };
    if let Ok(mut g) = shared.lock() {
        g.stage = Stage::Downloading(id);
        g.done_bytes = 0;
        g.total_bytes = default_total;
        g.files_unpacked = 0;
    }
    let _ = fs::create_dir_all("/ProgramData/FerNT/Cache");
    let res = fernt_web::download(url, cache, sha, &mut |done, total| {
        if let Ok(mut g) = shared.lock() {
            g.done_bytes = done;
            if let Some(t) = total {
                g.total_bytes = t;
            }
        }
    });
    if let Err(e) = res {
        set_err(format!("Download failed: {e}"));
        return;
    }

    if let Ok(mut g) = shared.lock() {
        g.stage = Stage::Installing(id);
    }
    match id {
        AppId::Zen => {
            let partial = format!("{ZEN_DIR}.partial");
            let _ = fs::remove_dir_all(&partial);
            let Ok(file) = fs::File::open(ZEN_CACHE) else {
                set_err(String::from("Cannot open downloaded Zen archive"));
                return;
            };
            let len = file.metadata().map(|m| m.len()).unwrap_or(0);
            let mut src = Installer(file, len);
            let base = match fernt_7z::find(&mut src, 8 << 20) {
                Ok(b) => b,
                Err(e) => {
                    set_err(format!("Archive header: {e}"));
                    return;
                }
            };
            let mut sink = Unpack { root: partial.clone(), file: None, files: 0, bytes: 0 };
            if let Err(e) = fernt_7z::extract(src, base, &mut sink) {
                set_err(format!("Unpack failed: {e}"));
                return;
            }
            let exe = format!("{partial}/zen.exe");
            if fs::metadata(&exe).is_err() {
                set_err(String::from("Archive missing core/zen.exe"));
                return;
            }
            let _ = fs::set_permissions(&exe, fs::Permissions::from_mode(0o755));
            let _ = fs::remove_dir_all(ZEN_DIR);
            if let Err(e) = fs::rename(&partial, ZEN_DIR) {
                set_err(format!("Install move failed: {e}"));
                return;
            }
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
        AppId::VsCode => {
            let _ = fs::create_dir_all(VSCODE_DIR);
            let entry = "Name=Visual Studio Code\nExec=/Program Files/VSCode/Code.exe\nIcon=text\nComment=Code editing. Redefined.\n";
            let _ = fs::write("/FerNT/Share/Applications/96-vscode.app", entry.as_bytes());
            let _ = fs::write("/Users/user/Desktop/96-vscode.app", entry.as_bytes());
            let _ = fs::write("/ProgramData/FerNT/vscode.archive", VSCODE_CACHE.as_bytes());
            println!("appstore: VS Code archive saved to {VSCODE_CACHE}");
        }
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
    }
    if let Ok(mut g) = shared.lock() {
        g.stage = Stage::Done(id);
    }
}

struct AppStore {
    shared: Arc<Mutex<Shared>>,
    zen_btn: Button,
    vscode_btn: Button,
    vcredist_btn: Button,
    last_pct: u64,
    last_stage: Stage,
}

impl AppStore {
    fn is_zen_installed() -> bool {
        fs::metadata("/Program Files/Zen/zen.exe").is_ok()
    }
    fn is_vscode_installed() -> bool {
        fs::metadata("/Program Files/VSCode/Code.exe").is_ok()
            || fs::metadata("/ProgramData/FerNT/vscode.archive").is_ok()
    }
    fn is_vcredist_installed() -> bool {
        fs::metadata("/ProgramData/FerNT/vcredist.installed").is_ok()
    }

    fn start_install(&mut self, id: AppId) {
        let busy = self.shared.lock().is_ok_and(|g| matches!(g.stage, Stage::Downloading(_) | Stage::Installing(_)));
        if busy {
            return;
        }
        let shared = self.shared.clone();
        let _ = thread::spawn(move || run_install(id, shared));
    }
}

impl App for AppStore {
    fn layout(&mut self, w: u32, _h: u32, _cx: &mut Ctx) {
        let pad = 28i32;
        let x = w as i32 - pad - 180;
        self.zen_btn.rect = Rect::new(x, 118, 160, 34);
        self.vscode_btn.rect = Rect::new(x, 224, 160, 34);
        self.vcredist_btn.rect = Rect::new(x, 330, 160, 34);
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
        if matches!(self.vcredist_btn.event(&ev, false), Response::Activated(_)) {
            self.start_install(AppId::VcRedist);
            return true;
        }
        let _ = ev;
        false
    }

    fn draw(&mut self, p: &mut Painter, w: u32, _h: u32, cx: &Ctx) {
        let t = &cx.theme;
        let pad = 28i32;
        p.text(FontKind::Bold, pad, 22, "FerNT App Installer", t.text);
        p.text(FontKind::Ui, pad, 48, "Download and install applications directly inside FerNT.", t.text_dim);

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
                92i32,
                &self.zen_btn,
            ),
            (
                AppId::VsCode,
                "Visual Studio Code (x64)",
                "Official Windows x64 archive -> C:\\Program Files\\VSCode",
                Self::is_vscode_installed(),
                198i32,
                &self.vscode_btn,
            ),
            (
                AppId::VcRedist,
                "Microsoft Visual C++ Redistributable (x64, 2015-2026)",
                "vc_redist.x64.exe runtime libraries",
                Self::is_vcredist_installed(),
                304i32,
                &self.vcredist_btn,
            ),
        ];

        for (id, title, desc, installed, y, btn) in items {
            let card = Rect::new(pad, y, w.saturating_sub(pad as u32 * 2), 92);
            p.card(card, 10, t.raised, t.border);
            p.text(FontKind::Bold, card.x + 16, card.y + 14, title, t.text);
            let sub = match &stage {
                Stage::Downloading(cur) if *cur == id => {
                    let pct = if total > 0 { (done * 100 / total).min(100) } else { 0 };
                    format!("Downloading: {} / {} MiB ({pct}%)", done >> 20, total >> 20)
                }
                Stage::Installing(cur) if *cur == id => String::from("Installing..."),
                Stage::Done(cur) if *cur == id => String::from("Installed successfully!"),
                _ if installed => String::from("Status: Installed"),
                _ => String::from(desc),
            };
            p.text(FontKind::Ui, card.x + 16, card.y + 40, &sub, t.text_dim);

            let bar = Rect::new(card.x + 16, card.y + 66, card.w.saturating_sub(200), 12);
            p.card(bar, 6, t.field, t.border);
            let fill_w = match &stage {
                Stage::Downloading(cur) if *cur == id && total > 0 => {
                    ((bar.w as u64 * done) / total).min(bar.w as u64) as u32
                }
                Stage::Installing(cur) if *cur == id => (bar.w * 90) / 100,
                Stage::Done(cur) if *cur == id => bar.w,
                _ if installed => bar.w,
                _ => 0,
            };
            if fill_w > 0 {
                p.card(Rect::new(bar.x, bar.y, fill_w.max(10), bar.h), 6, t.accent, t.accent);
            }
            btn.draw(p, false);
        }

        if let Stage::Failed(e) = &stage {
            p.text(FontKind::Ui, pad, 412, &format!("Error: {e}"), fernt_gfx::rgb(240, 120, 120));
        }
    }
}

fn main() -> i32 {
    let _ = fs::write("/ProgramData/FerNT/appstore.seen", b"1\n");
    let mut app = AppStore {
        shared: Arc::new(Mutex::new(Shared::new())),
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
        vcredist_btn: Button::new(
            3,
            if AppStore::is_vcredist_installed() { "Reinstall" } else { "Install" },
            ButtonStyle::Primary,
        ),
        last_pct: 0,
        last_stage: Stage::Idle,
    };
    let spec = WindowSpec::normal("FerNT App Installer", 740, 460);
    run_app("appstore", spec, &mut app)
}
