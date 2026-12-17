//! Files (`/system/bin/files`): the FerNT file manager, laid out like
//! Windows 11 File Explorer (command bar, breadcrumb address bar, search box,
//! navigation pane, sortable details columns and a status bar). Everything
//! goes through `os_std::fs` on the mounted file systems (NTFS `/`, FAT32
//! `/boot`, tmpfs `/tmp` and `/run`, devfs `/dev`).
//!
//! Double click / Enter opens: folders are entered, programs started,
//! other files shown in a text (or hex) viewer. A row dragged onto a folder
//! row or a place (Home, Desktop, a volume) moves the file or folder there.
//! Tool bar and keys: Back (Alt+Left), Up (Backspace), Home, New folder
//! (Ctrl+N), Rename (F2), Delete (Del: moves to the Trash; in the Trash it
//! deletes permanently), Restore from the Trash, Properties (Ctrl+I),
//! Refresh (F5, also picks up USB sticks plugged in), hidden files (Ctrl+H).
//!
//! Several files at once: Ctrl+click toggles a row, Shift+click (or
//! Shift+arrows) selects a range, a rubber band dragged over empty space
//! selects the rows it touches, Ctrl+A selects all. Copy (Ctrl+C), Cut
//! (Ctrl+X) and Paste (Ctrl+V), Delete, Pack into a tar archive (Ctrl+P),
//! Extract here (Ctrl+E: tar, tar.gz, zip, 7z, gz) and dragging act on the
//! whole selection. The context menu (right click) has "Open with": a file
//! opens with the program the user chose for its type, else with what
//! `/system/share/applications/*.app` registers (`Handles=`), else by itself
//! (text viewer, hex viewer, image viewer, audio and video players, PDF viewer,
//! default browser for other pictures and pages).

#![no_std]
#![no_main]

#[path = "../audio_view.rs"]
mod audio_view;
#[path = "../shell_common.rs"]
mod common;
#[path = "../fileops.rs"]
mod fileops;
#[path = "../image_view.rs"]
mod image_view;
#[path = "../pdf_view.rs"]
mod pdf_view;
#[path = "../video_view.rs"]
mod video_view;

use common::{become_user, human_size, run_app, system_tz, App, Ctx, USER_HOME};
use fernt_filekit::openwith::{self, Builtin, Choices, Handler, Target};
use fernt_filekit::{classify, select, Kind};
use fernt_gfx::Rect;
use fernt_input::{button, key, modifier};
use fernt_ui::layout::{contains, inset, split_bottom, split_left, split_top};
use fernt_ui::time::Tz;
use fernt_ui::widget::{
    Button, ButtonStyle, Checkbox, Column, Dialog, ListItem, ListView, Menu, MenuItem, ScrollView, TextField,
};
use fernt_ui::{icon, Align, Event as Ui, FontKind, Icon, Painter, Response};
use os_std::fs::{self, Metadata};
use os_std::prelude::*;
use os_std::process::Command;
use os_std::time::{Duration, Instant};
use os_std::{env, system, thread};
use prism_client::WindowSpec;

os_std::entry!(main);

const COMMAND_BAR: u32 = 48;
const NAV_BAR: u32 = 40;
const TOOLBAR: u32 = COMMAND_BAR + NAV_BAR;
const SIDEBAR: u32 = 212;
const SIDEBAR_NARROW: u32 = 176;
const STATUS: u32 = 28;
const HEADER_H: u32 = 28;
const ROW_H: u32 = 28;
const PREVIEW_LIMIT: usize = 256 * 1024;

const D_NEW: u32 = 1;
const D_RENAME: u32 = 2;
const D_DELETE: u32 = 3;
/// The desktop user's trash (freedesktop.org layout): deleted files in
/// `files/`, where each came from in `info/<name>.trashinfo`.
const TRASH: &str = "/Users/user/.local/share/Trash";
const TRASH_FILES: &str = "/Users/user/.local/share/Trash/files";
const D_INFO: u32 = 4;
#[derive(Clone)]
struct Place {
    label: String,
    path: String,
    icon: Icon,
    heading: Option<&'static str>,
    gap_before: bool,
}

/// Mounted volumes other than `/` for the side bar. USB sticks and disks
/// the media manager mounted show their volume label.
fn volume_places() -> Vec<Place> {
    let Ok(mounts) = system::mounts() else { return Vec::new() };
    let media = fernt_abi::media::parse(&fs::read_to_string(fernt_abi::media::STATUS_PATH).unwrap_or_default());
    let mut next_letter = b'D';
    let mut out = Vec::new();
    for m in mounts.iter() {
        let path = system::field_str(&m.path);
        let fstype = system::field_str(&m.fstype);
        // Like Windows: the EFI system partition (/Boot), devfs (/Device) and
        // tmpfs system mounts are not drive letters. Only real data volumes
        // mounted for the user (/media, /mnt) appear under This PC.
        let real_fs = matches!(fstype, "ntfs" | "fat32" | "exfat" | "ext4");
        let user_volume = path.starts_with("/media/") || path.starts_with("/mnt/");
        if path == "/" || !real_fs || !user_volume {
            continue;
        }
        let volume = media.iter().flat_map(|d| d.volumes.iter()).find(|v| v.mount.as_deref() == Some(&path[..]));
        let label = if let Some(v) = volume {
            let name = v.name();
            let name = if name.is_empty() { "Local Disk" } else { name };
            let l = format!("{name} ({}:)", next_letter as char);
            if next_letter < b'Z' {
                next_letter += 1;
            }
            l
        } else {
            let l = format!("Local Disk ({}:)", next_letter as char);
            if next_letter < b'Z' {
                next_letter += 1;
            }
            l
        };
        out.push(Place { label, path: String::from(path), icon: Icon::Drive, heading: None, gap_before: false });
    }
    out
}

fn builtin_places() -> Vec<Place> {
    let home = USER_HOME;
    let quick = |name: &str, label: &str, icon: Icon, heading: Option<&'static str>| Place {
        label: String::from(label),
        path: format!("{home}/{name}"),
        icon,
        heading,
        gap_before: false,
    };
    let mut places = Vec::new();
    places.push(Place {
        label: String::from("Home"),
        path: String::from(home),
        icon: Icon::Home,
        heading: None,
        gap_before: false,
    });
    places.push(quick("Desktop", "Desktop", Icon::Computer, Some("Quick access")));
    places.push(quick("Downloads", "Downloads", Icon::Download, None));
    places.push(quick("Documents", "Documents", Icon::TextFile, None));
    places.push(quick("Pictures", "Pictures", Icon::Picture, None));
    places.push(quick("Music", "Music", Icon::Music, None));
    places.push(quick("Videos", "Videos", Icon::Video, None));
    places.push(Place {
        label: String::from("Local Disk (C:)"),
        path: String::from("/"),
        icon: Icon::Drive,
        heading: Some("This PC"),
        gap_before: true,
    });
    places
}

fn load_places() -> Vec<Place> {
    let mut places = builtin_places();
    places.extend(volume_places());
    places.push(Place {
        label: String::from("Recycle Bin"),
        path: String::from(TRASH_FILES),
        icon: Icon::Trash,
        heading: None,
        gap_before: true,
    });
    places
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tool {
    Back,
    Forward,
    Up,
    Home,
    NewFolder,
    Cut,
    Copy,
    Paste,
    Rename,
    Delete,
    Restore,
    Info,
    View,
    Refresh,
}

const COMMAND_TOOLS: [(Tool, Icon, &str); 9] = [
    (Tool::NewFolder, Icon::NewFolder, "New"),
    (Tool::Cut, Icon::Cut, "Cut"),
    (Tool::Copy, Icon::Copy, "Copy"),
    (Tool::Paste, Icon::Paste, "Paste"),
    (Tool::Rename, Icon::Rename, "Rename"),
    (Tool::Delete, Icon::Trash, "Delete"),
    (Tool::Info, Icon::Info, "Properties"),
    (Tool::View, Icon::View, "View"),
    (Tool::Restore, Icon::Restart, "Restore"),
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum SortKey {
    Name,
    Modified,
    Type,
    Size,
}

impl SortKey {
    fn column(self) -> usize {
        match self {
            SortKey::Name => 0,
            SortKey::Modified => 1,
            SortKey::Type => 2,
            SortKey::Size => 3,
        }
    }
}

const NAV_TOOLS: [(Tool, Icon, &str); 4] = [
    (Tool::Back, Icon::Back, "Back"),
    (Tool::Forward, Icon::Forward, "Forward"),
    (Tool::Up, Icon::Up, "Up"),
    (Tool::Refresh, Icon::Refresh, "Refresh"),
];

const BUTTON_W: u32 = 34;
const COMMAND_H: u32 = COMMAND_BAR - 12;

fn tool_label(t: Tool) -> &'static str {
    match t {
        Tool::NewFolder => "New",
        Tool::Cut => "Cut",
        Tool::Copy => "Copy",
        Tool::Paste => "Paste",
        Tool::Rename => "Rename",
        Tool::Delete => "Delete",
        Tool::Info => "Properties",
        Tool::Restore => "Restore",
        Tool::View => "View",
        _ => "",
    }
}

/// Command bar groups separated by a vertical divider.
fn command_group(t: Tool) -> u8 {
    match t {
        Tool::NewFolder => 0,
        Tool::Cut | Tool::Copy | Tool::Paste => 1,
        Tool::Rename | Tool::Delete => 2,
        Tool::Info | Tool::Restore => 3,
        Tool::View => 4,
        _ => 4,
    }
}

fn tool_hint(t: Tool) -> &'static str {
    match t {
        Tool::Back => "Back (Alt+Left)",
        Tool::Forward => "Forward (Alt+Right)",
        Tool::Up => "Up one level (Backspace)",
        Tool::Home => "Home",
        Tool::NewFolder => "New folder (Ctrl+N)",
        Tool::Cut => "Cut (Ctrl+X)",
        Tool::Copy => "Copy (Ctrl+C)",
        Tool::Paste => "Paste (Ctrl+V)",
        Tool::Rename => "Rename (F2)",
        Tool::Delete => "Delete (Del)",
        Tool::Restore => "Restore from the Recycle Bin",
        Tool::Info => "Properties (Ctrl+I)",
        Tool::View => "Show or hide hidden files (Ctrl+H)",
        Tool::Refresh => "Refresh (F5)",
    }
}

fn command_width(t: Tool) -> u32 {
    match t {
        Tool::NewFolder => 92,
        Tool::Cut => 76,
        Tool::Copy => 84,
        Tool::Paste => 86,
        Tool::Rename => 104,
        Tool::Delete => 88,
        Tool::Info => 114,
        Tool::Restore => 102,
        Tool::View => 82,
        _ => 90,
    }
}

#[derive(Clone)]
struct Entry {
    name: String,
    meta: Option<Metadata>,
    /// Modification time in Unix seconds (0 when unavailable).
    modified: i64,
    /// The icon of a .lnk or .app shortcut in this row.
    shortcut_icon: Option<Icon>,
}

/// A Windows program (.exe): run by winrun even without the executable bit,
/// which downloads and FAT32 volumes do not set.
fn is_win_program(name: &str) -> bool {
    name.to_ascii_lowercase().ends_with(".exe")
}

/// A Windows shell link file.
fn is_link(name: &str) -> bool {
    name.to_ascii_lowercase().ends_with(".lnk")
}

impl Entry {
    fn is_dir(&self) -> bool {
        self.meta.as_ref().is_some_and(|m| m.is_dir())
    }

    fn is_program(&self) -> bool {
        self.meta.as_ref().is_some_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    }

    fn kind(&self) -> (&'static str, Icon) {
        let Some(m) = &self.meta else { return ("Unreadable", Icon::File) };
        let ft = m.file_type();
        if m.is_dir() {
            ("Folder", Icon::Folder)
        } else if m.is_symlink() {
            ("Symbolic link", Icon::Link)
        } else if ft.is_char_device() || ft.is_block_device() {
            ("Device", Icon::Device)
        } else if let Some(icon) = self.shortcut_icon {
            ("Shortcut", icon)
        } else if self.is_program() || is_win_program(&self.name) {
            ("Program", Icon::Program)
        } else {
            let k = classify(&self.name);
            let icon = match k {
                Kind::Image => Icon::Picture,
                Kind::Audio => Icon::Music,
                Kind::Video => Icon::Video,
                Kind::Text | Kind::Source | Kind::Html | Kind::Pdf => Icon::TextFile,
                _ => Icon::File,
            };
            (k.label(), icon)
        }
    }

    fn file_kind(&self) -> Kind {
        classify(&self.name)
    }
}

struct Preview {
    path: String,
    lines: Vec<String>,
    view: ScrollView,
    close: Button,
    hex: bool,
}

struct FileDrag {
    index: usize,
    start: (i32, i32),
    pointer: (i32, i32),
    moved: bool,
}

struct Files {
    cwd: String,
    back: Vec<String>,
    forward: Vec<String>,
    entries: Vec<Entry>,
    all_entries: Vec<Entry>,
    list: ListView,
    path: TextField,
    path_focus: bool,
    search: TextField,
    search_focus: bool,
    search_clear: Rect,
    crumb_hits: Vec<(Rect, String)>,
    crumb_hover: Option<usize>,
    commands: Vec<(Tool, Button)>,
    cmd_seps: Vec<i32>,
    nav: Vec<(Tool, Button)>,
    places: Vec<Place>,
    place_hover: Option<usize>,
    place_scroll: i32,
    sort_key: SortKey,
    sort_asc: bool,
    hidden: Checkbox,
    status: String,
    status_error: bool,
    dialog: Option<Dialog>,
    preview: Option<Preview>,
    /// The audio player, shown in place of the list.
    player: Option<audio_view::AudioView>,
    /// The PDF viewer, shown in place of the list.
    pdf: Option<pdf_view::PdfView>,
    /// The image viewer, shown in place of the list.
    image: Option<image_view::ImageView>,
    /// The video player, shown in place of the list.
    video: Option<video_view::VideoView>,
    drag: Option<FileDrag>,
    pending_move: Option<(String, Instant)>,
    tz: Tz,
    size: (u32, u32),
    hint: Option<&'static str>,
    /// Modifier keys as of the last key event (pointer events carry none).
    mods: u32,
    /// Where a Shift range starts.
    anchor: Option<usize>,
    /// Copied or cut paths and whether they are to be moved.
    clipboard: Option<(Vec<String>, bool)>,
    /// Applications registered for file types, the user's choices, and
    /// whether a default browser exists.
    handlers: Vec<Handler>,
    choices: Choices,
    browser: bool,
    menu: Option<ContextMenu>,
    band: Option<Band>,
    /// Names a pending delete dialog is about.
    delete_names: Vec<String>,
    /// `--open-with FILE`: the file whose open-with menu shows at start.
    open_with: Option<String>,
    /// `--open`: open the named file instead of showing its menu.
    open_now: bool,
}

const CHOICES_FILE: &str = "/Users/user/.config/fernt/openwith.conf";

/// What a context menu item does.
#[derive(Clone, Debug)]
enum Act {
    Open,
    SendToPhone,
    With(Target),
    Default(Target),
    Copy,
    Cut,
    Paste,
    Trash,
    Restore,
    Pack,
    Extract,
    Rename,
    Info,
    NewFolder,
    ToggleHidden,
}

struct ContextMenu {
    menu: Menu,
    acts: Vec<Act>,
}

/// A rubber band being dragged over the list.
struct Band {
    start: (i32, i32),
    pointer: (i32, i32),
    /// `list.content_y` of the start, so scrolling keeps the band anchored.
    start_content: i32,
    moved: bool,
}

fn load_handlers() -> Vec<Handler> {
    common::load_app_texts().iter().filter_map(|t| Handler::parse(t)).collect()
}

fn main() -> i32 {
    // Relative arguments are the caller's: resolve them before
    // become_user() changes the working directory.
    let caller_dir = env::current_dir().map(|d| d.display().to_string()).unwrap_or_else(|_| String::from("/"));
    become_user();
    // `files --open-with FILE` opens FILE's folder with its open-with
    // choices (Windows programs ask for that through SHOpenWithDialog).
    let args: Vec<String> = env::args().collect();
    if args.get(1).is_some_and(|arg| arg == "--share") && args.len() == 3 {
        let path = if args[2].starts_with('/') { args[2].clone() } else { join(&caller_dir, &args[2]) };
        return phone_share::run(&path);
    }
    // `files --open FILE` opens FILE's folder and then the file itself, as
    // a double click would (the launcher's search does that).
    let open_now = args.get(1).is_some_and(|a| a == "--open");
    let (start, open_with) = match args.get(1).map(String::as_str) {
        Some("--open-with" | "--open") if args.len() > 2 => {
            let full = if args[2].starts_with('/') { args[2].clone() } else { join(&caller_dir, &args[2]) };
            let file = full.trim_end_matches('/');
            let name = file.rsplit('/').next().unwrap_or(file);
            (parent(file), Some(String::from(name)))
        }
        Some(dir) => (String::from(dir), None),
        None => (String::from(USER_HOME), None),
    };
    let mut list = ListView::new(vec![
        Column::new("Name", 0, Align::Left),
        Column::new("Date modified", 142, Align::Left),
        Column::new("Type", 112, Align::Left),
        Column::new("Size", 82, Align::Right),
    ]);
    list.row_height = ROW_H;
    list.sort = Some((0, true));
    let _ = fs::create_dir_all(TRASH_FILES);
    let _ = fs::create_dir_all(format!("{TRASH}/info"));
    for name in ["Desktop", "Downloads", "Documents", "Pictures", "Music", "Videos"] {
        let _ = fs::create_dir_all(join(USER_HOME, name));
    }
    let mut search = TextField::new("");
    search.placeholder = String::from("Search");
    let mut f = Files {
        cwd: String::new(),
        back: Vec::new(),
        forward: Vec::new(),
        entries: Vec::new(),
        all_entries: Vec::new(),
        list,
        path: TextField::new(""),
        path_focus: false,
        search,
        search_focus: false,
        search_clear: Rect::EMPTY,
        crumb_hits: Vec::new(),
        crumb_hover: None,
        commands: COMMAND_TOOLS
            .iter()
            .map(|(t, i, label)| (*t, Button::new(0, label, ButtonStyle::Flat).with_icon(*i)))
            .collect(),
        cmd_seps: Vec::new(),
        nav: NAV_TOOLS.iter().map(|(t, i, _)| (*t, Button::new(0, "", ButtonStyle::Flat).with_icon(*i))).collect(),
        places: load_places(),
        place_hover: None,
        place_scroll: 0,
        sort_key: SortKey::Name,
        sort_asc: true,
        // A hidden file asked for with --open-with must be listed.
        hidden: Checkbox::new("Show hidden files", open_with.as_deref().is_some_and(|n| n.starts_with('.'))),
        status: String::new(),
        status_error: false,
        dialog: None,
        preview: None,
        player: None,
        pdf: None,
        image: None,
        video: None,
        drag: None,
        pending_move: None,
        tz: system_tz(),
        size: (0, 0),
        hint: None,
        mods: 0,
        anchor: None,
        clipboard: None,
        handlers: load_handlers(),
        choices: Choices::parse(&fs::read_to_string(CHOICES_FILE).unwrap_or_default()),
        browser: fs::read_to_string("/ProgramData/FerNT/default-browser").is_ok_and(|b| b.trim().starts_with('/')),
        menu: None,
        band: None,
        delete_names: Vec::new(),
        open_with,
        open_now,
    };
    f.navigate(&start, false);
    let spec = WindowSpec::normal(&format!("Files — {}", f.cwd), 860, 540);
    run_app("files", spec, &mut f)
}

fn join(dir: &str, name: &str) -> String {
    if dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    }
}

fn parent(path: &str) -> String {
    match path.trim_end_matches('/').rfind('/') {
        Some(0) | None => String::from("/"),
        Some(i) => String::from(&path[..i]),
    }
}

fn mode_string(mode: u32) -> String {
    let mut s = String::new();
    for shift in [6, 3, 0] {
        let m = mode >> shift;
        s.push(if m & 4 != 0 { 'r' } else { '-' });
        s.push(if m & 2 != 0 { 'w' } else { '-' });
        s.push(if m & 1 != 0 { 'x' } else { '-' });
    }
    s
}

fn normalize_path(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        "/"
    } else {
        trimmed
    }
}

fn location_name(path: &str) -> String {
    if path == TRASH_FILES {
        String::from("Recycle Bin")
    } else if path == "/" {
        String::from("Local Disk (C:)")
    } else if path == USER_HOME {
        String::from("Home")
    } else {
        String::from(path.trim_end_matches('/').rsplit('/').next().unwrap_or(path))
    }
}

fn search_placeholder(path: &str) -> String {
    format!("Search {}", location_name(path))
}

fn read_entries(path: &str, show_hidden: bool) -> os_std::error::Result<Vec<Entry>> {
    let mut entries: Vec<Entry> = fs::read_dir(path)?
        .map(|e| {
            let name = String::from(e.file_name());
            let meta = e.metadata().ok();
            let modified = meta.as_ref().and_then(|m| m.modified().ok()).map_or(0, |t| {
                t.duration_since(os_std::time::SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
            });
            let shortcut_icon = if meta.as_ref().is_some_and(|m| m.is_file()) {
                let full = join(path, &name);
                let lower = name.to_ascii_lowercase();
                if lower.ends_with(".lnk") {
                    common::load_link(&full).map(|a| a.icon)
                } else if lower.ends_with(".app") {
                    common::load_app(&full).map(|a| a.icon)
                } else {
                    None
                }
            } else {
                None
            };
            Entry { name, meta, modified, shortcut_icon }
        })
        .collect();
    if !show_hidden {
        entries.retain(|e| !e.name.starts_with('.'));
    }
    Ok(entries)
}

impl Files {
    fn set_status(&mut self, s: String, error: bool) {
        if error {
            eprintln!("files: {s}");
        }
        self.status = s;
        self.status_error = error;
    }

    /// Lists path; on success it becomes the current folder.
    fn navigate(&mut self, path: &str, remember: bool) -> bool {
        let path = normalize_path(path);
        self.all_entries = match read_entries(path, self.hidden.checked) {
            Ok(entries) => entries,
            Err(e) => {
                self.set_status(format!("Cannot open {path}: {e}"), true);
                return false;
            }
        };
        self.sort_entries();
        self.search.set_text("");
        self.search_focus = false;
        self.search.placeholder = search_placeholder(path);
        if remember && self.cwd != path {
            self.back.push(self.cwd.clone());
            self.forward.clear();
        }
        let changed_dir = self.cwd != path;
        self.cwd = String::from(path);
        self.path.set_text(path);
        self.path_focus = false;
        if changed_dir {
            self.list.clear_marks();
            self.drag = None;
            self.band = None;
        }
        self.rebuild_items(false);
        if changed_dir {
            self.list.select(if self.entries.is_empty() { None } else { Some(0) });
            self.list.scroll.offset = 0;
            self.anchor = self.list.selected();
            self.place_scroll = 0;
        }
        self.crumb_hover = None;
        self.status.clear();
        self.status_error = false;
        println!("files: listed {} ({} entries)", self.cwd, self.entries.len());
        true
    }

    fn sort_entries(&mut self) {
        let key = self.sort_key;
        let asc = self.sort_asc;
        self.all_entries.sort_by(|a, b| {
            let dirs = b.is_dir().cmp(&a.is_dir());
            if dirs != core::cmp::Ordering::Equal {
                return dirs;
            }
            let names = |x: &Entry, y: &Entry| x.name.to_ascii_lowercase().cmp(&y.name.to_ascii_lowercase());
            let ord = match key {
                SortKey::Name => names(a, b),
                SortKey::Modified => a.modified.cmp(&b.modified),
                SortKey::Type => a.kind().0.to_ascii_lowercase().cmp(&b.kind().0.to_ascii_lowercase()),
                SortKey::Size => {
                    let sa = a.meta.as_ref().filter(|m| !m.is_dir()).map_or(0, |m| m.len());
                    let sb = b.meta.as_ref().filter(|m| !m.is_dir()).map_or(0, |m| m.len());
                    sa.cmp(&sb)
                }
            };
            let ord = if asc { ord } else { ord.reverse() };
            ord.then_with(|| names(a, b))
        });
    }

    fn click_header(&mut self, column: usize) {
        let key = match column {
            0 => SortKey::Name,
            1 => SortKey::Modified,
            2 => SortKey::Type,
            3 => SortKey::Size,
            _ => return,
        };
        if self.sort_key == key {
            self.sort_asc = !self.sort_asc;
        } else {
            self.sort_key = key;
            self.sort_asc = true;
        }
        self.sort_entries();
        self.rebuild_items(false);
        let (w, h) = self.size;
        self.layout_inner(w, h);
    }

    /// Rebuilds the visible rows from all_entries and the search filter.
    fn rebuild_items(&mut self, keep_index: bool) {
        let query = self.search.text().trim().to_ascii_lowercase();
        let prev_index = self.list.selected();
        let selected_name = prev_index.and_then(|i| self.entries.get(i)).map(|e| e.name.clone());
        let marked_names: Vec<String> =
            self.list.marked().iter().filter_map(|&i| self.entries.get(i)).map(|e| e.name.clone()).collect();
        self.entries = if query.is_empty() {
            self.all_entries.clone()
        } else {
            self.all_entries.iter().filter(|e| e.name.to_ascii_lowercase().contains(&query)).cloned().collect()
        };
        let items = self
            .entries
            .iter()
            .map(|e| {
                let (kind, ic) = e.kind();
                let size = match &e.meta {
                    Some(m) if !m.is_dir() => human_size(m.len()),
                    _ => String::new(),
                };
                let l = self.tz.local(e.modified);
                let modified = format!("{:04}-{:02}-{:02} {:02}:{:02}", l.year, l.month, l.day, l.hour, l.minute);
                ListItem::new(Some(ic), &[&e.name, &modified, kind, &size])
            })
            .collect();
        self.list.set_items(items);
        self.list.sort = Some((self.sort_key.column(), self.sort_asc));
        let by_name = selected_name.as_deref().and_then(|name| self.entries.iter().position(|e| e.name == name));
        let new_sel = by_name.or_else(|| {
            if keep_index {
                if self.entries.is_empty() {
                    None
                } else {
                    Some(prev_index.unwrap_or(0).min(self.entries.len() - 1))
                }
            } else if !query.is_empty() && !self.entries.is_empty() {
                Some(0)
            } else {
                None
            }
        });
        self.list.select(new_sel);
        if !marked_names.is_empty() {
            let rows: Vec<usize> = self
                .entries
                .iter()
                .enumerate()
                .filter(|(_, e)| marked_names.iter().any(|n| n == &e.name))
                .map(|(i, _)| i)
                .collect();
            self.list.set_marked(&rows);
        }
        self.anchor = new_sel;
    }

    fn apply_search(&mut self) {
        self.rebuild_items(false);
        self.status.clear();
        self.status_error = false;
        let (w, h) = self.size;
        self.layout_inner(w, h);
    }

    fn typing(&self) -> bool {
        self.path_focus || self.search_focus
    }

    fn refresh(&mut self) {
        let cwd = self.cwd.clone();
        match read_entries(&cwd, self.hidden.checked) {
            Ok(entries) => {
                self.all_entries = entries;
                self.sort_entries();
                self.rebuild_items(true);
                self.status.clear();
                self.status_error = false;
            }
            Err(e) => self.set_status(format!("Cannot open {cwd}: {e}"), true),
        }
        // Volumes mounted meanwhile (a USB stick plugged in).
        self.places = load_places();
        let (w, h) = self.size;
        self.layout_inner(w, h);
    }

    fn selected(&self) -> Option<&Entry> {
        self.list.selected().and_then(|i| self.entries.get(i))
    }

    /// The folder a drag at (`x`, `y`) would drop into: another row that is
    /// a folder, or a place in the side bar.
    fn drop_folder(&self, x: i32, y: i32, source: usize) -> Option<(String, String)> {
        if let Some(i) = self.list.row_at(x, y) {
            if i != source {
                let e = self.entries.get(i)?;
                if e.is_dir() {
                    return Some((join(&self.cwd, &e.name), e.name.clone()));
                }
            }
            return None;
        }
        for (r, place) in self.place_rects().iter().zip(&self.places) {
            if contains(r, x, y) {
                let path = place.path.trim_end_matches('/');
                if path != self.cwd.trim_end_matches('/') {
                    return Some((String::from(path), place.label.clone()));
                }
            }
        }
        None
    }

    fn move_named(&mut self, name: &str, target: &str, label: &str) -> Result<String, String> {
        let from = join(&self.cwd, name);
        let to = join(target, name);
        if fs::symlink_metadata(&to).is_ok() {
            return Err(format!("\"{name}\" already exists in {label}"));
        }
        let is_dir = fs::symlink_metadata(&from).is_ok_and(|m| m.is_dir());
        let moved = if is_dir {
            fs::rename(&from, &to).map(|_| ())
        } else {
            match fs::rename(&from, &to) {
                Ok(()) => Ok(()),
                // Another volume: rename cannot cross file systems.
                Err(_) => fs::copy(&from, &to).map(|_| ()).and_then(|_| fs::remove_file(&from)),
            }
        };
        match moved {
            Ok(()) => {
                println!("files: moved {from} to {to}");
                Ok(format!("Moved {name} to {label}"))
            }
            Err(err) => Err(format!("Cannot move {from}: {err}")),
        }
    }

    fn open(&mut self, i: usize, cx: &mut Ctx) {
        let Some(e) = self.entries.get(i) else { return };
        let path = join(&self.cwd, &e.name);
        if e.is_dir() {
            if self.navigate(&path, true) {
                cx.title = Some(format!("Files — {}", self.cwd));
            }
        } else if e.is_program() || is_win_program(&e.name) || e.name.ends_with(".app") || is_link(&e.name) {
            let shortcut = if e.name.ends_with(".app") {
                common::load_app(&path)
            } else if is_link(&e.name) {
                common::load_link(&path)
            } else {
                None
            };
            let command = if let Some(app) = &shortcut {
                if is_link(&e.name) {
                    let mut c = Command::new("/FerNT/System32/run-app");
                    c.arg(&app.exec).args(&app.args);
                    if !app.workdir.is_empty() {
                        c.env("FERNT_WINRUN_CWD", &app.workdir);
                    }
                    c
                } else {
                    let windows = is_win_program(&app.exec);
                    let mut c = Command::new(if windows { "/FerNT/System32/winrun" } else { &app.exec });
                    if windows {
                        c.arg(&app.exec);
                    }
                    c
                }
            } else if e.is_program() || is_win_program(&e.name) {
                let windows = is_win_program(&path);
                let mut c = Command::new(if windows { "/FerNT/System32/winrun" } else { &path });
                if windows {
                    c.arg(&path);
                }
                c
            } else {
                self.set_status(format!("Invalid application shortcut: {path}"), true);
                return;
            };
            self.spawn(command, &e.name.clone(), &path);
        } else {
            let (name, kind) = (e.name.clone(), e.file_kind());
            match openwith::default_target(&name, kind, &self.handlers, &self.choices, self.browser) {
                Some(t) => self.run_target(&path, &t),
                None => {
                    let what = fernt_filekit::kind::extension(&name)
                        .map_or(String::from("this kind of file"), |x| format!(".{x} files"));
                    self.set_status(
                        format!("No application is registered for {what}: add Handles=... to an application's .app file, or use Open with > Hex viewer"),
                        true,
                    );
                }
            }
        }
    }

    fn spawn(&mut self, command: Command, name: &str, path: &str) {
        match command.spawn() {
            Ok(child) => {
                let pid = child.id();
                self.set_status(format!("Started {name} as process {pid}"), false);
                println!("files: started program {path} as process {pid}");
                thread::spawn(move || {
                    let _ = child.wait();
                });
            }
            Err(err) => self.set_status(format!("Cannot start {path}: {err}"), true),
        }
    }

    /// Opens `path` the way `target` says.
    fn run_target(&mut self, path: &str, target: &Target) {
        match target {
            Target::Builtin(Builtin::Viewer) => self.preview(String::from(path), false),
            Target::Builtin(Builtin::Hex) => self.preview(String::from(path), true),
            Target::Builtin(Builtin::Browser) => {
                let mut c = Command::new("/FerNT/System32/open");
                c.arg(path);
                let name = path.rsplit('/').next().unwrap_or(path).to_string();
                self.spawn(c, &name, path);
            }
            Target::Builtin(Builtin::Extract) => self.extract_paths(&[String::from(path)]),
            Target::Builtin(Builtin::Image) => {
                self.close_viewers();
                self.image = Some(image_view::ImageView::open(path));
                self.set_status(format!("Viewing {path}"), false);
                let (w, h) = self.size;
                self.layout_inner(w, h);
            }
            Target::Builtin(Builtin::Pdf) => {
                self.close_viewers();
                match pdf_view::PdfView::open(path) {
                    Ok(v) => {
                        self.pdf = Some(v);
                        self.set_status(format!("Viewing {path}"), false);
                    }
                    Err(e) => self.set_status(format!("Cannot open {path}: {e}"), true),
                }
                let (w, h) = self.size;
                self.layout_inner(w, h);
            }
            Target::Builtin(Builtin::Video) => {
                self.close_viewers();
                match video_view::VideoView::open(path) {
                    Ok(v) => {
                        self.video = Some(v);
                        self.set_status(format!("Playing {path}"), false);
                    }
                    Err(e) => self.set_status(format!("Cannot play {path}: {e}"), true),
                }
                let (w, h) = self.size;
                self.layout_inner(w, h);
            }
            Target::Builtin(Builtin::Player) => {
                self.close_viewers();
                match audio_view::AudioView::open(path) {
                    Ok(v) => {
                        self.player = Some(v);
                        self.set_status(format!("Playing {path}"), false);
                    }
                    Err(e) => self.set_status(format!("Cannot play {path}: {e}"), true),
                }
                let (w, h) = self.size;
                self.layout_inner(w, h);
            }
            Target::Exec(exec) => {
                let windows = is_win_program(exec);
                let mut c = Command::new(if windows { "/FerNT/System32/winrun" } else { exec });
                if windows {
                    c.arg(exec);
                }
                c.arg(path);
                println!("files: opening {path} with {exec}");
                let name = path.rsplit('/').next().unwrap_or(path).to_string();
                self.spawn(c, &name, path);
            }
        }
    }

    /// A viewer (text, hex, the player or PDF) covers the list.
    fn viewing(&self) -> bool {
        self.preview.is_some()
            || self.player.is_some()
            || self.pdf.is_some()
            || self.image.is_some()
            || self.video.is_some()
    }

    fn close_viewers(&mut self) {
        self.preview = None;
        self.player = None;
        self.pdf = None;
        self.image = None;
        self.video = None;
    }

    fn preview(&mut self, path: String, force_hex: bool) {
        self.player = None;
        self.pdf = None;
        self.image = None;
        self.video = None;
        let data = match fs::read(&path) {
            Ok(d) => d,
            Err(e) => {
                self.set_status(format!("Cannot open {path}: {e}"), true);
                return;
            }
        };
        let shown = &data[..data.len().min(PREVIEW_LIMIT)];
        let text = core::str::from_utf8(shown).ok().filter(|t| !t.contains('\0') && !force_hex);
        let (lines, hex) = match text {
            Some(t) => (t.lines().map(|l| l.replace('\t', "    ")).collect::<Vec<_>>(), false),
            None => {
                let mut v = Vec::new();
                for (row, chunk) in shown[..shown.len().min(16 * 1024)].chunks(16).enumerate() {
                    let hexs: Vec<String> = chunk.iter().map(|b| format!("{b:02x}")).collect();
                    let ascii: String =
                        chunk.iter().map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '.' }).collect();
                    v.push(format!("{:08x}  {:<47}  {}", row * 16, hexs.join(" "), ascii));
                }
                (v, true)
            }
        };
        println!("files: opened {} ({} bytes, {})", path, data.len(), if hex { "hex view" } else { "text view" });
        let mut note = format!("Viewing {} ({})", path, human_size(data.len() as u64));
        if data.len() > PREVIEW_LIMIT {
            note.push_str(", first 256 KiB");
        }
        self.set_status(note, false);
        self.preview = Some(Preview {
            path,
            lines,
            view: ScrollView::default(),
            close: Button::new(0, "Close", ButtonStyle::Secondary),
            hex,
        });
        let (w, h) = self.size;
        self.layout_inner(w, h);
    }

    fn in_trash(&self) -> bool {
        self.cwd == TRASH_FILES || self.cwd.starts_with(&format!("{TRASH_FILES}/"))
    }

    /// Moves `name` (in the current folder) into the Trash under a free
    /// name, recording where it came from. Fails across volumes (the Trash
    /// is on the root file system).
    fn move_to_trash(&self, name: &str) -> Result<String, String> {
        let from = join(&self.cwd, name);
        let _ = fs::create_dir_all(TRASH_FILES);
        let _ = fs::create_dir_all(format!("{TRASH}/info"));
        let free = |n: &str| {
            fs::symlink_metadata(join(TRASH_FILES, n)).is_err()
                && fs::metadata(format!("{TRASH}/info/{n}.trashinfo")).is_err()
        };
        let trashed = (1..)
            .map(|i| if i == 1 { String::from(name) } else { format!("{name}.{i}") })
            .find(|n| free(n))
            .unwrap_or_default();
        fs::rename(&from, join(TRASH_FILES, &trashed)).map_err(|e| format!("{e}"))?;
        let when = os_std::time::SystemTime::now()
            .duration_since(os_std::time::SystemTime::UNIX_EPOCH)
            .map_or(String::new(), |d| self.tz.local(d.as_secs() as i64).iso());
        let info = format!("[Trash Info]\nPath={from}\nDeletionDate={when}\n");
        if let Err(e) = fs::write(format!("{TRASH}/info/{trashed}.trashinfo"), info.as_bytes()) {
            // Without its record the file could not be restored: put it back.
            let _ = fs::rename(join(TRASH_FILES, &trashed), &from);
            return Err(format!("{e}"));
        }
        Ok(format!("Moved {name} to the Trash"))
    }

    /// Puts `name` from the Trash back where it was deleted from.
    fn restore_from_trash(&self, name: &str) -> Result<String, String> {
        let info_path = format!("{TRASH}/info/{name}.trashinfo");
        let info = fs::read_to_string(&info_path).map_err(|_| format!("{name}: where it came from is unknown"))?;
        let to = info
            .lines()
            .find_map(|l| l.strip_prefix("Path="))
            .map(String::from)
            .ok_or_else(|| format!("{name}: where it came from is unknown"))?;
        if fs::symlink_metadata(&to).is_ok() {
            return Err(format!("{to} exists already; rename it first"));
        }
        let _ = fs::create_dir_all(&parent(&to));
        fs::rename(join(TRASH_FILES, name), &to).map_err(|e| format!("Cannot restore {to}: {e}"))?;
        let _ = fs::remove_file(&info_path);
        Ok(format!("Restored {to}"))
    }

    fn tool(&mut self, t: Tool, cx: &mut Ctx) {
        match t {
            Tool::Back => {
                self.close_viewers();
                while let Some(prev) = self.back.pop() {
                    let cur = self.cwd.clone();
                    if self.navigate(&prev, false) {
                        self.forward.push(cur);
                        break;
                    }
                }
            }
            Tool::Forward => {
                self.close_viewers();
                while let Some(next) = self.forward.pop() {
                    let cur = self.cwd.clone();
                    if self.navigate(&next, false) {
                        self.back.push(cur);
                        break;
                    }
                }
            }
            Tool::Cut => self.copy_selection(true, cx),
            Tool::Copy => self.copy_selection(false, cx),
            Tool::Paste => self.paste(cx),
            Tool::Up => {
                if self.cwd != "/" {
                    self.close_viewers();
                    let p = parent(&self.cwd);
                    self.navigate(&p, true);
                }
            }
            Tool::Home => {
                self.close_viewers();
                self.navigate(USER_HOME, true);
            }
            Tool::Refresh => self.refresh(),
            Tool::View => self.open_view_menu(cx),
            Tool::NewFolder => {
                self.dialog = Some(
                    Dialog::new(
                        D_NEW,
                        "New folder",
                        &format!("Create a folder in {}", self.cwd),
                        &[("Cancel", ButtonStyle::Secondary), ("Create", ButtonStyle::Primary)],
                    )
                    .with_input("New folder", "Folder name"),
                );
            }
            Tool::Rename => {
                if let Some(e) = self.selected() {
                    let name = e.name.clone();
                    self.dialog = Some(
                        Dialog::new(
                            D_RENAME,
                            "Rename",
                            &format!("New name for \"{name}\""),
                            &[("Cancel", ButtonStyle::Secondary), ("Rename", ButtonStyle::Primary)],
                        )
                        .with_input(&name, "Name"),
                    );
                }
            }
            Tool::Delete => self.trash_selection(),
            Tool::Restore => {
                if self.in_trash() {
                    let names = self.chosen_names();
                    if !names.is_empty() {
                        let (mut done, mut last, mut failure) = (0usize, String::new(), None);
                        for name in &names {
                            match self.restore_from_trash(name) {
                                Ok(m) => {
                                    println!("files: {m}");
                                    last = m;
                                    done += 1;
                                }
                                Err(e) => {
                                    failure = Some(e);
                                    break;
                                }
                            }
                        }
                        self.refresh();
                        let (msg, err) = match failure {
                            Some(e) => (e, true),
                            None => (if done == 1 { last } else { format!("Restored {done} item(s)") }, false),
                        };
                        self.set_status(msg, err);
                    }
                }
            }
            Tool::Info => {
                if let Some(e) = self.selected() {
                    let path = join(&self.cwd, &e.name);
                    let msg = match fs::symlink_metadata(&path) {
                        Ok(m) => {
                            let time = |t: os_std::error::Result<os_std::time::SystemTime>| {
                                t.ok()
                                    .and_then(|t| t.duration_since(os_std::time::SystemTime::UNIX_EPOCH).ok())
                                    .map_or(String::from("-"), |d| self.tz.local(d.as_secs() as i64).iso())
                            };
                            let mode = m.permissions().mode();
                            let target = if m.is_symlink() {
                                fs::read_link(&path).map(|p| format!("\nPoints to: {}", p.as_str())).unwrap_or_default()
                            } else {
                                String::new()
                            };
                            format!(
                                "Location: {}\nType: {}\nSize: {} ({} bytes)\nPermissions: {} ({:04o})\nOwner: uid {}, gid {}\nInode {} on volume {}, {} link(s)\nModified: {}\nAccessed: {}{}",
                                self.cwd,
                                e.kind().0,
                                human_size(m.len()),
                                m.len(),
                                mode_string(mode),
                                mode & 0o7777,
                                m.uid(),
                                m.gid(),
                                m.ino(),
                                m.dev(),
                                m.nlink(),
                                time(m.modified()),
                                time(m.accessed()),
                                target
                            )
                        }
                        Err(err) => format!("Cannot read the properties: {err}"),
                    };
                    let title = e.name.clone();
                    self.dialog = Some(Dialog::new(D_INFO, &title, &msg, &[("Close", ButtonStyle::Primary)]));
                }
            }
        }
        cx.title = Some(format!("Files — {}", self.cwd));
        let (w, h) = self.size;
        self.layout_inner(w, h);
    }

    fn dialog_done(&mut self, tag: u32, input: String) {
        let sel = self.selected().map(|e| e.name.clone());
        let result = match tag {
            D_NEW => {
                let name = input.trim();
                if name.is_empty() || name.contains('/') {
                    Err(format!("\"{name}\" is not a valid folder name"))
                } else {
                    let p = join(&self.cwd, name);
                    fs::create_dir(&p)
                        .map(|_| format!("Created folder {p}"))
                        .map_err(|e| format!("Cannot create {p}: {e}"))
                }
            }
            D_RENAME => match sel {
                Some(old) => {
                    let new = input.trim();
                    if new.is_empty() || new.contains('/') {
                        Err(format!("\"{new}\" is not a valid name"))
                    } else {
                        let (from, to) = (join(&self.cwd, &old), join(&self.cwd, new));
                        fs::rename(&from, &to)
                            .map(|_| format!("Renamed {old} to {new}"))
                            .map_err(|e| format!("Cannot rename {from}: {e}"))
                    }
                }
                None => return,
            },
            D_DELETE => {
                let names = core::mem::take(&mut self.delete_names);
                let mut failed = None;
                for name in &names {
                    let p = join(&self.cwd, name);
                    match remove_any(&p) {
                        Ok(()) if self.in_trash() => {
                            let _ = fs::remove_file(format!("{TRASH}/info/{name}.trashinfo"));
                        }
                        Ok(()) => {}
                        Err(e) => {
                            failed = Some(format!("Cannot delete {p}: {e}"));
                            break;
                        }
                    }
                }
                match failed {
                    Some(f) => Err(f),
                    None => Ok(format!("Deleted {} item(s)", names.len())),
                }
            }
            _ => return,
        };
        let select_after =
            if result.is_ok() && (tag == D_NEW || tag == D_RENAME) { Some(String::from(input.trim())) } else { None };
        let (msg, err) = match result {
            Ok(m) => (m, false),
            Err(m) => (m, true),
        };
        println!("files: {msg}");
        self.refresh();
        if let Some(name) = select_after {
            if let Some(i) = self.entries.iter().position(|e| e.name == name) {
                self.list.clear_marks();
                self.list.select(Some(i));
                self.anchor = Some(i);
            }
        }
        self.set_status(msg, err);
    }

    fn layout_inner(&mut self, w: u32, h: u32) {
        let full = Rect::new(0, 0, w, h);
        let (command, rest) = split_top(full, COMMAND_BAR);
        let (nav, rest) = split_top(rest, NAV_BAR);
        let (rest, _status) = split_bottom(rest, STATUS);
        let side_w = sidebar_width(w);
        let (side, main) = split_left(rest, side_w);
        let _ = command;
        let in_trash = self.in_trash();
        let chosen = self.list.chosen();
        let has_sel = !chosen.is_empty();
        let single_sel = chosen.len() == 1;

        // Command bar: labeled buttons when they fit, compact icon buttons otherwise.
        let (labeled_gap, labeled_group_gap) = (3u32, 13u32);
        let mut need = 10u32;
        let mut prev_group = None;
        for (t, _) in &self.commands {
            if *t == Tool::Restore && !in_trash {
                continue;
            }
            if let Some(pg) = prev_group {
                need += if pg != command_group(*t) { labeled_group_gap } else { labeled_gap };
            }
            need += command_width(*t);
            prev_group = Some(command_group(*t));
        }
        need += 8;
        let compact = need > w;
        let (gap, group_gap) = if compact { (2u32, 9u32) } else { (labeled_gap, labeled_group_gap) };
        let mut count = 0u32;
        let mut gaps_total = 0u32;
        let mut prev_group = None;
        for (t, _) in &self.commands {
            if *t == Tool::Restore && !in_trash {
                continue;
            }
            if let Some(pg) = prev_group {
                gaps_total += if pg != command_group(*t) { group_gap } else { gap };
            }
            prev_group = Some(command_group(*t));
            count += 1;
        }
        let compact_w = ((w.saturating_sub(20 + gaps_total)) / count.max(1)).clamp(22, 36);
        let mut seps = Vec::new();
        let mut x = 10i32;
        let mut prev_group = None;
        for (t, b) in &mut self.commands {
            if *t == Tool::Restore && !in_trash {
                b.rect = Rect::EMPTY;
                b.enabled = false;
                continue;
            }
            b.label = if compact { String::new() } else { String::from(tool_label(*t)) };
            if let Some(pg) = prev_group {
                if pg != command_group(*t) {
                    x += group_gap as i32;
                    seps.push(x - (group_gap as i32) / 2);
                } else {
                    x += gap as i32;
                }
            }
            let width = if compact { compact_w } else { command_width(*t) };
            b.rect = Rect::new(x, 6, width, COMMAND_H);
            b.enabled = match t {
                Tool::Rename | Tool::Info => single_sel,
                Tool::Delete | Tool::Cut | Tool::Copy => has_sel,
                Tool::Paste => self.clipboard.is_some(),
                Tool::Restore => in_trash && has_sel,
                _ => true,
            };
            x += width as i32;
            prev_group = Some(command_group(*t));
        }
        self.cmd_seps = seps;

        // Navigation bar: history buttons, address bar and search box.
        let mut nx = 10i32;
        for (t, b) in &mut self.nav {
            b.rect = Rect::new(nx, nav.y + 4, BUTTON_W, NAV_BAR - 8);
            b.enabled = match t {
                Tool::Back => !self.back.is_empty(),
                Tool::Forward => !self.forward.is_empty(),
                Tool::Up => self.cwd != "/",
                _ => true,
            };
            nx += BUTTON_W as i32 + 2;
        }
        let addr_x = nx + 6;
        let right = (w as i32 - 10).max(0);
        let avail = (right - addr_x).max(0) as u32;
        let gap = if avail > 32 { 8 } else { 0 };
        let usable = avail.saturating_sub(gap);
        let min_addr = 76.min(usable / 2);
        let search_w = ((usable * 36 / 100).clamp(88, 240)).min(usable.saturating_sub(min_addr));
        let addr_w = usable.saturating_sub(search_w);
        let field_h = NAV_BAR - 10;
        self.path.rect = Rect::new(addr_x, nav.y + 5, addr_w, field_h);
        self.search.rect = Rect::new(addr_x + addr_w as i32 + gap as i32, nav.y + 5, search_w, field_h);
        self.search_clear = Rect::new(
            self.search.rect.right() as i32 - 26,
            self.search.rect.y + 4,
            20,
            self.search.rect.h.saturating_sub(8),
        );
        self.hidden.rect = Rect::EMPTY;
        if side.w > 0 {
            let vp = places_viewport(side);
            let (_, content_h) = places_geom(&self.places, side, 0);
            let max_scroll = (content_h - vp.h as i32).max(0);
            self.place_scroll = self.place_scroll.clamp(0, max_scroll);
        } else {
            self.place_scroll = 0;
        }
        self.list.rect = inset(main, 0);
        if let Some(pl) = &mut self.player {
            pl.layout(main);
        }
        if let Some(v) = &mut self.pdf {
            v.layout(main);
        }
        if let Some(v) = &mut self.image {
            v.layout(main);
        }
        if let Some(v) = &mut self.video {
            v.layout(main);
        }
        if let Some(p) = &mut self.preview {
            let (head, body) = split_top(main, 44);
            p.close.rect = Rect::new(head.right() as i32 - 96, head.y + 6, 84, 32);
            p.view.rect = Rect::new(body.x, body.y, body.w, body.h);
            p.view.set_content_height(p.lines.len() as u32 * 20 + 20);
        }
        if let Some(d) = &mut self.dialog {
            let fonts = fernt_ui::Fonts::load();
            d.layout(full, &fonts);
        }
    }

    fn place_rects(&self) -> Vec<Rect> {
        let (w, h) = self.size;
        let full = Rect::new(0, 0, w, h);
        let rest = split_top(full, TOOLBAR).1;
        let side = split_left(split_bottom(rest, STATUS).0, sidebar_width(w)).0;
        if side.w == 0 {
            return Vec::new();
        }
        let vp = places_viewport(side);
        let (geom, _) = places_geom(&self.places, side, self.place_scroll);
        geom.into_iter()
            .map(|(r, _)| {
                let clipped = r.intersect(&vp);
                if clipped.w > 0 && clipped.h > 0 {
                    clipped
                } else {
                    Rect::EMPTY
                }
            })
            .collect()
    }
}

fn sidebar_width(w: u32) -> u32 {
    if w < 480 {
        0
    } else if w < 700 {
        SIDEBAR_NARROW
    } else {
        SIDEBAR
    }
}

fn places_viewport(side: Rect) -> Rect {
    Rect::new(side.x, side.y + 4, side.w, side.h.saturating_sub(6))
}

fn places_geom(places: &[Place], side: Rect, scroll: i32) -> (Vec<(Rect, Option<(i32, &'static str)>)>, i32) {
    let vp = places_viewport(side);
    let mut y = vp.y + 6 - scroll;
    let mut out = Vec::with_capacity(places.len());
    for place in places {
        if place.gap_before {
            y += 10;
        }
        let mut heading = None;
        if let Some(text) = place.heading {
            heading = Some((y, text));
            y += 24;
        }
        let r = Rect::new(side.x + 6, y, side.w.saturating_sub(12), 30);
        y += 32;
        out.push((r, heading));
    }
    let content_h = y + scroll + 8 - vp.y;
    (out, content_h.max(0))
}

/// Selection, clipboard, pack and extract, and the context menu.
impl Files {
    /// Names of the marked rows, or of the selected row.
    fn chosen_names(&self) -> Vec<String> {
        self.list.chosen().into_iter().filter_map(|i| self.entries.get(i)).map(|e| e.name.clone()).collect()
    }

    fn chosen_paths(&self) -> Vec<String> {
        self.chosen_names().iter().map(|n| join(&self.cwd, n)).collect()
    }

    fn describe_selection(&mut self) {
        let chosen = self.list.chosen();
        if chosen.len() > 1 {
            println!("files: {} items selected", chosen.len());
        }
    }

    fn note_result(&mut self, r: Result<String, String>) {
        let (msg, err) = match r {
            Ok(m) => (m, false),
            Err(m) => (m, true),
        };
        println!("files: {msg}");
        self.refresh();
        self.set_status(msg, err);
    }

    fn copy_selection(&mut self, cut: bool, cx: &mut Ctx) {
        let paths = self.chosen_paths();
        if paths.is_empty() {
            return;
        }
        let n = paths.len();
        let Some(entry) = prism_client::proto::clipboard_files_entry(&paths, cut) else {
            self.set_status(String::from("Selection is too large for the clipboard"), true);
            return;
        };
        self.clipboard = Some((paths.clone(), cut));
        cx.file_clipboard = Some((paths, cut));
        cx.clipboard_entries = Some(vec![entry]);
        self.set_status(format!("{} {n} item(s): paste with Ctrl+V", if cut { "Cut" } else { "Copied" }), false);
        println!("files: {} {n} item(s)", if cut { "cut" } else { "copied" });
        let (w, h) = self.size;
        self.layout_inner(w, h);
    }

    fn paste(&mut self, cx: &mut Ctx) {
        let Some((paths, cut)) = self.clipboard.clone() else {
            self.set_status(String::from("Nothing to paste"), true);
            return;
        };
        let (mut done, mut failure) = (0usize, None);
        let mut processed = 0usize;
        for p in &paths {
            let name = p.rsplit('/').next().unwrap_or(p);
            let source_is_dir = fs::symlink_metadata(p).is_ok_and(|m| m.is_dir());
            if source_is_dir && select::is_inside(&self.cwd, p) {
                failure = Some(format!("Cannot put the folder {name} into itself"));
                break;
            }
            if cut && parent(p) == self.cwd.trim_end_matches('/') {
                processed += 1;
                continue;
            }
            let cwd = self.cwd.clone();
            let free = select::free_name(name, |n| fs::symlink_metadata(join(&cwd, n)).is_ok());
            let to = join(&cwd, &free);
            let r = if cut {
                fs::rename(p, &to)
                    .map_err(|e| e.to_string())
                    .or_else(|_| fileops::copy_tree(p, &to).and_then(|_| remove_any(p)))
            } else {
                fileops::copy_tree(p, &to).map(|_| ())
            };
            match r {
                Ok(()) => {
                    done += 1;
                    processed += 1;
                }
                Err(e) => {
                    failure = Some(format!("Cannot {} {name}: {e}", if cut { "move" } else { "copy" }));
                    break;
                }
            }
        }
        if cut {
            let remaining = &paths[processed..];
            if remaining.is_empty() {
                self.clipboard = None;
                cx.file_clipboard = None;
                cx.clipboard_entries = Some(Vec::new());
            } else if processed > 0 {
                let remaining = remaining.to_vec();
                if let Some(entry) = prism_client::proto::clipboard_files_entry(&remaining, true) {
                    self.clipboard = Some((remaining.clone(), true));
                    cx.file_clipboard = Some((remaining, true));
                    cx.clipboard_entries = Some(vec![entry]);
                }
            }
        }
        let r = match failure {
            Some(f) => Err(f),
            None => Ok(format!("{} {done} item(s)", if cut { "Moved" } else { "Pasted" })),
        };
        if let Ok(m) = &r {
            println!("files: pasted: {m}");
        }
        self.note_result(r);
        let (w, h) = self.size;
        self.layout_inner(w, h);
    }

    fn trash_selection(&mut self) {
        let names = self.chosen_names();
        if names.is_empty() {
            return;
        }
        if !self.in_trash() {
            let mut why = None;
            let mut done = 0;
            for n in &names {
                match self.move_to_trash(n) {
                    Ok(_) => done += 1,
                    Err(w) => {
                        why = Some(w);
                        break;
                    }
                }
            }
            match why {
                None => {
                    self.note_result(Ok(format!("Moved {} item(s) to the Trash", names.len())));
                    return;
                }
                Some(w) => {
                    self.delete_names = names[done..].to_vec();
                    self.refresh();
                    self.ask_delete(&format!(" They cannot go to the Trash ({w})."));
                    return;
                }
            }
        }
        self.delete_names = names;
        self.ask_delete("");
    }

    fn ask_delete(&mut self, reason: &str) {
        let n = self.delete_names.len();
        let what = match (n, self.delete_names.first()) {
            (1, Some(name)) => format!("\"{name}\""),
            _ => format!("{n} items"),
        };
        let msg = format!("Delete {what} permanently? This cannot be undone. Folders are deleted with everything inside them.{reason}");
        self.dialog = Some(Dialog::new(
            D_DELETE,
            "Delete",
            &msg,
            &[("Cancel", ButtonStyle::Secondary), ("Delete", ButtonStyle::Danger)],
        ));
    }

    fn pack_selection(&mut self) {
        let names = self.chosen_names();
        if names.is_empty() {
            return;
        }
        let base = if names.len() == 1 { names[0].clone() } else { String::from("archive") };
        let cwd = self.cwd.clone();
        let out_name = select::free_name(&format!("{base}.tar"), |n| fs::symlink_metadata(join(&cwd, n)).is_ok());
        let out = join(&cwd, &out_name);
        let r = fileops::pack(&cwd, &names, &out).map(|n| format!("Packed {n} item(s) into {out_name}"));
        self.note_result(r);
    }

    fn extract_paths(&mut self, paths: &[String]) {
        let (mut done, mut failure) = (0usize, None);
        for p in paths {
            let name = p.rsplit('/').next().unwrap_or(p);
            // A folder named after the archive, next to it.
            let stem = ["tar.gz", "tgz", "tar", "zip", "7z", "gz"]
                .iter()
                .find_map(|ext| name.to_ascii_lowercase().strip_suffix(&format!(".{ext}")).map(|s| s.len()))
                .map_or(name, |len| &name[..len]);
            let dir = parent(p);
            let free = select::free_name(stem, |n| fs::symlink_metadata(join(&dir, n)).is_ok());
            match fileops::extract(p, &join(&dir, &free)) {
                Ok(n) => {
                    println!("files: extracted {name} into {free} ({n} files)");
                    done += n;
                }
                Err(e) => {
                    failure = Some(format!("Cannot extract {name}: {e}"));
                    break;
                }
            }
        }
        let r = match failure {
            Some(f) => Err(f),
            None => Ok(format!("Extracted {done} file(s)")),
        };
        self.note_result(r);
    }

    fn extract_selection(&mut self) {
        let paths: Vec<String> =
            self.chosen_names().into_iter().filter(|n| fileops::is_archive(n)).map(|n| join(&self.cwd, &n)).collect();
        if paths.is_empty() {
            self.set_status(String::from("Select an archive (tar, tar.gz, zip, 7z, gz) to extract"), true);
            return;
        }
        self.extract_paths(&paths);
    }

    fn save_choices(&mut self) {
        let _ = fs::create_dir_all("/Users/user/.config/fernt");
        if let Err(e) = fs::write(CHOICES_FILE, self.choices.render().as_bytes()) {
            self.set_status(format!("Cannot save the choice: {e}"), true);
        }
    }

    fn open_view_menu(&mut self, cx: &mut Ctx) {
        let label = if self.hidden.checked { "Hide hidden files" } else { "Show hidden files" };
        let items = vec![MenuItem::new(label, Some(Icon::View)).hint("Ctrl+H")];
        let mut menu = Menu::new(items);
        let (w, h) = menu.size(&cx.fonts);
        let (sw, _sh) = self.size;
        let bx =
            self.commands.iter().find(|(t, _)| *t == Tool::View).map_or(sw as i32 - w as i32 - 8, |(_, b)| b.rect.x);
        let mx = bx.min(sw as i32 - w as i32 - 4).max(4);
        menu.rect = Rect::new(mx, COMMAND_BAR as i32 + 2, w, h);
        self.menu = Some(ContextMenu { menu, acts: vec![Act::ToggleHidden] });
    }

    fn open_context_menu(&mut self, x: i32, y: i32, fonts: &fernt_ui::Fonts) {
        let mut items: Vec<MenuItem> = Vec::new();
        let mut acts: Vec<Act> = Vec::new();
        let add = |items: &mut Vec<MenuItem>, acts: &mut Vec<Act>, item: MenuItem, act: Act| {
            items.push(item);
            acts.push(act);
        };
        let chosen = self.chosen_names();
        let has_clip = self.clipboard.is_some();
        if let [name] = chosen.as_slice() {
            let entry = self.entries.iter().find(|e| &e.name == name);
            let is_dir = entry.is_some_and(|e| e.is_dir());
            let icon = entry.map_or(Icon::File, |e| e.kind().1);
            add(&mut items, &mut acts, MenuItem::new("Open", Some(icon)), Act::Open);
            if !is_dir {
                add(&mut items, &mut acts, MenuItem::new("Send to phone…", Some(Icon::Share)), Act::SendToPhone);
                let kind = classify(name);
                let list = openwith::candidates(name, kind, &self.handlers, self.browser);
                let current = openwith::default_target(name, kind, &self.handlers, &self.choices, self.browser);
                for (n, c) in list.iter().enumerate() {
                    let mut item = MenuItem::new(&format!("Open with {}", c.label), None);
                    if n == 0 {
                        item = item.separated();
                    }
                    add(&mut items, &mut acts, item, Act::With(c.target.clone()));
                }
                let ext = fernt_filekit::kind::extension(name).map_or(String::from("this type"), |x| format!(".{x}"));
                for c in list.iter().filter(|c| Some(&c.target) != current.as_ref()).take(3) {
                    add(
                        &mut items,
                        &mut acts,
                        MenuItem::new(&format!("Always open {ext} with {}", c.label), None),
                        Act::Default(c.target.clone()),
                    );
                }
            }
        } else if chosen.len() > 1 {
            let mut head = MenuItem::new(&format!("{} items selected", chosen.len()), None);
            head.enabled = false;
            add(&mut items, &mut acts, head, Act::Open);
        }
        if self.in_trash() && !chosen.is_empty() {
            add(&mut items, &mut acts, MenuItem::new("Restore", Some(Icon::Restart)), Act::Restore);
        }
        if !chosen.is_empty() {
            add(&mut items, &mut acts, MenuItem::new("Copy", Some(Icon::Copy)).hint("Ctrl+C").separated(), Act::Copy);
            add(&mut items, &mut acts, MenuItem::new("Cut", Some(Icon::Cut)).hint("Ctrl+X"), Act::Cut);
        }
        let mut paste = MenuItem::new("Paste", Some(Icon::Paste)).hint("Ctrl+V");
        paste.enabled = has_clip;
        if chosen.is_empty() {
            paste = paste.separated();
        }
        add(&mut items, &mut acts, paste, Act::Paste);
        if !chosen.is_empty() {
            add(
                &mut items,
                &mut acts,
                MenuItem::new("Pack into a tar archive", None).hint("Ctrl+P").separated(),
                Act::Pack,
            );
            if chosen.iter().any(|n| fileops::is_archive(n)) {
                add(&mut items, &mut acts, MenuItem::new("Extract here", None).hint("Ctrl+E"), Act::Extract);
            }
            if chosen.len() == 1 {
                add(
                    &mut items,
                    &mut acts,
                    MenuItem::new("Rename", Some(Icon::Rename)).hint("F2").separated(),
                    Act::Rename,
                );
            }
            let trash_label = if self.in_trash() { "Delete permanently" } else { "Move to Trash" };
            add(&mut items, &mut acts, MenuItem::new(trash_label, Some(Icon::Trash)).hint("Del").danger(), Act::Trash);
            if chosen.len() == 1 {
                add(&mut items, &mut acts, MenuItem::new("Properties", Some(Icon::Info)).hint("Ctrl+I"), Act::Info);
            }
        } else {
            add(
                &mut items,
                &mut acts,
                MenuItem::new("New folder", Some(Icon::NewFolder)).hint("Ctrl+N"),
                Act::NewFolder,
            );
        }
        let mut menu = Menu::new(items);
        let (w, h) = menu.size(fonts);
        let (sw, sh) = self.size;
        let mx = x.min(sw as i32 - w as i32 - 4).max(4);
        let my = y.min(sh as i32 - h as i32 - 4).max(4);
        menu.rect = Rect::new(mx, my, w, h);
        self.menu = Some(ContextMenu { menu, acts });
    }

    fn do_act(&mut self, act: Act, cx: &mut Ctx) {
        let first = self.list.chosen().first().copied();
        match act {
            Act::SendToPhone => {
                if let Some(name) = self.chosen_names().first() {
                    let path = join(&self.cwd, name);
                    let mut command = Command::new("/FerNT/System32/files");
                    command.arg("--share").arg(&path);
                    self.spawn(command, "file sharing", "/FerNT/System32/files");
                }
            }
            Act::Open => {
                if let Some(i) = first {
                    self.open(i, cx);
                }
            }
            Act::With(t) => {
                if let Some(name) = self.chosen_names().first() {
                    let path = join(&self.cwd, name);
                    self.run_target(&path, &t);
                }
            }
            Act::Default(t) => {
                if let Some(name) = self.chosen_names().first().cloned() {
                    let kind = classify(&name);
                    self.choices.set(&name, kind, t.clone());
                    self.save_choices();
                    let ext =
                        fernt_filekit::kind::extension(&name).map_or(String::from("this type"), |x| format!(".{x}"));
                    println!("files: default for {ext} set");
                    self.set_status(format!("{ext} files now open with the chosen program"), false);
                }
            }
            Act::Copy => self.copy_selection(false, cx),
            Act::Cut => self.copy_selection(true, cx),
            Act::Paste => self.paste(cx),
            Act::Trash => self.trash_selection(),
            Act::Restore => self.tool(Tool::Restore, cx),
            Act::Pack => self.pack_selection(),
            Act::Extract => self.extract_selection(),
            Act::Rename => self.tool(Tool::Rename, cx),
            Act::Info => self.tool(Tool::Info, cx),
            Act::NewFolder => self.tool(Tool::NewFolder, cx),
            Act::ToggleHidden => {
                self.hidden.checked = !self.hidden.checked;
                self.refresh();
                let msg = if self.hidden.checked { "Hidden files shown" } else { "Hidden files hidden" };
                self.set_status(String::from(msg), false);
            }
        }
        let (w, h) = self.size;
        self.layout_inner(w, h);
    }
}

#[path = "../phone_share.rs"]
mod phone_share;

fn remove_any(p: &str) -> Result<(), String> {
    match fs::symlink_metadata(p) {
        Ok(m) if m.is_dir() => fs::remove_dir_all(p),
        Ok(_) => fs::remove_file(p),
        Err(e) => Err(e),
    }
    .map_err(|e| e.to_string())
}

impl Files {
    fn breadcrumbs(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        out.push((String::from("This PC"), String::from("/")));
        if self.in_trash() {
            out.push((String::from("Recycle Bin"), String::from(TRASH_FILES)));
            if let Some(rest) = self.cwd.strip_prefix(TRASH_FILES) {
                let mut acc = String::from(TRASH_FILES);
                for part in rest.split('/').filter(|p| !p.is_empty()) {
                    acc.push('/');
                    acc.push_str(part);
                    out.push((String::from(part), acc.clone()));
                }
            }
        } else {
            let mut acc = String::new();
            for part in self.cwd.split('/').filter(|p| !p.is_empty()) {
                acc.push('/');
                acc.push_str(part);
                out.push((String::from(part), acc.clone()));
            }
        }
        out
    }

    fn items_summary(&self) -> String {
        let total = self.all_entries.len();
        if self.search.text().trim().is_empty() {
            let unit = if total == 1 { "item" } else { "items" };
            format!("{total} {unit}")
        } else {
            format!("{} of {} items", self.entries.len(), total)
        }
    }

    fn selection_summary(&self) -> Option<String> {
        let chosen = self.list.chosen();
        if chosen.is_empty() {
            return None;
        }
        if chosen.len() == 1 {
            let e = self.entries.get(chosen[0])?;
            let (kind, _) = e.kind();
            let size = match &e.meta {
                Some(m) if !m.is_dir() => format!(", {}", human_size(m.len())),
                _ => String::new(),
            };
            Some(format!("1 item selected: {} ({kind}{size})", e.name))
        } else {
            let bytes: u64 = chosen
                .iter()
                .filter_map(|&i| self.entries.get(i))
                .filter_map(|e| e.meta.as_ref())
                .filter(|m| !m.is_dir())
                .map(|m| m.len())
                .sum();
            Some(format!("{} items selected ({})", chosen.len(), human_size(bytes)))
        }
    }
}

impl App for Files {
    fn layout(&mut self, w: u32, h: u32, cx: &mut Ctx) {
        self.size = (w, h);
        self.layout_inner(w, h);
        // `--open-with`: select the file and show its menu once the list
        // has its place.
        if let Some(name) = self.open_with.take() {
            if let Some(i) = self.entries.iter().position(|e| e.name == name) {
                self.list.clear_marks();
                self.list.select(Some(i));
                if self.open_now {
                    self.open(i, cx);
                } else {
                    let r = self.list.rect;
                    let fonts = cx.fonts;
                    self.open_context_menu(r.x + r.w as i32 / 3, r.y + 40, &fonts);
                }
            } else {
                self.set_status(format!("{name}: not found"), true);
            }
        }
    }

    fn event(&mut self, ev: Ui, cx: &mut Ctx) -> bool {
        let fonts = cx.fonts;
        self.clipboard = cx.file_clipboard.clone();
        if let Ui::Key(k) = ev {
            self.mods = k.mods;
        }
        // The context menu takes everything while it is open.
        if let Some(cm) = &mut self.menu {
            match cm.menu.event(&ev) {
                Response::Activated(i) => {
                    let act = self.menu.take().and_then(|m| m.acts.get(i).cloned());
                    if let Some(a) = act {
                        self.do_act(a, cx);
                    }
                    return true;
                }
                Response::Cancelled => {
                    self.menu = None;
                    return true;
                }
                r => return r.needs_redraw() || !matches!(ev, Ui::PointerMove { .. }),
            }
        }
        // A dialog is modal.
        if let Some(d) = &mut self.dialog {
            let r = d.event_with_clipboard(&ev, &fonts, &mut cx.clipboard);
            match r {
                Response::Activated(b) => {
                    let (tag, input) = (d.tag, String::from(d.input_text()));
                    self.dialog = None;
                    let ok = b == 1 || (tag == D_INFO && b == 0);
                    if ok && tag != D_INFO {
                        self.dialog_done(tag, input);
                    }
                    let (w, h) = self.size;
                    self.layout_inner(w, h);
                    return true;
                }
                Response::Cancelled => {
                    self.dialog = None;
                    return true;
                }
                r => return r.needs_redraw(),
            }
        }
        if let Some(v) = &mut self.video {
            let mut close = false;
            let redraw = v.event(&ev, &mut close);
            if close {
                self.video = None;
                self.status.clear();
                self.status_error = false;
                return true;
            }
            if !matches!(ev, Ui::PointerDown { .. } | Ui::PointerUp { .. } | Ui::PointerMove { .. } | Ui::Wheel { .. })
            {
                return redraw;
            }
            if let Some((x, y)) = ev.position() {
                if contains(&self.list.rect, x, y) {
                    return redraw;
                }
            }
        }
        if let Some(v) = &mut self.image {
            let mut close = false;
            let redraw = v.event(&ev, &mut close);
            if close {
                self.image = None;
                self.status.clear();
                self.status_error = false;
                return true;
            }
            if !matches!(ev, Ui::PointerDown { .. } | Ui::PointerUp { .. } | Ui::PointerMove { .. } | Ui::Wheel { .. })
            {
                return redraw;
            }
            if let Some((x, y)) = ev.position() {
                if contains(&self.list.rect, x, y) {
                    return redraw;
                }
            }
        }
        if let Some(v) = &mut self.pdf {
            let mut close = false;
            let redraw = v.event(&ev, &cx.fonts, &mut cx.clipboard, &mut close);
            if close {
                self.pdf = None;
                self.status.clear();
                self.status_error = false;
                return true;
            }
            // The tool bar and side bar stay usable while viewing.
            if !matches!(ev, Ui::PointerDown { .. } | Ui::PointerUp { .. } | Ui::PointerMove { .. } | Ui::Wheel { .. })
            {
                return redraw;
            }
            if let Some((x, y)) = ev.position() {
                if contains(&self.list.rect, x, y) {
                    return redraw;
                }
            }
        }
        if let Some(pl) = &mut self.player {
            let mut close = false;
            let redraw = pl.event(&ev, &mut close);
            if close {
                self.player = None;
                self.status.clear();
                self.status_error = false;
                return true;
            }
            // The tool bar and side bar stay usable while playing.
            if !matches!(ev, Ui::PointerDown { .. } | Ui::PointerUp { .. } | Ui::PointerMove { .. }) {
                return redraw;
            }
            if let Some((x, y)) = ev.position() {
                if contains(&self.list.rect, x, y) {
                    return redraw;
                }
            }
        }
        if let Some(p) = &mut self.preview {
            let mut close = false;
            let mut redraw = p.view.event(&ev).needs_redraw();
            match p.close.event(&ev, false) {
                Response::Activated(_) => close = true,
                r => redraw |= r.needs_redraw(),
            }
            if let Ui::Key(k) = ev {
                if k.down {
                    match k.key {
                        key::ESCAPE | key::BACKSPACE => close = true,
                        key::DOWN => redraw |= p.view.scroll.scroll_by(20),
                        key::UP => redraw |= p.view.scroll.scroll_by(-20),
                        key::PAGE_DOWN => redraw |= p.view.scroll.scroll_by(p.view.rect.h as i64 - 40),
                        key::PAGE_UP => redraw |= p.view.scroll.scroll_by(-(p.view.rect.h as i64 - 40)),
                        key::HOME => redraw |= p.view.scroll.scroll_to(0),
                        key::END => redraw |= p.view.scroll.scroll_to(i64::MAX),
                        _ => {}
                    }
                }
            }
            if close {
                self.preview = None;
                self.status.clear();
                self.status_error = false;
                return true;
            }
            // The tool bar and side bar stay usable while previewing.
            if !matches!(ev, Ui::PointerDown { .. } | Ui::PointerUp { .. } | Ui::PointerMove { .. }) {
                return redraw;
            }
            if let Some((x, y)) = ev.position() {
                if contains(&p.view.rect, x, y) || contains(&p.close.rect, x, y) {
                    return redraw;
                }
            }
        }
        let mut redraw = false;
        // A drag that started on a row: follow the pointer and move the
        // entry when it is released over a folder row or a place.
        match ev {
            Ui::PointerMove { x, y } => {
                if let Some(b) = &mut self.band {
                    b.pointer = (x, y);
                    if (x - b.start.0).abs().max((y - b.start.1).abs()) > 4 {
                        b.moved = true;
                    }
                    let (y0, y1) = (b.start_content, self.list.content_y(y));
                    let rows = select::rows_in_band(y0, y1, self.list.row_height, self.entries.len());
                    self.list.set_marked(&rows);
                    return true;
                }
                if let Some(d) = &mut self.drag {
                    d.pointer = (x, y);
                    if (x - d.start.0).abs().max((y - d.start.1).abs()) > 5 {
                        d.moved = true;
                    }
                }
            }
            Ui::PointerUp { x, y, button: b } if b == button::LEFT => {
                if let Some(band) = self.band.take() {
                    if band.moved {
                        if let Some(&first) = self.list.marked().first() {
                            self.anchor = Some(first);
                        }
                    }
                    self.describe_selection();
                    return true;
                }
                if let Some(d) = self.drag.take() {
                    if !d.moved && self.list.marked().len() > 1 && self.mods & (modifier::CTRL | modifier::SHIFT) == 0 {
                        // A plain click inside a multi-selection selects that row only.
                        self.list.clear_marks();
                        self.list.select(Some(d.index));
                        self.anchor = Some(d.index);
                        return true;
                    }
                    if d.moved {
                        if let Some((target, label)) = self.drop_folder(x, y, d.index) {
                            let names: Vec<String> = if self.list.is_marked(d.index) {
                                self.list
                                    .marked()
                                    .iter()
                                    .filter_map(|&i| self.entries.get(i))
                                    .map(|e| e.name.clone())
                                    .collect()
                            } else {
                                self.entries.get(d.index).map(|e| vec![e.name.clone()]).unwrap_or_default()
                            };
                            let mut result = Ok(String::new());
                            for name in &names {
                                result = self.move_named(name, &target, &label);
                                if result.is_err() {
                                    break;
                                }
                            }
                            self.refresh();
                            match result {
                                Ok(msg) => self.set_status(msg, false),
                                Err(msg) => self.set_status(msg, true),
                            }
                            let (w, h) = self.size;
                            self.layout_inner(w, h);
                        } else if let Some(entry) = self.entries.get(d.index) {
                            self.pending_move = Some((join(&self.cwd, &entry.name), Instant::now()));
                        }
                        return true;
                    }
                }
            }
            _ => {}
        }
        // Keyboard shortcuts.
        if let Ui::Key(k) = ev {
            if k.down {
                let tool = match k.key {
                    key::TAB => {
                        self.path_focus = !self.path_focus;
                        self.search_focus = false;
                        let cwd = self.cwd.clone();
                        self.path.set_text(&cwd);
                        if self.path_focus {
                            self.path.select_all();
                        }
                        return true;
                    }
                    key::L if k.ctrl() => {
                        self.path_focus = true;
                        self.search_focus = false;
                        let cwd = self.cwd.clone();
                        self.path.set_text(&cwd);
                        self.path.select_all();
                        let (w, h) = self.size;
                        self.layout_inner(w, h);
                        return true;
                    }
                    key::F if k.ctrl() => {
                        self.search_focus = true;
                        self.path_focus = false;
                        if !self.search.text().is_empty() {
                            self.search.select_all();
                        }
                        let (w, h) = self.size;
                        self.layout_inner(w, h);
                        return true;
                    }
                    key::BACKSPACE if !self.typing() => Some(Tool::Up),
                    key::UP if k.alt() && !self.typing() => Some(Tool::Up),
                    key::HOME if k.alt() && !self.typing() => Some(Tool::Home),
                    key::LEFT if k.alt() => Some(Tool::Back),
                    key::RIGHT if k.alt() => Some(Tool::Forward),
                    0x3B if !self.typing() => Some(Tool::Rename), // F2
                    0x3E => Some(Tool::Refresh),                  // F5
                    key::DELETE if !self.typing() => Some(Tool::Delete),
                    key::A if k.ctrl() && !self.typing() => {
                        self.list.mark_all();
                        self.describe_selection();
                        return true;
                    }
                    key::C if k.ctrl() && !self.typing() => {
                        self.copy_selection(false, cx);
                        return true;
                    }
                    key::X if k.ctrl() && !self.typing() => {
                        self.copy_selection(true, cx);
                        return true;
                    }
                    key::V if k.ctrl() && !self.typing() => {
                        self.paste(cx);
                        return true;
                    }
                    key::P if k.ctrl() && !self.typing() => {
                        self.pack_selection();
                        return true;
                    }
                    key::E if k.ctrl() && !self.typing() => {
                        self.extract_selection();
                        return true;
                    }
                    key::N if k.ctrl() && !self.typing() => Some(Tool::NewFolder),
                    key::I if k.ctrl() && !self.typing() => Some(Tool::Info),
                    key::H if k.ctrl() && !self.typing() => {
                        self.hidden.checked = !self.hidden.checked;
                        self.refresh();
                        return true;
                    }
                    _ => None,
                };
                if let Some(t) = tool {
                    self.tool(t, cx);
                    return true;
                }
            }
        }
        // Clicking the search clear button, a breadcrumb or another field.
        if let Ui::PointerDown { x, y, button: b, .. } = ev {
            if b == button::LEFT {
                if self.search.rect.w > 0 && !self.search.text().is_empty() && contains(&self.search_clear, x, y) {
                    self.search.set_text("");
                    self.search_focus = true;
                    self.path_focus = false;
                    self.apply_search();
                    return true;
                }
                if !self.path_focus && contains(&self.path.rect, x, y) {
                    let hit = self.crumb_hits.iter().find(|(r, _)| contains(r, x, y)).map(|(_, t)| t.clone());
                    if let Some(target) = hit {
                        self.close_viewers();
                        if self.navigate(&target, true) {
                            cx.title = Some(format!("Files — {}", self.cwd));
                        }
                        self.path_focus = false;
                        let (w, h) = self.size;
                        self.layout_inner(w, h);
                        return true;
                    }
                }
                let in_path = contains(&self.path.rect, x, y);
                let in_search = contains(&self.search.rect, x, y);
                if in_path != self.path_focus || in_search != self.search_focus {
                    let was_path = self.path_focus;
                    self.path_focus = in_path;
                    self.search_focus = in_search;
                    if in_path && !was_path {
                        let cwd = self.cwd.clone();
                        self.path.set_text(&cwd);
                        self.path.select_all();
                    }
                    redraw = true;
                }
            }
        }
        // Path field.
        match self.path.event_with_clipboard(&ev, self.path_focus, &fonts, &mut cx.clipboard) {
            Response::Submitted => {
                let target = String::from(self.path.text().trim());
                if self.navigate(&target, true) {
                    self.close_viewers();
                    cx.title = Some(format!("Files — {}", self.cwd));
                    self.path_focus = false;
                }
                let (w, h) = self.size;
                self.layout_inner(w, h);
                return true;
            }
            Response::Cancelled => {
                let cwd = self.cwd.clone();
                self.path.set_text(&cwd);
                self.path_focus = false;
                return true;
            }
            r => redraw |= r.needs_redraw(),
        }
        // Search field.
        match self.search.event_with_clipboard(&ev, self.search_focus, &fonts, &mut cx.clipboard) {
            Response::Changed => {
                self.apply_search();
                redraw = true;
            }
            Response::Submitted => {
                self.search_focus = false;
                redraw = true;
            }
            Response::Cancelled => {
                self.search.set_text("");
                self.search_focus = false;
                self.apply_search();
                return true;
            }
            r => redraw |= r.needs_redraw(),
        }
        // Command and navigation bars.
        let mut pressed = None;
        for (t, b) in self.nav.iter_mut().chain(self.commands.iter_mut()) {
            match b.event(&ev, false) {
                Response::Activated(_) => pressed = Some(*t),
                r => redraw |= r.needs_redraw(),
            }
        }
        if let Ui::PointerMove { x, y } = ev {
            let hint = self
                .nav
                .iter()
                .chain(self.commands.iter())
                .find(|(_, b)| b.rect.w > 0 && contains(&b.rect, x, y))
                .map(|(t, _)| tool_hint(*t));
            if hint != self.hint {
                self.hint = hint;
                redraw = true;
            }
            let crumb =
                if self.path_focus { None } else { self.crumb_hits.iter().position(|(r, _)| contains(r, x, y)) };
            if crumb != self.crumb_hover {
                self.crumb_hover = crumb;
                redraw = true;
            }
        }
        if matches!(ev, Ui::PointerLeave) {
            if self.hint.take().is_some() {
                redraw = true;
            }
            if self.crumb_hover.take().is_some() {
                redraw = true;
            }
        }
        if let Some(t) = pressed {
            self.tool(t, cx);
            return true;
        }
        // Places.
        let rects = self.place_rects();
        match ev {
            Ui::PointerMove { x, y } => {
                let h = rects.iter().position(|r| contains(r, x, y));
                if h != self.place_hover {
                    self.place_hover = h;
                    redraw = true;
                }
            }
            Ui::PointerLeave => {
                if self.place_hover.take().is_some() {
                    redraw = true;
                }
            }
            Ui::Wheel { x, y, dy } => {
                let (w, h) = self.size;
                let full = Rect::new(0, 0, w, h);
                let rest = split_top(full, TOOLBAR).1;
                let side = split_left(split_bottom(rest, STATUS).0, sidebar_width(w)).0;
                if side.w > 0 && contains(&side, x, y) {
                    let vp = places_viewport(side);
                    let (_, content_h) = places_geom(&self.places, side, 0);
                    let max_scroll = (content_h - vp.h as i32).max(0);
                    self.place_scroll = (self.place_scroll - dy * 44).clamp(0, max_scroll);
                    return true;
                }
            }
            Ui::PointerDown { x, y, button: b, .. } if b == button::LEFT => {
                if let Some(i) = rects.iter().position(|r| contains(r, x, y)) {
                    let target = self.places[i].path.clone();
                    self.close_viewers();
                    if self.navigate(&target, true) {
                        cx.title = Some(format!("Files — {}", self.cwd));
                    }
                    let (w, h) = self.size;
                    self.layout_inner(w, h);
                    return true;
                }
            }
            _ => {}
        }
        // Right click: the context menu (the row under the pointer joins the
        // selection unless it is already part of it).
        if let Ui::PointerDown { x, y, button: b, .. } = ev {
            if b == button::RIGHT && !self.viewing() && contains(&self.list.rect, x, y) {
                match self.list.row_at(x, y) {
                    Some(i) => {
                        if !self.list.is_marked(i) {
                            self.list.clear_marks();
                            self.list.select(Some(i));
                        }
                    }
                    None => {
                        self.list.clear_marks();
                        self.list.select(None);
                    }
                }
                self.open_context_menu(x, y, &fonts);
                return true;
            }
        }
        // A left press on a row: Ctrl toggles it, Shift selects a range,
        // otherwise it is a possible drag (the list also selects it).
        if let Ui::PointerDown { x, y, button: b, clicks } = ev {
            if b == button::LEFT && clicks == 1 && !self.viewing() {
                match self.list.row_at(x, y) {
                    Some(i) => {
                        let (ctrl, shift) = (self.mods & modifier::CTRL != 0, self.mods & modifier::SHIFT != 0);
                        if ctrl {
                            if self.list.marked().is_empty() {
                                if let Some(sel) = self.list.selected() {
                                    self.list.toggle_mark(sel);
                                }
                            }
                            self.list.toggle_mark(i);
                            self.list.select(Some(i));
                            self.anchor = Some(i);
                            self.describe_selection();
                            return true;
                        }
                        if shift {
                            let from = self.anchor.or(self.list.selected()).unwrap_or(i);
                            self.list.set_marked(&select::range(from, i));
                            self.list.select(Some(i));
                            self.describe_selection();
                            return true;
                        }
                        if !self.list.is_marked(i) {
                            self.list.clear_marks();
                        }
                        self.anchor = Some(i);
                        cx.drag_file = self.entries.get(i).map(|entry| join(&self.cwd, &entry.name));
                        self.drag = Some(FileDrag { index: i, start: (x, y), pointer: (x, y), moved: false });
                    }
                    None if self.list.in_body(x, y) && !self.entries.is_empty() => {
                        // Empty space: a rubber band.
                        if self.mods & (modifier::CTRL | modifier::SHIFT) == 0 {
                            self.list.clear_marks();
                        }
                        self.band = Some(Band {
                            start: (x, y),
                            pointer: (x, y),
                            start_content: self.list.content_y(y),
                            moved: false,
                        });
                    }
                    None => {}
                }
            }
        }
        // Column header click: sort by that column (toggle direction).
        if let Ui::PointerDown { x, y, button: b, .. } = ev {
            if b == button::LEFT && !self.viewing() {
                if let Some(col) = self.list.header_column_at(x, y) {
                    self.click_header(col);
                    return true;
                }
            }
        }
        // The list.
        match self.list.event(&ev, !self.typing()) {
            Response::Activated(i) => {
                self.open(i, cx);
                let (w, h) = self.size;
                self.layout_inner(w, h);
                return true;
            }
            Response::Changed => {
                let (w, h) = self.size;
                self.layout_inner(w, h);
                if let Ui::Key(k) = ev {
                    // Arrow keys: Shift extends the range from the anchor, plain keys drop it.
                    if k.shift() {
                        if let (Some(a), Some(c)) = (self.anchor.or(self.list.selected()), self.list.selected()) {
                            self.list.set_marked(&select::range(a, c));
                        }
                    } else {
                        self.list.clear_marks();
                        self.anchor = self.list.selected();
                    }
                }
                if self.list.marked().len() > 1 {
                    self.describe_selection();
                    return true;
                }
                redraw = true;
            }
            r => redraw |= r.needs_redraw(),
        }
        redraw
    }

    fn tick_ms(&self) -> Option<u64> {
        if self.player.is_some() {
            return Some(250);
        }
        if self.pdf.is_some() {
            return Some(100);
        }
        if self.video.is_some() {
            return Some(15);
        }
        if let Some(v) = &self.image {
            return Some(if v.animated() { 20 } else { 100 });
        }
        self.pending_move.as_ref().map(|_| 500)
    }

    fn tick(&mut self, _cx: &mut Ctx) -> bool {
        // The player's clock and seek bar move while it plays.
        let playing = self.player.as_mut().is_some_and(|p| p.needs_redraw())
            || self.pdf.as_mut().is_some_and(|v| v.needs_redraw())
            || self.image.as_mut().is_some_and(|v| v.needs_redraw())
            || self.video.as_mut().is_some_and(|v| v.needs_redraw());
        let Some((path, since)) = &self.pending_move else { return playing };
        if fs::symlink_metadata(path).is_err_and(|e| e.kind() == os_std::error::ErrorKind::NotFound) {
            self.pending_move = None;
            self.refresh();
            return true;
        }
        if since.elapsed() >= Duration::from_secs(10) {
            self.pending_move = None;
        }
        playing
    }

    fn file_drop(&mut self, path: &str, x: i32, y: i32, _cx: &mut Ctx) -> bool {
        if self.viewing() || self.dialog.is_some() || !path.starts_with('/') {
            return false;
        }
        let name = path.rsplit('/').next().unwrap_or("");
        if name.is_empty() || name == "." || name == ".." {
            return false;
        }
        let target = self
            .list
            .row_at(x, y)
            .and_then(|i| self.entries.get(i))
            .filter(|e| e.is_dir())
            .map(|e| join(&self.cwd, &e.name))
            .or_else(|| {
                self.place_rects()
                    .iter()
                    .zip(&self.places)
                    .find(|(r, _)| contains(r, x, y))
                    .map(|(_, p)| p.path.clone())
            })
            .or_else(|| contains(&self.list.rect, x, y).then(|| self.cwd.clone()));
        let Some(target) = target else { return false };
        let to = join(&target, name);
        if path == to || fs::symlink_metadata(&to).is_ok() {
            self.set_status(format!("Cannot move {name}: destination already exists"), true);
            return true;
        }
        let result = match fs::symlink_metadata(path) {
            Ok(meta) if meta.is_file() => {
                fs::rename(path, &to).or_else(|_| fs::copy(path, &to).map(|_| ()).and_then(|_| fs::remove_file(path)))
            }
            Ok(_) => fs::rename(path, &to),
            Err(e) => Err(e),
        };
        match result {
            Ok(()) => {
                self.refresh();
                self.set_status(format!("Moved {name} to {target}"), false);
            }
            Err(e) => self.set_status(format!("Cannot move {name}: {e}"), true),
        }
        true
    }

    fn draw(&mut self, p: &mut Painter, w: u32, h: u32, cx: &Ctx) {
        let t = cx.theme;
        let full = Rect::new(0, 0, w, h);
        p.fill(full, t.window);
        let (command, rest) = split_top(full, COMMAND_BAR);
        let (nav, rest) = split_top(rest, NAV_BAR);
        let (rest, status) = split_bottom(rest, STATUS);
        let side_w = sidebar_width(w);
        let (side, main) = split_left(rest, side_w);
        // Command bar.
        p.fill(command, t.window);
        p.hline(0, command.bottom() as i32 - 1, w, t.border);
        for &sx in &self.cmd_seps {
            p.vline(sx, command.y + 14, command.h.saturating_sub(28), t.border);
        }
        for (_, b) in &self.commands {
            if b.rect.w > 0 {
                b.draw(p, false);
            }
        }
        // Navigation bar: back/forward/up/refresh, breadcrumbs, search.
        p.fill(nav, t.surface);
        p.hline(0, nav.bottom() as i32 - 1, w, t.border);
        for (_, b) in &self.nav {
            if b.rect.w > 0 {
                b.draw(p, false);
            }
        }
        self.crumb_hits.clear();
        if self.path.rect.w > 0 {
            if self.path_focus {
                self.path.draw(p, true);
            } else {
                let r = self.path.rect;
                p.card(r, t.radius_small, t.field, t.field_border);
                let old = p.push_clip(r);
                let crumbs = self.breadcrumbs();
                let isz = 16u32;
                let icon_x = r.x + 10;
                icon::draw(
                    p,
                    if self.in_trash() { Icon::Trash } else { Icon::Computer },
                    Rect::new(icon_x, r.y + (r.h as i32 - isz as i32) / 2, isz, isz),
                    t.text_dim,
                );
                let mut x = icon_x + isz as i32 + 6;
                let max_x = r.right() as i32 - 8;
                let sep_w = 16u32;
                let widths: Vec<u32> =
                    crumbs.iter().map(|(label, _)| p.fonts.measure(FontKind::Ui, label) + 12).collect();
                let total: u32 = widths.iter().sum::<u32>() + sep_w * crumbs.len().saturating_sub(1) as u32;
                let avail = (max_x - x).max(0) as u32;
                let mut start = 0usize;
                let mut ellipsis = false;
                if total > avail {
                    if avail > 30 && crumbs.len() > 1 {
                        let budget = avail - 30;
                        let mut s = crumbs.len() - 1;
                        let mut used = widths[s];
                        while s > 0 {
                            let prev = s - 1;
                            if used + sep_w + widths[prev] > budget {
                                break;
                            }
                            used += sep_w + widths[prev];
                            s = prev;
                        }
                        if used <= budget {
                            start = s;
                            ellipsis = true;
                        } else {
                            start = crumbs.len() - 1;
                        }
                    } else {
                        start = crumbs.len().saturating_sub(1);
                    }
                }
                if ellipsis {
                    p.text_in(FontKind::Ui, Rect::new(x, r.y, 14, r.h), "…", t.text_dim, Align::Left);
                    x += 14;
                    icon::draw(
                        p,
                        Icon::ChevronRight,
                        Rect::new(x + 1, r.y + (r.h as i32 - 14) / 2, 14, 14),
                        t.text_faint,
                    );
                    x += sep_w as i32;
                }
                for i in start..crumbs.len() {
                    let pill_w = widths[i];
                    let remain = (max_x - x).max(0) as u32;
                    if remain == 0 {
                        break;
                    }
                    let w_show = pill_w.min(remain);
                    let cr = Rect::new(x, r.y + 3, w_show, r.h.saturating_sub(6));
                    let hit = self.crumb_hits.len();
                    if self.crumb_hover == Some(hit) && w_show > 16 {
                        p.rounded(cr, t.radius_small, t.raised, 255);
                    }
                    if w_show > 12 {
                        p.text_in(
                            FontKind::Ui,
                            Rect::new(cr.x + 6, r.y, w_show - 12, r.h),
                            &crumbs[i].0,
                            t.text,
                            Align::Left,
                        );
                    }
                    self.crumb_hits.push((cr, crumbs[i].1.clone()));
                    x += w_show as i32;
                    if w_show < pill_w || i + 1 == crumbs.len() || x + sep_w as i32 > max_x {
                        break;
                    }
                    icon::draw(
                        p,
                        Icon::ChevronRight,
                        Rect::new(x + 1, r.y + (r.h as i32 - 14) / 2, 14, 14),
                        t.text_faint,
                    );
                    x += sep_w as i32;
                }
                p.restore_clip(old);
            }
        }
        if self.search.rect.w > 0 {
            self.search.draw(p, self.search_focus);
            if !self.search.text().is_empty() {
                icon::draw(
                    p,
                    Icon::Close,
                    Rect::new(
                        self.search_clear.x + 4,
                        self.search_clear.y + (self.search_clear.h as i32 - 12) / 2,
                        12,
                        12,
                    ),
                    t.text_dim,
                );
            }
        }
        // Navigation pane.
        if side.w > 0 {
            p.fill(side, t.surface);
            p.vline(side.right() as i32 - 1, side.y, side.h, t.border);
            let vp = places_viewport(side);
            let old = p.push_clip(vp);
            let (geometry, content_h) = places_geom(&self.places, side, self.place_scroll);
            let cwd_path = self.cwd.trim_end_matches('/');
            for (i, ((r, heading), place)) in geometry.iter().zip(&self.places).enumerate() {
                if let Some((hy, text)) = heading {
                    p.text(FontKind::Ui, side.x + 16, *hy + 4, text, t.text_faint);
                }
                let current = place.path.trim_end_matches('/') == cwd_path;
                if current {
                    p.rounded(*r, t.radius_small, t.selection, 255);
                    p.rounded(Rect::new(r.x + 1, r.y + 7, 3, r.h.saturating_sub(14)), 2, t.accent, 255);
                } else if self.place_hover == Some(i) {
                    p.rounded(*r, t.radius_small, t.raised, 255);
                }
                icon::draw(
                    p,
                    place.icon,
                    Rect::new(r.x + 12, r.y + (r.h as i32 - 18) / 2, 18, 18),
                    if current { t.text } else { t.text_dim },
                );
                p.text_in(
                    FontKind::Ui,
                    Rect::new(r.x + 40, r.y, r.w.saturating_sub(46), r.h),
                    &place.label,
                    t.text,
                    Align::Left,
                );
            }
            p.restore_clip(old);
            if content_h > vp.h as i32 {
                let track_h = vp.h.saturating_sub(8);
                let thumb_h = ((track_h as i64 * vp.h as i64 / content_h as i64) as u32).max(24).min(track_h);
                let max_scroll = (content_h - vp.h as i32).max(1);
                let ty = vp.y
                    + 4
                    + ((track_h.saturating_sub(thumb_h)) as i64 * self.place_scroll as i64 / max_scroll as i64) as i32;
                p.rounded(Rect::new(vp.x + vp.w as i32 - 6, ty, 4, thumb_h), 2, t.scrollbar, 255);
            }
        }
        // Main area.
        if let Some(pl) = &mut self.player {
            pl.draw(p, main);
        }
        if let Some(v) = &mut self.pdf {
            v.draw(p, main);
        }
        if let Some(v) = &mut self.image {
            v.draw(p, main);
        }
        if let Some(v) = &mut self.video {
            v.draw(p, main);
        }
        match &self.preview {
            _ if self.player.is_some() || self.pdf.is_some() || self.image.is_some() || self.video.is_some() => {}
            Some(pv) => {
                let (head, body) = split_top(main, 44);
                p.fill(head, t.surface);
                p.hline(head.x, head.bottom() as i32 - 1, head.w, t.border);
                icon::draw(
                    p,
                    if pv.hex { Icon::File } else { Icon::TextFile },
                    Rect::new(head.x + 14, head.y + 12, 20, 20),
                    t.text_dim,
                );
                p.text_in(
                    FontKind::Bold,
                    Rect::new(head.x + 44, head.y, head.w.saturating_sub(160), head.h),
                    &pv.path,
                    t.text,
                    Align::Left,
                );
                pv.close.draw(p, false);
                p.fill(body, t.field);
                let content = pv.view.content();
                let old = p.push_clip(content);
                let lh = 20;
                let first = pv.view.scroll.offset / lh;
                let rows = content.h / lh + 2;
                for i in first..(first + rows).min(pv.lines.len() as u32) {
                    let y = content.y + 10 + (i * lh) as i32 - pv.view.scroll.offset as i32;
                    p.text(FontKind::Mono, content.x + 14, y, &pv.lines[i as usize], t.text);
                }
                p.restore_clip(old);
                pv.view.draw_bar(p);
            }
            None => {
                self.list.draw(p, !self.typing() && cx.focused);
                if self.entries.is_empty() {
                    let body = if self.list.show_header { split_top(main, HEADER_H).1 } else { main };
                    let query = self.search.text().trim();
                    let (icon, title, subtitle) = if !query.is_empty() {
                        (
                            Icon::Search,
                            String::from("No items match your search"),
                            format!("No results for \"{query}\""),
                        )
                    } else if self.in_trash() {
                        (Icon::Trash, String::from("Recycle Bin is empty"), String::new())
                    } else {
                        (Icon::Folder, String::from("This folder is empty"), String::new())
                    };
                    let show_icon = body.h >= 100;
                    let block_h = if show_icon {
                        if subtitle.is_empty() {
                            82
                        } else {
                            104
                        }
                    } else {
                        24
                    };
                    let top = body.y + (body.h as i32 - block_h).max(0) / 2;
                    if show_icon {
                        let isz = 52u32;
                        let ir = Rect::new(body.x + (body.w as i32 - isz as i32) / 2, top, isz, isz);
                        icon::draw(p, icon, ir, t.text_faint);
                    }
                    let ty = if show_icon { top + 60 } else { top };
                    p.text_in(
                        FontKind::Ui,
                        Rect::new(body.x + 16, ty, body.w.saturating_sub(32), 22),
                        &title,
                        t.text_dim,
                        Align::Center,
                    );
                    if show_icon && !subtitle.is_empty() {
                        p.text_in(
                            FontKind::Ui,
                            Rect::new(body.x + 16, ty + 24, body.w.saturating_sub(32), 20),
                            &subtitle,
                            t.text_faint,
                            Align::Center,
                        );
                    }
                }
            }
        }
        // A drag over another folder or place shows the drop target.
        if let Some(d) = &self.drag {
            if d.moved {
                if let Some(i) = self.list.row_at(d.pointer.0, d.pointer.1) {
                    if i != d.index && self.entries.get(i).is_some_and(|e| e.is_dir()) {
                        let y = self.list.rect.y
                            + if self.list.show_header { HEADER_H as i32 } else { 0 }
                            + (i as u32 * self.list.row_height) as i32
                            - self.list.scroll.offset as i32;
                        let rr = Rect::new(
                            self.list.rect.x + 4,
                            y + 1,
                            self.list.rect.w.saturating_sub(20),
                            self.list.row_height.saturating_sub(2),
                        );
                        p.rounded(rr, t.radius_small, t.accent, 45);
                    }
                } else {
                    let rects = self.place_rects();
                    let cwd_path = self.cwd.trim_end_matches('/');
                    for (r, place) in rects.iter().zip(&self.places) {
                        if r.w > 0
                            && place.path.trim_end_matches('/') != cwd_path
                            && contains(r, d.pointer.0, d.pointer.1)
                        {
                            p.rounded(*r, t.radius_small, t.accent, 60);
                        }
                    }
                }
            }
        }
        if let Some(b) = &self.band {
            if b.moved {
                let r = Rect::new(
                    b.start.0.min(b.pointer.0),
                    b.start.1.min(b.pointer.1),
                    (b.start.0 - b.pointer.0).unsigned_abs(),
                    (b.start.1 - b.pointer.1).unsigned_abs(),
                );
                let body = if self.list.show_header { split_top(self.list.rect, HEADER_H).1 } else { self.list.rect };
                let old = p.push_clip(body);
                p.blend(r, t.accent, 40);
                p.hline(r.x, r.y, r.w, t.accent);
                p.hline(r.x, r.bottom() as i32 - 1, r.w, t.accent);
                p.vline(r.x, r.y, r.h, t.accent);
                p.vline(r.right() as i32 - 1, r.y, r.h, t.accent);
                p.restore_clip(old);
            }
        }
        // Status bar: item and selection summary on the left, Details on the right.
        p.fill(status, t.surface);
        p.hline(0, status.y, w, t.border);
        let details = "Details";
        let details_w = p.fonts.measure(FontKind::Ui, details);
        let details_x = status.right() as i32 - 14 - details_w as i32;
        let sep_x = details_x - 12;
        let left_w = (sep_x - 14 - 10).max(0) as u32;
        let (msg, color) = if let Some(hint) = self.hint {
            (String::from(hint), t.text)
        } else {
            let mut text = self.items_summary();
            if let Some(sel) = self.selection_summary() {
                text.push_str("  |  ");
                text.push_str(&sel);
            }
            if !self.status.is_empty() {
                text.push_str("  |  ");
                text.push_str(&self.status);
            }
            (text, if self.status_error { t.danger_hover } else { t.text_dim })
        };
        p.text_in(FontKind::Ui, Rect::new(14, status.y, left_w, status.h), &msg, color, Align::Left);
        p.vline(sep_x, status.y + 6, status.h.saturating_sub(12), t.border);
        p.text_in(
            FontKind::Ui,
            Rect::new(details_x, status.y, details_w + 2, status.h),
            details,
            t.text_dim,
            Align::Left,
        );
        if let Some(d) = &self.dialog {
            d.draw(p);
        }
        if let Some(m) = &self.menu {
            m.menu.draw(p);
        }
    }
}
