//! The FerNT desktop shell (`/system/bin/desktop`), started by PRISM and
//! granted the shell role. A separate process from the compositor: if it
//! crashes, PRISM keeps every application window and starts it again.
//!
//! It provides the desktop background, the task bar (launcher, running
//! windows with the active one marked, quick settings, clock, power
//! button), the
//! application launcher (applications installed on the root file system
//! under `/system/share/applications`), the desktop context menu,
//! notification bubbles and the shut down / restart dialog.

#![no_std]
#![no_main]

#[path = "../shell_common.rs"]
mod common;
#[path = "../drives.rs"]
mod drives;
#[path = "../elevate.rs"]
mod elevate;

use common::{load_apps, system_tz, unix_now, AppEntry};
use fernt_abi::battery::Status as Battery;
use fernt_abi::media::{self, Change, Disk, DiskState};
use fernt_gfx::{lerp, rgb, Color, Rect, Surface};
use fernt_input::{button, key, modifier};
use fernt_ui::layout::{contains, inset};
use fernt_ui::options::{BatteryWarning, BatteryWatch, ClockOptions, PowerOptions};
use fernt_ui::time::Tz;
use fernt_ui::widget::{Button, ButtonStyle, Checkbox, Column, Dialog, ListItem, ListView, Menu, MenuItem, TextField};
use fernt_ui::{icon, Align, Event as Ui, FontKind, Fonts, Icon, Painter, Response, Theme};
use os_std::prelude::*;
use os_std::process::{self, Command};
use os_std::time::{Duration, Instant};
use os_std::{system, thread};
use prism_client::ui::Adapter;
use prism_client::{proto, Action, Connection, Event, Role, Window, WindowSpec};
use prism_proto::{state, WindowInfo};

os_std::entry!(main);

/// Auto-hiding Windows 11 style taskbar along the bottom edge.
const DOCK_H: u32 = 44;
const DOCK_MARGIN: u32 = 0;
const DOCK_WINDOW_H: u32 = DOCK_H + DOCK_MARGIN;
const DOCK_RADIUS: u32 = 0;
const DOCK_ANIM_MS: u64 = 180;
const DOCK_FRAME_MS: u64 = 16;
const DOCK_HIDE_DELAY_MS: u64 = 650;
const DOCK_GRACE_MS: u64 = 2500;
const POPUP_RADIUS: u32 = 8;
const NOTE_RADIUS: u32 = 8;
const DOCK_GLASS: u32 = 244;
const POPUP_GLASS: u32 = 242;
const NOTE_GLASS: u32 = 240;
const NOTE_W: u32 = 360;
const NOTE_H: u32 = 84;
const NOTE_MS: u64 = 6000;
const MAX_NOTES: usize = 4;
const LAUNCHER_W: u32 = 640;
const LAUNCHER_H: u32 = 600;
/// The Start menu shows two pinned rows and a Recommended list.
const PINNED_ROWS: usize = 2;
const LAUNCHER_FOOTER_H: u32 = 60;
const RECOMMENDED_Y: i32 = 308;
const RECOMMENDED_ROWS: usize = 4;
const TASKVIEW_W: u32 = 760;
const TASKVIEW_H: u32 = 460;
const TASKVIEW_COLS: usize = 3;
const TASKVIEW_TILE_W: u32 = 226;
const TASKVIEW_TILE_H: u32 = 124;
const TASKVIEW_GAP: u32 = 16;
const TASKVIEW_X: i32 = 24;
const TASKVIEW_Y: i32 = 24;
const CLOCK_W: u32 = 84;
/// The Start menu's pinned tile grid.
const TILE_W: u32 = 92;
const TILE_H: u32 = 88;
const TILE_GAP: u32 = 8;
const GRID_COLS: usize = 6;
const GRID_X: i32 = 24;
const GRID_Y: i32 = 104;
/// Quick settings button (network and sound icons) and its panel.
const QUICK_W: u32 = 56;
const QUICK_PANEL_W: u32 = 360;
const QUICK_PANEL_H: u32 = 316;
const WIFI_PANEL_H: u32 = 400;
/// Opened by the network tile; the Win32 Network Center.
const NETWORK_APP: &str = "/Program Files/Apps/netcenter.exe";
const SETTINGS_APP: &str = "/FerNT/System32/settings";
/// Procedural backgrounds after the default image.
const WALLPAPERS: usize = 4;
/// The default wallpaper on the root file system (OSXI, converted from PNG at build time).
const DEFAULT_WALLPAPER: &str = "/FerNT/Share/Wallpapers/default.osxi";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum MenuPurpose {
    Desktop,
    Power,
    Application(usize),
    Shortcut(usize),
    Pinned(usize),
}

/// What a context menu of an application or shortcut can do.
#[derive(Clone, Copy, PartialEq, Eq)]
enum EntryAction {
    Open,
    RunAsAdmin,
    ShowLocation,
    AddToDesktop,
    RemoveShortcut,
    PinToTaskbar,
    UnpinFromTaskbar,
}

/// The menu of an application entry: (action, label, icon). The program
/// actions apply to Windows programs, which are the ones that can ask for
/// administrator rights and live in a folder worth showing.
fn entry_actions(app: &AppEntry, on_desktop: bool, pinned: bool) -> Vec<(EntryAction, &'static str, Icon)> {
    let windows = app.exec.to_ascii_lowercase().ends_with(".exe");
    let mut actions = Vec::new();
    if on_desktop || pinned {
        actions.push((EntryAction::Open, "Open", Icon::Program));
    }
    if !on_desktop && !pinned {
        actions.push((EntryAction::AddToDesktop, "Add to desktop", Icon::Link));
    }
    if windows {
        actions.push((EntryAction::RunAsAdmin, "Run as administrator", Icon::Lock));
        actions.push((EntryAction::ShowLocation, "Open file location", Icon::Folder));
    }
    if pinned {
        actions.push((EntryAction::UnpinFromTaskbar, "Unpin from taskbar", Icon::Close));
    } else {
        actions.push((EntryAction::PinToTaskbar, "Pin to taskbar", Icon::Link));
    }
    if on_desktop && !pinned {
        actions.push((EntryAction::RemoveShortcut, "Remove shortcut", Icon::Trash));
    }
    actions
}

const CONFIRM_OFF: u32 = 1;
const CONFIRM_REBOOT: u32 = 2;
/// The "User Account Control" prompt of the elevation service.
const CONFIRM_ELEVATE: u32 = 3;

enum PopupKind {
    /// `shown`: rows of the list, as indices into the applications and,
    /// from their number on, into `found` (settings and files a search
    /// turned up).
    Launcher {
        search: TextField,
        shown: Vec<usize>,
        found: Vec<AppEntry>,
        selected: Option<usize>,
        list_focus: bool,
        top_row: usize,
    },
    Menu {
        menu: Menu,
        purpose: MenuPurpose,
    },
    Confirm {
        dialog: Dialog,
    },
    Quick {
        net: NetSummary,
        radios: Radios,
        sound: Option<Sound>,
        dragging: bool,
        hover: Option<QuickItem>,
    },
    /// The Wi-Fi network picker; `pass` is the password prompt for a
    /// secured network, with its "Show password" box.
    Wifi {
        state: WifiState,
        list: ListView,
        pass: Option<(String, TextField, Checkbox)>,
        message: String,
    },
    /// The removable drives list (see `drives.rs`).
    Drives {
        view: drives::View,
    },
    /// Open windows in a grid, for the taskbar's Task View button.
    TaskView {
        items: Vec<WindowInfo>,
    },
}

/// Battery indicator width on the top bar, with and without the percentage.
const BATTERY_W: u32 = 68;
const BATTERY_W_ICON: u32 = 38;

/// Drives button width on the top bar.
const DRIVES_W: u32 = 36;

/// The battery state `batteryd` publishes (see `fernt_abi::battery`); `None`
/// without a battery.
fn read_battery() -> Option<Battery> {
    let text = os_std::fs::read_to_string(fernt_abi::BATTERY_STATUS_PATH).ok()?;
    Battery::parse(&text).filter(Battery::present)
}

/// The notification shown when the battery indicator is clicked.
fn battery_note(b: &Battery) -> (String, String) {
    use fernt_abi::battery::State;
    let level = if b.state == State::Unknown && b.percent == 0 {
        String::from("Battery")
    } else {
        format!("Battery {} %", b.percent)
    };
    let mut parts: Vec<String> = Vec::new();
    parts.push(String::from(match b.state {
        State::Charging => "Charging",
        State::Discharging => "On battery",
        State::Full => "Fully charged",
        State::Idle => "Plugged in, not charging",
        _ => "State unknown",
    }));
    if let Some(t) = b.time_text() {
        parts.push(match b.state {
            State::Charging => format!("{t} until full"),
            _ => format!("{t} remaining"),
        });
    }
    if let Some(mw) = b.rate_mw.filter(|&r| r > 0) {
        parts.push(format!("{}.{} W", mw / 1000, mw % 1000 / 100));
    }
    if let Some(h) = b.health_percent() {
        parts.push(format!("health {h} %"));
    }
    if b.batteries > 1 {
        parts.push(format!("{} batteries", b.batteries));
    }
    if b.stale {
        parts.push(String::from("firmware not answering, last known values"));
    }
    (level, parts.join(", "))
}

/// The sound card and volume from the kernel's `/run/audio.status`.
#[derive(Clone)]
struct Sound {
    device: String,
    volume: u32,
    muted: bool,
}

impl Sound {
    fn read() -> Option<Sound> {
        let text = os_std::fs::read_to_string("/ProgramData/FerNT/Run/audio.status").ok()?;
        let field = |k: &str| text.lines().find_map(|l| l.strip_prefix(k).map(str::trim));
        Some(Sound {
            device: String::from(field("device=")?),
            volume: field("volume=").and_then(|v| v.parse().ok()).unwrap_or(0),
            muted: field("mute=") == Some("1"),
        })
    }

    /// Sends the volume and mute state to the kernel mixer.
    fn apply(&self) {
        use os_std::io::Write;
        let line = format!("volume={}\nmute={}\n", self.volume, self.muted as u8);
        match os_std::fs::OpenOptions::new().write(true).open("/Device/mixer") {
            Ok(mut f) => {
                let _ = f.write_all(line.as_bytes());
            }
            Err(e) => eprintln!("desktop: /dev/mixer: {e}"),
        }
    }

    /// Applies the default output and input cards chosen in Settings
    /// (`/etc/fernt/audio`: `output=card` and `input=card` lines). A card
    /// that is gone is left out; the kernel's own choice stays.
    fn restore_cards() {
        use os_std::io::Write;
        let Ok(saved) = os_std::fs::read_to_string("/ProgramData/FerNT/audio") else { return };
        for line in saved.lines().map(str::trim).filter(|l| l.starts_with("output=") || l.starts_with("input=")) {
            let applied = os_std::fs::OpenOptions::new()
                .write(true)
                .open("/Device/mixer")
                .and_then(|mut f| f.write_all(format!("{line}\n").as_bytes()));
            if let Err(e) = applied {
                eprintln!("desktop: cannot restore {line}: {e}");
            }
        }
    }
}

/// Volume slider geometry in the quick settings panel.
const VOLUME_Y: i32 = 170;
fn volume_track() -> Rect {
    Rect::new(54, VOLUME_Y + 38, QUICK_PANEL_W - 54 - 24, 6)
}
fn volume_at(x: i32) -> u32 {
    let t = volume_track();
    ((x - t.x).clamp(0, t.w as i32) * 100 / t.w as i32) as u32
}

/// Wi-Fi and Bluetooth hardware the kernel identified (no drivers yet).
#[derive(Clone, Default)]
struct Radios {
    wifi: Option<String>,
    bluetooth: Option<String>,
    /// From the kernel's `/run/wifi.status` when a Wi-Fi driver runs.
    wifi_state: Option<WifiState>,
}

#[derive(Clone, Default)]
struct WifiState {
    state: String,
    ssid: Option<String>,
    /// The WPA handshake finished (or the network is open).
    keys: bool,
    /// "wrong-password" when the handshake failed.
    error: Option<String>,
    last_error: Option<String>,
    /// Joins the kernel has applied (the state belongs to the last one).
    join: u64,
    diagnostics: Vec<String>,
    /// Saved networks (the kernel keeps their passphrases).
    known: Vec<String>,
    /// (RSSI, SSID, security) of the networks seen, strongest first.
    networks: Vec<(u32, String, String)>,
}

impl WifiState {
    fn read() -> Option<WifiState> {
        let text = os_std::fs::read_to_string("/ProgramData/FerNT/Run/wifi.status").ok()?;
        let mut w = WifiState::default();
        for line in text.lines() {
            let f: Vec<&str> = line.split('\t').collect();
            if let Some(s) = line.strip_prefix("state ") {
                w.state = String::from(s);
            } else if let Some(s) = line.strip_prefix("ssid ") {
                w.ssid = Some(String::from(s));
            } else if let Some(s) = line.strip_prefix("keys ") {
                w.keys = s == "yes";
            } else if let Some(s) = line.strip_prefix("error ") {
                w.error = Some(String::from(s));
            } else if let Some(s) = line.strip_prefix("last_error ") {
                w.last_error = Some(String::from(s));
            } else if let Some(s) = line.strip_prefix("join ") {
                w.join = s.parse().unwrap_or(0);
            } else if let Some(s) = line.strip_prefix("known\t") {
                w.known.push(String::from(s));
            } else if f.len() >= 5 && f[0] == "net" && !w.networks.iter().any(|n| n.1 == f[1]) {
                w.networks.push((f[2].parse().unwrap_or(0), String::from(f[1]), String::from(f[4])));
            }
        }
        w.networks.sort_by_key(|n| core::cmp::Reverse(n.0));
        if let Some(i) = os_std::net::interfaces()
            .ok()
            .and_then(|v| v.into_iter().find(|i| i.flags & os_std::net::IFF_WIRELESS != 0))
        {
            let ip = os_std::net::Ipv4Addr(i.addr);
            let gw = os_std::net::Ipv4Addr(i.gateway);
            w.diagnostics.push(format!("IP: {ip}   Gateway: {gw}"));
            let phase = os_std::net::DHCP_PHASE_NAMES.get(i.dhcp_phase as usize).copied().unwrap_or("unknown");
            w.diagnostics.push(if i.method == os_std::net::CONFIG_DHCP {
                format!("DHCP: {phase}   Lease: {} s", i.lease_left)
            } else {
                String::from("DHCP: not enabled")
            });
        } else {
            w.diagnostics.push(String::from("No Wi-Fi interface"));
        }
        let dns = os_std::net::dns_servers()
            .unwrap_or_default()
            .iter()
            .map(|d| format!("{d}"))
            .collect::<Vec<_>>()
            .join(", ");
        w.diagnostics.push(format!("DNS: {}", if dns.is_empty() { "none" } else { &dns }));
        let health = os_std::fs::read_to_string("/ProgramData/FerNT/Run/wifi.health").unwrap_or_default();
        if let Some(line) = health.lines().find_map(|l| l.strip_prefix("status ")) {
            w.diagnostics.push(format!("Recovery: {line}"));
        }
        let health_error = health.lines().find_map(|l| l.strip_prefix("last_error ")).filter(|s| !s.is_empty());
        w.diagnostics.push(format!(
            "Last error: {}",
            w.last_error.as_deref().or(w.error.as_deref()).or(health_error).unwrap_or("none")
        ));
        Some(w)
    }
}

impl Radios {
    fn read() -> Radios {
        let field = |b: &[u8]| {
            let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
            String::from(core::str::from_utf8(&b[..n]).unwrap_or(""))
        };
        let mut r = Radios::default();
        for d in system::devices().unwrap_or_default() {
            match field(&d.class).as_str() {
                "Wireless" if r.wifi.is_none() => r.wifi = Some(field(&d.description)),
                "Bluetooth" if r.bluetooth.is_none() => r.bluetooth = Some(field(&d.description)),
                _ => {}
            }
        }
        r.wifi_state = WifiState::read();
        r
    }
}

/// "Intel Wi-Fi 6 AX200" -> "AX200", "Intel AX200 Bluetooth" -> "AX200".
fn chip_short(name: &str) -> &str {
    name.trim_end_matches(" Bluetooth").rsplit(' ').next().unwrap_or(name)
}

/// What the quick settings panel shows about the first network adapter.
#[derive(Clone)]
struct NetSummary {
    present: bool,
    connected: bool,
    detail: String,
}

impl NetSummary {
    fn read() -> NetSummary {
        let Some(i) = os_std::net::interfaces().ok().and_then(|v| os_std::net::preferred_ethernet(&v)) else {
            return NetSummary { present: false, connected: false, detail: String::from("No adapter") };
        };
        let link = i.flags & os_std::net::IFF_LINK != 0;
        let connected = link && i.addr != [0; 4];
        let detail = if connected {
            format!("{}.{}.{}.{}", i.addr[0], i.addr[1], i.addr[2], i.addr[3])
        } else if link {
            String::from("No address yet")
        } else {
            String::from("Cable unplugged")
        };
        NetSummary { present: true, connected, detail }
    }
}

/// Clickable parts of the quick settings panel.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum QuickItem {
    Network,
    Wifi,
    Bluetooth,
    Settings,
    /// The volume slider (track with some room around it).
    Volume,
    /// The speaker icon: mute toggle.
    Mute,
}

impl QuickItem {
    const ALL: [QuickItem; 6] = [
        QuickItem::Network,
        QuickItem::Wifi,
        QuickItem::Bluetooth,
        QuickItem::Settings,
        QuickItem::Volume,
        QuickItem::Mute,
    ];

    fn rect(self) -> Rect {
        let tile_w = (QUICK_PANEL_W - 40 - 2 * 10) / 3;
        let tile = |i: i32| Rect::new(20 + i * (tile_w as i32 + 10), 56, tile_w, 92);
        match self {
            QuickItem::Network => tile(0),
            QuickItem::Wifi => tile(1),
            QuickItem::Bluetooth => tile(2),
            QuickItem::Settings => Rect::new((QUICK_PANEL_W - 20 - 150) as i32, (QUICK_PANEL_H - 52) as i32, 150, 36),
            QuickItem::Volume => {
                let t = volume_track();
                Rect::new(t.x - 10, t.y - 12, t.w + 20, 30)
            }
            QuickItem::Mute => Rect::new(14, VOLUME_Y + 24, 34, 34),
        }
    }

    fn at(x: i32, y: i32) -> Option<QuickItem> {
        Self::ALL.into_iter().find(|i| contains(&i.rect(), x, y))
    }
}

struct Popup {
    win: Window,
    kind: PopupKind,
    x: i32,
    y: i32,
}

struct DockTip {
    win: Window,
    label: String,
    cx: i32,
}

impl Popup {
    fn tag(&self) -> PopupTag {
        match &self.kind {
            PopupKind::Launcher { .. } => PopupTag::Launcher,
            PopupKind::Menu { purpose: MenuPurpose::Power, .. } => PopupTag::PowerMenu,
            PopupKind::Quick { .. } => PopupTag::Quick,
            PopupKind::Drives { .. } => PopupTag::Drives,
            PopupKind::TaskView { .. } => PopupTag::TaskView,
            _ => PopupTag::Other,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum PopupTag {
    Launcher,
    PowerMenu,
    Quick,
    Drives,
    TaskView,
    Other,
}

struct Note {
    win: Window,
    title: String,
    body: String,
    born: u64,
}

struct IconDrag {
    index: usize,
    start: (i32, i32),
    pointer: (i32, i32),
    moved: bool,
}

struct DockReveal {
    open: bool,
    progress: u32,
    hovered: bool,
    hide_at: Option<u64>,
    anim_start: u64,
    anim_from: u32,
}

impl DockReveal {
    fn shown() -> Self {
        DockReveal { open: true, progress: 256, hovered: false, hide_at: None, anim_start: 0, anim_from: 256 }
    }
}

enum PanelAction {
    Launcher,
    Search,
    TaskView,
    Task(usize),
    Pinned(usize),
    PinnedMenu(usize, i32),
    Clock,
    Quick,
    Drives,
    Battery,
}

/// Finished ejects: the disk and what went wrong (None: it worked).
static EJECTS: os_std::sync::Mutex<Vec<(String, Option<os_std::error::ErrorKind>)>> =
    os_std::sync::Mutex::new(Vec::new());

/// Exits of the shell's children, collected by the reaper thread.
static EXITS: os_std::sync::Mutex<Vec<(u64, i32)>> = os_std::sync::Mutex::new(Vec::new());

struct Shell {
    conn: Connection,
    fonts: Fonts,
    clipboard: fernt_ui::Clipboard,
    theme: Theme,
    adapter: Adapter,
    start: Instant,
    w: u32,
    h: u32,
    desktop: Window,
    wallpaper: Vec<u32>,
    /// The default wallpaper image file, if installed.
    image: Option<Vec<u8>>,
    style: usize,
    watermark: bool,
    /// Full-width bottom taskbar (auto-hides).
    dock: Window,
    dock_x: i32,
    dock_w: u32,
    dock_reveal: DockReveal,
    dock_sent: Option<(i32, i32, u32, u32)>,
    launcher_btn: Button,
    search_btn: Button,
    taskview_btn: Button,
    tasks: Vec<Button>,
    dock_tip: Option<DockTip>,
    /// Applications pinned to the taskbar, and their buttons.
    pinned: Vec<AppEntry>,
    pin_buttons: Vec<Button>,
    windows: Vec<WindowInfo>,
    clock: (String, String),
    clock_hover: bool,
    quick_hover: bool,
    tz: Tz,
    popup: Option<Popup>,
    /// When PRISM last closed a popup (a click on the popup's own toggle
    /// button must not reopen it at once).
    popup_closed: Option<(u64, PopupTag)>,
    notes: Vec<Note>,
    apps: Vec<AppEntry>,
    /// Paths under the user's home, for the launcher's search.
    file_index: Vec<String>,
    shortcuts: Vec<AppEntry>,
    selected_shortcut: Option<usize>,
    shortcut_scan: u64,
    /// Wi-Fi network being joined, when (ms) and the kernel's join count
    /// before it: watched until the kernel applied this join and it
    /// connects or reports a wrong password.
    wifi_joining: Option<(String, u64, u64)>,
    wifi_checked: u64,
    wifi_popup_checked: u64,
    /// When `/run/update.status` was last read (ms), and whether an
    /// installed system update was announced.
    update_checked: u64,
    update_announced: bool,
    /// The battery from `/run/battery` (None without one) and when it was
    /// last read (ms).
    battery: Option<Battery>,
    battery_checked: u64,
    /// Settings > Power (`/etc/fernt/power`) and Date & Time
    /// (`/etc/fernt/clock`), read along with the battery.
    power: PowerOptions,
    clock_options: ClockOptions,
    /// Which low-battery warnings were shown for this discharge.
    battery_watch: BatteryWatch,
    tray_announced: Vec<String>,
    /// Removable drives from `/run/media.status`, the text they were parsed
    /// from, and when it was read (ms).
    media: Vec<Disk>,
    media_text: String,
    media_checked: u64,
    /// Disks an eject was asked for and the last problem to tell the user.
    ejecting: Vec<String>,
    drives_hover: bool,
    drives_message: String,
    shortcut_cells: Vec<usize>,
    icon_drag: Option<IconDrag>,
    /// (pid, application name) of programs started from the shell.
    children: Vec<(u64, String)>,
    /// Requests of the `elevate` service.
    elevation: elevate::Service,
    /// The request the open prompt asks about.
    elevation_prompt: Option<elevate::Request>,
    /// Programs started as root after consent, and who waits for them.
    elevated: Vec<(u64, os_std::ipc::Channel)>,
    lock: Option<LockScreen>,
    /// A key was pressed while Super was held (no launcher on release).
    super_used: bool,
    /// Windows minimized by Super+D, restored by pressing it again.
    show_desktop: Vec<u32>,
}

/// The lock screen: a full-screen window above everything with a
/// password field; the password is the desktop user's from /etc/shadow.
struct LockScreen {
    win: Window,
    field: TextField,
    message: String,
    last_failure: u64,
}

/// Whether `entered` is the desktop user's password. Without a password
/// (live system, or none set at installation) any input unlocks.
fn password_ok(entered: &str) -> bool {
    let Ok(shadow) = os_std::fs::read_to_string("/ProgramData/FerNT/System/shadow") else { return true };
    let secret = shadow.lines().find_map(|l| {
        let mut f = l.split(':');
        let (name, secret) = (f.next()?, f.next()?);
        (name != "root").then(|| String::from(secret))
    });
    let Some(secret) = secret.filter(|s| !s.is_empty()) else { return true };
    let parts: Vec<&str> = secret.split('$').collect();
    if parts.len() != 4 || parts[0] != "sha256-iter" || parts[2].len() != 32 {
        return false;
    }
    let mut salt = [0u8; 16];
    for (i, b) in salt.iter_mut().enumerate() {
        match u8::from_str_radix(&parts[2][i * 2..i * 2 + 2], 16) {
            Ok(v) => *b = v,
            Err(_) => return false,
        }
    }
    fernt_install::hash_password(entered, &salt) == secret
}

fn main() -> i32 {
    // The shell (taskbar, launcher) stays responsive under application load.
    let _ = os_std::system::thread_priority(0, os_std::system::priority::ABOVE_NORMAL);
    Sound::restore_cards();
    let mut conn = match Connection::connect("desktop", true) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("desktop: cannot connect to PRISM: {e}");
            return 1;
        }
    };
    if !conn.shell {
        eprintln!("desktop: PRISM did not grant the shell role");
        return 1;
    }
    let _ = os_std::fs::remove_file("/Boot/EFI/FERNT/BOOT.PENDING");
    if os_std::fs::metadata("/ProgramData/FerNT/installed").is_ok()
        && os_std::fs::metadata("/ProgramData/FerNT/appstore.seen").is_err()
        && os_std::fs::metadata("/FerNT/System32/appstore").is_ok()
    {
        let _ = os_std::process::Command::new("/FerNT/System32/appstore").spawn();
    }
    let (w, h) = (conn.screen_width, conn.screen_height);
    let initial_dock_w = w;
    let initial_dock_x = 0;
    let initial_dock_y = (h.saturating_sub(DOCK_WINDOW_H)) as i32;
    let windows = conn.create_window(WindowSpec::with_role(Role::Desktop, 0, 0, w, h)).and_then(|d| {
        let mut dock = WindowSpec::with_role(Role::Panel, 0, initial_dock_y, w, DOCK_WINDOW_H);
        dock.alpha = true;
        dock.title = String::from("taskbar");
        dock.flags |= proto::window_flags::SKIP_TASKBAR;
        conn.create_window(dock).map(|dock| (d, dock))
    });
    let (desktop, dock) = match windows {
        Ok(v) => v,
        Err(e) => {
            eprintln!("desktop: cannot create the desktop windows: {e}");
            return 1;
        }
    };
    thread::spawn(reaper);
    let fonts = Fonts::load();
    let migrated = common::migrate_desktop_shortcuts();
    if migrated > 0 {
        println!("desktop: migrated {migrated} legacy .app shortcut(s) to .lnk");
    }
    let mut shell = Shell {
        conn,
        fonts,
        clipboard: fernt_ui::Clipboard::default(),
        theme: common::configured_theme(),
        adapter: Adapter::default(),
        start: Instant::now(),
        w,
        h,
        desktop,
        wallpaper: vec![0; (w * h) as usize],
        image: os_std::fs::read(DEFAULT_WALLPAPER).ok().filter(|d| fernt_gfx::Image::parse(d).is_ok()),
        style: os_std::fs::read_to_string("/ProgramData/FerNT/wallpaper")
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .unwrap_or(0)
            % WALLPAPERS,
        watermark: common::watermark_enabled(),
        dock,
        dock_x: initial_dock_x,
        dock_w: initial_dock_w,
        dock_reveal: DockReveal::shown(),
        dock_sent: Some((initial_dock_x, initial_dock_y, initial_dock_w, DOCK_WINDOW_H)),
        launcher_btn: Button::new(0, "", ButtonStyle::Flat).with_icon(Icon::Fernt),
        search_btn: Button::new(0, "", ButtonStyle::Flat).with_icon(Icon::Search),
        taskview_btn: Button::new(0, "", ButtonStyle::Flat).with_icon(Icon::TaskView),
        tasks: Vec::new(),
        dock_tip: None,
        pinned: common::load_pins(),
        pin_buttons: Vec::new(),
        windows: Vec::new(),
        clock: (String::new(), String::new()),
        clock_hover: false,
        quick_hover: false,
        tz: system_tz(),
        popup: None,
        popup_closed: None,
        notes: Vec::new(),
        apps: load_apps(),
        file_index: Vec::new(),
        shortcuts: common::load_apps_from(common::DESKTOP_DIR),
        selected_shortcut: None,
        shortcut_scan: 0,
        wifi_joining: None,
        wifi_checked: 0,
        wifi_popup_checked: 0,
        update_checked: 0,
        update_announced: false,
        battery: None,
        battery_checked: 0,
        power: PowerOptions::parse(&os_std::fs::read_to_string(PowerOptions::PATH).unwrap_or_default()),
        clock_options: ClockOptions::parse(&os_std::fs::read_to_string(ClockOptions::PATH).unwrap_or_default()),
        battery_watch: BatteryWatch::default(),
        tray_announced: Vec::new(),
        media: Vec::new(),
        media_text: String::new(),
        media_checked: 0,
        ejecting: Vec::new(),
        drives_hover: false,
        drives_message: String::new(),
        shortcut_cells: Vec::new(),
        icon_drag: None,
        children: Vec::new(),
        elevation: elevate::Service::start(),
        elevation_prompt: None,
        elevated: Vec::new(),
        lock: None,
        super_used: false,
        show_desktop: Vec::new(),
    };
    let t0 = Instant::now();
    if shell.image.is_none() {
        eprintln!("desktop: {DEFAULT_WALLPAPER} missing or invalid; using a drawn background");
        shell.style = 1;
    }
    paint_wallpaper(&mut shell.wallpaper, w, h, shell.style, shell.image.as_deref(), &shell.fonts);
    println!("desktop: wallpaper {} drawn in {} ms", shell.style, t0.elapsed().as_millis());
    shell.layout_panel();
    shell.load_shortcut_layout();
    println!("desktop: {} shortcut(s) in {}", shell.shortcuts.len(), common::DESKTOP_DIR);
    shell.update_clock();
    println!(
        "desktop: shell ready on a {}x{} screen, {} application(s) in {}, time zone {}",
        w,
        h,
        shell.apps.len(),
        common::APP_DIR,
        shell.tz.std_name
    );
    shell.layout_panel();
    shell.run()
}

/// Collects the exit status of every application the shell started.
fn reaper() {
    loop {
        match process::wait_any() {
            Ok((pid, status)) => {
                if let Ok(mut q) = EXITS.lock() {
                    q.push((pid, status.raw()));
                }
            }
            Err(_) => thread::sleep(Duration::from_millis(250)),
        }
    }
}

impl Shell {
    fn now(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    fn loop_timeout(&self) -> u64 {
        let mut timeout =
            if self.notes.is_empty() && !self.elevation.busy() && self.elevation_prompt.is_none() { 1000 } else { 250 };
        let target = if self.dock_reveal.open { 256 } else { 0 };
        if self.dock_reveal.progress != target {
            timeout = timeout.min(DOCK_FRAME_MS);
        }
        if let Some(at) = self.dock_reveal.hide_at {
            timeout = timeout.min(at.saturating_sub(self.now()).max(1));
        }
        timeout
    }

    fn fullscreen_active(&self) -> bool {
        self.windows.iter().any(|w| w.flags & state::FULLSCREEN != 0 && w.flags & state::MINIMIZED == 0)
    }

    fn dock_settled(&self) -> bool {
        self.dock_reveal.progress == 256
    }

    fn reveal_dock(&mut self, now: u64) {
        let d = &mut self.dock_reveal;
        d.hovered = true;
        d.hide_at = None;
        if !d.open {
            d.open = true;
            d.anim_from = d.progress;
            d.anim_start = now;
        }
    }

    /// The taskbar stays visible; only a fullscreen window hides it.
    fn leave_dock(&mut self, _now: u64) {
        self.dock_reveal.hovered = false;
    }

    fn show_dock_briefly(&mut self, _now: u64) {
        self.dock_reveal.hide_at = None;
    }

    fn dock_tick(&mut self) {
        let now = self.now();
        let want_open = !self.fullscreen_active();
        self.dock_reveal.hide_at = None;
        if self.dock_reveal.open != want_open {
            let d = &mut self.dock_reveal;
            d.open = want_open;
            d.anim_from = d.progress;
            d.anim_start = now;
        }
        let target = if self.dock_reveal.open { 256 } else { 0 };
        let was_collapsed = self.dock_reveal.progress < 256;
        if self.dock_reveal.progress != target {
            let elapsed = now.saturating_sub(self.dock_reveal.anim_start);
            let t = (elapsed.saturating_mul(256) / DOCK_ANIM_MS).min(256) as i32;
            let eased = t * (512 - t) / 256;
            let delta = target as i32 - self.dock_reveal.anim_from as i32;
            let next = (self.dock_reveal.anim_from as i32 + delta * eased / 256).clamp(0, 256) as u32;
            self.dock_reveal.progress = if elapsed >= DOCK_ANIM_MS { target } else { next };
        }
        if was_collapsed != (self.dock_reveal.progress < 256) {
            self.dock.dirty = true;
        }
        self.sync_dock_geometry();
    }

    fn sync_dock_geometry(&mut self) {
        let expanded = self.h.saturating_sub(DOCK_WINDOW_H) as i32;
        let hidden = self.h as i32;
        let y = hidden - ((hidden - expanded) as i64 * self.dock_reveal.progress as i64 / 256) as i32;
        let geo = (self.dock_x, y, self.dock_w, DOCK_WINDOW_H);
        if self.dock_sent != Some(geo) {
            if self.dock.set_geometry(&mut self.conn, geo.0, geo.1, geo.2, geo.3).is_ok() {
                self.dock_sent = Some(geo);
            }
        }
    }

    fn run(&mut self) -> i32 {
        loop {
            self.dock_tick();
            let timeout = self.loop_timeout();
            if let Err(e) = self.conn.wait(&mut [], Some(Duration::from_millis(timeout))) {
                eprintln!("desktop: lost PRISM: {e}");
                return 2;
            }
            loop {
                match self.conn.poll() {
                    Ok(Some(ev)) => self.event(ev),
                    Ok(None) => break,
                    Err(e) => {
                        eprintln!("desktop: lost PRISM: {e}");
                        return 2;
                    }
                }
            }
            self.update_clock();
            if self.now().saturating_sub(self.battery_checked) >= 2000 {
                self.battery_checked = self.now();
                self.update_battery();
                self.check_tray();
            }
            if self.now().saturating_sub(self.media_checked) >= 1000 {
                self.media_checked = self.now();
                self.update_media();
                // The scheme was changed in Settings, or the sun rose or set.
                let theme = common::configured_theme();
                if theme != self.theme {
                    self.theme = theme;
                    self.desktop.dirty = true;
                    self.dock.dirty = true;
                    if let Some(p) = &mut self.popup {
                        p.win.dirty = true;
                    }
                    for note in &mut self.notes {
                        note.win.dirty = true;
                    }
                    if let Some(lock) = &mut self.lock {
                        lock.win.dirty = true;
                    }
                }
            }
            self.collect_ejects();
            self.expire_notes();
            self.collect_exits();
            self.service_elevation();
            if self.now().saturating_sub(self.shortcut_scan) >= 2000 {
                self.refresh_shortcuts();
            }
            if self.wifi_joining.is_some() && self.now().saturating_sub(self.wifi_checked) >= 1000 {
                self.wifi_checked = self.now();
                self.check_wifi_join();
            }
            if self.now().saturating_sub(self.wifi_popup_checked) >= 2000 {
                self.wifi_popup_checked = self.now();
                if let Some(p) = self.popup.as_mut() {
                    if let PopupKind::Wifi { state, .. } = &mut p.kind {
                        if let Some(fresh) = WifiState::read() {
                            state.state = fresh.state;
                            state.ssid = fresh.ssid;
                            state.keys = fresh.keys;
                            state.error = fresh.error;
                            state.last_error = fresh.last_error;
                            state.diagnostics = fresh.diagnostics;
                            p.win.dirty = true;
                        }
                    }
                }
            }
            if !self.update_announced && self.now().saturating_sub(self.update_checked) >= 5000 {
                self.update_checked = self.now();
                self.check_update();
            }
            self.dock_tick();
            if let Err(e) = self.redraw() {
                eprintln!("desktop: drawing failed: {e}");
            }
        }
    }

    // ---- events ------------------------------------------------------------

    fn event(&mut self, ev: Event) {
        match &ev {
            Event::ClipboardChanged { entries, .. } => {
                self.clipboard.receive(proto::clipboard_text(entries));
                return;
            }
            Event::WindowList { windows } => {
                let processes = system::processes().unwrap_or_default();
                let families: Vec<_> = processes
                    .iter()
                    .map(|p| prism_core::taskbar::Process {
                        pid: p.pid as u32,
                        parent: p.parent as u32,
                        win32: system::process_name(p) == "winrun",
                    })
                    .collect();
                self.windows = prism_core::taskbar::group(windows, &families);
                if let Some(p) = &mut self.popup {
                    if let PopupKind::TaskView { items } = &mut p.kind {
                        *items = self.windows.clone();
                        p.win.dirty = true;
                    }
                }
                self.layout_panel();
                self.dock_tick();
                return;
            }
            Event::Notification { from_pid, title, body } => {
                println!("desktop: notification from process {from_pid}: {title}");
                let (t, b) = (title.clone(), body.clone());
                self.show_note(&t, &b);
                return;
            }
            Event::Error { code, message, .. } => {
                eprintln!("desktop: PRISM error {code}: {message}");
                return;
            }
            _ => {}
        }
        self.desktop.on_event(&ev);
        self.dock.on_event(&ev);
        if let Some(p) = &mut self.popup {
            p.win.on_event(&ev);
        }
        for n in &mut self.notes {
            n.win.on_event(&ev);
        }
        if let Some(l) = &mut self.lock {
            l.win.on_event(&ev);
        }
        if let Event::CloseRequest { window } = ev {
            if self.popup.as_ref().is_some_and(|p| p.win.id == window) {
                let tag = self.popup.as_ref().map_or(PopupTag::Other, Popup::tag);
                self.popup_closed = Some((self.now(), tag));
                self.close_popup();
            }
            return;
        }
        if let Event::Key { window, usage, state: s, modifiers, .. } = ev {
            // Super and Super+key shortcuts reach the taskbar wherever the
            // focus is. Super alone opens the Start menu when released.
            if window == self.dock.id {
                if s == proto::key_state::DOWN
                    && usage == key::ESCAPE
                    && modifiers & modifier::CTRL != 0
                    && modifiers & modifier::SHIFT != 0
                {
                    self.launch("Task Manager", "/FerNT/System32/taskmgr");
                    return;
                }
                if matches!(usage, key::MUTE | key::VOLUME_UP | key::VOLUME_DOWN) {
                    if s != proto::key_state::UP {
                        self.volume_key(usage);
                    }
                    return;
                }
                if usage == key::SPACE && s == proto::key_state::DOWN && modifiers & modifier::ALT != 0 {
                    self.toggle_launcher();
                    return;
                }
                let gui = usage == key::LEFT_GUI || usage == key::RIGHT_GUI;
                if gui && s == proto::key_state::DOWN {
                    self.super_used = false;
                } else if gui && s == proto::key_state::UP {
                    if !self.super_used {
                        self.toggle_launcher();
                    }
                } else if s == proto::key_state::DOWN {
                    self.super_used = true;
                    self.super_shortcut(usage);
                }
                return;
            }
        }
        let Some((win, ui)) = self.adapter.translate(&ev) else { return };
        if win == self.desktop.id {
            self.desktop_input(ui);
        } else if win == self.dock.id {
            self.dock_input(ui);
        } else if self.popup.as_ref().is_some_and(|p| p.win.id == win) {
            self.popup_input(ui);
        } else if self.lock.as_ref().is_some_and(|l| l.win.id == win) {
            self.lock_input(ui);
        } else if let Some(i) = self.notes.iter().position(|n| n.win.id == win) {
            if matches!(ui, Ui::PointerDown { .. }) {
                let n = self.notes.remove(i);
                let _ = n.win.destroy(&mut self.conn);
                self.restack_notes();
            }
        }
        if let Some(text) = self.clipboard.take_changed() {
            let entry = proto::clipboard_text_entry(text);
            let _ = self.conn.send(&proto::Request::ClipboardSet { entries: vec![entry] }, &[]);
        }
    }

    /// Super+key shortcuts.
    fn super_shortcut(&mut self, usage: u16) {
        match usage {
            key::L => self.lock_screen(),
            key::E => self.launch("Files", "/FerNT/System32/files"),
            key::D => self.toggle_show_desktop(),
            key::LEFT => self.snap_active(Action::SnapLeft),
            key::RIGHT => self.snap_active(Action::SnapRight),
            key::UP => self.snap_active(Action::SnapUp),
            key::DOWN => self.snap_active(Action::SnapDown),
            _ => {}
        }
    }

    fn snap_active(&mut self, action: Action) {
        if let Some(w) = self
            .windows
            .iter()
            .find(|w| w.flags & state::ACTIVATED != 0 && w.flags & state::MINIMIZED == 0)
            .or_else(|| self.windows.iter().find(|w| w.flags & state::MINIMIZED == 0))
        {
            let _ = self.conn.window_action(w.id, action, true);
        }
    }

    fn toggle_show_desktop(&mut self) {
        if self.show_desktop.is_empty() {
            let visible: Vec<u32> =
                self.windows.iter().filter(|w| w.flags & state::MINIMIZED == 0).map(|w| w.id).collect();
            if visible.is_empty() {
                return;
            }
            for &id in &visible {
                let _ = self.conn.window_action(id, Action::Minimize, true);
            }
            self.show_desktop = visible;
        } else {
            let ids = core::mem::take(&mut self.show_desktop);
            for id in ids {
                let _ = self.conn.window_action(id, Action::Activate, true);
            }
        }
    }

    fn lock_screen(&mut self) {
        if self.lock.is_some() {
            return;
        }
        self.close_popup();
        self.hide_dock_tip();
        let now = self.now();
        self.dock_reveal.hovered = false;
        self.dock_reveal.hide_at = Some(now + 250);
        match self.conn.create_window(WindowSpec::with_role(Role::Lock, 0, 0, self.w, self.h)) {
            Ok(win) => {
                let mut field = TextField::new("");
                field.masked = true;
                field.placeholder = String::from("Password");
                let fw = 320;
                field.rect = Rect::new((self.w as i32 - fw) / 2, self.h as i32 / 2 + 40, fw as u32, 40);
                println!("desktop: screen locked");
                self.lock = Some(LockScreen { win, field, message: String::new(), last_failure: 0 });
            }
            Err(e) => eprintln!("desktop: cannot lock the screen: {e}"),
        }
    }

    fn lock_input(&mut self, ui: Ui) {
        let fonts = self.fonts;
        let now = self.now();
        let Some(l) = &mut self.lock else { return };
        match l.field.event_with_clipboard(&ui, true, &fonts, &mut self.clipboard) {
            Response::Submitted => {
                // One attempt per second against guessing.
                if now.saturating_sub(l.last_failure) < 1000 {
                    return;
                }
                if password_ok(l.field.text()) {
                    let l = self.lock.take().expect("locked");
                    let _ = l.win.destroy(&mut self.conn);
                    println!("desktop: screen unlocked");
                    self.desktop.dirty = true;
                    self.dock.dirty = true;
                    self.show_dock_briefly(now);
                } else {
                    println!("desktop: wrong password on the lock screen");
                    l.last_failure = self.start.elapsed().as_millis() as u64;
                    l.message = String::from("Wrong password. Try again.");
                    l.field.set_text("");
                    l.win.dirty = true;
                }
            }
            r if r.needs_redraw() => l.win.dirty = true,
            _ => {}
        }
    }

    fn desktop_input(&mut self, ui: Ui) {
        if let Ui::PointerMove { x, y } = ui {
            if let Some(drag) = &mut self.icon_drag {
                drag.pointer = (x, y);
                drag.moved |= (x - drag.start.0).abs() + (y - drag.start.1).abs() > 6;
                self.desktop.dirty |= drag.moved;
            }
        }
        if let Ui::PointerUp { x, y, button: button::LEFT } = ui {
            if let Some(drag) = self.icon_drag.take().filter(|d| d.moved) {
                let rows = shortcut_rows(self.h);
                let columns = (self.w.saturating_sub(32) / 116).max(1) as usize;
                let col = ((x - 16).max(0) as usize / 116).min(columns - 1);
                let row = ((y - 16).max(0) as usize / 100).min(rows - 1);
                let cell = col * rows + row;
                let old = self.shortcut_cells[drag.index];
                if let Some(other) = self.shortcut_cells.iter().position(|&c| c == cell) {
                    self.shortcut_cells[other] = old;
                }
                self.shortcut_cells[drag.index] = cell;
                self.save_shortcut_layout();
                println!("desktop: icon moved: {} to grid ({col}, {row})", self.shortcuts[drag.index].name);
                self.desktop.dirty = true;
            }
        }
        if let Ui::Key(k) = ui {
            if !k.down {
                return;
            }
            match k.key {
                key::ENTER => {
                    if let Some(i) = self.selected_shortcut {
                        self.launch_shortcut(i);
                    }
                }
                key::DELETE => {
                    if let Some(i) = self.selected_shortcut {
                        self.remove_shortcut(i);
                    }
                }
                key::F5 => self.refresh_shortcuts(),
                key::UP | key::DOWN | key::LEFT | key::RIGHT if !self.shortcuts.is_empty() => {
                    let rows = shortcut_rows(self.h);
                    let delta = match k.key {
                        key::UP => -1,
                        key::DOWN => 1,
                        key::LEFT => -(rows as i32),
                        _ => rows as i32,
                    };
                    self.selected_shortcut = Some(
                        self.selected_shortcut
                            .map_or(0, |i| (i as i32 + delta).clamp(0, self.shortcuts.len() as i32 - 1) as usize),
                    );
                    self.desktop.dirty = true;
                }
                _ => {}
            }
        }
        if let Ui::PointerDown { x, y, button: b, clicks } = ui {
            let hit =
                (0..self.shortcuts.len()).find(|&i| contains(&shortcut_rect(self.shortcut_cells[i], self.h), x, y));
            self.selected_shortcut = hit;
            self.desktop.dirty = true;
            if let Some(i) = hit {
                if b == button::LEFT && clicks >= 2 {
                    self.icon_drag = None;
                    self.launch_shortcut(i);
                } else if b == button::LEFT {
                    self.icon_drag = Some(IconDrag { index: i, start: (x, y), pointer: (x, y), moved: false });
                } else if b == button::RIGHT {
                    let items = entry_actions(&self.shortcuts[i], true, false)
                        .into_iter()
                        .map(|(_, label, icon)| MenuItem::new(label, Some(icon)))
                        .collect();
                    self.open_menu(items, MenuPurpose::Shortcut(i), x, y);
                }
                return;
            }
            if b == button::RIGHT {
                let items = vec![
                    MenuItem::new("Open Terminal", Some(Icon::Terminal)),
                    MenuItem::new("Open Files", Some(Icon::Folder)),
                    MenuItem::new("System Information", Some(Icon::Info)),
                    MenuItem::new("Next wallpaper", Some(Icon::Refresh)).separated(),
                    MenuItem::new("About FerNT", Some(Icon::Bell)),
                    MenuItem::new("Add application shortcut...", Some(Icon::Apps)).separated(),
                    MenuItem::new("Refresh desktop", Some(Icon::Refresh)),
                ];
                self.open_menu(items, MenuPurpose::Desktop, x, y);
            }
        }
    }

    fn dock_input(&mut self, ui: Ui) {
        let now = self.now();
        match &ui {
            Ui::PointerMove { .. } | Ui::PointerDown { .. } => self.reveal_dock(now),
            Ui::PointerLeave => self.leave_dock(now),
            _ => {}
        }
        let settled = self.dock_settled();
        match &ui {
            Ui::PointerMove { x, y } if settled => {
                if let Some((label, cx)) = self.dock_tip_target(*x, *y) {
                    self.show_dock_tip(label, cx);
                } else {
                    self.hide_dock_tip();
                }
            }
            Ui::PointerMove { .. } | Ui::PointerLeave | Ui::PointerDown { .. } => self.hide_dock_tip(),
            _ => {}
        }
        if !settled {
            return;
        }
        let mut action = None;
        let mut redraw = false;
        let clock = self.clock_rect();
        let quick = self.quick_rect();
        let drives = self.drives_rect();
        let battery = self.battery_rect();
        match &ui {
            Ui::PointerMove { x, y } => {
                let h = contains(&clock, *x, *y);
                redraw |= h != self.clock_hover;
                self.clock_hover = h;
                let q = contains(&quick, *x, *y);
                redraw |= q != self.quick_hover;
                self.quick_hover = q;
                let d = drives.is_some_and(|r| contains(&r, *x, *y));
                redraw |= d != self.drives_hover;
                self.drives_hover = d;
            }
            Ui::PointerLeave => {
                redraw |= self.clock_hover || self.quick_hover || self.drives_hover;
                self.clock_hover = false;
                self.quick_hover = false;
                self.drives_hover = false;
            }
            Ui::PointerDown { x, y, button: b, .. }
                if *b == button::LEFT && drives.is_some_and(|r| contains(&r, *x, *y)) =>
            {
                action = Some(PanelAction::Drives)
            }
            Ui::PointerDown { x, y, button: b, .. }
                if *b == button::LEFT && battery.is_some_and(|r| contains(&r, *x, *y)) =>
            {
                action = Some(PanelAction::Battery)
            }
            Ui::PointerDown { x, y, button: b, .. } if *b == button::LEFT && contains(&clock, *x, *y) => {
                action = Some(PanelAction::Clock)
            }
            Ui::PointerDown { x, y, button: b, .. } if *b == button::LEFT && contains(&quick, *x, *y) => {
                action = Some(PanelAction::Quick)
            }
            _ => {}
        }
        match self.launcher_btn.event(&ui, false) {
            Response::Activated(_) => action = Some(PanelAction::Launcher),
            r => redraw |= r.needs_redraw(),
        }
        match self.search_btn.event(&ui, false) {
            Response::Activated(_) => action = Some(PanelAction::Search),
            r => redraw |= r.needs_redraw(),
        }
        match self.taskview_btn.event(&ui, false) {
            Response::Activated(_) => action = Some(PanelAction::TaskView),
            r => redraw |= r.needs_redraw(),
        }
        for b in &mut self.tasks {
            match b.event(&ui, false) {
                Response::Activated(i) => action = Some(PanelAction::Task(i)),
                r => redraw |= r.needs_redraw(),
            }
        }
        for b in &mut self.pin_buttons {
            match b.event(&ui, false) {
                Response::Activated(i) => action = Some(PanelAction::Pinned(i)),
                r => redraw |= r.needs_redraw(),
            }
        }
        if let Ui::PointerDown { x, y, button: button::RIGHT, .. } = ui {
            if let Some(i) = self.pin_buttons.iter().position(|b| contains(&b.rect, x, y)) {
                action = Some(PanelAction::PinnedMenu(i, self.dock_x + x));
            }
        }
        self.dock.dirty |= redraw;
        match action {
            Some(PanelAction::Launcher) => self.toggle_launcher(),
            Some(PanelAction::Search) => {
                if self.popup.as_ref().is_some_and(|p| p.tag() == PopupTag::Launcher) {
                    self.close_popup();
                } else {
                    self.toggle_launcher();
                }
            }
            Some(PanelAction::TaskView) => self.toggle_taskview(),
            Some(PanelAction::Pinned(i)) => {
                if let Some(app) = self.pinned.get(i).cloned() {
                    self.launch_entry(&app);
                }
            }
            Some(PanelAction::PinnedMenu(i, x)) => {
                if let Some(app) = self.pinned.get(i) {
                    let items: Vec<MenuItem> = entry_actions(app, false, true)
                        .into_iter()
                        .map(|(_, label, icon)| MenuItem::new(label, Some(icon)))
                        .collect();
                    let (_, mh) = Menu::new(items.clone()).size(&self.fonts);
                    let top = self.h as i32 - DOCK_H as i32 - mh as i32 - 8;
                    self.open_menu(items, MenuPurpose::Pinned(i), x, top);
                }
            }
            Some(PanelAction::Task(i)) => {
                if let Some(info) = self.windows.get(i) {
                    let active = info.flags & state::ACTIVATED != 0 && info.flags & state::MINIMIZED == 0;
                    let a = if active { Action::Minimize } else { Action::Activate };
                    println!("desktop: task bar: {:?} window {} \"{}\"", a, info.id, info.title);
                    let _ = self.conn.window_action(info.id, a, true);
                }
            }
            Some(PanelAction::Quick) => self.toggle_quick(),
            Some(PanelAction::Drives) => self.toggle_drives(),
            Some(PanelAction::Battery) => {
                if let Some(b) = self.battery {
                    let (title, body) = battery_note(&b);
                    self.show_note(&title, &body);
                }
            }
            Some(PanelAction::Clock) => {
                let l = self.tz.local(unix_now());
                let off = l.offset.abs();
                let sign = if l.offset < 0 { '-' } else { '+' };
                let body = format!("{} {} (UTC{}{:02}:{:02})", l.iso(), l.zone, sign, off / 3600, off / 60 % 60);
                let title = l.long_date();
                self.show_note(&title, &body);
            }
            None => {}
        }
    }

    fn popup_input(&mut self, ui: Ui) {
        let fonts = self.fonts;
        let Some(p) = &mut self.popup else { return };
        let mut launch = None;
        let mut launch_found: Option<AppEntry> = None;
        let mut pick = None;
        let mut confirm = None;
        let mut close = false;
        let mut app_menu = None;
        let mut quick = None;
        let mut radio_note: Option<(&str, Option<String>)> = None;
        let mut wifi_open: Option<WifiState> = None;
        let mut wifi_join: Option<(String, String)> = None;
        let mut wifi_forget: Option<String> = None;
        let mut wifi_reconnect = false;
        let mut drive_action: Option<drives::Hit> = None;
        let mut start_power: Option<(i32, i32)> = None;
        match &mut p.kind {
            PopupKind::Launcher { search, shown, found, selected, list_focus, top_row } => {
                let searching = launcher_searching(search);
                let rows = launcher_grid_rows(searching);
                let visible = rows;
                let grid_total = if searching { shown.len() } else { shown.len().min(PINNED_ROWS * GRID_COLS) };
                if let Ui::PointerDown { x, y, button: button::RIGHT, .. } = ui {
                    let hit = if searching {
                        launcher_tile_at(*top_row, x, y, rows)
                            .and_then(|row| app_at(shown, row))
                            .filter(|&i| i < self.apps.len())
                    } else {
                        launcher_tile_at(0, x, y, PINNED_ROWS)
                            .and_then(|row| app_at(shown, row))
                            .filter(|&i| i < self.apps.len())
                            .or_else(|| {
                                let rec = recommended_indices(&self.apps, shown);
                                launcher_recommended_at(false, x, y).and_then(|i| rec.get(i).copied())
                            })
                    };
                    app_menu = hit.map(|i| (i, p.x + x, p.y + y));
                }
                if let Ui::Key(k) = ui {
                    if k.down && matches!(k.key, key::ESCAPE) {
                        close = true;
                    } else if k.down && k.key == key::TAB {
                        *list_focus = !*list_focus;
                        p.win.dirty = true;
                        return;
                    } else if k.down
                        && matches!(
                            k.key,
                            key::UP
                                | key::DOWN
                                | key::LEFT
                                | key::RIGHT
                                | key::PAGE_UP
                                | key::PAGE_DOWN
                                | key::HOME
                                | key::END
                        )
                        && grid_total > 0
                    {
                        *list_focus = true;
                        let cols = GRID_COLS;
                        let total = grid_total;
                        let cur = selected.unwrap_or_else(|| first_app_row(shown).unwrap_or(0)).min(total - 1);
                        let next = match k.key {
                            key::LEFT => cur.saturating_sub(1),
                            key::RIGHT => (cur + 1).min(total - 1),
                            key::UP => cur.saturating_sub(cols),
                            key::DOWN => (cur + cols).min(total - 1),
                            key::PAGE_UP => cur.saturating_sub(cols * visible),
                            key::PAGE_DOWN => (cur + cols * visible).min(total - 1),
                            key::HOME => 0,
                            _ => total - 1,
                        };
                        *selected = Some(next);
                        let row = next / cols;
                        if row < *top_row {
                            *top_row = row;
                        } else if row >= *top_row + visible {
                            *top_row = row + 1 - visible;
                        }
                        p.win.dirty = true;
                    } else if k.down && matches!(k.key, key::ENTER | key::KP_ENTER) && *list_focus {
                        launch = selected.and_then(|i| app_at(shown, i));
                    }
                }
                let before = String::from(search.text());
                match search.event_with_clipboard(&ui, !*list_focus, &fonts, &mut self.clipboard) {
                    Response::Submitted => {
                        launch = selected.or_else(|| first_app_row(shown)).and_then(|i| app_at(shown, i));
                    }
                    Response::Cancelled => close = true,
                    r if r.needs_redraw() => p.win.dirty = true,
                    _ => {}
                }
                if search.text() != before {
                    *shown = filter_apps(&self.apps, search.text());
                    *found = find_more(&self.file_index, search.text());
                    shown.extend((0..found.len()).map(|k| self.apps.len() + k));
                    *top_row = 0;
                    *selected = first_app_row(shown);
                    p.win.dirty = true;
                }
                if let Ui::PointerDown { x, y, button: button::LEFT, clicks } = ui {
                    if contains(&search.rect, x, y) {
                        *list_focus = false;
                        p.win.dirty = true;
                    } else if contains(&launcher_power_rect(), x, y) {
                        start_power = Some((p.x + LAUNCHER_W as i32 - 8, p.y + LAUNCHER_H as i32 - 50));
                    } else if searching {
                        if let Some(row) = launcher_tile_at(*top_row, x, y, rows).filter(|&r| r < shown.len()) {
                            if app_at(shown, row).is_some() {
                                *selected = Some(row);
                                *list_focus = true;
                                p.win.dirty = true;
                                if clicks >= 2 {
                                    launch = app_at(shown, row);
                                }
                            }
                        }
                    } else if let Some(row) = launcher_tile_at(0, x, y, PINNED_ROWS).filter(|&r| r < shown.len()) {
                        if app_at(shown, row).is_some() {
                            *selected = Some(row);
                            *list_focus = true;
                            p.win.dirty = true;
                            if clicks >= 2 {
                                launch = app_at(shown, row);
                            }
                        }
                    } else if let Some(i) = launcher_recommended_at(false, x, y) {
                        if let Some(&app) = recommended_indices(&self.apps, shown).get(i) {
                            launch = Some(app);
                        }
                    }
                }
                // Copied now: the popup (and with it `found`) is gone by
                // the time the entry is started.
                launch_found = launch.and_then(|i| i.checked_sub(self.apps.len())).and_then(|k| found.get(k).cloned());
            }
            PopupKind::Menu { menu, purpose } => match menu.event(&ui) {
                Response::Activated(i) => pick = Some((*purpose, i)),
                Response::Cancelled => close = true,
                r if r.needs_redraw() => p.win.dirty = true,
                _ => {}
            },
            PopupKind::Confirm { dialog } => match dialog.event_with_clipboard(&ui, &fonts, &mut self.clipboard) {
                Response::Activated(1) => confirm = Some(dialog.tag),
                Response::Activated(_) | Response::Cancelled => close = true,
                r if r.needs_redraw() => p.win.dirty = true,
                _ => {}
            },
            PopupKind::Wifi { state, list, pass, message } => {
                if let Some((ssid, field, show)) = pass {
                    let toggled = show.event(&ui, false);
                    if matches!(toggled, Response::Changed) {
                        // The password stays readable while the box is ticked.
                        field.masked = !show.checked;
                    }
                    if toggled.needs_redraw() {
                        p.win.dirty = true;
                    }
                    match field.event_with_clipboard(&ui, true, &fonts, &mut self.clipboard) {
                        Response::Submitted => {
                            let pw = String::from(field.text());
                            if (8..=63).contains(&pw.len()) {
                                wifi_join = Some((ssid.clone(), pw));
                            } else {
                                *message = String::from("A WPA password has 8 to 63 characters.");
                                p.win.dirty = true;
                            }
                        }
                        Response::Cancelled => {
                            *pass = None;
                            message.clear();
                            p.win.dirty = true;
                        }
                        r if r.needs_redraw() => p.win.dirty = true,
                        _ => {}
                    }
                } else {
                    if let Ui::PointerDown { x, y, button: button::LEFT, .. } = ui {
                        if contains(&wifi_reconnect_rect(), x, y) {
                            wifi_reconnect = true;
                        }
                    }
                    match list.event(&ui, true) {
                        Response::Activated(i) => {
                            if let Some((_, ssid, sec)) = state.networks.get(i) {
                                // A saved network joins with the passphrase the kernel keeps.
                                if sec == "open" || state.known.contains(ssid) {
                                    wifi_join = Some((ssid.clone(), String::new()));
                                } else {
                                    let mut f = TextField::new("");
                                    f.masked = true;
                                    f.placeholder = String::from("Password");
                                    f.rect = Rect::new(20, (WIFI_PANEL_H - 120) as i32, QUICK_PANEL_W - 40, 36);
                                    let mut show = Checkbox::new("Show password", false);
                                    show.rect = Rect::new(20, f.rect.bottom() as i32 + 36, QUICK_PANEL_W - 40, 24);
                                    *pass = Some((ssid.clone(), f, show));
                                    message.clear();
                                    p.win.dirty = true;
                                }
                            }
                        }
                        Response::Cancelled => close = true,
                        r if r.needs_redraw() => p.win.dirty = true,
                        _ => {}
                    }
                    if let Ui::Key(k) = ui {
                        if k.down && k.key == key::ESCAPE {
                            close = true;
                        }
                        if k.down && k.key == key::DELETE {
                            let picked = list.selected().and_then(|i| state.networks.get(i)).map(|n| n.1.clone());
                            if let Some(ssid) = picked.filter(|s| state.known.contains(s)) {
                                wifi_forget = Some(ssid);
                            }
                        }
                    }
                }
            }
            PopupKind::Drives { view } => match ui {
                Ui::PointerMove { x, y } => {
                    let h = drives::hit(&view.disks, x, y);
                    if h != view.hover {
                        view.hover = h;
                        p.win.dirty = true;
                    }
                }
                Ui::PointerLeave => {
                    if view.hover.take().is_some() {
                        p.win.dirty = true;
                    }
                }
                Ui::PointerDown { x, y, button: button::LEFT, .. } => drive_action = drives::hit(&view.disks, x, y),
                Ui::Key(k) if k.down && k.key == key::ESCAPE => close = true,
                _ => {}
            },
            PopupKind::TaskView { items } => match ui {
                Ui::PointerDown { x, y, button: button::LEFT, .. } => {
                    if let Some(i) = taskview_tile_at(items.len(), x, y) {
                        if let Some(w) = items.get(i) {
                            let id = w.id;
                            let _ = self.conn.window_action(id, Action::Activate, true);
                            close = true;
                        }
                    }
                }
                Ui::Key(k) if k.down && k.key == key::ESCAPE => close = true,
                _ => {}
            },
            PopupKind::Quick { net, radios, sound, dragging, hover } => match ui {
                Ui::PointerMove { x, y } => {
                    let h = QuickItem::at(x, y);
                    p.win.dirty |= h != *hover;
                    *hover = h;
                    if let (true, Some(s)) = (*dragging, sound.as_mut()) {
                        let v = volume_at(x);
                        if v != s.volume {
                            s.volume = v;
                            s.muted = false;
                            s.apply();
                            p.win.dirty = true;
                        }
                    }
                }
                Ui::PointerUp { .. } => *dragging = false,
                Ui::PointerLeave => {
                    p.win.dirty |= hover.is_some();
                    *hover = None;
                }
                Ui::PointerDown { x, y, button: button::LEFT, .. } => match QuickItem::at(x, y) {
                    Some(QuickItem::Network) if net.present => quick = Some(QuickItem::Network),
                    Some(QuickItem::Wifi) if radios.wifi_state.is_some() => wifi_open = radios.wifi_state.clone(),
                    Some(QuickItem::Volume) if sound.is_some() => {
                        let s = sound.as_mut().expect("checked");
                        s.volume = volume_at(x);
                        s.muted = false;
                        s.apply();
                        *dragging = true;
                        p.win.dirty = true;
                    }
                    Some(QuickItem::Mute) if sound.is_some() => {
                        let s = sound.as_mut().expect("checked");
                        s.muted = !s.muted;
                        s.apply();
                        p.win.dirty = true;
                    }
                    Some(QuickItem::Wifi) => radio_note = Some(("Wi-Fi", radios.wifi.clone())),
                    Some(QuickItem::Bluetooth) => radio_note = Some(("Bluetooth", radios.bluetooth.clone())),
                    Some(QuickItem::Settings) => quick = Some(QuickItem::Settings),
                    _ => {}
                },
                Ui::Key(k) if k.down && k.key == key::ESCAPE => close = true,
                _ => {}
            },
        }
        match drive_action {
            Some(drives::Hit::Eject(disk)) => self.eject(&disk),
            Some(drives::Hit::Open(path)) => {
                self.close_popup();
                self.open_in_files(&path);
            }
            None => {}
        }
        if close
            || launch.is_some()
            || pick.is_some()
            || confirm.is_some()
            || app_menu.is_some()
            || quick.is_some()
            || wifi_open.is_some()
            || wifi_join.is_some()
            || wifi_forget.is_some()
            || wifi_reconnect
            || start_power.is_some()
        {
            self.close_popup();
        }
        if let Some((right, bottom)) = start_power {
            self.open_power_menu(right, bottom - 8);
        }
        if let Some(w) = wifi_open {
            self.open_wifi(w);
        }
        if let Some((ssid, pass)) = wifi_join {
            let joins_before = WifiState::read().map_or(0, |w| w.join);
            // The kernel rereads this file and joins (bsd::wifi_housekeeping).
            match os_std::fs::write("/ProgramData/FerNT/wifi.conf", format!("ssid={ssid}\npsk={pass}\n")) {
                Ok(()) => {
                    println!("desktop: joining Wi-Fi network {ssid}");
                    self.show_note("Wi-Fi", &format!("Joining {ssid}..."));
                    self.wifi_joining = Some((String::from(&ssid[..]), self.now(), joins_before));
                }
                Err(e) => self.show_note("Wi-Fi", &format!("Cannot save the network: {e}")),
            }
        }
        if wifi_reconnect {
            let request = format!("manual {}\n", self.now());
            match os_std::fs::write("/ProgramData/FerNT/Run/wifi.reconnect", request) {
                Ok(()) => self.show_note("Wi-Fi", "Reconnect requested."),
                Err(e) => self.show_note("Wi-Fi", &format!("Cannot reconnect: {e}")),
            }
        }
        if let Some(ssid) = wifi_forget {
            // The kernel drops the saved network and its passphrase.
            match os_std::fs::write("/ProgramData/FerNT/wifi.conf", format!("forget={ssid}\n")) {
                Ok(()) => self.show_note("Wi-Fi", &format!("{ssid} forgotten")),
                Err(e) => self.show_note("Wi-Fi", &format!("Cannot forget the network: {e}")),
            }
        }
        match radio_note {
            Some((what, Some(chip))) => self.show_note(
                what,
                &format!("{chip} found, but its driver did not start, so it cannot be switched on. The reason is in AXIS Terminal: dmesg {}", if what == "Wi-Fi" { "bsd" } else { "bluetooth" }),
            ),
            Some((what, None)) => self.show_note(what, &format!("No {what} adapter was found in this computer.")),
            None => {}
        }
        match quick {
            Some(QuickItem::Network) => self.launch("Network Center", NETWORK_APP),
            Some(QuickItem::Settings) => self.launch("Settings", SETTINGS_APP),
            _ => {}
        }
        if let Some(i) = launch {
            // An application, or a setting or file the search found.
            if let Some(app) = self.apps.get(i).cloned().or(launch_found) {
                self.launch_entry(&app);
            }
        }
        if let Some((purpose, i)) = pick {
            self.menu_pick(purpose, i);
        }
        if let Some(tag) = confirm {
            if tag == CONFIRM_ELEVATE {
                self.elevation_granted();
            } else {
                self.power(tag);
            }
        }
        if let Some((i, x, y)) = app_menu {
            let items = entry_actions(&self.apps[i], false, false)
                .into_iter()
                .map(|(_, label, icon)| MenuItem::new(label, Some(icon)))
                .collect();
            self.open_menu(items, MenuPurpose::Application(i), x, y);
        }
    }

    fn menu_pick(&mut self, purpose: MenuPurpose, i: usize) {
        match (purpose, i) {
            (MenuPurpose::Application(app), i) => {
                let Some(entry) = self.apps.get(app).cloned() else { return };
                if let Some(&(action, _, _)) = entry_actions(&entry, false, false).get(i) {
                    self.entry_action(action, &entry, app);
                }
            }
            (MenuPurpose::Pinned(app), i) => {
                let Some(entry) = self.pinned.get(app).cloned() else { return };
                if let Some(&(action, _, _)) = entry_actions(&entry, false, true).get(i) {
                    self.entry_action(action, &entry, app);
                }
            }
            (MenuPurpose::Shortcut(app), i) => {
                let Some(entry) = self.shortcuts.get(app).cloned() else { return };
                if let Some(&(action, _, _)) = entry_actions(&entry, true, false).get(i) {
                    self.entry_action(action, &entry, app);
                }
            }
            (MenuPurpose::Desktop, 5) => {
                self.toggle_launcher();
                self.show_note(
                    "Desktop shortcuts",
                    "Right-click an application in the launcher and choose Add to desktop.",
                );
            }
            (MenuPurpose::Desktop, 6) => self.refresh_shortcuts(),
            (MenuPurpose::Desktop, 0) => self.launch("Terminal", "/FerNT/System32/terminal"),
            (MenuPurpose::Desktop, 1) => self.launch("Files", "/FerNT/System32/files"),
            (MenuPurpose::Desktop, 2) => self.launch("System Information", "/FerNT/System32/sysinfo"),
            (MenuPurpose::Desktop, 3) => {
                self.style = (self.style + 1) % WALLPAPERS;
                if self.style == 0 && self.image.is_none() {
                    self.style = 1;
                }
                paint_wallpaper(&mut self.wallpaper, self.w, self.h, self.style, self.image.as_deref(), &self.fonts);
                self.desktop.dirty = true;
                println!("desktop: wallpaper {}", self.style);
                let _ = os_std::fs::write("/ProgramData/FerNT/wallpaper", format!("{}\n", self.style));
            }
            (MenuPurpose::Desktop, 4) => {
                let info = os_std::os::sysinfo().ok();
                let version = info.as_ref().map_or("?", os_std::os::kernel_version);
                let body = format!("Kernel {version}, PRISM compositor, AXIS shell. Many surfaces. One vision.");
                self.show_note("FerNT", &body);
            }
            (MenuPurpose::Power, 0) => self.lock_screen(),
            (MenuPurpose::Power, 1) => self.confirm(
                CONFIRM_REBOOT,
                "Restart FerNT?",
                "All applications will be closed and the computer restarts.",
                "Restart",
            ),
            (MenuPurpose::Power, 2) => self.confirm(
                CONFIRM_OFF,
                "Shut down FerNT?",
                "All applications will be closed, file systems unmounted and the computer switched off.",
                "Shut down",
            ),
            _ => {}
        }
    }

    fn power(&mut self, tag: u32) {
        println!("desktop: {} requested", if tag == CONFIRM_OFF { "power off" } else { "restart" });
        let e = if tag == CONFIRM_OFF { system::power_off() } else { system::reboot() };
        // Only reached if the kernel refused.
        eprintln!("desktop: power request failed: {e}");
        self.show_note("Power", &format!("The system refused: {e}"));
    }

    /// System programs that need root (Setup writes whole disks) and are
    /// started without run-app's drop to the desktop user. Matched exactly,
    /// so a user-edited shortcut can start them but cannot add arguments:
    /// the only argument passed on is a section of Settings the launcher's
    /// search knows ([`Self::privileged_args`]).
    const PRIVILEGED: &'static [&'static str] =
        &["/FerNT/System32/setup", "/FerNT/System32/settings", "/FerNT/System32/appstore"];

    /// The arguments a root program gets: none, except one known section
    /// name for Settings. Whatever else a shortcut asks for is dropped.
    fn privileged_args<'a>(exec: &str, args: &'a [String]) -> &'a [String] {
        match args {
            [section]
                if exec == SETTINGS_APP
                    && fernt_filekit::search::SETTINGS.iter().any(|s| s.section == section.as_str()) =>
            {
                args
            }
            _ => &[],
        }
    }

    fn launch(&mut self, name: &str, exec: &str) {
        self.launch_with(name, exec, &[], "", false);
    }

    /// Starts an application entry with its own arguments and directory.
    fn launch_entry(&mut self, app: &AppEntry) {
        self.launch_with(&app.name, &app.exec, &app.args, &app.workdir, false);
    }

    /// `elevate` asks for administrator rights whatever the program's manifest
    /// says (winrun then shows the consent prompt).
    fn launch_with(&mut self, name: &str, exec: &str, args: &[String], workdir: &str, elevate: bool) {
        if exec == "/FerNT/System32/zen" && self.children.iter().any(|(_, n)| n == name) {
            if let Some(window) = self.windows.iter().find(|w| w.title.contains("Zen")) {
                let _ = self.conn.window_action(window.id, Action::Activate, true);
            } else {
                self.show_note("Zen Browser", "Zen is starting. Its window will appear when startup finishes.");
            }
            return;
        }
        let command = if Self::PRIVILEGED.contains(&exec) {
            let mut c = Command::new(exec);
            c.args(Self::privileged_args(exec, args));
            c
        } else {
            let mut c = Command::new("/FerNT/System32/run-app");
            c.arg(exec).args(args);
            if !workdir.is_empty() {
                c.env("FERNT_WINRUN_CWD", workdir);
            }
            if elevate {
                c.env("FERNT_ELEVATE", "1");
            }
            c
        };
        match command.spawn() {
            Ok(child) => {
                println!("desktop: launched {} ({}) as process {}", name, exec, child.id());
                self.children.push((child.id(), String::from(name)));
                // The reaper thread collects it (dropping a Child does not wait).
            }
            Err(e) => {
                eprintln!("desktop: cannot start {exec}: {e}");
                self.show_note(&format!("Cannot start {name}"), &format!("{exec}: {e}"));
            }
        }
    }

    fn refresh_shortcuts(&mut self) {
        self.shortcut_scan = self.now();
        let migrated = common::migrate_desktop_shortcuts();
        if migrated > 0 {
            println!("desktop: migrated {migrated} legacy .app shortcut(s) to .lnk");
        }
        let entries = common::load_apps_from(common::DESKTOP_DIR);
        if entries.len() != self.shortcuts.len()
            || entries
                .iter()
                .zip(&self.shortcuts)
                .any(|(a, b)| a.source != b.source || a.name != b.name || a.exec != b.exec || a.icon != b.icon)
        {
            self.shortcuts = entries;
            self.icon_drag = None;
            self.load_shortcut_layout();
            self.selected_shortcut = None;
            self.desktop.dirty = true;
            println!("desktop: {} shortcut(s) in {}", self.shortcuts.len(), common::DESKTOP_DIR);
        }
    }

    fn add_shortcut(&mut self, i: usize) {
        let Some(app) = self.apps.get(i) else { return };
        let name = app.name.clone();
        // Always create a Windows .lnk on the desktop; keep the source
        // entry's numeric prefix for .app launcher entries so the saved
        // layout stays stable.
        let source_file = app.source.rsplit('/').next().unwrap_or("");
        let lower = app.source.to_ascii_lowercase();
        let stem = if lower.ends_with(".app") || lower.ends_with(".lnk") {
            source_file.rsplit_once('.').map_or(source_file, |(s, _)| s)
        } else {
            &name
        };
        let file = format!("{stem}.lnk");
        let target = format!("{}/{}", common::DESKTOP_DIR, file);
        let result = os_std::fs::create_dir_all(common::DESKTOP_DIR).and_then(|_| common::write_shortcut(&target, app));
        match result {
            Ok(()) => {
                let _ = os_std::fs::remove_file(format!("{}/{stem}.app", common::DESKTOP_DIR));
                println!("desktop: shortcut added: {name} -> {target}");
                self.refresh_shortcuts();
                self.show_note("Desktop shortcut", &format!("{name} added to the desktop."));
            }
            Err(e) => self.show_note("Cannot add shortcut", &format!("{e}")),
        }
    }

    /// Does `action` for `entry`, the `index`th application or shortcut.
    fn entry_action(&mut self, action: EntryAction, entry: &AppEntry, index: usize) {
        match action {
            EntryAction::Open => self.launch_entry(entry),
            EntryAction::RunAsAdmin => self.launch_with(&entry.name, &entry.exec, &entry.args, &entry.workdir, true),
            EntryAction::ShowLocation => {
                let dir = entry.exec.rsplit_once('/').map_or("/", |(d, _)| if d.is_empty() { "/" } else { d });
                self.launch_with("Files", "/FerNT/System32/files", &[String::from(dir)], "", false);
            }
            EntryAction::PinToTaskbar => self.pin(entry),
            EntryAction::UnpinFromTaskbar => self.unpin(index),
            EntryAction::AddToDesktop => self.add_shortcut(index),
            EntryAction::RemoveShortcut => self.remove_shortcut(index),
        }
    }

    /// Pins `entry` to the taskbar (once).
    fn pin(&mut self, entry: &AppEntry) {
        if self.pinned.iter().any(|p| p.source == entry.source) {
            return;
        }
        self.pinned.push(entry.clone());
        self.save_pinned();
    }

    fn unpin(&mut self, index: usize) {
        if index < self.pinned.len() {
            self.pinned.remove(index);
            self.save_pinned();
        }
    }

    fn save_pinned(&mut self) {
        if let Err(e) = common::save_pins(&self.pinned) {
            self.show_note("Taskbar", &format!("Cannot save the pinned applications: {e}"));
        }
        self.layout_panel();
    }

    fn launch_shortcut(&mut self, i: usize) {
        if let Some(app) = self.shortcuts.get(i).cloned() {
            self.launch_entry(&app);
        }
    }

    fn load_shortcut_layout(&mut self) {
        let text = os_std::fs::read_to_string(format!("{}/.layout", common::DESKTOP_DIR)).unwrap_or_default();
        self.shortcut_cells.clear();
        let rows = shortcut_rows(self.h);
        let columns = (self.w.saturating_sub(32) / 116).max(1) as usize;
        let saved: Vec<Option<usize>> = self
            .shortcuts
            .iter()
            .map(|app| {
                let file = app.source.rsplit('/').next().unwrap_or("");
                text.lines().find_map(|line| {
                    let mut fields = line.split('\t');
                    if fields.next()? != file {
                        return None;
                    }
                    let col = fields.next()?.parse::<usize>().ok()?;
                    let row = fields.next()?.parse::<usize>().ok()?;
                    (col < columns && row < rows).then_some(col * rows + row)
                })
            })
            .collect();
        for cell in &saved {
            let cell = cell.filter(|c| !self.shortcut_cells.contains(c));
            let cell = cell.unwrap_or_else(|| {
                (0..).find(|c| !self.shortcut_cells.contains(c) && !saved.contains(&Some(*c))).unwrap_or(0)
            });
            self.shortcut_cells.push(cell);
        }
    }

    fn save_shortcut_layout(&mut self) {
        let rows = shortcut_rows(self.h);
        let mut text = String::new();
        for (app, &cell) in self.shortcuts.iter().zip(&self.shortcut_cells) {
            let file = app.source.rsplit('/').next().unwrap_or("");
            text.push_str(&format!("{file}\t{}\t{}\n", cell / rows, cell % rows));
        }
        let temp = format!("{}/.layout.tmp", common::DESKTOP_DIR);
        let target = format!("{}/.layout", common::DESKTOP_DIR);
        if let Err(e) = os_std::fs::write(&temp, text).and_then(|_| os_std::fs::rename(&temp, &target)) {
            self.show_note("Cannot save icon positions", &format!("{e}"));
        }
    }

    fn remove_shortcut(&mut self, i: usize) {
        let Some(app) = self.shortcuts.get(i) else { return };
        match os_std::fs::remove_file(&app.source) {
            Ok(()) => {
                println!("desktop: shortcut removed: {}", app.name);
                self.refresh_shortcuts();
            }
            Err(e) => self.show_note("Cannot remove shortcut", &format!("{e}")),
        }
    }

    fn collect_exits(&mut self) {
        let exits: Vec<(u64, i32)> = match EXITS.lock() {
            Ok(mut q) => core::mem::take(&mut *q),
            Err(_) => return,
        };
        for (pid, raw) in exits {
            if let Some(i) = self.elevated.iter().position(|(p, _)| *p == pid) {
                let (_, channel) = self.elevated.remove(i);
                let _ = channel.send(format!("exit {raw}").as_bytes(), &[]);
            }
            let name = self.children.iter().position(|(p, _)| *p == pid).map(|i| self.children.remove(i).1);
            let name = name.unwrap_or_else(|| format!("process {pid}"));
            let st = os_std::process::ExitStatus::from_raw(raw);
            if st.success() {
                println!("desktop: {name} (process {pid}) exited");
            } else if let Some(v) = st.exception() {
                println!("desktop: {name} (process {pid}) crashed with CPU exception {v}");
                self.show_note(&format!("{name} crashed"), &format!("Process {pid} was stopped by CPU exception {v}. Its windows are gone; the desktop keeps running."));
            } else {
                println!("desktop: {name} (process {pid}) exited with status {raw}");
                if raw == 101 {
                    self.show_note(&format!("{name} stopped"), &format!("Process {pid} panicked (exit status 101)."));
                }
            }
        }
    }

    // ---- elevation -----------------------------------------------------------

    /// Takes new requests, asks about the next one, and refuses the one whose
    /// prompt closed without a "Yes".
    fn service_elevation(&mut self) {
        self.elevation.poll();
        let asking = self
            .popup
            .as_ref()
            .is_some_and(|p| matches!(&p.kind, PopupKind::Confirm { dialog } if dialog.tag == CONFIRM_ELEVATE));
        if self.elevation_prompt.is_some() && !asking {
            if let Some(request) = self.elevation_prompt.take() {
                println!("desktop: elevation of {} declined", request.exe);
                request.reply("denied");
            }
        }
        // One prompt at a time, and never over another confirmation.
        if self.elevation_prompt.is_none()
            && self.popup.as_ref().is_none_or(|p| !matches!(p.kind, PopupKind::Confirm { .. }))
        {
            if let Some(request) = self.elevation.queue.pop_front() {
                let message = request.prompt();
                self.confirm(CONFIRM_ELEVATE, "User Account Control", &message, "Yes");
                self.elevation_prompt = Some(request);
            }
        }
    }

    /// "Yes": starts the program as root and tells the requester it runs;
    /// its exit status goes back when the reaper collects it.
    fn elevation_granted(&mut self) {
        let Some(request) = self.elevation_prompt.take() else { return };
        match request.start() {
            Ok(pid) => {
                println!("desktop: elevated {} as process {pid}", request.exe);
                request.reply("started");
                self.elevated.push((pid, request.channel));
            }
            Err(why) => {
                eprintln!("desktop: cannot elevate {}: {why}", request.exe);
                request.reply(&format!("failed {why}"));
            }
        }
    }

    // ---- popups ------------------------------------------------------------

    fn recently_closed(&self, tag: PopupTag) -> bool {
        self.popup_closed.is_some_and(|(t, g)| g == tag && self.now().saturating_sub(t) < 400)
    }

    fn close_popup(&mut self) {
        if let Some(p) = self.popup.take() {
            let _ = p.win.destroy(&mut self.conn);
        }
        self.launcher_btn.active = false;
        self.search_btn.active = false;
        self.taskview_btn.active = false;
        self.dock.dirty = true;
    }

    fn open_popup(&mut self, x: i32, y: i32, w: u32, h: u32, kind: PopupKind) {
        self.close_popup();
        let mut spec = WindowSpec::with_role(Role::Popup, x, y, w, h);
        spec.title = String::from("popup");
        spec.alpha = true;
        match self.conn.create_window(spec) {
            Ok(win) => self.popup = Some(Popup { win, kind, x, y }),
            Err(e) => eprintln!("desktop: cannot open a popup: {e}"),
        }
    }

    fn open_menu(&mut self, items: Vec<MenuItem>, purpose: MenuPurpose, x: i32, y: i32) {
        let mut menu = Menu::new(items);
        let (w, h) = menu.size(&self.fonts);
        menu.rect = Rect::new(0, 0, w, h);
        println!("desktop: {:?} menu opened at ({}, {})", purpose, x, y);
        self.open_popup(x, y, w, h, PopupKind::Menu { menu, purpose });
    }

    fn open_power_menu(&mut self, right: i32, bottom: i32) {
        if self.recently_closed(PopupTag::PowerMenu) {
            return;
        }
        let items = vec![
            MenuItem::new("Lock", Some(Icon::Lock)),
            MenuItem::new("Restart", Some(Icon::Restart)),
            MenuItem::new("Shut down", Some(Icon::Power)).danger(),
        ];
        let (mw, mh) = Menu::new(items.clone()).size(&self.fonts);
        let x = (right - mw as i32).clamp(8, (self.w as i32 - mw as i32 - 8).max(8));
        let y = (bottom - mh as i32).clamp(8, (self.h as i32 - mh as i32 - 8).max(8));
        self.open_menu(items, MenuPurpose::Power, x, y);
    }

    fn toggle_launcher(&mut self) {
        if self.popup.as_ref().is_some_and(|p| p.tag() == PopupTag::Launcher) {
            self.close_popup();
            return;
        }
        if self.recently_closed(PopupTag::Launcher) {
            return;
        }
        let mut search = TextField::new("");
        search.placeholder = String::from("Search apps, files, and settings...");
        search.pad = 36;
        search.rect = Rect::new(24, 18, LAUNCHER_W - 48, 40);
        // Programs installed while the session runs appear at once.
        self.apps = load_apps();
        // The files a search can find: listed once, when the launcher opens.
        self.file_index = index_files(common::USER_HOME);
        let shown = filter_apps(&self.apps, "");
        let selected = first_app_row(&shown);
        let x = ((self.w as i32 - LAUNCHER_W as i32) / 2).max(8);
        let y = self.above_taskbar(LAUNCHER_H);
        println!("desktop: launcher opened ({} applications, {} files indexed)", shown.len(), self.file_index.len());
        self.open_popup(
            x,
            y,
            LAUNCHER_W,
            LAUNCHER_H,
            PopupKind::Launcher { search, shown, found: Vec::new(), selected, list_focus: false, top_row: 0 },
        );
        self.launcher_btn.active = true;
        self.search_btn.active = true;
        self.dock.dirty = true;
    }

    fn toggle_taskview(&mut self) {
        if self.popup.as_ref().is_some_and(|p| p.tag() == PopupTag::TaskView) {
            self.close_popup();
            return;
        }
        if self.recently_closed(PopupTag::TaskView) {
            return;
        }
        let x = ((self.w as i32 - TASKVIEW_W as i32) / 2).max(8);
        let y = ((self.h as i32 - TASKVIEW_H as i32) / 2).max(8);
        self.open_popup(x, y, TASKVIEW_W, TASKVIEW_H, PopupKind::TaskView { items: self.windows.clone() });
        self.taskview_btn.active = true;
        self.dock.dirty = true;
    }

    // ---- removable drives ----------------------------------------------------

    fn drives_rect(&self) -> Option<Rect> {
        if self.media.is_empty() {
            return None;
        }
        let r = self.battery_rect().unwrap_or_else(|| self.quick_rect());
        Some(Rect::new(r.x - 2 - DRIVES_W as i32, 4, DRIVES_W, DOCK_H - 8))
    }

    /// (mount point, total, free bytes) of every mounted volume.
    fn drive_usage(disks: &[Disk]) -> Vec<(String, u64, u64)> {
        disks
            .iter()
            .flat_map(|d| d.volumes.iter())
            .filter_map(|v| v.mount.as_ref())
            .filter_map(|m| {
                let s = os_std::os::statfs(m).ok()?;
                Some((
                    m.clone(),
                    s.total_blocks.saturating_mul(s.block_size),
                    s.free_blocks.saturating_mul(s.block_size),
                ))
            })
            .collect()
    }

    fn toggle_drives(&mut self) {
        if self.popup.as_ref().is_some_and(|p| p.tag() == PopupTag::Drives) {
            self.close_popup();
            return;
        }
        if self.recently_closed(PopupTag::Drives) {
            return;
        }
        let view = drives::View {
            usage: Self::drive_usage(&self.media),
            disks: self.media.clone(),
            message: self.drives_message.clone(),
            ejecting: self.ejecting.clone(),
            hover: None,
        };
        let h = drives::height(&view.disks, !view.message.is_empty());
        let right = self.drives_rect().map_or(self.w as i32 - 8, |r| r.right() as i32);
        let x = (right - drives::WIDTH as i32).clamp(8, (self.w as i32 - drives::WIDTH as i32 - 8).max(8));
        let y = self.above_taskbar(h);
        println!("desktop: drives list opened ({} disks)", view.disks.len());
        self.open_popup(x, y, drives::WIDTH, h, PopupKind::Drives { view });
        self.dock.dirty = true;
    }

    /// Reads `/run/media.status`; announces drives that came or went and
    /// keeps the panel button and an open list current.
    fn update_media(&mut self) {
        let text = os_std::fs::read_to_string(media::STATUS_PATH).unwrap_or_default();
        let refresh_usage = self.popup.as_ref().is_some_and(|p| p.tag() == PopupTag::Drives);
        if text == self.media_text && !refresh_usage {
            return;
        }
        let changed = text != self.media_text;
        let disks = media::parse(&text);
        if changed {
            for change in media::diff(&self.media, &disks) {
                match change {
                    Change::Connected(d) => {
                        let (title, body) = drives::connected_text(&d);
                        println!("desktop: drive connected: {title}");
                        self.show_note(&title, &body);
                    }
                    Change::Ejected(d) => {
                        let name = d.model.clone();
                        println!("desktop: drive ejected: {name}");
                        self.show_note(
                            "Safe to remove",
                            &format!("{} can be unplugged now.", if name.is_empty() { "The drive" } else { &name }),
                        );
                    }
                    Change::Unplugged(d) if d.state == DiskState::Mounted => {
                        let name = d.volumes.first().map_or(d.model.clone(), |v| String::from(v.name()));
                        println!("desktop: drive removed without ejecting: {name}");
                        self.show_note(
                            &format!("{name} was removed"),
                            "It was unplugged without ejecting. Files that were being saved may be lost.",
                        );
                    }
                    Change::Unplugged(_) => println!("desktop: ejected drive unplugged"),
                }
            }
            let had = !self.media.is_empty();
            self.media_text = text;
            self.media = disks;
            if had != !self.media.is_empty() {
                self.layout_panel();
            }
            self.dock.dirty = true;
        }
        let usage = Self::drive_usage(&self.media);
        let (disks, message, ejecting) = (self.media.clone(), self.drives_message.clone(), self.ejecting.clone());
        let mut resize = None;
        if let Some(p) = self.popup.as_mut() {
            if let PopupKind::Drives { view } = &mut p.kind {
                if view.disks != disks || view.usage != usage || view.message != message || view.ejecting != ejecting {
                    view.disks = disks;
                    view.usage = usage;
                    view.message = message;
                    view.ejecting = ejecting;
                    resize = Some(drives::height(&view.disks, !view.message.is_empty()));
                    p.win.dirty = true;
                }
            }
        }
        if let Some(h) = resize {
            if let Some(p) = self.popup.as_mut() {
                let y = self.h as i32 - DOCK_H as i32 - h as i32 - 8;
                p.y = y;
                let _ = p.win.set_geometry(&mut self.conn, p.x, y, drives::WIDTH, h);
            }
        }
    }

    /// Asks the kernel to eject `disk` from a thread of its own: flushing a
    /// slow stick takes seconds and the desktop must keep running.
    fn eject(&mut self, disk: &str) {
        if self.ejecting.iter().any(|d| d == disk) {
            return;
        }
        println!("desktop: ejecting {disk}");
        self.ejecting.push(String::from(disk));
        self.drives_message.clear();
        let disk = String::from(disk);
        thread::spawn(move || {
            use os_std::io::Write;
            let result = os_std::fs::OpenOptions::new()
                .write(true)
                .open(media::CONTROL_PATH)
                .and_then(|mut f| f.write_all(format!("eject {disk}\n").as_bytes()));
            if let Ok(mut q) = EJECTS.lock() {
                q.push((disk, result.err().map(|e| e.kind())));
            }
        });
        self.media_checked = 0;
    }

    /// Picks up the results of finished ejects.
    fn collect_ejects(&mut self) {
        let done: Vec<_> = match EJECTS.lock() {
            Ok(mut q) => core::mem::take(&mut *q),
            Err(_) => return,
        };
        for (disk, error) in done {
            self.ejecting.retain(|d| *d != disk);
            let name = self
                .media
                .iter()
                .find(|d| d.name == disk)
                .map_or(disk.clone(), |d| d.volumes.first().map_or(d.model.clone(), |v| String::from(v.name())));
            let busy = self.media.iter().find(|d| d.name == disk).and_then(|d| d.busy_path().map(String::from));
            let message = match error {
                None => {
                    println!("desktop: {disk} ejected");
                    String::new()
                }
                Some(os_std::error::ErrorKind::ResourceBusy) => {
                    println!("desktop: eject of {disk} refused: in use");
                    let place = busy.map_or(String::new(), |p| format!(" ({p})"));
                    format!("{name} is in use{place}. Close the programs and files using it, then eject again.")
                }
                Some(kind) => {
                    println!("desktop: eject of {disk} failed: {kind:?}");
                    format!("{name} could not be ejected safely ({kind:?}). Data may not have been written; do not unplug it yet.")
                }
            };
            if !message.is_empty() {
                self.show_note(&format!("Cannot eject {name}"), &message);
            }
            self.drives_message = message;
            self.media_checked = 0;
            self.dock.dirty = true;
        }
    }

    /// Opens a folder in the file manager with the desktop user's rights.
    fn open_in_files(&mut self, path: &str) {
        let mut c = Command::new("/FerNT/System32/run-app");
        c.arg("/FerNT/System32/files").arg(path);
        match c.spawn() {
            Ok(child) => {
                println!("desktop: file manager opened on {path} as process {}", child.id());
                self.children.push((child.id(), String::from("Files")));
            }
            Err(e) => self.show_note("Cannot open the drive", &format!("{path}: {e}")),
        }
    }

    fn open_wifi(&mut self, state: WifiState) {
        let mut list =
            ListView::new(vec![Column::new("Network", 0, Align::Left), Column::new("Security", 120, Align::Right)]);
        list.show_header = false;
        list.row_height = 40;
        list.rect = Rect::new(8, 180, QUICK_PANEL_W - 16, WIFI_PANEL_H - 180 - 40);
        let items = state
            .networks
            .iter()
            .map(|(_, ssid, sec)| {
                let sec = match sec.as_str() {
                    "open" => "Open",
                    "wep" => "WEP",
                    _ => "WPA2",
                };
                let sec = if state.known.contains(ssid) { format!("{sec}, saved") } else { String::from(sec) };
                ListItem::new(Some(Icon::Wifi), &[ssid, &sec])
            })
            .collect();
        list.set_items(items);
        let x = self.w as i32 - QUICK_PANEL_W as i32 - 8;
        let y = self.above_taskbar(WIFI_PANEL_H);
        println!("desktop: Wi-Fi picker opened ({} networks)", state.networks.len());
        self.open_popup(
            x,
            y,
            QUICK_PANEL_W,
            WIFI_PANEL_H,
            PopupKind::Wifi { state, list, pass: None, message: String::new() },
        );
    }

    fn toggle_quick(&mut self) {
        if self.popup.as_ref().is_some_and(|p| p.tag() == PopupTag::Quick) {
            self.close_popup();
            return;
        }
        if self.recently_closed(PopupTag::Quick) {
            return;
        }
        let net = NetSummary::read();
        let radios = Radios::read();
        let sound = Sound::read();
        let x = self.w as i32 - QUICK_PANEL_W as i32 - 8;
        let y = self.above_taskbar(QUICK_PANEL_H);
        println!(
            "desktop: quick settings opened (network: {}, sound: {})",
            net.detail,
            sound.as_ref().map_or("none", |s| s.device.as_str())
        );
        self.open_popup(
            x,
            y,
            QUICK_PANEL_W,
            QUICK_PANEL_H,
            PopupKind::Quick { net, radios, sound, dragging: false, hover: None },
        );
        self.dock.dirty = true;
    }

    fn confirm(&mut self, tag: u32, title: &str, message: &str, action: &str) {
        let mut dialog =
            Dialog::new(tag, title, message, &[("Cancel", ButtonStyle::Secondary), (action, ButtonStyle::Danger)]);
        let w = 440;
        let h = dialog.height_for(w, &self.fonts);
        dialog.layout_card(Rect::new(0, 0, w, h), &self.fonts);
        let x = (self.w as i32 - w as i32) / 2;
        let y = (self.h as i32 - h as i32) / 2;
        self.open_popup(x, y, w, h, PopupKind::Confirm { dialog });
    }

    /// Volume Up/Down (5 % steps) and Mute keys: the kernel mixer, and one
    /// notification showing the level (replaced on every press).
    fn volume_key(&mut self, usage: u16) {
        let Some(mut s) = Sound::read() else { return };
        match usage {
            key::MUTE => s.muted = !s.muted,
            key::VOLUME_UP => {
                s.volume = (s.volume + 5).min(100);
                s.muted = false;
            }
            _ => s.volume = s.volume.saturating_sub(5),
        }
        s.apply();
        if let Some(i) = self.notes.iter().position(|n| n.title == "Volume") {
            let old = self.notes.remove(i);
            let _ = old.win.destroy(&mut self.conn);
        }
        let level = if s.muted { String::from("Muted") } else { format!("{} %", s.volume) };
        self.show_note("Volume", &level);
    }

    /// Polls tray icon notifications published by Win32 apps via Shell_NotifyIcon.
    fn check_tray(&mut self) {
        let Ok(entries) = os_std::fs::read_dir("/ProgramData/FerNT/Run/tray") else { return };
        for entry in entries {
            let name = entry.file_name();
            if !name.ends_with(".tray") {
                continue;
            }
            let Ok(text) = os_std::fs::read_to_string(format!("/ProgramData/FerNT/Run/tray/{name}")) else { continue };
            let field = |k: &str| {
                text.lines()
                    .find_map(|l| l.split_once('=').filter(|(key, _)| *key == k).map(|(_, v)| v.trim()))
                    .unwrap_or("")
            };
            let info = field("info");
            let title = field("title");
            let tip = field("tip");
            if !info.is_empty() {
                let key = format!("{name}:{title}:{info}");
                if !self.tray_announced.contains(&key) {
                    self.tray_announced.push(key);
                    self.show_note(
                        if title.is_empty() {
                            if tip.is_empty() {
                                "Notification"
                            } else {
                                tip
                            }
                        } else {
                            title
                        },
                        info,
                    );
                }
            }
        }
    }

    /// Announces a system update that /FerNT/System32/fernt-update installed.
    fn check_update(&mut self) {
        let Ok(text) = os_std::fs::read_to_string("/ProgramData/FerNT/Run/update.status") else { return };
        if text.lines().any(|l| l == "state installed") {
            let version = text.lines().find_map(|l| l.strip_prefix("version ")).unwrap_or("");
            println!("desktop: system update {version} installed");
            self.show_note("System update", &format!("FerNT {version} is installed. Restart the computer to finish."));
            self.update_announced = true;
        }
    }

    /// Tells the user how joining the chosen Wi-Fi network ended: connected,
    /// or a wrong password (the kernel's WPA handshake watch).
    fn check_wifi_join(&mut self) {
        let Some((ssid, since, joins_before)) = self.wifi_joining.clone() else { return };
        let Some(w) = WifiState::read() else { return };
        // Until the kernel has applied this join, the state is the previous
        // attempt's (a wrong password among it).
        if w.join <= joins_before {
            if self.now().saturating_sub(since) > 60_000 {
                self.show_note("Wi-Fi", &format!("Could not connect to {ssid}."));
                self.wifi_joining = None;
            }
            return;
        }
        if w.error.as_deref() == Some("wrong-password") {
            println!("desktop: wrong Wi-Fi password for {ssid}");
            self.show_note(
                "Wi-Fi: wrong password",
                &format!("{ssid} did not accept the password. Open Wi-Fi in Quick Settings and try again."),
            );
            self.wifi_joining = None;
        } else if w.keys && w.ssid.as_deref() == Some(ssid.as_str()) {
            self.show_note("Wi-Fi", &format!("Connected to {ssid}"));
            self.wifi_joining = None;
        } else if self.now().saturating_sub(since) > 60_000 {
            self.show_note("Wi-Fi", &format!("Could not connect to {ssid}."));
            self.wifi_joining = None;
        }
    }

    // ---- notifications -----------------------------------------------------

    fn show_note(&mut self, title: &str, body: &str) {
        if self.notes.len() >= MAX_NOTES {
            let old = self.notes.remove(0);
            let _ = old.win.destroy(&mut self.conn);
        }
        let i = self.notes.len() as i32;
        let x = (self.w - NOTE_W - 16) as i32;
        let y = self.h as i32 - DOCK_H as i32 - 12 - NOTE_H as i32 - i * (NOTE_H as i32 + 10);
        let mut spec = WindowSpec::with_role(Role::Notification, x, y, NOTE_W, NOTE_H);
        spec.alpha = true;
        match self.conn.create_window(spec) {
            Ok(win) => {
                let born = self.now();
                self.notes.push(Note { win, title: String::from(title), body: String::from(body), born });
            }
            Err(e) => eprintln!("desktop: cannot show a notification: {e}"),
        }
    }

    fn expire_notes(&mut self) {
        let now = self.now();
        let before = self.notes.len();
        let mut i = 0;
        while i < self.notes.len() {
            if now.saturating_sub(self.notes[i].born) >= NOTE_MS {
                let n = self.notes.remove(i);
                let _ = n.win.destroy(&mut self.conn);
            } else {
                i += 1;
            }
        }
        if self.notes.len() != before {
            self.restack_notes();
        }
    }

    fn restack_notes(&mut self) {
        let x = (self.w - NOTE_W - 16) as i32;
        for (i, n) in self.notes.iter_mut().enumerate() {
            let y = self.h as i32 - DOCK_H as i32 - 12 - NOTE_H as i32 - i as i32 * (NOTE_H as i32 + 10);
            let _ = n.win.set_geometry(&mut self.conn, x, y, NOTE_W, NOTE_H);
        }
    }

    // ---- taskbar -------------------------------------------------------------

    fn above_taskbar(&self, height: u32) -> i32 {
        (self.h as i32 - DOCK_H as i32 - height as i32 - 8).max(8)
    }

    fn clock_rect(&self) -> Rect {
        Rect::new(self.w as i32 - 8 - CLOCK_W as i32, 0, CLOCK_W, DOCK_H)
    }

    fn quick_rect(&self) -> Rect {
        let c = self.clock_rect();
        Rect::new(c.x - 4 - QUICK_W as i32, 4, QUICK_W, DOCK_H - 8)
    }

    /// The battery indicator left of quick settings, when there is a battery.
    fn battery_rect(&self) -> Option<Rect> {
        self.battery?;
        let r = self.quick_rect();
        let w = if self.power.show_percent { BATTERY_W } else { BATTERY_W_ICON };
        Some(Rect::new(r.x - 2 - w as i32, 4, w, DOCK_H - 8))
    }

    /// Left edge of the system tray, which the centered buttons stay clear of.
    fn tray_left(&self) -> i32 {
        let mut left = self.clock_rect().x.min(self.quick_rect().x);
        if let Some(b) = self.battery_rect() {
            left = left.min(b.x);
        }
        if let Some(d) = self.drives_rect() {
            left = left.min(d.x);
        }
        left
    }

    fn update_battery(&mut self) {
        let power = PowerOptions::parse(&os_std::fs::read_to_string(PowerOptions::PATH).unwrap_or_default());
        let clock = ClockOptions::parse(&os_std::fs::read_to_string(ClockOptions::PATH).unwrap_or_default());
        let b = read_battery();
        if b != self.battery || power != self.power || clock != self.clock_options {
            // The indicator appearing or changing width moves the clock,
            // and with it the room for task buttons.
            let moved = b.is_some() != self.battery.is_some() || power.show_percent != self.power.show_percent;
            self.battery = b;
            self.power = power;
            self.clock_options = clock;
            if moved {
                self.layout_panel();
            }
            self.dock.dirty = true;
        }
        // A battery running down: say so once at the low threshold and
        // once more when it is nearly empty (Settings > Power).
        if let Some(b) = self.battery {
            use fernt_abi::battery::State;
            let discharging = b.state == State::Discharging;
            if let Some(warning) = self.battery_watch.update(b.percent, discharging, &self.power) {
                let left = b.time_text().map_or(String::new(), |t| format!(", about {t} left"));
                let (title, body) = match warning {
                    BatteryWarning::Low => {
                        (format!("Battery low: {} %", b.percent), format!("Connect the power adapter soon{left}."))
                    }
                    BatteryWarning::Critical => (
                        format!("Battery almost empty: {} %", b.percent),
                        format!("Connect the power adapter now and save your work{left}."),
                    ),
                };
                println!("desktop: {title}");
                self.show_note(&title, &body);
            }
        }
    }

    fn update_clock(&mut self) {
        self.tz = system_tz();
        if let Some(style) = os_std::fs::read_to_string("/ProgramData/FerNT/wallpaper")
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .filter(|&s| s < WALLPAPERS)
        {
            if style != self.style && (style != 0 || self.image.is_some()) {
                self.style = style;
                paint_wallpaper(&mut self.wallpaper, self.w, self.h, style, self.image.as_deref(), &self.fonts);
                self.desktop.dirty = true;
                println!("desktop: wallpaper {style}");
            }
        }
        let watermark = common::watermark_enabled();
        if watermark != self.watermark {
            self.watermark = watermark;
            self.desktop.dirty = true;
            println!("desktop: watermark {}", if watermark { "on" } else { "off" });
        }
        let l = self.tz.local(unix_now());
        let o = self.clock_options;
        let c = (l.clock(o.twelve_hour, o.seconds), if o.date { l.numeric_date() } else { String::new() });
        if c != self.clock {
            self.clock = c;
            self.dock.dirty = true;
        }
    }

    fn dock_tip_target(&self, x: i32, y: i32) -> Option<(String, i32)> {
        let center = |r: Rect| r.x + r.w as i32 / 2;
        if contains(&self.launcher_btn.rect, x, y) {
            return Some((String::from("Start"), center(self.launcher_btn.rect)));
        }
        if contains(&self.search_btn.rect, x, y) {
            return Some((String::from("Search"), center(self.search_btn.rect)));
        }
        if contains(&self.taskview_btn.rect, x, y) {
            return Some((String::from("Task View"), center(self.taskview_btn.rect)));
        }
        if let Some(i) = self.pin_buttons.iter().position(|b| contains(&b.rect, x, y)) {
            if let Some(app) = self.pinned.get(i) {
                return Some((app.name.clone(), center(self.pin_buttons[i].rect)));
            }
        }
        if let Some(i) = self.tasks.iter().position(|b| contains(&b.rect, x, y)) {
            if let Some(w) = self.windows.get(i) {
                return Some((w.title.clone(), center(self.tasks[i].rect)));
            }
        }
        None
    }

    fn hide_dock_tip(&mut self) {
        if let Some(tip) = self.dock_tip.take() {
            let _ = tip.win.destroy(&mut self.conn);
        }
    }

    fn show_dock_tip(&mut self, label: String, cx: i32) {
        if self.dock_tip.as_ref().is_some_and(|t| t.label == label && t.cx == cx) {
            return;
        }
        self.hide_dock_tip();
        let h = 26u32;
        let w = (self.fonts.measure(FontKind::Ui, &label) + 24).min(self.w.saturating_sub(16)).max(40);
        let x = (self.dock_x + cx - w as i32 / 2).clamp(8, (self.w as i32 - w as i32 - 8).max(8));
        let y = self.h as i32 - (DOCK_H + DOCK_MARGIN + h + 8) as i32;
        let mut spec = WindowSpec::with_role(Role::Notification, x, y, w, h);
        spec.alpha = true;
        spec.title = String::from("tooltip");
        match self.conn.create_window(spec) {
            Ok(win) => self.dock_tip = Some(DockTip { win, label, cx }),
            Err(e) => eprintln!("desktop: cannot show a tooltip: {e}"),
        }
    }

    fn layout_panel(&mut self) {
        let item = 40u32;
        let gap = 4u32;
        let n_items = (3 + self.pinned.len() + self.windows.len()) as u32;
        let group_w = n_items * item + n_items.saturating_sub(1) * gap;
        let tray_left = self.tray_left();
        let avail = (tray_left - 16).max(64) as u32;
        let start = 8 + avail.saturating_sub(group_w) as i32 / 2;
        self.dock_x = 0;
        self.dock_w = self.w;
        self.sync_dock_geometry();
        let by = ((DOCK_H - item) / 2) as i32;
        let at = |slot: u32| Rect::new(start + (slot * (item + gap)) as i32, by, item, item);
        self.launcher_btn.rect = at(0);
        self.search_btn.rect = at(1);
        self.taskview_btn.rect = at(2);
        let mut slot = 3u32;
        self.pin_buttons = self
            .pinned
            .iter()
            .enumerate()
            .map(|(i, app)| {
                let mut b = Button::new(i, "", ButtonStyle::Flat).with_icon(app.icon);
                b.rect = at(slot + i as u32);
                b
            })
            .collect();
        slot += self.pinned.len() as u32;
        self.tasks = self
            .windows
            .iter()
            .enumerate()
            .map(|(i, w)| {
                let mut b = Button::new(i, &w.title, ButtonStyle::Flat).with_icon(task_icon(&w.title));
                b.rect = at(slot + i as u32);
                b.active = w.flags & state::ACTIVATED != 0 && w.flags & state::MINIMIZED == 0;
                b
            })
            .collect();
        self.dock.dirty = true;
    }

    // ---- drawing ---------------------------------------------------------------

    fn redraw(&mut self) -> os_std::error::Result<()> {
        let (theme, fonts) = (self.theme, self.fonts);
        if self.desktop.dirty && self.desktop.can_draw() {
            let (w, h) = (self.desktop.width, self.desktop.height);
            if (w, h) == (self.w, self.h) {
                let watermark = self.watermark;
                let mut s = self.desktop.surface()?;
                for y in 0..h {
                    let row = &self.wallpaper[(y * w) as usize..][..w as usize];
                    s.row_mut(y).copy_from_slice(row);
                }
                {
                    let mut p = Painter::new(&mut s, &theme, &fonts);
                    for (i, app) in self.shortcuts.iter().enumerate() {
                        let mut r = shortcut_rect(self.shortcut_cells[i], h);
                        if let Some(drag) = &self.icon_drag {
                            if drag.index == i && drag.moved {
                                r.x += drag.pointer.0 - drag.start.0;
                                r.y += drag.pointer.1 - drag.start.1;
                            }
                        }
                        if r.right() > w as i64 {
                            continue;
                        }
                        if self.selected_shortcut == Some(i) {
                            p.rounded(r, 4, theme.accent, 60);
                        }
                        icon::draw(&mut p, app.icon, Rect::new(r.x + 32, r.y + 8, 40, 40), rgb(235, 240, 255));
                        icon::draw(&mut p, Icon::Link, Rect::new(r.x + 28, r.y + 36, 16, 16), theme.accent);
                        p.text_in(
                            FontKind::Ui,
                            Rect::new(r.x + 4, r.y + 54, r.w - 8, 30),
                            &app.name,
                            rgb(250, 251, 255),
                            Align::Center,
                        );
                    }
                    if watermark {
                        draw_watermark(&mut p);
                    }
                }
            }
            self.desktop.present(&mut self.conn, None)?;
        }
        let dock_dirty = self.dock.dirty;
        if dock_dirty && self.dock.can_draw() {
            let clock = self.clock_rect();
            let quick =
                (self.quick_rect(), self.quick_hover, self.popup.as_ref().is_some_and(|p| p.tag() == PopupTag::Quick));
            let battery = self.battery_rect().zip(self.battery);
            let drives = self.drives_rect().map(|r| {
                (
                    r,
                    self.media.len(),
                    self.drives_hover,
                    self.popup.as_ref().is_some_and(|p| p.tag() == PopupTag::Drives),
                )
            });
            let mut s = self.dock.surface()?;
            {
                let mut p = Painter::new(&mut s, &theme, &fonts);
                draw_dock(
                    &mut p,
                    &self.launcher_btn,
                    &self.search_btn,
                    &self.taskview_btn,
                    &self.pin_buttons,
                    &self.tasks,
                    &self.clock,
                    (clock, self.clock_hover),
                    quick,
                    battery,
                    drives,
                );
            }
            finish_glass_rows(&mut s, DOCK_H, DOCK_GLASS, DOCK_RADIUS);
            for y in DOCK_H..s.height() {
                s.row_mut(y).fill(0);
            }
            self.dock.present(&mut self.conn, None)?;
        }
        if let Some(pop) = &mut self.popup {
            if pop.win.dirty && pop.win.can_draw() {
                let mut s = pop.win.surface()?;
                {
                    let mut p = Painter::new(&mut s, &theme, &fonts);
                    draw_popup(&mut p, &pop.kind, &self.apps);
                }
                finish_glass(&mut s, POPUP_GLASS, POPUP_RADIUS);
                pop.win.present(&mut self.conn, None)?;
            }
        }
        for n in &mut self.notes {
            if n.win.dirty && n.win.can_draw() {
                let mut s = n.win.surface()?;
                {
                    let mut p = Painter::new(&mut s, &theme, &fonts);
                    draw_note(&mut p, &n.title, &n.body);
                }
                finish_glass(&mut s, NOTE_GLASS, NOTE_RADIUS);
                n.win.present(&mut self.conn, None)?;
            }
        }
        if let Some(tip) = &mut self.dock_tip {
            if tip.win.dirty && tip.win.can_draw() {
                let mut s = tip.win.surface()?;
                {
                    let mut p = Painter::new(&mut s, &theme, &fonts);
                    draw_tooltip(&mut p, &tip.label);
                }
                finish_glass(&mut s, 248, 8);
                tip.win.present(&mut self.conn, None)?;
            }
        }
        if let Some(l) = &mut self.lock {
            if l.win.dirty && l.win.can_draw() && (l.win.width, l.win.height) == (self.w, self.h) {
                let mut s = l.win.surface()?;
                for y in 0..self.h {
                    let row = &self.wallpaper[(y * self.w) as usize..][..self.w as usize];
                    s.row_mut(y).copy_from_slice(row);
                }
                let mut p = Painter::new(&mut s, &theme, &fonts);
                draw_lock(&mut p, &l.field, &l.message, &self.clock);
                l.win.present(&mut self.conn, None)?;
            }
        }
        Ok(())
    }
}

/// Converts an opaque-painted surface into a translucent premultiplied
/// glass layer with rounded corners. The surface is finished once, right
/// before it is presented to PRISM.
fn finish_glass(s: &mut Surface, alpha: u32, radius: u32) {
    let h = s.height();
    finish_glass_rows(s, h, alpha, radius);
}

fn finish_glass_rows(s: &mut Surface, h: u32, alpha: u32, radius: u32) {
    let w = s.width();
    let h = h.min(s.height());
    let r = radius.min(w / 2).min(h / 2) as i32;
    let reach = r as i64 * 256 + 128;
    for y in 0..h {
        let cy = if r > 0 && (y as i32) < r {
            r - y as i32
        } else if r > 0 && (y as i32) >= h as i32 - r {
            y as i32 - (h as i32 - r) + 1
        } else {
            0
        };
        let row = s.row_mut(y);
        for x in 0..w {
            let mut cov = 256i64;
            if cy > 0 {
                let cx = if (x as i32) < r {
                    r - x as i32
                } else if (x as i32) >= w as i32 - r {
                    x as i32 - (w as i32 - r) + 1
                } else {
                    0
                };
                if cx > 0 {
                    let dx = ((cx as i64) << 8) - 128;
                    let dy = ((cy as i64) << 8) - 128;
                    let dist = fernt_gfx::isqrt((dx * dx + dy * dy) as u64) as i64;
                    cov = (reach - dist).clamp(0, 256);
                }
            }
            let p = row[x as usize];
            let a = ((alpha * cov as u32) >> 8).min(255);
            let pr = (((p >> 16) & 0xFF) * a) / 255;
            let pg = (((p >> 8) & 0xFF) * a) / 255;
            let pb = ((p & 0xFF) * a) / 255;
            row[x as usize] = (a << 24) | (pr << 16) | (pg << 8) | pb;
        }
    }
}

fn dock_bg(t: &Theme) -> Color {
    if t.is_light() {
        rgb(243, 243, 243)
    } else {
        rgb(32, 32, 32)
    }
}

/// Subtle bottom-right build watermark on the desktop layer.
fn draw_watermark(p: &mut Painter) {
    let full = p.s.bounds();
    let line1 = String::from(env!("FERNT_EDITION_TITLE"));
    let line2 = String::from(env!("FERNT_BUILD_TAG"));
    let lh1 = p.fonts.line_height(FontKind::Bold);
    let lh2 = p.fonts.line_height(FontKind::Ui);
    let w1 = p.fonts.measure(FontKind::Bold, &line1);
    let w2 = p.fonts.measure(FontKind::Ui, &line2);
    let right = full.w as i32 - 16;
    let bottom = full.h as i32 - (DOCK_H + DOCK_MARGIN) as i32 - 12;
    let y2 = bottom - lh2 as i32;
    let y1 = y2 - lh1 as i32 - 2;
    let items = [
        (FontKind::Bold, right - w1 as i32, y1, line1.as_str()),
        (FontKind::Ui, right - w2 as i32, y2, line2.as_str()),
    ];
    for (font, x, y, text) in items {
        p.text_alpha(font, x + 1, y + 1, text, rgb(0, 0, 0), 166);
        p.text_alpha(font, x, y, text, rgb(255, 255, 255), 115);
    }
}

/// Rounded app tile position in the launcher grid for a row offset.
fn launcher_power_rect() -> Rect {
    Rect::new(LAUNCHER_W as i32 - 24 - 36, LAUNCHER_H as i32 - LAUNCHER_FOOTER_H as i32 + 14, 36, 32)
}

fn launcher_searching(search: &TextField) -> bool {
    !search.text().trim().is_empty()
}

fn launcher_tile_rect(slot: usize, top_row: usize) -> Rect {
    let col = slot % GRID_COLS;
    let row = slot / GRID_COLS;
    Rect::new(
        GRID_X + col as i32 * (TILE_W as i32 + TILE_GAP as i32),
        GRID_Y + (row - top_row) as i32 * (TILE_H as i32 + TILE_GAP as i32),
        TILE_W,
        TILE_H,
    )
}

fn launcher_visible_rows() -> usize {
    let avail = LAUNCHER_H as i32 - GRID_Y - LAUNCHER_FOOTER_H as i32 - 12;
    ((avail + TILE_GAP as i32) / (TILE_H as i32 + TILE_GAP as i32)).max(1) as usize
}

fn launcher_grid_rows(searching: bool) -> usize {
    if searching {
        launcher_visible_rows()
    } else {
        PINNED_ROWS
    }
}

fn launcher_tile_at(top_row: usize, x: i32, y: i32, rows: usize) -> Option<usize> {
    let gx = x - GRID_X;
    let gy = y - GRID_Y;
    if gx < 0 || gy < 0 {
        return None;
    }
    let sw = TILE_W as i32 + TILE_GAP as i32;
    let sh = TILE_H as i32 + TILE_GAP as i32;
    let col = (gx / sw) as usize;
    let row = (gy / sh) as usize;
    if col >= GRID_COLS || gx % sw >= TILE_W as i32 || gy % sh >= TILE_H as i32 || row >= rows {
        return None;
    }
    Some((top_row + row) * GRID_COLS + col)
}

fn launcher_recommended_rect(i: usize) -> Rect {
    Rect::new(24, RECOMMENDED_Y + 28 + i as i32 * 42, LAUNCHER_W - 48, 40)
}

fn launcher_recommended_at(searching: bool, x: i32, y: i32) -> Option<usize> {
    if searching {
        return None;
    }
    (0..RECOMMENDED_ROWS).find(|&i| contains(&launcher_recommended_rect(i), x, y))
}

/// Recent/recommended entries: applications outside the visible pinned grid,
/// with the first entries repeated if there are fewer than four.
fn recommended_indices(apps: &[AppEntry], shown: &[usize]) -> Vec<usize> {
    let mut out = Vec::new();
    for &i in shown.iter().skip(PINNED_ROWS * GRID_COLS) {
        if apps.get(i).is_some() && !out.contains(&i) {
            out.push(i);
            if out.len() >= RECOMMENDED_ROWS {
                break;
            }
        }
    }
    for &i in shown.iter() {
        if out.len() >= RECOMMENDED_ROWS {
            break;
        }
        if apps.get(i).is_some() && !out.contains(&i) {
            out.push(i);
        }
    }
    out
}

fn current_user_name() -> String {
    if let Ok(text) = os_std::fs::read_to_string("/ProgramData/FerNT/System/passwd") {
        for line in text.lines() {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() >= 5 && f[2] == "1000" {
                let account = f[0].trim();
                let gecos = f[4].trim();
                if !gecos.is_empty() && gecos != account {
                    return String::from(gecos);
                }
                if !account.is_empty() {
                    return String::from(if account == "user" { "Default User" } else { account });
                }
            }
        }
    }
    String::from("Default User")
}

fn first_app_row(shown: &[usize]) -> Option<usize> {
    (0..shown.len()).find(|&i| app_at(shown, i).is_some())
}

fn draw_lock(p: &mut Painter, field: &TextField, message: &str, clock: &(String, String)) {
    let t = *p.theme;
    let full = p.s.bounds();
    p.blend(full, rgb(0, 0, 0), 150);
    let cx = full.w as i32 / 2;
    let cy = full.h as i32 / 2;
    let big = p.fonts.line_height(FontKind::Display);
    p.text_in(FontKind::Display, Rect::new(0, cy - 150, full.w, big), &clock.0, rgb(255, 255, 255), Align::Center);
    let lh = p.fonts.line_height(FontKind::Large);
    p.text_in(
        FontKind::Large,
        Rect::new(0, cy - 150 + big as i32 + 4, full.w, lh),
        &clock.1,
        rgb(222, 222, 222),
        Align::Center,
    );
    icon::draw(p, Icon::Lock, Rect::new(cx - 14, cy - 10, 28, 28), rgb(240, 240, 240));
    let r = field.rect;
    let card = Rect::new(r.x - 6, r.y - 6, r.w + 12, r.h + 12);
    p.rounded(card, t.radius, rgb(32, 32, 32), 220);
    field.draw(p, true);
    let ul = p.fonts.line_height(FontKind::Ui);
    let below = field.rect.bottom() as i32 + 14;
    let (msg, color) = if message.is_empty() {
        ("Type your password and press Enter", rgb(210, 210, 210))
    } else {
        (message, t.danger)
    };
    p.text_in(FontKind::Ui, Rect::new(0, below, full.w, ul), msg, color, Align::Center);
}

fn task_icon(title: &str) -> Icon {
    if title.contains("Zen") {
        Icon::Browser
    } else if title.contains("Terminal") {
        Icon::Terminal
    } else if title.contains("Files") {
        Icon::Folder
    } else if title.contains("System") {
        Icon::Info
    } else {
        Icon::Program
    }
}

fn shortcut_rows(h: u32) -> usize {
    (h.saturating_sub(DOCK_H + 32) / 100).max(1) as usize
}

fn shortcut_rect(i: usize, h: u32) -> Rect {
    let rows = shortcut_rows(h);
    Rect::new(16 + (i / rows) as i32 * 116, 16 + (i % rows) as i32 * 100, 104, 92)
}

/// The row of a Start Menu folder's name in the launcher list.
const GROUP_HEADER: usize = usize::MAX;

/// The application a launcher row stands for (`None` for a folder name).
fn app_at(shown: &[usize], row: usize) -> Option<usize> {
    shown.get(row).copied().filter(|&i| i != GROUP_HEADER)
}

/// The launcher rows for `q`: application indices, and with no search a
/// `GROUP_HEADER` before each Start Menu folder that holds more than one.
fn filter_apps(apps: &[AppEntry], q: &str) -> Vec<usize> {
    let q = q.to_lowercase();
    if !q.is_empty() {
        return (0..apps.len())
            .filter(|&i| apps[i].name.to_lowercase().contains(&q) || apps[i].comment.to_lowercase().contains(&q))
            .collect();
    }
    (0..apps.len()).collect()
}

/// Settings and files that match `q`, as entries the launcher can start:
/// a setting opens its section of Settings, a file opens in Files as a
/// double click would. Nothing for fewer than two characters.
fn find_more(file_index: &[String], q: &str) -> Vec<AppEntry> {
    use fernt_filekit::search;
    if q.trim().chars().count() < 2 {
        return Vec::new();
    }
    let entry = |name: String, exec: &str, icon: Icon, comment: String, args: Vec<String>| AppEntry {
        source: String::new(),
        name,
        exec: String::from(exec),
        icon,
        icon_file: None,
        comment,
        args,
        workdir: String::new(),
        group: String::new(),
    };
    let mut out: Vec<AppEntry> = search::settings(q)
        .into_iter()
        .take(MAX_FOUND_SETTINGS)
        .map(|s| {
            entry(
                format!("{}  ·  Settings", s.title),
                SETTINGS_APP,
                Icon::Settings,
                format!("Open Settings at {}", s.title),
                vec![String::from(s.section)],
            )
        })
        .collect();
    for i in search::files(file_index, q, MAX_FOUND_FILES) {
        let path = &file_index[i];
        let name = search::file_name(path);
        // (A folder's path ends in a slash: its parent is what precedes its name.)
        let whole = path.trim_end_matches('/');
        let folder = whole.strip_suffix(name).unwrap_or(whole).trim_end_matches('/');
        let shown_folder =
            folder.strip_prefix(common::USER_HOME).map_or(String::from(folder), |rest| format!("~{rest}"));
        let is_dir = path.ends_with('/');
        let icon = if is_dir { Icon::Folder } else { Icon::File };
        let args = if is_dir {
            vec![String::from(path.trim_end_matches('/'))]
        } else {
            vec![String::from("--open"), path.clone()]
        };
        out.push(entry(
            format!("{name}  ·  {shown_folder}"),
            "/FerNT/System32/files",
            icon,
            path.trim_end_matches('/').to_string(),
            args,
        ));
    }
    out
}

const MAX_FOUND_SETTINGS: usize = 4;
const MAX_FOUND_FILES: usize = 12;
/// Entries and folder depth the launcher's file index stops at.
const MAX_INDEXED: usize = 5000;
const MAX_INDEX_DEPTH: usize = 5;

/// The files and folders under `root` (folders end with `/`), breadth
/// first so that a limit keeps what is nearest. Hidden names are left out.
fn index_files(root: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut level = vec![String::from(root)];
    for _ in 0..MAX_INDEX_DEPTH {
        let mut next = Vec::new();
        for dir in &level {
            let Ok(entries) = os_std::fs::read_dir(dir) else { continue };
            for e in entries {
                let name = e.file_name();
                if name.starts_with('.') {
                    continue;
                }
                let path = format!("{}/{name}", dir.trim_end_matches('/'));
                if out.len() >= MAX_INDEXED {
                    return out;
                }
                if e.file_type().is_dir() {
                    out.push(format!("{path}/"));
                    next.push(path);
                } else {
                    out.push(path);
                }
            }
        }
        level = next;
    }
    out
}

fn panel_line(t: &Theme) -> Color {
    if t.is_light() {
        rgb(214, 214, 214)
    } else {
        rgb(45, 45, 45)
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_dock(
    p: &mut Painter,
    launcher: &Button,
    search: &Button,
    taskview: &Button,
    pins: &[Button],
    tasks: &[Button],
    clock: &(String, String),
    (clock_rect, clock_hover): (Rect, bool),
    (quick_rect, quick_hover, quick_open): (Rect, bool, bool),
    battery: Option<(Rect, Battery)>,
    drives: Option<(Rect, usize, bool, bool)>,
) {
    let t = *p.theme;
    let full = p.s.bounds();
    let bar = Rect::new(0, 0, full.w, DOCK_H.min(full.h));
    p.fill(bar, dock_bg(&t));
    p.hline(0, 0, full.w, panel_line(&t));
    draw_dock_icon(p, launcher, Icon::Fernt, true);
    draw_dock_icon(p, search, Icon::Search, false);
    draw_dock_icon(p, taskview, Icon::TaskView, false);
    for b in pins {
        draw_dock_button(p, b, false);
    }
    for b in tasks {
        draw_dock_button(p, b, true);
    }
    if clock_hover {
        p.rounded(clock_rect, 4, t.raised, 255);
    }
    if clock.1.is_empty() {
        p.text_in(
            FontKind::Ui,
            Rect::new(clock_rect.x, clock_rect.y, clock_rect.w - 8, clock_rect.h),
            &clock.0,
            t.text,
            Align::Right,
        );
    } else {
        let time_lh = p.fonts.line_height(FontKind::Bold);
        let date_lh = p.fonts.line_height(FontKind::Ui);
        let top = clock_rect.y + (clock_rect.h as i32 - (time_lh + date_lh) as i32) / 2;
        p.text_in(
            FontKind::Bold,
            Rect::new(clock_rect.x, top, clock_rect.w - 8, time_lh),
            &clock.0,
            t.text,
            Align::Right,
        );
        p.text_in(
            FontKind::Ui,
            Rect::new(clock_rect.x, top + time_lh as i32, clock_rect.w - 8, date_lh),
            &clock.1,
            t.text_dim,
            Align::Right,
        );
    }
    if quick_hover || quick_open {
        p.rounded(quick_rect, 4, if quick_open { t.selection } else { t.raised }, 255);
    }
    let icon_y = quick_rect.y + (quick_rect.h as i32 - 18) / 2;
    icon::draw(p, Icon::Network, Rect::new(quick_rect.x + 9, icon_y, 18, 18), t.text);
    icon::draw(p, Icon::Volume, Rect::new(quick_rect.x + 31, icon_y, 18, 18), t.text);
    if let Some((r, b)) = battery {
        draw_battery(p, r, b);
    }
    if let Some((r, count, hover, open)) = drives {
        if hover || open {
            p.rounded(r, 4, if open { t.selection } else { t.raised }, 255);
        }
        icon::draw(p, Icon::Drive, Rect::new(r.x + (r.w as i32 - 18) / 2, r.y + (r.h as i32 - 18) / 2, 18, 18), t.text);
        if count > 1 {
            p.disc(r.right() as i32 - 7, r.y + 7, 3, t.accent, 255);
        }
    }
}

fn draw_dock_icon(p: &mut Painter, b: &Button, icon: Icon, accent: bool) {
    let t = *p.theme;
    let r = b.rect;
    if b.is_pressed() {
        p.rounded(r, 4, t.border, 255);
    } else if b.is_hovered() {
        p.rounded(r, 4, t.raised, 255);
    } else if b.active {
        p.rounded(r, 4, lerp(t.surface, t.raised, 150), 255);
    }
    let size = 24u32.min(r.w).min(r.h);
    let ir = Rect::new(r.x + (r.w as i32 - size as i32) / 2, r.y + (r.h as i32 - size as i32) / 2, size, size);
    icon::draw(p, icon, ir, if accent { t.accent } else { t.text });
}

fn draw_dock_button(p: &mut Painter, b: &Button, running: bool) {
    let t = *p.theme;
    let r = b.rect;
    if b.is_pressed() {
        p.rounded(r, 4, t.border, 255);
    } else if b.is_hovered() {
        p.rounded(r, 4, t.raised, 255);
    } else if b.active {
        p.rounded(r, 4, lerp(t.surface, t.raised, 140), 255);
    }
    if let Some(ic) = b.icon {
        let size = 24u32.min(r.w).min(r.h);
        let ir = Rect::new(r.x + (r.w as i32 - size as i32) / 2, r.y + (r.h as i32 - size as i32) / 2 - 1, size, size);
        let fg = if !b.enabled { t.text_faint } else { t.text };
        icon::draw(p, ic, ir, fg);
    }
    if running {
        let cx = r.x + r.w as i32 / 2;
        let y = DOCK_H as i32 - 4;
        if b.active {
            p.rounded(Rect::new(cx - 8, y, 16, 3), 1, t.accent, 255);
        } else {
            p.rounded(Rect::new(cx - 3, y, 6, 3), 1, t.text_faint, 255);
        }
    }
}

fn draw_tooltip(p: &mut Painter, label: &str) {
    let t = *p.theme;
    let full = p.s.bounds();
    p.rounded(full, 4, panel_line(&t), 255);
    p.rounded(inset(full, 1), 3, if t.is_light() { t.surface } else { rgb(44, 44, 44) }, 255);
    p.text_in(FontKind::Ui, full, label, t.text, Align::Center);
}

/// Battery cell with its charge level, a lightning bolt while charging, and
/// the percentage beside it.
fn draw_battery(p: &mut Painter, r: Rect, b: Battery) {
    let t = *p.theme;
    let unknown = b.state == fernt_abi::battery::State::Unknown && b.percent == 0;
    let percent = b.percent as u32;
    let charging = b.charging();
    let (body_w, body_h) = (26u32, 14u32);
    let x = r.x + 4;
    let y = r.y + (r.h as i32 - body_h as i32) / 2;
    let level = if charging {
        rgb(80, 200, 120)
    } else if percent <= 15 {
        rgb(232, 72, 72)
    } else {
        t.text
    };
    // Outline (two pixels) and the terminal nub on the right.
    for i in 0..2 {
        p.hline(x, y + i, body_w, t.text);
        p.hline(x, y + body_h as i32 - 1 - i, body_w, t.text);
        p.vline(x + i, y, body_h, t.text);
        p.vline(x + body_w as i32 - 1 - i, y, body_h, t.text);
    }
    p.fill(Rect::new(x + body_w as i32, y + 4, 3, body_h - 8), t.text);
    // Charge level inside a one-pixel gap.
    let inner_w = body_w - 6;
    let filled = (inner_w * percent.min(100)).div_ceil(100).max(u32::from(percent > 0));
    p.fill(Rect::new(x + 3, y + 3, filled, body_h - 6), level);
    if charging {
        // A bolt across the cell: down-left stroke, short bar, down-left stroke.
        let (cx, cy) = (x + body_w as i32 / 2, y + body_h as i32 / 2);
        for dx in 0..2 {
            p.line(cx + 3 + dx, y - 3, cx - 2 + dx, cy + 1, dock_bg(p.theme));
            p.line(cx - 2 + dx, cy, cx + 3 + dx, cy, dock_bg(p.theme));
            p.line(cx + 2 + dx, cy - 1, cx - 3 + dx, y + body_h as i32 + 2, dock_bg(p.theme));
        }
        p.line(cx + 4, y - 2, cx - 1, cy, rgb(255, 214, 64));
        p.line(cx - 1, cy, cx + 4, cy, rgb(255, 214, 64));
        p.line(cx + 3, cy, cx - 2, y + body_h as i32 + 1, rgb(255, 214, 64));
    }
    // The percentage, when there is room for it (Settings > Power).
    if r.w >= BATTERY_W {
        let text = if unknown { String::from("--") } else { format!("{}%", percent.min(100)) };
        let tr = Rect::new(x + body_w as i32 + 7, r.y, r.w.saturating_sub(body_w + 11), r.h);
        p.text_in(FontKind::Ui, tr, &text, if percent <= 15 && !charging { level } else { t.text }, Align::Left);
    } else if unknown {
        // Without the text the unknown state still has to be told apart
        // from an empty battery: a question mark in the cell.
        p.text_in(FontKind::Ui, Rect::new(x, r.y, body_w, r.h), "?", t.text, Align::Center);
    }
}

/// Controls without a working driver are shown but disabled (naming the
/// chip when the kernel identified one) rather than pretending to work.
fn draw_quick(p: &mut Painter, net: &NetSummary, radios: &Radios, sound: Option<&Sound>, hover: Option<QuickItem>) {
    let t = *p.theme;
    p.text(FontKind::Large, 20, 16, "Quick settings", t.text);
    // A found chip without a driver is named but stays off.
    let wifi_detail = match &radios.wifi_state {
        Some(w) => w.ssid.clone().unwrap_or_else(|| w.state.clone()),
        None => String::from(radios.wifi.as_deref().map_or("No adapter", chip_short)),
    };
    let wifi_on = radios.wifi_state.as_ref().is_some_and(|w| w.ssid.is_some());
    let bt = radios.bluetooth.as_deref().map_or("No adapter", chip_short);
    let tiles = [
        (QuickItem::Network, Icon::Network, "Ethernet", net.detail.as_str(), net.present, net.connected),
        (QuickItem::Wifi, Icon::Wifi, "Wi-Fi", wifi_detail.as_str(), radios.wifi_state.is_some(), wifi_on),
        (QuickItem::Bluetooth, Icon::Bluetooth, "Bluetooth", bt, false, false),
    ];
    let lh = p.fonts.line_height(FontKind::Bold);
    for (item, ic, title, detail, enabled, on) in tiles {
        let r = item.rect();
        let hovered = hover == Some(item);
        let (bg, fg, sub) = match (enabled, on) {
            (true, true) => (if hovered { t.accent_hover } else { t.accent }, t.on_accent, t.on_accent),
            (true, false) => (if hovered { t.selection } else { t.raised }, t.text, t.text_dim),
            _ => (t.window, t.text_faint, t.text_faint),
        };
        p.rounded(r, t.radius, bg, 255);
        icon::draw(p, ic, Rect::new(r.x + 12, r.y + 12, 26, 26), fg);
        p.text_in(FontKind::Bold, Rect::new(r.x + 12, r.y + 46, r.w - 20, lh), title, fg, Align::Left);
        p.text_in(FontKind::Ui, Rect::new(r.x + 12, r.y + 46 + lh as i32, r.w - 16, lh), detail, sub, Align::Left);
    }
    // Volume: a working slider with a sound driver, a disabled one without.
    let y = VOLUME_Y;
    let track = volume_track();
    p.rounded(track, 3, t.raised, 255);
    match sound {
        Some(s) => {
            let shown = if s.muted { 0 } else { s.volume };
            p.text(FontKind::Bold, 20, y, &format!("Volume  {}%", shown), t.text);
            let mute_bg = if hover == Some(QuickItem::Mute) { t.selection } else { t.surface };
            p.rounded(QuickItem::Mute.rect(), t.radius_small, mute_bg, 255);
            icon::draw(p, Icon::Volume, Rect::new(20, y + 30, 22, 22), if s.muted { t.text_faint } else { t.text });
            let knob = track.x + (track.w * shown / 100) as i32;
            p.rounded(Rect::new(track.x, track.y, (knob - track.x).max(0) as u32, track.h), 3, t.accent, 255);
            p.disc(knob, track.y + 3, 8, if hover == Some(QuickItem::Volume) { t.accent_hover } else { t.accent }, 255);
            let detail = if s.muted { format!("{} (muted)", s.device) } else { s.device.clone() };
            p.text(FontKind::Ui, 54, y + 52, &detail, t.text_dim);
        }
        None => {
            p.text(FontKind::Bold, 20, y, "Volume", t.text_dim);
            icon::draw(p, Icon::Volume, Rect::new(20, y + 30, 22, 22), t.text_faint);
            p.disc(track.x, track.y + 3, 8, t.text_faint, 255);
            p.text(FontKind::Ui, 54, y + 52, "No sound device found", t.text_faint);
        }
    }
    // Footer.
    let fy = (QUICK_PANEL_H - 64) as i32;
    p.hline(12, fy, QUICK_PANEL_W - 24, t.border);
    let s = QuickItem::Settings.rect();
    p.rounded(s, t.radius_small, if hover == Some(QuickItem::Settings) { t.selection } else { t.raised }, 255);
    icon::draw(p, Icon::Settings, Rect::new(s.x + 12, s.y + 8, 20, 20), t.text);
    p.text_in(FontKind::Ui, Rect::new(s.x + 40, s.y, s.w - 48, s.h), "All settings", t.text, Align::Left);
}

fn wifi_reconnect_rect() -> Rect {
    Rect::new(220, 14, 120, 32)
}

fn draw_wifi(
    p: &mut Painter,
    state: &WifiState,
    list: &ListView,
    pass: Option<&(String, TextField, Checkbox)>,
    message: &str,
) {
    let t = *p.theme;
    p.text(FontKind::Large, 20, 16, "Wi-Fi", t.text);
    let status = match &state.ssid {
        Some(s) if state.keys => format!("Connected to {s}"),
        Some(s) => format!("Connecting to {s}"),
        None => format!("Not connected ({})", state.state),
    };
    p.text(FontKind::Ui, 20, 52, &status, t.text_dim);
    if pass.is_none() {
        let r = wifi_reconnect_rect();
        p.rounded(r, t.radius_small, t.raised, 255);
        p.text_in(FontKind::Ui, r, "Reconnect", t.text, Align::Center);
        for (i, line) in state.diagnostics.iter().take(5).enumerate() {
            p.text(FontKind::Ui, 20, 76 + i as i32 * 19, line, t.text_dim);
        }
    }
    match pass {
        Some((ssid, field, show)) => {
            show.draw(p, false);
            let lh = p.fonts.line_height(FontKind::Bold);
            let top = field.rect.y - 2 * lh as i32 - 12;
            p.text(FontKind::Bold, 20, top, &format!("Password for {ssid}"), t.text);
            field.draw(p, true);
            let (msg, color) =
                if message.is_empty() { ("Enter to join, Esc to go back", t.text_faint) } else { (message, t.danger) };
            p.text(FontKind::Ui, 20, field.rect.bottom() as i32 + 10, msg, color);
        }
        None if state.networks.is_empty() => {
            p.text_in(FontKind::Ui, list.rect, "No networks seen yet. Scanning...", t.text_faint, Align::Center);
        }
        None => {
            list.draw(p, true);
            let hint = if state.known.is_empty() {
                "Enter to join"
            } else {
                "Enter to join, Delete to forget a saved network"
            };
            p.text(FontKind::Ui, 20, (WIFI_PANEL_H - 34) as i32, hint, t.text_faint);
        }
    }
}

fn draw_popup(p: &mut Painter, kind: &PopupKind, apps: &[AppEntry]) {
    let t = *p.theme;
    let full = p.s.bounds();
    p.rounded(full, POPUP_RADIUS, t.border, 255);
    p.rounded(inset(full, 1), POPUP_RADIUS.saturating_sub(1), t.surface, 255);
    match kind {
        PopupKind::Launcher { search, shown, found, selected, list_focus, top_row } => {
            let searching = launcher_searching(search);
            let rows = launcher_grid_rows(searching);
            search.draw(p, !*list_focus);
            icon::draw(p, Icon::Search, Rect::new(36, 29, 18, 18), t.text_dim);
            p.text_in(
                FontKind::Bold,
                Rect::new(32, 68, 220, 24),
                if searching { "Best matches" } else { "Pinned" },
                t.text,
                Align::Left,
            );
            let grid_limit = if searching { shown.len() } else { shown.len().min(PINNED_ROWS * GRID_COLS) };
            if shown.is_empty() {
                let r = Rect::new(GRID_X, GRID_Y, LAUNCHER_W - 2 * GRID_X as u32, (TILE_H + TILE_GAP) * 2);
                p.text_in(
                    FontKind::Ui,
                    r,
                    if apps.is_empty() { "No applications installed" } else { "Nothing matches" },
                    t.text_faint,
                    Align::Center,
                );
            } else {
                let clip_bottom =
                    if searching { LAUNCHER_H as i32 - LAUNCHER_FOOTER_H as i32 } else { RECOMMENDED_Y - 8 };
                let old = p.push_clip(Rect::new(0, GRID_Y - 4, LAUNCHER_W, (clip_bottom - (GRID_Y - 4)).max(0) as u32));
                let first = if searching { *top_row * GRID_COLS } else { 0 };
                let count = rows * GRID_COLS;
                for slot in first..(first + count).min(grid_limit) {
                    let tile = launcher_tile_rect(slot, if searching { *top_row } else { 0 });
                    let sel = *selected == Some(slot);
                    if sel {
                        p.rounded(tile, 6, t.raised, 255);
                    }
                    let (icon, name, dim) = match app_at(shown, slot) {
                        Some(i) if i >= apps.len() => match found.get(i - apps.len()) {
                            Some(a) => (a.icon, a.name.as_str(), false),
                            None => (Icon::Program, "", true),
                        },
                        Some(i) => (apps[i].icon, apps[i].name.as_str(), false),
                        None => (Icon::Program, "", true),
                    };
                    let fg = if dim { t.text_faint } else { t.text };
                    let ir = Rect::new(tile.x + (tile.w as i32 - 36) / 2, tile.y + 10, 36, 36);
                    icon::draw(
                        p,
                        icon,
                        ir,
                        if sel {
                            t.accent
                        } else if dim {
                            t.text_dim
                        } else {
                            t.text
                        },
                    );
                    p.text_in(
                        if sel { FontKind::Bold } else { FontKind::Ui },
                        Rect::new(tile.x + 4, tile.y + 52, tile.w - 8, 34),
                        name,
                        fg,
                        Align::Center,
                    );
                }
                p.restore_clip(old);
            }
            if !searching {
                p.text_in(FontKind::Bold, Rect::new(32, RECOMMENDED_Y, 220, 22), "Recommended", t.text, Align::Left);
                let rec = recommended_indices(apps, shown);
                for (i, &app_idx) in rec.iter().take(RECOMMENDED_ROWS).enumerate() {
                    let app = &apps[app_idx];
                    let r = launcher_recommended_rect(i);
                    icon::draw(p, app.icon, Rect::new(r.x + 8, r.y + 6, 28, 28), t.text);
                    p.text_in(FontKind::Ui, Rect::new(r.x + 48, r.y + 1, r.w - 60, 20), &app.name, t.text, Align::Left);
                    let sub = if !app.group.is_empty() {
                        app.group.as_str()
                    } else if app.exec.to_ascii_lowercase().ends_with(".exe") {
                        "Windows application"
                    } else {
                        "Application"
                    };
                    p.text_in(FontKind::Ui, Rect::new(r.x + 48, r.y + 19, r.w - 60, 18), sub, t.text_dim, Align::Left);
                }
            }
            let footer_y = LAUNCHER_H as i32 - LAUNCHER_FOOTER_H as i32;
            p.hline(24, footer_y, LAUNCHER_W - 48, t.border);
            let avatar = Rect::new(24, footer_y + 12, 36, 36);
            let (ax, ay) = (avatar.x + 18, avatar.y + 18);
            p.disc(ax, ay, 17, rgb(118, 124, 138), 255);
            let old = p.push_clip(avatar);
            p.disc(ax, ay - 5, 5, rgb(245, 246, 250), 255);
            p.rounded(Rect::new(ax - 10, ay + 4, 20, 16), 9, rgb(245, 246, 250), 255);
            p.restore_clip(old);
            let user_name = current_user_name();
            p.text_in(
                FontKind::Bold,
                Rect::new(74, footer_y + 10, LAUNCHER_W - 120, 22),
                &user_name,
                t.text,
                Align::Left,
            );
            p.text_in(
                FontKind::Ui,
                Rect::new(74, footer_y + 29, LAUNCHER_W - 120, 18),
                "Local account",
                t.text_dim,
                Align::Left,
            );
            let power = launcher_power_rect();
            icon::draw(p, Icon::Power, Rect::new(power.x + 9, power.y + 7, 18, 18), t.text);
        }
        PopupKind::Menu { menu, .. } => menu.draw(p),
        PopupKind::Confirm { dialog } => dialog.draw(p),
        PopupKind::Quick { net, radios, sound, hover, .. } => draw_quick(p, net, radios, sound.as_ref(), *hover),
        PopupKind::Wifi { state, list, pass, message } => draw_wifi(p, state, list, pass.as_ref(), message),
        PopupKind::Drives { view } => drives::draw(p, view),
        PopupKind::TaskView { items } => draw_taskview(p, items),
    }
}

fn taskview_tile_rect(i: usize) -> Rect {
    let col = (i % TASKVIEW_COLS) as i32;
    let row = (i / TASKVIEW_COLS) as i32;
    Rect::new(
        TASKVIEW_X + col * (TASKVIEW_TILE_W as i32 + TASKVIEW_GAP as i32),
        TASKVIEW_Y + row * (TASKVIEW_TILE_H as i32 + TASKVIEW_GAP as i32),
        TASKVIEW_TILE_W,
        TASKVIEW_TILE_H,
    )
}

fn taskview_tile_at(count: usize, x: i32, y: i32) -> Option<usize> {
    let gx = x - TASKVIEW_X;
    let gy = y - TASKVIEW_Y;
    if gx < 0 || gy < 0 {
        return None;
    }
    let sw = TASKVIEW_TILE_W as i32 + TASKVIEW_GAP as i32;
    let sh = TASKVIEW_TILE_H as i32 + TASKVIEW_GAP as i32;
    let col = (gx / sw) as usize;
    let row = (gy / sh) as usize;
    if col >= TASKVIEW_COLS || gx % sw >= TASKVIEW_TILE_W as i32 || gy % sh >= TASKVIEW_TILE_H as i32 {
        return None;
    }
    let i = row * TASKVIEW_COLS + col;
    (i < count).then_some(i)
}

fn draw_taskview(p: &mut Painter, items: &[WindowInfo]) {
    let t = *p.theme;
    if items.is_empty() {
        p.text_in(
            FontKind::Ui,
            Rect::new(TASKVIEW_X, TASKVIEW_Y, TASKVIEW_W - 2 * TASKVIEW_X as u32, TASKVIEW_H - 2 * TASKVIEW_Y as u32),
            "No open windows",
            t.text_faint,
            Align::Center,
        );
        return;
    }
    let max_rows = ((TASKVIEW_H - 2 * TASKVIEW_Y as u32 + TASKVIEW_GAP) / (TASKVIEW_TILE_H + TASKVIEW_GAP)) as usize;
    let max_tiles = max_rows * TASKVIEW_COLS;
    for (i, w) in items.iter().take(max_tiles).enumerate() {
        let tile = taskview_tile_rect(i);
        p.rounded(tile, 6, t.raised, 255);
        p.rounded(inset(tile, 1), 5, t.surface, 255);
        let active = w.flags & state::ACTIVATED != 0 && w.flags & state::MINIMIZED == 0;
        p.rounded(inset(tile, 1), 5, if active { t.selection } else { t.surface }, 255);
        let icon_size = 28u32;
        icon::draw(
            p,
            task_icon(&w.title),
            Rect::new(tile.x + 16, tile.y + 16, icon_size, icon_size),
            if active { t.accent } else { t.text_dim },
        );
        p.text_in(FontKind::Bold, Rect::new(tile.x + 54, tile.y + 16, tile.w - 68, 28), &w.title, t.text, Align::Left);
        let preview = Rect::new(tile.x + 16, tile.y + 58, tile.w - 32, tile.h - 76);
        p.rounded(preview, 4, t.window, 255);
        p.rounded(preview, 4, t.border, 120);
    }
}

fn draw_note(p: &mut Painter, title: &str, body: &str) {
    let t = *p.theme;
    let full = p.s.bounds();
    p.rounded(full, NOTE_RADIUS, t.border, 255);
    p.rounded(inset(full, 1), NOTE_RADIUS.saturating_sub(1), t.surface, 255);
    icon::draw(p, Icon::Bell, Rect::new(16, 16, 20, 20), t.accent);
    let lh = p.fonts.line_height(FontKind::Bold);
    p.text_in(FontKind::Bold, Rect::new(46, 12, full.w - 62, lh), title, t.text, Align::Left);
    let lines = fernt_ui::widget::wrap_text(p.fonts, FontKind::Ui, body, full.w - 62);
    let ul = p.fonts.line_height(FontKind::Ui);
    for (i, l) in lines.iter().take(2).enumerate() {
        p.text(FontKind::Ui, 46, 14 + lh as i32 + 4 + i as i32 * ul as i32, l, t.text_dim);
    }
}

/// Draws one of the desktop backgrounds. Style 0 is the FerNT wallpaper
/// image, scaled to cover the screen; styles 1..=3 are drawn: a deep
/// midnight gradient lit by soft glows and a prism refracting a beam of
/// light into restrained blues and violets.
fn paint_wallpaper(buf: &mut [u32], w: u32, h: u32, style: usize, image: Option<&[u8]>, fonts: &Fonts) {
    let theme = Theme::default();
    let Ok(mut s) = Surface::new(buf, w, h, w) else { return };
    if style == 0 {
        if let Some(img) = image.and_then(|d| fernt_gfx::Image::parse(d).ok()) {
            // Cover: fill the screen keeping the aspect ratio, centred.
            let (iw, ih) = (img.width() as u64, img.height() as u64);
            let (dw, dh) = if w as u64 * ih > h as u64 * iw {
                (w as u64, ih * w as u64 / iw)
            } else {
                (iw * h as u64 / ih, h as u64)
            };
            let dst = Rect::new((w as i32 - dw as i32) / 2, (h as i32 - dh as i32) / 2, dw as u32, dh as u32);
            s.fill(rgb(4, 8, 20));
            img.draw_scaled(&mut s, dst, 255);
            return;
        }
    }
    let (top, bottom, glow_a, glow_b) = match style {
        2 => (rgb(26, 18, 48), rgb(8, 8, 22), rgb(108, 92, 255), rgb(0, 120, 212)),
        3 => (rgb(8, 22, 40), rgb(4, 8, 20), rgb(0, 153, 255), rgb(96, 205, 255)),
        _ => (rgb(10, 28, 58), rgb(4, 10, 24), rgb(0, 120, 212), rgb(96, 205, 255)),
    };
    s.gradient_v(Rect::new(0, 0, w, h), top, bottom);
    let (fw, fh) = (w as i32, h as i32);
    s.radial_glow(fw * 50 / 100, fh * 46 / 100, w * 58 / 100, glow_a, 80);
    s.radial_glow(fw * 30 / 100, fh * 32 / 100, w * 34 / 100, glow_b, 85);
    s.radial_glow(fw * 72 / 100, fh * 66 / 100, w * 38 / 100, glow_a, 45);
    let mut p = Painter::new(&mut s, &theme, fonts);
    let ribbons = [
        (
            (fw * -10 / 100, fh * 84 / 100),
            (fw * 30 / 100, fh * 10 / 100),
            (fw * 76 / 100, fh * 70 / 100),
            120,
            rgb(0, 92, 180),
            54,
        ),
        (
            (fw * 8 / 100, fh * 104 / 100),
            (fw * 44 / 100, fh * 32 / 100),
            (fw * 105 / 100, fh * 52 / 100),
            96,
            rgb(22, 132, 224),
            58,
        ),
        (
            (fw * 22 / 100, fh * 18 / 100),
            (fw * 74 / 100, fh * 4 / 100),
            (fw * 56 / 100, fh * 78 / 100),
            70,
            rgb(78, 178, 255),
            40,
        ),
        (
            (fw * 44 / 100, fh * 96 / 100),
            (fw * 64 / 100, fh * 48 / 100),
            (fw * 98 / 100, fh * 22 / 100),
            46,
            rgb(140, 216, 255),
            52,
        ),
    ];
    for (p0, p1, p2, width, color, alpha) in ribbons {
        draw_bloom_ribbon(&mut p, p0, p1, p2, width, color, alpha);
    }
    let highlights = [
        (
            (fw * 4 / 100, fh * 74 / 100),
            (fw * 34 / 100, fh * 20 / 100),
            (fw * 70 / 100, fh * 60 / 100),
            4,
            rgb(170, 225, 255),
            95,
        ),
        (
            (fw * 26 / 100, fh * 86 / 100),
            (fw * 52 / 100, fh * 42 / 100),
            (fw * 94 / 100, fh * 42 / 100),
            3,
            rgb(200, 238, 255),
            85,
        ),
    ];
    for (p0, p1, p2, width, color, alpha) in highlights {
        draw_bloom_ribbon(&mut p, p0, p1, p2, width, color, alpha);
    }
    let _ = fonts;
}

/// Draws a quadratic curve as a thick translucent ribbon for the bloom wallpaper.
fn draw_bloom_ribbon(
    p: &mut Painter,
    p0: (i32, i32),
    p1: (i32, i32),
    p2: (i32, i32),
    width: i32,
    color: Color,
    alpha: u32,
) {
    let (mut prev_x, mut prev_y) = p0;
    for i in 1..=24 {
        let t = i as i64;
        let u = 24 - t;
        let x = ((u * u * p0.0 as i64 + 2 * u * t * p1.0 as i64 + t * t * p2.0 as i64) / 576) as i32;
        let y = ((u * u * p0.1 as i64 + 2 * u * t * p1.1 as i64 + t * t * p2.1 as i64) / 576) as i32;
        p.segment((prev_x << 8, prev_y << 8), (x << 8, y << 8), width << 8, color, alpha);
        prev_x = x;
        prev_y = y;
    }
}
