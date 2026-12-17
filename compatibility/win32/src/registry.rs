//! The Windows registry as persistent hives on the FerNT file system:
//! HKEY_LOCAL_MACHINE in /ProgramData/FerNT/Registry/machine.reg and
//! HKEY_CURRENT_USER in $HOME/.fernt-registry/user.reg (each written whole
//! to a temporary file and renamed over the old one). HKEY_CLASSES_ROOT is
//! HKLM\Software\Classes. Volatile keys live in memory only. Writing a
//! hive the user cannot write fails with that file system error. Other
//! predefined keys and remote registries are not supported.
//!
//! Native access sees the whole hive. A 32-bit process (or an explicit
//! KEY_WOW64_32KEY) is redirected for HKLM\Software and HKCU\Software to
//! the WOW6432Node key, as on 64-bit Windows; KEY_WOW64_64KEY selects the
//! native view. Standard Windows version and shell-folder values are
//! supplied as volatile defaults when a hive does not define them.
#![allow(non_snake_case)]
use crate::{error::*, path};
use alloc::{collections::BTreeMap, format, string::String, vec::Vec};
use os_std::sync::Mutex;

const HKEY_CLASSES_ROOT: u64 = 0x8000_0000;
const HKEY_CURRENT_USER: u64 = 0x8000_0001;
const HKEY_LOCAL_MACHINE: u64 = 0x8000_0002;

const KEY_QUERY_VALUE: u32 = 0x1;
const KEY_SET_VALUE: u32 = 0x2;
const KEY_CREATE_SUB_KEY: u32 = 0x4;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const GENERIC_ALL: u32 = 0x1000_0000;
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
const REG_OPTION_VOLATILE: u32 = 1;
const REG_OPTION_CREATE_LINK: u32 = 2;
const REG_CREATED_NEW_KEY: u32 = 1;
const REG_OPENED_EXISTING_KEY: u32 = 2;

const REG_NONE: u32 = 0;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_BINARY: u32 = 3;
const REG_DWORD: u32 = 4;
const REG_DWORD_BIG_ENDIAN: u32 = 5;
const REG_MULTI_SZ: u32 = 7;
const REG_LINK: u32 = 6;
const REG_QWORD: u32 = 11;

const ERROR_MORE_DATA: u32 = 234;
const ERROR_UNSUPPORTED_TYPE: u32 = 1630;
const ERROR_KEY_DELETED: u32 = 1018;
const ERROR_CHILD_MUST_BE_VOLATILE: u32 = 1021;
const ERROR_NO_MORE_ITEMS: u32 = 259;

const REG_NOTIFY_CHANGE_NAME: u32 = 0x1;
const REG_NOTIFY_CHANGE_ATTRIBUTES: u32 = 0x2;
const REG_NOTIFY_CHANGE_LAST_SET: u32 = 0x4;
const REG_NOTIFY_CHANGE_SECURITY: u32 = 0x8;
const REG_NOTIFY_THREAD_AGNOSTIC: u32 = 0x1000_0000;

const KEY_WOW64_64KEY: u32 = 0x0100;
const KEY_WOW64_32KEY: u32 = 0x0200;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Hive {
    Machine,
    User,
}

#[derive(Clone)]
struct Value {
    name: String,
    kind: u32,
    data: Vec<u8>,
    /// Supplied by seed_defaults; never written back to the hive file.
    volatile: bool,
}

#[derive(Clone, Default)]
struct Key {
    /// Path with its original case ("Software\Mozilla").
    name: String,
    volatile: bool,
    /// Seeded built-in default key, not yet created by the user.
    seeded: bool,
    /// By lower-case name.
    values: BTreeMap<String, Value>,
}

#[derive(Default)]
struct HiveData {
    loaded: bool,
    /// By lower-case path; "" is the hive root.
    keys: BTreeMap<String, Key>,
}

struct Handle {
    hive: Hive,
    path: String,
    access: u32,
}

/// A RegNotifyChangeKeyValue request: signals `event` once, on the first
/// matching change made through this process's registry.
struct Watch {
    hive: Hive,
    /// Lower-case path of the watched key.
    path: String,
    subtree: bool,
    filter: u32,
    event: u64,
}

struct Registry {
    hives: [HiveData; 2],
    handles: BTreeMap<u64, Handle>,
    next: u64,
    watches: Vec<Watch>,
}

static REG: Mutex<Registry> = Mutex::new(Registry {
    hives: [HiveData { loaded: false, keys: BTreeMap::new() }, HiveData { loaded: false, keys: BTreeMap::new() }],
    handles: BTreeMap::new(),
    next: 0x7000_0000,
    watches: Vec::new(),
});

/// Signals the watches a change of `kind` (REG_NOTIFY_CHANGE_*) to key
/// `path` concerns: watches of the key itself, and subtree watches of its
/// ancestors. A name change (a key added, removed or renamed) is also a
/// change of the parent key.
fn changed(r: &mut Registry, hive: Hive, path: &str, kind: u32) {
    let lower = path.to_lowercase();
    let parent = lower.rsplit_once('\\').map_or(String::new(), |(p, _)| String::from(p));
    let hit = |w: &Watch| {
        if w.hive != hive || w.filter & kind == 0 {
            return false;
        }
        let under = w.path.is_empty() || lower == w.path || lower.starts_with(&format!("{}\\", w.path));
        lower == w.path || (kind == REG_NOTIFY_CHANGE_NAME && parent == w.path) || (w.subtree && under)
    };
    let (fire, keep): (Vec<Watch>, Vec<Watch>) = core::mem::take(&mut r.watches).into_iter().partition(|w| hit(w));
    r.watches = keep;
    for w in fire {
        crate::kernel32::set_event(w.event);
    }
}

fn hive_file(h: Hive) -> (String, String) {
    match h {
        Hive::Machine => {
            (String::from("/ProgramData/FerNT/Registry"), String::from("/ProgramData/FerNT/Registry/machine.reg"))
        }
        Hive::User => {
            let home = os_std::env::var("HOME").unwrap_or_else(|_| String::from("/Users/user"));
            let dir = format!("{}/.fernt-registry", home.trim_end_matches('/'));
            let file = format!("{dir}/user.reg");
            (dir, file)
        }
    }
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

/// Text format, one record per line, fields separated by tabs and the
/// names hex-encoded UTF-8: `K <path>` or `V <path> <name> <type> <data>`.
fn load(h: Hive, d: &mut HiveData) {
    if d.loaded {
        return;
    }
    d.loaded = true;
    d.keys.insert(String::new(), Key::default());
    let (_, file) = hive_file(h);
    if let Ok(bytes) = os_std::fs::read(&file) {
        let text = String::from_utf8_lossy(&bytes);
        let decode = |s: &str| unhex(s).and_then(|b| String::from_utf8(b).ok());
        for line in text.lines() {
            let f: Vec<&str> = line.split('\t').collect();
            match f.as_slice() {
                ["K", p] => {
                    if let Some(p) = decode(p) {
                        d.keys.entry(p.to_lowercase()).or_insert(Key { name: p, ..Key::default() });
                    }
                }
                ["V", p, n, t, data] => {
                    if let (Some(p), Some(n), Ok(t), Some(data)) = (decode(p), decode(n), t.parse(), unhex(data)) {
                        let key = d.keys.entry(p.to_lowercase()).or_insert(Key { name: p, ..Key::default() });
                        key.values.insert(n.to_lowercase(), Value { name: n, kind: t, data, volatile: false });
                    }
                }
                _ => {}
            }
        }
    }
    seed_defaults(h, d);
}

/// Adds a key (and any missing ancestors) as volatile when it does not
/// exist, preserving the original case of existing components.
fn seed_key<'a>(d: &'a mut HiveData, path: &str) -> &'a mut Key {
    let mut prefix = String::new();
    for part in path.split('\\').filter(|p| !p.is_empty()) {
        prefix = if prefix.is_empty() { String::from(part) } else { format!("{prefix}\\{part}") };
        let lower = prefix.to_lowercase();
        d.keys.entry(lower).or_insert_with(|| Key {
            name: prefix.clone(),
            volatile: true,
            seeded: true,
            values: BTreeMap::new(),
        });
    }
    let lower = path.to_lowercase();
    d.keys.get_mut(&lower).expect("seeded path has at least one component")
}

fn seed_value(d: &mut HiveData, path: &str, name: &str, kind: u32, data: Vec<u8>) {
    seed_key(d, path).values.entry(name.to_lowercase()).or_insert(Value {
        name: String::from(name),
        kind,
        data,
        volatile: true,
    });
}

fn seed_sz(d: &mut HiveData, path: &str, name: &str, text: &str) {
    seed_value(d, path, name, REG_SZ, utf16_bytes(text));
}

fn seed_expand(d: &mut HiveData, path: &str, name: &str, text: &str) {
    seed_value(d, path, name, REG_EXPAND_SZ, utf16_bytes(text));
}

fn seed_dw(d: &mut HiveData, path: &str, name: &str, value: u32) {
    seed_value(d, path, name, REG_DWORD, value.to_le_bytes().to_vec());
}

/// Standard values programs read at start-up without installing them:
/// Windows edition and version, program folders, and the user's shell
/// folders. Values in the hive file take precedence; these are volatile
/// so they never leak into a later save.
fn seed_defaults(hive: Hive, d: &mut HiveData) {
    let profile = crate::kernel32::env_get("USERPROFILE")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| String::from("C:\\Users\\user"));
    let profile = String::from(profile.trim_end_matches('\\'));
    let machine = |d: &mut HiveData, root: &str| {
        let nt = format!("{root}\\Microsoft\\Windows NT\\CurrentVersion");
        seed_sz(d, &nt, "ProductName", "Windows 10 Pro");
        seed_sz(d, &nt, "ProductType", "WinNT");
        seed_sz(d, &nt, "CurrentVersion", "6.3");
        seed_dw(d, &nt, "CurrentMajorVersionNumber", 10);
        seed_dw(d, &nt, "CurrentMinorVersionNumber", 0);
        seed_sz(d, &nt, "CurrentBuild", "19041");
        seed_sz(d, &nt, "CurrentBuildNumber", "19041");
        seed_dw(d, &nt, "UBR", 0);
        seed_sz(d, &nt, "EditionID", "Professional");
        seed_sz(d, &nt, "InstallationType", "Client");
        seed_sz(d, &nt, "SystemRoot", "C:\\FerNT");
        seed_sz(d, &nt, "DisplayVersion", "22H2");
        seed_sz(d, &nt, "ReleaseId", "2009");
        seed_sz(d, &nt, "CSDVersion", "");
        seed_sz(d, &nt, "BuildLab", "19041.1.amd64fre.vb_release.191206-1406");
        seed_sz(d, &nt, "BuildLabEx", "19041.1.amd64fre.vb_release.191206-1406");
        seed_sz(d, &nt, "BuildBranch", "vb_release");
        seed_sz(d, &nt, "RegisteredOwner", "FerNT");
        seed_sz(d, &nt, "RegisteredOrganization", "FerNT");
        seed_sz(d, &nt, "PathName", "C:\\FerNT");
        seed_sz(d, &nt, "ProgramFilesDir", "C:\\Program Files");
        seed_sz(d, &nt, "ProgramFilesDir (x86)", "C:\\Program Files (x86)");
        seed_sz(d, &nt, "CommonFilesDir", "C:\\Program Files\\Common Files");
        seed_sz(d, &nt, "CommonFilesDir (x86)", "C:\\Program Files (x86)\\Common Files");
        seed_sz(d, &nt, "SystemDirectory", "C:\\FerNT\\System32");
        seed_sz(d, &nt, "SystemWow64Directory", "C:\\FerNT\\SysWOW64");
        let cv = format!("{root}\\Microsoft\\Windows\\CurrentVersion");
        seed_sz(d, &cv, "ProgramFilesDir", "C:\\Program Files");
        seed_sz(d, &cv, "ProgramFilesDir (x86)", "C:\\Program Files (x86)");
        seed_sz(d, &cv, "ProgramFilesPath", "%ProgramFiles%");
        seed_sz(d, &cv, "ProgramW6432Dir", "C:\\Program Files");
        seed_sz(d, &cv, "CommonFilesDir", "C:\\Program Files\\Common Files");
        seed_sz(d, &cv, "CommonFilesDir (x86)", "C:\\Program Files (x86)\\Common Files");
        seed_sz(d, &cv, "SystemRoot", "C:\\FerNT");
        seed_sz(d, &cv, "MediaPath", "C:\\FerNT\\Media");
        seed_key(d, &format!("{cv}\\Run"));
        seed_key(d, &format!("{cv}\\RunOnce"));
        seed_key(d, &format!("{cv}\\RunOnceEx"));
        seed_key(d, &format!("{cv}\\Uninstall"));
    };
    let user = |d: &mut HiveData, root: &str| {
        let shell = format!("{root}\\Microsoft\\Windows\\CurrentVersion\\Explorer");
        let usf = format!("{shell}\\User Shell Folders");
        let sf = format!("{shell}\\Shell Folders");
        for (name, suffix) in [
            ("AppData", "AppData\\Roaming"),
            ("Local AppData", "AppData\\Local"),
            ("Desktop", "Desktop"),
            ("Personal", "Documents"),
            ("My Pictures", "Pictures"),
            ("My Music", "Music"),
            ("My Video", "Videos"),
            ("Start Menu", "AppData\\Roaming\\Microsoft\\Windows\\Start Menu"),
            ("Programs", "AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs"),
            ("Startup", "AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"),
            ("Recent", "AppData\\Roaming\\Microsoft\\Windows\\Recent"),
            ("SendTo", "AppData\\Roaming\\Microsoft\\Windows\\SendTo"),
            ("Templates", "AppData\\Roaming\\Microsoft\\Windows\\Templates"),
            ("Cache", "AppData\\Local\\Microsoft\\Windows\\INetCache"),
            ("Cookies", "AppData\\Local\\Microsoft\\Windows\\INetCookies"),
            ("History", "AppData\\Local\\Microsoft\\Windows\\History"),
        ] {
            seed_expand(d, &usf, name, &format!("%USERPROFILE%\\{suffix}"));
            seed_sz(d, &sf, name, &format!("{profile}\\{suffix}"));
        }
        let internet = format!("{root}\\Microsoft\\Windows\\CurrentVersion\\Internet Settings");
        seed_dw(d, &internet, "ProxyEnable", 0);
        seed_sz(d, &internet, "ProxyServer", "");
        let advanced = format!("{shell}\\Advanced");
        seed_dw(d, &advanced, "EnableLUA", 0);
        let runner = format!("{root}\\Microsoft\\Windows\\CurrentVersion");
        seed_key(d, &format!("{runner}\\Run"));
        seed_key(d, &format!("{runner}\\RunOnce"));
        seed_key(d, &format!("{runner}\\Uninstall"));
        seed_key(d, &format!("{shell}\\StartupApproved\\Run"));
    };
    match hive {
        Hive::Machine => {
            seed_key(d, "SOFTWARE\\Classes");
            machine(d, "SOFTWARE");
            machine(d, "SOFTWARE\\Wow6432Node");
        }
        Hive::User => {
            seed_key(d, "Software\\Classes");
            user(d, "Software");
            user(d, "Software\\Wow6432Node");
        }
    }
}

fn save(h: Hive, d: &HiveData) -> Result<(), u32> {
    // Keys that exist on disk: user-created persistent keys and their
    // ancestors (including seeded default ancestors), plus any key that
    // holds a non-volatile value.
    let mut persistent: alloc::collections::BTreeSet<String> = alloc::collections::BTreeSet::new();
    for (lower, key) in &d.keys {
        if lower.is_empty() {
            continue;
        }
        let has_value = key.values.values().any(|v| !v.volatile);
        if (!key.volatile && !key.seeded) || has_value {
            let mut path = lower.clone();
            loop {
                if !persistent.insert(path.clone()) {
                    break;
                }
                match path.rsplit_once('\\') {
                    Some((parent, _)) => path = String::from(parent),
                    None => break,
                }
            }
        }
    }
    let mut text = String::new();
    for lower in &persistent {
        let Some(k) = d.keys.get(lower) else { continue };
        text.push_str(&format!("K\t{}\n", hex(k.name.as_bytes())));
        for v in k.values.values().filter(|v| !v.volatile) {
            text.push_str(&format!(
                "V\t{}\t{}\t{}\t{}\n",
                hex(k.name.as_bytes()),
                hex(v.name.as_bytes()),
                v.kind,
                hex(&v.data)
            ));
        }
    }
    let (dir, file) = hive_file(h);
    if os_sys::stat(&dir).is_err() {
        os_sys::mkdir(&dir, 0o755).map_err(errno_to_win32)?;
    }
    let tmp = format!("{file}.{}.tmp", crate::kernel32::pid());
    let fd = os_sys::open(&tmp, fernt_abi::OPEN_WRITE | fernt_abi::OPEN_CREATE | fernt_abi::OPEN_TRUNCATE, 0o644)
        .map_err(errno_to_win32)?;
    let mut done = 0;
    let mut result = Ok(());
    while done < text.len() {
        // The kernel refuses a write larger than MAX_WRITE.
        match os_sys::write_raw(fd, text.as_ptr() as usize + done, (text.len() - done).min(fernt_abi::MAX_WRITE)) {
            Ok(n) if n > 0 => done += n,
            Ok(_) => break,
            Err(e) => {
                result = Err(e);
                break;
            }
        }
    }
    let result = result.and_then(|()| os_sys::fsync(fd));
    let _ = os_sys::close(fd);
    if let Err(e) = result {
        let _ = os_sys::unlink(&tmp);
        return Err(errno_to_win32(e));
    }
    os_sys::rename(&tmp, &file).map_err(|e| {
        let _ = os_sys::unlink(&tmp);
        errno_to_win32(e)
    })
}

fn root(hkey: u64) -> Option<(Hive, String)> {
    // winreg.h defines them as (HKEY)(ULONG_PTR)(LONG)0x8000000x: sign-extended.
    if hkey >> 32 != 0xffff_ffff {
        return None;
    }
    match hkey & 0xffff_ffff {
        HKEY_LOCAL_MACHINE => Some((Hive::Machine, String::new())),
        HKEY_CURRENT_USER => Some((Hive::User, String::new())),
        HKEY_CLASSES_ROOT => Some((Hive::Machine, String::from("Software\\Classes"))),
        _ => None,
    }
}

/// Whether a SAM selects the 32-bit registry view: an explicit
/// KEY_WOW64_32KEY/KEY_WOW64_64KEY wins, otherwise the process's own view.
fn view_is_32(sam: u32) -> Result<bool, u32> {
    let bits = sam & (KEY_WOW64_32KEY | KEY_WOW64_64KEY);
    if bits == KEY_WOW64_32KEY | KEY_WOW64_64KEY {
        return Err(ERROR_INVALID_PARAMETER);
    }
    if bits == KEY_WOW64_32KEY {
        Ok(true)
    } else if bits == KEY_WOW64_64KEY {
        Ok(false)
    } else {
        Ok(crate::wow64::is_active())
    }
}

/// An open or predefined key whose children live under Software can have
/// separate 32- and 64-bit views. HKEY_CLASSES_ROOT's merged view is not
/// redirected here.
fn view_redirectable(hkey: u64) -> bool {
    if hkey >> 32 != 0xffff_ffff {
        return false;
    }
    matches!(hkey & 0xffff_ffff, HKEY_LOCAL_MACHINE | HKEY_CURRENT_USER)
}

/// Maps Software\... to Software\Wow6432Node\... in the 32-bit view.
fn redirect_path(path: String, view32: bool) -> String {
    if !view32 {
        return path;
    }
    let lower = path.to_lowercase();
    if lower == "software" {
        return String::from("Software\\Wow6432Node");
    }
    let Some(rest) = lower.strip_prefix("software\\") else { return path };
    if rest == "wow6432node" || rest.starts_with("wow6432node\\") {
        return path;
    }
    // Preserve the caller's case in the subkey; the view component has the
    // spelling Windows uses.
    match path.find('\\') {
        Some(i) => format!("Software\\Wow6432Node\\{}", &path[i + 1..]),
        None => String::from("Software\\Wow6432Node"),
    }
}

/// The full path of sub below hkey, applying the requested registry view
/// when hkey is a predefined root.
fn path_with_view(r: &mut Registry, hkey: u64, sub: &str, sam: u32) -> Result<(Hive, String, u32), u32> {
    let view32 = view_is_32(sam)?;
    let (hive, base, access) = resolve(r, hkey)?;
    let mut path = join(&base, sub)?;
    if view_redirectable(hkey) {
        path = redirect_path(path, view32);
    }
    Ok((hive, path, access))
}

/// Grants for a requested SAM: generic rights mapped, MAXIMUM_ALLOWED as all.
fn grant(sam: u32) -> u32 {
    let mut a = sam & 0xffff;
    if sam & (GENERIC_READ | GENERIC_ALL | MAXIMUM_ALLOWED) != 0 {
        a |= 0x19;
    }
    if sam & (GENERIC_WRITE | GENERIC_ALL | MAXIMUM_ALLOWED) != 0 {
        a |= 0x6;
    }
    a
}

fn join(base: &str, sub: &str) -> Result<String, u32> {
    let sub = sub.trim_matches('\\');
    if sub.split('\\').any(|c| c.is_empty() && !sub.is_empty()) || sub.len() > 255 * 32 {
        return Err(ERROR_INVALID_PARAMETER);
    }
    Ok(match (base.is_empty(), sub.is_empty()) {
        (_, true) => String::from(base),
        (true, false) => String::from(sub),
        (false, false) => format!("{base}\\{sub}"),
    })
}

/// The target of a symbolic link key: the default value of kind REG_LINK.
fn link_target(key: &Key) -> Option<String> {
    let v = key.values.get("")?;
    (v.kind == REG_LINK).then(|| utf16_string(&v.data))
}

/// (hive, path) a link's target names. `\REGISTRY\MACHINE\...` and
/// `\REGISTRY\USER\<sid>\...` are absolute (the user hive is already the
/// current user's); anything else is a path in the link's own hive.
fn link_destination(hive: Hive, target: &str) -> (Hive, String) {
    let t = target.trim_matches('\\');
    let lower = t.to_lowercase();
    for (name, h) in [
        ("registry\\machine", Hive::Machine),
        ("hkey_local_machine", Hive::Machine),
        ("registry\\user", Hive::User),
        ("hkey_current_user", Hive::User),
    ] {
        if let Some(_rest) = lower.strip_prefix(name) {
            let orig = t[name.len()..].trim_start_matches('\\');
            if h == Hive::User {
                // Skip the SID: FerNT keeps one user hive per account.
                return (Hive::User, orig.split_once('\\').map_or(String::new(), |(_, p)| String::from(p)));
            }
            return (Hive::Machine, String::from(orig));
        }
    }
    (hive, String::from(t))
}

/// Resolves symbolic links in `path` (`REG_LINK` default values of keys on
/// the way), so that opens and creates reach the target key. `follow_last`
/// is false when creating the link key itself.
fn follow(r: &mut Registry, hive: Hive, path: String, follow_last: bool) -> (Hive, String) {
    let (mut hive, mut path) = (hive, path);
    for _ in 0..32 {
        load(hive, &mut r.hives[hive as usize]);
        let parts: Vec<&str> = path.split('\\').collect();
        let mut prefix = String::new();
        let mut link = None;
        for (i, part) in parts.iter().enumerate() {
            prefix = if prefix.is_empty() { String::from(*part) } else { format!("{prefix}\\{part}") };
            if i + 1 == parts.len() && !follow_last {
                break;
            }
            match r.hives[hive as usize].keys.get(&prefix.to_lowercase()) {
                Some(k) => {
                    if let Some(t) = link_target(k) {
                        link = Some((t, parts[i + 1..].join("\\")));
                        break;
                    }
                }
                None => break,
            }
        }
        let Some((target, rest)) = link else { break };
        let (nh, np) = link_destination(hive, &target);
        hive = nh;
        path = match (np.is_empty(), rest.is_empty()) {
            (_, true) => np,
            (true, false) => rest,
            (false, false) => format!("{np}\\{rest}"),
        };
    }
    (hive, path)
}

/// (hive, path, access) of an open or predefined key.
fn resolve(r: &mut Registry, hkey: u64) -> Result<(Hive, String, u32), u32> {
    if let Some((h, p)) = root(hkey) {
        load(h, &mut r.hives[h as usize]);
        return Ok((h, p, 0xf003f));
    }
    let k = r.handles.get(&hkey).ok_or(ERROR_INVALID_HANDLE)?;
    let (h, p, a) = (k.hive, k.path.clone(), k.access);
    if !r.hives[h as usize].keys.contains_key(&p.to_lowercase()) {
        return Err(ERROR_KEY_DELETED);
    }
    Ok((h, p, a))
}

fn new_handle(r: &mut Registry, hive: Hive, path: String, access: u32) -> u64 {
    let h = r.next;
    r.next += 4;
    r.handles.insert(h, Handle { hive, path, access });
    h
}

/// # Safety
/// `p` is NULL or a NUL-terminated UTF-16 string.
unsafe fn ws(p: *const u16) -> String {
    // SAFETY: the caller's guarantee.
    unsafe { path::wide_to_string(p) }.unwrap_or_default()
}

pub(crate) extern "win64" fn RegOpenKeyExW(hkey: u64, sub: *const u16, options: u32, sam: u32, out: *mut u64) -> u32 {
    if out.is_null() || options & !0x8 != 0 {
        return ERROR_INVALID_PARAMETER;
    }
    let mut r = REG.lock().unwrap();
    // SAFETY: the caller's string.
    let (hive, path, _) = match path_with_view(&mut r, hkey, &unsafe { ws(sub) }, sam) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let (hive, path) = follow(&mut r, hive, path, true);
    if !r.hives[hive as usize].keys.contains_key(&path.to_lowercase()) {
        return ERROR_FILE_NOT_FOUND;
    }
    let h = new_handle(&mut r, hive, path, grant(sam));
    // SAFETY: the caller's out pointer.
    unsafe { *out = h };
    ERROR_SUCCESS
}

#[allow(clippy::too_many_arguments)]
pub(crate) extern "win64" fn RegCreateKeyExW(
    hkey: u64,
    sub: *const u16,
    _reserved: u32,
    _class: *const u16,
    options: u32,
    sam: u32,
    attributes: u64,
    out: *mut u64,
    disposition: *mut u32,
) -> u32 {
    if out.is_null() || options & !(REG_OPTION_VOLATILE | REG_OPTION_CREATE_LINK) != 0 {
        return ERROR_INVALID_PARAMETER;
    }
    if let Err(e) = crate::security::validate_attributes(attributes) {
        return e;
    }
    let mut r = REG.lock().unwrap();
    // SAFETY: the caller's string.
    let (hive, path, access) = match path_with_view(&mut r, hkey, &unsafe { ws(sub) }, sam) {
        Ok(v) => v,
        Err(e) => return e,
    };
    // A link key is created at its own name; otherwise links on the way are
    // followed, as on Windows.
    let (hive, path) = follow(&mut r, hive, path, options & REG_OPTION_CREATE_LINK == 0);
    let d = &mut r.hives[hive as usize];
    let existed = d.keys.contains_key(&path.to_lowercase());
    if !existed {
        if access & KEY_CREATE_SUB_KEY == 0 {
            return ERROR_ACCESS_DENIED;
        }
        let volatile = options & REG_OPTION_VOLATILE != 0;
        // Create every missing ancestor; a stable key cannot live under a volatile one.
        let mut prefix = String::new();
        for part in path.split('\\') {
            prefix = if prefix.is_empty() { String::from(part) } else { format!("{prefix}\\{part}") };
            let lower = prefix.to_lowercase();
            match d.keys.get(&lower) {
                Some(k) if k.volatile && !volatile && !k.seeded => return ERROR_CHILD_MUST_BE_VOLATILE,
                Some(_) => {}
                None => {
                    d.keys
                        .insert(lower, Key { name: prefix.clone(), volatile, seeded: false, values: BTreeMap::new() });
                }
            }
        }
        if !volatile {
            if let Err(e) = save(hive, d) {
                // Undo: the hive on disk did not change.
                d.loaded = false;
                d.keys.clear();
                return e;
            }
        }
        changed(&mut r, hive, &path, REG_NOTIFY_CHANGE_NAME);
    }
    let h = new_handle(&mut r, hive, path, grant(sam));
    // SAFETY: the caller's out pointers.
    unsafe {
        *out = h;
        if !disposition.is_null() {
            *disposition = if existed { REG_OPENED_EXISTING_KEY } else { REG_CREATED_NEW_KEY };
        }
    }
    ERROR_SUCCESS
}

extern "win64" fn RegCloseKey(hkey: u64) -> u32 {
    if root(hkey).is_some() {
        return ERROR_SUCCESS;
    }
    if REG.lock().unwrap().handles.remove(&hkey).is_some() {
        ERROR_SUCCESS
    } else {
        ERROR_INVALID_HANDLE
    }
}

fn get_value(hkey: u64, sub: Option<String>, name: &str, need: u32, sam: u32) -> Result<Value, u32> {
    let mut r = REG.lock().unwrap();
    let (hive, path, access) = path_with_view(&mut r, hkey, sub.as_deref().unwrap_or(""), sam)?;
    if access & need == 0 && sub.is_none() {
        return Err(ERROR_ACCESS_DENIED);
    }
    let key = r.hives[hive as usize].keys.get(&path.to_lowercase()).ok_or(ERROR_FILE_NOT_FOUND)?;
    key.values.get(&name.to_lowercase()).cloned().ok_or(ERROR_FILE_NOT_FOUND)
}

/// The string values (REG_SZ) of HKLM\`path`, as (name, text) pairs.
fn hive_strings(hive: Hive, path: &str) -> Vec<(String, String)> {
    let mut r = REG.lock().unwrap();
    let idx = hive as usize;
    load(hive, &mut r.hives[idx]);
    r.hives[idx].keys.get(&path.to_lowercase()).map_or_else(Vec::new, |k| {
        k.values
            .values()
            .filter(|v| matches!(v.kind, REG_SZ | REG_EXPAND_SZ))
            .map(|v| (v.name.clone(), utf16_string(&v.data)))
            .collect()
    })
}

pub(crate) fn machine_strings(path: &str) -> Vec<(String, String)> {
    hive_strings(Hive::Machine, path)
}

pub(crate) fn user_strings(path: &str) -> Vec<(String, String)> {
    hive_strings(Hive::User, path)
}

fn hive_subkeys(hive: Hive, path: &str) -> Vec<String> {
    let mut r = REG.lock().unwrap();
    let idx = hive as usize;
    load(hive, &mut r.hives[idx]);
    let d = &r.hives[idx];
    children(d, path).iter().map(|k| String::from(last_component(&k.name))).collect()
}

pub(crate) fn machine_subkeys(path: &str) -> Vec<String> {
    hive_subkeys(Hive::Machine, path)
}

pub(crate) fn user_subkeys(path: &str) -> Vec<String> {
    hive_subkeys(Hive::User, path)
}

/// Whether HKLM\path or HKCU\path exists.
pub(crate) fn key_exists(machine: bool, path: &str) -> bool {
    let hive = if machine { Hive::Machine } else { Hive::User };
    let mut r = REG.lock().unwrap();
    let idx = hive as usize;
    load(hive, &mut r.hives[idx]);
    r.hives[idx].keys.contains_key(&path.to_lowercase())
}

/// Native registry enumeration: nth subkey name of an open key.
pub(crate) fn native_enum_key(hkey: u64, index: u32) -> Result<String, u32> {
    let mut r = REG.lock().unwrap();
    let (hive, path, access) = resolve(&mut r, hkey)?;
    if access & 0x8 == 0 {
        return Err(ERROR_ACCESS_DENIED);
    }
    let kids = children(&r.hives[hive as usize], &path);
    kids.get(index as usize).map(|k| String::from(last_component(&k.name))).ok_or(ERROR_NO_MORE_ITEMS)
}

/// Native registry enumeration: nth value name, type and data.
pub(crate) fn native_enum_value(hkey: u64, index: u32) -> Result<(String, u32, Vec<u8>), u32> {
    let mut r = REG.lock().unwrap();
    let (hive, path, access) = resolve(&mut r, hkey)?;
    if access & KEY_QUERY_VALUE == 0 {
        return Err(ERROR_ACCESS_DENIED);
    }
    let key = r.hives[hive as usize].keys.get(&path.to_lowercase()).ok_or(ERROR_KEY_DELETED)?;
    key.values.values().nth(index as usize).map(|v| (v.name.clone(), v.kind, v.data.clone())).ok_or(ERROR_NO_MORE_ITEMS)
}

/// Full physical path and hive of an open key, and whether it is HKLM.
pub(crate) fn native_key_path(hkey: u64) -> Result<(bool, String), u32> {
    let mut r = REG.lock().unwrap();
    let (hive, path, _) = resolve(&mut r, hkey)?;
    Ok((hive == Hive::Machine, path))
}

/// Number of direct subkeys and values of an open key.
pub(crate) fn native_key_counts(hkey: u64) -> Result<(u32, u32), u32> {
    let mut r = REG.lock().unwrap();
    let (hive, path, _) = resolve(&mut r, hkey)?;
    let d = &r.hives[hive as usize];
    let kids = children(d, &path).len() as u32;
    let vals = d.keys.get(&path.to_lowercase()).map_or(0, |k| k.values.len() as u32);
    Ok((kids, vals))
}

pub(crate) fn flush_key(hkey: u64) -> u32 {
    RegFlushKey(hkey)
}

/// Copies `data` out like RegQueryValueEx: size query, ERROR_MORE_DATA.
fn copy_out(data: &[u8], buf: *mut u8, size: *mut u32) -> u32 {
    if size.is_null() {
        return if buf.is_null() { ERROR_SUCCESS } else { ERROR_INVALID_PARAMETER };
    }
    // SAFETY: the caller's in/out size and buffer of that size.
    unsafe {
        let have = *size as usize;
        *size = data.len() as u32;
        if buf.is_null() {
            return ERROR_SUCCESS;
        }
        if have < data.len() {
            return ERROR_MORE_DATA;
        }
        core::ptr::copy_nonoverlapping(data.as_ptr(), buf, data.len());
    }
    ERROR_SUCCESS
}

pub(crate) extern "win64" fn RegQueryValueExW(
    hkey: u64,
    name: *const u16,
    reserved: *const u32,
    kind: *mut u32,
    buf: *mut u8,
    size: *mut u32,
) -> u32 {
    if !reserved.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    // SAFETY: the caller's string.
    let v = match get_value(hkey, None, &unsafe { ws(name) }, KEY_QUERY_VALUE, 0) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if !kind.is_null() {
        // SAFETY: the caller's out pointer.
        unsafe { *kind = v.kind };
    }
    copy_out(&v.data, buf, size)
}

const RRF_RT_REG_NONE: u32 = 0x1;
const RRF_RT_REG_SZ: u32 = 0x2;
const RRF_RT_REG_EXPAND_SZ: u32 = 0x4;
const RRF_RT_REG_BINARY: u32 = 0x8;
const RRF_RT_REG_DWORD: u32 = 0x10;
const RRF_RT_REG_MULTI_SZ: u32 = 0x20;
const RRF_RT_REG_QWORD: u32 = 0x40;
const RRF_NOEXPAND: u32 = 0x1000_0000;
const RRF_ZEROONFAILURE: u32 = 0x2000_0000;

/// Expands %NAME% references from the program's environment (unknown ones stay).
pub(crate) fn expand_env(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find('%') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        match after.find('%') {
            Some(j) => {
                let name = &after[..j];
                match crate::kernel32::env_get(name).filter(|_| !name.is_empty()) {
                    Some(v) => out.push_str(&v),
                    None => out.push_str(&rest[i..i + j + 2]),
                }
                rest = &after[j + 1..];
            }
            None => {
                out.push_str(&rest[i..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

fn utf16_bytes(s: &str) -> Vec<u8> {
    s.encode_utf16().chain(core::iter::once(0)).flat_map(|u| u.to_le_bytes()).collect()
}

fn utf16_string(data: &[u8]) -> String {
    let units: Vec<u16> =
        data.as_chunks::<2>().0.iter().map(|&c| u16::from_le_bytes(c)).take_while(|&u| u != 0).collect();
    String::from_utf16_lossy(&units)
}

#[allow(clippy::too_many_arguments)]
pub(crate) extern "win64" fn RegGetValueW(
    hkey: u64,
    sub: *const u16,
    name: *const u16,
    flags: u32,
    kind: *mut u32,
    buf: *mut u8,
    size: *mut u32,
) -> u32 {
    const RRF_SUBKEY_WOW6464KEY: u32 = 0x0001_0000;
    const RRF_SUBKEY_WOW6432KEY: u32 = 0x0002_0000;
    let types = flags & 0xffff;
    let view_bits = flags & (RRF_SUBKEY_WOW6464KEY | RRF_SUBKEY_WOW6432KEY);
    if types == 0
        || (types == RRF_RT_REG_EXPAND_SZ && flags & RRF_NOEXPAND == 0)
        || (!buf.is_null() && size.is_null())
        || view_bits == RRF_SUBKEY_WOW6464KEY | RRF_SUBKEY_WOW6432KEY
    {
        return ERROR_INVALID_PARAMETER;
    }
    let sam = if view_bits == RRF_SUBKEY_WOW6432KEY {
        KEY_WOW64_32KEY
    } else if view_bits == RRF_SUBKEY_WOW6464KEY {
        KEY_WOW64_64KEY
    } else {
        0
    };
    let zero = |r: u32| {
        if r != ERROR_SUCCESS
            && r != ERROR_MORE_DATA
            && flags & RRF_ZEROONFAILURE != 0
            && !buf.is_null()
            && !size.is_null()
        {
            // SAFETY: the caller's buffer of *size bytes.
            unsafe { core::ptr::write_bytes(buf, 0, *size as usize) };
        }
        r
    };
    // SAFETY: the caller's strings.
    let (sub, name) = unsafe { (path::wide_to_string(sub).filter(|s| !s.is_empty()), ws(name)) };
    let v = match get_value(hkey, sub, &name, KEY_QUERY_VALUE, sam) {
        Ok(v) => v,
        Err(e) => return zero(e),
    };
    let (mut kind_out, mut data) = (v.kind, v.data);
    if kind_out == REG_EXPAND_SZ && flags & RRF_NOEXPAND == 0 {
        data = utf16_bytes(&expand_env(&utf16_string(&data)));
        kind_out = REG_SZ;
    }
    let bit = match kind_out {
        REG_NONE => RRF_RT_REG_NONE,
        REG_SZ => RRF_RT_REG_SZ,
        REG_EXPAND_SZ => RRF_RT_REG_EXPAND_SZ,
        REG_BINARY => RRF_RT_REG_BINARY,
        REG_DWORD if data.len() == 4 => RRF_RT_REG_DWORD,
        REG_MULTI_SZ => RRF_RT_REG_MULTI_SZ,
        REG_QWORD if data.len() == 8 => RRF_RT_REG_QWORD,
        _ => 0,
    };
    if bit & types == 0
        && !(kind_out == REG_BINARY
            && ((types & RRF_RT_REG_DWORD != 0 && data.len() == 4)
                || (types & RRF_RT_REG_QWORD != 0 && data.len() == 8)))
    {
        return zero(ERROR_UNSUPPORTED_TYPE);
    }
    // Strings come back NUL-terminated even when stored without one.
    if matches!(kind_out, REG_SZ | REG_EXPAND_SZ | REG_MULTI_SZ) && (data.len() < 2 || data[data.len() - 2..] != [0, 0])
    {
        data.extend_from_slice(&[0, 0]);
    }
    if !kind.is_null() {
        // SAFETY: the caller's out pointer.
        unsafe { *kind = kind_out };
    }
    zero(copy_out(&data, buf, size))
}

pub(crate) extern "win64" fn RegSetValueExW(
    hkey: u64,
    name: *const u16,
    _reserved: u32,
    kind: u32,
    data: *const u8,
    size: u32,
) -> u32 {
    if data.is_null() && size != 0 {
        return ERROR_NOACCESS;
    }
    if (kind == REG_DWORD || kind == REG_DWORD_BIG_ENDIAN) && size != 4 || kind == REG_QWORD && size != 8 {
        return ERROR_INVALID_PARAMETER;
    }
    // SAFETY: the caller's string and `size` bytes of data.
    let (name, bytes) = unsafe {
        (ws(name), if size == 0 { Vec::new() } else { core::slice::from_raw_parts(data, size as usize).to_vec() })
    };
    if name.len() > 16383 {
        return ERROR_INVALID_PARAMETER;
    }
    let mut r = REG.lock().unwrap();
    let (hive, path, access) = match resolve(&mut r, hkey) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if access & KEY_SET_VALUE == 0 {
        return ERROR_ACCESS_DENIED;
    }
    let d = &mut r.hives[hive as usize];
    let key = d.keys.get_mut(&path.to_lowercase()).expect("resolved key exists");
    if key.seeded {
        // A seeded key becomes a real persistent key once written to.
        key.seeded = false;
        key.volatile = false;
    }
    let old = key.values.insert(name.to_lowercase(), Value { name: name.clone(), kind, data: bytes, volatile: false });
    if key.volatile {
        changed(&mut r, hive, &path, REG_NOTIFY_CHANGE_LAST_SET);
        return ERROR_SUCCESS;
    }
    match save(hive, d) {
        Ok(()) => {
            changed(&mut r, hive, &path, REG_NOTIFY_CHANGE_LAST_SET);
            ERROR_SUCCESS
        }
        Err(e) => {
            let key = d.keys.get_mut(&path.to_lowercase()).expect("resolved key exists");
            match old {
                Some(v) => key.values.insert(name.to_lowercase(), v),
                None => key.values.remove(&name.to_lowercase()),
            };
            e
        }
    }
}

pub(crate) extern "win64" fn RegDeleteValueW(hkey: u64, name: *const u16) -> u32 {
    let mut r = REG.lock().unwrap();
    let (hive, path, access) = match resolve(&mut r, hkey) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if access & KEY_SET_VALUE == 0 {
        return ERROR_ACCESS_DENIED;
    }
    // SAFETY: the caller's string.
    let name = unsafe { ws(name) }.to_lowercase();
    let d = &mut r.hives[hive as usize];
    let key = d.keys.get_mut(&path.to_lowercase()).expect("resolved key exists");
    let Some(old) = key.values.remove(&name) else { return ERROR_FILE_NOT_FOUND };
    if key.volatile {
        changed(&mut r, hive, &path, REG_NOTIFY_CHANGE_LAST_SET);
        return ERROR_SUCCESS;
    }
    match save(hive, d) {
        Ok(()) => {
            changed(&mut r, hive, &path, REG_NOTIFY_CHANGE_LAST_SET);
            ERROR_SUCCESS
        }
        Err(e) => {
            d.keys.get_mut(&path.to_lowercase()).expect("resolved key exists").values.insert(name, old);
            e
        }
    }
}

/// RegDeleteKeyExW: deletes a key in the requested registry view.
extern "win64" fn RegDeleteKeyExW(hkey: u64, sub: *const u16, sam: u32, reserved: u32) -> u32 {
    if reserved != 0 {
        return ERROR_INVALID_PARAMETER;
    }
    delete_key_view(hkey, sub, sam)
}

/// Deletes a key without subkeys, as Windows does.
extern "win64" fn RegDeleteKeyW(hkey: u64, sub: *const u16) -> u32 {
    delete_key_view(hkey, sub, 0)
}

fn delete_physical(hive: Hive, path: &str) -> u32 {
    let mut r = REG.lock().unwrap();
    let lower = path.to_lowercase();
    let d = &mut r.hives[hive as usize];
    if !d.keys.contains_key(&lower) {
        return ERROR_FILE_NOT_FOUND;
    }
    let child = format!("{lower}\\");
    if d.keys.keys().any(|k| k.starts_with(&child)) {
        return ERROR_ACCESS_DENIED;
    }
    let old = d.keys.remove(&lower).expect("checked");
    if old.volatile {
        changed(&mut r, hive, path, REG_NOTIFY_CHANGE_NAME);
        return ERROR_SUCCESS;
    }
    match save(hive, d) {
        Ok(()) => {
            changed(&mut r, hive, path, REG_NOTIFY_CHANGE_NAME);
            ERROR_SUCCESS
        }
        Err(e) => {
            d.keys.insert(lower, old);
            e
        }
    }
}

fn delete_key_view(hkey: u64, sub: *const u16, sam: u32) -> u32 {
    let mut r = REG.lock().unwrap();
    // SAFETY: the caller's string.
    let sub = unsafe { ws(sub) };
    if sub.is_empty() {
        return ERROR_INVALID_PARAMETER;
    }
    let (hive, path, _) = match path_with_view(&mut r, hkey, &sub, sam) {
        Ok(v) => v,
        Err(e) => return e,
    };
    drop(r);
    delete_physical(hive, &path)
}

/// NtClose of a key handle: true if `h` was an open key.
pub(crate) fn close_key(h: u64) -> bool {
    root(h).is_none() && REG.lock().unwrap().handles.remove(&h).is_some()
}

/// NtDeleteKey: deletes the key `h` is open on (it must have no subkeys),
/// through RegDeleteKeyW from the root of its hive.
pub(crate) fn delete_key(h: u64) -> u32 {
    if root(h).is_some() {
        return ERROR_ACCESS_DENIED;
    }
    let (hive, path) = {
        let mut r = REG.lock().unwrap();
        match resolve(&mut r, h) {
            Ok((hive, path, _)) => (hive, path),
            Err(e) => return e,
        }
    };
    if path.is_empty() {
        return ERROR_ACCESS_DENIED;
    }
    delete_physical(hive, &path)
}

const ERROR_NOACCESS: u32 = 998;

/// The direct subkeys of `path` (lower-case), in name order.
fn children<'a>(d: &'a HiveData, path: &str) -> Vec<&'a Key> {
    let lower = path.to_lowercase();
    let prefix = if lower.is_empty() { String::new() } else { format!("{lower}\\") };
    d.keys
        .iter()
        .filter(|(k, _)| !k.is_empty() && k.starts_with(&prefix) && !k[prefix.len()..].contains('\\'))
        .map(|(_, v)| v)
        .collect()
}

fn last_component(name: &str) -> &str {
    name.rsplit('\\').next().unwrap_or(name)
}

/// Copies a name into a WCHAR buffer of `*len` units: on success `*len`
/// is its length without the NUL, else ERROR_MORE_DATA.
fn name_out(s: &str, buf: *mut u16, len: *mut u32) -> u32 {
    if len.is_null() || buf.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let units: Vec<u16> = s.encode_utf16().collect();
    // SAFETY: the caller's in/out length and buffer of that many units.
    unsafe {
        if (*len as usize) <= units.len() {
            *len = units.len() as u32 + 1;
            return ERROR_MORE_DATA;
        }
        core::ptr::copy_nonoverlapping(units.as_ptr(), buf, units.len());
        *buf.add(units.len()) = 0;
        *len = units.len() as u32;
    }
    ERROR_SUCCESS
}

/// Subkeys in name order. Classes and write times are not kept: the class
/// is empty and the time is zero.
#[allow(clippy::too_many_arguments)]
pub(crate) extern "win64" fn RegEnumKeyExW(
    hkey: u64,
    index: u32,
    name: *mut u16,
    name_len: *mut u32,
    reserved: *const u32,
    class: *mut u16,
    class_len: *mut u32,
    written: *mut u64,
) -> u32 {
    if !reserved.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let mut r = REG.lock().unwrap();
    let (hive, path, access) = match resolve(&mut r, hkey) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if access & 0x8 == 0 {
        return ERROR_ACCESS_DENIED; // KEY_ENUMERATE_SUB_KEYS
    }
    let kids = children(&r.hives[hive as usize], &path);
    let Some(k) = kids.get(index as usize) else { return ERROR_NO_MORE_ITEMS };
    let e = name_out(last_component(&k.name), name, name_len);
    if e != ERROR_SUCCESS {
        return e;
    }
    // SAFETY: the caller's optional out pointers.
    unsafe {
        if !class.is_null() && !class_len.is_null() && *class_len > 0 {
            *class = 0;
            *class_len = 0;
        }
        if !written.is_null() {
            *written = 0;
        }
    }
    ERROR_SUCCESS
}

extern "win64" fn RegEnumKeyW(hkey: u64, index: u32, name: *mut u16, mut name_len: u32) -> u32 {
    RegEnumKeyExW(
        hkey,
        index,
        name,
        &mut name_len,
        core::ptr::null(),
        core::ptr::null_mut(),
        core::ptr::null_mut(),
        core::ptr::null_mut(),
    )
}

/// Values in name order (Windows keeps insertion order; neither is
/// documented).
#[allow(clippy::too_many_arguments)]
pub(crate) extern "win64" fn RegEnumValueW(
    hkey: u64,
    index: u32,
    name: *mut u16,
    name_len: *mut u32,
    reserved: *const u32,
    kind: *mut u32,
    data: *mut u8,
    data_len: *mut u32,
) -> u32 {
    if !reserved.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let mut r = REG.lock().unwrap();
    let (hive, path, access) = match resolve(&mut r, hkey) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if access & KEY_QUERY_VALUE == 0 {
        return ERROR_ACCESS_DENIED;
    }
    let key = r.hives[hive as usize].keys.get(&path.to_lowercase()).expect("resolved key exists");
    let Some(v) = key.values.values().nth(index as usize).cloned() else { return ERROR_NO_MORE_ITEMS };
    drop(r);
    let e = name_out(&v.name, name, name_len);
    if e != ERROR_SUCCESS {
        return e;
    }
    if !kind.is_null() {
        // SAFETY: the caller's out pointer.
        unsafe { *kind = v.kind };
    }
    copy_out(&v.data, data, data_len)
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn RegQueryInfoKeyW(
    hkey: u64,
    class: *mut u16,
    class_len: *mut u32,
    reserved: *const u32,
    subkeys: *mut u32,
    max_subkey: *mut u32,
    max_class: *mut u32,
    values: *mut u32,
    max_value_name: *mut u32,
    max_value: *mut u32,
    security: *mut u32,
    written: *mut u64,
) -> u32 {
    if !reserved.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let mut r = REG.lock().unwrap();
    let (hive, path, _) = match resolve(&mut r, hkey) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let d = &r.hives[hive as usize];
    let kids = children(d, &path);
    let key = d.keys.get(&path.to_lowercase()).expect("resolved key exists");
    let put = |p: *mut u32, v: usize| {
        if !p.is_null() {
            // SAFETY: the caller's out pointer.
            unsafe { *p = v as u32 };
        }
    };
    if !class.is_null() && !class_len.is_null() {
        // SAFETY: as above; the class is empty.
        unsafe {
            if *class_len > 0 {
                *class = 0;
            }
        }
    }
    put(class_len, 0);
    put(subkeys, kids.len());
    put(max_subkey, kids.iter().map(|k| last_component(&k.name).encode_utf16().count()).max().unwrap_or(0));
    put(max_class, 0);
    put(values, key.values.len());
    put(max_value_name, key.values.values().map(|v| v.name.encode_utf16().count()).max().unwrap_or(0));
    put(max_value, key.values.values().map(|v| v.data.len()).max().unwrap_or(0));
    put(security, 0);
    if !written.is_null() {
        // SAFETY: the caller's FILETIME.
        unsafe { *written = 0 };
    }
    ERROR_SUCCESS
}

/// Deletes `sub` and everything below it; with no `sub`, the subkeys and
/// values of the key itself (which stays).
pub(crate) extern "win64" fn RegDeleteTreeW(hkey: u64, sub: *const u16) -> u32 {
    let mut r = REG.lock().unwrap();
    // SAFETY: the caller's string.
    let sub = unsafe { ws(sub) };
    let (hive, path, access) = match path_with_view(&mut r, hkey, &sub, 0) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let lower = path.to_lowercase();
    let d = &mut r.hives[hive as usize];
    if !d.keys.contains_key(&lower) {
        return ERROR_FILE_NOT_FOUND;
    }
    if sub.is_empty() && access & KEY_SET_VALUE == 0 {
        return ERROR_ACCESS_DENIED;
    }
    let before = d.keys.clone();
    let prefix = format!("{lower}\\");
    d.keys.retain(|k, _| {
        !(k.starts_with(&prefix) || (!sub.is_empty() && *k == lower) || (lower.is_empty() && !k.is_empty()))
    });
    if sub.is_empty() {
        if let Some(k) = d.keys.get_mut(&lower) {
            k.values.clear();
        }
    }
    if let Err(e) = save(hive, d) {
        d.keys = before;
        return e;
    }
    changed(&mut r, hive, &path, REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET);
    ERROR_SUCCESS
}

/// Opens `sub` of `hkey` for a single value operation.
fn sub_key(hkey: u64, sub: *const u16, sam: u32, create: bool) -> Result<(u64, bool), u32> {
    // SAFETY: the caller's string.
    if unsafe { path::wide_to_string(sub) }.is_none_or(|s| s.is_empty()) {
        return Ok((hkey, false));
    }
    let mut h = 0u64;
    let e = if create {
        RegCreateKeyExW(hkey, sub, 0, core::ptr::null(), 0, sam, 0, &mut h, core::ptr::null_mut())
    } else {
        RegOpenKeyExW(hkey, sub, 0, sam, &mut h)
    };
    if e != ERROR_SUCCESS {
        return Err(e);
    }
    Ok((h, true))
}

extern "win64" fn RegDeleteKeyValueW(hkey: u64, sub: *const u16, name: *const u16) -> u32 {
    let (h, opened) = match sub_key(hkey, sub, KEY_SET_VALUE, false) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let e = RegDeleteValueW(h, name);
    if opened {
        RegCloseKey(h);
    }
    e
}

/// Creates `sub` when it does not exist, as Windows does.
extern "win64" fn RegSetKeyValueW(
    hkey: u64,
    sub: *const u16,
    name: *const u16,
    kind: u32,
    data: *const u8,
    size: u32,
) -> u32 {
    let (h, opened) = match sub_key(hkey, sub, KEY_SET_VALUE, true) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let e = RegSetValueExW(h, name, 0, kind, data, size);
    if opened {
        RegCloseKey(h);
    }
    e
}

/// Renames `sub` (or the key itself) and all its descendants.
extern "win64" fn RegRenameKey(hkey: u64, sub: *const u16, new_name: *const u16) -> u32 {
    let mut r = REG.lock().unwrap();
    // SAFETY: the caller's strings.
    let (sub, new) = unsafe { (ws(sub), ws(new_name)) };
    if new.is_empty() || new.contains('\\') {
        return ERROR_INVALID_PARAMETER;
    }
    let (hive, old_path, _) = match path_with_view(&mut r, hkey, &sub, 0) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if old_path.is_empty() {
        return ERROR_ACCESS_DENIED; // a hive root
    }
    let new_path = match old_path.rsplit_once('\\') {
        Some((parent, _)) => format!("{parent}\\{new}"),
        None => new.clone(),
    };
    let (old_l, new_l) = (old_path.to_lowercase(), new_path.to_lowercase());
    let d = &mut r.hives[hive as usize];
    if !d.keys.contains_key(&old_l) {
        return ERROR_FILE_NOT_FOUND;
    }
    if d.keys.contains_key(&new_l) {
        return ERROR_ACCESS_DENIED;
    }
    let before = d.keys.clone();
    let moved: Vec<(String, Key)> = d
        .keys
        .iter()
        .filter(|(k, _)| **k == old_l || k.starts_with(&format!("{old_l}\\")))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    for (k, mut v) in moved {
        d.keys.remove(&k);
        let rest = &v.name[old_path.len()..];
        v.name = format!("{new_path}{rest}");
        d.keys.insert(v.name.to_lowercase(), v);
    }
    if let Err(e) = save(hive, d) {
        d.keys = before;
        return e;
    }
    // Open handles follow the key.
    for h in r.handles.values_mut().filter(|h| h.hive == hive) {
        let l = h.path.to_lowercase();
        if l == old_l || l.starts_with(&format!("{old_l}\\")) {
            h.path = format!("{new_path}{}", &h.path[old_path.len()..]);
        }
    }
    changed(&mut r, hive, &old_path, REG_NOTIFY_CHANGE_NAME);
    ERROR_SUCCESS
}

/// Removes the key a rolled-back transaction created, if it is still there
/// and has no subkeys (children made later by others are theirs).
pub(crate) fn undo_create(hive: usize, path: &str) {
    let mut r = REG.lock().unwrap();
    let Some(d) = r.hives.get_mut(hive) else { return };
    let lower = path.to_lowercase();
    let child = alloc::format!("{lower}\\");
    if d.keys.keys().any(|k| k.starts_with(&child)) {
        return;
    }
    if d.keys.remove(&lower).is_some() {
        let h = if hive == Hive::Machine as usize { Hive::Machine } else { Hive::User };
        let _ = save(h, &r.hives[hive]);
        changed(&mut r, h, path, REG_NOTIFY_CHANGE_NAME);
    }
}

/// RegCreateKeyTransactedW: RegCreateKeyExW whose new keys the transaction
/// remembers, so that a rollback removes them again. The handle must be an
/// active transaction.
#[allow(clippy::too_many_arguments)]
extern "win64" fn RegCreateKeyTransactedW(
    hkey: u64,
    sub: *const u16,
    reserved: u32,
    class: *const u16,
    options: u32,
    sam: u32,
    attributes: u64,
    out: *mut u64,
    disposition: *mut u32,
    transaction: u64,
    extended: u64,
) -> u32 {
    let tx = match crate::ktm::active(transaction) {
        Ok(t) => t,
        Err(e) => return e,
    };
    if extended != 0 {
        return ERROR_INVALID_PARAMETER;
    }
    // The keys on the path that do not exist yet, outermost first.
    let new_keys: Vec<(usize, String)> = {
        let mut r = REG.lock().unwrap();
        match resolve(&mut r, hkey) {
            Ok((hive, base, _)) => {
                // SAFETY: the caller's string.
                let sub_name = unsafe { ws(sub) };
                let mut missing = Vec::new();
                let mut path = base.clone();
                for part in sub_name.split('\\').filter(|p| !p.is_empty()) {
                    path = match join(&path, part) {
                        Ok(p) => p,
                        Err(_) => break,
                    };
                    if !r.hives[hive as usize].keys.contains_key(&path.to_lowercase()) {
                        missing.push((hive as usize, path.clone()));
                    }
                }
                missing
            }
            Err(_) => Vec::new(),
        }
    };
    let rc = RegCreateKeyExW(hkey, sub, reserved, class, options, sam, attributes, out, disposition);
    if rc == ERROR_SUCCESS {
        for (hive, path) in new_keys {
            tx.record(crate::ktm::Undo::RegistryKey(hive, path));
        }
    }
    rc
}

/// Changes made by this process signal the event (asynchronous form) or
/// end the wait (synchronous form). Changes another process makes to the
/// hive files are not observed.
extern "win64" fn RegNotifyChangeKeyValue(hkey: u64, subtree: i32, filter: u32, event: u64, asynchronous: i32) -> u32 {
    let all =
        REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_ATTRIBUTES | REG_NOTIFY_CHANGE_LAST_SET | REG_NOTIFY_CHANGE_SECURITY;
    if filter & !(all | REG_NOTIFY_THREAD_AGNOSTIC) != 0 || filter & all == 0 || (asynchronous != 0 && event == 0) {
        return ERROR_INVALID_PARAMETER;
    }
    let wait_on = if asynchronous != 0 { event } else { crate::kernel32::new_event(false, false) };
    {
        let mut r = REG.lock().unwrap();
        let (hive, path, _) = match resolve(&mut r, hkey) {
            Ok(v) => v,
            Err(e) => return e,
        };
        r.watches.push(Watch { hive, path: path.to_lowercase(), subtree: subtree != 0, filter, event: wait_on });
    }
    if asynchronous == 0 {
        let _ = crate::objects::wait(&[wait_on], false, u32::MAX);
        crate::objects::close(wait_on);
    }
    ERROR_SUCCESS
}

/// HKEY_CURRENT_USER is resolved on every use and never cached: a thread
/// can only impersonate a token of the process's own user (tokens.rs), so
/// there is no per-user handle to stop caching.
extern "win64" fn RegDisablePredefinedCache() -> u32 {
    ERROR_SUCCESS
}

extern "win64" fn RegDisablePredefinedCacheEx() -> u32 {
    ERROR_SUCCESS
}

pub(crate) extern "win64" fn RegFlushKey(hkey: u64) -> u32 {
    let mut r = REG.lock().unwrap();
    let (hive, path, _) = match resolve(&mut r, hkey) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let lower = path.to_lowercase();
    let Some(key) = r.hives[hive as usize].keys.get(&lower) else { return ERROR_KEY_DELETED };
    if key.volatile {
        return ERROR_SUCCESS;
    }
    match save(hive, &r.hives[hive as usize]) {
        Ok(()) => ERROR_SUCCESS,
        Err(e) => e,
    }
}

/// RegCopyTreeW: copies the values and subkeys of a source key to an open
/// destination key. Synthetic seed values are not copied.
pub(crate) extern "win64" fn RegCopyTreeW(hsrc: u64, sub: *const u16, hdst: u64) -> u32 {
    let mut r = REG.lock().unwrap();
    // SAFETY: the caller's string.
    let (sh, sp, _) = match path_with_view(&mut r, hsrc, &unsafe { ws(sub) }, 0) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let (dh, dp, _) = match resolve(&mut r, hdst) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let src_lower = sp.to_lowercase();
    if !r.hives[sh as usize].keys.contains_key(&src_lower) {
        return ERROR_FILE_NOT_FOUND;
    }
    if src_lower.is_empty() {
        return ERROR_INVALID_PARAMETER;
    }
    let dst_lower = dp.to_lowercase();
    if sh == dh && !dst_lower.is_empty() && (dst_lower == src_lower || dst_lower.starts_with(&format!("{src_lower}\\")))
    {
        return ERROR_ACCESS_DENIED;
    }
    let prefix = format!("{src_lower}\\");
    let copied: Vec<(String, bool, Vec<(String, u32, Vec<u8>)>)> = r.hives[sh as usize]
        .keys
        .iter()
        .filter(|(k, _)| *k == &src_lower || k.starts_with(&prefix))
        .map(|(_k, key)| {
            let components = sp.split('\\').count();
            let tail_parts: Vec<&str> = key.name.split('\\').skip(components).collect();
            let tail_owned = if tail_parts.is_empty() { String::new() } else { format!("\\{}", tail_parts.join("\\")) };
            let tail = tail_owned.as_str();
            let dest_name =
                if dp.is_empty() { String::from(tail.trim_start_matches('\\')) } else { format!("{dp}{tail}") };
            let values =
                key.values.values().filter(|v| !v.volatile).map(|v| (v.name.clone(), v.kind, v.data.clone())).collect();
            (dest_name, key.volatile, values)
        })
        .collect();
    let before = r.hives[dh as usize].keys.clone();
    let mut any = false;
    for (dest_name, src_volatile, values) in copied {
        if dest_name.is_empty() {
            if let Some(dest) = r.hives[dh as usize].keys.get_mut("") {
                for (name, kind, data) in values {
                    dest.values.insert(name.to_lowercase(), Value { name, kind, data, volatile: false });
                    any = true;
                }
            }
            continue;
        }
        let dest_lower = dest_name.to_lowercase();
        if !r.hives[dh as usize].keys.contains_key(&dest_lower) {
            // Create missing ancestors, preserving source spelling.
            let mut path = String::new();
            for part in dest_name.split('\\').filter(|p| !p.is_empty()) {
                path = if path.is_empty() { String::from(part) } else { format!("{path}\\{part}") };
                let lower = path.to_lowercase();
                let parent_volatile = if let Some((parent, _)) = lower.rsplit_once('\\') {
                    r.hives[dh as usize].keys.get(parent).is_some_and(|k| k.volatile)
                } else {
                    false
                };
                let volatile = src_volatile || parent_volatile;
                r.hives[dh as usize].keys.entry(lower).or_insert_with(|| Key {
                    name: path.clone(),
                    volatile,
                    seeded: false,
                    values: BTreeMap::new(),
                });
            }
        }
        if let Some(dest) = r.hives[dh as usize].keys.get_mut(&dest_lower) {
            for (name, kind, data) in values {
                dest.values.insert(name.to_lowercase(), Value { name, kind, data, volatile: false });
            }
            any = true;
        }
    }
    if any {
        if let Err(e) = save(dh, &r.hives[dh as usize]) {
            r.hives[dh as usize].keys = before;
            return e;
        }
    }
    if any {
        changed(&mut r, dh, &dp, REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET);
    }
    ERROR_SUCCESS
}

extern "win64" fn RegOpenCurrentUser(sam: u32, out: *mut u64) -> u32 {
    if out.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    if let Err(e) = view_is_32(sam) {
        return e;
    }
    // SAFETY: the caller's out pointer.
    unsafe { *out = 0xFFFF_FFFF_0000_0000 | HKEY_CURRENT_USER };
    ERROR_SUCCESS
}

/// Scoped registry reflection does not exist here: every key is shared, so
/// disabling or enabling reflection succeeds and query reports enabled.
extern "win64" fn RegDisableReflectionKey(hkey: u64) -> u32 {
    let mut r = REG.lock().unwrap();
    match resolve(&mut r, hkey) {
        Ok(_) => ERROR_SUCCESS,
        Err(e) => e,
    }
}

extern "win64" fn RegEnableReflectionKey(hkey: u64) -> u32 {
    RegDisableReflectionKey(hkey)
}

extern "win64" fn RegQueryReflectionKey(hkey: u64, disabled: *mut i32) -> u32 {
    if disabled.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let mut r = REG.lock().unwrap();
    if let Err(e) = resolve(&mut r, hkey) {
        return e;
    }
    // SAFETY: the caller's out pointer.
    unsafe { *disabled = 0 };
    ERROR_SUCCESS
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn RegOpenKeyTransactedW(
    hkey: u64,
    sub: *const u16,
    options: u32,
    sam: u32,
    out: *mut u64,
    transaction: u64,
    extended: u64,
) -> u32 {
    if extended != 0 {
        return ERROR_INVALID_PARAMETER;
    }
    if let Err(e) = crate::ktm::active(transaction) {
        return e;
    }
    RegOpenKeyExW(hkey, sub, options, sam, out)
}

extern "win64" fn RegDeleteKeyTransactedW(
    hkey: u64,
    sub: *const u16,
    sam: u32,
    reserved: u32,
    transaction: u64,
    extended: u64,
) -> u32 {
    if reserved != 0 || extended != 0 {
        return ERROR_INVALID_PARAMETER;
    }
    if let Err(e) = crate::ktm::active(transaction) {
        return e;
    }
    RegDeleteKeyExW(hkey, sub, sam, 0)
}

const REG_SZ_A: u32 = 1;
const REG_EXPAND_SZ_A: u32 = 2;
const REG_MULTI_SZ_A: u32 = 7;

fn aw(p: *const u8) -> Option<Vec<u16>> {
    // SAFETY: NULL or a NUL-terminated ANSI string.
    unsafe { path::ansi_to_string(p) }.map(|s| s.encode_utf16().chain(core::iter::once(0)).collect())
}

extern "win64" fn RegDeleteKeyA(hkey: u64, sub: *const u8) -> u32 {
    match aw(sub) {
        Some(w) => delete_key_view(hkey, w.as_ptr(), 0),
        None => fail_error(ERROR_INVALID_PARAMETER),
    }
}

extern "win64" fn RegDeleteKeyExA(hkey: u64, sub: *const u8, sam: u32, reserved: u32) -> u32 {
    if reserved != 0 {
        return ERROR_INVALID_PARAMETER;
    }
    match aw(sub) {
        Some(w) => delete_key_view(hkey, w.as_ptr(), sam),
        None => ERROR_INVALID_PARAMETER,
    }
}

fn fail_error(e: u32) -> u32 {
    e
}

extern "win64" fn RegDeleteKeyValueA(hkey: u64, sub: *const u8, name: *const u8) -> u32 {
    let (Some(s), Some(n)) = (aw(sub), aw(name)) else { return ERROR_INVALID_PARAMETER };
    RegDeleteKeyValueW(hkey, s.as_ptr(), n.as_ptr())
}

extern "win64" fn RegSetKeyValueA(
    hkey: u64,
    sub: *const u8,
    name: *const u8,
    kind: u32,
    data: *const u8,
    size: u32,
) -> u32 {
    let (Some(s), Some(n)) = (aw(sub), aw(name)) else { return ERROR_INVALID_PARAMETER };
    if matches!(kind, REG_SZ_A | REG_EXPAND_SZ_A | REG_MULTI_SZ_A) && !data.is_null() {
        // SAFETY: the caller's size bytes.
        let bytes = unsafe { core::slice::from_raw_parts(data, size as usize) };
        let units: Vec<u16> = String::from_utf8_lossy(bytes).encode_utf16().collect();
        return RegSetKeyValueW(
            hkey,
            s.as_ptr(),
            n.as_ptr(),
            kind,
            units.as_ptr() as *const u8,
            units.len() as u32 * 2,
        );
    }
    RegSetKeyValueW(hkey, s.as_ptr(), n.as_ptr(), kind, data, size)
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn RegQueryInfoKeyA(
    hkey: u64,
    class: *mut u8,
    class_len: *mut u32,
    reserved: *const u32,
    subkeys: *mut u32,
    max_subkey: *mut u32,
    max_class: *mut u32,
    values: *mut u32,
    max_value_name: *mut u32,
    max_value: *mut u32,
    security: *mut u32,
    written: *mut u64,
) -> u32 {
    let e = RegQueryInfoKeyW(
        hkey,
        core::ptr::null_mut(),
        class_len,
        reserved,
        subkeys,
        max_subkey,
        max_class,
        values,
        max_value_name,
        max_value,
        security,
        written,
    );
    if e == ERROR_SUCCESS && !class.is_null() && !class_len.is_null() {
        // SAFETY: the caller's class buffer of class_len bytes.
        unsafe {
            if *class_len > 0 {
                *class = 0;
            }
        }
    }
    e
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn RegGetValueA(
    hkey: u64,
    sub: *const u8,
    name: *const u8,
    flags: u32,
    kind: *mut u32,
    buf: *mut u8,
    size: *mut u32,
) -> u32 {
    let (s, n) = match (aw(sub), aw(name)) {
        (Some(s), Some(n)) => (s, n),
        _ => return ERROR_INVALID_PARAMETER,
    };
    let (sp, np) = (if sub.is_null() { core::ptr::null() } else { s.as_ptr() }, n.as_ptr());
    let mut k = 0u32;
    let mut need = 0u32;
    let e = RegGetValueW(hkey, sp, np, flags, &mut k, core::ptr::null_mut(), &mut need);
    if e != ERROR_SUCCESS && e != ERROR_MORE_DATA {
        return e;
    }
    let mut data = alloc::vec![0u8; need as usize];
    let mut got = need;
    let e = RegGetValueW(
        hkey,
        sp,
        np,
        flags,
        &mut k,
        if need == 0 { core::ptr::null_mut() } else { data.as_mut_ptr() },
        &mut got,
    );
    if e != ERROR_SUCCESS {
        return e;
    }
    data.truncate(got as usize);
    if matches!(k, REG_SZ_A | REG_EXPAND_SZ_A | REG_MULTI_SZ_A) {
        let units: Vec<u16> = data.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        let text = String::from_utf16_lossy(&units);
        data = if k == REG_MULTI_SZ_A {
            let mut out: Vec<u8> = text
                .split('\0')
                .filter(|x| !x.is_empty())
                .flat_map(|part| part.bytes().chain(core::iter::once(0)))
                .collect();
            out.push(0);
            out
        } else {
            text.trim_end_matches('\0').bytes().chain(core::iter::once(0)).collect()
        };
    }
    if !kind.is_null() {
        // SAFETY: the caller's out pointer.
        unsafe { *kind = k };
    }
    if size.is_null() {
        return if buf.is_null() { ERROR_SUCCESS } else { ERROR_INVALID_PARAMETER };
    }
    // SAFETY: the caller's size and buffer of that size.
    unsafe {
        let cap = *size as usize;
        *size = data.len() as u32;
        if buf.is_null() {
            return ERROR_SUCCESS;
        }
        if cap < data.len() {
            if flags & RRF_ZEROONFAILURE != 0 {
                core::ptr::write_bytes(buf, 0, cap);
            }
            return ERROR_MORE_DATA;
        }
        core::ptr::copy_nonoverlapping(data.as_ptr(), buf, data.len());
    }
    ERROR_SUCCESS
}

extern "win64" fn RegOpenKeyW(hkey: u64, sub: *const u16, out: *mut u64) -> u32 {
    RegOpenKeyExW(hkey, sub, 0, 0x000f_003f, out)
}

extern "win64" fn RegCreateKeyW(hkey: u64, sub: *const u16, out: *mut u64) -> u32 {
    RegCreateKeyExW(hkey, sub, 0, core::ptr::null(), 0, 0x000f_003f, 0, out, core::ptr::null_mut())
}

extern "win64" fn RegDeleteValueA(hkey: u64, name: *const u8) -> u32 {
    match aw(name) {
        Some(w) => RegDeleteValueW(hkey, w.as_ptr()),
        None => ERROR_INVALID_PARAMETER,
    }
}

extern "win64" fn RegDeleteTreeA(hkey: u64, sub: *const u8) -> u32 {
    match aw(sub) {
        Some(w) => RegDeleteTreeW(hkey, w.as_ptr()),
        None => ERROR_INVALID_PARAMETER,
    }
}

extern "win64" fn RegCopyTreeA(hsrc: u64, sub: *const u8, hdst: u64) -> u32 {
    match aw(sub) {
        Some(w) => RegCopyTreeW(hsrc, w.as_ptr(), hdst),
        None => ERROR_INVALID_PARAMETER,
    }
}

extern "win64" fn RegCreateKeyA(hkey: u64, sub: *const u8, out: *mut u64) -> u32 {
    match aw(sub) {
        Some(w) => RegCreateKeyW(hkey, w.as_ptr(), out),
        None => ERROR_INVALID_PARAMETER,
    }
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn RegEnumKeyExA(
    hkey: u64,
    index: u32,
    name: *mut u8,
    name_len: *mut u32,
    reserved: *const u32,
    class: *mut u8,
    class_len: *mut u32,
    written: *mut u64,
) -> u32 {
    if !reserved.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    if name_len.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let mut cap = 1024usize;
    loop {
        let mut wbuf = alloc::vec![0u16; cap];
        let mut wlen = cap as u32;
        let mut wclass = alloc::vec![0u16; 256];
        let mut wclass_len = 256u32;
        let e = RegEnumKeyExW(
            hkey,
            index,
            wbuf.as_mut_ptr(),
            &mut wlen,
            reserved,
            if class.is_null() { core::ptr::null_mut() } else { wclass.as_mut_ptr() },
            if class.is_null() || class_len.is_null() { core::ptr::null_mut() } else { &mut wclass_len as *mut u32 },
            written,
        );
        if e == ERROR_MORE_DATA && wlen as usize > cap {
            cap = wlen as usize + 1;
            continue;
        }
        if e != ERROR_SUCCESS {
            return e;
        }
        let text = String::from_utf16_lossy(&wbuf[..wlen as usize]);
        let bytes = text.as_bytes();
        let cap_a = unsafe { *name_len } as usize;
        if name.is_null() || cap_a <= bytes.len() {
            unsafe { *name_len = bytes.len() as u32 + 1 };
            return ERROR_MORE_DATA;
        }
        // SAFETY: caller's buffer holds cap_a bytes, checked above.
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), name, bytes.len());
            *name.add(bytes.len()) = 0;
            *name_len = bytes.len() as u32;
            if !class.is_null() && !class_len.is_null() && *class_len > 0 {
                *class = 0;
                *class_len = 0;
            }
        }
        return ERROR_SUCCESS;
    }
}

extern "win64" fn RegEnumKeyA(hkey: u64, index: u32, name: *mut u8, name_len: u32) -> u32 {
    let mut len = name_len;
    RegEnumKeyExA(
        hkey,
        index,
        name,
        &mut len,
        core::ptr::null(),
        core::ptr::null_mut(),
        core::ptr::null_mut(),
        core::ptr::null_mut(),
    )
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn RegEnumValueA(
    hkey: u64,
    index: u32,
    name: *mut u8,
    name_len: *mut u32,
    reserved: *const u32,
    kind: *mut u32,
    data: *mut u8,
    data_len: *mut u32,
) -> u32 {
    if !reserved.is_null() || name_len.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    if !data.is_null() && data_len.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let mut cap = 1024usize;
    loop {
        let mut wname = alloc::vec![0u16; cap];
        let mut wname_len = cap as u32;
        let mut wkind = 0u32;
        let mut need = 0u32;
        let e = RegEnumValueW(
            hkey,
            index,
            wname.as_mut_ptr(),
            &mut wname_len,
            reserved,
            &mut wkind,
            core::ptr::null_mut(),
            &mut need,
        );
        if e == ERROR_MORE_DATA && wname_len as usize > cap {
            cap = wname_len as usize + 1;
            continue;
        }
        if e != ERROR_SUCCESS {
            return e;
        }
        let mut wdata = alloc::vec![0u8; need as usize];
        wname_len = cap as u32;
        let e = RegEnumValueW(
            hkey,
            index,
            wname.as_mut_ptr(),
            &mut wname_len,
            reserved,
            &mut wkind,
            if need == 0 { core::ptr::null_mut() } else { wdata.as_mut_ptr() },
            &mut need,
        );
        if e != ERROR_SUCCESS {
            return e;
        }
        if !kind.is_null() {
            // SAFETY: caller's out pointer.
            unsafe { *kind = wkind };
        }
        let name_text = String::from_utf16_lossy(&wname[..wname_len as usize]);
        let name_bytes = name_text.as_bytes();
        let out_data = if matches!(wkind, REG_SZ_A | REG_EXPAND_SZ_A | REG_MULTI_SZ_A) && !wdata.is_empty() {
            let units: Vec<u16> = wdata.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
            let text = String::from_utf16_lossy(&units);
            if wkind == REG_MULTI_SZ_A {
                let mut out: Vec<u8> = text
                    .split('\0')
                    .filter(|x| !x.is_empty())
                    .flat_map(|part| part.bytes().chain(core::iter::once(0)))
                    .collect();
                out.push(0);
                out
            } else {
                text.trim_end_matches('\0').bytes().chain(core::iter::once(0)).collect()
            }
        } else {
            wdata
        };
        let cap_name = unsafe { *name_len } as usize;
        if name.is_null() || cap_name <= name_bytes.len() {
            // SAFETY: caller's in/out lengths.
            unsafe {
                *name_len = name_bytes.len() as u32 + 1;
                if !data_len.is_null() {
                    *data_len = out_data.len() as u32;
                }
            }
            return ERROR_MORE_DATA;
        }
        if data_len.is_null() {
            // SAFETY: caller's name buffer of cap_name bytes.
            unsafe {
                core::ptr::copy_nonoverlapping(name_bytes.as_ptr(), name, name_bytes.len());
                *name.add(name_bytes.len()) = 0;
                *name_len = name_bytes.len() as u32;
            }
            return ERROR_SUCCESS;
        }
        let cap_data = unsafe { *data_len } as usize;
        // SAFETY: caller's output lengths and name buffer.
        unsafe {
            *name_len = name_bytes.len() as u32;
            *data_len = out_data.len() as u32;
            core::ptr::copy_nonoverlapping(name_bytes.as_ptr(), name, name_bytes.len());
            *name.add(name_bytes.len()) = 0;
        }
        if data.is_null() {
            return ERROR_SUCCESS;
        }
        if cap_data < out_data.len() {
            return ERROR_MORE_DATA;
        }
        // SAFETY: caller's data buffer of cap_data bytes.
        unsafe { core::ptr::copy_nonoverlapping(out_data.as_ptr(), data, out_data.len()) };
        return ERROR_SUCCESS;
    }
}

pub fn exports() -> Vec<(&'static str, u64)> {
    export_table![
        RegOpenKeyW,
        RegCreateKeyW,
        RegCreateKeyA,
        RegOpenKeyExW,
        RegCreateKeyExW,
        RegCloseKey,
        RegQueryValueExW,
        RegGetValueW,
        RegSetValueExW,
        RegDeleteValueW,
        RegDeleteValueA,
        RegDeleteKeyExW,
        RegDeleteKeyW,
        RegDisablePredefinedCache,
        RegDisablePredefinedCacheEx,
        RegEnumKeyExW,
        RegEnumKeyExA,
        RegEnumKeyA,
        RegEnumKeyW,
        RegEnumValueW,
        RegEnumValueA,
        RegQueryInfoKeyW,
        RegDeleteTreeW,
        RegDeleteTreeA,
        RegDeleteKeyValueW,
        RegSetKeyValueW,
        RegRenameKey,
        RegCreateKeyTransactedW,
        RegNotifyChangeKeyValue,
        RegFlushKey,
        RegCopyTreeW,
        RegCopyTreeA,
        RegOpenCurrentUser,
        RegDisableReflectionKey,
        RegEnableReflectionKey,
        RegQueryReflectionKey,
        RegOpenKeyTransactedW,
        RegDeleteKeyTransactedW,
        RegDeleteKeyA,
        RegDeleteKeyExA,
        RegDeleteKeyValueA,
        RegSetKeyValueA,
        RegQueryInfoKeyA,
        RegGetValueA,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wow64_path_redirect() {
        assert_eq!(redirect_path(String::from("Software\\Foo"), true), "Software\\Wow6432Node\\Foo");
        assert_eq!(redirect_path(String::from("SOFTWARE"), true), "Software\\Wow6432Node");
        assert_eq!(redirect_path(String::from("Software\\Foo"), false), "Software\\Foo");
        assert_eq!(redirect_path(String::from("Software\\Wow6432Node\\Foo"), true), "Software\\Wow6432Node\\Foo");
        assert_eq!(redirect_path(String::from("System\\Foo"), true), "System\\Foo");
    }
}
