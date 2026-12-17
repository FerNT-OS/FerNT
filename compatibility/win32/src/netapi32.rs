//! netapi32.dll: what a stand-alone workstation answers about its domain
//! membership and local users. FerNT machines join no domain and no Azure AD
//! tenant: they are in the workgroup "WORKGROUP". Users are the local
//! accounts of /etc/passwd (accounts.rs), uid 0 being the administrator.
//! Only the local machine is answered; a named server is not reachable.
#![allow(non_snake_case)]
use crate::{error::*, path};
use alloc::{string::String, vec::Vec};

const NERR_SUCCESS: u32 = 0;
const NERR_USER_NOT_FOUND: u32 = 2221;
const ERROR_INVALID_LEVEL: u32 = 124;
const ERROR_MORE_DATA: u32 = 234;
const ERROR_BAD_NETPATH: u32 = 53;
const MAX_PREFERRED_LENGTH: u32 = u32::MAX;
const FILTER_NORMAL_ACCOUNT: u32 = 2;
const STYPE_DISKTREE: u32 = 0;
const STYPE_SPECIAL: u32 = 0x8000_0000;
const SHI_USES_UNLIMITED: u32 = u32::MAX;

const WORKGROUP: &str = "WORKGROUP";
/// NETSETUP_JOIN_STATUS: NetSetupWorkgroupName.
const NET_SETUP_WORKGROUP_NAME: u32 = 2;

/// Whether `server` names this machine: NULL, empty, or its own name
/// (with or without the leading backslashes).
///
/// # Safety
/// `server` is NULL or a NUL-terminated string.
unsafe fn local(server: *const u16) -> bool {
    // SAFETY: the caller's contract.
    match unsafe { path::wide_to_string(server) } {
        None => true,
        Some(s) => {
            let s = s.trim_start_matches('\\');
            s.is_empty() || s.eq_ignore_ascii_case(&crate::accounts::computer_name())
        }
    }
}

/// A buffer NetApiBufferFree releases: `fixed` bytes of structure followed
/// by the strings, whose addresses are returned in order (0 for None).
fn buffer(fixed: usize, strings: &[Option<&str>]) -> Option<(u64, Vec<u64>)> {
    let wide: Vec<Option<Vec<u16>>> =
        strings.iter().map(|s| s.map(|s| s.encode_utf16().chain([0]).collect())).collect();
    let total = fixed + wide.iter().flatten().map(|w| w.len() * 2).sum::<usize>();
    let base = crate::kernel32::heap_alloc(total.max(8), true)?;
    let mut at = base + fixed as u64;
    let mut addrs = Vec::new();
    for w in &wide {
        match w {
            Some(w) => {
                // SAFETY: inside the fresh block of `total` bytes.
                unsafe { core::ptr::copy_nonoverlapping(w.as_ptr(), at as *mut u16, w.len()) };
                addrs.push(at);
                at += w.len() as u64 * 2;
            }
            None => addrs.push(0),
        }
    }
    Some((base, addrs))
}

/// A contiguous table of `fixed`-byte records followed by the strings of
/// every record. Returns the allocation and, per record, the addresses of
/// its strings (0 for None).
fn table(fixed: usize, rows: &[Vec<Option<&str>>]) -> Option<(u64, Vec<Vec<u64>>)> {
    let wide: Vec<Vec<Option<Vec<u16>>>> =
        rows.iter().map(|row| row.iter().map(|s| s.map(|s| s.encode_utf16().chain([0]).collect())).collect()).collect();
    let fixed_total = fixed.checked_mul(rows.len())?;
    let strings_total: usize = wide.iter().flatten().flatten().map(|w| w.len() * 2).sum();
    let base = crate::kernel32::heap_alloc((fixed_total + strings_total).max(8), true)?;
    let mut at = base + fixed_total as u64;
    let mut ptrs = Vec::with_capacity(rows.len());
    for row in &wide {
        let mut row_ptrs = Vec::with_capacity(row.len());
        for w in row {
            match w {
                Some(w) => {
                    // SAFETY: inside the fresh block of fixed_total + strings_total bytes.
                    unsafe { core::ptr::copy_nonoverlapping(w.as_ptr(), at as *mut u16, w.len()) };
                    row_ptrs.push(at);
                    at += w.len() as u64 * 2;
                }
                None => row_ptrs.push(0),
            }
        }
        ptrs.push(row_ptrs);
    }
    Some((base, ptrs))
}

fn put<T>(p: u64, v: T) {
    // SAFETY: inside a block made by `buffer` or `table` for this structure.
    unsafe { core::ptr::write_unaligned(p as *mut T, v) };
}

extern "win64" fn NetApiBufferFree(p: u64) -> u32 {
    if p != 0 {
        crate::kernel32::heap_free(p);
    }
    NERR_SUCCESS
}

/// The workgroup the machine is in.
extern "win64" fn NetGetJoinInformation(server: *const u16, name: *mut u64, status: *mut u32) -> u32 {
    if name.is_null() || status.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    // SAFETY: NULL or a NUL-terminated name.
    if !unsafe { local(server) } {
        return ERROR_BAD_NETPATH;
    }
    let Some((base, _)) = buffer(0, &[Some(WORKGROUP)]) else { return ERROR_NOT_ENOUGH_MEMORY };
    // SAFETY: the caller's out values.
    unsafe {
        *name = base;
        *status = NET_SETUP_WORKGROUP_NAME;
    }
    NERR_SUCCESS
}

/// Not joined to Azure AD: S_OK with no information.
extern "win64" fn NetGetAadJoinInformation(_tenant: *const u16, info: *mut u64) -> u32 {
    if info.is_null() {
        return 0x8007_0057; // E_INVALIDARG
    }
    // SAFETY: the caller's out pointer.
    unsafe { *info = 0 };
    0
}

extern "win64" fn NetFreeAadJoinInformation(info: u64) {
    if info != 0 {
        crate::kernel32::heap_free(info);
    }
}

const DS_ROLE_PRIMARY_DOMAIN_INFO_BASIC: u32 = 1;
const DS_ROLE_UPGRADE_STATUS: u32 = 2;
const DS_ROLE_OPERATION_STATE: u32 = 3;

/// A stand-alone workstation (DsRole_RoleStandaloneWorkstation) in the
/// workgroup, never upgrading, with no role operation running.
extern "win64" fn DsRoleGetPrimaryDomainInformation(server: *const u16, level: u32, out: *mut u64) -> u32 {
    if out.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    // SAFETY: NULL or a NUL-terminated name.
    if !unsafe { local(server) } {
        return ERROR_BAD_NETPATH;
    }
    let block = match level {
        // MachineRole, Flags, DomainNameFlat, DomainNameDns,
        // DomainForestName, DomainGuid.
        DS_ROLE_PRIMARY_DOMAIN_INFO_BASIC => buffer(48, &[Some(WORKGROUP)]).map(|(base, s)| {
            put(base + 8, s[0]);
            base
        }),
        // OperationState, PreviousServerState: both 0.
        DS_ROLE_UPGRADE_STATUS => buffer(8, &[]).map(|(base, _)| base),
        // DsRoleOperationIdle.
        DS_ROLE_OPERATION_STATE => buffer(4, &[]).map(|(base, _)| base),
        _ => return ERROR_INVALID_PARAMETER,
    };
    let Some(base) = block else { return ERROR_NOT_ENOUGH_MEMORY };
    // SAFETY: the caller's out pointer.
    unsafe { *out = base };
    NERR_SUCCESS
}

extern "win64" fn DsRoleFreeMemory(p: u64) {
    if p != 0 {
        crate::kernel32::heap_free(p);
    }
}

const USER_PRIV_USER: u32 = 1;
const USER_PRIV_ADMIN: u32 = 2;
/// UF_SCRIPT | UF_NORMAL_ACCOUNT | UF_DONT_EXPIRE_PASSWD.
const USER_FLAGS: u32 = 0x0001 | 0x0200 | 0x1_0000;

/// NetUserGetInfo levels 0 (name), 1 (name, privilege, flags), 10 (name,
/// comments, full name) and 20 (name, full name, comment, flags, RID) for
/// a local account.
extern "win64" fn NetUserGetInfo(server: *const u16, user: *const u16, level: u32, out: *mut u64) -> u32 {
    if out.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    // SAFETY: NULL or NUL-terminated strings.
    if !unsafe { local(server) } {
        return ERROR_BAD_NETPATH;
    }
    // SAFETY: as above.
    let Some(name) = (unsafe { path::wide_to_string(user) }) else { return ERROR_INVALID_PARAMETER };
    let me = os_sys::getuid().0;
    let uid = if name.eq_ignore_ascii_case(&crate::accounts::user_name(me)) {
        me
    } else {
        match crate::accounts::local_accounts().into_iter().find(|a| a.name.eq_ignore_ascii_case(&name)) {
            Some(a) => a.uid,
            None => return NERR_USER_NOT_FOUND,
        }
    };
    let privilege = if uid == 0 { USER_PRIV_ADMIN } else { USER_PRIV_USER };
    let block = match level {
        0 => buffer(8, &[Some(&name)]).map(|(b, s)| {
            put(b, s[0]);
            b
        }),
        // name, password, password_age, priv, home_dir, comment, flags,
        // script_path.
        1 => buffer(56, &[Some(&name), Some(""), Some(""), Some("")]).map(|(b, s)| {
            put(b, s[0]);
            put(b + 20, privilege);
            put(b + 24, s[1]);
            put(b + 32, s[2]);
            put(b + 40, USER_FLAGS);
            put(b + 48, s[3]);
            b
        }),
        // name, comment, usr_comment, full_name.
        10 => buffer(32, &[Some(&name), Some(""), Some(""), Some("")]).map(|(b, s)| {
            for (i, a) in s.iter().enumerate() {
                put(b + 8 * i as u64, *a);
            }
            b
        }),
        // name, full_name, comment, flags, user_id.
        20 => buffer(32, &[Some(&name), Some(""), Some("")]).map(|(b, s)| {
            put(b, s[0]);
            put(b + 8, s[1]);
            put(b + 16, s[2]);
            put(b + 24, USER_FLAGS);
            // The last subauthority of the user's SID (S-1-22-1-uid).
            put(b + 28, uid);
            b
        }),
        _ => return ERROR_INVALID_LEVEL,
    };
    let Some(base) = block else { return ERROR_NOT_ENOUGH_MEMORY };
    // SAFETY: the caller's out pointer.
    unsafe { *out = base };
    NERR_SUCCESS
}

/// NetUserEnum levels 0 (name), 1 (name, privilege, flags) and 2 (the
/// full user record) over the local /etc/passwd accounts. The buffer is
/// NetApiBufferFree'd memory, records are contiguous, and a resume handle
/// names the next account index.
extern "win64" fn NetUserEnum(
    server: *const u16,
    level: u32,
    filter: u32,
    bufptr: *mut u64,
    prefmaxlen: u32,
    entriesread: *mut u32,
    totalentries: *mut u32,
    resume_handle: *mut u32,
) -> u32 {
    if bufptr.is_null() || entriesread.is_null() || totalentries.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    // SAFETY: the caller's non-NULL out pointers.
    unsafe {
        *bufptr = 0;
        *entriesread = 0;
        *totalentries = 0;
    }
    // SAFETY: NULL or a NUL-terminated server name.
    if !unsafe { local(server) } {
        return ERROR_BAD_NETPATH;
    }
    if !matches!(level, 0 | 1 | 2) {
        return ERROR_INVALID_LEVEL;
    }
    let start = if resume_handle.is_null() {
        0usize
    } else {
        // SAFETY: the caller's resume handle.
        let h = unsafe { *resume_handle };
        if h == 0 {
            0usize
        } else {
            h as usize
        }
    };
    let mut accounts = crate::accounts::local_accounts();
    if accounts.is_empty() {
        let me = os_sys::getuid().0;
        accounts.push(crate::accounts::Account { name: crate::accounts::user_name(me), uid: me, gid: 0 });
    }
    if start > accounts.len() {
        return ERROR_INVALID_PARAMETER;
    }
    if filter != 0 && filter & FILTER_NORMAL_ACCOUNT == 0 {
        if !resume_handle.is_null() {
            // SAFETY: the caller's resume handle.
            unsafe { *resume_handle = 0 };
        }
        return NERR_SUCCESS;
    }
    let remaining = &accounts[start..];
    if remaining.is_empty() {
        if !resume_handle.is_null() {
            // SAFETY: the caller's resume handle.
            unsafe { *resume_handle = 0 };
        }
        return NERR_SUCCESS;
    }
    let fixed = match level {
        0 => 8usize,
        1 => 56,
        _ => 152,
    };
    let row_cost = |name: &str| -> usize {
        let name_units = name.encode_utf16().count() + 1;
        match level {
            // level 1: name + three empty strings; level 2 adds six more.
            0 => fixed + name_units * 2,
            1 => fixed + (name_units + 3) * 2,
            _ => fixed + (name_units + 9) * 2,
        }
    };
    let mut selected = 0usize;
    let mut used = 0usize;
    for a in remaining {
        let cost = row_cost(&a.name);
        if selected != 0 && prefmaxlen != MAX_PREFERRED_LENGTH && used + cost > prefmaxlen as usize {
            break;
        }
        used += cost;
        selected += 1;
    }
    let chosen = &remaining[..selected];
    let rows: Vec<Vec<Option<&str>>> = chosen
        .iter()
        .map(|a| match level {
            0 => alloc::vec![Some(a.name.as_str())],
            1 => alloc::vec![Some(a.name.as_str()), None, Some(""), Some(""), Some("")],
            _ => alloc::vec![
                Some(a.name.as_str()),
                None,
                Some(""),
                Some(""),
                Some(""),
                Some(""),
                Some(""),
                Some(""),
                Some(""),
                Some(""),
            ],
        })
        .collect();
    let Some((base, ptrs)) = table(fixed, &rows) else { return ERROR_NOT_ENOUGH_MEMORY };
    for (k, a) in chosen.iter().enumerate() {
        let p = base + (k * fixed) as u64;
        let privilege = if a.uid == 0 { USER_PRIV_ADMIN } else { USER_PRIV_USER };
        match level {
            0 => put(p, ptrs[k][0]),
            1 => {
                put(p, ptrs[k][0]);
                put(p + 8, ptrs[k][1]); // password: never returned
                put(p + 16, 0u32);
                put(p + 20, privilege);
                put(p + 24, ptrs[k][2]);
                put(p + 32, ptrs[k][3]);
                put(p + 40, USER_FLAGS);
                put(p + 48, ptrs[k][4]);
            }
            _ => {
                put(p, ptrs[k][0]);
                put(p + 8, ptrs[k][1]);
                put(p + 16, 0u32); // password_age
                put(p + 20, privilege);
                put(p + 24, ptrs[k][2]); // home_dir
                put(p + 32, ptrs[k][3]); // comment
                put(p + 40, USER_FLAGS);
                put(p + 48, ptrs[k][4]); // script_path
                put(p + 56, 0u32); // auth_flags
                put(p + 64, ptrs[k][5]); // full_name
                put(p + 72, ptrs[k][6]); // usr_comment
                put(p + 80, ptrs[k][7]); // parms
                put(p + 88, ptrs[k][8]); // workstations
                put(p + 96, 0u32); // last_logon
                put(p + 100, 0u32); // last_logoff
                put(p + 104, 0xFFFF_FFFFu32); // acct_expires
                put(p + 108, 0xFFFF_FFFFu32); // max_storage
                put(p + 112, 168u32); // units_per_week
                put(p + 120, 0u64); // logon_hours
                put(p + 128, 0u32); // bad_pw_count
                put(p + 132, 0u32); // num_logons
                put(p + 136, ptrs[k][9]); // logon_server
                put(p + 144, 0u32); // country_code
                put(p + 148, 0u32); // code_page
            }
        }
    }
    let more = selected < remaining.len();
    // SAFETY: the caller's non-NULL out pointers.
    unsafe {
        *bufptr = base;
        *entriesread = selected as u32;
        *totalentries = remaining.len() as u32;
        if !resume_handle.is_null() {
            *resume_handle = if more { (start + selected) as u32 } else { 0 };
        }
    }
    if more {
        ERROR_MORE_DATA
    } else {
        NERR_SUCCESS
    }
}

/// NetShareEnum: the read-only administrative shares of the machine's real
/// drives (C$, D$, ...), as SHARE_INFO_0/1/2. The root of each mounted drive
/// is shared with STYPE_SPECIAL; there are no user-defined shares.
extern "win64" fn NetShareEnum(
    server: *const u16,
    level: u32,
    bufptr: *mut u64,
    prefmaxlen: u32,
    entriesread: *mut u32,
    totalentries: *mut u32,
    resume_handle: *mut u32,
) -> u32 {
    if bufptr.is_null() || entriesread.is_null() || totalentries.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    // SAFETY: the caller's non-NULL out pointers.
    unsafe {
        *bufptr = 0;
        *entriesread = 0;
        *totalentries = 0;
    }
    // SAFETY: NULL or a NUL-terminated server name.
    if !unsafe { local(server) } {
        return ERROR_BAD_NETPATH;
    }
    if !matches!(level, 0 | 1 | 2) {
        return ERROR_INVALID_LEVEL;
    }
    let start = if resume_handle.is_null() {
        0usize
    } else {
        // SAFETY: the caller's resume handle.
        let h = unsafe { *resume_handle };
        if h == 0 {
            0usize
        } else {
            h as usize
        }
    };
    let shares: Vec<(String, String)> =
        crate::path::drives().into_iter().map(|(l, _)| (alloc::format!("{l}$"), alloc::format!("{l}:\\"))).collect();
    if start > shares.len() {
        return ERROR_INVALID_PARAMETER;
    }
    let remaining = &shares[start..];
    if remaining.is_empty() {
        if !resume_handle.is_null() {
            // SAFETY: the caller's resume handle.
            unsafe { *resume_handle = 0 };
        }
        return NERR_SUCCESS;
    }
    const REMARK: &str = "Remote Admin";
    let fixed = match level {
        0 => 8usize,
        1 => 24,
        _ => 56,
    };
    let row_cost = |name: &str, path: &str| -> usize {
        let name_units = name.encode_utf16().count() + 1;
        let remark_units = REMARK.encode_utf16().count() + 1;
        let path_units = path.encode_utf16().count() + 1;
        match level {
            0 => fixed + name_units * 2,
            1 => fixed + (name_units + remark_units) * 2,
            _ => fixed + (name_units + remark_units + path_units) * 2,
        }
    };
    let mut selected = 0usize;
    let mut used = 0usize;
    for (name, path) in remaining {
        let cost = row_cost(name, path);
        if selected != 0 && prefmaxlen != MAX_PREFERRED_LENGTH && used + cost > prefmaxlen as usize {
            break;
        }
        used += cost;
        selected += 1;
    }
    let chosen = &remaining[..selected];
    let rows: Vec<Vec<Option<&str>>> = chosen
        .iter()
        .map(|(name, path)| match level {
            0 => alloc::vec![Some(name.as_str())],
            1 => alloc::vec![Some(name.as_str()), Some(REMARK)],
            _ => alloc::vec![Some(name.as_str()), Some(REMARK), Some(path.as_str())],
        })
        .collect();
    let Some((base, ptrs)) = table(fixed, &rows) else { return ERROR_NOT_ENOUGH_MEMORY };
    for k in 0..selected {
        let p = base + (k * fixed) as u64;
        let share_type = STYPE_DISKTREE | STYPE_SPECIAL;
        match level {
            0 => put(p, ptrs[k][0]),
            1 => {
                put(p, ptrs[k][0]);
                put(p + 8, share_type);
                put(p + 16, ptrs[k][1]);
            }
            _ => {
                put(p, ptrs[k][0]);
                put(p + 8, share_type);
                put(p + 16, ptrs[k][1]);
                put(p + 24, 0u32); // permissions
                put(p + 28, SHI_USES_UNLIMITED);
                put(p + 32, 0u32); // current_uses
                put(p + 40, ptrs[k][2]); // path
                put(p + 48, 0u64); // passwd: not set
            }
        }
    }
    let more = selected < remaining.len();
    // SAFETY: the caller's non-NULL out pointers.
    unsafe {
        *bufptr = base;
        *entriesread = selected as u32;
        *totalentries = remaining.len() as u32;
        if !resume_handle.is_null() {
            *resume_handle = if more { (start + selected) as u32 } else { 0 };
        }
    }
    if more {
        ERROR_MORE_DATA
    } else {
        NERR_SUCCESS
    }
}

/// NetWkstaGetInfo levels 100, 101 and 102: a stand-alone workstation
/// ("WORKGROUP") presenting the same Windows version as the rest of FerNT.
extern "win64" fn NetWkstaGetInfo(server: *const u16, level: u32, out: *mut u64) -> u32 {
    if out.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    // SAFETY: the caller's out pointer.
    unsafe { *out = 0 };
    // SAFETY: NULL or a NUL-terminated server name.
    if !unsafe { local(server) } {
        return ERROR_BAD_NETPATH;
    }
    let fixed = match level {
        100 => 32usize,
        101 => 40,
        102 => 48,
        _ => return ERROR_INVALID_LEVEL,
    };
    let host = crate::accounts::computer_name();
    let lanroot = String::from("C:\\");
    let strings: Vec<&str> = if level == 100 {
        alloc::vec![host.as_str(), WORKGROUP]
    } else {
        alloc::vec![host.as_str(), WORKGROUP, lanroot.as_str()]
    };
    let row: Vec<Option<&str>> = strings.into_iter().map(Some).collect();
    let Some((base, ptrs)) = table(fixed, &[row]) else { return ERROR_NOT_ENOUGH_MEMORY };
    put(base, 500u32); // PLATFORM_ID_NT
    put(base + 8, ptrs[0][0]); // computername
    put(base + 16, ptrs[0][1]); // langroup
    put(base + 24, 10u32); // ver_major
    put(base + 28, 0u32); // ver_minor
    if level >= 101 {
        put(base + 32, ptrs[0][2]); // lanroot
    }
    if level == 102 {
        put(base + 40, 1u32); // logged_on_users
    }
    // SAFETY: the caller's out pointer.
    unsafe { *out = base };
    NERR_SUCCESS
}

pub fn exports() -> Vec<(&'static str, u64)> {
    export_table![
        NetApiBufferFree,
        NetGetJoinInformation,
        NetGetAadJoinInformation,
        NetFreeAadJoinInformation,
        DsRoleGetPrimaryDomainInformation,
        DsRoleFreeMemory,
        NetUserGetInfo,
        NetUserEnum,
        NetShareEnum,
        NetWkstaGetInfo
    ]
}
