//! Win64 SID/ACL/security-descriptor data APIs. Tokens are in tokens.rs,
//! object security and access checks in objsec.rs.
#![allow(non_snake_case)]
use crate::{error::*, kernel32::fail};
use alloc::{string::String, sync::Arc, vec::Vec};
use core::ptr::{copy_nonoverlapping, read_unaligned, write_unaligned};

const INVALID_SID: u32 = 1337;
const INVALID_ACL: u32 = 1336;
const BAD_DESCRIPTOR: u32 = 1338;
const REVISION_MISMATCH: u32 = 1306;
const NO_SPACE: u32 = 1344;
const TOKEN_ALL: u32 = 0x000f_01ff;

/// A token handle's view of a token: the identity, this handle's access
/// (per handle, including copies made with DuplicateHandle) and the token
/// itself, shared by every handle to it.
#[derive(Clone)]
pub struct Token {
    pub uid: u32,
    pub gid: u32,
    pub access: u32,
    pub state: Arc<crate::tokens::TokenState>,
}
/// Default attributes are implementable with native credentials. Custom
/// DACLs and inheritable handles require additional kernel/object support;
/// never silently ignore them while reporting successful object creation.
/// SECURITY_ATTRIBUTES' bInheritHandle (false without attributes).
pub fn inherit_flag(p: u64) -> bool {
    if p == 0 {
        return false;
    }
    let at = if crate::wow64::is_active() { 8 } else { 16 };
    // SAFETY: the caller's SECURITY_ATTRIBUTES (12 bytes on 32-bit, 24 on 64-bit).
    unsafe { rd::<i32>(p as *const u8, at) != 0 }
}

/// Like `validate_attributes` for objects whose handles can be inherited
/// (see inherit.rs): bInheritHandle is allowed, a descriptor is not.
pub fn validate_inheritable(p: u64) -> Result<bool, u32> {
    if p == 0 {
        return Ok(false);
    }
    let q = p as *const u8;
    let sd = if crate::wow64::is_active() {
        if unsafe { rd::<u32>(q, 0) } != 12 {
            return Err(ERROR_INVALID_PARAMETER);
        }
        unsafe { rd::<u32>(q, 4) as u64 }
    } else {
        if unsafe { rd::<u32>(q, 0) } != 24 {
            return Err(ERROR_INVALID_PARAMETER);
        }
        unsafe { rd::<u64>(q, 8) }
    };
    if sd != 0 && !grants_everyone(sd) {
        if crate::VERBOSE.load(core::sync::atomic::Ordering::Relaxed) {
            // SAFETY: the caller's descriptor (its first 48 bytes).
            let head = unsafe { core::slice::from_raw_parts(sd as *const u8, 48) };
            os_std::eprintln!("winrun: security descriptor refused: {head:02x?}");
        }
        return Err(ERROR_NOT_SUPPORTED);
    }
    Ok(inherit_flag(p))
}

/// Whether descriptor `sd` gives everyone full access, which is what an
/// object without a descriptor allows here: no owner, group or SACL, and
/// a NULL or absent DACL, or a DACL of only access-allowed ACEs for
/// Everyone (S-1-1-0) with GENERIC_ALL or all standard and specific
/// rights. Programs that share an event between processes pass such a
/// descriptor; anything that restricts access is still refused.
fn grants_everyone(sd: u64) -> bool {
    const SE_DACL_PRESENT: u16 = 0x0004;
    const SE_SACL_PRESENT: u16 = 0x0010;
    const SE_SELF_RELATIVE: u16 = 0x8000;
    let p = sd as *const u8;
    // SAFETY: the caller's SECURITY_DESCRIPTOR (absolute or self-relative).
    unsafe {
        let control: u16 = rd(p, 2);
        let narrow = crate::wow64::is_active();
        // (owner, group, sacl, dacl) as addresses (0: none).
        let field = |i: usize| -> u64 {
            if control & SE_SELF_RELATIVE != 0 {
                match rd::<u32>(p, 4 + 4 * i) {
                    0 => 0,
                    off => sd + off as u64,
                }
            } else if narrow {
                rd::<u32>(p, 4 + 4 * i) as u64
            } else {
                rd::<u64>(p, 8 + 8 * i)
            }
        };
        if field(0) != 0 || field(1) != 0 || (control & SE_SACL_PRESENT != 0 && field(2) != 0) {
            return false;
        }
        let dacl = field(3);
        if control & SE_DACL_PRESENT == 0 || dacl == 0 {
            return true;
        }
        // ACL: revision, sbz, size u16, count u16 at 4; ACEs follow.
        let count: u16 = rd(dacl as *const u8, 4);
        let mut ace = dacl + 8;
        for _ in 0..count {
            let (kind, size, mask): (u8, u16, u32) =
                (rd(ace as *const u8, 0), rd(ace as *const u8, 2), rd(ace as *const u8, 4));
            // ACCESS_ALLOWED_ACE with SID S-1-1-0: 1 sub-authority, authority 1, value 0.
            let sid = ace as *const u8;
            let everyone = rd::<u8>(sid, 9) == 1
                && (0..6).all(|i| rd::<u8>(sid, 10 + i) == if i == 5 { 1 } else { 0 })
                && rd::<u32>(sid, 16) == 0;
            let full = mask & 0x1000_0000 != 0 || mask & 0x001F_0000 == 0x001F_0000;
            if kind != 0 || !everyone || !full || size < 20 {
                return false;
            }
            ace += size as u64;
        }
        count > 0
    }
}

pub fn validate_attributes(p: u64) -> Result<(), u32> {
    if validate_inheritable(p)? {
        return Err(ERROR_NOT_SUPPORTED);
    }
    Ok(())
}
pub fn token_access(access: u32) -> Result<u32, u32> {
    let mut mapped = access & 0x0fff_ffff;
    for (generic, rights) in
        [(0x8000_0000, 0x20008), (0x4000_0000, 0x200e0), (0x2000_0000, 0x20000), (0x1000_0000, TOKEN_ALL)]
    {
        if access & generic != 0 {
            mapped |= rights;
        }
    }
    if mapped & 0x0200_0000 != 0 {
        mapped = (mapped & !0x0200_0000) | TOKEN_ALL;
    }
    if mapped & !TOKEN_ALL != 0 {
        return Err(ERROR_ACCESS_DENIED);
    }
    Ok(mapped)
}
pub(crate) unsafe fn rd<T: Copy>(p: *const u8, at: usize) -> T {
    unsafe { read_unaligned(p.add(at).cast()) }
}
pub(crate) unsafe fn wr<T>(p: *mut u8, at: usize, value: T) {
    unsafe { write_unaligned(p.add(at).cast(), value) }
}
/// Reads a pointer-sized field of a caller's structure (4 bytes on x86,
/// 8 on x64).
pub(crate) unsafe fn guest_ptr(p: *const u8, at: usize) -> u64 {
    if crate::wow64::is_active() {
        unsafe { rd::<u32>(p, at) as u64 }
    } else {
        unsafe { rd::<u64>(p, at) }
    }
}
pub(crate) unsafe fn sid_len(sid: *const u8) -> Option<usize> {
    if sid.is_null() || unsafe { *sid } != 1 {
        return None;
    }
    let count = unsafe { *sid.add(1) };
    (count <= 15).then_some(8 + count as usize * 4)
}
pub(crate) fn sid(authority: u64, sub: &[u32]) -> Vec<u8> {
    let mut data = alloc::vec![1, sub.len() as u8];
    data.extend_from_slice(&authority.to_be_bytes()[2..]);
    for n in sub {
        data.extend_from_slice(&n.to_le_bytes());
    }
    data
}
pub(crate) unsafe fn same_sid(a: *const u8, b: *const u8) -> bool {
    let Some(n) = (unsafe { sid_len(a) }) else { return false };
    if unsafe { sid_len(b) } != Some(n) {
        return false;
    }
    unsafe { core::slice::from_raw_parts(a, n) == core::slice::from_raw_parts(b, n) }
}
extern "win64" fn IsValidSid(p: *const u8) -> i32 {
    unsafe { sid_len(p).is_some() as i32 }
}
extern "win64" fn GetSidLengthRequired(count: u8) -> u32 {
    8 + 4 * count as u32
}
extern "win64" fn GetLengthSid(p: *const u8) -> u32 {
    unsafe { sid_len(p) }.map_or_else(|| fail(INVALID_SID, 0), |n| n as u32)
}
extern "win64" fn InitializeSid(p: *mut u8, authority: *const u8, count: u8) -> i32 {
    if p.is_null() || authority.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    if count > 15 {
        return fail(INVALID_SID, 0);
    }
    unsafe {
        *p = 1;
        *p.add(1) = count;
        copy_nonoverlapping(authority, p.add(2), 6);
        core::ptr::write_bytes(p.add(8), 0, count as usize * 4);
    }
    1
}
extern "win64" fn GetSidIdentifierAuthority(p: *mut u8) -> *mut u8 {
    if unsafe { sid_len(p) }.is_none() {
        return fail(INVALID_SID, core::ptr::null_mut());
    }
    unsafe { p.add(2) }
}
extern "win64" fn GetSidSubAuthorityCount(p: *mut u8) -> *mut u8 {
    if unsafe { sid_len(p) }.is_none() {
        return fail(INVALID_SID, core::ptr::null_mut());
    }
    unsafe { p.add(1) }
}
extern "win64" fn GetSidSubAuthority(p: *mut u8, index: u32) -> *mut u32 {
    if unsafe { sid_len(p) }.is_none() {
        return fail(INVALID_SID, core::ptr::null_mut());
    }
    if index >= unsafe { *p.add(1) } as u32 {
        return fail(ERROR_INVALID_PARAMETER, core::ptr::null_mut());
    }
    unsafe { p.add(8 + index as usize * 4).cast() }
}
extern "win64" fn CopySid(bytes: u32, out: *mut u8, source: *const u8) -> i32 {
    let Some(n) = (unsafe { sid_len(source) }) else { return fail(INVALID_SID, 0) };
    if bytes < n as u32 {
        return fail(ERROR_INSUFFICIENT_BUFFER, 0);
    }
    if out.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    unsafe {
        core::ptr::copy(source, out, n);
    }
    1
}
extern "win64" fn EqualSid(a: *const u8, b: *const u8) -> i32 {
    unsafe { same_sid(a, b) as i32 }
}

extern "win64" fn EqualPrefixSid(a: *const u8, b: *const u8) -> i32 {
    RtlEqualPrefixSid(a, b)
}

const STATUS_BUFFER_TOO_SMALL: NtStatus = 0xC000_0023;

/// The NT forms return NTSTATUS where the advapi32 wrappers return BOOLEAN,
/// and RtlSubAuthoritySid trusts the caller's index as ntdll does.
extern "win64" fn RtlInitializeSid(p: *mut u8, authority: *const u8, count: u8) -> NtStatus {
    if p.is_null() || authority.is_null() || count > 15 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: the caller's SID buffer holds at least 8 + 4*count bytes.
    unsafe {
        *p = 1;
        *p.add(1) = count;
        copy_nonoverlapping(authority, p.add(2), 6);
        core::ptr::write_bytes(p.add(8), 0, count as usize * 4);
    }
    STATUS_SUCCESS
}

extern "win64" fn RtlLengthRequiredSid(count: u32) -> u32 {
    8 + 4 * count
}

extern "win64" fn RtlLengthSid(p: *const u8) -> u32 {
    unsafe { sid_len(p) }.unwrap_or(0) as u32
}

extern "win64" fn RtlIdentifierAuthoritySid(p: *mut u8) -> *mut u8 {
    if p.is_null() {
        return core::ptr::null_mut();
    }
    unsafe { p.add(2) }
}

extern "win64" fn RtlSubAuthorityCountSid(p: *mut u8) -> *mut u8 {
    if p.is_null() {
        return core::ptr::null_mut();
    }
    unsafe { p.add(1) }
}

extern "win64" fn RtlSubAuthoritySid(p: *mut u8, index: u32) -> *mut u32 {
    if p.is_null() {
        return core::ptr::null_mut();
    }
    unsafe { p.add(8 + index as usize * 4).cast() }
}

extern "win64" fn RtlCopySid(bytes: u32, out: *mut u8, source: *const u8) -> NtStatus {
    let Some(n) = (unsafe { sid_len(source) }) else { return STATUS_INVALID_PARAMETER };
    if bytes < n as u32 {
        return STATUS_BUFFER_TOO_SMALL;
    }
    if out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: the destination holds at least `n` bytes.
    unsafe { core::ptr::copy(source, out, n) };
    STATUS_SUCCESS
}

/// Same revision, identifier authority and every subauthority but the last.
extern "win64" fn RtlEqualPrefixSid(a: *const u8, b: *const u8) -> i32 {
    let (Some(n), Some(m)) = (unsafe { sid_len(a) }, unsafe { sid_len(b) }) else { return 0 };
    // SAFETY: both spans are the SIDs `sid_len` just validated.
    let (x, y) = unsafe { (core::slice::from_raw_parts(a, n), core::slice::from_raw_parts(b, m)) };
    if n != m || x[0] != y[0] || x[1] != y[1] || x[2..8] != y[2..8] {
        return 0;
    }
    if x[1] == 0 {
        return 1;
    }
    i32::from(x[8..n - 4] == y[8..m - 4])
}
pub(crate) fn known_sid(kind: u32, domain: *const u8) -> Result<Vec<u8>, u32> {
    Ok(match kind {
        0 => sid(0, &[0]),
        1 => sid(1, &[0]),
        2 => sid(2, &[0]),
        3..=6 => sid(3, &[kind - 3]),
        7 => sid(5, &[]),
        8..=20 => sid(5, &[[1, 2, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14][(kind - 8) as usize]]),
        22..=24 => sid(5, &[kind - 4]),
        25 => sid(5, &[32]),
        26..=37 => sid(5, &[32, [544, 545, 546, 547, 548, 549, 550, 551, 552, 554, 555, 556][(kind - 26) as usize]]),
        38..=50 => {
            let Some(n) = (unsafe { sid_len(domain) }) else { return Err(ERROR_INVALID_PARAMETER) };
            let bytes = unsafe { core::slice::from_raw_parts(domain, n) };
            if bytes[1] != 4 || bytes[2..8] != [0, 0, 0, 0, 0, 5] || bytes[8..12] != 21u32.to_le_bytes() {
                return Err(ERROR_INVALID_PARAMETER);
            }
            let mut result = bytes.to_vec();
            result[1] += 1;
            let rid: u32 = [500, 501, 502, 512, 513, 514, 515, 516, 517, 518, 519, 520, 553][(kind - 38) as usize];
            result.extend_from_slice(&rid.to_le_bytes());
            result
        }
        65..=69 => sid(16, &[(kind - 65) * 4096]),
        79 => sid(16, &[8448]),
        84 => sid(15, &[2, 1]),
        _ => return Err(ERROR_NOT_SUPPORTED),
    })
}
extern "win64" fn CreateWellKnownSid(kind: u32, domain: *const u8, out: *mut u8, size: *mut u32) -> i32 {
    if size.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let data = match known_sid(kind, domain) {
        Ok(v) => v,
        Err(e) => return fail(e, 0),
    };
    let available = unsafe { *size };
    unsafe {
        *size = data.len() as u32;
    }
    if out.is_null() || available < data.len() as u32 {
        return fail(ERROR_INSUFFICIENT_BUFFER, 0);
    }
    unsafe {
        copy_nonoverlapping(data.as_ptr(), out, data.len());
    }
    1
}
extern "win64" fn IsWellKnownSid(p: *const u8, kind: u32) -> i32 {
    known_sid(kind, core::ptr::null()).is_ok_and(|s| unsafe { same_sid(p, s.as_ptr()) }) as i32
}

// ACL walks are bounded by the caller's WORD AclSize, never by AceCount alone.
pub(crate) unsafe fn acl_used(p: *const u8) -> Result<usize, u32> {
    if p.is_null() {
        return Err(INVALID_ACL);
    }
    let revision = unsafe { *p };
    let size: u16 = unsafe { rd(p, 2) };
    let count: u16 = unsafe { rd(p, 4) };
    if ![2, 4].contains(&revision) || size < 8 {
        return Err(INVALID_ACL);
    }
    let data = unsafe { core::slice::from_raw_parts(p, size as usize) };
    let mut at = 8usize;
    for _ in 0..count {
        if at + 4 > data.len() {
            return Err(INVALID_ACL);
        }
        let n = u16::from_le_bytes([data[at + 2], data[at + 3]]) as usize;
        if n < 4 || !n.is_multiple_of(4) || at + n > data.len() {
            return Err(INVALID_ACL);
        }
        if [0, 1, 2, 0x11].contains(&data[at])
            && (n < 16 || data[at + 8] != 1 || data[at + 9] > 15 || 16 + data[at + 9] as usize * 4 > n)
        {
            return Err(INVALID_ACL);
        }
        at += n;
    }
    Ok(at)
}
extern "win64" fn InitializeAcl(p: *mut u8, size: u32, revision: u32) -> i32 {
    if p.is_null() || !(8..=65535).contains(&size) || !size.is_multiple_of(4) {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    if revision != 2 && revision != 4 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    unsafe {
        core::ptr::write_bytes(p, 0, 8);
        *p = revision as u8;
        wr(p, 2, size as u16);
    }
    1
}
extern "win64" fn IsValidAcl(p: *const u8) -> i32 {
    unsafe { acl_used(p).is_ok() as i32 }
}
/// An ACE of the basic kinds: (type, flags, access mask, SID).
pub(crate) type Ace = (u8, u8, u32, Vec<u8>);

pub(crate) const ACCESS_ALLOWED: u8 = 0;
pub(crate) const ACCESS_DENIED: u8 = 1;
pub(crate) const SYSTEM_AUDIT: u8 = 2;
pub(crate) const MANDATORY_LABEL: u8 = 0x11;

/// A revision-2 ACL holding exactly `aces`.
pub(crate) fn build_acl(aces: &[Ace]) -> Vec<u8> {
    let size = 8 + aces.iter().map(|a| 8 + a.3.len()).sum::<usize>();
    let mut v = alloc::vec![2u8, 0];
    v.extend_from_slice(&(size as u16).to_le_bytes());
    v.extend_from_slice(&(aces.len() as u16).to_le_bytes());
    v.extend_from_slice(&[0, 0]);
    for (kind, flags, mask, s) in aces {
        v.extend_from_slice(&[*kind, *flags]);
        v.extend_from_slice(&((8 + s.len()) as u16).to_le_bytes());
        v.extend_from_slice(&mask.to_le_bytes());
        v.extend_from_slice(s);
    }
    v
}

/// The ACEs of a valid ACL. ACE kinds other than allow, deny, audit and
/// mandatory label (object and callback ACEs) are not supported.
pub(crate) unsafe fn acl_aces(p: *const u8) -> Result<Vec<Ace>, u32> {
    unsafe { acl_used(p) }?;
    let count: u16 = unsafe { rd(p, 4) };
    let mut at = 8;
    let mut out = Vec::new();
    for _ in 0..count {
        let kind: u8 = unsafe { rd(p, at) };
        let size: u16 = unsafe { rd(p, at + 2) };
        if ![ACCESS_ALLOWED, ACCESS_DENIED, SYSTEM_AUDIT, MANDATORY_LABEL].contains(&kind) {
            return Err(ERROR_NOT_SUPPORTED);
        }
        let s = unsafe { p.add(at + 8) };
        let n = unsafe { sid_len(s) }.ok_or(INVALID_ACL)?;
        out.push((
            kind,
            unsafe { rd(p, at + 1) },
            unsafe { rd(p, at + 4) },
            unsafe { core::slice::from_raw_parts(s, n) }.to_vec(),
        ));
        at += size as usize;
    }
    Ok(out)
}

/// A copy of a valid ACL, trimmed to its used size.
pub(crate) unsafe fn acl_bytes(p: *const u8) -> Result<Vec<u8>, u32> {
    Ok(build_acl(&unsafe { acl_aces(p) }?))
}

/// A copy of a valid SID.
pub(crate) unsafe fn sid_bytes(p: *const u8) -> Result<Vec<u8>, u32> {
    let n = unsafe { sid_len(p) }.ok_or(INVALID_SID)?;
    Ok(unsafe { core::slice::from_raw_parts(p, n) }.to_vec())
}

pub(crate) fn add_ace(p: *mut u8, revision: u32, flags: u32, access: u32, who: *const u8, kind: u8) -> i32 {
    if revision != 2 && revision != 4 {
        return fail(REVISION_MISMATCH, 0);
    }
    if flags & !0x1f != 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let Some(n) = (unsafe { sid_len(who) }) else { return fail(INVALID_SID, 0) };
    let at = match unsafe { acl_used(p) } {
        Ok(n) => n,
        Err(e) => return fail(e, 0),
    };
    let capacity: u16 = unsafe { rd(p, 2) };
    if at + 8 + n > capacity as usize {
        return fail(NO_SPACE, 0);
    }
    unsafe {
        *p = (*p).max(revision as u8);
        *p.add(at) = kind;
        *p.add(at + 1) = flags as u8;
        wr(p, at + 2, (8 + n) as u16);
        wr(p, at + 4, access);
        copy_nonoverlapping(who, p.add(at + 8), n);
        let count: u16 = rd(p, 4);
        wr(p, 4, count + 1);
    }
    1
}
extern "win64" fn AddAccessAllowedAce(p: *mut u8, revision: u32, access: u32, who: *const u8) -> i32 {
    add_ace(p, revision, 0, access, who, 0)
}
extern "win64" fn AddAccessDeniedAce(p: *mut u8, revision: u32, access: u32, who: *const u8) -> i32 {
    add_ace(p, revision, 0, access, who, 1)
}
extern "win64" fn AddAccessAllowedAceEx(p: *mut u8, revision: u32, flags: u32, access: u32, who: *const u8) -> i32 {
    add_ace(p, revision, flags, access, who, 0)
}
extern "win64" fn AddAccessDeniedAceEx(p: *mut u8, revision: u32, flags: u32, access: u32, who: *const u8) -> i32 {
    add_ace(p, revision, flags, access, who, 1)
}
extern "win64" fn GetAce(p: *const u8, index: u32, out: *mut u64) -> i32 {
    if out.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    if let Err(e) = unsafe { acl_used(p) } {
        return fail(e, 0);
    }
    if index >= unsafe { rd::<u16>(p, 4) } as u32 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let mut at = 8;
    for _ in 0..index {
        at += unsafe { rd::<u16>(p, at + 2) } as usize;
    }
    unsafe {
        *out = p.add(at) as u64;
    }
    1
}

#[repr(C)]
struct Descriptor {
    revision: u8,
    reserved: u8,
    control: u16,
    owner: u64,
    group: u64,
    sacl: u64,
    dacl: u64,
}
const _: () = assert!(core::mem::size_of::<Descriptor>() == 40);
pub(crate) unsafe fn descriptor_control(p: *const u8) -> Result<u16, u32> {
    if p.is_null() || unsafe { *p } != 1 {
        return Err(BAD_DESCRIPTOR);
    }
    Ok(unsafe { rd(p, 2) })
}
pub(crate) unsafe fn component(p: *const u8, field: usize) -> Result<*const u8, u32> {
    let control = unsafe { descriptor_control(p) }?;
    if control & 0x8000 != 0 {
        let offset = unsafe { rd::<u32>(p, 4 + field * 4) } as usize;
        if offset == 0 {
            return Ok(core::ptr::null());
        }
        if offset < 20 {
            return Err(BAD_DESCRIPTOR);
        }
        (p as usize).checked_add(offset).map(|p| p as *const u8).ok_or(BAD_DESCRIPTOR)
    } else {
        // Absolute form: four pointers, 8 bytes each (40-byte descriptor) or,
        // for a 32-bit caller, 4 bytes each (20 bytes) from offset 4.
        if crate::wow64::is_active() {
            Ok(unsafe { rd::<u32>(p, 4 + field * 4) } as usize as *const u8)
        } else {
            Ok(unsafe { rd::<u64>(p, 8 + field * 8) } as *const u8)
        }
    }
}
extern "win64" fn InitializeSecurityDescriptor(p: *mut u8, revision: u32) -> i32 {
    if p.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    if revision != 1 {
        return fail(REVISION_MISMATCH, 0);
    }
    unsafe {
        core::ptr::write_bytes(p, 0, if crate::wow64::is_active() { 20 } else { 40 });
        *p = 1;
    }
    1
}
fn set_component(p: *mut u8, field: usize, value: *const u8, bit: u16, defaulted: i32, present: bool) -> i32 {
    let mut control = match unsafe { descriptor_control(p) } {
        Ok(c) => c,
        Err(e) => return fail(e, 0),
    };
    if control & 0x8000 != 0 {
        return fail(BAD_DESCRIPTOR, 0);
    } // setters require absolute form
    if !value.is_null() && present {
        if field < 2 && unsafe { sid_len(value) }.is_none() {
            return fail(INVALID_SID, 0);
        }
        if field >= 2 && unsafe { acl_used(value) }.is_err() {
            return fail(INVALID_ACL, 0);
        }
    }
    if defaulted != 0 {
        control |= bit;
    } else {
        control &= !bit;
    }
    if field >= 2 {
        let flag = if field == 2 { 0x10 } else { 4 };
        if present {
            control |= flag;
        } else {
            control &= !(flag | bit);
        }
    }
    unsafe {
        wr(p, 2, control);
        if crate::wow64::is_active() {
            wr(p, 4 + field * 4, if present { value as usize as u32 } else { 0 });
        } else {
            wr(p, 8 + field * 8, if present { value as u64 } else { 0 });
        }
    }
    1
}
extern "win64" fn SetSecurityDescriptorOwner(p: *mut u8, owner: *const u8, defaulted: i32) -> i32 {
    set_component(p, 0, owner, 1, defaulted, true)
}
extern "win64" fn SetSecurityDescriptorGroup(p: *mut u8, group: *const u8, defaulted: i32) -> i32 {
    set_component(p, 1, group, 2, defaulted, true)
}
extern "win64" fn SetSecurityDescriptorDacl(p: *mut u8, present: i32, acl: *const u8, defaulted: i32) -> i32 {
    set_component(p, 3, acl, 8, defaulted, present != 0)
}
extern "win64" fn SetSecurityDescriptorSacl(p: *mut u8, present: i32, acl: *const u8, defaulted: i32) -> i32 {
    set_component(p, 2, acl, 0x20, defaulted, present != 0)
}
fn get_component(p: *const u8, field: usize, out: *mut u64, defaulted: *mut i32, present: Option<*mut i32>) -> i32 {
    if out.is_null() || defaulted.is_null() || present.is_some_and(|p| p.is_null()) {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let control = match unsafe { descriptor_control(p) } {
        Ok(c) => c,
        Err(e) => return fail(e, 0),
    };
    let value = match unsafe { component(p, field) } {
        Ok(c) => c,
        Err(e) => return fail(e, 0),
    };
    let (d, flag) = [(1, 0), (2, 0), (0x20, 0x10), (8, 4)][field];
    unsafe {
        *out = value as u64;
        *defaulted = i32::from(control & d != 0);
        if let Some(present) = present {
            *present = i32::from(control & flag != 0);
        }
    }
    1
}
extern "win64" fn GetSecurityDescriptorOwner(p: *const u8, out: *mut u64, d: *mut i32) -> i32 {
    get_component(p, 0, out, d, None)
}
extern "win64" fn GetSecurityDescriptorGroup(p: *const u8, out: *mut u64, d: *mut i32) -> i32 {
    get_component(p, 1, out, d, None)
}
extern "win64" fn GetSecurityDescriptorDacl(p: *const u8, present: *mut i32, out: *mut u64, d: *mut i32) -> i32 {
    get_component(p, 3, out, d, Some(present))
}
extern "win64" fn GetSecurityDescriptorSacl(p: *const u8, present: *mut i32, out: *mut u64, d: *mut i32) -> i32 {
    get_component(p, 2, out, d, Some(present))
}
extern "win64" fn GetSecurityDescriptorControl(p: *const u8, control: *mut u16, revision: *mut u32) -> i32 {
    if control.is_null() || revision.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    match unsafe { descriptor_control(p) } {
        Ok(c) => {
            unsafe {
                *control = c;
                *revision = 1;
            }
            1
        }
        Err(e) => fail(e, 0),
    }
}
extern "win64" fn IsValidSecurityDescriptor(p: *const u8) -> i32 {
    let control = match unsafe { descriptor_control(p) } {
        Ok(c) => c,
        Err(_) => return 0,
    };
    for field in 0..4 {
        if field == 2 && control & 0x10 == 0 || field == 3 && control & 4 == 0 {
            continue;
        }
        let value = match unsafe { component(p, field) } {
            Ok(v) => v,
            Err(_) => return 0,
        };
        if value.is_null() {
            continue;
        }
        if field < 2 && unsafe { sid_len(value) }.is_none() || field >= 2 && unsafe { acl_used(value) }.is_err() {
            return 0;
        }
    }
    1
}

pub(crate) extern "win64" fn SetFileSecurityW(name: *const u16, info: u32, descriptor: *const u8) -> i32 {
    match crate::objsec::set_file_security(name, info, descriptor) {
        Ok(()) => 1,
        Err(e) => fail(e, 0),
    }
}

pub(crate) extern "win64" fn GetFileSecurityW(
    name: *const u16,
    info: u32,
    out: *mut u8,
    size: u32,
    needed: *mut u32,
) -> i32 {
    if needed.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let bytes = match crate::objsec::file_security_bytes(name, info) {
        Ok(b) => b,
        Err(e) => return fail(e, 0),
    };
    // SAFETY: the caller's out pointers; `size` bytes at `out`.
    unsafe {
        *needed = bytes.len() as u32;
        if out.is_null() || (size as usize) < bytes.len() {
            return fail(ERROR_INSUFFICIENT_BUFFER, 0);
        }
        copy_nonoverlapping(bytes.as_ptr(), out, bytes.len());
    }
    1
}

/// SetSecurityDescriptorControl: changes the protection and inheritance
/// flags of an absolute descriptor.
extern "win64" fn SetSecurityDescriptorControl(sd: *mut u8, interest: u16, set: u16) -> i32 {
    const VALID: u16 = 0x0100 | 0x0200 | 0x0400 | 0x0800 | 0x1000 | 0x2000 | 0x4000;
    let control = match unsafe { descriptor_control(sd) } {
        Ok(c) => c,
        Err(e) => return fail(e, 0),
    };
    if control & 0x8000 != 0 || interest & !VALID != 0 || set & !VALID != 0 {
        return fail(if control & 0x8000 != 0 { BAD_DESCRIPTOR } else { ERROR_INVALID_PARAMETER }, 0);
    }
    let updated = (control & !interest) | (set & interest);
    // SAFETY: the absolute descriptor's Control word.
    unsafe { wr(sd, 2, updated) };
    1
}

/// GetSecurityDescriptorLength: the size of a valid descriptor and the
/// structures it names.
extern "win64" fn GetSecurityDescriptorLength(sd: *const u8) -> u32 {
    let control = match unsafe { descriptor_control(sd) } {
        Ok(c) => c,
        Err(_) => return fail(BAD_DESCRIPTOR, 0),
    };
    if control & 0x8000 != 0 {
        let mut end = 20usize;
        for field in 0..4 {
            let Ok(c) = (unsafe { component(sd, field) }) else { return 0 };
            if c.is_null() {
                continue;
            }
            let off = (c as usize).wrapping_sub(sd as usize);
            let len = if field < 2 {
                match unsafe { sid_len(c) } {
                    Some(n) => n,
                    None => return 0,
                }
            } else {
                let size = unsafe { rd::<u16>(c, 2) } as usize;
                if size < 8 {
                    return 0;
                }
                size
            };
            end = end.max(off.saturating_add(len));
        }
        return end as u32;
    }
    let mut total = if crate::wow64::is_active() { 20usize } else { 40 };
    for field in 0..4 {
        let Ok(c) = (unsafe { component(sd, field) }) else { return 0 };
        if c.is_null() {
            continue;
        }
        let len = if field < 2 {
            match unsafe { sid_len(c) } {
                Some(n) => n,
                None => return 0,
            }
        } else {
            (unsafe { rd::<u16>(c, 2) }) as usize
        };
        total = total.saturating_add(len);
    }
    total as u32
}

/// LookupAccountSid's identity mapping: (account, domain, SID_NAME_USE).
pub(crate) fn lookup_account_sid(sid: &[u8]) -> Result<(String, String, u32), u32> {
    if sid.len() < 8 || sid[0] != 1 {
        return Err(INVALID_SID);
    }
    let auth = sid[2..8].iter().fold(0u64, |a, &b| a << 8 | b as u64);
    let count = sid[1] as usize;
    if sid.len() != 8 + count * 4 {
        return Err(INVALID_SID);
    }
    let sub = |i: usize| u32::from_le_bytes([sid[8 + i * 4], sid[9 + i * 4], sid[10 + i * 4], sid[11 + i * 4]]);
    if auth == 22 && count == 2 && sub(0) == 1 {
        return Ok((crate::accounts::user_name(sub(1)), crate::accounts::computer_name(), 1));
        // SidTypeUser
    }
    if auth == 22 && count == 2 && sub(0) == 2 {
        return Ok((alloc::format!("group{}", sub(1)), crate::accounts::computer_name(), 2));
        // SidTypeGroup
    }
    if auth == 1 && count == 1 && sub(0) == 0 {
        return Ok((String::from("Everyone"), String::new(), 5)); // SidTypeWellKnownGroup
    }
    if auth == 5 && count >= 1 {
        let (name, ty) = match (count, sub(0)) {
            (1, 18) => ("SYSTEM", 5),
            (1, 11) => ("Authenticated Users", 5),
            (1, 19) => ("LOCAL SERVICE", 5),
            (1, 20) => ("NETWORK SERVICE", 5),
            (1, 7) => ("ANONYMOUS LOGON", 5),
            (2, 32) => (
                match sub(1) {
                    544 => "Administrators",
                    545 => "Users",
                    546 => "Guests",
                    547 => "Power Users",
                    548 => "Account Operators",
                    549 => "Server Operators",
                    550 => "Print Operators",
                    551 => "Backup Operators",
                    552 => "Replicators",
                    554 => "Pre-Windows 2000 Compatible Access",
                    555 => "Remote Desktop Users",
                    556 => "Network Configuration Operators",
                    558 => "Performance Monitor Users",
                    559 => "Performance Log Users",
                    _ => return Err(1332),
                },
                4, // SidTypeAlias
            ),
            _ => return Err(1332),
        };
        let domain = if count == 2 && sub(0) == 32 { "BUILTIN" } else { "NT AUTHORITY" };
        return Ok((String::from(name), String::from(domain), ty));
    }
    if auth == 16 && count == 1 {
        let name = match sub(0) {
            0x0000 => "Untrusted Mandatory Level",
            0x1000 => "Low Mandatory Level",
            0x2000 => "Medium Mandatory Level",
            0x3000 => "High Mandatory Level",
            0x4000 => "System Mandatory Level",
            _ => return Err(1332),
        };
        return Ok((String::from(name), String::from("Mandatory Label"), 10)); // SidTypeLabel
    }
    Err(1332)
}

extern "win64" fn LookupAccountSidW(
    system: *const u16,
    sid: *const u8,
    name: *mut u16,
    name_len: *mut u32,
    domain: *mut u16,
    domain_len: *mut u32,
    use_: *mut u32,
) -> i32 {
    // SAFETY: NULL or a NUL-terminated string.
    if unsafe { crate::path::wide_to_string(system) }.is_some_and(|s| !s.is_empty()) {
        return fail(ERROR_NOT_SUPPORTED, 0);
    }
    if name_len.is_null() || domain_len.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: NULL or the caller's SID.
    let Ok(s) = (unsafe { sid_bytes(sid) }) else { return fail(INVALID_SID, 0) };
    let (account, dom, ty) = match lookup_account_sid(&s) {
        Ok(v) => v,
        Err(e) => return fail(e, 0),
    };
    let a: Vec<u16> = account.encode_utf16().collect();
    let d: Vec<u16> = dom.encode_utf16().collect();
    // SAFETY: the caller's in/out lengths and buffers.
    unsafe {
        let fits =
            !name.is_null() && (*name_len as usize) > a.len() && !domain.is_null() && (*domain_len as usize) > d.len();
        if !fits {
            *name_len = a.len() as u32 + 1;
            *domain_len = d.len() as u32 + 1;
            return fail(ERROR_INSUFFICIENT_BUFFER, 0);
        }
        copy_nonoverlapping(a.as_ptr(), name, a.len());
        *name.add(a.len()) = 0;
        copy_nonoverlapping(d.as_ptr(), domain, d.len());
        *domain.add(d.len()) = 0;
        *name_len = a.len() as u32;
        *domain_len = d.len() as u32;
        if !use_.is_null() {
            *use_ = ty;
        }
    }
    1
}

// ---- ACL editing ----------------------------------------------------------------------

/// The ACE list at `p`, `len` bytes, checked like acl_used checks ACLs.
fn check_ace_list(p: *const u8, len: usize) -> Result<(), u32> {
    if len == 0 {
        return Ok(());
    }
    if p.is_null() {
        return Err(INVALID_ACL);
    }
    let data = unsafe { core::slice::from_raw_parts(p, len) };
    let mut at = 0usize;
    while at < len {
        if at + 4 > len {
            return Err(INVALID_ACL);
        }
        let n = u16::from_le_bytes([data[at + 2], data[at + 3]]) as usize;
        if n < 4 || !n.is_multiple_of(4) || at + n > len {
            return Err(INVALID_ACL);
        }
        let kind = data[at];
        if [0, 1, 2, 0x11].contains(&kind) {
            if n < 16 || data[at + 8] != 1 || data[at + 9] > 15 || 16 + data[at + 9] as usize * 4 > n {
                return Err(INVALID_ACL);
            }
        }
        at += n;
    }
    Ok(())
}

extern "win64" fn GetAclInformation(p: *const u8, out: *mut u8, len: u32, class: u32) -> i32 {
    let used = match unsafe { acl_used(p) } {
        Ok(u) => u,
        Err(e) => return fail(e, 0),
    };
    let need = match class {
        1 => 4usize,
        2 => 12,
        _ => return fail(ERROR_INVALID_PARAMETER, 0),
    };
    if out.is_null() || (len as usize) < need {
        return fail(ERROR_INSUFFICIENT_BUFFER, 0);
    }
    // SAFETY: the caller's ACL and info buffer.
    unsafe {
        if class == 1 {
            wr(out, 0, (*p) as u32);
        } else {
            let size = rd::<u16>(p, 2) as u32;
            wr(out, 0, rd::<u16>(p, 4) as u32);
            wr(out, 4, used as u32);
            wr(out, 8, size.saturating_sub(used as u32));
        }
    }
    1
}

extern "win64" fn SetAclInformation(p: *mut u8, info: *const u8, len: u32, class: u32) -> i32 {
    if class != 1 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    if info.is_null() || len < 4 {
        return fail(ERROR_INSUFFICIENT_BUFFER, 0);
    }
    if let Err(e) = unsafe { acl_used(p) } {
        return fail(e, 0);
    }
    // SAFETY: the caller's ACL and ACL_REVISION_INFORMATION.
    unsafe {
        let revision = rd::<u32>(info, 0);
        if revision != 2 && revision != 4 {
            return fail(ERROR_INVALID_PARAMETER, 0);
        }
        *p = revision as u8;
    }
    1
}

extern "win64" fn AddAce(p: *mut u8, revision: u32, index: u32, list: *const u8, len: u32) -> i32 {
    if revision != 2 && revision != 4 {
        return fail(REVISION_MISMATCH, 0);
    }
    let used = match unsafe { acl_used(p) } {
        Ok(u) => u,
        Err(e) => return fail(e, 0),
    };
    let count = unsafe { rd::<u16>(p, 4) } as u32;
    if index > count {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    if let Err(e) = check_ace_list(list, len as usize) {
        return fail(e, 0);
    }
    let size = unsafe { rd::<u16>(p, 2) } as usize;
    let n = len as usize;
    if used + n > size {
        return fail(NO_SPACE, 0);
    }
    // Find the byte offset of ACE `index`.
    let mut at = 8usize;
    for _ in 0..index {
        at += unsafe { rd::<u16>(p, at + 2) } as usize;
    }
    // SAFETY: the ACL has room; move the tail and insert the new ACEs.
    unsafe {
        if at < used && n > 0 {
            core::ptr::copy(p.add(at), p.add(at + n), used - at);
        }
        if n > 0 {
            core::ptr::copy_nonoverlapping(list, p.add(at), n);
        }
        *p = (*p).max(revision as u8);
        wr(p, 4, (count as u16).wrapping_add(ace_count(list, n)) as u16);
    }
    1
}

fn ace_count(p: *const u8, len: usize) -> u16 {
    let mut n = 0u16;
    let mut at = 0usize;
    while at + 4 <= len {
        let size = unsafe { rd::<u16>(p, at + 2) } as usize;
        if size < 4 || at + size > len {
            break;
        }
        n = n.wrapping_add(1);
        at += size;
    }
    n
}

extern "win64" fn DeleteAce(p: *mut u8, index: u32) -> i32 {
    let used = match unsafe { acl_used(p) } {
        Ok(u) => u,
        Err(e) => return fail(e, 0),
    };
    let count = unsafe { rd::<u16>(p, 4) } as u32;
    if index >= count {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let mut at = 8usize;
    for _ in 0..index {
        at += unsafe { rd::<u16>(p, at + 2) } as usize;
    }
    let n = unsafe { rd::<u16>(p, at + 2) } as usize;
    // SAFETY: the ACL's used range; shift the remaining ACEs left.
    unsafe {
        let tail = used - at - n;
        if tail > 0 {
            core::ptr::copy(p.add(at + n), p.add(at), tail);
        }
        core::ptr::write_bytes(p.add(used - n), 0, n);
        wr(p, 4, (count as u16).wrapping_sub(1) as u16);
    }
    1
}

extern "win64" fn FindFirstFreeAce(p: *const u8, ace: *mut u64) -> i32 {
    if ace.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let used = match unsafe { acl_used(p) } {
        Ok(u) => u,
        Err(e) => return fail(e, 0),
    };
    // SAFETY: the caller's out pointer (a 64-bit temporary via the bridge).
    unsafe { *ace = p.add(used) as u64 };
    1
}

// ---- ntdll security spellings ---------------------------------------------------------

const STATUS_BOOLEAN_FALSE: i32 = 0;

extern "win64" fn RtlCreateSecurityDescriptor(descriptor: *mut u8, revision: u32) -> NtStatus {
    if descriptor.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if revision != 1 {
        return 0xC000_0058; // STATUS_UNKNOWN_REVISION
    }
    // SAFETY: the caller's absolute descriptor.
    unsafe {
        core::ptr::write_bytes(descriptor, 0, if crate::wow64::is_active() { 20 } else { 40 });
        *descriptor = 1;
    }
    STATUS_SUCCESS
}

extern "win64" fn RtlSetDaclSecurityDescriptor(
    descriptor: *mut u8,
    present: u8,
    dacl: *const u8,
    defaulted: u8,
) -> NtStatus {
    if set_component(descriptor, 3, dacl, 8, defaulted as i32, present != 0) == 1 {
        STATUS_SUCCESS
    } else {
        crate::tokens::last_error_status()
    }
}

extern "win64" fn RtlSetSaclSecurityDescriptor(
    descriptor: *mut u8,
    present: u8,
    sacl: *const u8,
    defaulted: u8,
) -> NtStatus {
    if set_component(descriptor, 2, sacl, 0x20, defaulted as i32, present != 0) == 1 {
        STATUS_SUCCESS
    } else {
        crate::tokens::last_error_status()
    }
}

extern "win64" fn RtlSetOwnerSecurityDescriptor(descriptor: *mut u8, owner: *const u8, defaulted: u8) -> NtStatus {
    if set_component(descriptor, 0, owner, 1, defaulted as i32, true) == 1 {
        STATUS_SUCCESS
    } else {
        crate::tokens::last_error_status()
    }
}

extern "win64" fn RtlSetGroupSecurityDescriptor(descriptor: *mut u8, group: *const u8, defaulted: u8) -> NtStatus {
    if set_component(descriptor, 1, group, 2, defaulted as i32, true) == 1 {
        STATUS_SUCCESS
    } else {
        crate::tokens::last_error_status()
    }
}

fn get_nt_component(p: *const u8, field: usize, out: *mut u64, defaulted: *mut u8, present: Option<*mut u8>) -> i32 {
    if out.is_null() || defaulted.is_null() || present.is_some_and(|p| p.is_null()) {
        return STATUS_BOOLEAN_FALSE;
    }
    let control = match unsafe { descriptor_control(p) } {
        Ok(c) => c,
        Err(_) => return STATUS_BOOLEAN_FALSE,
    };
    let value = match unsafe { component(p, field) } {
        Ok(c) => c,
        Err(_) => return STATUS_BOOLEAN_FALSE,
    };
    let (d, flag) = [(1u16, 0x4u16), (2, 0x4), (0x20, 0x10), (8, 0x4)][field];
    // SAFETY: the caller's out pointers.
    unsafe {
        *out = value as u64;
        *defaulted = (control & d != 0) as u8;
        if let Some(pr) = present {
            *pr = (control & flag != 0) as u8;
        }
    }
    1
}

extern "win64" fn RtlGetDaclSecurityDescriptor(
    p: *const u8,
    present: *mut u8,
    out: *mut u64,
    defaulted: *mut u8,
) -> i32 {
    get_nt_component(p, 3, out, defaulted, Some(present))
}

extern "win64" fn RtlGetSaclSecurityDescriptor(
    p: *const u8,
    present: *mut u8,
    out: *mut u64,
    defaulted: *mut u8,
) -> i32 {
    get_nt_component(p, 2, out, defaulted, Some(present))
}

extern "win64" fn RtlGetOwnerSecurityDescriptor(p: *const u8, out: *mut u64, defaulted: *mut u8) -> i32 {
    get_nt_component(p, 0, out, defaulted, None)
}

extern "win64" fn RtlGetGroupSecurityDescriptor(p: *const u8, out: *mut u64, defaulted: *mut u8) -> i32 {
    get_nt_component(p, 1, out, defaulted, None)
}

extern "win64" fn RtlValidSecurityDescriptor(p: *const u8) -> i32 {
    IsValidSecurityDescriptor(p)
}

extern "win64" fn RtlValidAcl(p: *const u8) -> i32 {
    IsValidAcl(p)
}

extern "win64" fn RtlCreateAcl(p: *mut u8, size: u32, revision: u32) -> NtStatus {
    if InitializeAcl(p, size, revision) == 1 {
        STATUS_SUCCESS
    } else {
        crate::tokens::last_error_status()
    }
}

extern "win64" fn RtlAddAccessAllowedAce(acl: *mut u8, revision: u32, access: u32, who: *const u8) -> NtStatus {
    if add_ace(acl, revision, 0, access, who, 0) == 1 {
        STATUS_SUCCESS
    } else {
        crate::tokens::last_error_status()
    }
}

extern "win64" fn RtlAddAccessAllowedAceEx(
    acl: *mut u8,
    revision: u32,
    flags: u32,
    access: u32,
    who: *const u8,
) -> NtStatus {
    if add_ace(acl, revision, flags, access, who, 0) == 1 {
        STATUS_SUCCESS
    } else {
        crate::tokens::last_error_status()
    }
}

extern "win64" fn RtlAddAccessDeniedAce(acl: *mut u8, revision: u32, access: u32, who: *const u8) -> NtStatus {
    if add_ace(acl, revision, 0, access, who, 1) == 1 {
        STATUS_SUCCESS
    } else {
        crate::tokens::last_error_status()
    }
}

extern "win64" fn RtlAddAccessDeniedAceEx(
    acl: *mut u8,
    revision: u32,
    flags: u32,
    access: u32,
    who: *const u8,
) -> NtStatus {
    if add_ace(acl, revision, flags, access, who, 1) == 1 {
        STATUS_SUCCESS
    } else {
        crate::tokens::last_error_status()
    }
}

extern "win64" fn RtlGetAce(acl: *const u8, index: u32, out: *mut u64) -> NtStatus {
    if GetAce(acl, index, out) == 1 {
        STATUS_SUCCESS
    } else {
        crate::tokens::last_error_status()
    }
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn RtlAllocateAndInitializeSid(
    authority: *const u8,
    count: u8,
    s0: u32,
    s1: u32,
    s2: u32,
    s3: u32,
    s4: u32,
    s5: u32,
    s6: u32,
    s7: u32,
    out: *mut u64,
) -> NtStatus {
    if authority.is_null() || out.is_null() || count > 8 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: the caller's 6-byte SID_IDENTIFIER_AUTHORITY.
    let auth = (0..6).fold(0u64, |a, i| a << 8 | unsafe { *authority.add(i) } as u64);
    let v = sid(auth, &[s0, s1, s2, s3, s4, s5, s6, s7][..count as usize]);
    let Some(p) = crate::kernel32::heap_alloc(v.len(), false) else { return STATUS_NO_MEMORY };
    // SAFETY: a fresh block of v.len() bytes.
    unsafe {
        copy_nonoverlapping(v.as_ptr(), p as *mut u8, v.len());
        *out = p;
    }
    STATUS_SUCCESS
}

extern "win64" fn RtlFreeSid(s: u64) -> NtStatus {
    if s != 0 {
        let _ = crate::kernel32::heap_free(s);
    }
    STATUS_SUCCESS
}

extern "win64" fn RtlMapGenericMask(mask: *mut u32, mapping: *const u32) {
    if mask.is_null() || mapping.is_null() {
        return;
    }
    // SAFETY: the caller's mask and GENERIC_MAPPING.
    unsafe {
        let m = [*mapping, *mapping.add(1), *mapping.add(2), *mapping.add(3)];
        *mask = crate::objsec::map_generic(*mask, &m);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sid_helpers_round_trip() {
        let world = known_sid(1, core::ptr::null()).unwrap();
        assert_eq!(world, sid(1, &[0]));
        assert_eq!(unsafe { sid_len(world.as_ptr()) }, Some(12));
        assert!(unsafe { same_sid(world.as_ptr(), sid(1, &[0]).as_ptr()) });
        assert_eq!(8 + 4 * 2, 16);
    }

    #[test]
    fn lookup_account_sid_maps_known_sids() {
        let world = known_sid(1, core::ptr::null()).unwrap();
        assert_eq!(lookup_account_sid(&world).unwrap().0, "Everyone");
        let admins = known_sid(26, core::ptr::null()).unwrap();
        let (name, domain, ty) = lookup_account_sid(&admins).unwrap();
        assert_eq!((name.as_str(), domain.as_str(), ty), ("Administrators", "BUILTIN", 4));
        let high = known_sid(65 + 3, core::ptr::null()).unwrap();
        assert_eq!(lookup_account_sid(&high).unwrap().0, "High Mandatory Level");
        assert_eq!(lookup_account_sid(&sid(22, &[1, 1000])).unwrap().2, 1);
    }

    #[test]
    fn acl_walk_and_ace_list_validation() {
        let aces =
            build_acl(&[(ACCESS_ALLOWED, 0, 0x1000_0000, sid(1, &[0])), (ACCESS_DENIED, 0x2, 0x2, sid(5, &[32, 545]))]);
        assert_eq!(unsafe { acl_used(aces.as_ptr()) }.unwrap(), aces.len());
        let parsed = unsafe { acl_aces(aces.as_ptr()) }.unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[1].0, ACCESS_DENIED);
        assert_eq!(parsed[1].1, 0x2);
        assert!(check_ace_list(unsafe { aces.as_ptr().add(8) }, aces.len() - 8).is_ok());
        assert!(check_ace_list(aces.as_ptr(), aces.len()).is_err()); // ACL header is not an ACE
    }

    #[test]
    fn absolute_descriptor_components_use_pointer_fields() {
        let mut sd = [0u8; 40];
        sd[0] = 1;
        let acl = build_acl(&[(ACCESS_ALLOWED, 0, 0x1000_0000, sid(1, &[0]))]);
        let world = sid(1, &[0]);
        assert_eq!(set_component(sd.as_mut_ptr(), 0, world.as_ptr(), 1, 0, true), 1);
        assert_eq!(set_component(sd.as_mut_ptr(), 3, acl.as_ptr(), 8, 0, true), 1);
        let control = unsafe { descriptor_control(sd.as_ptr()) }.unwrap();
        assert!(control & 0x8000 == 0 && control & 0x4 != 0);
        assert_eq!(unsafe { component(sd.as_ptr(), 0) }.unwrap(), world.as_ptr());
        assert_eq!(unsafe { component(sd.as_ptr(), 3) }.unwrap(), acl.as_ptr());
    }
}

pub fn exports() -> Vec<(&'static str, u64)> {
    export_table![
        IsValidSid,
        GetSidLengthRequired,
        GetLengthSid,
        InitializeSid,
        GetSidIdentifierAuthority,
        GetSidSubAuthorityCount,
        GetSidSubAuthority,
        CopySid,
        EqualSid,
        EqualPrefixSid,
        LookupAccountSidW,
        GetFileSecurityW,
        SetSecurityDescriptorControl,
        GetSecurityDescriptorLength,
        CreateWellKnownSid,
        IsWellKnownSid,
        InitializeAcl,
        IsValidAcl,
        AddAccessAllowedAce,
        AddAccessDeniedAce,
        AddAccessAllowedAceEx,
        AddAccessDeniedAceEx,
        GetAce,
        GetAclInformation,
        SetAclInformation,
        AddAce,
        DeleteAce,
        FindFirstFreeAce,
        InitializeSecurityDescriptor,
        IsValidSecurityDescriptor,
        SetFileSecurityW,
        SetSecurityDescriptorOwner,
        SetSecurityDescriptorGroup,
        SetSecurityDescriptorDacl,
        SetSecurityDescriptorSacl,
        GetSecurityDescriptorOwner,
        GetSecurityDescriptorGroup,
        GetSecurityDescriptorDacl,
        GetSecurityDescriptorSacl,
        GetSecurityDescriptorControl,
    ]
}

/// The ntdll spellings of the SID helpers above.
pub fn ntdll_exports() -> Vec<(&'static str, u64)> {
    alloc::vec![
        ("RtlLengthRequiredSid", RtlLengthRequiredSid as *const () as u64),
        ("RtlLengthSid", RtlLengthSid as *const () as u64),
        ("RtlValidSid", IsValidSid as *const () as u64),
        ("RtlInitializeSid", RtlInitializeSid as *const () as u64),
        ("RtlIdentifierAuthoritySid", RtlIdentifierAuthoritySid as *const () as u64),
        ("RtlSubAuthorityCountSid", RtlSubAuthorityCountSid as *const () as u64),
        ("RtlSubAuthoritySid", RtlSubAuthoritySid as *const () as u64),
        ("RtlCopySid", RtlCopySid as *const () as u64),
        ("RtlEqualSid", EqualSid as *const () as u64),
        ("RtlEqualPrefixSid", RtlEqualPrefixSid as *const () as u64),
        ("RtlCreateSecurityDescriptor", RtlCreateSecurityDescriptor as *const () as u64),
        ("RtlSetDaclSecurityDescriptor", RtlSetDaclSecurityDescriptor as *const () as u64),
        ("RtlGetDaclSecurityDescriptor", RtlGetDaclSecurityDescriptor as *const () as u64),
        ("RtlSetSaclSecurityDescriptor", RtlSetSaclSecurityDescriptor as *const () as u64),
        ("RtlGetSaclSecurityDescriptor", RtlGetSaclSecurityDescriptor as *const () as u64),
        ("RtlSetOwnerSecurityDescriptor", RtlSetOwnerSecurityDescriptor as *const () as u64),
        ("RtlGetOwnerSecurityDescriptor", RtlGetOwnerSecurityDescriptor as *const () as u64),
        ("RtlSetGroupSecurityDescriptor", RtlSetGroupSecurityDescriptor as *const () as u64),
        ("RtlGetGroupSecurityDescriptor", RtlGetGroupSecurityDescriptor as *const () as u64),
        ("RtlValidSecurityDescriptor", RtlValidSecurityDescriptor as *const () as u64),
        ("RtlValidAcl", RtlValidAcl as *const () as u64),
        ("RtlCreateAcl", RtlCreateAcl as *const () as u64),
        ("RtlAddAccessAllowedAce", RtlAddAccessAllowedAce as *const () as u64),
        ("RtlAddAccessAllowedAceEx", RtlAddAccessAllowedAceEx as *const () as u64),
        ("RtlAddAccessDeniedAce", RtlAddAccessDeniedAce as *const () as u64),
        ("RtlAddAccessDeniedAceEx", RtlAddAccessDeniedAceEx as *const () as u64),
        ("RtlGetAce", RtlGetAce as *const () as u64),
        ("RtlAllocateAndInitializeSid", RtlAllocateAndInitializeSid as *const () as u64),
        ("RtlFreeSid", RtlFreeSid as *const () as u64),
        ("RtlMapGenericMask", RtlMapGenericMask as *const () as u64),
        ("NtQuerySecurityObject", crate::objsec::NtQuerySecurityObject as *const () as u64),
        ("ZwQuerySecurityObject", crate::objsec::NtQuerySecurityObject as *const () as u64),
        ("NtSetSecurityObject", crate::objsec::NtSetSecurityObject as *const () as u64),
        ("ZwSetSecurityObject", crate::objsec::NtSetSecurityObject as *const () as u64),
    ]
}
