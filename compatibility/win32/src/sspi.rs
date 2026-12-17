//! SSPI (`secur32.dll` / `sspicli.dll`): security package discovery, credential
//! and context handles, and the query functions browsers use before
//! starting authentication. NTLM, Negotiate, Schannel and Kerberos are
//! reported as installed; credential and context objects carry the package
//! identity. TLS itself is provided by WinHTTP's rustls implementation, so
//! Schannel message protection is not offered (SEC_E_UNSUPPORTED_FUNCTION).
//! Buffers SSPI hands out are freed with FreeContextBuffer.
#![allow(non_snake_case)]

use crate::path;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use os_std::sync::Mutex;

type SecStatus = u32;
const SEC_E_OK: SecStatus = 0;
const SEC_E_INVALID_HANDLE: SecStatus = 0x8009_0301;
const SEC_E_UNSUPPORTED_FUNCTION: SecStatus = 0x8009_0302;
const SEC_E_INTERNAL_ERROR: SecStatus = 0x8009_0304;
const SEC_E_SECPKG_NOT_FOUND: SecStatus = 0x8009_0305;
const SEC_E_INSUFFICIENT_MEMORY: SecStatus = 0x8009_0300;
const SEC_E_INVALID_TOKEN: SecStatus = 0x8009_0308;
const SEC_E_INVALID_PARAMETER: SecStatus = 0x8009_035D;
const SEC_E_BUFFER_TOO_SMALL: SecStatus = 0x8009_0321;
const SEC_I_CONTINUE_NEEDED: SecStatus = 0x0009_0312;

const SECPKG_CRED_INBOUND: u32 = 1;
const SECPKG_CRED_OUTBOUND: u32 = 2;
const SECPKG_CRED_BOTH: u32 = 3;

const SECPKG_FLAG_INTEGRITY: u32 = 1;
const SECPKG_FLAG_PRIVACY: u32 = 2;
const SECPKG_FLAG_CONNECTION: u32 = 16;
const SECPKG_FLAG_MULTI_REQUIRED: u32 = 32;
const SECPKG_FLAG_EXTENDED_ERROR: u32 = 128;
const SECPKG_FLAG_IMPERSONATION: u32 = 256;
const SECPKG_FLAG_STREAM: u32 = 1024;
const SECPKG_FLAG_NEGOTIABLE: u32 = 2048;
const SECPKG_FLAG_MUTUAL_AUTH: u32 = 65536;
const SECPKG_FLAG_DELEGATION: u32 = 131072;

const SECPKG_ATTR_SIZES: u32 = 0;
const SECPKG_ATTR_STREAM_SIZES: u32 = 4;
const SECPKG_ATTR_FLAGS: u32 = 14;
const SECPKG_ATTR_CONNECTION_INFO: u32 = 90;
const SECPKG_CRED_ATTR_NAMES: u32 = 1;

const SECBUFFER_TOKEN: u32 = 2;
const SECBUFFER_VERSION: u32 = 0;

struct Package {
    name: &'static str,
    comment: &'static str,
    caps: u32,
    max_token: u32,
    version: u16,
    rpc_id: u16,
}

const PACKAGES: &[Package] = &[
    Package {
        name: "NTLM",
        comment: "NTLM Security Package",
        caps: SECPKG_FLAG_INTEGRITY
            | SECPKG_FLAG_PRIVACY
            | SECPKG_FLAG_CONNECTION
            | SECPKG_FLAG_IMPERSONATION
            | SECPKG_FLAG_NEGOTIABLE
            | SECPKG_FLAG_MUTUAL_AUTH
            | SECPKG_FLAG_EXTENDED_ERROR,
        max_token: 0x4000,
        version: 1,
        rpc_id: 10,
    },
    Package {
        name: "Negotiate",
        comment: "Negotiate Security Package",
        caps: SECPKG_FLAG_INTEGRITY
            | SECPKG_FLAG_PRIVACY
            | SECPKG_FLAG_CONNECTION
            | SECPKG_FLAG_IMPERSONATION
            | SECPKG_FLAG_NEGOTIABLE
            | SECPKG_FLAG_MUTUAL_AUTH
            | SECPKG_FLAG_DELEGATION
            | SECPKG_FLAG_EXTENDED_ERROR,
        max_token: 0x4000,
        version: 1,
        rpc_id: 9,
    },
    Package {
        name: "Schannel",
        comment: "Schannel Security Package",
        caps: SECPKG_FLAG_INTEGRITY
            | SECPKG_FLAG_PRIVACY
            | SECPKG_FLAG_STREAM
            | SECPKG_FLAG_IMPERSONATION
            | SECPKG_FLAG_MUTUAL_AUTH
            | SECPKG_FLAG_NEGOTIABLE
            | SECPKG_FLAG_EXTENDED_ERROR,
        max_token: 0x4000,
        version: 1,
        rpc_id: 14,
    },
    Package {
        name: "Kerberos",
        comment: "Kerberos Security Package",
        caps: SECPKG_FLAG_INTEGRITY
            | SECPKG_FLAG_PRIVACY
            | SECPKG_FLAG_CONNECTION
            | SECPKG_FLAG_IMPERSONATION
            | SECPKG_FLAG_NEGOTIABLE
            | SECPKG_FLAG_MULTI_REQUIRED
            | SECPKG_FLAG_MUTUAL_AUTH
            | SECPKG_FLAG_DELEGATION
            | SECPKG_FLAG_EXTENDED_ERROR,
        max_token: 0x4000,
        version: 1,
        rpc_id: 16,
    },
];

fn find_package(name: &str) -> Option<&'static Package> {
    PACKAGES.iter().find(|p| p.name.eq_ignore_ascii_case(name))
}

fn wide_string(p: *const u16) -> Option<String> {
    if p.is_null() {
        return None;
    }
    // SAFETY: NULL or a NUL-terminated string.
    unsafe { path::wide_to_string(p) }
}

fn ansi_string(p: *const u8) -> Option<String> {
    if p.is_null() {
        return None;
    }
    // SAFETY: NULL or a NUL-terminated string.
    unsafe { path::ansi_to_string(p) }
}

fn wide_bytes(s: &str) -> Vec<u8> {
    s.encode_utf16().chain(core::iter::once(0)).flat_map(|u| u.to_le_bytes()).collect()
}

fn ansi_bytes(s: &str) -> Vec<u8> {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    v
}

fn write_wide(p: *mut u8, at: usize, s: &str) {
    let b = wide_bytes(s);
    // SAFETY: the caller's block has room for b.
    unsafe { core::ptr::copy_nonoverlapping(b.as_ptr(), p.add(at), b.len()) };
}

fn write_ansi(p: *mut u8, at: usize, s: &str) {
    let b = ansi_bytes(s);
    // SAFETY: the caller's block has room for b.
    unsafe { core::ptr::copy_nonoverlapping(b.as_ptr(), p.add(at), b.len()) };
}

fn info_size(narrow: bool) -> usize {
    if narrow {
        20
    } else {
        32
    }
}

/// The registered packages, in one block the caller frees with FreeContextBuffer.
fn enumerate(count: *mut u32, info: *mut u64, wide: bool) -> SecStatus {
    if count.is_null() || info.is_null() {
        return SEC_E_INVALID_PARAMETER;
    }
    let narrow = crate::wow64::is_active();
    let isz = info_size(narrow);
    let string_len = |s: &str| {
        if wide {
            (s.encode_utf16().count() + 1) * 2
        } else {
            s.len() + 1
        }
    };
    let strings: usize = PACKAGES.iter().map(|p| string_len(p.name) + string_len(p.comment)).sum();
    let Some(base) = crate::kernel32::heap_alloc(isz * PACKAGES.len() + strings, true) else {
        return SEC_E_INSUFFICIENT_MEMORY;
    };
    let p = base as *mut u8;
    let mut at = isz * PACKAGES.len();
    for (i, pkg) in PACKAGES.iter().enumerate() {
        let entry = (base + (i * isz) as u64) as *mut u8;
        let name_off = at;
        at += string_len(pkg.name);
        let comment_off = at;
        at += string_len(pkg.comment);
        // SAFETY: fresh block; entry and string offsets are in bounds.
        unsafe {
            let w = |off: usize, v: u32| core::ptr::write_unaligned(entry.add(off) as *mut u32, v);
            let h = |off: usize, v: u16| core::ptr::write_unaligned(entry.add(off) as *mut u16, v);
            let ptr = |off: usize, target: usize| {
                if narrow {
                    core::ptr::write_unaligned(entry.add(off) as *mut u32, (base as u64 + target as u64) as u32)
                } else {
                    core::ptr::write_unaligned(entry.add(off) as *mut u64, base + target as u64)
                }
            };
            w(0, pkg.caps);
            h(4, pkg.version);
            h(6, pkg.rpc_id);
            w(8, pkg.max_token);
            if narrow {
                ptr(12, name_off);
                ptr(16, comment_off);
            } else {
                ptr(16, name_off);
                ptr(24, comment_off);
            }
            if wide {
                write_wide(p, name_off, pkg.name);
                write_wide(p, comment_off, pkg.comment);
            } else {
                write_ansi(p, name_off, pkg.name);
                write_ansi(p, comment_off, pkg.comment);
            }
        }
    }
    // SAFETY: the caller's out pointers.
    unsafe {
        *count = PACKAGES.len() as u32;
        *info = base;
    }
    SEC_E_OK
}

extern "win64" fn EnumerateSecurityPackagesW(count: *mut u32, info: *mut u64) -> SecStatus {
    enumerate(count, info, true)
}

extern "win64" fn EnumerateSecurityPackagesA(count: *mut u32, info: *mut u64) -> SecStatus {
    enumerate(count, info, false)
}

fn query_package(name: &str, info: *mut u64, wide: bool) -> SecStatus {
    if info.is_null() {
        return SEC_E_INVALID_PARAMETER;
    }
    let Some(pkg) = find_package(name) else {
        // SAFETY: the caller's out pointer.
        unsafe { *info = 0 };
        return SEC_E_SECPKG_NOT_FOUND;
    };
    let narrow = crate::wow64::is_active();
    let isz = info_size(narrow);
    let name_len = if wide { (pkg.name.encode_utf16().count() + 1) * 2 } else { pkg.name.len() + 1 };
    let comment_len = if wide { (pkg.comment.encode_utf16().count() + 1) * 2 } else { pkg.comment.len() + 1 };
    let Some(base) = crate::kernel32::heap_alloc(isz + name_len + comment_len, true) else {
        return SEC_E_INSUFFICIENT_MEMORY;
    };
    let p = base as *mut u8;
    // SAFETY: fresh block; write the structure and appended strings.
    unsafe {
        let w = |at: usize, v: u32| core::ptr::write_unaligned(p.add(at) as *mut u32, v);
        let h = |at: usize, v: u16| core::ptr::write_unaligned(p.add(at) as *mut u16, v);
        let ptr = |at: usize, off: usize| {
            if narrow {
                core::ptr::write_unaligned(p.add(at) as *mut u32, (base as u64 + off as u64) as u32)
            } else {
                core::ptr::write_unaligned(p.add(at) as *mut u64, base + off as u64)
            }
        };
        w(0, pkg.caps);
        h(4, pkg.version);
        h(6, pkg.rpc_id);
        w(8, pkg.max_token);
        if narrow {
            ptr(12, isz);
            ptr(16, isz + name_len);
        } else {
            ptr(16, isz);
            ptr(24, isz + name_len);
        }
        if wide {
            write_wide(p, isz, pkg.name);
            write_wide(p, isz + name_len, pkg.comment);
        } else {
            write_ansi(p, isz, pkg.name);
            write_ansi(p, isz + name_len, pkg.comment);
        }
        *info = base;
    }
    SEC_E_OK
}

extern "win64" fn QuerySecurityPackageInfoW(name: *const u16, info: *mut u64) -> SecStatus {
    let Some(name) = wide_string(name) else { return SEC_E_INVALID_PARAMETER };
    query_package(&name, info, true)
}

extern "win64" fn QuerySecurityPackageInfoA(name: *const u8, info: *mut u64) -> SecStatus {
    let Some(name) = ansi_string(name) else { return SEC_E_INVALID_PARAMETER };
    query_package(&name, info, false)
}

// ---- NTLM ----------------------------------------------------------------------------------

/// MD4 (RFC 1320), needed for the NT hash of NTLMv2.
struct Md4 {
    s: [u32; 4],
    block: [u8; 64],
    used: usize,
    total: u64,
}

impl Md4 {
    fn new() -> Md4 {
        Md4 { s: [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476], block: [0; 64], used: 0, total: 0 }
    }

    fn compress(s: &mut [u32; 4], m: &[u8; 64]) {
        let mut x = [0u32; 16];
        for i in 0..16 {
            x[i] = u32::from_le_bytes([m[4 * i], m[4 * i + 1], m[4 * i + 2], m[4 * i + 3]]);
        }
        let [mut a, mut b, mut c, mut d] = *s;
        for i in (0..16).step_by(4) {
            a = a.wrapping_add((b & c) | (!b & d)).wrapping_add(x[i]).rotate_left(3);
            d = d.wrapping_add((a & b) | (!a & c)).wrapping_add(x[i + 1]).rotate_left(7);
            c = c.wrapping_add((d & a) | (!d & b)).wrapping_add(x[i + 2]).rotate_left(11);
            b = b.wrapping_add((c & d) | (!c & a)).wrapping_add(x[i + 3]).rotate_left(19);
        }
        const K2: u32 = 0x5A82_7999;
        for i in 0..4 {
            a = a.wrapping_add((b & c) | (b & d) | (c & d)).wrapping_add(x[i]).wrapping_add(K2).rotate_left(3);
            d = d.wrapping_add((a & b) | (a & c) | (b & c)).wrapping_add(x[i + 4]).wrapping_add(K2).rotate_left(5);
            c = c.wrapping_add((d & a) | (d & b) | (a & b)).wrapping_add(x[i + 8]).wrapping_add(K2).rotate_left(9);
            b = b.wrapping_add((c & d) | (c & a) | (d & a)).wrapping_add(x[i + 12]).wrapping_add(K2).rotate_left(13);
        }
        const K3: u32 = 0x6ED9_EBA1;
        const ORDER: [usize; 4] = [0, 2, 1, 3];
        for &base in &ORDER {
            a = a.wrapping_add(b ^ c ^ d).wrapping_add(x[base]).wrapping_add(K3).rotate_left(3);
            d = d.wrapping_add(a ^ b ^ c).wrapping_add(x[base + 8]).wrapping_add(K3).rotate_left(9);
            c = c.wrapping_add(d ^ a ^ b).wrapping_add(x[base + 4]).wrapping_add(K3).rotate_left(11);
            b = b.wrapping_add(c ^ d ^ a).wrapping_add(x[base + 12]).wrapping_add(K3).rotate_left(15);
        }
        for (dst, src) in s.iter_mut().zip([a, b, c, d]) {
            *dst = dst.wrapping_add(src);
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        while !data.is_empty() {
            let n = (64 - self.used).min(data.len());
            self.block[self.used..self.used + n].copy_from_slice(&data[..n]);
            self.used += n;
            data = &data[n..];
            if self.used == 64 {
                let b = self.block;
                Self::compress(&mut self.s, &b);
                self.used = 0;
            }
        }
    }

    fn finish(mut self) -> [u8; 16] {
        let bits = self.total.wrapping_mul(8);
        let mut pad = alloc::vec![0x80u8];
        pad.resize(if self.used < 56 { 56 - self.used } else { 120 - self.used }, 0);
        pad.extend_from_slice(&bits.to_le_bytes());
        let total = self.total;
        self.update(&pad);
        self.total = total;
        let mut out = [0u8; 16];
        for (i, v) in self.s.iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
        }
        out
    }
}

fn md4(data: &[u8]) -> [u8; 16] {
    let mut m = Md4::new();
    m.update(data);
    m.finish()
}

fn hmac_md5(key: &[u8], parts: &[&[u8]]) -> [u8; 16] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        let d = {
            let mut h = crate::capi::Md5::new();
            h.update(key);
            h.finish()
        };
        k[..16].copy_from_slice(&d);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let inner = {
        let mut h = crate::capi::Md5::new();
        h.update(&ipad);
        for p in parts {
            h.update(p);
        }
        h.finish()
    };
    let mut h = crate::capi::Md5::new();
    h.update(&opad);
    h.update(&inner);
    h.finish()
}

fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// A SHA-256-style NTLMv2 client response given the raw Type 2 challenge.
fn ntlm_type3(cred: &Cred, challenge: &[u8]) -> Option<Vec<u8>> {
    if challenge.len() < 32 || &challenge[..8] != b"NTLMSSP\0" || challenge[8..12] != 2u32.to_le_bytes() {
        return None;
    }
    let flags = u32::from_le_bytes([challenge[20], challenge[21], challenge[22], challenge[23]]);
    let server_challenge: [u8; 8] = challenge[24..32].try_into().ok()?;
    let mut target_info = Vec::new();
    if flags & 0x0080_0000 != 0 && challenge.len() >= 48 {
        let len = u16::from_le_bytes([challenge[40], challenge[41]]) as usize;
        let off = u32::from_le_bytes([challenge[44], challenge[45], challenge[46], challenge[47]]) as usize;
        if off.checked_add(len).is_some_and(|end| end <= challenge.len()) {
            target_info.extend_from_slice(&challenge[off..off + len]);
        }
    }
    let password_utf16 = utf16le(&cred.password);
    let nt_hash = md4(&password_utf16);
    let user_upper = cred.user.to_uppercase();
    let mut identity = utf16le(&user_upper);
    identity.extend_from_slice(&utf16le(&cred.domain));
    let v2_hash = hmac_md5(&nt_hash, &[&identity]);
    let mut client_challenge = [0u8; 8];
    if !crate::ucrt::entropy(&mut client_challenge) {
        return None;
    }
    let timestamp = crate::sysext::now_filetime();
    let mut blob = Vec::new();
    blob.extend_from_slice(&[1, 1, 0, 0]);
    blob.extend_from_slice(&[0u8; 4]);
    blob.extend_from_slice(&timestamp.to_le_bytes());
    blob.extend_from_slice(&client_challenge);
    blob.extend_from_slice(&[0u8; 4]);
    blob.extend_from_slice(&target_info);
    blob.extend_from_slice(&[0u8; 4]);
    let mut proof_input = Vec::with_capacity(8 + blob.len());
    proof_input.extend_from_slice(&server_challenge);
    proof_input.extend_from_slice(&blob);
    let proof = hmac_md5(&v2_hash, &[&proof_input]);
    let mut nt_response = Vec::with_capacity(16 + blob.len());
    nt_response.extend_from_slice(&proof);
    nt_response.extend_from_slice(&blob);
    let mut lm_input = Vec::with_capacity(16);
    lm_input.extend_from_slice(&server_challenge);
    lm_input.extend_from_slice(&client_challenge);
    let lm_proof = hmac_md5(&v2_hash, &[&lm_input]);
    let mut lm_response = Vec::with_capacity(24);
    lm_response.extend_from_slice(&lm_proof);
    lm_response.extend_from_slice(&client_challenge);
    let domain = utf16le(&cred.domain);
    let user = utf16le(&cred.user);
    let workstation = utf16le(&cred.workstation);
    let mut header = [0u8; 64];
    header[..8].copy_from_slice(b"NTLMSSP\0");
    header[8..12].copy_from_slice(&3u32.to_le_bytes());
    let mut payload = Vec::new();
    let mut put = |header: &mut [u8; 64], at: usize, data: &[u8]| {
        let off = 64 + payload.len();
        header[at..at + 2].copy_from_slice(&(data.len() as u16).to_le_bytes());
        header[at + 2..at + 4].copy_from_slice(&(data.len() as u16).to_le_bytes());
        header[at + 4..at + 8].copy_from_slice(&(off as u32).to_le_bytes());
        payload.extend_from_slice(data);
    };
    put(&mut header, 12, &lm_response);
    put(&mut header, 20, &nt_response);
    put(&mut header, 28, &domain);
    put(&mut header, 36, &user);
    put(&mut header, 44, &workstation);
    put(&mut header, 52, &[]);
    header[60..64].copy_from_slice(&((flags & !0x0200_0000) | 0x0000_0201).to_le_bytes());
    let mut token = Vec::with_capacity(64 + payload.len());
    token.extend_from_slice(&header);
    token.extend_from_slice(&payload);
    Some(token)
}

// ---- credential and context handles ---------------------------------------------------------

#[derive(Clone, Default)]
struct Cred {
    package: &'static str,
    _usage: u32,
    user: String,
    domain: String,
    password: String,
    workstation: String,
    /// Credential attributes set with SetCredentialsAttributes*.
    attrs: BTreeMap<u32, Vec<u8>>,
}

struct Context {
    package: &'static str,
    _flags: u32,
    complete: bool,
    user: String,
}

static CREDS: Mutex<BTreeMap<u64, Cred>> = Mutex::new(BTreeMap::new());
static CONTEXTS: Mutex<BTreeMap<u64, Context>> = Mutex::new(BTreeMap::new());
static NEXT_HANDLE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0x5100_0010);

fn new_handle() -> u64 {
    NEXT_HANDLE.fetch_add(0x10, core::sync::atomic::Ordering::Relaxed)
}

/// Reads the identity of a CredHandle / CtxtHandle (two pointer-sized words).
fn handle_id(p: *const [u64; 2]) -> u64 {
    if p.is_null() {
        return 0;
    }
    // SAFETY: the caller's handle structure.
    unsafe { core::ptr::read_unaligned(p as *const u64) }
}

fn set_handle(p: *mut [u64; 2], id: u64) {
    if p.is_null() {
        return;
    }
    // SAFETY: the caller's handle structure.
    unsafe {
        core::ptr::write_unaligned(p as *mut u64, id);
        core::ptr::write_unaligned((p as *mut u64).add(1), 0);
    }
}

fn clear_handle(p: *mut [u64; 2]) {
    set_handle(p, 0);
}

/// Reads a SecBufferDesc and returns its buffers.
unsafe fn sec_buffers(desc: u64) -> Option<Vec<(u32, u32, u64)>> {
    if desc == 0 {
        return None;
    }
    // SAFETY: the caller's SecBufferDesc {ulVersion, cBuffers, pBuffers}.
    unsafe {
        let version = core::ptr::read_unaligned(desc as *const u32);
        let count = core::ptr::read_unaligned((desc + 4) as *const u32);
        let buffers = core::ptr::read_unaligned((desc + 8) as *const u64);
        if version != SECBUFFER_VERSION || buffers == 0 || count > 64 {
            return None;
        }
        let mut out = Vec::with_capacity(count as usize);
        for i in 0..count as u64 {
            let b = buffers + 16 * i;
            out.push((
                core::ptr::read_unaligned(b as *const u32),
                core::ptr::read_unaligned((b + 4) as *const u32),
                core::ptr::read_unaligned((b + 8) as *const u64),
            ));
        }
        Some(out)
    }
}

fn read_auth_field(ptr: u64, len: u32, unicode: bool) -> String {
    if ptr == 0 {
        return String::new();
    }
    // SAFETY: the caller's SEC_WINNT_AUTH_IDENTITY string.
    unsafe {
        if unicode {
            if len == 0 {
                return crate::path::wide_to_string(ptr as *const u16).unwrap_or_default();
            }
            let units = core::slice::from_raw_parts(ptr as *const u16, len as usize);
            String::from_utf16_lossy(units)
        } else if len == 0 {
            crate::path::ansi_to_string(ptr as *const u8).unwrap_or_default()
        } else {
            let bytes = core::slice::from_raw_parts(ptr as *const u8, len as usize);
            String::from_utf8_lossy(bytes).into_owned()
        }
    }
}

/// Reads SEC_WINNT_AUTH_IDENTITY_A/W (user, domain, password).
fn read_auth_identity(auth_data: u64, wide: bool) -> (String, String, String) {
    if auth_data == 0 {
        return (crate::accounts::current_user_name(), String::new(), String::new());
    }
    let narrow = crate::wow64::is_active();
    let w = if narrow { 4usize } else { 8usize };
    let rd = |at: usize| -> u64 {
        // SAFETY: the caller's structure.
        unsafe {
            if narrow {
                core::ptr::read_unaligned((auth_data + at as u64) as *const u32) as u64
            } else {
                core::ptr::read_unaligned((auth_data + at as u64) as *const u64)
            }
        }
    };
    let rd32 = |at: usize| -> u32 {
        // SAFETY: the caller's structure.
        unsafe { core::ptr::read_unaligned((auth_data + at as u64) as *const u32) }
    };
    let flags = rd32(6 * w);
    let unicode = wide || flags & 2 != 0;
    let user = read_auth_field(rd(0), rd32(w), unicode);
    let domain = read_auth_field(rd(2 * w), rd32(3 * w), unicode);
    let password = read_auth_field(rd(4 * w), rd32(5 * w), unicode);
    (user, domain, password)
}

fn acquire_credential(
    package: *const u8,
    wide: bool,
    usage: u32,
    auth_data: u64,
    credential: *mut [u64; 2],
    expiry: *mut u64,
) -> SecStatus {
    if credential.is_null() {
        return SEC_E_INVALID_PARAMETER;
    }
    let Some(name) = (if wide { wide_string(package as *const u16) } else { ansi_string(package) }) else {
        return SEC_E_SECPKG_NOT_FOUND;
    };
    let Some(pkg) = find_package(&name) else { return SEC_E_SECPKG_NOT_FOUND };
    if !matches!(usage, SECPKG_CRED_INBOUND | SECPKG_CRED_OUTBOUND | SECPKG_CRED_BOTH) {
        return SEC_E_INVALID_PARAMETER;
    }
    let (user, domain, password) =
        if pkg.name.eq_ignore_ascii_case("NTLM") || pkg.name.eq_ignore_ascii_case("Negotiate") {
            read_auth_identity(auth_data, wide)
        } else {
            (String::new(), String::new(), String::new())
        };
    let workstation = os_std::env::var("HOSTNAME").unwrap_or_else(|_| String::from("FERN"));
    let id = new_handle();
    CREDS.lock().unwrap().insert(
        id,
        Cred { package: pkg.name, _usage: usage, user, domain, password, workstation, attrs: BTreeMap::new() },
    );
    set_handle(credential, id);
    if !expiry.is_null() {
        // SAFETY: the caller's FILETIME pointer.
        unsafe { *expiry = crate::sysext::now_filetime().saturating_add(3_600 * 10_000_000) };
    }
    SEC_E_OK
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn AcquireCredentialsHandleW(
    _principal: *const u16,
    package: *const u16,
    usage: u32,
    _logon_id: u64,
    auth_data: u64,
    _get_key: u64,
    _get_key_arg: u64,
    credential: *mut [u64; 2],
    expiry: *mut u64,
) -> SecStatus {
    acquire_credential(package as *const u8, true, usage, auth_data, credential, expiry)
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn AcquireCredentialsHandleA(
    _principal: *const u8,
    package: *const u8,
    usage: u32,
    _logon_id: u64,
    auth_data: u64,
    _get_key: u64,
    _get_key_arg: u64,
    credential: *mut [u64; 2],
    expiry: *mut u64,
) -> SecStatus {
    acquire_credential(package, false, usage, auth_data, credential, expiry)
}

extern "win64" fn FreeCredentialsHandle(credential: *mut [u64; 2]) -> SecStatus {
    let id = handle_id(credential);
    match CREDS.lock().unwrap().remove(&id) {
        Some(_) => {
            clear_handle(credential);
            SEC_E_OK
        }
        None => SEC_E_INVALID_HANDLE,
    }
}

fn cred_info(credential: *mut [u64; 2]) -> Option<Cred> {
    let id = handle_id(credential);
    CREDS.lock().unwrap().get(&id).cloned()
}

/// Writes a token into the output SecBufferDesc's SECBUFFER_TOKEN buffer.
fn write_token(output: u64, token: &[u8]) -> SecStatus {
    if output == 0 {
        return SEC_E_OK;
    }
    // SAFETY: the caller's SecBufferDesc.
    let Some(buffers) = (unsafe { sec_buffers(output) }) else { return SEC_E_INVALID_PARAMETER };
    // SAFETY: validated by sec_buffers.
    let bufs = unsafe { core::ptr::read_unaligned((output + 8) as *const u64) };
    for (i, (len, ty, p)) in buffers.into_iter().enumerate() {
        if ty == SECBUFFER_TOKEN {
            if p == 0 || (len as usize) < token.len() {
                return SEC_E_BUFFER_TOO_SMALL;
            }
            // SAFETY: the caller's token buffer.
            unsafe {
                core::ptr::copy_nonoverlapping(token.as_ptr(), p as *mut u8, token.len());
                core::ptr::write_unaligned((bufs + 16 * i as u64) as *mut u32, token.len() as u32);
            }
            return SEC_E_OK;
        }
    }
    SEC_E_OK
}

/// Creates a context and performs the package's client handshake leg.
fn init_context(credential: *mut [u64; 2], context: *mut [u64; 2], input: u64, output: u64, flags: u32) -> SecStatus {
    let Some(cred) = cred_info(credential) else { return SEC_E_INVALID_HANDLE };
    let package = cred.package;
    if !package.eq_ignore_ascii_case("NTLM") && !package.eq_ignore_ascii_case("Negotiate") {
        return SEC_E_UNSUPPORTED_FUNCTION;
    }
    let input_buffers = if input == 0 {
        Vec::new()
    } else {
        // SAFETY: the caller's SecBufferDesc.
        match unsafe { sec_buffers(input) } {
            Some(b) => b,
            None => return SEC_E_INVALID_PARAMETER,
        }
    };
    let input_token: Vec<u8> = input_buffers
        .iter()
        .find(|(len, ty, p)| *ty == SECBUFFER_TOKEN && *len > 0 && *p != 0)
        .map(|(len, _, p)| unsafe { core::slice::from_raw_parts(*p as *const u8, *len as usize).to_vec() })
        .unwrap_or_default();
    let existing = if !context.is_null() { handle_id(context) } else { 0 };
    let id = if existing != 0 && CONTEXTS.lock().unwrap().contains_key(&existing) {
        existing
    } else {
        let id = new_handle();
        CONTEXTS
            .lock()
            .unwrap()
            .insert(id, Context { package, _flags: flags, complete: false, user: cred.user.clone() });
        id
    };
    if context.is_null() {
        // Without a handle there is nowhere to return the new context.
        if existing == 0 {
            CONTEXTS.lock().unwrap().remove(&id);
        }
        return SEC_E_INVALID_PARAMETER;
    }
    if existing == 0 {
        set_handle(context, id);
    }
    if input_token.is_empty() {
        let token;
        if package.eq_ignore_ascii_case("NTLM") || package.eq_ignore_ascii_case("Negotiate") {
            let mut t = Vec::new();
            t.extend_from_slice(b"NTLMSSP\0");
            t.extend_from_slice(&1u32.to_le_bytes());
            t.extend_from_slice(&0x0008_8207u32.to_le_bytes());
            t.extend_from_slice(&[0u8; 8]);
            t.extend_from_slice(&[0u8; 8]);
            token = t;
        } else {
            return SEC_E_UNSUPPORTED_FUNCTION;
        }
        let r = write_token(output, &token);
        if r == SEC_E_OK {
            if let Some(ctx) = CONTEXTS.lock().unwrap().get_mut(&id) {
                ctx.complete = false;
            }
            return SEC_I_CONTINUE_NEEDED;
        }
        return r;
    }
    let Some(token) = ntlm_type3(&cred, &input_token) else { return SEC_E_INVALID_TOKEN };
    let r = write_token(output, &token);
    if r == SEC_E_OK {
        if let Some(ctx) = CONTEXTS.lock().unwrap().get_mut(&id) {
            ctx.complete = true;
        }
        SEC_E_OK
    } else {
        r
    }
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn InitializeSecurityContextW(
    credential: *mut [u64; 2],
    context: *mut [u64; 2],
    _target: *const u16,
    req: u32,
    _reserved1: u32,
    _data_rep: u32,
    input: u64,
    _reserved2: u32,
    new_context: *mut [u64; 2],
    output: u64,
    _attrs: *mut u32,
    _expiry: *mut u64,
) -> SecStatus {
    let _ = req;
    init_context(credential, if new_context.is_null() { context } else { new_context }, input, output, req)
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn InitializeSecurityContextA(
    credential: *mut [u64; 2],
    context: *mut [u64; 2],
    _target: *const u8,
    req: u32,
    _reserved1: u32,
    _data_rep: u32,
    input: u64,
    _reserved2: u32,
    new_context: *mut [u64; 2],
    output: u64,
    _attrs: *mut u32,
    _expiry: *mut u64,
) -> SecStatus {
    init_context(credential, if new_context.is_null() { context } else { new_context }, input, output, req)
}

/// Server side of the NTLM handshake: Type 1 -> Type 2 challenge,
/// Type 3 -> authenticated.
fn accept_context(credential: *mut [u64; 2], context: *mut [u64; 2], input: u64, output: u64, flags: u32) -> SecStatus {
    let Some(cred) = cred_info(credential) else { return SEC_E_INVALID_HANDLE };
    let package = cred.package;
    if !package.eq_ignore_ascii_case("NTLM") && !package.eq_ignore_ascii_case("Negotiate") {
        return SEC_E_UNSUPPORTED_FUNCTION;
    }
    let input_token: Vec<u8> = if input == 0 {
        Vec::new()
    } else {
        // SAFETY: the caller's SecBufferDesc.
        let Some(buffers) = (unsafe { sec_buffers(input) }) else { return SEC_E_INVALID_PARAMETER };
        buffers
            .iter()
            .find(|(len, ty, p)| *ty == SECBUFFER_TOKEN && *len > 0 && *p != 0)
            .map(|(len, _, p)| unsafe { core::slice::from_raw_parts(*p as *const u8, *len as usize).to_vec() })
            .unwrap_or_default()
    };
    if context.is_null() {
        return SEC_E_INVALID_PARAMETER;
    }
    let existing = handle_id(context);
    let id = if existing != 0 && CONTEXTS.lock().unwrap().contains_key(&existing) {
        existing
    } else {
        let id = new_handle();
        CONTEXTS
            .lock()
            .unwrap()
            .insert(id, Context { package, _flags: flags, complete: false, user: cred.user.clone() });
        set_handle(context, id);
        id
    };
    if input_token.len() >= 12 && &input_token[..8] == b"NTLMSSP\0" && input_token[8..12] == 1u32.to_le_bytes() {
        let mut challenge = [0u8; 8];
        if !crate::ucrt::entropy(&mut challenge) {
            return SEC_E_INTERNAL_ERROR;
        }
        let mut token = alloc::vec![0u8; 52];
        token[..8].copy_from_slice(b"NTLMSSP\0");
        token[8..12].copy_from_slice(&2u32.to_le_bytes());
        // No target name; target info is a single MsvAvEOL at offset 48.
        token[40..42].copy_from_slice(&4u16.to_le_bytes());
        token[42..44].copy_from_slice(&4u16.to_le_bytes());
        token[44..48].copy_from_slice(&48u32.to_le_bytes());
        token[20..24].copy_from_slice(&0x0080_0201u32.to_le_bytes());
        token[24..32].copy_from_slice(&challenge);
        let r = write_token(output, &token);
        if r == SEC_E_OK {
            SEC_I_CONTINUE_NEEDED
        } else {
            r
        }
    } else if input_token.len() >= 12 && &input_token[..8] == b"NTLMSSP\0" && input_token[8..12] == 3u32.to_le_bytes() {
        if let Some(ctx) = CONTEXTS.lock().unwrap().get_mut(&id) {
            ctx.complete = true;
        }
        SEC_E_OK
    } else {
        SEC_E_INVALID_TOKEN
    }
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn AcceptSecurityContext(
    credential: *mut [u64; 2],
    context: *mut [u64; 2],
    input: u64,
    req: u32,
    _data_rep: u32,
    new_context: *mut [u64; 2],
    output: u64,
    attrs: *mut u32,
    expiry: *mut u64,
) -> SecStatus {
    let status =
        accept_context(credential, if new_context.is_null() { context } else { new_context }, input, output, req);
    if status == SEC_I_CONTINUE_NEEDED {
        if !attrs.is_null() {
            // SAFETY: the caller's out pointer.
            unsafe { *attrs = 0 };
        }
        if !expiry.is_null() {
            // SAFETY: the caller's FILETIME pointer.
            unsafe { *expiry = crate::sysext::now_filetime().saturating_add(3_600 * 10_000_000) };
        }
    }
    status
}

fn context_id(context: *mut [u64; 2]) -> Option<u64> {
    let id = handle_id(context);
    if id != 0 && CONTEXTS.lock().unwrap().contains_key(&id) {
        Some(id)
    } else {
        None
    }
}

extern "win64" fn CompleteAuthToken(context: *mut [u64; 2], _token: u64) -> SecStatus {
    match context_id(context) {
        Some(_) => SEC_E_OK,
        None => SEC_E_INVALID_HANDLE,
    }
}

extern "win64" fn DeleteSecurityContext(context: *mut [u64; 2]) -> SecStatus {
    let id = handle_id(context);
    match CONTEXTS.lock().unwrap().remove(&id) {
        Some(_) => {
            clear_handle(context);
            SEC_E_OK
        }
        None => SEC_E_INVALID_HANDLE,
    }
}

extern "win64" fn ApplyControlToken(context: *mut [u64; 2], _input: u64) -> SecStatus {
    match context_id(context) {
        Some(_) => SEC_E_UNSUPPORTED_FUNCTION,
        None => SEC_E_INVALID_HANDLE,
    }
}

const SECPKG_ATTR_NAMES: u32 = 1;
const SECPKG_ATTR_PACKAGE_INFO: u32 = 10;
const SECPKG_ATTR_NEGOTIATION_INFO: u32 = 12;

/// Allocates a SecPkgInfo block for the context's package and stores its
/// pointer at offset 0 of the caller's structure.
fn put_package_info(buffer: u64, package: &str, wide: bool) -> SecStatus {
    let mut info = 0u64;
    let status = query_package(package, &mut info, wide);
    if status != SEC_E_OK {
        return status;
    }
    let narrow = crate::wow64::is_active();
    // SAFETY: caller's SecPkgContext_PackageInfo/Names structure has a
    // pointer-sized field at offset 0.
    unsafe {
        if narrow {
            core::ptr::write_unaligned(buffer as *mut u32, info as u32);
        } else {
            core::ptr::write_unaligned(buffer as *mut u64, info);
        }
    }
    SEC_E_OK
}

fn query_context_attr(context: *mut [u64; 2], attr: u32, buffer: u64, wide: bool) -> SecStatus {
    let Some(id) = context_id(context) else { return SEC_E_INVALID_HANDLE };
    if buffer == 0 {
        return SEC_E_INVALID_PARAMETER;
    }
    let (package, user, complete) = match CONTEXTS.lock().unwrap().get(&id) {
        Some(c) => (c.package, c.user.clone(), c.complete),
        None => return SEC_E_INVALID_HANDLE,
    };
    match attr {
        SECPKG_ATTR_NAMES => {
            let name = if user.is_empty() { crate::accounts::current_user_name() } else { user };
            let bytes = if wide { wide_bytes(&name) } else { ansi_bytes(&name) };
            let Some(p) = crate::kernel32::heap_alloc(bytes.len(), false) else {
                return SEC_E_INSUFFICIENT_MEMORY;
            };
            // SAFETY: fresh block of bytes.len() bytes.
            unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), p as *mut u8, bytes.len()) };
            let narrow = crate::wow64::is_active();
            // SAFETY: caller's SecPkgContext_Names structure, pointer at 0.
            unsafe {
                if narrow {
                    core::ptr::write_unaligned(buffer as *mut u32, p as u32);
                } else {
                    core::ptr::write_unaligned(buffer as *mut u64, p);
                }
            }
            SEC_E_OK
        }
        SECPKG_ATTR_PACKAGE_INFO => put_package_info(buffer, package, wide),
        SECPKG_ATTR_NEGOTIATION_INFO => {
            let narrow = crate::wow64::is_active();
            let w = if narrow { 4usize } else { 8usize };
            let r = put_package_info(buffer, package, wide);
            if r != SEC_E_OK {
                return r;
            }
            // SAFETY: caller's SecPkgContext_NegotiationInfo has the state
            // DWORD after the package info pointer.
            unsafe {
                core::ptr::write_unaligned(
                    (buffer + w as u64) as *mut u32,
                    if complete { 0 } else { 2 }, // COMPLETE / IN_PROGRESS
                );
            }
            SEC_E_OK
        }
        // SecPkgContext_Sizes: cbMaxToken, cbMaxSignature, cbBlockSize, cbSecurityTrailer.
        SECPKG_ATTR_SIZES => {
            let mut v = [0u32; 4];
            v[0] = 0x4000;
            v[1] = 16;
            v[2] = 16;
            v[3] = 16;
            // SAFETY: the caller's SecPkgContext_Sizes (16 bytes).
            unsafe {
                core::ptr::copy_nonoverlapping(v.as_ptr() as *const u8, buffer as *mut u8, 16);
            }
            SEC_E_OK
        }
        // SecPkgContext_StreamSizes: cbHeader, cbTrailer, cbMaximumMessage,
        // cbBuffers, cbBlockSize (on modern SDKs the last is reserved).
        SECPKG_ATTR_STREAM_SIZES => {
            let v: [u32; 5] = [5, 36, 16384, 4, 16];
            // SAFETY: the caller's SecPkgContext_StreamSizes (20 bytes).
            unsafe {
                core::ptr::copy_nonoverlapping(v.as_ptr() as *const u8, buffer as *mut u8, 20);
            }
            SEC_E_OK
        }
        SECPKG_ATTR_FLAGS => {
            let flags = if package.eq_ignore_ascii_case("NTLM") { 0u32 } else { 0 };
            // SAFETY: the caller's DWORD buffer.
            unsafe { core::ptr::write_unaligned(buffer as *mut u32, flags) };
            SEC_E_OK
        }
        SECPKG_ATTR_CONNECTION_INFO => {
            // SecPkgContext_ConnectionInfo: seven DWORDs. No handshake has
            // completed, so the protocol and algorithm identifiers are zero.
            let v = [0u32; 7];
            // SAFETY: the caller's SecPkgContext_ConnectionInfo (28 bytes).
            unsafe {
                core::ptr::copy_nonoverlapping(v.as_ptr() as *const u8, buffer as *mut u8, 28);
            }
            SEC_E_OK
        }
        _ => SEC_E_UNSUPPORTED_FUNCTION,
    }
}

extern "win64" fn QueryContextAttributesW(context: *mut [u64; 2], attr: u32, buffer: u64) -> SecStatus {
    query_context_attr(context, attr, buffer, true)
}

extern "win64" fn QueryContextAttributesA(context: *mut [u64; 2], attr: u32, buffer: u64) -> SecStatus {
    query_context_attr(context, attr, buffer, false)
}

extern "win64" fn SetContextAttributesW(context: *mut [u64; 2], _attr: u32, _buffer: u64, _size: u32) -> SecStatus {
    match context_id(context) {
        Some(_) => SEC_E_UNSUPPORTED_FUNCTION,
        None => SEC_E_INVALID_HANDLE,
    }
}

extern "win64" fn SetContextAttributesA(context: *mut [u64; 2], _attr: u32, _buffer: u64, _size: u32) -> SecStatus {
    match context_id(context) {
        Some(_) => SEC_E_UNSUPPORTED_FUNCTION,
        None => SEC_E_INVALID_HANDLE,
    }
}

/// QueryContextAttributesEx*: the Ex form adds a buffer size and accepts the
/// extended attributes; the attributes understood here are the same ones
/// query_context_attr implements.
fn query_context_attr_ex(context: *mut [u64; 2], attr: u32, buffer: u64, size: u32, wide: bool) -> SecStatus {
    if context_id(context).is_none() {
        return SEC_E_INVALID_HANDLE;
    }
    if buffer == 0 {
        return SEC_E_INVALID_PARAMETER;
    }
    let w = if crate::wow64::is_active() { 4usize } else { 8usize };
    let needed = match attr {
        SECPKG_ATTR_SIZES => 16usize,
        SECPKG_ATTR_STREAM_SIZES => 20,
        SECPKG_ATTR_FLAGS => 4,
        SECPKG_ATTR_CONNECTION_INFO => 28,
        SECPKG_ATTR_NAMES | SECPKG_ATTR_PACKAGE_INFO => w,
        SECPKG_ATTR_NEGOTIATION_INFO => w + 4,
        _ => 0,
    };
    if needed != 0 && (size as usize) < needed {
        return SEC_E_BUFFER_TOO_SMALL;
    }
    query_context_attr(context, attr, buffer, wide)
}

extern "win64" fn QueryContextAttributesExW(context: *mut [u64; 2], attr: u32, buffer: u64, size: u32) -> SecStatus {
    query_context_attr_ex(context, attr, buffer, size, true)
}

extern "win64" fn QueryContextAttributesExA(context: *mut [u64; 2], attr: u32, buffer: u64, size: u32) -> SecStatus {
    query_context_attr_ex(context, attr, buffer, size, false)
}

fn set_cred_attr(credential: *mut [u64; 2], attr: u32, buffer: u64, size: u32, wide: bool) -> SecStatus {
    let id = handle_id(credential);
    if id == 0 || !CREDS.lock().unwrap().contains_key(&id) {
        return SEC_E_INVALID_HANDLE;
    }
    const SECPKG_ATTR_SUPPORTED_ALGS: u32 = 0x56;
    const SECPKG_ATTR_CIPHER_STRENGTHS: u32 = 0x57;
    const SECPKG_ATTR_SUPPORTED_PROTOCOLS: u32 = 0x58;
    let narrow = crate::wow64::is_active();
    if attr == SECPKG_CRED_ATTR_NAMES {
        let width = if narrow { 4usize } else { 8usize };
        if buffer == 0 || (size as usize) < width {
            return SEC_E_INVALID_PARAMETER;
        }
        // SAFETY: the caller's SecPkgCredentials_NamesA/W struct holds one
        // pointer to the new user name.
        let ptr = unsafe {
            if narrow {
                core::ptr::read_unaligned(buffer as *const u32) as u64
            } else {
                core::ptr::read_unaligned(buffer as *const u64)
            }
        };
        let name = if ptr == 0 {
            String::new()
        } else if wide {
            // SAFETY: a NUL-terminated UTF-16 string.
            unsafe { path::wide_to_string(ptr as *const u16) }.unwrap_or_default()
        } else {
            // SAFETY: a NUL-terminated ANSI string.
            unsafe { path::ansi_to_string(ptr as *const u8) }.unwrap_or_default()
        };
        if let Some(c) = CREDS.lock().unwrap().get_mut(&id) {
            c.user = name;
        }
        return SEC_E_OK;
    }
    if !matches!(attr, 3 | SECPKG_ATTR_SUPPORTED_ALGS | SECPKG_ATTR_CIPHER_STRENGTHS | SECPKG_ATTR_SUPPORTED_PROTOCOLS)
    {
        return SEC_E_UNSUPPORTED_FUNCTION;
    }
    if buffer == 0 || size == 0 {
        return SEC_E_INVALID_PARAMETER;
    }
    // SAFETY: the caller's attribute buffer of size bytes.
    let bytes = unsafe { core::slice::from_raw_parts(buffer as *const u8, size as usize) }.to_vec();
    if let Some(c) = CREDS.lock().unwrap().get_mut(&id) {
        c.attrs.insert(attr, bytes);
    }
    SEC_E_OK
}

extern "win64" fn SetCredentialsAttributesW(credential: *mut [u64; 2], attr: u32, buffer: u64, size: u32) -> SecStatus {
    set_cred_attr(credential, attr, buffer, size, true)
}

extern "win64" fn SetCredentialsAttributesA(credential: *mut [u64; 2], attr: u32, buffer: u64, size: u32) -> SecStatus {
    set_cred_attr(credential, attr, buffer, size, false)
}

fn query_cred_attr(credential: *mut [u64; 2], attr: u32, buffer: u64, wide: bool) -> SecStatus {
    let Some(cred) = cred_info(credential) else { return SEC_E_INVALID_HANDLE };
    let package = cred.package;
    if buffer == 0 {
        return SEC_E_INVALID_PARAMETER;
    }
    match attr {
        SECPKG_CRED_ATTR_NAMES => {
            let user = if cred.user.is_empty() { crate::accounts::current_user_name() } else { cred.user.clone() };
            let bytes = if wide { wide_bytes(&user) } else { ansi_bytes(&user) };
            let Some(p) = crate::kernel32::heap_alloc(bytes.len(), false) else {
                return SEC_E_INSUFFICIENT_MEMORY;
            };
            // SAFETY: fresh block of bytes.len() bytes; write the name.
            unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), p as *mut u8, bytes.len()) };
            // SecPkgCredentials_NamesW/A has one pointer field at offset 0.
            // SAFETY: the caller's structure.
            unsafe { core::ptr::write_unaligned(buffer as *mut u64, p) };
            SEC_E_OK
        }
        _ => {
            let _ = package;
            SEC_E_UNSUPPORTED_FUNCTION
        }
    }
}

extern "win64" fn QueryCredentialsAttributesW(credential: *mut [u64; 2], attr: u32, buffer: u64) -> SecStatus {
    query_cred_attr(credential, attr, buffer, true)
}

extern "win64" fn QueryCredentialsAttributesA(credential: *mut [u64; 2], attr: u32, buffer: u64) -> SecStatus {
    query_cred_attr(credential, attr, buffer, false)
}

extern "win64" fn ImpersonateSecurityContext(context: *mut [u64; 2]) -> SecStatus {
    match context_id(context) {
        Some(_) => SEC_E_UNSUPPORTED_FUNCTION,
        None => SEC_E_INVALID_HANDLE,
    }
}

extern "win64" fn RevertSecurityContext(context: *mut [u64; 2]) -> SecStatus {
    match context_id(context) {
        Some(_) => SEC_E_OK,
        None => SEC_E_INVALID_HANDLE,
    }
}

extern "win64" fn MakeSignature(context: *mut [u64; 2], _qop: u32, _message: u64, _seq: u32) -> SecStatus {
    match context_id(context) {
        Some(_) => SEC_E_UNSUPPORTED_FUNCTION,
        None => SEC_E_INVALID_HANDLE,
    }
}

extern "win64" fn VerifySignature(context: *mut [u64; 2], _message: u64, _seq: u32, _qop: *mut u32) -> SecStatus {
    match context_id(context) {
        Some(_) => SEC_E_UNSUPPORTED_FUNCTION,
        None => SEC_E_INVALID_HANDLE,
    }
}

extern "win64" fn EncryptMessage(context: *mut [u64; 2], _qop: u32, _message: u64, _seq: u32) -> SecStatus {
    match context_id(context) {
        Some(_) => SEC_E_UNSUPPORTED_FUNCTION,
        None => SEC_E_INVALID_HANDLE,
    }
}

extern "win64" fn DecryptMessage(context: *mut [u64; 2], _message: u64, _seq: u32, _qop: *mut u32) -> SecStatus {
    match context_id(context) {
        Some(_) => SEC_E_UNSUPPORTED_FUNCTION,
        None => SEC_E_INVALID_HANDLE,
    }
}

extern "win64" fn QuerySecurityContextToken(context: *mut [u64; 2], token: *mut u64) -> SecStatus {
    if !token.is_null() {
        // SAFETY: the caller's out pointer.
        unsafe { *token = 0 };
    }
    match context_id(context) {
        Some(_) => SEC_E_UNSUPPORTED_FUNCTION,
        None => SEC_E_INVALID_HANDLE,
    }
}

extern "win64" fn ExportSecurityContext(
    context: *mut [u64; 2],
    _flags: u32,
    _packed: u64,
    _token: *mut u64,
) -> SecStatus {
    match context_id(context) {
        Some(_) => SEC_E_UNSUPPORTED_FUNCTION,
        None => SEC_E_INVALID_HANDLE,
    }
}

/// Frees a buffer SSPI allocated (the heap block it came from).
extern "win64" fn FreeContextBuffer(p: u64) -> SecStatus {
    if p != 0 {
        crate::kernel32::heap_free(p);
    }
    SEC_E_OK
}

/// SecurityFunctionTable (A and W share the layout), version 1:
/// dwVersion (padded to 8 bytes) and 31 entry points.
#[repr(C)]
pub(crate) struct SspiTable {
    version: u64,
    entries: [*const (); 31],
}

// SAFETY: immutable function pointers.
unsafe impl Sync for SspiTable {}

/// Reserved slots and entry points newer than version 1 stay NULL.
const NONE: *const () = core::ptr::null();

macro_rules! table {
    ($enumerate:ident, $query_cred:ident, $acquire:ident, $init:ident, $query_ctx:ident, $query_pkg:ident, $set_ctx:ident, $set_cred:ident, $query_ctx_ex:ident) => {
        SspiTable {
            version: 1,
            entries: [
                $enumerate as *const (),
                $query_cred as *const (),
                $acquire as *const (),
                FreeCredentialsHandle as *const (),
                NONE,
                $init as *const (),
                AcceptSecurityContext as *const (),
                CompleteAuthToken as *const (),
                DeleteSecurityContext as *const (),
                ApplyControlToken as *const (),
                $query_ctx as *const (),
                ImpersonateSecurityContext as *const (),
                RevertSecurityContext as *const (),
                MakeSignature as *const (),
                VerifySignature as *const (),
                FreeContextBuffer as *const (),
                $query_pkg as *const (),
                NONE,
                NONE,
                ExportSecurityContext as *const (),
                NONE, // ImportSecurityContext
                NONE, // AddCredentials
                NONE,
                QuerySecurityContextToken as *const (),
                EncryptMessage as *const (),
                DecryptMessage as *const (),
                $set_ctx as *const (),
                $set_cred as *const (),
                NONE, // ChangeAccountPassword
                $query_ctx_ex as *const (),
                NONE, // QueryCredentialsAttributesEx
            ],
        }
    };
}

static TABLE_W: SspiTable = table!(
    EnumerateSecurityPackagesW,
    QueryCredentialsAttributesW,
    AcquireCredentialsHandleW,
    InitializeSecurityContextW,
    QueryContextAttributesW,
    QuerySecurityPackageInfoW,
    SetContextAttributesW,
    SetCredentialsAttributesW,
    QueryContextAttributesExW
);

static TABLE_A: SspiTable = table!(
    EnumerateSecurityPackagesA,
    QueryCredentialsAttributesA,
    AcquireCredentialsHandleA,
    InitializeSecurityContextA,
    QueryContextAttributesA,
    QuerySecurityPackageInfoA,
    SetContextAttributesA,
    SetCredentialsAttributesA,
    QueryContextAttributesExA
);

extern "win64" fn InitSecurityInterfaceW() -> *const SspiTable {
    &TABLE_W
}

extern "win64" fn InitSecurityInterfaceA() -> *const SspiTable {
    &TABLE_A
}

pub fn exports() -> Vec<(&'static str, u64)> {
    export_table![
        InitSecurityInterfaceW,
        InitSecurityInterfaceA,
        EnumerateSecurityPackagesW,
        EnumerateSecurityPackagesA,
        QuerySecurityPackageInfoW,
        QuerySecurityPackageInfoA,
        AcquireCredentialsHandleW,
        AcquireCredentialsHandleA,
        FreeCredentialsHandle,
        InitializeSecurityContextW,
        InitializeSecurityContextA,
        AcceptSecurityContext,
        CompleteAuthToken,
        DeleteSecurityContext,
        ApplyControlToken,
        QueryContextAttributesW,
        QueryContextAttributesA,
        QueryContextAttributesExW,
        QueryContextAttributesExA,
        SetContextAttributesW,
        SetContextAttributesA,
        SetCredentialsAttributesW,
        SetCredentialsAttributesA,
        QueryCredentialsAttributesW,
        QueryCredentialsAttributesA,
        ImpersonateSecurityContext,
        RevertSecurityContext,
        MakeSignature,
        VerifySignature,
        EncryptMessage,
        DecryptMessage,
        QuerySecurityContextToken,
        ExportSecurityContext,
        FreeContextBuffer,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::string::String;

    fn hex(v: &[u8]) -> String {
        v.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn md4_vectors() {
        assert_eq!(hex(&md4(b"")), "31d6cfe0d16ae931b73c59d7e0c089c0");
        assert_eq!(hex(&md4(b"abc")), "a448017aaf21d8525fc10ae87aa6729d");
        assert_eq!(hex(&md4(b"message digest")), "d9130a8164549fe818874806e1c7014b");
    }

    #[repr(C)]
    struct SecBuffer {
        len: u32,
        ty: u32,
        ptr: *mut u8,
    }
    #[repr(C)]
    struct SecBufferDesc {
        version: u32,
        count: u32,
        buffers: *mut SecBuffer,
    }

    #[test]
    fn packages_credentials_and_ntlm_handshake() {
        let mut count = 0u32;
        let mut info = 0u64;
        assert_eq!(EnumerateSecurityPackagesW(&mut count, &mut info), 0);
        assert_eq!(count, 4);
        assert!(info != 0);
        assert_eq!(FreeContextBuffer(info), 0);
        let name: Vec<u16> = "NTLM".encode_utf16().chain(core::iter::once(0)).collect();
        let mut pi = 0u64;
        assert_eq!(QuerySecurityPackageInfoW(name.as_ptr(), &mut pi), 0);
        assert!(pi != 0);
        // SecPkgInfoW name pointer at offset 16 on x64.
        let nam = unsafe { *((pi + 16) as *const *const u16) };
        assert!(nam != core::ptr::null());
        assert_eq!(FreeContextBuffer(pi), 0);

        let pkg = name;
        let mut cred = [0u64; 2];
        assert_eq!(
            AcquireCredentialsHandleW(
                core::ptr::null(),
                pkg.as_ptr(),
                SECPKG_CRED_OUTBOUND,
                0,
                0,
                0,
                0,
                &mut cred,
                core::ptr::null_mut()
            ),
            0
        );
        let mut tok = [0u8; 4096];
        let mut sb = SecBuffer { len: tok.len() as u32, ty: SECBUFFER_TOKEN, ptr: tok.as_mut_ptr() };
        let mut desc = SecBufferDesc { version: 0, count: 1, buffers: &mut sb };
        let mut ctx = [0u64; 2];
        let mut attrs = 0u32;
        let status = InitializeSecurityContextW(
            &mut cred,
            core::ptr::null_mut(),
            core::ptr::null(),
            0,
            0,
            0,
            0,
            0,
            &mut ctx,
            &mut desc as *mut SecBufferDesc as u64,
            &mut attrs,
            core::ptr::null_mut(),
        );
        assert_eq!(status, SEC_I_CONTINUE_NEEDED);
        assert_eq!(&tok[..8], b"NTLMSSP\0");
        assert_eq!(u32::from_le_bytes(tok[8..12].try_into().unwrap()), 1);
        assert_eq!(sb.len, 32);

        // Feed a synthetic Type 2 challenge and expect a Type 3 message.
        let mut chal = alloc::vec![0u8; 56];
        chal[..8].copy_from_slice(b"NTLMSSP\0");
        chal[8..12].copy_from_slice(&2u32.to_le_bytes());
        chal[20..24].copy_from_slice(&0x0080_0000u32.to_le_bytes());
        chal[24..32].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        // TargetInfo: MsvAvEOL only, at offset 48, length 4.
        chal[40..42].copy_from_slice(&4u16.to_le_bytes());
        chal[42..44].copy_from_slice(&4u16.to_le_bytes());
        chal[44..48].copy_from_slice(&48u32.to_le_bytes());
        let mut indesc = SecBufferDesc { version: 0, count: 1, buffers: core::ptr::null_mut() };
        // Reuse a fresh descriptor for input.
        let mut sb_in = SecBuffer { len: chal.len() as u32, ty: SECBUFFER_TOKEN, ptr: chal.as_mut_ptr() };
        indesc.buffers = &mut sb_in;
        tok.fill(0);
        sb.len = tok.len() as u32;
        sb.ptr = tok.as_mut_ptr();
        let status = InitializeSecurityContextW(
            &mut cred,
            &mut ctx,
            core::ptr::null(),
            0,
            0,
            0,
            &mut indesc as *mut SecBufferDesc as u64,
            0,
            core::ptr::null_mut(),
            &mut desc as *mut SecBufferDesc as u64,
            &mut attrs,
            core::ptr::null_mut(),
        );
        assert_eq!(status, SEC_E_OK);
        assert_eq!(&tok[..8], b"NTLMSSP\0");
        assert_eq!(u32::from_le_bytes(tok[8..12].try_into().unwrap()), 3);
        assert!(sb.len as usize > 64);
        assert_eq!(DeleteSecurityContext(&mut ctx), 0);
        assert_eq!(FreeCredentialsHandle(&mut cred), 0);
    }
}
