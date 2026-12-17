//! CryptoAPI hashing (advapi32): verify-only provider contexts and hash
//! objects for MD5, SHA-1 and SHA-256. Key containers do not exist, so a
//! context that names one fails with NTE_BAD_KEYSET and there is no key
//! to sign with (NTE_NO_KEY). Errors are the NTE_* codes Windows sets.
#![allow(non_snake_case)]
use crate::{kernel32::fail, path};
use alloc::{boxed::Box, collections::BTreeMap, vec::Vec};
use os_std::sync::Mutex;

const NTE_BAD_HASH: u32 = 0x8009_0002;
const NTE_BAD_DATA: u32 = 0x8009_0005;
const NTE_BAD_ALGID: u32 = 0x8009_0008;
const NTE_BAD_FLAGS: u32 = 0x8009_0009;
const NTE_BAD_TYPE: u32 = 0x8009_000A;
const NTE_NO_KEY: u32 = 0x8009_000D;
const NTE_BAD_HASH_STATE: u32 = 0x8009_000C;
const NTE_BAD_UID: u32 = 0x8009_0001;
const NTE_BAD_KEYSET: u32 = 0x8009_0016;
const NTE_BAD_KEY: u32 = 0x8009_0003;
const NTE_BAD_LEN: u32 = 0x8009_0004;
const ERROR_MORE_DATA: u32 = 234;
const ERROR_INVALID_PARAMETER: u32 = 87;

const CRYPT_VERIFYCONTEXT: u32 = 0xF000_0000;
const CRYPT_SILENT: u32 = 0x40;
const CALG_MD5: u32 = 0x8003;
const CALG_SHA1: u32 = 0x8004;
const CALG_HMAC: u32 = 0x8009;
const CALG_SHA_256: u32 = 0x800C;
const CALG_SHA_384: u32 = 0x800D;
const CALG_SHA_512: u32 = 0x800E;
const CALG_AES_128: u32 = 0x660E;
const CALG_AES_192: u32 = 0x660F;
const CALG_AES_256: u32 = 0x6610;
const HP_ALGID: u32 = 1;
const HP_HASHVAL: u32 = 2;
const HP_HASHSIZE: u32 = 4;
const HP_HMAC_INFO: u32 = 5;
const PLAINTEXTKEYBLOB: u8 = 8;
const KP_IV: u32 = 1;
const KP_PADDING: u32 = 3;
const KP_MODE: u32 = 4;
const KP_ALGID: u32 = 8;
const KP_KEYLEN: u32 = 9;
const CRYPT_MODE_CBC: u32 = 1;
const CRYPT_MODE_ECB: u32 = 2;
const PKCS5_PADDING: u32 = 1;

#[derive(Clone)]
enum State {
    Md5(Md5),
    Sha1(Sha1),
    Sha256(fernt_crypto::Sha256),
    Sha384(sha2::Sha384),
    Sha512(sha2::Sha512),
    Hmac { hash_alg: u32, inner: Box<State>, outer: Vec<u8> },
}

impl State {
    fn update(&mut self, data: &[u8]) {
        use sha2::Digest;
        match self {
            State::Md5(s) => s.update(data),
            State::Sha1(s) => s.update(data),
            State::Sha256(s) => s.update(data),
            State::Sha384(s) => s.update(data),
            State::Sha512(s) => s.update(data),
            State::Hmac { inner, .. } => inner.update(data),
        }
    }

    fn finish(self) -> Vec<u8> {
        use sha2::Digest;
        match self {
            State::Md5(s) => s.finish().to_vec(),
            State::Sha1(s) => s.finish().to_vec(),
            State::Sha256(s) => s.finish().to_vec(),
            State::Sha384(s) => s.finalize().to_vec(),
            State::Sha512(s) => s.finalize().to_vec(),
            State::Hmac { hash_alg, inner, mut outer } => {
                let mut inner_value = (*inner).finish();
                let mut o = match hash_state(hash_alg) {
                    Some(s) => s,
                    None => return Vec::new(),
                };
                o.update(&outer);
                o.update(&inner_value);
                crate::bcrypt::zeroize(&mut outer);
                crate::bcrypt::zeroize(&mut inner_value);
                o.finish()
            }
        }
    }
}

fn hash_state(alg: u32) -> Option<State> {
    Some(match alg {
        CALG_MD5 => State::Md5(Md5::new()),
        CALG_SHA1 => State::Sha1(Sha1::new()),
        CALG_SHA_256 => State::Sha256(fernt_crypto::Sha256::new()),
        CALG_SHA_384 => State::Sha384(<sha2::Sha384 as sha2::Digest>::new()),
        CALG_SHA_512 => State::Sha512(<sha2::Sha512 as sha2::Digest>::new()),
        _ => return None,
    })
}

fn hash_len(alg: u32) -> u32 {
    match alg {
        CALG_MD5 => 16,
        CALG_SHA1 => 20,
        CALG_SHA_256 => 32,
        CALG_SHA_384 => 48,
        CALG_SHA_512 => 64,
        _ => 0,
    }
}

fn hash_block(alg: u32) -> usize {
    match alg {
        CALG_SHA_384 | CALG_SHA_512 => 128,
        _ => 64,
    }
}

/// HMAC state with the inner pad already fed to the inner hash.
fn hmac_state(hash_alg: u32, key: &[u8]) -> Option<State> {
    let block = hash_block(hash_alg);
    let mut k = alloc::vec![0u8; block];
    if key.len() > block {
        let mut h = hash_state(hash_alg)?;
        h.update(key);
        let d = h.finish();
        k[..d.len()].copy_from_slice(&d);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner_pad = k.clone();
    let mut outer = k.clone();
    for b in inner_pad.iter_mut() {
        *b ^= 0x36;
    }
    for b in outer.iter_mut() {
        *b ^= 0x5c;
    }
    crate::bcrypt::zeroize(&mut k);
    let mut inner = hash_state(hash_alg)?;
    inner.update(&inner_pad);
    crate::bcrypt::zeroize(&mut inner_pad);
    Some(State::Hmac { hash_alg, inner: Box::new(inner), outer })
}

struct Hash {
    alg: u32,
    state: State,
    /// Set once the value was read: no more data may be hashed.
    done: Option<Vec<u8>>,
    /// The HMAC key, kept until HP_HMAC_INFO selects the hash algorithm.
    hmac_key: Option<Vec<u8>>,
}

#[derive(Clone)]
enum KeyMaterial {
    Hmac { hash_alg: u32, key: Vec<u8> },
    Aes { bits: u32, key: Vec<u8>, iv: [u8; 16], mode: u32, padding: u32 },
}

#[derive(Clone)]
struct CryptoKey {
    material: KeyMaterial,
}

struct Context {
    kind: u32,
    refs: u32,
}

static CONTEXTS: Mutex<BTreeMap<u64, Context>> = Mutex::new(BTreeMap::new());
static HASHES: Mutex<BTreeMap<u64, Hash>> = Mutex::new(BTreeMap::new());
static KEYS: Mutex<BTreeMap<u64, CryptoKey>> = Mutex::new(BTreeMap::new());
static NEXT: Mutex<u64> = Mutex::new(0x6c00_0004);

fn next() -> u64 {
    let mut n = NEXT.lock().unwrap();
    let h = *n;
    *n += 4;
    h
}

fn acquire_context(named: bool, kind: u32, flags: u32, out: *mut u64) -> i32 {
    if out.is_null() || flags & !(CRYPT_VERIFYCONTEXT | CRYPT_SILENT | 0x8 | 0x10 | 0x20) != 0 {
        return fail(NTE_BAD_FLAGS, 0);
    }
    if ![1, 12, 24].contains(&kind) {
        return fail(NTE_BAD_TYPE, 0);
    }
    if flags & CRYPT_VERIFYCONTEXT == 0 || named {
        return fail(NTE_BAD_KEYSET, 0); // no key containers
    }
    let h = next();
    CONTEXTS.lock().unwrap().insert(h, Context { kind, refs: 1 });
    // SAFETY: the caller's out pointer.
    unsafe { *out = h };
    1
}

/// Provider types 1 (PROV_RSA_FULL), 12 (PROV_RSA_SCHANNEL) and 24
/// (PROV_RSA_AES) hash with these algorithms; the provider name is not
/// checked against Microsoft's (they all share the algorithms used here).
extern "win64" fn CryptAcquireContextW(
    out: *mut u64,
    container: *const u16,
    _provider: *const u16,
    kind: u32,
    flags: u32,
) -> i32 {
    // SAFETY: NULL or a NUL-terminated name.
    let named = unsafe { path::wide_to_string(container) }.is_some_and(|c| !c.is_empty());
    acquire_context(named, kind, flags, out)
}

extern "win64" fn CryptAcquireContextA(
    out: *mut u64,
    container: *const u8,
    _provider: *const u8,
    kind: u32,
    flags: u32,
) -> i32 {
    // SAFETY: NULL or a NUL-terminated name.
    let named = unsafe { path::ansi_to_string(container) }.is_some_and(|c| !c.is_empty());
    acquire_context(named, kind, flags, out)
}

extern "win64" fn CryptReleaseContext(h: u64, flags: u32) -> i32 {
    if flags != 0 {
        return fail(NTE_BAD_FLAGS, 0);
    }
    let mut ctxs = CONTEXTS.lock().unwrap();
    let Some(ctx) = ctxs.get_mut(&h) else { return fail(NTE_BAD_UID, 0) };
    ctx.refs -= 1;
    if ctx.refs == 0 {
        ctxs.remove(&h);
    }
    1
}

extern "win64" fn CryptContextAddRef(prov: u64, reserved: *mut u32, flags: u32) -> i32 {
    if flags != 0 || !reserved.is_null() {
        return fail(NTE_BAD_FLAGS, 0);
    }
    let mut ctxs = CONTEXTS.lock().unwrap();
    match ctxs.get_mut(&prov) {
        Some(ctx) => {
            ctx.refs += 1;
            1
        }
        None => fail(NTE_BAD_UID, 0),
    }
}

const PP_IMPTYPE: u32 = 3;
const PP_VERSION: u32 = 5;
const PP_PROVTYPE: u32 = 16;
const PP_KEYSTORAGE: u32 = 17;
const PP_KEYSPEC: u32 = 39;

extern "win64" fn CryptGetProvParam(prov: u64, param: u32, data: *mut u8, len: *mut u32, flags: u32) -> i32 {
    if len.is_null() || flags != 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let kind = match CONTEXTS.lock().unwrap().get(&prov) {
        Some(c) => c.kind,
        None => return fail(NTE_BAD_UID, 0),
    };
    let out: Vec<u8> = match param {
        PP_PROVTYPE => kind.to_le_bytes().to_vec(),
        PP_IMPTYPE => 2u32.to_le_bytes().to_vec(),    // CRYPT_IMPL_SOFTWARE
        PP_KEYSTORAGE => 1u32.to_le_bytes().to_vec(), // CRYPT_SEC_DESCR
        PP_VERSION => (if kind == 1 { 0x0001_0000u32 } else { 0x0002_0000 }).to_le_bytes().to_vec(),
        PP_KEYSPEC => 3u32.to_le_bytes().to_vec(), // AT_KEYEXCHANGE | AT_SIGNATURE
        _ => return fail(NTE_BAD_TYPE, 0),
    };
    // SAFETY: caller's length pointer and buffer of *len bytes.
    unsafe {
        if data.is_null() {
            *len = out.len() as u32;
            return 1;
        }
        if (*len as usize) < out.len() {
            *len = out.len() as u32;
            return fail(ERROR_MORE_DATA, 0);
        }
        core::ptr::copy_nonoverlapping(out.as_ptr(), data, out.len());
        *len = out.len() as u32;
    }
    1
}

extern "win64" fn CryptCreateHash(prov: u64, alg: u32, key: u64, flags: u32, out: *mut u64) -> i32 {
    if !CONTEXTS.lock().unwrap().contains_key(&prov) {
        return fail(NTE_BAD_UID, 0);
    }
    if flags != 0 || out.is_null() {
        return fail(NTE_BAD_FLAGS, 0);
    }
    let (state, hmac_key) = if alg == CALG_HMAC {
        if key == 0 {
            return fail(NTE_NO_KEY, 0);
        }
        let k = match KEYS.lock().unwrap().get(&key).cloned() {
            Some(CryptoKey { material: KeyMaterial::Hmac { hash_alg, key } }) => (hash_alg, key),
            Some(_) => return fail(NTE_BAD_KEY, 0),
            None => return fail(NTE_BAD_KEY, 0),
        };
        match hmac_state(k.0, &k.1) {
            Some(s) => (s, Some(k.1)),
            None => return fail(NTE_BAD_ALGID, 0),
        }
    } else {
        if key != 0 {
            return fail(NTE_NO_KEY, 0);
        }
        match hash_state(alg) {
            Some(s) => (s, None),
            None => return fail(NTE_BAD_ALGID, 0),
        }
    };
    let h = next();
    HASHES.lock().unwrap().insert(h, Hash { alg, state, done: None, hmac_key });
    // SAFETY: the caller's out pointer.
    unsafe { *out = h };
    1
}

extern "win64" fn CryptHashData(h: u64, data: *const u8, len: u32, flags: u32) -> i32 {
    if flags & !1 != 0 {
        return fail(NTE_BAD_FLAGS, 0); // CRYPT_USERDATA only
    }
    let mut all = HASHES.lock().unwrap();
    let Some(hash) = all.get_mut(&h) else { return fail(NTE_BAD_HASH, 0) };
    if hash.done.is_some() {
        return fail(NTE_BAD_HASH_STATE, 0);
    }
    if len == 0 {
        return 1;
    }
    if data.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: the caller's `len` bytes.
    let bytes = unsafe { core::slice::from_raw_parts(data, len as usize) };
    hash.state.update(bytes);
    1
}

fn value(hash: &mut Hash) -> Vec<u8> {
    if hash.done.is_none() {
        hash.done = Some(hash.state.clone().finish());
    }
    hash.done.clone().unwrap_or_default()
}

extern "win64" fn CryptGetHashParam(h: u64, param: u32, buf: *mut u8, len: *mut u32, flags: u32) -> i32 {
    if flags != 0 || len.is_null() {
        return fail(NTE_BAD_FLAGS, 0);
    }
    let mut all = HASHES.lock().unwrap();
    let Some(hash) = all.get_mut(&h) else { return fail(NTE_BAD_HASH, 0) };
    let size = match hash.alg {
        CALG_MD5 => 16u32,
        CALG_SHA1 => 20,
        CALG_SHA_256 => 32,
        CALG_SHA_384 => 48,
        CALG_SHA_512 => 64,
        CALG_HMAC => {
            let inner_alg = match &hash.state {
                State::Hmac { hash_alg, .. } => *hash_alg,
                _ => CALG_SHA1,
            };
            hash_len(inner_alg)
        }
        _ => 32,
    };
    let out: Vec<u8> = match param {
        HP_ALGID => hash.alg.to_le_bytes().to_vec(),
        HP_HASHSIZE => size.to_le_bytes().to_vec(),
        HP_HASHVAL => {
            if buf.is_null() {
                // A size query does not finish the hash.
                // SAFETY: the caller's out length.
                unsafe { *len = size };
                return 1;
            }
            value(hash)
        }
        _ => return fail(NTE_BAD_TYPE, 0),
    };
    // SAFETY: the caller's in/out length and buffer of that size.
    unsafe {
        if buf.is_null() {
            *len = out.len() as u32;
            return 1;
        }
        if (*len as usize) < out.len() {
            *len = out.len() as u32;
            return fail(ERROR_MORE_DATA, 0);
        }
        core::ptr::copy_nonoverlapping(out.as_ptr(), buf, out.len());
        *len = out.len() as u32;
    }
    1
}

/// HP_HASHVAL sets a finished value (to be signed); nothing else is
/// settable for these hashes.
extern "win64" fn CryptSetHashParam(h: u64, param: u32, data: *const u8, flags: u32) -> i32 {
    if flags != 0 {
        return fail(NTE_BAD_FLAGS, 0);
    }
    let mut all = HASHES.lock().unwrap();
    let Some(hash) = all.get_mut(&h) else { return fail(NTE_BAD_HASH, 0) };
    if param == HP_HMAC_INFO {
        if data.is_null() || hash.hmac_key.is_none() {
            return fail(NTE_BAD_TYPE, 0);
        }
        // SAFETY: the caller's HMAC_INFO {HashAlgid, ...}: HashAlgid is the first DWORD.
        let hash_alg = unsafe { core::ptr::read_unaligned(data as *const u32) };
        if !matches!(hash_alg, CALG_MD5 | CALG_SHA1 | CALG_SHA_256 | CALG_SHA_384 | CALG_SHA_512) {
            return fail(NTE_BAD_ALGID, 0);
        }
        let key = hash.hmac_key.clone().unwrap_or_default();
        let Some(state) = hmac_state(hash_alg, &key) else { return fail(NTE_BAD_ALGID, 0) };
        hash.state = state;
        hash.done = None;
        return 1;
    }
    if param != HP_HASHVAL || data.is_null() {
        return fail(NTE_BAD_TYPE, 0);
    }
    let size = match hash.alg {
        CALG_MD5 => 16,
        CALG_SHA1 => 20,
        CALG_SHA_256 => 32,
        CALG_SHA_384 => 48,
        CALG_SHA_512 => 64,
        CALG_HMAC => match &hash.state {
            State::Hmac { hash_alg, .. } => hash_len(*hash_alg) as usize,
            _ => 20,
        },
        _ => 32,
    };
    // SAFETY: the caller's hash-sized value.
    hash.done = Some(unsafe { core::slice::from_raw_parts(data, size) }.to_vec());
    1
}

extern "win64" fn CryptDestroyHash(h: u64) -> i32 {
    match HASHES.lock().unwrap().remove(&h) {
        Some(mut hash) => {
            if let Some(key) = hash.hmac_key.as_mut() {
                crate::bcrypt::zeroize(key);
            }
            if let State::Hmac { outer, .. } = &mut hash.state {
                crate::bcrypt::zeroize(outer);
            }
            1
        }
        None => fail(NTE_BAD_HASH, 0),
    }
}

/// Signing needs a key pair in a key container; there are none.
extern "win64" fn CryptSignHashW(
    h: u64,
    _spec: u32,
    _desc: *const u16,
    _flags: u32,
    _sig: *mut u8,
    _len: *mut u32,
) -> i32 {
    if !HASHES.lock().unwrap().contains_key(&h) {
        return fail(NTE_BAD_HASH, 0);
    }
    fail(NTE_NO_KEY, 0)
}

// ---- MD5 (RFC 1321) and SHA-1 (FIPS 180-4) ---------------------------------------------

/// The common Merkle-Damgard buffering of 64-byte blocks.
#[derive(Clone)]
struct Blocks {
    buf: [u8; 64],
    used: usize,
    total: u64,
}

impl Blocks {
    fn new() -> Blocks {
        Blocks { buf: [0; 64], used: 0, total: 0 }
    }

    fn update(&mut self, mut data: &[u8], mut block: impl FnMut(&[u8; 64])) {
        self.total += data.len() as u64;
        while !data.is_empty() {
            let n = (64 - self.used).min(data.len());
            self.buf[self.used..self.used + n].copy_from_slice(&data[..n]);
            self.used += n;
            data = &data[n..];
            if self.used == 64 {
                block(&self.buf);
                self.used = 0;
            }
        }
    }

    /// Pads with 0x80, zeros and the bit length (`big` endian or little).
    fn finish(mut self, big: bool, mut block: impl FnMut(&[u8; 64])) {
        let bits = self.total.wrapping_mul(8);
        let mut pad = alloc::vec![0x80u8];
        pad.resize(if self.used < 56 { 56 - self.used } else { 120 - self.used }, 0);
        pad.extend_from_slice(&if big { bits.to_be_bytes() } else { bits.to_le_bytes() });
        let total = self.total;
        self.update(&pad, &mut block);
        self.total = total;
    }
}

#[derive(Clone)]
pub(crate) struct Md5 {
    s: [u32; 4],
    b: Blocks,
}

impl Md5 {
    pub(crate) fn new() -> Md5 {
        Md5 { s: [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476], b: Blocks::new() }
    }

    fn block(s: &mut [u32; 4], m: &[u8; 64]) {
        const R: [u32; 16] = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
        let w: Vec<u32> = m.chunks(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect();
        let [mut a, mut b, mut c, mut d] = *s;
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            // K[i] = floor(abs(sin(i + 1)) * 2^32), precomputed.
            let k = MD5_K[i];
            let t = d;
            d = c;
            c = b;
            b = b.wrapping_add(
                a.wrapping_add(f).wrapping_add(k).wrapping_add(w[g]).rotate_left(R[(i / 16) * 4 + i % 4]),
            );
            a = t;
        }
        for (x, y) in s.iter_mut().zip([a, b, c, d]) {
            *x = x.wrapping_add(y);
        }
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        let s = &mut self.s;
        self.b.update(data, |m| Md5::block(s, m));
    }

    pub(crate) fn finish(mut self) -> [u8; 16] {
        let s = &mut self.s;
        self.b.finish(false, |m| Md5::block(s, m));
        let mut out = [0u8; 16];
        for (i, v) in self.s.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        out
    }
}

const MD5_K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501, 0x698098d8,
    0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340,
    0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87,
    0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
    0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039,
    0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92,
    0xffeff47d, 0x85845dd1, 0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
    0xeb86d391,
];

#[derive(Clone)]
pub(crate) struct Sha1 {
    s: [u32; 5],
    b: Blocks,
}

impl Sha1 {
    pub(crate) fn new() -> Sha1 {
        Sha1 { s: [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0], b: Blocks::new() }
    }

    fn block(s: &mut [u32; 5], m: &[u8; 64]) {
        let mut w = [0u32; 80];
        for (i, c) in m.chunks(4).enumerate() {
            w[i] = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = *s;
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i / 20 {
                0 => ((b & c) | (!b & d), 0x5A82_7999),
                1 => (b ^ c ^ d, 0x6ED9_EBA1),
                2 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        for (x, y) in s.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(y);
        }
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        let s = &mut self.s;
        self.b.update(data, |m| Sha1::block(s, m));
    }

    pub(crate) fn finish(mut self) -> [u8; 20] {
        let s = &mut self.s;
        self.b.finish(true, |m| Sha1::block(s, m));
        let mut out = [0u8; 20];
        for (i, v) in self.s.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
        }
        out
    }
}

/// CryptGenRandom: bytes from the kernel's random number generator.
extern "win64" fn CryptGenRandom(prov: u64, len: u32, buf: *mut u8) -> i32 {
    if !CONTEXTS.lock().unwrap().contains_key(&prov) {
        return fail(crate::error::ERROR_INVALID_HANDLE, 0);
    }
    if len == 0 {
        return 1;
    }
    if buf.is_null() {
        return fail(crate::error::ERROR_INVALID_PARAMETER, 0);
    }
    // The caller's buffer may be uninitialised: fill a scratch block of
    // ours at a time and copy it out (no allocation of the request's size).
    let mut chunk = [0u8; 256];
    let mut done = 0usize;
    while done < len as usize {
        let n = (len as usize - done).min(chunk.len());
        if !crate::ucrt::entropy(&mut chunk[..n]) {
            return fail(0x8009_0020, 0); // NTE_FAIL
        }
        // SAFETY: the caller's buffer of `len` bytes.
        unsafe { core::ptr::copy_nonoverlapping(chunk.as_ptr(), buf.add(done), n) };
        done += n;
    }
    1
}

// ---- keys, HMAC keys and AES -----------------------------------------------------------------

fn key_handle(prov: u64) -> Result<(), u32> {
    if CONTEXTS.lock().unwrap().contains_key(&prov) {
        Ok(())
    } else {
        Err(NTE_BAD_UID)
    }
}

fn import_plaintext_key(alg: u32, key: &[u8]) -> Result<KeyMaterial, u32> {
    match alg {
        CALG_AES_128 | CALG_AES_192 | CALG_AES_256 => {
            let bits = match alg {
                CALG_AES_128 => 128,
                CALG_AES_192 => 192,
                _ => 256,
            };
            if key.len() != (bits / 8) as usize {
                return Err(NTE_BAD_LEN);
            }
            Ok(KeyMaterial::Aes { bits, key: key.to_vec(), iv: [0; 16], mode: CRYPT_MODE_CBC, padding: PKCS5_PADDING })
        }
        CALG_HMAC => {
            if key.is_empty() {
                return Err(NTE_BAD_KEY);
            }
            Ok(KeyMaterial::Hmac { hash_alg: CALG_SHA1, key: key.to_vec() })
        }
        _ => Err(NTE_BAD_ALGID),
    }
}

extern "win64" fn CryptImportKey(prov: u64, data: *const u8, len: u32, pubkey: u64, flags: u32, out: *mut u64) -> i32 {
    if let Err(e) = key_handle(prov) {
        return fail(e, 0);
    }
    if out.is_null() || data.is_null() || len < 8 || pubkey != 0 || flags & !1 != 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: the caller's `len` bytes.
    let d = unsafe { core::slice::from_raw_parts(data, len as usize) };
    if d[0] != PLAINTEXTKEYBLOB {
        return fail(NTE_BAD_TYPE, 0);
    }
    let alg = u32::from_le_bytes([d[4], d[5], d[6], d[7]]);
    if d.len() < 12 {
        return fail(NTE_BAD_LEN, 0);
    }
    let klen = u32::from_le_bytes([d[8], d[9], d[10], d[11]]) as usize;
    if d.len() < 12 + klen {
        return fail(NTE_BAD_LEN, 0);
    }
    let material = match import_plaintext_key(alg, &d[12..12 + klen]) {
        Ok(m) => m,
        Err(e) => return fail(e, 0),
    };
    let h = next();
    KEYS.lock().unwrap().insert(h, CryptoKey { material });
    // SAFETY: the caller's out pointer.
    unsafe { *out = h };
    1
}

extern "win64" fn CryptGenKey(prov: u64, alg: u32, flags: u32, out: *mut u64) -> i32 {
    if let Err(e) = key_handle(prov) {
        return fail(e, 0);
    }
    if out.is_null() || flags & !1 != 0 {
        return fail(NTE_BAD_FLAGS, 0);
    }
    let material = match alg {
        CALG_AES_128 | CALG_AES_192 | CALG_AES_256 => {
            let bits = match alg {
                CALG_AES_128 => 128,
                CALG_AES_192 => 192,
                _ => 256,
            };
            let mut key = alloc::vec![0u8; (bits / 8) as usize];
            if !crate::ucrt::entropy(&mut key) {
                return fail(0x8009_0020, 0);
            }
            KeyMaterial::Aes { bits, key, iv: [0; 16], mode: CRYPT_MODE_CBC, padding: PKCS5_PADDING }
        }
        CALG_HMAC => {
            let mut key = alloc::vec![0u8; 32];
            if !crate::ucrt::entropy(&mut key) {
                return fail(0x8009_0020, 0);
            }
            KeyMaterial::Hmac { hash_alg: CALG_SHA1, key }
        }
        _ => return fail(NTE_BAD_ALGID, 0),
    };
    let h = next();
    KEYS.lock().unwrap().insert(h, CryptoKey { material });
    // SAFETY: the caller's out pointer.
    unsafe { *out = h };
    1
}

/// The current digest of a hash object without marking it final.
fn peek_digest(h: u64) -> Result<Vec<u8>, u32> {
    let all = HASHES.lock().unwrap();
    let Some(hash) = all.get(&h) else { return Err(NTE_BAD_HASH) };
    if let Some(v) = &hash.done {
        return Ok(v.clone());
    }
    Ok(hash.state.clone().finish())
}

extern "win64" fn CryptDeriveKey(prov: u64, alg: u32, base_hash: u64, flags: u32, out: *mut u64) -> i32 {
    if let Err(e) = key_handle(prov) {
        return fail(e, 0);
    }
    if out.is_null() || flags & !1 != 0 {
        return fail(NTE_BAD_FLAGS, 0);
    }
    let mut digest = match peek_digest(base_hash) {
        Ok(d) => d,
        Err(e) => return fail(e, 0),
    };
    let material = match alg {
        CALG_AES_128 | CALG_AES_192 | CALG_AES_256 => {
            let bits = match alg {
                CALG_AES_128 => 128,
                CALG_AES_192 => 192,
                _ => 256,
            };
            let n = (bits / 8) as usize;
            let mut key = alloc::vec![0u8; n];
            let take = digest.len().min(n);
            key[..take].copy_from_slice(&digest[..take]);
            KeyMaterial::Aes { bits, key, iv: [0; 16], mode: CRYPT_MODE_CBC, padding: PKCS5_PADDING }
        }
        CALG_HMAC => {
            if digest.is_empty() {
                return fail(NTE_BAD_HASH, 0);
            }
            KeyMaterial::Hmac { hash_alg: CALG_SHA1, key: digest.clone() }
        }
        _ => return fail(NTE_BAD_ALGID, 0),
    };
    crate::bcrypt::zeroize(&mut digest);
    let h = next();
    KEYS.lock().unwrap().insert(h, CryptoKey { material });
    // SAFETY: the caller's out pointer.
    unsafe { *out = h };
    1
}

extern "win64" fn CryptSetKeyParam(h: u64, param: u32, data: *const u8, flags: u32) -> i32 {
    if flags != 0 || data.is_null() {
        return fail(NTE_BAD_FLAGS, 0);
    }
    let mut keys = KEYS.lock().unwrap();
    let Some(key) = keys.get_mut(&h) else { return fail(NTE_BAD_KEY, 0) };
    match (&mut key.material, param) {
        (KeyMaterial::Aes { iv, .. }, KP_IV) => {
            // SAFETY: the caller's 16-byte IV.
            iv.copy_from_slice(unsafe { core::slice::from_raw_parts(data, 16) });
            1
        }
        (KeyMaterial::Aes { mode, .. }, KP_MODE) => {
            // SAFETY: the caller's DWORD mode.
            let v = unsafe { core::ptr::read_unaligned(data as *const u32) };
            if !matches!(v, CRYPT_MODE_CBC | CRYPT_MODE_ECB) {
                return fail(NTE_BAD_DATA, 0);
            }
            *mode = v;
            1
        }
        (KeyMaterial::Aes { padding, .. }, KP_PADDING) => {
            // SAFETY: the caller's DWORD padding.
            let v = unsafe { core::ptr::read_unaligned(data as *const u32) };
            if v != PKCS5_PADDING {
                return fail(NTE_BAD_DATA, 0);
            }
            *padding = v;
            1
        }
        _ => fail(NTE_BAD_TYPE, 0),
    }
}

extern "win64" fn CryptGetKeyParam(h: u64, param: u32, data: *mut u8, len: *mut u32, flags: u32) -> i32 {
    if flags != 0 || len.is_null() {
        return fail(NTE_BAD_FLAGS, 0);
    }
    let keys = KEYS.lock().unwrap();
    let Some(key) = keys.get(&h) else { return fail(NTE_BAD_KEY, 0) };
    let out: Vec<u8> = match (&key.material, param) {
        (KeyMaterial::Aes { iv, .. }, KP_IV) => iv.to_vec(),
        (KeyMaterial::Aes { mode, .. }, KP_MODE) => mode.to_le_bytes().to_vec(),
        (KeyMaterial::Aes { padding, .. }, KP_PADDING) => padding.to_le_bytes().to_vec(),
        (KeyMaterial::Aes { bits, .. }, KP_KEYLEN) => bits.to_le_bytes().to_vec(),
        (KeyMaterial::Aes { bits, .. }, KP_ALGID) => match bits {
            128 => CALG_AES_128,
            192 => CALG_AES_192,
            _ => CALG_AES_256,
        }
        .to_le_bytes()
        .to_vec(),
        (KeyMaterial::Hmac { .. }, KP_ALGID) => CALG_HMAC.to_le_bytes().to_vec(),
        _ => return fail(NTE_BAD_TYPE, 0),
    };
    // SAFETY: the caller's size pointer and buffer.
    unsafe {
        if data.is_null() {
            *len = out.len() as u32;
            return 1;
        }
        if (*len as usize) < out.len() {
            *len = out.len() as u32;
            return fail(ERROR_MORE_DATA, 0);
        }
        core::ptr::copy_nonoverlapping(out.as_ptr(), data, out.len());
        *len = out.len() as u32;
    }
    1
}

extern "win64" fn CryptExportKey(h: u64, exp: u64, blob_type: u32, flags: u32, data: *mut u8, len: *mut u32) -> i32 {
    if exp != 0 || flags != 0 || len.is_null() || blob_type != PLAINTEXTKEYBLOB as u32 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let keys = KEYS.lock().unwrap();
    let Some(key) = keys.get(&h) else { return fail(NTE_BAD_KEY, 0) };
    let (alg, secret) = match &key.material {
        KeyMaterial::Aes { bits, key, .. } => {
            let alg = match bits {
                128 => CALG_AES_128,
                192 => CALG_AES_192,
                _ => CALG_AES_256,
            };
            (alg, key.as_slice())
        }
        KeyMaterial::Hmac { key, .. } => (CALG_HMAC, key.as_slice()),
    };
    let mut blob = Vec::with_capacity(12 + secret.len());
    blob.extend_from_slice(&[PLAINTEXTKEYBLOB, 2, 0, 0]);
    blob.extend_from_slice(&alg.to_le_bytes());
    blob.extend_from_slice(&(secret.len() as u32).to_le_bytes());
    blob.extend_from_slice(secret);
    // SAFETY: the caller's size pointer and buffer.
    unsafe {
        if data.is_null() {
            *len = blob.len() as u32;
            return 1;
        }
        if (*len as usize) < blob.len() {
            *len = blob.len() as u32;
            return fail(ERROR_MORE_DATA, 0);
        }
        core::ptr::copy_nonoverlapping(blob.as_ptr(), data, blob.len());
        *len = blob.len() as u32;
    }
    1
}

extern "win64" fn CryptDestroyKey(h: u64) -> i32 {
    match KEYS.lock().unwrap().remove(&h) {
        Some(mut key) => {
            match &mut key.material {
                KeyMaterial::Hmac { key, .. } | KeyMaterial::Aes { key, .. } => crate::bcrypt::zeroize(key),
            }
            1
        }
        None => fail(NTE_BAD_KEY, 0),
    }
}

/// CryptHashSessionKey: folds a symmetric key's raw material into a hash.
extern "win64" fn CryptHashSessionKey(h: u64, key: u64, flags: u32) -> i32 {
    if flags != 0 {
        return fail(NTE_BAD_FLAGS, 0);
    }
    let material = match KEYS.lock().unwrap().get(&key) {
        Some(k) => match &k.material {
            KeyMaterial::Aes { key, .. } => key.clone(),
            KeyMaterial::Hmac { key, .. } => key.clone(),
        },
        None => return fail(NTE_BAD_KEY, 0),
    };
    let mut hashes = HASHES.lock().unwrap();
    let Some(hash) = hashes.get_mut(&h) else { return fail(NTE_BAD_HASH, 0) };
    if hash.done.is_some() {
        return fail(NTE_BAD_HASH_STATE, 0);
    }
    hash.state.update(&material);
    1
}

extern "win64" fn CryptDuplicateHash(h: u64, reserved: *mut u32, flags: u32, out: *mut u64) -> i32 {
    if flags != 0 || !reserved.is_null() || out.is_null() {
        return fail(NTE_BAD_FLAGS, 0);
    }
    let clone = match HASHES.lock().unwrap().get(&h) {
        Some(hash) => {
            Hash { alg: hash.alg, state: hash.state.clone(), done: hash.done.clone(), hmac_key: hash.hmac_key.clone() }
        }
        None => return fail(NTE_BAD_HASH, 0),
    };
    let nh = next();
    HASHES.lock().unwrap().insert(nh, clone);
    // SAFETY: caller's out pointer.
    unsafe { *out = nh };
    1
}

extern "win64" fn CryptDuplicateKey(key: u64, reserved: *mut u32, flags: u32, out: *mut u64) -> i32 {
    if flags != 0 || !reserved.is_null() || out.is_null() {
        return fail(NTE_BAD_FLAGS, 0);
    }
    let clone = match KEYS.lock().unwrap().get(&key) {
        Some(k) => k.clone(),
        None => return fail(NTE_BAD_KEY, 0),
    };
    let nk = next();
    KEYS.lock().unwrap().insert(nk, clone);
    // SAFETY: caller's out pointer.
    unsafe { *out = nk };
    1
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn CryptEncrypt(
    h: u64,
    hash: u64,
    final_: i32,
    flags: u32,
    data: *mut u8,
    len: *mut u32,
    buf_len: u32,
) -> i32 {
    crypt_data(true, h, hash, final_, flags, data, len, buf_len)
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn CryptDecrypt(
    h: u64,
    hash: u64,
    final_: i32,
    flags: u32,
    data: *mut u8,
    len: *mut u32,
    buf_len: u32,
) -> i32 {
    crypt_data(false, h, hash, final_, flags, data, len, buf_len)
}

#[allow(clippy::too_many_arguments)]
fn crypt_data(
    encrypt: bool,
    h: u64,
    hash: u64,
    final_: i32,
    flags: u32,
    data: *mut u8,
    len: *mut u32,
    buf_len: u32,
) -> i32 {
    if len.is_null() || data.is_null() || flags != 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    if hash != 0 {
        return fail(NTE_BAD_HASH, 0);
    }
    let key = match KEYS.lock().unwrap().get(&h).cloned() {
        Some(k) => k,
        None => return fail(NTE_BAD_KEY, 0),
    };
    let KeyMaterial::Aes { key, iv, mode, padding, .. } = key.material else {
        return fail(NTE_BAD_TYPE, 0);
    };
    // SAFETY: the caller's data buffer of `*len` bytes.
    let input_len = unsafe { *len } as usize;
    if input_len > buf_len as usize {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let input = unsafe { core::slice::from_raw_parts(data, input_len) };
    let chaining =
        if mode == CRYPT_MODE_ECB { crate::bcrypt::AesChaining::Ecb } else { crate::bcrypt::AesChaining::Cbc };
    let use_pad = final_ != 0 && padding == PKCS5_PADDING;
    let mut output = match crate::bcrypt::aes_transform(encrypt, &key, chaining, &iv, input, use_pad) {
        Ok(v) => v,
        Err(_) => return fail(NTE_BAD_DATA, 0),
    };
    // SAFETY: the caller's data buffer of `buf_len` bytes.
    unsafe {
        if output.len() > buf_len as usize {
            *len = output.len() as u32;
            return fail(ERROR_MORE_DATA, 0);
        }
        core::ptr::copy_nonoverlapping(output.as_ptr(), data, output.len());
        *len = output.len() as u32;
    }
    crate::bcrypt::zeroize(&mut output);
    1
}

pub fn exports() -> Vec<(&'static str, u64)> {
    export_table![
        CryptGenRandom,
        CryptAcquireContextW,
        CryptAcquireContextA,
        CryptReleaseContext,
        CryptContextAddRef,
        CryptGetProvParam,
        CryptDuplicateHash,
        CryptDuplicateKey,
        CryptHashSessionKey,
        CryptCreateHash,
        CryptHashData,
        CryptGetHashParam,
        CryptSetHashParam,
        CryptDestroyHash,
        CryptSignHashW,
        CryptImportKey,
        CryptGenKey,
        CryptDeriveKey,
        CryptSetKeyParam,
        CryptGetKeyParam,
        CryptExportKey,
        CryptDestroyKey,
        CryptEncrypt,
        CryptDecrypt,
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

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(core::iter::once(0)).collect()
    }

    #[test]
    fn hashes_all_algorithms() {
        let mut prov = 0u64;
        assert!(CryptAcquireContextW(&mut prov, core::ptr::null(), core::ptr::null(), 24, CRYPT_VERIFYCONTEXT) != 0);
        let cases: [(u32, &str); 5] = [
            (CALG_MD5, "900150983cd24fb0d6963f7d28e17f72"),
            (CALG_SHA1, "a9993e364706816aba3e25717850c26c9cd0d89d"),
            (CALG_SHA_256, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
            (CALG_SHA_384, "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"),
            (CALG_SHA_512, "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"),
        ];
        for (alg, want) in cases {
            let mut h = 0u64;
            assert!(CryptCreateHash(prov, alg, 0, 0, &mut h) != 0);
            assert!(CryptHashData(h, b"abc".as_ptr(), 3, 0) != 0);
            let mut size = 0u32;
            let mut sl = 4u32;
            assert!(CryptGetHashParam(h, HP_HASHSIZE, &mut size as *mut u32 as *mut u8, &mut sl, 0) != 0);
            let mut out = alloc::vec![0u8; size as usize];
            let mut ol = size;
            assert!(CryptGetHashParam(h, HP_HASHVAL, out.as_mut_ptr(), &mut ol, 0) != 0);
            assert_eq!(hex(&out), want);
            assert!(CryptDestroyHash(h) != 0);
        }
        assert!(CryptReleaseContext(prov, 0) != 0);
    }

    fn import_blob(prov: u64, alg: u32, key: &[u8]) -> u64 {
        let mut blob = alloc::vec::Vec::new();
        blob.extend_from_slice(&[PLAINTEXTKEYBLOB, 2, 0, 0]);
        blob.extend_from_slice(&alg.to_le_bytes());
        blob.extend_from_slice(&(key.len() as u32).to_le_bytes());
        blob.extend_from_slice(key);
        let mut h = 0u64;
        assert!(CryptImportKey(prov, blob.as_ptr(), blob.len() as u32, 0, 0, &mut h) != 0);
        h
    }

    #[test]
    fn hmac_and_aes_keys() {
        let mut prov = 0u64;
        assert!(CryptAcquireContextW(&mut prov, core::ptr::null(), core::ptr::null(), 24, CRYPT_VERIFYCONTEXT) != 0);
        // HMAC-SHA1 by default, then SHA-256 selected with HP_HMAC_INFO.
        let key = import_blob(prov, CALG_HMAC, b"key");
        let mut h = 0u64;
        assert!(CryptCreateHash(prov, CALG_HMAC, key, 0, &mut h) != 0);
        let fox = b"The quick brown fox jumps over the lazy dog";
        assert!(CryptHashData(h, fox.as_ptr(), fox.len() as u32, 0) != 0);
        let mut out = [0u8; 32];
        let mut ol = 20u32;
        assert!(CryptGetHashParam(h, HP_HASHVAL, out.as_mut_ptr(), &mut ol, 0) != 0);
        assert_eq!(hex(&out[..20]), "de7c9b85b8b78aa6bc8a7a36f70a90701c9db4d9");
        assert!(CryptDestroyHash(h) != 0);

        let mut h = 0u64;
        assert!(CryptCreateHash(prov, CALG_HMAC, key, 0, &mut h) != 0);
        let mut info = [0u8; 40];
        info[0..4].copy_from_slice(&CALG_SHA_256.to_le_bytes());
        assert!(CryptSetHashParam(h, HP_HMAC_INFO, info.as_ptr(), 0) != 0);
        assert!(CryptHashData(h, fox.as_ptr(), fox.len() as u32, 0) != 0);
        let mut ol = 32u32;
        assert!(CryptGetHashParam(h, HP_HASHVAL, out.as_mut_ptr(), &mut ol, 0) != 0);
        assert_eq!(hex(&out[..32]), "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8");
        assert!(CryptDestroyHash(h) != 0);
        assert!(CryptDestroyKey(key) != 0);

        // AES-128 CBC with PKCS#5 padding, IV set through KP_IV.
        let aes_key =
            [0x2bu8, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c];
        let k = import_blob(prov, CALG_AES_128, &aes_key);
        let iv = [0u8; 16];
        assert!(CryptSetKeyParam(k, KP_IV, iv.as_ptr(), 0) != 0);
        let mut data = [0u8; 32];
        data[..5].copy_from_slice(b"hello");
        let mut len = 5u32;
        assert!(CryptEncrypt(k, 0, 1, 0, data.as_mut_ptr(), &mut len, 32) != 0);
        assert_eq!(len, 16);
        let mut back = data;
        let mut blen = len;
        assert!(CryptDecrypt(k, 0, 1, 0, back.as_mut_ptr(), &mut blen, 32) != 0);
        assert_eq!(&back[..blen as usize], b"hello");
        // Short output buffer fails with ERROR_MORE_DATA.
        let mut sdata = [0u8; 8];
        let mut slen = 5u32;
        assert_eq!(CryptEncrypt(k, 0, 1, 0, sdata.as_mut_ptr(), &mut slen, 8), 0);
        assert_eq!(slen, 16);
        assert!(CryptDestroyKey(k) != 0);

        // Derive an AES key from a SHA-256 hash and use it.
        let mut h = 0u64;
        assert!(CryptCreateHash(prov, CALG_SHA_256, 0, 0, &mut h) != 0);
        assert!(CryptHashData(h, b"derive".as_ptr(), 6, 0) != 0);
        let mut dk = 0u64;
        assert!(CryptDeriveKey(prov, CALG_AES_128, h, 0, &mut dk) != 0);
        assert!(CryptDestroyKey(dk) != 0);
        assert!(CryptDestroyHash(h) != 0);
        assert!(CryptReleaseContext(prov, 0) != 0);
    }
}
