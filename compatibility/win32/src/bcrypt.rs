//! `bcrypt.dll`: the CNG primitives FerNT backs with real code: the hash
//! functions MD5, SHA-1, SHA-256, SHA-384 and SHA-512 (plain and HMAC), AES
//! in ECB, CBC and GCM modes, RSA and NIST-curve key pairs (signing,
//! verification and key blobs, shared with ncrypt), PBKDF2 and the
//! random-number generator. Algorithms FerNT does not implement are refused
//! with STATUS_NOT_SUPPORTED so a caller does not mistake a missing primitive
//! for a result.
#![allow(non_snake_case)]

use crate::capi::{Md5, Sha1};
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use os_std::sync::Mutex;

type NtStatus = u32;
const STATUS_SUCCESS: NtStatus = 0;
const STATUS_UNSUCCESSFUL: NtStatus = 0xC000_0001;
const STATUS_INVALID_HANDLE: NtStatus = 0xC000_0008;
const STATUS_INVALID_PARAMETER: NtStatus = 0xC000_000D;
const STATUS_NO_MEMORY: NtStatus = 0xC000_0017;
const STATUS_BUFFER_TOO_SMALL: NtStatus = 0xC000_0023;
const STATUS_INVALID_BUFFER_SIZE: NtStatus = 0xC000_0206;
const STATUS_INVALID_SIGNATURE: NtStatus = 0xC000_00A2;
const STATUS_NOT_SUPPORTED: NtStatus = 0xC000_00BB;
const STATUS_NOT_FOUND: NtStatus = 0xC000_0225;

const BCRYPT_ALG_HANDLE_HMAC_FLAG: u32 = 0x8;
const BCRYPT_HASH_REUSABLE_FLAG: u32 = 0x20;
const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x2;
const BCRYPT_BLOCK_PADDING: u32 = 0x1;
const BCRYPT_PAD_PKCS1: u32 = 0x2;
const BCRYPT_PAD_PSS: u32 = 0x8;

/// Write zeroes through volatile stores and fence so the compiler cannot
/// elide the clearing of secrets before their storage is released.
pub(crate) fn zeroize(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid mutable reference for the duration of the store.
        unsafe {
            core::ptr::write_volatile(b, 0);
        }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Alg {
    Md5,
    Sha1,
    Sha256,
    Sha384,
    Sha512,
    Rng,
    Aes,
    Rsa,
    EcdsaP256,
    EcdsaP384,
    EcdhP256,
    EcdhP384,
    Hkdf,
    Pbkdf2,
}

impl Alg {
    fn name(self) -> &'static str {
        match self {
            Alg::Md5 => "MD5",
            Alg::Sha1 => "SHA1",
            Alg::Sha256 => "SHA256",
            Alg::Sha384 => "SHA384",
            Alg::Sha512 => "SHA512",
            Alg::Rng => "RNG",
            Alg::Aes => "AES",
            Alg::Rsa => "RSA",
            Alg::EcdsaP256 => "ECDSA_P256",
            Alg::EcdsaP384 => "ECDSA_P384",
            Alg::EcdhP256 => "ECDH_P256",
            Alg::EcdhP384 => "ECDH_P384",
            Alg::Hkdf => "HKDF",
            Alg::Pbkdf2 => "PBKDF2",
        }
    }

    fn is_hash(self) -> bool {
        matches!(self, Alg::Md5 | Alg::Sha1 | Alg::Sha256 | Alg::Sha384 | Alg::Sha512)
    }

    fn digest_len(self) -> usize {
        match self {
            Alg::Md5 => 16,
            Alg::Sha1 => 20,
            Alg::Sha256 => 32,
            Alg::Sha384 => 48,
            Alg::Sha512 => 64,
            _ => 0,
        }
    }

    fn block_len(self) -> usize {
        match self {
            Alg::Md5 | Alg::Sha1 | Alg::Sha256 => 64,
            Alg::Sha384 | Alg::Sha512 => 128,
            _ => 0,
        }
    }

    fn ncrypt_name(self) -> Option<&'static str> {
        match self {
            Alg::Rsa => Some("RSA"),
            Alg::EcdsaP256 => Some("ECDSA_P256"),
            Alg::EcdsaP384 => Some("ECDSA_P384"),
            Alg::EcdhP256 => Some("ECDH_P256"),
            Alg::EcdhP384 => Some("ECDH_P384"),
            _ => None,
        }
    }
}

/// Algorithm identifiers Windows has that FerNT does not implement: they are
/// "not supported" rather than "not found".
const KNOWN_UNSUPPORTED: &[&str] = &[
    "MD2",
    "MD4",
    "DES",
    "DESX",
    "3DES",
    "3DES_112",
    "RC2",
    "RC4",
    "DSA",
    "DH",
    "ECDH_P521",
    "ECDSA_P521",
    "ECDH",
    "ECDSA",
    "AES-CMAC",
    "AES-GMAC",
    "SP800_108_CTR_HMAC",
    "XTS-AES",
    "SP800_56A_CONCAT",
    "CAPI_KDF",
    "TLS1_1_KDF",
    "TLS1_2_KDF",
    "FIPS186DSARNG",
    "DUALECRNG",
    "SHA3_256",
    "SHA3_384",
    "SHA3_512",
    "SHAKE128",
    "SHAKE256",
    "CHACHA20_POLY1305",
    "AES_CCM",
];

fn algorithm(name: &str) -> Result<Alg, NtStatus> {
    match name.to_ascii_uppercase().as_str() {
        "MD5" => Ok(Alg::Md5),
        "SHA1" => Ok(Alg::Sha1),
        "SHA256" => Ok(Alg::Sha256),
        "SHA384" => Ok(Alg::Sha384),
        "SHA512" => Ok(Alg::Sha512),
        // The RNG provider is real: BCryptGenRandom below.
        "RNG" => Ok(Alg::Rng),
        "AES" => Ok(Alg::Aes),
        "RSA" | "RSA_SIGN" => Ok(Alg::Rsa),
        "ECDSA_P256" => Ok(Alg::EcdsaP256),
        "ECDSA_P384" => Ok(Alg::EcdsaP384),
        "ECDH_P256" => Ok(Alg::EcdhP256),
        "ECDH_P384" => Ok(Alg::EcdhP384),
        "HKDF" => Ok(Alg::Hkdf),
        "PBKDF2" => Ok(Alg::Pbkdf2),
        other if KNOWN_UNSUPPORTED.contains(&other) => Err(STATUS_NOT_SUPPORTED),
        _ => Err(STATUS_NOT_FOUND),
    }
}

#[derive(Clone)]
enum State {
    Md5(Md5),
    Sha1(Sha1),
    Sha256(fernt_crypto::Sha256),
    Sha384(sha2::Sha384),
    Sha512(sha2::Sha512),
}

impl State {
    fn new(alg: Alg) -> State {
        match alg {
            Alg::Md5 => State::Md5(Md5::new()),
            Alg::Sha1 => State::Sha1(Sha1::new()),
            Alg::Sha256 => State::Sha256(fernt_crypto::Sha256::new()),
            Alg::Sha384 => State::Sha384(<sha2::Sha384 as sha2::Digest>::new()),
            Alg::Sha512 => State::Sha512(<sha2::Sha512 as sha2::Digest>::new()),
            _ => State::Sha256(fernt_crypto::Sha256::new()),
        }
    }

    fn update(&mut self, data: &[u8]) {
        use sha2::Digest;
        match self {
            State::Md5(s) => s.update(data),
            State::Sha1(s) => s.update(data),
            State::Sha256(s) => s.update(data),
            State::Sha384(s) => s.update(data),
            State::Sha512(s) => s.update(data),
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
        }
    }
}

/// One-shot digest.
fn digest(alg: Alg, data: &[u8]) -> Vec<u8> {
    let mut s = State::new(alg);
    s.update(data);
    s.finish()
}

/// One-shot digest by CNG algorithm name, SHA-384 and SHA-512 included:
/// crypt32 hashes certificates and signs with them.
pub(crate) fn hash_named(name: &str, data: &[u8]) -> Option<Vec<u8>> {
    let alg = match name.to_ascii_uppercase().as_str() {
        "MD5" => Alg::Md5,
        "SHA1" => Alg::Sha1,
        "SHA256" => Alg::Sha256,
        "SHA384" => Alg::Sha384,
        "SHA512" => Alg::Sha512,
        _ => return None,
    };
    Some(digest(alg, data))
}

/// The two padded keys of HMAC (RFC 2104): key xor 0x36 and key xor 0x5c.
fn hmac_pads(alg: Alg, key: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let block = alg.block_len().max(1);
    let mut k = alloc::vec![0u8; block];
    if key.len() > block {
        let d = digest(alg, key);
        k[..d.len()].copy_from_slice(&d);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let (mut inner, mut outer) = (alloc::vec![0u8; block], alloc::vec![0u8; block]);
    for i in 0..block {
        inner[i] = k[i] ^ 0x36;
        outer[i] = k[i] ^ 0x5c;
    }
    zeroize(&mut k);
    (inner, outer)
}

fn hmac_digest(alg: Alg, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let (mut inner, mut outer) = hmac_pads(alg, key);
    let mut s = State::new(alg);
    s.update(&inner);
    for p in parts {
        s.update(p);
    }
    let mut inner_digest = s.finish();
    let mut o = State::new(alg);
    o.update(&outer);
    o.update(&inner_digest);
    let out = o.finish();
    zeroize(&mut inner);
    zeroize(&mut outer);
    zeroize(&mut inner_digest);
    out
}

// ---- AES -----------------------------------------------------------------------------------

const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9,
    0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f,
    0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15, 0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07,
    0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3,
    0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58,
    0xcf, 0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3,
    0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec, 0x5f,
    0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73, 0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88,
    0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac,
    0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a,
    0xae, 0x08, 0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a, 0x70,
    0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1, 0xf8, 0x98, 0x11,
    0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf, 0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42,
    0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const fn make_inv_sbox() -> [u8; 256] {
    let mut inv = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        inv[SBOX[i] as usize] = i as u8;
        i += 1;
    }
    inv
}

const INV_SBOX: [u8; 256] = make_inv_sbox();

fn xtime(x: u8) -> u8 {
    (x << 1) ^ if x & 0x80 != 0 { 0x1b } else { 0 }
}

struct AesKey {
    rk: Vec<u8>,
    rounds: usize,
}

impl Drop for AesKey {
    fn drop(&mut self) {
        zeroize(&mut self.rk);
    }
}

impl AesKey {
    fn new(key: &[u8]) -> Result<AesKey, NtStatus> {
        let (nk, rounds) = match key.len() {
            16 => (4usize, 10usize),
            24 => (6, 12),
            32 => (8, 14),
            _ => return Err(STATUS_INVALID_PARAMETER),
        };
        let total = 16 * (rounds + 1);
        let mut rk = alloc::vec![0u8; total];
        rk[..key.len()].copy_from_slice(key);
        let mut rcon = 1u8;
        let mut i = key.len();
        while i < total {
            let mut t = [rk[i - 4], rk[i - 3], rk[i - 2], rk[i - 1]];
            if i % key.len() == 0 {
                t.rotate_left(1);
                for b in t.iter_mut() {
                    *b = SBOX[*b as usize];
                }
                t[0] ^= rcon;
                rcon = xtime(rcon);
            } else if nk == 8 && i % key.len() == 16 {
                for b in t.iter_mut() {
                    *b = SBOX[*b as usize];
                }
            }
            for j in 0..4 {
                rk[i] = rk[i - key.len()] ^ t[j];
                i += 1;
            }
        }
        Ok(AesKey { rk, rounds })
    }

    fn add_round_key(state: &mut [u8; 16], rk: &[u8], round: usize) {
        for i in 0..16 {
            state[i] ^= rk[round * 16 + i];
        }
    }

    fn encrypt_block(&self, state: &mut [u8; 16]) {
        Self::add_round_key(state, &self.rk, 0);
        for round in 1..self.rounds {
            for b in state.iter_mut() {
                *b = SBOX[*b as usize];
            }
            let t = *state;
            for r in 0..4 {
                for c in 0..4 {
                    state[c * 4 + r] = t[((c + r) % 4) * 4 + r];
                }
            }
            for c in 0..4 {
                let (a0, a1, a2, a3) = (state[c * 4], state[c * 4 + 1], state[c * 4 + 2], state[c * 4 + 3]);
                let all = a0 ^ a1 ^ a2 ^ a3;
                state[c * 4] = a0 ^ all ^ xtime(a0 ^ a1);
                state[c * 4 + 1] = a1 ^ all ^ xtime(a1 ^ a2);
                state[c * 4 + 2] = a2 ^ all ^ xtime(a2 ^ a3);
                state[c * 4 + 3] = a3 ^ all ^ xtime(a3 ^ a0);
            }
            Self::add_round_key(state, &self.rk, round);
        }
        for b in state.iter_mut() {
            *b = SBOX[*b as usize];
        }
        let t = *state;
        for r in 0..4 {
            for c in 0..4 {
                state[c * 4 + r] = t[((c + r) % 4) * 4 + r];
            }
        }
        Self::add_round_key(state, &self.rk, self.rounds);
    }

    fn decrypt_block(&self, state: &mut [u8; 16]) {
        Self::add_round_key(state, &self.rk, self.rounds);
        for round in (1..self.rounds).rev() {
            let t = *state;
            for r in 0..4 {
                for c in 0..4 {
                    state[c * 4 + r] = t[((c + 4 - r) % 4) * 4 + r];
                }
            }
            for b in state.iter_mut() {
                *b = INV_SBOX[*b as usize];
            }
            Self::add_round_key(state, &self.rk, round);
            for c in 0..4 {
                let (mut a0, mut a1, mut a2, mut a3) =
                    (state[c * 4], state[c * 4 + 1], state[c * 4 + 2], state[c * 4 + 3]);
                let u = xtime(xtime(a0 ^ a2));
                let v = xtime(xtime(a1 ^ a3));
                a0 ^= u;
                a1 ^= v;
                a2 ^= u;
                a3 ^= v;
                let all = a0 ^ a1 ^ a2 ^ a3;
                state[c * 4] = a0 ^ all ^ xtime(a0 ^ a1);
                state[c * 4 + 1] = a1 ^ all ^ xtime(a1 ^ a2);
                state[c * 4 + 2] = a2 ^ all ^ xtime(a2 ^ a3);
                state[c * 4 + 3] = a3 ^ all ^ xtime(a3 ^ a0);
            }
        }
        let t = *state;
        for r in 0..4 {
            for c in 0..4 {
                state[c * 4 + r] = t[((c + 4 - r) % 4) * 4 + r];
            }
        }
        for b in state.iter_mut() {
            *b = INV_SBOX[*b as usize];
        }
        Self::add_round_key(state, &self.rk, 0);
    }
}

fn pkcs7_pad(data: &[u8], block: usize) -> Vec<u8> {
    let n = block - data.len() % block;
    let mut v = Vec::with_capacity(data.len() + n);
    v.extend_from_slice(data);
    v.resize(v.len() + n, n as u8);
    v
}

fn pkcs7_unpad(mut data: Vec<u8>, block: usize) -> Result<Vec<u8>, NtStatus> {
    let Some(&n) = data.last() else { return Err(STATUS_INVALID_BUFFER_SIZE) };
    let n = n as usize;
    if n == 0 || n > block || n > data.len() || !data[data.len() - n..].iter().all(|&b| b as usize == n) {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let keep = data.len() - n;
    zeroize(&mut data[keep..]);
    data.truncate(keep);
    Ok(data)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum AesChaining {
    Ecb,
    Cbc,
}

/// AES-ECB / AES-CBC with optional PKCS#7 padding. Used by bcrypt and the
/// CryptoAPI CryptEncrypt/CryptDecrypt implementation in capi.rs.
pub(crate) fn aes_transform(
    encrypt: bool,
    key: &[u8],
    mode: AesChaining,
    iv: &[u8; 16],
    input: &[u8],
    padding: bool,
) -> Result<Vec<u8>, NtStatus> {
    let cipher = AesKey::new(key)?;
    let mut data = if encrypt && padding { pkcs7_pad(input, 16) } else { input.to_vec() };
    if !encrypt && padding && (data.is_empty() || data.len() % 16 != 0) {
        return Err(STATUS_INVALID_BUFFER_SIZE);
    }
    if data.len() % 16 != 0 {
        return Err(STATUS_INVALID_BUFFER_SIZE);
    }
    match mode {
        AesChaining::Ecb => {
            for chunk in data.chunks_exact_mut(16) {
                let block: &mut [u8; 16] = chunk.try_into().map_err(|_| STATUS_INVALID_PARAMETER)?;
                if encrypt {
                    cipher.encrypt_block(block);
                } else {
                    cipher.decrypt_block(block);
                }
            }
        }
        AesChaining::Cbc => {
            let mut prev = *iv;
            for chunk in data.chunks_exact_mut(16) {
                let block: &mut [u8; 16] = chunk.try_into().map_err(|_| STATUS_INVALID_PARAMETER)?;
                if encrypt {
                    for i in 0..16 {
                        block[i] ^= prev[i];
                    }
                    cipher.encrypt_block(block);
                    prev = *block;
                } else {
                    let ct = *block;
                    cipher.decrypt_block(block);
                    for i in 0..16 {
                        block[i] ^= prev[i];
                    }
                    prev = ct;
                }
            }
        }
    }
    if !encrypt && padding {
        pkcs7_unpad(data, 16)
    } else {
        Ok(data)
    }
}

fn gf_mul(x: &[u8; 16], y: &[u8; 16]) -> [u8; 16] {
    let mut z = [0u8; 16];
    let mut v = *y;
    for i in 0..128 {
        if (x[i / 8] >> (7 - (i % 8))) & 1 != 0 {
            for j in 0..16 {
                z[j] ^= v[j];
            }
        }
        let mut carry = 0u8;
        for j in 0..16 {
            let b = v[j];
            v[j] = (b >> 1) | (carry << 7);
            carry = b & 1;
        }
        if carry != 0 {
            v[0] ^= 0xe1;
        }
    }
    z
}

fn ghash_update(h: &[u8; 16], y: &mut [u8; 16], data: &[u8]) {
    for chunk in data.chunks(16) {
        let mut block = [0u8; 16];
        block[..chunk.len()].copy_from_slice(chunk);
        for j in 0..16 {
            y[j] ^= block[j];
        }
        *y = gf_mul(y, h);
    }
}

fn inc32(ctr: &mut [u8; 16]) {
    let v = u32::from_be_bytes([ctr[12], ctr[13], ctr[14], ctr[15]]).wrapping_add(1);
    ctr[12..].copy_from_slice(&v.to_be_bytes());
}

fn gctr(cipher: &AesKey, j0: &[u8; 16], input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut ctr = *j0;
    for chunk in input.chunks(16) {
        inc32(&mut ctr);
        let mut ks = ctr;
        cipher.encrypt_block(&mut ks);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
    }
    out
}

fn gcm_j0(h: &[u8; 16], nonce: &[u8]) -> [u8; 16] {
    if nonce.len() == 12 {
        let mut j = [0u8; 16];
        j[..12].copy_from_slice(nonce);
        j[15] = 1;
        return j;
    }
    let mut j = [0u8; 16];
    ghash_update(h, &mut j, nonce);
    let mut len = [0u8; 16];
    len[8..].copy_from_slice(&((nonce.len() as u64) * 8).to_be_bytes());
    for i in 0..16 {
        j[i] ^= len[i];
    }
    gf_mul(&j, h)
}

fn gcm_tag(cipher: &AesKey, h: &[u8; 16], j0: &[u8; 16], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let mut y = [0u8; 16];
    ghash_update(h, &mut y, aad);
    ghash_update(h, &mut y, ct);
    let mut lens = [0u8; 16];
    lens[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    lens[8..].copy_from_slice(&((ct.len() as u64) * 8).to_be_bytes());
    for i in 0..16 {
        y[i] ^= lens[i];
    }
    let y = gf_mul(&y, h);
    let mut e = *j0;
    cipher.encrypt_block(&mut e);
    let mut tag = [0u8; 16];
    for i in 0..16 {
        tag[i] = y[i] ^ e[i];
    }
    tag
}

// ---- objects ---------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum ChainMode {
    Cbc,
    Ecb,
    Gcm,
}

#[derive(Clone, Copy)]
struct Provider {
    alg: Alg,
    hmac: bool,
    reusable: bool,
    chain: ChainMode,
}

/// The pseudo-handles of Windows 10's built-in providers
/// (BCRYPT_MD5_ALG_HANDLE ... BCRYPT_HMAC_SHA512_ALG_HANDLE): usable
/// without BCryptOpenAlgorithmProvider and never closed.
fn pseudo_provider(h: u64) -> Option<Provider> {
    let (alg, hmac) = match h {
        0x21 => (Alg::Md5, false),
        0x31 => (Alg::Sha1, false),
        0x41 => (Alg::Sha256, false),
        0x51 => (Alg::Sha384, false),
        0x61 => (Alg::Sha512, false),
        0x81 => (Alg::Rng, false),
        0x91 => (Alg::Md5, true),
        0xa1 => (Alg::Sha1, true),
        0xb1 => (Alg::Sha256, true),
        0xc1 => (Alg::Sha384, true),
        0xd1 => (Alg::Sha512, true),
        0xe1 => (Alg::Rsa, false),
        0x2e1 => (Alg::EcdsaP256, false),
        0x2f1 => (Alg::EcdsaP384, false),
        0x2a1 => (Alg::EcdhP256, false),
        0x2b1 => (Alg::EcdhP384, false),
        _ => return None,
    };
    Some(Provider { alg, hmac, reusable: false, chain: ChainMode::Cbc })
}

/// The provider behind a handle: an opened one or a pseudo-handle.
fn provider(h: u64) -> Option<Provider> {
    match OBJECTS.lock().unwrap().get(&h) {
        Some(Object::ProviderOwned(p)) => Some(*p),
        _ => pseudo_provider(h),
    }
}

struct Hash {
    alg: Alg,
    state: State,
    /// HMAC: the outer padded key, and what the inner hash started with.
    outer: Option<Vec<u8>>,
    secret: Vec<u8>,
    reusable: bool,
    /// FinishHash was called on a hash that is not reusable: only
    /// BCryptDestroyHash is still allowed.
    finished: bool,
}

struct SymKey {
    key: Vec<u8>,
    chain: ChainMode,
}

impl Drop for SymKey {
    fn drop(&mut self) {
        zeroize(&mut self.key);
    }
}

#[derive(Clone)]
struct KdfKey {
    alg: Alg,
    /// IKM for HKDF or the password/secret for PBKDF2.
    secret: Vec<u8>,
    hkdf_hash: Option<Alg>,
    /// The HKDF PRK once a finalize property has been set.
    hkdf_prk: Option<Vec<u8>>,
}

impl Drop for KdfKey {
    fn drop(&mut self) {
        zeroize(&mut self.secret);
        if let Some(prk) = &mut self.hkdf_prk {
            zeroize(prk);
        }
    }
}

enum Object {
    ProviderOwned(Provider),
    Hash(Hash),
    SymKey(SymKey),
    /// RSA or ECC key pair held by ncrypt (handle).
    KeyPair(u64),
    /// ECDH shared secret bytes.
    Secret(Vec<u8>),
    /// A key-derivation key: HKDF IKM/PRK or PBKDF2 password.
    Kdf(KdfKey),
}

static OBJECTS: Mutex<BTreeMap<u64, Object>> = Mutex::new(BTreeMap::new());
static NEXT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0x7000_0000);

fn insert(o: Object) -> u64 {
    let h = NEXT.fetch_add(4, core::sync::atomic::Ordering::Relaxed) + 4;
    OBJECTS.lock().unwrap().insert(h, o);
    h
}

/// Maps the ncrypt NTE_* statuses used by the shared asymmetric backend
/// onto the NTSTATUS values the bcrypt API returns.
fn from_ntecrypt(e: u32) -> NtStatus {
    match e {
        0 => STATUS_SUCCESS,
        0x8009_0005 => STATUS_INVALID_PARAMETER, // NTE_BAD_DATA
        0x8009_0006 => STATUS_INVALID_SIGNATURE, // NTE_BAD_SIGNATURE
        0x8009_0008 => STATUS_NOT_SUPPORTED,     // NTE_BAD_ALGID
        0x8009_000B => STATUS_INVALID_PARAMETER, // NTE_BAD_KEY_STATE
        0x8009_000F => 0xC000_0035,              // NTE_EXISTS -> STATUS_OBJECT_NAME_COLLISION
        0x8009_0026 => STATUS_INVALID_HANDLE,    // NTE_INVALID_HANDLE
        0x8009_0027 => STATUS_INVALID_PARAMETER, // NTE_INVALID_PARAMETER
        0x8009_0028 => STATUS_BUFFER_TOO_SMALL,  // NTE_BUFFER_TOO_SMALL
        0x8009_0029 => STATUS_NOT_SUPPORTED,     // NTE_NOT_SUPPORTED
        0xC000_0225 => STATUS_NOT_FOUND,
        _ => STATUS_INVALID_PARAMETER,
    }
}

fn wide(p: *const u16) -> Option<String> {
    if p.is_null() {
        return None;
    }
    // SAFETY: a NUL-terminated string.
    unsafe { crate::path::wide_to_string(p) }
}

/// A UTF-16 property buffer of `len` bytes, with or without its NUL.
fn wide_property(p: *const u8, len: u32) -> Option<String> {
    if p.is_null() || len == 0 {
        return None;
    }
    let mut units = Vec::new();
    let count = (len as usize) / 2;
    // SAFETY: the caller's buffer of `len` bytes.
    unsafe {
        for i in 0..count {
            let u = core::ptr::read_unaligned((p as *const u16).add(i));
            if u == 0 {
                break;
            }
            units.push(u);
        }
    }
    Some(String::from_utf16_lossy(&units))
}

fn wide_bytes(s: &str) -> Vec<u8> {
    s.encode_utf16().chain(core::iter::once(0)).flat_map(|u| u.to_le_bytes()).collect()
}

/// `BCryptOpenAlgorithmProvider(&handle, L"SHA256", NULL, flags)`.
extern "win64" fn BCryptOpenAlgorithmProvider(
    out: *mut u64,
    id: *const u16,
    implementation: *const u16,
    flags: u32,
) -> NtStatus {
    if out.is_null() || id.is_null() || flags & !(BCRYPT_ALG_HANDLE_HMAC_FLAG | BCRYPT_HASH_REUSABLE_FLAG) != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    if let Some(i) = wide(implementation) {
        if !i.eq_ignore_ascii_case("Microsoft Primitive Provider") {
            return STATUS_NOT_FOUND;
        }
    }
    let Some(name) = wide(id) else { return STATUS_INVALID_PARAMETER };
    let alg = match algorithm(&name) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if alg.is_hash() {
        if flags & BCRYPT_HASH_REUSABLE_FLAG != 0 && flags & BCRYPT_ALG_HANDLE_HMAC_FLAG != 0 {
            return STATUS_INVALID_PARAMETER;
        }
    } else if flags != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let h = insert(Object::ProviderOwned(Provider {
        alg,
        hmac: flags & BCRYPT_ALG_HANDLE_HMAC_FLAG != 0,
        reusable: flags & BCRYPT_HASH_REUSABLE_FLAG != 0,
        chain: ChainMode::Cbc,
    }));
    // SAFETY: the caller's out pointer.
    unsafe { *out = h };
    STATUS_SUCCESS
}

extern "win64" fn BCryptCloseAlgorithmProvider(handle: u64, flags: u32) -> NtStatus {
    if flags != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let mut o = OBJECTS.lock().unwrap();
    if matches!(o.get(&handle), Some(Object::ProviderOwned(_))) {
        o.remove(&handle);
        STATUS_SUCCESS
    } else {
        STATUS_INVALID_PARAMETER
    }
}

/// Writes `value` to the caller's property buffer: STATUS_BUFFER_TOO_SMALL
/// with the needed size in `*result` if it does not fit.
fn property(value: &[u8], out: *mut u8, size: u32, result: *mut u32) -> NtStatus {
    if result.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: the caller's result pointer.
    unsafe { *result = value.len() as u32 };
    if out.is_null() || (size as usize) < value.len() {
        return if out.is_null() && size == 0 { STATUS_SUCCESS } else { STATUS_BUFFER_TOO_SMALL };
    }
    // SAFETY: the caller's buffer of `size` bytes.
    unsafe { core::ptr::copy_nonoverlapping(value.as_ptr(), out, value.len()) };
    STATUS_SUCCESS
}

fn chain_name(mode: ChainMode) -> &'static str {
    match mode {
        ChainMode::Cbc => "ChainingModeCBC",
        ChainMode::Ecb => "ChainingModeECB",
        ChainMode::Gcm => "ChainingModeGCM",
    }
}

/// ObjectLength (a hash object is kept inside FerNT; the caller's buffer is
/// not used), HashDigestLength, HashBlockLength, AlgorithmName, IsReusable,
/// BlockLength and ChainingMode.
extern "win64" fn BCryptGetProperty(
    handle: u64,
    name: *const u16,
    out: *mut u8,
    size: u32,
    result: *mut u32,
    flags: u32,
) -> NtStatus {
    if flags != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(prop) = wide(name) else { return STATUS_INVALID_PARAMETER };
    let (alg, reusable, chain) = match OBJECTS.lock().unwrap().get(&handle) {
        Some(Object::ProviderOwned(p)) => (p.alg, p.reusable, p.chain),
        Some(Object::Hash(h)) => (h.alg, h.reusable, ChainMode::Cbc),
        Some(Object::SymKey(k)) => (Alg::Aes, false, k.chain),
        Some(Object::Kdf(k)) => (k.alg, false, ChainMode::Cbc),
        Some(Object::KeyPair(_)) | Some(Object::Secret(_)) => return STATUS_NOT_SUPPORTED,
        None => match pseudo_provider(handle) {
            Some(p) => (p.alg, p.reusable, p.chain),
            None => return STATUS_INVALID_HANDLE,
        },
    };
    match prop.as_str() {
        "ObjectLength" => property(&16u32.to_le_bytes(), out, size, result),
        "HashDigestLength" if alg.is_hash() => property(&(alg.digest_len() as u32).to_le_bytes(), out, size, result),
        "HashBlockLength" if alg.is_hash() => property(&(alg.block_len() as u32).to_le_bytes(), out, size, result),
        "IsReusable" if alg.is_hash() => property(&u32::from(reusable).to_le_bytes(), out, size, result),
        "BlockLength" if alg == Alg::Aes => property(&16u32.to_le_bytes(), out, size, result),
        "ChainingMode" if alg == Alg::Aes => property(&wide_bytes(chain_name(chain)), out, size, result),
        "AlgorithmName" => {
            let units: Vec<u8> =
                alg.name().encode_utf16().chain(core::iter::once(0)).flat_map(|u| u.to_le_bytes()).collect();
            property(&units, out, size, result)
        }
        _ => STATUS_NOT_SUPPORTED,
    }
}

fn hash_alg_name(name: &str) -> Option<Alg> {
    let alg = algorithm(name).ok()?;
    alg.is_hash().then_some(alg)
}

/// BCryptSetProperty: the chaining mode of AES providers and keys, and the
/// HKDF hash/finalize properties of HKDF keys.
extern "win64" fn BCryptSetProperty(handle: u64, name: *const u16, value: *const u8, len: u32, flags: u32) -> NtStatus {
    if flags != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(prop) = wide(name) else { return STATUS_INVALID_PARAMETER };
    if prop.eq_ignore_ascii_case("ChainingMode") {
        let Some(s) = wide_property(value, len) else { return STATUS_INVALID_PARAMETER };
        let mode = match s.to_ascii_uppercase().as_str() {
            "CHAININGMODECBC" => ChainMode::Cbc,
            "CHAININGMODEECB" => ChainMode::Ecb,
            "CHAININGMODEGCM" => ChainMode::Gcm,
            _ => return STATUS_NOT_SUPPORTED,
        };
        let mut objects = OBJECTS.lock().unwrap();
        return match objects.get_mut(&handle) {
            Some(Object::ProviderOwned(p)) if p.alg == Alg::Aes => {
                p.chain = mode;
                STATUS_SUCCESS
            }
            Some(Object::SymKey(k)) => {
                k.chain = mode;
                STATUS_SUCCESS
            }
            Some(_) => STATUS_INVALID_HANDLE,
            None => STATUS_INVALID_HANDLE,
        };
    }
    let prop_lower = prop.to_ascii_lowercase();
    if prop_lower == "hkdfhashalgorithm" {
        let Some(s) = wide_property(value, len) else { return STATUS_INVALID_PARAMETER };
        let Some(hash) = hash_alg_name(&s) else { return STATUS_INVALID_PARAMETER };
        let mut objects = OBJECTS.lock().unwrap();
        return match objects.get_mut(&handle) {
            Some(Object::Kdf(k)) if k.alg == Alg::Hkdf => {
                k.hkdf_hash = Some(hash);
                if let Some(prk) = &mut k.hkdf_prk {
                    zeroize(prk);
                }
                k.hkdf_prk = None;
                STATUS_SUCCESS
            }
            Some(_) => STATUS_INVALID_HANDLE,
            None => STATUS_INVALID_HANDLE,
        };
    }
    if prop_lower == "hkdfsaltandfinalize" {
        if value.is_null() && len != 0 {
            return STATUS_INVALID_PARAMETER;
        }
        let salt = slice(value, len);
        let mut objects = OBJECTS.lock().unwrap();
        let Some(Object::Kdf(k)) = objects.get_mut(&handle) else { return STATUS_INVALID_HANDLE };
        if k.alg != Alg::Hkdf {
            return STATUS_INVALID_HANDLE;
        }
        let hash = k.hkdf_hash.unwrap_or(Alg::Sha256);
        let prk = hkdf_extract(hash, salt, &k.secret);
        if let Some(old) = &mut k.hkdf_prk {
            zeroize(old);
        }
        k.hkdf_prk = Some(prk);
        return STATUS_SUCCESS;
    }
    if prop_lower == "hkdfprkandfinalize" {
        let mut objects = OBJECTS.lock().unwrap();
        let Some(Object::Kdf(k)) = objects.get_mut(&handle) else { return STATUS_INVALID_HANDLE };
        if k.alg != Alg::Hkdf {
            return STATUS_INVALID_HANDLE;
        }
        if k.hkdf_hash.is_none() {
            k.hkdf_hash = Some(Alg::Sha256);
        }
        let prk = k.secret.clone();
        if let Some(old) = &mut k.hkdf_prk {
            zeroize(old);
        }
        k.hkdf_prk = Some(prk);
        return STATUS_SUCCESS;
    }
    STATUS_NOT_SUPPORTED
}

fn start_hash(alg: Alg, hmac: bool, reusable: bool, secret: &[u8]) -> Hash {
    let mut state = State::new(alg);
    let mut outer = None;
    if hmac {
        let (inner, o) = hmac_pads(alg, secret);
        state.update(&inner);
        outer = Some(o);
    }
    Hash { alg, state, outer, secret: secret.to_vec(), reusable, finished: false }
}

fn finish(mut h: Hash) -> (Vec<u8>, Hash) {
    let alg = h.alg;
    let fresh = start_hash(alg, h.outer.is_some(), h.reusable, &h.secret);
    let inner = core::mem::replace(&mut h.state, State::new(alg)).finish();
    let out = match h.outer.take() {
        Some(mut o) => {
            let mut s = State::new(alg);
            s.update(&o);
            s.update(&inner);
            zeroize(&mut o);
            s.finish()
        }
        None => inner,
    };
    zeroize(&mut h.secret);
    (out, fresh)
}

extern "win64" fn BCryptCreateHash(
    provider: u64,
    out: *mut u64,
    _object: *mut u8,
    _object_len: u32,
    secret: *const u8,
    secret_len: u32,
    flags: u32,
) -> NtStatus {
    if out.is_null() || flags & !BCRYPT_HASH_REUSABLE_FLAG != 0 || (secret.is_null() && secret_len != 0) {
        return STATUS_INVALID_PARAMETER;
    }
    let (alg, hmac, reusable) = match self::provider(provider) {
        Some(p) if p.alg.is_hash() => (p.alg, p.hmac, p.reusable || flags & BCRYPT_HASH_REUSABLE_FLAG != 0),
        Some(_) => return STATUS_NOT_SUPPORTED,
        None => return STATUS_INVALID_HANDLE,
    };
    // SAFETY: the caller's secret of `secret_len` bytes.
    let key =
        if secret_len == 0 { &[][..] } else { unsafe { core::slice::from_raw_parts(secret, secret_len as usize) } };
    let h = insert(Object::Hash(start_hash(alg, hmac, reusable, if hmac { key } else { &[] })));
    // SAFETY: the caller's out pointer.
    unsafe { *out = h };
    STATUS_SUCCESS
}

extern "win64" fn BCryptHashData(handle: u64, data: *const u8, len: u32, flags: u32) -> NtStatus {
    if flags != 0 || (data.is_null() && len != 0) {
        return STATUS_INVALID_PARAMETER;
    }
    let mut o = OBJECTS.lock().unwrap();
    let Some(Object::Hash(h)) = o.get_mut(&handle) else { return STATUS_INVALID_HANDLE };
    if h.finished {
        return STATUS_INVALID_HANDLE;
    }
    if len != 0 {
        // SAFETY: the caller's data of `len` bytes.
        h.state.update(unsafe { core::slice::from_raw_parts(data, len as usize) });
    }
    STATUS_SUCCESS
}

/// The digest, whose size must be exactly the digest length. A hash made
/// reusable starts over afterwards; any other cannot be used again.
extern "win64" fn BCryptFinishHash(handle: u64, out: *mut u8, out_len: u32, flags: u32) -> NtStatus {
    if flags != 0 || out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mut o = OBJECTS.lock().unwrap();
    let Some(Object::Hash(h)) = o.get(&handle) else { return STATUS_INVALID_HANDLE };
    if h.finished {
        return STATUS_INVALID_HANDLE;
    }
    if out_len as usize != h.alg.digest_len() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(Object::Hash(h)) = o.remove(&handle) else { return STATUS_INVALID_HANDLE };
    let reusable = h.reusable;
    let (digest, mut fresh) = finish(h);
    // SAFETY: the caller's buffer of exactly the digest length.
    unsafe { core::ptr::copy_nonoverlapping(digest.as_ptr(), out, digest.len()) };
    // The handle stays valid until BCryptDestroyHash, as on Windows; a
    // hash that is not reusable can do nothing else.
    fresh.finished = !reusable;
    if !reusable {
        zeroize(&mut fresh.secret);
        if let Some(mut outer) = fresh.outer.take() {
            zeroize(&mut outer);
        }
    }
    o.insert(handle, Object::Hash(fresh));
    STATUS_SUCCESS
}

extern "win64" fn BCryptDestroyHash(handle: u64) -> NtStatus {
    let mut o = OBJECTS.lock().unwrap();
    if matches!(o.get(&handle), Some(Object::Hash(_))) {
        if let Some(Object::Hash(mut h)) = o.remove(&handle) {
            zeroize(&mut h.secret);
            if let Some(mut outer) = h.outer.take() {
                zeroize(&mut outer);
            }
        }
        STATUS_SUCCESS
    } else {
        STATUS_INVALID_PARAMETER
    }
}

/// `BCryptHash`: create, hash and finish in one call (HMAC if the provider
/// was opened with the HMAC flag).
extern "win64" fn BCryptHash(
    provider: u64,
    secret: *const u8,
    secret_len: u32,
    input: *const u8,
    input_len: u32,
    out: *mut u8,
    out_len: u32,
) -> NtStatus {
    if out.is_null() || (input.is_null() && input_len != 0) || (secret.is_null() && secret_len != 0) {
        return STATUS_INVALID_PARAMETER;
    }
    let (alg, hmac) = match self::provider(provider) {
        Some(p) if p.alg.is_hash() => (p.alg, p.hmac),
        Some(_) => return STATUS_NOT_SUPPORTED,
        None => return STATUS_INVALID_HANDLE,
    };
    if out_len as usize != alg.digest_len() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: the caller's buffers of the stated sizes.
    let (key, data) = unsafe {
        (
            if secret_len == 0 { &[][..] } else { core::slice::from_raw_parts(secret, secret_len as usize) },
            if input_len == 0 { &[][..] } else { core::slice::from_raw_parts(input, input_len as usize) },
        )
    };
    let mut h = start_hash(alg, hmac, false, if hmac { key } else { &[] });
    h.state.update(data);
    let (digest, mut fresh) = finish(h);
    zeroize(&mut fresh.secret);
    if let Some(mut outer) = fresh.outer.take() {
        zeroize(&mut outer);
    }
    // SAFETY: as above.
    unsafe { core::ptr::copy_nonoverlapping(digest.as_ptr(), out, digest.len()) };
    STATUS_SUCCESS
}

/// Random bytes from the system generator: with BCRYPT_USE_SYSTEM_PREFERRED_RNG
/// the handle must be NULL, otherwise it must be an RNG provider. If the
/// entropy device cannot be read nothing is invented: STATUS_UNSUCCESSFUL.
extern "win64" fn BCryptGenRandom(provider: u64, out: *mut u8, len: u32, flags: u32) -> NtStatus {
    if flags & !BCRYPT_USE_SYSTEM_PREFERRED_RNG != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    if flags & BCRYPT_USE_SYSTEM_PREFERRED_RNG == 0 {
        match self::provider(provider) {
            Some(p) if p.alg == Alg::Rng => {}
            _ => return STATUS_INVALID_HANDLE,
        }
    } else if provider != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    if out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if len == 0 {
        return STATUS_SUCCESS;
    }
    // SAFETY: the caller's buffer of `len` bytes.
    let buf = unsafe { core::slice::from_raw_parts_mut(out, len as usize) };
    if crate::ucrt::entropy(buf) {
        STATUS_SUCCESS
    } else {
        STATUS_UNSUCCESSFUL
    }
}

// ---- symmetric keys and ciphers --------------------------------------------------------------

fn symmetric_provider(provider: u64) -> Result<Provider, NtStatus> {
    match self::provider(provider) {
        Some(p) if p.alg == Alg::Aes => Ok(p),
        Some(_) => Err(STATUS_NOT_SUPPORTED),
        None => Err(STATUS_INVALID_HANDLE),
    }
}

fn key_provider(provider: u64) -> Result<Provider, NtStatus> {
    match self::provider(provider) {
        Some(p) if matches!(p.alg, Alg::Aes | Alg::Hkdf | Alg::Pbkdf2) => Ok(p),
        Some(_) => Err(STATUS_NOT_SUPPORTED),
        None => Err(STATUS_INVALID_HANDLE),
    }
}

fn aes_secret(secret: &[u8]) -> Result<(), NtStatus> {
    if matches!(secret.len(), 16 | 24 | 32) {
        Ok(())
    } else {
        Err(STATUS_INVALID_PARAMETER)
    }
}

/// `BCryptGenerateSymmetricKey`: an AES key or a KDF key copied from the
/// caller's secret.
extern "win64" fn BCryptGenerateSymmetricKey(
    provider: u64,
    out: *mut u64,
    _object: *mut u8,
    _object_len: u32,
    secret: *const u8,
    secret_len: u32,
    flags: u32,
) -> NtStatus {
    if out.is_null() || flags != 0 || (secret.is_null() && secret_len != 0) {
        return STATUS_INVALID_PARAMETER;
    }
    let p = match key_provider(provider) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let key = slice(secret, secret_len);
    let object = match p.alg {
        Alg::Aes => {
            if let Err(e) = aes_secret(key) {
                return e;
            }
            Object::SymKey(SymKey { key: key.to_vec(), chain: p.chain })
        }
        Alg::Hkdf | Alg::Pbkdf2 => {
            Object::Kdf(KdfKey { alg: p.alg, secret: key.to_vec(), hkdf_hash: None, hkdf_prk: None })
        }
        _ => return STATUS_NOT_SUPPORTED,
    };
    let h = insert(object);
    // SAFETY: the caller's out pointer.
    unsafe { *out = h };
    STATUS_SUCCESS
}

/// `BCryptImportKey`: a symmetric key in a KeyDataBlob
/// (BCRYPT_KEY_DATA_BLOB_HEADER followed by the raw key).
extern "win64" fn BCryptImportKey(
    provider: u64,
    import_key: u64,
    blob_type: *const u16,
    out: *mut u64,
    _object: *mut u8,
    _object_len: u32,
    input: *const u8,
    input_len: u32,
    flags: u32,
) -> NtStatus {
    if out.is_null() || import_key != 0 || flags != 0 || (input.is_null() && input_len != 0) {
        return STATUS_INVALID_PARAMETER;
    }
    let p = match symmetric_provider(provider) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let Some(kind) = wide(blob_type) else { return STATUS_INVALID_PARAMETER };
    if !kind.eq_ignore_ascii_case("KeyDataBlob") {
        return STATUS_NOT_SUPPORTED;
    }
    let data = slice(input, input_len);
    if data.len() < 12 {
        return STATUS_INVALID_PARAMETER;
    }
    let magic = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let version = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
    let len = u32::from_le_bytes([data[8], data[9], data[10], data[11]]) as usize;
    if magic != 0x4d42_444b || version != 1 || data.len() < 12 + len {
        return STATUS_INVALID_PARAMETER;
    }
    let key = &data[12..12 + len];
    if let Err(e) = aes_secret(key) {
        return e;
    }
    let h = insert(Object::SymKey(SymKey { key: key.to_vec(), chain: p.chain }));
    // SAFETY: the caller's out pointer.
    unsafe { *out = h };
    STATUS_SUCCESS
}

extern "win64" fn BCryptExportKey(
    key: u64,
    export_key: u64,
    blob_type: *const u16,
    out: *mut u8,
    out_len: u32,
    result: *mut u32,
    flags: u32,
) -> NtStatus {
    if export_key != 0 || flags != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(kind) = wide(blob_type) else { return STATUS_INVALID_PARAMETER };
    enum Export {
        Pair(u64),
        Sym(Option<Vec<u8>>),
    }
    let object = {
        let o = OBJECTS.lock().unwrap();
        match o.get(&key) {
            Some(Object::KeyPair(h)) => Some(Export::Pair(*h)),
            Some(Object::SymKey(k)) if kind.eq_ignore_ascii_case("KeyDataBlob") => {
                let mut blob = Vec::with_capacity(12 + k.key.len());
                blob.extend_from_slice(&0x4d42_444bu32.to_le_bytes());
                blob.extend_from_slice(&1u32.to_le_bytes());
                blob.extend_from_slice(&(k.key.len() as u32).to_le_bytes());
                blob.extend_from_slice(&k.key);
                Some(Export::Sym(Some(blob)))
            }
            Some(Object::SymKey(_)) => Some(Export::Sym(None)),
            _ => None,
        }
    };
    match object {
        Some(Export::Pair(h)) => match crate::ncrypt::bcrypt_export(h, &kind) {
            Ok(v) => property(&v, out, out_len, result),
            Err(e) => from_ntecrypt(e),
        },
        Some(Export::Sym(Some(v))) => property(&v, out, out_len, result),
        Some(Export::Sym(None)) => STATUS_NOT_SUPPORTED,
        None => STATUS_INVALID_HANDLE,
    }
}

extern "win64" fn BCryptDestroyKey(key: u64) -> NtStatus {
    let mut o = OBJECTS.lock().unwrap();
    match o.remove(&key) {
        Some(Object::SymKey(mut k)) => {
            zeroize(&mut k.key);
            STATUS_SUCCESS
        }
        Some(Object::KeyPair(h)) => {
            crate::ncrypt::free(h);
            STATUS_SUCCESS
        }
        Some(Object::Kdf(mut k)) => {
            zeroize(&mut k.secret);
            if let Some(prk) = &mut k.hkdf_prk {
                zeroize(prk);
            }
            STATUS_SUCCESS
        }
        Some(other) => {
            o.insert(key, other);
            STATUS_INVALID_HANDLE
        }
        None => STATUS_INVALID_HANDLE,
    }
}

#[derive(Clone, Copy)]
struct GcmInfo {
    nonce: *const u8,
    nonce_len: u32,
    aad: *const u8,
    aad_len: u32,
    tag: *mut u8,
    tag_len: u32,
}

/// Reads BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO (x64 layout, 80 bytes).
unsafe fn gcm_info(p: *mut u8) -> Option<GcmInfo> {
    if p.is_null() {
        return None;
    }
    // SAFETY: the caller's BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO.
    unsafe {
        let rd32 = |off: usize| core::ptr::read_unaligned(p.add(off) as *const u32);
        let rd64 = |off: usize| core::ptr::read_unaligned(p.add(off) as *const u64);
        if rd32(0) < 72 || rd32(4) != 1 {
            return None;
        }
        Some(GcmInfo {
            nonce: rd64(8) as *const u8,
            nonce_len: rd32(16),
            aad: rd64(24) as *const u8,
            aad_len: rd32(32),
            tag: rd64(40) as *mut u8,
            tag_len: rd32(48),
        })
    }
}

fn slice<'a>(p: *const u8, n: u32) -> &'a [u8] {
    if p.is_null() || n == 0 {
        &[]
    } else {
        // SAFETY: the caller's buffer of `n` bytes.
        unsafe { core::slice::from_raw_parts(p, n as usize) }
    }
}

fn aes_crypt(
    encrypt: bool,
    key: &SymKey,
    padding: *mut u8,
    iv: *mut u8,
    iv_len: u32,
    input: &[u8],
    flags: u32,
) -> Result<Vec<u8>, NtStatus> {
    if flags & !BCRYPT_BLOCK_PADDING != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    match key.chain {
        ChainMode::Gcm => {
            if flags & BCRYPT_BLOCK_PADDING != 0 {
                return Err(STATUS_INVALID_PARAMETER);
            }
            // SAFETY: the caller's auth info.
            let info = unsafe { gcm_info(padding) }.ok_or(STATUS_INVALID_PARAMETER)?;
            if info.nonce_len == 0 || info.nonce_len > 1024 || info.tag_len == 0 || info.tag_len > 16 {
                return Err(STATUS_INVALID_PARAMETER);
            }
            let cipher = AesKey::new(&key.key)?;
            let mut h = [0u8; 16];
            cipher.encrypt_block(&mut h);
            let nonce = slice(info.nonce, info.nonce_len);
            let aad = slice(info.aad, info.aad_len);
            let j0 = gcm_j0(&h, nonce);
            if encrypt {
                let ct = gctr(&cipher, &j0, input);
                let tag = gcm_tag(&cipher, &h, &j0, aad, &ct);
                if info.tag.is_null() {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                // SAFETY: the caller's tag buffer of `tag_len` bytes.
                unsafe { core::ptr::copy_nonoverlapping(tag.as_ptr(), info.tag, info.tag_len as usize) };
                Ok(ct)
            } else {
                if info.tag.is_null() {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                let tag = gcm_tag(&cipher, &h, &j0, aad, input);
                // SAFETY: the caller's tag buffer of `tag_len` bytes.
                let given = unsafe { core::slice::from_raw_parts(info.tag, info.tag_len as usize) };
                if tag[..info.tag_len as usize].iter().zip(given).fold(0u8, |d, (a, b)| d | (a ^ b)) != 0 {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                Ok(gctr(&cipher, &j0, input))
            }
        }
        ChainMode::Ecb | ChainMode::Cbc => {
            let mut iv_bytes = [0u8; 16];
            if key.chain == ChainMode::Cbc {
                if iv.is_null() || iv_len != 16 {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                // SAFETY: the caller's IV of 16 bytes.
                iv_bytes.copy_from_slice(unsafe { core::slice::from_raw_parts(iv, 16) });
            }
            let mode = if key.chain == ChainMode::Ecb { AesChaining::Ecb } else { AesChaining::Cbc };
            aes_transform(encrypt, &key.key, mode, &iv_bytes, input, flags & BCRYPT_BLOCK_PADDING != 0)
        }
    }
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn BCryptEncrypt(
    key: u64,
    input: *const u8,
    input_len: u32,
    padding: *mut u8,
    iv: *mut u8,
    iv_len: u32,
    out: *mut u8,
    out_len: u32,
    result: *mut u32,
    flags: u32,
) -> NtStatus {
    crypt_symmetric(true, key, input, input_len, padding, iv, iv_len, out, out_len, result, flags)
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn BCryptDecrypt(
    key: u64,
    input: *const u8,
    input_len: u32,
    padding: *mut u8,
    iv: *mut u8,
    iv_len: u32,
    out: *mut u8,
    out_len: u32,
    result: *mut u32,
    flags: u32,
) -> NtStatus {
    crypt_symmetric(false, key, input, input_len, padding, iv, iv_len, out, out_len, result, flags)
}

#[allow(clippy::too_many_arguments)]
fn crypt_symmetric(
    encrypt: bool,
    key: u64,
    input: *const u8,
    input_len: u32,
    padding: *mut u8,
    iv: *mut u8,
    iv_len: u32,
    out: *mut u8,
    out_len: u32,
    result: *mut u32,
    flags: u32,
) -> NtStatus {
    if result.is_null() || (input.is_null() && input_len != 0) {
        return STATUS_INVALID_PARAMETER;
    }
    let sym = {
        let o = OBJECTS.lock().unwrap();
        match o.get(&key) {
            Some(Object::SymKey(k)) => SymKey { key: k.key.clone(), chain: k.chain },
            _ => return STATUS_INVALID_HANDLE,
        }
    };
    let data = slice(input, input_len);
    let output = match aes_crypt(encrypt, &sym, padding, iv, iv_len, data, flags) {
        Ok(v) => v,
        Err(e) => return e,
    };
    // SAFETY: the caller's result pointer.
    unsafe { *result = output.len() as u32 };
    if out.is_null() {
        return STATUS_SUCCESS;
    }
    if (out_len as usize) < output.len() {
        return STATUS_BUFFER_TOO_SMALL;
    }
    // SAFETY: the caller's output buffer of at least output.len() bytes.
    unsafe { core::ptr::copy_nonoverlapping(output.as_ptr(), out, output.len()) };
    STATUS_SUCCESS
}

// ---- asymmetric key pairs (shared with ncrypt) ------------------------------------------------

extern "win64" fn BCryptGenerateKeyPair(provider: u64, out: *mut u64, length: u32, flags: u32) -> NtStatus {
    if out.is_null() || flags != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(p) = self::provider(provider) else { return STATUS_INVALID_HANDLE };
    let Some(name) = p.alg.ncrypt_name() else { return STATUS_NOT_SUPPORTED };
    if p.hmac || p.reusable {
        return STATUS_INVALID_PARAMETER;
    }
    match crate::ncrypt::bcrypt_generate_pair(name, length) {
        Ok(h) => {
            let handle = insert(Object::KeyPair(h));
            // SAFETY: the caller's out pointer.
            unsafe { *out = handle };
            STATUS_SUCCESS
        }
        Err(e) => from_ntecrypt(e),
    }
}

extern "win64" fn BCryptFinalizeKeyPair(key: u64, flags: u32) -> NtStatus {
    if flags != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let h = {
        let o = OBJECTS.lock().unwrap();
        match o.get(&key) {
            Some(Object::KeyPair(h)) => *h,
            _ => return STATUS_INVALID_HANDLE,
        }
    };
    from_ntecrypt(crate::ncrypt::bcrypt_finalize_pair(h))
}

extern "win64" fn BCryptImportKeyPair(
    provider: u64,
    import_key: u64,
    blob_type: *const u16,
    out: *mut u64,
    input: *const u8,
    input_len: u32,
    flags: u32,
) -> NtStatus {
    if out.is_null() || import_key != 0 || flags != 0 || (input.is_null() && input_len != 0) {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(p) = self::provider(provider) else { return STATUS_INVALID_HANDLE };
    if p.alg.ncrypt_name().is_none() {
        return STATUS_NOT_SUPPORTED;
    }
    let Some(kind) = wide(blob_type) else { return STATUS_INVALID_PARAMETER };
    let data = slice(input, input_len);
    match crate::ncrypt::bcrypt_import_pair(&kind, data) {
        Ok(h) => {
            let handle = insert(Object::KeyPair(h));
            // SAFETY: the caller's out pointer.
            unsafe { *out = handle };
            STATUS_SUCCESS
        }
        Err(e) => from_ntecrypt(e),
    }
}

fn padding_info(padding: *const u8, flags: u32, rsa: bool) -> Result<crate::ncrypt::BcryptPadding, NtStatus> {
    if !rsa {
        if flags != 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        return Ok(crate::ncrypt::BcryptPadding::None);
    }
    let alg = if padding.is_null() {
        None
    } else {
        // SAFETY: BCRYPT_PKCS1_PADDING_INFO / BCRYPT_PSS_PADDING_INFO starts with pszAlgId.
        let p = unsafe { core::ptr::read_unaligned(padding as *const *const u16) };
        wide(p)
    };
    if flags & BCRYPT_PAD_PSS != 0 {
        // SAFETY: BCRYPT_PSS_PADDING_INFO {pszAlgId, cbSalt} (offset 8 on x64).
        let salt =
            if padding.is_null() { 0 } else { unsafe { core::ptr::read_unaligned(padding.add(8) as *const u32) } };
        Ok(crate::ncrypt::BcryptPadding::Pss(alg.ok_or(STATUS_INVALID_PARAMETER)?, salt as usize))
    } else if flags & BCRYPT_PAD_PKCS1 != 0 {
        Ok(crate::ncrypt::BcryptPadding::Pkcs1(alg))
    } else {
        Err(STATUS_INVALID_PARAMETER)
    }
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn BCryptSignHash(
    key: u64,
    padding: *const u8,
    hash: *const u8,
    hash_len: u32,
    out: *mut u8,
    out_len: u32,
    result: *mut u32,
    flags: u32,
) -> NtStatus {
    if result.is_null() || (hash.is_null() && hash_len != 0) {
        return STATUS_INVALID_PARAMETER;
    }
    let h = {
        let o = OBJECTS.lock().unwrap();
        match o.get(&key) {
            Some(Object::KeyPair(h)) => *h,
            _ => return STATUS_INVALID_HANDLE,
        }
    };
    let rsa = crate::ncrypt::bcrypt_key_is_rsa(h);
    let pad = match padding_info(padding, flags, rsa) {
        Ok(p) => p,
        Err(e) => return e,
    };
    match crate::ncrypt::bcrypt_sign(h, pad, slice(hash, hash_len)) {
        Ok(v) => property(&v, out, out_len, result),
        Err(e) => from_ntecrypt(e),
    }
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn BCryptVerifySignature(
    key: u64,
    padding: *const u8,
    hash: *const u8,
    hash_len: u32,
    signature: *const u8,
    signature_len: u32,
    flags: u32,
) -> NtStatus {
    if (hash.is_null() && hash_len != 0) || (signature.is_null() && signature_len != 0) {
        return STATUS_INVALID_PARAMETER;
    }
    let h = {
        let o = OBJECTS.lock().unwrap();
        match o.get(&key) {
            Some(Object::KeyPair(h)) => *h,
            _ => return STATUS_INVALID_HANDLE,
        }
    };
    let rsa = crate::ncrypt::bcrypt_key_is_rsa(h);
    let pad = match padding_info(padding, flags, rsa) {
        Ok(p) => p,
        Err(e) => return e,
    };
    match crate::ncrypt::bcrypt_verify(h, pad, slice(hash, hash_len), slice(signature, signature_len)) {
        Ok(()) => STATUS_SUCCESS,
        Err(e) => from_ntecrypt(e),
    }
}

extern "win64" fn BCryptDuplicateHash(
    hash: u64,
    out: *mut u64,
    _object: *mut u8,
    _object_len: u32,
    flags: u32,
) -> NtStatus {
    if out.is_null() || flags != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let clone = {
        let o = OBJECTS.lock().unwrap();
        match o.get(&hash) {
            Some(Object::Hash(h)) => Some(Hash {
                alg: h.alg,
                state: h.state.clone(),
                outer: h.outer.clone(),
                secret: h.secret.clone(),
                reusable: h.reusable,
                finished: h.finished,
            }),
            _ => None,
        }
    };
    match clone {
        Some(h) => {
            let handle = insert(Object::Hash(h));
            // SAFETY: the caller's out pointer.
            unsafe { *out = handle };
            STATUS_SUCCESS
        }
        None => STATUS_INVALID_HANDLE,
    }
}

extern "win64" fn BCryptDuplicateKey(
    key: u64,
    out: *mut u64,
    _object: *mut u8,
    _object_len: u32,
    flags: u32,
) -> NtStatus {
    if out.is_null() || flags != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    enum ClonedKey {
        Sym(SymKey),
        Kdf(KdfKey),
    }
    let clone = {
        let o = OBJECTS.lock().unwrap();
        match o.get(&key) {
            Some(Object::SymKey(k)) => Some(ClonedKey::Sym(SymKey { key: k.key.clone(), chain: k.chain })),
            Some(Object::Kdf(k)) => Some(ClonedKey::Kdf(k.clone())),
            _ => None,
        }
    };
    match clone {
        Some(ClonedKey::Sym(k)) => {
            let handle = insert(Object::SymKey(k));
            // SAFETY: the caller's out pointer.
            unsafe { *out = handle };
            STATUS_SUCCESS
        }
        Some(ClonedKey::Kdf(k)) => {
            let handle = insert(Object::Kdf(k));
            // SAFETY: the caller's out pointer.
            unsafe { *out = handle };
            STATUS_SUCCESS
        }
        None => STATUS_INVALID_HANDLE,
    }
}

extern "win64" fn BCryptFreeBuffer(p: u64) {
    if p != 0 {
        crate::kernel32::heap_free(p);
    }
}

/// ECDH shared secret (x coordinate) of a private handle and a public
/// handle, using the same P-256/P-384 blobs ncrypt stores.
fn ecdh_secret(private_h: u64, public_h: u64) -> Result<Vec<u8>, NtStatus> {
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    let priv_blob = crate::ncrypt::bcrypt_export(private_h, "ECCPRIVATEBLOB").map_err(from_ntecrypt)?;
    let pub_blob = crate::ncrypt::bcrypt_export(public_h, "ECCPUBLICBLOB").map_err(from_ntecrypt)?;
    if priv_blob.len() < 8 || pub_blob.len() < 8 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let size_at = |b: &[u8]| u32::from_le_bytes([b[4], b[5], b[6], b[7]]) as usize;
    let size = size_at(&priv_blob);
    if size != size_at(&pub_blob) || priv_blob.len() < 8 + 3 * size || pub_blob.len() < 8 + 2 * size {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let xy = &pub_blob[8..8 + 2 * size];
    let d = &priv_blob[8 + 2 * size..8 + 3 * size];
    if size == 32 {
        let mut sec1 = Vec::with_capacity(1 + 2 * size);
        sec1.push(4);
        sec1.extend_from_slice(xy);
        let pk = p256::PublicKey::from_sec1_bytes(&sec1).map_err(|_| STATUS_INVALID_PARAMETER)?;
        let sk = p256::SecretKey::from_slice(d).map_err(|_| STATUS_INVALID_PARAMETER)?;
        let scalar: p256::Scalar = *sk.to_nonzero_scalar();
        let point = p256::ProjectivePoint::from(*pk.as_affine()) * scalar;
        let affine: p256::AffinePoint = point.into();
        let encoded = affine.to_encoded_point(false);
        return Ok(encoded.x().ok_or(STATUS_INVALID_PARAMETER)?.to_vec());
    }
    if size == 48 {
        let mut sec1 = Vec::with_capacity(1 + 2 * size);
        sec1.push(4);
        sec1.extend_from_slice(xy);
        let pk = p384::PublicKey::from_sec1_bytes(&sec1).map_err(|_| STATUS_INVALID_PARAMETER)?;
        let sk = p384::SecretKey::from_slice(d).map_err(|_| STATUS_INVALID_PARAMETER)?;
        let scalar: p384::Scalar = *sk.to_nonzero_scalar();
        let point = p384::ProjectivePoint::from(*pk.as_affine()) * scalar;
        let affine: p384::AffinePoint = point.into();
        let encoded = affine.to_encoded_point(false);
        return Ok(encoded.x().ok_or(STATUS_INVALID_PARAMETER)?.to_vec());
    }
    Err(STATUS_INVALID_PARAMETER)
}

extern "win64" fn BCryptSecretAgreement(private_key: u64, public_key: u64, out: *mut u64, flags: u32) -> NtStatus {
    if out.is_null() || flags != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let pair = {
        let o = OBJECTS.lock().unwrap();
        let get = |h: u64| match o.get(&h) {
            Some(Object::KeyPair(n)) => Some(*n),
            _ => None,
        };
        (get(private_key), get(public_key))
    };
    let (Some(a), Some(b)) = pair else { return STATUS_INVALID_HANDLE };
    let secret = match ecdh_secret(a, b) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let handle = insert(Object::Secret(secret));
    // SAFETY: the caller's out pointer.
    unsafe { *out = handle };
    STATUS_SUCCESS
}

/// BCryptDeriveKey with the HASH, HMAC and TRUNCATE KDFs. Parameters are
/// KDF_HASH_ALGORITHM (default SHA1), KDF_SECRET_PREPEND/APPEND in order,
/// and KDF_HMAC_KEY (otherwise the shared secret is the HMAC key).
extern "win64" fn BCryptDeriveKey(
    secret: u64,
    kdf: *const u16,
    params: *const u8,
    out: *mut u8,
    out_len: u32,
    result: *mut u32,
    flags: u32,
) -> NtStatus {
    if result.is_null() || flags & !0x1 != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(kdf) = wide(kdf) else { return STATUS_INVALID_PARAMETER };
    let secret_bytes = {
        let o = OBJECTS.lock().unwrap();
        match o.get(&secret) {
            Some(Object::Secret(s)) => s.clone(),
            _ => return STATUS_INVALID_HANDLE,
        }
    };
    let params = match kdf_params(params) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let kdf_upper = kdf.to_ascii_uppercase();
    let derived = match kdf_upper.as_str() {
        "HASH" | "HMAC" => {
            let hash = params
                .iter()
                .find(|p| p.ty == KDF_HASH_ALGORITHM)
                .and_then(|p| wide_property(p.data.as_ptr(), p.data.len() as u32))
                .and_then(|s| hash_alg_name(&s))
                .unwrap_or(Alg::Sha1);
            let mut input = Vec::new();
            for p in params.iter().filter(|p| p.ty == 1) {
                input.extend_from_slice(&p.data);
            }
            input.extend_from_slice(&secret_bytes);
            for p in params.iter().filter(|p| p.ty == 2) {
                input.extend_from_slice(&p.data);
            }
            if kdf_upper == "HASH" {
                digest(hash, &input)
            } else {
                let hmac_key: &[u8] = if flags & 1 != 0 {
                    &secret_bytes
                } else {
                    params.iter().find(|p| p.ty == 3).map_or(&secret_bytes[..], |p| p.data.as_slice())
                };
                hmac_digest(hash, hmac_key, &[&input])
            }
        }
        "TRUNCATE" => secret_bytes.clone(),
        _ => return STATUS_NOT_SUPPORTED,
    };
    let take = derived.len().min(out_len as usize);
    if out.is_null() {
        // SAFETY: the caller's result pointer.
        unsafe { *result = derived.len() as u32 };
        return STATUS_SUCCESS;
    }
    // SAFETY: the caller's output buffer of out_len bytes.
    unsafe {
        if take != 0 {
            core::ptr::copy_nonoverlapping(derived.as_ptr(), out, take);
        }
        *result = take as u32;
    }
    STATUS_SUCCESS
}

extern "win64" fn BCryptDestroySecret(secret: u64) -> NtStatus {
    let mut o = OBJECTS.lock().unwrap();
    match o.remove(&secret) {
        Some(Object::Secret(mut s)) => {
            zeroize(&mut s);
            STATUS_SUCCESS
        }
        Some(other) => {
            o.insert(secret, other);
            STATUS_INVALID_HANDLE
        }
        None => STATUS_INVALID_HANDLE,
    }
}

// ---- KDF keys (HKDF and PBKDF2) ---------------------------------------------------------------

const KDF_HASH_ALGORITHM: u32 = 0;
const KDF_SALT: u32 = 0x0f;
const KDF_ITERATION_COUNT: u32 = 0x10;
const KDF_HKDF_INFO: u32 = 0x14;

/// RFC 5869 HKDF-Extract: PRK = HMAC-Hash(salt, IKM).
fn hkdf_extract(hash: Alg, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    hmac_digest(hash, salt, &[ikm])
}

/// RFC 5869 HKDF-Expand: T(i) = HMAC-Hash(PRK, T(i-1) || info || i).
fn hkdf_expand(hash: Alg, prk: &[u8], info: &[u8], out_len: usize) -> Result<Vec<u8>, NtStatus> {
    let hlen = hash.digest_len();
    if hlen == 0 || out_len > 255 * hlen {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut out = Vec::with_capacity(out_len);
    let mut t: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while out.len() < out_len {
        let block = hmac_digest(hash, prk, &[&t, info, &[counter]]);
        zeroize(&mut t);
        out.extend_from_slice(&block);
        t = block;
        counter = counter.wrapping_add(1);
    }
    zeroize(&mut t);
    out.truncate(out_len);
    Ok(out)
}

/// PBKDF2-HMAC, RFC 8018, with the selected hash.
fn pbkdf2_derive(alg: Alg, password: &[u8], salt: &[u8], iterations: u64, out_len: usize) -> Vec<u8> {
    if out_len == 0 {
        return Vec::new();
    }
    let hlen = alg.digest_len();
    let blocks = out_len.div_ceil(hlen);
    let mut derived = Vec::with_capacity(blocks * hlen);
    for block in 1..=blocks as u32 {
        let b = block.to_be_bytes();
        let mut u = hmac_digest(alg, password, &[salt, &b]);
        let mut t = u.clone();
        for _ in 1..iterations {
            u = hmac_digest(alg, password, &[&u]);
            for (a, b) in t.iter_mut().zip(&u) {
                *a ^= *b;
            }
        }
        zeroize(&mut u);
        derived.extend_from_slice(&t);
        zeroize(&mut t);
    }
    derived.truncate(out_len);
    derived
}

struct KdfParam {
    ty: u32,
    data: Vec<u8>,
}

/// Reads a BCryptBufferDesc and its BCryptBuffers.
fn kdf_params(desc: *const u8) -> Result<Vec<KdfParam>, NtStatus> {
    if desc.is_null() {
        return Ok(Vec::new());
    }
    // SAFETY: the caller's BCryptBufferDesc {ulVersion, cBuffers, pBuffers}.
    let (version, count, buffers) = unsafe {
        (
            core::ptr::read_unaligned(desc as *const u32),
            core::ptr::read_unaligned(desc.add(4) as *const u32),
            core::ptr::read_unaligned(desc.add(8) as *const u64),
        )
    };
    if version != 0 || count > 64 || (count > 0 && buffers == 0) {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut out = Vec::with_capacity(count as usize);
    for i in 0..count as u64 {
        // SAFETY: the caller's BCryptBuffer {cbBuffer, BufferType, pvBuffer}.
        let p = buffers + i * 16;
        let (cb, ty, pv) = unsafe {
            (
                core::ptr::read_unaligned(p as *const u32),
                core::ptr::read_unaligned((p + 4) as *const u32),
                core::ptr::read_unaligned((p + 8) as *const u64),
            )
        };
        if cb != 0 && pv == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        out.push(KdfParam { ty, data: slice(pv as *const u8, cb).to_vec() });
    }
    Ok(out)
}

/// BCryptKeyDerivation: invokes HKDF or PBKDF2 on a KDF key handle created
/// with BCryptGenerateSymmetricKey from the HKDF or PBKDF2 provider.
extern "win64" fn BCryptKeyDerivation(
    key: u64,
    params: *const u8,
    out: *mut u8,
    out_len: u32,
    result: *mut u32,
    flags: u32,
) -> NtStatus {
    if flags != 0 || result.is_null() || (out.is_null() && out_len != 0) {
        return STATUS_INVALID_PARAMETER;
    }
    let params = match kdf_params(params) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let key = {
        let o = OBJECTS.lock().unwrap();
        match o.get(&key) {
            Some(Object::Kdf(k)) => k.clone(),
            Some(Object::SymKey(_)) => return STATUS_NOT_SUPPORTED,
            Some(_) | None => return STATUS_INVALID_HANDLE,
        }
    };
    let derived = match key.alg {
        Alg::Pbkdf2 => {
            let Some(hash_param) = params.iter().find(|p| p.ty == KDF_HASH_ALGORITHM) else {
                return STATUS_INVALID_PARAMETER;
            };
            let Some(hash) =
                wide_property(hash_param.data.as_ptr(), hash_param.data.len() as u32).and_then(|s| hash_alg_name(&s))
            else {
                return STATUS_INVALID_PARAMETER;
            };
            let salt = params.iter().find(|p| p.ty == KDF_SALT).map(|p| p.data.as_slice()).unwrap_or(&[]);
            let iterations = match params.iter().find(|p| p.ty == KDF_ITERATION_COUNT) {
                Some(p) if p.data.len() == 8 => u64::from_le_bytes(p.data[..8].try_into().unwrap()),
                Some(p) if p.data.len() == 4 => u32::from_le_bytes(p.data[..4].try_into().unwrap()) as u64,
                Some(_) => return STATUS_INVALID_PARAMETER,
                None => 10_000,
            };
            if iterations == 0 {
                return STATUS_INVALID_PARAMETER;
            }
            pbkdf2_derive(hash, &key.secret, salt, iterations, out_len as usize)
        }
        Alg::Hkdf => {
            let info = params.iter().find(|p| p.ty == KDF_HKDF_INFO).map(|p| p.data.as_slice()).unwrap_or(&[]);
            let hash = key.hkdf_hash.unwrap_or(Alg::Sha256);
            let prk = match &key.hkdf_prk {
                Some(prk) => prk.clone(),
                None => hkdf_extract(hash, &[], &key.secret),
            };
            match hkdf_expand(hash, &prk, info, out_len as usize) {
                Ok(v) => v,
                Err(e) => return e,
            }
        }
        _ => return STATUS_NOT_SUPPORTED,
    };
    if out_len != 0 {
        // SAFETY: the caller's output buffer of out_len bytes.
        unsafe { core::ptr::copy_nonoverlapping(derived.as_ptr(), out, out_len as usize) };
    }
    // SAFETY: the caller's result pointer.
    unsafe { *result = out_len };
    let mut derived = derived;
    zeroize(&mut derived);
    STATUS_SUCCESS
}

// ---- PBKDF2 ------------------------------------------------------------------------------------

/// `BCryptDeriveKeyPBKDF2`: PBKDF2-HMAC with the provider's hash, RFC 8018.
extern "win64" fn BCryptDeriveKeyPBKDF2(
    prf: u64,
    password: *const u8,
    password_len: u32,
    salt: *const u8,
    salt_len: u32,
    iterations: u64,
    out: *mut u8,
    out_len: u32,
    flags: u32,
) -> NtStatus {
    if flags != 0
        || iterations == 0
        || out.is_null()
        || out_len == 0
        || (password.is_null() && password_len != 0)
        || (salt.is_null() && salt_len != 0)
    {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(p) = provider(prf) else { return STATUS_INVALID_HANDLE };
    if !p.alg.is_hash() {
        return STATUS_NOT_SUPPORTED;
    }
    let alg = p.alg;
    let hlen = alg.digest_len();
    let password = slice(password, password_len);
    let salt = slice(salt, salt_len);
    let blocks = (out_len as usize).div_ceil(hlen);
    if blocks > (u32::MAX as usize) {
        return STATUS_INVALID_PARAMETER;
    }
    let mut derived = Vec::with_capacity(blocks * hlen);
    for block in 1..=blocks as u32 {
        let b = block.to_be_bytes();
        let mut u = hmac_digest(alg, password, &[salt, &b]);
        let mut t = u.clone();
        for _ in 1..iterations {
            u = hmac_digest(alg, password, &[&u]);
            for (a, b) in t.iter_mut().zip(&u) {
                *a ^= *b;
            }
        }
        zeroize(&mut u);
        derived.extend_from_slice(&t);
        zeroize(&mut t);
    }
    // SAFETY: the caller's output buffer of out_len bytes.
    unsafe { core::ptr::copy_nonoverlapping(derived.as_ptr(), out, out_len as usize) };
    zeroize(&mut derived);
    STATUS_SUCCESS
}

// ---- enumeration and provider queries -----------------------------------------------------------

const BCRYPT_CIPHER_OPERATION: u32 = 0x0000_0001;
const BCRYPT_HASH_OPERATION: u32 = 0x0000_0002;
const BCRYPT_ASYMMETRIC_ENCRYPTION_OPERATION: u32 = 0x0000_0004;
const BCRYPT_SECRET_AGREEMENT_OPERATION: u32 = 0x0000_0008;
const BCRYPT_SIGNATURE_OPERATION: u32 = 0x0000_0010;
const BCRYPT_KEY_DERIVATION_OPERATION: u32 = 0x0000_0040;

const BCRYPT_CIPHER_INTERFACE: u32 = 1;
const BCRYPT_HASH_INTERFACE: u32 = 2;
const BCRYPT_ASYMMETRIC_ENCRYPTION_INTERFACE: u32 = 3;
const BCRYPT_SECRET_AGREEMENT_INTERFACE: u32 = 4;
const BCRYPT_SIGNATURE_INTERFACE: u32 = 5;
const BCRYPT_KEY_DERIVATION_INTERFACE: u32 = 7;

/// The algorithms this provider implements, with interface class and
/// operation bits.
const ENUM_ALGORITHMS: &[(&str, u32, u32)] = &[
    ("MD5", BCRYPT_HASH_INTERFACE, BCRYPT_HASH_OPERATION),
    ("SHA1", BCRYPT_HASH_INTERFACE, BCRYPT_HASH_OPERATION),
    ("SHA256", BCRYPT_HASH_INTERFACE, BCRYPT_HASH_OPERATION),
    ("SHA384", BCRYPT_HASH_INTERFACE, BCRYPT_HASH_OPERATION),
    ("SHA512", BCRYPT_HASH_INTERFACE, BCRYPT_HASH_OPERATION),
    ("AES", BCRYPT_CIPHER_INTERFACE, BCRYPT_CIPHER_OPERATION),
    (
        "RSA",
        BCRYPT_ASYMMETRIC_ENCRYPTION_INTERFACE,
        BCRYPT_ASYMMETRIC_ENCRYPTION_OPERATION | BCRYPT_SIGNATURE_OPERATION,
    ),
    ("ECDSA_P256", BCRYPT_SIGNATURE_INTERFACE, BCRYPT_SIGNATURE_OPERATION),
    ("ECDSA_P384", BCRYPT_SIGNATURE_INTERFACE, BCRYPT_SIGNATURE_OPERATION),
    ("ECDH_P256", BCRYPT_SECRET_AGREEMENT_INTERFACE, BCRYPT_SECRET_AGREEMENT_OPERATION),
    ("ECDH_P384", BCRYPT_SECRET_AGREEMENT_INTERFACE, BCRYPT_SECRET_AGREEMENT_OPERATION),
    ("HKDF", BCRYPT_KEY_DERIVATION_INTERFACE, BCRYPT_KEY_DERIVATION_OPERATION),
    ("PBKDF2", BCRYPT_KEY_DERIVATION_INTERFACE, BCRYPT_KEY_DERIVATION_OPERATION),
];

/// BCryptGetFipsAlgorithmMode: FerNT's algorithms are not FIPS-validated
/// and no FIPS mode is enabled, so the answer is FALSE.
extern "win64" fn BCryptGetFipsAlgorithmMode(enabled: *mut u8) -> NtStatus {
    if enabled.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller's BOOLEAN out pointer.
    unsafe { *enabled = 0 };
    STATUS_SUCCESS
}

/// BCryptEnumAlgorithms: the supported algorithms matching the requested
/// operation mask, in one buffer freed by BCryptFreeBuffer.
extern "win64" fn BCryptEnumAlgorithms(operations: u32, count: *mut u32, list: *mut *mut u8, flags: u32) -> NtStatus {
    if count.is_null() || list.is_null() || flags != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let chosen: Vec<(&str, u32, u32)> =
        ENUM_ALGORITHMS.iter().copied().filter(|(_, _, ops)| operations == 0 || ops & operations != 0).collect();
    let names: usize = chosen.iter().map(|(n, _, _)| (n.len() + 1) * 2).sum();
    let entry_size = 16usize;
    let Some(base) = crate::kernel32::heap_alloc(entry_size * chosen.len() + names, true) else {
        return STATUS_NO_MEMORY;
    };
    let mut at = entry_size * chosen.len();
    for (i, (name, class, _ops)) in chosen.iter().enumerate() {
        let e = base + (i * entry_size) as u64;
        let units: Vec<u16> = name.encode_utf16().chain(core::iter::once(0)).collect();
        let name_bytes = units.len() * 2;
        // SAFETY: fresh block; entry and string offsets are in bounds.
        unsafe {
            core::ptr::write_unaligned(e as *mut u64, base + at as u64);
            core::ptr::write_unaligned((e + 8) as *mut u32, *class);
            core::ptr::write_unaligned((e + 12) as *mut u32, 0);
            core::ptr::copy_nonoverlapping(units.as_ptr() as *const u8, (base + at as u64) as *mut u8, name_bytes);
        }
        at += name_bytes;
    }
    // SAFETY: caller's out pointers.
    unsafe {
        *count = chosen.len() as u32;
        *list = base as *mut u8;
    }
    STATUS_SUCCESS
}

/// BCryptEnumProviders: the software primitive provider implements every
/// algorithm FerNT supports.
extern "win64" fn BCryptEnumProviders(alg_id: *const u16, count: *mut u32, list: *mut *mut u8, flags: u32) -> NtStatus {
    if alg_id.is_null() || count.is_null() || list.is_null() || flags != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(name) = wide(alg_id) else { return STATUS_INVALID_PARAMETER };
    if let Err(e) = algorithm(&name) {
        return e;
    }
    const PROVIDER: &str = "Microsoft Primitive Provider";
    let units: Vec<u16> = PROVIDER.encode_utf16().chain(core::iter::once(0)).collect();
    let string_bytes = units.len() * 2;
    let Some(base) = crate::kernel32::heap_alloc(8 + string_bytes, true) else {
        return STATUS_NO_MEMORY;
    };
    // SAFETY: fresh block: one BCRYPT_PROVIDER_NAME { pszProviderName } plus
    // the UTF-16 provider name.
    unsafe {
        core::ptr::write_unaligned(base as *mut u64, base + 8);
        core::ptr::copy_nonoverlapping(units.as_ptr() as *const u8, (base + 8) as *mut u8, string_bytes);
        *count = 1;
        *list = base as *mut u8;
    }
    STATUS_SUCCESS
}

/// The inner NCrypt key handle of a BCrypt key-pair handle, for crypt32.
pub(crate) fn keypair_ncrypt_handle(h: u64) -> Option<u64> {
    match OBJECTS.lock().unwrap().get(&h) {
        Some(Object::KeyPair(n)) => Some(*n),
        _ => None,
    }
}

/// Imports a public or private key blob as a BCrypt key-pair handle; used
/// by CryptImportPublicKeyInfoEx2.
pub(crate) fn import_key_pair_handle(kind: &str, data: &[u8]) -> Result<u64, NtStatus> {
    let h = crate::ncrypt::bcrypt_import_pair(kind, data).map_err(from_ntecrypt)?;
    Ok(insert(Object::KeyPair(h)))
}

pub fn exports() -> Vec<(&'static str, u64)> {
    export_table![
        BCryptOpenAlgorithmProvider,
        BCryptCloseAlgorithmProvider,
        BCryptGetProperty,
        BCryptSetProperty,
        BCryptCreateHash,
        BCryptHashData,
        BCryptFinishHash,
        BCryptDestroyHash,
        BCryptDuplicateHash,
        BCryptDuplicateKey,
        BCryptFreeBuffer,
        BCryptHash,
        BCryptGenRandom,
        BCryptGenerateSymmetricKey,
        BCryptImportKey,
        BCryptExportKey,
        BCryptDestroyKey,
        BCryptEncrypt,
        BCryptDecrypt,
        BCryptGenerateKeyPair,
        BCryptFinalizeKeyPair,
        BCryptImportKeyPair,
        BCryptSignHash,
        BCryptVerifySignature,
        BCryptSecretAgreement,
        BCryptDeriveKey,
        BCryptDestroySecret,
        BCryptDeriveKeyPBKDF2,
        BCryptKeyDerivation,
        BCryptGetFipsAlgorithmMode,
        BCryptEnumAlgorithms,
        BCryptEnumProviders,
    ]
}

#[allow(dead_code)]
const _: NtStatus = STATUS_NO_MEMORY;

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::string::String;

    fn hex(v: &[u8]) -> String {
        v.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn aes_fips197_block_vector() {
        let key: [u8; 16] =
            [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f];
        let plain: [u8; 16] =
            [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let want = unhex("69c4e0d86a7b0430d8cdb78070b4c55a");
        let cipher = AesKey::new(&key).unwrap();
        let mut block = plain;
        cipher.encrypt_block(&mut block);
        assert_eq!(block.to_vec(), want);
        cipher.decrypt_block(&mut block);
        assert_eq!(block, plain);
    }

    #[test]
    fn aes_cbc_roundtrip_with_padding() {
        let key = unhex("2b7e151628aed2a6abf7158809cf4f3c");
        let iv = unhex("000102030405060708090a0b0c0d0e0f");
        let iv: [u8; 16] = iv.try_into().unwrap();
        for msg in [&b""[..], &b"hello"[..], &b"0123456789abcdef"[..], &b"a longer message across two blocks"[..]] {
            let ct = aes_transform(true, &key, AesChaining::Cbc, &iv, msg, true).unwrap();
            assert!(ct.len() % 16 == 0);
            let pt = aes_transform(false, &key, AesChaining::Cbc, &iv, &ct, true).unwrap();
            assert_eq!(pt, msg);
        }
        // NIST SP 800-38A CBC-AES128 vector (two blocks, no padding).
        let pt = unhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
        let want = unhex("7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2");
        let ct = aes_transform(true, &key, AesChaining::Cbc, &iv, &pt, false).unwrap();
        assert_eq!(ct, want);
    }

    #[test]
    fn gcm_empty_message_vector() {
        let key = [0u8; 16];
        let nonce = [0u8; 12];
        let cipher = AesKey::new(&key).unwrap();
        let mut h = [0u8; 16];
        cipher.encrypt_block(&mut h);
        let j0 = gcm_j0(&h, &nonce);
        let tag = gcm_tag(&cipher, &h, &j0, &[], &[]);
        assert_eq!(hex(&tag), "58e2fccefa7e3061367f1d57a4e7455a");
    }

    #[test]
    fn sha384_and_sha512_vectors() {
        assert_eq!(
            hex(&hash_named("SHA384", b"abc").unwrap()),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
        assert_eq!(
            hex(&hash_named("SHA512", b"abc").unwrap()),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }

    #[test]
    fn hmac_vectors() {
        let key = [0x0bu8; 20];
        let data = b"Hi There";
        assert_eq!(
            hex(&hmac_digest(Alg::Sha256, &key, &[data])),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hex(&hmac_digest(Alg::Sha384, &key, &[data])),
            "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6"
        );
        assert_eq!(
            hex(&hmac_digest(Alg::Sha512, &key, &[data])),
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"
        );
    }

    #[test]
    fn bcrypt_aes_api_roundtrip() {
        let mut alg = 0u64;
        assert_eq!(
            BCryptOpenAlgorithmProvider(
                &mut alg,
                [b'A' as u16, b'E' as u16, b'S' as u16, 0].as_ptr(),
                core::ptr::null(),
                0
            ),
            0
        );
        let key = unhex("2b7e151628aed2a6abf7158809cf4f3c");
        let mut hkey = 0u64;
        assert_eq!(
            BCryptGenerateSymmetricKey(alg, &mut hkey, core::ptr::null_mut(), 0, key.as_ptr(), key.len() as u32, 0),
            0
        );
        let mut iv = unhex("000102030405060708090a0b0c0d0e0f");
        let msg = b"hello aes";
        let mut out = [0u8; 32];
        let mut n = 0u32;
        assert_eq!(
            BCryptEncrypt(
                hkey,
                msg.as_ptr(),
                msg.len() as u32,
                core::ptr::null_mut(),
                iv.as_mut_ptr(),
                16,
                out.as_mut_ptr(),
                32,
                &mut n,
                BCRYPT_BLOCK_PADDING
            ),
            0
        );
        assert_eq!(n, 16);
        let mut pt = [0u8; 32];
        let mut pn = 0u32;
        let decrypt_status = BCryptDecrypt(
            hkey,
            out.as_ptr(),
            n,
            core::ptr::null_mut(),
            iv.as_mut_ptr(),
            16,
            pt.as_mut_ptr(),
            32,
            &mut pn,
            BCRYPT_BLOCK_PADDING,
        );
        assert_eq!(decrypt_status, 0, "hkey={hkey:#x} encrypt_status? n={n}");
        assert_eq!(&pt[..pn as usize], msg);
        // Query size without output.
        let mut need = 0u32;
        assert_eq!(
            BCryptEncrypt(
                hkey,
                msg.as_ptr(),
                msg.len() as u32,
                core::ptr::null_mut(),
                iv.as_mut_ptr(),
                16,
                core::ptr::null_mut(),
                0,
                &mut need,
                BCRYPT_BLOCK_PADDING
            ),
            0
        );
        assert_eq!(need, 16);
        // ECB has a known ciphertext.
        let mode = super::wide_bytes("ChainingModeECB");
        assert_eq!(
            BCryptSetProperty(
                hkey,
                super::wide_bytes("ChainingMode").as_ptr() as *const u16,
                mode.as_ptr(),
                mode.len() as u32,
                0
            ),
            0
        );
        let pt16 = unhex("00112233445566778899aabbccddeeff");
        let mut ct16 = [0u8; 16];
        let mut cn = 0u32;
        assert_eq!(
            BCryptEncrypt(
                hkey,
                pt16.as_ptr(),
                16,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                0,
                ct16.as_mut_ptr(),
                16,
                &mut cn,
                0
            ),
            0
        );
        assert_eq!(hex(&ct16), "8df4e9aac5c7573a27d8d055d6e4d64b");
        // Export/import KeyDataBlob.
        let mut blob = [0u8; 28];
        let mut blen = 0u32;
        assert_eq!(
            BCryptExportKey(
                hkey,
                0,
                super::wide_bytes("KeyDataBlob").as_ptr() as *const u16,
                blob.as_mut_ptr(),
                28,
                &mut blen,
                0
            ),
            0
        );
        assert_eq!(blen, 28);
        let mut hkey2 = 0u64;
        assert_eq!(
            BCryptImportKey(
                alg,
                0,
                super::wide_bytes("KeyDataBlob").as_ptr() as *const u16,
                &mut hkey2,
                core::ptr::null_mut(),
                0,
                blob.as_ptr(),
                blen,
                0
            ),
            0
        );
        assert_eq!(BCryptDestroyKey(hkey2), 0);
        assert_eq!(BCryptDestroyKey(hkey), 0);
        assert_eq!(BCryptCloseAlgorithmProvider(alg, 0), 0);
    }

    #[test]
    fn bcrypt_hmac_sha512_and_gcm_api() {
        let name = [b'S' as u16, b'H' as u16, b'A' as u16, b'5' as u16, b'1' as u16, b'2' as u16, 0];
        let mut alg = 0u64;
        assert_eq!(
            BCryptOpenAlgorithmProvider(&mut alg, name.as_ptr(), core::ptr::null(), BCRYPT_ALG_HANDLE_HMAC_FLAG),
            0
        );
        let key = [0x0bu8; 20];
        let data = b"Hi There";
        let mut out = [0u8; 64];
        assert_eq!(
            BCryptHash(alg, key.as_ptr(), key.len() as u32, data.as_ptr(), data.len() as u32, out.as_mut_ptr(), 64),
            0
        );
        assert_eq!(hex(&out), "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854");
        assert_eq!(BCryptCloseAlgorithmProvider(alg, 0), 0);

        // GCM with an authentication tag.
        let mut aes = 0u64;
        assert_eq!(
            BCryptOpenAlgorithmProvider(
                &mut aes,
                [b'A' as u16, b'E' as u16, b'S' as u16, 0].as_ptr(),
                core::ptr::null(),
                0
            ),
            0
        );
        let key = unhex("feffe9928665731c6d6a8f9467308308");
        let mut hkey = 0u64;
        assert_eq!(BCryptGenerateSymmetricKey(aes, &mut hkey, core::ptr::null_mut(), 0, key.as_ptr(), 16, 0), 0);
        let mode = super::wide_bytes("ChainingModeGCM");
        assert_eq!(
            BCryptSetProperty(
                hkey,
                super::wide_bytes("ChainingMode").as_ptr() as *const u16,
                mode.as_ptr(),
                mode.len() as u32,
                0
            ),
            0
        );
        let nonce = unhex("cafebabefacedbaddecaf888");
        let aad = unhex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let pt = unhex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72");
        let want_ct = unhex("42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e");
        let want_tag = unhex("e13e1434285a9426addfbfc270d27f16");
        let mut tag = [0u8; 16];
        // BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO layout (x64, 80 bytes).
        let mut info = [0u8; 80];
        info[0..4].copy_from_slice(&80u32.to_le_bytes());
        info[4..8].copy_from_slice(&1u32.to_le_bytes());
        info[8..16].copy_from_slice(&(nonce.as_ptr() as u64).to_le_bytes());
        info[16..20].copy_from_slice(&(nonce.len() as u32).to_le_bytes());
        info[24..32].copy_from_slice(&(aad.as_ptr() as u64).to_le_bytes());
        info[32..36].copy_from_slice(&(aad.len() as u32).to_le_bytes());
        info[40..48].copy_from_slice(&(tag.as_mut_ptr() as u64).to_le_bytes());
        info[48..52].copy_from_slice(&16u32.to_le_bytes());
        let mut ct = [0u8; 32];
        let mut n = 0u32;
        assert_eq!(
            BCryptEncrypt(
                hkey,
                pt.as_ptr(),
                pt.len() as u32,
                info.as_mut_ptr(),
                core::ptr::null_mut(),
                0,
                ct.as_mut_ptr(),
                32,
                &mut n,
                0
            ),
            0
        );
        assert_eq!(&ct[..n as usize], &want_ct[..]);
        assert_eq!(&tag[..], &want_tag[..]);
        let mut back = [0u8; 32];
        let mut bn = 0u32;
        assert_eq!(
            BCryptDecrypt(
                hkey,
                ct.as_ptr(),
                n,
                info.as_mut_ptr(),
                core::ptr::null_mut(),
                0,
                back.as_mut_ptr(),
                32,
                &mut bn,
                0
            ),
            0
        );
        assert_eq!(&back[..bn as usize], &pt[..]);
        tag[0] ^= 1;
        assert_ne!(
            BCryptDecrypt(
                hkey,
                ct.as_ptr(),
                n,
                info.as_mut_ptr(),
                core::ptr::null_mut(),
                0,
                back.as_mut_ptr(),
                32,
                &mut bn,
                0
            ),
            0
        );
        assert_eq!(BCryptDestroyKey(hkey), 0);
        assert_eq!(BCryptCloseAlgorithmProvider(aes, 0), 0);
    }

    #[test]
    fn pbkdf2_sha1_rfc6070() {
        let password = b"password";
        let salt = b"salt";
        let mut out = [0u8; 20];
        assert_eq!(
            BCryptDeriveKeyPBKDF2(
                0x31,
                password.as_ptr(),
                password.len() as u32,
                salt.as_ptr(),
                salt.len() as u32,
                1,
                out.as_mut_ptr(),
                out.len() as u32,
                0
            ),
            0
        );
        assert_eq!(hex(&out), "0c60c80f961f0e71f3a9b524af6012062fe037a6");
    }
}
