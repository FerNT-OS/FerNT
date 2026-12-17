//! Additional crypt32 helpers: memory allocation, public-key-info export
//! and import, certificate/store comparison and introspection helpers used
//! by certificate-consuming applications.
use super::encode;
use super::extra;
use super::*;
use crate::kernel32::fail;
use crate::teb;
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use p256::elliptic_curve::sec1::ToEncodedPoint;

const E_INVALIDARG: u32 = 0x8007_0057;
const ERROR_INVALID_DATA: u32 = 13;

unsafe fn rd32(p: u64, off: usize) -> u32 {
    // SAFETY: caller-provided structure.
    unsafe { teb::get(p, off) }
}

unsafe fn rd64(p: u64, off: usize) -> u64 {
    // SAFETY: caller-provided structure.
    unsafe { teb::get(p, off) }
}

/// Reads a CRYPT_DATA_BLOB-shaped {cbData, pbData} at `p`.
unsafe fn blob(p: u64) -> Vec<u8> {
    // SAFETY: caller-provided blob.
    unsafe {
        let n = rd32(p, 0) as usize;
        let d = rd64(p, 8);
        if n == 0 || d == 0 {
            Vec::new()
        } else {
            core::slice::from_raw_parts(d as *const u8, n).to_vec()
        }
    }
}

fn put_raw(data: &[u8], out: *mut u8, size: *mut u32) -> i32 {
    if size.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: caller's size pointer and optional output buffer.
    unsafe {
        let cap = *size as usize;
        *size = data.len() as u32;
        if out.is_null() {
            return 1;
        }
        if cap < data.len() {
            return fail(ERROR_MORE_DATA, 0);
        }
        core::ptr::copy_nonoverlapping(data.as_ptr(), out, data.len());
    }
    1
}

// ---- memory ---------------------------------------------------------------------------------

extern "win64" fn CryptMemAlloc(size: u32) -> *mut u8 {
    match kernel32::heap_alloc((size as usize).max(1), false) {
        Some(p) => p as *mut u8,
        None => fail(ERROR_NOT_ENOUGH_MEMORY, core::ptr::null_mut()),
    }
}

extern "win64" fn CryptMemRealloc(buffer: *mut u8, size: u32) -> *mut u8 {
    if buffer.is_null() {
        return CryptMemAlloc(size);
    }
    if size == 0 {
        kernel32::heap_free(buffer as u64);
        return core::ptr::null_mut();
    }
    let old = kernel32::heap_size(buffer as u64);
    let Some(newp) = kernel32::heap_alloc(size as usize, false) else {
        return fail(ERROR_NOT_ENOUGH_MEMORY, core::ptr::null_mut());
    };
    let n = old.min(size as usize);
    // SAFETY: both blocks are valid for the copied prefix.
    unsafe { core::ptr::copy_nonoverlapping(buffer, newp as *mut u8, n) };
    kernel32::heap_free(buffer as u64);
    newp as *mut u8
}

extern "win64" fn CryptMemFree(buffer: *mut u8) {
    if !buffer.is_null() {
        kernel32::heap_free(buffer as u64);
    }
}

// ---- public key info --------------------------------------------------------------------------

const NTE_NO_KEY: u32 = 0x8009_000d;
const STATUS_INVALID_HANDLE: u32 = 0xC000_0008;
const STATUS_INVALID_PARAMETER: u32 = 0xC000_000d;
const STATUS_NOT_SUPPORTED: u32 = 0xC000_00bb;

fn status_error(e: u32) -> u32 {
    match e {
        STATUS_INVALID_HANDLE => ERROR_INVALID_HANDLE,
        STATUS_INVALID_PARAMETER => ERROR_INVALID_PARAMETER,
        STATUS_NOT_SUPPORTED => ERROR_NOT_SUPPORTED,
        other => other,
    }
}

/// Relocates a Block into caller memory, or reports its required size.
fn put_located(b: Block, out: *mut u8, size: *mut u32) -> i32 {
    if size.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let need = b.bytes.len() as u32;
    // SAFETY: caller's size pointer and output buffer of *size bytes.
    unsafe {
        if out.is_null() {
            *size = need;
            return 1;
        }
        if *size < need {
            *size = need;
            return fail(ERROR_MORE_DATA, 0);
        }
        *size = need;
        let bytes = b.finish(out as u64);
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len());
    }
    1
}

/// Encodes a key's public half as a caller-buffer CERT_PUBLIC_KEY_INFO.
fn export_pubkey_info(h_ncrypt: u64, encoding: u32, oid_override: *const u8, p_info: *mut u8, pcb: *mut u32) -> i32 {
    if encoding & X509_ASN_ENCODING == 0 {
        return fail(ERROR_FILE_NOT_FOUND, 0);
    }
    if pcb.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let facts = match crate::ncrypt::facts(h_ncrypt) {
        Ok(f) => f,
        Err(e) => return fail(status_error(e), 0),
    };
    let crate::ncrypt::Facts { alg_oid, alg_params, public, .. } = facts;
    if !oid_override.is_null() {
        // SAFETY: NULL or a NUL-terminated OID string.
        let want = unsafe { crate::path::ansi_to_string(oid_override) }.unwrap_or_default();
        if want != alg_oid {
            return fail(ERROR_NOT_SUPPORTED, 0);
        }
    }
    let a = Alg { oid: String::from(alg_oid), params: alg_params };
    let mut b = Block::new(48);
    b.alg(0, &a);
    b.blob(24, &public);
    b.put32(40, 0);
    put_located(b, p_info, pcb)
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn CryptExportPublicKeyInfoEx(
    prov: u64,
    key_spec: u32,
    encoding: u32,
    oid: *const u8,
    _flags: u32,
    _aux: u64,
    info: *mut u8,
    size: *mut u32,
) -> i32 {
    if prov == 0 {
        return fail(NTE_NO_KEY, 0);
    }
    // CNG key handles are passed with CERT_NCRYPT_KEY_SPEC (or are simply
    // recognizable as NCrypt keys).
    let h = if crate::ncrypt::is_key(prov) {
        prov
    } else {
        let _ = key_spec;
        return fail(NTE_NO_KEY, 0);
    };
    export_pubkey_info(h, encoding, oid, info, size)
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn CryptExportPublicKeyInfo(
    prov: u64,
    key_spec: u32,
    encoding: u32,
    info: *mut u8,
    size: *mut u32,
) -> i32 {
    CryptExportPublicKeyInfoEx(prov, key_spec, encoding, core::ptr::null(), 0, 0, info, size)
}

extern "win64" fn CryptExportPublicKeyInfoFromBCryptKeyHandle(
    key: u64,
    encoding: u32,
    oid: *const u8,
    _flags: u32,
    _aux: u64,
    info: *mut u8,
    size: *mut u32,
) -> i32 {
    let Some(h) = crate::bcrypt::keypair_ncrypt_handle(key) else {
        return fail(ERROR_INVALID_HANDLE, 0);
    };
    export_pubkey_info(h, encoding, oid, info, size)
}

/// Big-endian bytes of a DER INTEGER's magnitude.
fn int_bytes(t: Tlv<'_>) -> Result<Vec<u8>, u32> {
    let body = expect(t, INT)?.body;
    let skip = body.iter().take_while(|&&b| b == 0).count();
    let out = &body[skip.min(body.len().saturating_sub(1))..];
    Ok(out.to_vec())
}

fn rsa_public_blob(bits: &[u8]) -> Result<Vec<u8>, u32> {
    let (seq, _) = tlv(bits)?;
    let f = items(expect(seq, SEQ)?.body)?;
    if f.len() < 2 {
        return Err(ASN1);
    }
    let n = int_bytes(f[0])?;
    let e = int_bytes(f[1])?;
    if n.is_empty() || e.is_empty() {
        return Err(ASN1);
    }
    let n_bits = ((n.len() - 1) * 8 + (8 - n[0].leading_zeros() as usize)) as u32;
    let mut b = Vec::with_capacity(24 + e.len() + n.len());
    for v in [0x3141_5352u32, n_bits, e.len() as u32, n.len() as u32, 0, 0] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    b.extend_from_slice(&e);
    b.extend_from_slice(&n);
    Ok(b)
}

fn ec_public_blob(curve_oid: &str, bits: &[u8]) -> Result<Vec<u8>, u32> {
    let (size, magic) = match curve_oid {
        "1.2.840.10045.3.1.7" => (32u32, 0x3153_4345u32), // P-256 / ECDSA_P256
        "1.3.132.0.34" => (48, 0x3353_4345),              // P-384 / ECDSA_P384
        _ => return Err(ERROR_NOT_SUPPORTED),
    };
    let xy: Vec<u8> = if size == 32 {
        let pk = p256::PublicKey::from_sec1_bytes(bits).map_err(|_| ERROR_INVALID_DATA)?;
        let enc = pk.to_encoded_point(false);
        enc.as_bytes().get(1..).ok_or(ERROR_INVALID_DATA)?.to_vec()
    } else {
        let pk = p384::PublicKey::from_sec1_bytes(bits).map_err(|_| ERROR_INVALID_DATA)?;
        let enc = pk.to_encoded_point(false);
        enc.as_bytes().get(1..).ok_or(ERROR_INVALID_DATA)?.to_vec()
    };
    let mut b = Vec::with_capacity(8 + xy.len());
    b.extend_from_slice(&magic.to_le_bytes());
    b.extend_from_slice(&size.to_le_bytes());
    b.extend_from_slice(&xy);
    Ok(b)
}

/// CryptImportPublicKeyInfoEx2: creates a CNG public-key handle from a
/// CERT_PUBLIC_KEY_INFO (RSA or ECDSA P-256/P-384).
extern "win64" fn CryptImportPublicKeyInfoEx2(
    encoding: u32,
    info: *const u8,
    flags: u32,
    _aux: u64,
    out: *mut u64,
) -> i32 {
    if out.is_null() || info.is_null() || flags != 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    if encoding & X509_ASN_ENCODING == 0 {
        return fail(ERROR_FILE_NOT_FOUND, 0);
    }
    let p = info as u64;
    // CERT_PUBLIC_KEY_INFO: pszObjId at 0, Parameters blob at 8, PublicKey
    // bit blob at 24.
    // SAFETY: caller's CERT_PUBLIC_KEY_INFO.
    let oid = unsafe { c_string(rd64(p, 0)) };
    // SAFETY: caller's structure.
    let params = unsafe { blob(p + 8) };
    // SAFETY: caller's structure.
    let key = unsafe {
        let n = rd32(p, 24) as usize;
        let d = rd64(p, 32);
        if n == 0 || d == 0 {
            return fail(ERROR_INVALID_PARAMETER, 0);
        }
        core::slice::from_raw_parts(d as *const u8, n).to_vec()
    };
    let (kind, blob_data) = match oid.as_str() {
        "1.2.840.113549.1.1.1" => (
            "RSAPUBLICBLOB",
            match rsa_public_blob(&key) {
                Ok(b) => b,
                Err(e) => return fail(e, 0),
            },
        ),
        "1.2.840.10045.2.1" => {
            let (t, _) = match tlv(&params) {
                Ok(v) => v,
                Err(e) => return fail(e, 0),
            };
            let curve = match expect(t, OID) {
                Ok(v) => oid_string(v.body),
                Err(e) => return fail(e, 0),
            };
            (
                "ECCPUBLICBLOB",
                match ec_public_blob(&curve, &key) {
                    Ok(b) => b,
                    Err(e) => return fail(e, 0),
                },
            )
        }
        _ => return fail(ERROR_NOT_SUPPORTED, 0),
    };
    match crate::bcrypt::import_key_pair_handle(kind, &blob_data) {
        Ok(h) => {
            // SAFETY: caller's out pointer.
            unsafe { *out = h };
            1
        }
        Err(e) => fail(status_error(e), 0),
    }
}

// ---- public key length ------------------------------------------------------------------------

fn der_int_bits(t: Tlv<'_>) -> Result<u32, u32> {
    let body = expect(t, INT)?.body;
    let skip = body.iter().take_while(|&&b| b == 0).count();
    let s = &body[skip..];
    if s.is_empty() {
        return Ok(0);
    }
    Ok(((s.len() - 1) * 8 + (8 - s[0].leading_zeros() as usize)) as u32)
}

extern "win64" fn CertGetPublicKeyLength(_encoding: u32, info: *const u8) -> u32 {
    if info.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let p = info as u64;
    // SAFETY: caller's CERT_PUBLIC_KEY_INFO.
    let oid = unsafe { c_string(rd64(p, 0)) };
    // SAFETY: caller's structure.
    let params = unsafe { blob(p + 8) };
    // SAFETY: caller's structure.
    let key = unsafe {
        let n = rd32(p, 24) as usize;
        let d = rd64(p, 32);
        if n == 0 || d == 0 {
            Vec::new()
        } else {
            core::slice::from_raw_parts(d as *const u8, n).to_vec()
        }
    };
    match oid.as_str() {
        "1.2.840.113549.1.1.1" => {
            let (seq, _) = match tlv(&key) {
                Ok(v) => v,
                Err(e) => return fail(e, 0),
            };
            let seq = match expect(seq, SEQ) {
                Ok(v) => v,
                Err(e) => return fail(e, 0),
            };
            let f = match items(seq.body) {
                Ok(v) => v,
                Err(e) => return fail(e, 0),
            };
            if f.is_empty() {
                return fail(ERROR_INVALID_DATA, 0);
            }
            match der_int_bits(f[0]) {
                Ok(bits) => bits,
                Err(e) => fail(e, 0),
            }
        }
        "1.2.840.10045.2.1" => {
            let (t, _) = match tlv(&params) {
                Ok(v) => v,
                Err(e) => return fail(e, 0),
            };
            let curve = match expect(t, OID) {
                Ok(v) => oid_string(v.body),
                Err(e) => return fail(e, 0),
            };
            match curve.as_str() {
                "1.2.840.10045.3.1.7" | "1.3.132.0.10" => 256, // P-256, secp256k1
                "1.3.132.0.34" => 384,                         // P-384
                "1.3.132.0.35" => 521,                         // P-521
                "1.3.132.0.33" => 224,                         // P-224
                "1.2.840.10045.3.1.1" => 192,                  // P-192
                _ => return fail(ERROR_NOT_SUPPORTED, 0),
            }
        }
        "1.2.840.10040.4.1" => {
            // DSA parameters: SEQUENCE { p, q, g }.
            let (seq, _) = match tlv(&params) {
                Ok(v) => v,
                Err(e) => return fail(e, 0),
            };
            let seq = match expect(seq, SEQ) {
                Ok(v) => v,
                Err(e) => return fail(e, 0),
            };
            let f = match items(seq.body) {
                Ok(v) => v,
                Err(e) => return fail(e, 0),
            };
            match f.first().map(|t| der_int_bits(*t)) {
                Some(Ok(bits)) => bits,
                Some(Err(e)) => fail(e, 0),
                None => fail(ERROR_INVALID_DATA, 0),
            }
        }
        _ => fail(ERROR_NOT_SUPPORTED, 0),
    }
}

// ---- comparisons ------------------------------------------------------------------------------

/// Normalizes a little-endian two's-complement integer blob.
fn norm_le(mut b: &[u8]) -> &[u8] {
    while b.len() > 1 {
        let n = b.len();
        let last = b[n - 1];
        let prev = b[n - 2];
        if (last == 0 && prev & 0x80 == 0) || (last == 0xff && prev & 0x80 != 0) {
            b = &b[..n - 1];
        } else {
            break;
        }
    }
    b
}

extern "win64" fn CertCompareIntegerBlob(a: *const u8, b: *const u8) -> i32 {
    if a.is_null() || b.is_null() {
        return fail(E_INVALIDARG, 0);
    }
    // SAFETY: caller's CRYPT_INTEGER_BLOB values.
    let (x, y) = unsafe { (blob(a as u64), blob(b as u64)) };
    (norm_le(&x) == norm_le(&y)) as i32
}

extern "win64" fn CertCompareCertificate(_encoding: u32, cert1: *const u8, cert2: *const u8) -> i32 {
    if cert1.is_null() || cert2.is_null() {
        return fail(E_INVALIDARG, 0);
    }
    // SAFETY: caller's CERT_INFO structures: SerialNumber at 8, Issuer at 48.
    unsafe {
        let (s1, s2) = (blob(cert1 as u64 + 8), blob(cert2 as u64 + 8));
        let (i1, i2) = (blob(cert1 as u64 + 48), blob(cert2 as u64 + 48));
        (norm_le(&s1) == norm_le(&s2) && i1 == i2) as i32
    }
}

extern "win64" fn CertComparePublicKeyInfo(_encoding: u32, a: *const u8, b: *const u8) -> i32 {
    if a.is_null() || b.is_null() {
        return fail(E_INVALIDARG, 0);
    }
    let (x, y) = (a as u64, b as u64);
    // SAFETY: caller's CERT_PUBLIC_KEY_INFO structures.
    unsafe {
        let same_oid = c_string(rd64(x, 0)) == c_string(rd64(y, 0));
        let same_params = blob(x + 8) == blob(y + 8);
        let same_key = blob(x + 24) == blob(y + 24) && rd32(x, 40) == rd32(y, 40);
        (same_oid && same_params && same_key) as i32
    }
}

// ---- certificate extension and name helpers ---------------------------------------------------

extern "win64" fn CertFindExtension(oid: *const u8, count: u32, extensions: *const u8) -> *const u8 {
    if oid.is_null() || count == 0 || extensions.is_null() {
        return fail(ERROR_INVALID_PARAMETER, core::ptr::null());
    }
    // SAFETY: caller's NUL-terminated OID string.
    let want = unsafe { crate::path::ansi_to_string(oid) }.unwrap_or_default();
    let base = extensions as u64;
    for i in 0..count as u64 {
        let ext = base + 32 * i;
        // SAFETY: CERT_EXTENSION array of count entries.
        let eoid = unsafe { c_string(rd64(ext, 0)) };
        if eoid == want {
            return ext as *const u8;
        }
    }
    core::ptr::null()
}

extern "win64" fn CertFindRDNAttr(oid: *const u8, name: *const u8) -> *const u8 {
    if oid.is_null() || name.is_null() {
        return fail(ERROR_INVALID_PARAMETER, core::ptr::null());
    }
    // SAFETY: caller's NUL-terminated OID string.
    let want = unsafe { crate::path::ansi_to_string(oid) }.unwrap_or_default();
    let p = name as u64;
    // CERT_NAME_INFO { cRDN at 0, rgRDN at 8 }; CERT_RDN { cRDNAttr, rgRDNAttr }
    // size 16; CERT_RDN_ATTR size 32 with pszObjId at 0.
    // SAFETY: caller's CERT_NAME_INFO.
    let (crdn, rdn_base) = unsafe { (rd32(p, 0), rd64(p, 8)) };
    if crdn == 0 || rdn_base == 0 {
        return core::ptr::null();
    }
    for r in 0..crdn as u64 {
        let rdn = rdn_base + 16 * r;
        // SAFETY: RDN array.
        let (n, attrs) = unsafe { (rd32(rdn, 0), rd64(rdn, 8)) };
        if n == 0 || attrs == 0 {
            continue;
        }
        for a in 0..n as u64 {
            let at = attrs + 32 * a;
            // SAFETY: RDN attribute array.
            if unsafe { c_string(rd64(at, 0)) } == want {
                return at as *const u8;
            }
        }
    }
    core::ptr::null()
}

fn rdn_value_text(kind: u32, bytes: &[u8]) -> String {
    match kind {
        0 | 1 => {
            if kind == 1 {
                if let Ok((t, _)) = tlv(bytes) {
                    return directory_string(t);
                }
            }
            String::from_utf8_lossy(bytes).into_owned()
        }
        11 => {
            let units: Vec<u32> = bytes.as_chunks::<4>().0.iter().map(|c| u32::from_be_bytes(*c)).collect();
            units.into_iter().filter_map(char::from_u32).collect()
        }
        12 => {
            let units: Vec<u16> = bytes.as_chunks::<2>().0.iter().map(|c| u16::from_be_bytes(*c)).collect();
            String::from_utf16_lossy(&units)
        }
        13 => String::from_utf8_lossy(bytes).into_owned(),
        _ => bytes.iter().map(|&b| char::from(b)).collect(),
    }
}

extern "win64" fn CertRDNValueToStrA(kind: u32, value: *const u8, out: *mut u8, size: u32) -> u32 {
    if value.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: caller's CERT_RDN_VALUE_BLOB.
    let bytes = unsafe { blob(value as u64) };
    let text = rdn_value_text(kind, &bytes);
    let data = text.as_bytes();
    if out.is_null() || size == 0 {
        return data.len() as u32 + 1;
    }
    let n = data.len().min(size as usize - 1);
    // SAFETY: caller's buffer of size bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(data.as_ptr(), out, n);
        *out.add(n) = 0;
    }
    data.len() as u32 + 1
}

extern "win64" fn CertRDNValueToStrW(kind: u32, value: *const u8, out: *mut u16, size: u32) -> u32 {
    if value.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: caller's CERT_RDN_VALUE_BLOB.
    let bytes = unsafe { blob(value as u64) };
    let text = rdn_value_text(kind, &bytes);
    let units: Vec<u16> = text.encode_utf16().collect();
    if out.is_null() || size == 0 {
        return units.len() as u32 + 1;
    }
    let n = units.len().min(size as usize - 1);
    // SAFETY: caller's buffer of size UTF-16 characters.
    unsafe {
        core::ptr::copy_nonoverlapping(units.as_ptr(), out, n);
        *out.add(n) = 0;
    }
    units.len() as u32 + 1
}

// ---- algorithm OID lookup ----------------------------------------------------------------------

const OID_MD2: &[u8] = b"1.2.840.113549.2.2\0";
const OID_MD4: &[u8] = b"1.2.840.113549.2.4\0";
const OID_MD5: &[u8] = b"1.2.840.113549.2.5\0";
const OID_SHA1: &[u8] = b"1.3.14.3.2.26\0";
const OID_SHA256: &[u8] = b"2.16.840.1.101.3.4.2.1\0";
const OID_SHA384: &[u8] = b"2.16.840.1.101.3.4.2.2\0";
const OID_SHA512: &[u8] = b"2.16.840.1.101.3.4.2.3\0";
const OID_RSA: &[u8] = b"1.2.840.113549.1.1.1\0";
const OID_DSA: &[u8] = b"1.2.840.10040.4.1\0";
const OID_EC: &[u8] = b"1.2.840.10045.2.1\0";
const OID_DES: &[u8] = b"1.3.14.3.2.7\0";
const OID_3DES: &[u8] = b"1.2.840.113549.3.7\0";
const OID_RC2: &[u8] = b"1.2.840.113549.3.2\0";
const OID_RC4: &[u8] = b"1.2.840.113549.3.4\0";
const OID_AES128: &[u8] = b"2.16.840.1.101.3.4.1.2\0";
const OID_AES192: &[u8] = b"2.16.840.1.101.3.4.1.22\0";
const OID_AES256: &[u8] = b"2.16.840.1.101.3.4.1.42\0";

extern "win64" fn CertAlgIdToOID(alg_id: u32) -> *const u8 {
    let p: &'static [u8] = match alg_id {
        0x8001 => OID_MD2,
        0x8002 => OID_MD4,
        0x8003 => OID_MD5,
        0x8004 => OID_SHA1,
        0x800c => OID_SHA256,
        0x800d => OID_SHA384,
        0x800e => OID_SHA512,
        0x2400 | 0xa400 => OID_RSA,
        0x2200 => OID_DSA,
        0x2203 | 0x2204 => OID_EC,
        0x6601 => OID_DES,
        0x6602 => OID_RC2,
        0x6603 => OID_3DES,
        0x6801 => OID_RC4,
        0x660e => OID_AES128,
        0x660f => OID_AES192,
        0x6610 => OID_AES256,
        _ => return fail(ERROR_NOT_FOUND, core::ptr::null()),
    };
    p.as_ptr()
}

// ---- stores, properties and serialization -----------------------------------------------------

extern "win64" fn CertDuplicateStore(store: u64, flags: u32) -> u64 {
    if flags != 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let s = match HANDLES.lock().unwrap().stores.get(&store) {
        Some(s) => s.clone(),
        None => return fail(ERROR_INVALID_HANDLE, 0),
    };
    let mut h = HANDLES.lock().unwrap();
    let id = new_handle(&mut h);
    h.stores.insert(id, s);
    id
}

extern "win64" fn CertGetStoreProperty(store: u64, prop_id: u32, out: *mut u8, size: *mut u32) -> i32 {
    let s = match HANDLES.lock().unwrap().stores.get(&store) {
        Some(s) => s.clone(),
        None => return fail(ERROR_INVALID_HANDLE, 0),
    };
    let value = s.props.lock().unwrap().get(&prop_id).cloned();
    match value {
        Some(v) => put_raw(&v, out, size),
        None => fail(CRYPT_E_NOT_FOUND, 0),
    }
}

extern "win64" fn CertSetStoreProperty(store: u64, prop_id: u32, _flags: u32, data: u64) -> i32 {
    let s = match HANDLES.lock().unwrap().stores.get(&store) {
        Some(s) => s.clone(),
        None => return fail(ERROR_INVALID_HANDLE, 0),
    };
    if data == 0 {
        s.props.lock().unwrap().remove(&prop_id);
        return 1;
    }
    // SAFETY: caller's CRYPT_DATA_BLOB-shaped property value.
    let v = unsafe { blob(data) };
    s.props.lock().unwrap().insert(prop_id, v);
    1
}

const CERT_SHA1_HASH_PROP_ID: u32 = 3;
const CERT_MD5_HASH_PROP_ID: u32 = 4;
const CERT_KEY_IDENTIFIER_PROP_ID: u32 = 20;
const CERT_SHA256_HASH_PROP_ID: u32 = 107;

extern "win64" fn CertEnumCertificateContextProperties(ctx: u64, prev: u32) -> u32 {
    let Some(der) = context_der(ctx) else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    let mut ids = BTreeSet::new();
    if let Some(v) = encode::prop_ids(ctx) {
        ids.extend(v);
    }
    for id in [CERT_SHA1_HASH_PROP_ID, CERT_MD5_HASH_PROP_ID, CERT_KEY_IDENTIFIER_PROP_ID, CERT_SHA256_HASH_PROP_ID] {
        if encode::computed_prop(&der, id).is_some() {
            ids.insert(id);
        }
    }
    match ids.into_iter().find(|&id| id > prev) {
        Some(id) => id,
        None => fail(CRYPT_E_NOT_FOUND, 0),
    }
}

extern "win64" fn CertGetIssuerCertificateFromStore(store: u64, subject: u64, prev: u64, _flags: u32) -> u64 {
    let Some(subject_der) = context_der(subject) else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    let Ok(subject_cert) = parse_cert(&subject_der) else {
        return fail(ASN1, 0);
    };
    let s = match HANDLES.lock().unwrap().stores.get(&store) {
        Some(s) => s.clone(),
        None => return fail(ERROR_INVALID_HANDLE, 0),
    };
    let start = if prev == 0 {
        0
    } else {
        let h = HANDLES.lock().unwrap();
        let i = h.contexts.get(&prev).filter(|c| c.store == store).map(|c| c.index + 1);
        drop(h);
        CertFreeCertificateContext(prev);
        match i {
            Some(i) => i,
            None => return fail(ERROR_INVALID_PARAMETER, 0),
        }
    };
    let certs = all_certs(&s);
    for (i, der) in certs.iter().enumerate().skip(start) {
        let Ok(c) = parse_cert(der) else { continue };
        if c.subject == subject_cert.issuer {
            return make_context(store, i, der).unwrap_or_else(|e| fail(e, 0));
        }
    }
    fail(CRYPT_E_NOT_FOUND, 0)
}

extern "win64" fn CertSerializeCertificateStoreElement(ctx: u64, flags: u32, out: *mut u8, size: *mut u32) -> i32 {
    if flags != 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let Some(der) = context_der(ctx) else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    put_raw(&der, out, size)
}

const CERT_STORE_ADD_REPLACE_EXISTING: u32 = 3;

fn add_encoded_to_system(name: Option<String>, data: *const u8, len: u32) -> i32 {
    let Some(name) = name else { return fail(ERROR_INVALID_PARAMETER, 0) };
    if data.is_null() || len == 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let store = extra::open_system(&name, 0);
    if store == 0 {
        return 0;
    }
    let r = extra::CertAddEncodedCertificateToStore(
        store,
        ENCODING,
        data,
        len,
        CERT_STORE_ADD_REPLACE_EXISTING,
        core::ptr::null_mut(),
    );
    CertCloseStore(store, 0);
    r
}

extern "win64" fn CertAddEncodedCertificateToSystemStoreW(name: *const u16, data: *const u8, len: u32) -> i32 {
    // SAFETY: NULL or NUL-terminated store name.
    let n = unsafe { crate::path::wide_to_string(name) };
    add_encoded_to_system(n, data, len)
}

extern "win64" fn CertAddEncodedCertificateToSystemStoreA(name: *const u8, data: *const u8, len: u32) -> i32 {
    // SAFETY: NULL or NUL-terminated store name.
    let n = unsafe { crate::path::ansi_to_string(name) };
    add_encoded_to_system(n, data, len)
}

pub(super) fn exports() -> Vec<(&'static str, u64)> {
    export_table![
        CryptMemAlloc,
        CryptMemRealloc,
        CryptMemFree,
        CryptExportPublicKeyInfo,
        CryptExportPublicKeyInfoEx,
        CryptExportPublicKeyInfoFromBCryptKeyHandle,
        CryptImportPublicKeyInfoEx2,
        CertGetPublicKeyLength,
        CertCompareIntegerBlob,
        CertCompareCertificate,
        CertComparePublicKeyInfo,
        CertFindExtension,
        CertFindRDNAttr,
        CertRDNValueToStrA,
        CertRDNValueToStrW,
        CertAlgIdToOID,
        CertDuplicateStore,
        CertGetStoreProperty,
        CertSetStoreProperty,
        CertEnumCertificateContextProperties,
        CertGetIssuerCertificateFromStore,
        CertSerializeCertificateStoreElement,
        CertAddEncodedCertificateToSystemStoreA,
        CertAddEncodedCertificateToSystemStoreW,
    ]
}
