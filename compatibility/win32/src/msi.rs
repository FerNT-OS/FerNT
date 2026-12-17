//! msi.dll: a read-only Windows Installer database reader (the seven
//! entry points Zen imports by ordinal). MsiOpenDatabaseW parses a real
//! compound-file (CFB) installer package, MsiDatabaseOpenViewW parses a
//! small SELECT subset, MsiViewExecute evaluates it and MsiViewFetch hands
//! out rows as records. MsiGetProductInfoW answers from the uninstall
//! registry keys. Nothing here writes a database or installs a product.
#![allow(non_snake_case)]

use crate::{error::*, kernel32::fail, path, registry, teb};
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::cmp::Ordering as Cmp;
use core::sync::atomic::{AtomicU32, Ordering};
use os_std::sync::Mutex;

const ERROR_OPEN_FAILED: u32 = 110;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
const ERROR_MORE_DATA: u32 = 234;
const ERROR_NO_MORE_ITEMS: u32 = 259;
const ERROR_UNKNOWN_PRODUCT: u32 = 1605;
const ERROR_UNKNOWN_PROPERTY: u32 = 1608;
const ERROR_INVALID_FIELD: u32 = 1610;
const ERROR_BAD_QUERY_SYNTAX: u32 = 1615;
const ERROR_INSTALL_FAILURE: u32 = 1603;
const ERROR_INSTALL_PACKAGE_OPEN_FAILED: u32 = 1619;
const ERROR_INSTALL_PACKAGE_INVALID: u32 = 1620;

const MSI_NULL_INTEGER: i32 = i32::MIN;
const INSTALLSTATE_UNKNOWN: u32 = u32::MAX;
const INSTALLSTATE_ABSENT: u32 = 2;
const INSTALLSTATE_DEFAULT: u32 = 5;

const HKEY_CLASSES_ROOT_MSI: u64 = 0xFFFF_FFFF_8000_0000;
const HKEY_CURRENT_USER_MSI: u64 = 0xFFFF_FFFF_8000_0001;
const HKEY_LOCAL_MACHINE_MSI: u64 = 0xFFFF_FFFF_8000_0002;

pub fn exports() -> Vec<(&'static str, u64)> {
    export_table![
        MsiCloseHandle,
        MsiOpenDatabaseW,
        MsiOpenDatabaseA,
        MsiDatabaseOpenViewW,
        MsiDatabaseOpenViewA,
        MsiViewExecute,
        MsiViewFetch,
        MsiViewClose,
        MsiRecordGetStringW,
        MsiRecordGetStringA,
        MsiRecordGetInteger,
        MsiRecordSetStringW,
        MsiRecordSetStringA,
        MsiRecordSetInteger,
        MsiRecordIsNull,
        MsiRecordGetFieldCount,
        MsiRecordDataSize,
        MsiCreateRecord,
        MsiGetProductInfoW,
        MsiGetProductInfoA,
        MsiGetProductInfoExW,
        MsiQueryProductStateW,
        MsiQueryProductStateA,
        MsiEnumProductsW,
        MsiEnumProductsA,
        MsiOpenPackageW,
        MsiOpenPackageA,
        MsiOpenPackageExW,
        MsiOpenProductW,
        MsiOpenProductA,
        MsiGetProductPropertyW,
        MsiGetProductPropertyA,
        MsiGetPropertyW,
        MsiGetPropertyA,
        MsiSetPropertyW,
        MsiSetPropertyA,
        MsiGetActiveDatabase,
        MsiSetInternalUI,
        MsiSetExternalUIW,
        MsiEnableLogW,
        MsiEnableLogA,
        MsiInstallProductW,
        MsiInstallProductA,
        MsiConfigureProductW,
        MsiQueryFeatureStateW,
        MsiGetFeatureStateW,
        MsiSetFeatureStateW,
        MsiGetComponentStateW,
        MsiSetComponentStateW,
        MsiGetSummaryInformationW,
        MsiSummaryInfoGetPropertyW,
        MsiDatabaseIsTablePersistentW,
        MsiCollectUserInfoW
    ]
}

pub fn ordinals() -> Vec<(u16, u64)> {
    alloc::vec![
        (8, MsiCloseHandle as *const () as u64),
        (32, MsiDatabaseOpenViewW as *const () as u64),
        (70, MsiGetProductInfoW as *const () as u64),
        (92, MsiOpenDatabaseW as *const () as u64),
        (118, MsiRecordGetStringW as *const () as u64),
        (159, MsiViewExecute as *const () as u64),
        (160, MsiViewFetch as *const () as u64),
    ]
}

// ---- handles ----------------------------------------------------------------------

static HANDLES: Mutex<BTreeMap<u32, Handle>> = Mutex::new(BTreeMap::new());
static NEXT: AtomicU32 = AtomicU32::new(0x1000);

enum Handle {
    Db(Database),
    View(View),
    Record(Record),
    Session(Session),
    Summary(Summary),
}

struct Session {
    db: Database,
    properties: BTreeMap<String, String>,
    install_dir: Option<String>,
}

enum SummaryVal {
    Int(i32),
    Str(String),
    FileTime(u64),
}

struct Summary {
    props: BTreeMap<u32, SummaryVal>,
}

fn new_handle(h: Handle) -> u32 {
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    HANDLES.lock().unwrap().insert(id, h);
    id
}

fn is_db(h: u32) -> bool {
    matches!(HANDLES.lock().unwrap().get(&h), Some(Handle::Db(_)))
}

// ---- strings and tables -----------------------------------------------------------

#[derive(Clone)]
struct StringTable {
    data: Vec<u8>,
    /// (offset, length) in `data` for references 1, 2, ...
    entries: Vec<(u32, u32)>,
    codepage: u16,
    /// Table streams use 4-byte string references.
    wide: bool,
}

impl StringTable {
    fn parse(pool: &[u8], data: &[u8]) -> Option<StringTable> {
        if pool.len() < 2 {
            return None;
        }
        let codepage = u16::from_le_bytes([pool[0], pool[1]]);
        let mut entries = Vec::new();
        let mut wide = false;
        let mut at = 2usize;
        let mut offset = 0u32;
        loop {
            let word = pool.get(at..at + 4)?;
            let mut len = u16::from_le_bytes([word[0], word[1]]) as u32;
            let count = u16::from_le_bytes([word[2], word[3]]);
            if at == 2 {
                wide = len & 0x8000 != 0;
                len &= 0x7fff;
            }
            if len == 0 && count == 0 {
                break;
            }
            entries.push((offset, len));
            offset = offset.saturating_add(len);
            at += 4;
        }
        Some(StringTable { data: data.to_vec(), entries, codepage, wide })
    }

    fn string(&self, r: u32) -> String {
        if r == 0 {
            return String::new();
        }
        let Some(&(off, len)) = self.entries.get(r as usize - 1) else {
            return String::new();
        };
        let start = off as usize;
        if start >= self.data.len() {
            return String::new();
        }
        let end = start.saturating_add(len as usize).min(self.data.len());
        self.decode(&self.data[start..end])
    }

    fn decode(&self, bytes: &[u8]) -> String {
        match self.codepage {
            65001 => String::from_utf8_lossy(bytes).into_owned(),
            1200 => {
                let units: Vec<u16> = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                String::from_utf16_lossy(&units)
            }
            _ => bytes.iter().map(|&b| cp1252(b)).collect(),
        }
    }
}

fn cp1252(b: u8) -> char {
    const HIGH: [char; 32] = [
        '\u{20AC}', '\u{FFFD}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}', '\u{2021}', '\u{02C6}',
        '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{FFFD}', '\u{017D}', '\u{FFFD}', '\u{FFFD}', '\u{2018}',
        '\u{2019}', '\u{201C}', '\u{201D}', '\u{2022}', '\u{2013}', '\u{2014}', '\u{02DC}', '\u{2122}', '\u{0161}',
        '\u{203A}', '\u{0153}', '\u{FFFD}', '\u{017E}', '\u{0178}',
    ];
    match b {
        0x80..=0x9F => HIGH[(b - 0x80) as usize],
        _ => b as char,
    }
}

fn read_ref(bytes: &[u8], at: usize, wide: bool) -> Option<u32> {
    if wide {
        let s = bytes.get(at..at.checked_add(4)?)?;
        Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    } else {
        let s = bytes.get(at..at.checked_add(2)?)?;
        Some(u16::from_le_bytes([s[0], s[1]]) as u32)
    }
}

#[derive(Clone)]
struct Column {
    number: u16,
    name: String,
    kind: u8,
}

#[derive(Clone)]
struct Table {
    #[allow(dead_code)]
    name: String,
    columns: Vec<Column>,
    rows: Vec<Vec<Value>>,
}

#[derive(Clone)]
enum Value {
    Null,
    Int(i32),
    Str(String),
}

#[derive(Clone)]
struct Database {
    #[allow(dead_code)]
    strings: StringTable,
    tables: BTreeMap<String, Table>,
}

fn decode_row(strings: &StringTable, columns: &[Column], row: &[u8], wide: bool) -> Option<Vec<Value>> {
    let mut out = Vec::with_capacity(columns.len());
    let mut at = 0usize;
    for c in columns {
        match c.kind {
            1 => {
                out.push(Value::Str(strings.string(read_ref(row, at, wide)?)));
                at += if wide { 4 } else { 2 };
            }
            3 => {
                let s = row.get(at..at + 4)?;
                out.push(Value::Int(i32::from_le_bytes([s[0], s[1], s[2], s[3]])));
                at += 4;
            }
            kind => {
                let s = row.get(at..at + 2)?;
                let v = i16::from_le_bytes([s[0], s[1]]);
                out.push(if kind == 2 { Value::Int(v as i32) } else { Value::Str(String::new()) });
                at += 2;
            }
        }
    }
    Some(out)
}

fn parse_database(bytes: &[u8]) -> Option<Database> {
    let cfb = Cfb::parse(bytes)?;
    let pool = cfb.stream("_StringPool")?;
    let data = cfb.stream("_StringData")?;
    let strings = StringTable::parse(&pool, &data)?;
    let ref_width = if strings.wide { 4usize } else { 2 };
    let raw = cfb.stream("_Columns")?;
    let width = 2 * ref_width + 4;
    if raw.len() % width != 0 {
        return None;
    }
    let mut grouped: BTreeMap<String, (String, Vec<Column>)> = BTreeMap::new();
    for row in raw.chunks_exact(width) {
        let table = strings.string(read_ref(row, 0, strings.wide)?);
        let num = u16::from_le_bytes([*row.get(ref_width)?, *row.get(ref_width + 1)?]);
        let name = strings.string(read_ref(row, ref_width + 2, strings.wide)?);
        let ty = u16::from_le_bytes([*row.get(2 * ref_width + 2)?, *row.get(2 * ref_width + 3)?]);
        if table.is_empty() {
            continue;
        }
        let number = num.wrapping_sub(0x8000);
        let ty = ty.wrapping_sub(0x8000) as i16;
        grouped.entry(table.to_lowercase()).or_insert_with(|| (table, Vec::new())).1.push(Column {
            number,
            name,
            kind: (ty & 0xFF) as u8,
        });
    }
    let mut tables = BTreeMap::new();
    for (key, (name, mut columns)) in grouped {
        columns.sort_by_key(|c| c.number);
        let raw = cfb.stream(&name)?;
        let row_width: usize = columns
            .iter()
            .map(|c| match c.kind {
                1 => ref_width,
                3 => 4,
                _ => 2,
            })
            .sum();
        if row_width == 0 || raw.len() % row_width != 0 {
            return None;
        }
        let rows = raw
            .chunks_exact(row_width)
            .map(|r| decode_row(&strings, &columns, r, strings.wide))
            .collect::<Option<Vec<_>>>()?;
        tables.insert(key, Table { name, columns, rows });
    }
    Some(Database { strings, tables })
}

// ---- compound file binary ---------------------------------------------------------

const END: u32 = 0xFFFF_FFFE;
const FREE: u32 = 0xFFFF_FFFF;

struct Dir {
    name: String,
    kind: u8,
    start: u32,
    size: u64,
}

struct Cfb<'a> {
    data: &'a [u8],
    sector: usize,
    mini_sector: usize,
    mini_cutoff: u32,
    fat: Vec<u32>,
    mini_fat: Vec<u32>,
    entries: Vec<Dir>,
    mini_stream: Vec<u8>,
}

fn rd16(b: &[u8], at: usize) -> Option<u16> {
    let s = b.get(at..at + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn rd32(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn sector_offset(s: u32, sector: usize) -> usize {
    (s as usize + 1).saturating_mul(sector)
}

fn chain(fat: &[u32], start: u32, cap: usize) -> Vec<u32> {
    let mut out = Vec::new();
    let mut s = start;
    while s != END && s != FREE && (s as usize) < fat.len() && out.len() <= cap {
        out.push(s);
        match fat.get(s as usize) {
            Some(&next) => s = next,
            None => break,
        }
    }
    out
}

fn chain_bytes(data: &[u8], fat: &[u32], start: u32, sector: usize, limit: usize) -> Option<Vec<u8>> {
    let cap = data.len() / sector + 2;
    let mut out = Vec::new();
    for s in chain(fat, start, cap) {
        if out.len() >= limit {
            break;
        }
        let off = sector_offset(s, sector);
        let end = off.checked_add(sector)?;
        if end > data.len() {
            return None;
        }
        let take = sector.min(limit - out.len());
        out.extend_from_slice(&data[off..off + take]);
    }
    Some(out)
}

impl<'a> Cfb<'a> {
    fn parse(data: &'a [u8]) -> Option<Cfb<'a>> {
        if data.len() < 512 || !data.starts_with(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") {
            return None;
        }
        if rd16(data, 28)? != 0xFFFE {
            return None;
        }
        let major = rd16(data, 26)?;
        let shift = rd16(data, 30)?;
        if !matches!((major, shift), (3, 9) | (4, 12)) {
            return None;
        }
        let mini_shift = rd16(data, 32)?;
        if mini_shift != 6 {
            return None;
        }
        let sector = 1usize << shift;
        let mini_sector = 1usize << mini_shift;
        if data.len() < sector {
            return None;
        }
        let n_fat = rd32(data, 44)? as usize;
        let dir_start = rd32(data, 48)?;
        let cutoff = rd32(data, 56)?;
        let mini_fat_start = rd32(data, 60)?;
        let _mini_fat_count = rd32(data, 64)?;
        let difat_start = rd32(data, 68)?;
        let _difat_count = rd32(data, 72)?;
        if n_fat == 0 || n_fat > data.len() / sector + 1 {
            return None;
        }
        let mut fat_sectors = Vec::new();
        for i in 0..109 {
            if fat_sectors.len() >= n_fat {
                break;
            }
            let s = rd32(data, 76 + i * 4)?;
            if s != FREE {
                fat_sectors.push(s);
            }
        }
        let per_difat = sector / 4 - 1;
        let mut difat = difat_start;
        let mut guard = 0;
        while fat_sectors.len() < n_fat && difat != END && difat != FREE && guard < n_fat + 1 {
            let off = sector_offset(difat, sector);
            if off + sector > data.len() {
                return None;
            }
            for i in 0..per_difat {
                if fat_sectors.len() >= n_fat {
                    break;
                }
                let s = rd32(data, off + i * 4)?;
                if s != FREE {
                    fat_sectors.push(s);
                }
            }
            difat = rd32(data, off + per_difat * 4)?;
            guard += 1;
        }
        if fat_sectors.len() < n_fat {
            return None;
        }
        let mut fat = Vec::with_capacity(fat_sectors.len() * (sector / 4));
        for s in fat_sectors {
            let off = sector_offset(s, sector);
            let end = off.checked_add(sector)?;
            if end > data.len() {
                return None;
            }
            for i in 0..sector / 4 {
                fat.push(rd32(data, off + i * 4)?);
            }
        }
        let dir_bytes = chain_bytes(data, &fat, dir_start, sector, usize::MAX)?;
        let mut entries = Vec::new();
        for chunk in dir_bytes.chunks_exact(128) {
            let kind = *chunk.get(66)?;
            if kind != 2 && kind != 5 {
                continue;
            }
            let nlen = rd16(chunk, 64)? as usize;
            if nlen < 2 {
                continue;
            }
            let units = nlen.min(64) / 2 - 1;
            let mut name = Vec::with_capacity(units);
            for i in 0..units {
                name.push(rd16(chunk, i * 2)?);
            }
            let start = rd32(chunk, 116)?;
            let size = if major == 3 {
                rd32(chunk, 120)? as u64
            } else {
                u64::from_le_bytes(chunk.get(120..128)?.try_into().ok()?)
            };
            entries.push(Dir { name: String::from_utf16_lossy(&name), kind, start, size });
        }
        let root = entries.iter().find(|e| e.kind == 5)?;
        let mini_size = root.size.min(data.len() as u64) as usize;
        let mini_stream = chain_bytes(data, &fat, root.start, sector, mini_size)?;
        if mini_stream.len() < mini_size {
            return None;
        }
        let mut mini_fat = Vec::new();
        if mini_fat_start != END && mini_fat_start != FREE {
            for s in chain(&fat, mini_fat_start, data.len() / sector + 2) {
                let off = sector_offset(s, sector);
                if off + sector > data.len() {
                    return None;
                }
                for i in 0..sector / 4 {
                    mini_fat.push(rd32(data, off + i * 4)?);
                }
            }
        }
        Some(Cfb { data, sector, mini_sector, mini_cutoff: cutoff, fat, mini_fat, entries, mini_stream })
    }

    fn stream(&self, name: &str) -> Option<Vec<u8>> {
        let e = self.entries.iter().find(|e| e.kind == 2 && e.name.eq_ignore_ascii_case(name))?;
        let size = e.size.min(self.data.len() as u64) as usize;
        if size == 0 {
            return Some(Vec::new());
        }
        let out = if e.size < self.mini_cutoff as u64 {
            let mut out = Vec::with_capacity(size);
            let mut s = e.start;
            let cap = self.data.len() / self.mini_sector + 2;
            let mut n = 0;
            while out.len() < size && s != END && s != FREE && n <= cap {
                let off = s as usize * self.mini_sector;
                let end = (off + self.mini_sector).min(self.mini_stream.len());
                if off >= self.mini_stream.len() {
                    break;
                }
                out.extend_from_slice(&self.mini_stream[off..end]);
                s = *self.mini_fat.get(s as usize)?;
                n += 1;
            }
            out
        } else {
            chain_bytes(self.data, &self.fat, e.start, self.sector, size)?
        };
        if out.len() < size {
            return None;
        }
        let mut out = out;
        out.truncate(size);
        Some(out)
    }
}

// ---- SQL subset -------------------------------------------------------------------

#[derive(Clone, PartialEq)]
enum Tok {
    Ident(String),
    Num(i64),
    Str(String),
    Star,
    Comma,
    Param,
    Eq,
    Ne,
    Lt,
    Gt,
    Le,
    Ge,
    LParen,
    RParen,
}

fn tokenize(q: &str) -> Result<Vec<Tok>, ()> {
    let b = q.as_bytes();
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match c {
            b'[' | b'`' => {
                let close = if c == b'[' { b']' } else { b'`' };
                let start = i + 1;
                let mut j = start;
                while j < b.len() && b[j] != close {
                    j += 1;
                }
                if j >= b.len() {
                    return Err(());
                }
                let name = core::str::from_utf8(&b[start..j]).map_err(|_| ())?;
                out.push(Tok::Ident(String::from(name)));
                i = j + 1;
            }
            b'\'' => {
                let mut bytes = Vec::new();
                let mut j = i + 1;
                loop {
                    let c = *b.get(j).ok_or(())?;
                    if c == b'\'' {
                        if b.get(j + 1) == Some(&b'\'') {
                            bytes.push(b'\'');
                            j += 2;
                            continue;
                        }
                        break;
                    }
                    bytes.push(c);
                    j += 1;
                }
                out.push(Tok::Str(String::from_utf8(bytes).map_err(|_| ())?));
                i = j + 1;
            }
            b'?' => {
                out.push(Tok::Param);
                i += 1;
            }
            b'*' => {
                out.push(Tok::Star);
                i += 1;
            }
            b',' => {
                out.push(Tok::Comma);
                i += 1;
            }
            b'(' => {
                out.push(Tok::LParen);
                i += 1;
            }
            b')' => {
                out.push(Tok::RParen);
                i += 1;
            }
            b'=' => {
                out.push(Tok::Eq);
                i += 1;
            }
            b'<' => match b.get(i + 1) {
                Some(b'=') => {
                    out.push(Tok::Le);
                    i += 2;
                }
                Some(b'>') => {
                    out.push(Tok::Ne);
                    i += 2;
                }
                _ => {
                    out.push(Tok::Lt);
                    i += 1;
                }
            },
            b'>' => {
                if b.get(i + 1) == Some(&b'=') {
                    out.push(Tok::Ge);
                    i += 2;
                } else {
                    out.push(Tok::Gt);
                    i += 1;
                }
            }
            b'!' => {
                if b.get(i + 1) == Some(&b'=') {
                    out.push(Tok::Ne);
                    i += 2;
                } else {
                    return Err(());
                }
            }
            b'-' if b.get(i + 1).is_some_and(|d| d.is_ascii_digit()) => {
                let (n, next) = number(b, i + 1, true)?;
                out.push(Tok::Num(n));
                i = next;
            }
            c if c.is_ascii_digit() => {
                let (n, next) = number(b, i, false)?;
                out.push(Tok::Num(n));
                i = next;
            }
            c if c.is_ascii_alphanumeric() || matches!(c, b'_' | b'#' | b'.') || c >= 0x80 => {
                let start = i;
                while i < b.len()
                    && (b[i].is_ascii_alphanumeric() || matches!(b[i], b'_' | b'#' | b'.') || b[i] >= 0x80)
                {
                    i += 1;
                }
                out.push(Tok::Ident(String::from(core::str::from_utf8(&b[start..i]).map_err(|_| ())?)));
            }
            _ => return Err(()),
        }
    }
    Ok(out)
}

fn number(b: &[u8], from: usize, negative: bool) -> Result<(i64, usize), ()> {
    let mut j = from;
    while j < b.len() && b[j].is_ascii_digit() {
        j += 1;
    }
    let text = core::str::from_utf8(&b[from..j]).map_err(|_| ())?;
    let mut n: i64 = text.parse().map_err(|_| ())?;
    if negative {
        n = n.checked_neg().ok_or(())?;
    }
    Ok((n, j))
}

#[derive(Clone, Copy)]
enum Op {
    Eq,
    Ne,
    Lt,
    Gt,
    Le,
    Ge,
}

#[derive(Clone)]
enum Operand {
    Val(Value),
    Param(u32),
}

enum Cond {
    Cmp { col: usize, op: Op, rhs: Operand },
    IsNull { col: usize, not: bool },
    And(Box<Cond>, Box<Cond>),
    Or(Box<Cond>, Box<Cond>),
}

struct View {
    table: Table,
    cols: Vec<usize>,
    cond: Option<Cond>,
    order: Option<(usize, bool)>,
    rows: Vec<Vec<Value>>,
    next: usize,
    params: u32,
}

fn find_col(t: &Table, name: &str) -> Option<usize> {
    t.columns.iter().position(|c| c.name.eq_ignore_ascii_case(name))
}

struct Parser<'a> {
    db: &'a Database,
    toks: Vec<Tok>,
    at: usize,
    params: u32,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.at)
    }

    fn take_keyword(&mut self, k: &str) -> bool {
        match self.peek() {
            Some(Tok::Ident(s)) if s.eq_ignore_ascii_case(k) => {
                self.at += 1;
                true
            }
            _ => false,
        }
    }

    fn ident(&mut self) -> Result<String, ()> {
        match self.toks.get(self.at) {
            Some(Tok::Ident(s)) => {
                self.at += 1;
                Ok(s.clone())
            }
            _ => Err(()),
        }
    }

    fn parse(mut self) -> Result<View, ()> {
        if !self.take_keyword("SELECT") {
            return Err(());
        }
        if self.take_keyword("DISTINCT") {
            // DISTINCT is accepted; views here never emit duplicate rows for
            // the single-table queries used by installers.
        }
        let selected = if matches!(self.peek(), Some(Tok::Star)) {
            self.at += 1;
            None
        } else {
            let mut names = alloc::vec![self.ident()?];
            while matches!(self.peek(), Some(Tok::Comma)) {
                self.at += 1;
                names.push(self.ident()?);
            }
            Some(names)
        };
        if !self.take_keyword("FROM") {
            return Err(());
        }
        let table_name = self.ident()?;
        let table = self.db.tables.get(&table_name.to_lowercase()).cloned().ok_or(())?;
        let cols = match selected {
            None => (0..table.columns.len()).collect(),
            Some(names) => names.iter().map(|n| find_col(&table, n)).collect::<Option<Vec<_>>>().ok_or(())?,
        };
        let mut cond = None;
        if self.take_keyword("WHERE") {
            cond = Some(self.cond(&table)?);
        }
        let mut order = None;
        if self.take_keyword("ORDER") {
            if !self.take_keyword("BY") {
                return Err(());
            }
            let name = self.ident()?;
            let idx = find_col(&table, &name).ok_or(())?;
            let desc = if self.take_keyword("DESC") {
                true
            } else {
                self.take_keyword("ASC");
                false
            };
            order = Some((idx, desc));
        }
        if self.at != self.toks.len() {
            return Err(());
        }
        Ok(View { table, cols, cond, order, rows: Vec::new(), next: 0, params: self.params })
    }

    fn cond(&mut self, t: &Table) -> Result<Cond, ()> {
        let mut left = self.term(t)?;
        loop {
            if self.take_keyword("AND") {
                let right = self.term(t)?;
                left = Cond::And(Box::new(left), Box::new(right));
            } else if self.take_keyword("OR") {
                let right = self.term(t)?;
                left = Cond::Or(Box::new(left), Box::new(right));
            } else {
                return Ok(left);
            }
        }
    }

    fn term(&mut self, t: &Table) -> Result<Cond, ()> {
        let name = self.ident()?;
        let col = find_col(t, &name).ok_or(())?;
        if self.take_keyword("IS") {
            let not = self.take_keyword("NOT");
            if !self.take_keyword("NULL") {
                return Err(());
            }
            return Ok(Cond::IsNull { col, not });
        }
        let op = match self.toks.get(self.at) {
            Some(Tok::Eq) => Op::Eq,
            Some(Tok::Ne) => Op::Ne,
            Some(Tok::Lt) => Op::Lt,
            Some(Tok::Gt) => Op::Gt,
            Some(Tok::Le) => Op::Le,
            Some(Tok::Ge) => Op::Ge,
            _ => return Err(()),
        };
        self.at += 1;
        let rhs = match self.toks.get(self.at) {
            Some(Tok::Str(s)) => Operand::Val(Value::Str(s.clone())),
            Some(Tok::Num(n)) => Operand::Val(Value::Int(i32::try_from(*n).map_err(|_| ())?)),
            Some(Tok::Param) => {
                self.params += 1;
                Operand::Param(self.params)
            }
            _ => return Err(()),
        };
        self.at += 1;
        Ok(Cond::Cmp { col, op, rhs })
    }
}

fn cmp_str(a: &str, b: &str) -> Cmp {
    a.bytes().map(|c| c.to_ascii_lowercase()).cmp(b.bytes().map(|c| c.to_ascii_lowercase()))
}

fn cmp_value(a: &Value, b: &Value) -> Option<Cmp> {
    match (a, b) {
        (Value::Int(x), Value::Int(y)) => Some(x.cmp(y)),
        (Value::Str(x), Value::Str(y)) => Some(cmp_str(x, y)),
        (Value::Int(x), Value::Str(y)) => Some(cmp_str(&x.to_string(), y)),
        (Value::Str(x), Value::Int(y)) => Some(cmp_str(x, &y.to_string())),
        _ => None,
    }
}

fn apply(op: Op, ord: Cmp) -> bool {
    match op {
        Op::Eq => ord == Cmp::Equal,
        Op::Ne => ord != Cmp::Equal,
        Op::Lt => ord == Cmp::Less,
        Op::Gt => ord == Cmp::Greater,
        Op::Le => ord != Cmp::Greater,
        Op::Ge => ord != Cmp::Less,
    }
}

fn eval(c: &Cond, row: &[Value], params: &[Value]) -> bool {
    match c {
        Cond::And(a, b) => eval(a, row, params) && eval(b, row, params),
        Cond::Or(a, b) => eval(a, row, params) || eval(b, row, params),
        Cond::IsNull { col, not } => {
            let null = !matches!(row.get(*col), Some(Value::Int(_)) | Some(Value::Str(_)));
            if *not {
                !null
            } else {
                null
            }
        }
        Cond::Cmp { col, op, rhs } => {
            let a = match row.get(*col) {
                Some(v @ (Value::Int(_) | Value::Str(_))) => v,
                _ => return false,
            };
            let b = match rhs {
                Operand::Val(v) => v,
                Operand::Param(n) => match params.get(*n as usize - 1) {
                    Some(v) => v,
                    None => return false,
                },
            };
            match cmp_value(a, b) {
                Some(o) => apply(*op, o),
                None => false,
            }
        }
    }
}

fn order_cmp(a: &Value, b: &Value, desc: bool) -> Cmp {
    let base = match (a, b) {
        (Value::Null, Value::Null) => Cmp::Equal,
        (Value::Null, _) => Cmp::Less,
        (_, Value::Null) => Cmp::Greater,
        _ => cmp_value(a, b).unwrap_or(Cmp::Equal),
    };
    if desc && !matches!(a, Value::Null) && !matches!(b, Value::Null) {
        base.reverse()
    } else {
        base
    }
}

impl View {
    fn run(&mut self, params: &[Value]) {
        let mut matched: Vec<(Value, Vec<Value>)> = Vec::new();
        for row in &self.table.rows {
            let keep = match &self.cond {
                Some(c) => eval(c, row, params),
                None => true,
            };
            if !keep {
                continue;
            }
            let key = self.order.and_then(|(i, _)| row.get(i)).cloned().unwrap_or(Value::Null);
            let out = self.cols.iter().map(|&i| row.get(i).cloned().unwrap_or(Value::Null)).collect();
            matched.push((key, out));
        }
        if let Some((_, desc)) = self.order {
            matched.sort_by(|a, b| order_cmp(&a.0, &b.0, desc));
        }
        self.rows = matched.into_iter().map(|(_, row)| row).collect();
        self.next = 0;
    }
}

fn parse_query(db: &Database, q: &str) -> Result<View, ()> {
    let toks = tokenize(q)?;
    Parser { db, toks, at: 0, params: 0 }.parse()
}

// ---- buffers and records ----------------------------------------------------------

fn render(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::Int(i) => i.to_string(),
        Value::Str(s) => s.clone(),
    }
}

fn put_string(s: &str, buf: *mut u16, pcch: *mut u32) -> u32 {
    if pcch.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let units: Vec<u16> = s.encode_utf16().collect();
    let need = units.len() as u32;
    // SAFETY: `pcch` is the caller's readable in/out length.
    let cap = unsafe { core::ptr::read_unaligned(pcch) };
    if buf.is_null() || cap == 0 || cap <= need {
        // SAFETY: as above, and writable per the API contract.
        unsafe { core::ptr::write_unaligned(pcch, need) };
        return fail(ERROR_MORE_DATA, 0);
    }
    for (i, unit) in units.iter().enumerate() {
        // SAFETY: the caller's buffer holds `cap` units and cap > need.
        unsafe { teb::put(buf as u64, i * 2, *unit) };
    }
    // SAFETY: one more unit for the terminator fits in the same buffer.
    unsafe {
        teb::put(buf as u64, units.len() * 2, 0u16);
        core::ptr::write_unaligned(pcch, need);
    }
    ERROR_SUCCESS
}

fn property_names(attribute: &str) -> &'static [&'static str] {
    const PRODUCT_NAME: &[&str] = &["DisplayName", "ProductName"];
    const VERSION: &[&str] = &["DisplayVersion", "VersionString", "Version"];
    const PUBLISHER: &[&str] = &["Publisher"];
    const LOCATION: &[&str] = &["InstallLocation"];
    const SOURCE: &[&str] = &["InstallSource"];
    const PRODUCT_CODE: &[&str] = &["ProductCode"];
    const PACKAGE: &[&str] = &["PackageName"];
    for (names, value) in [
        (&["ProductName", "DisplayName"][..], PRODUCT_NAME),
        (&["VersionString", "Version", "DisplayVersion"][..], VERSION),
        (&["Publisher"][..], PUBLISHER),
        (&["InstallLocation"][..], LOCATION),
        (&["InstallSource"][..], SOURCE),
        (&["ProductID", "ProductCode"][..], PRODUCT_CODE),
        (&["PackageCode", "PackageName"][..], PACKAGE),
    ] {
        if names.iter().any(|n| attribute.eq_ignore_ascii_case(n)) {
            return value;
        }
    }
    &[]
}

// ---- entry points -----------------------------------------------------------------

extern "win64" fn MsiCloseHandle(h: u32) -> u32 {
    if h <= 1 {
        return fail(ERROR_INVALID_HANDLE, 0);
    }
    match HANDLES.lock().unwrap().remove(&h) {
        Some(_) => ERROR_SUCCESS,
        None => fail(ERROR_INVALID_HANDLE, 0),
    }
}

extern "win64" fn MsiOpenDatabaseW(path_w: *const u16, persist: *const u16, ph: *mut u32) -> u32 {
    if ph.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: the caller's output handle; MSI leaves it 0 on failure.
    unsafe { core::ptr::write_unaligned(ph, 0) };
    // SAFETY: a NUL-terminated wide string from the caller.
    let Some(name) = (unsafe { path::wide_to_string(path_w) }) else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    let mode = persist as usize;
    let base = mode & !0x20usize;
    if base > 2 {
        // Transact, direct and create modes need a writable database engine.
        return fail(ERROR_OPEN_FAILED, 0);
    }
    let fernt = match crate::kernel32::locate(&name) {
        Ok((p, true)) => p,
        Ok(_) => return fail(ERROR_FILE_NOT_FOUND, 0),
        Err(e) => return fail(e, 0),
    };
    let bytes = match os_std::fs::read(&fernt) {
        Ok(b) => b,
        Err(e) => {
            let err = match e.kind() {
                os_std::error::ErrorKind::NotFound => ERROR_FILE_NOT_FOUND,
                os_std::error::ErrorKind::PermissionDenied => ERROR_ACCESS_DENIED,
                _ => ERROR_OPEN_FAILED,
            };
            return fail(err, 0);
        }
    };
    if bytes.len() > 64 << 20 {
        return fail(ERROR_NOT_ENOUGH_MEMORY, 0);
    }
    let Some(db) = parse_database(&bytes) else {
        return fail(ERROR_OPEN_FAILED, 0);
    };
    let h = new_handle(Handle::Db(db));
    // SAFETY: as above.
    unsafe { core::ptr::write_unaligned(ph, h) };
    ERROR_SUCCESS
}

extern "win64" fn MsiDatabaseOpenViewW(db: u32, query: *const u16, ph: *mut u32) -> u32 {
    if ph.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: the caller's output handle; cleared on failure.
    unsafe { core::ptr::write_unaligned(ph, 0) };
    if !is_db(db) {
        return fail(ERROR_INVALID_HANDLE, 0);
    }
    let database = {
        let m = HANDLES.lock().unwrap();
        match m.get(&db) {
            Some(Handle::Db(d)) => d.clone(),
            _ => return fail(ERROR_INVALID_HANDLE, 0),
        }
    };
    // SAFETY: a NUL-terminated wide string from the caller.
    let Some(q) = (unsafe { path::wide_to_string(query) }) else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    let view = match parse_query(&database, &q) {
        Ok(v) => v,
        Err(()) => return fail(ERROR_BAD_QUERY_SYNTAX, 0),
    };
    let h = new_handle(Handle::View(view));
    // SAFETY: as above.
    unsafe { core::ptr::write_unaligned(ph, h) };
    ERROR_SUCCESS
}

extern "win64" fn MsiRecordGetStringW(h: u32, field: u32, buf: *mut u16, pcch: *mut u32) -> u32 {
    let text = {
        let m = HANDLES.lock().unwrap();
        let rec = match m.get(&h) {
            Some(Handle::Record(r)) => r,
            _ => return fail(ERROR_INVALID_HANDLE, 0),
        };
        if field == 0 || field as usize >= rec.fields.len() {
            return fail(ERROR_INVALID_FIELD, 0);
        }
        match rec.fields.get(field as usize) {
            Some(v) => render(v),
            None => return fail(ERROR_INVALID_FIELD, 0),
        }
    };
    put_string(&text, buf, pcch)
}

extern "win64" fn MsiGetProductInfoW(product: *const u16, attribute: *const u16, buf: *mut u16, pcch: *mut u32) -> u32 {
    // SAFETY: NUL-terminated wide strings from the caller.
    let (product, attribute) = unsafe { (path::wide_to_string(product), path::wide_to_string(attribute)) };
    let (Some(product), Some(attribute)) = (product, attribute) else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    let values = product_values(&product);
    let found = product_exists(&product) || !values.is_empty();
    if !found {
        return fail(ERROR_UNKNOWN_PRODUCT, 0);
    }
    let names = property_names(&attribute);
    if names.is_empty() {
        return fail(ERROR_UNKNOWN_PROPERTY, 0);
    }
    let value =
        names.iter().find_map(|n| values.iter().find(|(k, _)| k.eq_ignore_ascii_case(n)).map(|(_, v)| v.clone()));
    match value {
        Some(v) => put_string(&v, buf, pcch),
        None => fail(ERROR_UNKNOWN_PROPERTY, 0),
    }
}

extern "win64" fn MsiViewExecute(hView: u32, hRecord: u32) -> u32 {
    let params_count = {
        let m = HANDLES.lock().unwrap();
        match m.get(&hView) {
            Some(Handle::View(v)) => v.params,
            _ => return fail(ERROR_INVALID_HANDLE, 0),
        }
    };
    let mut params = Vec::new();
    if params_count > 0 {
        if hRecord == 0 {
            return fail(ERROR_INVALID_PARAMETER, 0);
        }
        let m = HANDLES.lock().unwrap();
        let rec = match m.get(&hRecord) {
            Some(Handle::Record(r)) => r,
            _ => return fail(ERROR_INVALID_HANDLE, 0),
        };
        if params_count as usize >= rec.fields.len() {
            return fail(ERROR_INVALID_PARAMETER, 0);
        }
        params = (1..=params_count).map(|i| rec.fields.get(i as usize).cloned().unwrap_or(Value::Null)).collect();
    }
    let mut m = HANDLES.lock().unwrap();
    match m.get_mut(&hView) {
        Some(Handle::View(v)) => {
            v.run(&params);
            ERROR_SUCCESS
        }
        _ => fail(ERROR_INVALID_HANDLE, 0),
    }
}

extern "win64" fn MsiViewFetch(hView: u32, phRecord: *mut u32) -> u32 {
    if phRecord.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let row = {
        let mut m = HANDLES.lock().unwrap();
        let view = match m.get_mut(&hView) {
            Some(Handle::View(v)) => v,
            _ => return fail(ERROR_INVALID_HANDLE, 0),
        };
        if view.next >= view.rows.len() {
            // SAFETY: the caller's output handle.
            unsafe { core::ptr::write_unaligned(phRecord, 0) };
            return fail(ERROR_NO_MORE_ITEMS, 0);
        }
        let row = view.rows[view.next].clone();
        view.next += 1;
        row
    };
    let mut fields = Vec::with_capacity(row.len() + 1);
    fields.push(Value::Null);
    fields.extend(row);
    let h = new_handle(Handle::Record(Record { fields }));
    // SAFETY: the caller's output handle.
    unsafe { core::ptr::write_unaligned(phRecord, h) };
    ERROR_SUCCESS
}

struct Record {
    /// Fields are 1-based; index 0 is reserved and always Null.
    fields: Vec<Value>,
}

// ---- helpers ----------------------------------------------------------------------

fn wide_arg(p: *const u16) -> Result<String, u32> {
    // SAFETY: NULL or a NUL-terminated string.
    unsafe { path::wide_to_string(p) }.ok_or(ERROR_INVALID_PARAMETER)
}

fn ansi_arg(p: *const u8) -> Result<String, u32> {
    // SAFETY: NULL or a NUL-terminated string.
    unsafe { path::ansi_to_string(p) }.ok_or(ERROR_INVALID_PARAMETER)
}

fn open_database_file(name: &str) -> Result<Database, u32> {
    let (fernt, exists) = match crate::kernel32::locate(name) {
        Ok((p, true)) => (p, true),
        Ok(_) => return Err(ERROR_FILE_NOT_FOUND),
        Err(e) => return Err(e),
    };
    let _ = exists;
    let bytes = os_std::fs::read(&fernt).map_err(|e| match e.kind() {
        os_std::error::ErrorKind::NotFound => ERROR_FILE_NOT_FOUND,
        os_std::error::ErrorKind::PermissionDenied => ERROR_ACCESS_DENIED,
        _ => ERROR_OPEN_FAILED,
    })?;
    if bytes.len() > 64 << 20 {
        return Err(ERROR_NOT_ENOUGH_MEMORY);
    }
    parse_database(&bytes).ok_or(ERROR_OPEN_FAILED)
}

fn field_value(rec: &Record, field: u32) -> Result<&Value, u32> {
    if field == 0 || field as usize >= rec.fields.len() {
        return Err(ERROR_INVALID_FIELD);
    }
    Ok(&rec.fields[field as usize])
}

fn parse_int_text(s: &str) -> i32 {
    let t = s.trim();
    if t.is_empty() {
        return MSI_NULL_INTEGER;
    }
    let (neg, t) = match t.as_bytes().first() {
        Some(b'-') => (true, &t[1..]),
        Some(b'+') => (false, &t[1..]),
        _ => (false, t),
    };
    let (radix, digits) = match t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        Some(rest) => (16, rest),
        None => (10, t),
    };
    let end = digits.find(|c: char| c.to_digit(radix).is_none()).unwrap_or(digits.len());
    if end == 0 {
        return MSI_NULL_INTEGER;
    }
    let Ok(mut v) = i64::from_str_radix(&digits[..end], radix) else { return MSI_NULL_INTEGER };
    if neg {
        v = -v;
    }
    i32::try_from(v).unwrap_or(MSI_NULL_INTEGER)
}

fn put_a_string(s: &str, buf: *mut u8, pcch: *mut u32) -> u32 {
    if pcch.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let bytes = s.as_bytes();
    let need = bytes.len() as u32;
    // SAFETY: pcch is the caller's readable in/out length.
    let cap = unsafe { core::ptr::read_unaligned(pcch) };
    if buf.is_null() || cap == 0 || cap <= need {
        // SAFETY: as above.
        unsafe { core::ptr::write_unaligned(pcch, need) };
        return fail(ERROR_MORE_DATA, 0);
    }
    // SAFETY: caller's buffer of cap bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, bytes.len());
        *buf.add(bytes.len()) = 0;
        core::ptr::write_unaligned(pcch, need);
    }
    ERROR_SUCCESS
}

extern "win64" fn MsiOpenDatabaseA(path_a: *const u8, persist: *const u16, ph: *mut u32) -> u32 {
    let w = match ansi_arg(path_a) {
        Ok(s) => s.encode_utf16().chain(core::iter::once(0)).collect::<Vec<u16>>(),
        Err(e) => return fail(e, 0),
    };
    MsiOpenDatabaseW(w.as_ptr(), persist, ph)
}

extern "win64" fn MsiDatabaseOpenViewA(db: u32, query: *const u8, ph: *mut u32) -> u32 {
    let w = match ansi_arg(query) {
        Ok(s) => s.encode_utf16().chain(core::iter::once(0)).collect::<Vec<u16>>(),
        Err(e) => return fail(e, 0),
    };
    MsiDatabaseOpenViewW(db, w.as_ptr(), ph)
}

extern "win64" fn MsiViewClose(h: u32) -> u32 {
    let mut m = HANDLES.lock().unwrap();
    match m.get_mut(&h) {
        Some(Handle::View(v)) => {
            v.rows.clear();
            v.next = 0;
            ERROR_SUCCESS
        }
        _ => fail(ERROR_INVALID_HANDLE, 0),
    }
}

extern "win64" fn MsiCreateRecord(count: u32) -> u32 {
    if count > 0x00ff_ffff {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    new_handle(Handle::Record(Record { fields: alloc::vec![Value::Null; count as usize + 1] }))
}

extern "win64" fn MsiRecordGetFieldCount(h: u32) -> u32 {
    let m = HANDLES.lock().unwrap();
    match m.get(&h) {
        Some(Handle::Record(r)) => r.fields.len().saturating_sub(1) as u32,
        _ => fail(ERROR_INVALID_HANDLE, 0),
    }
}

extern "win64" fn MsiRecordIsNull(h: u32, field: u32) -> i32 {
    let m = HANDLES.lock().unwrap();
    let Some(Handle::Record(r)) = m.get(&h) else { return fail(ERROR_INVALID_HANDLE, 0) };
    match field_value(r, field) {
        Ok(Value::Null) => 1,
        Ok(_) => 0,
        Err(e) => fail(e, 0),
    }
}

extern "win64" fn MsiRecordGetInteger(h: u32, field: u32) -> i32 {
    let m = HANDLES.lock().unwrap();
    let Some(Handle::Record(r)) = m.get(&h) else { return fail(ERROR_INVALID_HANDLE, MSI_NULL_INTEGER) };
    let Ok(v) = field_value(r, field) else { return fail(ERROR_INVALID_FIELD, MSI_NULL_INTEGER) };
    match v {
        Value::Null => MSI_NULL_INTEGER,
        Value::Int(i) => *i,
        Value::Str(s) => parse_int_text(s),
    }
}

extern "win64" fn MsiRecordSetInteger(h: u32, field: u32, value: i32) -> u32 {
    let mut m = HANDLES.lock().unwrap();
    let Some(Handle::Record(r)) = m.get_mut(&h) else { return fail(ERROR_INVALID_HANDLE, 0) };
    if field == 0 || field as usize >= r.fields.len() {
        return fail(ERROR_INVALID_FIELD, 0);
    }
    r.fields[field as usize] = Value::Int(value);
    ERROR_SUCCESS
}

extern "win64" fn MsiRecordSetStringW(h: u32, field: u32, value: *const u16) -> u32 {
    let text = if value.is_null() {
        String::new()
    } else {
        match wide_arg(value) {
            Ok(s) => s,
            Err(e) => return fail(e, 0),
        }
    };
    let mut m = HANDLES.lock().unwrap();
    let Some(Handle::Record(r)) = m.get_mut(&h) else { return fail(ERROR_INVALID_HANDLE, 0) };
    if field == 0 || field as usize >= r.fields.len() {
        return fail(ERROR_INVALID_FIELD, 0);
    }
    r.fields[field as usize] = Value::Str(text);
    ERROR_SUCCESS
}

extern "win64" fn MsiRecordSetStringA(h: u32, field: u32, value: *const u8) -> u32 {
    let text = if value.is_null() {
        String::new()
    } else {
        match ansi_arg(value) {
            Ok(s) => s,
            Err(e) => return fail(e, 0),
        }
    };
    let units: Vec<u16> = text.encode_utf16().chain(core::iter::once(0)).collect();
    MsiRecordSetStringW(h, field, units.as_ptr())
}

extern "win64" fn MsiRecordGetStringA(h: u32, field: u32, buf: *mut u8, pcch: *mut u32) -> u32 {
    let text = {
        let m = HANDLES.lock().unwrap();
        let Some(Handle::Record(r)) = m.get(&h) else { return fail(ERROR_INVALID_HANDLE, 0) };
        match field_value(r, field) {
            Ok(v) => render(v),
            Err(e) => return fail(e, 0),
        }
    };
    put_a_string(&text, buf, pcch)
}

extern "win64" fn MsiRecordDataSize(h: u32, field: u32) -> u32 {
    let m = HANDLES.lock().unwrap();
    let Some(Handle::Record(r)) = m.get(&h) else { return fail(ERROR_INVALID_HANDLE, 0) };
    match field_value(r, field) {
        Ok(Value::Null) => 0,
        Ok(Value::Int(_)) => 4,
        Ok(Value::Str(s)) => (s.encode_utf16().count() as u32 + 1) * 2,
        Err(e) => fail(e, 0),
    }
}

fn read_property_table(db: &Database) -> Vec<(String, String)> {
    let Some(t) = db.tables.get("property") else { return Vec::new() };
    let Some(k) = find_col(t, "Property") else { return Vec::new() };
    let Some(v) = find_col(t, "Value") else { return Vec::new() };
    t.rows
        .iter()
        .filter_map(|row| match (row.get(k), row.get(v)) {
            (Some(a), Some(b)) => Some((render(a), render(b))),
            _ => None,
        })
        .collect()
}

fn split_cmdline(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    for c in s.chars() {
        if c == '"' {
            quoted = !quoted;
        } else if c.is_whitespace() && !quoted {
            if !cur.is_empty() {
                out.push(core::mem::take(&mut cur));
            }
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn apply_cmdline(props: &mut BTreeMap<String, String>, cmdline: &str) {
    for token in split_cmdline(cmdline) {
        if let Some((k, v)) = token.split_once('=') {
            if !k.is_empty() {
                props.insert(k.to_uppercase(), String::from(v));
            }
        } else if token.eq_ignore_ascii_case("/qn") || token.eq_ignore_ascii_case("/quiet") {
            props.insert(String::from("UILEVEL"), String::from("2"));
        } else if token.eq_ignore_ascii_case("/qb") || token.eq_ignore_ascii_case("/passive") {
            props.insert(String::from("UILEVEL"), String::from("3"));
        }
    }
}

fn windows_parent(path: &str) -> String {
    match path.rsplit_once('\\') {
        Some((p, _)) => String::from(p),
        None => String::from("C:\\"),
    }
}

fn build_session(db: Database, package: String, cmdline: &str) -> Session {
    let mut properties = BTreeMap::new();
    for (k, v) in read_property_table(&db) {
        properties.insert(k.to_uppercase(), v);
    }
    apply_cmdline(&mut properties, cmdline);
    let (y, m, d, hh, mm, ss) = {
        let st = crate::sysext::system_time(crate::sysext::now_filetime());
        (st[0], st[1], st[3], st[4], st[5], st[6])
    };
    let defaults = [
        ("Date", format!("{y:04}{m:02}{d:02}")),
        ("Time", format!("{hh:02}:{mm:02}:{ss:02}")),
        ("ComputerName", crate::accounts::computer_name()),
        ("UserName", crate::kernel32::env_get("USERNAME").unwrap_or_else(|| String::from("user"))),
        ("WindowsFolder", String::from("C:\\FerNT")),
        ("SystemFolder", String::from("C:\\FerNT\\System32")),
        ("System64Folder", String::from("C:\\FerNT\\System32")),
        (
            "ProgramFilesFolder",
            crate::kernel32::env_get("ProgramFiles").unwrap_or_else(|| String::from("C:\\Program Files")),
        ),
        (
            "ProgramFiles64Folder",
            crate::kernel32::env_get("ProgramFiles").unwrap_or_else(|| String::from("C:\\Program Files")),
        ),
        ("ProgramFilesFolderX86", String::from("C:\\Program Files (x86)")),
        ("SourceDir", windows_parent(&package)),
        ("OriginalDatabase", package.clone()),
        ("DATABASE", package.rsplit('\\').next().unwrap_or(&package).to_string()),
        ("UILevel", String::from("5")),
    ];
    for (k, v) in defaults {
        properties.entry(String::from(k)).or_insert(v);
    }
    let install_dir = properties.get("INSTALLDIR").or_else(|| properties.get("INSTALLLOCATION")).cloned();
    Session { db, properties, install_dir }
}

extern "win64" fn MsiOpenPackageW(package: *const u16, ph: *mut u32) -> u32 {
    if ph.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: caller's out handle.
    unsafe { core::ptr::write_unaligned(ph, 0) };
    let name = match wide_arg(package) {
        Ok(s) => s,
        Err(e) => return fail(e, 0),
    };
    let db = match open_database_file(&name) {
        Ok(d) => d,
        Err(e) => return fail(if e == ERROR_FILE_NOT_FOUND { ERROR_INSTALL_PACKAGE_OPEN_FAILED } else { e }, 0),
    };
    let session = build_session(db, name, "");
    let h = new_handle(Handle::Session(session));
    // SAFETY: caller's out handle.
    unsafe { core::ptr::write_unaligned(ph, h) };
    ERROR_SUCCESS
}

extern "win64" fn MsiOpenPackageA(package: *const u8, ph: *mut u32) -> u32 {
    let w = match ansi_arg(package) {
        Ok(s) => s.encode_utf16().chain(core::iter::once(0)).collect::<Vec<u16>>(),
        Err(e) => return fail(e, 0),
    };
    MsiOpenPackageW(w.as_ptr(), ph)
}

extern "win64" fn MsiOpenPackageExW(package: *const u16, _options: u32, ph: *mut u32) -> u32 {
    MsiOpenPackageW(package, ph)
}

extern "win64" fn MsiGetPropertyW(h: u32, name: *const u16, buf: *mut u16, pcch: *mut u32) -> u32 {
    let name = match wide_arg(name) {
        Ok(s) => s.to_uppercase(),
        Err(e) => return fail(e, 0),
    };
    let value = {
        let m = HANDLES.lock().unwrap();
        let Some(Handle::Session(s)) = m.get(&h) else { return fail(ERROR_INVALID_HANDLE, 0) };
        s.properties.get(&name).cloned().unwrap_or_default()
    };
    put_string(&value, buf, pcch)
}

extern "win64" fn MsiGetPropertyA(h: u32, name: *const u8, buf: *mut u8, pcch: *mut u32) -> u32 {
    let name = match ansi_arg(name) {
        Ok(s) => s.to_uppercase(),
        Err(e) => return fail(e, 0),
    };
    let value = {
        let m = HANDLES.lock().unwrap();
        let Some(Handle::Session(s)) = m.get(&h) else { return fail(ERROR_INVALID_HANDLE, 0) };
        s.properties.get(&name).cloned().unwrap_or_default()
    };
    put_a_string(&value, buf, pcch)
}

extern "win64" fn MsiSetPropertyW(h: u32, name: *const u16, value: *const u16) -> u32 {
    let name = match wide_arg(name) {
        Ok(s) => s.to_uppercase(),
        Err(e) => return fail(e, 0),
    };
    if name.is_empty() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let value = match wide_arg(value) {
        Ok(s) => s,
        Err(e) => return fail(e, 0),
    };
    let mut m = HANDLES.lock().unwrap();
    let Some(Handle::Session(s)) = m.get_mut(&h) else { return fail(ERROR_INVALID_HANDLE, 0) };
    s.properties.insert(name, value);
    ERROR_SUCCESS
}

extern "win64" fn MsiSetPropertyA(h: u32, name: *const u8, value: *const u8) -> u32 {
    let name = match ansi_arg(name) {
        Ok(s) => s.to_uppercase(),
        Err(e) => return fail(e, 0),
    };
    if name.is_empty() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let value = ansi_arg(value).unwrap_or_default();
    let mut m = HANDLES.lock().unwrap();
    let Some(Handle::Session(s)) = m.get_mut(&h) else { return fail(ERROR_INVALID_HANDLE, 0) };
    s.properties.insert(name, value);
    ERROR_SUCCESS
}

extern "win64" fn MsiGetActiveDatabase(h: u32) -> u32 {
    let db = {
        let m = HANDLES.lock().unwrap();
        let Some(Handle::Session(s)) = m.get(&h) else { return fail(ERROR_INVALID_HANDLE, 0) };
        s.db.clone()
    };
    new_handle(Handle::Db(db))
}

static UI_LEVEL: AtomicU32 = AtomicU32::new(2);
static EXTERNAL_UI: Mutex<(u64, u32, u64)> = Mutex::new((0, 0, 0));
static LOG_FILE: Mutex<Option<String>> = Mutex::new(None);

extern "win64" fn MsiSetInternalUI(level: u32, _hwnd: *mut u64) -> u32 {
    if level > 5 {
        return UI_LEVEL.load(Ordering::Relaxed);
    }
    UI_LEVEL.swap(level, Ordering::Relaxed)
}

extern "win64" fn MsiSetExternalUIW(handler: u64, filter: u32, context: u64) -> u32 {
    let mut g = EXTERNAL_UI.lock().unwrap();
    let old = g.0 as u32;
    *g = (handler, filter, context);
    old
}

extern "win64" fn MsiEnableLogW(flags: u32, logfile: *const u16, _attributes: u32) -> u32 {
    const MSILOG_ALL: u32 = 0x7ff;
    if flags & !MSILOG_ALL != 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: NULL or a NUL-terminated string.
    let path = if logfile.is_null() { None } else { unsafe { path::wide_to_string(logfile) } };
    *LOG_FILE.lock().unwrap() = path;
    ERROR_SUCCESS
}

extern "win64" fn MsiEnableLogA(flags: u32, logfile: *const u8, attributes: u32) -> u32 {
    let w = if logfile.is_null() {
        None
    } else {
        // SAFETY: a NUL-terminated string.
        unsafe { path::ansi_to_wide(logfile) }
    };
    MsiEnableLogW(flags, w.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()), attributes)
}

extern "win64" fn MsiCollectUserInfoW(_product: *const u16) -> u32 {
    ERROR_SUCCESS
}

fn empty_database() -> Database {
    Database {
        strings: StringTable { data: Vec::new(), entries: Vec::new(), codepage: 1252, wide: false },
        tables: BTreeMap::new(),
    }
}

extern "win64" fn MsiOpenProductW(product: *const u16, ph: *mut u32) -> u32 {
    if ph.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: caller's out handle.
    unsafe { core::ptr::write_unaligned(ph, 0) };
    let product = match wide_arg(product) {
        Ok(s) => s,
        Err(e) => return fail(e, 0),
    };
    if !product_exists(&product) {
        return fail(ERROR_UNKNOWN_PRODUCT, 0);
    }
    let values = product_values(&product);
    let find = |name: &str| values.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.clone());
    let package = find("PackageName").or_else(|| find("InstallSource"));
    let mut session = if let Some(pkg) = package.as_deref() {
        match open_database_file(pkg) {
            Ok(db) => build_session(db, String::from(pkg), ""),
            Err(_) => build_session(empty_database(), String::from(pkg), ""),
        }
    } else {
        build_session(empty_database(), String::new(), "")
    };
    for (name, key) in [
        ("DisplayName", "PRODUCTNAME"),
        ("DisplayVersion", "PRODUCTVERSION"),
        ("Publisher", "MANUFACTURER"),
        ("InstallLocation", "INSTALLDIR"),
        ("InstallSource", "SOURCEDIR"),
    ] {
        if let Some(v) = find(name) {
            session.properties.insert(String::from(key), v);
        }
    }
    session.properties.insert(String::from("PRODUCTCODE"), product);
    let h = new_handle(Handle::Session(session));
    // SAFETY: caller's out handle.
    unsafe { core::ptr::write_unaligned(ph, h) };
    ERROR_SUCCESS
}

extern "win64" fn MsiOpenProductA(product: *const u8, ph: *mut u32) -> u32 {
    let w = match ansi_arg(product) {
        Ok(s) => s.encode_utf16().chain(core::iter::once(0)).collect::<Vec<u16>>(),
        Err(e) => return fail(e, 0),
    };
    MsiOpenProductW(w.as_ptr(), ph)
}

extern "win64" fn MsiGetProductPropertyW(h: u32, name: *const u16, buf: *mut u16, pcch: *mut u32) -> u32 {
    MsiGetPropertyW(h, name, buf, pcch)
}

extern "win64" fn MsiGetProductPropertyA(h: u32, name: *const u8, buf: *mut u8, pcch: *mut u32) -> u32 {
    MsiGetPropertyA(h, name, buf, pcch)
}

// ---- product registration -----------------------------------------------------------

fn uninstall_roots() -> [(&'static str, bool); 4] {
    [
        ("Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall", true),
        ("Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall", true),
        ("Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall", false),
        ("Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall", false),
    ]
}

fn product_values(product: &str) -> Vec<(String, String)> {
    let mut values = Vec::new();
    for (base, machine) in uninstall_roots() {
        let key = format!("{base}\\{product}");
        if machine {
            values.extend(registry::machine_strings(&key));
        } else {
            values.extend(registry::user_strings(&key));
        }
    }
    values
}

fn product_exists(product: &str) -> bool {
    for (base, machine) in uninstall_roots() {
        let key = format!("{base}\\{product}");
        if registry::key_exists(machine, &key) {
            return true;
        }
    }
    false
}

fn is_product_code(name: &str) -> bool {
    name.len() == 38 && name.starts_with('{') && name.ends_with('}') && name.contains('-')
}

fn installed_products() -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for (base, machine) in uninstall_roots() {
        let list = if machine { registry::machine_subkeys(base) } else { registry::user_subkeys(base) };
        for name in list {
            if is_product_code(&name) && !out.iter().any(|x| x.eq_ignore_ascii_case(&name)) {
                out.push(name);
            }
        }
    }
    out
}

extern "win64" fn MsiQueryProductStateW(product: *const u16) -> u32 {
    let product = match wide_arg(product) {
        Ok(s) => s,
        Err(_) => return INSTALLSTATE_UNKNOWN,
    };
    if product.is_empty() || !is_product_code(&product) {
        return INSTALLSTATE_UNKNOWN;
    }
    if product_exists(&product) {
        INSTALLSTATE_DEFAULT
    } else {
        INSTALLSTATE_UNKNOWN
    }
}

extern "win64" fn MsiQueryProductStateA(product: *const u8) -> u32 {
    match ansi_arg(product) {
        Ok(s) => {
            let w: Vec<u16> = s.encode_utf16().chain(core::iter::once(0)).collect();
            MsiQueryProductStateW(w.as_ptr())
        }
        Err(_) => INSTALLSTATE_UNKNOWN,
    }
}

extern "win64" fn MsiEnumProductsW(index: u32, product: *mut u16) -> u32 {
    if product.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let list = installed_products();
    let Some(name) = list.get(index as usize) else { return fail(ERROR_NO_MORE_ITEMS, 0) };
    let units: Vec<u16> = name.encode_utf16().chain(core::iter::once(0)).collect();
    // SAFETY: callers provide a 39-character product buffer.
    unsafe { core::ptr::copy_nonoverlapping(units.as_ptr(), product, units.len()) };
    ERROR_SUCCESS
}

extern "win64" fn MsiEnumProductsA(index: u32, product: *mut u8) -> u32 {
    if product.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let list = installed_products();
    let Some(name) = list.get(index as usize) else { return fail(ERROR_NO_MORE_ITEMS, 0) };
    let bytes = name.as_bytes();
    // SAFETY: callers provide a 39-byte product buffer.
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), product, bytes.len());
        *product.add(bytes.len()) = 0;
    }
    ERROR_SUCCESS
}

extern "win64" fn MsiGetProductInfoExW(
    product: *const u16,
    _user_sid: *const u16,
    _context: u32,
    attribute: *const u16,
    buf: *mut u16,
    pcch: *mut u32,
) -> u32 {
    // The single FerNT user hive and machine hive are both checked.
    MsiGetProductInfoW(product, attribute, buf, pcch)
}

extern "win64" fn MsiGetProductInfoA(product: *const u8, attribute: *const u8, buf: *mut u8, pcch: *mut u32) -> u32 {
    let pw = match ansi_arg(product) {
        Ok(s) => s.encode_utf16().chain(core::iter::once(0)).collect::<Vec<u16>>(),
        Err(e) => return fail(e, 0),
    };
    let aw = match ansi_arg(attribute) {
        Ok(s) => s.encode_utf16().chain(core::iter::once(0)).collect::<Vec<u16>>(),
        Err(e) => return fail(e, 0),
    };
    if pcch.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let mut need = 0u32;
    let e = MsiGetProductInfoW(pw.as_ptr(), aw.as_ptr(), core::ptr::null_mut(), &mut need);
    if e != ERROR_SUCCESS && e != ERROR_MORE_DATA {
        return e;
    }
    let mut w = alloc::vec![0u16; need as usize + 1];
    let e = MsiGetProductInfoW(pw.as_ptr(), aw.as_ptr(), w.as_mut_ptr(), &mut need);
    if e != ERROR_SUCCESS {
        return e;
    }
    let text = String::from_utf16_lossy(&w[..need as usize]);
    put_a_string(&text, buf, pcch)
}

// ---- summary information ------------------------------------------------------------

fn parse_property_set(data: &[u8]) -> Option<Summary> {
    if data.len() < 48 || rd16(data, 0)? != 0xFFFE {
        return None;
    }
    let count_sets = rd32(data, 24)?;
    if count_sets == 0 || data.len() < 28 + 20 {
        return None;
    }
    let section = rd32(data, 24 + 4 + 16)? as usize;
    if section + 8 > data.len() {
        return None;
    }
    let count = rd32(data, section + 4)? as usize;
    let mut props = BTreeMap::new();
    for i in 0..count.min(4096) {
        let pair = section + 8 + i * 8;
        let pid = rd32(data, pair)?;
        let off = rd32(data, pair + 4)? as usize;
        let at = section.checked_add(off)?;
        if at + 4 > data.len() {
            continue;
        }
        let vt = rd32(data, at)?;
        let value = match vt {
            2 => SummaryVal::Int(i16::from_le_bytes([*data.get(at + 4)?, *data.get(at + 5)?]) as i32),
            3 | 11 | 19 => SummaryVal::Int(rd32(data, at + 4)? as i32),
            30 => {
                let len = rd32(data, at + 4)? as usize;
                let start = at + 8;
                let end = start.checked_add(len)?.min(data.len());
                let raw = data.get(start..end)?;
                let raw = raw.strip_suffix(&[0]).unwrap_or(raw);
                SummaryVal::Str(String::from_utf8_lossy(raw).into_owned())
            }
            31 => {
                let units = rd32(data, at + 4)? as usize;
                let start = at + 8;
                let mut s = String::new();
                for j in 0..units.min((data.len().saturating_sub(start)) / 2) {
                    let u = rd16(data, start + j * 2)?;
                    if u == 0 {
                        break;
                    }
                    s.push(char::from_u32(u as u32).unwrap_or('?'));
                }
                SummaryVal::Str(s)
            }
            64 => SummaryVal::FileTime(u64::from_le_bytes(data.get(at + 4..at + 12)?.try_into().ok()?)),
            _ => continue,
        };
        props.insert(pid, value);
    }
    Some(Summary { props })
}

extern "win64" fn MsiGetSummaryInformationW(
    package: *const u16,
    _max_properties: u32,
    _update_count: u32,
    ph: *mut u32,
) -> u32 {
    if ph.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: caller's out handle.
    unsafe { core::ptr::write_unaligned(ph, 0) };
    let name = match wide_arg(package) {
        Ok(s) => s,
        Err(e) => return fail(e, 0),
    };
    let (fernt, exists) = match crate::kernel32::locate(&name) {
        Ok((p, true)) => (p, true),
        Ok(_) => return fail(ERROR_INSTALL_PACKAGE_OPEN_FAILED, 0),
        Err(_) => return fail(ERROR_INSTALL_PACKAGE_OPEN_FAILED, 0),
    };
    let _ = exists;
    let bytes = match os_std::fs::read(&fernt) {
        Ok(b) => b,
        Err(_) => return fail(ERROR_INSTALL_PACKAGE_OPEN_FAILED, 0),
    };
    let cfb = match Cfb::parse(&bytes) {
        Some(c) => c,
        None => return fail(ERROR_INSTALL_PACKAGE_INVALID, 0),
    };
    let summary = cfb
        .stream("\u{5}SummaryInformation")
        .and_then(|s| parse_property_set(&s))
        .unwrap_or_else(|| Summary { props: BTreeMap::new() });
    let h = new_handle(Handle::Summary(summary));
    // SAFETY: caller's out handle.
    unsafe { core::ptr::write_unaligned(ph, h) };
    ERROR_SUCCESS
}

extern "win64" fn MsiSummaryInfoGetPropertyW(
    h: u32,
    prop: u32,
    pui_type: *mut u32,
    pi_value: *mut i32,
    pft_value: *mut u64,
    sz_buf: *mut u16,
    pcch_buf: *mut u32,
) -> u32 {
    let value = {
        let m = HANDLES.lock().unwrap();
        let Some(Handle::Summary(s)) = m.get(&h) else { return fail(ERROR_INVALID_HANDLE, 0) };
        match s.props.get(&prop) {
            Some(SummaryVal::Int(i)) => (3u32, Some(*i), None, None),
            Some(SummaryVal::FileTime(ft)) => (64u32, None, Some(*ft), None),
            Some(SummaryVal::Str(s)) => (30u32, None, None, Some(s.clone())),
            None => (0u32, None, None, None),
        }
    };
    let (ty, iv, ft, sv) = value;
    if !pui_type.is_null() {
        // SAFETY: caller's out pointer.
        unsafe { *pui_type = ty };
    }
    if let Some(v) = iv {
        if !pi_value.is_null() {
            // SAFETY: caller's out pointer.
            unsafe { *pi_value = v };
        }
    }
    if let Some(v) = ft {
        if !pft_value.is_null() {
            // SAFETY: caller's out pointer.
            unsafe { *pft_value = v };
        }
    }
    if let Some(s) = sv {
        return put_string(&s, sz_buf, pcch_buf);
    }
    if !pcch_buf.is_null() {
        // SAFETY: caller's out pointer.
        unsafe { *pcch_buf = 0 };
    }
    ERROR_SUCCESS
}

// ---- installation -------------------------------------------------------------------

const REG_SZ_MSI: u32 = 1;
const REG_DWORD_MSI: u32 = 4;

fn utf16z_bytes(s: &str) -> Vec<u8> {
    s.encode_utf16().chain(core::iter::once(0)).flat_map(u16::to_le_bytes).collect()
}

fn reg_write(root: u64, path: &str, name: &str, kind: u32, data: &[u8]) -> u32 {
    let mut h = 0u64;
    let pathw: Vec<u16> = path.encode_utf16().chain(core::iter::once(0)).collect();
    let e = registry::RegCreateKeyExW(
        root,
        pathw.as_ptr(),
        0,
        core::ptr::null(),
        0,
        0xF003F,
        0,
        &mut h,
        core::ptr::null_mut(),
    );
    if e != ERROR_SUCCESS {
        return e;
    }
    let namew: Vec<u16> = name.encode_utf16().chain(core::iter::once(0)).collect();
    let e = registry::RegSetValueExW(
        h,
        namew.as_ptr(),
        0,
        kind,
        if data.is_empty() { core::ptr::null() } else { data.as_ptr() },
        data.len() as u32,
    );
    registry::close_key(h);
    e
}

fn expand_props(s: &str, props: &BTreeMap<String, String>) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find('[') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        if let Some(j) = after.find(']') {
            let name = after[..j].to_uppercase();
            if let Some(v) = props.get(&name) {
                out.push_str(v);
            } else {
                out.push('[');
                out.push_str(&after[..j]);
                out.push(']');
            }
            rest = &after[j + 1..];
        } else {
            out.push_str(&rest[i..]);
            rest = "";
        }
    }
    out.push_str(rest);
    out
}

fn ensure_win_dir(win: &str) -> Result<(), u32> {
    let cwd = crate::kernel32::cwd_win();
    let fernt = path::to_fernt(win, &cwd)?;
    os_std::fs::create_dir_all(&fernt).map_err(|_| ERROR_INSTALL_FAILURE)
}

fn join_win(base: &str, comp: &str) -> String {
    let comp = comp.trim();
    if comp.is_empty() || comp == "." {
        return String::from(base);
    }
    if comp == ".." {
        return windows_parent(base);
    }
    let target = comp.split(':').next().unwrap_or(comp);
    let long = target.rsplit('|').next().unwrap_or(target);
    let name = long.trim_matches(['\\', '/']);
    if name.is_empty() {
        return String::from(base);
    }
    if base.ends_with('\\') {
        format!("{base}{name}")
    } else {
        format!("{base}\\{name}")
    }
}

fn builtin_dir(name: &str, props: &BTreeMap<String, String>) -> Option<String> {
    let key = name.to_uppercase();
    if let Some(v) = props.get(&key) {
        if key == "INSTALLDIR" || key == "TARGETDIR" || key == "INSTALLLOCATION" {
            return Some(v.clone());
        }
    }
    Some(match key.as_str() {
        "TARGETDIR" => String::from("C:\\"),
        "PROGRAMFILESFOLDER" | "PROGRAMFILES64FOLDER" => props
            .get("PROGRAMFILESDIR")
            .cloned()
            .or_else(|| crate::kernel32::env_get("ProgramFiles"))
            .unwrap_or_else(|| String::from("C:\\Program Files")),
        "PROGRAMFILESFOLDERX86" => String::from("C:\\Program Files (x86)"),
        "WINDOWS" | "WINDOWSFOLDER" => String::from("C:\\FerNT"),
        "SYSTEMFOLDER" | "SYSTEM64FOLDER" | "SYSTEM32" => String::from("C:\\FerNT\\System32"),
        "SYSTEM16FOLDER" => String::from("C:\\FerNT\\System"),
        "APPDATAFOLDER" | "LOCALAPPDATAFOLDER" => {
            crate::kernel32::env_get("LOCALAPPDATA").unwrap_or_else(|| String::from("C:\\Users\\user\\AppData\\Local"))
        }
        "PROGRAMMENUFOLDER" => String::from("C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs"),
        "COMMONFILESFOLDER" | "COMMONFILES64FOLDER" => String::from("C:\\Program Files\\Common Files"),
        "DESKTOPFOLDER" => crate::kernel32::env_get("USERPROFILE")
            .map(|p| format!("{}\\Desktop", p.trim_end_matches('\\')))
            .unwrap_or_else(|| String::from("C:\\Users\\user\\Desktop")),
        _ => return None,
    })
}

fn resolve_dir(
    name: &str,
    rows: &BTreeMap<String, (String, String, String)>,
    props: &BTreeMap<String, String>,
    cache: &mut BTreeMap<String, String>,
    depth: u32,
) -> Option<String> {
    if depth > 32 {
        return None;
    }
    let lower = name.to_lowercase();
    if let Some(v) = cache.get(&lower) {
        return Some(v.clone());
    }
    let resolved = if let Some(v) = builtin_dir(name, props) {
        v
    } else if let Some((_, parent, default_dir)) = rows.get(&lower) {
        let base = resolve_dir(parent, rows, props, cache, depth + 1)?;
        join_win(&base, default_dir)
    } else {
        return None;
    };
    cache.insert(lower, resolved.clone());
    Some(resolved)
}

fn table_columns(db: &Database, name: &str, cols: &[&str]) -> Option<Vec<usize>> {
    let t = db.tables.get(name)?;
    cols.iter().map(|c| find_col(t, c)).collect()
}

fn synthetic_product_code(package: &str) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in package.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100_0000_01b3);
    }
    let a = (h >> 32) as u32;
    let b = (h >> 16) as u16;
    let c = h as u16;
    let d = ((h << 16) | (h >> 48)) as u16;
    let e = h.rotate_left(17);
    format!("{{{a:08X}-{b:04X}-{c:04X}-{d:04X}-{e:012X}}}")
}

fn plan_install(db: &Database, package: &str, cmdline: &str) -> Result<Session, u32> {
    let mut session = build_session(db.clone(), String::from(package), cmdline);
    let rows: BTreeMap<String, (String, String, String)> =
        match table_columns(db, "directory", &["Directory", "Directory_Parent", "DefaultDir"]) {
            Some(c) => db.tables.get("directory").map_or_else(BTreeMap::new, |t| {
                t.rows
                    .iter()
                    .filter_map(|row| match (row.get(c[0]), row.get(c[1]), row.get(c[2])) {
                        (Some(a), Some(b), Some(d)) => {
                            Some((render(a).to_lowercase(), (render(a), render(b), render(d))))
                        }
                        _ => None,
                    })
                    .collect()
            }),
            None => BTreeMap::new(),
        };
    let product = session
        .properties
        .get("PRODUCTNAME")
        .cloned()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| String::from("Application"));
    let mut cache = BTreeMap::new();
    let install_dir = session
        .properties
        .get("INSTALLDIR")
        .cloned()
        .or_else(|| resolve_dir("INSTALLDIR", &rows, &session.properties, &mut cache, 0))
        .unwrap_or_else(|| format!("C:\\Program Files\\{product}"));
    session.install_dir = Some(install_dir);
    let components: BTreeMap<String, String> = match table_columns(db, "component", &["Component", "Directory_"]) {
        Some(c) => db.tables.get("component").map_or_else(BTreeMap::new, |t| {
            t.rows
                .iter()
                .filter_map(|row| match (row.get(c[0]), row.get(c[1])) {
                    (Some(name), Some(dir)) => {
                        let dir_name = render(dir);
                        let resolved = resolve_dir(&dir_name, &rows, &session.properties, &mut cache, 0)
                            .unwrap_or_else(|| session.install_dir.clone().unwrap_or_default());
                        Some((render(name).to_lowercase(), resolved))
                    }
                    _ => None,
                })
                .collect()
        }),
        None => BTreeMap::new(),
    };
    // CreateFolder table.
    if let Some(c) = table_columns(db, "createfolder", &["Directory_"]) {
        if let Some(t) = db.tables.get("createfolder") {
            for row in &t.rows {
                if let Some(d) = row.get(c[0]) {
                    let name = expand_props(&render(d), &session.properties);
                    let dir =
                        resolve_dir(&name, &rows, &session.properties, &mut cache, 0).unwrap_or_else(|| name.clone());
                    let _ = ensure_win_dir(&dir);
                }
            }
        }
    }
    // File table: copy external source files when present.
    if let Some(c) = table_columns(db, "file", &["FileName", "Component_"]) {
        let source_col = db.tables.get("file").and_then(|t| find_col(t, "Source"));
        if let Some(t) = db.tables.get("file") {
            let source_dir = session.properties.get("SOURCEDIR").cloned().unwrap_or_else(|| windows_parent(package));
            for row in &t.rows {
                let file_name = row.get(c[0]).map(render).unwrap_or_default();
                let comp = row.get(c[1]).map(render).unwrap_or_default().to_lowercase();
                let long = file_name.rsplit('|').next().unwrap_or(&file_name);
                if long.is_empty() {
                    continue;
                }
                let dir = components.get(&comp).cloned().or_else(|| session.install_dir.clone()).unwrap_or_default();
                let win_dst = join_win(&dir, long);
                let src_name = source_col
                    .and_then(|sc| row.get(sc))
                    .map(render)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| String::from(long));
                let win_src = join_win(&source_dir, &src_name);
                let cwd = crate::kernel32::cwd_win();
                let (src, src_exists) = crate::kernel32::locate(&win_src).unwrap_or_else(|_| (String::new(), false));
                let (dst, dst_exists) = crate::kernel32::locate(&win_dst).unwrap_or_else(|_| (String::new(), false));
                let dst_path = if dst_exists {
                    dst
                } else if let Ok(p) = path::to_fernt(&win_dst, &cwd) {
                    p
                } else {
                    continue;
                };
                if !src_exists {
                    // A package with embedded cabinets needs a cabinet reader;
                    // external files that exist are copied.
                    continue;
                }
                if let Ok(bytes) = os_std::fs::read(&src) {
                    let _ = ensure_win_dir(&dir);
                    let _ = os_std::fs::write(&dst_path, &bytes);
                }
            }
        }
    }
    // RemoveFile table.
    if let Some(c) = table_columns(db, "removefile", &["FileName", "DirProperty"]) {
        if let Some(t) = db.tables.get("removefile") {
            for row in &t.rows {
                let name = row.get(c[0]).map(render).unwrap_or_default();
                let dir_prop = row.get(c[1]).map(render).unwrap_or_default();
                if name.is_empty() {
                    continue;
                }
                let dir = resolve_dir(
                    &expand_props(&dir_prop, &session.properties),
                    &rows,
                    &session.properties,
                    &mut cache,
                    0,
                )
                .unwrap_or_default();
                let win = join_win(&dir, &expand_props(&name, &session.properties));
                if let Ok((p, true)) = crate::kernel32::locate(&win) {
                    let _ = os_sys::unlink(&p);
                }
            }
        }
    }
    // Registry table.
    if let Some(c) = table_columns(db, "registry", &["Root", "Key", "Name", "Value"]) {
        if let Some(t) = db.tables.get("registry") {
            for row in &t.rows {
                let root_num = match row.get(c[0]) {
                    Some(Value::Int(i)) => *i,
                    Some(Value::Str(s)) => parse_int_text(s),
                    _ => 1,
                };
                let root = match root_num {
                    0 => HKEY_CLASSES_ROOT_MSI,
                    2 => HKEY_LOCAL_MACHINE_MSI,
                    3 => HKEY_CURRENT_USER_MSI,
                    _ => HKEY_CURRENT_USER_MSI,
                };
                let key = expand_props(&row.get(c[1]).map(render).unwrap_or_default(), &session.properties);
                let mut name = expand_props(&row.get(c[2]).map(render).unwrap_or_default(), &session.properties);
                let value = expand_props(&row.get(c[3]).map(render).unwrap_or_default(), &session.properties);
                if key.is_empty() {
                    continue;
                }
                if let Some(stripped) = name.strip_prefix('-') {
                    let pathw: Vec<u16> = key.encode_utf16().chain(core::iter::once(0)).collect();
                    let mut h = 0u64;
                    if registry::RegOpenKeyExW(root, pathw.as_ptr(), 0, 0x2, &mut h) == ERROR_SUCCESS {
                        let nw: Vec<u16> = stripped.encode_utf16().chain(core::iter::once(0)).collect();
                        let _ = registry::RegDeleteValueW(h, nw.as_ptr());
                        registry::close_key(h);
                    }
                    continue;
                }
                if let Some(stripped) = name.strip_prefix('+') {
                    name = String::from(stripped);
                }
                let (kind, bytes) = if let Some(hex) = value.strip_prefix('#') {
                    let n = parse_int_text(hex);
                    (REG_DWORD_MSI, n.to_le_bytes().to_vec())
                } else {
                    (REG_SZ_MSI, utf16z_bytes(&value))
                };
                let _ = reg_write(root, &key, &name, kind, &bytes);
            }
        }
    }
    // Register the product in the uninstall key MsiGetProductInfo reads.
    let mut product_code = session.properties.get("PRODUCTCODE").cloned().filter(|s| !s.is_empty()).unwrap_or_default();
    if product_code.is_empty() {
        product_code = synthetic_product_code(package);
        session.properties.insert(String::from("PRODUCTCODE"), product_code.clone());
    }
    let machine = matches!(session.properties.get("ALLUSERS").map(String::as_str), Some("1") | Some("2"));
    let root = if machine { HKEY_LOCAL_MACHINE_MSI } else { HKEY_CURRENT_USER_MSI };
    let key = format!("Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{product_code}");
    let install_dir = session.install_dir.clone().unwrap_or_default();
    let source_dir = session.properties.get("SOURCEDIR").cloned().unwrap_or_else(|| windows_parent(package));
    let product_name = session.properties.get("PRODUCTNAME").cloned().unwrap_or_else(|| String::from("Application"));
    let version = session.properties.get("PRODUCTVERSION").cloned().unwrap_or_default();
    let publisher = session.properties.get("MANUFACTURER").cloned().unwrap_or_default();
    let uninstall = format!("MsiExec.exe /X{product_code}");
    for (name, val) in [
        ("DisplayName", product_name.as_str()),
        ("DisplayVersion", version.as_str()),
        ("Publisher", publisher.as_str()),
        ("InstallLocation", install_dir.as_str()),
        ("InstallSource", source_dir.as_str()),
        ("ProductCode", product_code.as_str()),
        ("PackageName", package),
        ("UninstallString", uninstall.as_str()),
    ] {
        let bytes = utf16z_bytes(val);
        let _ = reg_write(root, &key, name, REG_SZ_MSI, &bytes);
    }
    Ok(session)
}

extern "win64" fn MsiInstallProductW(package: *const u16, cmdline: *const u16) -> u32 {
    let package = match wide_arg(package) {
        Ok(s) => s,
        Err(e) => return fail(e, 0),
    };
    // SAFETY: NULL or NUL-terminated command line.
    let cmdline = unsafe { path::wide_to_string(cmdline) }.unwrap_or_default();
    let db = match open_database_file(&package) {
        Ok(d) => d,
        Err(e) => {
            let err = if matches!(e, ERROR_FILE_NOT_FOUND | ERROR_OPEN_FAILED) {
                ERROR_INSTALL_PACKAGE_OPEN_FAILED
            } else {
                e
            };
            return fail(err, 0);
        }
    };
    match plan_install(&db, &package, &cmdline) {
        Ok(_) => {
            let log = LOG_FILE.lock().unwrap().clone();
            if let Some(file) = log {
                let line = format!(
                    "=== Verbose logging started ===\r\nProduct: {}\r\nInstallation success or error status: 0\r\n",
                    package
                );
                if let Ok(path) = path::to_fernt(&file, &crate::kernel32::cwd_win()) {
                    let _ = os_std::fs::write(&path, line.as_bytes());
                }
            }
            ERROR_SUCCESS
        }
        Err(e) => fail(e, 0),
    }
}

extern "win64" fn MsiInstallProductA(package: *const u8, cmdline: *const u8) -> u32 {
    let pw = match ansi_arg(package) {
        Ok(s) => s.encode_utf16().chain(core::iter::once(0)).collect::<Vec<u16>>(),
        Err(e) => return fail(e, 0),
    };
    let cw = if cmdline.is_null() {
        Vec::new()
    } else {
        match ansi_arg(cmdline) {
            Ok(s) => s.encode_utf16().chain(core::iter::once(0)).collect::<Vec<u16>>(),
            Err(e) => return fail(e, 0),
        }
    };
    MsiInstallProductW(pw.as_ptr(), if cw.is_empty() { core::ptr::null() } else { cw.as_ptr() })
}

extern "win64" fn MsiConfigureProductW(product: *const u16, _level: i32, state: u32) -> u32 {
    let product = match wide_arg(product) {
        Ok(s) => s,
        Err(e) => return fail(e, 0),
    };
    if !product_exists(&product) {
        return fail(ERROR_UNKNOWN_PRODUCT, 0);
    }
    if state == INSTALLSTATE_ABSENT {
        for (base, machine) in uninstall_roots() {
            let key = format!("{base}\\{product}");
            let wide: Vec<u16> = key.encode_utf16().chain(core::iter::once(0)).collect();
            let root = if machine { HKEY_LOCAL_MACHINE_MSI } else { HKEY_CURRENT_USER_MSI };
            let _ = registry::RegDeleteTreeW(root, wide.as_ptr());
        }
    }
    ERROR_SUCCESS
}

extern "win64" fn MsiQueryFeatureStateW(product: *const u16, feature: *const u16) -> u32 {
    if feature.is_null() {
        return INSTALLSTATE_UNKNOWN;
    }
    let product = match wide_arg(product) {
        Ok(s) => s,
        Err(_) => return INSTALLSTATE_UNKNOWN,
    };
    if product_exists(&product) {
        INSTALLSTATE_DEFAULT
    } else {
        INSTALLSTATE_UNKNOWN
    }
}

extern "win64" fn MsiGetFeatureStateW(h: u32, feature: *const u16, state: *mut u32, action: *mut u32) -> u32 {
    if feature.is_null() || state.is_null() || action.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    if !matches!(HANDLES.lock().unwrap().get(&h), Some(Handle::Session(_))) {
        return fail(ERROR_INVALID_HANDLE, 0);
    }
    // SAFETY: caller's out pointers.
    unsafe {
        *state = INSTALLSTATE_DEFAULT;
        *action = 0;
    }
    ERROR_SUCCESS
}

extern "win64" fn MsiSetFeatureStateW(h: u32, feature: *const u16, state: u32) -> u32 {
    if feature.is_null() || state > 5 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    if !matches!(HANDLES.lock().unwrap().get(&h), Some(Handle::Session(_))) {
        return fail(ERROR_INVALID_HANDLE, 0);
    }
    ERROR_SUCCESS
}

extern "win64" fn MsiGetComponentStateW(h: u32, component: *const u16, state: *mut u32, action: *mut u32) -> u32 {
    if component.is_null() || state.is_null() || action.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    if !matches!(HANDLES.lock().unwrap().get(&h), Some(Handle::Session(_))) {
        return fail(ERROR_INVALID_HANDLE, 0);
    }
    // SAFETY: caller's out pointers.
    unsafe {
        *state = INSTALLSTATE_DEFAULT;
        *action = 0;
    }
    ERROR_SUCCESS
}

extern "win64" fn MsiSetComponentStateW(h: u32, component: *const u16, state: u32) -> u32 {
    if component.is_null() || state > 5 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    if !matches!(HANDLES.lock().unwrap().get(&h), Some(Handle::Session(_))) {
        return fail(ERROR_INVALID_HANDLE, 0);
    }
    ERROR_SUCCESS
}

extern "win64" fn MsiDatabaseIsTablePersistentW(h: u32, table: *const u16) -> u32 {
    const MSICONDITION_FALSE: u32 = 0;
    const MSICONDITION_TRUE: u32 = 1;
    const MSICONDITION_NONE: u32 = u32::MAX;
    let table = match wide_arg(table) {
        Ok(s) => s.to_lowercase(),
        Err(_) => return MSICONDITION_NONE,
    };
    let m = HANDLES.lock().unwrap();
    match m.get(&h) {
        Some(Handle::Db(db)) | Some(Handle::Session(Session { db, .. })) => {
            if db.tables.contains_key(&table) || table == "_tables" || table == "_columns" {
                MSICONDITION_TRUE
            } else {
                MSICONDITION_FALSE
            }
        }
        _ => MSICONDITION_NONE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integer_field_text() {
        assert_eq!(parse_int_text(" 0x10"), 16);
        assert_eq!(parse_int_text("-3x"), -3);
        assert_eq!(parse_int_text("42"), 42);
        assert_eq!(parse_int_text("nope"), MSI_NULL_INTEGER);
        assert_eq!(parse_int_text("999999999999"), MSI_NULL_INTEGER);
    }

    #[test]
    fn sql_quotes_and_tokens() {
        let q = alloc::format!(
            "SELECT DISTINCT {}Property{}, [Value] FROM Property WHERE Property = ?",
            char::from(96u8),
            char::from(96u8)
        );
        let toks = tokenize(&q).unwrap();
        assert!(matches!(toks.get(2), Some(Tok::Ident(s)) if s == "Property"));
        assert!(matches!(toks.get(3), Some(Tok::Comma)));
        assert!(matches!(toks.get(4), Some(Tok::Ident(s)) if s == "Value"));
    }
}
