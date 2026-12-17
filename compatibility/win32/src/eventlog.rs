//! The event log. FerNT has no event log service; an event source writes
//! each report as one line to the process's error stream (the system
//! console when nothing else is attached), the way OutputDebugString does:
//! `[event] <source> <type> <id>: <strings>`. The process also keeps its
//! reports as the Application log that OpenEventLog/ReadEventLog read
//! back as EVENTLOGRECORDs; other logs are empty. BackupEventLog and
//! ClearEventLog's backup write the Windows EVT file format (ELF_LOGFILE_HEADER
//! and EVENTLOGRECORDs), and OpenBackupEventLog reads such files back.
//! Remote event logs are not supported.
#![allow(non_snake_case)]
use crate::{error::*, kernel32::fail, path};
use alloc::{
    collections::{BTreeMap, VecDeque},
    string::String,
    vec::Vec,
};
use os_std::sync::Mutex;

/// Open event sources by handle. Event log handles are not kernel
/// handles on Windows either: they are closed with DeregisterEventSource.
static SOURCES: Mutex<BTreeMap<u64, String>> = Mutex::new(BTreeMap::new());
static NEXT: Mutex<u64> = Mutex::new(0x7e00_0004);

/// A reported event: source, type, id, category, strings, time (seconds
/// since 1970).
#[derive(Clone)]
struct Record {
    source: String,
    kind: u16,
    id: u32,
    category: u16,
    strings: Vec<String>,
    /// The event's binary data (ReportEvent's lpRawData).
    data: Vec<u8>,
    time: u32,
}

/// One log: records oldest first. Like a Windows log that overwrites as
/// needed, the Application log keeps the newest LOG_LIMIT records; record
/// numbers stay those they were given (the oldest kept is `first`).
struct Log {
    records: VecDeque<Record>,
    first: u32,
    /// Binary data bytes the kept records hold.
    data_bytes: usize,
}

impl Log {
    fn new(first: u32) -> Self {
        Log { records: VecDeque::new(), first, data_bytes: 0 }
    }
}

/// Logs by id: APP_LOG is the process's Application log; a backup log's
/// id is its event log handle.
const APP_LOG: u64 = 0;
static LOGS: Mutex<BTreeMap<u64, Log>> = Mutex::new(BTreeMap::new());
const LOG_LIMIT: usize = 4096;
/// Binary data per event (Windows' records hold at most 64 KiB) and in all
/// kept records together.
const DATA_LIMIT: usize = 0xFF00;
const DATA_BUDGET: usize = 16 << 20;

/// An open event log reader: its log id (None is an empty log such as
/// System) and next record to read forwards, or backwards when reading back.
#[derive(Clone, Copy)]
struct Reader {
    log: Option<u64>,
    pos: Option<u32>,
}
static READERS: Mutex<BTreeMap<u64, Reader>> = Mutex::new(BTreeMap::new());

fn next_handle() -> u64 {
    let mut next = NEXT.lock().unwrap();
    let h = *next;
    *next += 4;
    h
}

extern "win64" fn RegisterEventSourceW(server: *const u16, source: *const u16) -> u64 {
    // SAFETY: NULL or NUL-terminated strings.
    let (server, source) = unsafe { (path::wide_to_string(server), path::wide_to_string(source)) };
    if server.is_some_and(|s| !s.is_empty()) {
        return fail(ERROR_NOT_SUPPORTED, 0);
    }
    let Some(source) = source.filter(|s| !s.is_empty()) else { return fail(ERROR_INVALID_PARAMETER, 0) };
    let h = next_handle();
    SOURCES.lock().unwrap().insert(h, source);
    h
}

/// RegisterEventSourceA: ANSI is UTF-8.
extern "win64" fn RegisterEventSourceA(server: *const u8, source: *const u8) -> u64 {
    // SAFETY: NULL or NUL-terminated strings.
    let (server, source) = unsafe { (path::ansi_to_string(server), path::ansi_to_string(source)) };
    let wide = |s: Option<String>| s.map(|s| s.encode_utf16().chain([0]).collect::<Vec<u16>>());
    let (server, source) = (wide(server), wide(source));
    RegisterEventSourceW(
        server.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
        source.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
    )
}

/// ReportEventA: the strings widened (ANSI is UTF-8), then ReportEventW.
#[allow(clippy::too_many_arguments)]
extern "win64" fn ReportEventA(
    h: u64,
    kind: u16,
    category: u16,
    id: u32,
    user: *const u8,
    count: u16,
    size: u32,
    strings: *const u64,
    data: *const u8,
) -> i32 {
    if count > 0 && strings.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let wide: Vec<Vec<u16>> = (0..count as usize)
        .map(|i| {
            // SAFETY: the caller's array of `count` string pointers.
            let p = unsafe { *strings.add(i) } as *const u8;
            // SAFETY: a NUL-terminated string.
            unsafe { path::ansi_to_string(p) }.unwrap_or_default().encode_utf16().chain([0]).collect()
        })
        .collect();
    let ptrs: Vec<u64> = wide.iter().map(|w| w.as_ptr() as u64).collect();
    ReportEventW(
        h,
        kind,
        category,
        id,
        user,
        count,
        size,
        if count > 0 { ptrs.as_ptr() } else { core::ptr::null() },
        data,
    )
}

extern "win64" fn DeregisterEventSource(h: u64) -> i32 {
    match SOURCES.lock().unwrap().remove(&h) {
        Some(_) => 1,
        None => fail(ERROR_INVALID_HANDLE, 0),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) extern "win64" fn ReportEventW(
    h: u64,
    kind: u16,
    category: u16,
    id: u32,
    _user: *const u8,
    count: u16,
    size: u32,
    strings: *const u64,
    data: *const u8,
) -> i32 {
    let Some(source) = SOURCES.lock().unwrap().get(&h).cloned() else { return fail(ERROR_INVALID_HANDLE, 0) };
    let code = kind;
    let kind = match kind {
        0 => "success",
        1 => "error",
        2 => "warning",
        4 => "information",
        8 => "audit-success",
        0x10 => "audit-failure",
        _ => return fail(ERROR_INVALID_PARAMETER, 0),
    };
    if (count != 0 && strings.is_null()) || (size != 0 && data.is_null()) || size as usize > DATA_LIMIT {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: the caller's `size` bytes of binary data.
    let data =
        if size == 0 { Vec::new() } else { unsafe { core::slice::from_raw_parts(data, size as usize) }.to_vec() };
    let text: Vec<String> = (0..count as usize)
        // SAFETY: the caller's array of `count` NUL-terminated strings.
        .filter_map(|i| unsafe { path::wide_to_string(*strings.add(i) as *const u16) })
        .collect();
    // The low 16 bits are the event code; the high bits severity and facility.
    os_std::eprintln!("[event] {source} {kind} {}: {}", id & 0xffff, text.join(" | "));
    let time = (os_sys::clock(fernt_abi::CLOCK_REALTIME).unwrap_or(0) / 1_000_000_000) as u32;
    let mut logs = LOGS.lock().unwrap();
    let log = logs.entry(APP_LOG).or_insert_with(|| Log::new(1));
    // The oldest records make room, by count and by data size.
    while log.records.len() == LOG_LIMIT || (!log.records.is_empty() && log.data_bytes + data.len() > DATA_BUDGET) {
        if let Some(old) = log.records.pop_front() {
            log.data_bytes -= old.data.len();
        }
        log.first += 1;
    }
    log.data_bytes += data.len();
    log.records.push_back(Record { source, kind: code, id, category, strings: text, data, time });
    1
}

fn open_log(server: Option<String>, source: Option<String>) -> u64 {
    if server.is_some_and(|s| !s.is_empty()) {
        return fail(ERROR_NOT_SUPPORTED, 0);
    }
    let Some(source) = source.filter(|s| !s.is_empty()) else { return fail(ERROR_INVALID_PARAMETER, 0) };
    // Unknown names open the Application log, as on Windows.
    let application = !["system", "security", "setup"].contains(&source.to_ascii_lowercase().as_str());
    let h = next_handle();
    READERS.lock().unwrap().insert(h, Reader { log: if application { Some(APP_LOG) } else { None }, pos: None });
    h
}

extern "win64" fn OpenEventLogW(server: *const u16, source: *const u16) -> u64 {
    // SAFETY: NULL or NUL-terminated strings.
    unsafe { open_log(path::wide_to_string(server), path::wide_to_string(source)) }
}

extern "win64" fn OpenEventLogA(server: *const u8, source: *const u8) -> u64 {
    // SAFETY: NULL or NUL-terminated strings.
    unsafe { open_log(path::ansi_to_string(server), path::ansi_to_string(source)) }
}

fn current_windows_dir() -> String {
    path::to_windows(os_std::env::current_dir().map(|p| String::from(p.as_str())).unwrap_or_default().as_str())
}

fn read_win_file(name: &str) -> Result<Vec<u8>, u32> {
    let cwd = current_windows_dir();
    let fernt = path::to_fernt(name, &cwd)?;
    let (p, exists) = path::resolve(&fernt)?;
    if !exists {
        return Err(ERROR_FILE_NOT_FOUND);
    }
    os_std::fs::read(&p).map_err(|e| e.raw_os_error().map_or(ERROR_GEN_FAILURE, errno_to_win32))
}

fn write_win_file(name: &str, data: &[u8]) -> Result<(), u32> {
    let cwd = current_windows_dir();
    let fernt = path::to_fernt(name, &cwd)?;
    let (p, _) = path::resolve(&fernt)?;
    os_std::fs::write(&p, data).map_err(|e| e.raw_os_error().map_or(ERROR_GEN_FAILURE, errno_to_win32))
}

/// EVENTLOGRECORD: the 56-byte header, source and computer names, the
/// strings, no SID or data, and the length again at the end.
fn record_bytes(number: u32, r: &Record) -> Vec<u8> {
    let wide = |s: &str| -> Vec<u8> { s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect() };
    let mut names = wide(&r.source);
    names.extend(wide(&crate::accounts::computer_name()));
    while names.len() % 4 != 0 {
        names.push(0);
    }
    let strings: Vec<u8> = r.strings.iter().flat_map(|s| wide(s)).collect();
    let string_offset = 56 + names.len();
    let data_offset = string_offset + strings.len();
    let mut total = data_offset + r.data.len() + 4;
    total = total.next_multiple_of(4);
    let mut b = Vec::with_capacity(total);
    for v in [total as u32, 0x654c_664c, number, r.time, r.time, r.id] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    for v in [r.kind, r.strings.len() as u16, r.category, 0] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    // ClosingRecordNumber, StringOffset, UserSidLength, UserSidOffset,
    // DataLength, DataOffset.
    for v in [0, string_offset as u32, 0, 0, r.data.len() as u32, data_offset as u32] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    b.extend_from_slice(&names);
    b.extend_from_slice(&strings);
    b.extend_from_slice(&r.data);
    b.resize(total - 4, 0);
    b.extend_from_slice(&(total as u32).to_le_bytes());
    b
}

/// The ANSI EVENTLOGRECORD: names and strings in UTF-8 (FerNT's ANSI
/// code page), with the same header and offsets.
fn record_bytes_a(number: u32, r: &Record) -> Vec<u8> {
    let ansi = |s: &str| -> Vec<u8> { s.as_bytes().iter().copied().chain(core::iter::once(0)).collect() };
    let mut names = ansi(&r.source);
    names.extend(ansi(&crate::accounts::computer_name()));
    while names.len() % 4 != 0 {
        names.push(0);
    }
    let strings: Vec<u8> = r.strings.iter().flat_map(|s| ansi(s)).collect();
    let string_offset = 56 + names.len();
    let data_offset = string_offset + strings.len();
    let mut total = data_offset + r.data.len() + 4;
    total = total.next_multiple_of(4);
    let mut b = Vec::with_capacity(total);
    for v in [total as u32, 0x654c_664c, number, r.time, r.time, r.id] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    for v in [r.kind, r.strings.len() as u16, r.category, 0] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    for v in [0, string_offset as u32, 0, 0, r.data.len() as u32, data_offset as u32] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    b.extend_from_slice(&names);
    b.extend_from_slice(&strings);
    b.extend_from_slice(&r.data);
    b.resize(total - 4, 0);
    b.extend_from_slice(&(total as u32).to_le_bytes());
    b
}

/// The Windows EVT file format: ELF_LOGFILE_HEADER (48 bytes) followed by
/// the kept EVENTLOGRECORDs.
fn evt_file(log: &Log) -> Vec<u8> {
    const EVT_HEADER_SIZE: u32 = 48;
    const EVT_FLAGS_ARCHIVE: u32 = 0x8;
    let mut records = Vec::new();
    for (i, r) in log.records.iter().enumerate() {
        records.extend_from_slice(&record_bytes(log.first.wrapping_add(i as u32), r));
    }
    let end = EVT_HEADER_SIZE + records.len() as u32;
    let mut out = Vec::with_capacity(end as usize);
    for v in [
        EVT_HEADER_SIZE,
        0x654c_664c, // signature "LfLe"
        1,
        1,
        EVT_HEADER_SIZE, // oldest record offset
        end,             // end of file record offset
        log.first.wrapping_add(log.records.len() as u32),
        log.first,
        end.max(0x10000), // maximum file size
        EVT_FLAGS_ARCHIVE,
        0, // retention
        EVT_HEADER_SIZE,
    ] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out.extend_from_slice(&records);
    out
}

fn read_wide_at(data: &[u8], mut at: usize, end: usize) -> Option<(String, usize)> {
    let end = end.min(data.len());
    if at >= end {
        return Some((String::new(), at));
    }
    let mut units = Vec::new();
    while at + 2 <= end {
        let u = u16::from_le_bytes([data[at], data[at + 1]]);
        at += 2;
        if u == 0 {
            return Some((String::from_utf16_lossy(&units), at));
        }
        units.push(u);
    }
    None
}

/// Parses an EVT file (header and EVENTLOGRECORDs) into a log.
fn parse_evt(data: &[u8]) -> Result<Log, u32> {
    const EVT_HEADER_SIZE: usize = 48;
    const ERROR_INVALID_DATA_OR_BAD_FILE: u32 = 13;
    const BAD: u32 = ERROR_INVALID_DATA_OR_BAD_FILE;
    let u32_at =
        |off: usize| -> Option<u32> { data.get(off..off + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])) };
    let u16_at = |off: usize| -> Option<u16> { data.get(off..off + 2).map(|b| u16::from_le_bytes([b[0], b[1]])) };
    if data.len() < EVT_HEADER_SIZE
        || u32_at(0) != Some(EVT_HEADER_SIZE as u32)
        || u32_at(4) != Some(0x654c_664c)
        || u32_at(8) != Some(1)
        || u32_at(12) != Some(1)
    {
        return Err(BAD);
    }
    let start = u32_at(16).ok_or(BAD)? as usize;
    let end = u32_at(20).ok_or(BAD)? as usize;
    let oldest = u32_at(28).ok_or(BAD)?;
    if start < EVT_HEADER_SIZE || end < start || end > data.len() {
        return Err(BAD);
    }
    let mut log = Log::new(oldest);
    let mut off = start;
    while off < end {
        if off + 56 > end {
            return Err(BAD);
        }
        let total = u32_at(off).ok_or(BAD)? as usize;
        if total < 56 || off + total > end || u32_at(off + 4) != Some(0x654c_664c) {
            return Err(BAD);
        }
        let number = u32_at(off + 8).ok_or(BAD)?;
        let time_gen = u32_at(off + 12).ok_or(BAD)?;
        let time_written = u32_at(off + 16).ok_or(BAD)?;
        let id = u32_at(off + 20).ok_or(BAD)?;
        let kind = u16_at(off + 24).ok_or(BAD)?;
        let num_strings = u16_at(off + 26).ok_or(BAD)? as usize;
        let category = u16_at(off + 28).ok_or(BAD)?;
        let string_offset = u32_at(off + 36).ok_or(BAD)? as usize;
        let data_len = u32_at(off + 48).ok_or(BAD)? as usize;
        let data_offset = u32_at(off + 52).ok_or(BAD)? as usize;
        let rec_end = off + total;
        let strings_off = off.checked_add(string_offset).ok_or(BAD)?;
        if strings_off > rec_end {
            return Err(BAD);
        }
        // Source and computer names follow the fixed header.
        let (source, after_source) = read_wide_at(data, off + 56, rec_end).ok_or(BAD)?;
        let (_computer, _) = read_wide_at(data, after_source, rec_end).ok_or(BAD)?;
        let mut strings = Vec::with_capacity(num_strings);
        let mut at = strings_off;
        for _ in 0..num_strings {
            let (s, next) = read_wide_at(data, at, rec_end).ok_or(BAD)?;
            strings.push(s);
            at = next;
        }
        let data_start = off.checked_add(data_offset).ok_or(BAD)?;
        let data_end = data_start.checked_add(data_len).ok_or(BAD)?;
        if data_end > rec_end {
            return Err(BAD);
        }
        log.data_bytes += data_len;
        log.records.push_back(Record {
            source,
            kind,
            id,
            category,
            strings,
            data: data[data_start..data_end].to_vec(),
            time: time_written,
        });
        let _ = number;
        let _ = time_gen;
        off = rec_end;
    }
    Ok(log)
}

fn log_from_reader(logs: &BTreeMap<u64, Log>, reader: &Reader) -> Option<Log> {
    // A copy is only made for backup handles; the Application log is read
    // directly where it is needed. This helper is used by backup writes.
    match reader.log {
        None => Some(Log::new(1)),
        Some(id) => logs.get(&id).cloned(),
    }
}

impl Clone for Log {
    fn clone(&self) -> Self {
        Log { records: self.records.clone(), first: self.first, data_bytes: self.data_bytes }
    }
}

fn backup_log(h: u64, filename: &str) -> i32 {
    if filename.is_empty() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let reader = match READERS.lock().unwrap().get(&h).copied() {
        Some(r) => r,
        None => return fail(ERROR_INVALID_HANDLE, 0),
    };
    let bytes = {
        let logs = LOGS.lock().unwrap();
        let log = match log_from_reader(&logs, &reader) {
            Some(l) => l,
            None => Log::new(1),
        };
        evt_file(&log)
    };
    match write_win_file(filename, &bytes) {
        Ok(()) => 1,
        Err(e) => fail(e, 0),
    }
}

extern "win64" fn BackupEventLogW(h: u64, filename: *const u16) -> i32 {
    // SAFETY: NULL or a NUL-terminated filename.
    let Some(name) = (unsafe { path::wide_to_string(filename) }) else { return fail(ERROR_INVALID_PARAMETER, 0) };
    backup_log(h, &name)
}

extern "win64" fn BackupEventLogA(h: u64, filename: *const u8) -> i32 {
    // SAFETY: NULL or a NUL-terminated filename.
    let Some(name) = (unsafe { path::ansi_to_string(filename) }) else { return fail(ERROR_INVALID_PARAMETER, 0) };
    backup_log(h, &name)
}

fn open_backup(server: Option<String>, filename: Option<String>) -> u64 {
    if server.is_some_and(|s| !s.is_empty()) {
        return fail(ERROR_NOT_SUPPORTED, 0);
    }
    let Some(filename) = filename.filter(|s| !s.is_empty()) else { return fail(ERROR_INVALID_PARAMETER, 0) };
    let data = match read_win_file(&filename) {
        Ok(d) => d,
        Err(e) => return fail(e, 0),
    };
    let log = match parse_evt(&data) {
        Ok(l) => l,
        Err(e) => return fail(e, 0),
    };
    let h = next_handle();
    LOGS.lock().unwrap().insert(h, log);
    READERS.lock().unwrap().insert(h, Reader { log: Some(h), pos: None });
    h
}

extern "win64" fn OpenBackupEventLogW(server: *const u16, filename: *const u16) -> u64 {
    // SAFETY: NULL or NUL-terminated strings.
    unsafe { open_backup(path::wide_to_string(server), path::wide_to_string(filename)) }
}

extern "win64" fn OpenBackupEventLogA(server: *const u8, filename: *const u8) -> u64 {
    // SAFETY: NULL or NUL-terminated strings.
    unsafe { open_backup(path::ansi_to_string(server), path::ansi_to_string(filename)) }
}

extern "win64" fn CloseEventLog(h: u64) -> i32 {
    let Some(reader) = READERS.lock().unwrap().remove(&h) else { return fail(ERROR_INVALID_HANDLE, 0) };
    if let Some(id) = reader.log {
        if id != APP_LOG {
            LOGS.lock().unwrap().remove(&id);
        }
    }
    1
}

const EVENTLOG_SEQUENTIAL_READ: u32 = 1;
const EVENTLOG_SEEK_READ: u32 = 2;
const EVENTLOG_FORWARDS_READ: u32 = 4;
const EVENTLOG_BACKWARDS_READ: u32 = 8;
const ERROR_HANDLE_EOF_: u32 = 38;

/// ReadEventLogW/A: whole records into the buffer, sequentially or from a
/// record number, forwards or backwards, UTF-16 or UTF-8. ERROR_HANDLE_EOF
/// past the last; a buffer too small for the next record reports the size
/// it needs.
#[allow(clippy::too_many_arguments)]
fn read_event_log(
    h: u64,
    flags: u32,
    offset: u32,
    buf: *mut u8,
    size: u32,
    read: *mut u32,
    needed: *mut u32,
    wide: bool,
) -> i32 {
    let forwards = flags & EVENTLOG_FORWARDS_READ != 0;
    let backwards = flags & EVENTLOG_BACKWARDS_READ != 0;
    let seek = flags & EVENTLOG_SEEK_READ != 0;
    if forwards == backwards
        || seek == (flags & EVENTLOG_SEQUENTIAL_READ != 0)
        || buf.is_null()
        || read.is_null()
        || needed.is_null()
    {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // The handle's position is read and advanced under one lock, so two
    // threads reading through it never return the same records.
    let mut readers = READERS.lock().unwrap();
    let Some(reader) = readers.get(&h).copied() else { return fail(ERROR_INVALID_HANDLE, 0) };
    let empty = Log::new(1);
    let logs_guard = reader.log.map(|_| LOGS.lock().unwrap());
    let log: &Log = logs_guard.as_ref().and_then(|g| reader.log.and_then(|id| g.get(&id))).unwrap_or(&empty);
    // Records first..=last exist; ones overwritten since cannot be read.
    let (first, count) = (log.first, log.records.len() as u32);
    let last = first + count - 1;
    if seek && count > 0 && !(first..=last).contains(&offset) {
        drop(logs_guard);
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let mut next = if seek { offset } else { reader.pos.unwrap_or(if forwards { first } else { last }) };
    // A sequential reader overtaken by overwriting resumes at the oldest.
    if forwards && next < first {
        next = first;
    }
    let mut out = Vec::new();
    while count > 0 && (first..=last).contains(&next) {
        let idx = (next - first) as usize;
        let r = if wide { record_bytes(next, &log.records[idx]) } else { record_bytes_a(next, &log.records[idx]) };
        if out.len() + r.len() > size as usize {
            if out.is_empty() {
                // SAFETY: the caller's out values.
                unsafe {
                    *read = 0;
                    *needed = r.len() as u32;
                }
                return fail(ERROR_INSUFFICIENT_BUFFER, 0);
            }
            break;
        }
        out.extend_from_slice(&r);
        next = if forwards { next + 1 } else { next - 1 };
    }
    drop(logs_guard);
    // Only a read that returns records moves the position: an empty log
    // read backwards must not leave the reader past events reported later.
    if out.is_empty() {
        return fail(ERROR_HANDLE_EOF_, 0);
    }
    readers.insert(h, Reader { log: reader.log, pos: Some(next) });
    drop(readers);
    // SAFETY: the caller's buffer of `size` bytes and out values.
    unsafe {
        core::ptr::copy_nonoverlapping(out.as_ptr(), buf, out.len());
        *read = out.len() as u32;
        *needed = 0;
    }
    1
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn ReadEventLogW(
    h: u64,
    flags: u32,
    offset: u32,
    buf: *mut u8,
    size: u32,
    read: *mut u32,
    needed: *mut u32,
) -> i32 {
    read_event_log(h, flags, offset, buf, size, read, needed, true)
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn ReadEventLogA(
    h: u64,
    flags: u32,
    offset: u32,
    buf: *mut u8,
    size: u32,
    read: *mut u32,
    needed: *mut u32,
) -> i32 {
    read_event_log(h, flags, offset, buf, size, read, needed, false)
}

/// An event of the Application log as wevtapi.rs reads it.
#[derive(Clone)]
pub(crate) struct EventView {
    pub number: u32,
    pub source: String,
    pub kind: u16,
    pub id: u32,
    pub category: u16,
    pub strings: Vec<String>,
    pub time: u32,
}

/// The kept Application log records, oldest first.
pub(crate) fn application_events() -> Vec<EventView> {
    let logs = LOGS.lock().unwrap();
    let Some(log) = logs.get(&APP_LOG) else { return Vec::new() };
    log.records
        .iter()
        .enumerate()
        .map(|(i, r)| EventView {
            number: log.first + i as u32,
            source: r.source.clone(),
            kind: r.kind,
            id: r.id,
            category: r.category,
            strings: r.strings.clone(),
            time: r.time,
        })
        .collect()
}

/// Summary of the Application log for wevtapi's EvtGetLogInfo:
/// (record count, oldest record number, oldest time, newest time, EVT file bytes).
pub(crate) fn application_log_summary() -> (u64, u64, Option<u32>, Option<u32>, u64) {
    let logs = LOGS.lock().unwrap();
    let Some(log) = logs.get(&APP_LOG) else { return (0, 1, None, None, 48) };
    let oldest_time = log.records.front().map(|r| r.time);
    let newest_time = log.records.back().map(|r| r.time);
    let mut size = 48usize;
    for (i, r) in log.records.iter().enumerate() {
        size += record_bytes(log.first.wrapping_add(i as u32), r).len();
    }
    (log.records.len() as u64, log.first as u64, oldest_time, newest_time, size as u64)
}

fn reader_log_stats(reader: Reader) -> (u32, u32) {
    let Some(id) = reader.log else { return (1, 0) };
    let logs = LOGS.lock().unwrap();
    match logs.get(&id) {
        Some(log) => (log.first, log.records.len() as u32),
        None => (1, 0),
    }
}

extern "win64" fn GetNumberOfEventLogRecords(h: u64, out: *mut u32) -> i32 {
    if out.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let Some(reader) = READERS.lock().unwrap().get(&h).copied() else { return fail(ERROR_INVALID_HANDLE, 0) };
    let (_, count) = reader_log_stats(reader);
    // SAFETY: the caller's out pointer.
    unsafe { *out = count };
    1
}

extern "win64" fn GetOldestEventLogRecord(h: u64, out: *mut u32) -> i32 {
    if out.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let Some(reader) = READERS.lock().unwrap().get(&h).copied() else { return fail(ERROR_INVALID_HANDLE, 0) };
    let (first, _) = reader_log_stats(reader);
    // SAFETY: the caller's out pointer.
    unsafe { *out = first };
    1
}

extern "win64" fn GetEventLogInformation(h: u64, info_level: u32, buf: *mut u8, size: u32, needed: *mut u32) -> i32 {
    if needed.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    if !READERS.lock().unwrap().contains_key(&h) {
        return fail(ERROR_INVALID_HANDLE, 0);
    }
    // SAFETY: the caller's out pointer; the only defined level is
    // EVENTLOG_FULL_INFO (0), a four-byte EVENTLOG_FULL_INFORMATION.
    unsafe { *needed = 4 };
    if info_level != 0 {
        return fail(124, 0); // ERROR_INVALID_LEVEL
    }
    if buf.is_null() || size < 4 {
        return fail(ERROR_INSUFFICIENT_BUFFER, 0);
    }
    // The overwriting log is never full.
    // SAFETY: the caller's four-byte buffer.
    unsafe { core::ptr::copy_nonoverlapping(0u32.to_le_bytes().as_ptr(), buf, 4) };
    1
}

fn clear_log(h: u64, backup: Option<String>) -> i32 {
    let Some(reader) = READERS.lock().unwrap().get(&h).copied() else { return fail(ERROR_INVALID_HANDLE, 0) };
    if let Some(name) = backup.filter(|s| !s.is_empty()) {
        if backup_log(h, &name) == 0 {
            return 0;
        }
    }
    if let Some(id) = reader.log {
        let mut logs = LOGS.lock().unwrap();
        if let Some(log) = logs.get_mut(&id) {
            log.first = log.first.wrapping_add(log.records.len() as u32);
            log.records.clear();
            log.data_bytes = 0;
        }
    }
    1
}

extern "win64" fn ClearEventLogW(h: u64, backup: *const u16) -> i32 {
    // SAFETY: NULL or a NUL-terminated string.
    clear_log(h, unsafe { path::wide_to_string(backup) }.filter(|s| !s.is_empty()))
}

extern "win64" fn ClearEventLogA(h: u64, backup: *const u8) -> i32 {
    // SAFETY: NULL or a NUL-terminated string.
    clear_log(h, unsafe { path::ansi_to_string(backup) }.filter(|s| !s.is_empty()))
}

extern "win64" fn NotifyChangeEventLog(h: u64, _event: u64) -> i32 {
    if READERS.lock().unwrap().contains_key(&h) {
        1
    } else {
        fail(ERROR_INVALID_HANDLE, 0)
    }
}

pub fn exports() -> Vec<(&'static str, u64)> {
    export_table![
        RegisterEventSourceW,
        RegisterEventSourceA,
        DeregisterEventSource,
        ReportEventW,
        ReportEventA,
        OpenEventLogW,
        OpenEventLogA,
        OpenBackupEventLogW,
        OpenBackupEventLogA,
        BackupEventLogW,
        BackupEventLogA,
        CloseEventLog,
        ReadEventLogW,
        ReadEventLogA,
        GetNumberOfEventLogRecords,
        GetOldestEventLogRecord,
        GetEventLogInformation,
        ClearEventLogW,
        ClearEventLogA,
        NotifyChangeEventLog
    ]
}
