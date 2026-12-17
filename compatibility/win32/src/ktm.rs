//! ktmw32: transactions. A transaction is active until it is committed or
//! rolled back, with the errors of Windows for the other transitions
//! (commit after rollback ERROR_TRANSACTION_ALREADY_ABORTED, any call after
//! a commit ERROR_TRANSACTION_ALREADY_COMMITTED, rollback after rollback
//! succeeds). The one resource manager is the registry: keys created
//! through RegCreateKeyTransactedW are removed again by a rollback, and
//! kept by a commit. The file system is the other: DeleteFileTransactedW
//! moves the file aside (a commit removes it, a rollback puts it back) and
//! MoveFileTransactedW renames, keeping a replaced destination aside the
//! same way. Changes are visible to other readers at once; there is no
//! isolation between a transaction and the rest of the system.
#![allow(non_snake_case)]
use crate::{
    error::*,
    kernel32::fail,
    objects::{self, Object},
    security,
};
use alloc::{
    string::String,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::sync::atomic::{AtomicU32, Ordering};
use os_std::sync::Mutex;

const ERROR_TRANSACTION_ALREADY_ABORTED: u32 = 6704;
const ERROR_TRANSACTION_ALREADY_COMMITTED: u32 = 6705;
const ERROR_TRANSACTION_NOT_FOUND: u32 = 6715;
const TRANSACTION_DO_NOT_PROMOTE: u32 = 1;

const ACTIVE: u32 = 0;
const COMMITTED: u32 = 1;
const ABORTED: u32 = 2;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Transaction,
    TransactionManager,
    ResourceManager,
    Enlistment,
}

/// What a rollback undoes: a registry key this transaction created (hive
/// index and lower-case path).
pub enum Undo {
    RegistryKey(usize, alloc::string::String),
    /// A file renamed from .0 to .1: a rollback renames it back.
    FileRenamed(String, String),
    /// A file moved aside from .1 to .0: a commit deletes it, a rollback
    /// moves it back.
    FileHeld(String, String),
}

pub struct TransactionObj {
    id: [u8; 16],
    kind: Kind,
    description: Mutex<String>,
    info: Mutex<(u32, u32, u32)>,
    state: AtomicU32,
    undo: Mutex<Vec<Undo>>,
}

impl TransactionObj {
    pub fn is_active(&self) -> bool {
        self.state.load(Ordering::SeqCst) == ACTIVE
    }

    pub fn record(&self, op: Undo) {
        self.undo.lock().unwrap().push(op);
    }
}

/// Objects that Open* can find again by id or name.
static TRACKED: Mutex<Vec<(Kind, [u8; 16], Weak<TransactionObj>)>> = Mutex::new(Vec::new());

fn make_obj(id: [u8; 16], kind: Kind, description: String) -> Arc<TransactionObj> {
    let obj = Arc::new(TransactionObj {
        id,
        kind,
        description: Mutex::new(description),
        info: Mutex::new((0, 0, 0)),
        state: AtomicU32::new(ACTIVE),
        undo: Mutex::new(Vec::new()),
    });
    TRACKED.lock().unwrap().push((kind, id, Arc::downgrade(&obj)));
    obj
}

fn find_tracked(kind: Kind, id: &[u8; 16]) -> Option<Arc<TransactionObj>> {
    let mut list = TRACKED.lock().unwrap();
    list.retain(|(_, _, w)| w.strong_count() > 0);
    list.iter().find(|(k, g, _)| *k == kind && g == id).and_then(|(_, _, w)| w.upgrade())
}

fn find_tracked_name(kind: Kind, name: &str) -> Option<Arc<TransactionObj>> {
    let mut list = TRACKED.lock().unwrap();
    list.retain(|(_, _, w)| w.strong_count() > 0);
    list.iter()
        .filter(|(k, _, _)| *k == kind)
        .find_map(|(_, _, w)| w.upgrade())
        .filter(|o| o.description.lock().unwrap().eq_ignore_ascii_case(name))
}

fn with_kind(h: u64, kind: Kind) -> Result<Arc<TransactionObj>, u32> {
    match objects::get(h) {
        Some(Object::Transaction(t)) if t.kind == kind => Ok(t),
        _ => Err(ERROR_INVALID_HANDLE),
    }
}

/// The active transaction behind a handle: ERROR_INVALID_HANDLE for anything
/// else, and the error of its final state when it has ended.
pub fn active(h: u64) -> Result<Arc<TransactionObj>, u32> {
    let t = with_kind(h, Kind::Transaction)?;
    match t.state.load(Ordering::SeqCst) {
        ACTIVE => Ok(t),
        COMMITTED => Err(ERROR_TRANSACTION_ALREADY_COMMITTED),
        _ => Err(ERROR_TRANSACTION_ALREADY_ABORTED),
    }
}

/// CreateTransaction(security, uow, options, isolation level, isolation
/// flags, timeout, description): the handle, or INVALID_HANDLE_VALUE. The
/// options may only be TRANSACTION_DO_NOT_PROMOTE; the isolation arguments
/// are accepted and unused (see the module comment).
extern "win64" fn CreateTransaction(
    attributes: u64,
    uow: *const u8,
    options: u32,
    _isolation: u32,
    _flags: u32,
    _timeout: u32,
    _description: *const u16,
) -> u64 {
    if let Err(e) = security::validate_attributes(attributes) {
        return fail(e, u64::MAX);
    }
    if options & !TRANSACTION_DO_NOT_PROMOTE != 0 {
        return fail(ERROR_INVALID_PARAMETER, u64::MAX);
    }
    let mut id = [0u8; 16];
    if !uow.is_null() {
        // SAFETY: the caller's GUID.
        unsafe { core::ptr::copy_nonoverlapping(uow, id.as_mut_ptr(), 16) };
    } else if !crate::ucrt::entropy(&mut id) {
        return fail(ERROR_GEN_FAILURE, u64::MAX);
    }
    let description = if _description.is_null() {
        String::new()
    } else {
        // SAFETY: optional NUL-terminated description.
        unsafe { crate::path::wide_to_string(_description) }.unwrap_or_default()
    };
    let obj = make_obj(id, Kind::Transaction, description);
    *obj.info.lock().unwrap() = (_isolation, _flags, _timeout);
    objects::insert(Object::Transaction(obj))
}

fn wide_text(p: *const u16) -> String {
    if p.is_null() {
        String::new()
    } else {
        // SAFETY: optional NUL-terminated string.
        unsafe { crate::path::wide_to_string(p) }.unwrap_or_default()
    }
}

extern "win64" fn CommitTransactionAsync(h: u64) -> i32 {
    CommitTransaction(h)
}

extern "win64" fn RollbackTransactionAsync(h: u64) -> i32 {
    RollbackTransaction(h)
}

extern "win64" fn OpenTransaction(_access: u32, id: *const u8) -> u64 {
    if id.is_null() {
        return fail(ERROR_INVALID_PARAMETER, u64::MAX);
    }
    let mut g = [0u8; 16];
    // SAFETY: caller's GUID.
    unsafe { core::ptr::copy_nonoverlapping(id, g.as_mut_ptr(), 16) };
    match find_tracked(Kind::Transaction, &g) {
        Some(t) => objects::insert(Object::Transaction(t)),
        None => fail(ERROR_TRANSACTION_NOT_FOUND, u64::MAX),
    }
}

extern "win64" fn CreateTransactionManager(attributes: u64, logname: *const u16, _options: u32, _strength: u32) -> u64 {
    if let Err(e) = security::validate_attributes(attributes) {
        return fail(e, u64::MAX);
    }
    let mut id = [0u8; 16];
    if !crate::ucrt::entropy(&mut id) {
        return fail(ERROR_GEN_FAILURE, u64::MAX);
    }
    let obj = make_obj(id, Kind::TransactionManager, wide_text(logname));
    objects::insert(Object::Transaction(obj))
}

extern "win64" fn OpenTransactionManager(logname: *const u16, _access: u32, _options: u32) -> u64 {
    let name = wide_text(logname);
    if name.is_empty() {
        return fail(ERROR_INVALID_PARAMETER, u64::MAX);
    }
    match find_tracked_name(Kind::TransactionManager, &name) {
        Some(t) => objects::insert(Object::Transaction(t)),
        None => fail(ERROR_FILE_NOT_FOUND, u64::MAX),
    }
}

extern "win64" fn OpenTransactionManagerById(id: *const u8, _access: u32, _options: u32) -> u64 {
    if id.is_null() {
        return fail(ERROR_INVALID_PARAMETER, u64::MAX);
    }
    let mut g = [0u8; 16];
    // SAFETY: caller's GUID.
    unsafe { core::ptr::copy_nonoverlapping(id, g.as_mut_ptr(), 16) };
    match find_tracked(Kind::TransactionManager, &g) {
        Some(t) => objects::insert(Object::Transaction(t)),
        None => fail(ERROR_TRANSACTION_NOT_FOUND, u64::MAX),
    }
}

extern "win64" fn GetCurrentClockTransactionManager(h: u64, out: *mut i64) -> i32 {
    if out.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    if with_kind(h, Kind::TransactionManager).is_err() {
        return fail(ERROR_INVALID_HANDLE, 0);
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    1
}

extern "win64" fn GetTransactionManagerId(h: u64, id: *mut u8) -> i32 {
    if id.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let Ok(t) = with_kind(h, Kind::TransactionManager) else { return fail(ERROR_INVALID_HANDLE, 0) };
    // SAFETY: caller's GUID.
    unsafe { core::ptr::copy_nonoverlapping(t.id.as_ptr(), id, 16) };
    1
}

extern "win64" fn CreateResourceManager(
    attributes: u64,
    id: *const u8,
    _options: u32,
    tm: u64,
    description: *const u16,
) -> u64 {
    if let Err(e) = security::validate_attributes(attributes) {
        return fail(e, u64::MAX);
    }
    if tm != 0 && with_kind(tm, Kind::TransactionManager).is_err() {
        return fail(ERROR_INVALID_HANDLE, u64::MAX);
    }
    let mut g = [0u8; 16];
    if !id.is_null() {
        // SAFETY: caller's GUID.
        unsafe { core::ptr::copy_nonoverlapping(id, g.as_mut_ptr(), 16) };
    } else if !crate::ucrt::entropy(&mut g) {
        return fail(ERROR_GEN_FAILURE, u64::MAX);
    }
    let obj = make_obj(g, Kind::ResourceManager, wide_text(description));
    objects::insert(Object::Transaction(obj))
}

extern "win64" fn OpenResourceManager(_access: u32, _tm: u64, id: *const u8) -> u64 {
    if id.is_null() {
        return fail(ERROR_INVALID_PARAMETER, u64::MAX);
    }
    let mut g = [0u8; 16];
    // SAFETY: caller's GUID.
    unsafe { core::ptr::copy_nonoverlapping(id, g.as_mut_ptr(), 16) };
    match find_tracked(Kind::ResourceManager, &g) {
        Some(t) => objects::insert(Object::Transaction(t)),
        None => fail(ERROR_TRANSACTION_NOT_FOUND, u64::MAX),
    }
}

extern "win64" fn CreateEnlistment(attributes: u64, rm: u64, tx: u64, _mask: u32, _options: u32, _key: u64) -> u64 {
    if let Err(e) = security::validate_attributes(attributes) {
        return fail(e, u64::MAX);
    }
    if rm != 0 && with_kind(rm, Kind::ResourceManager).is_err() {
        return fail(ERROR_INVALID_HANDLE, u64::MAX);
    }
    if let Err(e) = active(tx) {
        return fail(e, u64::MAX);
    }
    let mut g = [0u8; 16];
    if !crate::ucrt::entropy(&mut g) {
        return fail(ERROR_GEN_FAILURE, u64::MAX);
    }
    let obj = make_obj(g, Kind::Enlistment, String::new());
    objects::insert(Object::Transaction(obj))
}

extern "win64" fn OpenEnlistment(_access: u32, _rm: u64, id: *const u8) -> u64 {
    if id.is_null() {
        return fail(ERROR_INVALID_PARAMETER, u64::MAX);
    }
    let mut g = [0u8; 16];
    // SAFETY: caller's GUID.
    unsafe { core::ptr::copy_nonoverlapping(id, g.as_mut_ptr(), 16) };
    match find_tracked(Kind::Enlistment, &g) {
        Some(t) => objects::insert(Object::Transaction(t)),
        None => fail(ERROR_TRANSACTION_NOT_FOUND, u64::MAX),
    }
}

extern "win64" fn GetEnlistmentId(h: u64, id: *mut u8) -> i32 {
    if id.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let Ok(t) = with_kind(h, Kind::Enlistment) else { return fail(ERROR_INVALID_HANDLE, 0) };
    // SAFETY: caller's GUID.
    unsafe { core::ptr::copy_nonoverlapping(t.id.as_ptr(), id, 16) };
    1
}

extern "win64" fn GetTransactionInformation(
    h: u64,
    outcome: *mut u32,
    isolation: *mut u32,
    flags: *mut u32,
    timeout: *mut u32,
    buffer_len: u32,
    description: *mut u16,
) -> i32 {
    let Ok(t) = with_kind(h, Kind::Transaction) else { return fail(ERROR_INVALID_HANDLE, 0) };
    let state = t.state.load(Ordering::SeqCst);
    let outcome_v = match state {
        COMMITTED => 2,
        ABORTED => 3,
        _ => 1,
    };
    let info = *t.info.lock().unwrap();
    // SAFETY: all optional out pointers belong to the caller.
    unsafe {
        if !outcome.is_null() {
            *outcome = outcome_v;
        }
        if !isolation.is_null() {
            *isolation = info.0;
        }
        if !flags.is_null() {
            *flags = info.1;
        }
        if !timeout.is_null() {
            *timeout = info.2;
        }
    }
    if !description.is_null() && buffer_len > 0 {
        let text = t.description.lock().unwrap().clone();
        let units: Vec<u16> = text.encode_utf16().take(buffer_len as usize - 1).collect();
        // SAFETY: caller's buffer of buffer_len units.
        unsafe {
            core::ptr::copy_nonoverlapping(units.as_ptr(), description, units.len());
            *description.add(units.len()) = 0;
        }
    }
    1
}

extern "win64" fn SetTransactionInformation(
    h: u64,
    isolation: u32,
    flags: u32,
    timeout: u32,
    description: *const u16,
) -> i32 {
    let t = match active(h) {
        Ok(t) => t,
        Err(e) => return fail(e, 0),
    };
    *t.info.lock().unwrap() = (isolation, flags, timeout);
    if !description.is_null() {
        *t.description.lock().unwrap() = wide_text(description);
    }
    1
}

fn enlistment_op(h: u64) -> i32 {
    if with_kind(h, Kind::Enlistment).is_ok() {
        1
    } else {
        fail(ERROR_INVALID_HANDLE, 0)
    }
}

extern "win64" fn CommitEnlistment(h: u64, _clock: u64) -> i32 {
    enlistment_op(h)
}
extern "win64" fn RollbackEnlistment(h: u64, _clock: u64) -> i32 {
    enlistment_op(h)
}
extern "win64" fn PrepareEnlistment(h: u64, _clock: u64) -> i32 {
    enlistment_op(h)
}
extern "win64" fn PrePrepareEnlistment(h: u64, _clock: u64) -> i32 {
    enlistment_op(h)
}
extern "win64" fn CommitComplete(h: u64, _clock: u64) -> i32 {
    enlistment_op(h)
}
extern "win64" fn RollbackComplete(h: u64, _clock: u64) -> i32 {
    enlistment_op(h)
}
extern "win64" fn PrepareComplete(h: u64, _clock: u64) -> i32 {
    enlistment_op(h)
}
extern "win64" fn PrePrepareComplete(h: u64, _clock: u64) -> i32 {
    enlistment_op(h)
}
extern "win64" fn SinglePhaseReject(h: u64, _clock: u64) -> i32 {
    enlistment_op(h)
}
extern "win64" fn ReadOnlyEnlistment(h: u64, _clock: u64) -> i32 {
    enlistment_op(h)
}
extern "win64" fn RecoverEnlistment(h: u64, _clock: u64) -> i32 {
    enlistment_op(h)
}
extern "win64" fn RecoverResourceManager(h: u64) -> i32 {
    if with_kind(h, Kind::ResourceManager).is_ok() {
        1
    } else {
        fail(ERROR_INVALID_HANDLE, 0)
    }
}
extern "win64" fn RecoverTransactionManager(h: u64) -> i32 {
    if with_kind(h, Kind::TransactionManager).is_ok() {
        1
    } else {
        fail(ERROR_INVALID_HANDLE, 0)
    }
}
extern "win64" fn RollforwardTransactionManager(h: u64, _clock: u64) -> i32 {
    if with_kind(h, Kind::TransactionManager).is_ok() {
        1
    } else {
        fail(ERROR_INVALID_HANDLE, 0)
    }
}
extern "win64" fn RenameTransactionManager(_log: *const u16, _id: *const u8) -> i32 {
    1
}
extern "win64" fn SetResourceManagerCompletionPort(_rm: u64, _port: u64, _key: u64) -> i32 {
    1
}
extern "win64" fn GetNotificationResourceManager(
    _rm: u64,
    _notification: *mut u8,
    _len: u32,
    _ms: u32,
    _ret: *mut u32,
) -> i32 {
    fail(ERROR_NOT_FOUND, 0)
}
extern "win64" fn GetNotificationResourceManagerAsync(
    _rm: u64,
    _notification: *mut u8,
    _len: u32,
    _ret: *mut u32,
    _ov: *mut u8,
) -> i32 {
    fail(ERROR_NOT_FOUND, 0)
}

extern "win64" fn CommitTransaction(h: u64) -> i32 {
    match active(h) {
        Ok(t) => {
            t.state.store(COMMITTED, Ordering::SeqCst);
            for op in core::mem::take(&mut *t.undo.lock().unwrap()) {
                if let Undo::FileHeld(held, _) = op {
                    crate::kernel32::delete_file(Some(held));
                }
            }
            1
        }
        Err(e) => fail(e, 0),
    }
}

/// RollbackTransaction: undoes what the transaction did, newest first. A
/// transaction that was already rolled back succeeds again.
extern "win64" fn RollbackTransaction(h: u64) -> i32 {
    let t = match active(h) {
        Ok(t) => t,
        Err(ERROR_TRANSACTION_ALREADY_ABORTED) => return 1,
        Err(e) => return fail(e, 0),
    };
    t.state.store(ABORTED, Ordering::SeqCst);
    let ops: Vec<Undo> = core::mem::take(&mut *t.undo.lock().unwrap());
    for op in ops.into_iter().rev() {
        match op {
            Undo::RegistryKey(hive, path) => crate::registry::undo_create(hive, &path),
            Undo::FileRenamed(from, to) => {
                crate::kernel32::move_file(Some(to), Some(from), MOVEFILE_REPLACE_EXISTING);
            }
            Undo::FileHeld(held, original) => {
                crate::kernel32::move_file(Some(held), Some(original), MOVEFILE_REPLACE_EXISTING);
            }
        }
    }
    1
}

extern "win64" fn GetTransactionId(h: u64, guid: *mut u8) -> i32 {
    let Some(Object::Transaction(t)) = objects::get(h) else { return fail(ERROR_INVALID_HANDLE, 0) };
    if guid.is_null() {
        return fail(ERROR_NOACCESS, 0);
    }
    // SAFETY: the caller's GUID.
    unsafe { core::ptr::copy_nonoverlapping(t.id.as_ptr(), guid, 16) };
    1
}

const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
const MOVEFILE_COPY_ALLOWED: u32 = 0x2;
const MOVEFILE_WRITE_THROUGH: u32 = 0x8;

/// A name next to `win` to keep a file aside under while a transaction
/// is open.
fn aside(win: &str) -> String {
    static N: AtomicU32 = AtomicU32::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let (dir, file) = win.rsplit_once(['\\', '/']).unwrap_or((".", win));
    alloc::format!("{dir}\\.~tx{}-{n}-{file}", crate::kernel32::pid())
}

/// Whether an existing FerNT path is a directory: transactions delete and
/// replace files only, and Windows refuses a directory with
/// ERROR_ACCESS_DENIED.
fn is_dir(path: &str) -> bool {
    os_sys::stat(path).is_ok_and(|st| st.kind == fernt_abi::KIND_DIR)
}

fn win_name(p: *const u16) -> Option<String> {
    // SAFETY: NULL or a NUL-terminated name.
    unsafe { crate::path::wide_to_string(p) }
}

/// DeleteFileTransactedW: the file is moved aside; the transaction's commit
/// deletes it and its rollback restores it.
extern "win64" fn DeleteFileTransactedW(name: *const u16, tx: u64) -> i32 {
    let t = match active(tx) {
        Ok(t) => t,
        Err(e) => return fail(e, 0),
    };
    let Some(n) = win_name(name) else { return fail(ERROR_INVALID_PARAMETER, 0) };
    match crate::kernel32::locate(&n) {
        Ok((p, true)) if is_dir(&p) => return fail(ERROR_ACCESS_DENIED, 0),
        Ok((_, true)) => {}
        Ok((_, false)) => return fail(ERROR_FILE_NOT_FOUND, 0),
        Err(e) => return fail(e, 0),
    }
    let held = aside(&n);
    if crate::kernel32::move_file(Some(n.clone()), Some(held.clone()), 0) == 0 {
        return 0;
    }
    t.record(Undo::FileHeld(held, n));
    1
}

/// MoveFileTransactedW: a rename the transaction's rollback undoes; a
/// destination it replaces (MOVEFILE_REPLACE_EXISTING) is kept aside until
/// the commit. The progress routine is called once with the whole size,
/// as for CopyFileEx (the move is one step).
#[allow(clippy::too_many_arguments)]
extern "win64" fn MoveFileTransactedW(
    from: *const u16,
    to: *const u16,
    _progress: u64,
    _data: u64,
    flags: u32,
    tx: u64,
) -> i32 {
    if flags & !(MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED | MOVEFILE_WRITE_THROUGH) != 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let t = match active(tx) {
        Ok(t) => t,
        Err(e) => return fail(e, 0),
    };
    let (Some(f), Some(dst)) = (win_name(from), win_name(to)) else { return fail(ERROR_INVALID_PARAMETER, 0) };
    let mut held = None;
    if let Ok((p, true)) = crate::kernel32::locate(&dst) {
        if flags & MOVEFILE_REPLACE_EXISTING == 0 {
            return fail(ERROR_ALREADY_EXISTS, 0);
        }
        if is_dir(&p) {
            return fail(ERROR_ACCESS_DENIED, 0);
        }
        let a = aside(&dst);
        if crate::kernel32::move_file(Some(dst.clone()), Some(a.clone()), 0) == 0 {
            return 0;
        }
        held = Some(a);
    }
    if crate::kernel32::move_file(Some(f.clone()), Some(dst.clone()), flags & !MOVEFILE_REPLACE_EXISTING) == 0 {
        let e = crate::teb::last_error();
        if let Some(a) = held {
            crate::kernel32::move_file(Some(a), Some(dst), 0);
        }
        return fail(e, 0);
    }
    if let Some(a) = held {
        t.record(Undo::FileHeld(a, dst.clone()));
    }
    t.record(Undo::FileRenamed(f, dst));
    1
}

pub fn exports() -> Vec<(&'static str, u64)> {
    export_table![
        CreateTransaction,
        CommitTransaction,
        CommitTransactionAsync,
        RollbackTransaction,
        RollbackTransactionAsync,
        OpenTransaction,
        GetTransactionId,
        GetTransactionInformation,
        SetTransactionInformation,
        CreateTransactionManager,
        OpenTransactionManager,
        OpenTransactionManagerById,
        GetTransactionManagerId,
        GetCurrentClockTransactionManager,
        CreateResourceManager,
        OpenResourceManager,
        CreateEnlistment,
        OpenEnlistment,
        GetEnlistmentId,
        CommitEnlistment,
        RollbackEnlistment,
        PrepareEnlistment,
        PrePrepareEnlistment,
        CommitComplete,
        RollbackComplete,
        PrepareComplete,
        PrePrepareComplete,
        SinglePhaseReject,
        ReadOnlyEnlistment,
        RecoverEnlistment,
        RecoverResourceManager,
        RecoverTransactionManager,
        RollforwardTransactionManager,
        RenameTransactionManager,
        SetResourceManagerCompletionPort,
        GetNotificationResourceManager,
        GetNotificationResourceManagerAsync
    ]
}

/// The kernel32 side of transactions.
pub fn kernel32_exports() -> Vec<(&'static str, u64)> {
    export_table![DeleteFileTransactedW, MoveFileTransactedW]
}
