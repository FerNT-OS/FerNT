//! The per-process Windows handle table and the objects behind handles:
//! files (FerNT kernel file handles with Windows sharing and delete-on-close
//! rules on top), console streams, threads, events, mutexes and sections.
//!
//! Handle values are multiples of 4 from 0x100, like Windows'; the pseudo
//! handles -1 (current process) and -2 (current thread) are understood
//! where Windows accepts them. Kernel pointers never reach the program:
//! a handle is an index into this table.
//!
//! Waiting: events, mutants, semaphores and waitable timers are native
//! kernel objects (Win32 handle -> kernel handle), so a wait over them is a
//! single `win_wait` system call that blocks on the objects' kernel wait
//! queues. A wait mixing them with process-local objects (threads, files,
//! channels) keeps the user-space sequence-word fallback with a bounded
//! poll slice for the native part.

use crate::error::*;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use os_std::sync::Mutex;
use os_std::time::{Duration, Instant};

pub const CURRENT_PROCESS: u64 = u64::MAX;
pub const CURRENT_THREAD: u64 = u64::MAX - 1;

// ---- access and sharing -----------------------------------------------------

pub const GENERIC_READ: u32 = 0x8000_0000;
pub const GENERIC_WRITE: u32 = 0x4000_0000;
pub const GENERIC_EXECUTE: u32 = 0x2000_0000;
pub const GENERIC_ALL: u32 = 0x1000_0000;
pub const FILE_READ_DATA: u32 = 0x1;
pub const FILE_WRITE_DATA: u32 = 0x2;
pub const FILE_APPEND_DATA: u32 = 0x4;
pub const DELETE: u32 = 0x1_0000;
pub const FILE_SHARE_READ: u32 = 1;
pub const FILE_SHARE_WRITE: u32 = 2;
pub const FILE_SHARE_DELETE: u32 = 4;

/// (read, write, delete) rights an access mask asks for.
pub fn rights(access: u32) -> (bool, bool, bool) {
    let all = access & GENERIC_ALL != 0;
    (
        all || access & (GENERIC_READ | GENERIC_EXECUTE | FILE_READ_DATA) != 0,
        all || access & (GENERIC_WRITE | FILE_WRITE_DATA | FILE_APPEND_DATA) != 0,
        all || access & DELETE != 0,
    )
}

struct OpenRecord {
    id: u64,
    access: (bool, bool, bool),
    share: u32,
}

/// Open files by (volume, inode) for sharing-mode checks.
static SHARES: Mutex<BTreeMap<(u64, u64), Vec<OpenRecord>>> = Mutex::new(BTreeMap::new());
static NEXT_OPEN: AtomicU64 = AtomicU64::new(1);

/// Registers an open of (dev, ino); `ERROR_SHARING_VIOLATION` if it
/// conflicts with an existing open (either side's share mode).
pub fn share_open(key: (u64, u64), access: (bool, bool, bool), share: u32) -> Result<u64, u32> {
    // An open for no data access (WRITE_DAC, READ_CONTROL, attributes
    // only) is outside sharing on Windows: it is not checked, and its share
    // mode restricts no one (Chromium opens its temporary files that way to
    // change their DACL).
    if access == (false, false, false) {
        return Ok(0);
    }
    let mut s = SHARES.lock().unwrap();
    let list = s.entry(key).or_default();
    for o in list.iter() {
        let conflict = (access.0 && o.share & FILE_SHARE_READ == 0)
            || (access.1 && o.share & FILE_SHARE_WRITE == 0)
            || (access.2 && o.share & FILE_SHARE_DELETE == 0)
            || (o.access.0 && share & FILE_SHARE_READ == 0)
            || (o.access.1 && share & FILE_SHARE_WRITE == 0)
            || (o.access.2 && share & FILE_SHARE_DELETE == 0);
        if conflict {
            return Err(ERROR_SHARING_VIOLATION);
        }
    }
    let id = NEXT_OPEN.fetch_add(1, Ordering::Relaxed);
    list.push(OpenRecord { id, access, share });
    Ok(id)
}

fn share_close(key: (u64, u64), id: u64) {
    let mut s = SHARES.lock().unwrap();
    if let Some(list) = s.get_mut(&key) {
        list.retain(|o| o.id != id);
        if list.is_empty() {
            s.remove(&key);
        }
    }
}

/// Whether anything holds (dev, ino) open without sharing delete access
/// (DeleteFile and MoveFile must then fail like on Windows).
pub fn delete_blocked(key: (u64, u64)) -> bool {
    SHARES.lock().unwrap().get(&key).is_some_and(|l| l.iter().any(|o| o.share & FILE_SHARE_DELETE == 0))
}

// ---- objects ----------------------------------------------------------------

/// The `key.0` of an anonymous pipe end (its `key.1` is the kernel handle).
pub const PIPE_DEV: u64 = u64::MAX;

pub struct FileObj {
    /// FerNT kernel file handle.
    pub fd: u64,
    /// Canonical FerNT path (for delete-on-close and names).
    pub path: String,
    pub access: (bool, bool, bool),
    pub key: (u64, u64),
    open_id: u64,
    pub is_dir: bool,
    pub delete_on_close: AtomicBool,
    pub append: bool,
    /// Anonymous-pipe bytes PeekNamedPipe fetched, owed to the next read.
    pub peeked: Mutex<Vec<u8>>,
}

impl FileObj {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        fd: u64,
        path: String,
        access: (bool, bool, bool),
        key: (u64, u64),
        open_id: u64,
        is_dir: bool,
        delete_on_close: bool,
        append: bool,
    ) -> FileObj {
        FileObj {
            fd,
            path,
            access,
            key,
            open_id,
            is_dir,
            delete_on_close: AtomicBool::new(delete_on_close),
            append,
            peeked: Mutex::new(Vec::new()),
        }
    }
}

impl Drop for FileObj {
    fn drop(&mut self) {
        let _ = os_sys::close(self.fd);
        share_close(self.key, self.open_id);
        crate::files::release_locks(self.key, self as *const FileObj as usize);
        if self.delete_on_close.load(Ordering::Relaxed) {
            let r = if self.is_dir { os_sys::rmdir(&self.path) } else { os_sys::unlink(&self.path) };
            let _ = r;
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Console {
    In,
    Out,
    Err,
}

pub struct ThreadObj {
    pub tid: AtomicU32,
    pub done: AtomicBool,
    pub exit_code: AtomicU32,
    /// CREATE_SUSPENDED: the thread waits until this is cleared.
    pub suspended: AtomicU32,
    /// The thread's TEB (0 until it runs).
    pub teb: AtomicU64,
    /// Real-time clock (ns since the Unix epoch) at creation and at exit
    /// (0 while it runs), and the scheduler samples it used when it ended.
    pub created_ns: AtomicU64,
    pub exited_ns: AtomicU64,
    pub final_ticks: AtomicU64,
}

/// A native kernel event (`WIN_OBJECT_CREATE` kind event): its signal state
/// and wait queue live in the kernel, so waits block directly on the object
/// and state changes wake waiters natively even across processes.
pub struct EventObj {
    native: u64,
    pub manual: bool,
    pub name: Option<String>,
    /// The thread that last set the event in this process, and when
    /// (monotonic ns), for stall reports; 0 if none has.
    pub last_set_by: AtomicU64,
    pub last_set_at: AtomicU64,
}

impl EventObj {
    pub fn new(signaled: bool, manual: bool, name: Option<String>) -> Arc<EventObj> {
        let flags = if manual { os_sys::win::FLAG_MANUAL } else { 0 };
        let native = os_sys::win_object_create(os_sys::win::KIND_EVENT, flags, u64::from(signaled), 0)
            .expect("kernel event object");
        Arc::new(EventObj { native, manual, name, last_set_by: AtomicU64::new(0), last_set_at: AtomicU64::new(0) })
    }

    /// Wraps a kernel event handle received from another process.
    pub fn from_kernel(native: u64, manual: bool) -> Option<Arc<EventObj>> {
        Some(Arc::new(EventObj {
            native,
            manual,
            name: None,
            last_set_by: AtomicU64::new(0),
            last_set_at: AtomicU64::new(0),
        }))
    }

    pub fn kernel_handle(&self) -> u64 {
        self.native
    }

    pub fn is_set(&self) -> bool {
        os_sys::win_object_query(self.native).is_ok_and(|v| v != 0)
    }

    /// Sets or resets the event; returns whether it was signaled before.
    pub fn set_ex(&self, on: bool) -> bool {
        let op = if on { os_sys::win::OP_EVENT_SET } else { os_sys::win::OP_EVENT_RESET };
        let previous = os_sys::win_object_set(self.native, op, 0, 0).is_ok_and(|v| v != 0);
        if on {
            self.last_set_by.store(os_sys::gettid(), Ordering::Relaxed);
            self.last_set_at.store(os_sys::clock(fernt_abi::CLOCK_MONOTONIC).unwrap_or(0), Ordering::Relaxed);
            // Mixed user-space waits (for objects outside the native set)
            // still watch the process sequence word.
            signal_all();
        }
        previous
    }

    pub fn set(&self, on: bool) {
        let _ = self.set_ex(on);
    }

    /// Resets an auto-reset event that is set; true if it was.
    pub fn take(&self) -> bool {
        let h = [self.native];
        os_sys::win_wait(&h, 0, 0).is_ok()
    }
}

impl Drop for EventObj {
    fn drop(&mut self) {
        let _ = os_sys::close(self.native);
    }
}

/// A native kernel waitable timer (`WIN_OBJECT_CREATE` kind timer). The
/// deadline and period live in the kernel; a waiter sleeps until the timer
/// deadline without a user-space polling loop.
pub struct TimerObj {
    native: u64,
    pub name: Option<String>,
}

impl TimerObj {
    pub fn new(manual: bool, name: Option<String>) -> Arc<TimerObj> {
        let flags = if manual { os_sys::win::FLAG_MANUAL } else { 0 };
        let native = os_sys::win_object_create(os_sys::win::KIND_TIMER, flags, 0, 0).expect("kernel timer object");
        Arc::new(TimerObj { native, name })
    }

    pub fn kernel_handle(&self) -> u64 {
        self.native
    }

    /// Arms the timer: relative delay in nanoseconds and the period in
    /// milliseconds (0 for one-shot). Returns whether it was signaled before.
    pub fn arm(&self, delay_ns: u64, period_ms: u32) -> Result<bool, u32> {
        let prev = os_sys::win_object_set(self.native, os_sys::win::OP_TIMER_SET, delay_ns, period_ms as u64)
            .map_err(errno_to_win32)?;
        Ok(prev != 0)
    }

    /// Disarms the timer; returns whether it was signaled before.
    pub fn cancel(&self) -> bool {
        os_sys::win_object_set(self.native, os_sys::win::OP_TIMER_CANCEL, 0, 0).is_ok_and(|v| v != 0)
    }

    /// Remaining nanoseconds until the next deadline and whether signaled.
    pub fn query(&self) -> (u64, bool) {
        let v = os_sys::win_object_query(self.native).unwrap_or(0);
        (v & os_sys::win::QUERY_TIMER_REMAINING_MASK, v & os_sys::win::QUERY_TIMER_SIGNALED != 0)
    }

    pub(crate) fn ready(&self, consume: bool) -> bool {
        if consume {
            let h = [self.native];
            os_sys::win_wait(&h, 0, 0).is_ok()
        } else {
            self.query().1
        }
    }

    /// Time left until the timer can fire; None when disarmed or due now.
    pub fn due_in_ns(&self) -> Option<u64> {
        let (remaining, signaled) = self.query();
        (remaining > 0 && !signaled).then_some(remaining)
    }
}

impl Drop for TimerObj {
    fn drop(&mut self) {
        let _ = os_sys::close(self.native);
    }
}

/// A native kernel mutant (`WIN_OBJECT_CREATE` kind mutant). Ownership is
/// tracked by the kernel as the calling thread's id, recursion handled by
/// the kernel, and an owning thread's exit abandons the mutant so the next
/// waiter receives it with WAIT_ABANDONED.
pub struct MutexObj {
    native: u64,
    pub name: Option<String>,
}

impl MutexObj {
    pub fn new(owned: bool, name: Option<String>) -> Arc<MutexObj> {
        let flags = if owned { os_sys::win::FLAG_OWNED } else { 0 };
        let native = os_sys::win_object_create(os_sys::win::KIND_MUTANT, flags, 0, 0).expect("kernel mutant object");
        Arc::new(MutexObj { native, name })
    }

    /// Wraps a kernel mutant handle received from another process.
    pub fn from_kernel(native: u64) -> Option<Arc<MutexObj>> {
        Some(Arc::new(MutexObj { native, name: None }))
    }

    pub fn kernel_handle(&self) -> u64 {
        self.native
    }

    /// Whether thread `me` may own it now; with `consume`, takes it (or
    /// one more recursion level) through the kernel wait.
    pub fn acquire(&self, me: u32, consume: bool) -> bool {
        if consume {
            let h = [self.native];
            os_sys::win_wait(&h, 0, 0).is_ok()
        } else {
            let (owner, _) = self.owner_count();
            owner == 0 || owner == me
        }
    }

    /// The owning thread id (0 when free) and its recursion count: the
    /// state NtQueryMutant reports.
    pub fn owner_count(&self) -> (u32, u32) {
        let v = os_sys::win_object_query(self.native).unwrap_or(0);
        ((v & 0xFFFF_FFFF) as u32, (v >> 32) as u32)
    }

    /// ReleaseMutex by thread `me`: returns the previous recursion count,
    /// or Err if the calling thread does not own the mutex.
    pub fn release(&self, me: u32) -> Result<u32, ()> {
        if me as u64 != os_sys::gettid() {
            return Err(());
        }
        let prev = os_sys::win_object_set(self.native, os_sys::win::OP_MUTANT_RELEASE, 0, 0).map_err(|_| ())?;
        signal_all();
        Ok(prev as u32)
    }
}

impl Drop for MutexObj {
    fn drop(&mut self) {
        let _ = os_sys::close(self.native);
    }
}

/// A native kernel semaphore (`WIN_OBJECT_CREATE` kind semaphore).
pub struct SemaphoreObj {
    native: u64,
    pub max: i32,
}

impl SemaphoreObj {
    pub fn new(initial: i32, max: i32) -> Arc<SemaphoreObj> {
        let native =
            os_sys::win_object_create(os_sys::win::KIND_SEMAPHORE, 0, initial as u32 as u64, max as u32 as u64)
                .expect("kernel semaphore object");
        Arc::new(SemaphoreObj { native, max })
    }

    pub fn kernel_handle(&self) -> u64 {
        self.native
    }

    /// Current count.
    pub fn count(&self) -> i32 {
        os_sys::win_object_query(self.native).unwrap_or(0) as u32 as i32
    }

    /// Whether the semaphore has a count, optionally decrementing it.
    pub fn acquire(&self, consume: bool) -> bool {
        if consume {
            let h = [self.native];
            os_sys::win_wait(&h, 0, 0).is_ok()
        } else {
            self.count() > 0
        }
    }

    /// Releases `n` counts; returns the previous count. Too many posts is
    /// ERROR_TOO_MANY_POSTS (298).
    pub fn release(&self, n: i32) -> Result<i32, u32> {
        if n <= 0 {
            return Err(298);
        }
        match os_sys::win_object_set(self.native, os_sys::win::OP_SEMAPHORE_RELEASE, n as u32 as u64, 0) {
            Ok(prev) => {
                signal_all();
                Ok(prev as u32 as i32)
            }
            Err(fernt_abi::Errno::InvalidArgument) => Err(298),
            Err(e) => Err(errno_to_win32(e)),
        }
    }
}

impl Drop for SemaphoreObj {
    fn drop(&mut self) {
        let _ = os_sys::close(self.native);
    }
}

/// A section (file mapping): page-file memory as an FerNT shared memory
/// object (`shm`), or the file it maps (`shm` 0); see mapping.rs.
pub struct SectionObj {
    pub shm: u64,
    /// shm names a kernel file-section capability instead of page-file RAM.
    pub file_mapping: bool,
    pub size: u64,
    pub writable: bool,
    pub executable: bool,
    pub file: Option<Arc<FileObj>>,
    pub name: Option<String>,
}

impl Drop for SectionObj {
    fn drop(&mut self) {
        if self.shm != 0 {
            let _ = os_sys::close(self.shm);
        }
    }
}

/// A handle to a device exported by a loaded kernel driver service.
pub struct DriverDeviceObj {
    /// Service name of the driver that created the device.
    pub service: String,
    /// Granted access mask from CreateFile.
    pub access: u32,
}

#[derive(Clone)]
pub enum Object {
    File(Arc<FileObj>),
    DriverDevice(Arc<DriverDeviceObj>),
    Console(Console),
    Null,
    Thread(Arc<ThreadObj>),
    Event(Arc<EventObj>),
    KeyedEvent(Arc<crate::keyed::KeyedEvent>),
    Timer(Arc<TimerObj>),
    Mutex(Arc<MutexObj>),
    Semaphore(Arc<SemaphoreObj>),
    Section(Arc<SectionObj>),
    Token(Arc<crate::security::Token>),
    Port(Arc<crate::threadpool::PortObj>),
    Process(Arc<crate::process::ProcessObj>),
    Job(Arc<crate::process::JobObj>),
    WindowStation(Arc<crate::winsta::Station>),
    Desktop(Arc<crate::winsta::DesktopObj>),
    Pipe(Arc<crate::pipes::PipeObj>),
    /// A directory of the NT object namespace (NtOpenDirectoryObject).
    Directory(Arc<DirectoryObj>),
    /// A KTM transaction (CreateTransaction).
    Transaction(Arc<crate::ktm::TransactionObj>),
    /// A Tool Help snapshot (CreateToolhelp32Snapshot).
    Snapshot(Arc<crate::client64::Snapshot>),
}

/// An open object directory: `\\` or `\\BaseNamedObjects`.
pub struct DirectoryObj {
    pub path: String,
}

struct Table {
    map: BTreeMap<u64, Object>,
    next: u64,
    /// Handles marked HANDLE_FLAG_INHERIT.
    inheritable: alloc::collections::BTreeSet<u64>,
    /// Handles marked HANDLE_FLAG_PROTECT_FROM_CLOSE.
    protected: alloc::collections::BTreeSet<u64>,
    /// Section handles opened with less than full access (by
    /// DuplicateHandle): their granted SECTION_* rights.
    access: BTreeMap<u64, u32>,
}

static TABLE: Mutex<Table> = Mutex::new(Table {
    map: BTreeMap::new(),
    next: 0x100,
    inheritable: alloc::collections::BTreeSet::new(),
    protected: alloc::collections::BTreeSet::new(),
    access: BTreeMap::new(),
});

/// SECTION_ALL_ACCESS.
pub const SECTION_ALL_ACCESS: u32 = 0x000f_001f;
pub const SECTION_MAP_WRITE: u32 = 0x2;
pub const SECTION_MAP_READ: u32 = 0x4;
pub const SECTION_MAP_EXECUTE: u32 = 0x8;

/// The rights handle `h` grants to its section: what DuplicateHandle gave
/// it, else what the section allows (all of it, without map-write for a
/// read-only section or map-execute for a non-executable one).
pub fn section_access(h: u64) -> Option<u32> {
    let t = TABLE.lock().unwrap();
    let Some(Object::Section(s)) = t.map.get(&h) else { return None };
    let mut full = SECTION_ALL_ACCESS;
    if !s.writable {
        full &= !SECTION_MAP_WRITE;
    }
    if !s.executable {
        full &= !SECTION_MAP_EXECUTE;
    }
    Some(t.access.get(&h).map_or(full, |&a| a & full))
}

/// Records the rights of a section handle.
pub fn set_section_access(h: u64, access: u32) {
    TABLE.lock().unwrap().access.insert(h, access);
}

/// Puts `o` at the handle value `h` (an inherited handle keeps its value);
/// false if `h` is taken or not a handle value.
pub fn insert_at(h: u64, o: Object) -> bool {
    let mut t = TABLE.lock().unwrap();
    if h == 0 || !h.is_multiple_of(4) || t.map.contains_key(&h) {
        return false;
    }
    t.map.insert(h, o);
    true
}

/// Marks a handle inheritable or not; false if it is not open.
pub fn set_inheritable(h: u64, on: bool) -> bool {
    let mut t = TABLE.lock().unwrap();
    if !t.map.contains_key(&h) {
        return false;
    }
    if on {
        t.inheritable.insert(h);
    } else {
        t.inheritable.remove(&h);
    }
    true
}

pub fn is_inheritable(h: u64) -> bool {
    TABLE.lock().unwrap().inheritable.contains(&h)
}

/// Marks a handle protected from CloseHandle; false if it is not open.
pub fn set_protected(h: u64, on: bool) -> bool {
    let mut t = TABLE.lock().unwrap();
    if !t.map.contains_key(&h) {
        return false;
    }
    if on {
        t.protected.insert(h);
    } else {
        t.protected.remove(&h);
    }
    true
}

pub fn is_protected(h: u64) -> bool {
    TABLE.lock().unwrap().protected.contains(&h)
}

/// The open handles marked inheritable.
pub fn inheritable() -> alloc::vec::Vec<u64> {
    TABLE.lock().unwrap().inheritable.iter().copied().collect()
}

pub fn insert(o: Object) -> u64 {
    let mut t = TABLE.lock().unwrap();
    while t.map.contains_key(&t.next) {
        t.next += 4;
    }
    let h = t.next;
    t.next += 4;
    t.map.insert(h, o);
    h
}

/// The object type, for diagnostics.
pub fn kind_name(o: &Object) -> &'static str {
    match o {
        Object::File(_) => "file",
        Object::DriverDevice(_) => "driver device",
        Object::Console(_) => "console",
        Object::Null => "null device",
        Object::Thread(_) => "thread",
        Object::Event(_) => "event",
        Object::KeyedEvent(_) => "keyed event",
        Object::Timer(_) => "timer",
        Object::Mutex(_) => "mutex",
        Object::Semaphore(_) => "semaphore",
        Object::Section(_) => "section",
        Object::Token(_) => "token",
        Object::Port(_) => "completion port",
        Object::Process(_) => "process",
        Object::Job(_) => "job",
        Object::WindowStation(_) => "window station",
        Object::Desktop(_) => "desktop",
        Object::Pipe(_) => "pipe",
        Object::Directory(_) => "directory",
        Object::Transaction(_) => "transaction",
        Object::Snapshot(_) => "toolhelp snapshot",
    }
}

/// Whether handles `a` and `b` name the same object (CompareObjectHandles).
pub fn same_object(a: u64, b: u64) -> Option<bool> {
    use alloc::sync::Arc as A;
    Some(match (get(a)?, get(b)?) {
        (Object::File(x), Object::File(y)) => A::ptr_eq(&x, &y),
        (Object::DriverDevice(x), Object::DriverDevice(y)) => A::ptr_eq(&x, &y),
        (Object::Console(x), Object::Console(y)) => core::mem::discriminant(&x) == core::mem::discriminant(&y),
        (Object::Null, Object::Null) => true,
        (Object::Thread(x), Object::Thread(y)) => A::ptr_eq(&x, &y),
        (Object::Event(x), Object::Event(y)) => A::ptr_eq(&x, &y),
        (Object::KeyedEvent(x), Object::KeyedEvent(y)) => A::ptr_eq(&x, &y),
        (Object::Timer(x), Object::Timer(y)) => A::ptr_eq(&x, &y),
        (Object::Mutex(x), Object::Mutex(y)) => A::ptr_eq(&x, &y),
        (Object::Semaphore(x), Object::Semaphore(y)) => A::ptr_eq(&x, &y),
        (Object::Section(x), Object::Section(y)) => A::ptr_eq(&x, &y),
        (Object::Token(x), Object::Token(y)) => A::ptr_eq(&x, &y),
        (Object::Port(x), Object::Port(y)) => A::ptr_eq(&x, &y),
        (Object::Process(x), Object::Process(y)) => A::ptr_eq(&x, &y) || x.pid == y.pid,
        (Object::Job(x), Object::Job(y)) => A::ptr_eq(&x, &y),
        (Object::WindowStation(x), Object::WindowStation(y)) => A::ptr_eq(&x, &y),
        (Object::Desktop(x), Object::Desktop(y)) => A::ptr_eq(&x, &y),
        (Object::Pipe(x), Object::Pipe(y)) => A::ptr_eq(&x, &y),
        (Object::Directory(x), Object::Directory(y)) => x.path == y.path,
        (Object::Transaction(x), Object::Transaction(y)) => A::ptr_eq(&x, &y),
        (Object::Snapshot(x), Object::Snapshot(y)) => A::ptr_eq(&x, &y),
        _ => false,
    })
}

/// Open handles of this process.
pub fn count() -> usize {
    TABLE.lock().unwrap().map.len()
}

pub fn get(h: u64) -> Option<Object> {
    TABLE.lock().unwrap().map.get(&h).cloned()
}

/// Whether any open handle's object satisfies `f`.
pub fn any(f: impl Fn(&Object) -> bool) -> bool {
    TABLE.lock().unwrap().map.values().any(f)
}

/// Removes a handle; the object goes away with its last handle.
pub fn close(h: u64) -> bool {
    let mut t = TABLE.lock().unwrap();
    if t.protected.contains(&h) {
        return false;
    }
    t.inheritable.remove(&h);
    t.access.remove(&h);
    let removed = t.map.remove(&h);
    drop(t);
    // The last handle to a named object ends this process's hold on the name.
    if let Some(o) = &removed {
        crate::namespace::released(o);
    }
    removed.is_some()
}

/// Whether two handles' objects are the same kernel object (sections,
/// events and mutexes, the kinds that carry a name across processes).
pub fn same_kernel_object(a: &Object, b: &Object) -> bool {
    match (a, b) {
        (Object::Section(x), Object::Section(y)) => Arc::ptr_eq(x, y),
        (Object::Event(x), Object::Event(y)) => Arc::ptr_eq(x, y),
        (Object::Mutex(x), Object::Mutex(y)) => Arc::ptr_eq(x, y),
        (Object::DriverDevice(x), Object::DriverDevice(y)) => Arc::ptr_eq(x, y),
        _ => false,
    }
}

/// How many handles of this process refer to the object `o` is.
pub fn handle_count(o: &Object) -> usize {
    TABLE.lock().unwrap().map.values().filter(|x| same_kernel_object(x, o)).count()
}

pub fn file(h: u64) -> Result<Arc<FileObj>, u32> {
    match get(h) {
        Some(Object::File(f)) => Ok(f),
        _ => Err(ERROR_INVALID_HANDLE),
    }
}

// ---- waiting ----------------------------------------------------------------

static SEQ: AtomicU32 = AtomicU32::new(0);
/// Threads inside a futex sleep on [`SEQ`] (or about to enter one): a
/// signal only needs a wake when this is non-zero. A thread that read an
/// older sequence returns from its wait at once anyway.
static WAITERS: AtomicU32 = AtomicU32::new(0);
/// Serialises check-and-consume of wait conditions (auto-reset events,
/// mutex ownership, semaphore counts, wait-all).
static WAIT_LOCK: Mutex<()> = Mutex::new(());

/// After thread `tid` was killed: winrun's process-wide locks it still held
/// are released, so the other threads do not wait for a dead owner. Returns
/// the names of those it held.
pub(crate) fn recover_locks(tid: u64) -> Vec<&'static str> {
    let mut held = Vec::new();
    for (name, released) in [
        ("object-wait", WAIT_LOCK.release_if_owner_gone(tid)),
        ("handle table", TABLE.release_if_owner_gone(tid)),
        ("loader", crate::loader::release_if_owner_gone(tid)),
        ("views", crate::mapping::release_if_owner_gone(tid)),
        ("regions", crate::mem::release_if_owner_gone(tid)),
        ("gui", crate::user32::release_if_owner_gone(tid)),
    ] {
        if released {
            held.push(name);
        }
    }
    held
}

/// TerminateThread requests for threads asleep in a futex wait: (thread
/// id, exit code). The kernel ends a killed thread only at its next return
/// to user mode outside a futex wait, so a thread woken from one by a kill
/// would run on and could take a lock before it ends. Such a thread ends
/// itself instead, in `exit_if_terminated`, right after it wakes and while
/// it holds no lock.
static TERMINATE: Mutex<Vec<(u64, u32)>> = Mutex::new(Vec::new());
static TERMINATE_PENDING: AtomicU32 = AtomicU32::new(0);

/// Asks thread `tid` to end with `code` when its futex wait wakes.
pub fn request_terminate(tid: u64, code: u32) {
    let mut t = TERMINATE.lock().unwrap();
    if !t.iter().any(|e| e.0 == tid) {
        t.push((tid, code));
        TERMINATE_PENDING.fetch_add(1, Ordering::SeqCst);
    }
}

/// Withdraws a request the thread has not acted on; true if there was one.
pub fn cancel_terminate(tid: u64) -> bool {
    let mut t = TERMINATE.lock().unwrap();
    match t.iter().position(|e| e.0 == tid) {
        Some(i) => {
            t.remove(i);
            TERMINATE_PENDING.fetch_sub(1, Ordering::SeqCst);
            true
        }
        None => false,
    }
}

/// Ends the calling thread if TerminateThread asked for it. Called where
/// the thread holds no lock (after a futex wait of a blocking call).
pub fn exit_if_terminated() {
    if TERMINATE_PENDING.load(Ordering::SeqCst) == 0 {
        return;
    }
    let me = os_sys::gettid();
    let code = {
        let mut t = TERMINATE.lock().unwrap();
        let i = t.iter().position(|e| e.0 == me);
        i.map(|i| {
            TERMINATE_PENDING.fetch_sub(1, Ordering::SeqCst);
            t.remove(i).1
        })
    };
    if let Some(code) = code {
        os_std::eprintln!("winrun: thread {me} ends on TerminateThread's request");
        crate::stall::thread_ended(me);
        // As TerminateThread does: no DLL_THREAD_DETACH, no handlers; the
        // thread alone ends.
        os_sys::thread_exit(code as i32, core::ptr::null());
    }
}

/// The futex wait of a Windows thread's blocking call: a thread that
/// TerminateThread ends while it sleeps here ends on waking.
pub fn futex_sleep(word: *const u32, expected: u32, ns: u64) -> Result<(), fernt_abi::Errno> {
    let r = os_sys::futex_wait(word, expected, ns);
    exit_if_terminated();
    r
}

/// How many `signal_all` calls have run (`FERNT_WINRUN_COUNT` diagnostics).
pub static SIGNALS: AtomicU64 = AtomicU64::new(0);

/// Wakes every waiter to re-check its objects.
pub fn signal_all() {
    SIGNALS.fetch_add(1, Ordering::Relaxed);
    SEQ.fetch_add(1, Ordering::SeqCst);
    if WAITERS.load(Ordering::SeqCst) != 0 {
        os_sys::futex_wake(SEQ.as_ptr(), u32::MAX);
    }
}

/// The change sequence, read before checking a condition that a later
/// `signal_all` may change (see `wait_for_change`).
pub fn sequence() -> u32 {
    SEQ.load(Ordering::SeqCst)
}

/// Sleeps until `signal_all` runs after `seq` was read, or `timeout` passes.
/// Returns true when a signal cut the sleep short.
pub fn wait_for_change(seq: u32, timeout: Duration) -> bool {
    WAITERS.fetch_add(1, Ordering::SeqCst);
    let ns = timeout.as_nanos().max(1) as u64;
    let r = futex_sleep(SEQ.as_ptr(), seq, ns);
    WAITERS.fetch_sub(1, Ordering::SeqCst);
    matches!(r, Err(fernt_abi::Errno::WouldBlock))
}

pub const WAIT_OBJECT_0: u32 = 0;
pub const WAIT_ABANDONED_0: u32 = 0x80;
pub const WAIT_TIMEOUT: u32 = 0x102;
pub const WAIT_FAILED: u32 = 0xFFFF_FFFF;
pub const INFINITE: u32 = 0xFFFF_FFFF;

/// The kernel handle behind an object whose waits are native.
fn native_handle(o: &Object) -> Option<u64> {
    match o {
        Object::Event(e) => Some(e.kernel_handle()),
        Object::Mutex(m) => Some(m.kernel_handle()),
        Object::Semaphore(s) => Some(s.kernel_handle()),
        Object::Timer(t) => Some(t.kernel_handle()),
        _ => None,
    }
}

/// Whether `o` is signalled for the calling thread (`consume` also takes
/// it: resets auto-reset events, acquires mutexes, decrements semaphores).
fn ready(o: &Object, consume: bool, me: u32) -> Result<bool, u32> {
    Ok(match o {
        Object::Thread(t) => t.done.load(Ordering::SeqCst),
        Object::Timer(t) => t.ready(consume),
        Object::Event(e) => {
            if e.manual || !consume {
                e.is_set()
            } else {
                e.take()
            }
        }
        Object::Mutex(m) => m.acquire(me, consume),
        Object::Semaphore(s) => s.acquire(consume),
        Object::Console(_) | Object::File(_) | Object::Null | Object::Pipe(_) | Object::DriverDevice(_) => true,
        Object::Process(p) => p.done.load(Ordering::SeqCst),
        Object::KeyedEvent(_)
        | Object::Section(_)
        | Object::Token(_)
        | Object::Port(_)
        | Object::Job(_)
        | Object::WindowStation(_)
        | Object::Desktop(_)
        | Object::Directory(_)
        | Object::Transaction(_)
        | Object::Snapshot(_) => return Err(ERROR_INVALID_HANDLE),
    })
}

/// `WaitForMultipleObjects` semantics (a single object is a list of one).
/// Returns `WAIT_OBJECT_0 + i`, `WAIT_TIMEOUT` or Err(Win32 error).
pub fn wait(handles: &[u64], all: bool, timeout_ms: u32) -> Result<u32, u32> {
    if handles.is_empty() || handles.len() > 64 {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let me = os_sys::gettid() as u32;
    let mut objs = Vec::with_capacity(handles.len());
    let mut native = Vec::with_capacity(handles.len());
    let mut all_native = true;
    for &h in handles {
        let o = match h {
            CURRENT_THREAD | CURRENT_PROCESS => {
                // Waiting for oneself never ends: only a timeout can.
                all_native = false;
                None
            }
            h => {
                let o = get(h).ok_or(ERROR_INVALID_HANDLE)?;
                match native_handle(&o) {
                    Some(k) => native.push(k),
                    None => all_native = false,
                }
                Some(o)
            }
        };
        objs.push(o);
    }
    // The common case: every handle is a native event, mutant, semaphore or
    // timer. One kernel wait checks and consumes them atomically, blocks on
    // the objects' kernel wait queues and sleeps until a timer deadline or
    // the timeout without any user-space polling.
    if all_native {
        let flags = if all { os_sys::win::WAIT_ALL } else { 0 };
        let timeout_ns = if timeout_ms == INFINITE { u64::MAX } else { (timeout_ms as u64).saturating_mul(1_000_000) };
        return match os_sys::win_wait(&native, flags, timeout_ns) {
            Ok(res) => {
                let index = (res & os_sys::win::WAIT_INDEX_MASK) as u32;
                if res & os_sys::win::WAIT_ABANDONED != 0 {
                    Ok(WAIT_ABANDONED_0 + index)
                } else {
                    Ok(WAIT_OBJECT_0 + index)
                }
            }
            Err(fernt_abi::Errno::TimedOut) => Ok(WAIT_TIMEOUT),
            Err(fernt_abi::Errno::Interrupted) => {
                exit_if_terminated();
                Err(errno_to_win32(fernt_abi::Errno::Interrupted))
            }
            Err(e) => Err(errno_to_win32(e)),
        };
    }
    let deadline = (timeout_ms != INFINITE).then(|| Instant::now() + Duration::from_millis(timeout_ms as u64));
    // Native objects can be signaled by another process (which does not
    // touch our SEQ), so a mixed wait that includes one polls with a short
    // slice; waits on threads/processes/files keep sleeping on SEQ.
    let has_native = objs.iter().flatten().any(|o| native_handle(o).is_some());
    // Noted once the wait actually blocks (stall.rs).
    let mut _blocked = None;
    loop {
        let seq = SEQ.load(Ordering::SeqCst);
        {
            let _g = WAIT_LOCK.lock().unwrap();
            if all {
                let mut every = true;
                for o in &objs {
                    match o {
                        Some(o) => every &= ready(o, false, me)?,
                        None => every = false,
                    }
                }
                if every {
                    for o in objs.iter().flatten() {
                        ready(o, true, me)?;
                    }
                    return Ok(WAIT_OBJECT_0);
                }
            } else {
                for (i, o) in objs.iter().enumerate() {
                    if let Some(o) = o {
                        if ready(o, true, me)? {
                            return Ok(WAIT_OBJECT_0 + i as u32);
                        }
                    }
                }
            }
        }
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Ok(WAIT_TIMEOUT);
        }
        let mut wait_ns = match deadline {
            None => 0,
            Some(d) => {
                let now = Instant::now();
                if now >= d {
                    return Ok(WAIT_TIMEOUT);
                }
                (d - now).as_nanos().max(1) as u64
            }
        };
        if let Some(timer) = objs
            .iter()
            .filter_map(|o| match o {
                Some(Object::Timer(t)) => t.due_in_ns(),
                _ => None,
            })
            .min()
        {
            wait_ns = if wait_ns == 0 { timer } else { wait_ns.min(timer) };
        }
        if _blocked.is_none() {
            _blocked = Some(crate::stall::waiting("WaitForObjects", handles[0], handles.len() as u64));
        }
        if has_native {
            let slice = if wait_ns == 0 { SHARED_POLL_NS } else { wait_ns.min(SHARED_POLL_NS) };
            WAITERS.fetch_add(1, Ordering::SeqCst);
            let _ = futex_sleep(SEQ.as_ptr(), seq, slice);
            WAITERS.fetch_sub(1, Ordering::SeqCst);
        } else {
            WAITERS.fetch_add(1, Ordering::SeqCst);
            let _ = futex_sleep(SEQ.as_ptr(), seq, wait_ns);
            WAITERS.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

/// How often a wait that includes a shared event looks at it again.
const SHARED_POLL_NS: u64 = 2_000_000;

/// An existing named event or mutex (names are per process here: FerNT
/// has no cross-process Win32 object namespace).
/// The first open object that satisfies `f`.
pub fn find(f: impl Fn(&Object) -> bool) -> Option<Object> {
    TABLE.lock().unwrap().map.values().find(|o| f(o)).cloned()
}

/// The named objects of this process, as (name, NT type name), sorted by
/// name: what `\\BaseNamedObjects` holds.
pub fn named_objects() -> Vec<(String, &'static str)> {
    let t = TABLE.lock().unwrap();
    let mut out: Vec<(String, &'static str)> = t
        .map
        .values()
        .filter_map(|o| match o {
            Object::Event(e) => e.name.clone().map(|n| (n, "Event")),
            Object::Timer(x) => x.name.clone().map(|n| (n, "Timer")),
            Object::Mutex(m) => m.name.clone().map(|n| (n, "Mutant")),
            Object::Section(x) => x.name.clone().map(|n| (n, "Section")),
            _ => None,
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

pub fn find_named(name: &str) -> Option<Object> {
    let t = TABLE.lock().unwrap();
    t.map
        .values()
        .find(|o| match o {
            Object::Event(e) => e.name.as_deref().is_some_and(|n| n == name),
            Object::Timer(t) => t.name.as_deref().is_some_and(|n| n == name),
            Object::Mutex(m) => m.name.as_deref().is_some_and(|n| n == name),
            Object::Section(s) => s.name.as_deref().is_some_and(|n| n == name),
            _ => false,
        })
        .cloned()
}
