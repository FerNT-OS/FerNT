//! ole32: the task allocator (CoTaskMemAlloc/Realloc/Free) over the
//! process heap, which blocks shell32 hands out (SHGetKnownFolderPath)
//! come from, and COM apartments.
//!
//! Threads enter and leave apartments as on Windows (a thread-local STA or
//! the process-wide MTA, with the same counting and mode conflicts).
//! OLE initialization owns separate per-thread nesting while acquiring one
//! COM STA reference per successful call. In-process class objects can be
//! registered with CoRegisterClassObject and activated through CoGetClassObject
//! and CoCreateInstance (with shell link, property system/store and file
//! dialog built-ins). IStorage documents are stored in a simple FerNT format
//! for StgCreateStorageEx/StgOpenStorageEx, and marshal streams carry local
//! interface pointers between threads. Data-transfer APIs are separate.
#![allow(non_snake_case)]
use crate::kernel32;
use alloc::{
    boxed::Box,
    collections::BTreeMap,
    string::{String, ToString},
    vec::Vec,
};
use core::sync::atomic::{AtomicU32, Ordering};
use os_std::sync::Mutex;
use prism_client::proto;

const S_OK: u32 = 0;
const S_FALSE: u32 = 1;
const E_POINTER: u32 = 0x8000_4003;
const E_INVALIDARG: u32 = 0x8007_0057;
const RPC_E_CHANGED_MODE: u32 = 0x8001_0106;
const RPC_E_TOO_LATE: u32 = 0x8001_0119;
const CO_E_NOTINITIALIZED: u32 = 0x8004_01f0;
const REGDB_E_CLASSNOTREG: u32 = 0x8004_0154;
const CLASS_E_NOAGGREGATION: u32 = 0x8004_0110;
const COINIT_APARTMENTTHREADED: u32 = 0x2;
const COINIT_KNOWN: u32 = 0x2 | 0x4 | 0x8; // apartment, disable OLE1 DDE, speed over memory

// APTTYPE / APTTYPEQUALIFIER, from the COM apartment API.
const APTTYPE_STA: i32 = 0;
const APTTYPE_MTA: i32 = 1;
const APTTYPEQUALIFIER_NONE: i32 = 0;
const APTTYPEQUALIFIER_IMPLICIT_MTA: i32 = 1;

pub extern "win64" fn CoTaskMemAlloc(size: usize) -> u64 {
    kernel32::heap_alloc(size, false).unwrap_or(0)
}

pub extern "win64" fn CoTaskMemFree(p: u64) {
    kernel32::heap_free(p);
}

pub(crate) extern "win64" fn CoTaskMemRealloc(p: u64, size: usize) -> u64 {
    if p == 0 {
        return CoTaskMemAlloc(size);
    }
    if size == 0 {
        kernel32::heap_free(p);
        return 0;
    }
    let Some(n) = kernel32::heap_alloc(size, false) else { return 0 };
    // SAFETY: both blocks are live heap blocks; the copy fits the smaller.
    unsafe { core::ptr::copy_nonoverlapping(p as *const u8, n as *mut u8, kernel32::heap_size(p).min(size)) };
    kernel32::heap_free(p);
    n
}

// ---- apartments -----------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum Apartment {
    Single,
    Multi,
}

struct Com {
    /// Per thread: its apartment and CoInitialize count.
    threads: BTreeMap<u64, (Apartment, u32)>,
    /// OleInitialize has its own nesting count, even in an existing COM STA.
    ole_threads: BTreeMap<u64, u32>,
    security_set: bool,
    /// CoIncrementMTAUsage references keeping the MTA alive.
    mta_usage: u32,
}

static COM: Mutex<Com> =
    Mutex::new(Com { threads: BTreeMap::new(), ole_threads: BTreeMap::new(), security_set: false, mta_usage: 0 });

impl Com {
    /// Whether the process has an MTA (any thread entered one), which is what
    /// makes every other thread implicitly part of it.
    fn mta_exists(&self) -> bool {
        self.mta_usage > 0 || self.threads.values().any(|(apartment, _)| *apartment == Apartment::Multi)
    }
}

fn initialized() -> bool {
    COM.lock().unwrap().threads.contains_key(&os_sys::gettid())
}

pub(crate) fn com_initialized() -> bool {
    initialized()
}

fn initialize_apartment(com: &mut Com, tid: u64, kind: Apartment) -> u32 {
    match com.threads.get_mut(&tid) {
        Some((k, _)) if *k != kind => RPC_E_CHANGED_MODE,
        Some((_, n)) => {
            *n += 1;
            S_FALSE
        }
        None => {
            com.threads.insert(tid, (kind, 1));
            S_OK
        }
    }
}

/// IInitializeSpy objects registered on each thread (CoRegisterInitializeSpy),
/// with their cookies, in registration order.
static SPIES: Mutex<BTreeMap<u64, Vec<(u64, u64)>>> = Mutex::new(BTreeMap::new());
static NEXT_SPY: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

/// Method `slot` of COM object `obj`.
///
/// # Safety
/// `obj` must be a live COM object with at least `slot + 1` methods.
unsafe fn method(obj: u64, slot: usize) -> u64 {
    // SAFETY: the caller's guarantee.
    unsafe { *(*(obj as *const *const u64)).add(slot) }
}

/// The calling thread's spies, newest first (the order Windows calls
/// them in), each with a reference taken: a spy may revoke itself or
/// another one from its callback. Only this thread changes its own list.
fn spies() -> Vec<u64> {
    let list: Vec<u64> =
        SPIES.lock().unwrap().get(&os_sys::gettid()).map_or(Vec::new(), |v| v.iter().rev().map(|&(_, s)| s).collect());
    for &s in &list {
        // SAFETY: a registered IInitializeSpy: AddRef is slot 1.
        let add_ref: extern "win64" fn(u64) -> u32 = unsafe { core::mem::transmute(method(s, 1)) };
        add_ref(s);
    }
    list
}

/// Drops the references `spies` took.
fn release_spies(list: &[u64]) {
    for &s in list {
        // SAFETY: a reference taken by `spies`: Release is slot 2.
        let release: extern "win64" fn(u64) -> u32 = unsafe { core::mem::transmute(method(s, 2)) };
        release(s);
    }
}

fn apartment_refs(tid: u64) -> u32 {
    COM.lock().unwrap().threads.get(&tid).map_or(0, |&(_, n)| n)
}

extern "win64" fn CoInitializeEx(reserved: u64, flags: u32) -> u32 {
    if reserved != 0 || flags & !COINIT_KNOWN != 0 {
        return E_INVALIDARG;
    }
    let tid = os_sys::gettid();
    let spies = spies();
    for &s in &spies {
        // SAFETY: a registered IInitializeSpy: PreInitialize is slot 3.
        let f: extern "win64" fn(u64, u32, u32) -> u32 = unsafe { core::mem::transmute(method(s, 3)) };
        f(s, flags, apartment_refs(tid));
    }
    let kind = if flags & COINIT_APARTMENTTHREADED != 0 { Apartment::Single } else { Apartment::Multi };
    let mut hr = initialize_apartment(&mut COM.lock().unwrap(), tid, kind);
    for &s in &spies {
        // SAFETY: as above: PostInitialize is slot 4, and may change the result.
        let f: extern "win64" fn(u64, u32, u32, u32) -> u32 = unsafe { core::mem::transmute(method(s, 4)) };
        hr = f(s, hr, flags, apartment_refs(tid));
    }
    release_spies(&spies);
    hr
}

/// CoInitializeEx for other modules (RoInitialize): an STA or the MTA.
pub(crate) fn co_initialize(sta: bool) -> u32 {
    CoInitializeEx(0, if sta { COINIT_APARTMENTTHREADED } else { 0 })
}

pub(crate) fn co_uninitialize() {
    CoUninitialize()
}

/// CoRegisterInitializeSpy: `spy` (an IInitializeSpy, held with AddRef)
/// is told about this thread's CoInitialize and CoUninitialize calls.
extern "win64" fn CoRegisterInitializeSpy(spy: u64, cookie: *mut u64) -> u32 {
    const IID_IINITIALIZESPY: [u8; 16] =
        [0x34, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46];
    if spy == 0 || cookie.is_null() {
        return E_INVALIDARG;
    }
    // The interface the caller hands may be any of the object's: ask for
    // IInitializeSpy itself (QueryInterface also takes the reference).
    let mut iface = 0u64;
    // SAFETY: a COM object: QueryInterface is slot 0.
    let qi: extern "win64" fn(u64, *const [u8; 16], *mut u64) -> u32 = unsafe { core::mem::transmute(method(spy, 0)) };
    if qi(spy, &IID_IINITIALIZESPY, &mut iface) != S_OK || iface == 0 {
        return E_NOINTERFACE;
    }
    let c = NEXT_SPY.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    SPIES.lock().unwrap().entry(os_sys::gettid()).or_default().push((c, iface));
    // SAFETY: the caller's ULARGE_INTEGER.
    unsafe { *cookie = c };
    S_OK
}

extern "win64" fn CoRevokeInitializeSpy(cookie: u64) -> u32 {
    let removed = {
        let mut all = SPIES.lock().unwrap();
        let Some(list) = all.get_mut(&os_sys::gettid()) else { return E_INVALIDARG };
        let Some(i) = list.iter().position(|&(c, _)| c == cookie) else { return E_INVALIDARG };
        list.remove(i).1
    };
    // SAFETY: the reference taken at registration: Release is slot 2.
    let release: extern "win64" fn(u64) -> u32 = unsafe { core::mem::transmute(method(removed, 2)) };
    release(removed);
    S_OK
}

/// CoCreateGuid: a random (version 4) GUID.
extern "win64" fn CoCreateGuid(out: *mut [u8; 16]) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let mut g = [0u8; 16];
    if !crate::ucrt::entropy(&mut g) {
        return 0x8000_4005; // E_FAIL
    }
    g[7] = (g[7] & 0x0f) | 0x40; // Data3's version nibble
    g[8] = (g[8] & 0x3f) | 0x80; // RFC 4122 variant
                                 // SAFETY: the caller's GUID.
    unsafe { *out = g };
    S_OK
}

extern "win64" fn CoInitialize(reserved: u64) -> u32 {
    CoInitializeEx(reserved, COINIT_APARTMENTTHREADED)
}

fn uninitialize_apartment(com: &mut Com, tid: u64) {
    if let Some((_, n)) = com.threads.get_mut(&tid) {
        *n -= 1;
        if *n == 0 {
            com.threads.remove(&tid);
        }
    }
}

extern "win64" fn CoUninitialize() {
    let tid = os_sys::gettid();
    let spies = spies();
    for &s in &spies {
        // SAFETY: a registered IInitializeSpy: PreUninitialize is slot 5.
        let f: extern "win64" fn(u64, u32) -> u32 = unsafe { core::mem::transmute(method(s, 5)) };
        f(s, apartment_refs(tid));
    }
    uninitialize_apartment(&mut COM.lock().unwrap(), tid);
    for &s in &spies {
        // SAFETY: as above: PostUninitialize is slot 6.
        let f: extern "win64" fn(u64, u32) -> u32 = unsafe { core::mem::transmute(method(s, 6)) };
        f(s, apartment_refs(tid));
    }
    release_spies(&spies);
}

// Windows also exposes these OLE Automation functions through ole32.
use crate::oleaut32::{GetErrorInfo, SetErrorInfo};

extern "win64" fn OleInitialize(reserved: u64) -> u32 {
    if reserved != 0 {
        return E_INVALIDARG;
    }
    let tid = os_sys::gettid();
    let mut com = COM.lock().unwrap();
    let hr = initialize_apartment(&mut com, tid, Apartment::Single);
    if hr != S_OK && hr != S_FALSE {
        return hr;
    }
    let count = com.ole_threads.entry(tid).or_insert(0);
    let hr = if *count == 0 { S_OK } else { S_FALSE };
    *count += 1;
    hr
}

extern "win64" fn OleUninitialize() {
    let tid = os_sys::gettid();
    let mut com = COM.lock().unwrap();
    let Some(count) = com.ole_threads.get_mut(&tid) else { return };
    *count -= 1;
    if *count == 0 {
        com.ole_threads.remove(&tid);
    }
    uninitialize_apartment(&mut com, tid);
}

/// The calling thread's apartment, and whether it is in it explicitly or
/// only because the process has an MTA (Windows puts every thread of such a
/// process into the MTA implicitly).
extern "win64" fn CoGetApartmentType(kind: *mut i32, qualifier: *mut i32) -> u32 {
    if kind.is_null() || qualifier.is_null() {
        return E_POINTER;
    }
    let com = COM.lock().unwrap();
    let (t, q) = match (com.threads.get(&os_sys::gettid()), com.mta_exists()) {
        (Some((Apartment::Single, _)), _) => (APTTYPE_STA, APTTYPEQUALIFIER_NONE),
        (Some((Apartment::Multi, _)), _) => (APTTYPE_MTA, APTTYPEQUALIFIER_NONE),
        (None, true) => (APTTYPE_MTA, APTTYPEQUALIFIER_IMPLICIT_MTA),
        (None, false) => return CO_E_NOTINITIALIZED,
    };
    // SAFETY: both out pointers were checked above.
    unsafe {
        *kind = t;
        *qualifier = q;
    }
    S_OK
}

/// Records the process's COM security. With no COM servers or remote
/// calls on FerNT nothing ever authenticates with it, but it can be set
/// once, after the caller has entered an apartment, as on Windows.
#[allow(clippy::too_many_arguments)]
extern "win64" fn CoInitializeSecurity(
    _sd: u64,
    _count: i32,
    _services: u64,
    _r1: u64,
    _authn: u32,
    _imp: u32,
    _list: u64,
    _caps: u32,
    _r3: u64,
) -> u32 {
    let tid = os_sys::gettid();
    let mut com = COM.lock().unwrap();
    if !com.threads.contains_key(&tid) {
        return CO_E_NOTINITIALIZED;
    }
    if com.security_set {
        return RPC_E_TOO_LATE;
    }
    com.security_set = true;
    S_OK
}

// ---- class factories and COM class registry --------------------------------------------

const IID_ICLASSFACTORY: [u8; 16] = [0x01, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46];
const IID_IMALLOC: [u8; 16] = [0x02, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46];
const CLSID_FILE_OPEN_DIALOG: [u8; 16] =
    [0x9c, 0x5a, 0x1c, 0xdc, 0x8a, 0xe8, 0xde, 0x4d, 0xa5, 0xa1, 0x60, 0xf8, 0x2a, 0x20, 0xae, 0xf7];
const CLSID_FILE_SAVE_DIALOG: [u8; 16] =
    [0xf3, 0xe2, 0xb4, 0xc0, 0x21, 0xba, 0x73, 0x47, 0x8d, 0xba, 0x33, 0x5e, 0xc9, 0x46, 0xeb, 0x8b];

struct ClassEntry {
    cookie: u64,
    clsid: [u8; 16],
    factory: u64,
    context: u32,
    flags: u32,
    suspended: bool,
}

static CLASS_OBJECTS: Mutex<Vec<ClassEntry>> = Mutex::new(Vec::new());
static NEXT_CLASS_COOKIE: AtomicU32 = AtomicU32::new(1);

const REGFLG_SUSPENDED: u32 = 0x4;

fn is_builtin_clsid(c: &[u8; 16]) -> bool {
    *c == crate::shelllink::CLSID_SHELLLINK
        || *c == crate::propsys::CLSID_PROPERTY_SYSTEM
        || *c == crate::propsys::CLSID_INMEMORYPROPERTYSTORE
        || *c == CLSID_FILE_OPEN_DIALOG
        || *c == CLSID_FILE_SAVE_DIALOG
}

/// Creates one of FerNT's built-in COM objects. The interfaces follow the
/// same layout as the rest of ole32.
fn create_builtin(c: &[u8; 16], outer: u64, iid: *const [u8; 16], out: *mut u64) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    if iid.is_null() {
        return E_INVALIDARG;
    }
    if outer != 0 {
        return CLASS_E_NOAGGREGATION;
    }
    if *c == crate::shelllink::CLSID_SHELLLINK {
        // SAFETY: caller's IID and out pointer.
        return unsafe { crate::shelllink::create(iid as *const u8, out) };
    }
    if *c == crate::propsys::CLSID_PROPERTY_SYSTEM {
        // SAFETY: caller's IID and out pointer.
        return crate::propsys::create_property_system(iid as *const u8, out);
    }
    if *c == crate::propsys::CLSID_INMEMORYPROPERTYSTORE {
        // SAFETY: caller's IID and out pointer.
        return crate::propsys::create_memory_property_store(iid, out);
    }
    if *c == CLSID_FILE_OPEN_DIALOG || *c == CLSID_FILE_SAVE_DIALOG {
        return crate::commdlg::create_file_dialog(*c == CLSID_FILE_SAVE_DIALOG, out);
    }
    REGDB_E_CLASSNOTREG
}

type ComQueryInterface = extern "win64" fn(u64, *const [u8; 16], *mut u64) -> u32;
type ComCreateInstance = extern "win64" fn(u64, u64, *const [u8; 16], *mut u64) -> u32;

fn com_qi(obj: u64, iid: *const [u8; 16], out: *mut u64) -> u32 {
    if obj == 0 {
        return E_INVALIDARG;
    }
    // SAFETY: a COM object: slot 0 is QueryInterface.
    unsafe {
        let vtbl = *(obj as *const *const u64);
        let f: ComQueryInterface = core::mem::transmute(*vtbl);
        f(obj, iid, out)
    }
}

fn factory_create_instance(factory: u64, outer: u64, iid: *const [u8; 16], out: *mut u64) -> u32 {
    if factory == 0 {
        return E_INVALIDARG;
    }
    // SAFETY: IClassFactory::CreateInstance is slot 3.
    unsafe {
        let vtbl = *(factory as *const *const u64);
        let f: ComCreateInstance = core::mem::transmute(*vtbl.add(3));
        f(factory, outer, iid, out)
    }
}

fn find_class_factory(clsid: &[u8; 16]) -> Option<u64> {
    let regs = CLASS_OBJECTS.lock().unwrap();
    regs.iter().rev().find(|e| e.clsid == *clsid && !e.suspended).map(|e| e.factory)
}

// Built-in classes also expose an IClassFactory through CoGetClassObject.
#[repr(C)]
struct BuiltinFactoryVtbl {
    query_interface: extern "win64" fn(u64, *const [u8; 16], *mut u64) -> u32,
    add_ref: extern "win64" fn(u64) -> u32,
    release: extern "win64" fn(u64) -> u32,
    create_instance: extern "win64" fn(u64, u64, *const [u8; 16], *mut u64) -> u32,
    lock_server: extern "win64" fn(u64, i32) -> u32,
}

#[repr(C)]
struct BuiltinFactory {
    vtbl: &'static BuiltinFactoryVtbl,
    refs: AtomicU32,
    clsid: [u8; 16],
}

static BUILTIN_FACTORY_VTBL: BuiltinFactoryVtbl = BuiltinFactoryVtbl {
    query_interface: builtin_factory_qi,
    add_ref: builtin_factory_addref,
    release: builtin_factory_release,
    create_instance: builtin_factory_create,
    lock_server: builtin_factory_lock,
};

extern "win64" fn builtin_factory_qi(this: u64, riid: *const [u8; 16], out: *mut u64) -> u32 {
    if riid.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: caller's IID and out pointer.
    unsafe {
        if *riid == IID_IUNKNOWN || *riid == IID_ICLASSFACTORY {
            builtin_factory_addref(this);
            *out = this;
            return S_OK;
        }
        *out = 0;
    }
    E_NOINTERFACE
}

extern "win64" fn builtin_factory_addref(this: u64) -> u32 {
    // SAFETY: a BuiltinFactory.
    unsafe { (*(this as *const BuiltinFactory)).refs.fetch_add(1, Ordering::AcqRel) + 1 }
}

extern "win64" fn builtin_factory_release(this: u64) -> u32 {
    // SAFETY: a BuiltinFactory.
    let left = unsafe { (*(this as *const BuiltinFactory)).refs.fetch_sub(1, Ordering::AcqRel) - 1 };
    if left == 0 {
        // SAFETY: last reference.
        drop(unsafe { Box::from_raw(this as *mut BuiltinFactory) });
    }
    left
}

extern "win64" fn builtin_factory_create(this: u64, outer: u64, iid: *const [u8; 16], out: *mut u64) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    if iid.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: a BuiltinFactory.
    let clsid = unsafe { (*(this as *const BuiltinFactory)).clsid };
    create_builtin(&clsid, outer, iid, out)
}

extern "win64" fn builtin_factory_lock(_this: u64, _lock: i32) -> u32 {
    S_OK
}

fn make_builtin_factory(clsid: &[u8; 16]) -> u64 {
    Box::into_raw(Box::new(BuiltinFactory { vtbl: &BUILTIN_FACTORY_VTBL, refs: AtomicU32::new(1), clsid: *clsid }))
        as u64
}

extern "win64" fn CoCreateInstance(
    clsid: *const [u8; 16],
    outer: u64,
    context: u32,
    iid: *const [u8; 16],
    out: *mut u64,
) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    if !initialized() {
        return CO_E_NOTINITIALIZED;
    }
    if clsid.is_null() || iid.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's CLSID and IID.
    let c = unsafe { *clsid };
    if let Some(factory) = find_class_factory(&c) {
        return factory_create_instance(factory, outer, iid, out);
    }
    let _ = context;
    create_builtin(&c, outer, iid, out)
}

extern "win64" fn CoGetClassObject(
    rclsid: *const [u8; 16],
    _context: u32,
    _reserved: u64,
    riid: *const [u8; 16],
    out: *mut u64,
) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    if !initialized() {
        return CO_E_NOTINITIALIZED;
    }
    if rclsid.is_null() || riid.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's CLSID and IID.
    let c = unsafe { *rclsid };
    if let Some(factory) = find_class_factory(&c) {
        return com_qi(factory, riid, out);
    }
    if is_builtin_clsid(&c) {
        let factory = make_builtin_factory(&c);
        let hr = com_qi(factory, riid, out);
        builtin_factory_release(factory);
        return hr;
    }
    REGDB_E_CLASSNOTREG
}

extern "win64" fn CoRegisterClassObject(
    rclsid: *const [u8; 16],
    unk: u64,
    context: u32,
    flags: u32,
    cookie: *mut u64,
) -> u32 {
    if rclsid.is_null() || cookie.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's cookie output.
    unsafe { *cookie = 0 };
    if unk == 0 {
        return E_INVALIDARG;
    }
    let mut factory = 0u64;
    let hr = com_qi(unk, IID_ICLASSFACTORY.as_ptr() as *const [u8; 16], &mut factory);
    if hr != S_OK || factory == 0 {
        // Also accept an object that is directly an IClassFactory.
        let hr2 = com_qi(unk, IID_IUNKNOWN.as_ptr() as *const [u8; 16], &mut factory);
        if hr2 != S_OK || factory == 0 {
            return if hr != S_OK { hr } else { E_NOINTERFACE };
        }
    }
    let cookie_val = NEXT_CLASS_COOKIE.fetch_add(1, Ordering::Relaxed) as u64;
    // SAFETY: caller's CLSID.
    let c = unsafe { *rclsid };
    CLASS_OBJECTS.lock().unwrap().push(ClassEntry {
        cookie: cookie_val,
        clsid: c,
        factory,
        context,
        flags,
        suspended: flags & REGFLG_SUSPENDED != 0,
    });
    // SAFETY: caller's cookie output.
    unsafe { *cookie = cookie_val };
    S_OK
}

extern "win64" fn CoRevokeClassObject(cookie: u64) -> u32 {
    let removed = {
        let mut regs = CLASS_OBJECTS.lock().unwrap();
        let Some(i) = regs.iter().position(|e| e.cookie == cookie) else { return E_INVALIDARG };
        regs.remove(i).factory
    };
    com_call(removed, 2);
    S_OK
}

extern "win64" fn CoResumeClassObjects() -> u32 {
    for e in CLASS_OBJECTS.lock().unwrap().iter_mut() {
        e.suspended = false;
    }
    S_OK
}

extern "win64" fn CoSuspendClassObjects() -> u32 {
    for e in CLASS_OBJECTS.lock().unwrap().iter_mut() {
        e.suspended = true;
    }
    S_OK
}

extern "win64" fn CoCreateInstanceFromApp(
    clsid: *const [u8; 16],
    outer: u64,
    context: u32,
    _reserved: u64,
    count: u32,
    results: *mut u8,
) -> u32 {
    CoCreateInstanceEx(clsid, outer, context, 0, count, results)
}

extern "win64" fn CoCreateInstanceEx(
    clsid: *const [u8; 16],
    outer: u64,
    context: u32,
    _server_info: u64,
    count: u32,
    results: *mut u8,
) -> u32 {
    if results.is_null() && count > 0 {
        return E_INVALIDARG;
    }
    if clsid.is_null() {
        return E_INVALIDARG;
    }
    let narrow = crate::wow64::is_active();
    let stride = if narrow { 12usize } else { 24usize };
    let mut last_error = S_OK;
    for i in 0..count as usize {
        let base = i * stride;
        // SAFETY: caller's array of MULTI_QI.
        let (iid, itf_out, hr_out) = unsafe {
            if narrow {
                (
                    *(results.add(base) as *const u32) as u64,
                    (results.add(base + 4)) as u64,
                    (results.add(base + 8)) as u64,
                )
            } else {
                (*(results.add(base) as *const u64), (results.add(base + 8)) as u64, (results.add(base + 16)) as u64)
            }
        };
        let mut ptr = 0u64;
        let hr = if iid == 0 {
            E_INVALIDARG
        } else {
            CoCreateInstance(clsid, outer, context, iid as *const [u8; 16], &mut ptr)
        };
        // SAFETY: caller's MULTI_QI fields.
        unsafe {
            if narrow {
                *(itf_out as *mut u32) = if hr == S_OK { ptr as u32 } else { 0 };
            } else {
                *(itf_out as *mut u64) = if hr == S_OK { ptr } else { 0 };
            }
            *(hr_out as *mut u32) = hr;
        }
        if hr != S_OK {
            last_error = hr;
        }
    }
    last_error
}

extern "win64" fn CoGetObject(name: *const u16, _bind_options: u64, riid: *const u8, out: *mut u64) -> u32 {
    if name.is_null() || riid.is_null() || out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    // Accept "clsid:<guid>" and plain braced GUIDs.
    let Some(text) = (unsafe { crate::path::wide_to_string(name) }) else { return E_INVALIDARG };
    let t = text.strip_prefix("clsid:").or_else(|| text.strip_prefix("CLSID:")).unwrap_or(&text);
    let trimmed = t.trim();
    let Some(g) = parse_guid(trimmed) else { return REGDB_E_CLASSNOTREG };
    // SAFETY: caller's IID and out pointer.
    CoCreateInstance(&g as *const [u8; 16], 0, 0x17f, riid as *const [u8; 16], out)
}

/// IID_IForegroundTransfer {00000145-0000-0000-C000-000000000046}.
const IID_IFOREGROUND_TRANSFER: [u8; 16] = [0x45, 0x01, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46];

type QueryInterface = extern "win64" fn(u64, *const u8, *mut u64) -> u32;
type Release = extern "win64" fn(u64) -> u32;
type AllowForegroundTransfer = extern "win64" fn(u64, u64) -> u32;

/// Asks the object (through IForegroundTransfer) to let its server take
/// the foreground.
extern "win64" fn CoAllowSetForegroundWindow(unk: u64, reserved: u64) -> u32 {
    if unk == 0 || reserved != 0 {
        return E_INVALIDARG;
    }
    let mut ft = 0u64;
    // SAFETY: `unk` is a COM object: its first word is its vtable.
    unsafe {
        let vtbl = *(unk as *const *const u64);
        let qi: QueryInterface = core::mem::transmute(*vtbl);
        let hr = qi(unk, IID_IFOREGROUND_TRANSFER.as_ptr(), &mut ft);
        if hr != S_OK || ft == 0 {
            return hr;
        }
        let fvtbl = *(ft as *const *const u64);
        let allow: AllowForegroundTransfer = core::mem::transmute(*fvtbl.add(3));
        let release: Release = core::mem::transmute(*fvtbl.add(2));
        let hr = allow(ft, 0);
        release(ft);
        hr
    }
}

/// Keeps the MTA in existence without entering it (the cookie is opaque).
extern "win64" fn CoIncrementMTAUsage(cookie: *mut u64) -> u32 {
    if cookie.is_null() {
        return E_INVALIDARG;
    }
    let mut com = COM.lock().unwrap();
    com.mta_usage += 1;
    // SAFETY: the caller's CO_MTA_USAGE_COOKIE.
    unsafe { *cookie = 0x4d54_4100 + com.mta_usage as u64 };
    S_OK
}

extern "win64" fn CoDecrementMTAUsage(cookie: u64) -> u32 {
    let mut com = COM.lock().unwrap();
    if cookie == 0 || com.mta_usage == 0 {
        return E_INVALIDARG;
    }
    com.mta_usage -= 1;
    S_OK
}

/// Outside an incoming call (there never is one here) the caller's thread
/// is unknown: 0, with S_OK, as Windows reports it.
extern "win64" fn CoGetCallerTID(tid: *mut u32) -> u32 {
    if tid.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's DWORD.
    unsafe { *tid = 0 };
    S_OK
}

// ---- object contexts, context tokens and external locks ------------------------------

const IID_ICOMTHREADINGINFO: [u8; 16] =
    [0xce, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46];
const IID_IEXTERNALCONNECTION: [u8; 16] =
    [0x19, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46];
const THDTYPE_BLOCKMESSAGES: i32 = 0;
const THDTYPE_PROCESSMESSAGES: i32 = 1;

#[repr(C)]
struct ComContextVtbl {
    query_interface: extern "win64" fn(u64, *const [u8; 16], *mut u64) -> u32,
    add_ref: extern "win64" fn(u64) -> u32,
    release: extern "win64" fn(u64) -> u32,
    get_current_apartment_type: extern "win64" fn(u64, *mut i32) -> u32,
    get_current_thread_type: extern "win64" fn(u64, *mut i32) -> u32,
    get_current_logical_thread_id: extern "win64" fn(u64, *mut [u8; 16]) -> u32,
    set_current_logical_thread_id: extern "win64" fn(u64, *const [u8; 16]) -> u32,
}

#[repr(C)]
struct ComContext {
    vtbl: &'static ComContextVtbl,
    refs: AtomicU32,
}

static COM_CONTEXT_VTBL: ComContextVtbl = ComContextVtbl {
    query_interface: com_context_qi,
    add_ref: com_context_addref,
    release: com_context_release,
    get_current_apartment_type: com_context_get_apartment_type,
    get_current_thread_type: com_context_get_thread_type,
    get_current_logical_thread_id: com_context_get_logical_thread_id,
    set_current_logical_thread_id: com_context_set_logical_thread_id,
};

static COM_CONTEXT: ComContext = ComContext { vtbl: &COM_CONTEXT_VTBL, refs: AtomicU32::new(1) };
static LOGICAL_IDS: Mutex<BTreeMap<u64, [u8; 16]>> = Mutex::new(BTreeMap::new());

fn com_context_addr() -> u64 {
    core::ptr::addr_of!(COM_CONTEXT) as u64
}

extern "win64" fn com_context_qi(this: u64, riid: *const [u8; 16], out: *mut u64) -> u32 {
    if riid.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: caller's IID and out pointer.
    unsafe {
        if *riid == IID_IUNKNOWN || *riid == IID_ICOMTHREADINGINFO {
            com_context_addref(this);
            *out = this;
            return S_OK;
        }
        *out = 0;
    }
    E_NOINTERFACE
}

extern "win64" fn com_context_addref(_this: u64) -> u32 {
    // SAFETY: COM_CONTEXT is a process-lifetime static.
    unsafe { (*core::ptr::addr_of!(COM_CONTEXT)).refs.fetch_add(1, Ordering::AcqRel) + 1 }
}

extern "win64" fn com_context_release(_this: u64) -> u32 {
    // Keep the static context object alive as the token returned by
    // CoGetContextToken; releasing references saturates at one.
    let refs = unsafe { &(*core::ptr::addr_of!(COM_CONTEXT)).refs };
    let old = refs.load(Ordering::Acquire);
    if old > 1 {
        refs.fetch_sub(1, Ordering::AcqRel);
        old - 1
    } else {
        1
    }
}

fn current_apartment(com: &Com) -> Option<Apartment> {
    match (com.threads.get(&os_sys::gettid()), com.mta_exists()) {
        (Some((Apartment::Single, _)), _) => Some(Apartment::Single),
        (Some((Apartment::Multi, _)), _) => Some(Apartment::Multi),
        (None, true) => Some(Apartment::Multi),
        (None, false) => None,
    }
}

extern "win64" fn com_context_get_apartment_type(_this: u64, out: *mut i32) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    let com = COM.lock().unwrap();
    let Some(kind) = current_apartment(&com) else { return CO_E_NOTINITIALIZED };
    // SAFETY: caller's APTTYPE output.
    unsafe { *out = if kind == Apartment::Single { APTTYPE_STA } else { APTTYPE_MTA } };
    S_OK
}

extern "win64" fn com_context_get_thread_type(_this: u64, out: *mut i32) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    let com = COM.lock().unwrap();
    let Some(kind) = current_apartment(&com) else { return CO_E_NOTINITIALIZED };
    // SAFETY: caller's THDTYPE output.
    unsafe {
        *out = match kind {
            Apartment::Single => THDTYPE_PROCESSMESSAGES,
            Apartment::Multi => THDTYPE_BLOCKMESSAGES,
        };
    }
    S_OK
}

fn logical_thread_id(tid: u64) -> [u8; 16] {
    let mut ids = LOGICAL_IDS.lock().unwrap();
    if let Some(g) = ids.get(&tid) {
        return *g;
    }
    let pid = os_std::process::id().unwrap_or(0) as u64;
    let mut g = [0u8; 16];
    g[0..8].copy_from_slice(&tid.to_le_bytes());
    g[8..16].copy_from_slice(&(pid ^ 0x434f_4d00_0000_0000).to_le_bytes());
    ids.insert(tid, g);
    g
}

extern "win64" fn com_context_get_logical_thread_id(_this: u64, out: *mut [u8; 16]) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    let g = logical_thread_id(os_sys::gettid());
    // SAFETY: caller's GUID output.
    unsafe { *out = g };
    S_OK
}

extern "win64" fn com_context_set_logical_thread_id(_this: u64, guid: *const [u8; 16]) -> u32 {
    if guid.is_null() {
        return E_POINTER;
    }
    // SAFETY: caller's GUID input.
    let g = unsafe { *guid };
    LOGICAL_IDS.lock().unwrap().insert(os_sys::gettid(), g);
    S_OK
}

extern "win64" fn CoGetObjectContext(riid: *const [u8; 16], out: *mut u64) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: caller's interface pointer output.
    unsafe { *out = 0 };
    if riid.is_null() {
        return E_INVALIDARG;
    }
    let active = {
        let com = COM.lock().unwrap();
        current_apartment(&com).is_some()
    };
    if !active {
        return CO_E_NOTINITIALIZED;
    }
    com_context_qi(com_context_addr(), riid, out)
}

extern "win64" fn CoGetContextToken(token: *mut u64) -> u32 {
    if token.is_null() {
        return E_POINTER;
    }
    let active = {
        let com = COM.lock().unwrap();
        current_apartment(&com).is_some()
    };
    if !active {
        return CO_E_NOTINITIALIZED;
    }
    // SAFETY: caller's ULONG_PTR output.
    unsafe { *token = com_context_addr() };
    S_OK
}

static COM_LOCKS: Mutex<BTreeMap<u64, Vec<u64>>> = Mutex::new(BTreeMap::new());

type ComAddRef = extern "win64" fn(u64) -> u32;
type ComRelease = extern "win64" fn(u64) -> u32;
type ComQueryIExternal = extern "win64" fn(u64, *const [u8; 16], *mut u64) -> u32;
type ComAddConnection = extern "win64" fn(u64, u32, u32) -> u32;
type ComReleaseConnection = extern "win64" fn(u64, u32, u32, i32) -> u32;

/// Locks or unlocks an object with an external connection. A lock takes an
/// AddRef and, when supported, calls IExternalConnection::AddConnection; the
/// matching unlock calls ReleaseConnection and Release.
extern "win64" fn CoLockObjectExternal(unk: u64, lock: i32, last_unlock_releases: i32) -> u32 {
    if unk == 0 {
        return E_INVALIDARG;
    }
    // SAFETY: unk is a live COM object whose vtable starts with IUnknown.
    unsafe {
        let vtbl = *(unk as *const *const u64);
        let add_ref: ComAddRef = core::mem::transmute(*vtbl.add(1));
        if lock != 0 {
            add_ref(unk);
            let qi: ComQueryIExternal = core::mem::transmute(*vtbl);
            let mut ext = 0u64;
            let hr = qi(unk, &IID_IEXTERNALCONNECTION, &mut ext);
            if hr == S_OK && ext != 0 {
                let evtbl = *(ext as *const *const u64);
                let add_connection: ComAddConnection = core::mem::transmute(*evtbl.add(3));
                add_connection(ext, 1, 0);
            } else if ext != 0 {
                let evtbl = *(ext as *const *const u64);
                let release_iface: ComRelease = core::mem::transmute(*evtbl.add(2));
                release_iface(ext);
                ext = 0;
            }
            COM_LOCKS.lock().unwrap().entry(unk).or_default().push(ext);
            return S_OK;
        }
    }
    let ext = {
        let mut locks = COM_LOCKS.lock().unwrap();
        let mut found = None;
        let mut remove = false;
        if let Some(list) = locks.get_mut(&unk) {
            found = list.pop();
            if list.is_empty() {
                remove = true;
            }
        }
        if remove {
            locks.remove(&unk);
        }
        found
    };
    let Some(ext) = ext else { return S_OK };
    // SAFETY: the references and external interface taken by the lock.
    unsafe {
        if ext != 0 {
            let evtbl = *(ext as *const *const u64);
            let release_connection: ComReleaseConnection = core::mem::transmute(*evtbl.add(4));
            release_connection(ext, 1, 0, (last_unlock_releases != 0) as i32);
            let release_iface: ComRelease = core::mem::transmute(*evtbl.add(2));
            release_iface(ext);
        }
        let vtbl = *(unk as *const *const u64);
        let release: ComRelease = core::mem::transmute(*vtbl.add(2));
        release(unk);
    }
    S_OK
}

// ---- GUID strings ------------------------------------------------------------------------

const CO_E_CLASSSTRING: u32 = 0x8004_01F3;
const E_OUTOFMEMORY: u32 = 0x8007_000E;

/// "{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}", as StringFromGUID2 writes it.
fn guid_string(g: *const u8) -> String {
    // SAFETY: the caller's 16-byte GUID.
    let b = unsafe { core::slice::from_raw_parts(g, 16) };
    let d1 = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let d2 = u16::from_le_bytes([b[4], b[5]]);
    let d3 = u16::from_le_bytes([b[6], b[7]]);
    alloc::format!(
        "{{{d1:08X}-{d2:04X}-{d3:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

/// A braced GUID string (exactly 38 characters), or None.
fn parse_guid(s: &str) -> Option<[u8; 16]> {
    let inner = s.strip_prefix('{')?.strip_suffix('}')?;
    let parts: Vec<&str> = inner.split('-').collect();
    if parts.len() != 5
        || parts.iter().zip([8, 4, 4, 4, 12]).any(|(p, l)| p.len() != l || !p.bytes().all(|c| c.is_ascii_hexdigit()))
    {
        return None;
    }
    let hex = |s: &str| u64::from_str_radix(s, 16).ok();
    let mut g = [0u8; 16];
    g[0..4].copy_from_slice(&(hex(parts[0])? as u32).to_le_bytes());
    g[4..6].copy_from_slice(&(hex(parts[1])? as u16).to_le_bytes());
    g[6..8].copy_from_slice(&(hex(parts[2])? as u16).to_le_bytes());
    g[8..10].copy_from_slice(&(hex(parts[3])? as u16).to_be_bytes());
    g[10..16].copy_from_slice(&hex(parts[4])?.to_be_bytes()[2..]);
    Some(g)
}

/// NULL reads as the nil GUID; anything else must be a braced GUID.
fn guid_from(s: *const u16, out: *mut u8, bad: u32) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let g = if s.is_null() {
        [0u8; 16]
    } else {
        // SAFETY: a NUL-terminated string.
        match unsafe { crate::path::wide_to_string(s) }.as_deref().and_then(parse_guid) {
            Some(g) => g,
            None => return bad,
        }
    };
    // SAFETY: the caller's 16-byte GUID.
    unsafe { core::ptr::copy_nonoverlapping(g.as_ptr(), out, 16) };
    S_OK
}

/// FerNT registers no ProgIDs, so only GUID strings name a class.
extern "win64" fn CLSIDFromString(s: *const u16, out: *mut u8) -> u32 {
    guid_from(s, out, CO_E_CLASSSTRING)
}

extern "win64" fn IIDFromString(s: *const u16, out: *mut u8) -> u32 {
    guid_from(s, out, E_INVALIDARG)
}

extern "win64" fn StringFromGUID2(g: *const u8, buf: *mut u16, cch: i32) -> i32 {
    if g.is_null() || buf.is_null() || cch < 39 {
        return 0;
    }
    for (i, c) in guid_string(g).encode_utf16().chain(core::iter::once(0)).enumerate() {
        // SAFETY: the caller's buffer of at least 39 WCHARs.
        unsafe { *buf.add(i) = c };
    }
    39
}

extern "win64" fn StringFromCLSID(g: *const u8, out: *mut u64) -> u32 {
    if g.is_null() || out.is_null() {
        return E_INVALIDARG;
    }
    let p = CoTaskMemAlloc(39 * 2);
    if p == 0 {
        return E_OUTOFMEMORY;
    }
    StringFromGUID2(g, p as *mut u16, 39);
    // SAFETY: the caller's out pointer.
    unsafe { *out = p };
    S_OK
}

extern "win64" fn StringFromIID(g: *const u8, out: *mut u64) -> u32 {
    StringFromCLSID(g, out)
}

// ---- IMalloc, ProgIDs, file times, waits, marshaling --------------------------------------

#[repr(C)]
struct MallocVtbl {
    query_interface: extern "win64" fn(u64, *const [u8; 16], *mut u64) -> u32,
    add_ref: extern "win64" fn(u64) -> u32,
    release: extern "win64" fn(u64) -> u32,
    alloc: extern "win64" fn(u64, usize) -> u64,
    realloc: extern "win64" fn(u64, u64, usize) -> u64,
    free: extern "win64" fn(u64, u64),
    get_size: extern "win64" fn(u64, u64) -> usize,
    did_alloc: extern "win64" fn(u64, u64) -> i32,
    heap_minimize: extern "win64" fn(u64) -> u32,
}

#[repr(C)]
struct TaskMalloc {
    vtbl: &'static MallocVtbl,
    refs: AtomicU32,
}

static MALLOC_VTBL: MallocVtbl = MallocVtbl {
    query_interface: malloc_qi,
    add_ref: malloc_addref,
    release: malloc_release,
    alloc: malloc_alloc,
    realloc: malloc_realloc,
    free: malloc_free,
    get_size: malloc_get_size,
    did_alloc: malloc_did_alloc,
    heap_minimize: malloc_heap_minimize,
};

// Sync is safe because refs is atomic and the vtable and pointer are immutable.
static TASK_MALLOC: TaskMalloc = TaskMalloc { vtbl: &MALLOC_VTBL, refs: AtomicU32::new(1) };

extern "win64" fn malloc_qi(this: u64, riid: *const [u8; 16], out: *mut u64) -> u32 {
    if riid.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: caller's IID and out pointer.
    unsafe {
        if *riid == IID_IUNKNOWN || *riid == IID_IMALLOC {
            malloc_addref(this);
            *out = this;
            return S_OK;
        }
        *out = 0;
    }
    E_NOINTERFACE
}

extern "win64" fn malloc_addref(this: u64) -> u32 {
    // SAFETY: the static TASK_MALLOC or a caller's IMalloc.
    unsafe { (*(this as *const TaskMalloc)).refs.fetch_add(1, Ordering::AcqRel) + 1 }
}

extern "win64" fn malloc_release(this: u64) -> u32 {
    // SAFETY: as above; the static object is never freed.
    unsafe { (*(this as *const TaskMalloc)).refs.fetch_sub(1, Ordering::AcqRel) - 1 }
}

extern "win64" fn malloc_alloc(_this: u64, size: usize) -> u64 {
    CoTaskMemAlloc(size)
}

extern "win64" fn malloc_realloc(_this: u64, p: u64, size: usize) -> u64 {
    CoTaskMemRealloc(p, size)
}

extern "win64" fn malloc_free(_this: u64, p: u64) {
    CoTaskMemFree(p);
}

extern "win64" fn malloc_get_size(_this: u64, p: u64) -> usize {
    if p == 0 {
        return 0;
    }
    kernel32::heap_size(p)
}

extern "win64" fn malloc_did_alloc(_this: u64, p: u64) -> i32 {
    if p == 0 {
        0
    } else {
        -1 // this allocator does not keep a table of its blocks
    }
}

extern "win64" fn malloc_heap_minimize(_this: u64) -> u32 {
    S_OK
}

extern "win64" fn CoGetMalloc(context: u32, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    if context != 1 {
        // MEMCTX_TASK is the only allocator FerNT provides.
        // SAFETY: caller's out pointer.
        unsafe { *out = 0 };
        return E_INVALIDARG;
    }
    let p = &TASK_MALLOC as *const TaskMalloc as u64;
    malloc_addref(p);
    // SAFETY: caller's out pointer.
    unsafe { *out = p };
    S_OK
}

fn wide_z(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}

fn reg_read_sz(hkey: u64, path: &str, value: Option<&str>) -> Option<String> {
    let path_w = wide_z(path);
    let mut h = 0u64;
    if crate::registry::RegOpenKeyExW(hkey, path_w.as_ptr(), 0, 0x1, &mut h) != 0 {
        return None;
    }
    let value_w = value.map(wide_z);
    let vname = value_w.as_ref().map_or(core::ptr::null(), |v| v.as_ptr());
    let mut kind = 0u32;
    let mut size = 0u32;
    let mut rc =
        crate::registry::RegQueryValueExW(h, vname, core::ptr::null(), &mut kind, core::ptr::null_mut(), &mut size);
    if rc != 0 || size == 0 || size > 65536 {
        crate::registry::close_key(h);
        return None;
    }
    let mut buf = alloc::vec![0u8; size as usize];
    rc = crate::registry::RegQueryValueExW(h, vname, core::ptr::null(), &mut kind, buf.as_mut_ptr(), &mut size);
    crate::registry::close_key(h);
    if rc != 0 {
        return None;
    }
    let units: Vec<u16> =
        buf.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&u| u != 0).collect();
    Some(String::from_utf16_lossy(&units))
}

const HKEY_CLASSES_ROOT: u64 = 0x8000_0000;

extern "win64" fn CLSIDFromProgID(progid: *const u16, clsid: *mut [u8; 16]) -> u32 {
    if progid.is_null() || clsid.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's NUL-terminated ProgID.
    let Some(name) = (unsafe { crate::path::wide_to_string(progid) }) else { return CO_E_CLASSSTRING };
    let path = alloc::format!("{name}\\CLSID");
    let Some(text) = reg_read_sz(HKEY_CLASSES_ROOT, &path, None) else { return CO_E_CLASSSTRING };
    let Some(g) = parse_guid(text.trim()) else { return CO_E_CLASSSTRING };
    // SAFETY: caller's CLSID output.
    unsafe { *clsid = g };
    S_OK
}

extern "win64" fn CLSIDFromProgIDEx(progid: *const u16, clsid: *mut [u8; 16]) -> u32 {
    CLSIDFromProgID(progid, clsid)
}

extern "win64" fn ProgIDFromCLSID(clsid: *const [u8; 16], out: *mut u64) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    if clsid.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's CLSID.
    let g = unsafe { *clsid };
    let gs = guid_string(g.as_ptr());
    let path = alloc::format!("CLSID\\{gs}\\ProgID");
    let Some(text) = reg_read_sz(HKEY_CLASSES_ROOT, &path, None) else { return REGDB_E_CLASSNOTREG };
    if text.is_empty() {
        return REGDB_E_CLASSNOTREG;
    }
    let units: Vec<u16> = text.encode_utf16().chain(core::iter::once(0)).collect();
    let p = CoTaskMemAlloc(units.len() * 2);
    if p == 0 {
        return E_OUTOFMEMORY;
    }
    // SAFETY: fresh block of units.len() UTF-16 units.
    unsafe {
        core::ptr::copy_nonoverlapping(units.as_ptr(), p as *mut u16, units.len());
        *out = p;
    }
    S_OK
}

extern "win64" fn CoLoadLibrary(name: *const u16, _auto_free: i32) -> u64 {
    if name.is_null() {
        return 0;
    }
    // SAFETY: caller's NUL-terminated DLL path or name.
    let Some(s) = (unsafe { crate::path::wide_to_string(name) }) else { return 0 };
    crate::loader::load_library(&s).unwrap_or(0)
}

extern "win64" fn CoFreeLibrary(h: u64) {
    if h != 0 {
        let _ = crate::loader::free_library(h);
    }
}

extern "win64" fn CoFreeAllLibraries() {}

extern "win64" fn CoFreeUnusedLibraries() {}

extern "win64" fn CoFreeUnusedLibrariesEx(_reserved: u32, _delay: u32) {}

extern "win64" fn CoFileTimeNow(out: *mut u64) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let ns = os_sys::clock(fernt_abi::CLOCK_REALTIME).unwrap_or(0) as i64;
    // SAFETY: caller's FILETIME.
    unsafe { core::ptr::write_unaligned(out, kernel32::filetime(ns)) };
    S_OK
}

const FILETIME_BASE_1601: i64 = 0;

extern "win64" fn CoDosDateTimeToFileTime(dos_date: u16, dos_time: u16, out: *mut u64) -> i32 {
    if out.is_null() {
        return 0;
    }
    let year = (1980 + ((dos_date >> 9) & 0x7f)) as i64;
    let month = ((dos_date >> 5) & 0xf) as u32;
    let day = (dos_date & 0x1f) as u32;
    let hour = ((dos_time >> 11) & 0x1f) as i64;
    let minute = ((dos_time >> 5) & 0x3f) as i64;
    let second = ((dos_time & 0x1f) * 2) as i64;
    if year < 1980 || !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 59
    {
        return 0;
    }
    let days = fernt_ui::time::days_from_civil(year, month, day) as i64;
    let base = fernt_ui::time::days_from_civil(1601, 1, 1) as i64;
    let secs = (days - base) * 86400 + hour * 3600 + minute * 60 + second;
    if secs < 0 {
        return 0;
    }
    let ft = (secs as u64) * 10_000_000;
    // SAFETY: caller's FILETIME.
    unsafe { core::ptr::write_unaligned(out, ft) };
    1
}

extern "win64" fn CoFileTimeToDosDateTime(ft: *const u64, dos_date: *mut u16, dos_time: *mut u16) -> i32 {
    if ft.is_null() || dos_date.is_null() || dos_time.is_null() {
        return 0;
    }
    // SAFETY: caller's FILETIME.
    let value = unsafe { core::ptr::read_unaligned(ft) };
    let total_secs = value / 10_000_000;
    let days = (total_secs / 86400) as i64 + fernt_ui::time::days_from_civil(1601, 1, 1) as i64;
    let secs = total_secs % 86400;
    let (y, m, d) = fernt_ui::time::civil_from_days(days);
    if !(1980..=2107).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return 0;
    }
    let hour = (secs / 3600) as u16;
    let minute = ((secs / 60) % 60) as u16;
    let second = (secs % 60) as u16;
    // SAFETY: caller's DOS date/time outputs.
    unsafe {
        *dos_date = (((y - 1980) as u16) << 9) | ((m as u16) << 5) | d as u16;
        *dos_time = (hour << 11) | (minute << 5) | (second / 2);
    }
    1
}

// ---- CoWaitForMultipleHandles ---------------------------------------------------------------

fn user32_proc(name: &str) -> Option<u64> {
    crate::user32::exports().into_iter().find(|(n, _)| *n == name).map(|(_, p)| p)
}

fn pump_com_messages() {
    let Some(peek) = user32_proc("PeekMessageW") else { return };
    let Some(translate) = user32_proc("TranslateMessage") else { return };
    let Some(dispatch) = user32_proc("DispatchMessageW") else { return };
    // SAFETY: exported user32 functions with the documented signatures.
    let peek: extern "win64" fn(*mut u8, u64, u32, u32, u32) -> i32 = unsafe { core::mem::transmute(peek) };
    let translate: extern "win64" fn(*const u8) -> i32 = unsafe { core::mem::transmute(translate) };
    let dispatch: extern "win64" fn(*const u8) -> i64 = unsafe { core::mem::transmute(dispatch) };
    let mut msg = [0u8; 64];
    // PM_REMOVE = 1
    while peek(msg.as_mut_ptr(), 0, 0, 0, 1) != 0 {
        translate(msg.as_ptr());
        dispatch(msg.as_ptr());
    }
}

const RPC_S_CALLPENDING: u32 = 0x8001_0115;
const WAIT_OBJECT_0: u32 = 0;
const WAIT_ABANDONED_0: u32 = 0x80;
const WAIT_TIMEOUT: u32 = 0x102;
const WAIT_FAILED: u32 = 0xffff_ffff;
const QS_ALLINPUT: u32 = 0x04ff;

extern "win64" fn CoWaitForMultipleHandles(
    flags: u32,
    timeout: u32,
    count: u32,
    handles: *const u64,
    index_out: *mut u32,
) -> u32 {
    if count > 0 && handles.is_null() {
        return E_INVALIDARG;
    }
    if count > 63 {
        return E_INVALIDARG;
    }
    if !index_out.is_null() {
        // SAFETY: caller's out pointer.
        unsafe { *index_out = 0 };
    }
    // COWAIT_WAITALL = 1, COWAIT_ALERTABLE = 2, COWAIT_INPUTAVAILABLE = 4;
    // MWMO_WAITALL = 1, MWMO_ALERTABLE = 2, MWMO_INPUTAVAILABLE = 4.
    let msg_flags = flags & 0x7;
    let start = kernel32::tick_ms();
    let mut remaining = timeout;
    loop {
        if timeout != 0xffff_ffff {
            let elapsed = kernel32::tick_ms().wrapping_sub(start);
            if elapsed >= timeout {
                return RPC_S_CALLPENDING;
            }
            remaining = timeout - elapsed;
        }
        let r = crate::user32::MsgWaitForMultipleObjectsEx(count, handles, remaining, QS_ALLINPUT, msg_flags);
        if r == WAIT_FAILED {
            return E_FAIL;
        }
        if r == WAIT_TIMEOUT {
            return RPC_S_CALLPENDING;
        }
        if r >= WAIT_OBJECT_0 && r < WAIT_OBJECT_0 + count {
            if !index_out.is_null() {
                // SAFETY: caller's out pointer.
                unsafe { *index_out = r - WAIT_OBJECT_0 };
            }
            return S_OK;
        }
        if r >= WAIT_ABANDONED_0 && r < WAIT_ABANDONED_0 + count {
            if !index_out.is_null() {
                // SAFETY: caller's out pointer.
                unsafe { *index_out = r - WAIT_ABANDONED_0 };
            }
            return S_OK;
        }
        if r == WAIT_OBJECT_0 + count {
            pump_com_messages();
            continue;
        }
        return E_FAIL;
    }
}

extern "win64" fn CoWaitForMultipleObjects(
    flags: u32,
    timeout: u32,
    count: u32,
    handles: *const u64,
    index_out: *mut u32,
) -> u32 {
    CoWaitForMultipleHandles(flags, timeout, count, handles, index_out)
}

// ---- in-process marshaling and ILockBytes-free IStream glue ---------------------------------

fn stream_write_bytes(stm: u64, bytes: &[u8]) -> u32 {
    if stm == 0 {
        return E_INVALIDARG;
    }
    let mut written = 0u32;
    // SAFETY: caller's IStream; Write is slot 4.
    unsafe {
        let vtbl = *(stm as *const *const u64);
        let write_fn: extern "win64" fn(u64, *const u8, u32, *mut u32) -> u32 = core::mem::transmute(*vtbl.add(4));
        let hr = write_fn(stm, bytes.as_ptr(), bytes.len() as u32, &mut written);
        if hr != S_OK {
            hr
        } else if written as usize != bytes.len() {
            E_FAIL
        } else {
            S_OK
        }
    }
}

fn stream_seek_start(stm: u64) -> u32 {
    let mut pos = 0u64;
    // SAFETY: IStream::Seek is slot 5; FILE_BEGIN = 0.
    unsafe {
        let vtbl = *(stm as *const *const u64);
        let seek: extern "win64" fn(u64, i64, u32, *mut u64) -> u32 = core::mem::transmute(*vtbl.add(5));
        seek(stm, 0, 0, &mut pos)
    }
}

fn stream_read_bytes(stm: u64, bytes: &mut [u8]) -> u32 {
    if stm == 0 {
        return E_INVALIDARG;
    }
    let mut read = 0u32;
    // SAFETY: caller's IStream; Read is slot 3.
    unsafe {
        let vtbl = *(stm as *const *const u64);
        let read_fn: extern "win64" fn(u64, *mut u8, u32, *mut u32) -> u32 = core::mem::transmute(*vtbl.add(3));
        let hr = read_fn(stm, bytes.as_mut_ptr(), bytes.len() as u32, &mut read);
        if hr != S_OK {
            hr
        } else if read as usize != bytes.len() {
            E_FAIL
        } else {
            S_OK
        }
    }
}

extern "win64" fn CoMarshalInterThreadInterfaceInStream(riid: *const [u8; 16], unk: u64, out: *mut u64) -> u32 {
    if riid.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    if unk == 0 {
        return E_INVALIDARG;
    }
    let mut stm = 0u64;
    let hr = CreateStreamOnHGlobal(0, 1, &mut stm);
    if hr != S_OK {
        return hr;
    }
    let mut iface = 0u64;
    let hr = com_qi(unk, riid, &mut iface);
    if hr != S_OK || iface == 0 {
        com_call(stm, 2);
        return if hr != S_OK { hr } else { E_NOINTERFACE };
    }
    let bytes =
        if crate::wow64::is_active() { (iface as u32).to_le_bytes().to_vec() } else { iface.to_le_bytes().to_vec() };
    let hr = stream_write_bytes(stm, &bytes);
    if hr != S_OK {
        com_call(iface, 2);
        com_call(stm, 2);
        return hr;
    }
    // The stream owns the reference returned by QueryInterface.
    // SAFETY: caller's out pointer.
    unsafe { *out = stm };
    S_OK
}

extern "win64" fn CoGetInterfaceAndReleaseStream(stm: u64, riid: *const [u8; 16], out: *mut u64) -> u32 {
    if stm == 0 || riid.is_null() || out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    // The marshal stream stores its pointer at the start.
    let _ = stream_seek_start(stm);
    let narrow = crate::wow64::is_active();
    let mut bytes = [0u8; 8];
    let len = if narrow { 4 } else { 8 };
    let hr = stream_read_bytes(stm, &mut bytes[..len]);
    if hr != S_OK {
        com_call(stm, 2);
        return hr;
    }
    let iface = if narrow {
        u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as u64
    } else {
        u64::from_le_bytes(bytes)
    };
    if iface == 0 {
        com_call(stm, 2);
        return E_FAIL;
    }
    let hr = com_qi(iface, riid, out);
    com_call(iface, 2);
    com_call(stm, 2);
    hr
}

extern "win64" fn CoMarshalInterface(
    stm: u64,
    riid: *const [u8; 16],
    unk: u64,
    _ctx: u32,
    _reserved: u64,
    _flags: u32,
) -> u32 {
    if stm == 0 || riid.is_null() || unk == 0 {
        return E_INVALIDARG;
    }
    let mut iface = 0u64;
    let hr = com_qi(unk, riid, &mut iface);
    if hr != S_OK || iface == 0 {
        return if hr != S_OK { hr } else { E_NOINTERFACE };
    }
    let bytes =
        if crate::wow64::is_active() { (iface as u32).to_le_bytes().to_vec() } else { iface.to_le_bytes().to_vec() };
    let hr = stream_write_bytes(stm, &bytes);
    if hr != S_OK {
        com_call(iface, 2);
        return hr;
    }
    S_OK
}

extern "win64" fn CoUnmarshalInterface(stm: u64, riid: *const [u8; 16], out: *mut u64) -> u32 {
    if stm == 0 || riid.is_null() || out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    let narrow = crate::wow64::is_active();
    let mut bytes = [0u8; 8];
    let len = if narrow { 4 } else { 8 };
    let hr = stream_read_bytes(stm, &mut bytes[..len]);
    if hr != S_OK {
        return hr;
    }
    let iface = if narrow {
        u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as u64
    } else {
        u64::from_le_bytes(bytes)
    };
    if iface == 0 {
        return E_FAIL;
    }
    let hr = com_qi(iface, riid, out);
    com_call(iface, 2);
    hr
}

extern "win64" fn CoReleaseMarshalData(stm: u64) -> u32 {
    if stm == 0 {
        return E_INVALIDARG;
    }
    let narrow = crate::wow64::is_active();
    let mut bytes = [0u8; 8];
    let len = if narrow { 4 } else { 8 };
    let hr = stream_read_bytes(stm, &mut bytes[..len]);
    if hr != S_OK {
        return hr;
    }
    let iface = if narrow {
        u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as u64
    } else {
        u64::from_le_bytes(bytes)
    };
    if iface != 0 {
        com_call(iface, 2);
    }
    S_OK
}

extern "win64" fn CoGetMarshalSizeMax(
    _riid: *const [u8; 16],
    _unk: u64,
    _ctx: u32,
    _reserved: u64,
    _flags: u32,
    out: *mut u32,
) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = if crate::wow64::is_active() { 4 } else { 8 } };
    S_OK
}

// ---- drag and drop, the OLE clipboard -------------------------------------------------------
//
// Drop targets are registered per window. Native file drops are delivered
// on the target window thread. Win32-origin drags are not implemented yet.

const DRAGDROP_E_NOTREGISTERED: u32 = 0x8004_0100;
const DRAGDROP_E_ALREADYREGISTERED: u32 = 0x8004_0101;
const DRAGDROP_E_INVALIDHWND: u32 = 0x8004_0102;
const DRAGDROP_S_CANCEL: u32 = 0x0004_0101;
const E_FAIL: u32 = 0x8000_4005;

/// HWND to its IDropTarget (one reference held).
static DROP_TARGETS: Mutex<BTreeMap<u64, u64>> = Mutex::new(BTreeMap::new());
/// The IDataObject OleSetClipboard put on the system clipboard and the
/// contents it published there (one reference).
static CLIPBOARD: Mutex<(u64, Vec<proto::ClipEntry>)> = Mutex::new((0, Vec::new()));

/// IUnknown::AddRef (slot 1) or Release (slot 2) of a COM object.
fn com_call(obj: u64, slot: usize) -> u32 {
    // A 32-bit program's object has a vtable of 4-byte entries pointing at
    // 32-bit stdcall code.
    if crate::wow64::is_active() {
        // SAFETY: as below, with 4-byte words.
        let f = unsafe {
            let vtbl = *(obj as *const u32) as u64;
            *((vtbl + 4 * slot as u64) as *const u32)
        };
        return crate::wow64::callback(f as u64, &[obj]) as u32;
    }
    // SAFETY: a COM object: its first word is its vtable; slots 1 and 2
    // take only `this`.
    unsafe {
        let vtbl = *(obj as *const *const u64);
        let f: extern "win64" fn(u64) -> u32 = core::mem::transmute(*vtbl.add(slot));
        f(obj)
    }
}

fn ole_initialized() -> bool {
    COM.lock().unwrap().ole_threads.contains_key(&os_sys::gettid())
}

extern "win64" fn RegisterDragDrop(hwnd: u64, target: u64) -> u32 {
    if !ole_initialized() {
        return E_OUTOFMEMORY; // what Windows returns before OleInitialize
    }
    if target == 0 {
        return E_INVALIDARG;
    }
    if !crate::user32::is_window(hwnd) {
        return DRAGDROP_E_INVALIDHWND;
    }
    let mut t = DROP_TARGETS.lock().unwrap();
    if t.contains_key(&hwnd) {
        return DRAGDROP_E_ALREADYREGISTERED;
    }
    com_call(target, 1);
    t.insert(hwnd, target);
    S_OK
}

extern "win64" fn RevokeDragDrop(hwnd: u64) -> u32 {
    if !crate::user32::is_window(hwnd) {
        return DRAGDROP_E_INVALIDHWND;
    }
    let target = DROP_TARGETS.lock().unwrap().remove(&hwnd);
    match target {
        Some(t) => {
            com_call(t, 2);
            S_OK
        }
        None => DRAGDROP_E_NOTREGISTERED,
    }
}

extern "win64" fn DoDragDrop(data: u64, source: u64, _ok: u32, effect: *mut u32) -> u32 {
    if data == 0 || source == 0 || effect.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's DWORD.
    unsafe { *effect = 0 }; // DROPEFFECT_NONE
    DRAGDROP_S_CANCEL
}

/// Drops are dispatched on the window's message thread, outside user32's lock.
static FILE_DROPS: Mutex<BTreeMap<u64, (u64, String, i32, i32)>> = Mutex::new(BTreeMap::new());
static NEXT_FILE_DROP: AtomicU32 = AtomicU32::new(1);

pub(crate) fn queue_file_drop(hwnd: u64, path: String, x: i32, y: i32) -> u64 {
    let mut drops = FILE_DROPS.lock().unwrap();
    if drops.len() >= 32 {
        return 0;
    }
    let token = NEXT_FILE_DROP.fetch_add(1, Ordering::Relaxed) as u64;
    drops.insert(token, (hwnd, path, x, y));
    token
}

pub(crate) fn dispatch_file_drop(hwnd: u64, token: u64) {
    let Some((owner, path, x, y)) = FILE_DROPS.lock().unwrap().remove(&token) else { return };
    if owner != hwnd {
        return;
    }
    let target = {
        let targets = DROP_TARGETS.lock().unwrap();
        let Some(&target) = targets.get(&hwnd) else { return };
        com_call(target, 1);
        target
    };
    // DROPFILES with a double-NUL-terminated UTF-16 Windows path.
    let mut bytes = alloc::vec![0u8; 20];
    bytes[0..4].copy_from_slice(&20u32.to_le_bytes());
    bytes[16..20].copy_from_slice(&1u32.to_le_bytes());
    for unit in crate::path::to_windows(&path).encode_utf16().chain([0, 0]) {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let data = make_data_object(alloc::vec![proto::ClipEntry { format: CF_HDROP, name: None, data: bytes }]);
    let point = (x as u32 as u64) | ((y as u32 as u64) << 32);
    let mut effect = 1u32; // DROPEFFECT_COPY: the source retains its file.
                           // SAFETY: a registered IDropTarget and our live IDataObject, invoked
                           // on the window's thread after releasing the user32 lock. POINTL is 8 bytes.
    unsafe {
        let vtbl = *(target as *const *const u64);
        let enter: extern "win64" fn(u64, u64, u32, u64, *mut u32) -> u32 = core::mem::transmute(*vtbl.add(3));
        let leave: extern "win64" fn(u64) -> u32 = core::mem::transmute(*vtbl.add(5));
        let drop_: extern "win64" fn(u64, u64, u32, u64, *mut u32) -> u32 = core::mem::transmute(*vtbl.add(6));
        if enter(target, data, 0, point, &mut effect) == S_OK && effect != 0 {
            drop_(target, data, 0, point, &mut effect);
        } else {
            leave(target);
        }
    }
    DataRelease(data);
    com_call(target, 2);
}

/// The data object's formats are rendered to bytes now: other processes get
/// their clipboard contents through the compositor, which carries bytes, not
/// a live object. Text comes first so it survives the payload cap.
extern "win64" fn OleSetClipboard(data: u64) -> u32 {
    if data != 0 {
        com_call(data, 1);
    }
    let entries = if data != 0 { render_entries(data) } else { Vec::new() };
    let old = core::mem::replace(&mut *CLIPBOARD.lock().unwrap(), (data, entries.clone()));
    if old.0 != 0 {
        com_call(old.0, 2);
    }
    crate::user32::publish_clipboard(entries);
    S_OK
}

/// This process's object while it still owns the clipboard, otherwise one
/// built from the system contents (data another process put there).
extern "win64" fn OleGetClipboard(out: *mut u64) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let contents = crate::user32::clipboard_contents();
    let (data, own) = {
        let clip = CLIPBOARD.lock().unwrap();
        (clip.0, clip.1.clone())
    };
    if data != 0 && own == contents {
        com_call(data, 1);
        // SAFETY: the caller's out pointer.
        unsafe { *out = data };
        return S_OK;
    }
    if contents.is_empty() {
        // SAFETY: the caller's out pointer.
        unsafe { *out = 0 };
        return E_FAIL; // nothing on the clipboard
    }
    // SAFETY: the caller's out pointer.
    unsafe { *out = make_data_object(contents) };
    S_OK
}

/// The data stays available after the flush, as rendered data would.
/// Every format was rendered when the data object was set, so flushing
/// releases the object and leaves its data on the clipboard.
extern "win64" fn OleFlushClipboard() -> u32 {
    let data = {
        let mut clip = CLIPBOARD.lock().unwrap();
        core::mem::replace(&mut clip.0, 0)
    };
    if data != 0 {
        com_call(data, 2);
    }
    S_OK
}

extern "win64" fn OleIsCurrentClipboard(data: u64) -> u32 {
    if data != 0 && data == CLIPBOARD.lock().unwrap().0 {
        S_OK
    } else {
        S_FALSE
    }
}

const TYMED_HGLOBAL: u32 = 1;
const TYMED_ISTREAM: u32 = 4;
const TYMED_ISTORAGE: u32 = 8;

/// STGMEDIUM: tymed, its handle or interface @8, pUnkForRelease @16.
/// A 32-bit program passes the x86 layout.
extern "win64" fn ReleaseStgMedium(m: *mut u8) {
    release_stg_medium(m, crate::wow64::is_active());
}

/// Releases a STGMEDIUM in the x86 (`narrow`, 12 bytes) or x64 (24 bytes)
/// layout; ole32's own media are always x64.
fn release_stg_medium(m: *mut u8, narrow: bool) {
    if m.is_null() {
        return;
    }
    // SAFETY: the caller's STGMEDIUM (x86: the handle at 4 and
    // pUnkForRelease at 8, 4 bytes each).
    let (tymed, handle, unk) = unsafe {
        if narrow {
            (*(m as *const u32), *(m.add(4) as *const u32) as u64, *(m.add(8) as *const u32) as u64)
        } else {
            (*(m as *const u32), *(m.add(8) as *const u64), *(m.add(16) as *const u64))
        }
    };
    if unk != 0 {
        com_call(unk, 2);
    } else if handle != 0 {
        match tymed {
            TYMED_HGLOBAL => crate::kernel32::global_free(handle),
            TYMED_ISTREAM | TYMED_ISTORAGE => {
                com_call(handle, 2);
            }
            _ => {}
        }
    }
    // SAFETY: as above.
    unsafe { core::ptr::write_bytes(m, 0, if narrow { 12 } else { 24 }) };
}

// ---- data transfer ----------------------------------------------------------------------
//
// FORMATETC and STGMEDIUM in their x64 layout, and a small IDataObject that
// serves the system clipboard's bytes to programs that paste through OLE
// (Gecko does: it never uses the classic user32 clipboard API).

const CF_TEXT: u32 = 1;
const CF_UNICODETEXT: u32 = 13;
const CF_HDROP: u32 = 15;
const DVASPECT_CONTENT: u32 = 1;
const DATADIR_GET: u32 = 1;
const DATA_S_SAMEFORMATETC: u32 = 0x0004_0130;
const DV_E_FORMATETC: u32 = 0x8004_0064;
const DV_E_TYMED: u32 = 0x8004_0069;
const OLE_E_ADVISENOTSUPPORTED: u32 = 0x8004_0003;
const E_NOINTERFACE: u32 = 0x8000_4002;
const E_NOTIMPL: u32 = 0x8000_4001;

const IID_IUNKNOWN: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46];
/// {0000010E-0000-0000-C000-000000000046}
const IID_IDATAOBJECT: [u8; 16] = [0x0E, 0x01, 0, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46];
/// {00000103-0000-0000-C000-000000000046}
const IID_IENUMFORMATECT: [u8; 16] = [0x03, 0x01, 0, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46];

#[derive(Clone, Copy)]
#[repr(C)]
struct FormatEtc {
    cf: u16,
    ptd: u64,
    aspect: u32,
    lindex: i32,
    tymed: u32,
}

#[repr(C)]
struct StgMedium {
    tymed: u32,
    pad: u32,
    handle: u64,
    unk: u64,
}

fn format_etc(format: u32) -> FormatEtc {
    FormatEtc { cf: format as u16, ptd: 0, aspect: DVASPECT_CONTENT, lindex: -1, tymed: TYMED_HGLOBAL }
}

/// Formats a copy publishes, text first so it survives the payload cap.
const RENDER: [(u32, Option<&str>); 5] =
    [(CF_UNICODETEXT, None), (CF_TEXT, None), (CF_HDROP, None), (0, Some("HTML Format")), (0, Some("text/html"))];

/// One format of a program's data object as bytes (IDataObject::GetData,
/// slot 3). Formats it cannot render come back as None.
fn get_data(data: u64, format: u32) -> Option<Vec<u8>> {
    let f = format_etc(format);
    let mut m = StgMedium { tymed: 0, pad: 0, handle: 0, unk: 0 };
    // SAFETY: the caller's IDataObject; the structs outlive the call.
    let hr = unsafe {
        let vtbl = *(data as *const *const u64);
        let get: extern "win64" fn(u64, *const FormatEtc, *mut StgMedium) -> u32 = core::mem::transmute(*vtbl.add(3));
        get(data, &f, &mut m)
    };
    if hr != S_OK || m.tymed != TYMED_HGLOBAL || m.handle == 0 {
        release_stg_medium(&mut m as *mut StgMedium as *mut u8, false);
        return None;
    }
    let size = kernel32::heap_size(m.handle);
    // SAFETY: an HGLOBAL is a fixed block of `size` bytes.
    let bytes = unsafe { core::slice::from_raw_parts(m.handle as *const u8, size) }.to_vec();
    release_stg_medium(&mut m as *mut StgMedium as *mut u8, false);
    if bytes.is_empty() {
        None
    } else {
        Some(bytes)
    }
}

fn render_entries(data: u64) -> Vec<proto::ClipEntry> {
    let mut out: Vec<proto::ClipEntry> = Vec::new();
    let mut used = 0usize;
    for &(format, name) in &RENDER {
        let format = name.map_or(format, crate::user32::register_format);
        let Some(bytes) = get_data(data, format) else { continue };
        if out.len() >= proto::MAX_CLIPBOARD || used + bytes.len() > proto::MAX_CLIPBOARD_BYTES {
            continue;
        }
        used += bytes.len();
        out.push(proto::ClipEntry { format, name: name.map(str::to_string), data: bytes });
    }
    out
}

/// IDataObject's vtable: IUnknown, then GetData, GetDataHere,
/// QueryGetData, GetCanonicalFormatEtc, SetData, EnumFormatEtc, DAdvise,
/// DUnadvise, EnumDAdvise.
#[repr(C)]
struct DataVtbl {
    query_interface: extern "win64" fn(u64, *const [u8; 16], *mut u64) -> u32,
    add_ref: extern "win64" fn(u64) -> u32,
    release: extern "win64" fn(u64) -> u32,
    get_data: extern "win64" fn(u64, *const FormatEtc, *mut StgMedium) -> u32,
    get_data_here: extern "win64" fn(u64, *const FormatEtc, *mut StgMedium) -> u32,
    query_get_data: extern "win64" fn(u64, *const FormatEtc) -> u32,
    get_canonical: extern "win64" fn(u64, *const FormatEtc, *mut FormatEtc) -> u32,
    set_data: extern "win64" fn(u64, *const FormatEtc, *mut StgMedium, i32) -> u32,
    enum_format_etc: extern "win64" fn(u64, u32, *mut u64) -> u32,
    d_advise: extern "win64" fn(u64, *const FormatEtc, u32, u64, *mut u32) -> u32,
    d_unadvise: extern "win64" fn(u64, u32) -> u32,
    enum_d_advise: extern "win64" fn(u64, *mut u64) -> u32,
}

/// The system clipboard's bytes as a data object.
#[repr(C)]
struct ClipData {
    vtbl: &'static DataVtbl,
    refs: AtomicU32,
    entries: Vec<proto::ClipEntry>,
}

static DATA_VTBL: DataVtbl = DataVtbl {
    query_interface: DataQueryInterface,
    add_ref: DataAddRef,
    release: DataRelease,
    get_data: DataGetData,
    get_data_here: DataNotImpl,
    query_get_data: DataQueryGetData,
    get_canonical: DataGetCanonical,
    set_data: DataSetData,
    enum_format_etc: DataEnumFormatEtc,
    d_advise: DataDAdvise,
    d_unadvise: DataDUnadvise,
    enum_d_advise: DataEnumDAdvise,
};

/// A data object with one reference, handed out by OleGetClipboard.
fn make_data_object(entries: Vec<proto::ClipEntry>) -> u64 {
    Box::into_raw(Box::new(ClipData { vtbl: &DATA_VTBL, refs: AtomicU32::new(1), entries })) as u64
}

fn clip<'a>(this: u64) -> &'a ClipData {
    // SAFETY: a ClipData made by `make_data_object`.
    unsafe { &*(this as *const ClipData) }
}

fn entry(this: u64, want: u32) -> Option<Vec<u8>> {
    clip(this).entries.iter().find(|e| e.format == want).map(|e| e.data.clone())
}

extern "win64" fn DataQueryInterface(this: u64, riid: *const [u8; 16], out: *mut u64) -> u32 {
    if riid.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's IID and out pointer.
    unsafe {
        if *riid == IID_IUNKNOWN || *riid == IID_IDATAOBJECT {
            DataAddRef(this);
            *out = this;
            return S_OK;
        }
        *out = 0;
    }
    E_NOINTERFACE
}

extern "win64" fn DataAddRef(this: u64) -> u32 {
    clip(this).refs.fetch_add(1, Ordering::AcqRel) + 1
}

extern "win64" fn DataRelease(this: u64) -> u32 {
    let left = clip(this).refs.fetch_sub(1, Ordering::AcqRel) - 1;
    if left == 0 {
        // SAFETY: the last reference: the Box from `make_data_object`.
        drop(unsafe { Box::from_raw(this as *mut ClipData) });
    }
    left
}

extern "win64" fn DataGetData(this: u64, f: *const FormatEtc, m: *mut StgMedium) -> u32 {
    if f.is_null() || m.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's FORMATETC.
    let (want, tymed) = unsafe { ((*f).cf as u32, (*f).tymed) };
    let Some(data) = entry(this, want) else { return DV_E_FORMATETC };
    if tymed & TYMED_HGLOBAL == 0 {
        return DV_E_TYMED;
    }
    let Some(h) = kernel32::heap_alloc(data.len().max(1), true) else { return E_OUTOFMEMORY };
    // SAFETY: a fresh block of at least `data.len()` bytes.
    unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), h as *mut u8, data.len()) };
    // SAFETY: the caller's STGMEDIUM; the block is ours to hand over.
    unsafe { *m = StgMedium { tymed: TYMED_HGLOBAL, pad: 0, handle: h, unk: 0 } };
    S_OK
}

extern "win64" fn DataQueryGetData(this: u64, f: *const FormatEtc) -> u32 {
    if f.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's FORMATETC.
    let want = unsafe { (*f).cf as u32 };
    if entry(this, want).is_some() {
        S_OK
    } else {
        DV_E_FORMATETC
    }
}

extern "win64" fn DataGetCanonical(_this: u64, f: *const FormatEtc, out: *mut FormatEtc) -> u32 {
    if f.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's FORMATETCs.
    unsafe { *out = FormatEtc { ptd: 0, ..*f } };
    DATA_S_SAMEFORMATETC
}

extern "win64" fn DataEnumFormatEtc(this: u64, dir: u32, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    if dir != DATADIR_GET {
        // SAFETY: the caller's out pointer.
        unsafe { *out = 0 };
        return E_NOTIMPL;
    }
    let formats = clip(this).entries.iter().map(|e| format_etc(e.format)).collect();
    // SAFETY: the caller's out pointer.
    unsafe { *out = make_format_enum(formats) };
    S_OK
}

/// Writing into the clipboard object is not part of the contract here.
extern "win64" fn DataSetData(_this: u64, _f: *const FormatEtc, _m: *mut StgMedium, _release: i32) -> u32 {
    E_NOTIMPL
}

extern "win64" fn DataNotImpl(_this: u64, _f: *const FormatEtc, _m: *mut StgMedium) -> u32 {
    E_NOTIMPL
}

extern "win64" fn DataDAdvise(_this: u64, _f: *const FormatEtc, _advf: u32, _sink: u64, _conn: *mut u32) -> u32 {
    OLE_E_ADVISENOTSUPPORTED
}

extern "win64" fn DataDUnadvise(_this: u64, _conn: u32) -> u32 {
    OLE_E_ADVISENOTSUPPORTED
}

extern "win64" fn DataEnumDAdvise(_this: u64, _out: *mut u64) -> u32 {
    OLE_E_ADVISENOTSUPPORTED
}

/// IEnumFORMATETC: IUnknown, then Next, Skip, Reset, Clone.
#[repr(C)]
struct EnumVtbl {
    query_interface: extern "win64" fn(u64, *const [u8; 16], *mut u64) -> u32,
    add_ref: extern "win64" fn(u64) -> u32,
    release: extern "win64" fn(u64) -> u32,
    next: extern "win64" fn(u64, u32, *mut FormatEtc, *mut u32) -> u32,
    skip: extern "win64" fn(u64, u32) -> u32,
    reset: extern "win64" fn(u64) -> u32,
    clone: extern "win64" fn(u64, *mut u64) -> u32,
}

#[repr(C)]
struct FormatEnum {
    vtbl: &'static EnumVtbl,
    refs: AtomicU32,
    formats: Vec<FormatEtc>,
    pos: usize,
}

static ENUM_VTBL: EnumVtbl = EnumVtbl {
    query_interface: EnumQueryInterface,
    add_ref: EnumAddRef,
    release: EnumRelease,
    next: EnumNext,
    skip: EnumSkip,
    reset: EnumReset,
    clone: EnumClone,
};

fn make_format_enum(formats: Vec<FormatEtc>) -> u64 {
    Box::into_raw(Box::new(FormatEnum { vtbl: &ENUM_VTBL, refs: AtomicU32::new(1), formats, pos: 0 })) as u64
}

fn formats_mut<'a>(this: u64) -> &'a mut FormatEnum {
    // SAFETY: a FormatEnum made by `make_format_enum`.
    unsafe { &mut *(this as *mut FormatEnum) }
}

fn formats<'a>(this: u64) -> &'a FormatEnum {
    // SAFETY: a FormatEnum made by `make_format_enum`.
    unsafe { &*(this as *const FormatEnum) }
}

extern "win64" fn EnumQueryInterface(this: u64, riid: *const [u8; 16], out: *mut u64) -> u32 {
    if riid.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's IID and out pointer.
    unsafe {
        if *riid == IID_IUNKNOWN || *riid == IID_IENUMFORMATECT {
            EnumAddRef(this);
            *out = this;
            return S_OK;
        }
        *out = 0;
    }
    E_NOINTERFACE
}

extern "win64" fn EnumAddRef(this: u64) -> u32 {
    formats(this).refs.fetch_add(1, Ordering::AcqRel) + 1
}

extern "win64" fn EnumRelease(this: u64) -> u32 {
    let left = formats(this).refs.fetch_sub(1, Ordering::AcqRel) - 1;
    if left == 0 {
        // SAFETY: the last reference: the Box from `make_format_enum`.
        drop(unsafe { Box::from_raw(this as *mut FormatEnum) });
    }
    left
}

extern "win64" fn EnumNext(this: u64, count: u32, out: *mut FormatEtc, fetched: *mut u32) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    let e = formats_mut(this);
    let left = e.formats.len().saturating_sub(e.pos);
    let n = (count as usize).min(left);
    for i in 0..n {
        // SAFETY: the caller's array of `count` FORMATETCs.
        unsafe { *out.add(i) = e.formats[e.pos + i] };
    }
    e.pos += n;
    if !fetched.is_null() {
        // SAFETY: the caller's out pointer.
        unsafe { *fetched = n as u32 };
    }
    if n as u32 == count {
        S_OK
    } else {
        S_FALSE
    }
}

extern "win64" fn EnumSkip(this: u64, count: u32) -> u32 {
    let e = formats_mut(this);
    let left = e.formats.len().saturating_sub(e.pos);
    if count as usize > left {
        e.pos = e.formats.len();
        return S_FALSE;
    }
    e.pos += count as usize;
    S_OK
}

extern "win64" fn EnumReset(this: u64) -> u32 {
    formats_mut(this).pos = 0;
    S_OK
}

extern "win64" fn EnumClone(this: u64, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    let e = formats(this);
    // SAFETY: the caller's out pointer.
    unsafe {
        *out = Box::into_raw(Box::new(FormatEnum {
            vtbl: &ENUM_VTBL,
            refs: AtomicU32::new(1),
            formats: e.formats.clone(),
            pos: e.pos,
        })) as u64
    };
    S_OK
}

// ---- HGLOBAL stream, agile references, marshaler ---------------------------------------

const STG_E_INVALIDFUNCTION: u32 = 0x8003_0001;
const STG_E_SEEKERROR: u32 = 0x8003_0019;
const STG_E_INVALIDPOINTER: u32 = 0x8003_0009;
/// {0c733a30-2a1c-11ce-ade5-00aa0044773d}
const IID_ISEQUENTIALSTREAM: [u8; 16] =
    [0x30, 0x3a, 0x73, 0x0c, 0x1c, 0x2a, 0xce, 0x11, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d];
/// {0000000c-0000-0000-C000-000000000046}
const IID_ISTREAM: [u8; 16] = [0x0c, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46];
/// {C03F6A43-65A4-9818-987E-E0B810D2A6F2}
const IID_IAGILEREFERENCE: [u8; 16] =
    [0x43, 0x6a, 0x3f, 0xc0, 0xa4, 0x65, 0x18, 0x98, 0x98, 0x7e, 0xe0, 0xb8, 0x10, 0xd2, 0xa6, 0xf2];
/// {00000003-0000-0000-C000-000000000046}
const IID_IMARSHAL: [u8; 16] = [0x03, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46];

#[repr(C)]
struct StreamVtbl {
    query_interface: extern "win64" fn(u64, *const [u8; 16], *mut u64) -> u32,
    add_ref: extern "win64" fn(u64) -> u32,
    release: extern "win64" fn(u64) -> u32,
    read: extern "win64" fn(u64, *mut u8, u32, *mut u32) -> u32,
    write: extern "win64" fn(u64, *const u8, u32, *mut u32) -> u32,
    seek: extern "win64" fn(u64, i64, u32, *mut u64) -> u32,
    set_size: extern "win64" fn(u64, u64) -> u32,
    copy_to: extern "win64" fn(u64, u64, u64, *mut u64, *mut u64) -> u32,
    commit: extern "win64" fn(u64, u32) -> u32,
    revert: extern "win64" fn(u64) -> u32,
    lock_region: extern "win64" fn(u64, u64, u64, u32) -> u32,
    unlock_region: extern "win64" fn(u64, u64, u64, u32) -> u32,
    stat: extern "win64" fn(u64, *mut u8, u32) -> u32,
    clone: extern "win64" fn(u64, *mut u64) -> u32,
}

struct StreamShared {
    hglobal: u64,
    size: usize,
    delete_on_release: bool,
    /// When this stream was opened over a file, changes are written back to
    /// this FerNT path on commit and on release.
    backing: Option<String>,
    writable: bool,
}

#[repr(C)]
struct MemStream {
    vtbl: &'static StreamVtbl,
    refs: AtomicU32,
    shared: alloc::sync::Arc<Mutex<StreamShared>>,
    pos: Mutex<u64>,
}

static STREAM_VTBL: StreamVtbl = StreamVtbl {
    query_interface: StreamQueryInterface,
    add_ref: StreamAddRef,
    release: StreamRelease,
    read: StreamRead,
    write: StreamWrite,
    seek: StreamSeek,
    set_size: StreamSetSize,
    copy_to: StreamCopyTo,
    commit: StreamCommit,
    revert: StreamRevert,
    lock_region: StreamLock,
    unlock_region: StreamLock,
    stat: StreamStat,
    clone: StreamClone,
};

fn stream<'a>(this: u64) -> &'a MemStream {
    unsafe { &*(this as *const MemStream) }
}

impl Drop for StreamShared {
    fn drop(&mut self) {
        if self.writable && self.hglobal != 0 {
            if let Some(path) = &self.backing {
                // SAFETY: hglobal holds at least self.size bytes.
                let bytes = unsafe { core::slice::from_raw_parts(self.hglobal as *const u8, self.size) };
                let _ = os_std::fs::write(path, bytes);
            }
        }
        if self.delete_on_release && self.hglobal != 0 {
            kernel32::global_free(self.hglobal);
        }
    }
}

impl StreamShared {
    fn resize(&mut self, new_size: usize) -> bool {
        if new_size <= kernel32::heap_size(self.hglobal) {
            if new_size > self.size && self.hglobal != 0 {
                unsafe { core::ptr::write_bytes((self.hglobal as *mut u8).add(self.size), 0, new_size - self.size) };
            }
            self.size = new_size;
            return true;
        }
        let Some(new_h) = kernel32::heap_alloc(new_size.max(1), true) else { return false };
        if self.hglobal != 0 && self.size > 0 {
            unsafe { core::ptr::copy_nonoverlapping(self.hglobal as *const u8, new_h as *mut u8, self.size) };
        }
        if self.hglobal != 0 {
            kernel32::global_free(self.hglobal);
        }
        self.hglobal = new_h;
        self.size = new_size;
        true
    }
}

extern "win64" fn StreamQueryInterface(this: u64, riid: *const [u8; 16], out: *mut u64) -> u32 {
    if riid.is_null() || out.is_null() {
        return E_POINTER;
    }
    unsafe {
        if *riid == IID_IUNKNOWN || *riid == IID_ISEQUENTIALSTREAM || *riid == IID_ISTREAM {
            StreamAddRef(this);
            *out = this;
            return S_OK;
        }
        *out = 0;
    }
    E_NOINTERFACE
}

extern "win64" fn StreamAddRef(this: u64) -> u32 {
    stream(this).refs.fetch_add(1, Ordering::AcqRel) + 1
}

extern "win64" fn StreamRelease(this: u64) -> u32 {
    let left = stream(this).refs.fetch_sub(1, Ordering::AcqRel) - 1;
    if left == 0 {
        drop(unsafe { Box::from_raw(this as *mut MemStream) });
    }
    left
}

extern "win64" fn StreamRead(this: u64, pv: *mut u8, cb: u32, pcb_read: *mut u32) -> u32 {
    if pv.is_null() && cb != 0 {
        return STG_E_INVALIDPOINTER;
    }
    let s = stream(this);
    let shared = s.shared.lock().unwrap();
    let mut pos = s.pos.lock().unwrap();
    let avail = shared.size.saturating_sub(*pos as usize);
    let n = (cb as usize).min(avail);
    if n > 0 {
        unsafe { core::ptr::copy_nonoverlapping((shared.hglobal as *const u8).add(*pos as usize), pv, n) };
        *pos += n as u64;
    }
    if !pcb_read.is_null() {
        unsafe { *pcb_read = n as u32 };
    }
    S_OK
}

extern "win64" fn StreamWrite(this: u64, pv: *const u8, cb: u32, pcb_written: *mut u32) -> u32 {
    if pv.is_null() && cb != 0 {
        return STG_E_INVALIDPOINTER;
    }
    let s = stream(this);
    let mut shared = s.shared.lock().unwrap();
    let mut pos = s.pos.lock().unwrap();
    let end = (*pos as usize).checked_add(cb as usize).unwrap_or(usize::MAX);
    if end == usize::MAX || (end > shared.size && !shared.resize(end)) {
        return E_OUTOFMEMORY;
    }
    if cb > 0 {
        unsafe { core::ptr::copy_nonoverlapping(pv, (shared.hglobal as *mut u8).add(*pos as usize), cb as usize) };
        *pos = end as u64;
    }
    if !pcb_written.is_null() {
        unsafe { *pcb_written = cb };
    }
    S_OK
}

extern "win64" fn StreamSeek(this: u64, delta: i64, origin: u32, new_pos: *mut u64) -> u32 {
    let s = stream(this);
    let size = s.shared.lock().unwrap().size as i128;
    let mut pos = s.pos.lock().unwrap();
    let base: i128 = match origin {
        0 => 0,
        1 => *pos as i128,
        2 => size,
        _ => return STG_E_SEEKERROR,
    };
    let next = base + delta as i128;
    if next < 0 || next > u64::MAX as i128 {
        return STG_E_SEEKERROR;
    }
    *pos = next as u64;
    if !new_pos.is_null() {
        unsafe { *new_pos = *pos };
    }
    S_OK
}

extern "win64" fn StreamSetSize(this: u64, new_size: u64) -> u32 {
    let Ok(sz) = usize::try_from(new_size) else { return E_OUTOFMEMORY };
    if stream(this).shared.lock().unwrap().resize(sz) {
        S_OK
    } else {
        E_OUTOFMEMORY
    }
}

extern "win64" fn StreamCopyTo(this: u64, dst: u64, cb: u64, pcb_read: *mut u64, pcb_written: *mut u64) -> u32 {
    if dst == 0 {
        return STG_E_INVALIDPOINTER;
    }
    let bytes = {
        let s = stream(this);
        let shared = s.shared.lock().unwrap();
        let mut pos = s.pos.lock().unwrap();
        let avail = shared.size.saturating_sub(*pos as usize);
        let n = (cb.min(usize::MAX as u64) as usize).min(avail);
        let slice = if n > 0 {
            unsafe { core::slice::from_raw_parts((shared.hglobal as *const u8).add(*pos as usize), n) }.to_vec()
        } else {
            Vec::new()
        };
        *pos += n as u64;
        slice
    };
    let mut written = 0u32;
    let hr = if bytes.is_empty() {
        S_OK
    } else {
        unsafe {
            let vtbl = *(dst as *const *const u64);
            let write_fn: extern "win64" fn(u64, *const u8, u32, *mut u32) -> u32 = core::mem::transmute(*vtbl.add(4));
            write_fn(dst, bytes.as_ptr(), bytes.len() as u32, &mut written)
        }
    };
    if !pcb_read.is_null() {
        unsafe { *pcb_read = bytes.len() as u64 };
    }
    if !pcb_written.is_null() {
        unsafe { *pcb_written = written as u64 };
    }
    hr
}

extern "win64" fn StreamCommit(this: u64, _flags: u32) -> u32 {
    let s = stream(this);
    let shared = s.shared.lock().unwrap();
    if let Some(path) = &shared.backing {
        if shared.writable && shared.hglobal != 0 {
            // SAFETY: hglobal holds at least shared.size bytes.
            let bytes = unsafe { core::slice::from_raw_parts(shared.hglobal as *const u8, shared.size) };
            if os_std::fs::write(path, bytes).is_err() {
                return 0x8003_0005; // STG_E_MEDIUMFULL
            }
        }
    }
    S_OK
}

extern "win64" fn StreamRevert(_this: u64) -> u32 {
    S_OK
}

extern "win64" fn StreamLock(_this: u64, _off: u64, _cb: u64, _kind: u32) -> u32 {
    STG_E_INVALIDFUNCTION
}

extern "win64" fn StreamStat(this: u64, stat: *mut u8, _flags: u32) -> u32 {
    if stat.is_null() {
        return STG_E_INVALIDPOINTER;
    }
    let size = stream(this).shared.lock().unwrap().size as u64;
    unsafe {
        core::ptr::write_bytes(stat, 0, 80);
        *(stat.add(8) as *mut u32) = 2; // STGTY_STREAM
        *(stat.add(16) as *mut u64) = size;
    }
    S_OK
}

extern "win64" fn StreamClone(this: u64, out: *mut u64) -> u32 {
    if out.is_null() {
        return STG_E_INVALIDPOINTER;
    }
    let s = stream(this);
    let pos = *s.pos.lock().unwrap();
    let cloned = Box::into_raw(Box::new(MemStream {
        vtbl: &STREAM_VTBL,
        refs: AtomicU32::new(1),
        shared: s.shared.clone(),
        pos: Mutex::new(pos),
    })) as u64;
    unsafe { *out = cloned };
    S_OK
}

fn make_mem_stream(
    h: u64,
    size: usize,
    delete_on_release: bool,
    backing: Option<String>,
    writable: bool,
    out: *mut u64,
) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let stm = Box::into_raw(Box::new(MemStream {
        vtbl: &STREAM_VTBL,
        refs: AtomicU32::new(1),
        shared: alloc::sync::Arc::new(Mutex::new(StreamShared {
            hglobal: h,
            size,
            delete_on_release,
            backing,
            writable,
        })),
        pos: Mutex::new(0),
    })) as u64;
    // SAFETY: caller's out pointer.
    unsafe { *out = stm };
    S_OK
}

pub(crate) fn create_mem_stream_from_bytes(bytes: &[u8], out: *mut u64) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    let Some(h) = kernel32::heap_alloc(bytes.len().max(1), true) else { return E_OUTOFMEMORY };
    if !bytes.is_empty() {
        // SAFETY: newly allocated block of at least bytes.len() bytes.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), h as *mut u8, bytes.len()) };
    }
    make_mem_stream(h, bytes.len(), true, None, false, out)
}

pub(crate) fn create_file_stream(data: &[u8], path: String, writable: bool, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    let Some(h) = kernel32::heap_alloc(data.len().max(1), true) else { return E_OUTOFMEMORY };
    if !data.is_empty() {
        // SAFETY: newly allocated block of at least data.len() bytes.
        unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), h as *mut u8, data.len()) };
    }
    make_mem_stream(h, data.len(), true, Some(path), writable, out)
}

extern "win64" fn CreateStreamOnHGlobal(hglobal: u64, delete_on_release: i32, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let (h, size) = if hglobal == 0 {
        let Some(p) = kernel32::heap_alloc(1, true) else {
            // SAFETY: caller's out pointer.
            unsafe { *out = 0 };
            return E_OUTOFMEMORY;
        };
        (p, 0)
    } else {
        (hglobal, kernel32::heap_size(hglobal))
    };
    make_mem_stream(h, size, delete_on_release != 0, None, false, out)
}

extern "win64" fn GetHGlobalFromStream(stm: u64, out: *mut u64) -> u32 {
    if stm == 0 || out.is_null() {
        return E_INVALIDARG;
    }
    let vtbl = unsafe { *(stm as *const usize) };
    if vtbl != &STREAM_VTBL as *const StreamVtbl as usize {
        unsafe { *out = 0 };
        return E_INVALIDARG;
    }
    let h = stream(stm).shared.lock().unwrap().hglobal;
    unsafe { *out = h };
    S_OK
}

extern "win64" fn OleDuplicateData(src: u64, _cf_format: u16, _flags: u32) -> u64 {
    if src == 0 {
        return 0;
    }
    let size = kernel32::heap_size(src);
    if size == 0 {
        return 0;
    }
    let Some(dst) = kernel32::heap_alloc(size, true) else { return 0 };
    unsafe { core::ptr::copy_nonoverlapping(src as *const u8, dst as *mut u8, size) };
    dst
}

extern "win64" fn OleQueryLinkFromData(data: u64) -> u32 {
    if data == 0 {
        E_INVALIDARG
    } else {
        S_FALSE
    }
}

#[repr(C)]
struct AgileVtbl {
    query_interface: extern "win64" fn(u64, *const [u8; 16], *mut u64) -> u32,
    add_ref: extern "win64" fn(u64) -> u32,
    release: extern "win64" fn(u64) -> u32,
    resolve: extern "win64" fn(u64, *const u8, *mut u64) -> u32,
}

#[repr(C)]
struct AgileRef {
    vtbl: &'static AgileVtbl,
    refs: AtomicU32,
    target: u64,
}

static AGILE_VTBL: AgileVtbl = AgileVtbl {
    query_interface: AgileQueryInterface,
    add_ref: AgileAddRef,
    release: AgileRelease,
    resolve: AgileResolve,
};

fn agile<'a>(this: u64) -> &'a AgileRef {
    unsafe { &*(this as *const AgileRef) }
}

extern "win64" fn AgileQueryInterface(this: u64, riid: *const [u8; 16], out: *mut u64) -> u32 {
    if riid.is_null() || out.is_null() {
        return E_POINTER;
    }
    unsafe {
        if *riid == IID_IUNKNOWN || *riid == IID_IAGILEREFERENCE {
            AgileAddRef(this);
            *out = this;
            return S_OK;
        }
        *out = 0;
    }
    E_NOINTERFACE
}

extern "win64" fn AgileAddRef(this: u64) -> u32 {
    agile(this).refs.fetch_add(1, Ordering::AcqRel) + 1
}

extern "win64" fn AgileRelease(this: u64) -> u32 {
    let left = agile(this).refs.fetch_sub(1, Ordering::AcqRel) - 1;
    if left == 0 {
        let a = unsafe { Box::from_raw(this as *mut AgileRef) };
        com_call(a.target, 2);
    }
    left
}

extern "win64" fn AgileResolve(this: u64, riid: *const u8, out: *mut u64) -> u32 {
    if riid.is_null() || out.is_null() {
        return E_INVALIDARG;
    }
    let target = agile(this).target;
    unsafe {
        let vtbl = *(target as *const *const u64);
        let qi: QueryInterface = core::mem::transmute(*vtbl);
        qi(target, riid, out)
    }
}

extern "win64" fn RoGetAgileReference(options: u32, riid: *const u8, unk: u64, out: *mut u64) -> u32 {
    if riid.is_null() || unk == 0 || out.is_null() || options > 1 {
        if !out.is_null() {
            unsafe { *out = 0 };
        }
        return E_INVALIDARG;
    }
    let mut checked = 0u64;
    let hr = unsafe {
        let vtbl = *(unk as *const *const u64);
        let qi: QueryInterface = core::mem::transmute(*vtbl);
        qi(unk, riid, &mut checked)
    };
    if hr != S_OK || checked == 0 {
        unsafe { *out = 0 };
        return if hr != S_OK { hr } else { E_NOINTERFACE };
    }
    let obj = Box::into_raw(Box::new(AgileRef { vtbl: &AGILE_VTBL, refs: AtomicU32::new(1), target: checked })) as u64;
    unsafe { *out = obj };
    S_OK
}

#[repr(C)]
struct FtmVtbl {
    query_interface: extern "win64" fn(u64, *const [u8; 16], *mut u64) -> u32,
    add_ref: extern "win64" fn(u64) -> u32,
    release: extern "win64" fn(u64) -> u32,
    get_unmarshal_class: extern "win64" fn(u64, *const u8, u64, u32, u64, u32, *mut [u8; 16]) -> u32,
    get_marshal_size_max: extern "win64" fn(u64, *const u8, u64, u32, u64, u32, *mut u32) -> u32,
    marshal_interface: extern "win64" fn(u64, u64, *const u8, u64, u32, u64, u32) -> u32,
    unmarshal_interface: extern "win64" fn(u64, u64, *const u8, *mut u64) -> u32,
    release_marshal_data: extern "win64" fn(u64, u64) -> u32,
    disconnect_object: extern "win64" fn(u64, u32) -> u32,
}

/// CLSID_InProcFreeMarshaler {0000033A-0000-0000-C000-000000000046}
const CLSID_FTM: [u8; 16] = [0x3a, 0x03, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46];

#[repr(C)]
struct FreeThreadedMarshaler {
    vtbl: &'static FtmVtbl,
    refs: AtomicU32,
    outer: u64,
}

static FTM_VTBL: FtmVtbl = FtmVtbl {
    query_interface: FtmQueryInterface,
    add_ref: FtmAddRef,
    release: FtmRelease,
    get_unmarshal_class: FtmGetUnmarshalClass,
    get_marshal_size_max: FtmGetMarshalSizeMax,
    marshal_interface: FtmMarshalInterface,
    unmarshal_interface: FtmUnmarshalInterface,
    release_marshal_data: FtmReleaseMarshalData,
    disconnect_object: FtmDisconnectObject,
};

fn ftm<'a>(this: u64) -> &'a FreeThreadedMarshaler {
    unsafe { &*(this as *const FreeThreadedMarshaler) }
}

extern "win64" fn FtmQueryInterface(this: u64, riid: *const [u8; 16], out: *mut u64) -> u32 {
    if riid.is_null() || out.is_null() {
        return E_POINTER;
    }
    unsafe {
        if *riid == IID_IUNKNOWN || *riid == IID_IMARSHAL {
            FtmAddRef(this);
            *out = this;
            return S_OK;
        }
        *out = 0;
    }
    E_NOINTERFACE
}

extern "win64" fn FtmAddRef(this: u64) -> u32 {
    ftm(this).refs.fetch_add(1, Ordering::AcqRel) + 1
}

extern "win64" fn FtmRelease(this: u64) -> u32 {
    let left = ftm(this).refs.fetch_sub(1, Ordering::AcqRel) - 1;
    if left == 0 {
        drop(unsafe { Box::from_raw(this as *mut FreeThreadedMarshaler) });
    }
    left
}

extern "win64" fn FtmGetUnmarshalClass(
    _this: u64,
    _riid: *const u8,
    _pv: u64,
    ctx: u32,
    _reserved: u64,
    _flags: u32,
    cid: *mut [u8; 16],
) -> u32 {
    if cid.is_null() {
        return E_POINTER;
    }
    // MSHCTX_INPROC = 3, MSHCTX_CROSSCTX = 4
    if ctx != 3 && ctx != 4 {
        return E_NOTIMPL;
    }
    unsafe { *cid = CLSID_FTM };
    S_OK
}

extern "win64" fn FtmGetMarshalSizeMax(
    _this: u64,
    _riid: *const u8,
    _pv: u64,
    ctx: u32,
    _reserved: u64,
    _flags: u32,
    size: *mut u32,
) -> u32 {
    if size.is_null() {
        return E_POINTER;
    }
    if ctx != 3 && ctx != 4 {
        return E_NOTIMPL;
    }
    unsafe { *size = 8 };
    S_OK
}

extern "win64" fn FtmMarshalInterface(
    _this: u64,
    stm: u64,
    _riid: *const u8,
    pv: u64,
    ctx: u32,
    _reserved: u64,
    _flags: u32,
) -> u32 {
    if stm == 0 || pv == 0 {
        return E_POINTER;
    }
    if ctx != 3 && ctx != 4 {
        return E_NOTIMPL;
    }
    com_call(pv, 1);
    let bytes = pv.to_le_bytes();
    let mut written = 0u32;
    unsafe {
        let vtbl = *(stm as *const *const u64);
        let write_fn: extern "win64" fn(u64, *const u8, u32, *mut u32) -> u32 = core::mem::transmute(*vtbl.add(4));
        write_fn(stm, bytes.as_ptr(), 8, &mut written)
    }
}

extern "win64" fn FtmUnmarshalInterface(_this: u64, stm: u64, riid: *const u8, out: *mut u64) -> u32 {
    if stm == 0 || riid.is_null() || out.is_null() {
        return E_POINTER;
    }
    let mut bytes = [0u8; 8];
    let mut read = 0u32;
    let hr = unsafe {
        let vtbl = *(stm as *const *const u64);
        let read_fn: extern "win64" fn(u64, *mut u8, u32, *mut u32) -> u32 = core::mem::transmute(*vtbl.add(3));
        read_fn(stm, bytes.as_mut_ptr(), 8, &mut read)
    };
    if hr != S_OK || read != 8 {
        unsafe { *out = 0 };
        return E_FAIL;
    }
    let pv = u64::from_le_bytes(bytes);
    let hr = unsafe {
        let vtbl = *(pv as *const *const u64);
        let qi: QueryInterface = core::mem::transmute(*vtbl);
        qi(pv, riid, out)
    };
    com_call(pv, 2);
    hr
}

extern "win64" fn FtmReleaseMarshalData(_this: u64, stm: u64) -> u32 {
    if stm == 0 {
        return E_POINTER;
    }
    let mut bytes = [0u8; 8];
    let mut read = 0u32;
    let hr = unsafe {
        let vtbl = *(stm as *const *const u64);
        let read_fn: extern "win64" fn(u64, *mut u8, u32, *mut u32) -> u32 = core::mem::transmute(*vtbl.add(3));
        read_fn(stm, bytes.as_mut_ptr(), 8, &mut read)
    };
    if hr == S_OK && read == 8 {
        let pv = u64::from_le_bytes(bytes);
        if pv != 0 {
            com_call(pv, 2);
        }
    }
    S_OK
}

extern "win64" fn FtmDisconnectObject(_this: u64, _reserved: u32) -> u32 {
    S_OK
}

extern "win64" fn CoCreateFreeThreadedMarshaler(outer: u64, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let obj = Box::into_raw(Box::new(FreeThreadedMarshaler { vtbl: &FTM_VTBL, refs: AtomicU32::new(1), outer })) as u64;
    unsafe { *out = obj };
    S_OK
}

static CHANNEL_HOOKS: Mutex<Vec<u64>> = Mutex::new(Vec::new());

extern "win64" fn CoRegisterChannelHook(uuid: *const u8, hook: u64) -> u32 {
    if uuid.is_null() || hook == 0 {
        return E_INVALIDARG;
    }
    com_call(hook, 1);
    CHANNEL_HOOKS.lock().unwrap().push(hook);
    S_OK
}

// ---- IStorage / StgCreateDocfile / StgOpenStorage -----------------------------------------

const STG_E_FILENOTFOUND: u32 = 0x8003_0002;
const STG_E_ACCESSDENIED: u32 = 0x8003_0005;
const STG_E_INVALIDHEADER: u32 = 0x8003_000b;
const STG_E_FILEALREADYEXISTS: u32 = 0x8003_0050;
const STG_E_INVALIDNAME: u32 = 0x8003_000c;
const STG_E_MEDIUMFULL: u32 = 0x8003_0007;
const STGM_CREATE: u32 = 0x0000_1000;
const STGM_DELETEONRELEASE: u32 = 0x0400_0000;
const STGTY_STORAGE: u32 = 1;
const STGTY_STREAM: u32 = 2;
const STATFLAG_NONAME: u32 = 1;

const IID_ISTORAGE: [u8; 16] = [0x0b, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46];

#[derive(Clone)]
struct StoredStream {
    name: String,
    data: alloc::sync::Arc<Mutex<Vec<u8>>>,
}

#[derive(Clone)]
struct StoredStorage {
    name: String,
    data: StorageData,
}

#[derive(Clone)]
struct StorageData {
    streams: BTreeMap<String, StoredStream>,
    storages: BTreeMap<String, StoredStorage>,
    clsid: [u8; 16],
    state_bits: u32,
}

impl Default for StorageData {
    fn default() -> Self {
        Self { streams: BTreeMap::new(), storages: BTreeMap::new(), clsid: [0; 16], state_bits: 0 }
    }
}

fn clone_storage_data(d: &StorageData) -> StorageData {
    let mut streams = BTreeMap::new();
    for (k, s) in &d.streams {
        let bytes = s.data.lock().unwrap().clone();
        streams
            .insert(k.clone(), StoredStream { name: s.name.clone(), data: alloc::sync::Arc::new(Mutex::new(bytes)) });
    }
    let mut storages = BTreeMap::new();
    for (k, sub) in &d.storages {
        storages.insert(k.clone(), StoredStorage { name: sub.name.clone(), data: clone_storage_data(&sub.data) });
    }
    StorageData { streams, storages, clsid: d.clsid, state_bits: d.state_bits }
}

const STORAGE_MAGIC: [u8; 8] = *b"FNTSTOR1";

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_utf16(out: &mut Vec<u8>, s: &str) {
    let units: Vec<u16> = s.encode_utf16().collect();
    put_u32(out, units.len() as u32);
    for u in units {
        out.extend_from_slice(&u.to_le_bytes());
    }
}

fn write_storage_node(d: &StorageData, out: &mut Vec<u8>) {
    put_u32(out, d.streams.len() as u32);
    for stream in d.streams.values() {
        put_utf16(out, &stream.name);
        let bytes = stream.data.lock().unwrap();
        out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        out.extend_from_slice(&bytes);
    }
    put_u32(out, d.storages.len() as u32);
    for sub in d.storages.values() {
        put_utf16(out, &sub.name);
        out.extend_from_slice(&sub.data.clsid);
        put_u32(out, sub.data.state_bits);
        write_storage_node(&sub.data, out);
    }
}

fn serialize_storage(d: &StorageData) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&STORAGE_MAGIC);
    out.extend_from_slice(&d.clsid);
    put_u32(&mut out, d.state_bits);
    write_storage_node(d, &mut out);
    out
}

struct Cur<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.b.len().saturating_sub(self.pos) < n {
            return None;
        }
        let s = &self.b[self.pos..self.pos + n];
        self.pos += n;
        Some(s)
    }
    fn u32(&mut self) -> Option<u32> {
        let b = self.take(4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&mut self) -> Option<u64> {
        let b = self.take(8)?;
        Some(u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    }
    fn utf16(&mut self) -> Option<String> {
        let n = self.u32()? as usize;
        if n > 65536 {
            return None;
        }
        let bytes = self.take(n.checked_mul(2)?)?;
        let units: Vec<u16> = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        Some(String::from_utf16_lossy(&units))
    }
}

fn read_storage_node(cur: &mut Cur, depth: usize) -> Option<StorageData> {
    if depth > 32 {
        return None;
    }
    let mut d = StorageData::default();
    let nstreams = cur.u32()?;
    if nstreams > 65536 {
        return None;
    }
    for _ in 0..nstreams {
        let name = cur.utf16()?;
        let len = cur.u64()?;
        if len > 1 << 30 {
            return None;
        }
        let bytes = cur.take(len as usize)?.to_vec();
        d.streams.insert(name.to_lowercase(), StoredStream { name, data: alloc::sync::Arc::new(Mutex::new(bytes)) });
    }
    let nstorages = cur.u32()?;
    if nstorages > 4096 {
        return None;
    }
    for _ in 0..nstorages {
        let name = cur.utf16()?;
        let clsid_bytes = cur.take(16)?;
        let mut clsid = [0u8; 16];
        clsid.copy_from_slice(clsid_bytes);
        let state_bits = cur.u32()?;
        let mut sub = read_storage_node(cur, depth + 1)?;
        sub.clsid = clsid;
        sub.state_bits = state_bits;
        d.storages.insert(name.to_lowercase(), StoredStorage { name, data: sub });
    }
    Some(d)
}

fn parse_storage(bytes: &[u8]) -> Option<StorageData> {
    if bytes.len() < 28 || bytes[..8] != STORAGE_MAGIC {
        return None;
    }
    let mut cur = Cur { b: bytes, pos: 8 };
    let clsid_bytes = cur.take(16)?;
    let mut clsid = [0u8; 16];
    clsid.copy_from_slice(clsid_bytes);
    let state_bits = cur.u32()?;
    let mut d = read_storage_node(&mut cur, 0)?;
    d.clsid = clsid;
    d.state_bits = state_bits;
    Some(d)
}

#[repr(C)]
struct DirStream {
    vtbl: &'static StreamVtbl,
    refs: AtomicU32,
    buf: alloc::sync::Arc<Mutex<Vec<u8>>>,
    pos: Mutex<u64>,
}

static DIR_STREAM_VTBL: StreamVtbl = StreamVtbl {
    query_interface: DirStreamQueryInterface,
    add_ref: DirStreamAddRef,
    release: DirStreamRelease,
    read: DirStreamRead,
    write: DirStreamWrite,
    seek: DirStreamSeek,
    set_size: DirStreamSetSize,
    copy_to: DirStreamCopyTo,
    commit: DirStreamCommit,
    revert: DirStreamRevert,
    lock_region: DirStreamLock,
    unlock_region: DirStreamLock,
    stat: DirStreamStat,
    clone: DirStreamClone,
};

fn dir_stream<'a>(this: u64) -> &'a DirStream {
    // SAFETY: a DirStream made by make_dir_stream.
    unsafe { &*(this as *const DirStream) }
}

fn make_dir_stream(buf: alloc::sync::Arc<Mutex<Vec<u8>>>) -> u64 {
    Box::into_raw(Box::new(DirStream { vtbl: &DIR_STREAM_VTBL, refs: AtomicU32::new(1), buf, pos: Mutex::new(0) }))
        as u64
}

extern "win64" fn DirStreamQueryInterface(this: u64, riid: *const [u8; 16], out: *mut u64) -> u32 {
    if riid.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: caller's IID and out pointer.
    unsafe {
        if *riid == IID_IUNKNOWN || *riid == IID_ISEQUENTIALSTREAM || *riid == IID_ISTREAM {
            DirStreamAddRef(this);
            *out = this;
            return S_OK;
        }
        *out = 0;
    }
    E_NOINTERFACE
}

extern "win64" fn DirStreamAddRef(this: u64) -> u32 {
    dir_stream(this).refs.fetch_add(1, Ordering::AcqRel) + 1
}

extern "win64" fn DirStreamRelease(this: u64) -> u32 {
    let left = dir_stream(this).refs.fetch_sub(1, Ordering::AcqRel) - 1;
    if left == 0 {
        // SAFETY: last reference.
        drop(unsafe { Box::from_raw(this as *mut DirStream) });
    }
    left
}

extern "win64" fn DirStreamRead(this: u64, pv: *mut u8, cb: u32, read_out: *mut u32) -> u32 {
    if pv.is_null() && cb != 0 {
        return STG_E_INVALIDPOINTER;
    }
    let s = dir_stream(this);
    let buf = s.buf.lock().unwrap();
    let mut pos = s.pos.lock().unwrap();
    let avail = buf.len().saturating_sub(*pos as usize);
    let n = (cb as usize).min(avail);
    if n > 0 {
        // SAFETY: buf has avail bytes, pv has cb bytes.
        unsafe { core::ptr::copy_nonoverlapping(buf.as_ptr().add(*pos as usize), pv, n) };
        *pos += n as u64;
    }
    if !read_out.is_null() {
        // SAFETY: caller's out pointer.
        unsafe { *read_out = n as u32 };
    }
    S_OK
}

extern "win64" fn DirStreamWrite(this: u64, pv: *const u8, cb: u32, written_out: *mut u32) -> u32 {
    if pv.is_null() && cb != 0 {
        return STG_E_INVALIDPOINTER;
    }
    let s = dir_stream(this);
    let mut buf = s.buf.lock().unwrap();
    let mut pos = s.pos.lock().unwrap();
    let Some(end) = (*pos as usize).checked_add(cb as usize) else { return E_OUTOFMEMORY };
    if end > buf.len() {
        buf.resize(end, 0);
    }
    if cb != 0 {
        // SAFETY: buf has end bytes and pv has cb bytes.
        unsafe { core::ptr::copy_nonoverlapping(pv, buf.as_mut_ptr().add(*pos as usize), cb as usize) };
        *pos = end as u64;
    }
    if !written_out.is_null() {
        // SAFETY: caller's out pointer.
        unsafe { *written_out = cb };
    }
    S_OK
}

extern "win64" fn DirStreamSeek(this: u64, delta: i64, origin: u32, new_pos: *mut u64) -> u32 {
    let s = dir_stream(this);
    let size = s.buf.lock().unwrap().len() as i128;
    let mut pos = s.pos.lock().unwrap();
    let base = match origin {
        0 => 0i128,
        1 => *pos as i128,
        2 => size,
        _ => return STG_E_SEEKERROR,
    };
    let next = base + delta as i128;
    if next < 0 || next > u64::MAX as i128 {
        return STG_E_SEEKERROR;
    }
    *pos = next as u64;
    if !new_pos.is_null() {
        // SAFETY: caller's out pointer.
        unsafe { *new_pos = *pos };
    }
    S_OK
}

extern "win64" fn DirStreamSetSize(this: u64, new_size: u64) -> u32 {
    let Ok(sz) = usize::try_from(new_size) else { return E_OUTOFMEMORY };
    dir_stream(this).buf.lock().unwrap().resize(sz, 0);
    S_OK
}

extern "win64" fn DirStreamCopyTo(this: u64, dst: u64, cb: u64, read_out: *mut u64, written_out: *mut u64) -> u32 {
    if dst == 0 {
        return STG_E_INVALIDPOINTER;
    }
    let bytes = {
        let s = dir_stream(this);
        let buf = s.buf.lock().unwrap();
        let mut pos = s.pos.lock().unwrap();
        let avail = buf.len().saturating_sub(*pos as usize);
        let n = (cb.min(usize::MAX as u64) as usize).min(avail);
        let slice = buf[*pos as usize..*pos as usize + n].to_vec();
        *pos += n as u64;
        slice
    };
    let mut written = 0u32;
    let hr = if bytes.is_empty() {
        S_OK
    } else {
        // SAFETY: caller's IStream; Write slot 4.
        unsafe {
            let vtbl = *(dst as *const *const u64);
            let write_fn: extern "win64" fn(u64, *const u8, u32, *mut u32) -> u32 = core::mem::transmute(*vtbl.add(4));
            write_fn(dst, bytes.as_ptr(), bytes.len() as u32, &mut written)
        }
    };
    if !read_out.is_null() {
        // SAFETY: caller's out pointer.
        unsafe { *read_out = bytes.len() as u64 };
    }
    if !written_out.is_null() {
        // SAFETY: caller's out pointer.
        unsafe { *written_out = written as u64 };
    }
    hr
}

extern "win64" fn DirStreamCommit(_this: u64, _flags: u32) -> u32 {
    S_OK
}

extern "win64" fn DirStreamRevert(_this: u64) -> u32 {
    S_OK
}

extern "win64" fn DirStreamLock(_this: u64, _off: u64, _cb: u64, _kind: u32) -> u32 {
    STG_E_INVALIDFUNCTION
}

extern "win64" fn DirStreamStat(this: u64, stat: *mut u8, flags: u32) -> u32 {
    if stat.is_null() {
        return STG_E_INVALIDPOINTER;
    }
    let s = dir_stream(this);
    let size = s.buf.lock().unwrap().len() as u64;
    // SAFETY: caller's STATSTG (80 bytes on x64).
    unsafe {
        core::ptr::write_bytes(stat, 0, 80);
        if flags & STATFLAG_NONAME == 0 {
            let p = CoTaskMemAlloc(2);
            if p == 0 {
                return E_OUTOFMEMORY;
            }
            *((p) as *mut u16) = 0;
            *(stat as *mut u64) = p;
        }
        *(stat.add(8) as *mut u32) = STGTY_STREAM;
        *(stat.add(16) as *mut u64) = size;
        *(stat.add(48) as *mut u32) = 0x12;
    }
    S_OK
}

extern "win64" fn DirStreamClone(this: u64, out: *mut u64) -> u32 {
    if out.is_null() {
        return STG_E_INVALIDPOINTER;
    }
    let s = dir_stream(this);
    let pos = *s.pos.lock().unwrap();
    let cloned = Box::into_raw(Box::new(DirStream {
        vtbl: &DIR_STREAM_VTBL,
        refs: AtomicU32::new(1),
        buf: s.buf.clone(),
        pos: Mutex::new(pos),
    })) as u64;
    // SAFETY: caller's out pointer.
    unsafe { *out = cloned };
    S_OK
}

#[repr(C)]
struct StorageObj {
    vtbl: &'static StorageVtbl,
    refs: AtomicU32,
    data: Mutex<StorageData>,
    backup: Mutex<StorageData>,
    path: Mutex<Option<String>>,
    name: Mutex<String>,
    delete_on_release: bool,
    parent: u64,
    parent_key: Mutex<String>,
}

#[repr(C)]
struct StorageVtbl {
    query_interface: extern "win64" fn(u64, *const [u8; 16], *mut u64) -> u32,
    add_ref: extern "win64" fn(u64) -> u32,
    release: extern "win64" fn(u64) -> u32,
    create_stream: extern "win64" fn(u64, *const u16, u32, u64, u64, *mut u64) -> u32,
    open_stream: extern "win64" fn(u64, *const u16, u64, u32, u64, *mut u64) -> u32,
    create_storage: extern "win64" fn(u64, *const u16, u32, u64, u64, *mut u64) -> u32,
    open_storage: extern "win64" fn(u64, *const u16, u64, u32, u64, u64, *mut u64) -> u32,
    copy_to: extern "win64" fn(u64, u32, *const [u8; 16], u64, u64) -> u32,
    move_element_to: extern "win64" fn(u64, *const u16, u64, *const u16, u32) -> u32,
    commit: extern "win64" fn(u64, u32) -> u32,
    revert: extern "win64" fn(u64) -> u32,
    enum_elements: extern "win64" fn(u64, u64, u64, u64, *mut u64) -> u32,
    destroy_element: extern "win64" fn(u64, *const u16) -> u32,
    rename_element: extern "win64" fn(u64, *const u16, *const u16) -> u32,
    set_element_times: extern "win64" fn(u64, *const u16, u64, u64, u64) -> u32,
    set_class: extern "win64" fn(u64, *const [u8; 16]) -> u32,
    set_state_bits: extern "win64" fn(u64, u32, u32) -> u32,
    stat: extern "win64" fn(u64, *mut u8, u32) -> u32,
}

static STORAGE_VTBL: StorageVtbl = StorageVtbl {
    query_interface: StorageQueryInterface,
    add_ref: StorageAddRef,
    release: StorageRelease,
    create_stream: StorageCreateStream,
    open_stream: StorageOpenStream,
    create_storage: StorageCreateStorage,
    open_storage: StorageOpenStorage,
    copy_to: StorageCopyTo,
    move_element_to: StorageMoveElementTo,
    commit: StorageCommit,
    revert: StorageRevert,
    enum_elements: StorageEnumElements,
    destroy_element: StorageDestroyElement,
    rename_element: StorageRenameElement,
    set_element_times: StorageSetElementTimes,
    set_class: StorageSetClass,
    set_state_bits: StorageSetStateBits,
    stat: StorageStat,
};

fn storage<'a>(this: u64) -> &'a StorageObj {
    // SAFETY: a StorageObj made by make_storage.
    unsafe { &*(this as *const StorageObj) }
}

fn storage_name(p: *const u16) -> Result<(String, String), u32> {
    if p.is_null() {
        return Err(E_INVALIDARG);
    }
    // SAFETY: caller's NUL-terminated name.
    let Some(s) = (unsafe { crate::path::wide_to_string(p) }) else { return Err(E_INVALIDARG) };
    if s.is_empty() || s.len() > 255 || s.contains('\\') || s.contains('/') {
        return Err(STG_E_INVALIDNAME);
    }
    Ok((s.to_lowercase(), s))
}

fn make_storage_obj(
    data: StorageData,
    path: Option<String>,
    name: String,
    delete_on_release: bool,
    parent: u64,
    parent_key: String,
) -> u64 {
    let backup = clone_storage_data(&data);
    Box::into_raw(Box::new(StorageObj {
        vtbl: &STORAGE_VTBL,
        refs: AtomicU32::new(1),
        data: Mutex::new(data),
        backup: Mutex::new(backup),
        path: Mutex::new(path),
        name: Mutex::new(name),
        delete_on_release,
        parent,
        parent_key: Mutex::new(parent_key),
    })) as u64
}

extern "win64" fn StorageQueryInterface(this: u64, riid: *const [u8; 16], out: *mut u64) -> u32 {
    if riid.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: caller's IID and out pointer.
    unsafe {
        if *riid == IID_IUNKNOWN || *riid == IID_ISTORAGE {
            StorageAddRef(this);
            *out = this;
            return S_OK;
        }
        *out = 0;
    }
    E_NOINTERFACE
}

extern "win64" fn StorageAddRef(this: u64) -> u32 {
    storage(this).refs.fetch_add(1, Ordering::AcqRel) + 1
}

fn storage_parent_sync(this: u64) -> u32 {
    let obj = storage(this);
    let parent = obj.parent;
    if parent == 0 {
        return S_OK;
    }
    let snapshot = clone_storage_data(&obj.data.lock().unwrap());
    let key = obj.parent_key.lock().unwrap().clone();
    {
        let p = storage(parent);
        let mut pdata = p.data.lock().unwrap();
        if let Some(entry) = pdata.storages.get_mut(&key) {
            entry.data = snapshot;
        } else {
            let name = obj.name.lock().unwrap().clone();
            pdata.storages.insert(key.clone(), StoredStorage { name, data: snapshot });
        }
    }
    S_OK
}

extern "win64" fn StorageRelease(this: u64) -> u32 {
    let left = storage(this).refs.fetch_sub(1, Ordering::AcqRel) - 1;
    if left == 0 {
        let parent = storage(this).parent;
        if parent != 0 {
            let _ = storage_parent_sync(this);
        }
        // SAFETY: last reference.
        let obj = unsafe { Box::from_raw(this as *mut StorageObj) };
        if parent != 0 {
            StorageRelease(parent);
        }
        if obj.delete_on_release {
            if let Some(path) = obj.path.lock().unwrap().as_ref() {
                let _ = os_std::fs::remove_file(path);
            }
        }
    }
    left
}

extern "win64" fn StorageCreateStream(
    this: u64,
    name: *const u16,
    mode: u32,
    _r1: u64,
    _r2: u64,
    out: *mut u64,
) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    let (key, display) = match storage_name(name) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let buf = alloc::sync::Arc::new(Mutex::new(Vec::new()));
    {
        let obj = storage(this);
        let mut data = obj.data.lock().unwrap();
        if data.streams.contains_key(&key) {
            if mode & STGM_CREATE == 0 {
                return STG_E_FILEALREADYEXISTS;
            }
        }
        data.streams.insert(key, StoredStream { name: display, data: buf.clone() });
    }
    let stm = make_dir_stream(buf);
    // SAFETY: caller's out pointer.
    unsafe { *out = stm };
    S_OK
}

extern "win64" fn StorageOpenStream(this: u64, name: *const u16, _r1: u64, _mode: u32, _r2: u64, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    let (key, _) = match storage_name(name) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let buf = {
        let obj = storage(this);
        let data = obj.data.lock().unwrap();
        match data.streams.get(&key) {
            Some(s) => s.data.clone(),
            None => return STG_E_FILENOTFOUND,
        }
    };
    let stm = make_dir_stream(buf);
    // SAFETY: caller's out pointer.
    unsafe { *out = stm };
    S_OK
}

extern "win64" fn StorageCreateStorage(
    this: u64,
    name: *const u16,
    mode: u32,
    _r1: u64,
    _r2: u64,
    out: *mut u64,
) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    let (key, display) = match storage_name(name) {
        Ok(v) => v,
        Err(e) => return e,
    };
    {
        let obj = storage(this);
        let mut data = obj.data.lock().unwrap();
        if data.storages.contains_key(&key) && mode & STGM_CREATE == 0 {
            return STG_E_FILEALREADYEXISTS;
        }
        data.storages.insert(key.clone(), StoredStorage { name: display.clone(), data: StorageData::default() });
    }
    StorageAddRef(this);
    let child = make_storage_obj(StorageData::default(), None, display, false, this, key);
    let hr = StorageQueryInterface(child, IID_IUNKNOWN.as_ptr() as *const [u8; 16], out);
    StorageRelease(child);
    hr
}

extern "win64" fn StorageOpenStorage(
    this: u64,
    name: *const u16,
    _priority: u64,
    _mode: u32,
    _exclude: u64,
    _reserved: u64,
    out: *mut u64,
) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    let (key, display) = match storage_name(name) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let data = {
        let obj = storage(this);
        let data = obj.data.lock().unwrap();
        match data.storages.get(&key) {
            Some(s) => s.data.clone(),
            None => return STG_E_FILENOTFOUND,
        }
    };
    StorageAddRef(this);
    let child = make_storage_obj(data, None, display, false, this, key);
    let hr = StorageQueryInterface(child, IID_IUNKNOWN.as_ptr() as *const [u8; 16], out);
    StorageRelease(child);
    hr
}

extern "win64" fn StorageCommit(this: u64, flags: u32) -> u32 {
    let obj = storage(this);
    if obj.parent != 0 {
        let _ = storage_parent_sync(this);
        return StorageCommit(obj.parent, flags);
    }
    let bytes = {
        let data = obj.data.lock().unwrap();
        serialize_storage(&data)
    };
    let path = obj.path.lock().unwrap().clone();
    if let Some(path) = path {
        if os_std::fs::write(&path, &bytes).is_err() {
            return STG_E_ACCESSDENIED;
        }
    }
    let backup = clone_storage_data(&obj.data.lock().unwrap());
    *obj.backup.lock().unwrap() = backup;
    S_OK
}

extern "win64" fn StorageRevert(this: u64) -> u32 {
    let obj = storage(this);
    let restored = obj.backup.lock().unwrap().clone();
    *obj.data.lock().unwrap() = clone_storage_data(&restored);
    S_OK
}

#[derive(Clone)]
struct EnumStatEntry {
    name: String,
    kind: u32,
    size: u64,
    clsid: [u8; 16],
    state: u32,
}

#[repr(C)]
struct EnumStatVtbl {
    query_interface: extern "win64" fn(u64, *const [u8; 16], *mut u64) -> u32,
    add_ref: extern "win64" fn(u64) -> u32,
    release: extern "win64" fn(u64) -> u32,
    next: extern "win64" fn(u64, u32, *mut u8, *mut u32) -> u32,
    skip: extern "win64" fn(u64, u32) -> u32,
    reset: extern "win64" fn(u64) -> u32,
    clone: extern "win64" fn(u64, *mut u64) -> u32,
}

#[repr(C)]
struct EnumStat {
    vtbl: &'static EnumStatVtbl,
    refs: AtomicU32,
    entries: Vec<EnumStatEntry>,
    pos: usize,
}

static IID_IENUMSTATSTG: [u8; 16] = [0x0d, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46];

static ENUM_STAT_VTBL: EnumStatVtbl = EnumStatVtbl {
    query_interface: EnumStatQI,
    add_ref: EnumStatAddRef,
    release: EnumStatRelease,
    next: EnumStatNext,
    skip: EnumStatSkip,
    reset: EnumStatReset,
    clone: EnumStatClone,
};

fn enum_stat<'a>(this: u64) -> &'a mut EnumStat {
    // SAFETY: an EnumStat made by make_enum_stat.
    unsafe { &mut *(this as *mut EnumStat) }
}

fn make_enum_stat(entries: Vec<EnumStatEntry>) -> u64 {
    Box::into_raw(Box::new(EnumStat { vtbl: &ENUM_STAT_VTBL, refs: AtomicU32::new(1), entries, pos: 0 })) as u64
}

extern "win64" fn EnumStatQI(this: u64, riid: *const [u8; 16], out: *mut u64) -> u32 {
    if riid.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: caller's IID/out.
    unsafe {
        if *riid == IID_IUNKNOWN || *riid == IID_IENUMSTATSTG {
            EnumStatAddRef(this);
            *out = this;
            return S_OK;
        }
        *out = 0;
    }
    E_NOINTERFACE
}

extern "win64" fn EnumStatAddRef(this: u64) -> u32 {
    enum_stat(this).refs.fetch_add(1, Ordering::AcqRel) + 1
}

extern "win64" fn EnumStatRelease(this: u64) -> u32 {
    let left = enum_stat(this).refs.fetch_sub(1, Ordering::AcqRel) - 1;
    if left == 0 {
        // SAFETY: last reference.
        drop(unsafe { Box::from_raw(this as *mut EnumStat) });
    }
    left
}

extern "win64" fn EnumStatNext(this: u64, count: u32, out: *mut u8, fetched: *mut u32) -> u32 {
    if out.is_null() && count > 0 {
        return E_POINTER;
    }
    let e = enum_stat(this);
    let avail = e.entries.len().saturating_sub(e.pos);
    let n = (count as usize).min(avail);
    for i in 0..n {
        let entry = &e.entries[e.pos + i];
        let to = unsafe { out.add(i * 80) };
        // SAFETY: caller's STATSTG array has count entries.
        unsafe {
            core::ptr::write_bytes(to, 0, 80);
            let units: Vec<u16> = entry.name.encode_utf16().chain(core::iter::once(0)).collect();
            let p = CoTaskMemAlloc(units.len() * 2);
            if p == 0 {
                return E_OUTOFMEMORY;
            }
            core::ptr::copy_nonoverlapping(units.as_ptr(), p as *mut u16, units.len());
            *(to as *mut u64) = p;
            *(to.add(8) as *mut u32) = entry.kind;
            *(to.add(16) as *mut u64) = entry.size;
            *(to.add(48) as *mut u32) = 0x12;
            core::ptr::copy_nonoverlapping(entry.clsid.as_ptr(), to.add(56), 16);
            *(to.add(72) as *mut u32) = entry.state;
        }
    }
    e.pos += n;
    if !fetched.is_null() {
        // SAFETY: caller's out pointer.
        unsafe { *fetched = n as u32 };
    }
    if n as u32 == count {
        S_OK
    } else {
        S_FALSE
    }
}

extern "win64" fn EnumStatSkip(this: u64, count: u32) -> u32 {
    let e = enum_stat(this);
    let avail = e.entries.len().saturating_sub(e.pos);
    if count as usize > avail {
        e.pos = e.entries.len();
        S_FALSE
    } else {
        e.pos += count as usize;
        S_OK
    }
}

extern "win64" fn EnumStatReset(this: u64) -> u32 {
    enum_stat(this).pos = 0;
    S_OK
}

extern "win64" fn EnumStatClone(this: u64, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    let e = enum_stat(this);
    let p = Box::into_raw(Box::new(EnumStat {
        vtbl: &ENUM_STAT_VTBL,
        refs: AtomicU32::new(1),
        entries: e.entries.clone(),
        pos: e.pos,
    })) as u64;
    // SAFETY: caller's out pointer.
    unsafe { *out = p };
    S_OK
}

extern "win64" fn StorageEnumElements(this: u64, _r1: u64, _r2: u64, _r3: u64, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    let obj = storage(this);
    let data = obj.data.lock().unwrap();
    let mut entries = Vec::new();
    for sub in data.storages.values() {
        entries.push(EnumStatEntry {
            name: sub.name.clone(),
            kind: STGTY_STORAGE,
            size: 0,
            clsid: sub.data.clsid,
            state: sub.data.state_bits,
        });
    }
    for stream in data.streams.values() {
        entries.push(EnumStatEntry {
            name: stream.name.clone(),
            kind: STGTY_STREAM,
            size: stream.data.lock().unwrap().len() as u64,
            clsid: [0; 16],
            state: 0,
        });
    }
    let e = make_enum_stat(entries);
    // SAFETY: caller's out pointer.
    unsafe { *out = e };
    S_OK
}

extern "win64" fn StorageDestroyElement(this: u64, name: *const u16) -> u32 {
    let (key, _) = match storage_name(name) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let obj = storage(this);
    let mut data = obj.data.lock().unwrap();
    if data.streams.remove(&key).is_some() || data.storages.remove(&key).is_some() {
        S_OK
    } else {
        STG_E_FILENOTFOUND
    }
}

extern "win64" fn StorageRenameElement(this: u64, old: *const u16, new: *const u16) -> u32 {
    let (old_key, _) = match storage_name(old) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let (new_key, new_display) = match storage_name(new) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let obj = storage(this);
    let mut data = obj.data.lock().unwrap();
    if old_key != new_key && (data.streams.contains_key(&new_key) || data.storages.contains_key(&new_key)) {
        return STG_E_FILEALREADYEXISTS;
    }
    if let Some(mut s) = data.streams.remove(&old_key) {
        s.name = new_display;
        data.streams.insert(new_key, s);
        return S_OK;
    }
    if let Some(mut sub) = data.storages.remove(&old_key) {
        sub.name = new_display;
        data.storages.insert(new_key, sub);
        return S_OK;
    }
    STG_E_FILENOTFOUND
}

extern "win64" fn StorageSetElementTimes(this: u64, name: *const u16, _ctime: u64, _atime: u64, _mtime: u64) -> u32 {
    let (key, _) = match storage_name(name) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let obj = storage(this);
    let data = obj.data.lock().unwrap();
    if data.streams.contains_key(&key) || data.storages.contains_key(&key) {
        S_OK
    } else {
        STG_E_FILENOTFOUND
    }
}

extern "win64" fn StorageMoveElementTo(
    this: u64,
    name: *const u16,
    dest: u64,
    new_name: *const u16,
    _flags: u32,
) -> u32 {
    if dest == 0 {
        return E_INVALIDARG;
    }
    let (key, _) = match storage_name(name) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let (new_key, new_display) = match storage_name(new_name) {
        Ok(v) => v,
        Err(e) => return e,
    };
    // SAFETY: check the destination is one of our StorageObj vtables.
    let is_storage = unsafe { *(dest as *const u64) == &STORAGE_VTBL as *const StorageVtbl as u64 };
    if !is_storage {
        return E_NOINTERFACE;
    }
    let obj = storage(this);
    let d = storage(dest);
    let mut data = obj.data.lock().unwrap();
    if let Some(s) = data.streams.remove(&key) {
        let mut ddata = d.data.lock().unwrap();
        if ddata.streams.contains_key(&new_key) || ddata.storages.contains_key(&new_key) {
            data.streams.insert(key, s);
            return STG_E_FILEALREADYEXISTS;
        }
        ddata.streams.insert(new_key, StoredStream { name: new_display, data: s.data });
        return S_OK;
    }
    if let Some(sub) = data.storages.remove(&key) {
        let mut ddata = d.data.lock().unwrap();
        if ddata.streams.contains_key(&new_key) || ddata.storages.contains_key(&new_key) {
            data.storages.insert(key, sub);
            return STG_E_FILEALREADYEXISTS;
        }
        ddata.storages.insert(new_key, StoredStorage { name: new_display, data: sub.data });
        return S_OK;
    }
    STG_E_FILENOTFOUND
}

extern "win64" fn StorageCopyTo(
    this: u64,
    _exclude_iids: u32,
    _exclude_list: *const [u8; 16],
    _exclude_names: u64,
    dest: u64,
) -> u32 {
    if dest == 0 {
        return E_INVALIDARG;
    }
    // SAFETY: check destination vtable.
    let is_storage = unsafe { *(dest as *const u64) == &STORAGE_VTBL as *const StorageVtbl as u64 };
    if !is_storage {
        return E_NOINTERFACE;
    }
    let obj = storage(this);
    let d = storage(dest);
    let snapshot = clone_storage_data(&obj.data.lock().unwrap());
    let mut ddata = d.data.lock().unwrap();
    for (k, s) in snapshot.streams {
        ddata.streams.insert(k, s);
    }
    for (k, s) in snapshot.storages {
        ddata.storages.insert(k, s);
    }
    S_OK
}

extern "win64" fn StorageSetClass(this: u64, clsid: *const [u8; 16]) -> u32 {
    if clsid.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's CLSID.
    let clsid = unsafe { *clsid };
    storage(this).data.lock().unwrap().clsid = clsid;
    S_OK
}

extern "win64" fn StorageSetStateBits(this: u64, bits: u32, mask: u32) -> u32 {
    let obj = storage(this);
    let mut data = obj.data.lock().unwrap();
    data.state_bits = (data.state_bits & !mask) | (bits & mask);
    S_OK
}

extern "win64" fn StorageStat(this: u64, stat: *mut u8, flags: u32) -> u32 {
    if stat.is_null() {
        return STG_E_INVALIDPOINTER;
    }
    let obj = storage(this);
    let data = obj.data.lock().unwrap();
    let name = obj.name.lock().unwrap().clone();
    // SAFETY: caller's STATSTG, 80 bytes on x64.
    unsafe {
        core::ptr::write_bytes(stat, 0, 80);
        if flags & STATFLAG_NONAME == 0 {
            let units: Vec<u16> = name.encode_utf16().chain(core::iter::once(0)).collect();
            let p = CoTaskMemAlloc(units.len() * 2);
            if p == 0 {
                return E_OUTOFMEMORY;
            }
            core::ptr::copy_nonoverlapping(units.as_ptr(), p as *mut u16, units.len());
            *(stat as *mut u64) = p;
        }
        *(stat.add(8) as *mut u32) = STGTY_STORAGE;
        *(stat.add(48) as *mut u32) = 0x12;
        core::ptr::copy_nonoverlapping(data.clsid.as_ptr(), stat.add(56), 16);
        *(stat.add(72) as *mut u32) = data.state_bits;
    }
    S_OK
}

fn storage_path(name: *const u16) -> Result<Option<String>, u32> {
    if name.is_null() {
        return Ok(None);
    }
    // SAFETY: caller's NUL-terminated path.
    let Some(win) = (unsafe { crate::path::wide_to_string(name) }) else { return Err(E_INVALIDARG) };
    if win.is_empty() {
        return Ok(None);
    }
    let cwd = kernel32::cwd_win();
    match crate::path::to_fernt(&win, &cwd) {
        Ok(p) => Ok(Some(p)),
        Err(e) => Err(0x8007_0000u32 | (e & 0xffff)),
    }
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn StgCreateStorageEx(
    name: *const u16,
    mode: u32,
    stgfmt: u32,
    _attrs: u32,
    _options: u64,
    _security: u64,
    riid: *const [u8; 16],
    out: *mut u64,
) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    if riid.is_null() {
        return E_INVALIDARG;
    }
    if stgfmt == 3 {
        // STGFMT_FILE is not a compound storage.
        return STG_E_INVALIDFUNCTION;
    }
    let path = match storage_path(name) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let mut initial = StorageData::default();
    if let Some(path) = &path {
        let exists = os_std::fs::metadata(path).is_ok();
        if exists && mode & STGM_CREATE == 0 {
            return STG_E_FILEALREADYEXISTS;
        }
        if !exists {
            if let Some(parent) = path.rsplit_once('/').map(|(p, _)| p) {
                if !parent.is_empty() {
                    let _ = os_std::fs::create_dir_all(parent);
                }
            }
        }
        let bytes = serialize_storage(&initial);
        if os_std::fs::write(path, &bytes).is_err() {
            return STG_E_ACCESSDENIED;
        }
    }
    let obj = make_storage_obj(
        core::mem::take(&mut initial),
        path,
        String::new(),
        mode & STGM_DELETEONRELEASE != 0,
        0,
        String::new(),
    );
    let hr = StorageQueryInterface(obj, riid, out);
    StorageRelease(obj);
    hr
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn StgOpenStorageEx(
    name: *const u16,
    _mode: u32,
    _stgfmt: u32,
    _attrs: u32,
    _options: u64,
    riid: *const [u8; 16],
    out: *mut u64,
) -> u32 {
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: caller's out pointer.
    unsafe { *out = 0 };
    if riid.is_null() || name.is_null() {
        return E_INVALIDARG;
    }
    let path = match storage_path(name) {
        Ok(Some(p)) => p,
        Ok(None) => return E_INVALIDARG,
        Err(e) => return e,
    };
    let Ok(bytes) = os_std::fs::read(&path) else { return STG_E_FILENOTFOUND };
    let Some(data) = parse_storage(&bytes) else { return STG_E_INVALIDHEADER };
    let obj = make_storage_obj(data, Some(path), String::new(), false, 0, String::new());
    let hr = StorageQueryInterface(obj, riid, out);
    StorageRelease(obj);
    hr
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn StgCreateDocfile(name: *const u16, mode: u32, _reserved: u32, out: *mut u64) -> u32 {
    StgCreateStorageEx(name, mode, 5, 0, 0, 0, &IID_ISTORAGE, out)
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn StgOpenStorage(
    name: *const u16,
    _priority: u64,
    mode: u32,
    _exclude: u64,
    _reserved: u32,
    out: *mut u64,
) -> u32 {
    StgOpenStorageEx(name, mode, 5, 0, 0, &IID_ISTORAGE, out)
}

extern "win64" fn StgIsStorageFile(name: *const u16) -> u32 {
    if name.is_null() {
        return E_INVALIDARG;
    }
    let path = match storage_path(name) {
        Ok(Some(p)) => p,
        Ok(None) => return E_INVALIDARG,
        Err(e) => return e,
    };
    let Ok(bytes) = os_std::fs::read(&path) else { return STG_E_FILENOTFOUND };
    if bytes.len() >= 8 && bytes[..8] == STORAGE_MAGIC {
        S_OK
    } else {
        S_FALSE
    }
}

extern "win64" fn CoGetCurrentLogicalThreadId(out: *mut [u8; 16]) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: caller's GUID output.
    unsafe { *out = logical_thread_id(os_sys::gettid()) };
    S_OK
}

extern "win64" fn CoGetCurrentProcess() -> u32 {
    // A stable, unique value per thread for the life of the process.
    os_sys::gettid() as u32
}

extern "win64" fn CoMarshalHresult(stm: u64, hresult: u32) -> u32 {
    stream_write_bytes(stm, &hresult.to_le_bytes())
}

extern "win64" fn CoUnmarshalHresult(stm: u64, out: *mut u32) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let mut bytes = [0u8; 4];
    let hr = stream_read_bytes(stm, &mut bytes);
    if hr != S_OK {
        return hr;
    }
    // SAFETY: caller's HRESULT output.
    unsafe { *out = u32::from_le_bytes(bytes) };
    S_OK
}

extern "win64" fn CoDisconnectObject(unk: u64, reserved: u32) -> u32 {
    if unk == 0 || reserved != 0 {
        return E_INVALIDARG;
    }
    let mut marshal = 0u64;
    // SAFETY: caller's COM object; QueryInterface is vtable slot 0.
    let hr = unsafe {
        let vtbl = *(unk as *const *const u64);
        if vtbl.is_null() {
            return E_INVALIDARG;
        }
        let qi: extern "win64" fn(u64, *const [u8; 16], *mut u64) -> u32 = core::mem::transmute(*vtbl);
        qi(unk, &IID_IMARSHAL, &mut marshal)
    };
    if hr == S_OK && marshal != 0 {
        // SAFETY: IMarshal::DisconnectObject is vtable slot 8; Release slot 2.
        unsafe {
            let vtbl = *(marshal as *const *const u64);
            let disconnect: extern "win64" fn(u64, u32) -> u32 = core::mem::transmute(*vtbl.add(8));
            let release: extern "win64" fn(u64) -> u32 = core::mem::transmute(*vtbl.add(2));
            let res = disconnect(marshal, 0);
            release(marshal);
            return res;
        }
    }
    // No custom marshaler: there are no out-of-process connections to drop.
    S_OK
}

pub fn exports() -> Vec<(&'static str, u64)> {
    let mut e = export_table![
        CoTaskMemAlloc,
        CoTaskMemFree,
        CoTaskMemRealloc,
        CoInitializeEx,
        CoInitialize,
        CoRegisterInitializeSpy,
        CoRevokeInitializeSpy,
        CoCreateGuid,
        CoUninitialize,
        GetErrorInfo,
        SetErrorInfo,
        OleInitialize,
        OleUninitialize,
        CoInitializeSecurity,
        CoGetApartmentType,
        CoGetContextToken,
        CoGetObjectContext,
        CoLockObjectExternal,
        CoCreateInstance,
        CoCreateInstanceEx,
        CoCreateInstanceFromApp,
        CoGetClassObject,
        CoRegisterClassObject,
        CoRevokeClassObject,
        CoResumeClassObjects,
        CoSuspendClassObjects,
        CoGetObject,
        CoGetMalloc,
        CoAllowSetForegroundWindow,
        CoIncrementMTAUsage,
        CoDecrementMTAUsage,
        CoGetCallerTID,
        CoGetCurrentLogicalThreadId,
        CoGetCurrentProcess,
        CoMarshalHresult,
        CoUnmarshalHresult,
        CoDisconnectObject,
        CLSIDFromString,
        IIDFromString,
        CLSIDFromProgID,
        CLSIDFromProgIDEx,
        ProgIDFromCLSID,
        StringFromGUID2,
        StringFromCLSID,
        StringFromIID,
        CoLoadLibrary,
        CoFreeLibrary,
        CoFreeAllLibraries,
        CoFreeUnusedLibraries,
        CoFreeUnusedLibrariesEx,
        CoFileTimeNow,
        CoDosDateTimeToFileTime,
        CoFileTimeToDosDateTime,
        CoWaitForMultipleHandles,
        CoWaitForMultipleObjects,
        CoMarshalInterThreadInterfaceInStream,
        CoGetInterfaceAndReleaseStream,
        CoMarshalInterface,
        CoUnmarshalInterface,
        CoReleaseMarshalData,
        CoGetMarshalSizeMax,
        RegisterDragDrop,
        RevokeDragDrop,
        DoDragDrop,
        OleSetClipboard,
        OleGetClipboard,
        OleFlushClipboard,
        OleIsCurrentClipboard,
        ReleaseStgMedium,
        CreateStreamOnHGlobal,
        GetHGlobalFromStream,
        OleDuplicateData,
        OleQueryLinkFromData,
        RoGetAgileReference,
        CoCreateFreeThreadedMarshaler,
        CoRegisterChannelHook,
        StgCreateStorageEx,
        StgOpenStorageEx,
        StgCreateDocfile,
        StgOpenStorage,
        StgIsStorageFile
    ];
    e.push(("PropVariantClear", crate::propsys::PropVariantClear as *const () as u64));
    e.push(("PropVariantCopy", crate::propsys::PropVariantCopy as *const () as u64));
    e.push(("FreePropVariantArray", crate::propsys::ClearPropVariantArray as *const () as u64));
    e
}
