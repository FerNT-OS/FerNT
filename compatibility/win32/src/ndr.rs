//! NDR and proxy/stub helpers exported by rpcrt4.dll for MIDL-generated
//! proxy/stub DLLs: the standard IRpcStubBuffer implementation over
//! CStdStubBuffer, the IUnknown proxy vtable entries, a minimal
//! IPSFactoryBuffer, and the NDR OLE allocator.

#![allow(non_snake_case)]

use crate::kernel32;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, AtomicU64, Ordering};

const S_OK: i32 = 0;
const S_FALSE: i32 = 1;
const E_NOTIMPL: i32 = 0x8000_4001u32 as i32;
const E_NOINTERFACE: i32 = 0x8000_4002u32 as i32;
const E_POINTER: i32 = 0x8000_4003u32 as i32;
const E_HANDLE: i32 = 0x8007_0006u32 as i32;
const E_INVALIDARG: i32 = 0x8007_0057u32 as i32;
const CLASS_E_CLASSNOTAVAILABLE: i32 = 0x8004_0111u32 as i32;

const IID_IUNKNOWN: [u8; 16] =
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46];
const IID_IRPCSTUBBUFFER: [u8; 16] =
    [0xfc, 0x6a, 0xf5, 0xd5, 0x3b, 0x59, 0x1a, 0x10, 0xb5, 0x69, 0x08, 0x00, 0x2b, 0x2d, 0xbf, 0x7a];
const IID_IPSFACTORYBUFFER: [u8; 16] =
    [0xd0, 0x69, 0xf5, 0xd5, 0x3b, 0x59, 0x1a, 0x10, 0xb5, 0x69, 0x08, 0x00, 0x2b, 0x2d, 0xbf, 0x7a];

/// A GUID read as raw bytes (the comparison is byte-wise, alignment-free).
unsafe fn read_guid(p: *const u8) -> [u8; 16] {
    // SAFETY: caller's REFIID points to 16 bytes.
    unsafe { core::ptr::read_unaligned(p as *const [u8; 16]) }
}

/// The CInterfaceStubHeader immediately before an IRpcStubBufferVtbl.
#[repr(C)]
struct StubHeader {
    piid: *const u8,
    p_server_info: *const u8,
    dispatch_table_count: u32,
    p_dispatch_table: *const u64,
}

const _: () = assert!(core::mem::size_of::<StubHeader>() == 32);

/// CStdStubBuffer as declared in rpcproxy.h (x64).
#[repr(C)]
struct CStdStubBuffer {
    lp_vtbl: *const u8,
    ref_count: i32,
    pv_server_object: *mut u8,
    p_call_factory_vtbl: *const u8,
    p_async_iid: *const u8,
    p_ps_factory: *mut u8,
    p_rmb_vtbl: *const u8,
}

const _: () = assert!(core::mem::size_of::<CStdStubBuffer>() == 56);
const _: () = assert!(core::mem::offset_of!(CStdStubBuffer, ref_count) == 8);
const _: () = assert!(core::mem::offset_of!(CStdStubBuffer, pv_server_object) == 16);

fn stub_header(this: *mut CStdStubBuffer) -> Option<*const StubHeader> {
    if this.is_null() {
        return None;
    }
    // SAFETY: the caller passes an IRpcStubBuffer whose lpVtbl points into
    // its CInterfaceStubVtbl.
    let vtbl = unsafe { (*this).lp_vtbl };
    if vtbl.is_null() || (vtbl as usize) < core::mem::size_of::<StubHeader>() {
        return None;
    }
    Some(unsafe { (vtbl as *const u8).sub(core::mem::size_of::<StubHeader>()) as *const StubHeader })
}

unsafe fn refs(this: *mut CStdStubBuffer) -> &'static AtomicI32 {
    // SAFETY: the field is a LONG at offset 8 in the caller's object.
    unsafe { &*((this as *mut u8).add(8) as *const AtomicI32) }
}

unsafe fn server_slot(this: *mut CStdStubBuffer) -> &'static AtomicU64 {
    // SAFETY: the field is an IUnknown pointer at offset 16.
    unsafe { &*((this as *mut u8).add(16) as *const AtomicU64) }
}

/// Reads virtual method `slot` of a COM object's vtable.
unsafe fn vtable_slot(obj: *mut u8, slot: usize) -> Option<u64> {
    if obj.is_null() {
        return None;
    }
    // SAFETY: a COM object starts with its vtable pointer.
    let vtbl = unsafe { *(obj as *const *const u64) };
    if vtbl.is_null() {
        return None;
    }
    Some(unsafe { *vtbl.add(slot) })
}

fn unknown_qi(unk: *mut u8, riid: *const u8, out: *mut *mut u8) -> i32 {
    if unk.is_null() || riid.is_null() || out.is_null() {
        return E_POINTER;
    }
    let Some(entry) = (unsafe { vtable_slot(unk, 0) }) else { return E_POINTER };
    // SAFETY: IUnknown::QueryInterface signature.
    let f: extern "win64" fn(*mut u8, *const u8, *mut *mut u8) -> i32 = unsafe { core::mem::transmute(entry) };
    f(unk, riid, out)
}

fn unknown_add_ref(unk: *mut u8) -> u32 {
    if unk.is_null() {
        return 0;
    }
    let Some(entry) = (unsafe { vtable_slot(unk, 1) }) else { return 0 };
    // SAFETY: IUnknown::AddRef signature.
    let f: extern "win64" fn(*mut u8) -> u32 = unsafe { core::mem::transmute(entry) };
    f(unk)
}

fn unknown_release(unk: *mut u8) -> u32 {
    if unk.is_null() {
        return 0;
    }
    let Some(entry) = (unsafe { vtable_slot(unk, 2) }) else { return 0 };
    // SAFETY: IUnknown::Release signature.
    let f: extern "win64" fn(*mut u8) -> u32 = unsafe { core::mem::transmute(entry) };
    f(unk)
}

// ---- CStdStubBuffer -----------------------------------------------------------------

extern "win64" fn CStdStubBuffer_QueryInterface(iface: *mut u8, riid: *const u8, obj: *mut *mut u8) -> i32 {
    if iface.is_null() || riid.is_null() || obj.is_null() {
        return E_POINTER;
    }
    // SAFETY: caller's REFIID.
    let iid = unsafe { read_guid(riid) };
    if iid == IID_IUNKNOWN || iid == IID_IRPCSTUBBUFFER {
        CStdStubBuffer_AddRef(iface);
        // SAFETY: caller's out pointer.
        unsafe { *obj = iface };
        S_OK
    } else {
        // SAFETY: caller's out pointer.
        unsafe { *obj = core::ptr::null_mut() };
        E_NOINTERFACE
    }
}

extern "win64" fn CStdStubBuffer_AddRef(iface: *mut u8) -> u32 {
    if iface.is_null() {
        return 0;
    }
    // SAFETY: iface is the stub buffer pointer.
    let old = unsafe { refs(iface as *mut CStdStubBuffer).fetch_add(1, Ordering::SeqCst) };
    old.wrapping_add(1) as u32
}

extern "win64" fn CStdStubBuffer_Connect(iface: *mut u8, unk_server: *mut u8) -> i32 {
    if iface.is_null() {
        return E_POINTER;
    }
    let this = iface as *mut CStdStubBuffer;
    let Some(header) = stub_header(this) else { return E_POINTER };
    // SAFETY: header is the caller's stub header.
    let piid = unsafe { (*header).piid };
    if piid.is_null() || unk_server.is_null() {
        return E_POINTER;
    }
    let mut new_server: *mut u8 = core::ptr::null_mut();
    let hr = unknown_qi(unk_server, piid, &mut new_server);
    // SAFETY: pvServerObject is an atomic pointer field.
    let old = unsafe { server_slot(this).swap(new_server as u64, Ordering::SeqCst) } as *mut u8;
    if !old.is_null() {
        unknown_release(old);
    }
    hr
}

extern "win64" fn CStdStubBuffer_Disconnect(iface: *mut u8) {
    if iface.is_null() {
        return;
    }
    // SAFETY: pvServerObject is an atomic pointer field.
    let old = unsafe { server_slot(iface as *mut CStdStubBuffer).swap(0, Ordering::SeqCst) } as *mut u8;
    if !old.is_null() {
        unknown_release(old);
    }
}

extern "win64" fn CStdStubBuffer_Invoke(iface: *mut u8, p_msg: *mut u8, p_channel: *mut u8) -> i32 {
    if iface.is_null() || p_msg.is_null() {
        return E_POINTER;
    }
    let this = iface as *mut CStdStubBuffer;
    let Some(header) = stub_header(this) else { return E_POINTER };
    // SAFETY: header belongs to the target stub vtable.
    let (count, dispatch) = unsafe { ((*header).dispatch_table_count as usize, (*header).p_dispatch_table) };
    if dispatch.is_null() {
        return E_NOTIMPL;
    }
    // RPCOLEMESSAGE::iMethod is at offset 28 on x64.
    // SAFETY: caller's RPCOLEMESSAGE.
    let method = unsafe { *((p_msg as *const u8).add(28) as *const u32) } as usize;
    if method >= count {
        return E_INVALIDARG;
    }
    // SAFETY: method is within the dispatch table.
    let entry = unsafe { *dispatch.add(method) };
    if entry == 0 {
        return E_NOTIMPL;
    }
    // SAFETY: PRPC_STUB_FUNCTION signature.
    let f: extern "win64" fn(*mut u8, *mut u8, *mut u8, *mut u32) = unsafe { core::mem::transmute(entry) };
    let mut phase: u32 = 0; // STUB_UNMARSHAL
    f(iface, p_channel, p_msg, &mut phase);
    S_OK
}

extern "win64" fn CStdStubBuffer_IsIIDSupported(iface: *mut u8, riid: *const u8) -> *mut u8 {
    if iface.is_null() || riid.is_null() {
        return core::ptr::null_mut();
    }
    let Some(header) = stub_header(iface as *mut CStdStubBuffer) else {
        return core::ptr::null_mut();
    };
    // SAFETY: header is the caller's stub header.
    let piid = unsafe { (*header).piid };
    if piid.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: both point to 16-byte IIDs.
    let (a, b) = unsafe { (read_guid(piid), read_guid(riid)) };
    if a == b {
        iface
    } else {
        core::ptr::null_mut()
    }
}

extern "win64" fn CStdStubBuffer_CountRefs(iface: *mut u8) -> u32 {
    if iface.is_null() {
        return 0;
    }
    // SAFETY: iface is the stub buffer pointer.
    unsafe { refs(iface as *mut CStdStubBuffer).load(Ordering::SeqCst) as u32 }
}

extern "win64" fn CStdStubBuffer_DebugServerQueryInterface(_iface: *mut u8, ppv: *mut *mut u8) -> i32 {
    if !ppv.is_null() {
        // SAFETY: caller's out pointer.
        unsafe { *ppv = core::ptr::null_mut() };
    }
    S_OK
}

extern "win64" fn CStdStubBuffer_DebugServerRelease(_iface: *mut u8, _pv: *mut u8) {}

extern "win64" fn NdrCStdStubBuffer_Release(iface: *mut u8, p_ps_factory: *mut u8) -> u32 {
    if iface.is_null() {
        return 0;
    }
    let this = iface as *mut CStdStubBuffer;
    // SAFETY: iface is the stub buffer pointer.
    let old = unsafe { refs(this).fetch_sub(1, Ordering::SeqCst) };
    let new_count = old.wrapping_sub(1);
    if new_count == 0 {
        CStdStubBuffer_Disconnect(iface);
        let factory = if !p_ps_factory.is_null() {
            p_ps_factory
        } else {
            // SAFETY: the stub's factory pointer field.
            unsafe { (*this).p_ps_factory }
        };
        if !factory.is_null() {
            unknown_release(factory);
        }
        kernel32::heap_free(this as u64);
    }
    new_count as u32
}

// ---- IUnknown proxy -----------------------------------------------------------------

/// StdProxyImpl::pUnkOuter is 24 bytes after the PVtbl/iface pointer.
fn proxy_outer(iface: *mut u8) -> *mut u8 {
    if iface.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: MIDL proxy object layout (StdProxyImpl): the caller pointer is
    // &PVtbl, pUnkOuter follows RefCount and piid.
    unsafe { *((iface as *const u8).add(24) as *const *mut u8) }
}

extern "win64" fn IUnknown_QueryInterface_Proxy(iface: *mut u8, riid: *const u8, ppv: *mut *mut u8) -> i32 {
    let outer = proxy_outer(iface);
    if outer.is_null() {
        if !ppv.is_null() {
            // SAFETY: caller's out pointer.
            unsafe { *ppv = core::ptr::null_mut() };
        }
        return E_POINTER;
    }
    unknown_qi(outer, riid, ppv)
}

extern "win64" fn IUnknown_AddRef_Proxy(iface: *mut u8) -> u32 {
    unknown_add_ref(proxy_outer(iface))
}

extern "win64" fn IUnknown_Release_Proxy(iface: *mut u8) -> u32 {
    unknown_release(proxy_outer(iface))
}

// ---- proxy/stub factory and DLL entry points ---------------------------------------

/// CStdPSFactoryBuffer as declared in rpcproxy.h (x64).
#[repr(C)]
struct PsFactoryBuffer {
    lp_vtbl: *const PsFactoryVtable,
    ref_count: i32,
    p_proxy_file_list: *const *const ProxyFileInfo,
    filler1: i32,
}

#[repr(C)]
struct ProxyFileInfo {
    p_proxy_vtbl_list: *const u8,
    p_stub_vtbl_list: *const u8,
    p_names_array: *const u8,
    p_delegated_iids: *const u8,
    p_iid_lookup_rtn: u64,
    table_size: u16,
    table_version: u16,
    p_async_iid_lookup: *const u8,
    filler2: isize,
    filler3: isize,
    filler4: isize,
}

const _: () = assert!(core::mem::size_of::<PsFactoryBuffer>() == 32);
const _: () = assert!(core::mem::offset_of!(PsFactoryBuffer, ref_count) == 8);
const _: () = assert!(core::mem::offset_of!(ProxyFileInfo, p_iid_lookup_rtn) == 32);

type PsfQuery = unsafe extern "win64" fn(*mut PsFactoryBuffer, *const u8, *mut *mut u8) -> i32;
type PsfAddRef = unsafe extern "win64" fn(*mut PsFactoryBuffer) -> u32;
type PsfRelease = unsafe extern "win64" fn(*mut PsFactoryBuffer) -> u32;
type PsfCreateProxy =
    unsafe extern "win64" fn(*mut PsFactoryBuffer, *mut u8, *const u8, *mut *mut u8, *mut *mut u8) -> i32;
type PsfCreateStub = unsafe extern "win64" fn(*mut PsFactoryBuffer, *const u8, *mut u8, *mut *mut u8) -> i32;

#[repr(C)]
struct PsFactoryVtable {
    query_interface: PsfQuery,
    add_ref: PsfAddRef,
    release: PsfRelease,
    create_proxy: PsfCreateProxy,
    create_stub: PsfCreateStub,
}

unsafe fn psfactory_refs(this: *mut PsFactoryBuffer) -> &'static AtomicI32 {
    // SAFETY: LONG RefCount at offset 8.
    unsafe { &*((this as *mut u8).add(8) as *const AtomicI32) }
}

unsafe extern "win64" fn psfactory_query_interface(
    this: *mut PsFactoryBuffer,
    riid: *const u8,
    obj: *mut *mut u8,
) -> i32 {
    if !obj.is_null() {
        // SAFETY: caller's out pointer.
        unsafe { *obj = core::ptr::null_mut() };
    }
    if this.is_null() || riid.is_null() || obj.is_null() {
        return E_POINTER;
    }
    // SAFETY: caller's REFIID.
    let iid = unsafe { read_guid(riid) };
    if iid == IID_IUNKNOWN || iid == IID_IPSFACTORYBUFFER {
        unsafe {
            psfactory_refs(this).fetch_add(1, Ordering::SeqCst);
            *obj = this as *mut u8;
        }
        S_OK
    } else {
        E_NOINTERFACE
    }
}

unsafe extern "win64" fn psfactory_add_ref(this: *mut PsFactoryBuffer) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: this is a PSFactoryBuffer pointer.
    let old = unsafe { psfactory_refs(this).fetch_add(1, Ordering::SeqCst) };
    old.wrapping_add(1) as u32
}

unsafe extern "win64" fn psfactory_release(this: *mut PsFactoryBuffer) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: this is a PSFactoryBuffer pointer.
    let old = unsafe { psfactory_refs(this).fetch_sub(1, Ordering::SeqCst) };
    old.wrapping_sub(1) as u32
}

unsafe extern "win64" fn psfactory_create_proxy(
    _this: *mut PsFactoryBuffer,
    _unk_outer: *mut u8,
    _riid: *const u8,
    pp_proxy: *mut *mut u8,
    ppv: *mut *mut u8,
) -> i32 {
    if !pp_proxy.is_null() {
        // SAFETY: caller's out pointer.
        unsafe { *pp_proxy = core::ptr::null_mut() };
    }
    if !ppv.is_null() {
        // SAFETY: caller's out pointer.
        unsafe { *ppv = core::ptr::null_mut() };
    }
    E_NOTIMPL
}

unsafe extern "win64" fn psfactory_create_stub(
    _this: *mut PsFactoryBuffer,
    _riid: *const u8,
    _unk_server: *mut u8,
    pp_stub: *mut *mut u8,
) -> i32 {
    if !pp_stub.is_null() {
        // SAFETY: caller's out pointer.
        unsafe { *pp_stub = core::ptr::null_mut() };
    }
    E_NOTIMPL
}

static PSFACTORY_VTABLE: PsFactoryVtable = PsFactoryVtable {
    query_interface: psfactory_query_interface,
    add_ref: psfactory_add_ref,
    release: psfactory_release,
    create_proxy: psfactory_create_proxy,
    create_stub: psfactory_create_stub,
};

unsafe fn init_psfactory(psf: *mut PsFactoryBuffer, list: *const *const ProxyFileInfo) {
    // SAFETY: caller's CStdPSFactoryBuffer storage.
    unsafe {
        (*psf).lp_vtbl = &PSFACTORY_VTABLE;
        psfactory_refs(psf).store(0, Ordering::SeqCst);
        (*psf).p_proxy_file_list = list;
        (*psf).filler1 = 0;
    }
}

/// Looks up rclsid in a MIDL ProxyFileInfo list through each table's
/// pIIDLookupRtn (the same CLSID-as-interface lookup the runtime performs).
unsafe fn find_proxy_info(list: *const *const ProxyFileInfo, rclsid: *const u8) -> bool {
    if list.is_null() || rclsid.is_null() {
        return false;
    }
    let mut current = list;
    loop {
        // SAFETY: ProxyFileInfo** is NUL-terminated.
        let info = unsafe { *current };
        if info.is_null() {
            return false;
        }
        // SAFETY: ProxyFileInfo::pIIDLookupRtn is at offset 32.
        let lookup = unsafe { (*info).p_iid_lookup_rtn };
        if lookup != 0 {
            // SAFETY: generated IIDLookupRtn function.
            let f: extern "win64" fn(*const u8, *mut i32) -> i32 = unsafe { core::mem::transmute(lookup) };
            let mut index = 0i32;
            // SAFETY: rclsid is a 16-byte IID/CLSID and index is writable.
            if f(rclsid, &mut index) != 0 {
                return true;
            }
        }
        // SAFETY: next element of the NUL-terminated list.
        current = unsafe { current.add(1) };
    }
}

extern "win64" fn NdrDllGetClassObject(
    rclsid: *const u8,
    iid: *const u8,
    ppv: *mut *mut u8,
    p_proxy_file_list: *const *const ProxyFileInfo,
    p_clsid: *const u8,
    p_ps_factory_buffer: *mut PsFactoryBuffer,
) -> i32 {
    if !ppv.is_null() {
        // SAFETY: caller's out pointer.
        unsafe { *ppv = core::ptr::null_mut() };
    }
    if ppv.is_null() || rclsid.is_null() || p_ps_factory_buffer.is_null() {
        return E_POINTER;
    }
    if unsafe { (*p_ps_factory_buffer).lp_vtbl.is_null() } {
        unsafe { init_psfactory(p_ps_factory_buffer, p_proxy_file_list) };
    }
    let mut matches = false;
    if !p_clsid.is_null() {
        // SAFETY: both point to 16-byte identifiers.
        matches = unsafe { read_guid(rclsid) == read_guid(p_clsid) };
    }
    if !matches {
        matches = unsafe { find_proxy_info(p_proxy_file_list, rclsid) };
    }
    if !matches {
        return CLASS_E_CLASSNOTAVAILABLE;
    }
    // SAFETY: factory was initialized above; QueryInterface returns it.
    unsafe { psfactory_query_interface(p_ps_factory_buffer, iid, ppv) }
}

extern "win64" fn NdrDllCanUnloadNow(p_ps_factory_buffer: *mut PsFactoryBuffer) -> i32 {
    if p_ps_factory_buffer.is_null() {
        return S_OK;
    }
    // SAFETY: RefCount is an aligned LONG at offset 8 of CStdPSFactoryBuffer.
    let count = unsafe { (*((p_ps_factory_buffer as *const u8).add(8) as *const AtomicI32)).load(Ordering::SeqCst) };
    if count != 0 {
        S_FALSE
    } else {
        S_OK
    }
}

extern "win64" fn NdrDllRegisterProxy(
    h_dll: u64,
    p_proxy_file_list: *const *const ProxyFileInfo,
    _p_clsid: *const u8,
) -> i32 {
    if h_dll == 0 {
        return E_HANDLE;
    }
    if p_proxy_file_list.is_null() || unsafe { (*p_proxy_file_list).is_null() } {
        return E_NOINTERFACE;
    }
    // Proxy registration is optional for loading; FerNT keeps no registry
    // proxy-stub entries and reports success so DllRegisterServer succeeds.
    S_OK
}

extern "win64" fn NdrDllUnregisterProxy(
    _h_dll: u64,
    p_proxy_file_list: *const *const ProxyFileInfo,
    _p_clsid: *const u8,
) -> i32 {
    if p_proxy_file_list.is_null() || unsafe { (*p_proxy_file_list).is_null() } {
        return E_NOINTERFACE;
    }
    S_OK
}

// ---- NDR OLE allocator --------------------------------------------------------------

extern "win64" fn NdrOleAllocate(size: usize) -> *mut u8 {
    kernel32::heap_alloc(size, false).map_or(core::ptr::null_mut(), |p| p as *mut u8)
}

extern "win64" fn NdrOleFree(node: *mut u8) {
    if !node.is_null() {
        kernel32::heap_free(node as u64);
    }
}

pub fn exports() -> Vec<(&'static str, u64)> {
    alloc::vec![
        ("CStdStubBuffer_AddRef", CStdStubBuffer_AddRef as *const () as u64),
        ("CStdStubBuffer_Connect", CStdStubBuffer_Connect as *const () as u64),
        ("CStdStubBuffer_CountRefs", CStdStubBuffer_CountRefs as *const () as u64),
        ("CStdStubBuffer_DebugServerQueryInterface", CStdStubBuffer_DebugServerQueryInterface as *const () as u64),
        ("CStdStubBuffer_DebugServerRelease", CStdStubBuffer_DebugServerRelease as *const () as u64),
        ("CStdStubBuffer_Disconnect", CStdStubBuffer_Disconnect as *const () as u64),
        ("CStdStubBuffer_Invoke", CStdStubBuffer_Invoke as *const () as u64),
        ("CStdStubBuffer_IsIIDSupported", CStdStubBuffer_IsIIDSupported as *const () as u64),
        ("CStdStubBuffer_QueryInterface", CStdStubBuffer_QueryInterface as *const () as u64),
        ("IUnknown_AddRef_Proxy", IUnknown_AddRef_Proxy as *const () as u64),
        ("IUnknown_QueryInterface_Proxy", IUnknown_QueryInterface_Proxy as *const () as u64),
        ("IUnknown_Release_Proxy", IUnknown_Release_Proxy as *const () as u64),
        ("NdrCStdStubBuffer_Release", NdrCStdStubBuffer_Release as *const () as u64),
        ("NdrDllCanUnloadNow", NdrDllCanUnloadNow as *const () as u64),
        ("NdrDllGetClassObject", NdrDllGetClassObject as *const () as u64),
        ("NdrDllRegisterProxy", NdrDllRegisterProxy as *const () as u64),
        ("NdrDllUnregisterProxy", NdrDllUnregisterProxy as *const () as u64),
        ("NdrOleAllocate", NdrOleAllocate as *const () as u64),
        ("NdrOleFree", NdrOleFree as *const () as u64),
    ]
}
