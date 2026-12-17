//! NDR and proxy/stub helpers exported by rpcrt4.dll for MIDL-generated
//! proxy/stub DLLs: the standard IRpcStubBuffer implementation over
//! CStdStubBuffer, the IUnknown proxy vtable entries, a minimal
//! IPSFactoryBuffer, and the NDR OLE allocator.
//!
//! Both widths of the MIDL proxy/stub ABI are supported: CStdStubBuffer,
//! CInterfaceStubHeader, StdProxyImpl, CStdPSFactoryBuffer and ProxyFileInfo
//! shrink to 4-byte pointer fields in a 32-bit process, and COM calls back
//! into generated 32-bit code go through the WoW64 bridge.

#![allow(non_snake_case)]

use crate::kernel32;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, Ordering};

const S_OK: i32 = 0;
const S_FALSE: i32 = 1;
const E_NOTIMPL: i32 = 0x8000_4001u32 as i32;
const E_NOINTERFACE: i32 = 0x8000_4002u32 as i32;
const E_POINTER: i32 = 0x8000_4003u32 as i32;
const E_HANDLE: i32 = 0x8007_0006u32 as i32;
const E_INVALIDARG: i32 = 0x8007_0057u32 as i32;
const E_OUTOFMEMORY: i32 = 0x8007_000Eu32 as i32;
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

fn narrow() -> bool {
    crate::wow64::is_active()
}

/// Pointer width of the calling process's MIDL/COM structures.
fn psize() -> usize {
    if narrow() {
        4
    } else {
        8
    }
}

unsafe fn read_u32_at(at: u64) -> u32 {
    // SAFETY: caller's structure has a DWORD there.
    unsafe { core::ptr::read_unaligned(at as *const u32) }
}

unsafe fn write_u32_at(at: u64, v: u32) {
    // SAFETY: caller's structure has a DWORD there.
    unsafe { core::ptr::write_unaligned(at as *mut u32, v) };
}

unsafe fn read_ptr_at(base: *const u8, off: usize) -> u64 {
    // SAFETY: base has a pointer-sized field at off for the caller's width.
    unsafe {
        if narrow() {
            core::ptr::read_unaligned(base.add(off) as *const u32) as u64
        } else {
            core::ptr::read_unaligned(base.add(off) as *const u64)
        }
    }
}

unsafe fn write_ptr_at(base: *mut u8, off: usize, v: u64) {
    // SAFETY: base has a pointer-sized field at off for the caller's width.
    unsafe {
        if narrow() {
            core::ptr::write_unaligned(base.add(off) as *mut u32, v as u32);
        } else {
            core::ptr::write_unaligned(base.add(off) as *mut u64, v);
        }
    }
}

/// Writes an output interface pointer in the caller's pointer width.
fn write_out_ptr(out: *mut u8, value: u64) {
    if !out.is_null() {
        // SAFETY: caller's out pointer is pointer-sized.
        unsafe { write_ptr_at(out, 0, value) };
    }
}

/// The CInterfaceStubHeader immediately before an IRpcStubBufferVtbl: four
/// pointer-sized slots (piid, pServerInfo, DispatchTableCount + padding,
/// pDispatchTable), so its size is 4 * psize.
fn stub_header(this: *mut u8) -> Option<u64> {
    if this.is_null() {
        return None;
    }
    // SAFETY: the caller passes an IRpcStubBuffer whose lpVtbl points into
    // its CInterfaceStubVtbl.
    let vtbl = unsafe { read_ptr_at(this as *const u8, 0) };
    let size = 4 * psize() as u64;
    if vtbl == 0 || vtbl < size {
        return None;
    }
    Some(vtbl - size)
}

unsafe fn refs(this: *mut u8) -> &'static AtomicI32 {
    // SAFETY: RefCount is a LONG at offset psize (8 on x64, 4 on x86).
    unsafe { &*((this as *mut u8).add(psize()) as *const AtomicI32) }
}

unsafe fn server_swap(this: *mut u8, new: u64) -> u64 {
    // SAFETY: pvServerObject is an atomic pointer field at 2 * psize.
    unsafe {
        let at = (this as *mut u8).add(2 * psize());
        if narrow() {
            (*(at as *const AtomicU32)).swap(new as u32, Ordering::SeqCst) as u64
        } else {
            (*(at as *const AtomicU64)).swap(new, Ordering::SeqCst)
        }
    }
}

/// Reads virtual method `slot` of a COM object's vtable.
unsafe fn vtable_slot(obj: u64, slot: usize) -> Option<u64> {
    if obj == 0 {
        return None;
    }
    // SAFETY: a COM object starts with its vtable pointer.
    let vtbl = unsafe { read_ptr_at(obj as *const u8, 0) };
    if vtbl == 0 {
        return None;
    }
    let at = vtbl + (slot * psize()) as u64;
    // SAFETY: the vtable has at least `slot` entries.
    Some(unsafe { read_ptr_at(at as *const u8, 0) })
}

/// Calls IUnknown::QueryInterface with an output slot of the caller's width.
fn unknown_qi_into(unk: u64, riid: u64, out: u64) -> i32 {
    if unk == 0 || riid == 0 || out == 0 {
        return E_POINTER;
    }
    let Some(entry) = (unsafe { vtable_slot(unk, 0) }) else { return E_POINTER };
    if narrow() {
        crate::wow64::call32(entry as u32, &[unk as u32, riid as u32, out as u32]) as i32
    } else {
        // SAFETY: IUnknown::QueryInterface signature.
        let f: extern "win64" fn(u64, u64, u64) -> i32 = unsafe { core::mem::transmute(entry as usize) };
        f(unk, riid, out)
    }
}

/// Calls IUnknown::QueryInterface and returns the interface pointer.
fn unknown_qi_result(unk: u64, riid: u64) -> (i32, u64) {
    if narrow() {
        let Some(tmp) = kernel32::heap_alloc(4, false) else { return (E_OUTOFMEMORY, 0) };
        // SAFETY: fresh 4-byte low block.
        unsafe { write_u32_at(tmp, 0) };
        let hr = unknown_qi_into(unk, riid, tmp);
        // SAFETY: QueryInterface wrote a 4-byte pointer there.
        let p = unsafe { read_u32_at(tmp) } as u64;
        kernel32::heap_free(tmp);
        (hr, p)
    } else {
        let mut out = 0u64;
        let hr = unknown_qi_into(unk, riid, &mut out as *mut u64 as u64);
        (hr, out)
    }
}

fn unknown_add_ref(unk: u64) -> u32 {
    if unk == 0 {
        return 0;
    }
    let Some(entry) = (unsafe { vtable_slot(unk, 1) }) else { return 0 };
    if narrow() {
        crate::wow64::call32(entry as u32, &[unk as u32])
    } else {
        // SAFETY: IUnknown::AddRef signature.
        let f: extern "win64" fn(u64) -> u32 = unsafe { core::mem::transmute(entry as usize) };
        f(unk)
    }
}

fn unknown_release(unk: u64) -> u32 {
    if unk == 0 {
        return 0;
    }
    let Some(entry) = (unsafe { vtable_slot(unk, 2) }) else { return 0 };
    if narrow() {
        crate::wow64::call32(entry as u32, &[unk as u32])
    } else {
        // SAFETY: IUnknown::Release signature.
        let f: extern "win64" fn(u64) -> u32 = unsafe { core::mem::transmute(entry as usize) };
        f(unk)
    }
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
        write_out_ptr(obj as *mut u8, iface as u64);
        S_OK
    } else {
        write_out_ptr(obj as *mut u8, 0);
        E_NOINTERFACE
    }
}

extern "win64" fn CStdStubBuffer_AddRef(iface: *mut u8) -> u32 {
    if iface.is_null() {
        return 0;
    }
    // SAFETY: iface is the stub buffer pointer.
    let old = unsafe { refs(iface).fetch_add(1, Ordering::SeqCst) };
    old.wrapping_add(1) as u32
}

extern "win64" fn CStdStubBuffer_Connect(iface: *mut u8, unk_server: *mut u8) -> i32 {
    if iface.is_null() {
        return E_POINTER;
    }
    let Some(header) = stub_header(iface) else { return E_POINTER };
    // SAFETY: header is the caller's stub header; piid is its first pointer.
    let piid = unsafe { read_ptr_at(header as *const u8, 0) };
    if piid == 0 || unk_server.is_null() {
        return E_POINTER;
    }
    let (hr, new_server) = unknown_qi_result(unk_server as u64, piid);
    // SAFETY: pvServerObject is an atomic pointer field.
    let old = unsafe { server_swap(iface, new_server) };
    if old != 0 {
        unknown_release(old);
    }
    hr
}

extern "win64" fn CStdStubBuffer_Disconnect(iface: *mut u8) {
    if iface.is_null() {
        return;
    }
    // SAFETY: pvServerObject is an atomic pointer field.
    let old = unsafe { server_swap(iface, 0) };
    if old != 0 {
        unknown_release(old);
    }
}

extern "win64" fn CStdStubBuffer_Invoke(iface: *mut u8, p_msg: *mut u8, p_channel: *mut u8) -> i32 {
    if iface.is_null() || p_msg.is_null() {
        return E_POINTER;
    }
    let Some(header) = stub_header(iface) else { return E_POINTER };
    // SAFETY: header belongs to the target stub vtable.
    let count = unsafe { read_u32_at(header + (2 * psize()) as u64) } as usize;
    let dispatch = unsafe { read_ptr_at((header + (3 * psize()) as u64) as *const u8, 0) };
    if dispatch == 0 {
        return E_NOTIMPL;
    }
    // RPCOLEMESSAGE::iMethod is at offset 28 on x64 and 16 on x86.
    let method_off = if narrow() { 16 } else { 28 };
    let method = unsafe { read_u32_at(p_msg as u64 + method_off as u64) } as usize;
    if method >= count {
        return E_INVALIDARG;
    }
    // SAFETY: method is within the dispatch table.
    let entry = unsafe { read_ptr_at((dispatch + method as u64 * psize() as u64) as *const u8, 0) };
    if entry == 0 {
        return E_NOTIMPL;
    }
    if narrow() {
        let Some(tmp) = kernel32::heap_alloc(4, false) else { return E_OUTOFMEMORY };
        // SAFETY: fresh 4-byte low block for STUB_UNMARSHAL == 0.
        unsafe { write_u32_at(tmp, 0) };
        crate::wow64::call32(entry as u32, &[iface as u32, p_channel as u32, p_msg as u32, tmp as u32]);
        kernel32::heap_free(tmp);
    } else {
        // SAFETY: PRPC_STUB_FUNCTION signature.
        let f: extern "win64" fn(u64, u64, u64, u64) = unsafe { core::mem::transmute(entry as usize) };
        let mut phase: u32 = 0; // STUB_UNMARSHAL
        f(iface as u64, p_channel as u64, p_msg as u64, &mut phase as *mut u32 as u64);
    }
    S_OK
}

extern "win64" fn CStdStubBuffer_IsIIDSupported(iface: *mut u8, riid: *const u8) -> *mut u8 {
    if iface.is_null() || riid.is_null() {
        return core::ptr::null_mut();
    }
    let Some(header) = stub_header(iface) else { return core::ptr::null_mut() };
    // SAFETY: header is the caller's stub header.
    let piid = unsafe { read_ptr_at(header as *const u8, 0) };
    if piid == 0 {
        return core::ptr::null_mut();
    }
    // SAFETY: both point to 16-byte IIDs.
    let (a, b) = unsafe { (read_guid(piid as *const u8), read_guid(riid)) };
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
    unsafe { refs(iface).load(Ordering::SeqCst) as u32 }
}

extern "win64" fn CStdStubBuffer_DebugServerQueryInterface(_iface: *mut u8, ppv: *mut *mut u8) -> i32 {
    write_out_ptr(ppv as *mut u8, 0);
    S_OK
}

extern "win64" fn CStdStubBuffer_DebugServerRelease(_iface: *mut u8, _pv: *mut u8) {}

extern "win64" fn NdrCStdStubBuffer_Release(iface: *mut u8, p_ps_factory: *mut u8) -> u32 {
    if iface.is_null() {
        return 0;
    }
    // SAFETY: iface is the stub buffer pointer.
    let old = unsafe { refs(iface).fetch_sub(1, Ordering::SeqCst) };
    let new_count = old.wrapping_sub(1);
    if new_count == 0 {
        CStdStubBuffer_Disconnect(iface);
        let factory = if !p_ps_factory.is_null() {
            p_ps_factory as u64
        } else {
            // SAFETY: pPSFactory is at 5 * psize in the stub object.
            unsafe { read_ptr_at(iface as *const u8, 5 * psize()) }
        };
        if factory != 0 {
            unknown_release(factory);
        }
        kernel32::heap_free(iface as u64);
    }
    new_count as u32
}

// ---- IUnknown proxy -----------------------------------------------------------------

/// StdProxyImpl::pUnkOuter follows the vtable, refcount and IID pointer: 3
/// pointer-width slots (24 bytes on x64, 12 on x86).
fn proxy_outer(iface: *mut u8) -> *mut u8 {
    if iface.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: MIDL proxy object layout (StdProxyImpl).
    unsafe { read_ptr_at(iface as *const u8, 3 * psize()) as *mut u8 }
}

extern "win64" fn IUnknown_QueryInterface_Proxy(iface: *mut u8, riid: *const u8, ppv: *mut *mut u8) -> i32 {
    let outer = proxy_outer(iface) as u64;
    if outer == 0 {
        write_out_ptr(ppv as *mut u8, 0);
        return E_POINTER;
    }
    unknown_qi_into(outer, riid as u64, ppv as u64)
}

extern "win64" fn IUnknown_AddRef_Proxy(iface: *mut u8) -> u32 {
    unknown_add_ref(proxy_outer(iface) as u64)
}

extern "win64" fn IUnknown_Release_Proxy(iface: *mut u8) -> u32 {
    unknown_release(proxy_outer(iface) as u64)
}

// ---- proxy/stub factory and DLL entry points ---------------------------------------

/// CStdPSFactoryBuffer as declared in rpcproxy.h (x64 layout).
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
    // SAFETY: LONG RefCount at offset psize (8 on x64, 4 on x86).
    unsafe { &*((this as *mut u8).add(psize()) as *const AtomicI32) }
}

unsafe extern "win64" fn psfactory_query_interface(
    this: *mut PsFactoryBuffer,
    riid: *const u8,
    obj: *mut *mut u8,
) -> i32 {
    write_out_ptr(obj as *mut u8, 0);
    if this.is_null() || riid.is_null() || obj.is_null() {
        return E_POINTER;
    }
    // SAFETY: caller's REFIID.
    let iid = unsafe { read_guid(riid) };
    if iid == IID_IUNKNOWN || iid == IID_IPSFACTORYBUFFER {
        unsafe {
            psfactory_refs(this).fetch_add(1, Ordering::SeqCst);
        }
        write_out_ptr(obj as *mut u8, this as u64);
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
    write_out_ptr(pp_proxy as *mut u8, 0);
    write_out_ptr(ppv as *mut u8, 0);
    E_NOTIMPL
}

unsafe extern "win64" fn psfactory_create_stub(
    _this: *mut PsFactoryBuffer,
    _riid: *const u8,
    _unk_server: *mut u8,
    pp_stub: *mut *mut u8,
) -> i32 {
    write_out_ptr(pp_stub as *mut u8, 0);
    E_NOTIMPL
}

static PSFACTORY_VTABLE: PsFactoryVtable = PsFactoryVtable {
    query_interface: psfactory_query_interface,
    add_ref: psfactory_add_ref,
    release: psfactory_release,
    create_proxy: psfactory_create_proxy,
    create_stub: psfactory_create_stub,
};

/// The 32-bit vtable for an x86 IPSFactoryBuffer object: each entry is a
/// WoW64 bridge stub that calls the matching host method above.
static X86_PSFACTORY_VTABLE: [AtomicU32; 5] =
    [AtomicU32::new(0), AtomicU32::new(0), AtomicU32::new(0), AtomicU32::new(0), AtomicU32::new(0)];

fn x86_psfactory_vtable() -> Option<u32> {
    let hosts: [(&str, u64); 5] = [
        ("NdrPSFactory_QueryInterface", psfactory_query_interface as *const () as u64),
        ("NdrPSFactory_AddRef", psfactory_add_ref as *const () as u64),
        ("NdrPSFactory_Release", psfactory_release as *const () as u64),
        ("NdrPSFactory_CreateProxy", psfactory_create_proxy as *const () as u64),
        ("NdrPSFactory_CreateStub", psfactory_create_stub as *const () as u64),
    ];
    for (i, (name, host)) in hosts.iter().enumerate() {
        if X86_PSFACTORY_VTABLE[i].load(Ordering::Relaxed) == 0 {
            let stub = crate::wow64::import_active(name, *host)?;
            X86_PSFACTORY_VTABLE[i].store(stub, Ordering::Relaxed);
        }
    }
    let at = X86_PSFACTORY_VTABLE.as_ptr() as usize;
    if at >= 1usize << 32 {
        return None;
    }
    Some(at as u32)
}

unsafe fn init_psfactory(psf: *mut PsFactoryBuffer, list: *const *const ProxyFileInfo) -> bool {
    let vtbl = if narrow() {
        match x86_psfactory_vtable() {
            Some(v) => v as u64,
            None => return false,
        }
    } else {
        &PSFACTORY_VTABLE as *const PsFactoryVtable as u64
    };
    // SAFETY: caller's CStdPSFactoryBuffer storage (both widths).
    unsafe {
        write_ptr_at(psf as *mut u8, 0, vtbl);
        psfactory_refs(psf).store(0, Ordering::SeqCst);
        write_ptr_at(psf as *mut u8, 2 * psize(), list as u64);
        write_u32_at(psf as u64 + (3 * psize()) as u64, 0);
    }
    true
}

/// Looks up rclsid in a MIDL ProxyFileInfo list through each table's
/// pIIDLookupRtn (the same CLSID-as-interface lookup the runtime performs).
unsafe fn find_proxy_info(list: *const *const ProxyFileInfo, rclsid: *const u8) -> bool {
    if list.is_null() || rclsid.is_null() {
        return false;
    }
    let mut current = list as u64;
    loop {
        // SAFETY: ProxyFileInfo** is NUL-terminated.
        let info = unsafe { read_ptr_at(current as *const u8, 0) };
        if info == 0 {
            return false;
        }
        // SAFETY: ProxyFileInfo::pIIDLookupRtn is 4 pointers in.
        let lookup = unsafe { read_ptr_at(info as *const u8, 4 * psize()) };
        if lookup != 0 {
            let found = if narrow() {
                let Some(tmp) = kernel32::heap_alloc(4, false) else { return false };
                // SAFETY: fresh low int for generated IIDLookupRtn.
                unsafe { write_u32_at(tmp, 0) };
                let r = crate::wow64::call32(lookup as u32, &[rclsid as u32, tmp as u32]);
                kernel32::heap_free(tmp);
                r != 0
            } else {
                // SAFETY: generated IIDLookupRtn function.
                let f: extern "win64" fn(*const u8, *mut i32) -> i32 = unsafe { core::mem::transmute(lookup as usize) };
                let mut index = 0i32;
                // SAFETY: rclsid is a 16-byte IID/CLSID and index is writable.
                f(rclsid, &mut index) != 0
            };
            if found {
                return true;
            }
        }
        // SAFETY: next pointer-sized element of the NUL-terminated list.
        current += psize() as u64;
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
    write_out_ptr(ppv as *mut u8, 0);
    if ppv.is_null() || rclsid.is_null() || p_ps_factory_buffer.is_null() {
        return E_POINTER;
    }
    // SAFETY: the factory's lpVtbl is its first pointer-sized field.
    if unsafe { read_ptr_at(p_ps_factory_buffer as *const u8, 0) } == 0 {
        if !unsafe { init_psfactory(p_ps_factory_buffer, p_proxy_file_list) } {
            return E_OUTOFMEMORY;
        }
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
    // SAFETY: RefCount is an aligned LONG at offset psize.
    let count = unsafe { (*psfactory_refs(p_ps_factory_buffer)).load(Ordering::SeqCst) };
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
    if p_proxy_file_list.is_null() || unsafe { read_ptr_at(p_proxy_file_list as *const u8, 0) } == 0 {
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
    if p_proxy_file_list.is_null() || unsafe { read_ptr_at(p_proxy_file_list as *const u8, 0) } == 0 {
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
