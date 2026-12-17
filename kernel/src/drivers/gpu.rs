// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Shared GPU firmware, DMA and copy-engine plumbing.
//!
//! Vendor probes read official signed `.bin` blobs from the VFS (initramfs
//! roots `/lib/firmware`, `/etc/firmware` and `/usr/lib/firmware`), validate
//! their vendor headers with `fernt-gpu-firmware`, and copy accepted images
//! into physically contiguous, 4 KiB-aligned DMA buffers. The buffers are
//! retained for the lifetime of the detected GPU.
//!
//! Hardware engine bring-up (AMD PSP/SDMA and NVIDIA Falcon/GSP/CE) is not
//! enabled yet; both probe paths keep the UEFI GOP framebuffer and software
//! composition active and log the copy-engine fallback reason. The
//! [`fernt_gpu::GpuCopyEngine`] trait is the seam for a verified engine later.

use crate::arch::timer;
use crate::mem::{alloc_frames_contiguous, free_frame, phys_to_virt, PAGE_SIZE};
use crate::pci;
use crate::sync::KMutex;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use fernt_gpu::memory::{GpuMemoryKind, GpuMemoryMap, MemoryError, MemoryRegion, GPU_PAGE_SIZE};
use fernt_gpu::{CopyError, EngineSelection, GpuCopyEngine, GpuRuntime, LinearSurface, UnavailableReason};

/// Upper bound on one firmware image loaded through the VFS.
pub const FIRMWARE_MAX_BYTES: usize = 64 * 1024 * 1024;

/// Firmware roots searched in order. FerNT images currently use `/etc/firmware`
/// for device blobs; `/lib/firmware` matches initramfs/linux-firmware layouts.
const FIRMWARE_ROOTS: [&str; 1] = ["/FerNT/Firmware/"];

/// Why a firmware blob could not be loaded or represented in DMA memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirmwareError {
    NotFound,
    Empty,
    TooLarge,
    Io,
    NoMemory,
}

impl FirmwareError {
    pub const fn describe(self) -> &'static str {
        match self {
            Self::NotFound => "firmware file not found",
            Self::Empty => "firmware file is empty",
            Self::TooLarge => "firmware file exceeds the 64 MiB limit",
            Self::Io => "firmware file read failed",
            Self::NoMemory => "no contiguous 4 KiB-aligned DMA memory",
        }
    }
}

/// A physically contiguous, 4 KiB-aligned DMA buffer in kernel RAM.
///
/// The frames are below 4 GiB (32-bit DMA aperture) and mapped through the
/// HHDM for CPU writes/reads. Dropping returns every frame to the allocator.
#[allow(dead_code)]
pub struct DmaBuffer {
    phys: u64,
    len: usize,
    pages: u64,
}

#[allow(dead_code)]
impl DmaBuffer {
    /// Allocates contiguous frames and copies `bytes` into them.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, FirmwareError> {
        if bytes.is_empty() {
            return Err(FirmwareError::Empty);
        }
        if bytes.len() > FIRMWARE_MAX_BYTES {
            return Err(FirmwareError::TooLarge);
        }
        let pages = (bytes.len() as u64).div_ceil(PAGE_SIZE);
        let phys = alloc_frames_contiguous(pages, PAGE_SIZE, 1 << 32).ok_or(FirmwareError::NoMemory)?;
        let virt = phys_to_virt(phys) as *mut u8;
        // SAFETY: `phys` owns `pages` freshly allocated, zeroed contiguous
        // frames reachable through the HHDM; `bytes.len()` fits in the mapping.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), virt, bytes.len()) };
        Ok(Self { phys, len: bytes.len(), pages })
    }

    pub fn phys(&self) -> u64 {
        self.phys
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn zeroed(len: usize) -> Result<Self, FirmwareError> {
        if len == 0 {
            return Err(FirmwareError::Empty);
        }
        if len > FIRMWARE_MAX_BYTES {
            return Err(FirmwareError::TooLarge);
        }
        let pages = (len as u64).div_ceil(PAGE_SIZE);
        let phys = alloc_frames_contiguous(pages, PAGE_SIZE, 1 << 32).ok_or(FirmwareError::NoMemory)?;
        unsafe {
            core::ptr::write_bytes(phys_to_virt(phys) as *mut u8, 0, (pages * PAGE_SIZE) as usize);
        }
        Ok(Self { phys, len, pages })
    }

    pub fn virt(&self) -> u64 {
        phys_to_virt(self.phys)
    }

    /// Allocated page-rounded capacity in bytes.
    pub fn capacity(&self) -> u64 {
        self.pages * PAGE_SIZE
    }

    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: the HHDM maps the owned contiguous frames and `len` bytes
        // were initialised in `from_bytes`.
        unsafe { core::slice::from_raw_parts(phys_to_virt(self.phys) as *const u8, self.len) }
    }

    /// Mutable view of the retained bytes (CPU side, through the HHDM).
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: the HHDM maps the owned contiguous frames and the buffer
        // is exclusively borrowed for the lifetime of the returned slice.
        unsafe { core::slice::from_raw_parts_mut(phys_to_virt(self.phys) as *mut u8, self.len) }
    }
}

impl Drop for DmaBuffer {
    fn drop(&mut self) {
        for index in 0..self.pages {
            let _ = free_frame(self.phys + index * PAGE_SIZE);
        }
    }
}

/// A validated firmware image retained in DMA memory for a detected GPU.
#[allow(dead_code)]
pub struct LoadedFirmware {
    pub pci: pci::Address,
    pub relative: &'static str,
    pub path: String,
    pub buffer: DmaBuffer,
}

static LOADED: KMutex<Vec<LoadedFirmware>> = KMutex::new(Vec::new());

/// A retained native vendor engine (the probe keeps it alive for runtime use
/// instead of dropping it after the self-test).
pub enum NativeRenderEngine {
    Amd(crate::drivers::amdgpu::AmdSdmaEngine),
    Nvidia(crate::drivers::nvidia::NvidiaCopyEngine),
}

impl GpuCopyEngine for NativeRenderEngine {
    fn name(&self) -> &'static str {
        match self {
            Self::Amd(engine) => engine.name(),
            Self::Nvidia(engine) => engine.name(),
        }
    }

    fn is_ready(&self) -> bool {
        match self {
            Self::Amd(engine) => engine.is_ready(),
            Self::Nvidia(engine) => engine.is_ready(),
        }
    }

    fn self_test(&mut self) -> Result<(), CopyError> {
        match self {
            Self::Amd(engine) => engine.self_test(),
            Self::Nvidia(engine) => engine.self_test(),
        }
    }

    fn copy_buffer_to_fb(&mut self, request: &fernt_gpu::CopyRequest) -> Result<(), CopyError> {
        match self {
            Self::Amd(engine) => engine.copy_buffer_to_fb(request),
            Self::Nvidia(engine) => engine.copy_buffer_to_fb(request),
        }
    }

    fn fill_fb(&mut self, request: &fernt_gpu::FillRequest) -> Result<(), CopyError> {
        match self {
            Self::Amd(engine) => engine.fill_fb(request),
            Self::Nvidia(engine) => engine.fill_fb(request),
        }
    }
}

impl NativeRenderEngine {
    /// Registers the current contiguous staging/GART range with the vendor
    /// engine so it can bounds-check submissions.
    pub fn set_gart_region(&mut self, region: MemoryRegion) {
        if let Self::Amd(engine) = self {
            engine.set_gart_region(region);
        }
    }

    /// Registers the current scanout surface range with the vendor engine.
    pub fn set_target_region(&mut self, region: MemoryRegion) {
        if let Self::Amd(engine) = self {
            engine.set_target_region(region);
        }
    }
}

struct GpuState {
    runtime: GpuRuntime,
    engine: Option<NativeRenderEngine>,
    /// Reusable physically contiguous DMA buffer for scanout's staging
    /// copies (system-memory GTT backing; replaced only when a larger one is
    /// needed, and never while a fenced engine command is in flight).
    staging: Option<DmaBuffer>,
    /// Registered DMA-accessible windows used to bounds-check GPU requests
    /// before submission. A request outside every window stays on CPU.
    memory: GpuMemoryMap,
    staging_region: Option<MemoryRegion>,
    fills: u64,
    blits: u64,
    memory_rejections: u64,
}

/// Largest single staging buffer; larger rectangles are split by the caller.
pub const MAX_STAGING_BYTES: usize = 2 * 1024 * 1024;

static GPU_STATE: KMutex<GpuState> = KMutex::new(GpuState {
    runtime: GpuRuntime::new(),
    engine: None,
    staging: None,
    memory: GpuMemoryMap::new(),
    staging_region: None,
    fills: 0,
    blits: 0,
    memory_rejections: 0,
});

/// Registers a DMA-accessible VRAM or GART window with the shared GPU memory
/// map. Probes register the BAR0 VRAM aperture; the render path registers its
/// staging buffer and scanout surface.
pub fn register_memory_window(region: MemoryRegion, kind: GpuMemoryKind) -> Result<(), MemoryError> {
    GPU_STATE.lock().memory.insert(region, kind)
}

fn surface_window(surface: &LinearSurface) -> Result<(MemoryRegion, u64), CopyError> {
    surface.validate_rect(0, 0, surface.width, surface.height)?;
    if surface.phys == 0 {
        return Err(CopyError::InvalidArgument);
    }
    let span =
        u64::from(surface.stride_bytes).checked_mul(u64::from(surface.height)).ok_or(CopyError::InvalidArgument)?;
    let end = surface.phys.checked_add(span).ok_or(CopyError::InvalidArgument)?;
    let base = surface.phys & !(GPU_PAGE_SIZE - 1);
    let total = end.checked_sub(base).ok_or(CopyError::InvalidArgument)?;
    let size = total.checked_add(GPU_PAGE_SIZE - 1).ok_or(CopyError::InvalidArgument)? & !(GPU_PAGE_SIZE - 1);
    let region = MemoryRegion::new(base, size).map_err(|_| CopyError::InvalidArgument)?;
    Ok((region, span))
}

fn register_surface(
    memory: &mut GpuMemoryMap,
    engine: &mut NativeRenderEngine,
    surface: &LinearSurface,
) -> Result<(MemoryRegion, u64), CopyError> {
    let (region, span) = surface_window(surface)?;
    if memory.contains(surface.phys, span).is_none() {
        memory.insert(region, GpuMemoryKind::Vram).map_err(|_| CopyError::NotReady)?;
    }
    engine.set_target_region(region);
    Ok((region, span))
}

/// Applies firmware/bring-up state to the shared GPU runtime and returns the
/// resulting copy-engine selection. Until hardware bring-up is implemented the
/// probes pass 'Err(CopyError::Unsupported)', keeping the CPU/GOP fallback.
pub fn runtime_select(firmware_loaded: bool, bringup: Result<(), CopyError>) -> EngineSelection {
    let mut state = GPU_STATE.lock();
    state.runtime.set_firmware_loaded(firmware_loaded);
    state.runtime.activate(bringup);
    state.runtime.selection()
}

/// Retains the self-tested vendor engine in the global GPU manager. Returns
/// false when another engine is already active or the runtime selected CPU.
pub fn install_engine(engine: NativeRenderEngine) -> bool {
    let mut state = GPU_STATE.lock();
    if state.engine.is_some() || !state.runtime.selection().use_gpu {
        return false;
    }
    state.engine = Some(engine);
    true
}

/// Ensures the staging DMA buffer holds at least 'len' bytes.
fn ensure_staging<'a>(slot: &'a mut Option<DmaBuffer>, len: usize) -> Result<&'a mut DmaBuffer, CopyError> {
    if len == 0 || len > MAX_STAGING_BYTES {
        return Err(CopyError::InvalidArgument);
    }
    let fits = slot.as_ref().is_some_and(|buffer| buffer.len() >= len);
    if !fits {
        *slot = None;
        let alloc = len.max(64 * 1024).next_multiple_of(PAGE_SIZE as usize);
        if alloc > MAX_STAGING_BYTES {
            return Err(CopyError::NoMemory);
        }
        *slot = Some(DmaBuffer::zeroed(alloc).map_err(|_| CopyError::NoMemory)?);
    }
    Ok(slot.as_mut().expect("staging buffer"))
}

/// Whether a self-tested native engine is active for render operations.
pub fn render_active() -> bool {
    let state = GPU_STATE.lock();
    state.runtime.selection().use_gpu && state.engine.as_ref().is_some_and(|engine| engine.is_ready())
}

/// Fills rectangle (x, y, w, h) of a linear scanout surface with one
/// canonical 0x00RRGGBB colour through the native engine. Returns
/// [CopyError::NotReady] when no engine is active so the caller uses CPU.
pub fn fill_rect(
    surface: &LinearSurface,
    x: u32,
    y: u32,
    w: u32,
    h: u32,
    canonical_color: u32,
) -> Result<(), CopyError> {
    let request = surface.fill_request(x, y, w, h, canonical_color)?;
    let dst_span =
        u64::from(request.dst_stride).checked_mul(u64::from(request.height)).ok_or(CopyError::InvalidArgument)?;
    let mut guard = GPU_STATE.lock();
    let GpuState { runtime, engine, memory, fills, memory_rejections, .. } = &mut *guard;
    let Some(engine) = engine.as_mut() else { return Err(CopyError::NotReady) };
    register_surface(memory, engine, surface)?;
    if memory.contains(request.dst_phys, dst_span).is_none() {
        *memory_rejections = memory_rejections.saturating_add(1);
        return Err(CopyError::InvalidArgument);
    }
    let result = runtime.fill_fb(engine, &request);
    if result.is_ok() {
        *fills = fills.saturating_add(1);
    }
    result
}

/// Copies packed canonical 0x00RRGGBB pixels (w x h, rows contiguous) into
/// rectangle (x, y, w, h) of a linear scanout surface through the retained
/// native engine. The CPU converts into the reusable contiguous DMA staging
/// buffer and submits one fenced GPU copy. Returns [CopyError::NotReady]
/// when the CPU fallback is active.
pub fn copy_rect(surface: &LinearSurface, x: u32, y: u32, w: u32, h: u32, pixels: &[u32]) -> Result<(), CopyError> {
    surface.validate_rect(x, y, w, h)?;
    if surface.bytes_per_pixel != 4 {
        return Err(CopyError::Unsupported);
    }
    let row_bytes = w.checked_mul(4).ok_or(CopyError::InvalidArgument)?;
    let total = (row_bytes as usize).checked_mul(h as usize).ok_or(CopyError::InvalidArgument)?;
    let pixel_count = (w as usize).checked_mul(h as usize).ok_or(CopyError::InvalidArgument)?;
    if total > MAX_STAGING_BYTES {
        return Err(CopyError::InvalidArgument);
    }
    if pixels.len() < pixel_count {
        return Err(CopyError::InvalidArgument);
    }
    let mut guard = GPU_STATE.lock();
    let GpuState { runtime, engine, staging, memory, staging_region, blits, memory_rejections, .. } = &mut *guard;
    if !runtime.selection().use_gpu {
        return Err(CopyError::NotReady);
    }
    if engine.as_ref().is_none_or(|engine| !engine.is_ready()) {
        return Err(CopyError::NotReady);
    }
    let region = {
        let buffer = ensure_staging(staging, total)?;
        {
            let dst = buffer.as_mut_slice();
            for row in 0..h as usize {
                let src_row = &pixels[row * w as usize..][..w as usize];
                let out = &mut dst[row * row_bytes as usize..][..row_bytes as usize];
                for (index, &pixel) in src_row.iter().enumerate() {
                    let device = fernt_gpu::canonical_to_device(pixel, surface.rgb);
                    out[index * 4..index * 4 + 4].copy_from_slice(&device.to_le_bytes());
                }
            }
        }
        MemoryRegion::new(buffer.phys(), buffer.capacity()).map_err(|_| CopyError::InvalidArgument)?
    };
    if *staging_region != Some(region) {
        if let Some(old) = *staging_region {
            memory.remove(old);
        }
        memory.insert(region, GpuMemoryKind::Gart).map_err(|_| CopyError::NotReady)?;
        *staging_region = Some(region);
    }
    let request = surface.copy_request(region.base(), row_bytes, x, y, w, h)?;
    let Some(engine) = engine.as_mut() else { return Err(CopyError::NotReady) };
    let (surface_region, _) = register_surface(memory, engine, surface)?;
    let src_span =
        u64::from(request.src_stride).checked_mul(u64::from(request.height)).ok_or(CopyError::InvalidArgument)?;
    let dst_span =
        u64::from(request.dst_stride).checked_mul(u64::from(request.height)).ok_or(CopyError::InvalidArgument)?;
    if memory.contains(request.src_phys, src_span).is_none() || memory.contains(request.dst_phys, dst_span).is_none() {
        *memory_rejections = memory_rejections.saturating_add(1);
        return Err(CopyError::InvalidArgument);
    }
    engine.set_gart_region(region);
    engine.set_target_region(surface_region);
    let result = runtime.copy_buffer_to_fb(engine, &request);
    if result.is_ok() {
        *blits = blits.saturating_add(1);
    }
    result
}

/// Logs the final GPU runtime state (called from 'log_subsystems').
pub fn log_runtime() {
    let state = GPU_STATE.lock();
    let stats = state.runtime.stats();
    if stats.firmware_loaded || stats.fallback_reason != Some(UnavailableReason::NoSupportedGpu) {
        let reason = stats.fallback_reason.map(|r| r.as_str()).unwrap_or("ready");
        let engine = state.engine.as_ref().map(|engine| engine.name()).unwrap_or("none");
        let staging = state.staging.as_ref().map(|buffer| buffer.len()).unwrap_or(0);
        crate::kprintln!(
            "gpu: runtime firmware_loaded={} copy_engine={} engine={} reason={} submitted={} fallbacks={} failures={} self_tests={} fills={} blits={} staging={} windows={} memory_rejections={}",
            stats.firmware_loaded,
            if stats.engine_ready { "gpu" } else { "cpu/gop-fallback" },
            engine,
            reason,
            stats.submitted,
            stats.fallbacks,
            stats.failures,
            stats.self_tests,
            state.fills,
            state.blits,
            staging,
            state.memory.len(),
            state.memory_rejections
        );
    }
}
/// Number of firmware blobs retained in DMA memory (diagnostics).
#[allow(dead_code)]
pub fn loaded_firmware_count() -> usize {
    LOADED.lock().len()
}

/// Validates that `bytes` fit the bounded DMA layout and retains them in a
/// contiguous DMA buffer, returning its physical address.
pub fn retain_firmware(
    pci: pci::Address,
    relative: &'static str,
    path: String,
    bytes: &[u8],
) -> Result<u64, FirmwareError> {
    let buffer = DmaBuffer::from_bytes(bytes)?;
    let phys = buffer.phys();
    LOADED.lock().push(LoadedFirmware { pci, relative, path, buffer });
    Ok(phys)
}

/// Reads one file from the VFS with a bounded size. `File::read` does not
/// advance the position itself, so every successful read advances it.
fn read_resolved(cx: &crate::vfs::Lookup, path: &str, declared: u64) -> Result<Vec<u8>, FirmwareError> {
    if declared == 0 {
        return Err(FirmwareError::Empty);
    }
    if declared > FIRMWARE_MAX_BYTES as u64 {
        return Err(FirmwareError::TooLarge);
    }
    use fernt_abi::OPEN_READ;
    let mut file = crate::vfs::open(cx, path, OPEN_READ, 0).map_err(|_| FirmwareError::Io)?;
    let capacity = usize::try_from(declared).map_err(|_| FirmwareError::TooLarge)?;
    let mut out = Vec::with_capacity(capacity);
    let mut chunk = alloc::vec![0u8; 64 * 1024];
    loop {
        match file.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if out.len().checked_add(n).ok_or(FirmwareError::TooLarge)? > FIRMWARE_MAX_BYTES {
                    return Err(FirmwareError::TooLarge);
                }
                out.extend_from_slice(&chunk[..n]);
                file.advance(n);
            }
            Err(_) => return Err(FirmwareError::Io),
        }
    }
    if out.is_empty() {
        return Err(FirmwareError::Empty);
    }
    Ok(out)
}

/// Reads `relative` (for example `amdgpu/navi10_sdma.bin`) from the first
/// existing firmware root, returning the resolved path and bytes.
pub fn read_firmware_file(relative: &str) -> Result<(String, Vec<u8>), FirmwareError> {
    let relative = relative.trim_start_matches('/');
    let cx = crate::vfs::Lookup::kernel();
    for root in FIRMWARE_ROOTS {
        let path = format!("{root}{relative}");
        if let Ok(st) = crate::vfs::stat(&cx, &path) {
            let bytes = read_resolved(&cx, &path, st.size)?;
            return Ok((path, bytes));
        }
    }
    Err(FirmwareError::NotFound)
}

/// Puts a PCI function in D0 and enables `MEMORY_SPACE | BUS_MASTER`, verifying
/// both command bits stuck. Used before DMA-capable GPU firmware operations.
pub fn enable_pci_dma(dev: &pci::Device) -> Result<(), &'static str> {
    if let Some(cap) = dev.find_capability(0x01) {
        let pmcsr = dev.addr.read16(cap + 4);
        if pmcsr & 3 != 0 {
            dev.addr.write16(cap + 4, pmcsr & !3);
            timer::sleep_ms(10);
        }
    }
    let command = dev.command();
    let wanted = command | pci::CMD_MEMORY | pci::CMD_BUS_MASTER;
    if wanted != command {
        dev.addr.write16(0x04, wanted);
    }
    let readback = dev.command();
    if readback & (pci::CMD_MEMORY | pci::CMD_BUS_MASTER) != pci::CMD_MEMORY | pci::CMD_BUS_MASTER {
        return Err("PCI COMMAND MEMORY_SPACE/BUS_MASTER did not stick");
    }
    Ok(())
}
