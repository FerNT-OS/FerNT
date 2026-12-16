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
use fernt_gpu::{CopyError, EngineSelection, GpuRuntime, UnavailableReason};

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

    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: the HHDM maps the owned contiguous frames and `len` bytes
        // were initialised in `from_bytes`.
        unsafe { core::slice::from_raw_parts(phys_to_virt(self.phys) as *const u8, self.len) }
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

static GPU_RUNTIME: KMutex<GpuRuntime> = KMutex::new(GpuRuntime::new());

/// Applies firmware/bring-up state to the shared GPU runtime and returns the
/// resulting copy-engine selection. Until hardware bring-up is implemented the
/// probes pass `Err(CopyError::Unsupported)`, keeping the CPU/GOP fallback.
pub fn runtime_select(firmware_loaded: bool, bringup: Result<(), CopyError>) -> EngineSelection {
    let mut runtime = GPU_RUNTIME.lock();
    runtime.set_firmware_loaded(firmware_loaded);
    runtime.activate(bringup);
    runtime.selection()
}

/// Logs the final GPU runtime state (called from `log_subsystems`).
pub fn log_runtime() {
    let runtime = GPU_RUNTIME.lock();
    let stats = runtime.stats();
    if stats.firmware_loaded || stats.fallback_reason != Some(UnavailableReason::NoSupportedGpu) {
        let reason = stats.fallback_reason.map(|r| r.as_str()).unwrap_or("ready");
        crate::kprintln!(
            "gpu: runtime firmware_loaded={} copy_engine={} reason={} submitted={} fallbacks={} failures={} self_tests={}",
            stats.firmware_loaded,
            if stats.engine_ready { "gpu" } else { "cpu/gop-fallback" },
            reason,
            stats.submitted,
            stats.fallbacks,
            stats.failures,
            stats.self_tests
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
