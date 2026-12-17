// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! AMD GPU and display hardware discovery.
//!
//! The host-tested `fernt-amdgpu` crate carries the device IDs, product and
//! family names, BAR constants, register map and SDMA packet builders ported
//! from TrustOS (Apache-2.0). This module supplies PCI config access, VBIOS
//! discovery in ACPI VFCT or the PCI ROM and logs the result.
//!
//! Official `linux-firmware` blobs named by the device manifest are read from
//! the VFS, validated with `fernt-gpu-firmware` and copied into contiguous
//! DMA buffers when present. Hardware engine bring-up (PSP/SDMA/DCN) is not
//! enabled yet: the firmware framebuffer (GOP) stays in use and display
//! registers are not programmed.
//!
//! The VBIOS window is enabled only for the read and restored afterwards.
//! PCI configuration registers are written temporarily.

use crate::drivers::gpu as gpu_support;
use crate::pci::{self, Bar, CMD_MEMORY};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use fernt_amdgpu as gpu;
use fernt_display::amd::{self, DcnVersion};
use fernt_gpu::memory::MemoryRegion;
use fernt_gpu_firmware::amd as fw_amd;
use fernt_gpu_firmware::Error as FirmwareParseError;

/// PCI configuration offset of the expansion ROM base address register.
const ROM_BAR: u8 = 0x30;
/// Address bits of the ROM BAR; bits 10:1 are reserved.
const ROM_MASK: u32 = 0xFFFF_F800;
/// Read the first 64 KiB, covering the u16 ATOM ROM header pointer.
const ROM_SCAN: u64 = 64 * 1024;

/// Logs every AMD display function, its identity, PCIe link, BARs, firmware
/// and VBIOS. Returns how many were found.
pub fn probe(devices: &[pci::Device]) -> u32 {
    let mut found = 0;
    for dev in devices {
        if !gpu::is_amd_display(dev.vendor, dev.class) {
            continue;
        }
        found += 1;
        let revision = dev.addr.read8(0x08);
        let generation = gpu::generation(dev.device);
        let family = gpu::family(dev.device);
        let dcn = DcnVersion::for_device(dev.device).map(|d| d.name()).unwrap_or(family.name());
        crate::kprintln!(
            "amdgpu: {:04x}:{:04x} rev {:02x} at {}: {} ({:?}, {})",
            dev.vendor,
            dev.device,
            revision,
            dev.addr,
            gpu::device_name(dev.device, revision),
            generation,
            dcn
        );
        if let Some(cap) = dev.find_capability(gpu::pcie::PCI_EXPRESS_CAPABILITY_ID) {
            let current = gpu::pcie::decode_link_status(dev.addr.read16(cap + 0x12));
            let max = gpu::pcie::decode_link_status(dev.addr.read16(cap + 0x0C));
            crate::kprintln!(
                "amdgpu: {}: PCIe {} x{}, max {} x{}; MSI {} MSI-X {}",
                dev.addr,
                gpu::pcie::speed_name(current.speed),
                current.width,
                gpu::pcie::speed_name(max.speed),
                max.width,
                yes_no(dev.find_capability(gpu::pcie::MSI_CAPABILITY_ID).is_some()),
                yes_no(dev.find_capability(gpu::pcie::MSIX_CAPABILITY_ID).is_some())
            );
        }
        for (label, index) in [
            ("BAR0 VRAM aperture", gpu::bar::VRAM_APERTURE),
            ("BAR2 doorbell", gpu::bar::DOORBELL),
            ("BAR5 MMIO", gpu::bar::MMIO_REGISTERS),
        ] {
            if let Some(Bar::Memory { base, size, .. }) = dev.bar(index) {
                crate::kprintln!("amdgpu: {}: {} at {:#x} ({} KiB)", dev.addr, label, base, size >> 10);
            }
        }
        if let Err(error) = gpu_support::enable_pci_dma(dev) {
            crate::kprintln!("amdgpu: {}: {error}", dev.addr);
        }
        register_vram_window(dev);
        load_firmware(dev);
        let vfct = crate::acpi::table_bytes(b"VFCT", 0).and_then(|table| {
            amd::vfct_vbios(table, dev.addr.bus, dev.addr.device, dev.addr.function, dev.vendor, dev.device)
        });
        if let Some(rom) = vfct {
            if let Some(offset) = amd::atom_header_offset(rom) {
                crate::kprintln!("amdgpu: ACPI VFCT VBIOS {} KiB, ATOM header at {:#x}; native DCN modesetting is not implemented, the firmware framebuffer stays in use", rom.len() >> 10, offset);
                continue;
            }
        }
        match rom_size(dev).and_then(|size| read_rom(dev, size).map(|rom| (size, rom))) {
            Some((size, rom)) => match amd::atom_header_offset(&rom) {
                Some(offset) => crate::kprintln!(
                    "amdgpu: VBIOS {} KiB, ATOM header at {:#x}; native DCN modesetting is not implemented, the firmware framebuffer stays in use",
                    size >> 10,
                    offset
                ),
                None => crate::kprintln!(
                    "amdgpu: VBIOS {} KiB without an ATOM header; native DCN modesetting is not implemented",
                    size >> 10
                ),
            },
            None => crate::kprintln!("amdgpu: no readable VBIOS ROM; native DCN modesetting is not implemented"),
        }
    }
    found
}

/// Registers the BAR0 VRAM aperture with the shared GPU memory map so
/// copy-engine requests are bounds-checked before submission.
fn register_vram_window(dev: &pci::Device) {
    let Some(Bar::Memory { base, size, .. }) = dev.bar(gpu::bar::VRAM_APERTURE) else {
        return;
    };
    if base == 0 || size < 0x1000 {
        return;
    }
    match MemoryRegion::new(base, size & !0xFFF) {
        Ok(region) => match gpu_support::register_memory_window(region, fernt_gpu::memory::GpuMemoryKind::Vram) {
            Ok(()) => crate::kprintln!(
                "amdgpu: {}: VRAM window registered at {:#x} ({} MiB)",
                dev.addr,
                region.base(),
                region.size() >> 20
            ),
            Err(error) => crate::kprintln!("amdgpu: {}: VRAM window rejected: {:?}", dev.addr, error),
        },
        Err(error) => crate::kprintln!("amdgpu: {}: VRAM aperture invalid: {:?}", dev.addr, error),
    }
}

/// Reads the firmware manifest from the VFS, validates headers, copies each
/// accepted blob into contiguous DMA memory and logs its version. Missing or
/// unsupported blobs leave the GOP/CPU fallback active.
fn load_firmware(dev: &pci::Device) {
    let files = gpu::firmware_files(dev.device);
    if files.is_empty() {
        return;
    }
    let mut loaded = 0u32;
    let mut missing = 0u32;
    let mut first_missing = None;
    for spec in files {
        match gpu_support::read_firmware_file(spec.path) {
            Ok((resolved, bytes)) => match describe_firmware(spec.kind, &bytes) {
                Ok(detail) => match gpu_support::retain_firmware(dev.addr, spec.path, resolved.clone(), &bytes) {
                    Ok(phys) => {
                        loaded += 1;
                        crate::kprintln!(
                            "amdgpu: firmware {}: {} bytes from {}, {}; DMA phys {:#x}",
                            spec.path,
                            bytes.len(),
                            resolved,
                            detail,
                            phys
                        );
                    }
                    Err(error) => crate::kprintln!("amdgpu: firmware {}: {}", spec.path, error.describe()),
                },
                Err(error) => {
                    crate::kprintln!("amdgpu: firmware {}: header validation failed: {:?}", spec.path, error)
                }
            },
            Err(gpu_support::FirmwareError::NotFound) => {
                missing += 1;
                if first_missing.is_none() {
                    first_missing = Some(spec.path);
                }
            }
            Err(error) => crate::kprintln!("amdgpu: firmware {}: {}", spec.path, error.describe()),
        }
    }
    let mut ready_engine = None;
    let bringup = if loaded > 0 && missing == 0 {
        use fernt_gpu::GpuCopyEngine as _;
        match AmdSdmaEngine::new(dev) {
            Ok(mut eng) => match eng.self_test() {
                Ok(()) => {
                    ready_engine = Some(eng);
                    Ok(())
                }
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        }
    } else {
        Err(fernt_gpu::CopyError::NotReady)
    };
    let choice = gpu_support::runtime_select(loaded > 0, bringup);
    if choice.use_gpu {
        if let Some(engine) = ready_engine {
            if gpu_support::install_engine(gpu_support::NativeRenderEngine::Amd(engine)) {
                crate::kprintln!("amdgpu: {}: SDMA0 retained as the active render engine", dev.addr);
            }
        }
    }
    let backend = fernt_gpu::select_render_backend(
        Some(fernt_gpu::RenderVendor::Amd),
        loaded > 0,
        if choice.use_gpu { Ok(()) } else { Err(fernt_gpu::CopyError::NotReady) },
    );
    let reason = backend.reason.map(|r| r.as_str()).unwrap_or("ready");
    let first = first_missing.unwrap_or("-");
    crate::kprintln!(
        "amdgpu: firmware {}/{} blobs loaded ({} missing, first: {}); render backend: {} ({})",
        loaded,
        files.len(),
        missing,
        first,
        backend.name,
        reason
    );
}

fn describe_firmware(kind: gpu::FirmwareKind, bytes: &[u8]) -> Result<String, FirmwareParseError> {
    let common = fw_amd::CommonFirmwareHeader::parse(bytes)?;
    let version_major = common.header.header_version_major;
    let version_minor = common.header.header_version_minor;
    let detail = match kind {
        gpu::FirmwareKind::Psp => match (version_major, version_minor) {
            (1, 0) => {
                let parsed = fw_amd::PspFirmwareHeaderV1_0::parse(bytes)?;
                format!("PSP v1.0 sos {} bytes", parsed.header.sos.size_bytes)
            }
            (1, 1) => {
                let parsed = fw_amd::PspFirmwareHeaderV1_1::parse(bytes)?;
                format!(
                    "PSP v1.1 sos {} bytes, toc {} bytes",
                    parsed.header.v1_0.sos.size_bytes, parsed.header.toc.size_bytes
                )
            }
            (2, 0) => {
                let parsed = fw_amd::PspFirmwareHeaderV2_0::parse(bytes)?;
                format!("PSP v2.0 {} descriptors", parsed.header.psp_fw_bin_count)
            }
            _ => return Err(FirmwareParseError::UnsupportedVersion),
        },
        gpu::FirmwareKind::Sdma => match version_major {
            1 => {
                let parsed = fw_amd::SdmaFirmwareHeaderV1_0::parse(bytes)?;
                format!("SDMA v1.{} feature {:#x}", version_minor, parsed.header.ucode_feature_version)
            }
            2 => {
                let parsed = fw_amd::SdmaFirmwareHeaderV2_0::parse(bytes)?;
                format!(
                    "SDMA v2.{} feature {:#x} ctx {} bytes ctl {} bytes",
                    version_minor,
                    parsed.header.ucode_feature_version,
                    parsed.header.ctx_ucode_size_bytes,
                    parsed.header.ctl_ucode_size_bytes
                )
            }
            _ => return Err(FirmwareParseError::UnsupportedVersion),
        },
        gpu::FirmwareKind::Rlc => {
            let parsed = fw_amd::RlcFirmwareHeaderV2_0::parse(bytes)?;
            format!("RLC v{}.{} feature {:#x}", version_major, version_minor, parsed.header.ucode_feature_version)
        }
        gpu::FirmwareKind::Gfx => {
            let parsed = fw_amd::GfxFirmwareHeaderV1_0::parse(bytes)?;
            format!("GFX v{}.{} feature {:#x}", version_major, version_minor, parsed.header.ucode_feature_version)
        }
        gpu::FirmwareKind::Smc => {
            let parsed = fw_amd::SmcFirmwareHeaderV1_0::parse(bytes)?;
            format!("SMC v{}.{} start {:#010x}", version_major, version_minor, parsed.header.ucode_start_addr)
        }
        gpu::FirmwareKind::Mc => {
            let parsed = fw_amd::McFirmwareHeaderV1_0::parse(bytes)?;
            format!(
                "MC v{}.{} debug {} bytes at {:#x}",
                version_major,
                version_minor,
                parsed.header.io_debug_size_bytes,
                parsed.header.io_debug_array_offset_bytes
            )
        }
        gpu::FirmwareKind::Ta => match (version_major, version_minor) {
            (1, 0) => {
                let parsed = fw_amd::TaFirmwareHeaderV1_0::parse(bytes)?;
                format!(
                    "TA v1.0 xgmi {:#x} ras {:#x} hdcp {:#x}",
                    parsed.header.xgmi.fw_version, parsed.header.ras.fw_version, parsed.header.hdcp.fw_version
                )
            }
            (2, 0) => {
                let parsed = fw_amd::TaFirmwareHeaderV2_0::parse(bytes)?;
                format!("TA v2.0 {} descriptors", parsed.header.ta_fw_bin_count)
            }
            _ => return Err(FirmwareParseError::UnsupportedVersion),
        },
        gpu::FirmwareKind::Common => format!("common header only v{}.{}", version_major, version_minor),
    };
    Ok(format!(
        "common v{}.{}, ip {}.{}, ucode {:#010x}, crc32 {:#010x}, {}",
        version_major,
        version_minor,
        common.header.ip_version_major,
        common.header.ip_version_minor,
        common.header.ucode_version,
        common.header.crc32,
        detail
    ))
}

fn yes_no(value: bool) -> &'static str {
    if value {
        "yes"
    } else {
        "no"
    }
}

/// Size of the expansion ROM window in bytes, or `None` when the function
/// has no ROM.
fn rom_size(dev: &pci::Device) -> Option<u64> {
    let original = dev.addr.read32(ROM_BAR);
    if original & ROM_MASK == 0 {
        return None;
    }
    dev.addr.write32(ROM_BAR, ROM_MASK);
    let mask = dev.addr.read32(ROM_BAR) & ROM_MASK;
    dev.addr.write32(ROM_BAR, original);
    if mask == 0 {
        return None;
    }
    Some((!mask).wrapping_add(1) as u64)
}

/// Reads up to [`ROM_SCAN`] bytes of the ROM without touching the device.
fn read_rom(dev: &pci::Device, size: u64) -> Option<Vec<u8>> {
    let original = dev.addr.read32(ROM_BAR);
    let base = (original & ROM_MASK) as u64;
    if base == 0 || size < 2 {
        return None;
    }
    let len = size.min(ROM_SCAN);
    let command = dev.command();
    dev.addr.write16(0x04, command | CMD_MEMORY);
    dev.addr.write32(ROM_BAR, base as u32 | 1);
    let mut rom = vec![0u8; len as usize];
    let mapped = crate::mem::map_mmio(base, len);
    if let Ok(va) = mapped {
        for (i, byte) in rom.iter_mut().enumerate() {
            // SAFETY: `va` maps `len` bytes of the ROM window.
            *byte = unsafe { core::ptr::read_volatile((va as *const u8).add(i)) };
        }
    }
    // Close the window before restoring the command register, in the order
    // the firmware left them.
    dev.addr.write32(ROM_BAR, original);
    dev.addr.write16(0x04, command);
    mapped.ok().map(|_| rom)
}

/// AMD SDMA0 ring-buffer copy engine implementing `fernt_gpu::GpuCopyEngine`.
pub struct AmdSdmaEngine {
    mmio: u64,
    doorbell: u64,
    ring: gpu_support::DmaBuffer,
    fence: gpu_support::DmaBuffer,
    cursor: gpu::sdma::RingCursor,
    ready: bool,
    vram: Option<MemoryRegion>,
    gart: Option<MemoryRegion>,
    target: Option<MemoryRegion>,
    fence_seq: u32,
}

const SDMA_RING_BYTES: usize = 4096;
const SDMA_RING_LOG2: u32 = 10;
const SDMA_RING_DWORDS: u32 = 1 << SDMA_RING_LOG2;
const SDMA_FENCE_OFFSET: u64 = 64;
const SDMA_FENCE_TIMEOUT_MS: u32 = 200;

fn sdma_error(_error: gpu::sdma::SdmaError) -> fernt_gpu::CopyError {
    fernt_gpu::CopyError::InvalidArgument
}

impl AmdSdmaEngine {
    pub fn new(dev: &pci::Device) -> Result<Self, fernt_gpu::CopyError> {
        let Some(Bar::Memory { base: mmio_base, size: mmio_size, .. }) = dev.bar(gpu::bar::MMIO_REGISTERS) else {
            return Err(fernt_gpu::CopyError::Unsupported);
        };
        let Some(Bar::Memory { base: db_base, size: db_size, .. }) = dev.bar(gpu::bar::DOORBELL) else {
            return Err(fernt_gpu::CopyError::Unsupported);
        };
        if mmio_base == 0 || db_base == 0 || mmio_size < 0x1000 || db_size < 4 {
            return Err(fernt_gpu::CopyError::Unsupported);
        }
        let mmio =
            crate::mem::map_mmio(mmio_base, mmio_size.min(0x1_0000)).map_err(|_| fernt_gpu::CopyError::Hardware)?;
        let doorbell =
            crate::mem::map_mmio(db_base, db_size.min(0x1000)).map_err(|_| fernt_gpu::CopyError::Hardware)?;
        let ring = gpu_support::DmaBuffer::zeroed(SDMA_RING_BYTES).map_err(|_| fernt_gpu::CopyError::NotReady)?;
        let fence = gpu_support::DmaBuffer::zeroed(4096).map_err(|_| fernt_gpu::CopyError::NotReady)?;
        let cursor = gpu::sdma::RingCursor::new(SDMA_RING_LOG2).map_err(|_| fernt_gpu::CopyError::Hardware)?;
        let vram = match dev.bar(gpu::bar::VRAM_APERTURE) {
            Some(Bar::Memory { base, size, .. }) if base != 0 && size >= 0x1000 => {
                MemoryRegion::new(base, size & !0xFFF).ok()
            }
            _ => None,
        };
        Ok(Self { mmio, doorbell, ring, fence, cursor, ready: false, vram, gart: None, target: None, fence_seq: 0 })
    }

    /// Registers the contiguous staging buffer range the engine may read.
    pub fn set_gart_region(&mut self, region: MemoryRegion) {
        self.gart = Some(region);
    }

    /// Registers the scanout surface range the engine may write.
    pub fn set_target_region(&mut self, region: MemoryRegion) {
        self.target = Some(region);
    }

    #[inline]
    fn write_mmio(&self, offset: u32, val: u32) {
        // SAFETY: `offset` is a register inside the mapped BAR5 window and
        // aligned to 4 bytes.
        unsafe { core::ptr::write_volatile((self.mmio + offset as u64) as *mut u32, val) };
    }

    fn range_in(region: Option<MemoryRegion>, addr: u64, len: u64) -> bool {
        region.is_some_and(|region| region.contains(addr, len))
    }

    fn validate_source(&self, addr: u64, len: u64) -> Result<(), fernt_gpu::CopyError> {
        if Self::range_in(self.gart, addr, len) || Self::range_in(self.vram, addr, len) {
            Ok(())
        } else {
            Err(fernt_gpu::CopyError::InvalidArgument)
        }
    }

    fn validate_destination(&self, addr: u64, len: u64) -> Result<(), fernt_gpu::CopyError> {
        if Self::range_in(self.target, addr, len)
            || Self::range_in(self.vram, addr, len)
            || Self::range_in(self.gart, addr, len)
        {
            Ok(())
        } else {
            Err(fernt_gpu::CopyError::InvalidArgument)
        }
    }

    fn configure_ring(&mut self) -> Result<(), fernt_gpu::CopyError> {
        let rb_phys = self.ring.phys();
        let rptr_phys = self.fence.phys();
        // Ring base holds address bits [39:8] in the low register and
        // [63:40] in the high register.
        self.write_mmio(gpu::regs::SDMA0_BASE + gpu::regs::SDMA_GFX_RB_BASE, (rb_phys >> 8) as u32);
        self.write_mmio(gpu::regs::SDMA0_BASE + gpu::regs::SDMA_GFX_RB_BASE_HI, (rb_phys >> 40) as u32);
        self.write_mmio(gpu::regs::SDMA0_BASE + gpu::regs::SDMA_GFX_RB_RPTR_ADDR_LO, rptr_phys as u32);
        self.write_mmio(gpu::regs::SDMA0_BASE + gpu::regs::SDMA_GFX_RB_RPTR_ADDR_HI, (rptr_phys >> 32) as u32);
        self.write_mmio(gpu::regs::SDMA0_BASE + gpu::regs::SDMA_GFX_DOORBELL, 1 << 28);
        self.write_mmio(gpu::regs::SDMA0_BASE + gpu::regs::SDMA_GFX_RB_WPTR, 0);
        self.write_mmio(gpu::regs::SDMA0_BASE + gpu::regs::SDMA_GFX_RB_WPTR_HI, 0);
        let control = gpu::sdma::ring_control_value(SDMA_RING_LOG2, true, true).map_err(sdma_error)?;
        self.write_mmio(gpu::regs::SDMA0_BASE + gpu::regs::SDMA_GFX_RB_CNTL, control);
        self.cursor = gpu::sdma::RingCursor::new(SDMA_RING_LOG2).map_err(|_| fernt_gpu::CopyError::Hardware)?;
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        Ok(())
    }

    fn submit_packets(&mut self, packets: &[u32], seed: u32) -> Result<(), fernt_gpu::CopyError> {
        let marker = gpu::sdma::fence_value(seed, self.fence_seq);
        self.fence_seq = self.fence_seq.wrapping_add(1);
        let fence_phys = self.fence.phys() + SDMA_FENCE_OFFSET;
        let fence_ptr = (self.fence.virt() + SDMA_FENCE_OFFSET) as *mut u32;
        // SAFETY: `fence_ptr` is inside the retained fence DMA buffer.
        unsafe { core::ptr::write_volatile(fence_ptr, 0) };
        let fence_packet = gpu::sdma::fence_checked(fence_phys, marker).map_err(sdma_error)?;
        let total = packets.len().checked_add(fence_packet.len()).ok_or(fernt_gpu::CopyError::InvalidArgument)?;
        if total > SDMA_RING_DWORDS as usize || !self.cursor.can_fit(total as u32) {
            return Err(fernt_gpu::CopyError::InvalidArgument);
        }
        let cursor = self.cursor;
        let ring_ptr = self.ring.virt() as *mut u32;
        for (offset, &value) in packets.iter().chain(fence_packet.iter()).enumerate() {
            let index = cursor.index(offset as u32).map_err(sdma_error)? as usize;
            // SAFETY: the index is masked into the ring's 1024 DWORDs.
            unsafe { core::ptr::write_volatile(ring_ptr.add(index), value) };
        }
        self.cursor.commit(total as u32).map_err(sdma_error)?;
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        let wptr = self.cursor.wptr();
        self.write_mmio(gpu::regs::SDMA0_BASE + gpu::regs::SDMA_GFX_RB_WPTR, wptr);
        self.write_mmio(gpu::regs::SDMA0_BASE + gpu::regs::SDMA_GFX_RB_WPTR_HI, 0);
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        // Doorbell programming is part of the unvalidated bring-up path; the
        // BAR2 write keeps the existing ring kick convention.
        // SAFETY: the doorbell BAR window is mapped and at least 8 bytes.
        unsafe { core::ptr::write_volatile(self.doorbell as *mut u64, u64::from(wptr)) };
        for _ in 0..SDMA_FENCE_TIMEOUT_MS {
            // SAFETY: `fence_ptr` points at the retained DMA fence word.
            if unsafe { core::ptr::read_volatile(fence_ptr) } == marker {
                return Ok(());
            }
            crate::arch::timer::sleep_ms(1);
        }
        Err(fernt_gpu::CopyError::Timeout)
    }
}

impl fernt_gpu::GpuCopyEngine for AmdSdmaEngine {
    fn name(&self) -> &'static str {
        "amdgpu-sdma0"
    }

    fn is_ready(&self) -> bool {
        self.ready
    }

    fn self_test(&mut self) -> Result<(), fernt_gpu::CopyError> {
        self.ready = false;
        self.configure_ring()?;
        let result = self.submit_packets(&[], gpu::sdma::FENCE_SELF_TEST);
        if result.is_ok() {
            self.ready = true;
        }
        result
    }

    fn copy_buffer_to_fb(&mut self, request: &fernt_gpu::CopyRequest) -> Result<(), fernt_gpu::CopyError> {
        request.validate()?;
        if !self.ready {
            return Err(fernt_gpu::CopyError::NotReady);
        }
        let row_bytes = request
            .width
            .checked_mul(u32::from(request.bytes_per_pixel))
            .ok_or(fernt_gpu::CopyError::InvalidArgument)?;
        if !row_bytes.is_multiple_of(4) {
            return Err(fernt_gpu::CopyError::InvalidArgument);
        }
        let src_span = u64::from(request.src_stride)
            .checked_mul(u64::from(request.height))
            .ok_or(fernt_gpu::CopyError::InvalidArgument)?;
        let dst_span = u64::from(request.dst_stride)
            .checked_mul(u64::from(request.height))
            .ok_or(fernt_gpu::CopyError::InvalidArgument)?;
        self.validate_source(request.src_phys, src_span)?;
        self.validate_destination(request.dst_phys, dst_span)?;
        let max_dwords = SDMA_RING_DWORDS as usize - 1 - gpu::sdma::FENCE_DWORDS;
        let mut batch: Vec<u32> = Vec::new();
        for row in 0..request.height {
            let row_src = request
                .src_phys
                .checked_add(u64::from(row) * u64::from(request.src_stride))
                .ok_or(fernt_gpu::CopyError::InvalidArgument)?;
            let row_dst = request
                .dst_phys
                .checked_add(u64::from(row) * u64::from(request.dst_stride))
                .ok_or(fernt_gpu::CopyError::InvalidArgument)?;
            let mut copied = 0u32;
            while copied < row_bytes {
                let chunk = (row_bytes - copied).min(gpu::sdma::MAX_COPY_BYTES);
                let packet = gpu::sdma::copy_linear_checked(
                    row_src.checked_add(u64::from(copied)).ok_or(fernt_gpu::CopyError::InvalidArgument)?,
                    row_dst.checked_add(u64::from(copied)).ok_or(fernt_gpu::CopyError::InvalidArgument)?,
                    chunk,
                )
                .map_err(sdma_error)?;
                if !batch.is_empty() && batch.len() + packet.len() > max_dwords {
                    self.submit_packets(&batch, gpu::sdma::FENCE_COPY)?;
                    batch.clear();
                }
                batch.extend_from_slice(&packet);
                copied += chunk;
            }
        }
        if !batch.is_empty() {
            self.submit_packets(&batch, gpu::sdma::FENCE_COPY)?;
        }
        Ok(())
    }

    fn fill_fb(&mut self, request: &fernt_gpu::FillRequest) -> Result<(), fernt_gpu::CopyError> {
        request.validate()?;
        if !self.ready {
            return Err(fernt_gpu::CopyError::NotReady);
        }
        let row_bytes = request
            .width
            .checked_mul(u32::from(request.bytes_per_pixel))
            .ok_or(fernt_gpu::CopyError::InvalidArgument)?;
        let dst_span = u64::from(request.dst_stride)
            .checked_mul(u64::from(request.height))
            .ok_or(fernt_gpu::CopyError::InvalidArgument)?;
        self.validate_destination(request.dst_phys, dst_span)?;
        // SDMA const-fill repeats one dword across the range.
        let value = match request.bytes_per_pixel {
            4 => request.color,
            2 => (request.color & 0xFFFF) * 0x0001_0001,
            _ => (request.color & 0xFF) * 0x0101_0101,
        };
        let max_dwords = SDMA_RING_DWORDS as usize - 1 - gpu::sdma::FENCE_DWORDS;
        let mut batch: Vec<u32> = Vec::new();
        for row in 0..request.height {
            let row_dst = request
                .dst_phys
                .checked_add(u64::from(row) * u64::from(request.dst_stride))
                .ok_or(fernt_gpu::CopyError::InvalidArgument)?;
            let mut filled = 0u32;
            while filled < row_bytes {
                let chunk = (row_bytes - filled).min(gpu::sdma::MAX_FILL_BYTES);
                let packet = gpu::sdma::const_fill_checked(
                    row_dst.checked_add(u64::from(filled)).ok_or(fernt_gpu::CopyError::InvalidArgument)?,
                    value,
                    chunk,
                )
                .map_err(sdma_error)?;
                if !batch.is_empty() && batch.len() + packet.len() > max_dwords {
                    self.submit_packets(&batch, gpu::sdma::FENCE_FILL)?;
                    batch.clear();
                }
                batch.extend_from_slice(&packet);
                filled += chunk;
            }
        }
        if !batch.is_empty() {
            self.submit_packets(&batch, gpu::sdma::FENCE_FILL)?;
        }
        Ok(())
    }
}

/// Native AMD DCN primary surface modesetting controller.
#[allow(dead_code)]
pub struct AmdDcnDisplay {
    mmio: u64,
    version: DcnVersion,
}

fn dcn_error(error: gpu::dcn::SurfaceError) -> &'static str {
    match error {
        gpu::dcn::SurfaceError::InvalidGeometry => "invalid scanout geometry",
        gpu::dcn::SurfaceError::InvalidPitch => "invalid scanout pitch",
        gpu::dcn::SurfaceError::InvalidAddress => "invalid or unaligned scanout address",
        gpu::dcn::SurfaceError::Overflow => "scanout address or stride overflow",
    }
}

#[allow(dead_code)]
impl AmdDcnDisplay {
    pub fn new(dev: &pci::Device) -> Result<Self, &'static str> {
        let version = DcnVersion::for_device(dev.device).ok_or("unsupported DCN device")?;
        let Some(Bar::Memory { base, size, .. }) = dev.bar(gpu::bar::MMIO_REGISTERS) else {
            return Err("missing BAR5 MMIO");
        };
        let mmio = crate::mem::map_mmio(base, size.min(0x2_0000)).map_err(|_| "MMIO map failed")?;
        Ok(Self { mmio, version })
    }

    pub fn set_primary_surface(&self, phys: u64, width: u32, height: u32, pitch_px: u32) -> Result<(), &'static str> {
        let program = gpu::dcn::encode_primary_surface_32bpp(phys, width, height, pitch_px).map_err(dcn_error)?;
        let regs = self.version.surface_regs();
        // SAFETY: the register offsets are inside the mapped BAR5 window and
        // the helper validated geometry, alignment and address bounds.
        unsafe {
            core::ptr::write_volatile((self.mmio + regs.hubp_surface_addr_lo as u64) as *mut u32, program.addr_lo);
            core::ptr::write_volatile((self.mmio + regs.hubp_surface_addr_hi as u64) as *mut u32, program.addr_hi);
            core::ptr::write_volatile((self.mmio + regs.hubp_surface_pitch as u64) as *mut u32, program.pitch);
            core::ptr::write_volatile((self.mmio + regs.hubp_surface_size as u64) as *mut u32, program.size);
        }
        Ok(())
    }
}
