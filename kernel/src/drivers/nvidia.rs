// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! NVIDIA GPU identification via nvdriver's hardware tables and boot registers.
//!
//! Portions of the admission/product matrix, boot-register reader trait and
//! boot-ID decoder are in the host-tested `fernt-nvidia` crate (MIT, from
//! nvdriver; see `drivers/nvidia/README.md`). This module uses FerNT's PCI
//! config access to wake and map the 4 KiB BAR0 register window, reads
//! `PMC_BOOT_0`, `PMC_BOOT_1` and `PMC_BOOT_42` and logs the architecture and
//! GSP capability.
//!
//! Official `linux-firmware` blobs named by the architecture manifest are
//! read from the VFS, validated with `fernt-gpu-firmware` and copied into
//! contiguous DMA buffers when present. BAR2/MMU, Falcon/GSP and GPFIFO/CE
//! hardware bring-up is not implemented yet: the engine self-test reports
//! `Unsupported`, the firmware GOP framebuffer stays in use and the CPU path
//! remains active.

use crate::arch::timer;
use crate::drivers::gpu as gpu_support;
use crate::kprintln;
use crate::pci::{self, Bar};
use alloc::format;
use alloc::string::String;
use fernt_gpu_firmware::nvidia as fw_nvidia;
use fernt_gpu_firmware::Error as FirmwareParseError;
use fernt_nvidia::{BootRegisters, IdentifyError, RegisterReader};

/// Read-only view of the mapped BAR0 register window.
struct MmioReader {
    base: u64,
    len: u64,
}

impl RegisterReader for MmioReader {
    type Error = ();

    fn read32(&mut self, offset: u32) -> Result<u32, Self::Error> {
        let end = offset.checked_add(4).ok_or(())? as u64;
        if !offset.is_multiple_of(4) || end > self.len {
            return Err(());
        }
        // SAFETY: `base` maps `len` bytes of uncached BAR0 device memory and
        // the aligned 32-bit read lies inside that window.
        Ok(unsafe { core::ptr::read_volatile((self.base + offset as u64) as *const u32) })
    }
}

/// Probes NVIDIA display functions and logs identification and firmware
/// loading. Returns how many functions passed the nvdriver PCI gate.
pub fn probe(devices: &[pci::Device]) -> u32 {
    let mut found = 0;
    for dev in devices {
        if dev.class != fernt_nvidia::DISPLAY_CLASS {
            continue;
        }
        let subvendor = dev.addr.read16(0x2C);
        let subdevice = dev.addr.read16(0x2E);
        if !fernt_nvidia::pci_admitted(dev.class, dev.subclass as u32, dev.vendor, dev.device, subvendor, subdevice) {
            if dev.vendor == fernt_nvidia::NVIDIA_VENDOR {
                kprintln!(
                    "nvidia: {:04x}:{:04x} at {} subsystem {:04x}:{:04x} not admitted by the 580.178.04 PCI gate",
                    dev.vendor,
                    dev.device,
                    dev.addr,
                    subvendor,
                    subdevice
                );
            }
            continue;
        }
        found += 1;
        match fernt_nvidia::product(dev.device, subvendor, subdevice) {
            Some(product) => kprintln!(
                "nvidia: {:04x}:{:04x} at {} subsystem {:04x}:{:04x}: {} ({:?})",
                dev.vendor,
                dev.device,
                dev.addr,
                subvendor,
                subdevice,
                product.name,
                product.route
            ),
            None => kprintln!(
                "nvidia: {:04x}:{:04x} at {} subsystem {:04x}:{:04x}: unnamed NVIDIA GPU",
                dev.vendor,
                dev.device,
                dev.addr,
                subvendor,
                subdevice
            ),
        }
        probe_registers(dev);
    }
    found
}

fn probe_registers(dev: &pci::Device) {
    if dev.header_type & 0x7F != 0 {
        kprintln!("nvidia: {}: not a PCI endpoint, skipping registers", dev.addr);
        return;
    }
    let original_command = dev.command();
    if let Some(cap) = dev.find_capability(fernt_nvidia::POWER_MGMT_CAPABILITY_ID) {
        let pmcsr = dev.addr.read16(cap + 4);
        if pmcsr & 3 != 0 {
            dev.addr.write16(cap + 4, pmcsr & !3);
            timer::sleep_ms(10);
        }
    }
    dev.addr.write16(0x04, original_command | pci::CMD_MEMORY);
    let (base, size) = match dev.bar(0) {
        Some(Bar::Memory { base, size, .. }) => (base, size),
        _ => {
            dev.addr.write16(0x04, original_command);
            kprintln!("nvidia: {}: BAR0 is not a memory BAR", dev.addr);
            return;
        }
    };
    if base == 0 || size < 0x1000 {
        dev.addr.write16(0x04, original_command);
        kprintln!("nvidia: {}: BAR0 unassigned or smaller than 4 KiB (base {:#x}, size {:#x})", dev.addr, base, size);
        return;
    }
    if let Some(cap) = dev.find_capability(fernt_nvidia::PCI_EXPRESS_CAPABILITY_ID) {
        let link = dev.addr.read16(cap + 0x12);
        let max = dev.addr.read16(cap + 0x0C);
        kprintln!(
            "nvidia: {}: BAR0 {:#x} ({} MiB), PCIe Gen{} x{} (max Gen{} x{})",
            dev.addr,
            base,
            size >> 20,
            link & 0xF,
            (link >> 4) & 0x3F,
            max & 0xF,
            (max >> 4) & 0x3F
        );
    } else {
        kprintln!("nvidia: {}: BAR0 {:#x} ({} MiB)", dev.addr, base, size >> 20);
    }
    let len = size.min(0x1000);
    let virt = match crate::mem::map_mmio(base, len) {
        Ok(v) => v,
        Err(_) => {
            dev.addr.write16(0x04, original_command);
            kprintln!("nvidia: {}: cannot map BAR0", dev.addr);
            return;
        }
    };
    let mut reader = MmioReader { base: virt, len };
    let boot = fernt_nvidia::read_boot_registers(&mut reader);
    dev.addr.write16(0x04, original_command);
    let boot: BootRegisters = match boot {
        Ok(boot) => boot,
        Err(()) => {
            kprintln!("nvidia: {}: cannot read PMC_BOOT registers", dev.addr);
            return;
        }
    };
    kprintln!(
        "nvidia: {}: PMC_BOOT_0={:#010x} PMC_BOOT_1={:#010x} PMC_BOOT_42={:#010x}",
        dev.addr,
        boot.boot0,
        boot.boot1,
        boot.boot42
    );
    match fernt_nvidia::identify(boot) {
        Ok(id) => {
            kprintln!(
                "nvidia: {}: {} (arch {:#05x}.{:#x}, chip {:#05x}), MMU {:?}, GSP {} (default {}); identification only, no GPU init or modesetting",
                dev.addr,
                id.family.name(),
                id.boot_id.boot42_arch(),
                id.boot_id.implementation,
                id.boot_id.chip_id,
                id.family.mmu_format(),
                if id.gsp.supported { "supported" } else { "not supported" },
                if id.gsp.default_enabled { "yes" } else { "no" }
            );
            if let Err(error) = gpu_support::enable_pci_dma(dev) {
                kprintln!("nvidia: {}: {error}", dev.addr);
            }
            load_firmware(dev, &id);
        }
        Err(IdentifyError::FallenOffBus) => {
            kprintln!("nvidia: {}: boot registers look like a fallen-off-bus read; GPU left untouched", dev.addr)
        }
        Err(IdentifyError::UnsupportedChip) => {
            kprintln!("nvidia: {}: boot chip tuple is not in the nvdriver 580 admission table", dev.addr)
        }
        Err(IdentifyError::UnknownArchitecture) => {
            kprintln!("nvidia: {}: PMC_BOOT_42 names an unknown architecture", dev.addr)
        }
    }
}

fn load_firmware(dev: &pci::Device, identification: &fernt_nvidia::Identification) {
    let files = fernt_nvidia::firmware_files(identification);
    if files.is_empty() {
        kprintln!("nvidia: {}: no firmware manifest for this architecture (pre-GSP bring-up not implemented); GOP fallback active", dev.addr);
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
                        kprintln!(
                            "nvidia: firmware {}: {} bytes from {}, {}; DMA phys {:#x}",
                            spec.path,
                            bytes.len(),
                            resolved,
                            detail,
                            phys
                        );
                    }
                    Err(error) => kprintln!("nvidia: firmware {}: {}", spec.path, error.describe()),
                },
                Err(error) => {
                    kprintln!("nvidia: firmware {}: header validation failed: {:?}", spec.path, error)
                }
            },
            Err(gpu_support::FirmwareError::NotFound) => {
                missing += 1;
                if first_missing.is_none() {
                    first_missing = Some(spec.path);
                }
            }
            Err(error) => kprintln!("nvidia: firmware {}: {}", spec.path, error.describe()),
        }
    }
    let mut ready_engine = None;
    let bringup = if loaded > 0 && missing == 0 {
        use fernt_gpu::GpuCopyEngine as _;
        match NvidiaCopyEngine::new(dev) {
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
            if gpu_support::install_engine(gpu_support::NativeRenderEngine::Nvidia(engine)) {
                kprintln!("nvidia: {}: CE0 retained as the active render engine", dev.addr);
            }
        }
    }
    let backend = fernt_gpu::select_render_backend(
        Some(fernt_gpu::RenderVendor::Nvidia),
        loaded > 0,
        if choice.use_gpu { Ok(()) } else { Err(fernt_gpu::CopyError::NotReady) },
    );
    let reason = backend.reason.map(|r| r.as_str()).unwrap_or("ready");
    let first = first_missing.unwrap_or("-");
    kprintln!(
        "nvidia: firmware {}/{} blobs loaded ({} missing, first: {}); render backend: {} ({})",
        loaded,
        files.len(),
        missing,
        first,
        backend.name,
        reason
    );
}

fn describe_firmware(kind: fernt_nvidia::FirmwareKind, bytes: &[u8]) -> Result<String, FirmwareParseError> {
    if bytes.is_empty() {
        return Err(FirmwareParseError::Truncated);
    }
    let starts_elf = bytes.get(..4) == Some(b"\x7fELF".as_slice());
    let starts_nvfw = bytes.get(..4) == Some(&[0xde, 0x10, 0x00, 0x00]);
    if starts_elf {
        if bytes.len() < 64 || bytes.get(4) != Some(&2) || bytes.get(5) != Some(&1) {
            return Err(FirmwareParseError::UnsupportedVersion);
        }
        return Ok(format!("ELF64 container, {} bytes", bytes.len()));
    }
    if starts_nvfw || matches!(kind, fernt_nvidia::FirmwareKind::Gsp | fernt_nvidia::FirmwareKind::AcrUcode) {
        let parsed = fw_nvidia::FwBinHeaderV1::parse(bytes)?;
        return Ok(format!(
            "fw_bin_header_v1 ver {} bin_size {} header {} data {} data_size {}",
            parsed.header.bin_ver,
            parsed.header.bin_size,
            parsed.header_region.len(),
            parsed.header.data_offset,
            parsed.header.data_size
        ));
    }
    Ok(format!("raw firmware image, {} bytes", bytes.len()))
}

/// NVIDIA BAR0 Falcon/GSP copy-engine bring-up implementing `fernt_gpu::GpuCopyEngine`.
pub struct NvidiaCopyEngine {
    bar0: u64,
    _semaphore: gpu_support::DmaBuffer,
    ready: bool,
}

impl NvidiaCopyEngine {
    pub fn new(dev: &pci::Device) -> Result<Self, fernt_gpu::CopyError> {
        let Some(Bar::Memory { base, size, .. }) = dev.bar(0) else {
            return Err(fernt_gpu::CopyError::Unsupported);
        };
        if base == 0 || size < 0x1000 {
            return Err(fernt_gpu::CopyError::Unsupported);
        }
        let bar0 = crate::mem::map_mmio(base, size.min(0x20_0000)).map_err(|_| fernt_gpu::CopyError::Hardware)?;
        let semaphore = gpu_support::DmaBuffer::zeroed(4096).map_err(|_| fernt_gpu::CopyError::NotReady)?;
        Ok(Self { bar0, _semaphore: semaphore, ready: false })
    }
}

impl fernt_gpu::GpuCopyEngine for NvidiaCopyEngine {
    fn name(&self) -> &'static str {
        "nvidia-ce0"
    }

    fn is_ready(&self) -> bool {
        self.ready
    }

    fn self_test(&mut self) -> Result<(), fernt_gpu::CopyError> {
        // Read-only liveness check on the mapped BAR0 window. BAR2/MMU setup,
        // Falcon IMEM/DMEM loading, GSP-RM boot, GPFIFO channel creation and
        // CE0 submission are not implemented, so the engine must never report
        // ready or accept a blit.
        self.ready = false;
        // SAFETY: BAR0 is mapped for at least 4 KiB and PMC_BOOT_0 is at 0.
        let boot0 = unsafe { core::ptr::read_volatile(self.bar0 as *const u32) };
        if boot0 == 0 || boot0 == 0xFFFF_FFFF {
            return Err(fernt_gpu::CopyError::Hardware);
        }
        Err(fernt_gpu::CopyError::Unsupported)
    }

    fn copy_buffer_to_fb(&mut self, request: &fernt_gpu::CopyRequest) -> Result<(), fernt_gpu::CopyError> {
        request.validate()?;
        // No CE0 packet/FIFO path exists yet; report the honest bring-up
        // status instead of claiming readiness or silently accepting a copy.
        Err(fernt_gpu::CopyError::Unsupported)
    }
}

/// Native NVIDIA NVDisplay scanout surface controller (BAR0 PDISPLAY).
#[allow(dead_code)]
pub struct NvidiaDisplay {
    bar0: u64,
}

#[allow(dead_code)]
impl NvidiaDisplay {
    pub fn new(dev: &pci::Device) -> Result<Self, &'static str> {
        let Some(Bar::Memory { base, size, .. }) = dev.bar(0) else {
            return Err("missing BAR0");
        };
        if size < 0x62_0000 {
            return Err("BAR0 smaller than PDISPLAY window");
        }
        let bar0 = crate::mem::map_mmio(base, 0x62_0000).map_err(|_| "BAR0 map failed")?;
        Ok(Self { bar0 })
    }

    pub fn set_scanout_surface(
        &self,
        phys: u64,
        width: u32,
        height: u32,
        pitch_bytes: u32,
    ) -> Result<(), &'static str> {
        if phys == 0 || width == 0 || height == 0 || pitch_bytes == 0 || width > 0xFFFF + 1 || height > 0xFFFF + 1 {
            return Err("invalid scanout parameters");
        }
        let row_bytes = width.checked_mul(4).ok_or("scanout width overflow")?;
        if pitch_bytes < row_bytes {
            return Err("scanout pitch smaller than row");
        }
        let span = u64::from(pitch_bytes).checked_mul(u64::from(height)).ok_or("scanout span overflow")?;
        phys.checked_add(span).ok_or("scanout address overflow")?;
        // SAFETY: BAR0 is mapped for at least 4 KiB and PMC_BOOT_0 is at 0.
        let boot0 = unsafe { core::ptr::read_volatile(self.bar0 as *const u32) };
        if boot0 == 0 || boot0 == 0xFFFF_FFFF {
            return Err("GPU fallen off bus");
        }
        // PDISPLAY register offsets and the modeset sequence have not been
        // validated on hardware; do not write guessed MMIO registers.
        Err("NVDisplay scanout programming is not hardware-validated")
    }
}
