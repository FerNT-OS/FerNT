//! NVIDIA GPU identification via nvdriver's hardware tables and boot registers.
//!
//! Portions of the admission/product matrix, boot-register reader trait and
//! boot-ID decoder are in the host-tested `osyx-nvidia` crate (MIT, from
//! nvdriver; see `drivers/nvidia/README.md`). This module uses OSyx's PCI
//! config access to wake and map the 4 KiB BAR0 register window, reads
//! `PMC_BOOT_0`, `PMC_BOOT_1` and `PMC_BOOT_42` and logs the architecture and
//! GSP capability.
//!
//! Identification only: no GPU engines are initialized, no firmware is loaded
//! and no display output is changed. The firmware GOP framebuffer stays in
//! use. BAR mapping and the D0 transition are the only side effects; the PCI
//! command register is restored afterwards.

use crate::arch::timer;
use crate::kprintln;
use crate::pci::{self, Bar};
use osyx_nvidia::{BootRegisters, IdentifyError, RegisterReader};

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

/// Probes NVIDIA display functions and logs identification. Returns how many
/// functions passed the nvdriver PCI admission gate.
pub fn probe(devices: &[pci::Device]) -> u32 {
    let mut found = 0;
    for dev in devices {
        if dev.class != osyx_nvidia::DISPLAY_CLASS {
            continue;
        }
        let subvendor = dev.addr.read16(0x2C);
        let subdevice = dev.addr.read16(0x2E);
        if !osyx_nvidia::pci_admitted(dev.class, dev.subclass as u32, dev.vendor, dev.device, subvendor, subdevice) {
            if dev.vendor == osyx_nvidia::NVIDIA_VENDOR {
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
        match osyx_nvidia::product(dev.device, subvendor, subdevice) {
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
    if let Some(cap) = dev.find_capability(osyx_nvidia::POWER_MGMT_CAPABILITY_ID) {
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
    if let Some(cap) = dev.find_capability(osyx_nvidia::PCI_EXPRESS_CAPABILITY_ID) {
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
    let boot = osyx_nvidia::read_boot_registers(&mut reader);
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
    match osyx_nvidia::identify(boot) {
        Ok(id) => kprintln!(
            "nvidia: {}: {} (arch {:#05x}.{:#x}, chip {:#05x}), MMU {:?}, GSP {} (default {}); identification only, no GPU init or modesetting",
            dev.addr,
            id.family.name(),
            id.boot_id.boot42_arch(),
            id.boot_id.implementation,
            id.boot_id.chip_id,
            id.family.mmu_format(),
            if id.gsp.supported { "supported" } else { "not supported" },
            if id.gsp.default_enabled { "yes" } else { "no" }
        ),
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
