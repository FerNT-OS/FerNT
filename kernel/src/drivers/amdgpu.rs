//! AMD GPU and display hardware discovery.
//!
//! The host-tested `osyx-amdgpu` crate carries the device IDs, product and
//! family names, BAR constants, register map and SDMA packet builders ported
//! from TrustOS (Apache-2.0). This module supplies PCI config access, VBIOS
//! discovery in ACPI VFCT or the PCI ROM and logs the result.
//!
//! Native DCN modesetting needs the VBIOS IP discovery table (or the per-ASIC
//! register bases it replaces), the display microcontroller firmware and the
//! DCN state tables. None of that is implemented: this module only identifies
//! an AMD display function and reports its capabilities. The firmware
//! framebuffer (GOP) stays in use and display registers are not programmed.
//!
//! The VBIOS window is enabled only for the read and restored afterwards.
//! PCI configuration registers are written temporarily.

use crate::pci::{self, Bar, CMD_MEMORY};
use alloc::vec;
use alloc::vec::Vec;
use osyx_amdgpu as gpu;
use osyx_display::amd::{self, DcnVersion};

/// PCI configuration offset of the expansion ROM base address register.
const ROM_BAR: u8 = 0x30;
/// Address bits of the ROM BAR; bits 10:1 are reserved.
const ROM_MASK: u32 = 0xFFFF_F800;
/// Read the first 64 KiB, covering the u16 ATOM ROM header pointer.
const ROM_SCAN: u64 = 64 * 1024;

/// Logs every AMD display function, its identity, PCIe link, BARs and VBIOS.
/// Returns how many were found.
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
