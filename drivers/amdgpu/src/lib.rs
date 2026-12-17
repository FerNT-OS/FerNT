// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! AMD GPU identification and PCI discovery data.
//!
//! Ported from TrustOS's AMD bring-up driver (`kernel/src/drivers/amdgpu/`,
//! Apache-2.0) and adapted to FerNT. See `README.md` and `FERNT-CHANGES.md`.
//! This crate is the hardware-independent part: PCI IDs, product and family
//! names, BAR/capability constants, the Navi 10 register map and SDMA packet
//! layouts. `kernel/src/drivers/amdgpu.rs` supplies PCI configuration access,
//! VBIOS discovery and MMIO mapping.
//!
//! It issues no MMIO writes and does not initialize an engine. The ported
//! register map and SDMA packets are preparation for later hardware-tested
//! bring-up; the current kernel driver only identifies the device.

#![no_std]
// Register constants kept their upstream names when ported from TrustOS.
#![allow(non_upper_case_globals)]

pub mod dcn;
pub mod regs;
pub mod sdma;

/// PCI vendor ID of Advanced Micro Devices.
pub const AMD_VENDOR: u16 = 0x1002;

/// PCI base class of a display controller.
pub const DISPLAY_CLASS: u8 = 0x03;

/// Known Navi 10 / Navi 14 (RDNA 1) device IDs.
pub const NAVI10_DEVICE_IDS: &[u16] = &[
    0x7310, // Navi 10 (unused/engineering)
    0x7312, // Navi 10 (Pro W5700X)
    0x7318, // Navi 10 (unused)
    0x7319, // Navi 10 (unused)
    0x731A, // Navi 10 (unused)
    0x731B, // Navi 10 (unused)
    0x731E, // Navi 10 (unused)
    0x731F, // Navi 10 — RX 5600 XT / RX 5700 / RX 5700 XT
    0x7340, // Navi 14 — RX 5500 XT
    0x7341, // Navi 14 (Pro W5500)
    0x7347, // Navi 14 (Pro W5500M)
    0x734F, // Navi 14 (unused)
];

/// Known Polaris 10/11 (GCN 4) device IDs — RX 470/480/570/580.
pub const POLARIS_DEVICE_IDS: &[u16] = &[
    0x67DF, // Polaris 10 — RX 470/480/570/580
    0x67C4, // Polaris 10 (Pro WX 7100)
    0x67C7, // Polaris 10 (Pro WX 5100)
    0x67E0, // Polaris 10 (unused)
    0x67E3, // Polaris 10 (unused)
    0x67E8, // Polaris 10 (unused)
    0x67EB, // Polaris 10 (unused)
    0x67EF, // Polaris 10 — RX 460/560
    0x67FF, // Polaris 11 — RX 550/560
    0x6FDF, // Polaris 20 — RX 580 2048SP
];

/// PCI BAR indices of the AMD GPU register layout.
pub mod bar {
    /// BAR0: VRAM aperture (64-bit prefetchable).
    pub const VRAM_APERTURE: u8 = 0;
    /// BAR2: doorbell aperture.
    pub const DOORBELL: u8 = 2;
    /// BAR5: MMIO registers (Navi 10 and GCN >= Bonaire).
    pub const MMIO_REGISTERS: u8 = 5;
}

/// PCI capabilities used during probe.
pub mod pcie {
    /// PCI Power Management capability ID.
    pub const POWER_MGMT_CAPABILITY_ID: u8 = 0x01;
    /// MSI capability ID.
    pub const MSI_CAPABILITY_ID: u8 = 0x05;
    /// PCI Express capability ID.
    pub const PCI_EXPRESS_CAPABILITY_ID: u8 = 0x10;
    /// MSI-X capability ID.
    pub const MSIX_CAPABILITY_ID: u8 = 0x11;

    /// Negotiated PCIe link from the Link Status register.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct LinkStatus {
        /// Encoded link speed (1 = 2.5 GT/s, 2 = 5 GT/s, 3 = 8 GT/s, ...).
        pub speed: u8,
        /// Negotiated lane width.
        pub width: u8,
    }

    /// Decodes Link Status / Link Capabilities bits 9:0.
    pub fn decode_link_status(register: u16) -> LinkStatus {
        LinkStatus { speed: (register & 0xF) as u8, width: ((register >> 4) & 0x3F) as u8 }
    }

    /// Human-readable data rate for an encoded PCIe link speed.
    pub fn speed_name(speed: u8) -> &'static str {
        match speed {
            1 => "2.5 GT/s (Gen1)",
            2 => "5.0 GT/s (Gen2)",
            3 => "8.0 GT/s (Gen3)",
            4 => "16.0 GT/s (Gen4)",
            5 => "32.0 GT/s (Gen5)",
            6 => "64.0 GT/s (Gen6)",
            _ => "unknown",
        }
    }
}

/// GPU generation determines the register layout and init sequence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GpuGen {
    /// Polaris / GCN 4 (RX 470/480/570/580) — SDMA v3.0, direct MMIO firmware load.
    Polaris,
    /// Navi 10 / Navi 14 (RDNA 1) — SDMA v5.0, PSP firmware load.
    Navi10,
    /// Unknown AMD GPU.
    Unknown,
}

/// RDNA/GCN family selected from the PCI device ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    Polaris,
    Navi14,
    Navi10,
    Unknown,
}

impl Family {
    pub fn name(self) -> &'static str {
        match self {
            Family::Polaris => "Polaris 10 (GCN 4)",
            Family::Navi14 => "Navi 14 (RDNA 1)",
            Family::Navi10 => "Navi 10 (RDNA 1)",
            Family::Unknown => "Unknown",
        }
    }
}

/// Determines the GPU generation from a PCI device ID.
pub fn generation(device_id: u16) -> GpuGen {
    if NAVI10_DEVICE_IDS.contains(&device_id) {
        GpuGen::Navi10
    } else if POLARIS_DEVICE_IDS.contains(&device_id) {
        GpuGen::Polaris
    } else {
        GpuGen::Unknown
    }
}

/// Determines the family from a PCI device ID.
pub fn family(device_id: u16) -> Family {
    match device_id {
        0x7340 | 0x7341 | 0x7347 | 0x734F => Family::Navi14,
        id if NAVI10_DEVICE_IDS.contains(&id) => Family::Navi10,
        id if POLARIS_DEVICE_IDS.contains(&id) => Family::Polaris,
        _ => Family::Unknown,
    }
}

/// True for an AMD PCI function that drives a display.
pub fn is_amd_display(vendor: u16, class: u8) -> bool {
    vendor == AMD_VENDOR && class == DISPLAY_CLASS
}

/// Human-readable product name for a known device ID and revision.
pub fn device_name(device_id: u16, revision: u8) -> &'static str {
    match device_id {
        0x731F => match revision {
            0xC1 => "AMD Radeon RX 5700 XT",
            0xC0 | 0xC4 => "AMD Radeon RX 5700",
            0xC2 | 0xC3 => "AMD Radeon RX 5600 XT",
            _ => "AMD Radeon Navi 10",
        },
        0x7340 => "AMD Radeon RX 5500 XT",
        0x7341 => "AMD Radeon Pro W5500",
        0x7312 => "AMD Radeon Pro W5700X",
        0x67DF => match revision {
            0xE7 => "AMD Radeon RX 580X",
            0xC7 | 0xCF => "AMD Radeon RX 580",
            0xC4 | 0xC5 => "AMD Radeon RX 570",
            0xEF => "AMD Radeon RX 480",
            0xE1 | 0xE3 => "AMD Radeon RX 470",
            _ => "AMD Radeon Polaris 10",
        },
        0x67EF => "AMD Radeon RX 560",
        0x67FF => "AMD Radeon RX 550",
        0x6FDF => "AMD Radeon RX 580 2048SP",
        0x67C4 => "AMD Radeon Pro WX 7100",
        _ => match generation(device_id) {
            GpuGen::Polaris => "AMD Radeon (Polaris)",
            GpuGen::Navi10 => "AMD Radeon (Navi)",
            GpuGen::Unknown => "AMD Radeon (Unknown)",
        },
    }
}

/// VRAM size fallback for common board SKUs, in bytes. This is a table
/// fallback, not a hardware probe; the same device ID can ship with several
/// memory sizes.
pub fn vram_fallback(device_id: u16) -> Option<u64> {
    const GIB: u64 = 1 << 30;
    match device_id {
        0x731F | 0x731E | 0x7340 | 0x67DF | 0x6FDF => Some(8 * GIB),
        0x7341 | 0x67EF => Some(4 * GIB),
        0x67FF => Some(2 * GIB),
        _ => None,
    }
}

/// Compute-unit fallback for common board SKUs.
pub fn compute_units_fallback(device_id: u16, revision: u8) -> Option<u32> {
    match (device_id, revision) {
        (0x731F, 0xC1) => Some(40),
        (0x731F, 0xC0 | 0xC4) => Some(36),
        (0x731F, 0xC2 | 0xC3) => Some(36),
        (0x731E, _) => Some(36),
        (0x7340, _) => Some(22),
        (0x7341, _) => Some(22),
        (0x67DF, _) => Some(36),
        (0x67EF, _) => Some(16),
        (0x67FF, _) => Some(8),
        (0x6FDF, _) => Some(32),
        _ => None,
    }
}

/// Memory type assumed for a known PCI device ID when no register probe is
/// available.
pub fn vram_type_fallback(device_id: u16) -> Option<&'static str> {
    match family(device_id) {
        Family::Polaris => Some("GDDR5"),
        Family::Navi10 | Family::Navi14 => Some("GDDR6"),
        Family::Unknown => None,
    }
}

/// Which parser validates an AMD firmware image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirmwareKind {
    Psp,
    Sdma,
    Rlc,
    Gfx,
    Smc,
    Mc,
    Ta,
    Common,
}

/// A firmware path relative to a VFS firmware root and its header family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FirmwareSpec {
    pub path: &'static str,
    pub kind: FirmwareKind,
}

const NAVI10_FIRMWARE: &[FirmwareSpec] = &[
    FirmwareSpec { path: "amdgpu/navi10_sos.bin", kind: FirmwareKind::Psp },
    FirmwareSpec { path: "amdgpu/navi10_asd.bin", kind: FirmwareKind::Common },
    FirmwareSpec { path: "amdgpu/navi10_ta.bin", kind: FirmwareKind::Ta },
    FirmwareSpec { path: "amdgpu/navi10_sdma.bin", kind: FirmwareKind::Sdma },
    FirmwareSpec { path: "amdgpu/navi10_sdma1.bin", kind: FirmwareKind::Sdma },
    FirmwareSpec { path: "amdgpu/navi10_rlc.bin", kind: FirmwareKind::Rlc },
    FirmwareSpec { path: "amdgpu/navi10_pfp.bin", kind: FirmwareKind::Gfx },
    FirmwareSpec { path: "amdgpu/navi10_me.bin", kind: FirmwareKind::Gfx },
    FirmwareSpec { path: "amdgpu/navi10_ce.bin", kind: FirmwareKind::Gfx },
    FirmwareSpec { path: "amdgpu/navi10_mec.bin", kind: FirmwareKind::Gfx },
    FirmwareSpec { path: "amdgpu/navi10_mec2.bin", kind: FirmwareKind::Gfx },
    FirmwareSpec { path: "amdgpu/navi10_vcn.bin", kind: FirmwareKind::Common },
];

const NAVI14_FIRMWARE: &[FirmwareSpec] = &[
    FirmwareSpec { path: "amdgpu/navi14_sos.bin", kind: FirmwareKind::Psp },
    FirmwareSpec { path: "amdgpu/navi14_asd.bin", kind: FirmwareKind::Common },
    FirmwareSpec { path: "amdgpu/navi14_ta.bin", kind: FirmwareKind::Ta },
    FirmwareSpec { path: "amdgpu/navi14_sdma.bin", kind: FirmwareKind::Sdma },
    FirmwareSpec { path: "amdgpu/navi14_sdma1.bin", kind: FirmwareKind::Sdma },
    FirmwareSpec { path: "amdgpu/navi14_rlc.bin", kind: FirmwareKind::Rlc },
    FirmwareSpec { path: "amdgpu/navi14_pfp.bin", kind: FirmwareKind::Gfx },
    FirmwareSpec { path: "amdgpu/navi14_me.bin", kind: FirmwareKind::Gfx },
    FirmwareSpec { path: "amdgpu/navi14_ce.bin", kind: FirmwareKind::Gfx },
    FirmwareSpec { path: "amdgpu/navi14_mec.bin", kind: FirmwareKind::Gfx },
    FirmwareSpec { path: "amdgpu/navi14_mec2.bin", kind: FirmwareKind::Gfx },
    FirmwareSpec { path: "amdgpu/navi14_vcn.bin", kind: FirmwareKind::Common },
];

const POLARIS10_FIRMWARE: &[FirmwareSpec] = &[
    FirmwareSpec { path: "amdgpu/polaris10_smc.bin", kind: FirmwareKind::Smc },
    FirmwareSpec { path: "amdgpu/polaris10_k_smc.bin", kind: FirmwareKind::Smc },
    FirmwareSpec { path: "amdgpu/polaris10_mc.bin", kind: FirmwareKind::Mc },
    FirmwareSpec { path: "amdgpu/polaris10_sdma.bin", kind: FirmwareKind::Sdma },
    FirmwareSpec { path: "amdgpu/polaris10_sdma1.bin", kind: FirmwareKind::Sdma },
    FirmwareSpec { path: "amdgpu/polaris10_rlc.bin", kind: FirmwareKind::Rlc },
    FirmwareSpec { path: "amdgpu/polaris10_pfp.bin", kind: FirmwareKind::Gfx },
    FirmwareSpec { path: "amdgpu/polaris10_me.bin", kind: FirmwareKind::Gfx },
    FirmwareSpec { path: "amdgpu/polaris10_ce.bin", kind: FirmwareKind::Gfx },
    FirmwareSpec { path: "amdgpu/polaris10_mec.bin", kind: FirmwareKind::Gfx },
    FirmwareSpec { path: "amdgpu/polaris10_mec2.bin", kind: FirmwareKind::Gfx },
];

const POLARIS11_FIRMWARE: &[FirmwareSpec] = &[
    FirmwareSpec { path: "amdgpu/polaris11_smc.bin", kind: FirmwareKind::Smc },
    FirmwareSpec { path: "amdgpu/polaris11_k_smc.bin", kind: FirmwareKind::Smc },
    FirmwareSpec { path: "amdgpu/polaris11_mc.bin", kind: FirmwareKind::Mc },
    FirmwareSpec { path: "amdgpu/polaris11_sdma.bin", kind: FirmwareKind::Sdma },
    FirmwareSpec { path: "amdgpu/polaris11_sdma1.bin", kind: FirmwareKind::Sdma },
    FirmwareSpec { path: "amdgpu/polaris11_rlc.bin", kind: FirmwareKind::Rlc },
    FirmwareSpec { path: "amdgpu/polaris11_pfp.bin", kind: FirmwareKind::Gfx },
    FirmwareSpec { path: "amdgpu/polaris11_me.bin", kind: FirmwareKind::Gfx },
    FirmwareSpec { path: "amdgpu/polaris11_ce.bin", kind: FirmwareKind::Gfx },
    FirmwareSpec { path: "amdgpu/polaris11_mec.bin", kind: FirmwareKind::Gfx },
    FirmwareSpec { path: "amdgpu/polaris11_mec2.bin", kind: FirmwareKind::Gfx },
];

/// All supported firmware manifests, sharing the probe's authoritative slices.
/// Installers can enumerate every family without manufacturing PCI device IDs.
pub fn firmware_catalog() -> &'static [&'static [FirmwareSpec]] {
    &[NAVI10_FIRMWARE, NAVI14_FIRMWARE, POLARIS10_FIRMWARE, POLARIS11_FIRMWARE]
}

/// Firmware manifest for a recognized AMD GPU, or an empty slice for an
/// unknown device ID.
pub fn firmware_files(device_id: u16) -> &'static [FirmwareSpec] {
    match device_id {
        0x67EF | 0x67FF => POLARIS11_FIRMWARE,
        _ => match family(device_id) {
            Family::Navi10 => NAVI10_FIRMWARE,
            Family::Navi14 => NAVI14_FIRMWARE,
            Family::Polaris => POLARIS10_FIRMWARE,
            Family::Unknown => &[],
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_and_family_tables() {
        assert_eq!(generation(0x731F), GpuGen::Navi10);
        assert_eq!(generation(0x67DF), GpuGen::Polaris);
        assert_eq!(generation(0x1234), GpuGen::Unknown);
        assert_eq!(family(0x731F), Family::Navi10);
        assert_eq!(family(0x7340), Family::Navi14);
        assert_eq!(family(0x67DF), Family::Polaris);
        assert_eq!(family(0x1234), Family::Unknown);
        assert_eq!(Family::Navi10.name(), "Navi 10 (RDNA 1)");
        assert_eq!(Family::Navi14.name(), "Navi 14 (RDNA 1)");
        assert_eq!(Family::Polaris.name(), "Polaris 10 (GCN 4)");
        assert_eq!(Family::Unknown.name(), "Unknown");
    }

    #[test]
    fn product_names() {
        assert_eq!(device_name(0x731F, 0xC1), "AMD Radeon RX 5700 XT");
        assert_eq!(device_name(0x731F, 0xC0), "AMD Radeon RX 5700");
        assert_eq!(device_name(0x731F, 0xC4), "AMD Radeon RX 5700");
        assert_eq!(device_name(0x731F, 0xC2), "AMD Radeon RX 5600 XT");
        assert_eq!(device_name(0x731F, 0x00), "AMD Radeon Navi 10");
        assert_eq!(device_name(0x7340, 0), "AMD Radeon RX 5500 XT");
        assert_eq!(device_name(0x7341, 0), "AMD Radeon Pro W5500");
        assert_eq!(device_name(0x7312, 0), "AMD Radeon Pro W5700X");
        assert_eq!(device_name(0x67DF, 0xC7), "AMD Radeon RX 580");
        assert_eq!(device_name(0x67DF, 0xE7), "AMD Radeon RX 580X");
        assert_eq!(device_name(0x67DF, 0xCF), "AMD Radeon RX 580");
        assert_eq!(device_name(0x67DF, 0xC4), "AMD Radeon RX 570");
        assert_eq!(device_name(0x67DF, 0xC5), "AMD Radeon RX 570");
        assert_eq!(device_name(0x67DF, 0xEF), "AMD Radeon RX 480");
        assert_eq!(device_name(0x67DF, 0xE1), "AMD Radeon RX 470");
        assert_eq!(device_name(0x67DF, 0xE3), "AMD Radeon RX 470");
        assert_eq!(device_name(0x67DF, 0), "AMD Radeon Polaris 10");
        assert_eq!(device_name(0x67EF, 0), "AMD Radeon RX 560");
        assert_eq!(device_name(0x67FF, 0), "AMD Radeon RX 550");
        assert_eq!(device_name(0x6FDF, 0), "AMD Radeon RX 580 2048SP");
        assert_eq!(device_name(0x67C4, 0), "AMD Radeon Pro WX 7100");
        assert_eq!(device_name(0x7310, 0), "AMD Radeon (Navi)");
        assert_eq!(device_name(0x67E0, 0), "AMD Radeon (Polaris)");
        assert_eq!(device_name(0x1234, 0), "AMD Radeon (Unknown)");
    }

    #[test]
    fn fallback_tables() {
        assert_eq!(vram_fallback(0x731F), Some(8 << 30));
        assert_eq!(vram_fallback(0x7341), Some(4 << 30));
        assert_eq!(vram_fallback(0x67FF), Some(2 << 30));
        assert_eq!(vram_fallback(0x1234), None);
        assert_eq!(compute_units_fallback(0x731F, 0xC1), Some(40));
        assert_eq!(compute_units_fallback(0x731F, 0xC2), Some(36));
        assert_eq!(compute_units_fallback(0x7340, 0), Some(22));
        assert_eq!(compute_units_fallback(0x1234, 0), None);
        assert_eq!(vram_type_fallback(0x67DF), Some("GDDR5"));
        assert_eq!(vram_type_fallback(0x731F), Some("GDDR6"));
        assert_eq!(vram_type_fallback(0x1234), None);
    }

    #[test]
    fn pcie_link_decoding() {
        let link = pcie::decode_link_status(0x21);
        assert_eq!(link, pcie::LinkStatus { speed: 1, width: 2 });
        let link = pcie::decode_link_status((16 << 4) | 4);
        assert_eq!(link, pcie::LinkStatus { speed: 4, width: 16 });
        assert_eq!(pcie::speed_name(4), "16.0 GT/s (Gen4)");
        assert_eq!(pcie::speed_name(5), "32.0 GT/s (Gen5)");
        assert_eq!(pcie::speed_name(0), "unknown");
    }

    #[test]
    fn register_map_spot_checks() {
        assert_eq!(regs::PCIE_INDEX2, 0x38);
        assert_eq!(regs::PCIE_DATA2, 0x3C);
        assert_eq!(regs::SCRATCH_REG0, 0x1774);
        assert_eq!(regs::GC_VERSION, 0x8004);
        assert_eq!(regs::GRBM_STATUS, 0x8010);
        assert_eq!(regs::SDMA0_BASE, 0x4980);
        assert_eq!(regs::SDMA1_BASE, 0x6180);
        assert_eq!(regs::dcn::DCN_VERSION, 0x0001_2000);
    }
    #[test]
    fn firmware_manifests_are_well_formed() {
        for id in [0x731F, 0x7340, 0x67DF, 0x67EF] {
            let files = firmware_files(id);
            assert!(!files.is_empty());
            for file in files {
                assert!(file.path.starts_with("amdgpu/"));
                assert!(file.path.ends_with(".bin"));
            }
        }
        assert!(firmware_files(0x1234).is_empty());
        assert_eq!(firmware_files(0x731F)[0].kind, FirmwareKind::Psp);
        assert_eq!(firmware_files(0x731F)[3].kind, FirmwareKind::Sdma);
        let polaris10 = firmware_files(0x67DF);
        assert!(polaris10.iter().any(|f| f.path.ends_with("polaris10_smc.bin") && f.kind == FirmwareKind::Smc));
        assert!(polaris10.iter().any(|f| f.path.ends_with("polaris10_mc.bin") && f.kind == FirmwareKind::Mc));
        let polaris11 = firmware_files(0x67EF);
        assert!(polaris11.iter().any(|f| f.path.ends_with("polaris11_smc.bin")));
        assert!(polaris11.iter().any(|f| f.path.ends_with("polaris11_mec.bin")));
        assert!(firmware_files(0x731F).iter().any(|f| f.path.ends_with("navi10_asd.bin")));
    }
}
