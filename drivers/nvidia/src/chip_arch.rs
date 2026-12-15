// Ported from nvdriver `src/nvidia/src/gpu/chip_arch.rs` (MIT,
// https://github.com/nvdriver/nvdriver, commit ac1dd0bb; Copyright (c) 2026
// QuixiAI / Eric Hartford). See README.md and FERNT-CHANGES.md. Changes for
// FERNT: standalone `BootId`, `ArchFamily` and `MmuFormat` subset with tests.

//! NVIDIA `PMC_BOOT_0` / `PMC_BOOT_42` decoding and architecture families.
//!
//! Bit-exact decoding follows nvdriver's `BootId` model for NVIDIA
//! 580.178.04. The fields are pure register decoding; they do not establish
//! engine readiness or load firmware.

/// Decoded `PMC_BOOT_0` + `PMC_BOOT_42` fields matching `_nv030823rm`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootId {
    /// `GPU+0xd00` / `GPU+0xd28`: `(boot42 >> 20) & 0x3f0` (e.g. `0x140` for GV100).
    pub architecture: u32,
    /// `GPU+0xd04` / `GPU+0xd24`: `(boot42 >> 20) & 0xf` (e.g. `0x0` for GV100).
    pub implementation: u32,
    /// `GPU+0xd0c`: `(boot42 >> 20) & 0x3ff`.
    pub chip_id: u32,
    /// `GPU+0xd2c`: `(boot42 >> 16) & 0xf` (major revision).
    pub major_rev: u32,
    /// `GPU+0xd30`: `(boot42 >> 12) & 0xf` (minor revision).
    pub minor_rev: u32,
    /// `GPU+0xd34`: `(boot42 >> 8) & 0xf` (minor extended revision).
    pub minor_ext_rev: u32,
    /// `GPU+0xd14`: legacy `PMC_BOOT_0` architecture.
    pub boot0_arch: u32,
    /// `GPU+0xd10`: legacy `PMC_BOOT_0` implementation.
    pub boot0_impl: u32,
    /// `GPU+0xd18`: legacy `PMC_BOOT_0` major revision.
    pub boot0_major: u32,
    /// `GPU+0xd1c`: legacy `PMC_BOOT_0` minor revision.
    pub boot0_minor: u32,
}

impl BootId {
    /// Decode `(PMC_BOOT_0, PMC_BOOT_42)` like `_nv030823rm`.
    pub const fn decode(boot0: u32, boot42: u32) -> Self {
        let arch_impl_42 = boot42 >> 20;
        Self {
            architecture: arch_impl_42 & 0x3f0,
            implementation: arch_impl_42 & 0xf,
            chip_id: arch_impl_42 & 0x3ff,
            major_rev: (boot42 >> 16) & 0xf,
            minor_rev: (boot42 >> 12) & 0xf,
            minor_ext_rev: (boot42 >> 8) & 0xf,
            boot0_arch: (((boot0 >> 3) & 0x20) | ((boot0 >> 24) & 0x1f)) << 4,
            boot0_impl: (boot0 >> 20) & 0xf,
            boot0_major: (boot0 >> 4) & 0xf,
            boot0_minor: boot0 & 0xf,
        }
    }

    /// Alias of [`Self::decode`] naming the register inputs explicitly.
    pub const fn from_pmc_boot(pmc_boot_0: u32, pmc_boot_42: u32) -> Self {
        Self::decode(pmc_boot_0, pmc_boot_42)
    }

    /// 6-bit `PMC_BOOT_42` architecture number (`(boot42 >> 24) & 0x3f`).
    pub const fn boot42_arch(&self) -> u32 {
        self.architecture >> 4
    }

    /// Resolves the [`ArchFamily`] from this decoded `BootId`.
    pub const fn arch_family(&self) -> Option<ArchFamily> {
        ArchFamily::from_boot42_arch(self.boot42_arch())
    }
}

/// NVIDIA GPU architecture families.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchFamily {
    Kepler,
    Maxwell1,
    Maxwell2,
    Pascal,
    Volta,
    Turing,
    Ampere,
    Hopper,
    Ada,
    Blackwell1,
    Blackwell2,
    Rubin,
}

impl ArchFamily {
    /// Maps the 6-bit `PMC_BOOT_42` architecture field to its family.
    pub const fn from_boot42_arch(arch: u32) -> Option<Self> {
        match arch {
            0x0e..=0x10 => Some(Self::Kepler),
            0x11 => Some(Self::Maxwell1),
            0x12 => Some(Self::Maxwell2),
            0x13 => Some(Self::Pascal),
            0x14 | 0x15 => Some(Self::Volta),
            0x16 => Some(Self::Turing),
            0x17 => Some(Self::Ampere),
            0x18 => Some(Self::Hopper),
            0x19 => Some(Self::Ada),
            0x1a => Some(Self::Blackwell1),
            0x1b => Some(Self::Blackwell2),
            0x1c => Some(Self::Rubin),
            _ => None,
        }
    }

    /// Maps the 9-bit legacy `PMC_BOOT_0` architecture field to its family.
    pub const fn from_boot0_arch(arch: u32) -> Option<Self> {
        match arch {
            0x0e0..=0x10f => Some(Self::Kepler),
            0x110..=0x11f => Some(Self::Maxwell1),
            0x120..=0x12f => Some(Self::Maxwell2),
            0x130..=0x13f => Some(Self::Pascal),
            0x140..=0x15f => Some(Self::Volta),
            0x160..=0x16f => Some(Self::Turing),
            0x170..=0x17f => Some(Self::Ampere),
            0x180..=0x18f => Some(Self::Hopper),
            0x190..=0x19f => Some(Self::Ada),
            0x1a0..=0x1af => Some(Self::Blackwell1),
            0x1b0..=0x1bf => Some(Self::Blackwell2),
            0x1c0..=0x1cf => Some(Self::Rubin),
            _ => None,
        }
    }

    /// Human-readable family name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Kepler => "Kepler",
            Self::Maxwell1 => "Maxwell 1",
            Self::Maxwell2 => "Maxwell 2",
            Self::Pascal => "Pascal",
            Self::Volta => "Volta",
            Self::Turing => "Turing",
            Self::Ampere => "Ampere",
            Self::Hopper => "Hopper",
            Self::Ada => "Ada Lovelace",
            Self::Blackwell1 => "Blackwell 1",
            Self::Blackwell2 => "Blackwell 2",
            Self::Rubin => "Rubin",
        }
    }

    /// GMMU page-table format version for this architecture family.
    pub const fn mmu_format(self) -> MmuFormat {
        match self {
            Self::Kepler | Self::Maxwell1 | Self::Maxwell2 => MmuFormat::Ver1,
            Self::Pascal | Self::Volta | Self::Turing | Self::Ampere | Self::Ada => MmuFormat::Ver2,
            Self::Hopper | Self::Blackwell1 | Self::Blackwell2 | Self::Rubin => MmuFormat::Ver3,
        }
    }

    /// True for pre-GSP architectures (Kepler, Maxwell, Pascal, Volta).
    pub const fn is_pre_gsp(self) -> bool {
        matches!(self, Self::Kepler | Self::Maxwell1 | Self::Maxwell2 | Self::Pascal | Self::Volta)
    }

    /// True for GSP-RM architectures (Turing and newer).
    pub const fn uses_gsp_rm(self) -> bool {
        !self.is_pre_gsp()
    }
}

/// GPU MMU page-table format version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MmuFormat {
    Ver1,
    Ver2,
    Ver3,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gv100_boot_decode() {
        let id = BootId::decode(0x1400_00a1, 0x1401_0000);
        assert_eq!(id.architecture, 0x140);
        assert_eq!(id.implementation, 0);
        assert_eq!(id.chip_id, 0x140);
        assert_eq!(id.major_rev, 1);
        assert_eq!(id.boot0_arch, 0x140);
        assert_eq!(id.boot0_major, 0xa);
        assert_eq!(id.boot0_minor, 1);
        assert_eq!(id.boot42_arch(), 0x14);
        assert_eq!(id.arch_family(), Some(ArchFamily::Volta));
        assert_eq!(id.arch_family().unwrap().mmu_format(), MmuFormat::Ver2);
        assert!(id.arch_family().unwrap().is_pre_gsp());
        assert_eq!(BootId::from_pmc_boot(0x1400_00a1, 0x1401_0000), id);
    }

    #[test]
    fn architecture_ranges() {
        assert_eq!(ArchFamily::from_boot42_arch(0x0e), Some(ArchFamily::Kepler));
        assert_eq!(ArchFamily::from_boot42_arch(0x10), Some(ArchFamily::Kepler));
        assert_eq!(ArchFamily::from_boot42_arch(0x11), Some(ArchFamily::Maxwell1));
        assert_eq!(ArchFamily::from_boot42_arch(0x12), Some(ArchFamily::Maxwell2));
        assert_eq!(ArchFamily::from_boot42_arch(0x13), Some(ArchFamily::Pascal));
        assert_eq!(ArchFamily::from_boot42_arch(0x15), Some(ArchFamily::Volta));
        assert_eq!(ArchFamily::from_boot42_arch(0x16), Some(ArchFamily::Turing));
        assert_eq!(ArchFamily::from_boot42_arch(0x17), Some(ArchFamily::Ampere));
        assert_eq!(ArchFamily::from_boot42_arch(0x18), Some(ArchFamily::Hopper));
        assert_eq!(ArchFamily::from_boot42_arch(0x19), Some(ArchFamily::Ada));
        assert_eq!(ArchFamily::from_boot42_arch(0x1a), Some(ArchFamily::Blackwell1));
        assert_eq!(ArchFamily::from_boot42_arch(0x1b), Some(ArchFamily::Blackwell2));
        assert_eq!(ArchFamily::from_boot42_arch(0x1c), Some(ArchFamily::Rubin));
        assert_eq!(ArchFamily::from_boot42_arch(0x1d), None);
        assert_eq!(ArchFamily::from_boot0_arch(0x0e0), Some(ArchFamily::Kepler));
        assert_eq!(ArchFamily::from_boot0_arch(0x140), Some(ArchFamily::Volta));
        assert_eq!(ArchFamily::from_boot0_arch(0x1c0), Some(ArchFamily::Rubin));
        assert_eq!(ArchFamily::from_boot0_arch(0x1d0), None);
        assert_eq!(ArchFamily::Volta.name(), "Volta");
        assert_eq!(ArchFamily::Ada.name(), "Ada Lovelace");
        assert_eq!(ArchFamily::Turing.mmu_format(), MmuFormat::Ver2);
        assert_eq!(ArchFamily::Hopper.mmu_format(), MmuFormat::Ver3);
        assert_eq!(ArchFamily::Rubin.mmu_format(), MmuFormat::Ver3);
        assert!(ArchFamily::Turing.uses_gsp_rm());
    }
}
