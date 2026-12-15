// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! NVIDIA GPU admission, product matrix and boot-register identification.
//!
//! Portions ported from nvdriver (`nv-rs-core`, MIT) and adapted to FerNT.
//! See `README.md` and `FERNT-CHANGES.md`. The split matches the upstream
//! driver: `hardware` carries the recovered 580.178.04 product/admission
//! tables and register-reader trait, `chip_arch` decodes `PMC_BOOT_0` and
//! `PMC_BOOT_42`.
//!
//! The kernel glue (`kernel/src/drivers/nvidia.rs`) maps BAR0 and reads the
//! three boot registers. This crate never dereferences MMIO. Admission and
//! architecture decoding do not mean the GPU is initialized: GSP firmware,
//! command submission, MMU setup and display modesetting are not implemented
//! by FerNT yet.

#![no_std]
#![forbid(unsafe_code)]

pub mod chip_arch;
pub mod hardware;

pub use chip_arch::{ArchFamily, BootId, MmuFormat};
pub use hardware::{
    pci_admitted, product, read_boot_registers, BootRegisters, ChipTuple, FirmwareAcquisition, FirmwareCapability,
    FirmwarePolicy, Legacy, Product, RegisterReader, Route, CHIPS, LEGACY, PRODUCTS,
};

/// PCI vendor ID of NVIDIA.
pub const NVIDIA_VENDOR: u16 = 0x10de;

/// PCI base class of a display controller.
pub const DISPLAY_CLASS: u8 = 0x03;

/// PCI Power Management capability ID.
pub const POWER_MGMT_CAPABILITY_ID: u8 = 0x01;

/// PCI Express capability ID.
pub const PCI_EXPRESS_CAPABILITY_ID: u8 = 0x10;

/// MSI capability ID.
pub const MSI_CAPABILITY_ID: u8 = 0x05;

/// MSI-X capability ID.
pub const MSIX_CAPABILITY_ID: u8 = 0x11;

/// `PMC_BOOT_0` BAR0 register offset.
pub const PMC_BOOT_0: u32 = 0x0000;
/// `PMC_BOOT_1` BAR0 register offset.
pub const PMC_BOOT_1: u32 = 0x0004;
/// `PMC_BOOT_42` BAR0 register offset.
pub const PMC_BOOT_42: u32 = 0x0a00;

/// Reason the boot registers do not identify an admitted chip.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentifyError {
    /// A boot register read back all ones or the `0xbad` pattern, the
    /// signature of a device that has fallen off the bus or is not ready.
    FallenOffBus,
    /// No row in the 580.178.04 supported-chip tuple table matches.
    UnsupportedChip,
    /// `PMC_BOOT_42` names an architecture nvdriver does not know.
    UnknownArchitecture,
}

/// Result of admitting and decoding an NVIDIA GPU's boot registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identification {
    pub boot: BootRegisters,
    pub boot_id: BootId,
    pub family: ArchFamily,
    pub gsp: FirmwareCapability,
}

/// Mirrors nvdriver's supported-chip tuple check without inventing factory
/// slot availability. The full factory-slot gate belongs to the later
/// hardware initialization stage.
pub fn chip_tuple_supported(boot0: u32, boot42: u32) -> bool {
    let architecture = (boot42 >> 24) & 63;
    let implementation = (boot42 >> 20) & 15;
    let soc = hardware::soc_key(boot0);
    CHIPS.iter().any(|t| {
        if t.soc == 0 {
            boot42 != 0 && t.architecture != 0 && t.architecture == architecture && t.implementation == implementation
        } else {
            t.soc == soc
        }
    })
}

/// Validates boot registers and resolves the chip architecture and GSP
/// capability. Mirrors the probe-time checks in nvdriver's `KernelGpu::prepare`.
pub fn identify(boot: BootRegisters) -> Result<Identification, IdentifyError> {
    if boot.boot0 == u32::MAX || (boot.boot0 >> 20) == 0xbad || boot.boot42 == u32::MAX || (boot.boot42 >> 20) == 0xbad
    {
        return Err(IdentifyError::FallenOffBus);
    }
    if !chip_tuple_supported(boot.boot0, boot.boot42) {
        return Err(IdentifyError::UnsupportedChip);
    }
    let boot_id = BootId::decode(boot.boot0, boot.boot42);
    let family = boot_id.arch_family().ok_or(IdentifyError::UnknownArchitecture)?;
    let gsp = hardware::firmware_capability(boot.boot42, false, false);
    Ok(Identification { boot, boot_id, family, gsp })
}

/// Firmware families referenced by the NVIDIA probe manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirmwareKind {
    Gsp,
    Bootloader,
    BooterLoad,
    BooterUnload,
    AcrUcode,
    Sec2Desc,
    Sec2Image,
    Sec2Sig,
    Fecs,
    Gpccs,
}

/// One firmware path relative to a VFS firmware root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FirmwareSpec {
    pub path: &'static str,
    pub kind: FirmwareKind,
}

macro_rules! firmware_set {
    ($name:ident, $dir:literal, $gsp:literal) => {
        static $name: &[FirmwareSpec] = &[
            FirmwareSpec { path: concat!("nvidia/580.178.04/", $gsp), kind: FirmwareKind::Gsp },
            FirmwareSpec { path: concat!("nvidia/", $dir, "/gsp/bootloader-580.bin"), kind: FirmwareKind::Bootloader },
            FirmwareSpec { path: concat!("nvidia/", $dir, "/gsp/booter_load-580.bin"), kind: FirmwareKind::BooterLoad },
            FirmwareSpec {
                path: concat!("nvidia/", $dir, "/gsp/booter_unload-580.bin"),
                kind: FirmwareKind::BooterUnload,
            },
            FirmwareSpec { path: concat!("nvidia/", $dir, "/acr/ucode_ahesasc.bin"), kind: FirmwareKind::AcrUcode },
            FirmwareSpec { path: concat!("nvidia/", $dir, "/acr/ucode_asb.bin"), kind: FirmwareKind::AcrUcode },
            FirmwareSpec { path: concat!("nvidia/", $dir, "/acr/ucode_unvesc.bin"), kind: FirmwareKind::AcrUcode },
            FirmwareSpec { path: concat!("nvidia/", $dir, "/sec2/desc.bin"), kind: FirmwareKind::Sec2Desc },
            FirmwareSpec { path: concat!("nvidia/", $dir, "/sec2/image.bin"), kind: FirmwareKind::Sec2Image },
            FirmwareSpec { path: concat!("nvidia/", $dir, "/sec2/sig.bin"), kind: FirmwareKind::Sec2Sig },
            FirmwareSpec { path: concat!("nvidia/", $dir, "/gr/fecs_bl.bin"), kind: FirmwareKind::Fecs },
            FirmwareSpec { path: concat!("nvidia/", $dir, "/gr/fecs_inst.bin"), kind: FirmwareKind::Fecs },
            FirmwareSpec { path: concat!("nvidia/", $dir, "/gr/fecs_data.bin"), kind: FirmwareKind::Fecs },
            FirmwareSpec { path: concat!("nvidia/", $dir, "/gr/fecs_sig.bin"), kind: FirmwareKind::Fecs },
            FirmwareSpec { path: concat!("nvidia/", $dir, "/gr/gpccs_bl.bin"), kind: FirmwareKind::Gpccs },
            FirmwareSpec { path: concat!("nvidia/", $dir, "/gr/gpccs_inst.bin"), kind: FirmwareKind::Gpccs },
            FirmwareSpec { path: concat!("nvidia/", $dir, "/gr/gpccs_data.bin"), kind: FirmwareKind::Gpccs },
            FirmwareSpec { path: concat!("nvidia/", $dir, "/gr/gpccs_sig.bin"), kind: FirmwareKind::Gpccs },
        ];
    };
}

firmware_set!(TU102_FIRMWARE, "tu102", "gsp_tu10x.bin");
firmware_set!(TU116_FIRMWARE, "tu116", "gsp_tu10x.bin");
firmware_set!(GA100_FIRMWARE, "ga100", "gsp_tu10x.bin");
firmware_set!(GA102_FIRMWARE, "ga102", "gsp_ga10x.bin");
firmware_set!(AD102_FIRMWARE, "ad102", "gsp_ga10x.bin");

macro_rules! firmware_set_fmc {
    ($name:ident, $dir:literal) => {
        static $name: &[FirmwareSpec] = &[
            FirmwareSpec { path: "nvidia/580.178.04/gsp_ga10x.bin", kind: FirmwareKind::Gsp },
            FirmwareSpec { path: concat!("nvidia/", $dir, "/gsp/bootloader-580.bin"), kind: FirmwareKind::Bootloader },
            FirmwareSpec { path: concat!("nvidia/", $dir, "/acr/ucode_ahesasc.bin"), kind: FirmwareKind::AcrUcode },
            FirmwareSpec { path: concat!("nvidia/", $dir, "/acr/ucode_asb.bin"), kind: FirmwareKind::AcrUcode },
            FirmwareSpec { path: concat!("nvidia/", $dir, "/acr/ucode_unvesc.bin"), kind: FirmwareKind::AcrUcode },
            FirmwareSpec { path: concat!("nvidia/", $dir, "/sec2/desc.bin"), kind: FirmwareKind::Sec2Desc },
            FirmwareSpec { path: concat!("nvidia/", $dir, "/sec2/image.bin"), kind: FirmwareKind::Sec2Image },
            FirmwareSpec { path: concat!("nvidia/", $dir, "/sec2/sig.bin"), kind: FirmwareKind::Sec2Sig },
            FirmwareSpec { path: concat!("nvidia/", $dir, "/gr/fecs_bl.bin"), kind: FirmwareKind::Fecs },
            FirmwareSpec { path: concat!("nvidia/", $dir, "/gr/fecs_inst.bin"), kind: FirmwareKind::Fecs },
            FirmwareSpec { path: concat!("nvidia/", $dir, "/gr/fecs_data.bin"), kind: FirmwareKind::Fecs },
            FirmwareSpec { path: concat!("nvidia/", $dir, "/gr/fecs_sig.bin"), kind: FirmwareKind::Fecs },
            FirmwareSpec { path: concat!("nvidia/", $dir, "/gr/gpccs_bl.bin"), kind: FirmwareKind::Gpccs },
            FirmwareSpec { path: concat!("nvidia/", $dir, "/gr/gpccs_inst.bin"), kind: FirmwareKind::Gpccs },
            FirmwareSpec { path: concat!("nvidia/", $dir, "/gr/gpccs_data.bin"), kind: FirmwareKind::Gpccs },
            FirmwareSpec { path: concat!("nvidia/", $dir, "/gr/gpccs_sig.bin"), kind: FirmwareKind::Gpccs },
        ];
    };
}

firmware_set_fmc!(GH100_FIRMWARE, "gh100");
firmware_set_fmc!(GB100_FIRMWARE, "gb100");
firmware_set_fmc!(GB202_FIRMWARE, "gb202");

/// Firmware manifest for GSP-capable Turing/Ampere/Ada chips. Pre-GSP
/// architectures and SoCs return an empty slice until their bring-up path is
/// implemented.
pub fn firmware_files(identification: &Identification) -> &'static [FirmwareSpec] {
    match (identification.family, identification.boot_id.implementation) {
        (ArchFamily::Turing, 7 | 8) => TU116_FIRMWARE,
        (ArchFamily::Turing, _) => TU102_FIRMWARE,
        (ArchFamily::Ampere, 0) => GA100_FIRMWARE,
        (ArchFamily::Ampere, _) => GA102_FIRMWARE,
        (ArchFamily::Ada, _) => AD102_FIRMWARE,
        (ArchFamily::Hopper, _) => GH100_FIRMWARE,
        (ArchFamily::Blackwell1, _) => GB100_FIRMWARE,
        (ArchFamily::Blackwell2 | ArchFamily::Rubin, _) => GB202_FIRMWARE,
        _ => &[],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Reader {
        regs: [u32; 3],
        index: usize,
    }

    impl RegisterReader for Reader {
        type Error = ();
        fn read32(&mut self, offset: u32) -> Result<u32, ()> {
            let expected = [PMC_BOOT_0, PMC_BOOT_1, PMC_BOOT_42][self.index];
            if offset != expected {
                return Err(());
            }
            let value = self.regs[self.index];
            self.index += 1;
            Ok(value)
        }
    }

    #[test]
    fn boot_registers_read_in_order() {
        let mut reader = Reader { regs: [0x1400_00a1, 0, 0x1401_0000], index: 0 };
        let boot = hardware::read_boot_registers(&mut reader).unwrap();
        assert_eq!(boot, BootRegisters { boot0: 0x1400_00a1, boot1: 0, boot42: 0x1401_0000 });
        assert_eq!(reader.index, 3);
    }

    #[test]
    fn identification_accepts_gv100_and_reports_gsp_policy() {
        let boot = BootRegisters { boot0: 0x1400_00a1, boot1: 0, boot42: 0x1401_0000 };
        assert!(chip_tuple_supported(boot.boot0, boot.boot42));
        let id = identify(boot).unwrap();
        assert_eq!(id.family, ArchFamily::Volta);
        assert_eq!(id.boot_id.chip_id, 0x140);
        assert!(!id.gsp.supported);
        assert!(!id.gsp.default_enabled);
    }

    #[test]
    fn identification_rejects_fallen_off_bus_and_unknown_tuples() {
        assert_eq!(
            identify(BootRegisters { boot0: u32::MAX, boot1: 0, boot42: u32::MAX }),
            Err(IdentifyError::FallenOffBus)
        );
        assert_eq!(
            identify(BootRegisters { boot0: 0xbad0_0000, boot1: 0, boot42: 0 }),
            Err(IdentifyError::FallenOffBus)
        );
        assert_eq!(identify(BootRegisters { boot0: 0, boot1: 0, boot42: 0 }), Err(IdentifyError::UnsupportedChip));
    }

    #[test]
    fn product_admission_for_common_cards() {
        let card = product(0x1db5, 0x10de, 0x1249).unwrap();
        assert_eq!(card.name, "Tesla V100-SXM2-32GB");
        assert_eq!(card.route, Route::Proprietary);
        assert!(pci_admitted(DISPLAY_CLASS, 2, NVIDIA_VENDOR, 0x1db5, 0x10de, 0x1249));
        let rtx = product(0x25a2, 0x1028, 0x0b19).unwrap();
        assert_eq!(rtx.name, "NVIDIA GeForce RTX 3050 Laptop GPU");
        assert!(pci_admitted(DISPLAY_CLASS, 2, NVIDIA_VENDOR, 0x25a2, 0x1028, 0x0b19));
        assert!(!pci_admitted(DISPLAY_CLASS, 2, 0x1002, 0x1db5, 0, 0));
        assert_eq!(PMC_BOOT_0, 0);
        assert_eq!(PMC_BOOT_1, 4);
        assert_eq!(PMC_BOOT_42, 0xa00);
    }
    #[test]
    fn firmware_manifest_covers_turing_ampere_ada() {
        let id = |arch: u32, implementation: u32| BootId::decode(0, ((arch << 4) | implementation) << 20);
        for (arch, implementation, expected) in [
            (0x16, 0, "gsp_tu10x.bin"),
            (0x16, 7, "gsp_tu10x.bin"),
            (0x17, 0, "gsp_tu10x.bin"),
            (0x17, 2, "gsp_ga10x.bin"),
            (0x19, 0, "gsp_ga10x.bin"),
        ] {
            let id = id(arch, implementation);
            let family = id.arch_family();
            assert!(family.is_some());
            let family = match family {
                Some(f) => f,
                None => panic!("unknown test family"),
            };
            let identification = Identification {
                boot: BootRegisters { boot0: 0, boot1: 0, boot42: 0 },
                boot_id: id,
                family,
                gsp: hardware::firmware_capability(0, false, false),
            };
            let files = firmware_files(&identification);
            assert!(!files.is_empty());
            assert!(files[0].path.ends_with(expected));
            assert_eq!(files[0].kind, FirmwareKind::Gsp);
            assert!(files.iter().any(|f| f.kind == FirmwareKind::Fecs));
            assert!(files.iter().any(|f| f.kind == FirmwareKind::Gpccs));
        }
        for (arch, implementation, dir) in [(0x18, 0, "gh100"), (0x1a, 0, "gb100"), (0x1b, 2, "gb202")] {
            let id = id(arch, implementation);
            let family = match id.arch_family() {
                Some(f) => f,
                None => panic!("unknown test family"),
            };
            let identification = Identification {
                boot: BootRegisters { boot0: 0, boot1: 0, boot42: 0 },
                boot_id: id,
                family,
                gsp: hardware::firmware_capability(0, false, false),
            };
            let files = firmware_files(&identification);
            assert!(!files.is_empty());
            assert!(files.iter().any(|f| f.path.contains(dir)));
            assert!(files.iter().all(|f| f.kind != FirmwareKind::BooterLoad));
        }
        let pre = Identification {
            boot: BootRegisters { boot0: 0, boot1: 0, boot42: 0 },
            boot_id: BootId::decode(0, 0),
            family: ArchFamily::Pascal,
            gsp: hardware::firmware_capability(0, false, false),
        };
        assert!(firmware_files(&pre).is_empty());
    }
}
