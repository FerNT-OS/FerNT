// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
#![allow(clippy::field_reassign_with_default)]

use fernt_win_sysdrv::abi;
use fernt_win_sysdrv::service;
use fernt_win_sysdrv::{
    map_image, resolve_imports, validate, write_import, DriverError, DriverImport, ImportError, ImportSymbol, KernelApi,
};

type ImportSpec = (String, Vec<(Option<String>, Option<u16>)>);

const TEXT_RVA: u32 = 0x1000;
const RDATA_RVA: u32 = 0x2000;
const IMAGE_BASE: u64 = 0x1_4000_0000;

#[derive(Clone)]
struct PeBuilder {
    machine: u16,
    subsystem: u16,
    characteristics: u16,
    entry: u32,
    text_flags: u32,
    rdata_flags: u32,
    imports: Vec<ImportSpec>,
    relocs: Vec<(u8, u32)>,
    delay_import: bool,
    export_driver_entry: bool,
    image_base: u64,
}

impl Default for PeBuilder {
    fn default() -> Self {
        Self {
            machine: 0x8664,
            subsystem: abi::IMAGE_SUBSYSTEM_NATIVE,
            characteristics: 0x2022,
            entry: TEXT_RVA,
            text_flags: 0x6000_0020,
            rdata_flags: 0x4000_0040,
            imports: Vec::new(),
            relocs: vec![(10, RDATA_RVA + 0x300)],
            delay_import: false,
            export_driver_entry: false,
            image_base: IMAGE_BASE,
        }
    }
}

impl PeBuilder {
    fn with_import(mut self, module: &str, name: &str) -> Self {
        self.imports.push((String::from(module), vec![(Some(String::from(name)), None)]));
        self
    }

    fn bytes(&self) -> Vec<u8> {
        let mut rdata = vec![0u8; 0x400];
        let mut dirs = [(0u32, 0u32); 16];
        // One DIR64 relocation at .rdata+0x300 (patched by tests).
        if !self.relocs.is_empty() {
            // Build a single block per page for simplicity.
            let page = (RDATA_RVA + 0x300) & !0xfff;
            let mut block = Vec::new();
            block.extend_from_slice(&page.to_le_bytes());
            let entries: Vec<u16> =
                self.relocs.iter().map(|(k, r)| ((*k as u16) << 12) | ((r & 0xfff) as u16)).collect();
            let size = (8 + entries.len() * 2) as u32;
            block.extend_from_slice(&size.to_le_bytes());
            for e in entries {
                block.extend_from_slice(&e.to_le_bytes());
            }
            dirs[5] = (RDATA_RVA + 0x280, block.len() as u32);
            rdata[0x280..0x280 + block.len()].copy_from_slice(&block);
        }
        // Export directory with a single DriverEntry export.
        if self.export_driver_entry {
            let dir = RDATA_RVA + 0x080;
            let eat = RDATA_RVA + 0x0A8;
            let names = RDATA_RVA + 0x0AC;
            let ords = RDATA_RVA + 0x0B0;
            let dll = RDATA_RVA + 0x0B4;
            let name = RDATA_RVA + 0x0C0;
            let put = |buf: &mut Vec<u8>, off: usize, v: u32| buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
            for (i, v) in [0u32, 0, 0, dll, 1, 1, 1, eat, names, ords].into_iter().enumerate() {
                put(&mut rdata, 0x80 + i * 4, v);
            }
            put(&mut rdata, 0xA8, TEXT_RVA);
            put(&mut rdata, 0xAC, name);
            rdata[0xB0..0xB2].copy_from_slice(&0u16.to_le_bytes());
            rdata[0xB4..0xB9].copy_from_slice(b"t.sys");
            rdata[0xC0..0xCC].copy_from_slice(b"DriverEntry\0");
            dirs[0] = (dir, 0x50);
        }
        // Import table at .rdata+0x100.
        if !self.imports.is_empty() {
            let imp_rva = RDATA_RVA + 0x100;
            let descs = self.imports.len() + 1;
            let mut pos = 0x100 + descs * 20;
            for (i, (module, syms)) in self.imports.iter().enumerate() {
                let ilt_off = pos;
                pos += (syms.len() + 1) * 8;
                let iat_off = ilt_off;
                let ilt_rva = RDATA_RVA + ilt_off as u32;
                let name_off = pos;
                let mut name_bytes = module.as_bytes().to_vec();
                name_bytes.push(0);
                if pos + name_bytes.len() > rdata.len() {
                    rdata.resize(pos + name_bytes.len(), 0);
                }
                rdata[name_off..name_off + name_bytes.len()].copy_from_slice(&name_bytes);
                pos += name_bytes.len();
                for (j, (name, ordinal)) in syms.iter().enumerate() {
                    let thunk = if let Some(o) = ordinal {
                        (1u64 << 63) | *o as u64
                    } else {
                        let hint_off = pos;
                        let h = name.as_ref().unwrap().as_bytes().to_vec();
                        if pos + 2 + h.len() + 1 > rdata.len() {
                            rdata.resize(pos + 2 + h.len() + 1, 0);
                        }
                        let mut hn = vec![0u8; 2];
                        hn.extend_from_slice(&h);
                        hn.push(0);
                        rdata[hint_off..hint_off + hn.len()].copy_from_slice(&hn);
                        pos += hn.len();
                        RDATA_RVA as u64 + hint_off as u64
                    };
                    let at = ilt_off + j * 8;
                    rdata[at..at + 8].copy_from_slice(&thunk.to_le_bytes());
                    let iat_at = iat_off + j * 8;
                    rdata[iat_at..iat_at + 8].copy_from_slice(&thunk.to_le_bytes());
                }
                let d = 0x100 + i * 20;
                let put = |buf: &mut Vec<u8>, off: usize, v: u32| buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
                put(&mut rdata, d, ilt_rva);
                put(&mut rdata, d + 12, RDATA_RVA + name_off as u32);
                put(&mut rdata, d + 16, RDATA_RVA + iat_off as u32);
            }
            dirs[1] = (imp_rva, (descs * 20) as u32);
        }
        if self.delay_import {
            dirs[13] = (RDATA_RVA + 0x1D0, 32);
        }
        let mut hdr = vec![0u8; 0x200];
        hdr[0..2].copy_from_slice(b"MZ");
        hdr[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        hdr[0x80..0x84].copy_from_slice(b"PE\0\0");
        let opt_size = 240u16;
        hdr[0x84..0x86].copy_from_slice(&self.machine.to_le_bytes());
        hdr[0x86..0x88].copy_from_slice(&2u16.to_le_bytes());
        hdr[0x88..0x8C].copy_from_slice(&0u32.to_le_bytes());
        hdr[0x8C..0x90].copy_from_slice(&0u32.to_le_bytes());
        hdr[0x90..0x94].copy_from_slice(&0u32.to_le_bytes());
        hdr[0x94..0x96].copy_from_slice(&opt_size.to_le_bytes());
        hdr[0x96..0x98].copy_from_slice(&self.characteristics.to_le_bytes());
        let opt = 0x98;
        hdr[opt..opt + 2].copy_from_slice(&0x20Bu16.to_le_bytes());
        hdr[opt + 16..opt + 20].copy_from_slice(&self.entry.to_le_bytes());
        hdr[opt + 20..opt + 24].copy_from_slice(&TEXT_RVA.to_le_bytes());
        hdr[opt + 24..opt + 32].copy_from_slice(&self.image_base.to_le_bytes());
        hdr[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
        hdr[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
        hdr[opt + 56..opt + 60].copy_from_slice(&0x3000u32.to_le_bytes());
        hdr[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes());
        hdr[opt + 68..opt + 70].copy_from_slice(&self.subsystem.to_le_bytes());
        hdr[opt + 72..opt + 80].copy_from_slice(&(0x10000u64).to_le_bytes());
        hdr[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
        let dd = opt + 112;
        for (i, (rva, size)) in dirs.iter().enumerate() {
            hdr[dd + i * 8..dd + i * 8 + 4].copy_from_slice(&rva.to_le_bytes());
            hdr[dd + i * 8 + 4..dd + i * 8 + 8].copy_from_slice(&size.to_le_bytes());
        }
        let sec = opt + opt_size as usize;
        // .text
        hdr[sec..sec + 8].copy_from_slice(b".text\0\0\0");
        hdr[sec + 8..sec + 12].copy_from_slice(&0x200u32.to_le_bytes());
        hdr[sec + 12..sec + 16].copy_from_slice(&TEXT_RVA.to_le_bytes());
        hdr[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes());
        hdr[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
        hdr[sec + 36..sec + 40].copy_from_slice(&self.text_flags.to_le_bytes());
        let s2 = sec + 40;
        hdr[s2..s2 + 8].copy_from_slice(b".rdata\0\0");
        hdr[s2 + 8..s2 + 12].copy_from_slice(&0x400u32.to_le_bytes());
        hdr[s2 + 12..s2 + 16].copy_from_slice(&RDATA_RVA.to_le_bytes());
        hdr[s2 + 16..s2 + 20].copy_from_slice(&0x400u32.to_le_bytes());
        hdr[s2 + 20..s2 + 24].copy_from_slice(&0x400u32.to_le_bytes());
        hdr[s2 + 36..s2 + 40].copy_from_slice(&self.rdata_flags.to_le_bytes());
        let text = vec![0xC3u8; 0x200];
        // A pointer in .rdata that needs relocation.
        rdata[0x300..0x308].copy_from_slice(&IMAGE_BASE.to_le_bytes());
        let mut out = hdr;
        out.extend_from_slice(&text);
        out.extend_from_slice(&rdata);
        out
    }
}

#[test]
fn accepts_native_pe32plus_driver_and_reports_summary() {
    let b = PeBuilder::default().with_import("ntoskrnl.exe", "IoCreateDevice").with_import("ntoskrnl.exe", "DbgPrint");
    let raw = b.bytes();
    let img = validate(&raw).unwrap();
    assert_eq!(img.machine, 0x8664);
    assert_eq!(img.subsystem, 1);
    assert_eq!(img.entry_rva, TEXT_RVA);
    assert_eq!(img.relocations, 1);
    assert!(!img.fixed_base);
    assert_eq!(img.imports.len(), 2);
    assert_eq!(img.imports[0].module, "ntoskrnl.exe");
    let r = resolve_imports(&img.imports).unwrap();
    assert_eq!(r[0].api, KernelApi::IoCreateDevice);
    assert_eq!(r[1].api, KernelApi::DbgPrint);
}

#[test]
fn rejects_wrong_subsystem_architecture_entry_and_wx() {
    let mut b = PeBuilder::default();
    b.subsystem = 3;
    assert_eq!(validate(&b.bytes()).unwrap_err(), DriverError::BadSubsystem(3));
    assert_eq!(validate(&b.bytes()).unwrap_err().status(), abi::STATUS_INVALID_IMAGE_FORMAT);

    let mut b = PeBuilder::default();
    b.machine = 0xAA64;
    assert_eq!(validate(&b.bytes()).unwrap_err(), DriverError::BadArchitecture(0xAA64));

    let mut b = PeBuilder::default();
    b.entry = 0;
    assert_eq!(validate(&b.bytes()).unwrap_err(), DriverError::NoEntryPoint);

    let mut b = PeBuilder::default();
    b.entry = RDATA_RVA;
    assert_eq!(validate(&b.bytes()).unwrap_err(), DriverError::EntryNotExecutable(RDATA_RVA));

    let mut b = PeBuilder::default();
    b.text_flags = 0xE000_0020; // RWX
    assert!(matches!(validate(&b.bytes()).unwrap_err(), DriverError::WritableCode(_)));

    let mut b = PeBuilder::default();
    b.characteristics = 0x2020; // no EXECUTABLE_IMAGE
    assert_eq!(validate(&b.bytes()).unwrap_err(), DriverError::NotExecutable);
}

#[test]
fn rejects_pe32_image() {
    // Minimal PE32 header with the right signature is rejected as not PE32+.
    let mut b = PeBuilder::default();
    let mut bytes = b.bytes();
    let opt = 0x98;
    bytes[opt..opt + 2].copy_from_slice(&0x10Bu16.to_le_bytes());
    assert!(matches!(validate(&bytes).unwrap_err(), DriverError::Parse(_)));
    b.entry = 0;
}

#[test]
fn rejects_bad_relocations_and_maps_dir64() {
    let mut b = PeBuilder::default();
    b.relocs = vec![(3, RDATA_RVA + 0x300)];
    assert_eq!(validate(&b.bytes()).unwrap_err(), DriverError::BadRelocation(3));

    let b = PeBuilder::default();
    let bytes = b.bytes();
    let mapped = map_image(&bytes, 0x1_5000_0000).unwrap();
    assert_eq!(mapped.relocations_applied, 1);
    let at = RDATA_RVA as usize + 0x300;
    let patched = u64::from_le_bytes(mapped.image[at..at + 8].try_into().unwrap());
    assert_eq!(patched, 0x1_5000_0000);
    // Header page is read-only, .text executable/read, .rdata read.
    assert!(mapped.protections.iter().any(|p| p.read && p.execute && !p.write));
    assert!(mapped.protections.iter().all(|p| !(p.read && p.write && p.execute)));
}

#[test]
fn fixed_image_needs_linked_base() {
    let mut b = PeBuilder::default();
    b.characteristics = 0x0002; // no DLL/dynamic base and no relocs
    b.relocs.clear();
    let bytes = b.bytes();
    let img = validate(&bytes).unwrap();
    assert!(img.fixed_base);
    assert!(map_image(&bytes, IMAGE_BASE).is_ok());
    assert_eq!(map_image(&bytes, IMAGE_BASE + 0x100000).unwrap_err(), DriverError::NotRelocatable);
}

#[test]
fn import_resolution_reports_unsupported_honestly() {
    let b = PeBuilder::default().with_import("ntoskrnl.exe", "IoCreateDevice");
    let bytes = b.bytes();
    let img = validate(&bytes).unwrap();
    let mut missing = img.clone();
    missing.imports[0].symbol = ImportSymbol::Name(String::from("ObReferenceObjectByHandle"));
    let err = resolve_imports(&missing.imports).unwrap_err();
    assert_eq!(
        err,
        ImportError::UnknownSymbol {
            module: String::from("ntoskrnl.exe"),
            symbol: String::from("ObReferenceObjectByHandle")
        }
    );
    assert_eq!(fernt_win_sysdrv::import_status(&err), abi::STATUS_ENTRYPOINT_NOT_FOUND);

    let mut wdf = img.clone();
    wdf.imports[0].module = String::from("WDFLDR.SYS");
    wdf.imports[0].symbol = ImportSymbol::Name(String::from("WdfDriverCreate"));
    let err = resolve_imports(&wdf.imports).unwrap_err();
    assert!(matches!(err, ImportError::UnsupportedFramework { .. }));

    let mut unknown_mod = img.clone();
    unknown_mod.imports[0].module = String::from("vendor.sys");
    assert!(matches!(resolve_imports(&unknown_mod.imports).unwrap_err(), ImportError::UnsupportedModule { .. }));

    let mut ordinal = img.clone();
    ordinal.imports[0].symbol = ImportSymbol::Ordinal(42);
    assert!(matches!(
        resolve_imports(&ordinal.imports).unwrap_err(),
        ImportError::UnsupportedOrdinal { ordinal: 42, .. }
    ));

    let mut hal = img;
    hal.imports[0].module = String::from("HAL.dll");
    hal.imports[0].symbol = ImportSymbol::Name(String::from("HalQuerySystemInformation"));
    assert!(matches!(resolve_imports(&hal.imports).unwrap_err(), ImportError::UnknownSymbol { .. }));
}

#[test]
fn iat_slot_patch_is_bounds_checked() {
    let mut image = vec![0u8; 0x3000];
    assert!(write_import(&mut image, 0x2000, 0x1122_3344_5566_7788));
    assert_eq!(&image[0x2000..0x2008], &0x1122_3344_5566_7788u64.to_le_bytes());
    assert!(!write_import(&mut image, 0x2FFC, 0));
    assert!(!write_import(&mut image, 0x3000, 0));
}

#[test]
fn delay_imports_and_bad_import_tables_are_rejected() {
    let mut b = PeBuilder::default();
    b.delay_import = true;
    assert_eq!(validate(&b.bytes()).unwrap_err(), DriverError::DelayImportsUnsupported);

    let mut b = PeBuilder::default().with_import("ntoskrnl.exe", "IoCreateDevice");
    let mut bytes = b.bytes();
    // Corrupt import descriptor name RVA to point past image.
    let dd = 0x98 + 112;
    let imp_rva = u32::from_le_bytes(bytes[dd + 8..dd + 12].try_into().unwrap()) as usize;
    let off = 0x400 + (imp_rva - RDATA_RVA as usize) + 12;
    bytes[off..off + 4].copy_from_slice(&0xFFFF_0000u32.to_le_bytes());
    assert!(matches!(validate(&bytes).unwrap_err(), DriverError::BadImport(_)));
    b.imports.clear();
}

#[test]
fn driver_entry_export_is_optional_metadata() {
    let mut b = PeBuilder::default();
    b.export_driver_entry = true;
    let img = validate(&b.bytes()).unwrap();
    assert_eq!(img.driver_entry_export, Some(TEXT_RVA));
}

#[test]
fn image_path_and_service_config() {
    assert_eq!(
        service::expand_image_path("\\SystemRoot\\System32\\drivers\\foo.sys"),
        "C:\\FerNT\\System32\\drivers\\foo.sys"
    );
    assert_eq!(service::expand_image_path("System32\\drivers\\foo.sys"), "C:\\FerNT\\System32\\drivers\\foo.sys");
    assert_eq!(service::expand_image_path("\"C:\\drivers\\foo.sys\""), "C:\\drivers\\foo.sys");
    assert_eq!(service::expand_image_path("\\??\\C:\\drivers\\foo.sys"), "C:\\drivers\\foo.sys");
    assert!(service::valid_service_name("fernt-test-driver"));
    assert!(!service::valid_service_name("bad\\name"));
    assert!(service::valid_kernel_driver_config(
        service::SERVICE_KERNEL_DRIVER,
        service::SERVICE_DEMAND_START,
        service::SERVICE_ERROR_NORMAL,
        "System32\\drivers\\foo.sys"
    ));
    assert!(!service::valid_kernel_driver_config(
        0x10,
        service::SERVICE_DEMAND_START,
        service::SERVICE_ERROR_NORMAL,
        "foo.sys"
    ));
}

#[test]
fn abi_offsets_match_windows_x64() {
    assert_eq!(abi::DRIVER_OBJECT_DEVICE_OBJECT, 0x08);
    assert_eq!(abi::DRIVER_OBJECT_DRIVER_EXTENSION, 0x30);
    assert_eq!(abi::DRIVER_OBJECT_DRIVER_UNLOAD, 0x68);
    assert_eq!(abi::DRIVER_OBJECT_MAJOR_FUNCTION, 0x70);
    assert_eq!(abi::DRIVER_OBJECT_MAJOR_FUNCTION_COUNT, 28);
    assert_eq!(abi::DRIVER_OBJECT_SIZE, 0x150);
    assert_eq!(abi::DEVICE_OBJECT_DRIVER_OBJECT, 0x08);
    assert_eq!(abi::DEVICE_OBJECT_DEVICE_EXTENSION, 0x40);
    assert_eq!(abi::DEVICE_OBJECT_FLAGS, 0x30);
    assert_eq!(abi::DEVICE_OBJECT_SIZE, 0x148);
    assert_eq!(abi::IRP_SYSTEM_BUFFER, 0x18);
    assert_eq!(abi::IRP_IO_STATUS_INFORMATION, 0x38);
    assert_eq!(abi::IRP_CURRENT_STACK_LOCATION, 0xB8);
    assert_eq!(abi::IRP_SIZE, 0xD0);
    assert_eq!(abi::IO_STACK_DEVICE_OBJECT, 0x28);
    assert_eq!(abi::IO_STACK_SIZE, 0x48);
    assert_eq!(abi::IOCTL_STACK_OUTPUT_BUFFER_LENGTH, 0x08);
    assert_eq!(abi::IOCTL_STACK_INPUT_BUFFER_LENGTH, 0x10);
    assert_eq!(abi::IOCTL_STACK_IO_CONTROL_CODE, 0x18);
    assert_eq!(abi::STRING_BUFFER, 0x08);
    assert_eq!(abi::IO_STATUS_BLOCK_INFORMATION, 0x08);
}

#[test]
fn import_struct_helpers_are_used() {
    let d = DriverImport {
        module: String::from("ntoskrnl.exe"),
        symbol: ImportSymbol::Name(String::from("ExAllocatePoolWithTag")),
        iat_rva: 0x2000,
    };
    assert_eq!(fernt_win_sysdrv::resolve_import(&d).unwrap().api, KernelApi::ExAllocatePoolWithTag);
}
