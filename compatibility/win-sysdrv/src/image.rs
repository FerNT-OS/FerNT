// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! PE32+ kernel driver image validation and preparation.

use crate::abi::{STATUS_ENTRYPOINT_NOT_FOUND, STATUS_INVALID_IMAGE_FORMAT, STATUS_NOT_SUPPORTED};
use crate::imports::{DriverImport, ImportError, ImportSymbol};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use fernt_pe::{dir, ImportEntry, PeError, PeFile, RelocationKind, IMAGE_FILE_EXECUTABLE_IMAGE, MACHINE_AMD64};
use fernt_pe_loader::image::{self, ImageError, Protection};

/// Largest driver image FerNT will map in the user-mode driver host.
pub const MAX_DRIVER_IMAGE: u32 = 256 << 20;

/// Why a .sys file is not a driver image FerNT can load.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DriverError {
    /// PE parsing failed, including 32-bit PE32 images (`NotPe32Plus`).
    Parse(PeError),
    /// Machine type is not x86-64 (`MACHINE_AMD64`).
    BadArchitecture(u16),
    /// Optional header subsystem is not IMAGE_SUBSYSTEM_NATIVE (1).
    BadSubsystem(u16),
    /// COFF characteristics lack IMAGE_FILE_EXECUTABLE_IMAGE.
    NotExecutable,
    /// AddressOfEntryPoint is zero.
    NoEntryPoint,
    /// Entry point does not lie in an executable section.
    EntryNotExecutable(u32),
    /// A section is writable and executable, or pages share W+X.
    WritableCode(u32),
    /// Image size exceeds MAX_DRIVER_IMAGE.
    TooLarge(u32),
    /// A base relocation type other than DIR64/Absolute appeared in PE32+.
    BadRelocation(u8),
    /// Image has no relocations and cannot be moved from its linked base.
    NotRelocatable,
    /// Input image could not be laid out or relocated (sections/headers).
    Layout(ImageError),
    /// Delay-load imports are not supported in kernel drivers.
    DelayImportsUnsupported,
    /// Import directory/table is malformed.
    BadImport(PeError),
}

impl DriverError {
    pub fn status(&self) -> u32 {
        match self {
            DriverError::NotRelocatable | DriverError::DelayImportsUnsupported => STATUS_NOT_SUPPORTED,
            _ => STATUS_INVALID_IMAGE_FORMAT,
        }
    }

    pub fn is_import_error(&self) -> bool {
        matches!(self, DriverError::BadImport(_))
    }
}

impl From<PeError> for DriverError {
    fn from(e: PeError) -> Self {
        DriverError::Parse(e)
    }
}

impl From<ImageError> for DriverError {
    fn from(e: ImageError) -> Self {
        match e {
            ImageError::WritableCode(rva) => DriverError::WritableCode(rva),
            other => DriverError::Layout(other),
        }
    }
}

impl fmt::Display for DriverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DriverError::Parse(e) => write!(f, "invalid PE32+ driver image: {e}"),
            DriverError::BadArchitecture(m) => write!(f, "unsupported driver architecture {m:#x} (x86-64 required)"),
            DriverError::BadSubsystem(s) => {
                write!(f, "driver subsystem {s} is not IMAGE_SUBSYSTEM_NATIVE (1)")
            }
            DriverError::NotExecutable => f.write_str("image lacks IMAGE_FILE_EXECUTABLE_IMAGE"),
            DriverError::NoEntryPoint => f.write_str("driver image has no entry point (DriverEntry)"),
            DriverError::EntryNotExecutable(rva) => {
                write!(f, "driver entry point RVA {rva:#x} is not in an executable section")
            }
            DriverError::WritableCode(rva) => {
                write!(f, "driver image has writable executable pages at RVA {rva:#x}")
            }
            DriverError::TooLarge(size) => write!(f, "driver image size {size:#x} exceeds the limit"),
            DriverError::BadRelocation(kind) => {
                write!(f, "unsupported x64 relocation type {kind}")
            }
            DriverError::NotRelocatable => {
                f.write_str("driver image has no relocations and cannot load away from its linked base")
            }
            DriverError::Layout(e) => write!(f, "cannot lay out driver image: {e:?}"),
            DriverError::DelayImportsUnsupported => {
                f.write_str("delay-load imports are not supported for kernel drivers")
            }
            DriverError::BadImport(e) => write!(f, "invalid driver import table: {e}"),
        }
    }
}

/// Validated summary of a PE32+ native-subsystem driver image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriverImage {
    pub machine: u16,
    pub image_base: u64,
    pub size_of_image: u32,
    pub entry_rva: u32,
    pub subsystem: u16,
    pub dll_characteristics: u16,
    pub stack_reserve: u64,
    pub sections: u16,
    pub relocations: u32,
    /// True when the image has no base relocations and must load at image_base.
    pub fixed_base: bool,
    /// RVA of an exported DriverEntry, when the image exports one.
    pub driver_entry_export: Option<u32>,
    pub imports: Vec<DriverImport>,
}

/// A laid-out, relocated driver image ready for import patching.
#[derive(Clone, Debug)]
pub struct MappedImage {
    pub driver: DriverImage,
    pub image: Vec<u8>,
    pub protections: Vec<Protection>,
    pub relocations_applied: usize,
}

fn collect_imports(pe: &PeFile<'_>) -> Result<Vec<DriverImport>, DriverError> {
    if pe.directory(dir::DELAY_IMPORT).is_present() {
        return Err(DriverError::DelayImportsUnsupported);
    }
    let mut out = Vec::new();
    let descriptors = pe.imports().map_err(DriverError::BadImport)?;
    for d in descriptors {
        let d = d.map_err(DriverError::BadImport)?;
        for e in d.entries() {
            let e = e.map_err(DriverError::BadImport)?;
            let (symbol, iat_rva) = match e {
                ImportEntry::ByName { name, iat_rva, .. } => (ImportSymbol::Name(String::from(name)), iat_rva),
                ImportEntry::ByOrdinal { ordinal, iat_rva } => (ImportSymbol::Ordinal(ordinal), iat_rva),
            };
            out.push(DriverImport { module: String::from(d.dll), symbol, iat_rva });
        }
    }
    Ok(out)
}

/// Validates a PE32+ kernel driver and returns its load summary.
///
/// Checks, in order: PE32+ structural parse, x86-64 machine, NATIVE (1)
/// subsystem, executable image flag, size limit, no writable executable
/// pages, non-zero entry point in an executable section, only DIR64 base
/// relocations, no delay imports, and a readable import table. Import
/// symbols themselves are resolved separately by `resolve_imports`.
pub fn validate(bytes: &[u8]) -> Result<DriverImage, DriverError> {
    let pe = PeFile::parse(bytes).map_err(DriverError::Parse)?;
    if pe.machine() != MACHINE_AMD64 {
        return Err(DriverError::BadArchitecture(pe.machine()));
    }
    let subsystem = pe.optional().subsystem;
    if subsystem != crate::abi::IMAGE_SUBSYSTEM_NATIVE {
        return Err(DriverError::BadSubsystem(subsystem));
    }
    if pe.coff().characteristics & IMAGE_FILE_EXECUTABLE_IMAGE == 0 {
        return Err(DriverError::NotExecutable);
    }
    let size = pe.size_of_image();
    if size > MAX_DRIVER_IMAGE {
        return Err(DriverError::TooLarge(size));
    }
    image::protections(&pe)?;
    let entry = pe.entry_point();
    if entry == 0 {
        return Err(DriverError::NoEntryPoint);
    }
    match pe.section_for_rva(entry) {
        Some(s) if s.is_executable() => {}
        _ => return Err(DriverError::EntryNotExecutable(entry)),
    }
    let mut relocations = 0u32;
    for r in pe.relocations()? {
        let r = r?;
        match r.kind {
            RelocationKind::Absolute => {}
            RelocationKind::Dir64 => relocations += 1,
            RelocationKind::HighLow => return Err(DriverError::BadRelocation(3)),
            RelocationKind::Other(kind) => return Err(DriverError::BadRelocation(kind)),
        }
    }
    let fixed_base = !image::relocatable(&pe);
    if fixed_base && relocations != 0 {
        // relocatable() is false only when no relocation directory is
        // present (or relocations are stripped), so this is defensive.
        return Err(DriverError::NotRelocatable);
    }
    let imports = collect_imports(&pe)?;
    let driver_entry_export = match pe.exports()? {
        Some(exports) => match exports.by_name("DriverEntry")? {
            Some(e) => match e.target {
                fernt_pe::ExportTarget::Rva(rva) => Some(rva),
                fernt_pe::ExportTarget::Forwarder { .. } => None,
            },
            None => None,
        },
        None => None,
    };
    Ok(DriverImage {
        machine: pe.machine(),
        image_base: pe.image_base(),
        size_of_image: size,
        entry_rva: entry,
        subsystem,
        dll_characteristics: pe.optional().dll_characteristics,
        stack_reserve: pe.optional().size_of_stack_reserve,
        sections: pe.coff().number_of_sections,
        relocations,
        fixed_base,
        driver_entry_export,
        imports,
    })
}

/// Lays out and relocates a validated driver image at `base`.
///
/// `base` must be the image's linked base when `validate` reports
/// `fixed_base`. Protections keep W^X and are returned for the host to
/// apply after imports are patched.
pub fn map_image(bytes: &[u8], base: u64) -> Result<MappedImage, DriverError> {
    let driver = validate(bytes)?;
    let pe = PeFile::parse(bytes)?;
    let protections = image::protections(&pe)?;
    let mut image = image::layout(&pe)?;
    let relocations_applied = image::relocate(&pe, &mut image, base).map_err(|e| match e {
        ImageError::NotRelocatable => DriverError::NotRelocatable,
        other => DriverError::Layout(other),
    })?;
    Ok(MappedImage { driver, image, protections, relocations_applied })
}

/// Patches one 8-byte IAT slot in a laid-out PE32+ image.
pub fn write_import(image: &mut [u8], iat_rva: u32, address: u64) -> bool {
    let Some(slot) = image.get_mut(iat_rva as usize..iat_rva as usize + 8) else { return false };
    slot.copy_from_slice(&address.to_le_bytes());
    true
}

/// Converts a driver import error into its NTSTATUS.
pub fn import_status(e: &ImportError) -> u32 {
    match e {
        ImportError::UnknownSymbol { .. } => STATUS_ENTRYPOINT_NOT_FOUND,
        _ => STATUS_NOT_SUPPORTED,
    }
}
