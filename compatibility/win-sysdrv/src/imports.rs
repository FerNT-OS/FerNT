// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Kernel import module classification and the explicit shim allowlist.

use alloc::string::String;
use core::fmt;

/// Kernel subsystems a Windows driver can import from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KernelModule {
    /// `ntoskrnl.exe` and its kernel aliases.
    NtOsKernel,
    /// `hal.dll`.
    Hal,
    /// Kernel Mode Driver Framework (`wdfldr.sys` / `wdf01000.sys`).
    Wdf,
}

/// One imported symbol of a driver image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImportSymbol {
    Name(String),
    Ordinal(u16),
}

impl ImportSymbol {
    pub fn describe(&self) -> String {
        match self {
            ImportSymbol::Name(name) => name.clone(),
            ImportSymbol::Ordinal(ordinal) => alloc::format!("#{ordinal}"),
        }
    }
}

/// One import of a driver image, with the IAT slot to patch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriverImport {
    pub module: String,
    pub symbol: ImportSymbol,
    pub iat_rva: u32,
}

/// Kernel functions FerNT's driver host implements as shims.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KernelApi {
    DbgPrint,
    DbgPrintEx,
    IoCreateDevice,
    IoDeleteDevice,
    IoCallDriver,
    IoCompleteRequest,
    IoCreateSymbolicLink,
    IoDeleteSymbolicLink,
    ExAllocatePoolWithTag,
    ExAllocatePool2,
    ExFreePool,
    ExFreePoolWithTag,
    RtlZeroMemory,
    RtlCopyMemory,
    RtlMoveMemory,
    RtlFillMemory,
    RtlInitUnicodeString,
    RtlInitAnsiString,
    KeGetCurrentIrql,
}

impl KernelApi {
    pub const fn name(self) -> &'static str {
        match self {
            KernelApi::DbgPrint => "DbgPrint",
            KernelApi::DbgPrintEx => "DbgPrintEx",
            KernelApi::IoCreateDevice => "IoCreateDevice",
            KernelApi::IoDeleteDevice => "IoDeleteDevice",
            KernelApi::IoCallDriver => "IoCallDriver",
            KernelApi::IoCompleteRequest => "IofCompleteRequest",
            KernelApi::IoCreateSymbolicLink => "IoCreateSymbolicLink",
            KernelApi::IoDeleteSymbolicLink => "IoDeleteSymbolicLink",
            KernelApi::ExAllocatePoolWithTag => "ExAllocatePoolWithTag",
            KernelApi::ExAllocatePool2 => "ExAllocatePool2",
            KernelApi::ExFreePool => "ExFreePool",
            KernelApi::ExFreePoolWithTag => "ExFreePoolWithTag",
            KernelApi::RtlZeroMemory => "RtlZeroMemory",
            KernelApi::RtlCopyMemory => "RtlCopyMemory",
            KernelApi::RtlMoveMemory => "RtlMoveMemory",
            KernelApi::RtlFillMemory => "RtlFillMemory",
            KernelApi::RtlInitUnicodeString => "RtlInitUnicodeString",
            KernelApi::RtlInitAnsiString => "RtlInitAnsiString",
            KernelApi::KeGetCurrentIrql => "KeGetCurrentIrql",
        }
    }

    fn from_name(name: &str) -> Option<KernelApi> {
        Some(match name {
            "DbgPrint" => KernelApi::DbgPrint,
            "DbgPrintEx" => KernelApi::DbgPrintEx,
            "IoCreateDevice" => KernelApi::IoCreateDevice,
            "IoDeleteDevice" => KernelApi::IoDeleteDevice,
            "IoCallDriver" => KernelApi::IoCallDriver,
            // The WDK header also spells the completion routine IoCompleteRequest;
            // the kernel exports it as IofCompleteRequest.
            "IofCompleteRequest" | "IoCompleteRequest" => KernelApi::IoCompleteRequest,
            "IoCreateSymbolicLink" => KernelApi::IoCreateSymbolicLink,
            "IoDeleteSymbolicLink" => KernelApi::IoDeleteSymbolicLink,
            "ExAllocatePoolWithTag" => KernelApi::ExAllocatePoolWithTag,
            "ExAllocatePool2" => KernelApi::ExAllocatePool2,
            "ExFreePool" => KernelApi::ExFreePool,
            "ExFreePoolWithTag" => KernelApi::ExFreePoolWithTag,
            "RtlZeroMemory" => KernelApi::RtlZeroMemory,
            "RtlCopyMemory" => KernelApi::RtlCopyMemory,
            "RtlMoveMemory" => KernelApi::RtlMoveMemory,
            "RtlFillMemory" => KernelApi::RtlFillMemory,
            "RtlInitUnicodeString" => KernelApi::RtlInitUnicodeString,
            "RtlInitAnsiString" => KernelApi::RtlInitAnsiString,
            "KeGetCurrentIrql" => KernelApi::KeGetCurrentIrql,
            _ => return None,
        })
    }
}

/// Classifies an import descriptor's DLL name.
pub fn classify_module(module: &str) -> Option<KernelModule> {
    let base = module.rsplit(['\\', '/']).next().unwrap_or(module).to_ascii_lowercase();
    match base.as_str() {
        "ntoskrnl.exe" | "ntoskrnl.sys" | "ntoskrnl" | "ntkrnlmp.exe" | "ntkrnlpa.exe" | "ntkrpamp.exe" => {
            Some(KernelModule::NtOsKernel)
        }
        "hal.dll" | "hal.sys" | "hal" => Some(KernelModule::Hal),
        "wdfldr.sys" | "wdfldr.dll" | "wdfldr" | "wdf01000.sys" | "wdf01000" => Some(KernelModule::Wdf),
        _ => None,
    }
}

/// A resolved import ready to be patched into the IAT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedImport {
    pub module: String,
    pub symbol: ImportSymbol,
    pub api: KernelApi,
    pub iat_rva: u32,
}

/// Why a driver import cannot be bound by FerNT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImportError {
    /// The import names a DLL that is not a Windows kernel component FerNT knows.
    UnsupportedModule { module: String },
    /// WDF/KMDF is recognized but no framework semantics exist on FerNT.
    UnsupportedFramework { module: String, symbol: String },
    /// A kernel module import is by ordinal; there is no ordinal table.
    UnsupportedOrdinal { module: String, ordinal: u16 },
    /// The kernel module exists on Windows but FerNT does not shim this export.
    UnknownSymbol { module: String, symbol: String },
}

impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ImportError::UnsupportedModule { module } => {
                write!(f, "import module {module} is not a supported Windows kernel module")
            }
            ImportError::UnsupportedFramework { module, symbol } => {
                write!(f, "WDF/KMDF framework import {module}!{symbol} is not implemented")
            }
            ImportError::UnsupportedOrdinal { module, ordinal } => {
                write!(f, "ordinal kernel import {module}!#{ordinal} is not supported (no kernel ordinal table)")
            }
            ImportError::UnknownSymbol { module, symbol } => {
                write!(f, "kernel import {module}!{symbol} is not implemented by the FerNT driver host")
            }
        }
    }
}

/// Resolves one driver import against the explicit shim allowlist.
pub fn resolve_import(import: &DriverImport) -> Result<ResolvedImport, ImportError> {
    let module = import.module.clone();
    let symbol_desc = import.symbol.describe();
    match classify_module(&module) {
        None => Err(ImportError::UnsupportedModule { module }),
        Some(KernelModule::Wdf) => Err(ImportError::UnsupportedFramework { module, symbol: symbol_desc }),
        Some(KernelModule::Hal) => match import.symbol {
            ImportSymbol::Ordinal(ordinal) => Err(ImportError::UnsupportedOrdinal { module, ordinal }),
            ImportSymbol::Name(_) => Err(ImportError::UnknownSymbol { module, symbol: symbol_desc }),
        },
        Some(KernelModule::NtOsKernel) => match &import.symbol {
            ImportSymbol::Ordinal(ordinal) => Err(ImportError::UnsupportedOrdinal { module, ordinal: *ordinal }),
            ImportSymbol::Name(name) => match KernelApi::from_name(name) {
                Some(api) => Ok(ResolvedImport { module, symbol: import.symbol.clone(), api, iat_rva: import.iat_rva }),
                None => Err(ImportError::UnknownSymbol { module, symbol: symbol_desc }),
            },
        },
    }
}

/// Resolves every import, reporting the first unsupported one in image order.
pub fn resolve_imports(imports: &[DriverImport]) -> Result<alloc::vec::Vec<ResolvedImport>, ImportError> {
    let mut out = alloc::vec::Vec::with_capacity(imports.len());
    for import in imports {
        out.push(resolve_import(import)?);
    }
    Ok(out)
}
