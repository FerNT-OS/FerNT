// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Windows kernel driver (.sys) image validation and kernel import contracts.
//!
//! This crate is the hardware-independent core of FerNT's Win32 driver host.
//! It validates PE32+ native-subsystem driver images, lays them out and
//! relocates them, resolves their imports against the small explicit list of
//! kernel exports FerNT's user-mode driver host can provide, and documents
//! the Windows x64 ABI layouts the host uses. Anything outside that subset is
//! reported as unsupported; a real Windows driver is never silently accepted
//! with invented kernel semantics.

#![no_std]

extern crate alloc;

pub mod abi;
mod image;
mod imports;
pub mod service;

pub use image::{import_status, map_image, validate, write_import, DriverError, DriverImage, MappedImage};
pub use imports::{
    resolve_import, resolve_imports, DriverImport, ImportError, ImportSymbol, KernelApi, KernelModule, ResolvedImport,
};
