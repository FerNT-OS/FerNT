// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Shared GPU copy-engine contract for the compositor and kernel drivers.
//!
//! The UEFI GOP framebuffer stays the display fallback until a vendor engine
//! passes its bounded self-test. This crate holds only the common request
//! type, the [`GpuCopyEngine`] trait and the fallback-selection policy; AMD
//! SDMA and NVIDIA CE bring-up live in the vendor drivers.

#![no_std]
#![forbid(unsafe_code)]

/// Failures reported by a GPU copy engine or its bring-up path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyError {
    /// No bring-up path for this architecture was compiled or implemented.
    Unsupported,
    /// The engine has not completed bring-up and self-test.
    NotReady,
    /// The copy request is empty, unaligned or overflows its stride/size.
    InvalidArgument,
    /// A bounded polling timeout expired.
    Timeout,
    /// The engine reported an error after a command was submitted.
    Hardware,
}

/// A rectangle copy from a linear source buffer into a framebuffer surface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CopyRequest {
    /// GPU-visible physical or bus address of the source bytes.
    pub src_phys: u64,
    /// Source bytes per row.
    pub src_stride: u32,
    /// GPU-visible physical or bus address of the destination surface.
    pub dst_phys: u64,
    /// Destination bytes per row.
    pub dst_stride: u32,
    /// Rectangle width in pixels.
    pub width: u32,
    /// Rectangle height in pixels.
    pub height: u32,
    /// Bytes per pixel (1, 2 or 4).
    pub bytes_per_pixel: u8,
}

impl CopyRequest {
    /// Checks the rectangle, strides and address arithmetic before a driver
    /// builds a packet or submits it to hardware.
    pub fn validate(&self) -> Result<(), CopyError> {
        if self.width == 0 || self.height == 0 || !matches!(self.bytes_per_pixel, 1 | 2 | 4) {
            return Err(CopyError::InvalidArgument);
        }
        let row_bytes = self.width.checked_mul(u32::from(self.bytes_per_pixel)).ok_or(CopyError::InvalidArgument)?;
        if self.src_stride < row_bytes || self.dst_stride < row_bytes {
            return Err(CopyError::InvalidArgument);
        }
        let src_span =
            u64::from(self.src_stride).checked_mul(u64::from(self.height)).ok_or(CopyError::InvalidArgument)?;
        let dst_span =
            u64::from(self.dst_stride).checked_mul(u64::from(self.height)).ok_or(CopyError::InvalidArgument)?;
        self.src_phys.checked_add(src_span).ok_or(CopyError::InvalidArgument)?;
        self.dst_phys.checked_add(dst_span).ok_or(CopyError::InvalidArgument)?;
        if !self.src_phys.is_multiple_of(4) || !self.dst_phys.is_multiple_of(4) {
            return Err(CopyError::InvalidArgument);
        }
        Ok(())
    }
}

/// A vendor copy engine that can move a client buffer into the scanout or
/// framebuffer surface. It is only selected after [`Self::self_test`] writes
/// a sentinel/fence and observes completion within a bounded timeout.
pub trait GpuCopyEngine {
    /// Short vendor/driver name for diagnostics.
    fn name(&self) -> &'static str;

    /// Whether bring-up and self-test completed successfully.
    fn is_ready(&self) -> bool;

    /// Runs the bounded sentinel/fence test. Any failure keeps the engine out
    /// of the compositor path.
    fn self_test(&mut self) -> Result<(), CopyError>;

    /// Copies a validated linear buffer rectangle into the framebuffer.
    fn copy_buffer_to_fb(&mut self, request: &CopyRequest) -> Result<(), CopyError>;
}

/// Why the CPU/compositor path (and GOP scanout) remains selected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnavailableReason {
    NoSupportedGpu,
    FirmwareMissing,
    BringupUnsupported,
    BringupTimeout,
    SelfTestFailed,
}

impl UnavailableReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoSupportedGpu => "no supported GPU",
            Self::FirmwareMissing => "firmware files missing",
            Self::BringupUnsupported => "hardware bring-up not implemented",
            Self::BringupTimeout => "hardware initialization timed out",
            Self::SelfTestFailed => "copy-engine self-test failed",
        }
    }
}

/// Decision made after firmware loading and the optional engine self-test.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EngineSelection {
    pub use_gpu: bool,
    pub reason: Option<UnavailableReason>,
}

/// Selects the GPU path only after firmware loaded and a copy-engine
/// bring-up/self-test succeeded; otherwise returns the fallback reason.
pub fn select_engine(firmware_loaded: bool, bringup: Result<(), CopyError>) -> EngineSelection {
    if !firmware_loaded {
        return EngineSelection { use_gpu: false, reason: Some(UnavailableReason::FirmwareMissing) };
    }
    match bringup {
        Ok(()) => EngineSelection { use_gpu: true, reason: None },
        Err(CopyError::Unsupported | CopyError::NotReady) => {
            EngineSelection { use_gpu: false, reason: Some(UnavailableReason::BringupUnsupported) }
        }
        Err(CopyError::Timeout) => EngineSelection { use_gpu: false, reason: Some(UnavailableReason::BringupTimeout) },
        Err(CopyError::InvalidArgument | CopyError::Hardware) => {
            EngineSelection { use_gpu: false, reason: Some(UnavailableReason::SelfTestFailed) }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_validation_checks_bounds_and_overflows() {
        let ok = CopyRequest {
            src_phys: 0x1000,
            src_stride: 64,
            dst_phys: 0x2000,
            dst_stride: 64,
            width: 16,
            height: 4,
            bytes_per_pixel: 4,
        };
        assert_eq!(ok.validate(), Ok(()));
        let mut bad = ok;
        bad.width = 0;
        assert_eq!(bad.validate(), Err(CopyError::InvalidArgument));
        let mut bad = ok;
        bad.src_stride = 32;
        assert_eq!(bad.validate(), Err(CopyError::InvalidArgument));
        let mut bad = ok;
        bad.bytes_per_pixel = 3;
        assert_eq!(bad.validate(), Err(CopyError::InvalidArgument));
        let mut bad = ok;
        bad.src_phys = 2;
        assert_eq!(bad.validate(), Err(CopyError::InvalidArgument));
        let mut bad = ok;
        bad.src_phys = u64::MAX - 3;
        assert_eq!(bad.validate(), Err(CopyError::InvalidArgument));
    }

    #[test]
    fn fallback_selection_is_explicit() {
        let missing = select_engine(false, Ok(()));
        assert!(!missing.use_gpu);
        assert_eq!(missing.reason, Some(UnavailableReason::FirmwareMissing));
        let unsupported = select_engine(true, Err(CopyError::Unsupported));
        assert!(!unsupported.use_gpu);
        assert_eq!(unsupported.reason, Some(UnavailableReason::BringupUnsupported));
        let timeout = select_engine(true, Err(CopyError::Timeout));
        assert_eq!(timeout.reason, Some(UnavailableReason::BringupTimeout));
        let failed = select_engine(true, Err(CopyError::Hardware));
        assert_eq!(failed.reason, Some(UnavailableReason::SelfTestFailed));
        let ready = select_engine(true, Ok(()));
        assert!(ready.use_gpu);
        assert_eq!(ready.reason, None);
        assert!(!UnavailableReason::SelfTestFailed.as_str().is_empty());
    }
}
