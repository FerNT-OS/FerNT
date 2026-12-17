// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Shared GPU copy-engine contract for the compositor and kernel drivers.
//!
//! The UEFI GOP framebuffer stays the display fallback until a vendor engine
//! passes its bounded self-test. This crate holds the common request type,
//! the [`GpuCopyEngine`] trait, the fallback-selection policy and host-tested
//! GPU memory-management primitives (apertures, leaf page tables, GPUVM/GART
//! mapping, buffer heap and DMA window bounds). AMD SDMA and NVIDIA CE
//! bring-up live in the vendor drivers.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod memory;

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
    /// No contiguous DMA memory was available for a transfer.
    NoMemory,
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

/// A rectangle fill on a linear framebuffer surface with one constant
/// pattern (the engine's fill packet repeated across every pixel).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FillRequest {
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
    /// Pixel pattern in the destination's format (the low bits used by the
    /// engine's 32-bit fill value).
    pub color: u32,
}

impl FillRequest {
    /// Checks the rectangle, stride, alignment and address arithmetic before
    /// a driver builds a fill packet. Rows are 4-byte aligned so the fill
    /// packet's byte count is a whole number of dwords.
    pub fn validate(&self) -> Result<(), CopyError> {
        if self.width == 0 || self.height == 0 || !matches!(self.bytes_per_pixel, 1 | 2 | 4) {
            return Err(CopyError::InvalidArgument);
        }
        let row_bytes = self.width.checked_mul(u32::from(self.bytes_per_pixel)).ok_or(CopyError::InvalidArgument)?;
        if self.dst_stride < row_bytes || !row_bytes.is_multiple_of(4) {
            return Err(CopyError::InvalidArgument);
        }
        let span = u64::from(self.dst_stride).checked_mul(u64::from(self.height)).ok_or(CopyError::InvalidArgument)?;
        self.dst_phys.checked_add(span).ok_or(CopyError::InvalidArgument)?;
        if !self.dst_phys.is_multiple_of(4) {
            return Err(CopyError::InvalidArgument);
        }
        Ok(())
    }
}

/// Converts a canonical 0x00RRGGBB pixel to the framebuffer's byte order
/// (and back: the mapping is its own inverse). The top byte is dropped for
/// RGBX devices, matching the boot graphics presenter.
#[inline]
pub const fn canonical_to_device(pixel: u32, rgb: bool) -> u32 {
    if rgb {
        (pixel & 0x00FF00) | ((pixel >> 16) & 0xFF) | ((pixel & 0xFF) << 16)
    } else {
        pixel
    }
}

/// A linear framebuffer surface the native render backend can address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinearSurface {
    /// GPU-visible physical or bus address of pixel (0, 0).
    pub phys: u64,
    /// Bytes between consecutive rows (including padding).
    pub stride_bytes: u32,
    /// Surface width in pixels.
    pub width: u32,
    /// Surface height in pixels.
    pub height: u32,
    /// Bytes per pixel (1, 2 or 4).
    pub bytes_per_pixel: u8,
    /// RGBX byte order (true) or BGRX (false).
    pub rgb: bool,
}

impl LinearSurface {
    /// Validates the surface layout and that (x, y, w, h) lies inside it.
    pub fn validate_rect(&self, x: u32, y: u32, w: u32, h: u32) -> Result<(), CopyError> {
        if w == 0 || h == 0 || !matches!(self.bytes_per_pixel, 1 | 2 | 4) {
            return Err(CopyError::InvalidArgument);
        }
        let row_bytes = self.width.checked_mul(u32::from(self.bytes_per_pixel)).ok_or(CopyError::InvalidArgument)?;
        if self.stride_bytes < row_bytes {
            return Err(CopyError::InvalidArgument);
        }
        let right = x.checked_add(w).ok_or(CopyError::InvalidArgument)?;
        let bottom = y.checked_add(h).ok_or(CopyError::InvalidArgument)?;
        if right > self.width || bottom > self.height {
            return Err(CopyError::InvalidArgument);
        }
        Ok(())
    }

    /// GPU-visible address of the first byte of pixel (x, y).
    pub fn pixel_address(&self, x: u32, y: u32) -> Result<u64, CopyError> {
        if x >= self.width || y >= self.height {
            return Err(CopyError::InvalidArgument);
        }
        let offset = u64::from(y)
            .checked_mul(u64::from(self.stride_bytes))
            .and_then(|row| {
                u64::from(x).checked_mul(u64::from(self.bytes_per_pixel)).and_then(|column| row.checked_add(column))
            })
            .ok_or(CopyError::InvalidArgument)?;
        self.phys.checked_add(offset).ok_or(CopyError::InvalidArgument)
    }

    /// Builds a validated constant-colour fill request for rectangle
    /// (x, y, w, h) with a canonical 0x00RRGGBB colour.
    pub fn fill_request(&self, x: u32, y: u32, w: u32, h: u32, canonical_color: u32) -> Result<FillRequest, CopyError> {
        self.validate_rect(x, y, w, h)?;
        let request = FillRequest {
            dst_phys: self.pixel_address(x, y)?,
            dst_stride: self.stride_bytes,
            width: w,
            height: h,
            bytes_per_pixel: self.bytes_per_pixel,
            color: if self.bytes_per_pixel == 4 {
                canonical_to_device(canonical_color, self.rgb)
            } else {
                canonical_color
            },
        };
        request.validate()?;
        Ok(request)
    }

    /// Builds a validated rectangle copy request from a linear source at
    /// src_phys (stride src_stride bytes) into rectangle (x, y, w, h) of
    /// this surface.
    pub fn copy_request(
        &self,
        src_phys: u64,
        src_stride: u32,
        x: u32,
        y: u32,
        w: u32,
        h: u32,
    ) -> Result<CopyRequest, CopyError> {
        self.validate_rect(x, y, w, h)?;
        let request = CopyRequest {
            src_phys,
            src_stride,
            dst_phys: self.pixel_address(x, y)?,
            dst_stride: self.stride_bytes,
            width: w,
            height: h,
            bytes_per_pixel: self.bytes_per_pixel,
        };
        request.validate()?;
        Ok(request)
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

    /// Fills a rectangle with one constant pattern. Engines that have no
    /// fill packet report [`CopyError::Unsupported`] and the caller keeps
    /// using the CPU path.
    fn fill_fb(&mut self, request: &FillRequest) -> Result<(), CopyError> {
        request.validate()?;
        Err(CopyError::Unsupported)
    }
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

/// Which vendor engine a native render backend drives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenderVendor {
    Amd,
    Nvidia,
}

impl RenderVendor {
    /// Name of the native backend for this vendor.
    pub const fn backend_name(self) -> &'static str {
        match self {
            Self::Amd => "amdgpu-sdma0",
            Self::Nvidia => "nvidia-ce0",
        }
    }
}

/// The render backend chosen after firmware loading and bring-up: the
/// vendor's native engine only when its self-test passed, otherwise the
/// software CPU/GOP path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RenderBackend {
    pub native: bool,
    pub name: &'static str,
    pub reason: Option<UnavailableReason>,
}

/// Selects a render backend for a detected vendor, or the software path
/// when no supported GPU was found.
pub fn select_render_backend(
    vendor: Option<RenderVendor>,
    firmware_loaded: bool,
    bringup: Result<(), CopyError>,
) -> RenderBackend {
    if vendor.is_none() {
        return RenderBackend {
            native: false,
            name: "software (CPU/GOP)",
            reason: Some(UnavailableReason::NoSupportedGpu),
        };
    }
    let selection = select_engine(firmware_loaded, bringup);
    match (selection.use_gpu, vendor) {
        (true, Some(v)) => RenderBackend { native: true, name: v.backend_name(), reason: None },
        _ => RenderBackend { native: false, name: "software (CPU/GOP)", reason: selection.reason },
    }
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
        Err(CopyError::InvalidArgument | CopyError::Hardware | CopyError::NoMemory) => {
            EngineSelection { use_gpu: false, reason: Some(UnavailableReason::SelfTestFailed) }
        }
    }
}

/// Counters and selection state of the GPU runtime.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuntimeStats {
    pub firmware_loaded: bool,
    pub engine_ready: bool,
    pub fallback_reason: Option<UnavailableReason>,
    pub self_tests: u64,
    pub submitted: u64,
    pub fallbacks: u64,
    pub failures: u64,
}

/// Runtime that owns copy-engine selection, self-test gating and fallback.
///
/// It never silently sends a blit to an unverified engine: `copy_buffer_to_fb`
/// returns `NotReady` while the CPU/GOP fallback is selected, and demotes an
/// engine that fails after selection back to the fallback path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GpuRuntime {
    firmware_loaded: bool,
    selection: EngineSelection,
    stats: RuntimeStats,
}

impl GpuRuntime {
    pub const fn new() -> Self {
        Self {
            firmware_loaded: false,
            selection: EngineSelection { use_gpu: false, reason: Some(UnavailableReason::NoSupportedGpu) },
            stats: RuntimeStats {
                firmware_loaded: false,
                engine_ready: false,
                fallback_reason: Some(UnavailableReason::NoSupportedGpu),
                self_tests: 0,
                submitted: 0,
                fallbacks: 0,
                failures: 0,
            },
        }
    }

    /// Records whether a vendor firmware manifest was loaded. Without an
    /// activated bring-up result this selects the fallback path.
    pub fn set_firmware_loaded(&mut self, loaded: bool) {
        self.firmware_loaded = loaded;
        self.activate(Err(CopyError::Unsupported));
    }

    /// Applies a bring-up result and updates the visible runtime state.
    pub fn activate(&mut self, bringup: Result<(), CopyError>) {
        self.selection = select_engine(self.firmware_loaded, bringup);
        self.stats.firmware_loaded = self.firmware_loaded;
        self.stats.engine_ready = self.selection.use_gpu;
        self.stats.fallback_reason = self.selection.reason;
    }

    /// Runs the engine's bounded self-test as part of bring-up and selects it
    /// only if both bring-up and self-test succeed.
    pub fn bringup<E: GpuCopyEngine>(&mut self, engine: &mut E, bringup: Result<(), CopyError>) -> EngineSelection {
        self.stats.self_tests = self.stats.self_tests.saturating_add(1);
        let result = match bringup {
            Ok(()) => engine.self_test(),
            Err(error) => Err(error),
        };
        self.activate(result);
        self.selection
    }

    pub fn selection(&self) -> EngineSelection {
        self.selection
    }

    pub fn stats(&self) -> RuntimeStats {
        self.stats
    }

    /// Dispatches a framebuffer blit to the active engine, or returns
    /// `NotReady` so the caller uses the CPU/GOP fallback. A failing engine is
    /// demoted and requires a new self-test before use again.
    pub fn copy_buffer_to_fb<E: GpuCopyEngine>(
        &mut self,
        engine: &mut E,
        request: &CopyRequest,
    ) -> Result<(), CopyError> {
        request.validate()?;
        if !self.selection.use_gpu || !engine.is_ready() {
            self.stats.fallbacks = self.stats.fallbacks.saturating_add(1);
            return Err(CopyError::NotReady);
        }
        match engine.copy_buffer_to_fb(request) {
            Ok(()) => {
                self.stats.submitted = self.stats.submitted.saturating_add(1);
                Ok(())
            }
            Err(error) => {
                self.stats.failures = self.stats.failures.saturating_add(1);
                self.demote(error);
                Err(error)
            }
        }
    }

    /// Dispatches a constant-colour fill to the active engine with the same
    /// gating and demotion as [`copy_buffer_to_fb`](Self::copy_buffer_to_fb).
    pub fn fill_fb<E: GpuCopyEngine>(&mut self, engine: &mut E, request: &FillRequest) -> Result<(), CopyError> {
        request.validate()?;
        if !self.selection.use_gpu || !engine.is_ready() {
            self.stats.fallbacks = self.stats.fallbacks.saturating_add(1);
            return Err(CopyError::NotReady);
        }
        match engine.fill_fb(request) {
            Ok(()) => {
                self.stats.submitted = self.stats.submitted.saturating_add(1);
                Ok(())
            }
            Err(error) => {
                self.stats.failures = self.stats.failures.saturating_add(1);
                self.demote(error);
                Err(error)
            }
        }
    }

    fn demote(&mut self, error: CopyError) {
        let reason = match error {
            CopyError::Timeout => UnavailableReason::BringupTimeout,
            CopyError::InvalidArgument | CopyError::Hardware | CopyError::NoMemory => UnavailableReason::SelfTestFailed,
            CopyError::Unsupported | CopyError::NotReady => UnavailableReason::BringupUnsupported,
        };
        self.selection = EngineSelection { use_gpu: false, reason: Some(reason) };
        self.stats.engine_ready = false;
        self.stats.fallback_reason = Some(reason);
    }
}

impl Default for GpuRuntime {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn surface_geometry_builds_validated_requests() {
        let surface = LinearSurface {
            phys: 0x1000_0000,
            stride_bytes: 256,
            width: 60,
            height: 40,
            bytes_per_pixel: 4,
            rgb: true,
        };
        assert_eq!(canonical_to_device(0x0011_2233, false), 0x0011_2233);
        assert_eq!(canonical_to_device(0x0011_2233, true), 0x0033_2211);
        assert_eq!(canonical_to_device(0x0011_2233, true), canonical_to_device(0x0011_2233, true));
        assert_eq!(canonical_to_device(0xAA11_2233, true) & 0xFF00_0000, 0);
        assert_eq!(surface.pixel_address(0, 0), Ok(0x1000_0000));
        assert_eq!(surface.pixel_address(4, 2), Ok(0x1000_0000 + 512 + 16));
        assert_eq!(surface.pixel_address(60, 0), Err(CopyError::InvalidArgument));
        let fill = surface.fill_request(4, 2, 15, 3, 0x0011_2233).unwrap();
        assert_eq!(fill.dst_phys, 0x1000_0000 + 512 + 16);
        assert_eq!(fill.dst_stride, 256);
        assert_eq!(fill.width, 15);
        assert_eq!(fill.height, 3);
        assert_eq!(fill.color, 0x0033_2211);
        let copy = surface.copy_request(0x2000, 64, 4, 2, 16, 4).unwrap();
        assert_eq!(copy.dst_phys, 0x1000_0000 + 512 + 16);
        assert_eq!(copy.src_phys, 0x2000);
        assert_eq!(copy.src_stride, 64);
        assert_eq!(surface.fill_request(50, 0, 11, 1, 0), Err(CopyError::InvalidArgument));
        assert_eq!(surface.fill_request(0, 39, 4, 2, 0), Err(CopyError::InvalidArgument));
        assert_eq!(surface.fill_request(0, 0, 0, 1, 0), Err(CopyError::InvalidArgument));
        assert_eq!(surface.copy_request(0x2000, 32, 0, 0, 16, 1), Err(CopyError::InvalidArgument));
        let narrow = LinearSurface { width: 64, stride_bytes: 128, ..surface };
        assert_eq!(narrow.validate_rect(0, 0, 64, 40), Err(CopyError::InvalidArgument));
        let overflow = LinearSurface { phys: u64::MAX - 8, ..surface };
        assert_eq!(overflow.pixel_address(4, 1), Err(CopyError::InvalidArgument));
        let subword = LinearSurface { width: 10, stride_bytes: 40, bytes_per_pixel: 2, ..surface };
        assert_eq!(subword.fill_request(1, 1, 2, 1, 7), Err(CopyError::InvalidArgument));
        assert!(subword.fill_request(2, 1, 4, 1, 7).is_ok());
    }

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
    fn render_backend_selection_prefers_native_only_after_self_test() {
        let amd = select_render_backend(Some(RenderVendor::Amd), true, Ok(()));
        assert_eq!(amd, RenderBackend { native: true, name: "amdgpu-sdma0", reason: None });
        let nv = select_render_backend(Some(RenderVendor::Nvidia), true, Ok(()));
        assert_eq!(nv.native, true);
        assert_eq!(nv.name, "nvidia-ce0");
        let no_fw = select_render_backend(Some(RenderVendor::Amd), false, Ok(()));
        assert!(!no_fw.native);
        assert_eq!(no_fw.name, "software (CPU/GOP)");
        assert_eq!(no_fw.reason, Some(UnavailableReason::FirmwareMissing));
        let failed = select_render_backend(Some(RenderVendor::Nvidia), true, Err(CopyError::Timeout));
        assert!(!failed.native);
        assert_eq!(failed.reason, Some(UnavailableReason::BringupTimeout));
        let none = select_render_backend(None, true, Ok(()));
        assert!(!none.native);
        assert_eq!(none.reason, Some(UnavailableReason::NoSupportedGpu));
    }

    #[test]
    fn fill_request_validation_checks_bounds_and_alignment() {
        let ok = FillRequest {
            dst_phys: 0x2000,
            dst_stride: 64,
            width: 16,
            height: 4,
            bytes_per_pixel: 4,
            color: 0xFF00_00FF,
        };
        assert_eq!(ok.validate(), Ok(()));
        let mut bad = ok;
        bad.width = 0;
        assert_eq!(bad.validate(), Err(CopyError::InvalidArgument));
        let mut bad = ok;
        bad.dst_stride = 32;
        assert_eq!(bad.validate(), Err(CopyError::InvalidArgument));
        let mut bad = ok;
        bad.dst_phys = 2;
        assert_eq!(bad.validate(), Err(CopyError::InvalidArgument));
        let mut bad = ok;
        bad.width = 1;
        bad.bytes_per_pixel = 1;
        assert_eq!(bad.validate(), Err(CopyError::InvalidArgument));
        let mut bad = ok;
        bad.dst_phys = u64::MAX - 3;
        assert_eq!(bad.validate(), Err(CopyError::InvalidArgument));
    }

    #[test]
    fn runtime_gates_and_demotes_fill_requests() {
        struct FillMock {
            ready: bool,
            fill: Result<(), CopyError>,
        }
        impl GpuCopyEngine for FillMock {
            fn name(&self) -> &'static str {
                "fill-mock"
            }
            fn is_ready(&self) -> bool {
                self.ready
            }
            fn self_test(&mut self) -> Result<(), CopyError> {
                Ok(())
            }
            fn copy_buffer_to_fb(&mut self, request: &CopyRequest) -> Result<(), CopyError> {
                request.validate()
            }
            fn fill_fb(&mut self, request: &FillRequest) -> Result<(), CopyError> {
                request.validate()?;
                self.fill
            }
        }
        let req = FillRequest {
            dst_phys: 0x2000,
            dst_stride: 64,
            width: 16,
            height: 4,
            bytes_per_pixel: 4,
            color: 0x1122_3344,
        };
        let mut runtime = GpuRuntime::new();
        let mut engine = FillMock { ready: true, fill: Ok(()) };
        assert!(!runtime.bringup(&mut engine, Ok(())).use_gpu, "firmware missing keeps the CPU path");
        runtime.set_firmware_loaded(true);
        assert!(runtime.bringup(&mut engine, Ok(())).use_gpu);
        assert_eq!(runtime.fill_fb(&mut engine, &req), Ok(()));
        assert_eq!(runtime.stats().submitted, 1);
        engine.fill = Err(CopyError::Timeout);
        assert_eq!(runtime.fill_fb(&mut engine, &req), Err(CopyError::Timeout));
        assert!(!runtime.selection().use_gpu);
        assert_eq!(runtime.fill_fb(&mut engine, &req), Err(CopyError::NotReady));
        assert_eq!(runtime.stats().failures, 1);
        assert!(runtime.stats().fallbacks >= 1);
    }

    struct MockEngine {
        ready: bool,
        self_test: Result<(), CopyError>,
        copy: Result<(), CopyError>,
    }

    impl GpuCopyEngine for MockEngine {
        fn name(&self) -> &'static str {
            "mock"
        }
        fn is_ready(&self) -> bool {
            self.ready
        }
        fn self_test(&mut self) -> Result<(), CopyError> {
            self.self_test
        }
        fn copy_buffer_to_fb(&mut self, request: &CopyRequest) -> Result<(), CopyError> {
            request.validate()?;
            self.copy
        }
    }

    fn request() -> CopyRequest {
        CopyRequest {
            src_phys: 0x1000,
            src_stride: 64,
            dst_phys: 0x2000,
            dst_stride: 64,
            width: 16,
            height: 4,
            bytes_per_pixel: 4,
        }
    }

    #[test]
    fn runtime_requires_bringup_and_self_test_then_demotes_failures() {
        let mut runtime = GpuRuntime::new();
        assert_eq!(runtime.stats().fallback_reason, Some(UnavailableReason::NoSupportedGpu));
        runtime.set_firmware_loaded(false);
        assert_eq!(runtime.selection().reason, Some(UnavailableReason::FirmwareMissing));
        runtime.set_firmware_loaded(true);
        assert_eq!(runtime.selection().reason, Some(UnavailableReason::BringupUnsupported));

        let mut engine = MockEngine { ready: true, self_test: Err(CopyError::Timeout), copy: Ok(()) };
        assert_eq!(runtime.bringup(&mut engine, Ok(())).reason, Some(UnavailableReason::BringupTimeout));
        assert_eq!(runtime.copy_buffer_to_fb(&mut engine, &request()), Err(CopyError::NotReady));
        assert_eq!(runtime.stats().self_tests, 1);
        assert_eq!(runtime.stats().fallbacks, 1);

        engine.self_test = Ok(());
        assert!(runtime.bringup(&mut engine, Ok(())).use_gpu);
        assert_eq!(runtime.copy_buffer_to_fb(&mut engine, &request()), Ok(()));
        assert_eq!(runtime.stats().submitted, 1);

        engine.copy = Err(CopyError::Hardware);
        assert_eq!(runtime.copy_buffer_to_fb(&mut engine, &request()), Err(CopyError::Hardware));
        assert_eq!(runtime.stats().failures, 1);
        assert_eq!(runtime.selection().reason, Some(UnavailableReason::SelfTestFailed));
        assert_eq!(runtime.copy_buffer_to_fb(&mut engine, &request()), Err(CopyError::NotReady));
        assert_eq!(runtime.stats().fallbacks, 2);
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
