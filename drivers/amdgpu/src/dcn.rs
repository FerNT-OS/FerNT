// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! DCN HUBP primary-surface register value helpers.
//!
//! These helpers validate geometry, pitch alignment and address bounds and
//! produce the register values the kernel's `AmdDcnDisplay` writes. They do
//! not enable display clocks, OTG or the panel link and have not been
//! validated on AMD hardware. The pitch field keeps the convention already
//! used by FerNT's DCN surface code (pixel pitch minus one, with the pixel
//! pitch rounded up so bytes per row are 256-byte aligned); confirm it
//! against the target ASIC programming guide before enabling DCN modesetting.

/// DCN HUBP linear surface pitch alignment in bytes.
pub const PITCH_ALIGN_BYTES: u32 = 256;
/// Required alignment of the primary surface base address.
pub const SURFACE_ADDR_ALIGN: u64 = 256;
/// Largest width or height encodable in the 16-bit size fields.
pub const MAX_DIMENSION: u32 = 0xFFFF + 1;

/// Reason surface parameters were rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SurfaceError {
    /// Zero or over-large width/height/pitch.
    InvalidGeometry,
    /// Unsupported pixel size or pitch smaller than the row.
    InvalidPitch,
    /// Surface base address is zero or not 256-byte aligned.
    InvalidAddress,
    /// Address or stride arithmetic overflowed.
    Overflow,
}

/// Encoded values for the DCN HUBP primary-surface registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DcnSurfaceProgram {
    pub addr_lo: u32,
    pub addr_hi: u32,
    /// Value for the HUBP surface pitch register (pixel pitch minus one).
    pub pitch: u32,
    /// Aligned row pitch in bytes.
    pub pitch_bytes: u32,
    /// Value for the HUBP surface size register.
    pub size: u32,
}

/// Aligns a 32-bpp linear width/pitch to a DCN 256-byte row pitch and returns
/// the aligned pitch in pixels.
pub fn align_pitch_pixels_32bpp(width: u32, pitch_px: u32) -> Result<u32, SurfaceError> {
    if width == 0 || width > MAX_DIMENSION || pitch_px < width {
        return Err(SurfaceError::InvalidGeometry);
    }
    let bytes = pitch_px.checked_mul(4).ok_or(SurfaceError::Overflow)?;
    let aligned = bytes.checked_add(PITCH_ALIGN_BYTES - 1).ok_or(SurfaceError::Overflow)? & !(PITCH_ALIGN_BYTES - 1);
    if aligned == 0 {
        return Err(SurfaceError::InvalidPitch);
    }
    Ok(aligned / 4)
}

/// Validates and encodes a 32-bpp linear primary surface for DCN HUBP.
pub fn encode_primary_surface_32bpp(
    phys: u64,
    width: u32,
    height: u32,
    pitch_px: u32,
) -> Result<DcnSurfaceProgram, SurfaceError> {
    if width == 0 || height == 0 || width > MAX_DIMENSION || height > MAX_DIMENSION {
        return Err(SurfaceError::InvalidGeometry);
    }
    if phys == 0 || !phys.is_multiple_of(SURFACE_ADDR_ALIGN) {
        return Err(SurfaceError::InvalidAddress);
    }
    let aligned_pitch_px = align_pitch_pixels_32bpp(width, pitch_px)?;
    let pitch_bytes = aligned_pitch_px.checked_mul(4).ok_or(SurfaceError::Overflow)?;
    let span = u64::from(pitch_bytes).checked_mul(u64::from(height)).ok_or(SurfaceError::Overflow)?;
    phys.checked_add(span).ok_or(SurfaceError::Overflow)?;
    Ok(DcnSurfaceProgram {
        addr_lo: phys as u32,
        addr_hi: (phys >> 32) as u32,
        pitch: aligned_pitch_px - 1,
        pitch_bytes,
        size: ((height - 1) << 16) | (width - 1),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aligns_pitch_to_256_bytes() {
        assert_eq!(align_pitch_pixels_32bpp(1920, 1920), Ok(1920));
        assert_eq!(align_pitch_pixels_32bpp(1366, 1366), Ok(1408));
        assert_eq!(align_pitch_pixels_32bpp(1, 1), Ok(64));
        assert_eq!(align_pitch_pixels_32bpp(0, 64), Err(SurfaceError::InvalidGeometry));
        assert_eq!(align_pitch_pixels_32bpp(64, 63), Err(SurfaceError::InvalidGeometry));
        assert_eq!(align_pitch_pixels_32bpp(MAX_DIMENSION + 1, MAX_DIMENSION + 1), Err(SurfaceError::InvalidGeometry));
        assert_eq!(align_pitch_pixels_32bpp(64, u32::MAX), Err(SurfaceError::Overflow));
        assert_eq!(align_pitch_pixels_32bpp(64, u32::MAX / 4 + 1), Err(SurfaceError::Overflow));
    }

    #[test]
    fn encodes_surface_registers_with_bounds_checks() {
        let program = encode_primary_surface_32bpp(0x1_0000_0000, 1920, 1080, 1920).unwrap();
        assert_eq!(program.addr_lo, 0);
        assert_eq!(program.addr_hi, 1);
        assert_eq!(program.pitch, 1919);
        assert_eq!(program.pitch_bytes, 7680);
        assert_eq!(program.size, (1079 << 16) | 1919);
        let narrow = encode_primary_surface_32bpp(0x2000, 1366, 768, 1366).unwrap();
        assert_eq!(narrow.pitch, 1407);
        assert_eq!(narrow.pitch_bytes, 5632);
        assert_eq!(narrow.addr_lo, 0x2000);
        assert_eq!(narrow.addr_hi, 0);
        assert_eq!(encode_primary_surface_32bpp(0, 640, 480, 640), Err(SurfaceError::InvalidAddress));
        assert_eq!(encode_primary_surface_32bpp(0x2001, 640, 480, 640), Err(SurfaceError::InvalidAddress));
        assert_eq!(encode_primary_surface_32bpp(0x2000, 0, 480, 640), Err(SurfaceError::InvalidGeometry));
        assert_eq!(
            encode_primary_surface_32bpp(0x2000, 640, MAX_DIMENSION + 1, 640),
            Err(SurfaceError::InvalidGeometry)
        );
        assert_eq!(encode_primary_surface_32bpp(0x2000, 640, 480, 639), Err(SurfaceError::InvalidGeometry));
        assert_eq!(encode_primary_surface_32bpp(u64::MAX & !0xFF, 640, 480, 640), Err(SurfaceError::Overflow));
    }
}
