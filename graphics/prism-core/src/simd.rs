// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! SSE2 pixel kernels for the PRISM software path.
//!
//! The user target (`x86_64-unknown-none`) has no auto-vectorizer and no
//! `sse2` target feature enabled, so the equivalent scalar loops process one
//! pixel or two pixels at a time. These explicit kernels handle four pixels
//! per 16-byte load/store on x86-64 System V targets and fall back to the
//! same scalar operations elsewhere. Only caller-saved registers and
//! unaligned accesses are used.

#[cfg(all(target_arch = "x86_64", not(target_os = "windows")))]
use core::arch::global_asm;

#[cfg(all(target_arch = "x86_64", not(target_os = "windows")))]
global_asm!(
    r#"
    .section .text.fernt_prism_mask_xrgb4,"ax",@progbits
    .globl fernt_prism_mask_xrgb4
    .type fernt_prism_mask_xrgb4,@function
fernt_prism_mask_xrgb4:
    mov eax, 0x00FFFFFF
    movd xmm1, eax
    pshufd xmm1, xmm1, 0
1:
    cmp rdx, 4
    jb 2f
    movdqu xmm0, [rsi]
    pand xmm0, xmm1
    movdqu [rdi], xmm0
    add rdi, 16
    add rsi, 16
    sub rdx, 4
    jmp 1b
2:
    ret
    .size fernt_prism_mask_xrgb4, . - fernt_prism_mask_xrgb4

    .section .text.fernt_prism_convert_rgbx4,"ax",@progbits
    .globl fernt_prism_convert_rgbx4
    .type fernt_prism_convert_rgbx4,@function
fernt_prism_convert_rgbx4:
    mov eax, 0x00FF00FF
    movd xmm4, eax
    pshufd xmm4, xmm4, 0
    mov eax, 0x0000FF00
    movd xmm5, eax
    pshufd xmm5, xmm5, 0
    mov eax, 0x000000FF
    movd xmm6, eax
    pshufd xmm6, xmm6, 0
1:
    cmp rdx, 4
    jb 2f
    movdqu xmm0, [rsi]
    movdqa xmm1, xmm0
    pand xmm1, xmm4
    pslld xmm1, 16
    movdqa xmm2, xmm0
    pand xmm2, xmm5
    psrld xmm0, 16
    pand xmm0, xmm6
    por xmm1, xmm2
    por xmm1, xmm0
    movdqu [rdi], xmm1
    add rdi, 16
    add rsi, 16
    sub rdx, 4
    jmp 1b

    .section .text.fernt_prism_tint4,"ax",@progbits
    .globl fernt_prism_tint4
    .type fernt_prism_tint4,@function
fernt_prism_tint4:
    mov eax, ecx
    shl eax, 16
    or eax, ecx
    movd xmm7, eax
    pshufd xmm7, xmm7, 0
    mov eax, 256
    sub eax, ecx
    mov ecx, eax
    shl eax, 16
    or eax, ecx
    movd xmm8, eax
    pshufd xmm8, xmm8, 0
    pxor xmm9, xmm9
    mov eax, 0x00FFFFFF
    movd xmm10, eax
    pshufd xmm10, xmm10, 0
1:
    cmp rdx, 4
    jb 2f
    movdqu xmm0, [rdi]
    movdqu xmm1, [rsi]
    movdqa xmm2, xmm0
    movdqa xmm3, xmm0
    punpcklbw xmm2, xmm9
    punpckhbw xmm3, xmm9
    movdqa xmm4, xmm1
    movdqa xmm5, xmm1
    punpcklbw xmm4, xmm9
    punpckhbw xmm5, xmm9
    pmullw xmm2, xmm8
    pmullw xmm3, xmm8
    pmullw xmm4, xmm7
    pmullw xmm5, xmm7
    paddw xmm2, xmm4
    paddw xmm3, xmm5
    psrlw xmm2, 8
    psrlw xmm3, 8
    packuswb xmm2, xmm3
    pand xmm2, xmm10
    movdqu [rdi], xmm2
    add rdi, 16
    add rsi, 16
    sub rdx, 4
    jmp 1b
2:
    ret
    .size fernt_prism_tint4, . - fernt_prism_tint4

    .section .text.fernt_prism_tint_solid4,"ax",@progbits
    .globl fernt_prism_tint_solid4
    .type fernt_prism_tint_solid4,@function
fernt_prism_tint_solid4:
    mov eax, ecx
    shl eax, 16
    or eax, ecx
    movd xmm7, eax
    pshufd xmm7, xmm7, 0
    mov eax, 256
    sub eax, ecx
    mov ecx, eax
    shl eax, 16
    or eax, ecx
    movd xmm8, eax
    pshufd xmm8, xmm8, 0
    pxor xmm9, xmm9
    movd xmm4, edx
    pshufd xmm4, xmm4, 0
    punpcklbw xmm4, xmm9
    pmullw xmm4, xmm7
    mov eax, 0x00FFFFFF
    movd xmm10, eax
    pshufd xmm10, xmm10, 0
1:
    cmp rsi, 4
    jb 2f
    movdqu xmm0, [rdi]
    movdqa xmm1, xmm0
    movdqa xmm2, xmm0
    punpcklbw xmm1, xmm9
    punpckhbw xmm2, xmm9
    pmullw xmm1, xmm8
    pmullw xmm2, xmm8
    paddw xmm1, xmm4
    paddw xmm2, xmm4
    psrlw xmm1, 8
    psrlw xmm2, 8
    packuswb xmm1, xmm2
    pand xmm1, xmm10
    movdqu [rdi], xmm1
    add rdi, 16
    sub rsi, 4
    jmp 1b
2:
    ret
    .size fernt_prism_tint_solid4, . - fernt_prism_tint_solid4

    .section .text.fernt_prism_over4,"ax",@progbits
    .globl fernt_prism_over4
    .type fernt_prism_over4,@function
fernt_prism_over4:
    mov eax, ecx
    shl eax, 16
    or eax, ecx
    movd xmm7, eax
    pshufd xmm7, xmm7, 0
    mov eax, 0x00FF00FF
    movd xmm9, eax
    pshufd xmm9, xmm9, 0
    mov eax, 0x007F007F
    movd xmm10, eax
    pshufd xmm10, xmm10, 0
    mov eax, 0x80818081
    movd xmm12, eax
    pshufd xmm12, xmm12, 0
    mov eax, 0x00FFFFFF
    movd xmm13, eax
    pshufd xmm13, xmm13, 0
    pxor xmm11, xmm11
1:
    cmp rdx, 4
    jb 2f
    movdqu xmm0, [rdi]
    movdqu xmm1, [rsi]
    movdqa xmm2, xmm0
    movdqa xmm3, xmm0
    punpcklbw xmm2, xmm11
    punpckhbw xmm3, xmm11
    movdqa xmm4, xmm1
    movdqa xmm5, xmm1
    punpcklbw xmm4, xmm11
    punpckhbw xmm5, xmm11
    pmullw xmm4, xmm7
    pmullw xmm5, xmm7
    psrlw xmm4, 8
    psrlw xmm5, 8
    movdqa xmm6, xmm4
    pshuflw xmm6, xmm6, 0xFF
    pshufhw xmm6, xmm6, 0xFF
    movdqa xmm8, xmm9
    psubw xmm8, xmm6
    pmullw xmm2, xmm8
    paddw xmm2, xmm10
    pmulhuw xmm2, xmm12
    psrlw xmm2, 7
    paddw xmm2, xmm4
    movdqa xmm6, xmm5
    pshuflw xmm6, xmm6, 0xFF
    pshufhw xmm6, xmm6, 0xFF
    movdqa xmm8, xmm9
    psubw xmm8, xmm6
    pmullw xmm3, xmm8
    paddw xmm3, xmm10
    pmulhuw xmm3, xmm12
    psrlw xmm3, 7
    paddw xmm3, xmm5
    packuswb xmm2, xmm3
    pand xmm2, xmm13
    movdqu [rdi], xmm2
    add rdi, 16
    add rsi, 16
    sub rdx, 4
    jmp 1b
2:
    ret
    .size fernt_prism_over4, . - fernt_prism_over4
"#
);

#[cfg(all(target_arch = "x86_64", not(target_os = "windows")))]
extern "C" {
    fn fernt_prism_mask_xrgb4(dst: *mut u32, src: *const u32, pixels: usize);
    fn fernt_prism_convert_rgbx4(dst: *mut u32, src: *const u32, pixels: usize);
    fn fernt_prism_tint4(dst: *mut u32, src: *const u32, pixels: usize, alpha: u32);
    fn fernt_prism_tint_solid4(dst: *mut u32, pixels: usize, c: u32, alpha: u32);
    fn fernt_prism_over4(dst: *mut u32, src: *const u32, pixels: usize, alpha: u32);
}

/// Copies `src` to `dst`, clearing the ignored top byte of every pixel.
/// `dst` and `src` must have the same length.
#[inline]
pub fn mask_xrgb(dst: &mut [u32], src: &[u32]) {
    debug_assert_eq!(dst.len(), src.len());
    let n = dst.len().min(src.len());
    let mut done = 0usize;
    #[cfg(all(target_arch = "x86_64", not(target_os = "windows")))]
    {
        let chunks = n & !3;
        if chunks > 0 {
            // SAFETY: both slices contain at least `chunks` u32 words; the
            // assembly reads/writes only those words and clobbers only
            // caller-saved registers.
            unsafe { fernt_prism_mask_xrgb4(dst.as_mut_ptr(), src.as_ptr(), chunks) };
            done = chunks;
        }
    }
    let _ = &mut done;
    for i in done..n {
        dst[i] = src[i] & 0x00FF_FFFF;
    }
}

/// Converts canonical `0x00RRGGBB` pixels to an RGBX framebuffer's
/// `0x00BBGGRR` values (red and blue channels swapped, top byte cleared).
/// `dst` and `src` must have the same length.
#[inline]
pub fn convert_bgrx_to_rgbx(dst: &mut [u32], src: &[u32]) {
    debug_assert_eq!(dst.len(), src.len());
    let n = dst.len().min(src.len());
    let mut done = 0usize;
    #[cfg(all(target_arch = "x86_64", not(target_os = "windows")))]
    {
        let chunks = n & !3;
        if chunks > 0 {
            // SAFETY: both slices contain at least `chunks` u32 words; the
            // assembly reads/writes only those words and clobbers only
            // caller-saved registers.
            unsafe { fernt_prism_convert_rgbx4(dst.as_mut_ptr(), src.as_ptr(), chunks) };
            done = chunks;
        }
    }
    let _ = &mut done;
    for i in done..n {
        let p = src[i];
        dst[i] = (p & 0xFF00) | ((p >> 16) & 0xFF) | ((p & 0xFF) << 16);
    }
}

/// Blends `src` (non-premultiplied, top byte ignored) over `dst` with
/// opacity `alpha` (0..=256), matching [`crate::draw::tint`] per pixel.
#[inline]
pub fn tint(dst: &mut [u32], src: &[u32], alpha: u32) {
    debug_assert_eq!(dst.len(), src.len());
    let n = dst.len().min(src.len());
    if alpha == 0 {
        return;
    }
    if alpha >= 256 {
        for i in 0..n {
            dst[i] = src[i] & 0x00FF_FFFF;
        }
        return;
    }
    let mut done = 0usize;
    #[cfg(all(target_arch = "x86_64", not(target_os = "windows")))]
    {
        let chunks = n & !3;
        if chunks > 0 {
            // SAFETY: both slices contain at least `chunks` u32 words; the
            // assembly reads/writes only those words and clobbers only
            // caller-saved registers.
            unsafe { fernt_prism_tint4(dst.as_mut_ptr(), src.as_ptr(), chunks, alpha) };
            done = chunks;
        }
    }
    let _ = &mut done;
    for i in done..n {
        let d = dst[i];
        let s = src[i];
        let inv = 256 - alpha;
        let mix = |shift: u32| ((((s >> shift) & 0xFF) * alpha + ((d >> shift) & 0xFF) * inv) >> 8) & 0xFF;
        dst[i] = (mix(16) << 16) | (mix(8) << 8) | mix(0);
    }
}

/// Blends opaque `c` over every pixel of `dst` with opacity `alpha`
/// (0..=256), matching [`crate::draw::tint`] per pixel.
#[inline]
pub fn tint_solid(dst: &mut [u32], c: u32, alpha: u32) {
    if alpha == 0 {
        return;
    }
    if alpha >= 256 {
        dst.fill(c);
        return;
    }
    let mut done = 0usize;
    #[cfg(all(target_arch = "x86_64", not(target_os = "windows")))]
    {
        let chunks = dst.len() & !3;
        if chunks > 0 {
            // SAFETY: `dst` contains at least `chunks` u32 words; the
            // assembly writes only those words and clobbers only
            // caller-saved registers.
            unsafe { fernt_prism_tint_solid4(dst.as_mut_ptr(), chunks, c, alpha) };
            done = chunks;
        }
    }
    let _ = &mut done;
    let inv = 256 - alpha;
    for p in &mut dst[done..] {
        let d = *p;
        let mix = |shift: u32| ((((c >> shift) & 0xFF) * alpha + ((d >> shift) & 0xFF) * inv) >> 8) & 0xFF;
        *p = (mix(16) << 16) | (mix(8) << 8) | mix(0);
    }
}

/// Blends premultiplied `src` over opaque `dst` with extra coverage
/// `alpha` (0..=256), matching [`crate::draw::over`] per pixel.
#[inline]
pub fn over(dst: &mut [u32], src: &[u32], alpha: u32) {
    debug_assert_eq!(dst.len(), src.len());
    let n = dst.len().min(src.len());
    if alpha > 256 {
        for i in 0..n {
            dst[i] = over_scalar(dst[i], src[i], alpha);
        }
        return;
    }
    let mut done = 0usize;
    #[cfg(all(target_arch = "x86_64", not(target_os = "windows")))]
    {
        let chunks = n & !3;
        if chunks > 0 {
            // SAFETY: both slices contain at least `chunks` u32 words; the
            // assembly reads/writes only those words and clobbers only
            // caller-saved registers.
            unsafe { fernt_prism_over4(dst.as_mut_ptr(), src.as_ptr(), chunks, alpha) };
            done = chunks;
        }
    }
    let _ = &mut done;
    for i in done..n {
        dst[i] = over_scalar(dst[i], src[i], alpha);
    }
}

#[inline]
fn over_scalar(dst: u32, src: u32, alpha: u32) -> u32 {
    let a = ((src >> 24) * alpha) >> 8;
    if a == 0 && alpha == 256 && src & 0x00FF_FFFF == 0 {
        return dst;
    }
    let inv = 255 - a;
    let mix = |shift: u32| {
        let s = (((src >> shift) & 0xFF) * alpha) >> 8;
        let d = (dst >> shift) & 0xFF;
        (s + (d * inv + 127) / 255).min(255)
    };
    (mix(16) << 16) | (mix(8) << 8) | mix(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn sample(n: usize) -> Vec<u32> {
        (0..n).map(|i| 0xAB00_0000 | ((i as u32).wrapping_mul(2_654_435_761) & 0x00FF_FFFF)).collect()
    }

    #[test]
    fn kernels_match_scalar_for_all_alignment_tails() {
        for n in 0..100 {
            let src = sample(n);
            let mut dst = alloc::vec![0u32; n];
            mask_xrgb(&mut dst, &src);
            for (i, &p) in src.iter().enumerate() {
                assert_eq!(dst[i], p & 0x00FF_FFFF, "mask {n} {i}");
            }
            dst.fill(0);
            convert_bgrx_to_rgbx(&mut dst, &src);
            for (i, &p) in src.iter().enumerate() {
                let expect = (p & 0xFF00) | ((p >> 16) & 0xFF) | ((p & 0xFF) << 16);
                assert_eq!(dst[i], expect, "convert {n} {i}");
            }
        }
    }

    #[test]
    fn odd_pointer_offsets_and_overlapping_lengths_are_safe() {
        let src = sample(37);
        let mut dst = alloc::vec![0u32; 37];
        mask_xrgb(&mut dst[1..36], &src[1..36]);
        assert_eq!(dst[1], src[1] & 0x00FF_FFFF);
        assert_eq!(dst[35], src[35] & 0x00FF_FFFF);
        assert_eq!(dst[0], 0);
        let mut short = alloc::vec![0u32; 3];
        convert_bgrx_to_rgbx(&mut short, &src[..3]);
        assert_eq!(short.len(), 3);
        assert_eq!(short[0], (src[0] & 0xFF00) | ((src[0] >> 16) & 0xFF) | ((src[0] & 0xFF) << 16));
    }
    fn ref_tint(d: u32, s: u32, alpha: u32) -> u32 {
        if alpha >= 256 {
            return s & 0x00FF_FFFF;
        }
        let inv = 256 - alpha;
        let mix = |sh: u32| ((((s >> sh) & 0xFF) * alpha + ((d >> sh) & 0xFF) * inv) >> 8) & 0xFF;
        (mix(16) << 16) | (mix(8) << 8) | mix(0)
    }

    fn ref_over(dst: u32, src: u32, alpha: u32) -> u32 {
        let a = ((src >> 24) * alpha) >> 8;
        if a == 0 && alpha == 256 && src & 0x00FF_FFFF == 0 {
            return dst;
        }
        let inv = 255 - a;
        let mix = |sh: u32| {
            let s = (((src >> sh) & 0xFF) * alpha) >> 8;
            let d = (dst >> sh) & 0xFF;
            (s + (d * inv + 127) / 255).min(255)
        };
        (mix(16) << 16) | (mix(8) << 8) | mix(0)
    }

    #[test]
    fn tint_and_over_match_scalar_for_all_alphas_and_tails() {
        let src = sample(43);
        for n in 0..43 {
            for alpha in [0u32, 1, 2, 7, 127, 128, 200, 254, 255, 256] {
                let mut dst = sample(n);
                let orig = dst.clone();
                tint(&mut dst, &src[..n], alpha);
                for i in 0..n {
                    let expect = if alpha == 0 { orig[i] } else { ref_tint(orig[i], src[i], alpha) };
                    assert_eq!(dst[i], expect, "tint n={n} a={alpha} i={i}");
                }
                let mut dst = sample(n);
                let orig = dst.clone();
                over(&mut dst, &src[..n], alpha);
                for i in 0..n {
                    let expect = ref_over(orig[i], src[i], alpha);
                    assert_eq!(dst[i], expect, "over n={n} a={alpha} i={i}");
                }
                let color = 0xFF_12_34_56;
                let mut dst = sample(n);
                let orig = dst.clone();
                tint_solid(&mut dst, color, alpha);
                for i in 0..n {
                    let expect = if alpha == 0 {
                        orig[i]
                    } else if alpha >= 256 {
                        color
                    } else {
                        ref_tint(orig[i], color, alpha)
                    };
                    assert_eq!(dst[i], expect, "tint_solid n={n} a={alpha} i={i}");
                }
            }
        }
    }

    #[test]
    fn premultiplied_invalid_colors_saturate_like_scalar() {
        let src = [0x10_FF_FF_FFu32, 0x80_80_80_80, 0xFF_AA_BB_CC, 0x00_FF_00_00, 0x7F_01_02_03];
        for alpha in [0u32, 1, 128, 255, 256] {
            for &d in &[0x00_00_00_00u32, 0x00_FF_FF_FF, 0x00_12_34_56, 0x00_7F_7F_7F] {
                let mut dst = [d; 5];
                over(&mut dst, &src, alpha);
                for (i, &p) in src.iter().enumerate() {
                    assert_eq!(dst[i], ref_over(d, p, alpha), "over a={alpha} d={d:#x} p={p:#x}");
                }
            }
        }
    }
}
