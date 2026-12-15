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
    .section .text.osyx_prism_mask_xrgb4,"ax",@progbits
    .globl osyx_prism_mask_xrgb4
    .type osyx_prism_mask_xrgb4,@function
osyx_prism_mask_xrgb4:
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
    .size osyx_prism_mask_xrgb4, . - osyx_prism_mask_xrgb4

    .section .text.osyx_prism_convert_rgbx4,"ax",@progbits
    .globl osyx_prism_convert_rgbx4
    .type osyx_prism_convert_rgbx4,@function
osyx_prism_convert_rgbx4:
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
2:
    ret
    .size osyx_prism_convert_rgbx4, . - osyx_prism_convert_rgbx4
"#
);

#[cfg(all(target_arch = "x86_64", not(target_os = "windows")))]
extern "C" {
    fn osyx_prism_mask_xrgb4(dst: *mut u32, src: *const u32, pixels: usize);
    fn osyx_prism_convert_rgbx4(dst: *mut u32, src: *const u32, pixels: usize);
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
            unsafe { osyx_prism_mask_xrgb4(dst.as_mut_ptr(), src.as_ptr(), chunks) };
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
            unsafe { osyx_prism_convert_rgbx4(dst.as_mut_ptr(), src.as_ptr(), chunks) };
            done = chunks;
        }
    }
    let _ = &mut done;
    for i in done..n {
        let p = src[i];
        dst[i] = (p & 0xFF00) | ((p >> 16) & 0xFF) | ((p & 0xFF) << 16);
    }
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
}
