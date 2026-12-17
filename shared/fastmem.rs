//! SSE2/AVX memory primitives for FerNT user programs.
//!
//! The `x86_64-unknown-none` compiler target has no vector features
//! enabled, so its compiler-builtins `memcpy`/`memset`/`memcmp` are scalar
//! loops. User-mode Windows software rendering (Zen's compositor, PRISM
//! frame copies and winrun's GDI blits) spends a measurable share of CPU
//! time in those calls. Defining the symbols in a linked object takes
//! precedence over the archive members in `compiler_builtins`, exactly as
//! `fastfloat.rs` does for soft-float routines.
//!
//! The first call checks CPUID leaf 1 (OSXSAVE and AVX) and XGETBV (XCR0
//! x87+SSE+AVX enabled), then records the choice in `fernt_fastmem_mode`:
//! 0 unknown, 1 SSE2, 2 AVX. The check runs once (racing first calls compute
//! the same value and store an atomic byte); later calls only load it.
//! `memcpy`, overlapping-backward `memmove` and `memset` use 32-byte ymm
//! loads/stores with `vzeroupper` when AVX is usable; otherwise the SSE2
//! loops run. `memcmp` stays SSE2.
//!
//! Only caller-saved registers (rax, rcx, rdx, rsi, rdi, r8-r9, r10-r11,
//! xmm0-3/ymm0-3) are visible to callers, and pointers may be unaligned.
//! The CPUID probe saves rbx, which is callee-saved under SysV. The Win64
//! entry points save rdi/rsi around the SysV core because those are
//! callee-saved under the Microsoft ABI; ymm registers are volatile in both.

use core::arch::global_asm;

global_asm!(
    r#"
    .section .text.fernt_fast_memcpy,"ax",@progbits
    .globl fernt_fast_memcpy
    .type fernt_fast_memcpy,@function
fernt_fast_memcpy:
    movzx eax, byte ptr [rip + fernt_fastmem_mode]
    cmp eax, 2
    je .Lmemcpy_avx
    test eax, eax
    jnz .Lmemcpy_sse
    mov r8, rdx
    push rbx
    mov eax, 1
    xor ecx, ecx
    cpuid
    and ecx, 0x18000000
    cmp ecx, 0x18000000
    jne .Lmemcpy_no_avx
    xor ecx, ecx
    xgetbv
    and eax, 6
    cmp eax, 6
    jne .Lmemcpy_no_avx
    pop rbx
    mov byte ptr [rip + fernt_fastmem_mode], 2
    mov rdx, r8
    jmp .Lmemcpy_avx
.Lmemcpy_no_avx:
    pop rbx
    mov byte ptr [rip + fernt_fastmem_mode], 1
    mov rdx, r8
    jmp .Lmemcpy_sse
.Lmemcpy_avx:
    mov rax, rdi
    lea r10, [rdi + rdx]
    cmp rdx, 128
    jb .Lmemcpy_avx32
.Lmemcpy_avx128:
    vmovdqu ymm0, [rsi]
    vmovdqu ymm1, [rsi + 32]
    vmovdqu ymm2, [rsi + 64]
    vmovdqu ymm3, [rsi + 96]
    vmovdqu [rdi], ymm0
    vmovdqu [rdi + 32], ymm1
    vmovdqu [rdi + 64], ymm2
    vmovdqu [rdi + 96], ymm3
    add rdi, 128
    add rsi, 128
    lea r11, [rdi + 128]
    cmp r11, r10
    jbe .Lmemcpy_avx128
.Lmemcpy_avx32:
    lea r11, [rdi + 32]
    cmp r11, r10
    ja .Lmemcpy_avx_done
.Lmemcpy_avx32_loop:
    vmovdqu ymm0, [rsi]
    vmovdqu [rdi], ymm0
    add rdi, 32
    add rsi, 32
    lea r11, [rdi + 32]
    cmp r11, r10
    jbe .Lmemcpy_avx32_loop
.Lmemcpy_avx_done:
    vzeroupper
    jmp .Lmemcpy_tail
.Lmemcpy_sse:
    mov rax, rdi
    lea r10, [rdi + rdx]
    cmp rdx, 64
    jb .Lmemcpy_tail
.Lmemcpy_sse64:
    movdqu xmm0, [rsi]
    movdqu xmm1, [rsi + 16]
    movdqu xmm2, [rsi + 32]
    movdqu xmm3, [rsi + 48]
    movdqu [rdi], xmm0
    movdqu [rdi + 16], xmm1
    movdqu [rdi + 32], xmm2
    movdqu [rdi + 48], xmm3
    add rdi, 64
    add rsi, 64
    lea r11, [rdi + 64]
    cmp r11, r10
    jbe .Lmemcpy_sse64
.Lmemcpy_tail:
    lea r11, [rdi + 16]
    cmp r11, r10
    ja .Lmemcpy_tail8
    movdqu xmm0, [rsi]
    movdqu [rdi], xmm0
    add rdi, 16
    add rsi, 16
    jmp .Lmemcpy_tail
.Lmemcpy_tail8:
    lea r11, [rdi + 8]
    cmp r11, r10
    ja .Lmemcpy_tail4
    mov r11, [rsi]
    mov [rdi], r11
    add rdi, 8
    add rsi, 8
    jmp .Lmemcpy_tail8
.Lmemcpy_tail4:
    lea r11, [rdi + 4]
    cmp r11, r10
    ja .Lmemcpy_tail1
    mov r11d, [rsi]
    mov [rdi], r11d
    add rdi, 4
    add rsi, 4
    jmp .Lmemcpy_tail4
.Lmemcpy_tail1:
    cmp rdi, r10
    jae .Lmemcpy_ret
    mov r11b, [rsi]
    mov [rdi], r11b
    inc rdi
    inc rsi
    jmp .Lmemcpy_tail1
.Lmemcpy_ret:
    ret
    .size fernt_fast_memcpy, . - fernt_fast_memcpy

    .section .text.fernt_fast_memmove,"ax",@progbits
    .globl fernt_fast_memmove
    .type fernt_fast_memmove,@function
fernt_fast_memmove:
    test rdx, rdx
    jz .Lmemmove_zero
    cmp rdi, rsi
    jbe fernt_fast_memcpy
    lea r8, [rsi + rdx]
    cmp rdi, r8
    jae fernt_fast_memcpy
    movzx r9d, byte ptr [rip + fernt_fastmem_mode]
    cmp r9d, 2
    je .Lmemmove_avx
    test r9d, r9d
    jz .Lmemmove_detect
.Lmemmove_sse:
    mov rax, rdi
    lea rsi, [rsi + rdx]
    lea rdi, [rdi + rdx]
    mov rcx, rdx
.Lmemmove_sse16:
    cmp rcx, 16
    jb .Lmemmove_sse_bytes
    sub rsi, 16
    sub rdi, 16
    movdqu xmm0, [rsi]
    movdqu [rdi], xmm0
    sub rcx, 16
    jmp .Lmemmove_sse16
.Lmemmove_sse_bytes:
    test rcx, rcx
    jz .Lmemmove_ret
    dec rsi
    dec rdi
    mov r11b, [rsi]
    mov [rdi], r11b
    dec rcx
    jmp .Lmemmove_sse_bytes
.Lmemmove_detect:
    mov r8, rdx
    push rbx
    mov eax, 1
    xor ecx, ecx
    cpuid
    and ecx, 0x18000000
    cmp ecx, 0x18000000
    jne .Lmemmove_no_avx
    xor ecx, ecx
    xgetbv
    and eax, 6
    cmp eax, 6
    jne .Lmemmove_no_avx
    pop rbx
    mov byte ptr [rip + fernt_fastmem_mode], 2
    mov rdx, r8
    jmp .Lmemmove_avx
.Lmemmove_no_avx:
    pop rbx
    mov byte ptr [rip + fernt_fastmem_mode], 1
    mov rdx, r8
    jmp .Lmemmove_sse
.Lmemmove_avx:
    mov rax, rdi
    lea rsi, [rsi + rdx]
    lea rdi, [rdi + rdx]
    mov rcx, rdx
    cmp rcx, 32
    jb .Lmemmove_avx_rem
.Lmemmove_avx32:
    sub rsi, 32
    sub rdi, 32
    vmovdqu ymm0, [rsi]
    vmovdqu [rdi], ymm0
    sub rcx, 32
    cmp rcx, 32
    jae .Lmemmove_avx32
.Lmemmove_avx_rem:
    vzeroupper
    cmp rcx, 16
    jb .Lmemmove_avx_bytes
    sub rsi, 16
    sub rdi, 16
    movdqu xmm0, [rsi]
    movdqu [rdi], xmm0
    sub rcx, 16
.Lmemmove_avx_bytes:
    test rcx, rcx
    jz .Lmemmove_ret
    dec rsi
    dec rdi
    mov r9b, [rsi]
    mov [rdi], r9b
    dec rcx
    jmp .Lmemmove_avx_bytes
.Lmemmove_ret:
    ret
.Lmemmove_zero:
    mov rax, rdi
    ret
    .size fernt_fast_memmove, . - fernt_fast_memmove

    .section .text.fernt_fast_memset,"ax",@progbits
    .globl fernt_fast_memset
    .type fernt_fast_memset,@function
fernt_fast_memset:
    movzx eax, byte ptr [rip + fernt_fastmem_mode]
    cmp eax, 2
    je .Lmemset_avx
    test eax, eax
    jnz .Lmemset_sse
    mov r8, rdx
    push rbx
    mov eax, 1
    xor ecx, ecx
    cpuid
    and ecx, 0x18000000
    cmp ecx, 0x18000000
    jne .Lmemset_no_avx
    xor ecx, ecx
    xgetbv
    and eax, 6
    cmp eax, 6
    jne .Lmemset_no_avx
    pop rbx
    mov byte ptr [rip + fernt_fastmem_mode], 2
    mov rdx, r8
    jmp .Lmemset_avx
.Lmemset_no_avx:
    pop rbx
    mov byte ptr [rip + fernt_fastmem_mode], 1
    mov rdx, r8
    jmp .Lmemset_sse
.Lmemset_avx:
    mov rax, rdi
    test rdx, rdx
    jz .Lmemset_ret
    movzx r8d, sil
    mov r9, 0x0101010101010101
    imul r8, r9
    movq xmm0, r8
    punpcklqdq xmm0, xmm0
    vinsertf128 ymm0, ymm0, xmm0, 1
    lea r10, [rdi + rdx]
    cmp rdx, 128
    jb .Lmemset_avx32
.Lmemset_avx128:
    vmovdqu [rdi], ymm0
    vmovdqu [rdi + 32], ymm0
    vmovdqu [rdi + 64], ymm0
    vmovdqu [rdi + 96], ymm0
    add rdi, 128
    lea r11, [rdi + 128]
    cmp r11, r10
    jbe .Lmemset_avx128
.Lmemset_avx32:
    lea r11, [rdi + 32]
    cmp r11, r10
    ja .Lmemset_avx_done
.Lmemset_avx32_loop:
    vmovdqu [rdi], ymm0
    add rdi, 32
    lea r11, [rdi + 32]
    cmp r11, r10
    jbe .Lmemset_avx32_loop
.Lmemset_avx_done:
    vzeroupper
    jmp .Lmemset_tail
.Lmemset_sse:
    mov rax, rdi
    test rdx, rdx
    jz .Lmemset_ret
    movzx r8d, sil
    mov r9, 0x0101010101010101
    imul r8, r9
    movd xmm0, r8d
    pshufd xmm0, xmm0, 0
    lea r10, [rdi + rdx]
    cmp rdx, 64
    jb .Lmemset_tail
.Lmemset_sse64:
    movdqu [rdi], xmm0
    movdqu [rdi + 16], xmm0
    movdqu [rdi + 32], xmm0
    movdqu [rdi + 48], xmm0
    add rdi, 64
    lea r11, [rdi + 64]
    cmp r11, r10
    jbe .Lmemset_sse64
.Lmemset_tail:
    lea r11, [rdi + 16]
    cmp r11, r10
    ja .Lmemset_tail8
    movdqu [rdi], xmm0
    add rdi, 16
    jmp .Lmemset_tail
.Lmemset_tail8:
    lea r11, [rdi + 8]
    cmp r11, r10
    ja .Lmemset_tail4
    mov [rdi], r8
    add rdi, 8
    jmp .Lmemset_tail8
.Lmemset_tail4:
    lea r11, [rdi + 4]
    cmp r11, r10
    ja .Lmemset_tail1
    mov [rdi], r8d
    add rdi, 4
    jmp .Lmemset_tail4
.Lmemset_tail1:
    cmp rdi, r10
    jae .Lmemset_ret
    mov [rdi], r8b
    inc rdi
    jmp .Lmemset_tail1
.Lmemset_ret:
    ret
    .size fernt_fast_memset, . - fernt_fast_memset

    .section .text.fernt_fast_memcmp,"ax",@progbits
    .globl fernt_fast_memcmp
    .type fernt_fast_memcmp,@function
fernt_fast_memcmp:
    test rdx, rdx
    jz 8f
1:
    cmp rdx, 16
    jb 2f
    movdqu xmm0, [rdi]
    movdqu xmm1, [rsi]
    pcmpeqb xmm0, xmm1
    pmovmskb ecx, xmm0
    cmp ecx, 0xffff
    jne 7f
    add rdi, 16
    add rsi, 16
    sub rdx, 16
    jmp 1b
7:
    not ecx
    and ecx, 0xffff
    bsf ecx, ecx
    add rdi, rcx
    add rsi, rcx
    movzx eax, byte ptr [rdi]
    movzx ecx, byte ptr [rsi]
    sub eax, ecx
    ret
2:
    test rdx, rdx
    jz 8f
    movzx eax, byte ptr [rdi]
    movzx ecx, byte ptr [rsi]
    cmp eax, ecx
    jne 6f
    inc rdi
    inc rsi
    dec rdx
    jmp 2b
6:
    sub eax, ecx
    ret
8:
    xor eax, eax
    ret
    .size fernt_fast_memcmp, . - fernt_fast_memcmp

    .section .text.fernt_win_memcpy,"ax",@progbits
    .globl fernt_win_memcpy
    .type fernt_win_memcpy,@function
fernt_win_memcpy:
    push rdi
    push rsi
    sub rsp, 8
    mov rdi, rcx
    mov rsi, rdx
    mov rdx, r8
    call fernt_fast_memcpy
    add rsp, 8
    pop rsi
    pop rdi
    ret
    .size fernt_win_memcpy, . - fernt_win_memcpy

    .section .text.fernt_win_memmove,"ax",@progbits
    .globl fernt_win_memmove
    .type fernt_win_memmove,@function
fernt_win_memmove:
    push rdi
    push rsi
    sub rsp, 8
    mov rdi, rcx
    mov rsi, rdx
    mov rdx, r8
    call fernt_fast_memmove
    add rsp, 8
    pop rsi
    pop rdi
    ret
    .size fernt_win_memmove, . - fernt_win_memmove

    .section .text.fernt_win_memset,"ax",@progbits
    .globl fernt_win_memset
    .type fernt_win_memset,@function
fernt_win_memset:
    push rdi
    push rsi
    sub rsp, 8
    mov rdi, rcx
    mov esi, edx
    mov rdx, r8
    call fernt_fast_memset
    add rsp, 8
    pop rsi
    pop rdi
    ret
    .size fernt_win_memset, . - fernt_win_memset

    .section .text.fernt_win_memcmp,"ax",@progbits
    .globl fernt_win_memcmp
    .type fernt_win_memcmp,@function
fernt_win_memcmp:
    push rdi
    push rsi
    sub rsp, 8
    mov rdi, rcx
    mov rsi, rdx
    mov rdx, r8
    call fernt_fast_memcmp
    add rsp, 8
    pop rsi
    pop rdi
    ret
    .size fernt_win_memcmp, . - fernt_win_memcmp

    .section .bss.fernt_fastmem,"aw",@nobits
    .align 1
fernt_fastmem_mode:
    .zero 1
    "#
);

#[cfg(target_os = "none")]
global_asm!(
    r#"
    .text
    .globl memcpy
    .set memcpy, fernt_fast_memcpy
    .globl memmove
    .set memmove, fernt_fast_memmove
    .globl memset
    .set memset, fernt_fast_memset
    .globl memcmp
    .set memcmp, fernt_fast_memcmp
    .globl bcmp
    .set bcmp, fernt_fast_memcmp
    "#
);

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    extern "C" {
        fn fernt_fast_memcpy(d: *mut u8, s: *const u8, n: usize) -> *mut u8;
        fn fernt_fast_memmove(d: *mut u8, s: *const u8, n: usize) -> *mut u8;
        fn fernt_fast_memset(d: *mut u8, c: i32, n: usize) -> *mut u8;
        fn fernt_fast_memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
    }

    #[test]
    fn copies_sets_and_compares_every_size_and_alignment() {
        let mut src = vec![0u8; 300];
        for (i, b) in src.iter_mut().enumerate() {
            *b = (i * 37 + 11) as u8;
        }
        for len in 0..=300usize {
            for off in 0..8usize {
                let mut dst = vec![0xAAu8; 320];
                unsafe {
                    assert_eq!(
                        fernt_fast_memcpy(dst.as_mut_ptr().add(off), src.as_ptr(), len),
                        dst.as_mut_ptr().add(off)
                    );
                    assert!(dst[..off].iter().all(|&b| b == 0xAA));
                    assert_eq!(&dst[off..off + len], &src[..len]);
                    assert!(dst[off + len..].iter().all(|&b| b == 0xAA));
                    fernt_fast_memset(dst.as_mut_ptr().add(off), 0x5A, len);
                    assert!(dst[off..off + len].iter().all(|&b| b == 0x5A));
                    assert_eq!(fernt_fast_memcmp(src.as_ptr(), src.as_ptr(), len), 0);
                    if len > 0 {
                        let mut other = src[..len].to_vec();
                        let k = len / 2;
                        other[k] ^= 1;
                        let want = src[k] as i32 - other[k] as i32;
                        assert_eq!(fernt_fast_memcmp(src.as_ptr(), other.as_ptr(), len), want);
                    }
                }
            }
        }
    }

    #[test]
    fn memmove_small_sizes_both_ways() {
        let buf: Vec<u8> = (0..400).map(|i| (i * 31 + 7) as u8).collect();
        for len in [0usize, 1, 2, 3, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 160] {
            for off in 0..20usize {
                for delta in [1usize, 2, 3, 15, 16, 17, 31, 32, 33, 64] {
                    if off + delta + len > buf.len() {
                        continue;
                    }
                    let mut a = buf.clone();
                    let mut b = buf.clone();
                    unsafe {
                        let dst = a.as_mut_ptr().add(off + delta);
                        assert_eq!(fernt_fast_memmove(dst, a.as_ptr().add(off), len), dst);
                    }
                    b.copy_within(off..off + len, off + delta);
                    assert_eq!(a, b, "forward len {len} off {off} delta {delta}");
                    let mut a = buf.clone();
                    let mut b = buf.clone();
                    unsafe {
                        let dst = a.as_mut_ptr().add(off);
                        assert_eq!(fernt_fast_memmove(dst, a.as_ptr().add(off + delta), len), dst);
                    }
                    b.copy_within(off + delta..off + delta + len, off);
                    assert_eq!(a, b, "backward len {len} off {off} delta {delta}");
                }
            }
        }
    }

    #[test]
    fn memmove_handles_overlap_both_ways() {
        let buf: Vec<u8> = (0..600).map(|i| (i * 73) as u8).collect();
        for off in 1..80usize {
            for delta in [1usize, 3, 7, 15, 16, 17, 31, 64] {
                let len = 200;
                let dst = off + delta;
                let mut a = buf.clone();
                let mut b = buf.clone();
                unsafe { fernt_fast_memmove(a.as_mut_ptr().add(dst), a.as_ptr().add(off), len) };
                b.copy_within(off..off + len, dst);
                assert_eq!(a, b, "forward off {off} delta {delta}");
                let mut a = buf.clone();
                let mut b = buf.clone();
                let src = off + delta;
                unsafe { fernt_fast_memmove(a.as_mut_ptr().add(off), a.as_ptr().add(src), len) };
                b.copy_within(src..src + len, off);
                assert_eq!(a, b, "backward off {off} delta {delta}");
            }
        }
    }
}
