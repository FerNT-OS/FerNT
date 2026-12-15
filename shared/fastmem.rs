//! SSE2 memory primitives for OSyx user programs.
//!
//! The `x86_64-unknown-none` compiler target has no vector features
//! enabled, so its compiler-builtins `memcpy`/`memset`/`memcmp` are scalar
//! loops. User-mode Windows software rendering (Zen's compositor, PRISM
//! frame copies and winrun's GDI blits) spends a measurable share of CPU
//! time in those calls. Defining the symbols in a linked object takes
//! precedence over the archive members in `compiler_builtins`, exactly as
//! `fastfloat.rs` does for soft-float routines.
//!
//! Only caller-saved registers (rax, rcx, rdx, rsi, rdi, r8-r11, xmm0-3)
//! are touched, and pointers may be unaligned. The Win64 entry points save
//! rdi/rsi around the SysV core because those are callee-saved under the
//! Microsoft ABI.

use core::arch::global_asm;

global_asm!(
    r#"
    .section .text.osyx_fast_memcpy,"ax",@progbits
    .globl osyx_fast_memcpy
    .type osyx_fast_memcpy,@function
osyx_fast_memcpy:
    mov rax, rdi
    lea r10, [rdi + rdx]
    cmp rdx, 64
    jb 2f
1:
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
    jbe 1b
2:
    lea r11, [rdi + 16]
    cmp r11, r10
    ja 3f
    movdqu xmm0, [rsi]
    movdqu [rdi], xmm0
    add rdi, 16
    add rsi, 16
    jmp 2b
3:
    lea r11, [rdi + 8]
    cmp r11, r10
    ja 4f
    mov r11, [rsi]
    mov [rdi], r11
    add rdi, 8
    add rsi, 8
    jmp 3b
4:
    lea r11, [rdi + 4]
    cmp r11, r10
    ja 5f
    mov r11d, [rsi]
    mov [rdi], r11d
    add rdi, 4
    add rsi, 4
    jmp 4b
5:
    cmp rdi, r10
    jae 6f
    mov r11b, [rsi]
    mov [rdi], r11b
    inc rdi
    inc rsi
    jmp 5b
6:
    ret
    .size osyx_fast_memcpy, . - osyx_fast_memcpy

    .section .text.osyx_fast_memmove,"ax",@progbits
    .globl osyx_fast_memmove
    .type osyx_fast_memmove,@function
osyx_fast_memmove:
    mov rax, rdi
    test rdx, rdx
    jz 9f
    cmp rdi, rsi
    jbe osyx_fast_memcpy
    lea r8, [rsi + rdx]
    cmp rdi, r8
    jae osyx_fast_memcpy
    lea rsi, [rsi + rdx]
    lea rdi, [rdi + rdx]
    mov rcx, rdx
1:
    cmp rcx, 16
    jb 2f
    sub rsi, 16
    sub rdi, 16
    movdqu xmm0, [rsi]
    movdqu [rdi], xmm0
    sub rcx, 16
    jmp 1b
2:
    test rcx, rcx
    jz 9f
    dec rsi
    dec rdi
    mov r11b, [rsi]
    mov [rdi], r11b
    dec rcx
    jmp 2b
9:
    ret
    .size osyx_fast_memmove, . - osyx_fast_memmove

    .section .text.osyx_fast_memset,"ax",@progbits
    .globl osyx_fast_memset
    .type osyx_fast_memset,@function
osyx_fast_memset:
    mov rax, rdi
    test rdx, rdx
    jz 9f
    movzx r8d, sil
    mov r9, 0x0101010101010101
    imul r8, r9
    movd xmm0, r8d
    pshufd xmm0, xmm0, 0
    lea r10, [rdi + rdx]
    cmp rdx, 64
    jb 2f
1:
    movdqu [rdi], xmm0
    movdqu [rdi + 16], xmm0
    movdqu [rdi + 32], xmm0
    movdqu [rdi + 48], xmm0
    add rdi, 64
    lea r11, [rdi + 64]
    cmp r11, r10
    jbe 1b
2:
    lea r11, [rdi + 16]
    cmp r11, r10
    ja 3f
    movdqu [rdi], xmm0
    add rdi, 16
    jmp 2b
3:
    lea r11, [rdi + 8]
    cmp r11, r10
    ja 4f
    mov [rdi], r8
    add rdi, 8
    jmp 3b
4:
    lea r11, [rdi + 4]
    cmp r11, r10
    ja 5f
    mov [rdi], r8d
    add rdi, 4
    jmp 4b
5:
    cmp rdi, r10
    jae 9f
    mov [rdi], r8b
    inc rdi
    jmp 5b
9:
    ret
    .size osyx_fast_memset, . - osyx_fast_memset

    .section .text.osyx_fast_memcmp,"ax",@progbits
    .globl osyx_fast_memcmp
    .type osyx_fast_memcmp,@function
osyx_fast_memcmp:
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
    .size osyx_fast_memcmp, . - osyx_fast_memcmp

    .section .text.osyx_win_memcpy,"ax",@progbits
    .globl osyx_win_memcpy
    .type osyx_win_memcpy,@function
osyx_win_memcpy:
    push rdi
    push rsi
    sub rsp, 8
    mov rdi, rcx
    mov rsi, rdx
    mov rdx, r8
    call osyx_fast_memcpy
    add rsp, 8
    pop rsi
    pop rdi
    ret
    .size osyx_win_memcpy, . - osyx_win_memcpy

    .section .text.osyx_win_memmove,"ax",@progbits
    .globl osyx_win_memmove
    .type osyx_win_memmove,@function
osyx_win_memmove:
    push rdi
    push rsi
    sub rsp, 8
    mov rdi, rcx
    mov rsi, rdx
    mov rdx, r8
    call osyx_fast_memmove
    add rsp, 8
    pop rsi
    pop rdi
    ret
    .size osyx_win_memmove, . - osyx_win_memmove

    .section .text.osyx_win_memset,"ax",@progbits
    .globl osyx_win_memset
    .type osyx_win_memset,@function
osyx_win_memset:
    push rdi
    push rsi
    sub rsp, 8
    mov rdi, rcx
    mov esi, edx
    mov rdx, r8
    call osyx_fast_memset
    add rsp, 8
    pop rsi
    pop rdi
    ret
    .size osyx_win_memset, . - osyx_win_memset

    .section .text.osyx_win_memcmp,"ax",@progbits
    .globl osyx_win_memcmp
    .type osyx_win_memcmp,@function
osyx_win_memcmp:
    push rdi
    push rsi
    sub rsp, 8
    mov rdi, rcx
    mov rsi, rdx
    mov rdx, r8
    call osyx_fast_memcmp
    add rsp, 8
    pop rsi
    pop rdi
    ret
    .size osyx_win_memcmp, . - osyx_win_memcmp
    "#
);

#[cfg(target_os = "none")]
global_asm!(
    r#"
    .text
    .globl memcpy
    .set memcpy, osyx_fast_memcpy
    .globl memmove
    .set memmove, osyx_fast_memmove
    .globl memset
    .set memset, osyx_fast_memset
    .globl memcmp
    .set memcmp, osyx_fast_memcmp
    .globl bcmp
    .set bcmp, osyx_fast_memcmp
    "#
);

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    extern "C" {
        fn osyx_fast_memcpy(d: *mut u8, s: *const u8, n: usize) -> *mut u8;
        fn osyx_fast_memmove(d: *mut u8, s: *const u8, n: usize) -> *mut u8;
        fn osyx_fast_memset(d: *mut u8, c: i32, n: usize) -> *mut u8;
        fn osyx_fast_memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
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
                        osyx_fast_memcpy(dst.as_mut_ptr().add(off), src.as_ptr(), len),
                        dst.as_mut_ptr().add(off)
                    );
                    assert!(dst[..off].iter().all(|&b| b == 0xAA));
                    assert_eq!(&dst[off..off + len], &src[..len]);
                    assert!(dst[off + len..].iter().all(|&b| b == 0xAA));
                    osyx_fast_memset(dst.as_mut_ptr().add(off), 0x5A, len);
                    assert!(dst[off..off + len].iter().all(|&b| b == 0x5A));
                    assert_eq!(osyx_fast_memcmp(src.as_ptr(), src.as_ptr(), len), 0);
                    if len > 0 {
                        let mut other = src[..len].to_vec();
                        let k = len / 2;
                        other[k] ^= 1;
                        let want = src[k] as i32 - other[k] as i32;
                        assert_eq!(osyx_fast_memcmp(src.as_ptr(), other.as_ptr(), len), want);
                    }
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
                unsafe { osyx_fast_memmove(a.as_mut_ptr().add(dst), a.as_ptr().add(off), len) };
                b.copy_within(off..off + len, dst);
                assert_eq!(a, b, "forward off {off} delta {delta}");
                let mut a = buf.clone();
                let mut b = buf.clone();
                let src = off + delta;
                unsafe { osyx_fast_memmove(a.as_mut_ptr().add(off), a.as_ptr().add(src), len) };
                b.copy_within(src..src + len, off);
                assert_eq!(a, b, "backward off {off} delta {delta}");
            }
        }
    }
}
