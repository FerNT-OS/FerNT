// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Fast compiler-builtin memory routines for the kernel.
//!
//! The x86_64-unknown-none compiler-builtins use scalar byte loops and the
//! kernel avoids SSE/AVX state (user FPU registers must survive syscalls).
//! These GPR-only routines copy 32 bytes per loop with caller-saved
//! registers, so page cache fills, NTFS clusters and archive copies spend
//! far less CPU in memcpy/memset while leaving XMM/YMM untouched.

use core::arch::global_asm;

global_asm!(
    r#"
    .section .text
    .p2align 4
    .globl memcpy
    .type memcpy,@function
memcpy:
    mov rax, rdi
    cmp rdx, 32
    jb .Lmemcpy_small
.Lmemcpy_32:
    mov r8, [rsi]
    mov r9, [rsi + 8]
    mov r10, [rsi + 16]
    mov r11, [rsi + 24]
    mov [rdi], r8
    mov [rdi + 8], r9
    mov [rdi + 16], r10
    mov [rdi + 24], r11
    add rsi, 32
    add rdi, 32
    sub rdx, 32
    cmp rdx, 32
    jae .Lmemcpy_32
.Lmemcpy_small:
    cmp rdx, 8
    jb .Lmemcpy_tail
.Lmemcpy_8:
    mov r8, [rsi]
    mov [rdi], r8
    add rsi, 8
    add rdi, 8
    sub rdx, 8
    cmp rdx, 8
    jae .Lmemcpy_8
.Lmemcpy_tail:
    test rdx, rdx
    jz .Lmemcpy_ret
.Lmemcpy_tail1:
    mov r8b, [rsi]
    mov [rdi], r8b
    inc rsi
    inc rdi
    dec rdx
    jnz .Lmemcpy_tail1
.Lmemcpy_ret:
    ret
.size memcpy, . - memcpy

    .p2align 4
    .globl memmove
    .type memmove,@function
memmove:
    mov rax, rdi
    test rdx, rdx
    jz .Lmemmove_ret
    cmp rdi, rsi
    jbe .Lmemmove_fwd
    lea r8, [rsi + rdx]
    cmp rdi, r8
    jae .Lmemmove_fwd
    mov rcx, rdx
    lea rdi, [rdi + rcx]
    lea rsi, [rsi + rcx]
.Lmemmove_back32:
    cmp rcx, 32
    jb .Lmemmove_back8
    sub rdi, 32
    sub rsi, 32
    // Load all 32 bytes before storing any: with an overlap smaller than 32
    // bytes the stores would otherwise clobber source this block still needs.
    mov r8, [rsi]
    mov r9, [rsi + 8]
    mov r10, [rsi + 16]
    mov r11, [rsi + 24]
    mov [rdi], r8
    mov [rdi + 8], r9
    mov [rdi + 16], r10
    mov [rdi + 24], r11
    sub rcx, 32
    jmp .Lmemmove_back32
.Lmemmove_back8:
    cmp rcx, 8
    jb .Lmemmove_back1
    sub rdi, 8
    sub rsi, 8
    mov r8, [rsi]
    mov [rdi], r8
    sub rcx, 8
    jmp .Lmemmove_back8
.Lmemmove_back1:
    test rcx, rcx
    jz .Lmemmove_ret
    dec rdi
    dec rsi
    mov r8b, [rsi]
    mov [rdi], r8b
    dec rcx
    jmp .Lmemmove_back1
.Lmemmove_ret:
    ret
.Lmemmove_fwd:
    jmp memcpy
.size memmove, . - memmove

    .p2align 4
    .globl memset
    .type memset,@function
memset:
    mov r8, rdi
    movzx eax, sil
    movabs r9, 0x0101010101010101
    imul rax, r9
    cmp rdx, 32
    jb .Lmemset_small
.Lmemset_32:
    mov [rdi], rax
    mov [rdi + 8], rax
    mov [rdi + 16], rax
    mov [rdi + 24], rax
    add rdi, 32
    sub rdx, 32
    cmp rdx, 32
    jae .Lmemset_32
.Lmemset_small:
    cmp rdx, 8
    jb .Lmemset_tail
.Lmemset_8:
    mov [rdi], rax
    add rdi, 8
    sub rdx, 8
    cmp rdx, 8
    jae .Lmemset_8
.Lmemset_tail:
    test rdx, rdx
    jz .Lmemset_ret
.Lmemset_tail1:
    mov [rdi], al
    inc rdi
    dec rdx
    jnz .Lmemset_tail1
.Lmemset_ret:
    mov rax, r8
    ret
.size memset, . - memset

    .p2align 4
    .globl memcmp
    .type memcmp,@function
memcmp:
    test rdx, rdx
    jz .Lmemcmp_equal
.Lmemcmp_8:
    cmp rdx, 8
    jb .Lmemcmp_byte_loop
    mov rax, [rdi]
    cmp rax, [rsi]
    jne .Lmemcmp_byte_loop
    add rdi, 8
    add rsi, 8
    sub rdx, 8
    jmp .Lmemcmp_8
.Lmemcmp_byte_loop:
    test rdx, rdx
    jz .Lmemcmp_equal
.Lmemcmp_diff_loop:
    movzx eax, byte ptr [rdi]
    movzx ecx, byte ptr [rsi]
    cmp eax, ecx
    jne .Lmemcmp_diff
    inc rdi
    inc rsi
    dec rdx
    jnz .Lmemcmp_diff_loop
.Lmemcmp_equal:
    xor eax, eax
    ret
.Lmemcmp_diff:
    sub eax, ecx
    ret
.size memcmp, . - memcmp

    .globl bcmp
    .set bcmp, memcmp

    // Distinct names for the in-kernel self-test, which cannot call the
    // compiler-recognised names without risking builtin substitution.
    .globl fernt_kernel_memcpy
    .set fernt_kernel_memcpy, memcpy
    .globl fernt_kernel_memmove
    .set fernt_kernel_memmove, memmove
    .globl fernt_kernel_memset
    .set fernt_kernel_memset, memset
    .globl fernt_kernel_memcmp
    .set fernt_kernel_memcmp, memcmp
    "#
);
