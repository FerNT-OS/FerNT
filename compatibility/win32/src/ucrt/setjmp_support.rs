//! C setjmp/longjmp for the UCRT runtime contract on x86-64.
//!
//! The environment has 256 bytes like the Windows _JUMP_BUFFER; our layout
//! stores the nonvolatile general registers, the return address, stack
//! pointer, MXCSR and XMM6-XMM15.

#[unsafe(naked)]
extern "win64" fn setjmp() {
    core::arch::naked_asm!(
        "mov [rcx + 0], rbx",
        "mov [rcx + 8], rbp",
        "mov [rcx + 16], rsi",
        "mov [rcx + 24], rdi",
        "mov [rcx + 32], r12",
        "mov [rcx + 40], r13",
        "mov [rcx + 48], r14",
        "mov [rcx + 56], r15",
        "lea rax, [rsp + 8]",
        "mov [rcx + 64], rax",
        "mov rax, [rsp]",
        "mov [rcx + 72], rax",
        "stmxcsr [rcx + 80]",
        "movdqu [rcx + 88], xmm6",
        "movdqu [rcx + 104], xmm7",
        "movdqu [rcx + 120], xmm8",
        "movdqu [rcx + 136], xmm9",
        "movdqu [rcx + 152], xmm10",
        "movdqu [rcx + 168], xmm11",
        "movdqu [rcx + 184], xmm12",
        "movdqu [rcx + 200], xmm13",
        "movdqu [rcx + 216], xmm14",
        "movdqu [rcx + 232], xmm15",
        "xor eax, eax",
        "ret",
    )
}

#[unsafe(naked)]
extern "win64" fn longjmp() {
    core::arch::naked_asm!(
        "mov eax, 1",
        "test edx, edx",
        "cmovne eax, edx",
        "mov rbx, [rcx + 0]",
        "mov rbp, [rcx + 8]",
        "mov rsi, [rcx + 16]",
        "mov rdi, [rcx + 24]",
        "mov r12, [rcx + 32]",
        "mov r13, [rcx + 40]",
        "mov r14, [rcx + 48]",
        "mov r15, [rcx + 56]",
        "ldmxcsr [rcx + 80]",
        "movdqu xmm6, [rcx + 88]",
        "movdqu xmm7, [rcx + 104]",
        "movdqu xmm8, [rcx + 120]",
        "movdqu xmm9, [rcx + 136]",
        "movdqu xmm10, [rcx + 152]",
        "movdqu xmm11, [rcx + 168]",
        "movdqu xmm12, [rcx + 184]",
        "movdqu xmm13, [rcx + 200]",
        "movdqu xmm14, [rcx + 216]",
        "movdqu xmm15, [rcx + 232]",
        "mov rsp, [rcx + 64]",
        "jmp qword ptr [rcx + 72]",
    )
}

pub fn exports() -> alloc::vec::Vec<(&'static str, u64)> {
    let v = alloc::vec![
        ("setjmp", setjmp as *const () as u64),
        ("longjmp", longjmp as *const () as u64),
        ("__intrinsic_setjmp", setjmp as *const () as u64),
        ("__intrinsic_setjmpex", setjmp as *const () as u64),
        ("_setjmp", setjmp as *const () as u64),
        ("_setjmpex", setjmp as *const () as u64),
        ("_longjmp", longjmp as *const () as u64),
    ];
    v
}
