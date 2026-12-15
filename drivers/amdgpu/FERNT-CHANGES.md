# FerNT changes to the TrustOS AMD GPU material

Source: <https://github.com/nathan237/TrustOS>, commit
`188a87a60c2bbb1c9957d02dd565d21658564daf`, Apache-2.0.

Files:

- `src/regs.rs`: copied from `kernel/src/drivers/amdgpu/regs.rs`. Only the
  file header comment changed.
- `src/sdma.rs`: packet builders from `kernel/src/drivers/amdgpu/sdma.rs`
  (`sdma_header`, `sdma_nop`, `sdma_copy_linear`, `sdma_const_fill`,
  `sdma_fence`, `sdma_timestamp`, `sdma_write_hdr`), turned into public
  constructors without the engine state or MMIO submission.
- `src/lib.rs`: device IDs, generation/family classification, product names,
  BAR/capability constants and VRAM/CU/type fallback tables extracted from
  `kernel/src/drivers/amdgpu/mod.rs` and turned into a standalone `no_std`
  crate. The kernel-specific `spin::Mutex` state, `crate::pci` helpers, MMIO
  reads/writes, firmware loading, DCN and SDMA initialization were not
  brought over.

The kernel glue in `kernel/src/drivers/amdgpu.rs` was adapted to FerNT's `pci`
and `mem::map_mmio` APIs and keeps FerNT's existing VBIOS/VFCT discovery. It
does not yet program AMD hardware.
