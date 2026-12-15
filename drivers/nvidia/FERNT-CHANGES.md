# FerNT changes to the nvdriver material

Source: <https://github.com/nvdriver/nvdriver>, commit
`ac1dd0bbb00263890f507cda1f340e8ddedc342b`, MIT, copyright (c) 2026 QuixiAI /
Eric Hartford.

Files:

- `src/hardware.rs`: copied from `src/nvidia/src/hardware.rs`; only the file
  header comment changed.
- `src/hardware/generated.rs`: copied from
  `src/nvidia/src/hardware/generated.rs`; only the file header comment
  changed.
- `src/chip_arch.rs`: `BootId`, `ArchFamily` and `MmuFormat` subset extracted
  from `src/nvidia/src/gpu/chip_arch.rs`, with `name()` added and standalone
  tests. Interrupt, class-table and Tegra helpers are not ported yet.
- `src/lib.rs`: standalone crate glue and the `identify` wrapper around
  `BootRegisters`, `chip_tuple_supported` (the same tuple check as
  `KernelGpu::prepare`) and `BootId::decode` / `ArchFamily`.

Not ported: Linux PCI/C shim, GSP-RM, RMAPI, MMU, UVM, FIFO, display/KMS,
DMA and power management.

Kernel glue in `kernel/src/drivers/nvidia.rs` uses FerNT `pci`/`mem` APIs to
map BAR0 and read `PMC_BOOT_0`, `PMC_BOOT_1` and `PMC_BOOT_42`. It only
identifies the GPU.
