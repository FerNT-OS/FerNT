# fernt-nvidia

NVIDIA GPU product/admission matrix and `PMC_BOOT_0`/`PMC_BOOT_42` architecture
decoding for FerNT.

Source: nvdriver (`nv-rs-core`), <https://github.com/nvdriver/nvdriver>, commit
`ac1dd0bbb00263890f507cda1f340e8ddedc342b`, licensed MIT, copyright (c) 2026
QuixiAI / Eric Hartford. The upstream license text is in `LICENSE-MIT`.

The host-tested crate is the hardware-independent part: the recovered
580.178.04 product matrix and legacy admission blacklist (`src/hardware.rs`,
`src/hardware/generated.rs`), the boot-register reader trait and firmware
policy gates, and the boot-ID / architecture decoder
(`src/chip_arch.rs`). The kernel driver (`kernel/src/drivers/nvidia.rs`) maps
BAR0, reads the three boot registers and identifies the GPU. It does not load
GSP firmware, program host MMU/FIFO engines or change display output.

Changes for FerNT are listed in `FERNT-CHANGES.md`.
