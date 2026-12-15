# AMD and NVIDIA GPU drivers (bring-up)

Status: both vendor GPU drivers are identified at boot. Neither initializes
an engine, submits GPU commands, loads firmware or changes display output;
the firmware GOP framebuffer stays in use on physical hardware.

The implementation is split the same way as the other OSyx drivers: a
host-tested `no_std` crate holds tables, decoders and reusable hardware
description; the kernel module in `kernel/src/drivers/` supplies PCI
configuration, MMIO mapping and logging.

## AMD (`drivers/amdgpu`, `osyx-amdgpu`)

Source: TrustOS `kernel/src/drivers/amdgpu/{mod.rs,regs.rs,sdma.rs}`,
<https://github.com/nathan237/TrustOS>, commit
`188a87a60c2bbb1c9957d02dd565d21658564daf`, Apache-2.0. License text is in
`drivers/amdgpu/LICENSE-APACHE`; the port's changes are listed in
`drivers/amdgpu/OSYX-CHANGES.md`.

- Host crate: Navi 10/Navi 14/Polaris device IDs, generation and family
  classification, product names, BAR/capability constants, VRAM/compute-unit
  table fallbacks, PCIe link-status decoding, the Navi 10 register map
  (`regs.rs`) and SDMA v5.0 packet builders (`sdma.rs`).
- Kernel module (`kernel/src/drivers/amdgpu.rs`): logs product name, family,
  known DCN generation, PCIe link/MSI capabilities, BAR0/BAR2/BAR5 bases and
  sizes, and keeps the existing VBIOS location in ACPI VFCT or the PCI
  expansion ROM plus ATOM header scan. No AMD display or engine register is
  written.
- The register map and SDMA packet constructors are preparation for later
  bring-up. They are host-tested but not yet used to program hardware.

Next hardware-tested steps: map BAR5, implement VRAM/GTT and firmware loading
(`navi10_*.bin`), then SDMA ring setup and DCN modesetting. The existing
`docs/research/amd-display.md` lists what DCN 1.0 needs.

## NVIDIA (`drivers/nvidia`, `osyx-nvidia`)

Source: nvdriver `nv-rs-core`, <https://github.com/nvdriver/nvdriver>, commit
`ac1dd0bbb00263890f507cda1f340e8ddedc342b`, MIT, copyright (c) 2026 QuixiAI /
Eric Hartford. License text is in `drivers/nvidia/LICENSE-MIT`; the port's
changes are listed in `drivers/nvidia/OSYX-CHANGES.md`.

- Host crate: nvdriver's recovered 580.178.04 product matrix and legacy PCI
  admission blacklist (`hardware.rs`, `hardware/generated.rs`), firmware
  capability/policy gates, and `PMC_BOOT_0`/`PMC_BOOT_42` boot-ID and
  architecture decoding (`chip_arch.rs`).
- Kernel module (`kernel/src/drivers/nvidia.rs`): applies the admission gate
  using the PCI subsystem IDs, logs the product name and route, wakes the
  function to D0, maps a 4 KiB BAR0 window, reads `PMC_BOOT_0`, `PMC_BOOT_1`
  and `PMC_BOOT_42` through the `RegisterReader` trait, rejects fallen-off-bus
  patterns and unsupported chip tuples, and logs architecture, MMU format and
  GSP capability. The PCI command register is restored after the read.
- Not ported yet: Linux C shim, GSP firmware upload/RMAPI, MMU, FIFO/command
  submission, UVM, DMA, power management and display/KMS.

## Licensing and attribution

TrustOS's AMD driver is Apache-2.0 and nvdriver is MIT; both are compatible
with OSyx's GPL-3.0-or-later license. The upstream license texts, source
commit, provenance and modifications are kept beside each crate. No code or
text from LiberNT/Wine is used.

## Verification

- `cargo test --locked -p osyx-amdgpu -p osyx-nvidia` checks product/family
  tables, PCI admission, boot-ID decoding, fallen-off-bus rejection,
  register-map offsets and SDMA packet construction on the host.
- QEMU has no AMD DCN or NVIDIA passthrough device; kernel boot tests cover
  the no-GPU path only. On real hardware, boot logs should show the new
  `amdgpu:`/`nvidia:` identification lines before adding any programming
  step.
- No GPU initialization, acceleration or Zen speedup is claimed from these
  probe drivers; those need the firmware/command-submission and userspace
  graphics layers listed above.
