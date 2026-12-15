# fernt-amdgpu

AMD GPU identification data, PCI discovery constants, Navi 10 register map and
SDMA packet layout for FerNT.

Source: TrustOS `kernel/src/drivers/amdgpu/{mod.rs,regs.rs,sdma.rs}`,
<https://github.com/nathan237/TrustOS>, commit
`188a87a60c2bbb1c9957d02dd565d21658564daf`, licensed Apache-2.0. The upstream
license text is in `LICENSE-APACHE`.

The host-tested crate is the hardware-independent part. The kernel driver
(`kernel/src/drivers/amdgpu.rs`) supplies PCI configuration access, VBIOS/VFCT
lookup and MMIO mapping. It currently only identifies the device: it does not
load firmware, program DCN or submit SDMA packets.

Changes for FerNT are listed in `FERNT-CHANGES.md`.
