<!-- SPDX-FileCopyrightText: 2026 v3nn7 -->
<!-- SPDX-License-Identifier: MPL-2.0 -->
# AMD and NVIDIA GPU drivers (firmware and bring-up status)

Status: both vendor GPU drivers identify the device at boot and load/validate
official signed firmware blobs from the VFS into contiguous DMA memory when
present. Hardware engine initialization (AMD PSP/SDMA/GART and NVIDIA
BAR2/Falcon/GSP/CE) is **not implemented or hardware-validated** yet; the
firmware GOP framebuffer and software composition stay active.

The implementation is split into host-tested `no_std` crates and kernel glue:
`firmware/` parses vendor headers, `drivers/gpu/` defines the copy-engine
contract and fallback policy, and `kernel/src/drivers/` supplies PCI/VFS/DMA
access and logging.

## Firmware loading and parsing

`firmware/` (`fernt-gpu-firmware`, host-tested) provides bounds-checked
little-endian parsers with no `unsafe` and no panics on malformed input:

- AMD: `common_firmware_header`, `psp_firmware_header_v1_0`/`v1_1`/`v2_0`,
  `sdma_firmware_header_v1_0`/`v2_0`, `rlc_firmware_header_v2_0`,
  `gfx_firmware_header_v1_0`, `smc_firmware_header_v1_0`,
  `mc_firmware_header_v1_0` and `ta_firmware_header_v1_0`/`v2_0`. Total size,
  header size, ucode range, PSP/TA descriptor ranges, MC debug range, RLC
  arrays and SDMA/GFX jump-table offsets are checked. `crc32_ieee` exposes the
  stored header CRC; strict rejection uses upstream's `size_bytes` rule because
  upstream blobs do not all use a uniform CRC range.
- NVIDIA: `FwBinHeaderV1` (`nvfw_bin_hdr`), `FwBlDesc` (`nvfw_bl_desc`),
  `FwHsHeader`/`FwHsHeaderV2` (signature/patch ranges), `FwHsLoadHeader`/
  `FwHsLoadHeaderV2` (app code/data tables) and `FalconCtxswDesc` (FECS/GPCCS
  IMEM/entry descriptor). Magic, version, table counts and all spans are
  bounded.

`kernel/src/drivers/gpu.rs` reads relative paths under `/lib/firmware/`,
`/etc/firmware/` and `/usr/lib/firmware/` (64 MiB cap), validates headers
before copying, and allocates physically contiguous, 4 KiB-aligned DMA memory
below 4 GiB (`DmaBuffer`, retained per GPU). It also provides
`enable_pci_dma` (`MEMORY_SPACE | BUS_MASTER` with readback check).
`fernt-amdgpu` carries the AMD manifests for Navi 10/14 (SOS, ASD, TA, SDMA,
RLC, PFP/ME/CE/MEC, VCN) and Polaris 10/Polaris 11 (SMU, kicker SMU, MC, SDMA,
RLC, PFP/ME/CE/MEC). `fernt-nvidia` carries manifests for Turing
TU10x/TU11x, Ampere GA100/GA10x, Ada AD10x, Hopper GH100 and Blackwell
GB100/GB202 (GSP container, bootloader/booters where applicable, ACR, SEC2,
FECS and GPCCS). Each loaded blob logs its parsed version/fields and DMA
physical address; missing or invalid blobs are summarized once and select the
fallback path.

`kernel/src/mem/mod.rs` maps MMIO registers uncached (`map_mmio`) and adds
`map_mmio_wc` for write-combining VRAM apertures.

## Copy-engine contract and fallback

`drivers/gpu/` (`fernt-gpu`) defines `GpuCopyEngine::copy_buffer_to_fb`, the
validated `CopyRequest`, `CopyError`, `select_engine` and the `GpuRuntime`
state machine with `RuntimeStats`. `GpuRuntime::bringup` runs the engine's
bounded self-test; only success selects GPU copies. `copy_buffer_to_fb`
returns `NotReady` while fallback is active, and a failing GPU job demotes the
engine back to fallback until a new self-test passes. Missing firmware,
unsupported bring-up, timeout or self-test failure keep CPU composition and
the GOP framebuffer active. The kernel probes register their state in
`GPU_RUNTIME` and log stats from `log_subsystems`; engine bring-up is still
unsupported, so jobs stay on the CPU path.

## Vendor hardware notes

### AMD (`drivers/amdgpu`, `fernt-amdgpu`)

Source of the ported tables/register map/SDMA builders: TrustOS
`kernel/src/drivers/amdgpu/{mod.rs,regs.rs,sdma.rs}`,
<https://github.com/nathan237/TrustOS>, commit
`188a87a60c2bbb1c9957d02dd565d21658564daf`, Apache-2.0
(`drivers/amdgpu/LICENSE-APACHE`, changes in `FERNT-CHANGES.md`).

The probe logs product, family, DCN generation, PCIe link/MSI capabilities,
BAR0/BAR2/BAR5, enables PCI DMA, attempts the manifest load (including SMU/MC
and the extra Polaris 10/11 payload set) and keeps the VFCT/PCI-ROM VBIOS +
ATOM scan. IP Discovery parsing from the end of VRAM, PSP SOS/ring setup,
SDMA0 GART/ring/doorbell submission and DCN programming are not implemented
yet; no AMD engine register is written.

### NVIDIA (`drivers/nvidia`, `fernt-nvidia`)

Source of the ported admission/product tables and boot decoder: nvdriver
`nv-rs-core`, <https://github.com/nvdriver/nvdriver>, commit
`ac1dd0bbb00263890f507cda1f340e8ddedc342b`, MIT, copyright (c) 2026 QuixiAI /
Eric Hartford (`drivers/nvidia/LICENSE-MIT`, changes in `FERNT-CHANGES.md`).

The probe applies the PCI admission gate, logs product/route, wakes D0, reads
`PMC_BOOT_0/1/42`, rejects fallen-off-bus values, logs architecture/MMU/GSP
capability, enables PCI DMA and attempts the architecture manifest (Turing
through Blackwell/Rubin). BAR2/GPU instance setup, page tables, Falcon
IMEM/DMEM loading, GSP-RM, GPFIFO/CE submission and the doorbell self-test are
not implemented yet; no NVIDIA engine register is written.

## Licensing and attribution

TrustOS's AMD driver is Apache-2.0 and nvdriver is MIT; both are compatible
with FerNT's MPL-2.0 license. The upstream license texts, source commit,
provenance and modifications are kept beside each crate. No code or text from
LiberNT/Wine is used.

## Verification and limits

- Host tests cover firmware header parsing (including malformed/truncated
  inputs), AMD/NVIDIA manifests, `CopyRequest` validation and fallback
  selection. The AMD parsers were also checked locally against real
  `linux-firmware` `navi10_sos.bin`, `navi10_sdma.bin`, `navi10_rlc.bin` and
  `navi10_mec.bin`; the NVIDIA container parser against a real GA102 ACR
  container.
- QEMU has no AMD DCN or NVIDIA passthrough device; kernel checks cover
  compilation and the no-GPU path only.
- No AMD/NVIDIA hardware engine initialization, command submission or copy
  acceleration has been run on physical hardware. No GPU speedup is claimed;
  those paths require hardware-tested PSP/Falcon/GSP/CE sequences before they
  can replace the GOP/CPU fallback.
