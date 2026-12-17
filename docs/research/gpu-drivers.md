<!-- SPDX-FileCopyrightText: 2026 v3nn7 -->
<!-- SPDX-License-Identifier: MPL-2.0 -->
# AMD and NVIDIA GPU drivers (firmware and bring-up status)

Status: both vendor GPU drivers identify the device at boot and load/validate
official signed firmware blobs from the VFS into contiguous DMA memory when
present. Shared GPU memory-management primitives (apertures, leaf page tables,
GPUVM/GART mapping, buffer heap and DMA window checks) are implemented and
host-tested in `drivers/gpu`. The AMD SDMA0 kernel engine now has validated
packet builders, ring cursor/wrap handling, copy/fill batching, fence
sequencing and VRAM/GART/target range checks, but its ring/doorbell bring-up
has **not** been hardware-validated. The NVIDIA engine's self-test honestly
reports `Unsupported` because BAR2/MMU, Falcon/GSP, GPFIFO and CE submission
are not implemented. Without a successful on-hardware engine self-test the
firmware GOP framebuffer and software composition stay active.

The implementation is split into host-tested `no_std` crates and kernel glue:
`firmware/` parses vendor headers, `drivers/gpu/` defines the copy-engine
contract, memory manager and fallback policy, `drivers/amdgpu/` and
`drivers/nvidia/` hold vendor tables, packet/register helpers, and
`kernel/src/drivers/` supplies PCI/VFS/DMA access, MMIO and logging.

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

`kernel/src/drivers/gpu.rs` reads relative paths under `/FerNT/Firmware/`
(64 MiB cap), validates headers before copying, and allocates physically
contiguous, 4 KiB-aligned DMA memory below 4 GiB (`DmaBuffer`, retained per
GPU). It also provides `enable_pci_dma` (`MEMORY_SPACE | BUS_MASTER` with
readback check). `fernt-amdgpu` carries the AMD manifests for Navi 10/14
(SOS, ASD, TA, SDMA, RLC, PFP/ME/CE/MEC, VCN) and Polaris 10/Polaris 11 (SMU,
kicker SMU, MC, SDMA, RLC, PFP/ME/CE/MEC). `fernt-nvidia` carries manifests
for Turing TU10x/TU11x, Ampere GA100/GA10x, Ada AD10x, Hopper GH100 and
Blackwell GB100/GB202 (GSP container, bootloader/booters where applicable,
ACR, SEC2, FECS and GPCCS). Each loaded blob logs its parsed version/fields and
DMA physical address; missing or invalid blobs are summarized once and select
the fallback path.

`kernel/src/mem/mod.rs` maps MMIO registers uncached (`map_mmio`) and adds
`map_mmio_wc` for write-combining VRAM apertures.

## GPU memory management

`drivers/gpu/src/memory.rs` (`fernt_gpu::memory`, host-tested, `no_std +
alloc`, no `unsafe`) provides the memory abstractions used by the kernel
glue and available to later vendor backends:

- `MemoryRegion` validates page-aligned, non-empty apertures and checks
  byte-range containment/overlap.
- `GpuPte` encodes a 64-bit leaf PTE with FerNT's generic internal layout
  (valid, writable, system/GART, snooped flags plus 4 KiB frame). This is
  **not** claimed to be the AMD GPUVM or NVIDIA MMU bit layout; a vendor
  backend must translate it before hardware programming.
- `GpuPageTable` is a bounded flat leaf table with atomic span map/unmap,
  overlap and bounds checks; `GpuVm` adds first-fit contiguous virtual
  allocation; `GpuGart` maps physically contiguous system-RAM buffers as
  snooped GART pages.
- `GpuBufferManager` is a first-fit buffer heap with absolute-address
  power-of-two alignment, splitting and free-block coalescing.
- `GpuMemoryMap` tracks up to 16 registered DMA-accessible VRAM/GART windows
  for request bounds validation.

Kernel wiring in `kernel/src/drivers/gpu.rs`: the AMD probe registers the
BAR0 VRAM aperture as a `Vram` window. The render path registers its
contiguous staging `DmaBuffer` as a `Gart` window (re-registering when it
grows) and the linear scanout surface as a `Vram` window in the shared
`GpuMemoryMap`. `fill_rect`/`copy_rect` verify source and destination
spans against registered windows and the AMD engine repeats the
VRAM/GART/target range checks before packet submission. Bounds failures,
staging allocation failures or window-table exhaustion reject the request
before submission so the caller keeps the CPU/GOP fallback. This is window
bookkeeping over existing physical apertures, not a VRAM allocator or GPUVM
page-table programming yet: the BAR0 address is used only as the declared
window, and no PTE is written to hardware.

## Copy-engine contract and fallback

`drivers/gpu/` (`fernt-gpu`) defines `GpuCopyEngine::copy_buffer_to_fb`,
`fill_fb`, the validated `CopyRequest`/`FillRequest`, `CopyError`,
`select_engine` and the `GpuRuntime` state machine with `RuntimeStats`.
`GpuRuntime::bringup` runs the engine's bounded self-test; only success
selects GPU copies. Copies/fills return `NotReady` while fallback is active,
and a failing GPU job demotes the engine back to fallback until a new
self-test passes. Missing firmware, unsupported bring-up, timeout or
self-test failure keep CPU composition and the GOP framebuffer active. The
kernel probes register their state in the global GPU runtime and log stats,
window count and memory rejections from `log_subsystems`.

## Vendor hardware notes

### AMD (`drivers/amdgpu`, `fernt-amdgpu`)

Source of the ported tables/register map/SDMA packets: TrustOS
`kernel/src/drivers/amdgpu/{mod.rs,regs.rs,sdma.rs}`,
<https://github.com/nathan237/TrustOS>, commit
`188a87a60c2bbb1c9957d02dd565d21658564daf`, Apache-2.0
(`drivers/amdgpu/LICENSE-APACHE`, changes in `FERNT-CHANGES.md`).

The probe logs product, family, DCN generation, PCIe link/MSI capabilities,
BAR0/BAR2/BAR5, enables PCI DMA, registers the BAR0 VRAM window, attempts the
manifest load (including SMU/MC and the extra Polaris 10/11 payload set) and
keeps the VFCT/PCI-ROM VBIOS + ATOM scan. The host-tested `fernt_amdgpu::sdma`
module now adds checked packet builders (alignment, 4-byte size multiple,
64 MiB packet limit, overflow), ring-control encoding, `RingCursor`
wrap/commit validation, rectangular-span validation and fence sequencing
helpers. `fernt_amdgpu::dcn` validates and encodes 32-bpp DCN HUBP surface
register values (256-byte pitch alignment, address alignment/span bounds).

When a complete AMD manifest was loaded, `AmdSdmaEngine` maps BAR2/BAR5,
allocates a 4 KiB ring and fence buffer, programs the SDMA0 GFX ring base,
RPTR writeback address, ring control and doorbell control registers, and runs
a fenced fence-packet self-test with a 200 ms CPU-memory poll. Copies/fills
validate request geometry, check source/destination spans against the
registered GART/VRAM/target windows, build checked row packets in ring-sized
batches (one ring kick/fence per batch) with increasing fence markers, and
wait for each fence. This sequence is **not hardware-validated**; ring enable
bits, RPTR writeback format, doorbell address/index and address-space
assumptions still need PHY hardware testing. IP Discovery parsing, PSP
SOS/ring setup, GART/GPUVM page-table setup and firmware upload to the
microcontrollers remain unimplemented. `AmdDcnDisplay::set_primary_surface`
uses the validated DCN helper but is not called by the boot path; DCN clock,
OTG, panel-link and modeset sequences are not implemented.

### NVIDIA (`drivers/nvidia`, `fernt-nvidia`)

Source of the ported admission/product tables and boot decoder: nvdriver
`nv-rs-core`, <https://github.com/nvdriver/nvdriver>, commit
`ac1dd0bbb00263890f507cda1f340e8ddedc342b`, MIT, copyright (c) 2026 QuixiAI /
Eric Hartford (`drivers/nvidia/LICENSE-MIT`, changes in
`FERNT-CHANGES.md`).

The probe applies the PCI admission gate, logs product/route, wakes D0, reads
`PMC_BOOT_0/1/42`, rejects fallen-off-bus values, logs architecture/MMU/GSP
capability, enables PCI DMA and attempts the architecture manifest (Turing
through Blackwell/Rubin). `NvidiaCopyEngine::new` validates BAR0 and maps it,
but `self_test` only performs a read-only `PMC_BOOT_0` liveness check and
returns `Unsupported`; it never sets ready or accepts a copy.
`fill_fb`/`copy_buffer_to_fb` report `Unsupported` after request
validation. `NvidiaDisplay` validates geometry/pitch/span and refuses to
write guessed PDISPLAY registers. BAR2/GPU instance setup, MMU page tables,
Falcon IMEM/DMEM loading, GSP-RM boot, GPFIFO/CE channel creation and CE0
submission remain unimplemented.

## Licensing and attribution

TrustOS's AMD driver is Apache-2.0 and nvdriver is MIT; both are compatible
with FerNT's MPL-2.0 license. The upstream license texts, source commit,
provenance and modifications are kept beside each crate. No code or text from
LiberNT/Wine is used.

## Verification and limits

- Host tests cover firmware header parsing (including malformed/truncated
  inputs), AMD/NVIDIA manifests, `CopyRequest`/`FillRequest` validation,
  fallback selection, GPU memory primitives (regions, PTE encoding, leaf
  page tables, GPUVM/GART VA allocation, buffer heap alignment/coalescing,
  window bounds) and AMD SDMA packet/ring/rect/DCN helpers. The AMD parsers
  were also checked locally against real `linux-firmware` `navi10_sos.bin`,
  `navi10_sdma.bin`, `navi10_rlc.bin` and `navi10_mec.bin`; the NVIDIA
  container parser against a real GA102 ACR container.
- QEMU has no AMD DCN/Navi SDMA or NVIDIA passthrough device; kernel checks
  cover compilation and the no-GPU path only.
- No AMD/NVIDIA hardware engine initialization, ring programming, command
  submission, page-table programming or copy acceleration has been run on
  physical hardware. The AMD SDMA path's register writes are unverified until
  tested on real hardware; the NVIDIA path explicitly reports unsupported.
  No GPU speedup is claimed.
