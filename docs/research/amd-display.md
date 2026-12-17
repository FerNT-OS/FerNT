# Native AMD DCN modesetting

Status: EDID parsing and mode selection are implemented; AMD hardware
identification, firmware validation/loading and host-tested DCN surface
validation helpers are implemented. On AMD hardware the kernel still draws
through the firmware GOP framebuffer. No DCN register is written by the boot
path and no mode set has been hardware-validated.

The target is the display core of the ThinkPad T495 (Ryzen 7 PRO 3700U,
Picasso, PCI `1002:15d8`, DCN 1.0). QEMU cannot emulate AMD DCN, so every
step that programs the device needs hardware validation.

## Implemented

- `drivers/display` (host-tested `fernt-display`): EDID 1.3/1.4 base blocks
  and CEA-861 extension blocks, checksums, detailed timing descriptors,
  established and standard timings, CEA video descriptors, mode
  de-duplication and preferred-mode selection.
- VirtIO-GPU (`kernel/src/display.rs`): the preferred EDID mode starts the
  scanout; the scanout's own size is retried if the device refuses it, and
  `display.mode=WxH` overrides both.
- `kernel/src/drivers/amdgpu.rs`: finds AMD display functions, logs the
  product/family from the host-tested `drivers/amdgpu` crate (`fernt-amdgpu`,
  ported from TrustOS; see [gpu-drivers.md](gpu-drivers.md)), logs the PCIe
  link and BAR sizes, maps known device IDs to a DCN generation, and locates
  the matching VBIOS in ACPI `VFCT` or the PCI expansion ROM. It identifies
  the ATOM header through the pointer at offset `0x48` and logs its source;
  it does not change the display. VFCT matching requires the exact PCI address
  and vendor/device ID.
- Firmware manifest loading: official `linux-firmware` blobs are validated
  with `fernt-gpu-firmware` and copied to contiguous DMA buffers when present;
  PSP/SMU/MC/GFX upload and engine bring-up are not implemented.
- `fernt_amdgpu::dcn` (host-tested): validates and encodes 32-bpp DCN HUBP
  primary-surface register values: geometry limits (16-bit minus-one size
  fields), 256-byte pitch alignment, 256-byte base-address alignment, stride
  and address overflow. `AmdDcnDisplay::set_primary_surface` uses this helper,
  but the boot path never calls it and DCN clocks, HUBP/OTG enable, watermarks
  and the panel link are not programmed. The pitch field keeps the existing
  FerNT convention (aligned pixel pitch minus one) and must be confirmed
  against the DCN 1.0 programming guide on hardware.
- GPU memory plumbing preparation (`fernt-gpu`): host-tested aperture,
  leaf-PTE, GPUVM/GART and buffer-heap abstractions plus kernel window checks
  for SDMA staging/surfaces. These do not configure DCN memory arbitration or
  program GPU page tables for scanout.

## What a DCN 1.0 mode set needs

1. **Register bases.** DCN registers live in BAR0 behind a segment/bridge
   offset. The offsets come from the VBIOS IP discovery table; when the
   table is absent, per-ASIC constants are used. The ATOM header found at
   boot is the entry point to that table.
2. **GPU bring-up.** Before display programming the driver needs stable
   frame-buffer (VRAM) and GTT access, at least the display-related clock and
   power state, and the display microcontroller firmware. Firmware blobs are
   loaded into DMA memory now, but PSP/SMU/MC hardware upload and GPU
   address-translation setup are still missing.
3. **DCN blocks in order.** DCCG (display clock generator, DP DTO),
   HUBP/HUBB (surface fetch and address), DPP (format, scaler), MPC
   (blending, output), OPTC (timing generator), and the link encoder.
   The timing generator takes the values already produced by
   `fernt_display::Timing` (active, blank, front porch, sync width, totals).
4. **The link.** On a laptop panel this is eDP: transmitter setup, link-rate
   and lane-count selection, link training over AUX, and backlight control.
   External outputs add HPD and DP/HDMI encoder selection.
5. **Display data.** EDID over DDC (I2C), not through the GOP. The T495
   panel path needs the AMD I2C/DDC controller; the host-tested I2C crate
   covers DesignWare controllers, which are not the AMD GPU controller.
6. **Framebuffer and scanout.** A VRAM or GTT allocation with the pitch and
   format DCN expects (linear, tiled, or DCC), the surface address, and the
   watermarks for the selected mode.

## Validation plan

- Host tests: EDID and timing parsing (done), DCN surface register-value
  validation/encoding (done), DCN clock divider and watermark calculations
  once they exist.
- QEMU: no DCN device; only the existing VirtIO-GPU path can be exercised
  there (`scripts/desktop-test.ps1` with `-Gpu`).
- T495: boot with `log.screen`, check that the probe reports `DCN 1.0` and an
  ATOM header, then add one hardware-verified step at a time (register
  readback, framebuffer base, timing generator, panel link). Keep the GOP
  path as the fallback until the whole path has been tested, including
  hotplug and resume.

## Deliberately not done

The probe does not interpret the IP discovery table or program anything.
`AmdDcnDisplay` is a validated register-value helper, not an enabled modeset
path. Claiming a mode set from register writes that were never run on
hardware would not be verifiable.
