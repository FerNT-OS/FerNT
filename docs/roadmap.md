<!-- SPDX-FileCopyrightText: 2026 v3nn7 -->
<!-- SPDX-License-Identifier: MPL-2.0 -->
# Roadmap

Where FerNT is today, what comes next, and how we will know it is done.
Rewritten on 2026-12-17 against the code in this tree; the previous
milestone list (audited 2026-10-30) is replaced by this horizon plan.

How to read it:

- **Done** — implemented and exercised by the host tests, the in-kernel
  self-tests or the QEMU suites in [testing.md](testing.md).
- **Now / Next / Later** — horizons in dependency order, not promises with
  dates. An item leaves a horizon only when its exit criteria are met and
  the suites pass.
- Every claim below links to the doc or measurement that backs it. Where
  something is unverified, it says so.

## Where we are today

- **Boot & kernel.** Own graphical UEFI boot manager and a Rust kernel:
  SMP scheduling, 4-level paging with W^X, preemptive threads, futexes,
  validated SYSCALL ABI (v14), resumable user faults, and in-kernel
  self-tests on every test boot. One kernel entry lock still serialises
  the non-fast-path system calls.
- **Storage.** Native NTFS system drive (`C:\` is `/`), FAT32 `/boot`,
  tmpfs, devfs, GPT, NVMe/AHCI/VirtIO/USB mass storage. Removable volumes
  mount at `/media/<label>`. Legacy ext4 is feature-gated and read-only.
- **Desktop.** PRISM compositor (software composition, damage-based
  presents), panel, launcher, AXIS Terminal, Files, Settings, Task
  Manager, System Information, FerNT Setup installer, and `.lnk` Start
  Menu integration for installed Windows programs.
- **Networking.** Native VirtIO-Net stack: Ethernet/ARP/IPv4/ICMP, DHCP,
  DNS, UDP/TCP, ring-3 sockets, HTTPS downloads, Wi-Fi with WPA2.
- **Windows programs.** `winrun` loads PE32+ and 32-bit PE32 programs
  through the PE loader (relocations, imports, forwarders, API sets,
  PEB/TEB/TLS) with original implementations of ntdll, kernel32,
  user32/gdi32, Winsock and dozens more DLLs. Events, mutants, semaphores
  and waitable timers are now native kernel objects (ABI v14, syscalls
  115–118) with kernel wait queues instead of user-space polling.
  Latest published Win Parity scan (2026-12-17, commit `b2d6c60`, Windows
  11 10.0.26100): **x64 31.8%**, **x86/WoW64 28.5%** of reference exports
  ([win-parity.md](win-parity.md), [windows-compatibility.md](windows-compatibility.md)).
- **Real applications.** The Zen Browser Windows build runs and plays
  YouTube in QEMU (software WebRender, FerNT kernel content-process
  sandbox, Gecko's own Windows broker off). The Steam client installs,
  loads its UI and CEF browser process; its GPU process is still blocked
  (see Now §2). Four small Win32 utilities ship in `/opt/apps`.
- **Releases.** Signed live ISO/USB images and system updates are built
  from channel branches and clean `v*` tags. Today only the rolling
  `canary-latest` pre-release is published; there is no stable release
  yet — closing that gap is Now §1.
- **Hardware.** Tested on a Lenovo ThinkPad T495. Drivers exist for much
  more (NVMe, AHCI, wired NICs, Intel Wi-Fi, AMD/NVIDIA identification),
  but most of it is unverified off QEMU and the T495.

| Area | State |
|---|---|
| UEFI boot manager, kernel, SMP, memory | Done |
| NTFS/FAT32/tmpfs/devfs, GPT, VFS | Done (ext4 legacy, read-only) |
| PRISM desktop, shell apps, installer | Done (software rendering) |
| Native networking (IPv4 stack, Wi-Fi WPA2) | Done |
| Rust user programs via FerNT Std | Done (genuine `std` port: see Next) |
| PE32+/PE32 loader + winrun runtime | Initial subset, growing weekly |
| Native Windows sync objects (ABI v14) | Done (this change) |
| Zen Browser on FerNT | Runs in QEMU; sandbox validation pending |
| Steam client on FerNT | Installs and starts; GPU process blocked |
| Signed updates & channel releases | Done; first stable release pending |
| GPU 3D acceleration | Planned (2D scan-out today) |
| Documentation & downloads on the website | Done (this change) |

## Now — one stable release, and unblocking the big programs

### 1. First stable release

Publish a signed stable release from a clean `v*` tag. Exit criteria:

- [ ] Host tests, freestanding checks and the QEMU suites (boot/user,
      Windows, desktop, network, sandbox) pass on the release commit.
- [ ] The release workflow runs those gates before signing, not only
      after (today it builds and signs; suites are run locally).
- [ ] `fernt--live.iso` / `fernt--live-usb.img` from that tag are the
      site's stable download, with the canary/dev/beta/preview rolling
      tags published alongside.

### 2. Windows compatibility: the remaining application blockers

Measured gaps, in the order they block real programs
([windows-compatibility.md](windows-compatibility.md),
[research/zen-bringup.md](research/zen-bringup.md)):

- **CEF/Steam GPU process.** Chromium's sandbox broker writes into a
  suspended child (`VirtualAllocEx`, `WriteProcessMemory`, ntdll
  interceptions), but winrun's cross-process memory calls work only on
  the calling process. Design a kernel-checked cross-process memory
  broker (explicit grants, no direct foreign address-space access) or a
  supported sandbox-off path that reaches a Steam window. Exit
  criterion: `steam.exe` opens its window in QEMU.
- **Delay-load remainder.** About 150 CEF delay-loaded imports sit in
  paths not reached yet, plus `WSALookupServiceBegin` (NS_NLA) and
  loading the 32-bit `steamservice.dll` into the 64-bit client.
- **Debug-event API.** `CreateProcessW` with `DEBUG_PROCESS` /
  `DEBUG_ONLY_THIS_PROCESS` needs `WaitForDebugEvent` /
  `ContinueDebugEvent`; everything else works today.
- **MSVC C++ exception objects.** `operator new` returns NULL instead of
  throwing `std::bad_alloc` because the throw lives in the application's
  `vcruntime140`/`msvcp140` and winrun has no MSVC exception objects.
- **Zen sandbox validation.** Run a real Gecko content process under the
  FerNT kernel sandbox in QEMU end-to-end (policy exists and is enabled
  by the launcher; validation is still pending), then extend the same
  restrictions to other browser process types.
- Keep raising measured coverage: Win Parity x64 from 31.8% and x86 from
  28.5% (2026-12-17 scan), prioritised by what Zen/Steam/Office-class
  programs actually import, not by export count.

### 3. Performance: remove the remaining global locks and copies

From [research/performance-profile.md](research/performance-profile.md):

- Split `TABLE` so mappings and page faults stop sharing one lock with
  process records; keep shrinking what runs under `smp::enter_kernel`
  (the Dec-2026 pass already moved file I/O, futexes, waits and the
  native Win32 objects to lock-free paths).
- Damage-based presents on the Win32 path: PRISM already presents only
  damaged rectangles, but winrun/`vcruntime140` still copy whole frames
  on the way there.
- Re-profile Zen after each change with `prof=N` + flame graphs; a
  change lands only with a before/after number, not an impression.

### 4. Real-hardware verification round

- Boot the live USB image on the T495 and at least one machine with a
  different storage/NIC combination; file bugs from serial logs as
  fixes, not notes.
- Verify the paths that are code-complete but hardware-unproven: Intel
  Wi-Fi (`iwm`), battery/EC reporting, I2C-HID keyboards/touchpads,
  NVMe and AHCI interrupt completion (MSI-X with polling fallback).

## Next — depth: GPU, media, platform maturity

- **GPU 3D path.** A 3D route (VirtIO-GPU virgl or a native driver)
  behind the Direct3D/OpenGL compatibility surface, so Gecko/CEF can
  leave the software renderer. The 2D present path (damage flushing,
  native render backend) is the foundation; AMD/NVIDIA modesetting on
  real hardware stays identified-but-not-initialised until this lands.
- **PRISM per-pixel alpha** (ARGB8888 windows) so window shapes and
  shadows stop being rectangular.
- **Media in Files:** H.264, VP9 and AV1 playback (a registered viewer
  application), JPEG thumbnails, and BigTIFF/JPEG-compressed TIFF
  reading. WAV/FLAC/MP3/AAC/M4A/Opus/WebM(VP8) already play back.
- **Genuine Rust `std` port** milestones ([rust-std.md](rust-std.md)):
  FerNT Std covers `thread`, `Mutex`/`Condvar`, `fs`, `process`, time
  and TLS today; the port replaces it incrementally, program by program.
- **AXIS job control** (background jobs, `fg`/`bg`) — the last shell
  feature on the graphics doc's list.
- **CI that proves releases:** run the Linux-portable gates (host tests,
  freestanding checks, `scripts/build-linux.sh`) in the release workflow
  before signing; keep the Windows-host QEMU suites as the deep check.
- **Installer breadth:** install/boot verification across more firmware
  (the live ISO boots from CD/DVD; the USB image from UEFI media), and
  keep the "Setup erases the selected disk" warning impossible to miss.

## Later — exploratory, only when the above is proven

- **Cross-process Windows model:** job objects, tokens/logon sessions,
  service control and certificate stores modelled honestly (today they
  are query-only or explicitly unsupported), so Gecko's own broker and
  service-style programs have something real to bind to.
- **More Windows surface:** general child-window controls, richer
  DirectX/D3D11 object coverage, SSPI security packages (SChannel over
  rustls is the candidate), and kernel-driver hosting beyond the current
  foundation (no asynchronous IRPs, no real devices yet).
- **.NET and managed PE32+** execution — currently refused by the loader.
- **Secure Boot:** the loader is unsigned, so Secure Boot must be off.
  A signing story is a project decision, not a quiet change.
- **Legacy ext4:** decide keep-or-remove once the NTFS system drive has
  proven itself on more hardware; today it is feature-gated, read-only.
- **C++ components:** still none. Rust-first stands until a component
  genuinely needs otherwise ([cpp-interop.md](cpp-interop.md)).

## Real hardware today (scope and limits)

- **Display:** GOP on physical hardware; VirtIO-GPU under QEMU with EDID
  preferred-mode selection. AMD display/VBIOS and NVIDIA boot registers
  are identified at boot; native modesetting is not implemented.
- **SMP:** user threads run in parallel; kernel entry uses a common lock
  (Now §3).
- **USB:** xHCI with hub support; device/topology coverage is limited.
- **Laptop input:** PS/2 (with lock LEDs) works. HID over I2C (pointer
  devices and touchpads via DesignWare, found through ACPI by `i2chidd`)
  is implemented but polled and unverified on real hardware; gestures,
  multi-touch and interrupt-driven input are not supported.
- **Power:** shutdown uses ACPI S5 via FADT/`_S5` where available;
  firmware behaviour varies.

## Principles (unchanged)

- Independent implementation: no Microsoft code, no Wine/Proton/ReactOS
  code, no redistributed Windows binaries. Unsupported behaviour returns
  explicit NTSTATUS/Win32 errors — never a stub that pretends to work.
- W^X everywhere; user pointers validated; the setuid bits are not
  honoured; sandbox policy is installed by the kernel before a
  restricted child runs.
- Stable Rust toolchain only (`rust-toolchain.toml`); host-testable
  cores where possible; MPL-2.0 for code, trademark terms for assets.
- Progress is measured, not narrated: Win Parity scans, QEMU suites,
  `prof=` flame graphs and release artefacts are the evidence. This
  roadmap is updated when a horizon item lands, not on a schedule.
