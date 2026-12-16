# FerNT: detailed overview

FerNT is a new x86-64 operating system written from scratch, primarily in Rust:
its own graphical UEFI boot manager, its own kernel, and its own user-space
standard library (FerNT Std). The long-term goal is native execution of
unmodified Windows PE32+ applications through an independently developed NT
compatibility layer; an initial tested subset is implemented (see
[docs/roadmap.md](roadmap.md)).

## What works today (tested in QEMU + OVMF)

- `BOOTX64.EFI`: graphical boot screen (logo, progress bar tied to real boot
  stages, animated spinner), ELF64 kernel validation, page tables, BootInfo,
  ExitBootServices, kernel hand-off; clear error screen for bad kernels.
- Kernel: GDT/TSS/IDT, exception diagnostics, bitmap frame allocator,
  4-level paging with W^X/NX, growable heap, preemptive round-robin scheduler
  with kernel threads and per-thread FPU/SSE and FS state, framebuffer status
  screen, 25 in-kernel self-tests.
- Storage ([docs/storage.md](storage.md)): GPT boot disk; a native **NTFS**
  driver as the system drive (`C:\`, mounted at `/`) with MFT records,
  resident/non-resident/sparse runs, `$Bitmap` allocation, directory
  B-trees, reparse-point symlinks, Windows attributes and dirty-bit
  mount/unmount handling; the EFI partition as FAT32 `/boot`, tmpfs `/tmp`
  and `/run`, devfs `/dev` (null, zero, a ChaCha20-based `random`, console,
  root-only disks); a VFS with mounts, symbolic links, current directories,
  Unix permissions and per-process handles. Legacy ext4 is feature-gated
  (`legacy-ext4`) and read-only. What FerNT writes is verified on the host
  with the native `ntfscheck`, mtools and `fatcheck`.
- User space: static ELF64 programs loaded from the file system
  (`/bin/init` starts the system; names are searched in `/bin` and
  `/usr/bin`), `spawn` and `execve` with argv, environment and a System V
  auxiliary vector; multi-threaded ring 3 processes with wait, zombies and
  orphans, futexes and FS-base TLS, SYSCALL/SYSRET ABI v6 with pointer
  validation, and Rust programs built on FerNT Std (`println!`, collections,
  heap, time, args, environment variables, `process::Command` incl. `exec`,
  `thread::spawn`, `thread_local!`, `Mutex`, `Condvar`, `fs`,
  `env::current_dir`, `SystemTime`, panics): `init` runs 69 checks using
  `worker` and `probe` children.

- Windows compatibility: `/bin/winrun` loads PE32+ programs and DLLs with
  relocations, imports, forwarding, API sets, PEB/TEB and TLS. Original
  implementations of a subset of ntdll, kernel32, user32/gdi32, Winsock,
  SetupAPI and IP Helper run console, file, thread and GUI tests on FerNT.
  The built-in Win32 DLLs are real PE32+ forwarder DLLs in
  `C:\FerNT\System32` that forward to hidden in-process backends; `C:` maps
  to `/` and mounted volumes get `D:`..`Z:`. Four small applications
  (`textedit.exe`, `diskutil.exe`, `devmgr.exe`, `netcenter.exe`) are
  installed in `/opt/apps`; the launcher runs them through winrun. See
  [docs/windows-compatibility.md](windows-compatibility.md).
- Native networking: VirtIO-Net, Ethernet/ARP/IPv4/ICMP, DHCP, DNS, UDP/TCP,
  ring-3 sockets and tools (`net`, `netstat`, `ping`, `dns`, `nc`).
- Native graphics: VirtIO-GPU 2D scanout and damage flushing through PRISM,
  with GOP framebuffer fallback; native Task Manager and Settings alongside
  the existing desktop applications. Composition remains in software.
- Windows 11 research
  ([API sets and forwarding](research/windows11-apiset-and-forwarding.md));
  a bounds-checked, zero-copy PE32+ parser
  (headers, sections, imports, exports with forwarders, relocations, TLS,
  exception data), tested on local fixtures, malformed and mutated inputs,
  and swept without a single panic over the 4 372 files of `System32`.

## Quick start (Windows 11 host)

```powershell
.\scripts\check-env.ps1   # verify Rust targets, QEMU, OVMF
.\scripts\build.ps1       # build loader, kernel, programs; GPT disk build\fernt.img (ESP + NTFS root)
.\scripts\build.ps1 -Live # build\fernt-<channel>--live.iso: compressed live system image (CD/DVD, runs in RAM)
.\scripts\run-qemu.ps1    # boot in a QEMU window (serial log: build\serial.log)
.\scripts\test.ps1        # host unit tests, clippy, QEMU boot/fault/user tests
```

The default image boots directly to the desktop and includes the pinned,
unmodified Zen Browser Windows payload (downloaded and verified on the first
build). Zen is installed under `/opt/zen`, launched through `/system/bin/zen`,
and registered as the default web/HTML browser. Its persistent profile is in
`/home/user/.config/zen/profile`. Interactive images default to an 8 GiB root
partition (`-RootMiB` overrides it); QEMU runs default to 8196 MiB RAM. Use
`-NoZen` for a small development image.
The launcher disables speculative content-process prelaunch and limits the
content-process pools (two general workers, one per isolated site).
The default boot artifact is the GPT disk `build/fernt.img`. `-Live` instead
builds `build/fernt-<channel>--live.iso` (about 10 MiB): the stripped kernel and userland
as a zlib-compressed cpio root (`rootfs.z` boot module) in a FAT16 El Torito
image. It is a plain optical-disc image — ISO9660 with a zeroed system area
and no hybrid MBR — so it boots from CD/DVD or as a QEMU `-cdrom`, not from a
USB stick written byte-for-byte. The live session runs entirely in RAM and
touches no disk. The loader is unsigned, so Secure Boot must be off; firmware
needs x86-64 UEFI and 512 MiB of RAM.

Interactive QEMU runs use four physical cores by default (four logical CPUs,
one thread per core; `-CpuCount 1..16`).
The kernel discovers enabled CPUs through ACPI MADT, starts them with
INIT/SIPI, schedules user threads across them and supports thread affinity.
Each CPU has its own GDT/TSS, kernel stack pointers and APIC timer. Kernel
entries currently use a coarse lock; user code runs in parallel, and NMI
shootdowns invalidate remote TLBs before physical frames are reused. Use
`smp=off` on the kernel command line to keep only the boot CPU.

Desktop shortcuts live in `/home/user/Desktop`: right-click an application in
the launcher and choose **Add to desktop**, double-click its icon to open it,
and drag it to move it on the grid. Positions are saved across boots; dropping
on an occupied cell swaps the icons. **Remove shortcut** removes only the link.

The Text Editor uses FerNT system file dialogs through `GetOpenFileNameW` and
`GetSaveFileNameW` (Ctrl+O, Ctrl+S and Ctrl+Shift+S). The common-dialog DLL also
exports the ANSI variants and `CommDlgExtendedError`; folder selection uses
`SHBrowseForFolderA/W` and `SHGetPathFromIDListA/W/Ex`. These are filesystem
dialogs with filters, filename validation, default extensions, new folders,
overwrite confirmation and cancellation. Custom hooks/templates, multiple
selection and modern COM `IFileDialog` are not implemented.

Kernel and userspace checks run only with `init.args=tests` (submodes such as
`init.args=tests,win,7111,7112` select a suite). Without that gate, even
`test.exit` / `test.fault` do not run diagnostics. Test images explicitly use
`-NoZen` and omit the browser; release images omit the Windows test fixtures.

For the interactive desktop, run
`powershell -ExecutionPolicy Bypass -File scripts/run-qemu.ps1`.
Each interactive run uses its own image under `build/run/`; builds and tests
can replace `build/fernt.img` without invalidating a running VM's filesystem.
Builds in the same workspace wait for each other and use separate temporary
root filesystem directories, so a test build cannot remove a Zen build's files.
The session image is kept after exit. `-NoBuild` boots a private copy of the
current base image, including that image's saved boot command line.

Building the root image stages the tree and its Unix metadata with WSL
(Ubuntu 24.04) and formats NTFS with the native Rust `mkntfs` builder; the
host checks use `ntfscheck`. MSYS2 provides QEMU, OVMF and mtools. Only image files under
`build/` are written; no host disk or partition is touched.

## Layout

| Path | Contents |
|---|---|
| `boot/uefi-loader` | FerNT Boot Manager (UEFI application) |
| `boot/gfx` | integer-only 2D renderer, fonts, splash layers (shared with kernel) |
| `boot/elf` | bounds-checked ELF64 validation (kernel and user policies) |
| `boot/assets` | generated logo/font assets (`scripts/gen-assets.py`) |
| `kernel` | the kernel; `kernel/mm` holds host-tested memory algorithms |
| `compatibility/pe-parser`, `compatibility/pe-loader`, `compatibility/win32` | PE parser/linker and winrun; tests and Windows application sources |
| `storage/ntfs` | NTFS driver (`fernt-ntfs`), native `mkntfs` and `ntfscheck` tools |
| `storage/ext4` | legacy ext4 driver (`fernt-ext4`), feature-gated read-only on external drives |
| `storage/fat` | FAT32 driver (`fernt-fat`), `mkfat32` / `fatcheck` tools |
| `storage/vfs`, `storage/tmpfs`, `storage/part` | VFS building blocks, tmpfs, GPT (`mkdisk`) |
| `shared/crypto` | ChaCha20 DRBG and SHA-256 for `/dev/random` |
| `shared/bootinfo`, `shared/abi` | boot protocol and system call ABI |
| `runtime/os-sys`, `runtime/os-std` | raw system calls, FerNT Std |
| `userspace/apps` | user programs `init`, `worker` (`/bin`) and `probe` (`/usr/bin`) |
| `docs` | design and status documentation |

Documentation starts at [docs/architecture.md](architecture.md).

## License

FerNT is licensed under the Mozilla Public License, version 2.0 (`MPL-2.0`,
see `LICENSE`). The FerNT name, logos and original visual assets are All Rights
Reserved and not licensed under MPL-2.0; see `TRADEMARK.md`.

Third-party parts keep their own licences: the OpenBSD and NetBSD sources
under `drivers/bsd/openbsd` and `drivers/bsd/netbsd` (ISC and BSD, notices in
each file), device firmware under `drivers/bsd/firmware` (Intel
redistributable licence, `LICENCE.iwlwifi_firmware`), bundled fonts (OFL),
Rust crates from crates.io (each under its own licence), and ported GPU
driver material (`drivers/amdgpu` Apache-2.0, `drivers/nvidia` MIT).
