<div align="center">

# FerNT

**A new x86-64 operating system, written from scratch in Rust.**

[![CI](https://github.com/FerNT-OS/FerNT/actions/workflows/ci.yml/badge.svg)](https://github.com/FerNT-OS/FerNT/actions/workflows/ci.yml)
[![License: MPL-2.0](https://img.shields.io/badge/License-MPL--2.0-orange.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-stable-000000.svg)](https://www.rust-lang.org/)

Its own UEFI boot manager, kernel, file systems, network stack, compositor
and desktop — plus a compatibility layer that runs Windows PE32+ and PE32
programs natively fast, with kernel-backed synchronization objects.

Boot it live, install it, or open a Windows program on it. Everything in
this tree was written for FerNT, in the open — and a good part of it with
an AI assistant in the loop (see [Contributing](#ai-assisted-contributors-welcome)).

**Status:** under active development and not abandoned — see
[STATUS.md](STATUS.md) for what is being worked on.

**[Website](https://fernt-os.github.io/FerNT/) · [Documentation](https://fernt-os.github.io/FerNT/docs/)
· [Download ISO](https://fernt-os.github.io/FerNT/#download) · [Roadmap](https://fernt-os.github.io/FerNT/docs/roadmap.html)
· [Contributing](#contributing)**

[![FerNT desktop](site/assets/desktop.jpg)](https://fernt-os.github.io/FerNT/)

**[Visit fernt-os.github.io/FerNT →](https://fernt-os.github.io/FerNT/)**

</div>

## Screenshots

| | |
|:---:|:---:|
| ![Launcher](docs/screenshots/launcher.jpg) | ![AXIS Terminal](docs/screenshots/terminal.jpg) |
| **Launcher and Files** | **AXIS Terminal** |
| ![Settings](docs/screenshots/settings.jpg) | ![Task Manager](docs/screenshots/task-manager.jpg) |
| **Settings** | **Task Manager** |
| ![Files](docs/screenshots/files.jpg) | ![FerNT Setup](docs/screenshots/installer.jpg) |
| **Files** | **FerNT Setup** |

## What it is

- **Boot**: FerNT Boot Manager, a graphical UEFI application that validates
  and starts the kernel.
- **Kernel**: SMP (ACPI MADT, APIC), 4-level paging with W^X, preemptive
  scheduler, ring 3 processes and threads, futexes, a system call ABI with
  pointer validation (v14, incl. native Windows synchronization objects),
  and in-kernel self-tests on every test boot.
- **Storage**: a native **NTFS** driver as the system drive (`C:\`, mounted
  at `/`), FAT32, tmpfs, devfs, GPT, NVMe, AHCI, VirtIO and USB mass storage.
  ext4 is legacy and feature-gated read-only (`legacy-ext4`).
- **Network**: Ethernet, ARP, IPv4, ICMP, DHCP, DNS, UDP and TCP with
  ring-3 sockets; HTTPS (rustls) for downloads and updates; Wi-Fi with WPA2.
- **Desktop**: PRISM, a compositor running as an ordinary process, with a
  panel, launcher, quick settings, notifications, desktop shortcuts and
  native applications (Files, AXIS Terminal, Text Editor, Settings, Task Manager, System
  Information, FerNT Setup).
- **Windows programs**: `winrun` loads PE32+ and PE32 programs and DLLs
  with original implementations of ntdll, kernel32, user32/gdi32, comdlg32,
  Winsock and more — events, mutants, semaphores and timers are native
  kernel objects, so waits block in the kernel instead of polling in
  userspace. The Zen Browser (Windows build) runs and plays YouTube on it.
- **Drivers** written for FerNT, plus OpenBSD drivers through a small
  compatibility layer: `re(4)` (Realtek Ethernet), `iwm(4)` (Intel Wi-Fi)
  with net80211, `azalia(4)` (HD Audio). Input from USB (xHCI and EHCI) keyboards, mice,
  tablets and touch screens, PS/2, HID over I2C and virtio-input.
- **Laptops**: the battery, AC adapter, lid and thermal zones are read from
  the firmware's own ACPI methods by a user-space service; the task bar
  shows the charge and warns when it runs low.

Real hardware it is tested on: Lenovo ThinkPad T495 (AMD Ryzen, Intel
Wireless-AC 9260, Realtek Ethernet, Realtek ALC257). Everything else runs
in QEMU with OVMF in the automated tests.

## Try it

Fastest path: grab the live ISO or USB image straight from
**[the website download section](https://fernt-os.github.io/FerNT/#download)**,
or from [Releases](https://github.com/FerNT-OS/FerNT/releases) below.

1. Download the live USB image from
   [Releases](https://github.com/FerNT-OS/FerNT/releases)
   (`fernt--live-usb.img` release, `fernt-<channel>--live-usb.img` pre-releases)
   and write it to a USB
   stick (Rufus, balenaEtcher or `dd`; this erases the stick).
2. Boot the computer from the stick (x86-64 UEFI, Secure Boot off, at least 512 MiB of RAM).
   The live system runs entirely in RAM and touches no disk.
3. To install, connect to the Internet (Wi-Fi in quick settings, or a
   cable) and open **Install FerNT** on the desktop. Setup erases the disk
   you choose.

## Updates

Installed systems keep themselves up to date. `/bin/fernt-update` checks the
latest [release](https://github.com/FerNT-OS/FerNT/releases) once a day,
verifies its Ed25519 signature against the key built into the system and
installs the new programs, kernel and boot loader; your settings and files
in `/etc`, `/home` and `/var` stay as they are. A notification asks for a
restart when an update is installed. The previous kernel stays as
`KERNEL.OLD` on the EFI partition.

`/bin/pkg` installs single applications from a repository of packages
signed the same way; a package can write only its own directory
([docs/packages.md](docs/packages.md)).

Publishing a release (maintainers):

```powershell
.\scripts\release.ps1 -Version 0.2.0   # signed release update + live images in build\release
```

## Release channels and CI

`FERNT_CHANNEL` selects the build channel: `canary`, `dev` (default), `beta`,
`preview` or `release`. Channel builds show their edition and build tag in the
desktop watermark and system information (hidden by default on `release`,
where Settings can enable it), log with channel-appropriate diagnostics, and
name their live images `fernt-<channel>--live-usb.img` / `.iso` (`fernt--live.*`
on `release`). GitHub Actions builds `canary` from the `canary` branch into
`canary-latest`, `dev` from the `dev` branch into `dev-latest`, `beta` from
the `beta` branch into `beta-latest`, `preview` from the `preview` branch
into `preview-latest`, tagged pre-releases (`v*-beta*`, `v*-preview*`,
`v*-rc*`), and standard releases from clean `v*` tags.

## Build

On a Windows 11 host with Rust, MSYS2 (QEMU, OVMF, clang) and WSL
(Ubuntu 24.04 for root tree staging; e2fsprogs only for legacy ext4 fixtures):

```powershell
.\scripts\check-env.ps1          # verify Rust targets, QEMU, OVMF
.\scripts\build.ps1 -Live        # live USB image and ISO (build\fernt-<channel>--live-usb.img; release: build\fernt--live-usb.img)
.\scripts\run-qemu.ps1           # build and boot the desktop in a QEMU window
.\scripts\test.ps1               # host unit tests and QEMU tests
.\scripts\net-test.ps1           # network tests in QEMU
```

Only image files under `build/` are written; no host disk is touched.

## Source tree

| Path | Contents |
|---|---|
| `boot/` | UEFI boot manager, ELF validation, boot graphics |
| `kernel/` | the kernel and its drivers |
| `drivers/bsd/` | OpenBSD drivers and their compatibility layer |
| `storage/` | NTFS, FAT32/exFAT, legacy ext4, VFS, tmpfs, GPT, 7-Zip reader |
| `network/` | the network stack |
| `graphics/` | PRISM compositor, protocol, UI toolkit |
| `compatibility/` | PE parser and loader, Win32 subsystem (`winrun`) |
| `runtime/` | system calls and FerNT Std |
| `userspace/` | init, desktop and applications, Setup, HTTPS tools, updates |
| `shared/` | boot protocol, system call ABI, crypto, input, update manifest |
| `docs/` | design documentation; [overview](docs/overview.md), [architecture](docs/architecture.md) |

## License & Trademarks

FerNT is free software under the Mozilla Public License, version 2.0
(`MPL-2.0`, see [LICENSE](LICENSE)).

The FerNT name, wordmark and logo are trademarks of the FerNT project and its
contributors. All original FerNT visual assets, logos, icons, wallpapers,
branding files and screenshots, including the trademarked assets in `assets/`,
are Copyright (c) FerNT contributors, **All Rights Reserved**, and are excluded
from MPL-2.0. See [assets/LICENSE](assets/LICENSE) and
[TRADEMARK.md](TRADEMARK.md) for the full terms.

Commercial use of the trademarked assets in `assets/` requires an active
Corporate Sponsorship status and prior written trademark permission. Any
company, organization, or commercial entity wishing to use, display,
distribute, or bundle trademarked assets or brand elements from `assets/`
(including in modified builds, commercial products, hardware, or services)
must have active Corporate Sponsorship status with the FerNT project and hold
explicit written permission from the FerNT copyright/trademark holder. Without
both, commercial entities must strip all trademarked assets and FerNT branding
before distributing any derivative work.

Third-party parts keep their own licences: the OpenBSD and NetBSD sources in
`drivers/bsd` (ISC and BSD, notices in each file), Intel device firmware in
`drivers/bsd/firmware` (`LICENCE.iwlwifi_firmware`, `LICENCE.ibt_firmware`),
the bundled fonts (SIL OFL), the Rust crates from crates.io, and ported GPU
driver material (`drivers/amdgpu` Apache-2.0, `drivers/nvidia` MIT; notices
and license files in those directories).

## Support

FerNT is developed in spare time and has no company behind it. If you find it
useful and want to help it continue, you can support the work through:

- [GitHub Sponsors](https://github.com/sponsors/v3nn7)
- [Ko-fi](https://ko-fi.com/v3nn7)

Sponsoring is entirely optional. It does not buy placement in the roadmap —
the best way to influence the project is still a good bug report or a pull
request.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development, testing and pull requests. Report security issues as described in [SECURITY.md](SECURITY.md).

### AI-assisted contributors welcome

FerNT is built in the open, and a growing part of it is written
human-plus-AI side by side. If you code with an assistant — Claude,
ChatGPT, Copilot, a local model, whatever sits next to your editor —
you are genuinely welcome here. Same rules as any contributor:

- **Read [`AGENTS.md`](AGENTS.md) first.** It is the repo's instruction
  file for coding agents (and handy for humans): how to build and test
  on Linux and Windows, which check commands to run, target crates,
  PR labels, and the project's hard rules.
- **Small, focused pull requests.** One topic per PR (a driver, the
  Win32 layer, the site, docs). Run the checks listed in
  [docs/testing.md](docs/testing.md) and say in the PR what you ran —
  and what you did not.
- **No fake success.** Unsupported behaviour returns an explicit error;
  a stub that pretends to work is worse than a missing feature. When in
  doubt, ask in an issue before opening a large PR.
- **Docs and tests count as much as code.** A rendered docs page, a
  regression fixture, or a serial log from real hardware is a real
  contribution — with or without an AI next to you.

New to OS development? Boot the live image, read the
[overview](docs/overview.md), and pick something small: a driver quirk,
a missing Win32 function, a flaky test. Bring your assistant; we will
review it like any other pull request.
