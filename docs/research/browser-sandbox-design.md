<!-- SPDX-FileCopyrightText: 2026 v3nn7 -->
<!-- SPDX-License-Identifier: MPL-2.0 -->
# Browser content sandbox: implementation notes

Status: FerNT enforces a kernel-level sandbox for Zen content processes. The
installed `/system/bin/zen` launcher enables remote content processes, and
winrun starts every `/opt/zen/zen.exe -contentproc` child with FerNT's
deny-by-default filesystem and syscall policy before the child executes.
Gecko's own Windows sandbox broker remains disabled (restricted tokens, job
objects and suspended-process patching are unsupported).

**Validation gap:** the kernel policy and host-side pieces are tested, but a
real Zen content process has not been run under this policy on a Windows host
with QEMU yet. Policy coverage is provisional until a real Gecko content
process renders a page, exchanges IPC and uses the network under it. This is
an FerNT-native sandbox, not a claim that Gecko's Windows sandbox is emulated
or that every browser process type is sandboxed.

## Policy and launcher integration

The static Zen content policy lives in `shared/abi/src/sandbox.rs`; host tests
check that it is read-only and deny-by-default, and `storage/vfs` tests check
the actual `PathPolicy` resolution against it.

- Read-only filesystem allowlist:
  `/bin/winrun` (read + execute, for the kernel loader),
  `/opt/zen`, `/Windows`, `/etc/TZ`, `/etc/hostname`,
  `/etc/fernt/registry/machine.reg` and `/dev/random`.
  No rule grants write access. `/etc` is not a broad rule: user credentials,
  the Wi-Fi config, DPAPI keys and the Zen profile are outside the policy.
- `ZEN_CONTENT_SYSCALLS` allows process-local memory and thread operations,
  file reads, shared memory, local pipes, the brokered channel and waits.
  Process creation/exec, sockets and DNS, display access, global IPC
  listeners/connectors, mounts, `KILL`, user/clock changes, file mutation,
  `LINK`, `IMAGE_PUBLISH`, process/device listings and firmware access are
  omitted, so the dispatcher returns `PermissionDenied` for them before any
  fast path. `PROC_INFO` is allowed only for the caller's own process; every
  other process record is denied.
- Winrun treats `/opt/zen/zen.exe` with `-contentproc` as restricted without
  an opt-in environment variable. The unrestricted browser parent requests
  `spawn_restricted`; a restricted child trying to start another restricted
  child is refused by the kernel with `PermissionDenied`. The kernel installs
  the policy before loading `/bin/winrun` and before the first instruction.
- The launcher keeps Gecko's own broker disabled with `MOZ_DISABLE_*_SANDBOX`
  so Gecko starts normal remote content children without trying unsupported
  token/job patching; those children are then sandboxed by FerNT.

Implemented and exercised by `scripts/sandbox-test.ps1` (also with `-Winrun`):
policy installation at child creation, inheritance through `exec`, VFS path
checks during resolution including hard-link and timestamp operations, handle
restrictions, IPC isolation, deny-by-default syscall filtering, broker channel
grants and held-start children.

The VFS checks resolved paths whenever an explicit lookup policy is supplied.
An unrestricted parent can request both policies for a child before loading
its image; descendants inherit them. Restricted children cannot inherit file
stdio handles, receive kernel file or file-backed-section handles over IPC
channels, publish shared images, connect to or register global IPC services,
or kill processes other than themselves or their direct children. Emergency
broker file grants are read-only regular files only: the parent sends the
path and the child reopens it under its own path policy, so a path outside
the allowlist still fails.
A parent may grant one broker channel as child handle 3, plus up to 32 channels
in consecutive handles from 4. The kernel validates every granted handle
before starting the child. An unrestricted parent may also grant a channel to
its live, restricted direct child after startup. Anonymous channel pairs
avoid exposing a service name.

The retained broker channel can grant events, anonymous sections, connected
pipes and read-only regular files after startup. It refuses writable files,
file-backed sections and unsupported object types. A restricted child cannot
open the named handle service, so child-to-parent `DuplicateHandle` transfers
are not available; Gecko requests that need that direction fail closed and
must be connected through the browser IPC channel or an explicit grant.

A deny-by-default syscall allowlist is checked before the dispatcher's fast
paths and inherited by children. The installed launcher sets
`browser.tabs.remote.autostart` and `browser.tabs.remote.autostart.2` to true
with Fission off and one content process per category to keep the software
rendering configuration small.

For diagnostic `sandbox` and `sandboxfat` probes only, init creates a fresh
registry hive that disables Mozilla's separate Windows launcher. That skips
its mitigations and is not a production workaround. It lets the probe reach
the browser while cross-process launcher setup remains unsupported. Mozilla's
[launcher registry implementation](https://github.com/mozilla-firefox/firefox/blob/main/toolkit/xre/LauncherRegistryInfo.cpp)
describes the force-disabled state. The installed launcher uses the normal
Windows launcher path.

An experimental FAT-backed QEMU probe of the official Zen 1.23.4b package
initially failed because the launcher requested `CREATE_SUSPENDED`. FerNT now
starts a held initial thread and supports resuming it from the parent. A
subsequent probe reached a denied cross-process memory operation and then
raised `0xc000001d` without the required CPU features. With SSE4.2 and the
diagnostic launcher bypass, Zen reaches content-process creation. It passes an
invalid standard input handle and a connected pipe. Winrun preserves invalid
and null standard handles, uses `/dev/random` for its CSPRNG, and can relay
connected pipes. A subsequent probe started Gecko children and loaded
`xul.dll`, but an unsupported post-start `DuplicateHandle` caused the content
IPC channel to close. A later probe reached a request to duplicate an audio
pipe; this is now supported experimentally. Other redirected standard handles
remain unsupported, and none of these probes establishes that a sandboxed
content process renders a page.

The initial thread is held before it can run, including for restricted
children. Only its direct parent can resume it. A held child whose parent exits
is terminated and reaped. Winrun currently represents the primary-thread
handle using the process object; full Windows thread-handle semantics and
remote-process memory operations remain unimplemented.

FerNT enforces the boundary in the kernel, independently of the Win32
compatibility process. A command-line flag or environment variable alone is
not an authority to enter or leave the sandbox.

## Boundary

- A trusted browser parent requests a content-process policy at creation.
  The kernel installs it before the child can execute userspace code.
- Restrictions survive `exec` and propagate to every descendant. A child
  cannot relax them or create an unrestricted descendant.
- Deny access by default. Explicitly allow only the files, IPC endpoints,
  inherited objects and system calls needed by content processes. The exact
  policy must come from observing and testing a real Gecko content process.
- Check filesystem access during kernel path resolution, including symlink
  expansion, case-insensitive lookups, mount crossings, creation, rename and
  hard links. Checking a caller-supplied string alone is insufficient.
- Account for already-open and IPC-transferred handles. A path restriction
  must not be bypassed by receiving a file object or using an inherited one.
  Define and enforce which objects a trusted broker may grant to a child.
- Apply syscall restrictions before all dispatcher fast paths. Cover process
  control, privileged devices, networking, IPC, memory and handle operations; a
  filtered call must fail closed rather than silently succeed.

## Validation before enabling broadly

Run `scripts/sandbox-test.ps1` to boot the sandbox-specific kernel tests with
an existing `build/esp` loader and a temporary FAT directory. Add `-Winrun` to
build a small PE fixture and verify that a restricted Windows child cannot
read a file that its parent can read, and can use an inherited Windows event
and connected pipe, and that the parent can grant an event after startup
without granting a file. This needs the MSVC Rust target.

Host checks:

```sh
cargo test --locked -p fernt-abi -p fernt-vfs
```

Run `scripts/zen-test.ps1 -Installed` (or the diagnostic `sandbox` probe) on a
Windows host to test the real Zen content process under the actual policy.
Before treating the sandbox as validated, verify page rendering, IPC and
network access, then try direct and indirect file access, symlink/rename/hard
link escapes, `exec` and child inheritance, pre-opened and transferred
objects, access to other processes and logs for `DuplicateHandle` failures
that are refused by the broker. A partial filter or a boot without a real
sandboxed Gecko content process must not be described as a complete browser
sandbox.
