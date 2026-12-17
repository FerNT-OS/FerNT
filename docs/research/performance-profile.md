<!-- SPDX-FileCopyrightText: 2026 v3nn7 -->
<!-- SPDX-License-Identifier: MPL-2.0 -->
# Zen performance profile (2026-10-30)

Measured in QEMU (WHPX, 4 CPUs, 6 GiB, SLIRP network, fresh Zen profile, the
YouTube watch page used in `scripts/zen-test.ps1`). Three boots per row,
`build/bench/bench.ps1`; guest seconds until the window title changes. Network
time through SLIRP varies, so compare several runs, never one.

| | Zen window | YouTube title |
|---|---|---|
| before | 10.7 / 9.5 / 11.5 s | tab crash at 13.1-15.6 s, 3 of 3 |
| after | 8.4 / 9.2 / 8.9 s | 14.8 / 15.5 / 16.1 s |

Earlier runs on an already used profile (no crash) reached the title after
25-30 s.

## Tools

* `kernel/src/prof.rs`: sampling profiler, boot option `prof=<seconds>`
  (`scripts/zen-test.ps1 -Prof 40`, which also builds the kernel with frame
  pointers). 1 kHz on every CPU: user RIP (plus return-address candidates from
  the stack page), kernel RIP with frame-pointer walk; CPU 0 also visits every
  blocked or runnable thread (off-CPU view). No locks or allocation in the
  interrupt handler.
* `scripts/flamegraph.py <serial log>`: flame graph SVGs (on-CPU, off-CPU,
  run queue), folded stacks and `report.md`. Symbols come from `nm -C` of the
  kernel and the user programs, module bases from `winrun: module` log lines.
  These are samples of a real run, not instruction counts; profiling itself
  slows the guest (window title at 13-15 s instead of 9-10 s).

## Findings and fixes

1. **Tab crash on a fresh profile.** The parent could not hand a file
   descriptor to a content process (`PNecko::Reply_GetExtensionFD`,
   `DuplicateHandle` of a file failed with error 50), so the content process
   exited. `DuplicateHandle` of a regular file now reopens the path in the
   other process (`compatibility/win32/src/inherit.rs`).
2. **Soft-float arithmetic** (`__adddf3`, `__muldf3`...) took about a third of
   all user CPU, 9.4 s of the 21 s the browser's main thread ran in a 40 s
   window: user programs are built soft-float and the Windows layer implements
   the C math library in Rust. `runtime/os-std/src/fastfloat.rs` now defines
   the add/sub/mul/div and the exact conversions with SSE2 (the kernel already
   saves SSE state).
3. **Process table lock.** `IrqGuard<process::Table>::drop` was the top
   kernel cost (11 s of CPU in 40 s, interrupts off while spinning); futex
   wait/wake alone took 5.9 s of it just to look up shared mappings. Their keys
   are now kept in a separate index (`process::SHARED_KEYS`).
4. **Zeroing pages that are overwritten.** `SharedMemory::new` cleared every
   file-cache and file-mapping page before copying file data into it
   (2.7 s on the main thread). `SharedMemory::page_from` fills the page once.
5. `fernt_net::wire::sum` (flagged by the CodSpeed flame graph as 93 % self
   time of `internet_checksum[65535]`) adds 64-bit words with end-around carry;
   a test compares it with the old 16-bit loop.

## Still open (from the profile)

* The process table lock no longer guards handle lookups: they live in
  their own table (`HANDLES`). Mappings and page faults still share `TABLE`,
  and `smp::enter_kernel` (entry lock) rose to 4.3 s once the browser ran
  faster.
* `omni.ja` (177 MiB) is no longer read when mapped: a read-only section
  loads 256 KiB runs on first touch. virtio-blk still keeps one request in
  flight, so the run is a synchronous disk read.
* PRISM already renders and presents only damaged rectangles. The remaining
  full-frame copies are in the Win32 path (`memcpy` in `winrun` and
  `vcruntime140`, 5-6 s over 40 s); prism recomposes about 27 frames/s while
  the page animates.
* No GPU acceleration beyond XSAVE/AVX state: Gecko runs software WebRender
  (`gfx.webrender.software`) because FerNT has no Direct3D/OpenGL driver;
  VirtIO-GPU is used as a 2D scan-out only.
* Gecko's own Windows sandbox remains disabled (`MOZ_DISABLE_*` switches),
  while the installed Zen launcher enables remote content processes under
  FerNT's kernel content sandbox (see `browser-sandbox-design.md`). Real Zen
  timing with sandboxed content processes has not been measured yet.


## Optimization pass (2026-12-15)

Changes for the browser's software-rendering and window path:

- `shared/fastmem.rs`: SSE2 `memcpy`/`memmove`/`memset`/`memcmp` override
  the target's scalar `compiler_builtins` routines in every FerNT user
  program (`os-std`), plus Win64 ABI wrappers for winrun's ntdll memory
  exports. Large copies use a 64-byte unrolled `movdqu` loop.
- `draw_dc` (`compatibility/win32/src/user32/gdi.rs`): 32-bpp memory DCs draw
  directly into their DIB storage instead of converting every pixel of the
  whole bitmap out to a top-down `Vec<u32>` and writing it all back on every
  GDI call. `fernt_gfx::Surface` now supports bottom-up (flipped) views so both
  DIB orientations use the same drawing primitives.
- `StretchDIBits`: 1:1 32-bpp `SRCCOPY` copies contiguous source rows in
  bulk rather than computing two divisions and converting every pixel;
  solid-colour raster ops use `fill_rect`.
- `fast_blit`: full-width top-down rows copy in one contiguous block.
- `prism-core`: opaque `draw::blit` masks two pixels per 64-bit store;
  `compositor::commit` copies full-width rows as one block; PRISM presents
  full-width rows with one copy; `Surface::fill_rect` writes two pixels per
  64-bit store.

Host microbenchmarks (x86_64, release Rust, same CPU; not a QEMU/Zen run):

| Workload | Before | After | Speedup |
|---|---:|---:|---:|
| `memcpy` 4 KiB (scalar baseline -> SSE2 asm) | 3.4 GB/s | 60 GB/s | ~18x |
| `memcpy` 64 KiB (target `rep movsq` -> SSE2 asm on host) | 37.6 GB/s | 39.8 GB/s | 1.06x |
| `memcpy` 1 MiB (target `rep movsq` -> SSE2 asm on host) | 8.5 GB/s | 41 GB/s | ~4.9x |
| `memset` 4 KiB (scalar baseline -> SSE2 asm) | 3.8 GB/s | 59 GB/s | ~16x |
| GDI draw into 1920x1080 32-bpp DIB (old full convert-out/back vs direct fill) | 6.0 ms/call | 0.06 ms/call | ~107x |
| `StretchDIBits` 1:1 `SRCCOPY` 1920x1080 (per-pixel vs bulk rows) | 10.5 ms/frame | 1.75 ms/frame | ~6x |

The scalar column for memory primitives is a byte-loop baseline and the
`rep movsq` column is the instruction sequence emitted by the target's
`compiler_builtins` `memcpy` on the host CPU. Real Zen timing still needs a
QEMU boot run on the Windows host.


## PRISM SSE2 pixel kernels (2026-12-15)

`graphics/prism-core/src/simd.rs` adds explicit SSE2 pixel kernels for the
user-space compositor (the `x86_64-unknown-none` user target has no
auto-vectorizer and no SSE feature enabled, so the old loops were scalar):

- `mask_xrgb`: the opaque `draw::blit` path now copies four pixels per 16-byte
  `movdqu`/`pand`/`movdqu` instead of two pixels per 64-bit load/store.
- `convert_bgrx_to_rgbx`: PRISM's RGBX present path swaps red/blue four pixels
  per 16-byte vector instead of one scalar `to_device` call per pixel. A
  full-width, full-stride RGBX present now converts the whole rectangle in one
  contiguous pass.

Both kernels have scalar fallbacks (non-x86-64 or Windows host builds) and
unit tests compare every tail length against the scalar formula. The host
microbenchmark below measures the SSE2 kernels against the scalar loops on
the same x86-64 CPU; it is not a QEMU/Zen run.

| Workload | Scalar | SSE2 | Speedup |
|---|---:|---:|---:|
| opaque blit mask, 1280x720 | 0.225 ms | 0.116 ms | ~1.9x |
| RGBX present conversion, 1280x720 | 1.686 ms | 0.210 ms | ~8.0x |
| opaque blit mask, 1920x1080 | 2.545 ms | 2.138 ms | ~1.2x |
| RGBX present conversion, 1920x1080 | 4.490 ms | 2.490 ms | ~1.8x |


## Kernel entry-lock and memory-path pass (2026-12-17)

The profile's largest remaining kernel cost was the global kernel entry lock
(`smp::enter_kernel`). This pass moves more syscalls that only need their own
object, process-table, VFS or scheduler locks behind the same lock-free
dispatch path as `READ`/`MAP`/`FUTEX`:

- Regular-file `WRITE` copies the user bytes into a kernel buffer before
  taking the open-file `KMutex`, then writes under that file lock; invalid
  or not-yet-present user pages fall back to the normal entry-lock path.
  `READ` now enables interrupts before taking the file `KMutex` (a sleeping
  mutex must not be contended with interrupts masked).
- `FSTAT`, `STAT`, `LSTAT`, `STATFS`, `OPEN`, `GETCWD`, `CLOSE`,
  `SEEK` (including `SEEK_END`), `GETUID`, `SET_FS_BASE`,
  `SET_FS32_BASE`, `SET_GS_BASE` and `SLEEP` bypass the entry lock. Path
  and result buffers are checked page-by-page with `user_read_ready`/
  `user_write_ready` before the copy; pages that are not present yet keep
  the normal path so the copy cannot fault while a per-object lock is held.
- `WAIT_HANDLES` uses the unlocked path only when the item array is mapped
  readable and writable and every waitable polls under its own lock; device
  waitables keep the normal path. Lock-free fast paths now run the same kill
  and suspend safe points as the normal dispatcher.
- `process::shared_key` caches the last shared-mapping lookup per CPU,
  invalidated by an epoch bumped under the `SHARED_KEYS` lock, so hot futexes
  in shared sections (SRW-lock words) no longer take the global mapping index
  lock on every wait/wake.
- The scheduler's thread map is now a thread-id-indexed slot vector instead
  of a `BTreeMap`, making timer-tick, wake and switch lookups O(1) array loads.
- `smp::leave_tickless` checks the tickless flag with a plain load before
  its SeqCst swap (removing a locked instruction from every secondary-CPU
  interrupt), the entry-lock waiter queue is a `VecDeque`, and
  `release_lock` reads the CPU index once.
- `kernel/src/fastmem.rs` keeps the GPR-only builtin overrides (no XMM/YMM
  state touched); `memmove` now copies overlap blocks 32 bytes backward with
  loads before stores, and the kernel self-tests cover every short size,
  unaligned copy/memset/memcmp and both overlap directions.

Verification on this host: `cargo fmt --all --check` passed,
`cargo test --locked` passed all default host-testable members (including
the os-std fastmem tests), and
`cargo check --locked -p fernt-kernel --target x86_64-unknown-none` passed.
A host harness also assembled the exact `kernel/src/fastmem.rs` asm and
checked every length 0..1000 at source offsets 0..8 and destination offsets
0..16, large copies up to 70000 bytes, both memmove overlap directions and
guard bytes. QEMU/Zen timing was not run, so the real speedup of this pass
is not measured yet.
