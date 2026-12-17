<!-- SPDX-FileCopyrightText: 2026 v3nn7 -->
<!-- SPDX-License-Identifier: MPL-2.0 -->
# Windows compatibility

**Status: initial PE32+ runtime implemented and tested in QEMU.** The first
Windows 11 research pass (API set schema, export forwarding) is in
[research/windows11-apiset-and-forwarding.md](research/windows11-apiset-and-forwarding.md).

## Principles

- Independent implementation of observable behaviour; no Microsoft code,
  no redistributed Microsoft binaries, no Wine/Proton/ReactOS code.
- Research notes stay in `research/` (with question, Windows build,
  methodology, evidence, uncertainties, proposed implementation, regression
  tests) and are kept separate from implementation code.
- Host research uses small documented-API test programs and REA static
  analysis; nothing on the host is patched or replaced.
- Unsupported behaviour returns explicit NTSTATUS / Win32 errors; no stubs that
  pretend to succeed.

## Architecture and supported surface

`/bin/winrun program.exe [args...]` is a normal FerNT ring-3 program. It maps
validated PE images through `compatibility/pe-loader`, enforces W^X, applies
DIR64 relocations, resolves named/ordinal imports and export forwarders,
maps the implemented API set contracts, builds PEB/TEB and TLS state, runs
DLL/TLS initializers, then calls the entry using the Windows x64 ABI. GS
holds each Windows thread's TEB and is switched by the kernel. FS remains
available to the FerNT runtime. Supported exceptions may resume through a
registered vectored handler; unhandled faults terminate the FerNT process.

Native Windows synchronization: events, mutants, semaphores and waitable
timers are first-class kernel objects (`kernel/src/win.rs`, syscalls
115-118), not user-space emulation over futexes. Winrun's Win32 handles wrap
kernel handles; WaitForSingleObject/WaitForMultipleObjects/WaitOnAddress
style waits on these objects use the kernel wait queues, Windows auto-reset,
recursion, wait-all and timer-deadline semantics, and an owning thread's
exit abandons its mutants (`WAIT_ABANDONED`). Kernel objects also travel
between processes in inherited handles and `DuplicateHandle`, so cross-process
events and mutants wake waiters directly instead of polling shared memory.
Waits mixing native objects with process-local objects (threads, processes,
files) keep a bounded polling fallback for the non-native part.

The built-in Win32 modules are real PE32+ forwarder DLLs in
`C:\FerNT\System32` (`/FerNT/System32`). Each wrapper exports the module's
public names and ordinals and forwards them to a hidden width-agnostic
built-in backend compiled into `winrun` (the `fernt.backend.*` modules).
For 64-bit programs the System32 file is tried first and the built-in table
is the fallback; PE32 programs use the built-in table directly. Other DLLs
are searched beside the executable and in the current directory. Missing
DLLs and symbols produce a loader diagnostic before the entry point
executes. The generator `scripts/gen-system-dlls.py` derives the PE files
from the same export scan used by `winparity.py`.

| Module | Implemented subset |
|---|---|
| ntdll | File/section/memory operations, thread creation and waits, process/time queries, last-error/status helpers, events/mutants/semaphores/tokens by native names, NtDuplicateObject (this process), Zw* aliases of the Nt entry points |
| kernel32 / kernelbase | Console and synchronous file I/O, handles, process/thread identity and exit, threads, events/mutexes/semaphores/waits, TLS, virtual memory/heap, clocks, environment/arguments, dynamic DLL loading, strings and UTF conversion |
| kernel32 volume APIs | Mounted-volume drive letters (`C:` is `/`, real extra mounts get `D:`..`Z:`), volume information/capacity, volume/device paths and drive/volume enumeration, UTF-16 FindFirstFile/FindNextFile/FindClose with ASCII-insensitive wildcards |
| user32 / gdi32 | Top-level PRISM windows, message queues, paint/input/timers, software GDI text/brushes/pens/rectangles, MB_OK and MB_OKCANCEL dialogs |
| ws2_32 | IPv4 TCP/UDP sockets, bind/connect/listen/accept, send/receive, basic socket options, DNS/getaddrinfo and ordinal imports |
| setupapi | Read-only ALLCLASSES/PRESENT inventory from real kernel PCI functions and attached HID inputs; descriptions, classes, hardware IDs, locations |
| iphlpapi | GetAdaptersInfo, GetIfTable, GetNetworkParams and synchronous ICMP echo, backed by FerNT interface counters/configuration, DNS and PingSocket |
| version | GetFileVersionInfoSizeW/GetFileVersionInfoW read actual PE RT_VERSION data; VerQueryValueW returns checked fixed, string and translation values |
| kernel32 synchronization | Shared/exclusive SRW locks, serialized InitOnceExecuteOnce with failure retry, condition variables with lock reacquisition, aligned 32-bit WaitOnAddress and wake operations |
| kernel32 waitable timers | Manual/automatic reset, relative/absolute deadlines, periodic timers, cancellation and object waits, backed by native kernel waitable timer objects |
| kernel32 / psapi | K32EnumProcessModules/Ex and EnumProcessModules/Ex report actual modules of the current process with byte-capacity checks |
| advapi32 / security-base | SID construction/copy/equality, common well-known SIDs, bounded ACL/ACE building and validation, absolute security-descriptor setters and absolute/self-relative getters; query-only process identity tokens |
| kernel32 / ntdll exception callbacks | Vectored hardware exceptions and continue handlers, top-level filter and continuable RaiseException; real Win64 CONTEXT integer/control/x87/SSE state over native CPU fault delivery |

SetupAPI rejects unsupported properties (including registry driver-service
information); it does not install drivers or fabricate driver names.
IP Helper reports unknown link speed as zero. Adapter statistics are the
real stack counters; MIB_IFROW's legacy DWORD counters wrap at 32 bits.
Version APIs do not merge MUI satellites. WaitOnAddress sizes other than
an aligned DWORD fail explicitly. Waitable timer APCs, suspend wakeups
and requested high-resolution timer creation are unsupported.
Timer creation currently accepts default security and TIMER_ALL_ACCESS;
custom security attributes or restricted access requests fail explicitly.
Module enumeration does not support remote processes or 32-bit module filters.
Process tokens derive user/group SIDs from actual kernel credentials as
S-1-22-1-uid / S-1-22-2-gid. Groups include World, Authenticated Users,
Builtin Users and, for native uid 0, Builtin Administrators. These are FerNT
identity mappings, not fabricated Windows accounts. Only TokenUser,
TokenGroups, TokenOwner, TokenPrimaryGroup and TokenType queries are supported.
Token handles enforce TOKEN_QUERY, including rights-reduced duplicates.
Impersonation, Windows privileges, token mutation and sandbox enforcement
are not implemented. Custom security descriptors/inheritable handles in
Win32 file/directory/thread/event/mutex/semaphore creation fail explicitly;
default attributes with a null descriptor and no inheritance are accepted.

### Kernel driver services (foundation)

Windows `.sys` kernel drivers are PE32+ x86-64 images with subsystem
`IMAGE_SUBSYSTEM_NATIVE` (1). FerNT validates those images (machine type,
subsystem, executable image flag, non-zero entry point in an executable
section, W^X sections, only DIR64 relocations, import table, no
delay-imports), maps and relocates them in `winrun` with the Windows x64
`DRIVER_OBJECT`/`DEVICE_OBJECT`/`IRP` layouts, resolves their imports only
against an explicit shim table, and calls `DriverEntry(DriverObject,
RegistryPath)` on a dedicated Windows ABI stack. The shims are the small
set `DbgPrint`, `DbgPrintEx`, `IoCreateDevice`, `IoDeleteDevice`,
`IoCallDriver`, `IofCompleteRequest`, `IoCreateSymbolicLink`,
`IoDeleteSymbolicLink`, `ExAllocatePoolWithTag`, `ExAllocatePool2`,
`ExFreePool`, `ExFreePoolWithTag`, `RtlZeroMemory`, `RtlCopyMemory`,
`RtlMoveMemory`, `RtlFillMemory`, `RtlInitUnicodeString`,
`RtlInitAnsiString` and `KeGetCurrentIrql` from `ntoskrnl.exe`. Device
objects, extensions, symbolic links, pool memory and synchronous
`IRP_MJ_DEVICE_CONTROL` dispatch exist only in the `winrun` driver host;
pool allocations are zeroed page mappings (pool type and tag ignored) and
asynchronous IRP completion is not supported. They do not create real
kernel devices, attach hardware or run at ring 0.
Real `ntoskrnl` exports outside that list fail with an explicit missing
import, and WDF/KMDF imports report unsupported before any driver code runs.
The SCM stores `SERVICE_KERNEL_DRIVER` services in
`HKLM\SYSTEM\CurrentControlSet\Services\<name>` with `ImagePath`,
`Type`, `Start`, `ErrorControl` and `DisplayName`; starting/stopping one
requires the administrator token's `SeLoadDriverPrivilege` and calls
`DriverEntry`/`DriverUnload`. A real driver that needs unsupported kernel
APIs, hardware, interrupts, DMA, kernel threads or asynchronous I/O is
rejected or fails honestly; this is a foundation, not full Windows kernel
driver compatibility.

User-mode access uses the same in-memory namespace. `IoCreateDevice` records
named devices and `IoCreateSymbolicLink` normalizes `\DosDevices\Name`,
`\??\Name`, `\\.\Name` and `\Device\Name` forms. `CreateFileW`/`CreateFileA`
opens a loaded driver's device through `\\.\Link` or
`\\?\GLOBALROOT\Device\Name` with `OPEN_EXISTING` (other dispositions fail
with `ERROR_INVALID_PARAMETER`, `DELETE` access with `ERROR_ACCESS_DENIED`).
A missing device reports `ERROR_FILE_NOT_FOUND`; a loaded but unstarted
driver reports `ERROR_SERVICE_NOT_ACTIVE`. `DeviceIoControl` sends one
synchronous `METHOD_BUFFERED` `IRP_MJ_DEVICE_CONTROL` to the driver's first
device, validates committed caller input/output/returned/overlapped ranges,
copies input and output bytes, sets `lpBytesReturned`, completes a supplied
`OVERLAPPED` synchronously and maps driver NTSTATUS failures to Win32 errors.
`ReadFile`/`WriteFile` on driver handles fail with `ERROR_INVALID_FUNCTION`
(`ERROR_ACCESS_DENIED` without the matching access), `GetFileType` reports
`FILE_TYPE_CHAR`, waits treat the handle as ready and `CloseHandle` releases
it. There is no `IRP_MJ_READ`/`IRP_MJ_WRITE` dispatch, asynchronous completion
queue, device open/close dispatch, buffered/direct/neither I/O method
selection or cross-driver dispatch beyond the first device.
`QueryServiceConfigW` and `QueryServiceConfigA` return the registry-backed
`QUERY_SERVICE_CONFIG`
layout (64 bytes fixed on x64, 36 on 32-bit) with
`ERROR_INSUFFICIENT_BUFFER` and the required size; `QueryServiceConfig2W`/
`QueryServiceConfig2A` and service descriptions are not implemented.
`EnumServicesStatusExW`/`EnumServicesStatusExA` enumerate the service list.

## Software GDI surfaces

`user32/gdi.rs` supplies display/information DCs and memory DCs. Selected
bitmaps own stable DWORD-aligned storage; CreateDIBSection exposes that
storage until DeleteObject. Both DIB row orientations and BI_RGB
1/8/16/24/32-bpp data are decoded to the software renderer's 32-bit pixels;
16/32-bit BI_BITFIELDS masks are also accepted. SRCCOPY preserves all four
bytes between 32-bpp surfaces. Window drawing uses the same paint and region
clipping as memory drawing, and EndPaint/ReleaseDC present damage to PRISM.
Regions use nonoverlapping rectangles and preserve holes through boolean
operations. SaveDC/RestoreDC retain selections, colors, clip and transform.

This is still a software subset. Display DCs expose capabilities rather than
permission to overwrite the desktop. File-mapping-backed DIB sections, RLE,
DIB_PAL_COLORS, arbitrary raster operations and OpenGL pixel formats are
unsupported. Bitmap atlas fonts have no sfnt tables or TrueType outlines;
the compositor has no ICC profile. Those queries report failure. Glyph
indices are local atlas identities; glyph bitmaps support an identity MAT2.
Cubics are flattened to 24 line segments; geometric pen joins and transformed
rectangular paths use rectangle approximations. Matrix state composes fully;
raster blits and glyph images currently transform their origins without
resampling their pixels for scale/rotation. Only MM_TEXT is accepted. These
limits and a successful GDI fixture do not imply that Gecko can render a
browser window.

## Programs and tests

Shell process identity supports Get/SetCurrentProcessExplicitAppUserModelID.
The explicit UTF-16 ID is shared by the process's threads, starts unset in
each child process, and each query returns a separate CoTaskMemFree-owned
copy. These APIs store application metadata; PRISM taskbar grouping policy
is still separate.

`scripts/build-wintests.ps1` uses MSYS2 clang/lld and public import libraries
to build the test executables without a C runtime. `scripts/win-test.ps1`
boots `init.args=win,7111,7112 test.exit`, runs them on FerNT, and checks both
their own assertions and the host TCP/UDP echo server's log:

- `minimal.exe`: relocation and exit code 42.
- `shell.exe`: known folders, the task allocator, and explicit process
  AppUserModelIDs, including Unicode/copy ownership, length limits, clearing,
  cross-thread updates and child-process isolation.
- `ole2.exe`: OLE apartment initialization, nested counts separate from COM
  counts, STA/MTA conflicts, matching teardown and thread isolation; GUID
  strings (CLSIDFromString, IIDFromString, StringFromGUID2/CLSID/IID),
  drop-target registration, the OLE clipboard calls, ReleaseStgMedium and
  CoIncrementMTAUsage. No drag source exists between windows, so DoDragDrop
  ends as cancelled and no drop ever reaches a target; OleGetClipboard only
  returns a data object this process set.
- `msgwait.exe`: MsgWaitForMultipleObjects(Ex) and GetQueueStatus (current
  and new QS_* bits, MWMO_INPUTAVAILABLE, cross-thread post wake-up) and
  SHGetPropertyStoreForWindow (values shared per window as VT_LPWSTR text,
  S_FALSE for a stored value, dropped with the window).
- `dwm.exe`: dwmapi window attributes (cloaking, extended frame bounds),
  composition timing on a 60 Hz clock and DwmFlush; imm32 with no input
  context (FerNT has no IME); wtsapi32 session notifications.
- `keyboard.exe`: the US layout (00000409) through MapVirtualKeyEx and
  ToUnicodeEx, generated from Windows' own layout tables, layout queries and
  Get/SetKeyboardState.
- `input.exe`: capture, TrackMouseEvent (WM_MOUSELEAVE), GetLastInputInfo,
  MapWindowPoints, EnumThreadWindows, display devices and the current mode,
  clipboard format atoms, icons (CreateIconIndirect/GetIconInfo/DestroyIcon)
  and the user32 clipboard, which is always empty (OLE is the only writer).
- `shlpath.exe`: PathCombineW, PathFindFileNameW, PathIsNetworkPathW,
  PathUnExpandEnvStringsW, StrStrIW and IsOS (ordinal 437).
- `secattr.exe`: SECURITY_ATTRIBUTES with a descriptor on unnamed sections
  (ignored, as Windows does), named sections (stored and reported by
  GetSecurityInfo) and new directories (the DACL becomes the mode).
- `hello.exe`: console, command line, PEB/TEB, modules and errors.
- `fileio.exe`: files, sharing and delete-on-close inside one winrun process.
- `threads.exe` / `windll.dll`: synchronization, TLS, memory and DLL loading.
- `winsock.exe`: TCP and UDP against a host server.
- `gui.exe`: a real PRISM window, GDI painting and timers, including a
  32-bpp DIB copied from a memory DC into the PRISM surface and read back.
- `gdi2.exe`: native-Windows-verified DC/bitmap lifetimes, exposed DIB pixels,
  SRCCOPY (including overlap), BLACKNESS/WHITENESS, row order and partial
  scan lines, 32/24/16/8-bpp conversion, region holes and serialization,
  paths, saved DC state, XFORM composition, aligned/clipped text, font queries
  and unsupported OpenGL entry points. C static assertions verify the x64
  layouts independently of Rust.
- `sysadmin.exe`: volume/directory data, buffer sizing, device/adapter
  enumeration, handle lifetime and ICMP payload preservation. C static
  assertions independently verify the Windows x64 structure sizes.
- `version.exe`: real version-resource values, UTF-16 strings, translations,
  insufficient buffers and missing values; the same fixture also runs on Windows.
- `synch.exe`: concurrent readers, once success/failure retry, condition
  handoff/timeouts, futex wakeups, module handles/capacities and real timers.
- `ntbase.exe`: the native names under those objects — NtCreateEvent and
  friends (set, reset, clear, pulse, query, named open and its collision and
  not-found status codes), NtCreateMutant/NtOpenMutant/NtReleaseMutant/
  NtQueryMutant, NtCreateSemaphore/NtQuerySemaphore, same-process
  NtDuplicateObject (including close-source; other processes return
  STATUS_NOT_SUPPORTED), NtFlushBuffersFile, NtQueryPerformanceCounter,
  NtOpenProcessToken/NtOpenThreadToken/NtQueryInformationToken and the Zw*
  aliases of the Nt entry points (they are the same entry point for a
  user-mode caller). Also the counted-string helpers (copy, append,
  convert, size, free), RtlCharToInteger, case mapping of wide characters
  and counted strings, RtlComputeCrc32, RtlCrc32 (CRC-32C), RtlCrc64,
  RtlTimeFieldsToTime/RtlTimeToTimeFields and the 1970/1980 second
  conversions, PulseEvent and the ANSI lstr* family including the
  unsuffixed names. Semaphores stay unnamed, as in kernel32, so
  NtOpenSemaphore reports STATUS_OBJECT_NAME_NOT_FOUND. Expectations in
  `ntbase.exe` follow the documented NT semantics (previous event state as
  a LONG, `\BaseNamedObjects\` names, octal detection, overflow checks and
  day validation in RtlCharToInteger and RtlTimeFieldsToTime). The same
  test covers the RtlInit*Ex forms, integer formatting into bytes and wide
  strings, ANSI/wide string comparison, prefix and x65599 hashing, RTL_BITMAP
  set/clear/count/query operations, GUID text conversion, the version and
  product-type queries, RtlUniform, the SID layout and comparison helpers
  (RtlInitializeSid, the length and subauthority accessors, RtlCopySid,
  RtlEqualSid, RtlEqualPrefixSid) and the ntdll spellings of the memory
  primitives. It also checks UTF-8/UTF-16/ANSI counted conversions and UTF-8
  counted strings, RtlCreateUnicodeString* and RtlEraseUnicodeString,
  RtlUpperChar/RtlUpperString, RtlCompareMemoryUlong, LUID copy/equality,
  the 64-bit RTL_BITMAP_EX operations, classic bitmap range counts, run
  searches, copies and extraction, and the PE header/section/RVA helpers
  (RtlImageNtHeader, RtlImageNtHeaderEx, RtlImageRvaToSection,
  RtlImageRvaToVa, RtlAddressInSectionTable, RtlImageDirectoryEntryToData)
  on a synthetic image and the running module. Native timers are covered
  through NtCreateTimer/NtOpenTimer/NtSetTimer/NtCancelTimer/NtQueryTimer
  and their Zw aliases: relative and immediate deadlines, remaining time,
  cancellation, bad handles/classes, named collision/open and the unsupported
  APC callback status. NtCompareObjects/ZwCompareObjects compare kernel
  objects. RtlIpv4AddressToString*/RtlIpv4StringToAddress*,
  RtlIpv6AddressToString*/RtlIpv6StringToAddress* and the Ethernet
  address/string helpers cover dotted quads, inet_aton shorthand, ports,
  IPv6 compression, IPv4-mapped/compatible forms, brackets, scopes and
  terminators. Bitmap range operations mask whole words and run searches
  skip non-matching words; UTF conversions avoid per-call heap buffers.
  FerNT's ANSI code page is UTF-8, so the non-ASCII multibyte expectations in
  `ntbase.exe` are for FerNT's code page rather than a Windows-1252 host.
- `security.exe`: independently encoded SID/ACE/descriptor fields, bounds
  and error paths, self-relative offsets, token sizes/pointers, query rights
  and handle lifetimes. Also run after native setuid(1000,1000) and exec.
- `exceptions.exe`: actual UD2, access faults, divide, INT3, software raise,
  CONTEXT edits, callback order, independent threads and top-level filter.
  Native `worker fault-checks` also verifies kernel continuation validation.

`scripts/build-winapps.ps1` builds four GUI applications from
`compatibility/win32/apps/src`: Text Editor, Disk Utility, Device Manager
and Network Center. The same PE files also run on Windows. `build.ps1`
installs them in `/opt/apps`; desktop entries invoke them through winrun.
The desktop integration test launches and closes each with USB input.

### Power status and the shell's path and string helpers

Windows programs see the battery the firmware reports (`/run/battery`, kept
by `batteryd`): `GetSystemPowerStatus` gives the AC line, the charge, the
high/low/critical/charging flags and the time left; `CallNtPowerInformation`
answers `SystemBatteryState` (capacities in mWh, the rate negative while
discharging) and `SystemPowerCapabilities`, which `GetPwrCapabilities`
returns too; `PowerDeterminePlatformRole` is mobile on a machine with a
battery. Without a battery the answers are those of a desktop on AC power;
before the service reported, "unknown". `power.exe` checks the relations
between these calls on any machine.

shlwapi exports 76 more of the helpers ordinary programs and installers
link, wide and ANSI (`shlstr.rs`): path predicates (`PathIsRelative`,
`PathIsRoot`, `PathIsUNC`, `PathIsURL`, `PathIsDirectory`, `PathIsPrefix`,
`PathIsFileSpec`), path editing (`PathAddBackslash`, `PathRemoveBackslash`,
`PathStripPath`, `PathStripToRoot`, `PathAddExtension`,
`PathRenameExtension`, `PathQuoteSpaces`, `PathUnquoteSpaces`, `PathGetArgs`,
`PathRemoveArgs`, `PathSkipRoot`, `PathFindNextComponent`,
`PathCanonicalize`) and strings (`StrCmp`/`I`/`N`/`NI`, `StrChr`/`RChr`,
`StrStr`, `StrRStrI`, `StrSpn`, `StrCSpn`, `StrPBrk`, `StrToInt`/`Ex`/`64Ex`,
`StrDup`, `SHStrDup`, `StrCpy`/`Cat`/`CpyN`/`CatBuff`, `StrTrim`,
`StrFormatByteSize`). 32-bit programs reach them through the WoW64 bridge.
`shlpath.exe` checks them, with the examples of the Windows documentation
where it gives any.

## Known limits

This is a small Win32 subset, not general Windows application compatibility.
UCRT, COM, registry, SEH, process creation and delay imports have partial
implementations. PE32/WoW64, .NET, Windows kernel drivers, general native
child-window controls and accelerated DirectX rendering are absent.
Imports outside the implemented surface fail, and arbitrary application
installers are unsupported. Anonymous memory is demand-zero;
PAGE_NOACCESS currently has a read-only backing mapping (see `mem.rs`).
File sharing and named synchronization lookup tables remain local to one
winrun process (the underlying event and mutant objects are native kernel
objects and can be inherited or duplicated between processes). ANSI strings are UTF-8 with Latin-1 fallback, not a full
Windows code-page implementation.

CreateProcess can inherit explicitly selected events, shared page-file
sections and connected pipes; DuplicateHandle transfers these objects
between Windows processes. File and semaphore inheritance is not
implemented. Events and mutants are native kernel objects, so a signal in
one process wakes a waiter in another through the kernel wait queue.
Gecko's Windows sandbox broker remains disabled through Mozilla's environment
switches (restricted tokens, job objects and suspended-process patching are
unsupported). The installed Zen launcher now enables remote content processes
and FerNT enforces its own kernel sandbox around every `zen.exe -contentproc`
child: a read-only path allowlist, deny-by-default syscall filter and
brokered IPC handles (see `research/browser-sandbox-design.md`). End-to-end
Gecko validation under this FerNT policy is still pending in QEMU.

A program whose manifest requests `requireAdministrator` or `highestAvailable`
(an installer writing to `C:\Program Files`) is not started as the desktop
user. `winrun` asks the desktop's `elevate` service, which shows a "User
Account Control" prompt naming the program and starts it as root only after
"Yes". Cancel or closing the prompt ends the launch with exit status 1223.
The elevated program keeps the desktop user's profile (`HOME`). The prompt
shows only the path, not a publisher, and does not run on a separate secure
desktop.

NSIS installers (checked with the 32-bit Notepad++ 8.6.9 x64 installer, NSIS
3.09, in place of SteamSetup): the language dialog (LangDLL), welcome,
license, directory, components, custom nsDialogs and install pages run, and a
silent install (`/S`) completes. What makes that work:
* `ReadFile`/`WriteFile` move the whole request: the kernel takes at most
  `MAX_READ`/`MAX_WRITE` (1 MiB) per call and may return a short read, so
  winrun loops until the request is done or the file ends. NSIS reads its
  whole compressed header (1.1 MiB for Notepad++) with one call.
* WoW64 bridges IIDFromString, IsWow64Process (TRUE for a 32-bit program),
  IsWow64Process2, SendDlgItemMessage, GetPrivateProfileInt, GetDlgCtrlID,
  SetWindowRgn (accepted, windows stay rectangular), CombineRgn, LoadIcon,
  GetObjectW and GetTokenInformation with their 32-bit layouts, and the
  ordinals NSIS looks up (shell32 89 SHCloneSpecialIDList, shlwapi 437 IsOS).
* Controls: rich edit (`RichEdit20W`/`A`, `RICHEDIT50W`, `RichEdit`;
  riched20/riched32/msftedit load) shows read-only text streamed in with
  EM_STREAMIN, plain or the text of RTF, wrapped and scrollable; the combo
  box is a drop-down list (no popup: a click selects the next string, the
  arrow keys and the wheel move the selection); the tree view keeps items,
  state images (drawn as check boxes), expansion, hit testing, NM_CLICK and
  TVN_SELCHANGED. Static controls show STM_SETIMAGE bitmaps; statics, check
  boxes and edits ask their parent for colours (WM_CTLCOLOR*), dialogs for
  their background (WM_CTLCOLORDLG); child windows are clipped to their
  parents; GetWindowRect, ScreenToClient, ClientToScreen and MapWindowPoints
  use screen coordinates for child windows too.
* `FERNT_WINRUN_IOTRACE=<text>` logs file reads and writes on paths containing
  `<text>` (`1`: all) with position, size and an FNV-1a hash of the bytes.

The Steam client (SteamSetup.exe and the 32-bit Steam.exe bootstrapper,
checked with SteamSetup from 2024-05) installs and starts: the installer's
pages, the language page and the install run complete, and Steam.exe opens
its update window and asks the CDN for the client manifest. What makes that
work:
* PE32 static TLS (`__declspec(thread)`): each 32-bit thread gets its blocks
  in the TEB32 array at `fs:[0x2C]`; TLS callbacks run as 32-bit code.
* x86 structured exception handling: RaiseException and RtlUnwind for 32-bit
  code walk the handler chain at `fs:[0]` and call the handlers as 32-bit
  code (`wow64/layouts.rs`), so `__try`/`__except` and C++ exceptions work;
  the MSVC thread-naming exception is ignored as without a debugger.
* About 200 more WoW64 signatures, ordinal imports named after the built-in
  export at the same address (ws2_32's classic Winsock, shell32 #680), and
  32-bit layouts where they differ: INIT_ONCE (4 bytes), SLIST_HEADER (8),
  EncodePointer, VirtualQuery, GetSystemInfo, fd_set, WSADATA, WSABUF,
  ADDRINFOA, CommandLineToArgvW, ReportEventW, VARIANT, WNDCLASSEX,
  GetModuleInformation and PROCESS_MEMORY_COUNTERS.
* New functions (`apiextra.rs`): FindResource/LoadResource/SizeofResource
  (integer and `#123` names), ANSI registry functions, LCID locale forms,
  ReadConsole, GetFileTime, IsProcessorFeaturePresent, GetModuleInformation,
  GetProcessMemoryInfo, InitCommonControlsEx (registers the controls),
  PostThreadMessage, GetDesktopWindow, GetClassInfoEx, DialogBoxParamA,
  Get/SetDlgItemInt, WSASocketA, the Winsock extension functions (AcceptEx,
  ConnectEx and DisconnectEx fail with WSAEOPNOTSUPP: overlapped sockets are
  not offered) and a few crypt32 certificate functions (no chain building).
* Security attributes whose descriptor gives everyone full access (a NULL
  DACL, or only allow-ACEs for Everyone) are accepted; others still fail
  with ERROR_NOT_SUPPORTED. A file opened with an inheritable handle is
  marked so, but CreateProcess does not pass files to the child.

Not verified: Steam's update download (the test environment has no route to
the Steam CDN), the Steam client after the update and its web helper.

Fibers (`fibers.rs`) work for 64-bit and 32-bit programs: ConvertThreadToFiber
(Ex), CreateFiber(Ex), SwitchToFiber, DeleteFiber, ConvertFiberToThread and
IsThreadAFiber. The current fiber is the TEB's `NT_TIB.FiberData`
(`gs:[0x20]`, `fs:[0x10]` for 32-bit code), so the GetCurrentFiber and
GetFiberData macros work. A switch keeps the callee-saved registers, the x87
control word, MXCSR and the TEB stack bounds (for 32-bit code also the SEH
chain head) per fiber. A 32-bit SwitchToFiber is bound to 32-bit code in the
WoW64 arena, not to the gate, because it must change the 32-bit stack and
registers. A fiber routine that returns ends its thread, as on Windows.
Fiber local storage stays per thread: every fiber of a thread sees the
thread's FLS values. Tests: `fibers.exe` and `fibers32.exe` (one source,
`fibers.c`).

Installed Windows programs appear in the launcher: the Start Menu shortcuts
of the user and of all users (`.lnk`, read for their target) and, for anything
no shortcut names, the main `.exe` of each folder in `/Program Files` and
`/Program Files (x86)`. A program creates shortcuts through `CoCreateInstance`
of `CLSID_ShellLink` (`IShellLinkW`, `IPersistFile`; PE32 programs too, as
NSIS `CreateShortCut` does): `Save` writes a real Shell Link file. The
desktop shows `.lnk` files in `~/Desktop` as icons; the all-users desktop is
that same folder. Shortcut targets are matched ignoring case, as Windows
does, and only drive `C:` exists. A shortcut's arguments and working directory
are used when the shell starts it. The launcher and the desktop show the
shortcut's icon location (an `.ico` file, or a program's icon group; a negative
index names the group's resource id, any other index selects the first group)
and otherwise the program's own icon: the 48, 32, 64, 24, 16 or 256 pixel
image (in that order of preference) of its first icon group, read once and
kept. Images are DIB or 8-bit, non-interlaced PNG; programs larger than 64 MiB,
other image formats and programs without an icon get the generic program icon.

Windows windows start hidden and follow ShowWindow/SetWindowPos visibility.
Message-only, tool and owned windows do not create separate taskbar items.
The desktop groups eligible windows from a winrun process and its Windows
descendants under the named parent window; unrelated applications retain
their own entries. Popup ownership is exposed through GetParent,
GetWindow(GW_OWNER) and GetAncestor(GA_ROOTOWNER). A `WS_CHILD` window has
no visible PRISM window: it draws into its top-level ancestor's surface,
receives the pointer messages for its rectangle and repaints after a parent
erase. The stock BUTTON, STATIC and EDIT classes draw text, push buttons,
check boxes, radio buttons and frames, and a button click reaches the parent
as `WM_COMMAND`. Text entry in EDIT and the common controls beyond the ones
the program draws itself remain unsupported.

DirectWrite exposes the original IDWriteFactory font/file/face APIs,
custom font loaders, metrics, character maps, TrueType, CFF and default-instance CFF2 outlines and glyph
coverage rasterization. The bundled unmodified Lato and KaTeX fonts and
their SIL OFL license are in `graphics/assets/fonts/windows` and install to
`C:\FerNT\Fonts`; registry substitutes map common Windows family names to them. There is no hinting,
ClearType subpixel filtering, custom variation-axis selection, DirectWrite text
layout/analysis or newer factory interface support. Existing GDI atlas
fonts remain separate from these DirectWrite font faces.

Private PAGE_EXECUTE_READWRITE allocations support JIT code by alternating
individual pages between RW/NX and RX on write and instruction-fetch
faults. Kernel W^X remains enforced. The logical protection returned by
VirtualQuery remains PAGE_EXECUTE_READWRITE. Instructions that modify the
same page they execute from, and writable executable shared/file sections,
remain unsupported. JIT code patching and execution require external
synchronization as on Windows.

`C:` maps to the FerNT root `/`; mounted volumes get the next free letters
`D:`..`Z:` in mount order. Virtual file systems (`/boot`, `/tmp`, `/run`,
`/proc`, `/sys`, `/dev`) and `/run/media` stay reachable below `C:`.
Drive-relative and absolute paths follow Windows rules; UNC paths and
unknown drive letters are rejected. Disk Utility lists the drive roots and
does not manage partitions. Device Manager reports FerNT's PCI/input
inventory, not all Windows PnP properties. Network Center supports IPv4;
custom ICMP IP options fail explicitly.

## File system preparation (VFS)

The NT file semantics are meant to be implemented by the compatibility
layer on top of the VFS; NTFS is the native system file system and exposes
Windows attributes and reparse points directly:

| Windows concept | VFS support today | Still to build in the compatibility layer |
|---|---|---|
| Case-insensitive names | `OPEN_CASE_INSENSITIVE` / `Lookup::case_insensitive`: every component matched ASCII case-insensitively, exact match first, canonical spelling kept; NTFS and FAT are case-insensitive natively (`$UpCase`) | Unicode upcase table edge cases |
| Drive letters, `\` separators, `\\?\`, `\Device\…` | — | translation table `C:` → VFS path, object-namespace symbolic links to mount points |
| File handles | per-process handle tables of shared open files with reference counting | NT handle values, access masks, inheritance, `DuplicateHandle` |
| Sharing modes, byte-range locks | stable node identity `(FileStat::dev, FileStat::ino)` on every file system (FAT gets assigned numbers that survive renames) to key share/lock tables | the tables themselves, `ERROR_SHARING_VIOLATION`, delete-on-close |
| Removing open files | NTFS and FAT refuse with `Busy` (like Windows); tmpfs allows it (POSIX) | Windows-style refusal for any volume when opened through the NT layer |
| Metadata | `FileStat`: size, times (ns), mode, owner, Windows attributes (`GetFileAttributesW`/`SetFileAttributesW` map to NTFS MFT attributes) | security descriptors, advanced NTFS streams UI |

## Compatibility matrix

The executable tests and the module table above are the current subset
matrix. See [testing.md](testing.md) for recorded validation results.
The unmodified official Zen Browser Windows x64 package remains blocked;
measured loader failures and package dependency gaps are documented in
[research/zen-bringup.md](research/zen-bringup.md). It is not a supported
desktop application and is not registered as the default browser.
