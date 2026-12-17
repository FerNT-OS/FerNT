// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Immutable, deny-by-default system call allowlists.
//!
//! A policy is useful only when the kernel enforces it on every syscall,
//! including fast paths. Allowing a syscall does not restrict its arguments
//! or the handles it can use.

use alloc::vec::Vec;

pub const MAX_PATH_RULES: u64 = 64;
pub const MAX_SYSCALL_RULES: u64 = 256;
pub const MAX_SPAWN_CHANNELS: u64 = 32;
pub const PATH_READ: u64 = 1;
pub const PATH_WRITE: u64 = 2;
pub const PATH_EXEC: u64 = 4;
pub const SPAWN_SUSPENDED: u64 = 1;

/// A canonical absolute UTF-8 subtree and its access bits.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct PathRule {
    pub path: u64,
    pub path_len: u64,
    pub access: u64,
}

/// Pointer/count pairs. The kernel copies each array and path before spawn.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct SpawnPolicy {
    pub paths: u64,
    pub path_count: u64,
    pub syscalls: u64,
    pub syscall_count: u64,
    /// Optional channel capability installed as handle 3 in the child.
    pub broker_handle: u64,
    pub flags: u64,
    /// Existing channel handles installed consecutively after the broker.
    pub channels: u64,
    pub channel_count: u64,
}

impl Default for SpawnPolicy {
    fn default() -> Self {
        Self {
            paths: 0,
            path_count: 0,
            syscalls: 0,
            syscall_count: 0,
            broker_handle: crate::HANDLE_NONE,
            flags: 0,
            channels: 0,
            channel_count: 0,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct SyscallPolicy {
    allowed: Vec<u64>,
}

impl SyscallPolicy {
    pub fn new(allowed: &[u64]) -> Self {
        let mut allowed = allowed.to_vec();
        allowed.sort_unstable();
        allowed.dedup();
        Self { allowed }
    }

    pub fn allows(&self, number: u64) -> bool {
        self.allowed.binary_search(&number).is_ok()
    }
}

/// FerNT-native read-only filesystem policy for Zen content processes.
///
/// The browser parent waits in `winrun`, which asks the kernel to install
/// this policy together with [`ZEN_CONTENT_SYSCALLS`] before a
/// `/opt/zen/zen.exe -contentproc` child can execute. No rule grants write
/// access; `/etc` is exposed only as specific read-only files so the content
/// process cannot read user credentials, profile data or device configs.
pub const ZEN_CONTENT_PATHS: &[(&str, u64)] = &[
    // The kernel executes the restricted child as winrun itself.
    ("/FerNT/System32/winrun", PATH_READ | PATH_EXEC),
    // Gecko's CSPRNG (ProcessPrng) reads this device; no other device is allowed.
    ("/Device/random", PATH_READ),
    // winrun's timezone, hostname and machine-registry lookups.
    ("/ProgramData/FerNT/System/TZ", PATH_READ),
    ("/ProgramData/FerNT/System/hostname", PATH_READ),
    ("/ProgramData/FerNT/Registry/machine.reg", PATH_READ),
    // Browser payload, resources and Gecko's system fonts.
    ("/FerNT", PATH_READ),
    ("/Program Files/Zen", PATH_READ),
];

/// Deny-by-default system call allowlist for Zen content processes.
///
/// It covers process-local memory, threads, filesystem reads, shared memory,
/// pipes, the brokered IPC channel and a process's own `PROC_INFO`. Process
/// creation/exec, sockets and DNS, direct display access, global IPC
/// listeners/connectors, mounts, privileged devices, signals to other
/// processes, handle publishing and user/clock changes are deliberately absent
/// and therefore fail with `PermissionDenied`. The kernel refuses `PROC_INFO`
/// for any process except the caller.
pub const ZEN_CONTENT_SYSCALLS: &[u64] = &[
    crate::nr::EXIT,
    crate::nr::WRITE,
    crate::nr::MAP,
    crate::nr::UNMAP,
    crate::nr::SYSINFO,
    crate::nr::CLOCK,
    crate::nr::YIELD,
    crate::nr::SLEEP,
    crate::nr::THREAD_SPAWN,
    crate::nr::THREAD_EXIT,
    crate::nr::FUTEX_WAIT,
    crate::nr::FUTEX_WAKE,
    crate::nr::SET_FS_BASE,
    crate::nr::GETTID,
    crate::nr::OPEN,
    crate::nr::CLOSE,
    crate::nr::READ,
    crate::nr::SEEK,
    crate::nr::FSTAT,
    crate::nr::STAT,
    crate::nr::READDIR,
    crate::nr::CHDIR,
    crate::nr::GETCWD,
    crate::nr::READLINK,
    crate::nr::LSTAT,
    crate::nr::GETUID,
    crate::nr::STATFS,
    crate::nr::PIPE,
    crate::nr::CHANNEL_SEND,
    crate::nr::CHANNEL_RECV,
    crate::nr::CHANNEL_PEER,
    crate::nr::SHM_CREATE,
    crate::nr::SHM_MAP,
    crate::nr::SHM_SIZE,
    crate::nr::WAIT_HANDLES,
    crate::nr::SET_GS_BASE,
    crate::nr::PROTECT,
    crate::nr::MAP_EX,
    crate::nr::FAULT_HANDLER,
    crate::nr::FAULT_RETURN,
    crate::nr::DISCARD,
    crate::nr::FILEMAP_CREATE,
    crate::nr::FILEMAP_MAP,
    crate::nr::CPU_INFO,
    crate::nr::THREAD_AFFINITY,
    crate::nr::PROCESS_WRITE_BARRIER,
    crate::nr::PREFAULT,
    crate::nr::PROC_INFO,
    crate::nr::TIME_CALIB,
    crate::nr::IMAGE_MAP,
    crate::nr::IMAGE_QUERY,
    crate::nr::THREAD_PRIORITY,
    crate::nr::FUTEX_WAIT_OWNED,
    crate::nr::SET_FS32_BASE,
    crate::nr::THREAD_SUSPEND,
    crate::nr::THREAD_TIMES,
    crate::nr::THREAD_KILL,
    crate::nr::WIN_OBJECT_CREATE,
    crate::nr::WIN_OBJECT_SET,
    crate::nr::WIN_OBJECT_QUERY,
    crate::nr::WIN_WAIT,
];

#[cfg(test)]
mod tests {
    use super::{PathRule, SpawnPolicy, SyscallPolicy};

    #[test]
    fn spawn_policy_layout_and_default_broker() {
        assert_eq!(core::mem::size_of::<PathRule>(), 24);
        assert_eq!(core::mem::size_of::<SpawnPolicy>(), 64);
        assert_eq!(SpawnPolicy::default().broker_handle, crate::HANDLE_NONE);
        assert_eq!(SpawnPolicy::default().channel_count, 0);
    }

    #[test]
    fn zen_content_policy_is_read_only_and_deny_by_default() {
        use super::{ZEN_CONTENT_PATHS, ZEN_CONTENT_SYSCALLS};
        use crate::{nr, sandbox::SyscallPolicy};
        let allowed = SyscallPolicy::new(ZEN_CONTENT_SYSCALLS);
        for required in [
            nr::OPEN,
            nr::READ,
            nr::MAP,
            nr::THREAD_SPAWN,
            nr::PIPE,
            nr::CHANNEL_SEND,
            nr::CHANNEL_RECV,
            nr::SHM_CREATE,
            nr::SHM_MAP,
            nr::WAIT_HANDLES,
            nr::FILEMAP_MAP,
        ] {
            assert!(allowed.allows(required), "required syscall {required} is not allowed");
        }
        for denied in [
            nr::SPAWN,
            nr::SPAWN_STDIO,
            nr::SPAWN_STDIO_SUSPENDED,
            nr::SPAWN_RESTRICTED,
            nr::EXECVE,
            nr::SOCKET,
            nr::SOCK_BIND,
            nr::SOCK_CONNECT,
            nr::SOCK_LISTEN,
            nr::SOCK_ACCEPT,
            nr::SOCK_SEND,
            nr::SOCK_RECV,
            nr::RESOLVE,
            nr::CHANNEL_LISTEN,
            nr::CHANNEL_CONNECT,
            nr::CHANNEL_ACCEPT,
            nr::GRANT_CHILD_CHANNEL,
            nr::MOUNT,
            nr::UMOUNT,
            nr::KILL,
            nr::SETUID,
            nr::SET_TIME,
            nr::DISPLAY_ACQUIRE,
            nr::DISPLAY_FLUSH,
            nr::IMAGE_PUBLISH,
            nr::LINK,
            nr::PROC_LIST,
            nr::DEVICE_LIST,
            nr::MOUNT_LIST,
            nr::WORKING_SET,
            nr::FIRMWARE,
            nr::MKDIR,
            nr::UNLINK,
            nr::RENAME,
            nr::CHMOD,
            nr::FUTIMES,
        ] {
            assert!(!allowed.allows(denied), "dangerous syscall {denied} is allowed");
        }
        assert!(ZEN_CONTENT_SYSCALLS.windows(2).all(|w| w[0] < w[1]), "allowlist must be sorted without duplicates");
        for &(path, access) in ZEN_CONTENT_PATHS {
            assert!(path.starts_with('/') && path.len() > 1 && !path.ends_with('/'));
            assert!(!path.split('/').skip(1).any(|c| c.is_empty() || c == "." || c == ".."));
            assert_ne!(access, 0);
            assert_eq!(access & super::PATH_WRITE, 0, "{path} is writable");
        }
        assert!(ZEN_CONTENT_PATHS.contains(&("/FerNT/System32/winrun", super::PATH_READ | super::PATH_EXEC)));
        for forbidden in ["/ProgramData", "/Users", "/Temp", "/Device", "/Windows", "/Program Files"] {
            assert!(!ZEN_CONTENT_PATHS.iter().any(|&(p, _)| p == forbidden), "{forbidden} must not be a broad rule");
        }
        assert_eq!(
            ZEN_CONTENT_PATHS.iter().filter(|&&(p, _)| p.starts_with("/ProgramData/")).count(),
            3,
            "only named /ProgramData files may be readable"
        );
    }

    #[test]
    fn deny_by_default_and_support_full_syscall_number_range() {
        let empty = SyscallPolicy::default();
        assert!(!empty.allows(0));
        let policy = SyscallPolicy::new(&[u64::MAX, 5, 0, 5]);
        assert!(policy.allows(0));
        assert!(policy.allows(5));
        assert!(policy.allows(u64::MAX));
        assert!(!policy.allows(4));
        assert!(!policy.allows(u64::MAX - 1));
    }
}
