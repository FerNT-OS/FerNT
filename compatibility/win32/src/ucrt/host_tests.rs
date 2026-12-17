//! Host (std) tests for the pure parts of the UCRT implementation.
//!
//! This file is not part of the freestanding winrun build. Compile it
//! directly with rustc --test:
//!
//!   rustc --edition 2021 --test compatibility/win32/src/ucrt/host_tests.rs \
//!       -o /tmp/ucrt_host_tests && /tmp/ucrt_host_tests --test-threads=1
//!
//! The stubs below provide just the runtime pieces the included modules
//! touch, so the string, locale, multibyte, conversion and path logic is
//! exercised against real host libc allocations.

#![allow(dead_code, unused_imports, unused_variables, non_snake_case, non_upper_case_globals)]
extern crate alloc;

mod os_std {
    pub mod env {
        pub fn current_dir() -> Result<alloc::string::String, ()> {
            Ok(alloc::string::String::from("/"))
        }
    }
    pub mod sync {
        pub use std::sync::OnceLock;
    }
    pub mod time {
        pub type Instant = std::time::Instant;
    }
}

mod path {
    pub fn drive_for_fernt(_p: &str) -> (char, alloc::string::String) {
        ('C', alloc::string::String::from("/"))
    }
    pub fn drive_root(letter: char) -> Option<alloc::string::String> {
        (letter == 'C').then(|| alloc::string::String::from("/"))
    }
}

    pub use alloc::boxed::Box;
    pub use alloc::collections::BTreeMap;
    pub use alloc::string::String;
    pub use alloc::vec::Vec;
    pub use core::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, Ordering};
    pub use std::sync::Mutex;

    pub const ENOENT: i32 = 2;
    pub const EBADF: i32 = 9;
    pub const ENOMEM: i32 = 12;
    pub const EACCES: i32 = 13;
    pub const EEXIST: i32 = 17;
    pub const EINVAL: i32 = 22;
    pub const EDOM: i32 = 33;
    pub const ERANGE: i32 = 34;
    pub const EILSEQ: i32 = 42;
    pub const STRUNCATE: i32 = 80;
    pub const EOVERFLOW: i32 = 132;

    pub static INVALID_CALLS: AtomicU32 = AtomicU32::new(0);

    pub fn set_errno(e: i32) {
        ptd().errno = e;
    }
    pub fn errno() -> i32 {
        ptd().errno
    }
    pub fn invalid_parameter() {
        INVALID_CALLS.fetch_add(1, Ordering::SeqCst);
    }
    pub fn invalid<T>(err: i32, ret: T) -> T {
        set_errno(err);
        invalid_parameter();
        ret
    }
    pub fn get_last_error() -> u32 {
        0
    }
    pub fn dosmaperr(win: u32) {
        ptd().doserrno = win;
    }

    pub unsafe fn cstr<'a>(p: *const u8) -> &'a [u8] {
        let mut n = 0usize;
        while unsafe { *p.add(n) } != 0 {
            n += 1;
        }
        unsafe { core::slice::from_raw_parts(p, n) }
    }
    pub unsafe fn wstr<'a>(p: *const u16) -> &'a [u16] {
        let mut n = 0usize;
        while unsafe { *p.add(n) } != 0 {
            n += 1;
        }
        unsafe { core::slice::from_raw_parts(p, n) }
    }
    pub fn crt_malloc(size: usize) -> *mut u8 {
        let mut v = alloc::vec![0u8; size.max(1)];
        let p = v.as_mut_ptr();
        core::mem::forget(v);
        p
    }
    pub fn crt_free(_p: *mut u8) {
        // Tests leak intentionally; process exit reclaims the blocks.
    }
    pub fn heap_cstr(bytes: &[u8]) -> *mut u8 {
        let p = crt_malloc(bytes.len() + 1);
        if !p.is_null() {
            unsafe {
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), p, bytes.len());
                *p.add(bytes.len()) = 0;
            }
        }
        p
    }
    pub fn heap_wstr(units: &[u16]) -> *mut u16 {
        let p = crt_malloc((units.len() + 1) * 2) as *mut u16;
        if !p.is_null() {
            unsafe {
                core::ptr::copy_nonoverlapping(units.as_ptr(), p, units.len());
                *p.add(units.len()) = 0;
            }
        }
        p
    }
    pub struct RLock;
    impl RLock {
        pub const fn new() -> RLock {
            RLock
        }
        pub fn lock(&self) {}
        pub fn unlock(&self) -> bool {
            true
        }
    }

    pub struct Ptd {
        pub errno: i32,
        pub doserrno: u32,
        pub own_locale: bool,
        pub locale: locale::Locale,
        pub mbstate: u64,
        pub strtok: usize,
        pub wcstok: usize,
        pub rand_next: u32,
        pub iph: u64,
        pub calendar: [i32; 9],
        pub error_text: Vec<u8>,
        pub wide_error_text: Vec<u16>,
        pub temp_text: Vec<u8>,
        pub wide_temp_text: Vec<u16>,
        pub convert_text: Vec<u8>,
        pub ctime_text: Vec<u8>,
        pub wide_ctime_text: Vec<u16>,
    }

    std::thread_local! {
        static PTD: std::cell::Cell<*mut Ptd> = const { std::cell::Cell::new(core::ptr::null_mut()) };
    }
    pub fn ptd() -> &'static mut Ptd {
        PTD.with(|cell| {
            let mut p = cell.get();
            if p.is_null() {
                p = Box::into_raw(Box::new(Ptd {
                    errno: 0,
                    doserrno: 0,
                    own_locale: false,
                    locale: locale::Locale::C,
                    mbstate: 0,
                    strtok: 0,
                    wcstok: 0,
                    rand_next: 1,
                    iph: 0,
                    calendar: [0; 9],
                    error_text: Vec::new(),
                    wide_error_text: Vec::new(),
                    temp_text: Vec::new(),
                    wide_temp_text: Vec::new(),
                    convert_text: Vec::new(),
                    ctime_text: Vec::new(),
                    wide_ctime_text: Vec::new(),
                }));
                cell.set(p);
            }
            // SAFETY: each thread owns its Ptd; tests only use it on this thread.
            unsafe { &mut *p }
        })
    }

    macro_rules! validate {
        ($cond:expr, $err:expr, $ret:expr) => {
            if !$cond {
                $crate::set_errno($err);
                $crate::invalid_parameter();
                return $ret;
            }
        };
    }
    pub(crate) use validate;
    macro_rules! export_table {
        ($($t:tt)*) => {
            Vec::<(&'static str, u64)>::new()
        };
    }
    macro_rules! xmm_abi {
        ($($name:ident => $imp:ident [$($arg:literal),*] $ret:literal;)*) => {
            $(
                #[allow(dead_code)]
                fn $name() {}
            )*
        };
    }
    macro_rules! k32fn {
        ($vis:vis fn $name:ident = $sym:literal ($($a:ident : $t:ty),*) -> $r:ty) => {
            #[allow(dead_code)]
            $vis fn $name($($a: $t),*) -> $r {
                panic!("kernel32 stub")
            }
        };
    }

    pub mod fs {
        use super::*;
        pub fn widen_path(p: *const u8) -> Vec<u16> {
            String::from_utf8_lossy(unsafe { cstr(p) }).encode_utf16().collect()
        }
        pub fn wide_path(p: *const u16) -> Vec<u16> {
            unsafe { wstr(p) }.to_vec()
        }
        pub fn get_file_attributes(_p: *const u16) -> u32 {
            u32::MAX
        }
    }

    #[path = "locale.rs"]
    pub mod locale;
    #[path = "extra_string.rs"]
    pub mod extra_string;
    #[path = "string.rs"]
    pub mod string;
    pub mod stdio {
        pub struct File;
        impl File {
            pub fn lock(&self) {}
            pub fn unlock(&self) {}
        }
        pub fn putwc_nolock(c: u16, _f: &mut File) -> u16 {
            c
        }
        pub fn write_nolock(_b: &[u8], _f: &mut File) -> usize {
            0
        }
        pub fn write_wide_nolock(_w: &[u16], _f: &mut File) -> bool {
            true
        }
        pub fn fgetc(_f: *mut File) -> i32 {
            -1
        }
        pub fn fgetwc(_f: *mut File) -> u16 {
            0xffff
        }
        pub fn ungetc(_c: i32, _f: *mut File) -> i32 {
            -1
        }
        pub fn ungetwc(_c: u16, _f: *mut File) -> u16 {
            0xffff
        }
    }
    #[path = "printf.rs"]
    pub mod printf;
    #[path = "scan.rs"]
    pub mod scan;
    #[path = "fenv.rs"]
    pub mod fenv;
    #[path = "math.rs"]
    pub mod math;
    #[path = "libm.rs"]
    pub mod libm;
    #[path = "multibyte.rs"]
    pub mod multibyte;
    #[path = "convert.rs"]
    pub mod convert;
    #[path = "extra_fs.rs"]
    pub mod extra_fs;
fn main() {}
