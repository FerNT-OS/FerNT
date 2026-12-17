//! Host stand-in for the few os_std calls shelllink.rs and path.rs use.
pub mod fs {
    pub type Error = std::io::Error;
    pub fn read(path: &str) -> std::io::Result<Vec<u8>> {
        std::fs::read(path)
    }
    pub fn write(path: &str, data: impl AsRef<[u8]>) -> std::io::Result<()> {
        std::fs::write(path, data.as_ref())
    }
    pub fn create_dir_all(path: &str) -> std::io::Result<()> {
        std::fs::create_dir_all(path)
    }
    pub struct Meta {
        pub is_dir: bool,
        pub is_symlink: bool,
    }
    impl Meta {
        pub fn is_dir(&self) -> bool {
            self.is_dir
        }
        pub fn is_symlink(&self) -> bool {
            self.is_symlink
        }
    }
    pub struct Entry {
        name: String,
    }
    impl Entry {
        pub fn file_name(&self) -> &str {
            &self.name
        }
    }
    pub fn symlink_metadata(_path: &str) -> Result<Meta, ()> {
        Err(())
    }
    pub fn metadata(_path: &str) -> Result<Meta, ()> {
        Err(())
    }
    pub fn read_dir(_path: &str) -> Result<std::vec::IntoIter<Entry>, ()> {
        Err(())
    }
}

pub mod sync {
    pub struct Mutex<T>(std::sync::Mutex<T>);
    impl<T> Mutex<T> {
        pub const fn new(value: T) -> Self {
            Self(std::sync::Mutex::new(value))
        }
        pub fn lock(&self) -> std::sync::LockResult<std::sync::MutexGuard<'_, T>> {
            self.0.lock()
        }
    }
}

pub mod system {
    pub struct Mount {
        pub path: [u8; 0],
        pub fstype: [u8; 0],
        pub dev: u64,
    }
    pub fn mounts() -> Result<Vec<Mount>, ()> {
        Err(())
    }
}

#[macro_export]
macro_rules! eprintln {
    ($($t:tt)*) => {{ let _ = format_args!($($t)*); }};
}
