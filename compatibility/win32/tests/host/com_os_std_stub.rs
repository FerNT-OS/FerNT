//! Host stand-ins for the os_std calls the COM/controls/property modules use.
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
    pub fn metadata(path: &str) -> std::io::Result<std::fs::Metadata> {
        std::fs::metadata(path)
    }
    pub fn remove_file(path: &str) -> std::io::Result<()> {
        std::fs::remove_file(path)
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
