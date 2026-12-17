//! Host stand-in for the os_sys calls path.rs touches.
pub struct Stat {
    pub dev: u64,
}
pub fn stat(_path: &str) -> Result<Stat, ()> {
    Ok(Stat { dev: 1 })
}
pub fn gettid() -> u64 {
    1
}
