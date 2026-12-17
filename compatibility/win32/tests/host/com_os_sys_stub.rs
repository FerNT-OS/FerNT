//! Host stand-in for os_sys::gettid and os_sys::clock used by winrun code.
use std::sync::atomic::{AtomicU64, Ordering};
static NEXT_TID: AtomicU64 = AtomicU64::new(0x1000);
thread_local! {
    static TID: u64 = NEXT_TID.fetch_add(4, Ordering::Relaxed);
}
pub fn gettid() -> u64 {
    TID.with(|&t| t)
}
pub fn clock(id: i32) -> Result<i64, i32> {
    let _ = id;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    Ok(now.as_nanos() as i64)
}
