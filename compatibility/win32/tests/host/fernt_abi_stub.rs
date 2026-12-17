//! Host stand-in for the fernt_abi calls path.rs touches.
pub mod ipc {
    pub fn field_str<T>(_: &T) -> &'static str {
        ""
    }
}
