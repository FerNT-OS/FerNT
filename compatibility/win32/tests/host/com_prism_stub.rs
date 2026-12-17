extern crate alloc;
pub mod proto {
    use alloc::{string::String, vec::Vec};
    #[derive(Clone, PartialEq, Eq)]
    pub struct ClipEntry {
        pub format: u32,
        pub name: Option<String>,
        pub data: Vec<u8>,
    }
    pub const MAX_CLIPBOARD: usize = 32;
    pub const MAX_CLIPBOARD_BYTES: usize = 1024 * 1024;
}
