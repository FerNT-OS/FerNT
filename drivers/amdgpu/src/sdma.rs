// Ported from TrustOS `kernel/src/drivers/amdgpu/sdma.rs` packet builders
// (Apache-2.0, https://github.com/nathan237/TrustOS, commit 188a87a6). See
// README.md and FERNT-CHANGES.md. Changes for FerNT: standalone, public packet
// constructors without the engine state or MMIO submission path.

//! SDMA v5.0 (Navi 10) command packet encodings.
//!
//! Only packet construction is ported here. Submission needs firmware, ring
//! memory and GPU address translation; none of that is performed by the
//! current FerNT driver.

use crate::regs;

/// Build an SDMA v5.0 packet header.
#[inline]
fn header(op: u32, sub_op: u32) -> u32 {
    (op & 0xFF) | ((sub_op & 0xFF) << 8)
}

/// Build a NOP packet (1 DWORD).
pub fn nop() -> u32 {
    header(regs::SDMA_OP_NOP, 0)
}

/// Build a LINEAR COPY packet (7 DWORDs).
///
/// Copies `byte_count` bytes from `src_addr` to `dst_addr`. Maximum transfer
/// per packet is 2^26 bytes (64 MiB).
pub fn copy_linear(src_addr: u64, dst_addr: u64, byte_count: u32) -> [u32; 7] {
    [
        header(regs::SDMA_OP_COPY, regs::SDMA_COPY_SUB_LINEAR),
        byte_count,
        0,
        src_addr as u32,
        (src_addr >> 32) as u32,
        dst_addr as u32,
        (dst_addr >> 32) as u32,
    ]
}

/// Build a CONST FILL packet (5 DWORDs). `byte_count` must be a multiple of 4.
pub fn const_fill(dst_addr: u64, fill_value: u32, byte_count: u32) -> [u32; 5] {
    [header(regs::SDMA_OP_CONST_FILL, 0), dst_addr as u32, (dst_addr >> 32) as u32, fill_value, byte_count]
}

/// Build a FENCE packet (4 DWORDs).
pub fn fence(addr: u64, value: u32) -> [u32; 4] {
    [header(regs::SDMA_OP_FENCE, 0), addr as u32, (addr >> 32) as u32, value]
}

/// Build a TIMESTAMP packet (3 DWORDs).
pub fn timestamp(addr: u64) -> [u32; 3] {
    [header(regs::SDMA_OP_TIMESTAMP, 0), addr as u32, (addr >> 32) as u32]
}

/// Build a WRITE packet header (4 DWORDs); `count` DWORDs of data follow.
pub fn write_header(dst_addr: u64, count: u32) -> [u32; 4] {
    [
        header(regs::SDMA_OP_WRITE, regs::SDMA_WRITE_SUB_LINEAR),
        dst_addr as u32,
        (dst_addr >> 32) as u32,
        count.saturating_sub(1),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_headers_and_addresses() {
        assert_eq!(nop(), 0);
        assert_eq!(
            copy_linear(0x1122_3344_5566_7788, 0x99AA_BBCC_DDEE_FF00, 0x1234),
            [0x0001, 0x1234, 0, 0x5566_7788, 0x1122_3344, 0xDDEE_FF00, 0x99AA_BBCC,]
        );
        assert_eq!(const_fill(0x1_0000_0000, 0xA5A5_5A5A, 0x400), [0x000B, 0, 1, 0xA5A5_5A5A, 0x400]);
        assert_eq!(fence(0x2_0000_0004, 7), [0x0005, 4, 2, 7]);
        assert_eq!(timestamp(0x3_0000_0008), [0x000D, 8, 3]);
        assert_eq!(write_header(0x4_0000_0000, 3), [0x0002, 0, 4, 2]);
        assert_eq!(write_header(1, 0)[3], 0);
    }
}
