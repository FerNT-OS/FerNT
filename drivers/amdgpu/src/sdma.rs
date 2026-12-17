// Ported from TrustOS `kernel/src/drivers/amdgpu/sdma.rs` packet builders
// (Apache-2.0, https://github.com/nathan237/TrustOS, commit 188a87a6). See
// README.md and FERNT-CHANGES.md. Changes for FerNT: standalone, public packet
// constructors without the engine state or MMIO submission path.

//! SDMA v5.0 (Navi 10) command packet encodings.
//!
//! Only packet construction and ring/transfer validation live here.
//! Submission needs firmware, ring memory and GPU address translation; the
//! kernel engine uses these helpers but hardware bring-up is not yet
//! validated.

use crate::regs;

/// Largest byte count accepted by one SDMA linear copy/fill packet.
pub const MAX_COPY_BYTES: u32 = 1 << 26;
/// Largest byte count accepted by one SDMA const-fill packet.
pub const MAX_FILL_BYTES: u32 = 1 << 26;
/// DWORDs in one linear COPY packet.
pub const COPY_LINEAR_DWORDS: usize = 7;
/// DWORDs in one CONST FILL packet.
pub const CONST_FILL_DWORDS: usize = 5;
/// DWORDs in one FENCE packet.
pub const FENCE_DWORDS: usize = 4;
/// Smallest supported ring buffer (`log2(size)` 8 = 1 KiB).
pub const RING_MIN_LOG2: u32 = 8;
/// Largest supported ring buffer (`log2(size)` 16 = 256 KiB).
pub const RING_MAX_LOG2: u32 = 16;

/// Fence seeds; the kernel adds a per-submission sequence to detect stale
/// writeback.
pub const FENCE_SELF_TEST: u32 = 0xFE47_5344;
pub const FENCE_COPY: u32 = 0xFE47_4350;
pub const FENCE_FILL: u32 = 0xFE47_4649;

/// Reason a packet, ring or rectangular transfer was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SdmaError {
    /// Zero size, bad alignment, unsupported ring size or oversized transfer.
    InvalidArgument,
    /// Address arithmetic overflows the 64-bit GPU address space.
    Overflow,
}

/// Validates a linear copy span: non-zero, 4-byte aligned and within the
/// SDMA single-packet byte limit.
pub fn validate_linear_copy(src_addr: u64, dst_addr: u64, byte_count: u32) -> Result<(), SdmaError> {
    if byte_count == 0
        || byte_count > MAX_COPY_BYTES
        || !byte_count.is_multiple_of(4)
        || !src_addr.is_multiple_of(4)
        || !dst_addr.is_multiple_of(4)
    {
        return Err(SdmaError::InvalidArgument);
    }
    src_addr.checked_add(u64::from(byte_count)).ok_or(SdmaError::Overflow)?;
    dst_addr.checked_add(u64::from(byte_count)).ok_or(SdmaError::Overflow)?;
    Ok(())
}

/// Validates a const-fill span: non-zero, 4-byte aligned and within the
/// SDMA single-packet byte limit.
pub fn validate_const_fill(dst_addr: u64, byte_count: u32) -> Result<(), SdmaError> {
    if byte_count == 0 || byte_count > MAX_FILL_BYTES || !byte_count.is_multiple_of(4) || !dst_addr.is_multiple_of(4) {
        return Err(SdmaError::InvalidArgument);
    }
    dst_addr.checked_add(u64::from(byte_count)).ok_or(SdmaError::Overflow)?;
    Ok(())
}

/// Validates a fence write destination.
pub fn validate_fence(addr: u64) -> Result<(), SdmaError> {
    if !addr.is_multiple_of(4) {
        return Err(SdmaError::InvalidArgument);
    }
    addr.checked_add(4).ok_or(SdmaError::Overflow)?;
    Ok(())
}

/// Validates a 64-bit timestamp destination.
pub fn validate_timestamp(addr: u64) -> Result<(), SdmaError> {
    if !addr.is_multiple_of(8) {
        return Err(SdmaError::InvalidArgument);
    }
    addr.checked_add(8).ok_or(SdmaError::Overflow)?;
    Ok(())
}

/// Validates a 2D rectangle transfer: rows/stride consistency, 4-byte
/// alignment and the first/last row spans without overflow. Rows larger than
/// [`MAX_COPY_BYTES`] are split by the caller.
pub fn validate_rect(
    src_phys: u64,
    src_stride: u32,
    dst_phys: u64,
    dst_stride: u32,
    row_bytes: u32,
    rows: u32,
) -> Result<(), SdmaError> {
    if rows == 0 || row_bytes == 0 || !row_bytes.is_multiple_of(4) {
        return Err(SdmaError::InvalidArgument);
    }
    if src_stride < row_bytes || dst_stride < row_bytes {
        return Err(SdmaError::InvalidArgument);
    }
    if !src_phys.is_multiple_of(4) || !dst_phys.is_multiple_of(4) {
        return Err(SdmaError::InvalidArgument);
    }
    let src_last_row = u64::from(rows - 1).checked_mul(u64::from(src_stride)).ok_or(SdmaError::Overflow)?;
    let dst_last_row = u64::from(rows - 1).checked_mul(u64::from(dst_stride)).ok_or(SdmaError::Overflow)?;
    src_phys
        .checked_add(src_last_row)
        .and_then(|row| row.checked_add(u64::from(row_bytes)))
        .ok_or(SdmaError::Overflow)?;
    dst_phys
        .checked_add(dst_last_row)
        .and_then(|row| row.checked_add(u64::from(row_bytes)))
        .ok_or(SdmaError::Overflow)?;
    Ok(())
}

/// Builds the SDMA ring-control value for a `size_log2`-sized ring.
pub fn ring_control_value(size_log2: u32, rptr_writeback: bool, privileged: bool) -> Result<u32, SdmaError> {
    if !(RING_MIN_LOG2..=RING_MAX_LOG2).contains(&size_log2) {
        return Err(SdmaError::InvalidArgument);
    }
    let mut value = regs::SDMA_RB_CNTL_RB_ENABLE | (size_log2 << regs::SDMA_RB_CNTL_RB_SIZE_SHIFT);
    if rptr_writeback {
        value |= regs::SDMA_RB_CNTL_RPTR_WRITEBACK_ENABLE;
    }
    if privileged {
        value |= regs::SDMA_RB_CNTL_RB_PRIV;
    }
    Ok(value)
}

/// Maximum whole packets that fit in one submitted ring batch together with
/// the trailing fence, leaving one DWORD of headroom.
pub fn packets_per_batch(ring_dwords: u32, packet_dwords: u32, fence_dwords: u32) -> Result<u32, SdmaError> {
    if packet_dwords == 0 || fence_dwords == 0 || ring_dwords <= fence_dwords + 1 + packet_dwords {
        return Err(SdmaError::InvalidArgument);
    }
    Ok((ring_dwords - fence_dwords - 1) / packet_dwords)
}

/// DWORD write pointer state for a power-of-two SDMA ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RingCursor {
    wptr: u32,
    size_dwords: u32,
}

impl RingCursor {
    /// Creates a cursor at write pointer 0 for a ring of `1 << size_log2`
    /// DWORDs.
    pub fn new(size_log2: u32) -> Result<Self, SdmaError> {
        if !(RING_MIN_LOG2..=RING_MAX_LOG2).contains(&size_log2) {
            return Err(SdmaError::InvalidArgument);
        }
        Ok(Self { wptr: 0, size_dwords: 1 << size_log2 })
    }

    /// Ring capacity in DWORDs.
    pub const fn size_dwords(self) -> u32 {
        self.size_dwords
    }

    /// Current write pointer (always inside the ring).
    pub const fn wptr(self) -> u32 {
        self.wptr
    }

    /// Ring index of the DWORD `offset` positions after the write pointer.
    pub fn index(self, offset: u32) -> Result<u32, SdmaError> {
        if offset >= self.size_dwords {
            return Err(SdmaError::InvalidArgument);
        }
        Ok((self.wptr + offset) & (self.size_dwords - 1))
    }

    /// Whether `dwords` can be appended before advancing the write pointer.
    pub const fn can_fit(self, dwords: u32) -> bool {
        dwords > 0 && dwords < self.size_dwords
    }

    /// Advances the write pointer by one packet batch, wrapping modulo the
    /// ring size.
    pub fn commit(&mut self, dwords: u32) -> Result<(), SdmaError> {
        if !self.can_fit(dwords) {
            return Err(SdmaError::InvalidArgument);
        }
        self.wptr = (self.wptr + dwords) & (self.size_dwords - 1);
        Ok(())
    }
}

/// Produces a non-zero fence value from a seed and submission sequence.
pub const fn fence_value(seed: u32, sequence: u32) -> u32 {
    let value = seed.wrapping_add(sequence);
    if value == 0 {
        1
    } else {
        value
    }
}

/// Build an SDMA v5.0 packet header.
#[inline]
fn header(op: u32, sub_op: u32) -> u32 {
    (op & 0xFF) | ((sub_op & 0xFF) << 8)
}

/// Build a NOP packet (1 DWORD).
pub fn nop() -> u32 {
    header(regs::SDMA_OP_NOP, 0)
}

/// Validated linear COPY packet builder.
pub fn copy_linear_checked(src_addr: u64, dst_addr: u64, byte_count: u32) -> Result<[u32; 7], SdmaError> {
    validate_linear_copy(src_addr, dst_addr, byte_count)?;
    Ok(copy_linear(src_addr, dst_addr, byte_count))
}

/// Validated CONST FILL packet builder.
pub fn const_fill_checked(dst_addr: u64, fill_value: u32, byte_count: u32) -> Result<[u32; 5], SdmaError> {
    validate_const_fill(dst_addr, byte_count)?;
    Ok(const_fill(dst_addr, fill_value, byte_count))
}

/// Validated FENCE packet builder.
pub fn fence_checked(addr: u64, value: u32) -> Result<[u32; 4], SdmaError> {
    validate_fence(addr)?;
    Ok(fence(addr, value))
}

/// Validated TIMESTAMP packet builder.
pub fn timestamp_checked(addr: u64) -> Result<[u32; 3], SdmaError> {
    validate_timestamp(addr)?;
    Ok(timestamp(addr))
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

    #[test]
    fn checked_packets_reject_bad_alignment_and_bounds() {
        assert_eq!(copy_linear_checked(0x1000, 0x2000, 0x400), Ok(copy_linear(0x1000, 0x2000, 0x400)));
        assert_eq!(copy_linear_checked(0x1000, 0x2000, 0), Err(SdmaError::InvalidArgument));
        assert_eq!(copy_linear_checked(0x1000, 0x2000, 6), Err(SdmaError::InvalidArgument));
        assert_eq!(copy_linear_checked(0x1001, 0x2000, 4), Err(SdmaError::InvalidArgument));
        assert_eq!(copy_linear_checked(0x1000, 0x2002, 4), Err(SdmaError::InvalidArgument));
        assert_eq!(copy_linear_checked(0x1000, 0x2000, MAX_COPY_BYTES + 4), Err(SdmaError::InvalidArgument));
        assert_eq!(copy_linear_checked(u64::MAX - 3, 0x2000, 4), Err(SdmaError::Overflow));
        assert_eq!(const_fill_checked(0x1000, 7, 0x400), Ok(const_fill(0x1000, 7, 0x400)));
        assert_eq!(const_fill_checked(0x1000, 7, 0), Err(SdmaError::InvalidArgument));
        assert_eq!(const_fill_checked(0x1000, 7, 5), Err(SdmaError::InvalidArgument));
        assert_eq!(const_fill_checked(0x1001, 7, 4), Err(SdmaError::InvalidArgument));
        assert_eq!(const_fill_checked(u64::MAX - 3, 7, 4), Err(SdmaError::Overflow));
        assert_eq!(fence_checked(0x2004, 9), Ok(fence(0x2004, 9)));
        assert_eq!(fence_checked(0x2002, 9), Err(SdmaError::InvalidArgument));
        assert_eq!(timestamp_checked(0x3008), Ok(timestamp(0x3008)));
        assert_eq!(timestamp_checked(0x3004), Err(SdmaError::InvalidArgument));
    }

    #[test]
    fn rect_validation_checks_strides_alignment_and_overflow() {
        assert_eq!(validate_rect(0x1000, 64, 0x2000, 64, 64, 4), Ok(()));
        assert_eq!(validate_rect(0x1000, 64, 0x2000, 64, 0, 4), Err(SdmaError::InvalidArgument));
        assert_eq!(validate_rect(0x1000, 64, 0x2000, 64, 64, 0), Err(SdmaError::InvalidArgument));
        assert_eq!(validate_rect(0x1000, 64, 0x2000, 64, 6, 4), Err(SdmaError::InvalidArgument));
        assert_eq!(validate_rect(0x1000, 32, 0x2000, 64, 64, 4), Err(SdmaError::InvalidArgument));
        assert_eq!(validate_rect(0x1000, 64, 0x2000, 32, 64, 4), Err(SdmaError::InvalidArgument));
        assert_eq!(validate_rect(0x1001, 64, 0x2000, 64, 64, 4), Err(SdmaError::InvalidArgument));
        assert_eq!(validate_rect(0x1000, 64, 0x2002, 64, 64, 4), Err(SdmaError::InvalidArgument));
        assert_eq!(validate_rect(u64::MAX & !0x3F, 64, 0x2000, 64, 64, 4), Err(SdmaError::Overflow));
        assert_eq!(validate_rect(u64::MAX & !3, u32::MAX, 0x2000, u32::MAX, 4, 2), Err(SdmaError::Overflow));
    }

    #[test]
    fn ring_helpers_validate_size_wrap_and_capacity() {
        let value = ring_control_value(10, true, true).unwrap();
        assert_eq!(value & regs::SDMA_RB_CNTL_RB_ENABLE, regs::SDMA_RB_CNTL_RB_ENABLE);
        assert_eq!(value & regs::SDMA_RB_CNTL_RB_PRIV, regs::SDMA_RB_CNTL_RB_PRIV);
        assert_eq!(value & regs::SDMA_RB_CNTL_RPTR_WRITEBACK_ENABLE, regs::SDMA_RB_CNTL_RPTR_WRITEBACK_ENABLE);
        assert_eq!((value & regs::SDMA_RB_CNTL_RB_SIZE_MASK) >> regs::SDMA_RB_CNTL_RB_SIZE_SHIFT, 10);
        assert_eq!(ring_control_value(7, true, true), Err(SdmaError::InvalidArgument));
        assert_eq!(ring_control_value(17, true, true), Err(SdmaError::InvalidArgument));
        let mut cursor = RingCursor::new(8).unwrap();
        assert_eq!(cursor.size_dwords(), 256);
        assert_eq!(cursor.index(0), Ok(0));
        assert_eq!(cursor.index(255), Ok(255));
        assert_eq!(cursor.index(256), Err(SdmaError::InvalidArgument));
        cursor.commit(250).unwrap();
        assert_eq!(cursor.wptr(), 250);
        assert_eq!(cursor.index(2), Ok(252));
        cursor.commit(10).unwrap();
        assert_eq!(cursor.wptr(), 4);
        assert_eq!(cursor.commit(256), Err(SdmaError::InvalidArgument));
        assert_eq!(cursor.commit(0), Err(SdmaError::InvalidArgument));
        assert_eq!(packets_per_batch(1024, COPY_LINEAR_DWORDS as u32, FENCE_DWORDS as u32), Ok(145));
        assert_eq!(packets_per_batch(1024, CONST_FILL_DWORDS as u32, FENCE_DWORDS as u32), Ok(203));
        assert_eq!(packets_per_batch(16, 7, 4), Ok(1));
        assert_eq!(packets_per_batch(11, 7, 4), Err(SdmaError::InvalidArgument));
        assert_eq!(fence_value(FENCE_COPY, 0), FENCE_COPY);
        assert_eq!(fence_value(FENCE_COPY, 1), FENCE_COPY + 1);
        assert_eq!(fence_value(0, 0), 1);
        assert_ne!(fence_value(0xFFFF_FFFF, 1), 0);
    }
}
