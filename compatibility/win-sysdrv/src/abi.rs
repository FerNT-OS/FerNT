// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Windows x64 kernel object layouts used by FerNT's isolated driver host.
//!
//! Offsets are the documented Windows 10/11 x64 layouts for the fields the
//! host fills or reads. Fields outside this subset stay zero.

pub const IMAGE_SUBSYSTEM_NATIVE: u16 = 1;

pub const IO_TYPE_DEVICE_OBJECT: u16 = 3;
pub const IO_TYPE_DRIVER_OBJECT: u16 = 4;
pub const IO_TYPE_IRP: u16 = 6;

/// `DRIVER_OBJECT` (0x150 bytes on Windows x64).
pub const DRIVER_OBJECT_TYPE: usize = 0x00;
pub const DRIVER_OBJECT_SIZE_FIELD: usize = 0x02;
pub const DRIVER_OBJECT_DEVICE_OBJECT: usize = 0x08;
pub const DRIVER_OBJECT_FLAGS: usize = 0x10;
pub const DRIVER_OBJECT_DRIVER_START: usize = 0x18;
pub const DRIVER_OBJECT_DRIVER_SIZE: usize = 0x20;
pub const DRIVER_OBJECT_DRIVER_SECTION: usize = 0x28;
pub const DRIVER_OBJECT_DRIVER_EXTENSION: usize = 0x30;
pub const DRIVER_OBJECT_DRIVER_NAME: usize = 0x38;
pub const DRIVER_OBJECT_HARDWARE_DATABASE: usize = 0x48;
pub const DRIVER_OBJECT_FAST_IO_DISPATCH: usize = 0x50;
pub const DRIVER_OBJECT_DRIVER_INIT: usize = 0x58;
pub const DRIVER_OBJECT_DRIVER_START_IO: usize = 0x60;
pub const DRIVER_OBJECT_DRIVER_UNLOAD: usize = 0x68;
pub const DRIVER_OBJECT_MAJOR_FUNCTION: usize = 0x70;
pub const DRIVER_OBJECT_MAJOR_FUNCTION_COUNT: usize = 28;
pub const DRIVER_OBJECT_SIZE: usize = 0x150;

/// `DRIVER_EXTENSION` (0x28 bytes on Windows x64).
pub const DRIVER_EXTENSION_DRIVER_OBJECT: usize = 0x00;
pub const DRIVER_EXTENSION_ADD_DEVICE: usize = 0x08;
pub const DRIVER_EXTENSION_COUNT: usize = 0x10;
pub const DRIVER_EXTENSION_SERVICE_KEY_NAME: usize = 0x18;
pub const DRIVER_EXTENSION_SIZE: usize = 0x28;

/// `DEVICE_OBJECT` (0x148 bytes on Windows x64).
pub const DEVICE_OBJECT_TYPE: usize = 0x00;
pub const DEVICE_OBJECT_SIZE_FIELD: usize = 0x02;
pub const DEVICE_OBJECT_REFERENCE_COUNT: usize = 0x04;
pub const DEVICE_OBJECT_DRIVER_OBJECT: usize = 0x08;
pub const DEVICE_OBJECT_NEXT_DEVICE: usize = 0x10;
pub const DEVICE_OBJECT_ATTACHED_DEVICE: usize = 0x18;
pub const DEVICE_OBJECT_CURRENT_IRP: usize = 0x20;
pub const DEVICE_OBJECT_TIMER: usize = 0x28;
pub const DEVICE_OBJECT_FLAGS: usize = 0x30;
pub const DEVICE_OBJECT_CHARACTERISTICS: usize = 0x34;
pub const DEVICE_OBJECT_VPB: usize = 0x38;
pub const DEVICE_OBJECT_DEVICE_EXTENSION: usize = 0x40;
pub const DEVICE_OBJECT_DEVICE_TYPE: usize = 0x48;
pub const DEVICE_OBJECT_STACK_SIZE: usize = 0x4C;
pub const DEVICE_OBJECT_QUEUE: usize = 0x50;
pub const DEVICE_OBJECT_ALIGNMENT_REQUIREMENT: usize = 0x98;
pub const DEVICE_OBJECT_DEVICE_QUEUE: usize = 0xA0;
pub const DEVICE_OBJECT_DPC: usize = 0xC8;
pub const DEVICE_OBJECT_ACTIVE_THREAD_COUNT: usize = 0x108;
pub const DEVICE_OBJECT_SECURITY_DESCRIPTOR: usize = 0x110;
pub const DEVICE_OBJECT_DEVICE_LOCK: usize = 0x118;
pub const DEVICE_OBJECT_SECTOR_SIZE: usize = 0x130;
pub const DEVICE_OBJECT_SPARE1: usize = 0x132;
pub const DEVICE_OBJECT_DEVICE_OBJECT_EXTENSION: usize = 0x138;
pub const DEVICE_OBJECT_RESERVED: usize = 0x140;
pub const DEVICE_OBJECT_SIZE: usize = 0x148;

/// Initial flag Windows sets on a new device object.
pub const DO_DEVICE_INITIALIZING: u32 = 0x0000_0080;

/// `IRP` (0xD0 bytes on Windows x64).
pub const IRP_TYPE: usize = 0x00;
pub const IRP_SIZE_FIELD: usize = 0x02;
pub const IRP_MDL_ADDRESS: usize = 0x08;
pub const IRP_FLAGS: usize = 0x10;
pub const IRP_ASSOCIATED_IRP: usize = 0x18;
pub const IRP_SYSTEM_BUFFER: usize = 0x18;
pub const IRP_THREAD_LIST_ENTRY: usize = 0x20;
pub const IRP_IO_STATUS: usize = 0x30;
pub const IRP_IO_STATUS_STATUS: usize = 0x30;
pub const IRP_IO_STATUS_INFORMATION: usize = 0x38;
pub const IRP_REQUESTOR_MODE: usize = 0x40;
pub const IRP_PENDING_RETURNED: usize = 0x41;
pub const IRP_STACK_COUNT: usize = 0x42;
pub const IRP_CURRENT_LOCATION: usize = 0x43;
pub const IRP_USER_IOSB: usize = 0x48;
pub const IRP_USER_EVENT: usize = 0x50;
pub const IRP_USER_APC_ROUTINE: usize = 0x58;
pub const IRP_USER_APC_CONTEXT: usize = 0x60;
pub const IRP_CANCEL_ROUTINE: usize = 0x68;
pub const IRP_USER_BUFFER: usize = 0x70;
pub const IRP_TAIL: usize = 0x78;
pub const IRP_CURRENT_STACK_LOCATION: usize = 0xB8;
pub const IRP_ORIGINAL_FILE_OBJECT: usize = 0xC0;
pub const IRP_SIZE: usize = 0xD0;

/// `IO_STACK_LOCATION` (0x48 bytes on Windows x64).
pub const IO_STACK_MAJOR_FUNCTION: usize = 0x00;
pub const IO_STACK_MINOR_FUNCTION: usize = 0x01;
pub const IO_STACK_FLAGS: usize = 0x02;
pub const IO_STACK_CONTROL: usize = 0x03;
pub const IO_STACK_PARAMETERS: usize = 0x08;
pub const IO_STACK_DEVICE_OBJECT: usize = 0x28;
pub const IO_STACK_FILE_OBJECT: usize = 0x30;
pub const IO_STACK_COMPLETION_ROUTINE: usize = 0x38;
pub const IO_STACK_CONTEXT: usize = 0x40;
pub const IO_STACK_SIZE: usize = 0x48;

/// `Parameters.DeviceIoControl` offsets within `IO_STACK_LOCATION`.
pub const IOCTL_STACK_OUTPUT_BUFFER_LENGTH: usize = 0x08;
pub const IOCTL_STACK_INPUT_BUFFER_LENGTH: usize = 0x10;
pub const IOCTL_STACK_IO_CONTROL_CODE: usize = 0x18;
pub const IOCTL_STACK_TYPE3_INPUT_BUFFER: usize = 0x20;

/// `UNICODE_STRING` / `ANSI_STRING` (0x10 bytes on Windows x64).
pub const STRING_LENGTH: usize = 0x00;
pub const STRING_MAXIMUM_LENGTH: usize = 0x02;
pub const STRING_BUFFER: usize = 0x08;
pub const STRING_SIZE: usize = 0x10;

/// `IO_STATUS_BLOCK` (0x10 bytes on Windows x64).
pub const IO_STATUS_BLOCK_STATUS: usize = 0x00;
pub const IO_STATUS_BLOCK_INFORMATION: usize = 0x08;
pub const IO_STATUS_BLOCK_SIZE: usize = 0x10;

/// Major function codes in `DRIVER_OBJECT.MajorFunction`.
pub const IRP_MJ_CREATE: usize = 0x00;
pub const IRP_MJ_CLOSE: usize = 0x02;
pub const IRP_MJ_READ: usize = 0x03;
pub const IRP_MJ_WRITE: usize = 0x04;
pub const IRP_MJ_DEVICE_CONTROL: usize = 0x0E;
pub const IRP_MJ_INTERNAL_DEVICE_CONTROL: usize = 0x0F;

// NTSTATUS values used by the driver host.
pub const STATUS_SUCCESS: u32 = 0;
pub const STATUS_PENDING: u32 = 0x0000_0103;
pub const STATUS_UNSUCCESSFUL: u32 = 0xC000_0001;
pub const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
pub const STATUS_NO_MEMORY: u32 = 0xC000_0017;
pub const STATUS_ACCESS_DENIED: u32 = 0xC000_0022;
pub const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xC000_0034;
pub const STATUS_OBJECT_NAME_COLLISION: u32 = 0xC000_0035;
pub const STATUS_NOT_SUPPORTED: u32 = 0xC000_00BB;
pub const STATUS_INVALID_DEVICE_REQUEST: u32 = 0xC000_0010;
pub const STATUS_INVALID_IMAGE_FORMAT: u32 = 0xC000_007B;
pub const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xC000_009A;
pub const STATUS_ENTRYPOINT_NOT_FOUND: u32 = 0xC000_0139;

pub fn nt_success(status: u32) -> bool {
    status as i32 >= 0
}

/// Reads a little-endian u16 at `off` from a byte buffer.
pub fn read_u16(buf: &[u8], off: usize) -> Option<u16> {
    buf.get(off..off + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
}

/// Reads a little-endian u32 at `off` from a byte buffer.
pub fn read_u32(buf: &[u8], off: usize) -> Option<u32> {
    buf.get(off..off + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Reads a little-endian u64 at `off` from a byte buffer.
pub fn read_u64(buf: &[u8], off: usize) -> Option<u64> {
    let s = buf.get(off..off + 8)?;
    let a: [u8; 8] = s.try_into().ok()?;
    Some(u64::from_le_bytes(a))
}

/// Writes a little-endian u16 at `off` into a byte buffer.
pub fn write_u16(buf: &mut [u8], off: usize, v: u16) -> bool {
    let Some(s) = buf.get_mut(off..off + 2) else { return false };
    s.copy_from_slice(&v.to_le_bytes());
    true
}

/// Writes a little-endian u32 at `off` into a byte buffer.
pub fn write_u32(buf: &mut [u8], off: usize, v: u32) -> bool {
    let Some(s) = buf.get_mut(off..off + 4) else { return false };
    s.copy_from_slice(&v.to_le_bytes());
    true
}

/// Writes a little-endian u64 at `off` into a byte buffer.
pub fn write_u64(buf: &mut [u8], off: usize, v: u64) -> bool {
    let Some(s) = buf.get_mut(off..off + 8) else { return false };
    s.copy_from_slice(&v.to_le_bytes());
    true
}
