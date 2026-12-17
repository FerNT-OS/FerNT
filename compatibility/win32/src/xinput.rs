// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! XInput gamepad API (`xinput1_4.dll` and `xinput9_1_0.dll`).
//!
//! A gamepad exposed by the input core as a regular state node
//! `\Device\input\gamepad<N>` (0 to 3) holding the 12-byte little-endian
//! XINPUT_GAMEPAD state is connected. The vibration request is written back
//! to the node as 4 bytes (left and right motor speed). Without such a node
//! every index reports ERROR_DEVICE_NOT_CONNECTED, as on a machine with no
//! controller. XInputEnable(FALSE) suppresses reported state, and a
//! keystroke queue is not provided (XInputGetKeystroke reports ERROR_EMPTY).

#![allow(non_snake_case)]

use alloc::vec::Vec;
use os_std::sync::Mutex;

const ERROR_SUCCESS: u32 = 0;
const ERROR_BAD_ARGUMENTS: u32 = 160;
const ERROR_EMPTY: u32 = 430;
const ERROR_DEVICE_NOT_CONNECTED: u32 = 1167;
const ERROR_INVALID_PARAMETER: u32 = 87;

const XUSER_MAX_COUNT: u32 = 4;
const XUSER_INDEX_ANY: u32 = 0xFF;
const XINPUT_CAPS_FFB_SUPPORTED: u16 = 0x0001;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XInputGamepad {
    pub wButtons: u16,
    pub bLeftTrigger: u8,
    pub bRightTrigger: u8,
    pub sThumbLX: i16,
    pub sThumbLY: i16,
    pub sThumbRX: i16,
    pub sThumbRY: i16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct XInputState {
    pub dwPacketNumber: u32,
    pub Gamepad: XInputGamepad,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct XInputVibration {
    pub wLeftMotorSpeed: u16,
    pub wRightMotorSpeed: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct XInputCapabilities {
    pub Type: u8,
    pub SubType: u8,
    pub Flags: u16,
    pub Gamepad: XInputGamepad,
    pub Vibration: XInputVibration,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct XInputCapabilitiesEx {
    pub Capabilities: XInputCapabilities,
    pub VendorId: u16,
    pub ProductId: u16,
    pub VersionNumber: u16,
    pub pad: u16,
    pub unk: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct XInputKeystroke {
    pub VirtualKey: u16,
    pub Unicode: u16,
    pub Flags: u16,
    pub UserIndex: u8,
    pub HidCode: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct XInputBatteryInformation {
    pub BatteryType: u8,
    pub BatteryLevel: u8,
}

static PACKET: Mutex<[u32; 4]> = Mutex::new([0; 4]);
static LAST: Mutex<[Option<[u8; 12]>; 4]> = Mutex::new([None; 4]);
static ENABLED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(true);

fn node_path(user_index: u32) -> alloc::string::String {
    alloc::format!("/Device/input/gamepad{user_index}")
}

fn connected(user_index: u32) -> bool {
    user_index < XUSER_MAX_COUNT && os_std::fs::metadata(&node_path(user_index)).is_ok()
}

/// The 12-byte packed XINPUT_GAMEPAD state of a gamepad node, if the node
/// is a regular file with at least that state.
fn parse_gamepad(bytes: &[u8]) -> Option<XInputGamepad> {
    if bytes.len() < 12 {
        return None;
    }
    Some(XInputGamepad {
        wButtons: u16::from_le_bytes([bytes[0], bytes[1]]),
        bLeftTrigger: bytes[2],
        bRightTrigger: bytes[3],
        sThumbLX: i16::from_le_bytes([bytes[4], bytes[5]]),
        sThumbLY: i16::from_le_bytes([bytes[6], bytes[7]]),
        sThumbRX: i16::from_le_bytes([bytes[8], bytes[9]]),
        sThumbRY: i16::from_le_bytes([bytes[10], bytes[11]]),
    })
}

fn read_state(user_index: u32) -> Option<XInputGamepad> {
    let path = node_path(user_index);
    let meta = os_std::fs::metadata(&path).ok()?;
    let mut gamepad = XInputGamepad::default();
    if meta.is_file() && meta.len() >= 12 {
        if let Ok(bytes) = os_std::fs::read(&path) {
            if let Some(g) = parse_gamepad(&bytes) {
                gamepad = g;
            }
        }
    }
    Some(gamepad)
}

fn gamepad_bytes(g: &XInputGamepad) -> [u8; 12] {
    let mut b = [0u8; 12];
    b[0..2].copy_from_slice(&g.wButtons.to_le_bytes());
    b[2] = g.bLeftTrigger;
    b[3] = g.bRightTrigger;
    b[4..6].copy_from_slice(&g.sThumbLX.to_le_bytes());
    b[6..8].copy_from_slice(&g.sThumbLY.to_le_bytes());
    b[8..10].copy_from_slice(&g.sThumbRX.to_le_bytes());
    b[10..12].copy_from_slice(&g.sThumbRY.to_le_bytes());
    b
}

extern "win64" fn XInputGetState(user_index: u32, state: *mut XInputState) -> u32 {
    if user_index >= XUSER_MAX_COUNT {
        return ERROR_BAD_ARGUMENTS;
    }
    if state.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let Some(gamepad) = read_state(user_index) else {
        return ERROR_DEVICE_NOT_CONNECTED;
    };
    let idx = user_index as usize;
    let mut pkt = PACKET.lock().unwrap();
    let bytes = gamepad_bytes(&gamepad);
    let mut last = LAST.lock().unwrap();
    let neutral = !ENABLED.load(core::sync::atomic::Ordering::Relaxed);
    let reported = if neutral { XInputGamepad::default() } else { gamepad };
    if last[idx] != Some(bytes) {
        last[idx] = Some(bytes);
        pkt[idx] = pkt[idx].wrapping_add(1);
    }
    // SAFETY: the caller's XINPUT_STATE.
    unsafe { *state = XInputState { dwPacketNumber: pkt[idx], Gamepad: reported } };
    ERROR_SUCCESS
}

extern "win64" fn XInputSetState(user_index: u32, vibration: *const XInputVibration) -> u32 {
    if user_index >= XUSER_MAX_COUNT {
        return ERROR_BAD_ARGUMENTS;
    }
    if vibration.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    if !connected(user_index) {
        return ERROR_DEVICE_NOT_CONNECTED;
    }
    // SAFETY: the caller's XINPUT_VIBRATION.
    let v = unsafe { *vibration };
    let bytes = [
        (v.wLeftMotorSpeed & 0xFF) as u8,
        (v.wLeftMotorSpeed >> 8) as u8,
        (v.wRightMotorSpeed & 0xFF) as u8,
        (v.wRightMotorSpeed >> 8) as u8,
    ];
    let path = node_path(user_index);
    if os_std::fs::metadata(&path).is_ok_and(|m| m.is_file()) {
        use os_std::io::Write;
        if let Ok(mut f) = os_std::fs::OpenOptions::new().write(true).open(&path) {
            let _ = f.write_all(&bytes);
        }
    }
    ERROR_SUCCESS
}

extern "win64" fn XInputGetCapabilities(user_index: u32, flags: u32, caps: *mut XInputCapabilities) -> u32 {
    if user_index >= XUSER_MAX_COUNT {
        return ERROR_BAD_ARGUMENTS;
    }
    if caps.is_null() || flags & !1 != 0 {
        return ERROR_INVALID_PARAMETER;
    }
    if !connected(user_index) {
        return ERROR_DEVICE_NOT_CONNECTED;
    }
    // SAFETY: the caller's XINPUT_CAPABILITIES.
    unsafe {
        *caps = XInputCapabilities {
            Type: 1,    // XINPUT_DEVTYPE_GAMEPAD
            SubType: 1, // XINPUT_DEVSUBTYPE_GAMEPAD
            Flags: XINPUT_CAPS_FFB_SUPPORTED,
            Gamepad: XInputGamepad {
                wButtons: 0xF3FF,
                bLeftTrigger: 0xFF,
                bRightTrigger: 0xFF,
                sThumbLX: 0xFFC0u16 as i16,
                sThumbLY: 0xFFC0u16 as i16,
                sThumbRX: 0xFFC0u16 as i16,
                sThumbRY: 0xFFC0u16 as i16,
            },
            Vibration: XInputVibration { wLeftMotorSpeed: 0xFFFF, wRightMotorSpeed: 0xFFFF },
        };
    }
    ERROR_SUCCESS
}

extern "win64" fn XInputGetCapabilitiesEx(
    user_index: u32,
    flags: u32,
    _reserved: u32,
    out: *mut XInputCapabilitiesEx,
) -> u32 {
    if out.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let mut caps = XInputCapabilities::default();
    let hr = XInputGetCapabilities(user_index, flags, &mut caps);
    if hr == ERROR_SUCCESS {
        // SAFETY: the caller's XINPUT_CAPABILITIES_EX.
        unsafe {
            *out = XInputCapabilitiesEx {
                Capabilities: caps,
                VendorId: 0x045E,
                ProductId: 0x028E,
                VersionNumber: 0x0114,
                pad: 0,
                unk: 0,
            };
        }
    }
    hr
}

extern "win64" fn XInputGetKeystroke(user_index: u32, _reserved: u32, out: *mut XInputKeystroke) -> u32 {
    if user_index != XUSER_INDEX_ANY && user_index >= XUSER_MAX_COUNT {
        return ERROR_BAD_ARGUMENTS;
    }
    if out.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let any = if user_index == XUSER_INDEX_ANY {
        (0..XUSER_MAX_COUNT).find(|&i| connected(i))
    } else if connected(user_index) {
        Some(user_index)
    } else {
        None
    };
    let Some(i) = any else { return ERROR_DEVICE_NOT_CONNECTED };
    // SAFETY: zero the caller's keystroke; no chatpad keystrokes are queued.
    unsafe { core::ptr::write_bytes(out, 0, core::mem::size_of::<XInputKeystroke>()) };
    let _ = i;
    ERROR_EMPTY
}

extern "win64" fn XInputGetBatteryInformation(
    user_index: u32,
    dev_type: u8,
    info: *mut XInputBatteryInformation,
) -> u32 {
    if user_index >= XUSER_MAX_COUNT {
        return ERROR_BAD_ARGUMENTS;
    }
    if info.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    if !connected(user_index) {
        return ERROR_DEVICE_NOT_CONNECTED;
    }
    // SAFETY: the caller's XINPUT_BATTERY_INFORMATION.
    unsafe {
        *info = if dev_type == 1 {
            // No headset on a generic gamepad node.
            XInputBatteryInformation { BatteryType: 0, BatteryLevel: 0 }
        } else {
            XInputBatteryInformation { BatteryType: 1, BatteryLevel: 3 } // Wired / Full
        };
    }
    ERROR_SUCCESS
}

extern "win64" fn XInputGetDSoundAudioDeviceGuids(user_index: u32, render_guid: *mut u8, capture_guid: *mut u8) -> u32 {
    if user_index >= XUSER_MAX_COUNT {
        return ERROR_BAD_ARGUMENTS;
    }
    if !connected(user_index) {
        return ERROR_DEVICE_NOT_CONNECTED;
    }
    if !render_guid.is_null() {
        // SAFETY: the caller's GUID.
        unsafe { core::ptr::write_bytes(render_guid, 0, 16) };
    }
    if !capture_guid.is_null() {
        unsafe { core::ptr::write_bytes(capture_guid, 0, 16) };
    }
    ERROR_SUCCESS
}

extern "win64" fn XInputGetAudioDeviceIds(
    user_index: u32,
    render: *mut u16,
    render_count: *mut u32,
    capture: *mut u16,
    capture_count: *mut u32,
) -> u32 {
    if user_index >= XUSER_MAX_COUNT {
        return ERROR_BAD_ARGUMENTS;
    }
    if !connected(user_index) {
        return ERROR_DEVICE_NOT_CONNECTED;
    }
    if !render.is_null() && !render_count.is_null() && unsafe { *render_count } > 0 {
        unsafe {
            *render = 0;
            *render_count = 0;
        }
    }
    if !capture.is_null() && !capture_count.is_null() && unsafe { *capture_count } > 0 {
        unsafe {
            *capture = 0;
            *capture_count = 0;
        }
    }
    ERROR_SUCCESS
}

extern "win64" fn XInputEnable(enable: i32) {
    ENABLED.store(enable != 0, core::sync::atomic::Ordering::Relaxed);
}

extern "win64" fn XInputGetStateEx(user_index: u32, state: *mut XInputState) -> u32 {
    XInputGetState(user_index, state)
}

/// Enumerates the four slots and copies the connected indices (used by the
/// legacy joystick API through this module's state reader).
pub(crate) fn connected_buttons(user_index: u32) -> Option<XInputGamepad> {
    read_state(user_index)
}

pub fn exports() -> Vec<(&'static str, u64)> {
    export_table![
        XInputEnable,
        XInputGetState,
        XInputGetStateEx,
        XInputSetState,
        XInputGetCapabilities,
        XInputGetCapabilitiesEx,
        XInputGetKeystroke,
        XInputGetBatteryInformation,
        XInputGetDSoundAudioDeviceGuids,
        XInputGetAudioDeviceIds,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_encodes_the_packed_state() {
        let g = XInputGamepad {
            wButtons: 0x1001,
            bLeftTrigger: 40,
            bRightTrigger: 200,
            sThumbLX: -1234,
            sThumbLY: 32000,
            sThumbRX: -32768,
            sThumbRY: 1,
        };
        let bytes = gamepad_bytes(&g);
        assert_eq!(parse_gamepad(&bytes), Some(g));
        assert_eq!(parse_gamepad(&bytes[..11]), None);
    }
}
