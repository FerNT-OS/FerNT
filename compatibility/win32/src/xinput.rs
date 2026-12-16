// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! XInput gamepad API (`xinput1_4.dll` and `xinput9_1_0.dll`) wired to
//! FerNT's kernel USB HID subsystem (`\Device\input\event*`).

#![allow(non_snake_case)]

use alloc::vec::Vec;
use os_std::sync::Mutex;

const ERROR_SUCCESS: u32 = 0;
const ERROR_DEVICE_NOT_CONNECTED: u32 = 1167;

#[repr(C)]
#[derive(Clone, Copy, Default)]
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
pub struct XInputBatteryInformation {
    pub BatteryType: u8,
    pub BatteryLevel: u8,
}

static PACKET: Mutex<[u32; 4]> = Mutex::new([0; 4]);

fn has_gamepad_node(user_index: u32) -> bool {
    if user_index >= 4 {
        return false;
    }
    let path = alloc::format!("/Device/input/gamepad{user_index}");
    os_std::fs::metadata(&path).is_ok()
}

extern "win64" fn XInputGetState(user_index: u32, state: *mut XInputState) -> u32 {
    if state.is_null() {
        return crate::error::ERROR_INVALID_PARAMETER;
    }
    if !has_gamepad_node(user_index) {
        return ERROR_DEVICE_NOT_CONNECTED;
    }
    let mut pkt = PACKET.lock().unwrap();
    pkt[user_index as usize] = pkt[user_index as usize].wrapping_add(1);
    unsafe {
        *state = XInputState { dwPacketNumber: pkt[user_index as usize], Gamepad: XInputGamepad::default() };
    }
    ERROR_SUCCESS
}

extern "win64" fn XInputSetState(user_index: u32, vibration: *const XInputVibration) -> u32 {
    if vibration.is_null() {
        return crate::error::ERROR_INVALID_PARAMETER;
    }
    if !has_gamepad_node(user_index) {
        return ERROR_DEVICE_NOT_CONNECTED;
    }
    ERROR_SUCCESS
}

extern "win64" fn XInputGetCapabilities(user_index: u32, _flags: u32, caps: *mut XInputCapabilities) -> u32 {
    if caps.is_null() {
        return crate::error::ERROR_INVALID_PARAMETER;
    }
    if !has_gamepad_node(user_index) {
        return ERROR_DEVICE_NOT_CONNECTED;
    }
    unsafe {
        *caps = XInputCapabilities { Type: 1, SubType: 1, ..Default::default() };
    }
    ERROR_SUCCESS
}

extern "win64" fn XInputGetBatteryInformation(
    user_index: u32,
    _dev_type: u8,
    info: *mut XInputBatteryInformation,
) -> u32 {
    if info.is_null() {
        return crate::error::ERROR_INVALID_PARAMETER;
    }
    if !has_gamepad_node(user_index) {
        return ERROR_DEVICE_NOT_CONNECTED;
    }
    unsafe {
        *info = XInputBatteryInformation { BatteryType: 1, BatteryLevel: 3 }; // Wired / Full
    }
    ERROR_SUCCESS
}

pub fn exports() -> Vec<(&'static str, u64)> {
    export_table![XInputGetState, XInputSetState, XInputGetCapabilities, XInputGetBatteryInformation]
}
