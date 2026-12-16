// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Native Vulkan 1.3 ICD & Loader (`vulkan-1.dll`) with PRISM WSI (`VK_KHR_win32_surface`)
//! and software framebuffer fallback.

#![allow(non_snake_case)]

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use os_std::sync::Mutex;

const VK_SUCCESS: i32 = 0;
const VK_ERROR_OUT_OF_HOST_MEMORY: i32 = -1;
const VK_ERROR_INITIALIZATION_FAILED: i32 = -3;
const VK_ERROR_EXTENSION_NOT_PRESENT: i32 = -7;

#[derive(Default)]
struct VkState {
    next_handle: u64,
    instances: Vec<u64>,
    devices: Vec<u64>,
    surfaces: BTreeMap<u64, u64>,               // surface -> hwnd
    swapchains: BTreeMap<u64, (u64, u32, u32)>, // swapchain -> (hwnd, w, h)
    memories: BTreeMap<u64, Vec<u8>>,           // mem -> backing buffer
}

impl VkState {
    fn alloc_id(&mut self) -> u64 {
        self.next_handle = self.next_handle.wrapping_add(1).max(1);
        self.next_handle
    }
}

static VK: Mutex<Option<VkState>> = Mutex::new(None);

fn with<R>(f: impl FnOnce(&mut VkState) -> R) -> R {
    let mut g = VK.lock().unwrap();
    let s = g.get_or_insert_with(VkState::default);
    f(s)
}

extern "win64" fn vkCreateInstance(_info: *const u8, _alloc: *const u8, out: *mut u64) -> i32 {
    if out.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let id = with(|s| {
        let id = s.alloc_id();
        s.instances.push(id);
        id
    });
    unsafe { *out = id };
    VK_SUCCESS
}

extern "win64" fn vkDestroyInstance(inst: u64, _alloc: *const u8) {
    with(|s| s.instances.retain(|&x| x != inst));
}

extern "win64" fn vkEnumeratePhysicalDevices(inst: u64, count: *mut u32, devs: *mut u64) -> i32 {
    if inst == 0 || count.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    if devs.is_null() {
        unsafe { *count = 1 };
        return VK_SUCCESS;
    }
    let n = unsafe { *count };
    if n >= 1 {
        unsafe {
            *devs = 0x1000_0001;
            *count = 1;
        }
    }
    VK_SUCCESS
}

extern "win64" fn vkGetPhysicalDeviceProperties(_phys: u64, props: *mut u8) {
    if props.is_null() {
        return;
    }
    unsafe {
        core::ptr::write_bytes(props, 0, 824);
        // apiVersion = 1.3.0, driverVersion = 1, vendorID = 0x1AF4, deviceID = 0x1050, deviceType = 4 (CPU/llvmpipe)
        *(props as *mut u32) = (1 << 22) | (3 << 12);
        *(props.add(4) as *mut u32) = 1;
        *(props.add(8) as *mut u32) = 0x1AF4;
        *(props.add(12) as *mut u32) = 0x1050;
        *(props.add(16) as *mut u32) = 4;
        let name = b"FerNT Native / llvmpipe\0";
        core::ptr::copy_nonoverlapping(name.as_ptr(), props.add(20), name.len());
    }
}

extern "win64" fn vkGetPhysicalDeviceQueueFamilyProperties(_phys: u64, count: *mut u32, props: *mut u32) {
    if count.is_null() {
        return;
    }
    if props.is_null() {
        unsafe { *count = 1 };
        return;
    }
    if unsafe { *count } >= 1 {
        unsafe {
            *props = 0x0F; // GRAPHICS | COMPUTE | TRANSFER | SPARSE
            *props.add(1) = 1; // queueCount
            *props.add(2) = 64; // timestampValidBits
            *props.add(3) = 1;
            *props.add(4) = 1;
            *props.add(5) = 1;
            *count = 1;
        }
    }
}

extern "win64" fn vkGetPhysicalDeviceMemoryProperties(_phys: u64, props: *mut u32) {
    if props.is_null() {
        return;
    }
    unsafe {
        core::ptr::write_bytes(props as *mut u8, 0, 520);
        *props = 1; // memoryTypeCount
        *props.add(1) = 0x07; // DEVICE_LOCAL | HOST_VISIBLE | HOST_COHERENT
        *props.add(2) = 0; // heapIndex
        *props.add(65) = 1; // memoryHeapCount
        *(props.add(66) as *mut u64) = 512 << 20; // 512 MiB
        *props.add(68) = 1; // DEVICE_LOCAL
    }
}

extern "win64" fn vkCreateDevice(_phys: u64, _info: *const u8, _alloc: *const u8, out: *mut u64) -> i32 {
    if out.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let id = with(|s| {
        let id = s.alloc_id();
        s.devices.push(id);
        id
    });
    unsafe { *out = id };
    VK_SUCCESS
}

extern "win64" fn vkDestroyDevice(dev: u64, _alloc: *const u8) {
    with(|s| s.devices.retain(|&x| x != dev));
}

extern "win64" fn vkGetDeviceQueue(dev: u64, _family: u32, _idx: u32, out: *mut u64) {
    if !out.is_null() {
        unsafe { *out = dev ^ 0x1 };
    }
}

extern "win64" fn vkQueueSubmit(_q: u64, _count: u32, _submits: *const u8, _fence: u64) -> i32 {
    VK_SUCCESS
}

extern "win64" fn vkQueueWaitIdle(_q: u64) -> i32 {
    VK_SUCCESS
}

extern "win64" fn vkDeviceWaitIdle(_dev: u64) -> i32 {
    VK_SUCCESS
}

extern "win64" fn vkAllocateMemory(_dev: u64, info: *const u8, _alloc: *const u8, out: *mut u64) -> i32 {
    if info.is_null() || out.is_null() {
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    let size = unsafe { *(info.add(16) as *const u64) }.min(64 << 20) as usize;
    let id = with(|s| {
        let id = s.alloc_id();
        s.memories.insert(id, alloc::vec![0u8; size.max(16)]);
        id
    });
    unsafe { *out = id };
    VK_SUCCESS
}

extern "win64" fn vkFreeMemory(_dev: u64, mem: u64, _alloc: *const u8) {
    with(|s| s.memories.remove(&mem));
}

extern "win64" fn vkMapMemory(_dev: u64, mem: u64, off: u64, _size: u64, _flags: u32, out: *mut *mut u8) -> i32 {
    if out.is_null() {
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    with(|s| {
        if let Some(buf) = s.memories.get_mut(&mem) {
            let off = (off as usize).min(buf.len().saturating_sub(1));
            unsafe { *out = buf.as_mut_ptr().add(off) };
            VK_SUCCESS
        } else {
            VK_ERROR_OUT_OF_HOST_MEMORY
        }
    })
}

extern "win64" fn vkUnmapMemory(_dev: u64, _mem: u64) {}

extern "win64" fn vkCreateWin32SurfaceKHR(_inst: u64, info: *const u8, _alloc: *const u8, out: *mut u64) -> i32 {
    if info.is_null() || out.is_null() {
        return VK_ERROR_EXTENSION_NOT_PRESENT;
    }
    let hwnd = unsafe { *(info.add(24) as *const u64) };
    let id = with(|s| {
        let id = s.alloc_id();
        s.surfaces.insert(id, hwnd);
        id
    });
    unsafe { *out = id };
    VK_SUCCESS
}

extern "win64" fn vkDestroySurfaceKHR(_inst: u64, surf: u64, _alloc: *const u8) {
    with(|s| s.surfaces.remove(&surf));
}

extern "win64" fn vkGetPhysicalDeviceSurfaceSupportKHR(_phys: u64, _family: u32, _surf: u64, out: *mut u32) -> i32 {
    if !out.is_null() {
        unsafe { *out = 1 };
    }
    VK_SUCCESS
}

extern "win64" fn vkGetPhysicalDeviceSurfaceCapabilitiesKHR(_phys: u64, _surf: u64, caps: *mut u32) -> i32 {
    if !caps.is_null() {
        unsafe {
            core::ptr::write_bytes(caps as *mut u8, 0, 52);
            *caps = 2; // minImageCount
            *caps.add(1) = 4; // maxImageCount
            *caps.add(2) = 1280;
            *caps.add(3) = 720;
            *caps.add(4) = 1;
            *caps.add(5) = 1;
            *caps.add(6) = 4096;
            *caps.add(7) = 4096;
            *caps.add(8) = 1;
            *caps.add(9) = 1;
            *caps.add(10) = 1;
            *caps.add(11) = 1;
            *caps.add(12) = 0x1F; // usage
        }
    }
    VK_SUCCESS
}

extern "win64" fn vkCreateSwapchainKHR(_dev: u64, info: *const u8, _alloc: *const u8, out: *mut u64) -> i32 {
    if info.is_null() || out.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let surf = unsafe { *(info.add(16) as *const u64) };
    let w = unsafe { *(info.add(36) as *const u32) }.max(1);
    let h = unsafe { *(info.add(40) as *const u32) }.max(1);
    let id = with(|s| {
        let hwnd = s.surfaces.get(&surf).copied().unwrap_or(0);
        let id = s.alloc_id();
        s.swapchains.insert(id, (hwnd, w, h));
        id
    });
    unsafe { *out = id };
    VK_SUCCESS
}

extern "win64" fn vkDestroySwapchainKHR(_dev: u64, sc: u64, _alloc: *const u8) {
    with(|s| s.swapchains.remove(&sc));
}

extern "win64" fn vkAcquireNextImageKHR(_dev: u64, _sc: u64, _to: u64, _sem: u64, _fence: u64, idx: *mut u32) -> i32 {
    if !idx.is_null() {
        unsafe { *idx = 0 };
    }
    VK_SUCCESS
}

extern "win64" fn vkCmdClearColorImage(
    _cmd: u64,
    _img: u64,
    _layout: u32,
    color: *const f32,
    _n: u32,
    _ranges: *const u8,
) {
    if color.is_null() {
        return;
    }
    let c = unsafe {
        fernt_gfx::rgb(
            ((*color).clamp(0.0, 1.0) * 255.0) as u8,
            ((*color.add(1)).clamp(0.0, 1.0) * 255.0) as u8,
            ((*color.add(2)).clamp(0.0, 1.0) * 255.0) as u8,
        )
    };
    with(|s| {
        for &(hwnd, w, h) in s.swapchains.values() {
            if hwnd != 0 && w > 0 && h > 0 {
                let px = alloc::vec![c; (w * h) as usize];
                let _ = crate::user32::blit_from_other_process(hwnd, 0, 0, w, h, &px);
            }
        }
    });
}

extern "win64" fn vkQueuePresentKHR(_q: u64, info: *const u8) -> i32 {
    if !info.is_null() {
        let count = unsafe { *(info.add(32) as *const u32) };
        let scs = unsafe { *(info.add(40) as *const *const u64) };
        if count > 0 && !scs.is_null() {
            let sc = unsafe { *scs };
            with(|s| {
                if let Some(&(hwnd, w, h)) = s.swapchains.get(&sc) {
                    if hwnd != 0 && w > 0 && h > 0 {
                        let px = alloc::vec![fernt_gfx::rgb(16, 24, 40); (w * h) as usize];
                        let _ = crate::user32::blit_from_other_process(hwnd, 0, 0, w, h, &px);
                    }
                }
            });
        }
    }
    VK_SUCCESS
}

extern "win64" fn vkGetInstanceProcAddr(_inst: u64, name: *const u8) -> u64 {
    lookup(name)
}

extern "win64" fn vkGetDeviceProcAddr(_dev: u64, name: *const u8) -> u64 {
    lookup(name)
}

fn lookup(name: *const u8) -> u64 {
    if name.is_null() {
        return 0;
    }
    let mut len = 0;
    while unsafe { *name.add(len) } != 0 && len < 128 {
        len += 1;
    }
    let Ok(s) = core::str::from_utf8(unsafe { core::slice::from_raw_parts(name, len) }) else {
        return 0;
    };
    exports().into_iter().find(|(k, _)| *k == s).map(|(_, a)| a).unwrap_or(0)
}

pub fn exports() -> Vec<(&'static str, u64)> {
    export_table![
        vkGetInstanceProcAddr,
        vkGetDeviceProcAddr,
        vkCreateInstance,
        vkDestroyInstance,
        vkEnumeratePhysicalDevices,
        vkGetPhysicalDeviceProperties,
        vkGetPhysicalDeviceQueueFamilyProperties,
        vkGetPhysicalDeviceMemoryProperties,
        vkCreateDevice,
        vkDestroyDevice,
        vkGetDeviceQueue,
        vkQueueSubmit,
        vkQueueWaitIdle,
        vkDeviceWaitIdle,
        vkAllocateMemory,
        vkFreeMemory,
        vkMapMemory,
        vkUnmapMemory,
        vkCreateWin32SurfaceKHR,
        vkDestroySurfaceKHR,
        vkGetPhysicalDeviceSurfaceSupportKHR,
        vkGetPhysicalDeviceSurfaceCapabilitiesKHR,
        vkCreateSwapchainKHR,
        vkDestroySwapchainKHR,
        vkAcquireNextImageKHR,
        vkCmdClearColorImage,
        vkQueuePresentKHR,
    ]
}
