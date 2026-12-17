// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Vulkan loader/ICD (`vulkan-1.dll`): a software device for programs that
//! probe or fall back to CPU Vulkan. Instance, device, memory, surfaces
//! (`VK_KHR_win32_surface`), swapchains (`VK_KHR_swapchain`), images,
//! buffers, command buffers, fences, semaphores and the pipeline object
//! handles exist; memory is host memory (no device-local GPU memory) and
//! rendering commands clear/present the software framebuffer. No GPU
//! acceleration is implemented or advertised (device type CPU).

#![allow(non_snake_case)]

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use os_std::sync::Mutex;

const VK_SUCCESS: i32 = 0;
const VK_NOT_READY: i32 = 1;
const VK_TIMEOUT: i32 = 2;
const VK_ERROR_OUT_OF_HOST_MEMORY: i32 = -1;
const VK_ERROR_INITIALIZATION_FAILED: i32 = -3;
const VK_ERROR_INCOMPATIBLE_DRIVER: i32 = -9;
const VK_ERROR_MEMORY_MAP_FAILED: i32 = -10;
const VK_ERROR_EXTENSION_NOT_PRESENT: i32 = -7;

const API_VERSION_1_3: u32 = (1 << 22) | (3 << 12);
const MAX_MEMORY: usize = 64 << 20;

struct Swapchain {
    hwnd: u64,
    w: u32,
    h: u32,
    #[allow(dead_code)]
    format: u32,
    images: Vec<u64>,
    cleared: [u8; 4],
}

#[derive(Default)]
struct VkState {
    next_handle: u64,
    instances: Vec<u64>,
    devices: Vec<u64>,
    surfaces: BTreeMap<u64, u64>, // surface -> hwnd
    swapchains: BTreeMap<u64, Swapchain>,
    images: BTreeMap<u64, (u64, u32, u32)>, // image -> (swapchain, w, h)
    private_images: BTreeMap<u64, (u32, u32)>,
    buffers: BTreeMap<u64, u64>, // buffer -> size
    memories: BTreeMap<u64, Vec<u8>>,
    command_pools: Vec<u64>,
    command_buffers: Vec<u64>,
    fences: BTreeMap<u64, bool>,
    semaphores: Vec<u64>,
    shader_modules: BTreeMap<u64, usize>,
    descriptor_layouts: Vec<u64>,
    pipeline_layouts: Vec<u64>,
    render_passes: Vec<u64>,
    framebuffers: Vec<u64>,
    pipelines: Vec<u64>,
    image_views: Vec<u64>,
    samplers: Vec<u64>,
    descriptor_pools: Vec<u64>,
    descriptor_sets: Vec<u64>,
}

impl VkState {
    fn alloc_id(&mut self) -> u64 {
        self.next_handle = self.next_handle.wrapping_add(1).max(1);
        self.next_handle
    }

    fn swapchain_size(&self, surf: u64) -> (u32, u32) {
        if let Some(&hwnd) = self.surfaces.get(&surf) {
            if let Some((w, h)) = crate::user32::client_size(hwnd) {
                if w > 0 && h > 0 {
                    return (w, h);
                }
            }
        }
        (1280, 720)
    }
}

static VK: Mutex<Option<VkState>> = Mutex::new(None);

fn with<R>(f: impl FnOnce(&mut VkState) -> R) -> R {
    let mut g = VK.lock().unwrap();
    let s = g.get_or_insert_with(VkState::default);
    f(s)
}

unsafe fn read_u32(p: *const u8, off: usize) -> u32 {
    core::ptr::read_unaligned(p.add(off) as *const u32)
}

unsafe fn read_u64(p: *const u8, off: usize) -> u64 {
    core::ptr::read_unaligned(p.add(off) as *const u64)
}

fn write_u32(out: *mut u32, index: usize, v: u32) {
    // SAFETY: the caller's array.
    unsafe { *out.add(index) = v };
}

fn write_ext_prop(out: *mut u8, index: usize, name: &str, version: u32) {
    let at = unsafe { out.add(index * 260) };
    // SAFETY: the caller's VkExtensionProperties array.
    unsafe {
        core::ptr::write_bytes(at, 0, 260);
        for (i, b) in name.bytes().take(255).enumerate() {
            *at.add(i) = b;
        }
        core::ptr::write_unaligned(at.add(256) as *mut u32, version);
    }
}

extern "win64" fn vkEnumerateInstanceVersion(out: *mut u32) -> i32 {
    if out.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    // SAFETY: the caller's out pointer.
    unsafe { *out = API_VERSION_1_3 };
    VK_SUCCESS
}

extern "win64" fn vkEnumerateInstanceExtensionProperties(_layer: *const u8, count: *mut u32, props: *mut u8) -> i32 {
    if count.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    const EXTS: [(&str, u32); 2] = [("VK_KHR_surface", 25), ("VK_KHR_win32_surface", 6)];
    if props.is_null() {
        // SAFETY: the caller's count pointer.
        unsafe { *count = EXTS.len() as u32 };
        return VK_SUCCESS;
    }
    let cap = unsafe { *count } as usize;
    let n = cap.min(EXTS.len());
    for (i, (name, ver)) in EXTS.iter().take(n).enumerate() {
        write_ext_prop(props, i, name, *ver);
    }
    // SAFETY: the caller's count pointer.
    unsafe { *count = n as u32 };
    VK_SUCCESS
}

extern "win64" fn vkEnumerateInstanceLayerProperties(count: *mut u32, props: *mut u8) -> i32 {
    if count.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    if !props.is_null() {
        // SAFETY: the caller's count pointer; no layers are written.
        unsafe { *count = 0 };
    } else {
        unsafe { *count = 0 };
    }
    VK_SUCCESS
}

extern "win64" fn vkEnumerateDeviceExtensionProperties(
    _phys: u64,
    _layer: *const u8,
    count: *mut u32,
    props: *mut u8,
) -> i32 {
    if count.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    if props.is_null() {
        // SAFETY: the caller's count pointer.
        unsafe { *count = 1 };
        return VK_SUCCESS;
    }
    let cap = unsafe { *count } as usize;
    let n = cap.min(1);
    if n == 1 {
        write_ext_prop(props, 0, "VK_KHR_swapchain", 70);
    }
    unsafe { *count = n as u32 };
    VK_SUCCESS
}

extern "win64" fn vkEnumerateDeviceLayerProperties(_phys: u64, count: *mut u32, _props: *mut u8) -> i32 {
    if count.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    unsafe { *count = 0 };
    VK_SUCCESS
}

extern "win64" fn vkCreateInstance(info: *const u8, _alloc: *const u8, out: *mut u64) -> i32 {
    if out.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    if !info.is_null() {
        // VkInstanceCreateInfo.pApplicationInfo at 24, apiVersion at 44.
        let app = unsafe { read_u64(info, 24) } as *const u8;
        if !app.is_null() {
            let v = unsafe { read_u32(app, 44) };
            let major = v >> 22;
            let minor = (v >> 12) & 0x3ff;
            if major > 1 || (major == 1 && minor > 4) {
                return VK_ERROR_INCOMPATIBLE_DRIVER;
            }
        }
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
    with(|s| {
        s.instances.retain(|&x| x != inst);
        s.surfaces.clear();
    });
}

extern "win64" fn vkEnumeratePhysicalDevices(inst: u64, count: *mut u32, devs: *mut u64) -> i32 {
    if inst == 0 || count.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let have = with(|s| s.instances.contains(&inst));
    if !have {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    if devs.is_null() {
        unsafe { *count = 1 };
        return VK_SUCCESS;
    }
    let n = unsafe { *count };
    if n == 0 {
        return VK_SUCCESS;
    }
    unsafe {
        *devs = 0x1000_0001;
        *count = 1;
    }
    VK_SUCCESS
}

fn write_properties(props: *mut u8) {
    // VkPhysicalDeviceProperties is 824 bytes on x64.
    // SAFETY: the caller's structure.
    unsafe {
        core::ptr::write_bytes(props, 0, 824);
        core::ptr::write_unaligned(props as *mut u32, API_VERSION_1_3);
        core::ptr::write_unaligned(props.add(4) as *mut u32, 1);
        core::ptr::write_unaligned(props.add(8) as *mut u32, 0x1AF4);
        core::ptr::write_unaligned(props.add(12) as *mut u32, 0x1050);
        // VK_PHYSICAL_DEVICE_TYPE_CPU
        core::ptr::write_unaligned(props.add(16) as *mut u32, 4);
        let name = b"FerNT Software Vulkan\0";
        core::ptr::copy_nonoverlapping(name.as_ptr(), props.add(20), name.len());
        // VkPhysicalDeviceLimits at offset 292: conservative 2D limits that
        // match the software framebuffer (4096x4096, 64 MiB host memory).
        let lim = props.add(292) as *mut u32;
        let set = |index: usize, v: u32| {
            core::ptr::write_unaligned(lim.add(index), v);
        };
        set(0, 4096); // maxImageDimension1D
        set(1, 4096); // maxImageDimension2D
        set(2, 4096); // maxImageDimension3D
        set(3, 4096); // maxImageDimensionCube
        set(4, 4); // maxImageArrayLayers
        set(5, 65536); // maxTexelBufferElements
        set(6, 65536); // maxUniformBufferRange
        set(7, 64 << 20); // maxStorageBufferRange
        set(8, 128); // maxPushConstantsSize
        set(9, 4096); // maxMemoryAllocationCount
        set(10, 4096); // maxSamplerAllocationCount
        core::ptr::write_unaligned(lim.add(11) as *mut u64, 1); // bufferImageGranularity
        core::ptr::write_unaligned(lim.add(13) as *mut u64, 0); // sparseAddressSpaceSize
        set(15, 4); // maxBoundDescriptorSets
        set(16, 16); // maxPerStageDescriptorSamplers
        set(17, 12); // maxPerStageDescriptorUniformBuffers
        set(18, 4); // maxPerStageDescriptorStorageBuffers
        set(19, 16); // maxPerStageDescriptorSampledImages
        set(20, 4); // maxPerStageDescriptorStorageImages
        set(21, 4); // maxPerStageDescriptorInputAttachments
        set(22, 64); // maxPerStageResources
        set(23, 64); // maxDescriptorSetSamplers
        set(24, 24); // maxDescriptorSetUniformBuffers
        set(25, 8); // maxDescriptorSetUniformBuffersDynamic
        set(26, 8); // maxDescriptorSetStorageBuffers
        set(27, 4); // maxDescriptorSetStorageBuffersDynamic
        set(28, 64); // maxDescriptorSetSampledImages
        set(29, 8); // maxDescriptorSetStorageImages
        set(30, 4); // maxDescriptorSetInputAttachments
        set(31, 16); // maxVertexInputAttributes
        set(32, 16); // maxVertexInputBindings
        set(33, 2047); // maxVertexInputAttributeOffset
        set(34, 2048); // maxVertexInputBindingStride
        set(35, 64); // maxVertexOutputComponents
    }
}

extern "win64" fn vkGetPhysicalDeviceProperties(_phys: u64, props: *mut u8) {
    if !props.is_null() {
        write_properties(props);
    }
}

extern "win64" fn vkGetPhysicalDeviceProperties2(_phys: u64, props: *mut u8) {
    if !props.is_null() {
        // VkPhysicalDeviceProperties2.properties at offset 16.
        // SAFETY: the caller's structure.
        unsafe { write_properties(props.add(16)) };
    }
}

extern "win64" fn vkGetPhysicalDeviceFeatures(_phys: u64, out: *mut u8) {
    if !out.is_null() {
        // SAFETY: VkPhysicalDeviceFeatures is 55 VkBool32s (220 bytes).
        unsafe { core::ptr::write_bytes(out, 0, 220) };
    }
}

extern "win64" fn vkGetPhysicalDeviceFeatures2(_phys: u64, out: *mut u8) {
    if !out.is_null() {
        // SAFETY: VkPhysicalDeviceFeatures2.features at offset 16.
        unsafe { core::ptr::write_bytes(out.add(16), 0, 220) };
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
            *props.add(1) = 1;
            *props.add(2) = 64;
            *props.add(3) = 1;
            *props.add(4) = 1;
            *props.add(5) = 1;
            *count = 1;
        }
    }
}

extern "win64" fn vkGetPhysicalDeviceQueueFamilyProperties2(_phys: u64, count: *mut u32, props: *mut u8) {
    if count.is_null() {
        return;
    }
    if props.is_null() {
        unsafe { *count = 1 };
        return;
    }
    if unsafe { *count } >= 1 {
        // VkQueueFamilyProperties2 { properties @0 (24 bytes), pNext @24 }.
        let p = props as *mut u32;
        unsafe {
            *p = 0x0F;
            *p.add(1) = 1;
            *p.add(2) = 64;
            *p.add(3) = 1;
            *p.add(4) = 1;
            *p.add(5) = 1;
            *count = 1;
        }
    }
}

fn write_memory_properties(props: *mut u32) {
    // SAFETY: the caller's VkPhysicalDeviceMemoryProperties.
    unsafe {
        core::ptr::write_bytes(props as *mut u8, 0, 520);
        *props = 1; // memoryTypeCount
        *props.add(1) = 0x07; // DEVICE_LOCAL | HOST_VISIBLE | HOST_COHERENT
        *props.add(2) = 0; // heapIndex
        *props.add(65) = 1; // memoryHeapCount
        *(props.add(66) as *mut u64) = 512 << 20;
        *props.add(68) = 1; // DEVICE_LOCAL
    }
}

extern "win64" fn vkGetPhysicalDeviceMemoryProperties(_phys: u64, props: *mut u32) {
    if !props.is_null() {
        write_memory_properties(props);
    }
}

extern "win64" fn vkGetPhysicalDeviceMemoryProperties2(_phys: u64, props: *mut u8) {
    if !props.is_null() {
        write_memory_properties(props as *mut u32);
    }
}

extern "win64" fn vkGetPhysicalDeviceFormatProperties(_phys: u64, format: u32, out: *mut u8) {
    if out.is_null() {
        return;
    }
    let supported = matches!(format, 28 | 37 | 43 | 44 | 50 | 97 | 98 | 9 | 10 | 23 | 24 | 27 | 1 | 2 | 3 | 4);
    let features = if supported { 0x1 | 0x10 | 0x20 | 0x80 | 0x100 | 0x4000 } else { 0 };
    // SAFETY: VkFormatProperties { linear, optimal, buffer (3 x u32) }.
    unsafe {
        core::ptr::write_unaligned(out as *mut u32, 0);
        core::ptr::write_unaligned(out.add(4) as *mut u32, features);
        core::ptr::write_unaligned(out.add(8) as *mut u32, 0);
    }
}

extern "win64" fn vkGetPhysicalDeviceFormatProperties2(_phys: u64, format: u32, out: *mut u8) {
    if !out.is_null() {
        // VkFormatProperties2.formatProperties at offset 16.
        // SAFETY: the caller's structure.
        unsafe { vkGetPhysicalDeviceFormatProperties(0, format, out.add(16)) };
    }
}

extern "win64" fn vkGetPhysicalDeviceImageFormatProperties(
    _phys: u64,
    format: u32,
    _kind: u32,
    _tiling: u32,
    _usage: u32,
    _flags: u32,
    out: *mut u8,
) -> i32 {
    if out.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let supported = matches!(format, 28 | 37 | 43 | 44 | 50 | 97 | 98 | 9 | 10 | 23 | 24 | 27 | 1 | 2 | 3 | 4);
    if !supported {
        return VK_ERROR_FORMAT_NOT_SUPPORTED;
    }
    // VkImageFormatProperties (32 bytes): maxExtent (w,h,depth),
    // maxMipLevels, maxArrayLayers, sampleCounts, maxResourceSize.
    // SAFETY: the caller's structure.
    unsafe {
        core::ptr::write_bytes(out, 0, 32);
        core::ptr::write_unaligned(out as *mut u32, 4096);
        core::ptr::write_unaligned(out.add(4) as *mut u32, 4096);
        core::ptr::write_unaligned(out.add(8) as *mut u32, 1);
        core::ptr::write_unaligned(out.add(12) as *mut u32, 1);
        core::ptr::write_unaligned(out.add(16) as *mut u32, 1);
        core::ptr::write_unaligned(out.add(20) as *mut u32, 1);
        core::ptr::write_unaligned(out.add(24) as *mut u64, 256 << 20);
    }
    VK_SUCCESS
}

const VK_ERROR_FORMAT_NOT_SUPPORTED: i32 = -11;

extern "win64" fn vkGetPhysicalDeviceSparseImageFormatProperties(
    _phys: u64,
    _format: u32,
    _kind: u32,
    _samples: u32,
    _usage: u32,
    _tiling: u32,
    count: *mut u32,
    _props: *mut u8,
) {
    if !count.is_null() {
        unsafe { *count = 0 };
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
    with(|s| {
        s.devices.retain(|&x| x != dev);
    });
}

extern "win64" fn vkGetDeviceQueue(dev: u64, _family: u32, _idx: u32, out: *mut u64) {
    if !out.is_null() {
        unsafe { *out = dev ^ 0x1 };
    }
}

extern "win64" fn vkGetDeviceQueue2(dev: u64, _info: *const u8, out: *mut u64) {
    vkGetDeviceQueue(dev, 0, 0, out);
}

extern "win64" fn vkQueueSubmit(_q: u64, _count: u32, _submits: *const u8, fence: u64) -> i32 {
    if fence != 0 {
        with(|s| {
            if let Some(v) = s.fences.get_mut(&fence) {
                *v = true;
            }
        });
    }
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
    let size = unsafe { read_u64(info, 16) }.min(MAX_MEMORY as u64) as usize;
    let id = with(|s| {
        let id = s.alloc_id();
        s.memories.insert(id, alloc::vec![0u8; size.max(16)]);
        id
    });
    unsafe { *out = id };
    VK_SUCCESS
}

extern "win64" fn vkFreeMemory(_dev: u64, mem: u64, _alloc: *const u8) {
    with(|s| {
        s.memories.remove(&mem);
    });
}

extern "win64" fn vkMapMemory(_dev: u64, mem: u64, off: u64, _size: u64, _flags: u32, out: *mut *mut u8) -> i32 {
    if out.is_null() {
        return VK_ERROR_MEMORY_MAP_FAILED;
    }
    with(|s| {
        if let Some(buf) = s.memories.get_mut(&mem) {
            let off = off as usize;
            if off >= buf.len() {
                return VK_ERROR_MEMORY_MAP_FAILED;
            }
            // SAFETY: the caller's mapped memory pointer.
            unsafe { *out = buf.as_mut_ptr().add(off) };
            VK_SUCCESS
        } else {
            VK_ERROR_MEMORY_MAP_FAILED
        }
    })
}

extern "win64" fn vkUnmapMemory(_dev: u64, _mem: u64) {}

extern "win64" fn vkCreateWin32SurfaceKHR(_inst: u64, info: *const u8, _alloc: *const u8, out: *mut u64) -> i32 {
    if info.is_null() || out.is_null() {
        return VK_ERROR_EXTENSION_NOT_PRESENT;
    }
    // VkWin32SurfaceCreateInfoKHR: hwnd is at offset 32 (hinstance at 24).
    let hwnd = unsafe { read_u64(info, 32) };
    let id = with(|s| {
        let id = s.alloc_id();
        s.surfaces.insert(id, hwnd);
        id
    });
    unsafe { *out = id };
    VK_SUCCESS
}

extern "win64" fn vkDestroySurfaceKHR(_inst: u64, surf: u64, _alloc: *const u8) {
    with(|s| {
        s.surfaces.remove(&surf);
    });
}

extern "win64" fn vkGetPhysicalDeviceSurfaceSupportKHR(_phys: u64, _family: u32, surf: u64, out: *mut u32) -> i32 {
    if !out.is_null() {
        let ok = with(|s| s.surfaces.contains_key(&surf));
        unsafe { *out = ok as u32 };
    }
    VK_SUCCESS
}

extern "win64" fn vkGetPhysicalDeviceSurfaceCapabilitiesKHR(_phys: u64, surf: u64, caps: *mut u32) -> i32 {
    if caps.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let (w, h) = with(|s| s.swapchain_size(surf));
    // VkSurfaceCapabilitiesKHR (52 bytes).
    // SAFETY: the caller's structure.
    unsafe {
        core::ptr::write_bytes(caps as *mut u8, 0, 52);
        *caps = 2; // minImageCount
        *caps.add(1) = 4; // maxImageCount
        *caps.add(2) = w; // currentExtent.width
        *caps.add(3) = h; // currentExtent.height
        *caps.add(4) = 1; // minImageExtent.width
        *caps.add(5) = 1;
        *caps.add(6) = 4096; // maxImageExtent.width
        *caps.add(7) = 4096;
        *caps.add(8) = 1; // maxImageArrayLayers
        *caps.add(9) = 1; // supportedTransforms: IDENTITY
        *caps.add(10) = 1; // currentTransform: IDENTITY
        *caps.add(11) = 3; // supportedCompositeAlpha: OPAQUE | PRE_MULTIPLIED
        *caps.add(12) = 0x1F; // supportedUsageFlags
    }
    VK_SUCCESS
}

extern "win64" fn vkGetPhysicalDeviceSurfaceFormatsKHR(
    _phys: u64,
    _surf: u64,
    count: *mut u32,
    formats: *mut u8,
) -> i32 {
    if count.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    const FORMATS: [(u32, u32); 2] = [(44, 0), (50, 0)]; // BGRA8 UNORM, BGRA8 SRGB, SRGB_NONLINEAR
    if formats.is_null() {
        unsafe { *count = FORMATS.len() as u32 };
        return VK_SUCCESS;
    }
    let cap = unsafe { *count } as usize;
    let n = cap.min(FORMATS.len());
    for (i, (f, cs)) in FORMATS.iter().take(n).enumerate() {
        // SAFETY: the caller's VkSurfaceFormatKHR array.
        unsafe {
            core::ptr::write_unaligned(formats.add(i * 8) as *mut u32, *f);
            core::ptr::write_unaligned(formats.add(i * 8 + 4) as *mut u32, *cs);
        }
    }
    unsafe { *count = n as u32 };
    VK_SUCCESS
}

extern "win64" fn vkGetPhysicalDeviceSurfacePresentModesKHR(
    _phys: u64,
    _surf: u64,
    count: *mut u32,
    modes: *mut u32,
) -> i32 {
    if count.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    const MODES: [u32; 2] = [2, 0]; // FIFO, IMMEDIATE
    if modes.is_null() {
        unsafe { *count = MODES.len() as u32 };
        return VK_SUCCESS;
    }
    let cap = unsafe { *count } as usize;
    let n = cap.min(MODES.len());
    for i in 0..n {
        write_u32(modes, i, MODES[i]);
    }
    unsafe { *count = n as u32 };
    VK_SUCCESS
}

extern "win64" fn vkCreateSwapchainKHR(_dev: u64, info: *const u8, _alloc: *const u8, out: *mut u64) -> i32 {
    if info.is_null() || out.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    // VkSwapchainCreateInfoKHR: surface @24, minImageCount @32, format @36,
    // width @44, height @48, imageUsage @56, presentMode @88.
    let surf = unsafe { read_u64(info, 24) };
    let min_images = unsafe { read_u32(info, 32) };
    let format = unsafe { read_u32(info, 36) };
    let mut w = unsafe { read_u32(info, 44) };
    let mut h = unsafe { read_u32(info, 48) };
    if w == 0 || h == 0 {
        let s = with(|s| s.swapchain_size(surf));
        if w == 0 {
            w = s.0;
        }
        if h == 0 {
            h = s.1;
        }
    }
    let w = w.clamp(1, 4096);
    let h = h.clamp(1, 4096);
    let id = with(|s| {
        let hwnd = s.surfaces.get(&surf).copied().unwrap_or(0);
        let id = s.alloc_id();
        let count = min_images.clamp(1, 4) as usize;
        let images = (0..count).map(|_| s.alloc_id()).collect::<Vec<u64>>();
        for &img in &images {
            s.images.insert(img, (id, w, h));
        }
        let format = if format == 0 { 44 } else { format };
        s.swapchains.insert(id, Swapchain { hwnd, w, h, format, images, cleared: [16, 24, 40, 255] });
        id
    });
    unsafe { *out = id };
    VK_SUCCESS
}

extern "win64" fn vkDestroySwapchainKHR(_dev: u64, sc: u64, _alloc: *const u8) {
    with(|s| {
        if let Some(old) = s.swapchains.remove(&sc) {
            for img in old.images {
                s.images.remove(&img);
            }
        }
    });
}

extern "win64" fn vkGetSwapchainImagesKHR(_dev: u64, sc: u64, count: *mut u32, out: *mut u64) -> i32 {
    if count.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    with(|s| {
        let Some(sw) = s.swapchains.get(&sc) else { return VK_ERROR_INITIALIZATION_FAILED };
        let n = sw.images.len() as u32;
        if out.is_null() {
            // SAFETY: the caller's count pointer.
            unsafe { *count = n };
            return VK_SUCCESS;
        }
        let cap = unsafe { *count } as usize;
        let take = cap.min(sw.images.len());
        for i in 0..take {
            // SAFETY: the caller's VkImage array.
            unsafe { *out.add(i) = sw.images[i] };
        }
        unsafe { *count = take as u32 };
        VK_SUCCESS
    })
}

extern "win64" fn vkAcquireNextImageKHR(
    _dev: u64,
    sc: u64,
    _timeout: u64,
    _sem: u64,
    fence: u64,
    idx: *mut u32,
) -> i32 {
    if idx.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let ok = with(|s| {
        if let Some(v) = s.fences.get_mut(&fence) {
            *v = true;
        }
        s.swapchains.contains_key(&sc)
    });
    if !ok {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    unsafe { *idx = 0 };
    VK_SUCCESS
}

fn blit_swapchain(sw: &Swapchain) {
    if sw.hwnd != 0 && sw.w > 0 && sw.h > 0 {
        let px = alloc::vec![
            fernt_gfx::rgb(sw.cleared[0], sw.cleared[1], sw.cleared[2]);
            (sw.w * sw.h) as usize
        ];
        let _ = crate::user32::blit_from_other_process(sw.hwnd, 0, 0, sw.w, sw.h, &px);
    }
}

extern "win64" fn vkCmdClearColorImage(
    _cmd: u64,
    img: u64,
    _layout: u32,
    color: *const f32,
    _n: u32,
    _ranges: *const u8,
) {
    if color.is_null() {
        return;
    }
    let c = unsafe {
        [
            ((*color).clamp(0.0, 1.0) * 255.0) as u8,
            ((*color.add(1)).clamp(0.0, 1.0) * 255.0) as u8,
            ((*color.add(2)).clamp(0.0, 1.0) * 255.0) as u8,
            ((*color.add(3)).clamp(0.0, 1.0) * 255.0) as u8,
        ]
    };
    with(|s| {
        if let Some(&(sc, _, _)) = s.images.get(&img) {
            if let Some(sw) = s.swapchains.get_mut(&sc) {
                sw.cleared = c;
                blit_swapchain(sw);
            }
        }
    });
}

extern "win64" fn vkQueuePresentKHR(_q: u64, info: *const u8) -> i32 {
    if info.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    // VkPresentInfoKHR: swapchainCount @32, pSwapchains @40, pImageIndices @48, pResults @56.
    let count = unsafe { read_u32(info, 32) };
    let scs = unsafe { read_u64(info, 40) } as *const u64;
    let results = unsafe { read_u64(info, 56) } as *mut i32;
    if count > 0 && !scs.is_null() {
        for i in 0..count as usize {
            let sc = unsafe { *scs.add(i) };
            let found = with(|s| {
                let Some(sw) = s.swapchains.get(&sc) else { return false };
                blit_swapchain(sw);
                true
            });
            if !results.is_null() {
                unsafe { *results.add(i) = if found { VK_SUCCESS } else { VK_ERROR_INITIALIZATION_FAILED } };
            }
        }
    }
    VK_SUCCESS
}

// ---- images, buffers, commands and pipeline objects ------------------------------------------

extern "win64" fn vkCreateImage(_dev: u64, info: *const u8, _alloc: *const u8, out: *mut u64) -> i32 {
    if info.is_null() || out.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    // VkImageCreateInfo: format @24, extent.width @28, height @32.
    let format = unsafe { read_u32(info, 24) };
    let w = unsafe { read_u32(info, 28) }.clamp(1, 4096);
    let h = unsafe { read_u32(info, 32) }.clamp(1, 4096);
    let _ = format;
    let id = with(|s| {
        let id = s.alloc_id();
        s.private_images.insert(id, (w, h));
        id
    });
    unsafe { *out = id };
    VK_SUCCESS
}

extern "win64" fn vkDestroyImage(_dev: u64, img: u64, _alloc: *const u8) {
    with(|s| {
        s.private_images.remove(&img);
    });
}

extern "win64" fn vkGetImageMemoryRequirements(_dev: u64, img: u64, out: *mut u8) -> i32 {
    if out.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let (w, h) = with(|s| {
        s.private_images.get(&img).copied().or_else(|| s.images.get(&img).map(|&(_, w, h)| (w, h))).unwrap_or((1, 1))
    });
    let size = (w as u64 * h as u64 * 4).min(MAX_MEMORY as u64).max(64);
    // VkMemoryRequirements { size u64, alignment u64, memoryTypeBits u32 }.
    // SAFETY: the caller's structure.
    unsafe {
        core::ptr::write_unaligned(out as *mut u64, size);
        core::ptr::write_unaligned(out.add(8) as *mut u64, 64);
        core::ptr::write_unaligned(out.add(16) as *mut u32, 1);
    }
    VK_SUCCESS
}

extern "win64" fn vkCreateImageView(_dev: u64, info: *const u8, _alloc: *const u8, out: *mut u64) -> i32 {
    if info.is_null() || out.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let id = with(|s| {
        let id = s.alloc_id();
        s.image_views.push(id);
        id
    });
    unsafe { *out = id };
    VK_SUCCESS
}

extern "win64" fn vkDestroyImageView(_dev: u64, view: u64, _alloc: *const u8) {
    with(|s| s.image_views.retain(|&x| x != view));
}

extern "win64" fn vkCreateBuffer(_dev: u64, info: *const u8, _alloc: *const u8, out: *mut u64) -> i32 {
    if info.is_null() || out.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let size = unsafe { read_u64(info, 24) }.min(MAX_MEMORY as u64).max(4);
    let id = with(|s| {
        let id = s.alloc_id();
        s.buffers.insert(id, size);
        id
    });
    unsafe { *out = id };
    VK_SUCCESS
}

extern "win64" fn vkDestroyBuffer(_dev: u64, buf: u64, _alloc: *const u8) {
    with(|s| {
        s.buffers.remove(&buf);
    });
}

extern "win64" fn vkGetBufferMemoryRequirements(_dev: u64, buf: u64, out: *mut u8) -> i32 {
    if out.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let size = with(|s| s.buffers.get(&buf).copied().unwrap_or(4));
    // SAFETY: the caller's VkMemoryRequirements.
    unsafe {
        core::ptr::write_unaligned(out as *mut u64, size);
        core::ptr::write_unaligned(out.add(8) as *mut u64, 64);
        core::ptr::write_unaligned(out.add(16) as *mut u32, 1);
    }
    VK_SUCCESS
}

extern "win64" fn vkBindBufferMemory(_dev: u64, _buf: u64, mem: u64, _off: u64) -> i32 {
    let ok = with(|s| s.memories.contains_key(&mem));
    if ok {
        VK_SUCCESS
    } else {
        VK_ERROR_OUT_OF_HOST_MEMORY
    }
}

extern "win64" fn vkBindImageMemory(_dev: u64, _img: u64, mem: u64, _off: u64) -> i32 {
    let ok = with(|s| s.memories.contains_key(&mem));
    if ok {
        VK_SUCCESS
    } else {
        VK_ERROR_OUT_OF_HOST_MEMORY
    }
}

extern "win64" fn vkCreateCommandPool(_dev: u64, _info: *const u8, _alloc: *const u8, out: *mut u64) -> i32 {
    if out.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let id = with(|s| {
        let id = s.alloc_id();
        s.command_pools.push(id);
        id
    });
    unsafe { *out = id };
    VK_SUCCESS
}

extern "win64" fn vkDestroyCommandPool(_dev: u64, pool: u64, _alloc: *const u8) {
    with(|s| s.command_pools.retain(|&x| x != pool));
}

extern "win64" fn vkAllocateCommandBuffers(_dev: u64, info: *const u8, out: *mut u64) -> i32 {
    if info.is_null() || out.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    // VkCommandBufferAllocateInfo: commandBufferCount @28.
    let count = unsafe { read_u32(info, 28) };
    with(|s| {
        for i in 0..count as usize {
            let id = s.alloc_id();
            s.command_buffers.push(id);
            // SAFETY: the caller's VkCommandBuffer array.
            unsafe { *out.add(i) = id };
        }
    });
    VK_SUCCESS
}

extern "win64" fn vkFreeCommandBuffers(_dev: u64, _pool: u64, count: u32, bufs: *const u64) {
    if bufs.is_null() {
        return;
    }
    with(|s| {
        for i in 0..count as usize {
            let id = unsafe { *bufs.add(i) };
            s.command_buffers.retain(|&x| x != id);
        }
    });
}

extern "win64" fn vkBeginCommandBuffer(_cmd: u64, _info: *const u8) -> i32 {
    VK_SUCCESS
}
extern "win64" fn vkEndCommandBuffer(_cmd: u64) -> i32 {
    VK_SUCCESS
}
extern "win64" fn vkResetCommandBuffer(_cmd: u64, _flags: u32) -> i32 {
    VK_SUCCESS
}
extern "win64" fn vkCmdPipelineBarrier(
    _cmd: u64,
    _src: u32,
    _dst: u32,
    _flags: u32,
    _mem: u32,
    _mem_barriers: *const u8,
    _buf: u32,
    _buf_barriers: *const u8,
    _img: u32,
    _img_barriers: *const u8,
) {
}
extern "win64" fn vkCmdBindPipeline(_cmd: u64, _bind: u32, _pipeline: u64) {}
extern "win64" fn vkCmdDraw(_cmd: u64, _verts: u32, _instances: u32, _first: u32, _first_instance: u32) {}
extern "win64" fn vkCmdDrawIndexed(
    _cmd: u64,
    _indices: u32,
    _instances: u32,
    _first_index: u32,
    _vertex_offset: i32,
    _first_instance: u32,
) {
}

extern "win64" fn vkCreateFence(_dev: u64, info: *const u8, _alloc: *const u8, out: *mut u64) -> i32 {
    if out.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let flags = if info.is_null() { 0 } else { unsafe { read_u32(info, 16) } };
    let signaled = flags & 1 != 0;
    let id = with(|s| {
        let id = s.alloc_id();
        s.fences.insert(id, signaled);
        id
    });
    unsafe { *out = id };
    VK_SUCCESS
}

extern "win64" fn vkDestroyFence(_dev: u64, fence: u64, _alloc: *const u8) {
    with(|s| {
        s.fences.remove(&fence);
    });
}

extern "win64" fn vkResetFences(_dev: u64, count: u32, fences: *const u64) -> i32 {
    if fences.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    with(|s| {
        for i in 0..count as usize {
            let id = unsafe { *fences.add(i) };
            if let Some(v) = s.fences.get_mut(&id) {
                *v = false;
            }
        }
    });
    VK_SUCCESS
}

extern "win64" fn vkGetFenceStatus(_dev: u64, fence: u64) -> i32 {
    with(|s| match s.fences.get(&fence) {
        Some(&true) => VK_SUCCESS,
        Some(&false) => VK_NOT_READY,
        None => VK_ERROR_INITIALIZATION_FAILED,
    })
}

extern "win64" fn vkWaitForFences(_dev: u64, count: u32, fences: *const u64, _wait_all: u32, _timeout: u64) -> i32 {
    if fences.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let mut ok = true;
    with(|s| {
        for i in 0..count as usize {
            let id = unsafe { *fences.add(i) };
            if s.fences.get(&id) != Some(&true) {
                ok = false;
            }
        }
    });
    if ok {
        VK_SUCCESS
    } else {
        VK_TIMEOUT
    }
}

extern "win64" fn vkCreateSemaphore(_dev: u64, _info: *const u8, _alloc: *const u8, out: *mut u64) -> i32 {
    if out.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let id = with(|s| {
        let id = s.alloc_id();
        s.semaphores.push(id);
        id
    });
    unsafe { *out = id };
    VK_SUCCESS
}

extern "win64" fn vkDestroySemaphore(_dev: u64, sem: u64, _alloc: *const u8) {
    with(|s| s.semaphores.retain(|&x| x != sem));
}

extern "win64" fn vkCreateShaderModule(_dev: u64, info: *const u8, _alloc: *const u8, out: *mut u64) -> i32 {
    if info.is_null() || out.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    // VkShaderModuleCreateInfo: codeSize @24.
    let size = unsafe { read_u64(info, 24) } as usize;
    let id = with(|s| {
        let id = s.alloc_id();
        s.shader_modules.insert(id, size);
        id
    });
    unsafe { *out = id };
    VK_SUCCESS
}

extern "win64" fn vkDestroyShaderModule(_dev: u64, module: u64, _alloc: *const u8) {
    with(|s| {
        s.shader_modules.remove(&module);
    });
}

extern "win64" fn vkCreateDescriptorSetLayout(_dev: u64, _info: *const u8, _alloc: *const u8, out: *mut u64) -> i32 {
    if out.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let id = with(|s| {
        let id = s.alloc_id();
        s.descriptor_layouts.push(id);
        id
    });
    unsafe { *out = id };
    VK_SUCCESS
}

extern "win64" fn vkDestroyDescriptorSetLayout(_dev: u64, layout: u64, _alloc: *const u8) {
    with(|s| s.descriptor_layouts.retain(|&x| x != layout));
}

extern "win64" fn vkCreatePipelineLayout(_dev: u64, _info: *const u8, _alloc: *const u8, out: *mut u64) -> i32 {
    if out.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let id = with(|s| {
        let id = s.alloc_id();
        s.pipeline_layouts.push(id);
        id
    });
    unsafe { *out = id };
    VK_SUCCESS
}

extern "win64" fn vkDestroyPipelineLayout(_dev: u64, layout: u64, _alloc: *const u8) {
    with(|s| s.pipeline_layouts.retain(|&x| x != layout));
}

extern "win64" fn vkCreateRenderPass(_dev: u64, _info: *const u8, _alloc: *const u8, out: *mut u64) -> i32 {
    if out.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let id = with(|s| {
        let id = s.alloc_id();
        s.render_passes.push(id);
        id
    });
    unsafe { *out = id };
    VK_SUCCESS
}

extern "win64" fn vkDestroyRenderPass(_dev: u64, pass: u64, _alloc: *const u8) {
    with(|s| s.render_passes.retain(|&x| x != pass));
}

extern "win64" fn vkCreateFramebuffer(_dev: u64, _info: *const u8, _alloc: *const u8, out: *mut u64) -> i32 {
    if out.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let id = with(|s| {
        let id = s.alloc_id();
        s.framebuffers.push(id);
        id
    });
    unsafe { *out = id };
    VK_SUCCESS
}

extern "win64" fn vkDestroyFramebuffer(_dev: u64, fb: u64, _alloc: *const u8) {
    with(|s| s.framebuffers.retain(|&x| x != fb));
}

extern "win64" fn vkCreateGraphicsPipelines(
    _dev: u64,
    _cache: u64,
    count: u32,
    _infos: *const u8,
    _alloc: *const u8,
    out: *mut u64,
) -> i32 {
    if count > 0 && out.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    with(|s| {
        for i in 0..count as usize {
            let id = s.alloc_id();
            s.pipelines.push(id);
            // SAFETY: the caller's VkPipeline array.
            unsafe { *out.add(i) = id };
        }
    });
    VK_SUCCESS
}

extern "win64" fn vkDestroyPipeline(_dev: u64, pipeline: u64, _alloc: *const u8) {
    with(|s| s.pipelines.retain(|&x| x != pipeline));
}

extern "win64" fn vkCreateSampler(_dev: u64, _info: *const u8, _alloc: *const u8, out: *mut u64) -> i32 {
    if out.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let id = with(|s| {
        let id = s.alloc_id();
        s.samplers.push(id);
        id
    });
    unsafe { *out = id };
    VK_SUCCESS
}

extern "win64" fn vkDestroySampler(_dev: u64, sampler: u64, _alloc: *const u8) {
    with(|s| s.samplers.retain(|&x| x != sampler));
}

extern "win64" fn vkCreateDescriptorPool(_dev: u64, _info: *const u8, _alloc: *const u8, out: *mut u64) -> i32 {
    if out.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let id = with(|s| {
        let id = s.alloc_id();
        s.descriptor_pools.push(id);
        id
    });
    unsafe { *out = id };
    VK_SUCCESS
}

extern "win64" fn vkDestroyDescriptorPool(_dev: u64, pool: u64, _alloc: *const u8) {
    with(|s| s.descriptor_pools.retain(|&x| x != pool));
}

extern "win64" fn vkResetDescriptorPool(_dev: u64, pool: u64, _flags: u32) -> i32 {
    let ok = with(|s| s.descriptor_pools.contains(&pool));
    if ok {
        VK_SUCCESS
    } else {
        VK_ERROR_INITIALIZATION_FAILED
    }
}

extern "win64" fn vkAllocateDescriptorSets(_dev: u64, info: *const u8, out: *mut u64) -> i32 {
    if info.is_null() || out.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    // VkDescriptorSetAllocateInfo: descriptorSetCount @24.
    let count = unsafe { read_u32(info, 24) };
    with(|s| {
        for i in 0..count as usize {
            let id = s.alloc_id();
            s.descriptor_sets.push(id);
            // SAFETY: the caller's VkDescriptorSet array.
            unsafe { *out.add(i) = id };
        }
    });
    VK_SUCCESS
}

extern "win64" fn vkFreeDescriptorSets(_dev: u64, _pool: u64, count: u32, sets: *const u64) -> i32 {
    if !sets.is_null() {
        with(|s| {
            for i in 0..count as usize {
                let id = unsafe { *sets.add(i) };
                s.descriptor_sets.retain(|&x| x != id);
            }
        });
    }
    VK_SUCCESS
}

extern "win64" fn vkUpdateDescriptorSets(
    _dev: u64,
    _write_count: u32,
    _writes: *const u8,
    _copy_count: u32,
    _copies: *const u8,
) {
}

extern "win64" fn vkCreateComputePipelines(
    _dev: u64,
    _cache: u64,
    count: u32,
    _infos: *const u8,
    _alloc: *const u8,
    out: u64,
) -> i32 {
    let out = out as *mut u64;
    with(|s| {
        for i in 0..count as usize {
            let id = s.alloc_id();
            s.pipelines.push(id);
            if !out.is_null() {
                // SAFETY: the caller's VkPipeline array.
                unsafe { *out.add(i) = id };
            }
        }
    });
    VK_SUCCESS
}

extern "win64" fn vkCmdBindVertexBuffers(_c: u64, _first: u32, _count: u32, _bufs: u64, _offs: u64) {}
extern "win64" fn vkCmdBindIndexBuffer(_c: u64, _buf: u64, _off: u64, _kind: u32) {}
extern "win64" fn vkCmdCopyBuffer(_c: u64, _src: u64, _dst: u64, _n: u32, _regions: u64) {}
extern "win64" fn vkCmdCopyBufferToImage(_c: u64, _src: u64, _dst: u64, _layout: u32, _n: u32, _regions: u64) {}
extern "win64" fn vkCmdCopyImageToBuffer(_c: u64, _src: u64, _dst: u64, _layout: u32, _n: u32, _regions: u64) {}
extern "win64" fn vkCmdBlitImage(
    _c: u64,
    _src: u64,
    _src_layout: u32,
    _dst: u64,
    _dst_layout: u32,
    _n: u32,
    _regions: u64,
    _filter: u32,
) {
}
extern "win64" fn vkCmdBindDescriptorSets(
    _c: u64,
    _bp: u32,
    _layout: u64,
    _first: u32,
    _count: u32,
    _sets: u64,
    _dyn: u32,
    _offs: u64,
) {
}
extern "win64" fn vkCmdPushConstants(_c: u64, _layout: u64, _stages: u32, _off: u32, _size: u32, _values: u64) {}
extern "win64" fn vkCmdSetViewport(_c: u64, _first: u32, _count: u32, _viewports: u64) {}
extern "win64" fn vkCmdSetScissor(_c: u64, _first: u32, _count: u32, _scissors: u64) {}
extern "win64" fn vkCmdSetBlendConstants(_c: u64, _constants: u64) {}
extern "win64" fn vkCmdBeginRenderPass(_c: u64, _info: u64, _contents: u32) {}
extern "win64" fn vkCmdEndRenderPass(_c: u64) {}
extern "win64" fn vkCmdNextSubpass(_c: u64, _contents: u32) {}
extern "win64" fn vkCmdExecuteCommands(_c: u64, _count: u32, _cmds: u64) {}

extern "win64" fn vkGetInstanceProcAddr(inst: u64, name: *const u8) -> u64 {
    let _ = inst;
    lookup(name)
}

extern "win64" fn vkGetDeviceProcAddr(dev: u64, name: *const u8) -> u64 {
    let _ = dev;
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
        vkEnumerateInstanceVersion,
        vkEnumerateInstanceExtensionProperties,
        vkEnumerateInstanceLayerProperties,
        vkEnumerateDeviceExtensionProperties,
        vkEnumerateDeviceLayerProperties,
        vkCreateInstance,
        vkDestroyInstance,
        vkEnumeratePhysicalDevices,
        vkGetPhysicalDeviceProperties,
        vkGetPhysicalDeviceProperties2,
        vkGetPhysicalDeviceFeatures,
        vkGetPhysicalDeviceFeatures2,
        vkGetPhysicalDeviceQueueFamilyProperties,
        vkGetPhysicalDeviceQueueFamilyProperties2,
        vkGetPhysicalDeviceMemoryProperties,
        vkGetPhysicalDeviceMemoryProperties2,
        vkGetPhysicalDeviceFormatProperties,
        vkGetPhysicalDeviceFormatProperties2,
        vkGetPhysicalDeviceImageFormatProperties,
        vkGetPhysicalDeviceSparseImageFormatProperties,
        vkCreateDevice,
        vkDestroyDevice,
        vkGetDeviceQueue,
        vkGetDeviceQueue2,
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
        vkGetPhysicalDeviceSurfaceFormatsKHR,
        vkGetPhysicalDeviceSurfacePresentModesKHR,
        vkCreateSwapchainKHR,
        vkDestroySwapchainKHR,
        vkGetSwapchainImagesKHR,
        vkAcquireNextImageKHR,
        vkCmdClearColorImage,
        vkQueuePresentKHR,
        vkCreateImage,
        vkDestroyImage,
        vkGetImageMemoryRequirements,
        vkCreateImageView,
        vkDestroyImageView,
        vkCreateBuffer,
        vkDestroyBuffer,
        vkGetBufferMemoryRequirements,
        vkBindBufferMemory,
        vkBindImageMemory,
        vkCreateCommandPool,
        vkDestroyCommandPool,
        vkAllocateCommandBuffers,
        vkFreeCommandBuffers,
        vkBeginCommandBuffer,
        vkEndCommandBuffer,
        vkResetCommandBuffer,
        vkCmdPipelineBarrier,
        vkCmdBindPipeline,
        vkCmdDraw,
        vkCmdDrawIndexed,
        vkCreateFence,
        vkDestroyFence,
        vkResetFences,
        vkGetFenceStatus,
        vkWaitForFences,
        vkCreateSemaphore,
        vkDestroySemaphore,
        vkCreateShaderModule,
        vkDestroyShaderModule,
        vkCreateDescriptorSetLayout,
        vkDestroyDescriptorSetLayout,
        vkCreatePipelineLayout,
        vkDestroyPipelineLayout,
        vkCreateRenderPass,
        vkDestroyRenderPass,
        vkCreateFramebuffer,
        vkDestroyFramebuffer,
        vkCreateGraphicsPipelines,
        vkDestroyPipeline,
        vkCreateSampler,
        vkDestroySampler,
        vkCreateDescriptorPool,
        vkDestroyDescriptorPool,
        vkResetDescriptorPool,
        vkAllocateDescriptorSets,
        vkFreeDescriptorSets,
        vkUpdateDescriptorSets,
        vkCreateComputePipelines,
        vkCmdBindVertexBuffers,
        vkCmdBindIndexBuffer,
        vkCmdCopyBuffer,
        vkCmdCopyBufferToImage,
        vkCmdCopyImageToBuffer,
        vkCmdBlitImage,
        vkCmdBindDescriptorSets,
        vkCmdPushConstants,
        vkCmdSetViewport,
        vkCmdSetScissor,
        vkCmdSetBlendConstants,
        vkCmdBeginRenderPass,
        vkCmdEndRenderPass,
        vkCmdNextSubpass,
        vkCmdExecuteCommands,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w32(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn w64(buf: &mut [u8], off: usize, v: u64) {
        buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }

    #[test]
    fn software_vulkan_path() {
        let mut inst = 0u64;
        assert_eq!(vkCreateInstance(core::ptr::null(), core::ptr::null(), &mut inst), VK_SUCCESS);
        assert_ne!(inst, 0);
        let mut count = 0u32;
        assert_eq!(vkEnumeratePhysicalDevices(inst, &mut count, core::ptr::null_mut()), VK_SUCCESS);
        assert_eq!(count, 1);
        let mut phys = [0u64; 1];
        assert_eq!(vkEnumeratePhysicalDevices(inst, &mut count, phys.as_mut_ptr()), VK_SUCCESS);
        assert_eq!(phys[0], 0x1000_0001);

        let mut props = [0u8; 824];
        vkGetPhysicalDeviceProperties(phys[0], props.as_mut_ptr());
        assert_eq!(u32::from_le_bytes(props[0..4].try_into().unwrap()), API_VERSION_1_3);
        assert_eq!(u32::from_le_bytes(props[296..300].try_into().unwrap()), 4096);

        let mut dev = 0u64;
        assert_eq!(vkCreateDevice(phys[0], core::ptr::null(), core::ptr::null(), &mut dev), VK_SUCCESS);
        let mut surf = 0u64;
        let mut sinfo = [0u8; 40];
        w32(&mut sinfo, 0, 1000009000); // VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR
        w64(&mut sinfo, 32, 0x1234); // hwnd
        assert_eq!(vkCreateWin32SurfaceKHR(inst, sinfo.as_ptr(), core::ptr::null(), &mut surf), VK_SUCCESS);

        let mut cinfo = [0u8; 104];
        w64(&mut cinfo, 24, surf);
        w32(&mut cinfo, 32, 2);
        w32(&mut cinfo, 36, 44);
        w32(&mut cinfo, 44, 320);
        w32(&mut cinfo, 48, 200);
        let mut sc = 0u64;
        assert_eq!(vkCreateSwapchainKHR(dev, cinfo.as_ptr(), core::ptr::null(), &mut sc), VK_SUCCESS);
        let mut n = 0u32;
        assert_eq!(vkGetSwapchainImagesKHR(dev, sc, &mut n, core::ptr::null_mut()), VK_SUCCESS);
        assert_eq!(n, 2);
        let mut imgs = [0u64; 2];
        assert_eq!(vkGetSwapchainImagesKHR(dev, sc, &mut n, imgs.as_mut_ptr()), VK_SUCCESS);
        assert_eq!(n, 2);
        assert_ne!(imgs[0], 0);
        assert_ne!(imgs[0], imgs[1]);

        let mut m = 0u64;
        let mut minfo = [0u8; 32];
        w64(&mut minfo, 16, 64);
        assert_eq!(vkAllocateMemory(dev, minfo.as_ptr(), core::ptr::null(), &mut m), VK_SUCCESS);
        let mut p: *mut u8 = core::ptr::null_mut();
        assert_eq!(vkMapMemory(dev, m, 0, 64, 0, &mut p), VK_SUCCESS);
        assert!(!p.is_null());
        // SAFETY: mapped 64 bytes.
        unsafe { *p = 0x5A };
        assert_eq!(vkMapMemory(dev, m, 65, 64, 0, &mut p), VK_ERROR_MEMORY_MAP_FAILED);

        let mut fence = 0u64;
        assert_eq!(vkCreateFence(dev, core::ptr::null(), core::ptr::null(), &mut fence), VK_SUCCESS);
        assert_eq!(vkGetFenceStatus(dev, fence), VK_NOT_READY);
        assert_eq!(vkQueueSubmit(0, 0, core::ptr::null(), fence), VK_SUCCESS);
        assert_eq!(vkGetFenceStatus(dev, fence), VK_SUCCESS);

        let mut qcount = 0u32;
        vkGetPhysicalDeviceQueueFamilyProperties2(phys[0], &mut qcount, core::ptr::null_mut());
        assert_eq!(qcount, 1);
        let mut q = [0u8; 32];
        let mut n1 = 1u32;
        vkGetPhysicalDeviceQueueFamilyProperties2(phys[0], &mut n1, q.as_mut_ptr());
        assert_eq!(n1, 1);
        assert_eq!(u32::from_le_bytes(q[0..4].try_into().unwrap()), 0x0F);
        assert_eq!(u32::from_le_bytes(q[20..24].try_into().unwrap()), 1);

        // Clear colour reaches the swap chain's software buffer.
        let color = [1.0f32, 0.0, 0.0, 1.0];
        vkCmdClearColorImage(0, imgs[0], 0, color.as_ptr(), 0, core::ptr::null());
        let cleared = with(|s| s.swapchains.get(&sc).map(|sw| sw.cleared));
        assert_eq!(cleared, Some([255, 0, 0, 255]));
    }
}
