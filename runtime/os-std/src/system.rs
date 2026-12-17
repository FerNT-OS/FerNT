//! System information and control: processes, mounted volumes, the
//! display, power.

use crate::error::{Error, Result};
use alloc::string::String;
use alloc::vec::Vec;
pub use os_sys::ipc::{
    field_str, pixel, DisplayInfo, MountInfo, ProcInfo, BACKEND_LINEAR, BACKEND_VIRTIO_GPU, CURSOR_SIZE,
    MAX_FLUSH_RECTS, POWER_OFF, POWER_REBOOT, PROC_RUNNING, PROC_ZOMBIE,
};

/// Every process (running and not yet collected).
pub fn processes() -> Result<Vec<ProcInfo>> {
    let mut buf = alloc::vec![ProcInfo::default(); 128];
    let n = os_sys::proc_list(&mut buf).map_err(Error::from)?;
    buf.truncate(n);
    Ok(buf)
}

/// (online logical CPU count, the CPU currently running this thread).
pub fn cpu_info() -> Result<(u32, u32)> {
    #[cfg(target_os = "none")]
    {
        os_sys::cpu_info().map_err(Error::from)
    }
    #[cfg(not(target_os = "none"))]
    {
        Err(Error::new(crate::error::ErrorKind::Unsupported, "CPU information is available on FerNT"))
    }
}

/// Priority levels for [`thread_priority`].
pub use fernt_abi::priority;

/// Sets the scheduling priority (`fernt_abi::priority`) of an owned thread
/// (0 = the caller); returns the previous one.
pub fn thread_priority(tid: u64, priority: u64) -> Result<u64> {
    #[cfg(target_os = "none")]
    {
        os_sys::thread_priority(tid, priority).map_err(Error::from)
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = (tid, priority);
        Err(Error::new(crate::error::ErrorKind::Unsupported, "Thread priorities are available on FerNT"))
    }
}

/// Pins an owned thread (0 = the caller) to a mask of online logical CPUs.
pub fn thread_affinity(tid: u64, mask: u64) -> Result<u64> {
    #[cfg(target_os = "none")]
    {
        os_sys::thread_affinity(tid, mask).map_err(Error::from)
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = (tid, mask);
        Err(Error::new(crate::error::ErrorKind::Unsupported, "Thread affinity is available on FerNT"))
    }
}

/// Every mounted volume, outermost first.
pub fn mounts() -> Result<Vec<MountInfo>> {
    let mut buf = alloc::vec![MountInfo::default(); 64];
    let n = os_sys::mount_list(&mut buf).map_err(Error::from)?;
    buf.truncate(n);
    Ok(buf)
}

pub fn devices() -> Result<Vec<os_sys::ipc::DeviceInfo>> {
    let mut buf = alloc::vec![os_sys::ipc::DeviceInfo::default(); 512];
    let n = os_sys::device_list(&mut buf).map_err(Error::from)?;
    buf.truncate(n);
    Ok(buf)
}

/// A process's name.
pub fn process_name(p: &ProcInfo) -> String {
    String::from(field_str(&p.name))
}

/// Ends process `pid` (root, or a process of the same user).
pub fn kill(pid: u64) -> Result<()> {
    os_sys::kill(pid).map_err(Error::from)
}

/// Unmounts everything and switches the machine off (root only). Returns
/// only if that is not possible.
pub fn power_off() -> Error {
    Error::from(os_sys::power(POWER_OFF))
}

/// Unmounts everything and restarts the machine (root only).
pub fn reboot() -> Error {
    Error::from(os_sys::power(POWER_REBOOT))
}

/// Geometry of the framebuffer.
pub fn display_info() -> Result<DisplayInfo> {
    os_sys::display_info().map_err(Error::from)
}

/// Becomes the display owner (root only); returns the mapped framebuffer
/// (`display_info().size` bytes, `stride` pixels per row).
pub fn display_acquire() -> Result<*mut u32> {
    os_sys::display_acquire().map_err(Error::from)
}

/// Gives the display back to the kernel.
pub fn display_release() -> Result<()> {
    os_sys::display_release().map_err(Error::from)
}

/// Presents a changed rectangle of the acquired buffer. Required when
/// `display_info().backend` is `BACKEND_VIRTIO_GPU`, a no-op otherwise.
pub fn display_flush(x: u32, y: u32, w: u32, h: u32) -> Result<()> {
    os_sys::display_flush(x, y, w, h).map_err(Error::from)
}

/// Switches the display resolution (root only); acquire again afterwards.
pub fn display_set_mode(width: u32, height: u32) -> Result<()> {
    os_sys::display_set_mode(width, height).map_err(Error::from)
}

/// Presents several changed rectangles `[x, y, w, h]` of the acquired
/// buffer at once: on VirtIO-GPU one screen flush for all of them.
pub fn display_flush_rects(rects: &[[u32; 4]]) -> Result<()> {
    os_sys::display_flush_rects(rects).map_err(Error::from)
}

/// Shows a hardware cursor (`CURSOR_SIZE` squared ARGB pixels, straight
/// alpha, hot spot `hot`) or hides it (`None`). Fails with `Unsupported`
/// where there is none (a linear framebuffer).
pub fn display_cursor(image: Option<&[u32]>, hot: (u32, u32)) -> Result<()> {
    os_sys::display_cursor(image, hot).map_err(Error::from)
}

/// Moves the hardware cursor's hot spot.
pub fn display_cursor_move(x: u32, y: u32) -> Result<()> {
    os_sys::display_cursor_move(x, y).map_err(Error::from)
}

/// Fills a rectangle of the display with one canonical 0x00RRGGBB color
/// through the native GPU render backend. Returns Unsupported while the CPU
/// path should draw instead.
pub fn display_gpu_fill(x: u32, y: u32, w: u32, h: u32, color: u32) -> Result<()> {
    os_sys::display_gpu_fill(x, y, w, h, color).map_err(Error::from)
}

/// Copies rectangle (x, y, w, h) of canonical 0x00RRGGBB pixels from the
/// back buffer (stride pixels per row) to the display through the native GPU
/// render backend. Returns Unsupported when the CPU present path should run.
pub fn display_gpu_blit(back: &[u32], stride: u32, x: u32, y: u32, w: u32, h: u32) -> Result<()> {
    if w == 0 || h == 0 || x >= stride {
        return Err(os_sys::Errno::InvalidArgument.into());
    }
    let right = x.checked_add(w).ok_or(os_sys::Errno::InvalidArgument)?;
    let bottom = y.checked_add(h).ok_or(os_sys::Errno::InvalidArgument)?;
    if right > stride {
        return Err(os_sys::Errno::InvalidArgument.into());
    }
    let needed = u64::from(stride) * u64::from(bottom);
    if (back.len() as u64) < needed {
        return Err(os_sys::Errno::InvalidArgument.into());
    }
    os_sys::display_gpu_blit(back.as_ptr(), stride, x, y, w, h).map_err(Error::from)
}
