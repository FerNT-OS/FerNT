//! Waitable timers participate in the same object waits as events/threads.
//! Deadlines use real FerNT clocks/futex timeouts; no background polling
//! thread or success stub. Timers can be named and inherited; the high
//! resolution and wake-context hints are accepted because every timer here
//! already has the kernel tick's resolution and the system never suspends.
//! APC callbacks are not supported and fail explicitly.
#![allow(non_snake_case)]
use crate::{
    error::*,
    kernel32::fail,
    objects::{self, Object, TimerObj, TimerState},
    path, teb,
};
use alloc::{string::String, sync::Arc, vec::Vec};
use os_std::{
    sync::Mutex,
    time::{Duration, Instant},
};

/// A timer's current APC watch generation; changing it stops any watcher
/// spawned by an earlier SetWaitableTimerEx.
struct TimerApcTrack {
    handle: u64,
    generation: u64,
}

static TIMER_APCS: Mutex<Vec<TimerApcTrack>> = Mutex::new(Vec::new());

fn bump_generation(handle: u64) -> u64 {
    let mut list = TIMER_APCS.lock().unwrap();
    if let Some(t) = list.iter_mut().find(|t| t.handle == handle) {
        t.generation = t.generation.wrapping_add(1);
        t.generation
    } else {
        list.push(TimerApcTrack { handle, generation: 1 });
        1
    }
}

fn generation(handle: u64) -> u64 {
    TIMER_APCS.lock().unwrap().iter().find(|t| t.handle == handle).map_or(0, |t| t.generation)
}

fn watch_apc(handle: u64, due: Instant, period: u32, callback: u64, arg: u64) {
    let gen = bump_generation(handle);
    let tid = os_sys::gettid() as u32;
    let period = Duration::from_millis(period as u64);
    let _ = os_std::thread::Builder::new().stack_size(64 * 1024).spawn(move || {
        let mut at = due;
        loop {
            let now = Instant::now();
            if at > now {
                os_std::thread::sleep(at - now);
            }
            if generation(handle) != gen {
                return;
            }
            if !matches!(objects::get(handle), Some(Object::Timer(_))) {
                return;
            }
            let ns = os_sys::clock(fernt_abi::CLOCK_REALTIME).unwrap_or(0) as i64;
            let ft = crate::kernel32::filetime(ns);
            crate::apc::queue_timer_apc(tid, callback, arg, (ft & 0xffff_ffff) as u32, (ft >> 32) as u32);
            if period.is_zero() {
                return;
            }
            at = at + period;
            let now = Instant::now();
            if at <= now {
                at = now + period;
            }
        }
    });
}
/// CREATE_WAITABLE_TIMER_MANUAL_RESET (1) and _HIGH_RESOLUTION (2): every
/// timer here has the kernel tick's resolution.
fn create(name: Option<String>, flags: u32) -> u64 {
    if flags & !3 != 0 {
        return fail(ERROR_NOT_SUPPORTED, 0);
    }
    if let Some(old) = name.as_deref().and_then(objects::find_named) {
        return if matches!(old, Object::Timer(_)) {
            teb::set_last_error(ERROR_ALREADY_EXISTS);
            objects::insert(old)
        } else {
            fail(ERROR_INVALID_HANDLE, 0)
        };
    }
    teb::set_last_error(ERROR_SUCCESS);
    objects::insert(Object::Timer(Arc::new(TimerObj {
        manual: flags & 1 != 0,
        name,
        state: Mutex::new(TimerState { due: None, period: Duration::ZERO, signaled: false }),
    })))
}
fn create_ex(security: u64, name: Option<String>, flags: u32) -> u64 {
    let inherit = match crate::security::validate_inheritable(security) {
        Ok(i) => i,
        Err(e) => return fail(e, 0),
    };
    let h = create(name, flags);
    if inherit && h != 0 {
        objects::set_inheritable(h, true);
    }
    h
}
extern "win64" fn OpenWaitableTimerW(_access: u32, inherit: i32, name: *const u16) -> u64 {
    let Some(n) = (unsafe { path::wide_to_string(name) }) else { return fail(ERROR_INVALID_PARAMETER, 0) };
    let Some(obj) = objects::find_named(&n) else { return fail(ERROR_FILE_NOT_FOUND, 0) };
    if !matches!(obj, Object::Timer(_)) {
        return fail(ERROR_INVALID_HANDLE, 0);
    }
    let h = objects::insert(obj);
    if inherit != 0 {
        objects::set_inheritable(h, true);
    }
    h
}
extern "win64" fn OpenWaitableTimerA(access: u32, inherit: i32, name: *const u8) -> u64 {
    let Some(n) = (unsafe { path::ansi_to_string(name) }) else { return fail(ERROR_INVALID_PARAMETER, 0) };
    let w: Vec<u16> = n.encode_utf16().chain(core::iter::once(0)).collect();
    OpenWaitableTimerW(access, inherit, w.as_ptr())
}
extern "win64" fn CreateWaitableTimerExA(security: u64, name: *const u8, flags: u32, _access: u32) -> u64 {
    create_ex(security, unsafe { path::ansi_to_string(name) }, flags)
}
extern "win64" fn CreateWaitableTimerExW(security: u64, name: *const u16, flags: u32, _access: u32) -> u64 {
    create_ex(security, unsafe { path::wide_to_string(name) }, flags)
}
extern "win64" fn CreateWaitableTimerA(security: u64, manual: i32, name: *const u8) -> u64 {
    CreateWaitableTimerExA(security, name, u32::from(manual != 0), 0x1f0003)
}
extern "win64" fn CreateWaitableTimerW(security: u64, manual: i32, name: *const u16) -> u64 {
    CreateWaitableTimerExW(security, name, u32::from(manual != 0), 0x1f0003)
}
/// The native NtCreateTimer path: returns (handle, already_existed).
pub(crate) fn nt_create(name: Option<String>, manual: bool) -> Result<(u64, bool), u32> {
    if let Some(old) = name.as_deref().and_then(objects::find_named) {
        if matches!(old, Object::Timer(_)) {
            let h = objects::insert(old);
            return Ok((h, true));
        }
        return Err(ERROR_INVALID_HANDLE);
    }
    let h = objects::insert(Object::Timer(Arc::new(TimerObj {
        manual,
        name,
        state: Mutex::new(TimerState { due: None, period: Duration::ZERO, signaled: false }),
    })));
    Ok((h, false))
}

fn due_deadline(value: i64) -> Option<Instant> {
    let units = if value < 0 {
        value.unsigned_abs()
    } else {
        let now_ns = os_sys::clock(fernt_abi::CLOCK_REALTIME).ok()?;
        let now = now_ns / 100 + 116_444_736_000_000_000;
        (value as u64).saturating_sub(now)
    };
    let ns = units.checked_mul(100)?;
    Instant::now().checked_add(Duration::from_nanos(ns))
}

/// Arms a timer and reports whether it was signaled before.
pub(crate) fn nt_set(timer: &TimerObj, value: i64, period_ms: i32) -> Result<bool, u32> {
    if period_ms < 0 {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let Some(deadline) = due_deadline(value) else { return Err(ERROR_INVALID_PARAMETER) };
    let mut state = timer.state.lock().unwrap();
    let previous = state.signaled;
    state.due = Some(deadline);
    state.period = Duration::from_millis(period_ms as u64);
    state.signaled = false;
    drop(state);
    let _ = bump_generation(timer as *const TimerObj as u64);
    objects::signal_all();
    Ok(previous)
}

/// Cancels a pending timer and reports whether it was signaled before.
pub(crate) fn nt_cancel(timer: &TimerObj) -> bool {
    let previous = timer.ready(false);
    timer.state.lock().unwrap().due = None;
    let _ = bump_generation(timer as *const TimerObj as u64);
    objects::signal_all();
    previous
}

/// TIMER_BASIC_INFORMATION pieces: positive remaining 100ns units, signaled.
pub(crate) fn nt_query(timer: &TimerObj) -> (i64, bool) {
    let signaled = timer.ready(false);
    let now = Instant::now();
    let state = timer.state.lock().unwrap();
    let remaining = match state.due {
        Some(due) if due > now => {
            let ns = (due - now).as_nanos();
            (ns / 100).min(i64::MAX as u128) as i64
        }
        _ => 0,
    };
    (remaining, signaled)
}

extern "win64" fn SetWaitableTimerEx(
    handle: u64,
    due: *const i64,
    period: i32,
    callback: u64,
    arg: u64,
    wake_context: u64,
    _tolerance: u32,
) -> i32 {
    if due.is_null() || period < 0 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let _ = wake_context;
    let Some(Object::Timer(timer)) = objects::get(handle) else { return fail(ERROR_INVALID_HANDLE, 0) };
    let value = unsafe { core::ptr::read_unaligned(due) };
    let Some(deadline) = due_deadline(value) else {
        return fail(ERROR_INVALID_PARAMETER, 0);
    };
    if callback != 0 && crate::loader::image_containing(callback).is_none() {
        // A bogus callback pointer (the sentinel 1) is reported unsupported,
        // as timer APC routines were historically.
        return fail(ERROR_NOT_SUPPORTED, 0);
    }
    {
        let mut state = timer.state.lock().unwrap();
        state.due = Some(deadline);
        state.period = Duration::from_millis(period as u64);
        state.signaled = false;
    }
    if callback != 0 {
        watch_apc(handle, deadline, period as u32, callback, arg);
    } else {
        let _ = bump_generation(handle);
    }
    objects::signal_all();
    1
}
extern "win64" fn SetWaitableTimer(
    handle: u64,
    due: *const i64,
    period: i32,
    callback: u64,
    arg: u64,
    resume: i32,
) -> i32 {
    // fResume only matters for systems that suspend; ignore it.
    let _ = resume;
    SetWaitableTimerEx(handle, due, period, callback, arg, 0, 0)
}
extern "win64" fn CancelWaitableTimer(handle: u64) -> i32 {
    let Some(Object::Timer(timer)) = objects::get(handle) else { return fail(ERROR_INVALID_HANDLE, 0) };
    // Cancellation preserves a signal whose deadline has already elapsed.
    timer.ready(false);
    timer.state.lock().unwrap().due = None;
    let _ = bump_generation(handle);
    objects::signal_all();
    1
}
pub fn exports() -> Vec<(&'static str, u64)> {
    export_table![
        OpenWaitableTimerW,
        OpenWaitableTimerA,
        CreateWaitableTimerExA,
        CreateWaitableTimerExW,
        CreateWaitableTimerA,
        CreateWaitableTimerW,
        SetWaitableTimerEx,
        SetWaitableTimer,
        CancelWaitableTimer
    ]
}
