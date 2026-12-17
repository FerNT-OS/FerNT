// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Native Windows synchronization objects and waits.
//!
//! Winrun used to emulate events, mutants, semaphores and waitable timers
//! with futexes and one process-wide polling loop: every state change woke
//! every waiter and every wait re-checked all objects under a user-space
//! lock. These objects now live in the kernel with their own wait queues,
//! Windows wait semantics (wait-any, wait-all, auto-reset consumption,
//! recursion, abandonment and timer deadlines) and first-class handles that
//! travel between processes through channel messages.
//!
//! Locking: [`WIN_LOCK`] serialises state transitions so a wait-all check
//! and its consumption are atomic across objects and CPUs; each object's
//! state lock is nested inside it. Wakers release both before waking the
//! object's wait queue. Waiters block through [`crate::waitq::block_on`],
//! which registers on the object queues and re-checks the condition under
//! [`WIN_LOCK`], so no wake can be lost.

use crate::object::Object;
use crate::sync::IrqSpinLock;
use crate::waitq::{self, WaitQueue};
use crate::{interrupts, process, sched};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use fernt_abi::win::*;
use fernt_abi::Errno;

#[derive(Clone, Copy)]
enum State {
    Event {
        signaled: bool,
        manual: bool,
    },
    Mutant {
        owner: u64,
        count: u32,
        abandoned: bool,
    },
    Semaphore {
        count: u32,
        max: u32,
    },
    Timer {
        /// Absolute monotonic deadline in nanoseconds.
        due_ns: u64,
        period_ns: u64,
        armed: bool,
        signaled: bool,
        manual: bool,
    },
}

pub struct WinSyncObject {
    state: IrqSpinLock<State>,
    queue: WaitQueue,
}

impl WinSyncObject {
    pub fn queue(&self) -> &WaitQueue {
        &self.queue
    }

    /// Whether the object is currently signaled without consuming it (the
    /// FerNT `wait_handles` view of a native object). Timers are refreshed.
    pub fn poll_ready(&self) -> bool {
        let _g = WIN_LOCK.lock();
        let mut s = self.state.lock();
        refresh(&mut s, interrupts::monotonic_ns());
        match &*s {
            State::Event { signaled, .. } => *signaled,
            State::Mutant { owner, .. } => *owner == 0 || *owner == sched::current_tid(),
            State::Semaphore { count, .. } => *count > 0,
            State::Timer { signaled, .. } => *signaled,
        }
    }
}

/// Serialises multi-object wait checks and all state mutations.
static WIN_LOCK: IrqSpinLock<()> = IrqSpinLock::new(());
/// Live mutants, so an exiting thread can abandon the ones it owns.
static MUTANTS: IrqSpinLock<Vec<Weak<WinSyncObject>>> = IrqSpinLock::new(Vec::new());

fn refresh(s: &mut State, now_ns: u64) {
    if let State::Timer { due_ns, period_ns, armed, signaled, .. } = s {
        if *armed && !*signaled && now_ns >= *due_ns {
            *signaled = true;
            if let Some(period) = core::num::NonZeroU64::new(*period_ns) {
                let steps = (now_ns - *due_ns) / period.get() + 1;
                *due_ns = due_ns.saturating_add(period_ns.saturating_mul(steps));
            } else {
                *armed = false;
            }
        }
    }
}

fn new_object(kind: u64, flags: u64, initial: u64, max: u64) -> Result<Arc<WinSyncObject>, Errno> {
    let state = match kind {
        KIND_EVENT => State::Event { signaled: initial != 0, manual: flags & FLAG_MANUAL != 0 },
        KIND_MUTANT => {
            let owned = flags & FLAG_OWNED != 0;
            State::Mutant {
                owner: if owned { sched::current_tid() } else { 0 },
                count: u32::from(owned),
                abandoned: false,
            }
        }
        KIND_SEMAPHORE => {
            if max == 0 || max > i32::MAX as u64 || initial > max {
                return Err(Errno::InvalidArgument);
            }
            State::Semaphore { count: initial as u32, max: max as u32 }
        }
        KIND_TIMER => {
            State::Timer { due_ns: 0, period_ns: 0, armed: false, signaled: false, manual: flags & FLAG_MANUAL != 0 }
        }
        _ => return Err(Errno::InvalidArgument),
    };
    let obj = Arc::new(WinSyncObject { state: IrqSpinLock::new(state), queue: WaitQueue::new() });
    if kind == KIND_MUTANT {
        MUTANTS.lock().push(Arc::downgrade(&obj));
    }
    Ok(obj)
}

pub fn create(kind: u64, flags: u64, initial: u64, max: u64) -> Result<u64, Errno> {
    let obj = new_object(kind, flags, initial, max)?;
    process::add_object(Object::WinSync(obj))
}

/// Applies one `WIN_OBJECT_SET` operation to `obj`. Returns the operation's
/// previous value; wakes the object's queue without holding the state locks.
fn set_on(obj: &Arc<WinSyncObject>, op: u64, value: u64, extra: u64) -> Result<u64, Errno> {
    let tid = sched::current_tid();
    let (result, wake) = {
        let _g = WIN_LOCK.lock();
        let mut s = obj.state.lock();
        let now = interrupts::monotonic_ns();
        refresh(&mut s, now);
        match (op, &mut *s) {
            (OP_EVENT_SET, State::Event { signaled, .. }) => {
                let prev = *signaled;
                *signaled = true;
                (Ok(prev as u64), !prev)
            }
            (OP_EVENT_RESET, State::Event { signaled, .. }) => {
                let prev = *signaled;
                *signaled = false;
                (Ok(prev as u64), false)
            }
            (OP_MUTANT_RELEASE, State::Mutant { owner, count, abandoned }) => {
                if *owner != tid {
                    (Err(Errno::PermissionDenied), false)
                } else {
                    let prev = *count;
                    if *count > 1 {
                        *count -= 1;
                        (Ok(prev as u64), false)
                    } else {
                        *owner = 0;
                        *count = 0;
                        *abandoned = false;
                        (Ok(prev as u64), true)
                    }
                }
            }
            (OP_SEMAPHORE_RELEASE, State::Semaphore { count, max }) => {
                if value == 0 || value > u32::MAX as u64 || *count as u64 + value > *max as u64 {
                    (Err(Errno::InvalidArgument), false)
                } else {
                    let prev = *count;
                    *count += value as u32;
                    (Ok(prev as u64), true)
                }
            }
            (OP_TIMER_SET, State::Timer { due_ns, period_ns, armed, signaled, .. }) => {
                if extra > i32::MAX as u64 {
                    (Err(Errno::InvalidArgument), false)
                } else {
                    let prev = *signaled;
                    *due_ns = now.saturating_add(value);
                    *period_ns = extra.saturating_mul(1_000_000);
                    *armed = true;
                    *signaled = false;
                    (Ok(prev as u64), true)
                }
            }
            (OP_TIMER_CANCEL, State::Timer { armed, signaled, .. }) => {
                let prev = *signaled;
                *armed = false;
                (Ok(prev as u64), true)
            }
            _ => (Err(Errno::InvalidArgument), false),
        }
    };
    if wake {
        obj.queue.wake_all();
    }
    result
}

/// Applies one `WIN_OBJECT_SET` operation to the object behind `handle`.
pub fn set(handle: u64, op: u64, value: u64, extra: u64) -> Result<u64, Errno> {
    let Object::WinSync(obj) = process::get_object(handle)? else { return Err(Errno::BadHandle) };
    set_on(&obj, op, value, extra)
}

fn query_on(obj: &Arc<WinSyncObject>) -> u64 {
    let _g = WIN_LOCK.lock();
    let mut s = obj.state.lock();
    let now = interrupts::monotonic_ns();
    refresh(&mut s, now);
    match &*s {
        State::Event { signaled, .. } => *signaled as u64,
        State::Mutant { owner, count, .. } => *owner | ((*count as u64) << 32),
        State::Semaphore { count, .. } => *count as u64,
        State::Timer { due_ns, armed, signaled, .. } => {
            let remaining = if *armed && *due_ns > now { *due_ns - now } else { 0 };
            (if *signaled { QUERY_TIMER_SIGNALED } else { 0 }) | remaining.min(QUERY_TIMER_REMAINING_MASK)
        }
    }
}

/// Reads an object's state without consuming it.
pub fn query(handle: u64) -> Result<u64, Errno> {
    let Object::WinSync(obj) = process::get_object(handle)? else { return Err(Errno::BadHandle) };
    Ok(query_on(&obj))
}

/// Checks whether object `o` is ready and optionally consumes it. The
/// caller holds [`WIN_LOCK`].
fn check(o: &WinSyncObject, consume: bool, tid: u64, now: u64) -> (bool, bool) {
    let mut s = o.state.lock();
    refresh(&mut s, now);
    match &mut *s {
        State::Event { signaled, manual } => {
            let ready = *signaled;
            if ready && consume && !*manual {
                *signaled = false;
            }
            (ready, false)
        }
        State::Mutant { owner, count, abandoned } => {
            if *owner == 0 {
                if consume {
                    *owner = tid;
                    *count = 1;
                    let was_abandoned = *abandoned;
                    *abandoned = false;
                    (true, was_abandoned)
                } else {
                    (true, false)
                }
            } else if *owner == tid {
                if consume {
                    *count = count.saturating_add(1);
                }
                (true, false)
            } else {
                (false, false)
            }
        }
        State::Semaphore { count, .. } => {
            let ready = *count > 0;
            if ready && consume {
                *count -= 1;
            }
            (ready, false)
        }
        State::Timer { signaled, manual, .. } => {
            let ready = *signaled;
            if ready && consume && !*manual {
                *signaled = false;
            }
            (ready, false)
        }
    }
}

/// Tries the wait once. Returns the packed result on success.
fn try_wait(objs: &[Arc<WinSyncObject>], all: bool, consume: bool) -> Option<u64> {
    let _g = WIN_LOCK.lock();
    let tid = sched::current_tid();
    let now = interrupts::monotonic_ns();
    if all {
        let mut abandoned = false;
        if !consume {
            for o in objs {
                let (ready, aband) = check(o, false, tid, now);
                if !ready {
                    return None;
                }
                abandoned |= aband;
            }
            return Some(if abandoned { WAIT_ABANDONED } else { 0 });
        }
        // Save the states so a failed consume (for example two handles to
        // the same one-count semaphore) leaves every object untouched.
        let saved: Vec<State> = objs.iter().map(|o| *o.state.lock()).collect();
        for o in objs {
            let (ready, aband) = check(o, true, tid, now);
            if !ready {
                for (o, st) in objs.iter().zip(saved) {
                    *o.state.lock() = st;
                }
                return None;
            }
            abandoned |= aband;
        }
        Some(if abandoned { WAIT_ABANDONED } else { 0 })
    } else {
        for (i, o) in objs.iter().enumerate() {
            let (ready, abandoned) = check(o, consume, tid, now);
            if ready {
                return Some(i as u64 | if abandoned { WAIT_ABANDONED } else { 0 });
            }
        }
        None
    }
}

/// Waits on native synchronization objects. `all` selects wait-all,
/// `consume` false peeks. `timeout_ns`: 0 polls, `u64::MAX` waits forever.
pub fn wait_objects(handles: &[u64], flags: u64, timeout_ns: u64) -> Result<u64, Errno> {
    if handles.is_empty() || handles.len() > fernt_abi::ipc::MAX_WAIT_ITEMS {
        return Err(Errno::InvalidArgument);
    }
    let all = flags & WAIT_ALL != 0;
    let consume = flags & WAIT_NO_CONSUME == 0;
    let mut objs = Vec::with_capacity(handles.len());
    for &h in handles {
        let Object::WinSync(obj) = process::get_object(h)? else { return Err(Errno::BadHandle) };
        objs.push(obj);
    }
    if let Some(result) = try_wait(&objs, all, consume) {
        return Ok(result);
    }
    if timeout_ns == 0 {
        return Err(Errno::TimedOut);
    }
    let deadline = waitq::deadline_after_ns(timeout_ns);
    let queues: Vec<&WaitQueue> = objs.iter().map(|o| o.queue()).collect();
    loop {
        let wait_deadline = match timer_deadline(&objs) {
            Some(t) => Some(deadline.map_or(t, |d| d.min(t))),
            None => deadline,
        };
        match waitq::block_on(&queues, wait_deadline, || try_wait(&objs, all, consume)) {
            Ok(result) => return Ok(result),
            Err(Errno::TimedOut) => {
                if let Some(result) = try_wait(&objs, all, consume) {
                    return Ok(result);
                }
                if deadline.is_some_and(|d| interrupts::ticks() >= d) {
                    return Err(Errno::TimedOut);
                }
                // A timer deadline woke us before the caller's timeout;
                // loop and refresh it, or wait for its next period.
            }
            Err(e) => return Err(e),
        }
    }
}

/// The earliest pending timer deadline in tick units, if any object is an
/// armed, unsignaled timer due in the future.
fn timer_deadline(objs: &[Arc<WinSyncObject>]) -> Option<u64> {
    let _g = WIN_LOCK.lock();
    let now = interrupts::monotonic_ns();
    let mut soonest: Option<u64> = None;
    for o in objs {
        let mut s = o.state.lock();
        refresh(&mut s, now);
        if let State::Timer { due_ns, armed, signaled, .. } = &*s {
            if *armed && !*signaled && *due_ns > now {
                let remaining = *due_ns - now;
                soonest = Some(soonest.map_or(remaining, |r| r.min(remaining)));
            }
        }
    }
    soonest.and_then(waitq::deadline_after_ns)
}

/// An owning thread ended: every mutant it still holds becomes abandoned,
/// ready for the next waiter to take ownership (which reports `abandoned`).
pub fn thread_exited(tid: u64) {
    let mut wake = Vec::new();
    {
        let _g = WIN_LOCK.lock();
        let mut list = MUTANTS.lock();
        list.retain(|w| w.strong_count() != 0);
        for w in list.iter() {
            let Some(o) = w.upgrade() else { continue };
            let mut s = o.state.lock();
            if let State::Mutant { owner, count, abandoned } = &mut *s {
                if *owner == tid && *count > 0 {
                    *owner = 0;
                    *count = 0;
                    *abandoned = true;
                    drop(s);
                    wake.push(o);
                }
            }
        }
    }
    for o in wake {
        o.queue.wake_all();
    }
}

/// Syscall back end: copies the handle array from user memory and waits.
pub fn sys_wait(handles_ptr: u64, count: u64, flags: u64, timeout_ns: u64) -> Result<u64, Errno> {
    if count == 0 || count > fernt_abi::ipc::MAX_WAIT_ITEMS as u64 {
        return Err(Errno::InvalidArgument);
    }
    let mut handles = alloc::vec![0u64; count as usize];
    // SAFETY: u64 is plain data; the kernel validates the user range.
    let bytes = unsafe { core::slice::from_raw_parts_mut(handles.as_mut_ptr() as *mut u8, handles.len() * 8) };
    crate::fixup::copy_from_user(bytes, handles_ptr)?;
    wait_objects(&handles, flags, timeout_ns)
}

/// In-kernel self-test of the native objects' state transitions (the
/// dispatcher and user-handle side are covered by the QEMU Windows suite).
pub fn selftest() -> Result<(), alloc::string::String> {
    fn wait1(o: &Arc<WinSyncObject>, consume: bool) -> Option<u64> {
        try_wait(core::slice::from_ref(o), false, consume)
    }
    let ev = new_object(KIND_EVENT, 0, 0, 0).map_err(|e| alloc::format!("{e:?}"))?;
    if wait1(&ev, true).is_some() {
        return Err(alloc::string::String::from("unsignaled event ready"));
    }
    set_on(&ev, OP_EVENT_SET, 0, 0).map_err(|e| alloc::format!("{e:?}"))?;
    if wait1(&ev, true).map(|r| r & WAIT_INDEX_MASK) != Some(0) {
        return Err(alloc::string::String::from("set auto-reset event not ready"));
    }
    if wait1(&ev, false).is_some() {
        return Err(alloc::string::String::from("auto-reset event not consumed"));
    }
    let manual = new_object(KIND_EVENT, FLAG_MANUAL, 1, 0).map_err(|e| alloc::format!("{e:?}"))?;
    for _ in 0..2 {
        if wait1(&manual, true).map(|r| r & WAIT_INDEX_MASK) != Some(0) {
            return Err(alloc::string::String::from("manual-reset event not ready"));
        }
    }
    let sem = new_object(KIND_SEMAPHORE, 0, 1, 1).map_err(|e| alloc::format!("{e:?}"))?;
    if try_wait(&[sem.clone(), sem.clone()], true, true).is_some() {
        return Err(alloc::string::String::from("wait-all over one-count semaphore satisfied"));
    }
    if query_on(&sem) != 1 {
        return Err(alloc::string::String::from("wait-all failed without restoring semaphore"));
    }
    if wait1(&sem, true).is_none() || query_on(&sem) != 0 {
        return Err(alloc::string::String::from("semaphore acquire failed"));
    }
    if set_on(&sem, OP_SEMAPHORE_RELEASE, 1, 0).map_err(|e| alloc::format!("{e:?}")) != Ok(0) {
        return Err(alloc::string::String::from("semaphore release previous count wrong"));
    }
    if set_on(&sem, OP_SEMAPHORE_RELEASE, 1, 0) != Err(Errno::InvalidArgument) {
        return Err(alloc::string::String::from("semaphore allowed exceeding maximum"));
    }
    let mutex = new_object(KIND_MUTANT, 0, 0, 0).map_err(|e| alloc::format!("{e:?}"))?;
    if wait1(&mutex, true).map(|r| r & WAIT_INDEX_MASK) != Some(0) {
        return Err(alloc::string::String::from("free mutant not acquired"));
    }
    if query_on(&mutex) & 0xFFFF_FFFF != sched::current_tid() {
        return Err(alloc::string::String::from("mutant owner is not the waiter"));
    }
    if wait1(&mutex, true).is_none() || query_on(&mutex) >> 32 != 2 {
        return Err(alloc::string::String::from("mutant recursion failed"));
    }
    set_on(&mutex, OP_MUTANT_RELEASE, 0, 0).map_err(|e| alloc::format!("{e:?}"))?;
    set_on(&mutex, OP_MUTANT_RELEASE, 0, 0).map_err(|e| alloc::format!("{e:?}"))?;
    if query_on(&mutex) != 0 {
        return Err(alloc::string::String::from("mutant not free after releases"));
    }
    let timer = new_object(KIND_TIMER, 0, 0, 0).map_err(|e| alloc::format!("{e:?}"))?;
    set_on(&timer, OP_TIMER_SET, 0, 0).map_err(|e| alloc::format!("{e:?}"))?;
    if query_on(&timer) & QUERY_TIMER_SIGNALED == 0 {
        return Err(alloc::string::String::from("due timer not signaled"));
    }
    if wait1(&timer, true).map(|r| r & WAIT_INDEX_MASK) != Some(0) || query_on(&timer) & QUERY_TIMER_SIGNALED != 0 {
        return Err(alloc::string::String::from("auto-reset timer not consumed"));
    }
    Ok(())
}
