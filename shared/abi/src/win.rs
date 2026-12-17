// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Native Windows synchronization objects: events, mutants, semaphores and
//! waitable timers, plus multi-object waits with Windows semantics.
//!
//! The kernel owns the object state and the wait queues. Winrun maps its
//! Win32 handles to these kernel objects instead of emulating waits over
//! futexes and a process-wide poll loop. Objects are ordinary kernel handles
//! and can cross processes through `channel_send`/`channel_recv`.

/// Kinds passed to `nr::WIN_OBJECT_CREATE`.
pub const KIND_EVENT: u64 = 1;
pub const KIND_MUTANT: u64 = 2;
pub const KIND_SEMAPHORE: u64 = 3;
pub const KIND_TIMER: u64 = 4;

/// `WIN_OBJECT_CREATE` flags. For an event or a timer, bit 0 selects manual
/// reset; for a mutant it asks for initial ownership by the calling thread.
pub const FLAG_MANUAL: u64 = 1;
pub const FLAG_OWNED: u64 = 1;

/// `nr::WIN_OBJECT_SET` operations.
///
/// * `EVENT_SET` / `EVENT_RESET`: set or clear an event. Returns the
///   previous state (0 or 1).
/// * `MUTANT_RELEASE`: release one recursion level of the calling thread's
///   ownership of a mutant. Returns the previous recursion count.
/// * `SEMAPHORE_RELEASE`: `value` is the release count; returns the previous
///   count; `InvalidArgument` if it would exceed the maximum.
/// * `TIMER_SET`: `value` is the relative due time in nanoseconds from now
///   and `extra` the period in milliseconds (0 for one-shot). Returns the
///   previous signaled state.
/// * `TIMER_CANCEL`: disarms the timer. Returns the previous signaled state.
pub const OP_EVENT_SET: u64 = 1;
pub const OP_EVENT_RESET: u64 = 2;
pub const OP_MUTANT_RELEASE: u64 = 3;
pub const OP_SEMAPHORE_RELEASE: u64 = 4;
pub const OP_TIMER_SET: u64 = 5;
pub const OP_TIMER_CANCEL: u64 = 6;

/// `nr::WIN_WAIT` flags.
/// Wait until every handle is signaled; without it any one suffices.
pub const WAIT_ALL: u64 = 1;
/// Check readiness without consuming (resetting an auto-reset event,
/// acquiring a mutant or decrementing a semaphore).
pub const WAIT_NO_CONSUME: u64 = 2;

/// Bit set in a `WIN_WAIT` result when the satisfied mutant was abandoned.
pub const WAIT_ABANDONED: u64 = 1 << 32;

/// The index of the satisfied handle in a `WIN_WAIT` result (0 for wait-all).
pub const WAIT_INDEX_MASK: u64 = 0xFFFF_FFFF;

/// `WIN_OBJECT_QUERY` result bits for a timer: bit 63 is the signaled state,
/// the lower 63 bits the remaining time in nanoseconds (0 when disarmed or
/// already due). For a mutant the result is `owner_tid | count << 32`; for
/// an event 0/1; for a semaphore the current count.
pub const QUERY_TIMER_SIGNALED: u64 = 1 << 63;
pub const QUERY_TIMER_REMAINING_MASK: u64 = QUERY_TIMER_SIGNALED - 1;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flag_sets_are_disjoint() {
        assert_eq!(WAIT_ALL & WAIT_NO_CONSUME, 0);
        assert_eq!(WAIT_INDEX_MASK & WAIT_ABANDONED, 0);
        assert_eq!(QUERY_TIMER_SIGNALED & QUERY_TIMER_REMAINING_MASK, 0);
    }

    #[test]
    fn object_kinds_and_ops_are_distinct() {
        let kinds = [KIND_EVENT, KIND_MUTANT, KIND_SEMAPHORE, KIND_TIMER];
        for (i, &a) in kinds.iter().enumerate() {
            for &b in &kinds[i + 1..] {
                assert_ne!(a, b);
            }
        }
        let ops =
            [OP_EVENT_SET, OP_EVENT_RESET, OP_MUTANT_RELEASE, OP_SEMAPHORE_RELEASE, OP_TIMER_SET, OP_TIMER_CANCEL];
        for (i, &a) in ops.iter().enumerate() {
            for &b in &ops[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }
}
