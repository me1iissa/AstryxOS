//! Wait Infrastructure — Core wait mechanism for dispatcher objects
//!
//! Provides `wait_for_single_object` and `wait_for_multiple_objects`.
//! Uses true thread blocking: waiting threads are set to `Blocked` state
//! and removed from the scheduler's run queue until the target object is
//! signaled or the timeout expires.

use alloc::collections::BTreeMap;
use super::dispatcher::{
    DispatcherObjectType, DispatcherEntry, WaitType, DISPATCHER_REGISTRY,
    dispatcher_header_mut, WaitBlock,
};
use super::event::{self, EventType};
use super::mutant;
use super::semaphore;

/// Result of a wait operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitStatus {
    /// Wait satisfied; u32 = index for WaitAny (0 for single object)
    Satisfied(u32),
    /// Wait timed out
    Timeout,
    /// Mutant was abandoned
    Abandoned,
    /// Wait failed (invalid object, etc.)
    Failed,
}

/// Wait for a single dispatcher object to become signaled.
///
/// - `object_id`: the dispatcher registry ID
/// - `timeout_ticks`: `None` = infinite, `Some(0)` = poll, `Some(n)` = wait up to n ticks
///
/// The thread is truly blocked (removed from the run queue) until the object
/// is signaled or the timeout expires.  The scheduler will not run this thread
/// while it is blocked.
pub fn wait_for_single_object(
    object_id: u64,
    timeout_ticks: Option<u64>,
) -> WaitStatus {
    wait_for_any(&[object_id], timeout_ticks, |map, ids| try_satisfy_single(map, ids[0]))
}

/// The registered dispatcher objects, as DISPATCHER_REGISTRY holds them.
pub(crate) type Objects = BTreeMap<u64, DispatcherEntry>;

/// Block the calling thread until one of `object_ids` is signaled for it
/// (`Satisfied` with its index) or `timeout_ticks` have passed (`Timeout`).
/// `Failed` if an object does not exist, or none of them does any more.
/// `try_satisfy` takes a signal that is already there.
fn wait_for_any(
    object_ids: &[u64],
    timeout_ticks: Option<u64>,
    try_satisfy: impl FnOnce(&mut Objects, &[u64]) -> Option<WaitStatus>,
) -> WaitStatus {
    let tid = crate::proc::current_tid();
    let deadline = timeout_ticks.map(|t| crate::arch::x86_64::irq::get_ticks().saturating_add(t));
    let poll_only = timeout_ticks == Some(0);
    if let Some(status) = satisfy_or_enqueue(object_ids, tid, poll_only, try_satisfy) {
        return status;
    }
    // Being made runnable is no result: only a satisfied WaitBlock or the
    // deadline ends the wait.
    loop {
        if let Some(status) = wait_end_or_park(object_ids, tid, deadline) {
            return status;
        }
        crate::proc::schedule_parked(tid);
    }
}

/// Begin a wait of `tid`: return the result if `try_satisfy` finds a signal (or
/// `Timeout` if not and `poll_only`), otherwise add a WaitBlock to every object.
///
/// Both happen in one DISPATCHER_REGISTRY hold.  A signal operation marks only
/// the WaitBlocks it finds, so one that came between the two would leave the
/// object signaled and this thread waiting for it.
pub(crate) fn satisfy_or_enqueue(
    object_ids: &[u64],
    tid: u64,
    poll_only: bool,
    try_satisfy: impl FnOnce(&mut Objects, &[u64]) -> Option<WaitStatus>,
) -> Option<WaitStatus> {
    let mut reg = DISPATCHER_REGISTRY.lock();
    let Some(map) = reg.as_mut() else { return Some(WaitStatus::Failed) };
    if let Some(status) = try_satisfy(map, object_ids) {
        return Some(status);
    }
    if poll_only {
        return Some(WaitStatus::Timeout);
    }
    for (idx, id) in object_ids.iter().enumerate() {
        if let Some(entry) = map.get_mut(id) {
            dispatcher_header_mut(entry).wait_list.push(WaitBlock {
                thread_id: tid,
                wait_type: WaitType::WaitAny,
                wait_key: idx as u32,
                satisfied: false,
            });
        }
    }
    None
}

/// One look at the WaitBlocks of `tid`: remove them and return the result if
/// the wait is over, otherwise park the thread and return `None`.
///
/// Signal operations mark a WaitBlock and wake its thread under
/// DISPATCHER_REGISTRY, so check and park in one hold cannot miss one that comes
/// after the WaitBlock was added; `satisfy_or_enqueue` sees the earlier ones.
/// Lock order: DISPATCHER_REGISTRY → THREAD_TABLE.
pub(crate) fn wait_end_or_park(
    object_ids: &[u64], tid: u64, deadline: Option<u64>,
) -> Option<WaitStatus> {
    let mut reg = DISPATCHER_REGISTRY.lock();
    let Some(map) = reg.as_mut() else { return Some(WaitStatus::Failed) };
    let mut listed = false;
    let mut satisfied: Option<u32> = None;
    for id in object_ids {
        let Some(entry) = map.get_mut(id) else { continue };
        for wb in dispatcher_header_mut(entry).wait_list.iter().filter(|wb| wb.thread_id == tid) {
            listed = true;
            if wb.satisfied && satisfied.is_none() {
                satisfied = Some(wb.wait_key);
            }
        }
    }
    let expired = deadline.is_some_and(|d| crate::arch::x86_64::irq::get_ticks() >= d);
    let status = match satisfied {
        Some(key) => WaitStatus::Satisfied(key),
        None if !listed => WaitStatus::Failed,
        None if expired => WaitStatus::Timeout,
        None if park(tid, deadline.unwrap_or(u64::MAX)) => return None,
        None => WaitStatus::Failed, // the thread has been killed
    };
    for id in object_ids {
        if let Some(entry) = map.get_mut(id) {
            dispatcher_header_mut(entry).wait_list.retain(|wb| wb.thread_id != tid);
        }
    }
    Some(status)
}

/// Mark the calling thread `tid` Blocked until `wake_tick`; the caller then
/// lets the scheduler run.  False if the thread has been killed.
fn park(tid: u64, wake_tick: u64) -> bool {
    let mut threads = crate::proc::THREAD_TABLE.lock();
    threads.iter_mut().find(|t| t.tid == tid).is_some_and(|t| {
        // INVARIANT: Release-store ctx_rsp_valid=false BEFORE transitioning to
        // Blocked.  A peer CPU that wakes this thread between the state write and
        // the schedule() call must not see ctx_rsp_valid==true and pick up a
        // stale user-space RSP as the kernel stack pointer.
        t.ctx_rsp_valid.store(false, core::sync::atomic::Ordering::Release);
        crate::proc::enter_wait_unless_dead(t, crate::proc::ThreadState::Blocked, wake_tick,
            crate::proc::WaitClass::Uninterruptible)
    })
}

/// Wait for multiple dispatcher objects.
///
/// - `object_ids`: slice of dispatcher registry IDs
/// - `wait_type`: `WaitAll` or `WaitAny`
/// - `timeout_ticks`: `None` = infinite, `Some(0)` = poll, `Some(n)` = wait up to n ticks
///
/// For `WaitAny`: uses true blocking — the thread sleeps until any object is
/// signaled.  For `WaitAll`: uses a blocking-yield hybrid (blocks the thread
/// but re-checks periodically via timeout wakeups) because atomically waiting
/// on multiple objects requires cross-object coordination.
pub fn wait_for_multiple_objects(
    object_ids: &[u64],
    wait_type: WaitType,
    timeout_ticks: Option<u64>,
) -> WaitStatus {
    match wait_type {
        WaitType::WaitAny => {
            // True blocking for WaitAny: add WaitBlocks to all objects.
            wait_for_any(object_ids, timeout_ticks,
                |map, ids| try_satisfy_multiple(map, ids, WaitType::WaitAny))
        }
        WaitType::WaitAll => {
            // WaitAll: use blocking with periodic re-check.
            // We block with a short timeout cut and re-check on each wake.
            let tid = crate::proc::current_tid();
            let start = crate::arch::x86_64::irq::get_ticks();
            let deadline = timeout_ticks.map(|t| start.saturating_add(t));

            loop {
                let result = match DISPATCHER_REGISTRY.lock().as_mut() {
                    Some(map) => try_satisfy_multiple(map, object_ids, WaitType::WaitAll),
                    None => Some(WaitStatus::Failed),
                };
                if let Some(status) = result {
                    return status;
                }

                // Check deadline.
                if let Some(dl) = deadline {
                    let now = crate::arch::x86_64::irq::get_ticks();
                    if now >= dl {
                        return WaitStatus::Timeout;
                    }
                }

                // Block briefly (10 ticks = ~100ms) then re-check.
                let short_deadline = {
                    let now = crate::arch::x86_64::irq::get_ticks();
                    let short = now.wrapping_add(10);
                    match deadline {
                        Some(dl) if dl < short => dl,
                        _ => short,
                    }
                };

                // Woken for whatever reason: look again.
                park(tid, short_deadline);
                crate::proc::schedule_parked(tid);
            }
        }
    }
}

/// Try to satisfy a wait on a single object.
/// Returns `Some(status)` if satisfied, `None` if not yet signaled.
pub(crate) fn try_satisfy_single(map: &mut Objects, object_id: u64) -> Option<WaitStatus> {
    let entry = match map.get_mut(&object_id) {
        Some(e) => e,
        None => return Some(WaitStatus::Failed),
    };

    match entry {
        DispatcherEntry::Event(ev) => {
            if ev.header.signal_state > 0 {
                // For SynchronizationEvent, auto-reset on satisfy
                if ev.event_type == EventType::SynchronizationEvent {
                    ev.header.signal_state = 0;
                }
                Some(WaitStatus::Satisfied(0))
            } else {
                None
            }
        }
        DispatcherEntry::Mutant(m) => {
            if m.abandoned {
                return Some(WaitStatus::Abandoned);
            }
            let tid = crate::proc::current_tid();
            if m.header.signal_state > 0 {
                // Acquire for the calling thread.
                m.owner_thread = Some(tid);
                m.recursion_count = 1;
                m.header.signal_state = 0;
                Some(WaitStatus::Satisfied(0))
            } else if m.owner_thread == Some(tid) {
                // Recursive acquisition by the same thread.
                m.recursion_count += 1;
                Some(WaitStatus::Satisfied(0))
            } else {
                None
            }
        }
        DispatcherEntry::Semaphore(s) => {
            if s.header.signal_state > 0 {
                s.header.signal_state -= 1;
                Some(WaitStatus::Satisfied(0))
            } else {
                None
            }
        }
        DispatcherEntry::Timer(t) => {
            if t.header.signal_state > 0 {
                Some(WaitStatus::Satisfied(0))
            } else {
                None
            }
        }
    }
}

/// Try to satisfy a multi-object wait.
pub(crate) fn try_satisfy_multiple(
    map: &mut Objects, object_ids: &[u64], wait_type: WaitType,
) -> Option<WaitStatus> {
    match wait_type {
        WaitType::WaitAll => {
            // Check if ALL objects are signaled
            for &id in object_ids {
                match map.get(&id) {
                    None => return Some(WaitStatus::Failed),
                    Some(entry) => {
                        let signaled = match entry {
                            DispatcherEntry::Event(e) => e.header.signal_state > 0,
                            DispatcherEntry::Mutant(m) => m.header.signal_state > 0,
                            DispatcherEntry::Semaphore(s) => s.header.signal_state > 0,
                            DispatcherEntry::Timer(t) => t.header.signal_state > 0,
                        };
                        if !signaled {
                            return None; // not all signaled yet
                        }
                    }
                }
            }
            // All signaled — consume (auto-reset events, decrement semaphores, etc.)
            for &id in object_ids {
                consume_signal(map.get_mut(&id).unwrap());
            }
            Some(WaitStatus::Satisfied(0))
        }
        WaitType::WaitAny => {
            // Check if ANY object is signaled
            for (idx, &id) in object_ids.iter().enumerate() {
                match map.get_mut(&id) {
                    None => return Some(WaitStatus::Failed),
                    Some(entry) => {
                        let signaled = match entry {
                            DispatcherEntry::Event(e) => e.header.signal_state > 0,
                            DispatcherEntry::Mutant(m) => m.header.signal_state > 0,
                            DispatcherEntry::Semaphore(s) => s.header.signal_state > 0,
                            DispatcherEntry::Timer(t) => t.header.signal_state > 0,
                        };
                        if signaled {
                            consume_signal(entry);
                            return Some(WaitStatus::Satisfied(idx as u32));
                        }
                    }
                }
            }
            None // none signaled yet
        }
    }
}

/// Consume the signal on a dispatcher entry (auto-reset events, decrement semaphores).
fn consume_signal(entry: &mut DispatcherEntry) {
    match entry {
        DispatcherEntry::Event(e) => {
            if e.event_type == EventType::SynchronizationEvent {
                e.header.signal_state = 0;
            }
        }
        DispatcherEntry::Mutant(m) => {
            let tid = crate::proc::current_tid();
            m.owner_thread = Some(tid);
            m.recursion_count = 1;
            m.header.signal_state = 0;
        }
        DispatcherEntry::Semaphore(s) => {
            s.header.signal_state -= 1;
        }
        DispatcherEntry::Timer(_) => {
            // Timers stay signaled until cancelled or reset
        }
    }
}
