//! Per-fd wait list primitive for pipe / eventfd / poll wake hooks.
//!
//! A `WaitList` is a list of TIDs that have parked themselves on a single
//! condition (e.g. "this pipe has data" or "this eventfd's counter is
//! non-zero").  Wake-ups walk the list and flip every parked thread back
//! from `ThreadState::Blocked` to `ThreadState::Ready` so the scheduler
//! picks them up on the next tick.
//!
//! The shape mirrors the futex wait queue (`crate::syscall::FUTEX_WAITERS`)
//! and the same lost-wakeup discipline applies: any condition that depends
//! on a "is there data?" check followed by a "park if not" decision MUST
//! perform both steps under the same `WaitList` lock.  See
//! `wait_check_and_enqueue` for the canonical pattern.
//!
//! Per `man 7 pipe`, `man 2 eventfd`, and `man 2 poll`: a reader that finds
//! a pipe / eventfd unready must block (when the fd is in blocking mode)
//! until either data arrives, the peer closes the write end, or a signal
//! is delivered.  Pre-fix, both subsystems returned "no data" without
//! parking, leaving callers to busy-spin via the syscall layer.

extern crate alloc;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

/// A list of thread IDs parked on a single wake condition.
///
/// `WaitList` is meant to live inside an outer `Mutex<...>` (typically the
/// `Mutex<BTreeMap<key, WaitList>>` keyed by pipe id, eventfd id, etc).
/// All operations therefore assume exclusive access via the outer lock and
/// do not synchronise internally.
pub struct WaitList {
    tids: Vec<u64>,
}

impl WaitList {
    /// Construct an empty wait list.  `const fn` so it can be used in
    /// `static` initialisers (e.g. inside a `Mutex<BTreeMap<u64, WaitList>>`
    /// allocated lazily on first use).
    pub const fn new() -> Self {
        Self { tids: Vec::new() }
    }

    /// True if no threads are parked on this list.  Used by wake helpers
    /// to short-circuit work when there is nothing to do.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.tids.is_empty()
    }

    /// Number of TIDs currently parked.  Diagnostic-only — wake paths use
    /// `drain` / `drain_all` which return the TID list directly.
    #[inline]
    pub fn len(&self) -> usize {
        self.tids.len()
    }

    /// Enqueue `tid` on the wait list, then mark the matching thread
    /// `Blocked` with the supplied `wake_tick` deadline (use `u64::MAX`
    /// for an indefinite block).  The caller MUST hold the outer wait-list
    /// lock for the duration of this call; this function additionally
    /// acquires `proc::THREAD_TABLE` while still holding it (lock order:
    /// `WaitList parent` -> `THREAD_TABLE`, identical to the futex
    /// `FUTEX_WAITERS -> THREAD_TABLE` order documented in
    /// `crate::syscall::futex_wait_check_and_enqueue`).
    ///
    /// The caller invokes `crate::sched::schedule()` after the outer lock
    /// has been dropped.
    pub fn enqueue_self_blocked(&mut self, tid: u64, wake_tick: u64) {
        self.tids.push(tid);
        let mut threads = crate::proc::THREAD_TABLE.lock();
        if let Some(t) = threads.iter_mut().find(|t| t.tid == tid) {
            // Mirror the SMP context-switch invariant from `sleep_ticks`:
            // release-store ctx_rsp_valid=false BEFORE transitioning out
            // of `Running`, so a peer CPU that sees the wake (via the
            // scheduler tick or an explicit `wake_all`) cannot load a
            // stale RSP between the state write and our schedule().
            t.ctx_rsp_valid.store(false, core::sync::atomic::Ordering::Release);
            crate::proc::enter_wait_unless_dead(t, crate::proc::ThreadState::Blocked, wake_tick);
        }
    }

    /// Test-only: push a raw `tid` onto the list without touching
    /// `THREAD_TABLE`.  Lets the in-kernel test runner simulate a parked
    /// waiter (for asserting wake/drain invariants) without a live Blocked
    /// thread or a second CPU.
    #[cfg(any(feature = "test-mode", feature = "firefox-test-core"))]
    pub fn push_tid_raw(&mut self, tid: u64) {
        self.tids.push(tid);
    }

    /// Drain up to `max` parked TIDs and return them to the caller, who is
    /// expected to call `wake_tids` *after* dropping the outer wait-list
    /// lock.  Splitting drain-from-list and flip-thread-state into two
    /// phases keeps the wait-list lock and `THREAD_TABLE` from being
    /// nested in the wake path (the matching pattern used by FUTEX_WAKE).
    pub fn drain(&mut self, max: usize) -> Vec<u64> {
        if self.tids.is_empty() || max == 0 {
            return Vec::new();
        }
        let n = self.tids.len().min(max);
        self.tids.drain(..n).collect()
    }

    /// Drain every parked TID — used by close-end wakes (EOF) where every
    /// blocked reader must be released.
    pub fn drain_all(&mut self) -> Vec<u64> {
        if self.tids.is_empty() {
            return Vec::new();
        }
        let n = self.tids.len();
        self.tids.drain(..n).collect()
    }

    /// True if `tid` is currently parked on this list.  Diagnostic-only.
    pub fn contains(&self, tid: u64) -> bool {
        self.tids.contains(&tid)
    }

    /// Remove `tid` from the list if present.  Returns `true` if the TID
    /// was found.  Used by post-wake cleanup paths to detect whether a
    /// timed-out / signalled waiter raced with a wake (still on the list
    /// -> we own the dequeue and treat as timeout; no longer on the list
    /// -> a wake removed us already, treat as success).
    pub fn remove_tid(&mut self, tid: u64) -> bool {
        let before = self.tids.len();
        self.tids.retain(|&t| t != tid);
        self.tids.len() < before
    }

    /// Interrupt-context wake of every parked TID.  Never waits.
    ///
    /// The caller holds the outer wait-list lock, which it must itself have
    /// taken with `try_lock` if it runs in an interrupt handler.  This takes
    /// `THREAD_TABLE` with `try_lock` while still holding that outer lock (the
    /// same `WaitList parent -> THREAD_TABLE` order as `enqueue_self_blocked`,
    /// and a try-acquire cannot deadlock in any case), flips every parked
    /// thread to `Ready` and empties the list.
    ///
    /// Returns `false` when `THREAD_TABLE` is busy — possibly held by the very
    /// code the interrupt pre-empted on this CPU.  Nothing has changed in that
    /// case: every waiter is still parked and still on the list, so the caller
    /// must record the wake as pending and retry later; it must not drop it.
    ///
    /// Usable by any interrupt handler that wakes a wait list (the poll bell
    /// below, a driver's receive-ready list).  This method carries no pending
    /// state of its own: a caller other than the poll bell must supply the
    /// deferral, following the bell's three rules (`BELL_RING_PENDING`):
    /// (1) set its own pending flag BEFORE the try; (2) clear it only while
    /// holding the list lock, after a drain succeeded; (3) retry while the
    /// flag is set from a place that runs without the event recurring, both
    /// in interrupt context with try-locks (a timer-tick hook next to
    /// `irq::timer_tick_ipc_delivery`) and in thread context with waiting
    /// locks (the list's own blocking path, before it parks).  A list that
    /// skips rule (3) falls back to its waiters' own timeout.
    pub fn try_wake_all_from_irq(&mut self) -> bool {
        if self.tids.is_empty() {
            return true;
        }
        let kick = match crate::proc::THREAD_TABLE.try_lock() {
            Some(mut threads) => flip_ready_locked(&mut threads, &self.tids),
            None => return false,
        };
        self.tids.clear();
        if kick {
            // Lock-free, IPI-free: sets this CPU's reschedule flag only.
            crate::sched::request_reschedule();
        }
        true
    }
}

/// Flip a batch of TIDs from `Blocked` to `Ready` under a single
/// `THREAD_TABLE` acquisition.  Matches the FUTEX_WAKE post-drain pattern
/// (see `subsys/linux/syscall.rs` op == 1 / 10): drain TIDs from the
/// keyed wait list, drop that lock, then take `THREAD_TABLE` once and
/// flip every drained TID.  Threads that have already transitioned out
/// of `Blocked` (e.g. timed out via the scheduler tick at
/// `sched/mod.rs:104`) are left alone.
///
/// This is the single choke point for every bell/waitlist event wake (the
/// global poll bell's `ring_poll_bell_for` drain, pipe reader/writer wakes,
/// the eventfd reader wake, and the virtio-serial RX ISR wake all drain into
/// this function), so applying the shared wake-preemption treatment here
/// covers all of them in one place instead of at each call site.
///
/// Mirrors the FUTEX_WAKE/_OP/REQUEUE arms in `subsys/linux/syscall.rs`
/// exactly, in both pieces:
///
/// 1. **Boost** — each woken thread gets `proc::apply_wake_boost`, the same
///    one-shot-decaying wait-satisfied priority bump (POSIX `sched(7)`
///    sleeper fairness: a thread that just returned from a block has not
///    spent any CPU, so it is owed a queue-jump over continuously-runnable
///    peers).
/// 2. **Kick** — after releasing `THREAD_TABLE` (never send an IPI, or even
///    touch an atomic that gates one, while holding a lock the IPI path
///    could need — the `#82`/`#476`/`#703` held-lock-vs-IPI deadlock class):
///    if a woken thread now outranks whatever this CPU interrupted,
///    `sched::request_reschedule()` asks THIS CPU to reschedule at its next
///    preemption point (identical to the futex arm's `cur_prio` check).
///
/// A cross-CPU IPI poke of an idle sibling CPU (`sched::resched_cpu` on
/// every wake, unconditionally) was tried and reverted: bell/waitlist wakes
/// fire orders of magnitude more often than futex wakes (every pipe write,
/// eventfd post, and poll-bell ring across the whole IPC surface), and
/// `apic::send_ipi_noblock`'s bounded drain-then-send is not free under
/// TCG — sending it unconditionally on that call frequency measured as a
/// ~15-min test-mode suite ballooning past 4 hours. An idle CPU still
/// notices new Ready work within one quantum via the existing per-CPU
/// runqueue rebalance poke (`sched::percpu`, Perf P2 phase 3c), which pokes
/// only the CPUs that actually gained work and only once per rebalance
/// pass rather than once per wake.
///
/// Waits for `THREAD_TABLE`: thread context only.  Interrupt handlers use
/// [`WaitList::try_wake_all_from_irq`] / [`ring_poll_bell_from_irq`].
pub fn wake_tids(tids: &[u64]) {
    if tids.is_empty() {
        return;
    }
    crate::arch::x86_64::irq::assert_not_in_timer_interrupt("wake_tids (waits for THREAD_TABLE)");
    let mut threads = crate::proc::THREAD_TABLE.lock();
    let kick = flip_ready_locked(&mut threads, tids);
    drop(threads); // release THREAD_TABLE before the reschedule request
    if kick {
        crate::sched::request_reschedule();
    }
}

/// Flip every `Blocked` thread in `tids` to `Ready` with the wake boost,
/// under a `THREAD_TABLE` hold the caller owns.  Returns true when a woken
/// thread now outranks the current one (the caller then requests a
/// reschedule after releasing `THREAD_TABLE`).
fn flip_ready_locked(threads: &mut [crate::proc::Thread], tids: &[u64]) -> bool {
    let cur_tid = crate::proc::current_tid();
    let cur_prio = threads
        .iter()
        .find(|th| th.tid == cur_tid)
        .map(|th| th.priority)
        .unwrap_or(0);
    let mut max_woken_prio = 0u8;
    let mut any_woken = false;
    for &t in tids {
        if let Some(th) = threads.iter_mut().find(|th| th.tid == t) {
            if th.state == crate::proc::ThreadState::Blocked {
                th.state = crate::proc::ThreadState::Ready;
                th.wake_tick = 0;
                crate::proc::apply_wake_boost(th);
                if th.priority > max_woken_prio {
                    max_woken_prio = th.priority;
                }
                any_woken = true;
            }
        }
    }
    any_woken && max_woken_prio > cur_prio
}

/// Interrupt-context wakes that found a lock held and were skipped.
static IRQ_WAKES_DEFERRED: AtomicU64 = AtomicU64::new(0);

/// Number of [`try_wake_all_from_irq`] / [`try_ring_poll_bell_from_irq`]
/// calls, from any caller, that found a lock held and woke nobody.  Also
/// reported by the kdb `bell-stats` op as `irq_wakes_deferred`.
pub fn irq_wakes_deferred() -> u64 {
    IRQ_WAKES_DEFERRED.load(Ordering::Relaxed)
}

/// Wake every thread parked on `list`, from interrupt context (any device
/// handler, the timer tick, an IPI handler).
///
/// Why only *try*: an interrupt handler must never spin on a plain spin
/// lock.  Thread context holds wait-list locks and `THREAD_TABLE` with
/// interrupts enabled, so on the CPU that took the interrupt the holder may
/// be the very context it preempted, which can never run to release it.
///
/// What is tried, in order: the `list` lock, then `THREAD_TABLE` (the order
/// [`WaitList::enqueue_self_blocked`] takes them, so no inversion).  If
/// `list` is empty after the first lock, nothing else is tried and the call
/// returns true.
///
/// Return value: true means every thread on the list that was still
/// `Blocked` was made `Ready` (with the usual wake boost) and the list is
/// now empty.  False means a lock was held: the list
/// is left exactly as it was, nobody was woken, and [`irq_wakes_deferred`]
/// was incremented.  It never blocks or spins in either case.
///
/// Caller contract, so a false return does not lose the wake: every waiter
/// on a list that is woken through this function must park with a finite
/// `wake_tick` deadline (as `enqueue_self_blocked` and `wait_poll_event`
/// do) and re-check its condition when that deadline releases it; or the
/// caller must retry later itself (for example from its next tick) when it
/// sees false.  The skipped wake then costs latency, never a lost wake-up.
///
/// Nothing is allocated or freed: the list is cleared in place and keeps
/// its capacity.  A reschedule is requested after both locks are released
/// when a woken thread outranks the current one.
pub fn try_wake_all_from_irq(list: &spin::Mutex<WaitList>) -> bool {
    let Some(mut wl) = list.try_lock() else {
        IRQ_WAKES_DEFERRED.fetch_add(1, Ordering::Relaxed);
        return false;
    };
    if wl.is_empty() {
        return true;
    }
    let Some(mut threads) = crate::proc::THREAD_TABLE.try_lock() else {
        IRQ_WAKES_DEFERRED.fetch_add(1, Ordering::Relaxed);
        return false;
    };
    let kick = flip_ready_locked(&mut threads, &wl.tids);
    wl.tids.clear(); // keeps the capacity: no free in interrupt context
    drop(threads);
    drop(wl);
    if kick {
        crate::sched::request_reschedule();
    }
    true
}

// ── Global poll/select/epoll wake-bell ────────────────────────────────────────
//
// `poll(2)`, `select(2)`, and `epoll_wait(2)` block on a set of fds.
// Maintaining per-(fd, poller) registration lists is the optimal
// solution but requires invasive cleanup on every wake, signal, or
// timeout path.  As a tractable middle ground we expose a global
// "poll bell" — a single wait list that every IPC state-change writer
// rings via `ring_poll_bell()`.  Any thread blocked in
// `wait_poll_event` is woken; it then re-evaluates its fd set and
// either returns ready or re-parks.
//
// Per `man 2 select`: "If the call is interrupted by a signal handler
// or a fd becomes ready, select() returns".  The bell is correct so
// long as every state change that could affect fd readiness rings it;
// false wakeups (writer rings the bell for an fd we are not watching)
// are harmless — the poller re-checks and re-parks.
//
// The bell uses the same `Blocked + wake_tick` discipline as the
// per-fd wait lists: parking is `Blocked`, the scheduler tick auto-
// wakes on `wake_tick` (poll timeout), and `ring_poll_bell` flips us
// back to `Ready` immediately when a writer fires.

/// The global poll bell.
///
/// # Interrupt context
///
/// Thread context holds this lock with interrupts ENABLED — `wait_poll_event`
/// keeps it across the caller's readiness re-scan, which takes
/// `PROCESS_TABLE` — so an interrupt handler must never wait for it: if it
/// pre-empted a holder on the same CPU, the holder cannot run again until the
/// handler returns.  Interrupt handlers ring the bell with
/// [`ring_poll_bell_from_irq`], which only tries the lock (and `THREAD_TABLE`)
/// and leaves the ring pending for the next timer tick when either is busy.
/// Acquire it only through [`bell_lock`] / [`bell_try_lock`], which in test
/// builds record the holding CPU so a same-CPU re-acquire stops with a named
/// failure instead of a silent hang.
static POLL_BELL: spin::Mutex<WaitList> = spin::Mutex::new(WaitList::new());

/// CPU index currently holding [`POLL_BELL`], or `usize::MAX` when free.
/// Test builds only: written after the lock is taken and cleared before it is
/// released, so a CPU can read its own index here only while it holds it.
#[cfg(feature = "test-mode")]
static POLL_BELL_OWNER_CPU: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(usize::MAX);

/// Guard for [`POLL_BELL`].  Clears the test-build owner record before the
/// inner guard releases the lock (a `Drop` body runs before its fields drop).
struct BellGuard {
    inner: spin::MutexGuard<'static, WaitList>,
}

impl core::ops::Deref for BellGuard {
    type Target = WaitList;
    fn deref(&self) -> &WaitList { &self.inner }
}

impl core::ops::DerefMut for BellGuard {
    fn deref_mut(&mut self) -> &mut WaitList { &mut self.inner }
}

impl Drop for BellGuard {
    fn drop(&mut self) {
        #[cfg(feature = "test-mode")]
        POLL_BELL_OWNER_CPU.store(usize::MAX, Ordering::Release);
    }
}

#[inline(always)]
fn bell_guard(inner: spin::MutexGuard<'static, WaitList>) -> BellGuard {
    #[cfg(feature = "test-mode")]
    POLL_BELL_OWNER_CPU.store(crate::arch::x86_64::apic::cpu_index(), Ordering::Release);
    BellGuard { inner }
}

/// Take [`POLL_BELL`], waiting if another CPU holds it.  Thread context only.
///
/// In test builds a CPU that already holds the bell and tries to take it
/// again — an interrupt handler over a holder, or plain recursion — can never
/// make progress, so it stops here with a message naming the CPU.
#[inline(always)]
fn bell_lock() -> BellGuard {
    #[cfg(feature = "test-mode")]
    {
        let cpu = crate::arch::x86_64::apic::cpu_index();
        if POLL_BELL_OWNER_CPU.load(Ordering::Acquire) == cpu {
            panic!(
                "[POLL_BELL/SELF-DEADLOCK] cpu {} tried to take POLL_BELL while already holding \
                 it (interrupts {}); an interrupt-context caller must use ring_poll_bell_from_irq",
                cpu,
                if crate::hal::interrupts_enabled() { "enabled" } else { "disabled" },
            );
        }
    }
    bell_guard(POLL_BELL.lock())
}

/// Take [`POLL_BELL`] only if it is free right now.  Never waits.
#[inline(always)]
fn bell_try_lock() -> Option<BellGuard> {
    POLL_BELL.try_lock().map(bell_guard)
}

/// Set when an interrupt-context ring could not take `POLL_BELL` or
/// `THREAD_TABLE`.  Cleared only by a ring that drains the bell under the
/// bell lock: the next timer tick on any CPU ([`retry_deferred_ring_from_tick`])
/// or any thread-context [`ring_poll_bell_for`], whichever comes first.
///
/// Why clearing under the bell lock cannot lose a wake: the flag is set only
/// after a try-acquire failed, i.e. while some holder had the lock, and every
/// waiter the deferred ring was meant to wake is on the bell list at that
/// moment.  The list changes only under the lock, a waiter leaves it only by
/// being woken (a drain) or by returning on its own (`remove_tid`), and a
/// poller that parks later re-checks readiness under the same lock first
/// (`wait_poll_event`), so it sees the event the ring announces.  A drain that
/// clears the flag while holding the lock therefore wakes every waiter the
/// deferred ring would have woken.  A flag set again during that hold only
/// costs one redundant ring.
static BELL_RING_PENDING: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Interrupt-context rings that found `POLL_BELL` or `THREAD_TABLE` busy and
/// were left pending (one per failed attempt, retries included).
pub static BELL_IRQ_RING_DEFERRALS: AtomicU64 = AtomicU64::new(0);

/// Deferred rings delivered by a thread-context [`flush_deferred_ring`]
/// rather than by a timer tick.
pub static BELL_THREAD_FLUSHES: AtomicU64 = AtomicU64::new(0);

/// Identifies the IPC subsystem that rang the poll bell.  Used to
/// attribute each ring to a counter so kdb / test instrumentation can
/// see which readiness sources are firing.  Add a new variant when a
/// new readiness source learns to ring the bell; the `BELL_RINGS_BY_SOURCE`
/// table grows automatically because `N_BELL_SOURCES` is derived from
/// the variant count.
#[derive(Clone, Copy, Debug)]
#[repr(usize)]
pub enum PollBellSource {
    /// `crate::ipc::pipe::wake_*_all` — pipe data / EOF arrival.
    Pipe         = 0,
    /// `crate::ipc::eventfd::wake_readers_all` — eventfd post.
    Eventfd      = 1,
    /// `crate::net::unix::write` — AF_UNIX data arrival.
    UnixWrite    = 2,
    /// `crate::net::unix::shutdown` / `connect` / `accept` —
    /// AF_UNIX peer half-close or connection completion.
    UnixShutdown = 3,
    /// `crate::ipc::timerfd::*` — timer-fd expiration becomes readable.
    Timerfd      = 4,
    /// `crate::ipc::signalfd::*` — signal pending against a watched
    /// signalfd's mask (rung from the signal-injection path that also
    /// updates `signal_state.pending`).
    Signalfd     = 5,
    /// `crate::ipc::inotify::notify_event` — first event enqueued on
    /// an inotify instance's empty queue.
    Inotify      = 6,
    /// `crate::signal::kill` and other signal-injection sites — wakes
    /// `epoll_pwait*` callers whose temporary sigmask just admitted a
    /// pending signal, and any signalfd/self-pipe loop the process
    /// uses for signal-driven IPC.
    SignalInject = 7,
    /// `crate::net::udp::handle_udp` / `crate::net::tcp::handle_tcp` —
    /// AF_INET datagram or stream segment arrival on a bound port.
    /// Without this, a userspace `poll()` parked on a UDP/TCP socket
    /// would only re-evaluate on the 1 s resync floor, defeating the
    /// short timeouts DNS resolvers expect (RFC 1035 §4.2.1).
    InetRx       = 8,
    /// `crate::net::unix::read_msg` recv-drain — a reader consuming bytes
    /// frees room in the recv ring, which makes the *peer's* write side
    /// newly `POLLOUT`-ready.  Rung so a peer parked in `poll`/`epoll_wait`
    /// waiting for the socket to become writable re-checks immediately,
    /// rather than only on the resync floor (`man 7 unix`, the recv-side
    /// write-space wake).  Distinct from `UnixWrite` (data-arrival, which
    /// makes the reader `POLLIN`-ready) so kdb attribution stays honest.
    UnixRead     = 9,
    /// `crate::net::tcp::tcp_timer_tick` send-buffer drain — bytes leaving
    /// the TCP send buffer (as ACKs open the congestion/peer window per
    /// RFC 9293 §3.7) free room below the `sndbuf` high-water mark, which
    /// makes a connected TCP socket newly `POLLOUT`-ready.  Rung on the
    /// *rising* write-space edge (the buffer was at/over `sndbuf` — POLLOUT
    /// was de-asserted by the NDE-24 backpressure gate — and is now below
    /// it) so a producer parked in `poll(POLLOUT)` / `epoll_wait(EPOLLOUT)`
    /// / `select(writefds)` on a previously-full send buffer re-checks
    /// immediately rather than only on the ~1 s resync floor (IEEE Std
    /// 1003.1-2017 §poll: a socket whose `send(2)` would no longer block
    /// must report writable).  Distinct from `InetRx` (the rx data-arrival
    /// edge that makes a socket `POLLIN`-ready) so kdb attribution stays
    /// honest — exactly the rationale that split `UnixRead` from
    /// `UnixWrite`.
    InetTx       = 10,
    /// Catch-all for ad-hoc readiness sources that have not yet been
    /// given their own variant (kept last for ABI tail-stability).
    Other        = 11,
}

/// Number of `PollBellSource` variants — keep in sync with the enum.
pub const N_BELL_SOURCES: usize = 12;

/// Stable string label for each `PollBellSource`, used by kdb to
/// render the per-source counters.  Indexed by the enum's discriminant.
pub const BELL_SOURCE_NAMES: [&str; N_BELL_SOURCES] = [
    "pipe", "eventfd", "unix_write", "unix_shutdown",
    "timerfd", "signalfd", "inotify", "signal_inject", "inet_rx",
    "unix_read", "inet_tx", "other",
];

/// Per-source ring counters.  Bumped (Relaxed) at every successful
/// `ring_poll_bell_for(_)` call regardless of how many waiters were
/// drained — counts the *firing*, not the *wake*, so a quiet system
/// still shows attribution for sources that fire on internal events.
pub static BELL_RINGS_BY_SOURCE: [AtomicU64; N_BELL_SOURCES] = [
    AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
    AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
    AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
    AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
];

/// Cumulative number of `wait_poll_event` calls that woke via a bell
/// drain (i.e. somebody called `ring_poll_bell*` while we were parked
/// and the wake flipped us back to Ready before the resync tick fired).
/// Together with `POLL_BELL_RESYNC_WAKES` this lets the harness verify
/// the demo-gate exit criterion: "epoll_wait returns on bell-ring not
/// resync ≥ 90% of the time on the firefox-test boot".
pub static POLL_BELL_BELL_WAKES: AtomicU64 = AtomicU64::new(0);

/// Cumulative number of `wait_poll_event` calls that returned because
/// the resync-floor timer expired (i.e. nobody rang the bell within
/// `RESYNC_INTERVAL_TICKS`).  A high ratio here means a readiness
/// source is not wired into the bell yet — see `bell_stats()`.
pub static POLL_BELL_RESYNC_WAKES: AtomicU64 = AtomicU64::new(0);

/// Park the caller on the global poll bell.  Returns once any IPC
/// writer has rung the bell, the bounded resync interval elapses, or
/// the caller is woken for another reason (e.g. signal injection
/// flips us to Ready).  Callers MUST treat the wake as advisory — re-
/// evaluate fd readiness before returning to userspace.
///
/// `caller_deadline` is the absolute scheduler tick at which the
/// caller's own timeout expires (`u64::MAX` for infinite waits, per
/// `poll(2)` `timeout=-1` and `epoll_wait(2)` `timeout=-1`).  The
/// helper parks for at most `RESYNC_INTERVAL_TICKS` before falling
/// back through.  With every readiness source now wiring through
/// `ring_poll_bell_for`, the resync floor is purely a safety net for
/// future sources (or third-party fds) that have not yet been added
/// to the bell — it is sized accordingly (1 s, was 100 ms pre-wiring).
///
/// ## Lost-wakeup correctness (prepare-to-wait / recheck-under-lock)
///
/// The caller's fd-readiness scan (`poll_revents` / `epoll_poll_events`)
/// runs in a *different* lock domain (`PROCESS_TABLE` + the per-fd
/// pipe/socket/eventfd state locks) from the bell.  A naive
/// `scan → if not-ready park` has a lost-wakeup window: between the
/// scan reading "not ready" and this function taking `POLL_BELL`, a
/// writer can run `ring_poll_bell_for → drain_all()`, find the waiter
/// list empty, and consume the readiness edge — the parker then sleeps
/// with the wakeup already gone, only recovering at the
/// `RESYNC_INTERVAL_TICKS` (≈1 s) floor.  This is the classic
/// prepare-to-wait / lost-wakeup hazard (cf. `poll(2)`, `epoll(7)`,
/// `man 7 futex` "futex word recheck"): the condition must be
/// re-tested *after* committing to the wait queue but *before*
/// sleeping, atomically with respect to the waker.
///
/// `ready_now` is the caller's readiness re-scan.  This function holds
/// `POLL_BELL` and calls `ready_now()`; if it reports readiness, the
/// caller is NOT enqueued and NOT scheduled away — `true` is returned
/// so the caller drops straight back into its evaluate-and-return path.
/// Otherwise the caller is enqueued *under the same `POLL_BELL` hold*
/// that gated the recheck, so any `ring_poll_bell_for` that races
/// between the recheck and `schedule()` is serialized behind the bell
/// lock and therefore observes the now-enqueued waiter — no edge can
/// be lost.  Returns `false` if it actually parked.
///
/// ### Lock order (no inversion)
///
/// While holding `POLL_BELL` this function acquires, *sequentially and
/// non-nested*, first whatever locks `ready_now()` needs
/// (`PROCESS_TABLE` + per-fd state, all released before it returns),
/// then `THREAD_TABLE` via `enqueue_self_blocked`.  The new edge is
/// `POLL_BELL → PROCESS_TABLE`.  No bell *writer* ever rings the bell
/// while holding `PROCESS_TABLE` (every `ring_poll_bell_for` site drops
/// the process/state lock first — see `signal::kill`, the alarm
/// dispatcher, and the pipe/eventfd/unix wake paths), so the reverse
/// edge `PROCESS_TABLE → POLL_BELL` does not exist and the addition is
/// inversion-free.  `POLL_BELL` is never held across `schedule()`.
pub fn wait_poll_event(caller_deadline: u64, mut ready_now: impl FnMut() -> bool) -> bool {
    /// Maximum ticks to park before the outer loop rescans.  100 ticks
    /// = 1 s at `TICK_HZ=100`.  Pre-wiring this was 100 ms because the
    /// bell missed timerfd / signalfd / inotify / unix-shutdown /
    /// signal-injection readiness; with those sources now wired, the
    /// floor exists only as a backstop for future readiness sources
    /// that have not yet been ring-bell-wired, and a 1 s rescan keeps
    /// CPU overhead in the long-quiet case ~10× lower.  It is retained
    /// as belt-and-braces even though the recheck-under-lock above
    /// closes the structural lost-wakeup window for every wired source.
    const RESYNC_INTERVAL_TICKS: u64 = 100;
    let tid = crate::proc::current_tid();
    let now = crate::arch::x86_64::irq::get_ticks();
    let resync_tick = now.saturating_add(RESYNC_INTERVAL_TICKS);
    // Honor whichever deadline arrives first — the caller's, or our
    // periodic resync.  Saturating arithmetic on u64::MAX yields the
    // resync floor (correct: the caller wants infinity, we want to
    // floor at resync).
    let wake_tick = caller_deadline.min(resync_tick);

    // Deliver a ring an interrupt left pending before parking: this caller is
    // about to take the bell anyway, and the flush must not rely on a timer
    // tick (see `flush_deferred_ring`).
    flush_deferred_ring();
    let mut bell = bell_lock();
    // Recheck readiness WHILE HOLDING the bell lock.  If a watched fd
    // became ready in the window between the caller's last scan and
    // now, bail without parking: returning `true` tells the caller to
    // re-evaluate and return ready, and because we never enqueued there
    // is nothing to clean up.  A writer racing here is serialized on
    // `POLL_BELL` — it either ran before us (we observe ready) or after
    // us (we are enqueued and it drains us).  The one exception is an
    // interrupt-context ringer (`try_ring_poll_bell_from_irq`), which
    // skips the ring when it finds `POLL_BELL` or `THREAD_TABLE` held;
    // the poller's park deadline (at most `RESYNC_INTERVAL_TICKS`, about
    // 1 s) then bounds how long that readiness goes unnoticed.
    if ready_now() {
        drop(bell);
        return true;
    }
    bell.enqueue_self_blocked(tid, wake_tick);
    // Drop the bell AFTER enqueue but BEFORE schedule(): a wake that
    // arrives between here and schedule() finds us already on the list
    // and flips us Blocked→Ready, so the schedule() (or the scheduler
    // tick) returns us promptly rather than losing the wake.
    drop(bell);
    crate::sched::schedule();
    // Classify the wake: if we are still on the bell list, the
    // scheduler tick (resync or caller deadline) woke us; if not, a
    // bell ring drained us.  `remove_tid` returns true when the entry
    // was present, so we attribute the wake based on its return.
    let still_parked = bell_lock().remove_tid(tid);
    if still_parked {
        POLL_BELL_RESYNC_WAKES.fetch_add(1, Ordering::Relaxed);
    } else {
        POLL_BELL_BELL_WAKES.fetch_add(1, Ordering::Relaxed);
    }
    // Op-trace wake-source annotation.  Gated on `syscall-trace` — the only
    // profile whose ring `begin()`/`end()` actually reads this slot — so a
    // bare `firefox-test-core` build (the A/B baseline arm) pays nothing and
    // stays byte-identical.  `syscall-trace` implies `firefox-test-core` via
    // the feature bundles, so `ring`/`WakeReason` stay in scope (same gating
    // as the ring `begin()`/`end()` call sites in the syscall dispatch).
    // A bell ring drained us → readiness/data arrived; otherwise the
    // scheduler tick woke us — attribute the caller's own deadline (Timeout)
    // apart from the resync floor (Resync) so an offline chain reconstruction
    // can tell "woken by data" from "gave up".
    #[cfg(feature = "syscall-trace")]
    {
        use crate::syscall::ring::WakeReason;
        let r = if !still_parked {
            WakeReason::Bell
        } else if caller_deadline != u64::MAX
            && crate::arch::x86_64::irq::get_ticks() >= caller_deadline
        {
            WakeReason::Timeout
        } else {
            WakeReason::Resync
        };
        crate::syscall::ring::note_wake_reason(r);
    }
    false
}

/// Ring the poll bell — wake every thread parked in `wait_poll_event`.
/// Called by IPC writers (pipe write, eventfd post, unix socket write,
/// X11 server reply, etc.) after the data side has been updated.
///
/// Equivalent to `ring_poll_bell_for(PollBellSource::Other)` — kept as
/// a stable shim for callers that have not been migrated to the tagged
/// variant.  Prefer `ring_poll_bell_for` in new code so the per-source
/// counter attributes the ring correctly.
pub fn ring_poll_bell() {
    ring_poll_bell_for(PollBellSource::Other);
}

/// Ring the poll bell and increment the per-source counter for
/// `source`.  The counter is bumped exactly once per call regardless
/// of how many waiters were drained — kdb sees "this source fired N
/// times", not "this source woke M waiters".
///
/// Waits for `POLL_BELL` and `THREAD_TABLE`: thread context only.  Interrupt
/// handlers use [`ring_poll_bell_from_irq`].
pub fn ring_poll_bell_for(source: PollBellSource) {
    BELL_RINGS_BY_SOURCE[source as usize].fetch_add(1, Ordering::Relaxed);
    crate::arch::x86_64::irq::assert_not_in_timer_interrupt(
        "ring_poll_bell_for (waits for POLL_BELL)");
    drain_bell_and_wake();
}

/// Thread-context drain of the whole bell.  It wakes every parked poller, so
/// it also delivers any ring an interrupt handler had to leave pending (see
/// [`BELL_RING_PENDING`]), and clears that flag under the bell lock.
fn drain_bell_and_wake() {
    let drained = {
        let mut bell = bell_lock();
        BELL_RING_PENDING.store(false, Ordering::Release);
        bell.drain_all()
    };
    wake_tids(&drained);
}

/// [`ring_poll_bell_for`] for interrupt context: wakes every thread parked
/// on the global poll bell through [`try_wake_all_from_irq`], so it tries
/// `POLL_BELL` then `THREAD_TABLE` and never spins on either.  `source` is
/// counted in `BELL_RINGS_BY_SOURCE` whether or not the wake happened.
///
/// False means a lock was held and no poller was woken; the pollers stay
/// parked until the resync deadline `wait_poll_event` parks them with
/// releases them to rescan, or the caller retries.  Same contract as
/// [`try_wake_all_from_irq`]: no allocation, no free, no spinning.
pub fn try_ring_poll_bell_from_irq(source: PollBellSource) -> bool {
    BELL_RINGS_BY_SOURCE[source as usize].fetch_add(1, Ordering::Relaxed);
    try_wake_all_from_irq(&POLL_BELL)
}

/// Thread-context delivery of a ring an interrupt handler left pending.
/// Waits for `POLL_BELL` and `THREAD_TABLE`: never call it from an interrupt
/// handler or with either lock held.  One atomic load when nothing is pending.
///
/// Called on entry to [`wait_poll_event`] (every poller that is about to take
/// the bell) and from the idle reactor (`irq::idle_tick`), so a deferred ring
/// does not depend on timer interrupts alone: when the timer still ticks,
/// the next tick on any CPU delivers it first; when it does not (a dead LAPIC
/// timer), the next poller or the next idle pass does.
pub fn flush_deferred_ring() {
    if !BELL_RING_PENDING.load(Ordering::Acquire) {
        return;
    }
    crate::arch::x86_64::irq::assert_not_in_timer_interrupt(
        "flush_deferred_ring (waits for POLL_BELL)");
    BELL_THREAD_FLUSHES.fetch_add(1, Ordering::Relaxed);
    drain_bell_and_wake();
}

/// Ring the poll bell from an interrupt handler.  Never waits.
///
/// Counts the firing for `source` once, then tries to wake every parked
/// poller with [`bell_try_lock`] and [`WaitList::try_wake_all_from_irq`].  If
/// either lock is busy nothing is drained: the ring is recorded in
/// `BELL_RING_PENDING` and delivered by the next timer tick on any CPU
/// ([`retry_deferred_ring_from_tick`]) or by the next thread-context ring,
/// whichever comes first.  Returns `true` if the ring was delivered now.
///
/// A deferred ring is therefore delivered at least once, and late by at most
/// one tick per tick on which a lock is still busy: only a lock held
/// continuously delays it further.  Readiness itself is never deferred — the
/// pollers re-check their fds when woken — so a late ring delays a wake-up
/// but cannot change what `poll(2)` / `epoll_wait(2)` report.
pub fn ring_poll_bell_from_irq(source: PollBellSource) -> bool {
    BELL_RINGS_BY_SOURCE[source as usize].fetch_add(1, Ordering::Relaxed);
    BELL_RING_PENDING.store(true, Ordering::Release);
    deliver_pending_ring_from_irq()
}

/// Per-tick retry of a ring an interrupt handler had to leave pending.  Called
/// from the timer tick on every CPU; one relaxed load when nothing is pending.
#[inline]
pub fn retry_deferred_ring_from_tick() {
    if BELL_RING_PENDING.load(Ordering::Relaxed) {
        deliver_pending_ring_from_irq();
    }
}

/// Deliver a pending ring if both locks are free right now.
fn deliver_pending_ring_from_irq() -> bool {
    let mut bell = match bell_try_lock() {
        Some(b) => b,
        None => {
            BELL_IRQ_RING_DEFERRALS.fetch_add(1, Ordering::Relaxed);
            return false;
        }
    };
    if !bell.try_wake_all_from_irq() {
        drop(bell);
        BELL_IRQ_RING_DEFERRALS.fetch_add(1, Ordering::Relaxed);
        return false;
    }
    // Cleared while the bell lock is still held — see BELL_RING_PENDING.
    BELL_RING_PENDING.store(false, Ordering::Release);
    drop(bell);
    true
}

/// True while an interrupt-context ring is waiting for a retry.
pub fn deferred_ring_pending() -> bool {
    BELL_RING_PENDING.load(Ordering::Acquire)
}

/// Diagnostic hook — number of threads currently parked on the global
/// poll bell.  Used by the test runner to assert wake-up correctness.
pub fn poll_bell_waiter_count() -> usize {
    bell_lock().len()
}

/// Test hook: run `f` while holding the poll bell exactly as
/// `wait_poll_event` holds it across its readiness re-scan.
#[cfg(feature = "test-mode")]
pub fn with_poll_bell_held_for_test<R>(f: impl FnOnce(&WaitList) -> R) -> R {
    let bell = bell_lock();
    f(&bell)
}

/// Test hook: is `tid` parked on the poll bell?  `None` if the bell is busy
/// (try-only, for callers holding a lock that orders after the bell).
#[cfg(feature = "test-mode")]
pub fn poll_bell_try_contains_for_test(tid: u64) -> Option<bool> {
    bell_try_lock().map(|b| b.contains(tid))
}

/// Test hook: park `tid` on the poll bell (the thread's `THREAD_TABLE` row is
/// expected to be `Blocked` already), as `wait_poll_event` parks a poller.
#[cfg(feature = "test-mode")]
pub fn park_on_poll_bell_for_test(tid: u64) {
    bell_lock().push_tid_raw(tid);
}

/// Test hook: is `tid` parked on the poll bell?
#[cfg(feature = "test-mode")]
pub fn poll_bell_contains_for_test(tid: u64) -> bool {
    bell_lock().contains(tid)
}

/// Diagnostic hook — true if thread `tid` is currently parked on the global
/// poll bell.  Lets a test wait for one specific thread to park instead of
/// for any waiter at all.
pub fn poll_bell_has_waiter(tid: u64) -> bool {
    bell_lock().contains(tid)
}

/// Snapshot the per-source bell counters and wake-classification
/// totals into a fixed-size array.  Returned tuple is
/// `(per_source_counts, bell_wakes, resync_wakes)`.  Used by the kdb
/// `bell-stats` op to render an attribution table.
pub fn bell_stats() -> ([u64; N_BELL_SOURCES], u64, u64) {
    let mut counts = [0u64; N_BELL_SOURCES];
    for (i, c) in BELL_RINGS_BY_SOURCE.iter().enumerate() {
        counts[i] = c.load(Ordering::Relaxed);
    }
    (
        counts,
        POLL_BELL_BELL_WAKES.load(Ordering::Relaxed),
        POLL_BELL_RESYNC_WAKES.load(Ordering::Relaxed),
    )
}
