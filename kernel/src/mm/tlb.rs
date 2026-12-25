//! Cross-CPU TLB shootdown and quarantine-free.
//!
//! When a PTE is *cleared*, *write-protected*, or otherwise has its
//! permissions tightened in one process address space, every CPU that
//! currently has that CR3 loaded — *or* might be about to load it — must
//! invalidate its TLB entries for the affected range.  Without that the
//! other CPUs continue to use a cached translation that points to a page
//! the kernel has just freed, write-protected, or remapped, producing
//! silent memory corruption or, when the physical frame is recycled, a
//! use-after-free that can manifest as an arbitrary GPF in the running
//! user code.
//!
//! This module implements the AstryxOS TLB shootdown protocol:
//!
//! 1. Every process address space tracks, in [`crate::proc::Process`], the
//!    set of CPUs that have its CR3 currently loaded (one bit per CPU in
//!    an `AtomicU64`).  The scheduler updates that bit on every CR3 load
//!    and unload (see [`note_cr3_load`] / [`note_cr3_unload`]).
//!
//! 2. The PTE-mutating site calls [`shootdown_range`] with `(cr3, start,
//!    end)`.  We snapshot the active-CPU mask for `cr3`, exclude the
//!    calling CPU, and for every remaining bit write a per-CPU shootdown
//!    payload slot, send an IPI on the reserved vector
//!    [`TLB_SHOOTDOWN_VECTOR`], and spin on the per-target `ack` flag
//!    with a microsecond-scale deadline.
//!
//! 3. The IPI handler [`handle_shootdown_ipi`] reads its own slot,
//!    invalidates every page in `[start, end)` if the slot's CR3 matches
//!    the currently active CR3 on that CPU, then bumps `ack`.
//!
//! The reserved LAPIC vector `0xF0` is below the LAPIC spurious-interrupt
//! cutoff (0xFF) and above every hardware-IRQ vector AstryxOS uses
//! (0x20..0x2F).  No other AstryxOS handler installs at 0xF0.  Per Intel
//! SDM Vol 3A §10.5.1 and §10.6.1, fixed-mode IPIs may target any
//! interrupt vector ≥ 16; vector 0xF0 satisfies that and matches the
//! convention used by other x86_64 kernels for cross-CPU TLB flushes.
//!
//! # Quarantine-free
//!
//! When a shootdown ACK times out, the physical frame cannot be returned
//! immediately to the PMM: one or more CPUs may still have a valid TLB
//! entry for the old virtual-to-physical mapping.  Freeing the frame now
//! allows the PMM to recycle it, producing a use-after-free whose symptom
//! is arbitrary data corruption at scattered user-code offsets.
//!
//! To eliminate this hazard, frames whose shootdown did not complete within
//! the ACK deadline are routed through [`quarantine_free`] instead of
//! `pmm::free_page`.  The quarantine defers the actual PMM release until
//! a *quiescent state* has been observed: every online CPU has passed
//! through at least one timer-ISR since the frame was enqueued.  Because
//! the timer ISR is delivered with interrupts disabled, it cannot be
//! delayed indefinitely by user code; any CPU-local TLB entry that was
//! stale at enqueue time will have been retired once [`on_cpu_tick`] runs
//! on that CPU.  [`on_cpu_tick`] issues an explicit CR3 reload
//! (`flush_tlb`) at the very start of each invocation, before it advances
//! the per-CPU tick stamp.  This guarantees that stale TLB entries are
//! purged on the tick event itself — not merely at some later context-switch
//! that may never occur if a compute-bound thread monopolises a vCPU across
//! many ticks.  Per Intel SDM Vol. 3A §4.10.4.1 (MOV to CR3), writing CR3
//! invalidates all TLB entries for the current PCID (AstryxOS uses PCID 0,
//! so this is a full TLB drop).
//!
//! The quiescent-state concept is analogous to the RCU grace-period used
//! in general read-copy-update literature (see McKenney, "Is Parallel
//! Programming Hard?", §B.5, publicly available).  Here, each CPU's timer
//! ISR is the "quiescent event" because it guarantees that any pre-ISR
//! TLB state has been superseded.
//!
//! Implementation uses a global fixed-size ring of (phys_addr, enqueue_tick)
//! pairs protected by a single spin mutex.  [`on_cpu_tick`] is called from
//! every CPU's timer ISR and drains entries whose enqueue tick is older than
//! the minimum per-CPU tick observed since the ring was last drained.  This
//! is conservative (may hold frames one extra tick) but is strictly safe.
//!
//! # Feature gating
//!
//! The full shootdown protocol is enabled by default but can be turned
//! off with `--features tlb-shootdown-off` for bisect/baseline use.
//! With the protocol disabled the API is reduced to a local-only
//! `invlpg` so single-CPU correctness is preserved.
//!
//! # Lock order
//!
//! `CR3_ACTIVE_CPUS` is a leaf lock; it must not be acquired while
//! holding any other kernel lock that another thread might acquire
//! across a syscall.  All operations on it are either bare atomic
//! ops on the per-CR3 mask or short critical sections that take the
//! map mutex and immediately drop it after returning a snapshot.  The one
//! exception is `PROCESS_TABLE`, held over a CR3 load and its bookkeeping
//! (`proc::enter_process_address_space`) and over the check that no CPU is left
//! on an address space about to be freed, this one leaving it if it must
//! (`proc::free_process_memory`), which orders the two; nothing takes
//! `PROCESS_TABLE` while holding this lock.
//!
//! `QUARANTINE.lock` is also a leaf lock for waiting acquirers.  It is
//! acquired only from [`quarantine_free`] (called from PTE-teardown paths,
//! thread context, interrupts enabled) and from [`on_cpu_tick`] (timer ISR).
//! Because thread context holds it with interrupts enabled, the ISR only ever
//! *tries* it, and while holding it only *tries* `PMM_LOCK` (through
//! `pmm::try_free_page`): an interrupt handler must never wait for a lock that
//! the code it interrupted on the same CPU may hold.  A failed try leaves the
//! due frames queued for the next tick.

extern crate alloc;

use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use spin::Mutex;

use crate::arch::x86_64::apic;

/// Reserved LAPIC vector for the cross-CPU TLB shootdown IPI.
///
/// Chosen so it sits above every hardware IRQ vector (0x20..0x2F)
/// AstryxOS routes through the IO-APIC, below the LAPIC spurious-
/// interrupt cutoff (0xFF), and clear of the syscall gates (0x2E,
/// 0x80).  See Intel SDM Vol 3A §10.6.1 (Interrupt Command Register).
pub const TLB_SHOOTDOWN_VECTOR: u8 = 0xF0;

/// Threshold (in pages) at and above which a range invalidation falls back
/// to a full TLB reload (write CR3) instead of per-page `invlpg`.  Any range
/// covering **more than** `FULL_FLUSH_PAGES_THRESHOLD` pages takes the
/// full-flush path; up to and including the threshold it remains a per-page
/// `invlpg` loop.  Mirrors the policy used by other x86_64 kernels;
/// `invlpg` per page costs ~100 cycles each so above this threshold a CR3
/// reload is cheaper than the loop.
const FULL_FLUSH_PAGES_THRESHOLD: usize = 32;

/// Per-CPU shootdown payload slot.
///
/// The IPI sender writes `cr3 / va_lo / va_hi`, then publishes the slot
/// to the target by setting `pending` to 1 and sending the IPI.  The
/// target reads the slot, performs the invalidation, and clears
/// `pending` to 0 — which the sender spins on.
struct ShootdownSlot {
    /// CR3 the shootdown is targeted at.  Stale TLB entries on a CPU
    /// that has since switched away from this CR3 will be evicted
    /// naturally on the next CR3 reload, so we only invalidate if the
    /// running CR3 still matches.
    cr3: AtomicU64,
    /// Inclusive lower bound of the virtual range, page-aligned.
    va_lo: AtomicU64,
    /// Exclusive upper bound of the virtual range, page-aligned.
    va_hi: AtomicU64,
    /// 1 while the slot holds an unacknowledged request, 0 otherwise.
    /// Sender writes 1 before signalling the IPI; handler clears to 0
    /// after performing the invalidation.
    pending: AtomicU8,
}

impl ShootdownSlot {
    const fn new() -> Self {
        Self {
            cr3: AtomicU64::new(0),
            va_lo: AtomicU64::new(0),
            va_hi: AtomicU64::new(0),
            pending: AtomicU8::new(0),
        }
    }
}

/// Per-CPU shootdown slots, indexed by `cpu_index()` (0..MAX_CPUS).
static SHOOTDOWN_SLOTS: [ShootdownSlot; apic::MAX_CPUS] =
    [const { ShootdownSlot::new() }; apic::MAX_CPUS];

/// Active-CPU mask keyed by CR3.  Each bit `i` is set when CPU `i` has
/// the indexed CR3 currently loaded.  Updated by [`note_cr3_load`] and
/// [`note_cr3_unload`] from the scheduler context-switch path.
///
/// The map is a leaf lock — never held across other kernel locks.
static CR3_ACTIVE_CPUS: Mutex<BTreeMap<u64, AtomicU64>> = Mutex::new(BTreeMap::new());

/// Statistic: number of shootdowns issued (sender side).
static STAT_SHOOTDOWNS_SENT: AtomicU64 = AtomicU64::new(0);

/// Statistic: number of IPIs delivered (sender side, target CPUs poked).
static STAT_IPIS_SENT: AtomicU64 = AtomicU64::new(0);

/// Statistic: number of IPIs that timed out waiting for ack.  A non-zero
/// value indicates a wedged CPU.
static STAT_ACK_TIMEOUTS: AtomicU64 = AtomicU64::new(0);

/// Statistic: number of shootdowns handled (receiver side).
static STAT_SHOOTDOWNS_HANDLED: AtomicU64 = AtomicU64::new(0);

/// Statistic: number of frames deferred through the quarantine-free path.
static STAT_QUARANTINE_DEFERRED: AtomicU64 = AtomicU64::new(0);

/// Statistic: number of frames actually released from the quarantine to PMM.
static STAT_QUARANTINE_RELEASED: AtomicU64 = AtomicU64::new(0);

/// Statistic: timer-tick drains that left due frames in the ring because
/// QUARANTINE or PMM_LOCK was held at the time (a later tick releases them).
static STAT_QUARANTINE_TICK_DEFERRED: AtomicU64 = AtomicU64::new(0);

/// Statistic: frames released early by `quarantine_free` because the ring was
/// full and their grace period had already passed (thread-context drain).
static STAT_QUARANTINE_OVERFLOW_DRAINED: AtomicU64 = AtomicU64::new(0);

/// Statistic: frames `quarantine_free` had to free immediately, without a
/// grace period, because the ring was full of entries not yet due.
static STAT_QUARANTINE_OVERFLOW_FREED: AtomicU64 = AtomicU64::new(0);

/// H2 diagnostic counter: number of times `shootdown_range_inner` returned
/// `true` (clean) but at least one target CPU had not yet set its per-CPU
/// `SHOOTDOWN_DONE_FLAGS` bit by the time the sender polled post-return.
///
/// A non-zero value is direct evidence that the protocol declares the
/// shootdown complete while the receiving CPU's `local_invlpg_range` may
/// not yet be committed to the hardware TLB, making the W215 frame-aliasing
/// class mechanically plausible.  Gated behind `#[cfg(feature = "firefox-test-core")]`.
#[cfg(feature = "firefox-test-core")]
pub(crate) static STAT_CLEAN_ACK_LATE: AtomicU64 = AtomicU64::new(0);

/// H2 diagnostic counter: number of times `shootdown_range_inner` returned
/// `false` (unclean → quarantine path).  Counts timed-out shootdowns routed
/// to quarantine — these never reach the done-flag poll.
/// Gated behind `#[cfg(feature = "firefox-test-core")]`.
#[cfg(feature = "firefox-test-core")]
pub(crate) static STAT_UNCLEAN_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Per-CPU "done" flag set by `handle_shootdown_ipi` immediately AFTER the
/// local invalidation completes.  The sender clears a CPU's slot to 0 before
/// publishing the IPI payload; the handler sets it to 1 after `invlpg`.
/// The sender reads these flags (Acquire) after observing `pending=0` (the
/// existing ack path) to verify that the invalidation actually ran, not merely
/// that the IPI was received.
///
/// Addressing: indexed by `cpu_index()`.  One `AtomicU8` per slot (same width
/// as `ShootdownSlot::pending`); natural alignment guarantees no false sharing
/// with the payload fields.
///
/// Only materialised under `firefox-test`; in production the slot's `pending`
/// flag is the sole synchronisation point and carries no extra overhead.
#[cfg(feature = "firefox-test-core")]
static SHOOTDOWN_DONE_FLAGS: [AtomicU8; apic::MAX_CPUS] =
    [const { AtomicU8::new(0) }; apic::MAX_CPUS];

/// Per-CPU "deferred force-flush" request, indexed by `cpu_index()`.
///
/// Set to 1 by a *sender* that timed out waiting for this CPU to acknowledge a
/// shootdown (the target was IF-masked in a critical section that is neither the
/// ack-spin nor able to take the `TLB_SHOOTDOWN_VECTOR` IPI).  A timed-out
/// shootdown abandons its per-CPU slot, so when the masked CPU later becomes
/// serviceable and takes some *other* IPI, the slot no longer names the range
/// that was abandoned — the stale TLB entry for that range would otherwise
/// survive until the next CR3 reload (context switch or timer tick).
///
/// On a CPU whose LAPIC periodic timer has gone silent (a KVM failure mode),
/// the per-tick `on_cpu_tick` full flush never runs, so that fallback is
/// *unavailable* for exactly the CPU most likely to be the timeout target.
/// Without an explicit retirement the stale-but-present entry persists until
/// the CPU happens to reload CR3 — and x86-64 does **not** re-fault a
/// present-but-stale TLB entry (Intel SDM Vol. 3A §4.10.2.3), so the CPU
/// silently reads the old frame: a wrong-content read (a CoW page whose private
/// copy it never saw, a make-writable transition, an `mprotect` permission
/// change, a MAP_SHARED write-through, a shm detach), surfacing as a torn
/// object or a not-present read of an apparently-present code page.
///
/// The flag is drained — a full TLB flush via CR3 reload, then clear — by
/// [`drain_pending_force_flush`], called from [`handle_shootdown_ipi`] (the
/// frequent serviceable point a dead-timer CPU reaches whenever it next takes a
/// shootdown IPI) and from [`on_cpu_tick`].  Whichever the CPU reaches first
/// retires the stale entry, bounding the staleness window to "until the masked
/// CPU is next interruptible" rather than "until the masked CPU's possibly-dead
/// timer next fires".
///
/// Per Intel SDM Vol. 3A §4.10.4.1 (MOV to CR3 invalidates all non-global TLB
/// entries; AstryxOS uses PCID 0 so this is a complete drop) the flush is
/// strictly conservative: it retires *every* entry on the CPU, so it covers the
/// abandoned range regardless of which range the timeout was for.
static FORCE_FLUSH_PENDING: [AtomicU8; apic::MAX_CPUS] =
    [const { AtomicU8::new(0) }; apic::MAX_CPUS];

/// Statistic: number of deferred force-flush requests posted (sender side, one
/// per unacked target CPU per timeout).
static STAT_FORCE_FLUSH_POSTED: AtomicU64 = AtomicU64::new(0);

/// Statistic: number of deferred force-flushes actually serviced (target side).
static STAT_FORCE_FLUSH_SERVICED: AtomicU64 = AtomicU64::new(0);

// ── Quarantine-free ring ─────────────────────────────────────────────────────
//
// Physical frames that cannot be immediately returned to the PMM because
// their TLB shootdown timed out are placed here.  A frame is only returned
// to the PMM once every online CPU has passed through a timer ISR since the
// frame was enqueued (the "quiescent-state" condition).
//
// Implementation notes:
//   - Fixed capacity (256 entries) chosen to exceed the maximum number of
//     frames that can accumulate between two consecutive timer ticks at the
//     current shootdown rate.  If the ring fills, the frame is freed
//     immediately (a deliberate leak of the safety property under extreme
//     memory pressure — a stale TLB hit is very unlikely at that point
//     because the quiescent-state condition will have been met for most
//     entries before we reach capacity).
//   - A single spin mutex protects the ring.  Contention is bounded:
//     `quarantine_free` is called from syscall/fault paths (not hot-path
//     unless timeouts are frequent), and `on_cpu_tick` drains the ring
//     at most once every ~10 ms per CPU.
//   - The enqueue tick is compared against the *per-CPU minimum* of the
//     tick at which each CPU last ran its timer ISR.  An entry is safe to
//     release when `min_cpu_tick > entry.enqueue_tick`.

/// Maximum entries in the quarantine ring.
const QUARANTINE_CAPACITY: usize = 256;

/// Most due entries `quarantine_free` releases from a full ring in one call.
const QUARANTINE_OVERFLOW_DRAIN_BATCH: usize = 32;

/// One quarantined frame entry.
#[derive(Copy, Clone)]
struct QuarantineEntry {
    /// Physical address of the frame held in quarantine.
    phys: u64,
    /// Value of the global `TICK_COUNT` when this entry was enqueued.
    enqueue_tick: u64,
}

/// The quarantine ring buffer.
struct QuarantineRing {
    entries: [QuarantineEntry; QUARANTINE_CAPACITY],
    /// Number of valid entries (head always at 0, tail at `len`).
    len: usize,
}

impl QuarantineRing {
    const fn new() -> Self {
        Self {
            entries: [QuarantineEntry { phys: 0, enqueue_tick: 0 }; QUARANTINE_CAPACITY],
            len: 0,
        }
    }
}

/// Spin lock around the quarantine ring.  Thread context takes it with
/// interrupts enabled, so interrupt context may only [`try_lock`] it.  In test
/// builds it records the holding CPU, and a waiting [`lock`] by a CPU that
/// already holds it (an interrupt landing on a holder) stops with a named
/// panic instead of spinning forever.
///
/// [`lock`]: QuarantineLock::lock
/// [`try_lock`]: QuarantineLock::try_lock
struct QuarantineLock {
    ring: Mutex<QuarantineRing>,
    #[cfg(feature = "test-mode")]
    owner_cpu: AtomicUsize,
}

/// Guard for [`QUARANTINE`].  Clears the test-build owner record before the
/// inner guard releases the lock (a `Drop` body runs before its fields drop).
struct QuarantineGuard {
    inner: spin::MutexGuard<'static, QuarantineRing>,
}

impl core::ops::Deref for QuarantineGuard {
    type Target = QuarantineRing;
    fn deref(&self) -> &QuarantineRing { &self.inner }
}

impl core::ops::DerefMut for QuarantineGuard {
    fn deref_mut(&mut self) -> &mut QuarantineRing { &mut self.inner }
}

impl Drop for QuarantineGuard {
    fn drop(&mut self) {
        #[cfg(feature = "test-mode")]
        QUARANTINE.owner_cpu.store(usize::MAX, Ordering::Release);
    }
}

impl QuarantineLock {
    #[inline(always)]
    fn guard(&'static self, inner: spin::MutexGuard<'static, QuarantineRing>) -> QuarantineGuard {
        #[cfg(feature = "test-mode")]
        self.owner_cpu.store(apic::cpu_index(), Ordering::Release);
        QuarantineGuard { inner }
    }

    /// Take the ring lock, waiting if another CPU holds it.  Thread context only.
    fn lock(&'static self) -> QuarantineGuard {
        #[cfg(feature = "test-mode")]
        {
            let cpu = apic::cpu_index();
            if self.owner_cpu.load(Ordering::Acquire) == cpu {
                panic!(
                    "[TLB/QUARANTINE/SELF-DEADLOCK] cpu {} tried to take the quarantine \
                     lock while already holding it; an interrupt-context caller must use try_lock",
                    cpu,
                );
            }
        }
        self.guard(self.ring.lock())
    }

    /// Take the ring lock only if it is free right now.  Never waits.
    fn try_lock(&'static self) -> Option<QuarantineGuard> {
        self.ring.try_lock().map(|g| self.guard(g))
    }
}

/// Global quarantine ring.
static QUARANTINE: QuarantineLock = QuarantineLock {
    ring: Mutex::new(QuarantineRing::new()),
    #[cfg(feature = "test-mode")]
    owner_cpu: AtomicUsize::new(usize::MAX),
};

/// Per-CPU tick stamp: the global tick value the last time each CPU ran its
/// timer ISR.  Used by [`on_cpu_tick`] to compute the quiescent-state minimum.
static CPU_LAST_TICK: [AtomicU64; apic::MAX_CPUS] =
    [const { AtomicU64::new(0) }; apic::MAX_CPUS];

/// Current depth of the quarantine ring (approximate — for diagnostics).
static STAT_QUARANTINE_DEPTH: AtomicUsize = AtomicUsize::new(0);

/// Lightweight running-on-AP guard for the early-boot window.  Set to
/// true once the scheduler has begun migrating threads onto APs; before
/// that, only the BSP exists and a local `invlpg` is sufficient.
static SMP_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Mark the system as having ≥2 active CPUs.  Called from [`apic::start_aps`]
/// after all APs are online as a belt-and-braces backstop.  In practice each
/// AP flips the flag itself via [`mark_self_smp_online`] before it enables
/// interrupts, so by the time `start_aps` returns the flag is already set.
/// Before this is set, [`shootdown_range`] short-circuits to a local-only
/// `invlpg` since no other CPU can be touching the TLB.
pub fn mark_smp_active() {
    SMP_ACTIVE.store(true, Ordering::Release);
}

/// Called from each AP on its own entry path immediately before it enables
/// interrupts and joins the scheduler.  Flips the global SMP_ACTIVE flag
/// so that subsequent [`shootdown_range`] calls — including ones issued
/// from the BSP while later APs are still booting — emit IPIs to this CPU
/// instead of short-circuiting to a local-only `invlpg`.
///
/// The previous design only set `SMP_ACTIVE` once `start_aps` had finished
/// bringing up every AP.  That left a per-AP window between
/// "AP records its CR3 via `note_cr3_load`" and "BSP flips the global
/// flag" during which a shootdown from the BSP for an address space this
/// AP had loaded would silently miss this CPU.  Having each AP set the
/// flag itself, after its CR3 bookkeeping and IDT are live, closes that
/// window without changing the BSP-side call.  Multiple concurrent flips
/// are harmless (idempotent monotonic store).
pub fn mark_self_smp_online() {
    SMP_ACTIVE.store(true, Ordering::Release);
}

/// Record that this CPU has just loaded `cr3`.  Called from the
/// scheduler immediately AFTER the `mov cr3` instruction completes —
/// the bit must only be set when the CR3 is actually live, so that a
/// shootdown sent in the window between "set bit" and "load CR3" cannot
/// race past us.
pub fn note_cr3_load(cr3: u64) {
    if cr3 == 0 {
        return;
    }
    let cpu = apic::cpu_index();
    if cpu >= apic::MAX_CPUS {
        return;
    }
    let mask = 1u64 << (cpu as u64);
    let mut map = CR3_ACTIVE_CPUS.lock();
    let entry = map
        .entry(cr3)
        .or_insert_with(|| AtomicU64::new(0));
    entry.fetch_or(mask, Ordering::AcqRel);
}

/// Record that this CPU has just left `cr3` (i.e. is about to switch
/// to a different one).  Called from the scheduler immediately BEFORE
/// the `mov cr3` that loads the new value — the bit must be cleared
/// while the CR3 is still live, so that a concurrent shootdown finds
/// the old CR3's mask consistent with the TLB state.
pub fn note_cr3_unload(cr3: u64) {
    if cr3 == 0 {
        return;
    }
    let cpu = apic::cpu_index();
    if cpu >= apic::MAX_CPUS {
        return;
    }
    let mask = !(1u64 << (cpu as u64));
    let map = CR3_ACTIVE_CPUS.lock();
    if let Some(entry) = map.get(&cr3) {
        entry.fetch_and(mask, Ordering::AcqRel);
    }
}

/// Remove all tracking state for `cr3`.  Called from
/// [`crate::proc::free_user_page_tables`] once the address space has
/// been torn down: no CPU can have it loaded any longer, so the
/// associated bitmask is no longer meaningful.
///
/// In debug builds this asserts that the active-CPU mask is zero —
/// i.e. that every CPU which ever ran on `cr3` has since called
/// `note_cr3_unload(cr3)`.  A non-zero mask at forget time indicates a
/// missing `note_cr3_unload` somewhere in the scheduler path, which
/// would leave a stale bit pointing at this freed CR3 and could cause
/// a later `shootdown_range` to target a CPU that has long since
/// switched away — pessimal but not catastrophic, since the IPI
/// handler's running-CR3 check rejects the stale invalidation.  We
/// still want this caught in tests rather than allowed to drift.
pub fn forget_cr3(cr3: u64) {
    if cr3 == 0 {
        return;
    }
    debug_assert_eq!(
        snapshot_active_mask(cr3),
        0,
        "forget_cr3({:#x}) called with non-zero active-CPU mask — a CPU \
         is still bookkept as running on this CR3 (missing note_cr3_unload)",
        cr3,
    );
    let mut map = CR3_ACTIVE_CPUS.lock();
    map.remove(&cr3);
}

/// Snapshot the active-CPU mask for `cr3`.  Returns 0 if `cr3` is not
/// tracked (e.g. kernel CR3, or an address space that has never been
/// scheduled).
fn snapshot_active_mask(cr3: u64) -> u64 {
    if cr3 == 0 {
        return 0;
    }
    let map = CR3_ACTIVE_CPUS.lock();
    map.get(&cr3)
        .map(|m| m.load(Ordering::Acquire))
        .unwrap_or(0)
}

/// Returns true if `cr3` is currently loaded on any CPU **other than** the
/// caller's.  Used by process teardown to wait for an address space to drain
/// off every other CPU before freeing its page tables: a sibling thread —
/// force-marked `Dead` by `exit_group` but still physically executing on
/// another CPU (e.g. in user mode, or mid-`#PF`) — still has that CR3 loaded,
/// and freeing the tables under it is a use-after-free (its next PTE walk or
/// `SYSRETQ` lands on freed frames; Intel SDM Vol. 3A §4.10).  The caller's own
/// CPU is excluded so a teardown thread never waits on itself.
///
/// Acquires only the leaf `CR3_ACTIVE_CPUS` lock — the caller MUST NOT hold any
/// other lock than `PROCESS_TABLE` across this, per the module lock order.
pub fn cr3_active_on_other_cpu(cr3: u64) -> bool {
    let self_mask = 1u64 << (apic::cpu_index() as u64);
    (snapshot_active_mask(cr3) & !self_mask) != 0
}

/// Public snapshot of the per-CPU active-CPU bitmask for `cr3` (bit `n` set ⇒
/// CPU `n` is bookkept as currently running on `cr3`).  Returns 0 for an
/// untracked `cr3`.  Intended for diagnostics that need to name *which* CPUs a
/// teardown is waiting on — e.g. the `free_process_memory` CR3-drain warning —
/// rather than just the boolean any-other-CPU predicate above.
pub fn active_cpu_mask(cr3: u64) -> u64 {
    snapshot_active_mask(cr3)
}

/// Local `invlpg` over `[va_lo, va_hi)`.  Used by both the sender and
/// the IPI handler.
#[inline]
fn local_invlpg_range(va_lo: u64, va_hi: u64) {
    let lo = va_lo & !0xFFFu64;
    let hi = (va_hi + 0xFFF) & !0xFFFu64;
    let pages = ((hi.saturating_sub(lo)) >> 12) as usize;
    if pages > FULL_FLUSH_PAGES_THRESHOLD {
        // Large range — full TLB flush via CR3 reload is cheaper than
        // hundreds of invlpg.  Intel SDM Vol 3A §4.10.4.1: MOV to CR3
        // invalidates all TLB entries for the current process (but
        // preserves PCID-tagged entries — AstryxOS doesn't use PCID, so
        // this is a full TLB drop).
        crate::mm::vmm::flush_tlb();
        return;
    }
    let mut p = lo;
    while p < hi {
        crate::mm::vmm::invlpg(p);
        p += 0x1000;
    }
}

/// Shoot down TLB entries for `[va_lo, va_hi)` in the address space
/// identified by `cr3` on every CPU that currently has that CR3 loaded
/// (other than the calling CPU).  Always performs a local invalidation
/// on the calling CPU.
///
/// # Return value
///
/// Returns `true` if every targeted CPU acknowledged the shootdown IPI
/// within the deadline.  Returns `false` if one or more CPUs timed out.
///
/// **Critical**: when this function returns `false`, any physical frames
/// that were freed by PTE-clearing operations in the same batch MUST be
/// routed through [`quarantine_free`] rather than `pmm::free_page`.  A
/// timed-out CPU may still hold a valid TLB entry for the freed virtual
/// address, and recycling the frame immediately would allow that CPU to
/// read or write the new owner's content through the stale mapping —
/// a silent use-after-free.  [`quarantine_free`] defers the actual PMM
/// release until all CPUs have passed through a quiescent state (one
/// timer-ISR each), guaranteeing every stale TLB entry has been retired.
///
/// Callers that do not free physical pages (e.g. write-protect for CoW,
/// mapping permission tightening) may safely ignore the return value.
///
/// # When to call
///
/// Call this whenever a PTE is *cleared*, has its permissions *tightened*
/// (e.g. RW → RO during CoW write-protect), or is otherwise rewritten in
/// a way that demands the old translation be invalidated on every CPU
/// that might still hold it.  Installing a new mapping over a not-present
/// PTE does *not* require shootdown — there is no stale entry to evict —
/// and is left as a plain local `invlpg`.
pub fn shootdown_range(cr3: u64, va_lo: u64, va_hi: u64) -> bool {
    #[cfg(feature = "test-mode")]
    crate::syscall::map_fixed_test_hook::run(
        &crate::syscall::map_fixed_test_hook::IN_FLUSH, va_lo, va_hi - va_lo);

    // Always do the local invalidation first.  This handles the common
    // single-CPU case at the cost of one extra invlpg on a 2+ CPU system,
    // which is negligible compared to the IPI cost.
    local_invlpg_range(va_lo, va_hi);

    // If SMP is not yet active, no other CPU can hold the TLB.
    if !SMP_ACTIVE.load(Ordering::Acquire) {
        return true;
    }

    // The protocol-off feature flag lets a bisect/baseline keep the
    // local invlpg but skip the cross-CPU work.
    #[cfg(feature = "tlb-shootdown-off")]
    return true;

    #[cfg(not(feature = "tlb-shootdown-off"))]
    shootdown_range_inner(cr3, va_lo, va_hi)
}

/// Inner implementation of the cross-CPU shootdown protocol.
///
/// Separated so the `#[cfg(feature = "tlb-shootdown-off")]` early-return
/// above does not conflict with a function-level `#[cfg(...)]` attribute.
#[cfg(not(feature = "tlb-shootdown-off"))]
fn shootdown_range_inner(cr3: u64, va_lo: u64, va_hi: u64) -> bool {
    let self_cpu = apic::cpu_index();
    if self_cpu >= apic::MAX_CPUS {
        return true;
    }
    let self_mask = 1u64 << (self_cpu as u64);

    let targets = snapshot_active_mask(cr3) & !self_mask;
    if targets == 0 {
        return true;
    }

    STAT_SHOOTDOWNS_SENT.fetch_add(1, Ordering::Relaxed);

    // Order the caller's PTE writes (write-back cacheable memory)
    // against the upcoming payload Release-store and the LAPIC IPI
    // MMIO write.  Per Intel SDM Vol 3A §4.10.4.2 (TLB shootdown
    // protocol) and §8.2.5 (memory-ordering instructions), MFENCE
    // serializes all prior loads and stores (including WB writes
    // to the page-table memory the caller has just mutated) with
    // respect to all later loads and stores from this processor.
    // Without it, the architectural memory-order rules allow the
    // PTE store to be globally visible after the slot Release-store
    // — so a target CPU could observe `pending = 1`, acquire the
    // payload, run `invlpg`, and STILL walk a stale PTE if the
    // PTE update has not yet drained.  The slot's own Release fence
    // orders the slot fields against `pending = 1`, but Release
    // does NOT order earlier WB stores against the IPI MMIO write.
    // MFENCE here, before the payload publish, plugs that gap for
    // every target CPU in one shot.
    core::sync::atomic::fence(Ordering::SeqCst);

    // Per Intel SDM Vol 3A §10.6.1, a fixed-mode IPI's delivery
    // status is reflected in ICR_LO bit 12.  send_ipi() already
    // waits for that bit to clear before returning, so we know the
    // IPI has been accepted by the target's LAPIC by the time we
    // begin spinning on ack.  See apic.rs::send_ipi.

    // Publish payloads to every target slot BEFORE any IPI is sent.
    // Each slot is single-writer (only this sender for the duration
    // of the protocol) and single-reader (only the target CPU).
    let mut t = targets;
    while t != 0 {
        let bit = t.trailing_zeros() as usize;
        t &= t - 1;
        if bit >= apic::MAX_CPUS {
            continue;
        }
        let slot = &SHOOTDOWN_SLOTS[bit];
        slot.cr3.store(cr3, Ordering::Relaxed);
        slot.va_lo.store(va_lo, Ordering::Relaxed);
        slot.va_hi.store(va_hi, Ordering::Relaxed);
        // H2 diagnostic: clear the done flag before publishing the
        // payload so the handler's subsequent store of 1 is
        // unambiguously for *this* shootdown, not a residual from a prior
        // one.  Must precede the Release-store of pending below.
        #[cfg(feature = "firefox-test-core")]
        SHOOTDOWN_DONE_FLAGS[bit].store(0, Ordering::Release);
        // pending=1 must be the LAST write so the handler sees a
        // fully-published payload.  Release pairs with Acquire in
        // the handler.
        slot.pending.store(1, Ordering::Release);
    }

    // Now signal every target.  Doing this AFTER the payload writes
    // guarantees that when the handler observes pending=1 it can
    // also see the corresponding cr3/va_lo/va_hi.
    let mut t = targets;
    while t != 0 {
        let bit = t.trailing_zeros() as usize;
        t &= t - 1;
        if bit >= apic::MAX_CPUS {
            continue;
        }
        apic::send_ipi(bit as u8, TLB_SHOOTDOWN_VECTOR);
        STAT_IPIS_SENT.fetch_add(1, Ordering::Relaxed);
    }

    // Spin on ack from each target.  Bounded so a wedged CPU (e.g. a
    // KVM vCPU that is host-descheduled during a long critical section)
    // does not deadlock the whole kernel.  The bound is ~10 ms at 1 GHz
    // — about 1 000× larger than the previous 1 ms budget — to cover
    // realistic KVM vCPU scheduling jitter without risking indefinite
    // spin.  Per Intel SDM Vol. 3A §10.6.1, IPI delivery to a wedged
    // or powered-down CPU must be handled by the sender; this bound
    // provides that guarantee.
    const ACK_BOUND: u32 = 10_000_000;
    let mut remaining = targets;
    let mut iters: u32 = 0;
    while remaining != 0 && iters < ACK_BOUND {
        let mut still = 0u64;
        let mut r = remaining;
        while r != 0 {
            let bit = r.trailing_zeros() as usize;
            r &= r - 1;
            if bit >= apic::MAX_CPUS {
                continue;
            }
            if SHOOTDOWN_SLOTS[bit].pending.load(Ordering::Acquire) != 0 {
                still |= 1u64 << (bit as u64);
            }
        }
        remaining = still;
        if remaining == 0 {
            break;
        }
        // Reentrancy: we are about to keep spinning with interrupts disabled
        // (a shootdown issues from inside an IF-masked #PF / mm critical
        // section).  A peer CPU may be concurrently spinning on OUR ack for a
        // shootdown it sent to us; because IF=0 keeps the 0xF0 IPI pending in the
        // IRR (Intel SDM Vol. 3A §10.6.1) the ISR cannot run, so that incoming
        // request would go unserviced until we return and re-enable interrupts.
        // If the peer is likewise IF-masked in ITS own shootdown, both sides
        // spin to the full `ACK_BOUND` — a cross-CPU shootdown mutual livelock.
        // Service our own incoming slot here so the peer's ack completes and it
        // can in turn service ours.  `self_cpu` is disjoint from `targets`
        // (targets excludes self_mask), so this touches a different slot than the
        // poll above; the routine is lock-free and EOI-free (safe under IF=0),
        // and finds `pending == 0` cheaply on the common no-incoming iteration.
        service_incoming_shootdown_and_drain(self_cpu);
        core::hint::spin_loop();
        iters += 1;
    }

    if remaining != 0 {
        // One or more targets did not ack in time.  Clear the
        // unacknowledged slots so they don't trip a later shootdown.
        // The caller MUST route any affected frames through
        // `quarantine_free` rather than `pmm::free_page` directly.
        // This function records the timeout and returns false; the
        // caller's free loop checks the return value.
        let timeout_count = STAT_ACK_TIMEOUTS.fetch_add(1, Ordering::Relaxed) + 1;
        let mut tgt_count = 0u32;
        let mut r = remaining;
        while r != 0 {
            let bit = r.trailing_zeros() as usize;
            r &= r - 1;
            if bit >= apic::MAX_CPUS {
                continue;
            }
            SHOOTDOWN_SLOTS[bit].pending.store(0, Ordering::Release);
            tgt_count += 1;
        }
        // Post a deferred force-flush to every CPU that did not ack.  The slot
        // we just cleared no longer names the abandoned range, so when this
        // masked target later becomes serviceable it must retire the stale
        // entry explicitly — otherwise (x86-64 does NOT re-fault a present-but-
        // stale TLB entry, Intel SDM Vol. 3A §4.10.2.3) it silently reads the
        // old frame for a CoW / make-writable / mprotect / MAP_SHARED
        // write-through / shm-detach transition: a wrong-content read.
        // Frame-FREEING callers additionally route the affected frame through
        // `quarantine_free` (return value below); this force-flush makes the
        // NON-freeing callers (which ignore the return value) equally safe.
        post_force_flush(remaining);
        crate::serial_println!(
            "[TLB/TIMEOUT] cpu={} target_mask={:#x} unacked_cpus={} \
             va=[{:#x}..{:#x}) iters={} total_timeouts={}",
            self_cpu, remaining, tgt_count,
            va_lo, va_hi, iters, timeout_count,
        );
        // H2 diagnostic: count this unclean shootdown for baseline comparison
        // with CLEAN_ACK_LATE.
        #[cfg(feature = "firefox-test-core")]
        STAT_UNCLEAN_TOTAL.fetch_add(1, Ordering::Relaxed);
        return false;
    }

    // All targets acked (pending cleared).  Poll the done flags to verify
    // that the local invalidation actually committed on each target CPU —
    // not merely that the IPI was received and the slot was acknowledged.
    // Per Intel SDM Vol. 3A §4.10.4.2, the `invlpg` must complete before
    // the handler clears pending (the AcqRel compare_exchange in
    // `handle_shootdown_ipi` provides that ordering guarantee relative to
    // the pending clear); the done flag provides a second, independent
    // readback point that is set AFTER the invalidation instruction
    // completes, giving us a measurement of whether the two signals race.
    #[cfg(feature = "firefox-test-core")]
    {
        // Brief spin on the done flags: 4000 iterations ≈ a few µs, far
        // cheaper than the ACK_BOUND above, but enough to cover any IPI
        // delivery jitter between `pending=0` and the done flag store.
        let mut late_mask: u64 = targets;
        for _ in 0..4_000u32 {
            let mut still = 0u64;
            let mut r = late_mask;
            while r != 0 {
                let bit = r.trailing_zeros() as usize;
                r &= r - 1;
                if bit < apic::MAX_CPUS
                    && SHOOTDOWN_DONE_FLAGS[bit].load(Ordering::Acquire) == 0
                {
                    still |= 1u64 << (bit as u64);
                }
            }
            late_mask = still;
            if late_mask == 0 { break; }
            core::hint::spin_loop();
        }
        if late_mask != 0 {
            // At least one CPU cleared pending but has not yet stored
            // done=1.  The shootdown was declared clean prematurely.
            let total = STAT_CLEAN_ACK_LATE.fetch_add(1, Ordering::Relaxed) + 1;
            // Collect the late CPU list for the log line (max 8 entries).
            let mut late_cpus = [0u8; 8];
            let mut nlate = 0usize;
            let mut r = late_mask;
            while r != 0 && nlate < 8 {
                let bit = r.trailing_zeros() as usize;
                r &= r - 1;
                late_cpus[nlate] = bit as u8;
                nlate += 1;
            }
            crate::serial_println!(
                "[TLB/CLEAN-ACK-LATE] cr3={:#x} late_cpus={:?} count_total={}",
                cr3, &late_cpus[..nlate], total
            );
        }
    }

    true
}

/// Single-page convenience wrapper around [`shootdown_range`].
///
/// Returns `true` if the shootdown completed without any ACK timeouts;
/// see [`shootdown_range`] for the significance of the return value.
#[inline]
pub fn shootdown_page(cr3: u64, va: u64) -> bool {
    let lo = va & !0xFFFu64;
    shootdown_range(cr3, lo, lo + 0x1000)
}

/// Convenience wrapper for the "all of the user half" shootdown that
/// process-teardown sites need.  Covers the canonical lower-half VA
/// range `[0, 0x0000_8000_0000_0000)`.  Page-count above the
/// `FULL_FLUSH_PAGES_THRESHOLD` so it always takes the CR3-reload
/// (full TLB flush) fast path on every receiving CPU.
///
/// Returns `true` if all CPUs acknowledged within the deadline.  See
/// [`shootdown_range`] for the importance of the return value when
/// physical frames are being freed alongside the shootdown.
#[inline]
pub fn shootdown_full_user(cr3: u64) -> bool {
    shootdown_range(cr3, 0, 0x0000_8000_0000_0000)
}

// ── Quarantine-free API ──────────────────────────────────────────────────────

/// Defer the release of physical frame `phys` to the PMM until a
/// quiescent state has been observed on every online CPU.
///
/// Use this instead of `pmm::free_page` when a TLB shootdown for the
/// virtual-to-physical mapping of `phys` may not have reached every CPU
/// (i.e. [`shootdown_range`] returned `false`).  This guarantees that no
/// CPU can reach `phys` through a stale TLB entry after it is returned
/// to the PMM, preventing use-after-free aliasing.
///
/// # Quiescent state
///
/// A CPU is considered to have passed through a quiescent state once it
/// has executed its timer ISR at least one tick after `quarantine_free`
/// was called.  [`on_cpu_tick`] performs an explicit CR3 reload
/// (`flush_tlb`) at the very start of each invocation, before it
/// advances the per-CPU tick stamp.  This means that by the time a
/// CPU's `CPU_LAST_TICK` entry is updated to reflect tick `T`, that CPU
/// has already executed a full TLB flush — so any stale TLB entry for a
/// VA whose frame was enqueued at or before tick `T` has been retired.
/// The grace-period invariant therefore holds even when a compute-bound
/// thread monopolises a vCPU across many ticks without triggering a
/// context-switch.  Per Intel SDM Vol. 3A §4.10.4.1, a MOV to CR3
/// invalidates all non-global TLB entries (AstryxOS uses PCID 0, so
/// this is a complete flush).
///
/// # Overflow behaviour
///
/// The quarantine ring has capacity for [`QUARANTINE_CAPACITY`] frames.
/// If the ring is full when `quarantine_free` is called, it first releases
/// up to [`QUARANTINE_OVERFLOW_DRAIN_BATCH`] entries whose grace period has
/// already passed (the timer-tick drain may have deferred them because a lock
/// was busy).  Only if none are due is the frame freed immediately.  This degrades gracefully under extreme memory
/// pressure: the quiescent-state guarantee is lost for that one frame,
/// but the alternative (blocking the caller) would cause a deadlock in
/// the free path.  Under normal workloads the ring depth never exceeds a
/// handful of entries.
pub fn quarantine_free(phys: u64) {
    if phys == 0 {
        return;
    }
    let tick = crate::arch::x86_64::irq::TICK_COUNT
        .load(Ordering::Relaxed);

    // Due entries taken out of a full ring, freed below after the ring lock is
    // dropped.  Bounded so this path stays cheap on the kernel stack.
    let mut to_free = [0u64; QUARANTINE_OVERFLOW_DRAIN_BATCH];
    let mut nfree = 0usize;
    let full: bool;
    {
        let mut ring = QUARANTINE.lock();
        if ring.len == QUARANTINE_CAPACITY {
            // The timer-tick drain defers whenever a lock is busy, so the ring
            // can fill with entries whose grace period has already passed.
            // This is thread context and may wait for PMM_LOCK, so release
            // those first (oldest first, the rest keep their order) instead of
            // giving up the grace period for the new frame.
            let min_tick = quarantine_min_tick();
            let mut keep = 0usize;
            for i in 0..ring.len {
                let e = ring.entries[i];
                if e.enqueue_tick < min_tick && nfree < QUARANTINE_OVERFLOW_DRAIN_BATCH {
                    to_free[nfree] = e.phys;
                    nfree += 1;
                } else {
                    ring.entries[keep] = e;
                    keep += 1;
                }
            }
            ring.len = keep;
        }
        if ring.len < QUARANTINE_CAPACITY {
            // Store the index in a local to avoid simultaneous mutable+immutable
            // borrow of `ring` through `ring.entries[ring.len]`.
            let idx = ring.len;
            ring.entries[idx] = QuarantineEntry { phys, enqueue_tick: tick };
            ring.len += 1;
            STAT_QUARANTINE_DEPTH.store(ring.len, Ordering::Relaxed);
            full = false;
        } else {
            full = true;
        }
    } // release QUARANTINE lock

    for &p in &to_free[..nfree] {
        crate::mm::pmm::free_page(p);
    }
    if nfree > 0 {
        STAT_QUARANTINE_OVERFLOW_DRAINED.fetch_add(nfree as u64, Ordering::Relaxed);
        STAT_QUARANTINE_RELEASED.fetch_add(nfree as u64, Ordering::Relaxed);
    }

    if full {
        // Ring full of entries still inside their grace period — free
        // immediately rather than blocking.
        STAT_QUARANTINE_OVERFLOW_FREED.fetch_add(1, Ordering::Relaxed);
        crate::serial_println!(
            "[TLB/QUARANTINE] ring full; freeing phys={:#x} immediately (grace-period not guaranteed)",
            phys,
        );
        crate::mm::pmm::free_page(phys);
    } else {
        STAT_QUARANTINE_DEFERRED.fetch_add(1, Ordering::Relaxed);
    }
}

/// Per-CPU tick notification.  Must be called from every CPU's timer ISR
/// (via [`crate::arch::x86_64::irq::timer_tick`]) to advance the
/// quarantine grace-period tracking.
///
/// At the very start of each invocation, this function performs an explicit
/// full TLB flush (CR3 reload) on the calling CPU.  This flush happens
/// *before* the per-CPU tick stamp is recorded, so the grace-period
/// invariant is genuine: by the time `CPU_LAST_TICK[cpu]` is updated to
/// `current_tick`, all stale TLB entries on this CPU have already been
/// retired.  Without this flush the grace period relied solely on
/// context-switch CR3 reloads, which are never issued when a single
/// compute-bound thread runs uncontested across many ticks — exactly the
/// Firefox workload profile that triggered the W215 page-aliasing fault.
///
/// Cost: one CR3 reload per timer tick per CPU (~30 cycles at 100 Hz =
/// ~0.001% of CPU time).  This is negligible in any workload that involves
/// real user code.
///
/// Minimum per-CPU tick stamp across all online CPUs.  Any quarantine entry
/// whose `enqueue_tick` is below it is safe to release: every CPU has passed
/// through at least one timer ISR (and its CR3 reload) after it was enqueued,
/// so any TLB entry for the freed VA has been retired.
fn quarantine_min_tick() -> u64 {
    let ncpus = (apic::cpu_count() as usize).min(apic::MAX_CPUS).max(1);
    (0..ncpus)
        .map(|i| CPU_LAST_TICK[i].load(Ordering::Relaxed))
        .min()
        .unwrap_or(0)
}

/// Records this CPU's current tick and, if all online CPUs have ticked
/// past the earliest entry's enqueue tick, drains those entries to PMM.
pub fn on_cpu_tick(current_tick: u64) {
    // Drain this CPU's TLB before recording the tick stamp.  The order is
    // critical: the grace-period guarantee is "every CPU has flushed its
    // TLB since the frame was enqueued".  The flush must precede the stamp
    // update so that the min-tick calculation in the drain loop sees a
    // value that reflects a post-flush state.  Per Intel SDM Vol. 3A
    // §4.10.4.1, MOV to CR3 invalidates all non-global TLB entries; since
    // AstryxOS does not use PCID, this is a complete TLB drop.
    crate::mm::vmm::flush_tlb();

    let cpu = apic::cpu_index();
    if cpu < apic::MAX_CPUS {
        CPU_LAST_TICK[cpu].store(current_tick, Ordering::Relaxed);
        // The unconditional `flush_tlb()` above already retired every stale
        // entry on this CPU, so a deferred force-flush request posted to us is
        // satisfied: clear it (counting the service) without a redundant second
        // CR3 reload.
        //
        // SOUNDNESS INVARIANT (coupled to `post_force_flush`): this clear-only
        // path is correct ONLY because a force-flush post always *trails* the
        // PTE mutation that motivated it — the post happens in the timeout
        // branch of `shootdown_range_inner`, after the ~10 ms `ACK_BOUND` spin,
        // so by the time the flag could be set the motivating store is long
        // since globally visible and the `flush_tlb()` above has already retired
        // its stale entry.  If `post_force_flush` is ever moved earlier (e.g.
        // posted speculatively before the ack-spin completes) or `ACK_BOUND` is
        // shrunk toward sub-flush latencies, this clear-only drain must become a
        // full `drain_pending_force_flush(cpu)` (flush + clear) instead.
        if FORCE_FLUSH_PENDING[cpu]
            .compare_exchange(1, 0, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            STAT_FORCE_FLUSH_SERVICED.fetch_add(1, Ordering::Relaxed);
        }
    }

    // Fast path: quarantine ring is empty.
    if STAT_QUARANTINE_DEPTH.load(Ordering::Relaxed) == 0 {
        return;
    }

    let min_tick = quarantine_min_tick();

    // This runs in the timer interrupt, which can land on top of thread
    // context that holds QUARANTINE (inside `quarantine_free`) or PMM_LOCK (any
    // allocation or free), both taken with interrupts enabled.  Waiting for
    // either here would spin forever on a lock only the interrupted code can
    // release.  So neither is waited for: a busy lock leaves the due frames in
    // the ring for the next tick.  The release is delayed, never skipped, and a
    // frame never leaves the ring before its grace period has elapsed.
    let mut ring = match QUARANTINE.try_lock() {
        Some(r) => r,
        None => {
            STAT_QUARANTINE_TICK_DEFERRED.fetch_add(1, Ordering::Relaxed);
            return;
        }
    };
    // Partition: due entries that the PMM accepted are released; everything
    // else (not yet due, or due but PMM_LOCK busy) is compacted to the front
    // in its original order.  QUARANTINE is held across `try_free_page`, which
    // never waits, so this adds no blocking lock-order edge.
    let mut keep = 0usize;
    let mut nfree = 0usize;
    let mut pmm_busy = false;
    for i in 0..ring.len {
        let e = ring.entries[i];
        if e.enqueue_tick < min_tick && !pmm_busy {
            if crate::mm::pmm::try_free_page(e.phys) {
                nfree += 1;
                continue;
            }
            // Same holder for the rest of this pass: stop trying.
            pmm_busy = true;
        }
        ring.entries[keep] = e;
        keep += 1;
    }
    ring.len = keep;
    STAT_QUARANTINE_DEPTH.store(keep, Ordering::Relaxed);
    drop(ring);

    if pmm_busy {
        STAT_QUARANTINE_TICK_DEFERRED.fetch_add(1, Ordering::Relaxed);
    }
    if nfree > 0 {
        STAT_QUARANTINE_RELEASED.fetch_add(nfree as u64, Ordering::Relaxed);
    }
}

/// Post a deferred force-flush request to every CPU named in `mask`.
///
/// Called by a sender from the timeout branch of [`shootdown_range_inner`] for
/// the set of CPUs that failed to acknowledge.  Each target retires the flag —
/// with a full TLB flush — the next time it reaches [`drain_pending_force_flush`]
/// (a shootdown IPI or a timer tick).  Idempotent: a CPU already carrying a
/// pending request is left as-is (a single full flush retires every stale entry
/// regardless of how many timeouts targeted it).
#[inline]
fn post_force_flush(mask: u64) {
    let mut r = mask;
    while r != 0 {
        let bit = r.trailing_zeros() as usize;
        r &= r - 1;
        if bit >= apic::MAX_CPUS {
            continue;
        }
        // Release so the target's Acquire drain observes this post.  A prior
        // unserviced request remaining set is harmless — one flush covers all.
        if FORCE_FLUSH_PENDING[bit].swap(1, Ordering::Release) == 0 {
            STAT_FORCE_FLUSH_POSTED.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Drain this CPU's deferred force-flush request, if any.
///
/// If a sender previously timed out waiting for `cpu` to acknowledge a
/// shootdown, this performs a full TLB flush (CR3 reload) and clears the flag,
/// retiring any stale-but-present entry the abandoned shootdown left behind.
///
/// Safe to call with interrupts disabled: it takes no locks and performs no IPI
/// sends — only a `compare_exchange` on the per-CPU flag and (on a hit) a CR3
/// reload.  Per Intel SDM Vol. 3A §4.10.4.1 the MOV-to-CR3 invalidates all
/// non-global TLB entries (PCID 0 → complete drop), so the single flush covers
/// the abandoned range whatever it was.  Called from [`handle_shootdown_ipi`]
/// and [`on_cpu_tick`].
#[inline]
fn drain_pending_force_flush(cpu: usize) {
    if cpu >= apic::MAX_CPUS {
        return;
    }
    // Acquire pairs with the sender's Release in `post_force_flush`.  Only the
    // winner of the 1→0 transition does the (single, idempotent) flush; a
    // concurrent drain on the same CPU is impossible (the flag is per-CPU and
    // drained only by that CPU), but the compare_exchange keeps the bookkeeping
    // exact under a racing post.
    if FORCE_FLUSH_PENDING[cpu]
        .compare_exchange(1, 0, Ordering::AcqRel, Ordering::Relaxed)
        .is_ok()
    {
        crate::mm::vmm::flush_tlb();
        STAT_FORCE_FLUSH_SERVICED.fetch_add(1, Ordering::Relaxed);
    }
}

/// Service an incoming cross-CPU shootdown targeting `cpu` (if its slot is
/// pending) and retire any deferred force-flush posted to it.
///
/// This is the invalidation body shared by two callers: the [`TLB_SHOOTDOWN_VECTOR`]
/// ISR ([`handle_shootdown_ipi`]) and the ACK-spin in [`shootdown_range_inner`].
/// It performs ONLY local work — an `invlpg` of the published range if the
/// running CR3 matches, the slot ack (compare-exchange `pending` 1→0), and
/// [`drain_pending_force_flush`] — so it takes NO locks and sends NO IPI and is
/// therefore safe to call with interrupts disabled, INCLUDING from inside
/// another shootdown's own IF-masked ACK spin (the reentrancy the spin relies on
/// to break a cross-CPU shootdown mutual livelock).  Per Intel SDM Vol. 3A
/// §4.10.4.2 (TLB-shootdown protocol) the `invlpg` must complete before the ack
/// clear (the AcqRel compare-exchange provides that order); §4.10.4.1 (MOV-to-CR3
/// invalidation) covers the force-flush drain.
///
/// It does NOT EOI the LAPIC.  Only the ISR entry point may EOI: an in-spin
/// caller is not servicing a delivered interrupt (IF=0 kept the 0xF0 IPI pending
/// in the IRR, Intel SDM Vol. 3A §10.6.1), so a spurious `lapic_eoi` there would
/// corrupt the LAPIC interrupt-priority state.
#[inline]
fn service_incoming_shootdown_and_drain(cpu: usize) {
    if cpu < apic::MAX_CPUS {
        let slot = &SHOOTDOWN_SLOTS[cpu];
        // Atomically claim the slot.  The single-writer rule on
        // `pending` (one sender publishes 1, one handler invocation
        // clears to 0) is enforced architecturally by the per-CPU
        // shootdown protocol: only one IPI per target is in flight at
        // a time because the sender spins on this slot's ack before
        // re-using it.  We use a compare-exchange anyway so a spurious
        // IPI delivery (vector 0xF0 arriving at a CPU whose slot is
        // already drained, e.g. after a previously-timed-out sender
        // cleared it) is observably handled exactly once — and so this
        // routine is safe to call speculatively from the ACK spin, where
        // most invocations find `pending == 0` and cheaply fall through.
        // AcqRel on success pairs with the sender's Release-store of
        // `pending=1` and the matching Release-store of the ack-clear
        // below, so we see the published cr3/va_lo/va_hi before the
        // invalidation.
        if slot
            .pending
            .compare_exchange(1, 0, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            let target_cr3 = slot.cr3.load(Ordering::Relaxed);
            let va_lo = slot.va_lo.load(Ordering::Relaxed);
            let va_hi = slot.va_hi.load(Ordering::Relaxed);

            let cur_cr3 = crate::mm::vmm::get_cr3();
            if cur_cr3 == target_cr3 {
                local_invlpg_range(va_lo, va_hi);
            }
            // Even if the CR3 has since changed, ack — the bit in the
            // active-CPU mask is gone (the scheduler cleared it after
            // the new mov cr3) so the sender will not target this CPU
            // again with the same payload.  The ack-clear is implicit
            // in the compare_exchange above; no second store needed.

            // H2 diagnostic: signal the sender that the local invalidation
            // has committed.  The Release fence here pairs with the Acquire
            // poll in `shootdown_range_inner` so the sender observes the
            // completed `invlpg` ordering, not just the `pending` clear.
            #[cfg(feature = "firefox-test-core")]
            if cpu < apic::MAX_CPUS {
                SHOOTDOWN_DONE_FLAGS[cpu].store(1, Ordering::Release);
            }

            STAT_SHOOTDOWNS_HANDLED.fetch_add(1, Ordering::Relaxed);
        }
    }

    // Retire any deferred force-flush a sender posted to us after a prior
    // shootdown to this CPU timed out (we were IF-masked then and missed it).
    // This is the frequent serviceable point a dead-LAPIC-timer CPU reaches:
    // whenever it next becomes interruptible and takes ANY shootdown IPI — not
    // necessarily one that names our own slot — the abandoned range's stale
    // entry is retired here, bounding the staleness window to "until this CPU
    // is next interruptible" instead of "until its (possibly dead) periodic
    // timer next fires".
    drain_pending_force_flush(cpu);
}

/// Service this CPU's own incoming shootdown slot if SMP is active; a no-op
/// on a single-CPU boot.
///
/// Exposes [`service_incoming_shootdown_and_drain`] outside this module for
/// the lock-vs-IPI reentrancy fix on the `#PF` fast path: a page-fault handler
/// that spins (with interrupts disabled) to acquire a lock — `mm_sem` in read
/// mode (`crate::mm::vma::mm_sem_read_draining`) or `PROCESS_TABLE`
/// (`crate::proc::lock_process_table_draining`) — held by a peer CPU that is
/// simultaneously waiting on a TLB-shootdown ACK from *this* CPU would deadlock
/// (this CPU cannot ACK the shootdown IPI while it is IF-masked, and the peer
/// cannot release the lock until its shootdown completes). Draining our own
/// incoming shootdown slot on every spin iteration lets the peer's ACK from
/// this CPU complete even while this CPU is blocked acquiring the lock. This is
/// the same deadlock CLASS the `PROCESS_TABLE`-vs-write-fault-path shootdown
/// fix (PR #703) addressed, applied to a lock the writer legitimately holds
/// across its shootdown.
///
/// Checking `SMP_ACTIVE` first means a single-CPU boot pays exactly one
/// relaxed atomic load per contended spin iteration and never reaches
/// `apic::cpu_index()` (an `RDTSCP`) or touches a shootdown slot — inert on
/// SMP=1, matching the same guard `shootdown_range` uses before doing any
/// cross-CPU work.  The routine is lock-free and EOI-free (a compare-exchange
/// on this CPU's own slot, an `invlpg` if the target CR3 matches, and a
/// force-flush drain), so it is safe to call with interrupts disabled while
/// holding no lock this CPU is still trying to acquire.
#[inline]
pub(crate) fn drain_incoming_shootdown_if_smp() {
    if SMP_ACTIVE.load(Ordering::Acquire) {
        service_incoming_shootdown_and_drain(apic::cpu_index());
    }
}

/// IPI handler.  Invoked from [`crate::arch::x86_64::idt`] when the LAPIC
/// delivers a [`TLB_SHOOTDOWN_VECTOR`] interrupt to this CPU.
///
/// Services this CPU's shootdown slot (invalidation if the target CR3 matches
/// the running one, then clears `pending`), retires any deferred force-flush,
/// and EOIs the LAPIC.  The invalidation body is shared with the ACK-spin
/// reentrancy path via [`service_incoming_shootdown_and_drain`]; only this ISR
/// entry point EOIs.
pub extern "C" fn handle_shootdown_ipi() {
    let cpu = apic::cpu_index();
    service_incoming_shootdown_and_drain(cpu);
    apic::lapic_eoi();
}

/// Test-only harness for the deferred force-flush self-healing path.
///
/// Posts a force-flush request to THIS CPU (as a timed-out sender would), then
/// drains it twice via [`drain_pending_force_flush`] — the same code path the
/// IPI handler runs.  Returns `(first_serviced, second_serviced)` where
/// `first_serviced` must be `true` (the posted request was retired exactly
/// once, with a real CR3 reload) and `second_serviced` must be `false`
/// (idempotent — a cleared flag is a no-op).  Exercises the fix for the
/// non-freeing-shootdown-timeout stale-translation hazard without needing a
/// genuinely masked second CPU.
///
/// Interrupts are masked across the publish + double-drain so a real
/// cross-CPU force-flush post cannot race the synthetic one on this slot.
#[doc(hidden)]
pub fn test_force_flush_post_drain() -> (bool, bool) {
    // Mask interrupts FIRST so the subsequent `cpu_index()` read cannot be torn
    // by a migration between reading the CPU and the post/drain on its slot.
    let prior_flags: u64;
    unsafe {
        core::arch::asm!(
            "pushfq", "pop {f}", "cli",
            f = out(reg) prior_flags,
            options(nomem, preserves_flags),
        );
    }

    let cpu = apic::cpu_index();
    if cpu >= apic::MAX_CPUS {
        if prior_flags & (1 << 9) != 0 {
            unsafe { core::arch::asm!("sti", options(nomem, nostack, preserves_flags)); }
        }
        return (true, false);
    }

    let serviced_before = STAT_FORCE_FLUSH_SERVICED.load(Ordering::Relaxed);

    // Post a force-flush to our own CPU (a real sender posts to the unacked
    // SIBLING set, never self; here we post directly to exercise the drain).
    post_force_flush(1u64 << (cpu as u64));

    // First drain must service it (CR3 reload + counter advance); second must
    // observe the flag already cleared and no-op.
    drain_pending_force_flush(cpu);
    let serviced_mid = STAT_FORCE_FLUSH_SERVICED.load(Ordering::Relaxed);
    drain_pending_force_flush(cpu);
    let serviced_after = STAT_FORCE_FLUSH_SERVICED.load(Ordering::Relaxed);

    // Leave the flag pristine for any real shootdown timeout to this CPU.
    FORCE_FLUSH_PENDING[cpu].store(0, Ordering::Release);

    if prior_flags & (1 << 9) != 0 {
        unsafe { core::arch::asm!("sti", options(nomem, nostack, preserves_flags)); }
    }

    let first = serviced_mid.wrapping_sub(serviced_before) >= 1;
    let second = serviced_after != serviced_mid;
    (first, second)
}

/// Test-only harness for the ACK-spin shootdown-reentrancy primitive.
///
/// Exercises [`service_incoming_shootdown_and_drain`] — the routine the ACK spin
/// now calls on every no-progress iteration to break a cross-CPU shootdown mutual
/// livelock — WITHOUT needing a genuine second CPU.  It synthesises the state a
/// peer sender would publish into THIS CPU's slot (an incoming shootdown to us),
/// runs the primitive, and asserts it:
///   1. services the incoming shootdown (acks the slot + advances the handled
///      counter): `serviced_incoming`;
///   2. is idempotent on an already-drained slot (a second call is a cheap no-op,
///      so calling it every spin iteration is safe): `idempotent`;
///   3. composes the deferred force-flush drain in the SAME call (a force-flush
///      posted to us is retired by the one invocation): `composed_force_flush`.
///
/// Returns `(serviced_incoming, idempotent, composed_force_flush)`, all of which
/// must be `true`.  The genuine two-CPU mutual livelock (both cores IF-masked in
/// their own shootdowns) is not deterministically reproducible in the
/// single-threaded test runner; it is validated by the SMP=2 census A/B
/// (timeout count 425 → ~0).  Interrupts are masked across the whole harness so a
/// real cross-CPU shootdown cannot race the synthetic slot manipulation.
#[doc(hidden)]
pub fn test_service_incoming_shootdown() -> (bool, bool, bool) {
    let prior_flags: u64;
    unsafe {
        core::arch::asm!(
            "pushfq", "pop {f}", "cli",
            f = out(reg) prior_flags,
            options(nomem, preserves_flags),
        );
    }

    let cpu = apic::cpu_index();
    if cpu >= apic::MAX_CPUS {
        if prior_flags & (1 << 9) != 0 {
            unsafe { core::arch::asm!("sti", options(nomem, nostack, preserves_flags)); }
        }
        return (true, true, true);
    }

    // (1) Synthesise a peer's incoming shootdown to THIS CPU's slot: publish a
    // matching-CR3 payload then set pending=1 (Release), exactly as a sender's
    // `shootdown_range_inner` would.  A matching CR3 exercises the invlpg arm; the
    // range is one page at a harmless linear address (invlpg never faults).
    let slot = &SHOOTDOWN_SLOTS[cpu];
    let cur_cr3 = crate::mm::vmm::get_cr3();
    slot.cr3.store(cur_cr3, Ordering::Relaxed);
    slot.va_lo.store(0x1000, Ordering::Relaxed);
    slot.va_hi.store(0x2000, Ordering::Relaxed);
    #[cfg(feature = "firefox-test-core")]
    SHOOTDOWN_DONE_FLAGS[cpu].store(0, Ordering::Release);
    slot.pending.store(1, Ordering::Release);

    let handled_before = STAT_SHOOTDOWNS_HANDLED.load(Ordering::Relaxed);
    service_incoming_shootdown_and_drain(cpu);
    let handled_after = STAT_SHOOTDOWNS_HANDLED.load(Ordering::Relaxed);

    let serviced_incoming = slot.pending.load(Ordering::Acquire) == 0
        && handled_after.wrapping_sub(handled_before) >= 1;

    // (2) Idempotent: a second call with the slot already drained must not
    // re-service (the common cheap fall-through the spin relies on).
    service_incoming_shootdown_and_drain(cpu);
    let idempotent = STAT_SHOOTDOWNS_HANDLED.load(Ordering::Relaxed) == handled_after;

    // (3) Composed force-flush drain: post a force-flush to us, then a single
    // service call must retire it (proves the one in-spin call composes both the
    // incoming-shootdown service and the #643 FORCE_FLUSH drain).
    let ff_before = STAT_FORCE_FLUSH_SERVICED.load(Ordering::Relaxed);
    post_force_flush(1u64 << (cpu as u64));
    service_incoming_shootdown_and_drain(cpu);
    let composed_force_flush =
        STAT_FORCE_FLUSH_SERVICED.load(Ordering::Relaxed).wrapping_sub(ff_before) >= 1;

    // Leave the per-CPU shootdown state pristine for any real shootdown to us.
    slot.pending.store(0, Ordering::Release);
    FORCE_FLUSH_PENDING[cpu].store(0, Ordering::Release);

    if prior_flags & (1 << 9) != 0 {
        unsafe { core::arch::asm!("sti", options(nomem, nostack, preserves_flags)); }
    }

    (serviced_incoming, idempotent, composed_force_flush)
}

/// Enqueue tick of `phys` if it is in the quarantine ring.
#[cfg(feature = "test-mode")]
fn quarantine_enqueue_tick(phys: u64) -> Option<u64> {
    let ring = QUARANTINE.lock();
    ring.entries[..ring.len].iter().find(|e| e.phys == phys).map(|e| e.enqueue_tick)
}

#[cfg(feature = "test-mode")]
fn quarantine_contains(phys: u64) -> bool {
    quarantine_enqueue_tick(phys).is_some()
}

/// Test-only harness: the timer-tick quarantine drain against a held
/// `PMM_LOCK`.
///
/// Queues a fresh frame, then with interrupts masked (so the real timer
/// cannot run on this CPU) drives [`on_cpu_tick`] exactly as the timer ISR
/// does and checks:
///   1. a tick that does not complete the grace period releases nothing;
///   2. a tick that does complete it, arriving while this CPU holds the
///      quarantine lock the way `quarantine_free` does, returns promptly and
///      leaves the frame queued;
///   3. the same, arriving while this CPU holds `PMM_LOCK` the way an
///      allocation does (it must not wait for a lock only the interrupted code
///      can release, and must not drop the frame);
///   4. the next tick, with both locks free, releases the frame exactly once.
///
/// A regression in (2) or (3) does not hang: in test builds both locks record
/// the holding CPU, so a waiting re-acquire on the same CPU stops with a
/// `[TLB/QUARANTINE/SELF-DEADLOCK]` or `[PMM/SELF-DEADLOCK]` panic.
#[cfg(feature = "test-mode")]
#[doc(hidden)]
pub fn test_tick_drain_with_pmm_lock_held() -> Result<(), &'static str> {
    use crate::mm::pmm;
    let phys = pmm::alloc_page().ok_or("alloc_page failed")?;
    let pfn = (phys / pmm::PAGE_SIZE as u64) as usize;

    let prior_flags: u64;
    unsafe {
        core::arch::asm!(
            "pushfq", "pop {f}", "cli",
            f = out(reg) prior_flags,
            options(nomem, preserves_flags),
        );
    }
    let cpu = apic::cpu_index();
    let saved_stamp = CPU_LAST_TICK[cpu].load(Ordering::Relaxed);

    let result = (|| -> Result<(), &'static str> {
        let deferred_before = STAT_QUARANTINE_TICK_DEFERRED.load(Ordering::Relaxed);
        let double_free_before = pmm::pmm_free_already_free_count();

        // From here on the quarantine (or, if the ring is full, the PMM) owns
        // the frame: an early return leaves it to the real timer ticks.
        quarantine_free(phys);
        let t = match quarantine_enqueue_tick(phys) {
            Some(t) => t,
            // Ring full: `quarantine_free` already returned it to the PMM.
            None => return Err("frame was not queued (quarantine ring full)"),
        };

        // (1) This CPU's stamp is `t`, the enqueue tick: grace period not over.
        on_cpu_tick(t);
        if !quarantine_contains(phys) {
            return Err("frame released before every CPU ticked after it was queued");
        }

        // Every other online CPU must tick past `t` on its own timer.
        let ncpus = wait_other_cpus_past(cpu, t)?;

        // (2) Grace period complete, but this CPU holds the quarantine lock.
        //     The tick stamps this CPU `t + 1`; put `t` back before the lock is
        //     released so no other CPU's tick can drain the frame before (3).
        {
            let _q = QUARANTINE.lock();
            on_cpu_tick(t + 1);
            CPU_LAST_TICK[cpu].store(t, Ordering::Relaxed);
        }
        if !quarantine_contains(phys) {
            return Err("frame left the quarantine while its lock was held");
        }
        if !pmm::is_page_used_for_test(pfn) {
            return Err("frame returned to the allocator while the quarantine lock was held");
        }
        let deferred_mid = STAT_QUARANTINE_TICK_DEFERRED.load(Ordering::Relaxed);
        if deferred_mid == deferred_before {
            return Err("tick drain did not record the deferral under the quarantine lock");
        }

        // (3) Grace period complete, but this CPU holds PMM_LOCK.
        let still_queued = pmm::with_lock_held_for_test(|| {
            on_cpu_tick(t + 1);
            quarantine_contains(phys)
        });
        if !still_queued {
            return Err("frame left the quarantine while PMM_LOCK was held");
        }
        if !pmm::is_page_used_for_test(pfn) {
            return Err("frame returned to the allocator while PMM_LOCK was held");
        }
        if STAT_QUARANTINE_TICK_DEFERRED.load(Ordering::Relaxed) == deferred_mid {
            return Err("tick drain did not record the deferral under PMM_LOCK");
        }

        // (4) Next tick, locks free: released, exactly once.
        on_cpu_tick(t + 1);
        if quarantine_contains(phys) {
            return Err("frame still queued after a tick with PMM_LOCK free");
        }
        if pmm::pmm_free_already_free_count() != double_free_before {
            return Err("frame was freed twice");
        }
        if ncpus == 1 && pmm::is_page_used_for_test(pfn) {
            return Err("frame not returned to the allocator");
        }
        Ok(())
    })();

    // The synthetic stamps above may be ahead of real time: put back the
    // older, real value so no other entry's grace period is cut short.
    CPU_LAST_TICK[cpu].store(saved_stamp, Ordering::Relaxed);
    if prior_flags & (1 << 9) != 0 {
        unsafe { core::arch::asm!("sti", options(nomem, nostack, preserves_flags)); }
    }
    result
}

/// Test helper: wait (bounded) until every online CPU other than `cpu` has
/// stamped a tick later than `t`.  Returns the online CPU count.
#[cfg(feature = "test-mode")]
fn wait_other_cpus_past(cpu: usize, t: u64) -> Result<usize, &'static str> {
    let ncpus = (apic::cpu_count() as usize).min(apic::MAX_CPUS).max(1);
    let mut spins: u64 = 0;
    while (0..ncpus).any(|i| i != cpu && CPU_LAST_TICK[i].load(Ordering::Relaxed) <= t) {
        spins += 1;
        if spins > 200_000_000 {
            return Err("another online CPU never ticked past the enqueue tick");
        }
        core::hint::spin_loop();
    }
    Ok(ncpus)
}

/// Test-only harness: a full quarantine ring whose entries are already due.
///
/// The timer-tick drain defers when a lock is busy, so the ring can fill with
/// entries whose grace period has passed.  `quarantine_free` must then release
/// some of those (it runs in thread context and may wait for `PMM_LOCK`) and
/// queue the new frame, instead of freeing the new frame with no grace period.
///
/// With interrupts masked it fills the ring with fresh frames, lets every CPU
/// complete their grace period, and calls `quarantine_free` once more.  Checks:
/// no immediate (grace-less) free happened, the new frame is queued and still
/// allocated, and every filler frame is released exactly once by the next
/// tick.  On one CPU it also checks the release came from the overflow drain
/// (on two, the other CPU's tick may legitimately get there first).
#[cfg(feature = "test-mode")]
#[doc(hidden)]
pub fn test_quarantine_overflow_drains_due() -> Result<(), &'static str> {
    use crate::mm::pmm;
    let prior_flags: u64;
    unsafe {
        core::arch::asm!(
            "pushfq", "pop {f}", "cli",
            f = out(reg) prior_flags,
            options(nomem, preserves_flags),
        );
    }
    let cpu = apic::cpu_index();
    let saved_stamp = CPU_LAST_TICK[cpu].load(Ordering::Relaxed);

    let result = (|| -> Result<(), &'static str> {
        let drained_before = STAT_QUARANTINE_OVERFLOW_DRAINED.load(Ordering::Relaxed);
        let freed_before = STAT_QUARANTINE_OVERFLOW_FREED.load(Ordering::Relaxed);
        let double_free_before = pmm::pmm_free_already_free_count();

        // Fill the ring.  This CPU's stamp predates every enqueue (interrupts
        // are masked), so no tick can release a filler before the wait below.
        let mut fillers = alloc::vec::Vec::with_capacity(QUARANTINE_CAPACITY);
        while QUARANTINE.lock().len < QUARANTINE_CAPACITY {
            let p = pmm::alloc_page().ok_or("alloc_page failed")?;
            quarantine_free(p);
            fillers.push(p);
        }
        let t = crate::arch::x86_64::irq::TICK_COUNT.load(Ordering::Relaxed);
        let ncpus = wait_other_cpus_past(cpu, t)?;

        // This CPU's grace period: flush, then stamp past every filler.
        crate::mm::vmm::flush_tlb();
        CPU_LAST_TICK[cpu].store(t + 1, Ordering::Relaxed);

        let extra = pmm::alloc_page().ok_or("alloc_page failed")?;
        let extra_pfn = (extra / pmm::PAGE_SIZE as u64) as usize;
        quarantine_free(extra);
        if STAT_QUARANTINE_OVERFLOW_FREED.load(Ordering::Relaxed) != freed_before {
            return Err("full ring freed the new frame with no grace period although entries were due");
        }
        if ncpus == 1 {
            if !quarantine_contains(extra) || !pmm::is_page_used_for_test(extra_pfn) {
                return Err("new frame was not queued in a full ring of due entries");
            }
            if STAT_QUARANTINE_OVERFLOW_DRAINED.load(Ordering::Relaxed) == drained_before {
                return Err("full ring did not release its due entries");
            }
        }

        // Next tick releases every remaining filler, each exactly once.
        on_cpu_tick(t + 1);
        for &p in &fillers {
            if quarantine_contains(p) {
                return Err("filler frame still queued after its grace period");
            }
            if ncpus == 1 && pmm::is_page_used_for_test((p / pmm::PAGE_SIZE as u64) as usize) {
                return Err("filler frame not returned to the allocator");
            }
        }
        if pmm::pmm_free_already_free_count() != double_free_before {
            return Err("a quarantined frame was freed twice");
        }
        Ok(())
    })();

    // Put back the real stamp (see `test_tick_drain_with_pmm_lock_held`).
    CPU_LAST_TICK[cpu].store(saved_stamp, Ordering::Relaxed);
    if prior_flags & (1 << 9) != 0 {
        unsafe { core::arch::asm!("sti", options(nomem, nostack, preserves_flags)); }
    }
    result
}

/// Diagnostic snapshot for kdb / introspection.
#[derive(Debug, Clone, Copy)]
pub struct Stats {
    pub shootdowns_sent: u64,
    pub ipis_sent: u64,
    pub ack_timeouts: u64,
    pub shootdowns_handled: u64,
    /// Frames deferred through the quarantine-free path (not yet returned to PMM).
    pub quarantine_deferred: u64,
    /// Frames released from quarantine back to PMM (grace period elapsed).
    pub quarantine_released: u64,
    /// Current number of frames held in the quarantine ring.
    pub quarantine_depth: usize,
    /// Timer-tick drains that left due frames queued because the quarantine
    /// lock or `PMM_LOCK` was busy (a later tick or `quarantine_free` releases
    /// them).
    pub quarantine_tick_deferred: u64,
    /// Due frames released by `quarantine_free` to make room in a full ring.
    pub quarantine_overflow_drained: u64,
    /// Frames freed immediately, without a grace period, because the ring was
    /// full of entries not yet due.  Should stay 0.
    pub quarantine_overflow_freed: u64,
    /// H2 diagnostic (firefox-test only): shootdowns declared clean while at
    /// least one target CPU had not yet committed the local invalidation.
    /// Always 0 in non-firefox-test builds.
    pub clean_ack_late: u64,
    /// H2 diagnostic (firefox-test only): shootdowns that returned false
    /// (unclean → quarantine).  Baseline rate for the above counter.
    /// Always 0 in non-firefox-test builds.
    pub unclean_total: u64,
    /// Deferred force-flush requests posted (one per unacked target CPU per
    /// timeout).  A non-zero value means at least one shootdown timed out and a
    /// stale-entry retirement was deferred to the target's next serviceable
    /// point — the safety net for the non-freeing PTE-mutation callers.
    pub force_flush_posted: u64,
    /// Deferred force-flushes serviced (target side).  Should track
    /// `force_flush_posted`; a persistent gap means a target is not reaching any
    /// drain point (a wedged, never-interruptible CPU).
    pub force_flush_serviced: u64,
}

/// Return a snapshot of the running shootdown statistics.
pub fn stats() -> Stats {
    Stats {
        shootdowns_sent: STAT_SHOOTDOWNS_SENT.load(Ordering::Relaxed),
        ipis_sent: STAT_IPIS_SENT.load(Ordering::Relaxed),
        ack_timeouts: STAT_ACK_TIMEOUTS.load(Ordering::Relaxed),
        shootdowns_handled: STAT_SHOOTDOWNS_HANDLED.load(Ordering::Relaxed),
        quarantine_deferred: STAT_QUARANTINE_DEFERRED.load(Ordering::Relaxed),
        quarantine_released: STAT_QUARANTINE_RELEASED.load(Ordering::Relaxed),
        quarantine_depth: STAT_QUARANTINE_DEPTH.load(Ordering::Relaxed),
        quarantine_tick_deferred: STAT_QUARANTINE_TICK_DEFERRED.load(Ordering::Relaxed),
        quarantine_overflow_drained: STAT_QUARANTINE_OVERFLOW_DRAINED.load(Ordering::Relaxed),
        quarantine_overflow_freed: STAT_QUARANTINE_OVERFLOW_FREED.load(Ordering::Relaxed),
        #[cfg(feature = "firefox-test-core")]
        clean_ack_late: STAT_CLEAN_ACK_LATE.load(Ordering::Relaxed),
        #[cfg(not(feature = "firefox-test-core"))]
        clean_ack_late: 0,
        #[cfg(feature = "firefox-test-core")]
        unclean_total: STAT_UNCLEAN_TOTAL.load(Ordering::Relaxed),
        #[cfg(not(feature = "firefox-test-core"))]
        unclean_total: 0,
        force_flush_posted: STAT_FORCE_FLUSH_POSTED.load(Ordering::Relaxed),
        force_flush_serviced: STAT_FORCE_FLUSH_SERVICED.load(Ordering::Relaxed),
    }
}
