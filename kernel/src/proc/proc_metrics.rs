//! Per-process activity metrics.
//!
//! Counters are accumulated in a fixed-size, pre-allocated, lockless slot
//! table keyed by PID.  The table lives outside `Process` so increments from
//! interrupt context (page-fault handler, block-IO completion ISR, network
//! receive paths) can use a single `fetch_add(Relaxed)` per event without
//! ever touching `PROCESS_TABLE.lock()` — that lock is held for tens of
//! microseconds during long mmap / fork edits and would serialise the hot
//! syscall path otherwise.
//!
//! The exposed metrics mirror the field set documented for Linux's
//! /proc/[pid]/stat (see `proc(5)`) plus a per-syscall-category breakdown
//! patterned on POSIX wait/IO/IPC verbs.  Cross-reference: POSIX.1-2017
//! §2.3 "Error Numbers" for the syscall surface; Intel SDM Vol. 3A §17 for
//! the use of TSC-derived ticks as the wall-clock anchor for stuck-syscall
//! detection.
//!
//! ## Per-PID slot table
//!
//! `METRICS[pid]` is `None` until `register(pid)` is called from the
//! `Process::new` paths (`create_kernel_process_inner`, `fork_process`,
//! `fork_process_share_vm`, `vfork_process`).  `unregister(pid)` is called
//! by the reaper when a process is removed from `PROCESS_TABLE` so that
//! PIDs can be re-issued without collision.  Out-of-range or unregistered
//! PIDs no-op the increment helpers — the only cost is one bounds-check
//! plus one `Acquire` load of the registration `AtomicBool`.
//!
//! PIDs are never re-used, so a process created after `METRICS_TABLE_SIZE`
//! others is not measured.  The kernel test suite creates a few thousand and
//! waits on these counters in some of its tests, so the bound of a test build
//! must stay above that.  So must that of the signal-pending hint table, whose
//! contents some tests check: `SIGNAL_HINT_TABLE_SIZE` is therefore the same.
//!
//! ## Hot-path discipline
//!
//! Every public `bump_*` function is one branch + one `fetch_add(Relaxed)`.
//! No locks, no allocations, no formatting.  The periodic dump in
//! [`emit_periodic`] takes a `try_lock` on `PROCESS_TABLE` for the name
//! resolution and prints `?` when the lock is contended.
//!
//! ## What the periodic report prints
//!
//! The report runs in the timer interrupt, so it prints only what is new and
//! at most [`MAX_REPORT_LINES`] processes: one that is inside a system call
//! (every interval, with its `cur_nr=`/`STUCK_IN_NR=` tag), one whose counters
//! moved or that left its tagged call since its last line, and one final
//! `exited=1` line for a process that has exited.
//!
//! A last line counts who is missing.  `omitted=` processes had something to
//! say but did not fit.  `quiet=` processes are alive, outside a system call as
//! far as their slot knows, and unchanged: their last line still holds.  A hung
//! process that is not in a call shows up there, and so does one with a thread
//! parked in a call after a sibling thread returned from another, because
//! `last_sc_nr` is shared by all threads of the process.

extern crate alloc;

use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicU8, AtomicUsize, Ordering};

use crate::proc::Pid;

/// Upper bound on PIDs covered by the metrics table.
///
/// The table is indexed by PID without hashing.  Out-of-range PIDs silently
/// no-op.  About 140 bytes of static memory per entry, and none of the stack:
/// the report walks the table on whatever kernel stack the timer interrupted.
pub const METRICS_TABLE_SIZE: usize = if cfg!(feature = "test-mode") { 8192 } else { 1024 };

/// One per-process activity record.  All fields are `AtomicU64` so any CPU
/// can update them with a single `fetch_add(Relaxed)` in hot paths.
///
/// Categories mirror the bucketing in [`syscall_category`].  The set was
/// chosen to answer the common operator question "what is PID X doing right
/// now?" — file I/O, network I/O, memory operations, blocking waits,
/// process lifecycle, signals — without per-syscall granularity.
#[repr(C)]
pub struct ProcessMetrics {
    pub sc_vm:     AtomicU64,
    pub sc_file:   AtomicU64,
    pub sc_net:    AtomicU64,
    pub sc_sync:   AtomicU64,
    pub sc_proc:   AtomicU64,
    pub sc_signal: AtomicU64,
    pub sc_other:  AtomicU64,

    pub pf_count: AtomicU64,

    pub disk_r_bytes: AtomicU64,
    pub disk_w_bytes: AtomicU64,

    /// Count of distinct block-device read *requests* (one per `do_io` call).
    /// Together with `disk_r_bytes` this exposes the read-batching efficiency:
    /// for a fixed byte total, fewer requests means larger coalesced transfers
    /// and fewer device round-trips — the metric that moves when the
    /// demand-fault readahead coalesces contiguous blocks.
    pub disk_r_reqs: AtomicU64,

    pub net_r_bytes: AtomicU64,
    pub net_w_bytes: AtomicU64,

    /// The system call this process is in, by any thread; -1 for none.  Read and
    /// written through [`last_sc_nr`](Self::last_sc_nr) and `set_last_sc_nr`,
    /// which keep it inverted: -1 is stored as 0.  A new entry is then all zero
    /// bytes and the table takes no space in the kernel's file (.bss).
    inverted_sc_nr: AtomicI32,
    /// Tick value captured at the last syscall entry.  Together with
    /// the number above this lets the periodic dump compute
    /// `(now - last_sc_tick)` to flag threads stuck in the kernel.
    pub last_sc_tick: AtomicU64,

    /// [`activity`](Self::activity) as of the last report line printed for
    /// this process; 0 = none yet.  Written only by the periodic report.
    reported: AtomicU64,
    /// That line carried a `cur_nr=`/`STUCK_IN_NR=` tag.  Leaving a call moves
    /// no counter, so without this nothing would ever take the tag back.
    reported_in_call: AtomicBool,
    /// [`ALIVE`] → [`HAS_EXITED`] (exit path) → [`FINAL_LINE_PRINTED`]
    /// (periodic report).
    exit_state: AtomicU8,
}

const ALIVE: u8 = 0;
const HAS_EXITED: u8 = 1;
const FINAL_LINE_PRINTED: u8 = 2;

impl ProcessMetrics {
    const fn new() -> Self {
        Self {
            sc_vm:        AtomicU64::new(0),
            sc_file:      AtomicU64::new(0),
            sc_net:       AtomicU64::new(0),
            sc_sync:      AtomicU64::new(0),
            sc_proc:      AtomicU64::new(0),
            sc_signal:    AtomicU64::new(0),
            sc_other:     AtomicU64::new(0),
            pf_count:     AtomicU64::new(0),
            disk_r_bytes: AtomicU64::new(0),
            disk_w_bytes: AtomicU64::new(0),
            disk_r_reqs:  AtomicU64::new(0),
            net_r_bytes:  AtomicU64::new(0),
            net_w_bytes:  AtomicU64::new(0),
            inverted_sc_nr: AtomicI32::new(0),
            last_sc_tick: AtomicU64::new(0),
            reported:     AtomicU64::new(0),
            reported_in_call: AtomicBool::new(false),
            exit_state:   AtomicU8::new(ALIVE),
        }
    }

    pub fn last_sc_nr(&self) -> i32 {
        !self.inverted_sc_nr.load(Ordering::Relaxed)
    }

    fn set_last_sc_nr(&self, nr: i32) {
        self.inverted_sc_nr.store(!nr, Ordering::Relaxed);
    }

    fn reset(&self) {
        self.sc_vm.store(0, Ordering::Relaxed);
        self.sc_file.store(0, Ordering::Relaxed);
        self.sc_net.store(0, Ordering::Relaxed);
        self.sc_sync.store(0, Ordering::Relaxed);
        self.sc_proc.store(0, Ordering::Relaxed);
        self.sc_signal.store(0, Ordering::Relaxed);
        self.sc_other.store(0, Ordering::Relaxed);
        self.pf_count.store(0, Ordering::Relaxed);
        self.disk_r_bytes.store(0, Ordering::Relaxed);
        self.disk_w_bytes.store(0, Ordering::Relaxed);
        self.disk_r_reqs.store(0, Ordering::Relaxed);
        self.net_r_bytes.store(0, Ordering::Relaxed);
        self.net_w_bytes.store(0, Ordering::Relaxed);
        self.set_last_sc_nr(-1);
        self.last_sc_tick.store(0, Ordering::Relaxed);
        self.reported.store(0, Ordering::Relaxed);
        self.reported_in_call.store(false, Ordering::Relaxed);
        self.exit_state.store(ALIVE, Ordering::Relaxed);
    }

    /// Sum of every printed counter.  Each of them only ever grows while the
    /// slot is registered, so the sum moves exactly when one of them does.
    fn activity(&self) -> u64 {
        [&self.pf_count, &self.disk_r_bytes, &self.disk_w_bytes, &self.disk_r_reqs,
         &self.net_r_bytes, &self.net_w_bytes]
            .iter()
            .fold(self.sc_total(), |a, c| a.wrapping_add(c.load(Ordering::Relaxed)))
    }

    /// Sum of all syscall category counters.
    pub fn sc_total(&self) -> u64 {
        self.sc_vm.load(Ordering::Relaxed)
            + self.sc_file.load(Ordering::Relaxed)
            + self.sc_net.load(Ordering::Relaxed)
            + self.sc_sync.load(Ordering::Relaxed)
            + self.sc_proc.load(Ordering::Relaxed)
            + self.sc_signal.load(Ordering::Relaxed)
            + self.sc_other.load(Ordering::Relaxed)
    }
}

/// Per-PID slot table.  Slot `i` is live iff `REGISTERED[i].load(Acquire)`
/// is `true`.  The two atomics are independent — readers must always check
/// `REGISTERED` first; the lookup helpers below encapsulate the pattern.
static METRICS: [ProcessMetrics; METRICS_TABLE_SIZE] =
    [const { ProcessMetrics::new() }; METRICS_TABLE_SIZE];

static REGISTERED: [AtomicBool; METRICS_TABLE_SIZE] =
    [const { AtomicBool::new(false) }; METRICS_TABLE_SIZE];

/// Mark `pid` live and zero its counters.  Idempotent.
pub fn register(pid: Pid) {
    let idx = pid as usize;
    if idx >= METRICS_TABLE_SIZE { return; }
    METRICS[idx].reset();
    REGISTERED[idx].store(true, Ordering::Release);
}

/// Mark `pid` dead.  Subsequent increments for the same slot no-op until
/// it is registered again.  Called by the reaper.
pub fn unregister(pid: Pid) {
    let idx = pid as usize;
    if idx >= METRICS_TABLE_SIZE { return; }
    REGISTERED[idx].store(false, Ordering::Release);
}

/// Look up the metrics slot for `pid`, returning `None` if the slot is
/// out of range or not registered.  Hot-path callers wrap this in their
/// own one-line `if let Some(m) = …` and bump the relevant counter.
#[inline]
fn lookup(pid: Pid) -> Option<&'static ProcessMetrics> {
    let idx = pid as usize;
    if idx >= METRICS_TABLE_SIZE { return None; }
    if !REGISTERED[idx].load(Ordering::Acquire) { return None; }
    Some(&METRICS[idx])
}

// ── Syscall category bucketing ────────────────────────────────────────────

/// One of seven mutually exclusive activity classes.  See
/// [`syscall_category`] for the Linux x86_64 number-to-class mapping.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SyscallCategory { Vm, File, Net, Sync, Proc, Signal, Other }

/// Classify a Linux x86_64 syscall number into the category whose counter
/// should be bumped.  Numbers come from `arch/x86_64/include/uapi/asm/unistd_64.h`
/// in the upstream kernel headers, available as `unistd_64.h(3)` in any glibc
/// development package.  Where a syscall straddles two categories (e.g.
/// 257 openat is file + path-walk) the dominant operation wins — for openat,
/// the path-walk inode lookup dominates so it stays in `File`.
#[inline]
pub fn syscall_category(nr: u64) -> SyscallCategory {
    use SyscallCategory::*;
    match nr {
        // Vm: mmap-family, mprotect, munmap, brk, madvise
        9 | 10 | 11 | 12 | 25 | 26 | 28 => Vm,

        // File: read/write/open/close/stat-family, readv/writev, fcntl,
        // pread64/pwrite64, dup, lseek, access, pipe, getdents,
        // openat/mkdirat/unlinkat/readlinkat/statx/getdents64
        0 | 1 | 2 | 3 | 4 | 5 | 6 | 8 | 16 | 17 | 18 | 19 | 20 | 21 |
        22 | 32 | 33 | 72 | 79 | 81 | 83 | 84 | 85 | 86 | 87 | 88 | 89 |
        217 | 257 | 258 | 263 | 267 | 269 | 285 | 291 | 332 => File,

        // Net: socket-family
        41 | 42 | 43 | 44 | 45 | 46 | 47 | 48 | 49 | 50 | 51 | 52 |
        53 | 54 | 55 | 288 => Net,

        // Sync: poll/select/epoll/futex (blocking waits)
        7 | 23 | 202 | 213 | 232 | 233 | 270 | 271 | 281 | 449 => Sync,

        // Proc: clone/fork/execve/wait/exit, tgkill, kill, getpid family,
        // exit_group, execveat, clone3
        56 | 57 | 58 | 59 | 60 | 61 | 62 | 39 | 110 | 111 | 186 | 200 |
        231 | 322 | 435 => Proc,

        // Signal: rt_sigaction/rt_sigprocmask/rt_sigreturn/sigaltstack/sigsuspend
        13 | 14 | 15 | 130 | 131 | 132 | 134 => Signal,

        _ => Other,
    }
}

// ── Hot-path bump helpers ────────────────────────────────────────────────

/// Mark `pid` as currently executing syscall `nr` at tick `tick`, and bump
/// the appropriate category counter.  Single bounds-check, single atomic
/// load, three relaxed stores in the live-slot path.  Called from the
/// Linux syscall dispatcher's entry hook.
#[inline]
pub fn enter_syscall(pid: Pid, nr: u64, tick: u64) {
    let Some(m) = lookup(pid) else { return };
    m.set_last_sc_nr(nr as i32);
    m.last_sc_tick.store(tick, Ordering::Relaxed);
    let counter = match syscall_category(nr) {
        SyscallCategory::Vm     => &m.sc_vm,
        SyscallCategory::File   => &m.sc_file,
        SyscallCategory::Net    => &m.sc_net,
        SyscallCategory::Sync   => &m.sc_sync,
        SyscallCategory::Proc   => &m.sc_proc,
        SyscallCategory::Signal => &m.sc_signal,
        SyscallCategory::Other  => &m.sc_other,
    };
    counter.fetch_add(1, Ordering::Relaxed);
}

/// Mark the syscall as complete for `pid`.  Clears `last_sc_nr` to `-1`
/// so the periodic dump's stuck-syscall detector does not flag a thread
/// that legitimately returned to user-mode.
#[inline]
pub fn leave_syscall(pid: Pid) {
    if let Some(m) = lookup(pid) {
        m.set_last_sc_nr(-1);
    }
}

/// Record that `pid` has exited: the periodic report prints one final line for
/// it and then leaves it alone.  Also clears the current syscall, because an
/// exiting thread never reaches [`leave_syscall`] through the dispatcher.
///
/// Called where the process becomes a Zombie, under `PROCESS_TABLE`, so the
/// report never shows a process as live that wait(2) can already return.  Its
/// memory has been released by then: a teardown that hangs is not reported as
/// finished, but shows as `STUCK_IN_NR` when the process ended itself with a
/// system call, and counts as `quiet=` when a signal ended it on the way back to
/// user mode.  Wait-free, takes no locks.
pub fn mark_exited(pid: Pid) {
    if let Some(m) = lookup(pid) {
        m.set_last_sc_nr(-1);
        // Not over FINAL_LINE_PRINTED: a second call must not print again.
        let _ = m.exit_state.compare_exchange(
            ALIVE, HAS_EXITED, Ordering::Release, Ordering::Relaxed);
    }
}

/// Bump page-fault counter.  Called from the #PF handler.
#[inline]
pub fn bump_page_fault(pid: Pid) {
    if let Some(m) = lookup(pid) {
        m.pf_count.fetch_add(1, Ordering::Relaxed);
    }
}

/// Bump disk-read byte counter and the per-request counter (one call per
/// logical block-device read request, i.e. one `do_io`).
#[inline]
pub fn bump_disk_read(pid: Pid, bytes: u64) {
    if let Some(m) = lookup(pid) {
        m.disk_r_bytes.fetch_add(bytes, Ordering::Relaxed);
        m.disk_r_reqs.fetch_add(1, Ordering::Relaxed);
    }
}

/// Bump disk-write byte counter.
#[inline]
pub fn bump_disk_write(pid: Pid, bytes: u64) {
    if let Some(m) = lookup(pid) {
        m.disk_w_bytes.fetch_add(bytes, Ordering::Relaxed);
    }
}

/// Bump network-receive byte counter.
#[inline]
pub fn bump_net_read(pid: Pid, bytes: u64) {
    if let Some(m) = lookup(pid) {
        m.net_r_bytes.fetch_add(bytes, Ordering::Relaxed);
    }
}

/// Bump network-send byte counter.
#[inline]
pub fn bump_net_write(pid: Pid, bytes: u64) {
    if let Some(m) = lookup(pid) {
        m.net_w_bytes.fetch_add(bytes, Ordering::Relaxed);
    }
}

// ── Snapshot for kdb + periodic dump ─────────────────────────────────────

/// Public read-only snapshot of one PID's metrics.  Returned by [`snapshot`]
/// for the kdb `proc-metrics` op.  All values are loaded under `Relaxed`
/// ordering — a torn read between fields is possible but cosmetically
/// uninteresting at the rates these counters move.
#[derive(Clone, Copy, Debug)]
pub struct MetricsSnap {
    pub pid: Pid,
    pub sc_total: u64,
    pub sc_vm:    u64,
    pub sc_file:  u64,
    pub sc_net:   u64,
    pub sc_sync:  u64,
    pub sc_proc:  u64,
    pub sc_signal: u64,
    pub sc_other: u64,
    pub pf_count: u64,
    pub disk_r_bytes: u64,
    pub disk_w_bytes: u64,
    pub disk_r_reqs:  u64,
    pub net_r_bytes:  u64,
    pub net_w_bytes:  u64,
    pub last_sc_nr:   i32,
    pub last_sc_tick: u64,
}

impl MetricsSnap {
    /// [`ProcessMetrics::activity`] of the values in this snapshot.
    fn activity(&self) -> u64 {
        [self.pf_count, self.disk_r_bytes, self.disk_w_bytes, self.disk_r_reqs,
         self.net_r_bytes, self.net_w_bytes]
            .iter()
            .fold(self.sc_total, |a, c| a.wrapping_add(*c))
    }
}

/// Take a non-blocking snapshot of one PID's counters.  Returns `None` if
/// the slot is out of range or unregistered.
pub fn snapshot(pid: Pid) -> Option<MetricsSnap> {
    let m = lookup(pid)?;
    Some(MetricsSnap {
        pid,
        sc_total: m.sc_total(),
        sc_vm:    m.sc_vm.load(Ordering::Relaxed),
        sc_file:  m.sc_file.load(Ordering::Relaxed),
        sc_net:   m.sc_net.load(Ordering::Relaxed),
        sc_sync:  m.sc_sync.load(Ordering::Relaxed),
        sc_proc:  m.sc_proc.load(Ordering::Relaxed),
        sc_signal: m.sc_signal.load(Ordering::Relaxed),
        sc_other: m.sc_other.load(Ordering::Relaxed),
        pf_count: m.pf_count.load(Ordering::Relaxed),
        disk_r_bytes: m.disk_r_bytes.load(Ordering::Relaxed),
        disk_w_bytes: m.disk_w_bytes.load(Ordering::Relaxed),
        disk_r_reqs:  m.disk_r_reqs.load(Ordering::Relaxed),
        net_r_bytes:  m.net_r_bytes.load(Ordering::Relaxed),
        net_w_bytes:  m.net_w_bytes.load(Ordering::Relaxed),
        last_sc_nr:   m.last_sc_nr(),
        last_sc_tick: m.last_sc_tick.load(Ordering::Relaxed),
    })
}

/// Enumerate all currently-registered PIDs.  The caller filters by
/// liveness via [`snapshot`].
pub fn live_pids() -> alloc::vec::Vec<Pid> {
    let mut v = alloc::vec::Vec::new();
    for idx in 0..METRICS_TABLE_SIZE {
        if REGISTERED[idx].load(Ordering::Acquire) {
            v.push(idx as Pid);
        }
    }
    v
}

// ── Periodic emission ────────────────────────────────────────────────────

/// Emission cadence in ticks.  At `TICK_HZ = 100` this is ~5 s wall clock —
/// rare enough to keep serial overhead negligible, fast enough to let an
/// operator catch a 30 s plateau before the trial times out.
pub const EMIT_INTERVAL_TICKS: u64 = 500;

/// Threshold for the "stuck in syscall" tag.  At `TICK_HZ = 100` this
/// corresponds to ~3 s — well past any legitimate latency for non-blocking
/// syscalls, and shorter than any reasonable poll/futex timeout in
/// Mozilla / NSS code.
const STUCK_TICKS: u64 = 300;

/// Last tick at which [`emit_periodic`] published a snapshot block.  Used
/// to gate the timer-ISR call so emission happens at most once per
/// `EMIT_INTERVAL_TICKS` regardless of how many CPUs deliver the tick.
static LAST_EMIT_TICK: AtomicU64 = AtomicU64::new(0);

/// Set while a report runs, or while a test keeps the timer's reports away.
/// Its owner alone may call [`run_report`], which works in [`REPORT_CLASS`].
static REPORTING: AtomicBool = AtomicBool::new(false);

/// Per-process lines one report normally stops at.  A report runs in interrupt
/// context and every byte is a port write (a VM exit under a hypervisor), so
/// its length is time during which this CPU runs nothing else: 110 lines were
/// measured at 1.8 s under KVM.  16 leaves room for a multi-process browser
/// while bounding a report to a few hundred milliseconds on that machine.
pub const REPORT_LINES: usize = 16;

// What a slot has to say in one report, most interesting first.  Selection
// fills the report class by class, so a process that is stuck in a system
// call is only ever left out in favour of others that are stuck too.
const STUCK: u8 = 0;    // alive, inside one system call for >= STUCK_TICKS
const IN_CALL: u8 = 1;  // alive, inside a system call
const CHANGED: u8 = 2;  // alive, counters moved or call left since its last line
const EXITED: u8 = 3;   // exited, final line not printed yet
const CLASSES: usize = 4;
const QUIET: u8 = 4;    // alive, nothing new: counted, not printed
const SILENT: u8 = 5;   // unused slot, or final line printed
const PICKED: u8 = 6;   // selected for this report

/// Lines each class gets even when the classes before it have used up
/// [`REPORT_LINES`].  Processes parked in system calls are due in every report,
/// so without this 16 of them would hide a spinning process for good.
const CLASS_FLOOR: [usize; CLASSES] = [REPORT_LINES, 2, 1, 1];

/// Hard cap on the per-process lines of one report.
pub const MAX_REPORT_LINES: usize =
    REPORT_LINES + CLASS_FLOOR[1] + CLASS_FLOOR[2] + CLASS_FLOOR[3];

/// Per class, the slot at which the next report resumes its selection.
static REPORT_CURSOR: [AtomicUsize; CLASSES] = [const { AtomicUsize::new(0) }; CLASSES];

/// Working memory of [`run_report`]: the class of each slot.  Static because a
/// report runs on an interrupted kernel stack, which can be a small one without
/// a guard page.  Guarded by [`REPORTING`].
static REPORT_CLASS: [AtomicU8; METRICS_TABLE_SIZE] =
    [const { AtomicU8::new(SILENT) }; METRICS_TABLE_SIZE];

/// One line of a report, handed to the sink of [`run_report`].
struct ReportLine {
    snap: MetricsSnap,
    /// `Some(ticks)` when the process is inside `snap.last_sc_nr`.
    in_call: Option<u64>,
    exited: bool,
}

/// If `tick` is past the next emission boundary, publish one
/// `[PROC-METRICS]` block.  Safe to call from any context (timer ISR or
/// scheduler tail).  Wait-free in the common case (one atomic load); takes
/// no locks on the fast path.  When the boundary is crossed it CAS-claims
/// the publish slot so only one CPU emits per interval, and it skips the
/// interval if the previous report is still being printed.
pub fn maybe_emit_periodic(tick: u64) {
    let last = LAST_EMIT_TICK.load(Ordering::Relaxed);
    if tick.saturating_sub(last) < EMIT_INTERVAL_TICKS { return; }
    if REPORTING.swap(true, Ordering::Acquire) { return; }
    // Try to claim this interval.  If another CPU beat us, bail.
    if LAST_EMIT_TICK.compare_exchange(
        last, tick, Ordering::AcqRel, Ordering::Relaxed
    ).is_ok() {
        emit_periodic(tick);
    }
    REPORTING.store(false, Ordering::Release);
}

/// Classify one slot for the report at `tick`.
fn classify(idx: usize, tick: u64) -> u8 {
    let Some(m) = lookup(idx as Pid) else { return SILENT };
    let exit = m.exit_state.load(Ordering::Acquire);
    let activity = m.activity();
    if exit == FINAL_LINE_PRINTED || activity == 0 { return SILENT; }
    if exit == HAS_EXITED { return EXITED; }
    if m.last_sc_nr() >= 0 {
        let since = m.last_sc_tick.load(Ordering::Relaxed);
        return if tick.saturating_sub(since) >= STUCK_TICKS { STUCK } else { IN_CALL };
    }
    if activity != m.reported.load(Ordering::Relaxed)
        || m.reported_in_call.load(Ordering::Relaxed) { CHANGED } else { QUIET }
}

/// Decide what the report at `tick` says and hand each line to `line`, in PID
/// order.  Returns, indexed by class, how many processes had something to say
/// but did not fit, and in the last element ([`QUIET`]) how many live ones had
/// nothing new.  Those that did not fit stay due, and the next report starts
/// selecting a class after the last slot it took from it, so the processes of
/// one class take turns.
///
/// Lock-free and allocation-free (see [`emit_periodic`]).  The caller owns
/// [`REPORTING`].  Not inlined, so that the test of its stack use measures it.
#[inline(never)]
fn run_report(tick: u64, mut line: impl FnMut(&ReportLine)) -> [usize; CLASSES + 1] {
    // PID 0 (idle) is never reported.
    let class = &REPORT_CLASS;
    let mut left = [0usize; CLASSES + 1];
    for idx in 1..METRICS_TABLE_SIZE {
        let c = classify(idx, tick);
        class[idx].store(c, Ordering::Relaxed);
        if let Some(n) = left.get_mut(c as usize) { *n += 1; }
    }

    let mut room = REPORT_LINES;
    for c in 0..CLASSES {
        room = room.max(CLASS_FLOOR[c]);
        let start = REPORT_CURSOR[c].load(Ordering::Relaxed);
        for k in 0..METRICS_TABLE_SIZE {
            if room == 0 || left[c] == 0 { break; }
            let idx = (start + k) % METRICS_TABLE_SIZE;
            if class[idx].load(Ordering::Relaxed) as usize == c {
                class[idx].store(PICKED, Ordering::Relaxed);
                left[c] -= 1;
                room -= 1;
                REPORT_CURSOR[c].store((idx + 1) % METRICS_TABLE_SIZE, Ordering::Relaxed);
            }
        }
    }

    for idx in 1..METRICS_TABLE_SIZE {
        if class[idx].load(Ordering::Relaxed) != PICKED { continue; }
        let Some(m) = lookup(idx as Pid) else { continue };
        // Read before the counters: Acquire pairs with `mark_exited`, so the
        // final line carries everything the exiting thread counted.
        let exited = m.exit_state.load(Ordering::Acquire) != ALIVE;
        let Some(snap) = snapshot(idx as Pid) else { continue };
        let in_call = (!exited && snap.last_sc_nr >= 0)
            .then(|| tick.saturating_sub(snap.last_sc_tick));
        m.reported.store(snap.activity(), Ordering::Relaxed);
        m.reported_in_call.store(in_call.is_some(), Ordering::Relaxed);
        if exited { m.exit_state.store(FINAL_LINE_PRINTED, Ordering::Relaxed); }
        line(&ReportLine { snap, in_call, exited });
    }
    left
}

/// Emit one `[PROC-METRICS]` block to the serial console: a line for each
/// process with something new to say (see [`run_report`]) and one summary line
/// if any live process is missing from it or the cap cut it short.  The name is
/// `?` when `PROCESS_TABLE` is contended.  Returns the number of processes that
/// did not fit.
///
/// ALLOCATION-FREE by construction.  This runs from the timer ISR (via
/// [`maybe_emit_periodic`]); a heap allocation here would take the global
/// allocator lock from interrupt context, and any allocation whose bytes land
/// in a live block header corrupts the heap.  Names and the stuck-syscall tag
/// are rendered into fixed stack buffers, the slot table is iterated directly
/// (no `live_pids()` `Vec`), and `serial_println!` formats straight to the UART
/// — nothing on this path calls the allocator.
fn emit_periodic(tick: u64) -> usize {
    use crate::util::no_alloc_fmt::ArrayWriter;

    let left = run_report(tick, |&ReportLine { snap: s, in_call, exited }| {
        let pid = s.pid;

        // Resolve the process name into a fixed stack buffer.  A brief
        // `try_lock` copies the NUL-terminated name bytes without holding
        // PROCESS_TABLE across the (slow) serial write and without a heap
        // String; if the table is contended we emit "?" (cosmetic).
        let mut namebuf = [0u8; 64];
        let mut nlen = 0usize;
        if let Some(g) = crate::proc::PROCESS_TABLE.try_lock() {
            if let Some(p) = g.iter().find(|p| p.pid == pid) {
                let end = p.name.iter().position(|&b| b == 0)
                    .unwrap_or(p.name.len())
                    .min(namebuf.len());
                namebuf[..end].copy_from_slice(&p.name[..end]);
                nlen = end;
            }
        }
        let name = if nlen > 0 {
            core::str::from_utf8(&namebuf[..nlen]).unwrap_or("?")
        } else {
            "?"
        };

        // Stuck-syscall tag rendered into a fixed stack buffer (no `format!`).
        // `in_call` implies `last_sc_nr >= 0`, which makes the `as u64` cast
        // exact.  A process that has exited gets `exited=1` instead.
        let mut tagbuf = [0u8; 48];
        let mut tagw = ArrayWriter::new(&mut tagbuf);
        if let Some(delta) = in_call {
            tagw.push_str(if delta >= STUCK_TICKS { " STUCK_IN_NR=" } else { " cur_nr=" });
            tagw.push_dec_u64(s.last_sc_nr as u64);
            tagw.push_byte(b'@');
            tagw.push_dec_u64(delta);
            tagw.push_byte(b't');
        } else if exited {
            tagw.push_str(" exited=1");
        }
        let stuck = core::str::from_utf8(tagw.as_bytes()).unwrap_or("");

        crate::serial_println!(
            "[PROC-METRICS] tick={} pid={} name={} sc={} (vm={} file={} net={} sync={} proc={} sig={} other={}) pf={} disk=R{}/W{} rreq={} net=R{}/W{}{}",
            tick, pid, name, s.sc_total,
            s.sc_vm, s.sc_file, s.sc_net, s.sc_sync, s.sc_proc,
            s.sc_signal, s.sc_other,
            s.pf_count,
            s.disk_r_bytes, s.disk_w_bytes,
            s.disk_r_reqs,
            s.net_r_bytes, s.net_w_bytes,
            stuck
        );
    });

    let omitted: usize = left[..CLASSES].iter().sum();
    let quiet = left[QUIET as usize];
    if omitted > 0 || quiet > 0 {
        // No `pid=` or `sc=` token: readers key per-process lines on those.
        crate::serial_println!(
            "[PROC-METRICS] tick={} omitted={} (stuck:{} in_call:{} changed:{} exited:{}) quiet={}",
            tick, omitted, left[0], left[1], left[2], left[3], quiet
        );
    }
    omitted
}

// ── Tests ────────────────────────────────────────────────────────────────

#[cfg(feature = "test-mode")]
pub fn run_self_test() -> bool {
    // The last PID the table covers: no process in the suite gets that far.
    let pid: Pid = METRICS_TABLE_SIZE as Pid - 1;
    register(pid);

    // Category bucketing
    enter_syscall(pid, 0, 1);   // read -> File
    enter_syscall(pid, 9, 1);   // mmap -> Vm
    enter_syscall(pid, 41, 1);  // socket -> Net
    enter_syscall(pid, 202, 1); // futex -> Sync
    enter_syscall(pid, 56, 1);  // clone -> Proc
    enter_syscall(pid, 13, 1);  // rt_sigaction -> Signal
    enter_syscall(pid, 99999, 1); // unknown -> Other

    bump_page_fault(pid);
    bump_disk_read(pid, 4096);
    bump_disk_write(pid, 8192);
    bump_net_read(pid, 100);
    bump_net_write(pid, 200);

    let s = snapshot(pid).expect("snapshot present");
    let ok = s.sc_file == 1 && s.sc_vm == 1 && s.sc_net == 1
        && s.sc_sync == 1 && s.sc_proc == 1 && s.sc_signal == 1
        && s.sc_other == 1 && s.sc_total == 7
        && s.pf_count == 1
        && s.disk_r_bytes == 4096 && s.disk_w_bytes == 8192
        && s.net_r_bytes == 100 && s.net_w_bytes == 200;

    // leave_syscall clears the sentinel
    leave_syscall(pid);
    let s2 = snapshot(pid).expect("snapshot present");
    let ok2 = s2.last_sc_nr == -1;

    // unregister hides the slot
    unregister(pid);
    let ok3 = snapshot(pid).is_none();

    // Out-of-range PID is a silent no-op
    bump_page_fault(METRICS_TABLE_SIZE as Pid + 100);
    let ok4 = snapshot(METRICS_TABLE_SIZE as Pid + 100).is_none();

    ok && ok2 && ok3 && ok4
}

/// Test-only: has the exit path marked `pid` exited?
#[cfg(feature = "test-mode")]
pub fn has_exited(pid: Pid) -> bool {
    lookup(pid).is_some_and(|m| m.exit_state.load(Ordering::Acquire) != ALIVE)
}

/// Test-only: keeps the timer's own reports from running, so a test that calls
/// [`run_report`] sees every line.  Reports resume, a full interval later, on
/// drop.
#[cfg(feature = "test-mode")]
pub struct HoldReports(());

#[cfg(feature = "test-mode")]
impl HoldReports {
    pub fn new() -> Self {
        // A report under way on another CPU finishes first.
        while REPORTING.swap(true, Ordering::Acquire) { core::hint::spin_loop(); }
        HoldReports(())
    }

    /// Run `reports` consecutive reports at `tick` without printing them and
    /// return, per PID in `pids`, how many lines it got.
    pub fn count_lines(&self, tick: u64, reports: usize, pids: &[Pid]) -> alloc::vec::Vec<usize> {
        let mut n = alloc::vec![0; pids.len()];
        for _ in 0..reports {
            run_report(tick, |l| {
                if let Some(i) = pids.iter().position(|&p| p == l.snap.pid) { n[i] += 1; }
            });
        }
        n
    }
}

#[cfg(feature = "test-mode")]
impl Drop for HoldReports {
    fn drop(&mut self) {
        LAST_EMIT_TICK.store(crate::arch::x86_64::irq::get_ticks(), Ordering::SeqCst);
        REPORTING.store(false, Ordering::Release);
    }
}

#[cfg(feature = "test-mode")]
#[inline(always)]
fn stack_pointer() -> u64 {
    let sp: u64;
    // SAFETY: reads a register.
    unsafe { core::arch::asm!("mov {}, rsp", out(reg) sp, options(nomem, nostack, preserves_flags)) };
    sp
}

/// Most stack [`run_report`] may use itself.  It needs a few saved registers,
/// two short arrays and one snapshot, whatever the size of the table.
#[cfg(feature = "test-mode")]
const REPORT_STACK_LIMIT: u64 = 768;

/// Scratch slots for the tests below: the end of the table, which no process in
/// the suite reaches.
#[cfg(feature = "test-mode")]
const SCRATCH: core::ops::Range<Pid> = METRICS_TABLE_SIZE as Pid - 50..METRICS_TABLE_SIZE as Pid;

/// Reports that are enough to print every slot once under the cap.
#[cfg(feature = "test-mode")]
pub const REPORTS_TO_DRAIN: usize = METRICS_TABLE_SIZE.div_ceil(REPORT_LINES);

/// Test-only: a report says only what is new.  30 exited processes, one live
/// process whose counters move, one inside a system call and one idle: once
/// everything has been said, the next report has a line for the second and the
/// third (tagged) and for nobody else.  When the third leaves its call, one
/// untagged line takes the tag back.  From then on it is counted as quiet, and
/// so is a process with one thread still in a call after another returned.
#[cfg(feature = "test-mode")]
pub fn report_only_news_selftest() -> Result<(), alloc::string::String> {
    use alloc::format;
    let hold = HoldReports::new();
    let finished = SCRATCH.start..SCRATCH.start + 30;
    let [moving, stuck, idle] = [finished.end, finished.end + 1, finished.end + 2];
    let all: alloc::vec::Vec<Pid> = (finished.start..=idle).collect();
    for &p in &all { register(p); bump_page_fault(p); }
    enter_syscall(stuck, 202, 5);
    for p in finished.clone() { mark_exited(p); }

    let tick = 5 + STUCK_TICKS;
    let first = hold.count_lines(tick, REPORTS_TO_DRAIN, &all);
    bump_disk_read(moving, 4096);
    let mut second = alloc::vec::Vec::new();
    run_report(tick, |l| {
        if all.contains(&l.snap.pid) { second.push((l.snap.pid, l.in_call, l.exited)); }
    });

    leave_syscall(stuck);
    let mut third = alloc::vec::Vec::new();
    run_report(tick, |l| {
        if all.contains(&l.snap.pid) { third.push((l.snap.pid, l.in_call, l.exited)); }
    });
    let fourth = hold.count_lines(tick, 2, &all);
    // `idle` stands for two threads: one stays in its call, one returns.
    enter_syscall(idle, 202, 5);
    enter_syscall(idle, 0, 6);
    leave_syscall(idle);
    let threads = hold.count_lines(tick, 2, &all);
    // At least: the system's own processes may be quiet too.
    let quiet = run_report(tick, |_| ())[QUIET as usize];
    let all_quiet = [moving, stuck, idle].iter().all(|&p| classify(p as usize, tick) == QUIET);
    for &p in &all { unregister(p); }

    if let Some(i) = (0..30).find(|&i| first[i] != 1) {
        return Err(format!("exited pid {} got {} lines in {} reports, expected one final line",
            all[i], first[i], REPORTS_TO_DRAIN));
    }
    if first[32] != 1 {
        return Err(format!("unchanged live pid {} got {} lines, expected 1", idle, first[32]));
    }
    if first[31] != REPORTS_TO_DRAIN {
        return Err(format!("pid {} inside a call got {} lines in {} reports",
            stuck, first[31], REPORTS_TO_DRAIN));
    }
    if second != [(moving, None, false), (stuck, Some(STUCK_TICKS), false)] {
        return Err(format!("last report said {:?}", second));
    }
    if third != [(stuck, None, false)] || fourth.iter().any(|&n| n != 0) {
        return Err(format!("after pid {} left its call: {:?}, then {:?} lines; expected one \
            untagged line, then none", stuck, third, fourth));
    }
    if threads[32] != 1 || !all_quiet || quiet < 3 {
        return Err(format!("3 live processes with nothing new: {} lines for the threaded one, \
            all quiet: {}, quiet={}", threads[32], all_quiet, quiet));
    }
    Ok(())
}

/// Test-only: a report never exceeds the cap, counts what it left out, leaves
/// out exited processes first and stuck ones last, and gets round to everyone,
/// also to those in the other classes while more processes are stuck than fit.
/// Nor does it put anything the size of the table on the interrupted stack.
#[cfg(feature = "test-mode")]
pub fn report_cap_selftest() -> Result<(), alloc::string::String> {
    use alloc::format;
    let hold = HoldReports::new();
    let tick = 5 + STUCK_TICKS;
    // Everything the running system itself has to say is out of the way.
    hold.count_lines(tick, REPORTS_TO_DRAIN, &[]);

    // The stuck process has the highest PID: a cap applied in table order
    // would cut it off.
    let stuck = SCRATCH.end - 1;
    for p in SCRATCH { register(p); bump_page_fault(p); }
    for p in SCRATCH.start..SCRATCH.start + 10 { mark_exited(p); }
    enter_syscall(stuck, 202, 5);

    let mut said = alloc::vec::Vec::new();
    let (sp, mut sp_inside) = (stack_pointer(), 0);
    let left = run_report(tick, |l| {
        sp_inside = stack_pointer();
        said.push((l.snap.pid, l.in_call, l.exited));
    });
    let stack_used = sp.saturating_sub(sp_inside);
    let lines = said.len();
    let omitted: usize = left.iter().sum();
    let saw_stuck = said.contains(&(stuck, Some(STUCK_TICKS), false));
    let exited_said = said.iter().filter(|l| SCRATCH.contains(&l.0) && l.2).count();

    // The rest follows in later reports; then more stuck processes than one
    // report holds take turns.
    let all: alloc::vec::Vec<Pid> = SCRATCH.collect();
    let later = hold.count_lines(tick, REPORTS_TO_DRAIN, &all);
    for &p in &all[10..] { enter_syscall(p, 202, 5); }
    let turns = hold.count_lines(tick, 40usize.div_ceil(REPORT_LINES) + 1, &all[10..]);

    // 36 stuck processes, two that make system calls all the time, one whose
    // counters race outside a call, and one that has just exited.
    let [caller_a, caller_b, racing, finished] = [all[10], all[11], all[12], all[13]];
    enter_syscall(caller_a, 0, tick);
    enter_syscall(caller_b, 0, tick);
    leave_syscall(racing);
    mark_exited(finished);
    let mut crowded = alloc::vec![0; all.len()];
    let mut longest = 0;
    for _ in 0..4 {
        bump_page_fault(racing);
        let mut n = 0;
        run_report(tick, |l| {
            n += 1;
            if let Some(i) = all.iter().position(|&p| p == l.snap.pid) { crowded[i] += 1; }
        });
        longest = longest.max(n);
    }
    for p in SCRATCH { unregister(p); }

    if stack_used == 0 || stack_used > REPORT_STACK_LIMIT {
        return Err(format!("a report takes {} bytes of the interrupted stack, limit {}",
            stack_used, REPORT_STACK_LIMIT));
    }
    if lines > MAX_REPORT_LINES || longest > MAX_REPORT_LINES || lines + omitted < all.len() {
        return Err(format!("{} lines + {} omitted, later {} lines (cap {}, {} due)",
            lines, omitted, longest, MAX_REPORT_LINES, all.len()));
    }
    if !saw_stuck || left[STUCK as usize] != 0 {
        return Err(format!("the stuck process was left out (left {:?})", left));
    }
    if exited_said != 1 || left[EXITED as usize] != 9 {
        return Err(format!("{} exited processes in a full report, expected 1 (left {:?})",
            exited_said, left));
    }
    if let Some(i) = (0..all.len()).find(|&i| later[i] == 0 && said.iter().all(|l| l.0 != all[i])) {
        return Err(format!("pid {} was left out and never reported later", all[i]));
    }
    if turns.contains(&0) {
        return Err(format!("a stuck process never got its turn: {:?}", turns));
    }
    if crowded[13] != 1 || crowded[10..].contains(&0) {
        return Err(format!("4 reports with 36 stuck processes: lines per process \
            [in call, in call, racing, exited, stuck..] {:?}", &crowded[10..]));
    }
    Ok(())
}

/// Test-only: assert the periodic ISR emit path allocates ZERO heap blocks.
///
/// `emit_periodic` runs from the timer ISR (via [`maybe_emit_periodic`]).  A
/// heap allocation there takes the global allocator lock from interrupt context
/// and — observed under SMP=2 heavy load — corrupted a live block header (the
/// former `format!`/`String`/`Vec` emit path).  This registers a PID with
/// activity and a stuck-syscall tag (the exact `STUCK_IN_NR=` render that used
/// to `format!`) plus enough others to need the summary line, one of them
/// exited, then measures the monotonic heap-alloc counter across a direct
/// `emit_periodic` call with interrupts masked (so the timer ISR cannot fire on
/// this core and perturb the count; the AP idles without allocating).  Returns
/// `true` iff those lines were printed and the counter did not advance — i.e.
/// the emit path is alloc-free.
#[cfg(feature = "test-mode")]
pub fn emit_no_alloc_selftest() -> bool {
    let _hold = HoldReports::new();
    let pid: Pid = SCRATCH.start;
    let exited: Pid = pid + 1;
    let filler = pid + 2..pid + 2 + MAX_REPORT_LINES as Pid;
    for p in pid..filler.end {
        register(p);
        bump_page_fault(p);      // activity so the pid isn't skipped
    }
    enter_syscall(pid, 202, 5);  // last_sc_nr=202, last_sc_tick=5
    mark_exited(exited);

    let prior_flags: u64;
    unsafe {
        core::arch::asm!(
            "pushfq", "pop {f}", "cli",
            f = out(reg) prior_flags,
            options(nomem, preserves_flags),
        );
    }

    let (alloc_before, ..) = crate::perf::heap_alloc_stats();
    // Large tick so (tick - last_sc_tick) >= STUCK_TICKS → exercises the
    // STUCK_IN_NR tag render (the former `format!` path).  The first report is
    // full, so it ends with the summary line; the second reaches the rest.
    let omitted = emit_periodic(5 + STUCK_TICKS + 10);
    let stuck_printed = METRICS[pid as usize].reported.load(Ordering::Relaxed) != 0;
    for _ in 0..3 { emit_periodic(5 + STUCK_TICKS + 10); }
    let exited_printed =
        METRICS[exited as usize].exit_state.load(Ordering::Relaxed) == FINAL_LINE_PRINTED;
    let (alloc_after, ..) = crate::perf::heap_alloc_stats();

    if prior_flags & (1 << 9) != 0 {
        unsafe { core::arch::asm!("sti", options(nomem, nostack, preserves_flags)); }
    }

    for p in pid..filler.end { unregister(p); }
    omitted > 0 && stuck_printed && exited_printed && alloc_after == alloc_before
}
