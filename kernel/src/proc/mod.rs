//! Process & Thread Management Subsystem
//!
//! Manages process control blocks, threads, context switching, and lifecycle.
//! Inspired by the NT Process Manager executive component.
//!
//! # Architecture
//! - Each **Process** owns an address space (CR3) and a collection of threads.
//! - Each **Thread** has its own kernel stack and saved register context.
//! - The scheduler operates on threads, not processes.
//! - PID 0 is the idle process (runs when no other thread is ready).

extern crate alloc;

pub mod cputime;
pub mod elf;
pub mod hello_elf;
pub mod hello_pe;
pub mod hello_win32_pe;
// Astryx Native SDK Phase 0 sample (EI_OSABI=0xFF native binary).  Embedded
// only for the test suite, which uses it to prove EI_OSABI→Aether exec
// routing; production / firefox builds don't carry it.
#[cfg(feature = "test-mode")]
pub mod native_hello_elf;
pub mod pe;
// Ring-3 probe for the sigaction(2) register-restore contract; test-only.
#[cfg(any(feature = "firefox-test-core", feature = "test-mode"))]
pub mod sigreturn_regs_elf;
// Ring-3 probes for the page-fault user/kernel address split; test-only.
#[cfg(any(feature = "firefox-test-core", feature = "test-mode"))]
pub mod pf_probe_elf;
// Ring-3 probe for the in-kernel test dispatch bypass scope; test-only.
#[cfg(feature = "test-mode")]
pub mod kdispatch_probe_elf;
// Ring-3 probes for the CR0.WP (kernel store into a read-only page) tests.
#[cfg(feature = "test-mode")]
pub mod wp_probe_elf;
// Ring-3 probe for the FPU/SSE state new threads and images start with;
// test-only.
#[cfg(feature = "test-mode")]
pub mod fpu_init_elf;
// Ring-3 fork/clone/vfork probe for the large-thread-ID test; test-only.
#[cfg(any(feature = "firefox-test-core", feature = "test-mode"))]
pub mod large_tid_elf;
// Ring-3 hostile-pointer probe for the fault-recoverable user-access API;
// test-only.
#[cfg(any(feature = "firefox-test-core", feature = "test-mode"))]
pub mod uaccess_probe_elf;
pub mod proc_metrics;
#[cfg(feature = "qga")]
pub mod qga_elf;
// `sample` provides the per-TID syscall + Ring-3 RIP tracker.  Writers
// (timer ISR + syscall dispatch) are gated behind `firefox-test`, but
// the module itself is always compiled so kdb introspection ops
// (proc-list / proc / thread-park-audit / rip-trace) can reference its
// types and helpers unconditionally.  The static slot table is ~16 KiB
// BSS — negligible.  Readers behave correctly when no writes have ever
// happened (all slots return None / 0).
pub mod sample;
pub mod stack_walk;
pub mod thread;
pub mod usermode;
pub mod vdso;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use spin::Mutex;

/// Process ID type.
pub type Pid = u64;
/// Thread ID type.
pub type Tid = u64;

/// Process state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessState {
    /// Active — has at least one running/ready thread.
    Active,
    /// All threads are blocked or sleeping.
    Waiting,
    /// Terminating: one thread owns the process's exit (`claim_exit`) and is
    /// releasing its resources.  The exit status is recorded, but a wait does
    /// not see it yet.
    Exiting,
    /// Terminated and waiting for the parent to collect its status.  The
    /// address space has been released, or passed on to another process that
    /// still runs on it (`pass_on_address_space`): `vm_space` is `None`.
    Zombie,
}

impl ProcessState {
    /// The process has begun, or finished, terminating.
    pub fn is_terminating(self) -> bool {
        matches!(self, ProcessState::Exiting | ProcessState::Zombie)
    }
}

/// A range the kernel mapped for a vfork(2) child in the address space the
/// child borrows.  `cr3` names that address space: the child's parent pid does
/// not, because the parent may die first and hand the child to pid 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VforkRange {
    pub cr3: u64,
    pub base: u64,
    pub length: u64,
}

/// Thread state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreadState {
    /// Ready to run (in the scheduler's run queue).
    Ready,
    /// Currently executing on a CPU.
    Running,
    /// Blocked waiting for I/O, mutex, or event.
    Blocked,
    /// Sleeping for a specified number of ticks.
    Sleeping,
    /// Thread has exited.
    Dead,
}

/// Which signals may end the wait of a `Blocked` or `Sleeping` thread early.
///
/// Recorded by the park itself, in the THREAD_TABLE hold that makes the thread
/// wait, so it always describes the current wait; in any other state it means
/// nothing.  A thread that parks with another class than `Uninterruptible` then
/// sleeps through [`sleep_killable`] or [`sleep_interruptible`], and leaves the
/// wait if [`crate::signal::interrupted`] says so.
///
/// Only a signal that ends the process makes a waiting thread runnable (see
/// `ipc::waitlist::wake_for_fatal_signal`).  One that runs a handler ends an
/// `Interruptible` wait if it is pending when the wait begins; later ones are
/// seen when something else ends the sleep.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitClass {
    /// None: a signal takes effect when the wait is over.
    Uninterruptible,
    /// Only one that ends the process.
    Killable,
    /// Any that ends the process or runs a handler (EINTR, signal(7)).
    Interruptible,
}

/// Saved CPU register context for context switching.
///
/// This matches the stack layout used by our context switch assembly.
/// Callee-saved registers only — the System V ABI says
/// rbx, rbp, r12-r15 are callee-saved. We also save rsp and rip.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct CpuContext {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub rbx: u64,
    pub rbp: u64,
    pub rsp: u64,
    pub rflags: u64,
    pub cr3: u64,
}

impl Default for CpuContext {
    fn default() -> Self {
        Self {
            r15: 0, r14: 0, r13: 0, r12: 0,
            rbx: 0, rbp: 0, rsp: 0,
            rflags: 0x202, // IF flag set
            cr3: 0,
        }
    }
}

/// The creator's user registers at its fork/vfork/clone system call; the child
/// enters user mode with the same values.
///
/// A system call destroys only RCX and R11 and returns its result in RAX
/// (System V x86-64 psABI, appendix A.2.1), and the child of fork(2) or
/// clone(2) continues after the call as a copy of its creator.  So this holds
/// every general register except those three (RAX is 0 in the child) and RSP,
/// which is `Thread::user_entry_rsp`.  C libraries rely on the argument
/// registers too: `clone` keeps the thread function in R9, `clone3` keeps the
/// function in RDX and its argument in R8, and `vfork` keeps its own return
/// address in RDX, because the child overwrites the stack slot it came from.
///
/// All zero (the default) for the first thread of a new program.
/// `#[repr(C)]`: `usermode::jump_to_user_mode` reads the fields by offset.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct ForkUserRegs {
    pub rbp: u64,
    pub rbx: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub r9: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub r8: u64,
    pub r10: u64,
}

/// The per-CPU idle role a thread plays, if any.
///
/// Idle-ness is an explicit property of the thread record, set once where the
/// idle thread is constructed and never inherited: every fork/clone/spawn path
/// builds its child with [`IdleRole::None`].  No scheduling, stealing, waking,
/// reaping or reporting decision may infer it from the numeric value of a
/// thread ID — IDs come from one monotonically increasing counter and carry no
/// meaning beyond identity (POSIX `pthread_create(3)` / `fork(2)`: a created
/// thread or process is schedulable whatever its ID).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum IdleRole {
    /// An ordinary thread.
    None = 0,
    /// The boot processor's idle thread (TID 0).  It doubles as the BSP poll
    /// reactor, so the picker schedules it as an ordinary `PRIORITY_IDLE`
    /// peer; only its permanence (never reaped) follows from this role.
    Boot = 1,
    /// An application processor's idle thread: pinned to its CPU, never
    /// mirrored onto a runqueue, never stolen, chosen only as the fallback
    /// when nothing else on that CPU is runnable.
    Ap = 2,
}

pub struct Thread {
    /// Thread ID (globally unique).
    pub tid: Tid,
    /// Owning process ID.
    pub pid: Pid,
    /// Thread state.
    pub state: ThreadState,
    /// Saved CPU context (for context switch).
    ///
    /// Heap-allocated for the same reason as `ctx_rsp_valid`: the picker
    /// captures `&mut cur.context.rsp` as a raw pointer under
    /// `THREAD_TABLE.lock()`, drops the lock, and only later passes that
    /// pointer to `switch_context_asm` which executes `mov [rdi], rsp`
    /// to save the outgoing RSP.  If `THREAD_TABLE: Vec<Thread>` reallocates
    /// in the lock-drop window, an embedded `CpuContext` would dangle and
    /// the save would write into freed memory; the resumed-side read
    /// (`cur.context.rsp` under a fresh lock) would then return the stale
    /// pre-switch value, restoring the wrong stack.  A `Box<CpuContext>`
    /// has a stable heap address for the lifetime of the `Thread`.
    pub context: alloc::boxed::Box<CpuContext>,
    /// Kernel stack base (lowest address; stack grows down).
    pub kernel_stack_base: u64,
    /// Kernel stack size in bytes.
    pub kernel_stack_size: u64,
    /// If sleeping, the tick count at which to wake.
    pub wake_tick: u64,
    /// While `Blocked` or `Sleeping`: which signals may end the wait.
    pub wait_class: WaitClass,
    /// Thread name, the `comm` of proc_pid_comm(5): see [`comm_of`].
    pub name: [u8; 32],
    /// When the thread started and how long it has run.
    pub cpu_time: cputime::ThreadTime,
    /// Exit code.
    pub exit_code: i64,
    /// FPU/SSE state saved by `fxsave` (512 bytes, 16-byte aligned).
    /// `None` means the thread has never used FPU — lazy allocation.
    pub fpu_state: Option<alloc::boxed::Box<FpuState>>,
    /// User-mode entry RIP (for user_mode_bootstrap / fork_child_return).
    pub user_entry_rip: u64,
    /// User-mode entry RSP (for user_mode_bootstrap / fork_child_return).
    pub user_entry_rsp: u64,
    /// Current scheduling priority (0–31; higher = higher priority).
    pub priority: u8,
    /// Base priority to decay back to after a boost.
    pub base_priority: u8,
    /// Thread-local storage base address (loaded into FS_BASE on context switch).
    /// 0 means no TLS area is allocated for this thread.
    pub tls_base: u64,
    /// GS.base for Win32 threads (TEB address).  0 for Linux/native threads.
    /// Loaded into GS_BASE (MSR 0xC000_0101) in `user_mode_bootstrap`.
    pub gs_base: u64,
    /// CPU affinity: if `Some(cpu_id)`, schedule only on that CPU.
    /// `None` means the thread can run on any CPU.
    pub cpu_affinity: Option<u8>,
    /// Last CPU this thread ran on (for cache affinity).
    pub last_cpu: u8,
    /// True until this thread has been scheduled for the first time.
    /// schedule() skips the premature CR3 switch for first-run threads so
    /// that user_mode_bootstrap() can correctly switch to the user CR3
    /// after the initial context-switch lands on the kernel stack.
    pub first_run: bool,
    /// Global `TICK_COUNT` snapshot at which this thread entered (and has
    /// continuously remained in) the `Ready` state without yet being
    /// selected to run — i.e. the start of its current run-queue wait.
    ///
    /// `0` is the "not currently waiting / unstamped" sentinel.  The picker
    /// stamps this lazily (it walks the whole table each iteration under
    /// `THREAD_TABLE`, so a freshly-Readied thread is stamped within ~1 tick)
    /// and clears it to `0` the moment the thread is selected to Run.  The
    /// picker derives a wait-age from `now - ready_since_tick` and applies an
    /// escalating anti-starvation score bonus (with a hard force-select
    /// ceiling) so a runnable thread that is continuously out-scored by
    /// wake-boosted peers cannot be starved indefinitely.  This is the
    /// AstryxOS analogue of the POSIX/`sched(7)` SCHED_OTHER guarantee that a
    /// runnable task accrues owed service the longer it is passed over and
    /// eventually becomes the highest-priority choice (longest-waiting wins).
    pub ready_since_tick: u64,
    /// Perf P2 phase 2a: where this thread is currently mirrored in the per-CPU
    /// runqueues (`sched::percpu`).  `None` ⇒ not in any runqueue; `Some((cpu,
    /// prio))` ⇒ enqueued on `RQS[cpu]` at priority level `prio`.  Maintained
    /// exclusively by `percpu::mirror_maintain` (under `THREAD_TABLE`); every
    /// constructor initialises it to `None` (a freshly-built thread is not yet
    /// mirrored — the first scheduling pass enqueues it).  This is a pure
    /// bookkeeping shadow of the mirror's membership and drives no scheduling
    /// decision in this phase.
    pub mirror_slot: crate::sched::percpu::MirrorSlot,
    /// True when context.rsp holds a valid saved kernel RSP.
    ///
    /// Set to `false` in schedule() just before marking the thread Ready,
    /// and set back to `true` inside switch_context_asm right after saving
    /// the RSP.  Other CPUs' schedulers skip threads where this is `false`
    /// to prevent using a stale kernel RSP before the owning CPU has
    /// finished saving the new one (SMP context-switch race guard).
    ///
    /// Heap-allocated via `Box` so the address is stable across `Vec` growth
    /// of `THREAD_TABLE`.  The picker captures `as_ptr()` under the table
    /// lock and the asm `mov byte ptr [rdx], 1` write happens AFTER the lock
    /// is dropped — if another CPU pushes a new thread and the Vec
    /// reallocates in that window, an embedded AtomicBool's address would
    /// dangle.  The `Box` indirection guarantees the address survives any
    /// movement of the surrounding `Thread` value.
    pub ctx_rsp_valid: alloc::boxed::Box<core::sync::atomic::AtomicBool>,
    /// Virtual address to clear (write 0 + futex-wake) on thread exit.
    /// Set by CLONE_CHILD_CLEARTID flag in clone(). 0 = not set.
    pub clear_child_tid: u64,
    /// The creator's user registers at its fork/clone call; loaded once, by
    /// `usermode::user_mode_bootstrap`, for the first entry to user mode.
    pub fork_user_regs: ForkUserRegs,
    /// vfork completion: TID of the parent thread to wake when this child
    /// calls execve() or exit().  None = not a vfork child.
    /// Linux equivalent: task_struct->vfork_done (completion semaphore).
    pub vfork_parent_tid: Option<u64>,
    /// Linux robust futex list head (set_robust_list / get_robust_list).
    /// Stored as a raw user-space pointer; the kernel only passes it back
    /// on get_robust_list — it never dereferences it in normal operation.
    pub robust_list_head: u64,
    /// Length of the robust list structure (always sizeof(struct robust_list_head)
    /// = 24 bytes in practice, but stored verbatim as passed by glibc).
    pub robust_list_len: usize,
    /// Per `clone(2)`/`vfork(2)`: when a `CLONE_VM|CLONE_VFORK` child is given
    /// a `new_stack` argument that lies inside the parent's user stack frame
    /// (the canonical pattern produced by `posix_spawn(3)` implementations
    /// that allocate the child's stack as a small local buffer of the
    /// parent's `posix_spawn()` frame, e.g. `char stack[1024+PATH_MAX]`), the
    /// kernel substitutes a freshly-allocated isolated stack so that the
    /// child's stack growth cannot clobber the parent's stack region while
    /// the address space is shared.  Linux suspends the parent during
    /// `CLONE_VFORK` so child writes are not raced against, but POSIX
    /// `vfork(2)` still leaves the parent observable to corruption after it
    /// resumes — including any saved stack-protector canary copies that
    /// SSP-instrumented callers (libxul) place on the stack.  This field
    /// records the isolated stack VMA and its address space so the
    /// kernel can unmap it from the parent's address space on
    /// `execve(2)` / vfork-child exit.  `None` for every non-vfork
    /// path (initial thread, fork-style clone with a fresh CR3, kernel
    /// threads, AP idle threads).
    pub vfork_isolated_stack: Option<VforkRange>,
    /// Per `clone(2)`/`vfork(2)`: companion to `vfork_isolated_stack`.  The
    /// `CLONE_VM|CLONE_VFORK` child path provisions a minimal per-vfork-child
    /// "thread-control block" page so the child can read its `%fs:0`-relative
    /// state before `execve(2)` installs a fresh TCB.  Per the System V x86_64
    /// ABI §3.4.2 (Thread-Local Storage / Variant II) and the ELF gABI §3.5,
    /// libc TLS reads on x86_64 begin with `mov %fs:0,%REG` to materialise
    /// the TCB address; with `tls_base == 0` that fault would block the
    /// musl `posix_spawn(3)` child helper at its first cancellable libc
    /// syscall (`close(2)`).  The provisioned page is zero-initialised so
    /// the byte at `%fs:0x28` is 0 (not the parent's stack-protector canary)
    /// — preserving the canary-isolation invariant — and pre-populates only
    /// the self-pointer at offset 0 plus the `canceldisable` byte at offset
    /// 64 (POSIX `pthread_setcancelstate(3)` PTHREAD_CANCEL_DISABLE).  This
    /// field records the range so the kernel can unmap it at
    /// `execve(2)` / vfork-child exit.  `None` for every non-vfork path.
    pub vfork_isolated_tls: Option<VforkRange>,
    /// Set on a vfork child by the thread that ends its process, in the hold
    /// that marks the child `Dead`, and cleared once the child's ranges are
    /// unmapped and the process is a Zombie.  Meanwhile the record is not
    /// reaped and the vfork parent is not woken (`complete_vfork`).
    pub vfork_teardown_pending: bool,
    /// Per-CPU idle role (see [`IdleRole`]).  Set only by the two idle-thread
    /// constructors; every other constructor uses `IdleRole::None`.
    pub idle_role: IdleRole,
}

impl Thread {
    /// True for a per-CPU idle thread (boot or AP).  Idle threads are
    /// permanent fixtures: never reaped, and allowed to run on their
    /// bootstrap stack.
    #[inline(always)]
    pub fn is_idle(&self) -> bool {
        self.idle_role != IdleRole::None
    }

    /// True for a thread in the scheduler's idle CLASS — the AP idle threads.
    /// The idle class is never mirrored onto a per-CPU runqueue, never stolen,
    /// excluded from the Ready-peer count and from the starvation backstop,
    /// and picked only when no other thread on its CPU is runnable.  The boot
    /// idle thread is deliberately NOT in the class (see [`IdleRole::Boot`]).
    #[inline(always)]
    pub fn is_idle_class(&self) -> bool {
        self.idle_role == IdleRole::Ap
    }

    /// True if this thread may be reaped (removed from THREAD_TABLE and its
    /// kernel stack freed).  Excludes the per-CPU idle threads, which are
    /// permanent fixtures; any other Dead thread is reapable whatever its ID,
    /// a killed vfork child only after its process has been torn down.
    pub fn is_reapable(&self) -> bool {
        self.state == ThreadState::Dead && !self.is_idle() && !self.vfork_teardown_pending
    }

    fn has_vfork_ranges(&self) -> bool {
        self.vfork_isolated_stack.is_some() || self.vfork_isolated_tls.is_some()
    }

    /// Forget the `(stack, tls)` ranges mapped for this vfork child; the caller
    /// unmaps them (`unmap_vfork_ranges`) with no lock held.
    fn take_vfork_ranges(&mut self) -> (Option<VforkRange>, Option<VforkRange>) {
        (self.vfork_isolated_stack.take(), self.vfork_isolated_tls.take())
    }

    /// Construct a minimal, never-scheduled `Thread` for in-kernel unit tests.
    ///
    /// The row is `Blocked` and pinned to an impossible CPU so the picker and
    /// the timer-tick wake passes never touch it; only the priority/base fields
    /// are meaningful. Used by scheduler-invariant tests (e.g. the wake-boost
    /// regression) that need a real `Thread` to exercise `&mut Thread` helpers
    /// without spawning or registering anything. Test-only.
    #[cfg(any(feature = "firefox-test-core", feature = "test-mode"))]
    pub fn new_for_test(priority: u8) -> Thread {
        Thread {
            tid: 0xFFFF_FFFF,
            pid: 0xFFFF_FFFF,
            state: ThreadState::Blocked,
            context: alloc::boxed::Box::new(CpuContext::default()),
            kernel_stack_base: 0,
            kernel_stack_size: 0,
            wake_tick: u64::MAX - 2,
            wait_class: WaitClass::Uninterruptible,
            name: [0u8; 32],
            cpu_time: cputime::ThreadTime::starting_now(),
            exit_code: 0,
            fpu_state: None,
            user_entry_rip: 0,
            user_entry_rsp: 0,
            priority,
            base_priority: priority,
            tls_base: 0,
            gs_base: 0,
            cpu_affinity: Some(0xFE),
            last_cpu: 0,
            first_run: false,
            ready_since_tick: 0,
            mirror_slot: None,
            ctx_rsp_valid: alloc::boxed::Box::new(
                core::sync::atomic::AtomicBool::new(true)),
            clear_child_tid: 0,
            fork_user_regs: ForkUserRegs::default(),
            vfork_parent_tid: None,
            robust_list_head: 0,
            robust_list_len: 0,
            vfork_isolated_stack: None,
            vfork_isolated_tls: None,
            vfork_teardown_pending: false,
            idle_role: IdleRole::None,
        }
    }
}

// ── Priority Constants (NT-style) ────────────────────────────────────

/// Idle thread priority.
pub const PRIORITY_IDLE: u8 = 0;
/// Lowest dynamic priority.
pub const PRIORITY_LOWEST: u8 = 1;
/// Below-normal priority.
pub const PRIORITY_BELOW_NORMAL: u8 = 6;
/// Normal thread priority (default for user threads).
pub const PRIORITY_NORMAL: u8 = 8;
/// Above-normal priority.
pub const PRIORITY_ABOVE_NORMAL: u8 = 10;
/// High priority (kernel worker threads).
pub const PRIORITY_HIGH: u8 = 13;
/// Time-critical (realtime base).
pub const PRIORITY_TIME_CRITICAL: u8 = 15;
/// Maximum priority.
pub const PRIORITY_MAX: u8 = 31;
/// Priority boost given when a wait is satisfied.
pub const PRIORITY_BOOST_WAIT: u8 = 2;
/// Priority boost given on I/O completion.
pub const PRIORITY_BOOST_IO: u8 = 1;

/// Apply the wait-satisfied (wake) priority boost to a thread that is being
/// transitioned out of a blocking wait.
///
/// A thread that has just been unblocked has not consumed any CPU while it
/// slept, whereas any peers that were continuously runnable have. Giving the
/// freshly-woken thread a small, self-decaying effective-priority boost lets
/// it run ahead of those CPU-bound peers for its next scheduling decision,
/// then decay back to `base_priority` (one point per context-switch-out, in
/// `schedule()`). This is the run-queue-placement equivalent of POSIX
/// SCHED_OTHER / `sched(7)` sleeper fairness: a task returning from a sleep is
/// owed service relative to tasks that have been spending the CPU, so a
/// wakeup is allowed to preempt the running set rather than landing at the
/// back of an equal-priority round-robin queue.
///
/// The boost is one-shot and bounded (capped at `PRIORITY_MAX`, decays in the
/// picker), so it improves wake latency without permanently re-ranking the
/// thread. The native executive's `ke::dispatcher::wake_blocked_waiters`
/// already applies this same boost on its Blocked→Ready edge; this helper
/// makes the rule a single shared primitive so every wake path is consistent.
#[inline]
pub fn apply_wake_boost(t: &mut Thread) {
    t.priority = (t.priority + PRIORITY_BOOST_WAIT).min(PRIORITY_MAX);
}

/// Per-thread FPU/SSE/AVX save area for XSAVE/XRSTOR.  64-byte aligned as
/// required by XSAVE (Intel SDM Vol. 1 §13.7); sized to `XSAVE_AREA_SIZE` and
/// verified >= the CPUID.0DH area size at boot.  On a CPU without AVX the FPU
/// path falls back to FXSAVE/FXRSTOR, which use only the first 512 bytes.  A
/// freshly zeroed area is a scratch buffer, NOT the initial state (it would
/// load MXCSR = 0, every SIMD exception unmasked); use [`FpuState::initial`].
///
/// Lifecycle: a kernel-only thread has `fpu_state == None` and the scheduler
/// neither saves nor restores FPU state for it (the kernel is built
/// soft-float, so kernel code never touches x87/SSE/AVX).  A thread gains a
/// save area before its first Ring-3 instruction — the creator's state copied
/// at fork/vfork/clone time, or [`FpuState::initial`] for a new program image
/// — and keeps it for life.
#[repr(C, align(64))]
pub struct FpuState {
    pub data: [u8; crate::arch::x86_64::XSAVE_AREA_SIZE],
}

impl FpuState {
    pub fn new_zeroed() -> Self {
        Self { data: [0u8; crate::arch::x86_64::XSAVE_AREA_SIZE] }
    }

    /// The architectural initial state (FCW 037FH, MXCSR 1F80H, every
    /// register and XSAVE component in its init configuration).  See
    /// `arch::x86_64::FPU_INIT_IMAGE` for the layout rationale.
    pub const fn initial() -> Self {
        let mut data = [0u8; crate::arch::x86_64::XSAVE_AREA_SIZE];
        let fcw = crate::arch::x86_64::FCW_INIT.to_le_bytes();
        data[0] = fcw[0];
        data[1] = fcw[1];
        let mxcsr = crate::arch::x86_64::MXCSR_INIT.to_le_bytes();
        data[24] = mxcsr[0];
        data[25] = mxcsr[1];
        data[26] = mxcsr[2];
        data[27] = mxcsr[3];
        Self { data }
    }
}

/// FPU state for a user thread created by fork/vfork/clone from the calling
/// thread: an exact copy of the caller's live x87/SSE/AVX state.
///
/// fork(2) makes the child a duplicate of the caller, and POSIX
/// `pthread_create` requires a new thread to inherit the creator's
/// floating-point environment (MXCSR, x87 control/status word).  The vector
/// and x87 data registers are caller-saved across a call (System V AMD64
/// psABI §3.2.1), so a new thread cannot depend on their contents; copying
/// them along with the control state keeps one code path, costs a single
/// XSAVE, and exposes nothing the creator could not already read.
///
/// Must be called in the creator's own system-call context: the kernel is
/// built soft-float, so the caller's user FPU state is live in the registers
/// for the whole system call (the scheduler restores it on every switch-in).
/// When the caller is a kernel-only thread (`fpu_state == None`, e.g. an
/// in-kernel test driving a creation path) the registers belong to no one we
/// may copy from, so the child gets the initial state instead.
pub fn fpu_state_for_child() -> alloc::boxed::Box<FpuState> {
    let me = current_tid();
    let caller_is_user = THREAD_TABLE
        .lock()
        .iter()
        .find(|t| t.tid == me)
        .map_or(false, |t| t.fpu_state.is_some());
    if !caller_is_user {
        return alloc::boxed::Box::new(FpuState::initial());
    }
    let mut child = alloc::boxed::Box::new(FpuState::new_zeroed());
    // SAFETY: `child` is a 64-byte-aligned XSAVE_AREA_SIZE buffer we own.
    unsafe { crate::arch::x86_64::fpu_save(child.data.as_mut_ptr()); }
    child
}

/// Give the calling thread the initial FPU state for a new program image
/// (execve(2); System V AMD64 psABI §3.4.1): FCW 037FH, MXCSR 1F80H, every
/// x87/vector register and XSAVE component in its init configuration.  The
/// state is loaded into the registers, which the return to Ring 3 carries to
/// the new image, and into the thread's save area.  Interrupts are held off
/// so a preemption cannot save the old image's registers over the new area.
pub fn fpu_reset_for_exec() {
    let was_enabled = crate::hal::interrupts_enabled();
    crate::hal::disable_interrupts();
    {
        let me = current_tid();
        let mut threads = THREAD_TABLE.lock();
        if let Some(t) = threads.iter_mut().find(|t| t.tid == me) {
            let fpu = t
                .fpu_state
                .get_or_insert_with(|| alloc::boxed::Box::new(FpuState::initial()));
            **fpu = FpuState::initial();
        }
        // SAFETY: the registers belong to the calling thread.
        unsafe { crate::arch::x86_64::fpu_load_init(); }
    }
    if was_enabled {
        crate::hal::enable_interrupts();
    }
}

/// Attach `fpu` as `t`'s save area, checking it first.  XRSTOR/FXRSTOR
/// `#GP` in Ring 0 on a malformed image (Intel SDM Vol. 1 §10.5.1.1, §13.8),
/// and the scheduler's first-run restore would be the first to load it, so a
/// bad image is refused here, where the creation path that built it is still
/// on the stack, rather than at a later context switch.
pub fn attach_fpu_state(t: &mut Thread, fpu: alloc::boxed::Box<FpuState>) {
    assert!(
        crate::arch::x86_64::fpu_image_is_well_formed(&fpu),
        "tid={} pid={}: malformed FPU image at thread creation",
        t.tid, t.pid,
    );
    t.fpu_state = Some(fpu);
}

/// Publish a freshly built user thread with its FPU state attached.  The
/// state is attached before the thread enters `THREAD_TABLE`, so no CPU can
/// dispatch it without one.
fn push_user_thread(mut t: Thread, fpu: alloc::boxed::Box<FpuState>) {
    attach_fpu_state(&mut t, fpu);
    let mut threads = THREAD_TABLE.lock();
    t.name = current_comm(&threads);
    threads.push(t);
}

/// What `/proc/<pid>` shows (proc(5)) and nothing else in the kernel needs.
pub struct ProcInfo {
    /// When the process was created, in ticks since boot.
    pub start_tick: u64,
    /// The arguments of the program as execve(2) got them, each ended by NUL.
    /// Empty for a process of the kernel.
    pub cmdline: Vec<u8>,
    /// User and system time, in ticks, of the threads that have ended.
    pub ended_threads_time: [u64; 2],
    /// Name of the first thread when the process ended: a zombie has no thread.
    pub last_comm: [u8; 32],
}

impl ProcInfo {
    pub fn starting_now() -> Self {
        ProcInfo {
            start_tick: crate::arch::x86_64::irq::get_ticks(),
            cmdline: Vec::new(),
            ended_threads_time: [0; 2],
            last_comm: [0; 32],
        }
    }
}

/// `strings` one after the other, each ended by NUL: the form of the arguments
/// and the environment in proc_pid_cmdline(5) and proc_pid_environ(5).
pub fn join_strings<S: AsRef<str>>(strings: &[S]) -> Vec<u8> {
    strings.iter().flat_map(|s| s.as_ref().bytes().chain([0])).collect()
}

/// Longest name of a thread that a program can set or see (prctl(2),
/// PR_SET_NAME: 16 bytes with the NUL).
const COMM_MAX: usize = 15;

/// The name of a thread as a program sees it: the bytes that were set, which need
/// not be UTF-8.
pub fn comm_of(name: &[u8; 32]) -> &[u8] {
    let len = name.iter().position(|&b| b == 0).unwrap_or(COMM_MAX).min(COMM_MAX);
    &name[..len]
}

/// A thread name of the first bytes of `name`, up to a NUL.
fn comm_from(name: &[u8]) -> [u8; 32] {
    let mut comm = [0u8; 32];
    for (to, &b) in comm[..COMM_MAX].iter_mut().zip(name.iter().take_while(|&&b| b != 0)) {
        *to = b;
    }
    comm
}

/// The name of a thread that runs the program `path`: its last component.
fn program_comm(path: &str) -> [u8; 32] {
    comm_from(path.rsplit('/').next().unwrap_or(path).as_bytes())
}

/// Name thread `tid`.
pub fn set_comm(tid: Tid, name: &[u8]) {
    if let Some(t) = THREAD_TABLE.lock().iter_mut().find(|t| t.tid == tid) {
        t.name = comm_from(name);
    }
}

/// Name thread `tid` after the program it now runs (execve(2)).
pub fn set_program_comm(tid: Tid, path: &str) {
    if let Some(t) = THREAD_TABLE.lock().iter_mut().find(|t| t.tid == tid) {
        t.name = program_comm(path);
    }
}

/// The name of the running thread, which a thread or process it creates starts
/// with (fork(2), pthread_setname_np(3)).
pub fn current_comm(threads: &[Thread]) -> [u8; 32] {
    let tid = current_tid();
    threads.iter().find(|t| t.tid == tid).map_or([0; 32], |t| t.name)
}

/// Until it calls execve(2), `child` runs the program of its parent, with the
/// parent's arguments, environment and auxiliary vector.
fn inherit_program(procs: &[Process], child: &mut Process) {
    if let Some(parent) = procs.iter().find(|p| p.pid == child.parent_pid) {
        child.info.cmdline = parent.info.cmdline.clone();
        child.envp = parent.envp.clone();
        child.auxv = parent.auxv.clone();
    }
}

/// Move the CPU time of thread `tid`, or of all threads, to process `pid`:
/// their records do not last as long as its.
fn keep_cpu_time(pid: Pid, tid: Option<Tid>) {
    let mut sum = [0; 2];
    let mut first = None;
    for t in THREAD_TABLE.lock().iter_mut().filter(|t| t.pid == pid) {
        if first.map_or(true, |(id, _)| t.tid < id) { first = Some((t.tid, t.name)); }
        if tid.map_or(true, |id| id == t.tid) {
            let time = cputime::take(t);
            sum = [sum[0] + time[0], sum[1] + time[1]];
        }
    }
    if let Some(p) = PROCESS_TABLE.lock().iter_mut().find(|p| p.pid == pid) {
        let kept = &mut p.info.ended_threads_time;
        *kept = [kept[0] + sum[0], kept[1] + sum[1]];
        if let (None, 0, Some((_, name))) = (tid, p.info.last_comm[0], first) {
            p.info.last_comm = name;
        }
    }
}

/// The number of processes created since boot, and the ID of the last one.
pub fn processes_created() -> u64 { NEXT_PID.load(Ordering::Relaxed) - 1 }

/// Process Control Block (PCB).
pub struct Process {
    /// Process ID.
    pub pid: Pid,
    /// Parent process ID.
    pub parent_pid: Pid,
    /// Process name.
    pub name: [u8; 64],
    /// Process state.
    pub state: ProcessState,
    /// Page table root (CR3 physical address).
    pub cr3: u64,
    /// Thread IDs belonging to this process.
    pub threads: Vec<Tid>,
    /// Exit code.
    pub exit_code: i32,
    /// Open file descriptors (index = fd number).
    pub file_descriptors: Vec<Option<crate::vfs::FileDescriptor>>,
    /// Current working directory path.
    pub cwd: alloc::string::String,
    /// Real user ID.
    pub uid: u32,
    /// Real group ID.
    pub gid: u32,
    /// Effective user ID (for setuid binaries).
    pub euid: u32,
    /// Effective group ID (for setgid binaries).
    pub egid: u32,
    /// Process group ID (for job control and kill(-pgid)).
    pub pgid: u32,
    /// Session ID.
    pub sid: u32,
    /// The process has executed a program with execve(2) since it was created.
    /// From then on its parent cannot change its process group (setpgid(2)).
    pub did_exec: bool,
    /// If true, exec() cannot gain new privileges (PR_SET_NO_NEW_PRIVS).
    pub no_new_privs: bool,
    /// Linux capability permitted set (bitmask; all bits set = root).
    pub cap_permitted: u64,
    /// Linux capability effective set.
    pub cap_effective: u64,
    /// Per-resource soft limits (indices = Linux RLIMIT_* constants).
    pub rlimits_soft: [u64; 16],
    /// Supplementary group IDs.
    pub supplementary_groups: Vec<u32>,
    /// File creation mask (umask).
    pub umask: u32,
    /// Virtual memory address space this process owns.  `None` with a user
    /// `cr3`: it runs on its parent's (vfork); see `address_space_owner`.
    pub vm_space: Option<crate::mm::vma::VmSpace>,
    /// Signal handling state.
    pub signal_state: Option<crate::signal::SignalState>,
    /// Whether this process uses Linux x86_64 syscall ABI numbers.
    /// When true, the syscall dispatcher routes via the Linux number table.
    pub linux_abi: bool,
    /// NT-style per-process handle table.
    pub handle_table: Option<crate::ob::handle::HandleTable>,
    /// Environment subsystem personality for this process.
    pub subsystem: crate::win32::SubsystemType,
    /// NT-style access token ID (from the token registry).
    pub token_id: Option<u64>,
    /// Path of the main executable (for /proc/self/exe via readlink).
    pub exe_path: Option<alloc::string::String>,
    /// Per-process epoll instances.  Keyed by epfd.
    pub epoll_sets: alloc::vec::Vec<crate::ipc::epoll::EpollInstance>,
    /// Auxiliary vector pairs stored at exec time.  Same values placed on the
    /// initial stack; exposed via /proc/self/auxv as raw (type, value) u64 pairs.
    /// Empty for kernel threads and the idle process.
    pub auxv: Vec<(u64, u64)>,
    /// Environment strings stored at exec time; exposed via /proc/self/environ
    /// as NUL-separated bytes.  Empty for kernel threads.
    pub envp: Vec<alloc::string::String>,
    /// What else /proc says of the process.
    pub info: ProcInfo,
    /// POSIX alarm()/setitimer(ITIMER_REAL) deadline in PIT ticks.
    /// 0 means no alarm is set.  Checked at dispatch entry — SIGALRM is
    /// delivered lazily (on the next syscall after expiry) to avoid acquiring
    /// PROCESS_TABLE inside the timer ISR.
    pub alarm_deadline_ticks: u64,
    /// ITIMER_REAL interval in ticks (0 = one-shot).  Non-zero means the alarm
    /// is automatically re-armed after each expiry.
    pub alarm_interval_ticks: u64,
    /// Parent-death signal — `prctl(PR_SET_PDEATHSIG, sig)` per `prctl(2)`.
    /// When the parent of this process exits (or its parent thread dies, in
    /// the Linux semantics), this signal is delivered to the child.  0 = no
    /// signal (the default, and the post-exec reset value per the man page).
    /// Stored as a byte so it fits the signal number range 1..=64.
    pub pdeath_signal: u8,
    /// Signal that terminated the process, or 0 if it ended through
    /// exit(2)/exit_group(2).  Recorded alongside `exit_code` so wait4(2) and
    /// waitid(2) can tell "exited with status N" from "killed by signal N"
    /// (POSIX.1-2017 <sys/wait.h>: WIFEXITED vs WIFSIGNALED); `exit_code`
    /// alone cannot, since a program may legitimately exit with any int.
    pub term_signal: u8,
}

/// Next PID counter.
static NEXT_PID: AtomicU64 = AtomicU64::new(1);
/// Next TID counter.  The single source of thread IDs: it starts at 1 (TID 0
/// is the boot idle thread, built before any allocation), only ever increases,
/// and never wraps or reuses an ID, so every ID it returns is unique.
static NEXT_TID: AtomicU64 = AtomicU64::new(1);

/// Lowest thread ID reserved for the AP idle threads ([`ap_idle_tid`]).  The
/// allocator above counts up from 1 by one per thread; reaching this value
/// would take more than 500 years at a billion thread creations per second, so
/// no allocated ID can ever collide with a reserved one and the allocator needs
/// no skip logic.  Reservation is the ONLY meaning this range has: no
/// scheduling, reaping or reporting decision reads it (see [`IdleRole`]).
pub const AP_IDLE_TID_FLOOR: Tid = Tid::MAX - u32::MAX as Tid;

/// Thread ID of the idle thread of the AP with local APIC ID `apic_id`.
///
/// Taken from the reserved top of the ID space rather than from the allocator
/// so that bringing an AP online does not consume an ordinary ID: the first
/// process's main thread keeps TID 1 = PID 1, as gettid(2) describes for a
/// single-threaded process.
pub fn ap_idle_tid(apic_id: u32) -> Tid {
    Tid::MAX - apic_id as Tid
}

/// Test-only: advance the thread-ID allocator so the next ID it returns is at
/// least `next`.  Never moves it backwards, so uniqueness is preserved, and
/// never into the reserved AP idle range.  Returns the allocator's value after
/// the call.
#[cfg(any(feature = "firefox-test-core", feature = "test-mode"))]
pub fn test_advance_tid_allocator(next: Tid) -> Tid {
    let next = next.min(AP_IDLE_TID_FLOOR - 1);
    let prev = NEXT_TID.fetch_max(next, Ordering::Relaxed);
    if prev > next { prev } else { next }
}

// ── Per-PID signal-pending hint table ──────────────────────────────────────
//
// A flat array of AtomicU64 — one entry per PID — tracking the raw `pending`
// bitmask for that process.  The signal_check_on_syscall_return() fast path
// reads this without acquiring PROCESS_TABLE, short-circuiting the lock on the
// common case of no pending signals.
//
// Invariant: hint[pid] == 0  ⟹  no signals are pending for that process.
// A non-zero hint may be a false positive (e.g. signal was blocked but pending
// stays set) — the slow path (under PROCESS_TABLE lock) resolves ambiguity.
// A false negative (hint == 0 but a signal IS pending) is impossible given
// Release/Acquire ordering on every write/read pair.

/// Upper bound on PIDs covered by the hint table.  PIDs are never re-used; a
/// process beyond the bound works, but takes the slow path, and with it the
/// PROCESS_TABLE lock, on every system call, every resolved user page fault and
/// every timer tick in user mode.
/// Larger in a test build, for the reason given in [`proc_metrics`].
pub const SIGNAL_HINT_TABLE_SIZE: usize = proc_metrics::METRICS_TABLE_SIZE;

static SIGNAL_PENDING_HINT: [AtomicU64; SIGNAL_HINT_TABLE_SIZE] =
    [const { AtomicU64::new(0) }; SIGNAL_HINT_TABLE_SIZE];

/// Update the signal-pending hint for `pid`.
/// Must be called (with Release ordering) whenever `SignalState::pending` changes.
#[inline]
pub fn signal_pending_hint_set(pid: Pid, pending: u64) {
    if (pid as usize) < SIGNAL_HINT_TABLE_SIZE {
        SIGNAL_PENDING_HINT[pid as usize].store(pending, Ordering::Release);
    }
}

/// Read the signal-pending hint for `pid` (Acquire ordering).
/// Returns 1 (conservative: forces slow path) for out-of-range PIDs.
#[inline]
pub fn signal_pending_hint_get(pid: Pid) -> u64 {
    if (pid as usize) < SIGNAL_HINT_TABLE_SIZE {
        SIGNAL_PENDING_HINT[pid as usize].load(Ordering::Acquire)
    } else {
        1 // out-of-range: conservatively force the slow path
    }
}

/// Process table.
#[cfg(not(feature = "test-mode"))]
pub static PROCESS_TABLE: Mutex<Vec<Process>> = Mutex::new(Vec::new());
#[cfg(not(feature = "test-mode"))]
pub type ProcessTableGuard = spin::MutexGuard<'static, Vec<Process>>;
/// Process table.  Test builds record which thread holds it.
#[cfg(feature = "test-mode")]
pub static PROCESS_TABLE: process_table_owner::OwnedTable = process_table_owner::OwnedTable::new();
#[cfg(feature = "test-mode")]
pub use process_table_owner::Guard as ProcessTableGuard;

/// Test builds only: [`PROCESS_TABLE`] with a record of the holding thread, so
/// a test can ask whether the running thread holds the table at a point where
/// the lock order forbids it.  The record is written after the lock is taken
/// and cleared before it is released, so a thread reads its own key here only
/// while it holds the lock.  It names the thread, not the CPU, because a page
/// fault taken under the lock may block and resume on another CPU.
#[cfg(feature = "test-mode")]
pub mod process_table_owner {
    use super::{Mutex, Process, Vec};
    use core::ops::{Deref, DerefMut};
    use core::sync::atomic::{AtomicU64, Ordering};

    const NOBODY: u64 = u64::MAX;
    static OWNER: AtomicU64 = AtomicU64::new(NOBODY);

    /// The running thread; TID 0 is shared by the idle contexts, so those are
    /// told apart by CPU.
    fn me() -> u64 {
        match super::current_tid() {
            0 => (1 << 63) | crate::arch::x86_64::apic::cpu_index() as u64,
            tid => tid,
        }
    }

    /// True if the running thread holds [`super::PROCESS_TABLE`].
    pub fn held_by_current() -> bool {
        OWNER.load(Ordering::Acquire) == me()
    }

    pub struct OwnedTable(Mutex<Vec<Process>>);

    /// Guard for [`OwnedTable`].  Its `Drop` body clears the record before the
    /// inner guard releases the lock (fields drop after the body).
    pub struct Guard(spin::MutexGuard<'static, Vec<Process>>);

    impl OwnedTable {
        pub(super) const fn new() -> Self { Self(Mutex::new(Vec::new())) }
        pub fn lock(&'static self) -> Guard { Self::guard(self.0.lock()) }
        pub fn try_lock(&'static self) -> Option<Guard> { self.0.try_lock().map(Self::guard) }
        fn guard(inner: spin::MutexGuard<'static, Vec<Process>>) -> Guard {
            OWNER.store(me(), Ordering::Release);
            Guard(inner)
        }
    }

    /// Generic lock helpers (diagnostics) see the plain mutex; a hold taken
    /// that way is not recorded.
    impl Deref for OwnedTable {
        type Target = Mutex<Vec<Process>>;
        fn deref(&self) -> &Self::Target { &self.0 }
    }
    impl Deref for Guard {
        type Target = Vec<Process>;
        fn deref(&self) -> &Vec<Process> { &self.0 }
    }
    impl DerefMut for Guard {
        fn deref_mut(&mut self) -> &mut Vec<Process> { &mut self.0 }
    }
    impl Drop for Guard {
        fn drop(&mut self) { OWNER.store(NOBODY, Ordering::Release); }
    }
}
/// Thread table.
pub static THREAD_TABLE: Mutex<Vec<Thread>> = Mutex::new(Vec::new());

/// Nesting depth of "the running thread is inside a region that owns
/// `PROCESS_TABLE`" on the page-fault path.  See [`mark_process_table_held`].
/// Cached per CPU and carried with the thread across context switches
/// ([`stash_thread_cpu_state`]): the fault handler keeps the mark across
/// file-backed I/O with interrupts enabled, where it can block or migrate.
static PROCESS_TABLE_HELD_DEPTH: [core::sync::atomic::AtomicU32;
    crate::arch::x86_64::apic::MAX_CPUS] =
    [const { core::sync::atomic::AtomicU32::new(0) }; crate::arch::x86_64::apic::MAX_CPUS];

/// Enter (`true`) or leave one level of the running thread's held mark.  Kernel
/// code is never preempted (the timer ISR reschedules only ring-3 contexts), so
/// a thread changes CPU only inside `schedule()` and the CPU-index read and the
/// slot update below cannot straddle a switch.
fn adjust_held_depth(enter: bool) {
    use core::sync::atomic::Ordering;
    let cpu = crate::arch::x86_64::apic::cpu_index() as usize;
    if let Some(d) = PROCESS_TABLE_HELD_DEPTH.get(cpu) {
        if enter {
            d.fetch_add(1, Ordering::Acquire);
        } else if d.fetch_update(Ordering::Release, Ordering::Relaxed, |v| v.checked_sub(1)).is_err() {
            report_thread_cpu_state_violation("held-mark release below zero", 0);
        }
    }
}

/// Count of broken invariants in the per-thread, per-CPU-cached state: a slot
/// found non-zero where the hand-off guarantees zero, or a release below zero.
/// Either means some path changed CPU or thread without the hand-off, so the
/// value would otherwise be lent to (or stuck on for) another thread.  Each is
/// reported on the serial console and the slot is left fail-safe (zero / the
/// resumed thread's own value); tests assert the count stays zero.  Reports a
/// test provokes on purpose are counted in [`THREAD_CPU_STATE_EXPECTED`]
/// instead.
pub static THREAD_CPU_STATE_VIOLATIONS: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// Test-only: per-CPU number of reports a test has announced it is about to
/// provoke on that CPU ([`expect_thread_cpu_state_violation`]).  Per CPU, and
/// consumed on the CPU that reports, so an announcement on one CPU can never
/// absorb a genuine break on another.
#[cfg(feature = "test-mode")]
static EXPECTED_VIOLATION_ARM: [core::sync::atomic::AtomicU32;
    crate::arch::x86_64::apic::MAX_CPUS] =
    [const { core::sync::atomic::AtomicU32::new(0) }; crate::arch::x86_64::apic::MAX_CPUS];

/// Test-only: count of announced, deliberately provoked reports.
#[cfg(feature = "test-mode")]
pub static THREAD_CPU_STATE_EXPECTED: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// Test-only: announce that the next report on this CPU is provoked on purpose.
/// It is then printed as `[THREAD-CPU-STATE/EXPECTED-BY-TEST]` and counted in
/// [`THREAD_CPU_STATE_EXPECTED`], not [`THREAD_CPU_STATE_VIOLATIONS`].  The
/// caller must provoke it before it next blocks, and must check with
/// [`unexpect_thread_cpu_state_violation`] that the announcement was consumed.
#[cfg(feature = "test-mode")]
pub fn expect_thread_cpu_state_violation() {
    if let Some(a) = EXPECTED_VIOLATION_ARM.get(crate::arch::x86_64::apic::cpu_index() as usize) {
        a.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
    }
}

/// Test-only: withdraw any announcement still pending on this CPU, returning
/// how many there were (0 when the provoked report consumed it).
#[cfg(feature = "test-mode")]
pub fn unexpect_thread_cpu_state_violation() -> u32 {
    EXPECTED_VIOLATION_ARM.get(crate::arch::x86_64::apic::cpu_index() as usize)
        .map_or(0, |a| a.swap(0, core::sync::atomic::Ordering::SeqCst))
}

#[cold]
pub(crate) fn report_thread_cpu_state_violation(what: &str, stray: u64) {
    #[cfg(feature = "test-mode")]
    {
        use core::sync::atomic::Ordering;
        let cpu = crate::arch::x86_64::apic::cpu_index();
        if EXPECTED_VIOLATION_ARM.get(cpu as usize).map_or(false, |a| {
            a.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_sub(1)).is_ok()
        }) {
            THREAD_CPU_STATE_EXPECTED.fetch_add(1, Ordering::SeqCst);
            crate::serial_println!("[THREAD-CPU-STATE/EXPECTED-BY-TEST] deliberately provoked on \
                cpu {}: {} (stray {})", cpu, what, stray);
            return;
        }
    }
    THREAD_CPU_STATE_VIOLATIONS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    crate::serial_println!("[THREAD-CPU-STATE] invariant broken on cpu {}: {} (stray {})",
        crate::arch::x86_64::apic::cpu_index(), what, stray);
}

/// RAII marker recording that the running thread owns (or is acquiring)
/// `PROCESS_TABLE`.  Created by [`mark_process_table_held`]; clears the mark on
/// drop.  Not `Send`: it is dropped by the thread that made it.
pub struct ProcessTableHeldMark {
    _not_send: core::marker::PhantomData<*const ()>,
}

impl Drop for ProcessTableHeldMark {
    fn drop(&mut self) {
        adjust_held_depth(false);
    }
}

/// Record that the running thread is entering a region that owns `PROCESS_TABLE`.
///
/// Bind this immediately BEFORE the acquisition, not after: the mark then
/// outlives the guard by the width of the acquire, which biases every race in
/// the fail-safe direction — a spurious "held" only costs one skipped OOM
/// attempt, whereas a spurious "not held" costs the deadlock this whole change
/// exists to prevent.
///
/// Read back by [`process_table_held_here`], which has two consumers, both of
/// which would otherwise take `PROCESS_TABLE` and so self-deadlock on a table
/// the running thread already owns:
/// - `mm::oom::invoke_oom_killer`, which declines to run (it cannot read the
///   process table, and must not spin waiting for a lock that will never be
///   released);
/// - `syscall::preflight_would_deadlock`, which makes the user-write
///   pre-flight fail open (skip, as before the pre-flight existed).
#[must_use]
pub fn mark_process_table_held() -> ProcessTableHeldMark {
    adjust_held_depth(true);
    ProcessTableHeldMark { _not_send: core::marker::PhantomData }
}

/// True if the running thread is inside a [`mark_process_table_held`] region,
/// i.e. it owns `PROCESS_TABLE` (or is in the act of acquiring it) and
/// therefore must not block on it again.
pub fn process_table_held_here() -> bool {
    let cpu = crate::arch::x86_64::apic::cpu_index() as usize;
    PROCESS_TABLE_HELD_DEPTH.get(cpu)
        .map_or(false, |d| d.load(core::sync::atomic::Ordering::Acquire) != 0)
}

/// State that describes the running THREAD but is cached in per-CPU slots.
pub(crate) struct ThreadCpuState {
    process_table_held: u32,
    #[cfg(feature = "test-mode")]
    kdispatch_depth: u64,
    /// The thread's system-call entry record (user RIP/RSP and entry-frame
    /// pointer), read after a possible sleep by clone/fork and sigreturn.
    syscall_entry: crate::syscall::SyscallEntryState,
}

/// Detach the running thread's per-CPU-cached state, leaving the slots zero for
/// whichever thread runs next.  The scheduler calls this with interrupts
/// disabled just before the switch and keeps the result on the outgoing
/// thread's stack until [`restore_thread_cpu_state`] reinstalls it on whichever
/// CPU the thread resumes; a thread that never resumes takes it with it.
pub(crate) fn stash_thread_cpu_state() -> ThreadCpuState {
    let cpu = crate::arch::x86_64::apic::cpu_index() as usize;
    ThreadCpuState {
        process_table_held: PROCESS_TABLE_HELD_DEPTH.get(cpu)
            .map_or(0, |d| d.swap(0, core::sync::atomic::Ordering::AcqRel)),
        #[cfg(feature = "test-mode")]
        kdispatch_depth: crate::syscall::kdispatch_depth_swap(0),
        syscall_entry: crate::syscall::take_entry_state(),
    }
}

/// Reinstall what [`stash_thread_cpu_state`] saved, on the CPU the thread has
/// just resumed on (interrupts still disabled).  The slots must be zero here, because the thread that ran last on this CPU
/// stashed its own; anything else is reported and overwritten.
pub(crate) fn restore_thread_cpu_state(s: ThreadCpuState) {
    let cpu = crate::arch::x86_64::apic::cpu_index() as usize;
    if let Some(d) = PROCESS_TABLE_HELD_DEPTH.get(cpu) {
        let stray = d.swap(s.process_table_held, core::sync::atomic::Ordering::AcqRel);
        if stray != 0 { report_thread_cpu_state_violation("held mark left on CPU", stray as u64); }
    }
    #[cfg(feature = "test-mode")]
    {
        let stray = crate::syscall::kdispatch_depth_swap(s.kdispatch_depth);
        if stray != 0 { report_thread_cpu_state_violation("dispatch bypass left on CPU", stray); }
    }
    crate::syscall::restore_entry_state(s.syscall_entry);
}

/// Acquire `PROCESS_TABLE` from a trap handler running with interrupts
/// disabled, servicing this CPU's own incoming TLB-shootdown slot on every
/// contended spin iteration instead of blocking outright.
///
/// # The `PROCESS_TABLE`/shootdown reentrancy deadlock this closes
///
/// `VmSpace::clone_for_fork` runs from the fork(2) path with `PROCESS_TABLE`
/// held (the caller borrows the parent `Process` out of the table across the
/// whole clone) and issues a `mm::tlb::shootdown_full_user` for the parent's
/// CR3 to evict the sibling CPUs' now-stale writable CoW translations.  A
/// sibling thread of the forking process taking a `#PF` on another CPU enters
/// `handle_page_fault` on an interrupt gate (IF=0 for the handler's duration;
/// Intel SDM Vol. 3A §6.8.1/§6.12.1) and acquires `PROCESS_TABLE` to look up
/// its faulting VMA.  If it spins on a plain `PROCESS_TABLE.lock()` while the
/// forking CPU holds the lock across its shootdown, and that shootdown is
/// simultaneously spinning on the ACK from this exact CPU, both sides
/// deadlock: the forking CPU never gets its ACK (IF=0 leaves the shootdown IPI
/// pending in this CPU's LAPIC IRR until it returns from the fault and
/// re-enables interrupts — Intel SDM Vol. 3A §10.6.1), and this CPU never
/// acquires `PROCESS_TABLE` (the forking CPU never reaches the point where it
/// drops it).  This is the same deadlock CLASS PR #703 fixed for the
/// write-fault-path shootdown vs. `PROCESS_TABLE`; PR #703 dropped
/// `PROCESS_TABLE` before *its own* shootdowns, but `clone_for_fork` is a
/// separate holder PR #703 did not touch, and it cannot drop the lock without
/// releasing the borrow of the parent `Process` mid-clone.
///
/// Unlike the write-fault path, `PROCESS_TABLE` here is not protecting the
/// page-table copy — `clone_for_fork` holds `mm_sem.write()` for that exclusion
/// (the mmap-lock analogue), and `PROCESS_TABLE` is held only incidentally, to
/// keep the parent-`Process` borrow alive.  So the reader side can safely
/// service its own shootdown while it waits: draining evicts this CPU's stale
/// TLB (exactly the shootdown's intent) and violates no invariant `PROCESS_TABLE`
/// guards.  The mutual exclusion is preserved exactly — this CPU still cannot
/// proceed until the writer drops the lock.
///
/// # Scope
///
/// Used by the `handle_page_fault` acquisitions, by the delivery of a signal for
/// a fault (`signal::deliver_trap_signal_from_isr`) and by the INT 0x2E gate's
/// caller-personality check (`nt::dispatch_nt_int2e`), which run with IF=0.
/// Every other `PROCESS_TABLE.lock()` site runs with interrupts enabled, where
/// a plain blocking acquire cannot produce this deadlock: the shootdown IPI is
/// still serviceable by the ordinary ISR while that CPU spins.  The common
/// (uncontended) case is `try_lock()` succeeding immediately — identical cost
/// to a plain `lock()`; only on contention does the drain loop run.
pub fn lock_process_table_draining() -> ProcessTableGuard {
    if let Some(guard) = PROCESS_TABLE.try_lock() {
        return guard;
    }
    loop {
        crate::mm::tlb::drain_incoming_shootdown_if_smp();
        if let Some(guard) = PROCESS_TABLE.try_lock() {
            return guard;
        }
        core::hint::spin_loop();
    }
}

/// Bounded-spin acquire of `THREAD_TABLE` with a loud panic on exhaustion.
///
/// Used (under `firefox-test`) at hot read-only call sites that previously
/// called `THREAD_TABLE.lock()` unconditionally.  A `MutexGuard` leaked from
/// a prior panic (kernel builds with `panic = "abort"`) would otherwise turn
/// every subsequent acquirer into a silent infinite spin — both vCPUs idle
/// at the spin loop with no diagnostic output.  Converting the call to
/// `thread_table_try_lock_or_panic` turns that silent hang into an immediate
/// panic identifying the *next* contender, which is enough signal to triangulate
/// the leaking owner across runs.
///
/// `site` is a static string (e.g. `"proc::current_pid"`) included in the panic
/// message.  `max_spins` bounds the wait.  Each iteration is a `PAUSE` hint
/// (~5–25 CPU cycles, ~2–10 ns on modern silicon under KVM), so the default
/// `THREAD_TABLE_DIAG_SPINS` is roughly a 50–100 ms upper bound under KVM and
/// several seconds under TCG before declaring the lock leaked.  A smaller
/// bound (10_000 spins ≈ a few µs under KVM) caused false-positive panics
/// during Firefox bringup once the cmdline-handler chain dispatched and many
/// concurrent worker threads competed with the timer-ISR scheduler picker for
/// `THREAD_TABLE`.  The bound exists to surface true deadlocks, not raw
/// contention.
#[cfg(feature = "firefox-test-core")]
pub const THREAD_TABLE_DIAG_SPINS: u32 = 10_000_000;

#[cfg(feature = "firefox-test-core")]
#[inline]
pub fn thread_table_try_lock_or_panic(
    site: &'static str,
    max_spins: u32,
) -> spin::MutexGuard<'static, Vec<Thread>> {
    for _ in 0..max_spins {
        if let Some(g) = THREAD_TABLE.try_lock() {
            return g;
        }
        core::hint::spin_loop();
    }
    panic!(
        "THREAD_TABLE deadlocked at {}: {} spins exhausted (likely lock leak from prior panic; build is panic=abort so MutexGuard::drop never runs)",
        site, max_spins
    );
}

/// #582 diagnostic: `#DB`-safe snapshot of a thread's reaper-relevant state.
///
/// Returns `(state_byte, ctx_rsp_valid, last_cpu, kstack_base, kstack_size)`
/// for `tid`, or `None` if the table lock is contended (we never block — the
/// caller runs in `#DB` interrupt context with `IF=0`, where blocking on
/// `THREAD_TABLE` could deadlock against an interrupted holder) or `tid` is
/// absent (already reaped).  `state_byte`: 0=Ready 1=Running 2=Blocked
/// 3=Sleeping 4=Dead 0xff=unknown.  Diagnostic-only.
#[cfg(feature = "582-diag")]
pub fn d582_owner_state(tid: u64) -> Option<(u8, bool, u8, u64, u64)> {
    let guard = THREAD_TABLE.try_lock()?;
    let t = guard.iter().find(|t| t.tid as u64 == tid)?;
    let state_byte = match t.state {
        ThreadState::Ready => 0u8,
        ThreadState::Running => 1,
        ThreadState::Blocked => 2,
        ThreadState::Sleeping => 3,
        ThreadState::Dead => 4,
    };
    let ctx_valid = t.ctx_rsp_valid.load(core::sync::atomic::Ordering::Acquire);
    Some((
        state_byte,
        ctx_valid,
        t.last_cpu,
        t.kernel_stack_base,
        t.kernel_stack_size,
    ))
}

/// Live-kstack survey for the kernel-stack allocator's alias guard (#582).
///
/// Returns `Some((tid, kbase, ksize))` of a live thread whose kernel-stack
/// allocation `[kbase, kbase+ksize)` OVERLAPS the candidate span
/// `[cand_base, cand_base+cand_size)`, or `None` if the candidate aliases no
/// live thread's stack.  This is the allocator-side complement to the reaper's
/// `sched::saved_rsp_aliases_live_frame`: `alloc_kernel_stack` must never hand
/// out a base whose span overlaps a live thread's kernel stack — doing so lets
/// `init_thread_stack` / the new thread's `pushfq` tear the live owner's saved
/// `switch_context` frame (the #582 torn-RFLAGS-slot bugcheck).
///
/// Range-overlap (not saved-RSP point) is used here because the WHOLE candidate
/// span will be written (zero-fill + init frame + the new thread's stack
/// usage); any overlap with a live stack is a hazard regardless of where the
/// owner's saved RSP currently sits.
///
/// MUST be called with NO `THREAD_TABLE` lock held (it acquires the lock).
/// `alloc_kernel_stack`'s call sites all allocate the stack BEFORE taking the
/// table lock, so a blocking acquire here is deadlock-free.  Production code
/// (the guard ships), not diagnostic-gated.
pub fn kstack_candidate_aliases_live(
    cand_base: u64,
    cand_size: u64,
) -> Option<(Tid, u64, u64)> {
    let cand_end = cand_base.wrapping_add(cand_size);
    let threads = THREAD_TABLE.lock();
    for t in threads.iter() {
        if t.kernel_stack_base == 0 || t.kernel_stack_size == 0 {
            continue;
        }
        // Defence-in-depth: a Dead thread's stack is a hazard while ANY CPU is
        // still executing on (or about to execute on) it.  The original rule
        // excluded ALL Dead threads on the assumption "Dead ⇒ off its stack ⇒
        // the reaper reclaims it safely".  That has two windows: a thread marked
        // Dead out-of-band (a sibling's `exit_group`) keeps running on its kernel
        // stack until its next context switch (still current AND on-stack); a
        // thread in the switch-OUT window is no longer current but still on its
        // stack (`PER_CPU_ONSTACK_TID` still names it); a thread in the switch-IN
        // window is already re-published as current but its successor has not yet
        // published it on-stack.  Mirror the reaper's UNION gate: only skip a Dead
        // thread that is NEITHER current NOR on-stack on any CPU — otherwise treat
        // its frame as the live hazard it is.
        if t.state == ThreadState::Dead
            && !is_tid_on_stack_any_cpu(t.tid)
            && !is_tid_current_on_any_cpu(t.tid)
        {
            continue;
        }
        let kbase = t.kernel_stack_base;
        let kend = kbase.wrapping_add(t.kernel_stack_size);
        // Half-open overlap test: [cand_base, cand_end) ∩ [kbase, kend) ≠ ∅.
        if cand_base < kend && kbase < cand_end {
            // Count a catch that the original "skip all Dead" rule would have
            // MISSED (the aliased owner is Dead but still on/headed-to a CPU's
            // stack) so verification can confirm the defence layer fired.
            if t.state == ThreadState::Dead {
                let n = KSTACK_ALLOC_GUARD_CATCHES
                    .fetch_add(1, Ordering::Relaxed) + 1;
                if n <= 16 || n % 256 == 0 {
                    crate::serial_println!(
                        "[KSTACK/RECLAIM] alloc-guard rejected Dead-but-live frame \
                         cand=[{:#x},{:#x}) owner_tid={} owner_kstack=[{:#x},{:#x}) \
                         total_catches={}",
                        cand_base, cand_end, t.tid, kbase, kend, n,
                    );
                }
            }
            return Some((t.tid, kbase, t.kernel_stack_size));
        }
    }
    None
}

/// Observability counter: number of times the alloc-side alias guard rejected a
/// candidate frame whose aliased owner was Dead but still on (or headed to) a
/// CPU's kernel stack — a reuse the original "skip all Dead" rule would have
/// allowed.  A non-zero value confirms the defence-in-depth layer fired.  Read
/// via [`kstack_alloc_guard_catches`].
static KSTACK_ALLOC_GUARD_CATCHES: AtomicU64 = AtomicU64::new(0);

/// Read the alloc-guard catch counter (see [`KSTACK_ALLOC_GUARD_CATCHES`]).
pub fn kstack_alloc_guard_catches() -> u64 {
    KSTACK_ALLOC_GUARD_CATCHES.load(Ordering::Relaxed)
}

/// Test-only: the pure overlap core of [`kstack_candidate_aliases_live`], run
/// against a caller-supplied thread slice (so the suite can verify the alloc
/// alias guard without mutating the global `THREAD_TABLE`).  Mirrors the live
/// function's predicate exactly: skip Dead / zero-stack rows, half-open range
/// overlap test against each live thread's `[kstack_base, +size)`.
#[cfg(any(feature = "test-mode", feature = "firefox-test-core"))]
pub fn test_kstack_candidate_aliases(
    threads: &[Thread],
    cand_base: u64,
    cand_size: u64,
) -> Option<(Tid, u64, u64)> {
    let cand_end = cand_base.wrapping_add(cand_size);
    for t in threads.iter() {
        if t.kernel_stack_base == 0 || t.kernel_stack_size == 0 {
            continue;
        }
        if t.state == ThreadState::Dead {
            continue;
        }
        let kbase = t.kernel_stack_base;
        let kend = kbase.wrapping_add(t.kernel_stack_size);
        if cand_base < kend && kbase < cand_end {
            return Some((t.tid, kbase, t.kernel_stack_size));
        }
    }
    None
}

/// Currently running thread ID — per-CPU, indexed by APIC ID.
/// With SMP, each CPU tracks its own running thread.
static PER_CPU_CURRENT_TID: [AtomicU64; crate::arch::x86_64::apic::MAX_CPUS] =
    [const { AtomicU64::new(0) }; crate::arch::x86_64::apic::MAX_CPUS];

/// Currently running process PID — per-CPU, kept in sync with `PER_CPU_CURRENT_TID`.
///
/// Maintained as a parallel atomic so interrupt-context code (notably the
/// page-fault handler) can read the current PID without acquiring
/// `THREAD_TABLE`.  Acquiring that lock from the PF handler is unsafe: a
/// kernel-mode #PF can fire while a syscall on the same CPU already holds
/// THREAD_TABLE, producing a non-recoverable same-CPU re-entrant deadlock on
/// the non-reentrant `spin::Mutex`.  Reading this atomic is wait-free.
///
/// Update discipline: every `set_current_tid` call site that knows the PID
/// must call `set_current_pid` immediately afterwards.  The two stores are
/// independent atomics so there is a brief window during context switches
/// where they disagree; readers in interrupt context must therefore tolerate
/// a stale-but-self-consistent (tid, pid) pair — which is exactly the same
/// invariant `recover_current_tid` already documents.
static PER_CPU_CURRENT_PID: [AtomicU64; crate::arch::x86_64::apic::MAX_CPUS] =
    [const { AtomicU64::new(0) }; crate::arch::x86_64::apic::MAX_CPUS];

/// TID **physically executing on each CPU's kernel stack** — the "on-CPU"
/// lifecycle bit (switch-OUT-window half of the stack-reclaim gate).
///
/// This is deliberately DISTINCT from [`PER_CPU_CURRENT_TID`].  The scheduler
/// publishes `PER_CPU_CURRENT_TID = next` *before* `switch_context_asm` runs
/// (so that when `next` resumes it reads itself back as current), and
/// `switch_context_asm` sets the outgoing thread's `ctx_rsp_valid = 1` *before*
/// the `mov rsp, rsi` that actually leaves the old stack.  There is therefore a
/// window in which the OUTGOING thread is (a) no longer the published
/// `PER_CPU_CURRENT_TID` and (b) flagged `ctx_rsp_valid`, yet is still
/// physically executing on its kernel stack.  If that thread was marked Dead
/// out-of-band (e.g. a sibling's `exit_group`), a reaper gate that consulted
/// only `!current_on_any_cpu && ctx_rsp_valid` would consider it reapable and
/// recycle its still-live stack into the dead-stack cache — handed to a NEW
/// thread while the OLD owner is still on it.  Two threads then run on one
/// physical stack and cross-corrupt each other's saved frames (a
/// two-CPU-one-stack kstack double-use crash class).
///
/// `PER_CPU_ONSTACK_TID[cpu]` instead lags the switch: it is updated to the
/// incoming thread ONLY by the successor, AFTER `switch_context_asm` has flipped
/// the stack (see `sched::note_switch_completed`).  So it names the predecessor
/// until the CPU is provably executing on a *different* stack — the precise
/// "this task is off its kernel stack" signal.  This realises the POSIX
/// clone(2) lifecycle requirement that a thread's execution-state resources not
/// be reclaimed while any CPU still references them, and accounts for the fact
/// that an interrupt can still land an exception frame on the old stack via
/// TSS.RSP[0] until the stack pointer has actually moved (Intel SDM Vol. 3A
/// §6.14).
static PER_CPU_ONSTACK_TID: [AtomicU64; crate::arch::x86_64::apic::MAX_CPUS] =
    [const { AtomicU64::new(0) }; crate::arch::x86_64::apic::MAX_CPUS];

/// Kernel stack size per thread: 256 KiB (64 pages).
/// Firefox's deep call chains (VFS → FAT32 → ATA + socket → DNS → NSS + signal
/// delivery + serial formatting) can exceed 128 KiB.  256 KiB provides headroom
/// while we audit stack-hungry code paths for optimization.
const KERNEL_STACK_PAGES: usize = 64;
const KERNEL_STACK_SIZE: u64 = (KERNEL_STACK_PAGES * 4096) as u64;
/// TID 0 (BSP idle/reactor) runs kernel_main's tail — the test suite / desktop
/// path — on its own kstack after the pivot off the UEFI bootstrap stack (see
/// `main.rs`).  That call depth exceeds the steady reactor loop, and the
/// bootstrap stack it replaces was ~528 KiB, so size the idle stack to 512 KiB
/// (128 pages) to avoid a headroom regression; the stack canary is the loud
/// backstop if it is ever exceeded.
const IDLE_STACK_PAGES: usize = 128;
const IDLE_STACK_SIZE: u64 = (IDLE_STACK_PAGES * 4096) as u64;
/// Public alias for sched dead-stack cache to compare page counts.
pub const KERNEL_STACK_PAGES_PUB: usize = KERNEL_STACK_PAGES;

/// Allocate a kernel stack, checking the dead-stack cache first (NT pattern).
/// Returns `(stack_base_virt, stack_top_virt)`.
///
/// Allocation order under PMM fragmentation:
///   1. dead-stack cache hit (always 256 KiB)
///   2. contiguous `pmm::alloc_pages(64)` — 256 KiB normal path
///   3. tiered emergency fallback: 16 KiB → 8 KiB → 4 KiB (each contiguous)
///
/// The actual span is always `stack_top - stack_base`.  Callers MUST stamp
/// `Thread.kernel_stack_size` with that computed span (NOT the compile-time
/// `KERNEL_STACK_SIZE` constant) so that bound checks and stack-depth
/// accounting in `sched::schedule` and the syscall-trace path stay honest
/// for every tier.  Stamping the constant unconditionally produced
/// STACK_CANARY_CORRUPT on emergency threads — see PR #391 diagnostic and
/// the kstack-honesty fix in PR #392.
/// #582 alloc-side alias guard.  Returns `true` if `base`/`size` is SAFE to
/// hand out (does not alias any live thread's kernel stack); `false` if it
/// aliases a live stack, in which case the candidate has been routed to the
/// gated quarantine (`sched::quarantine_rejected_alloc_frame`) and the caller
/// MUST retry with a fresh candidate.  Emits a `[582/ALLOC-ALIAS]` provenance
/// line (source + the aliased live owner + last-PMM-freer + cache-pusher) so a
/// persistent alias is fully attributed.  `source` is "cache" or "pmm".
///
/// This enforces the invariant "alloc_kernel_stack never returns a base
/// overlapping a live thread's kernel stack", closing the #582 case-B hazard
/// (the allocator returning a frame still mapped as a live thread's stack)
/// regardless of HOW the frame reached the free list / cache.  Production code
/// (ships); the `[582/ALLOC-ALIAS]` provenance dump is gated on `582-diag`.
fn kstack_candidate_ok(base: u64, size: u64, source: &str) -> bool {
    match crate::proc::kstack_candidate_aliases_live(base, size) {
        None => true,
        Some((live_tid, kbase, ksize)) => {
            // Provenance: name the source + the live owner + last-freer.
            #[cfg(feature = "582-diag")]
            {
                let phys = base.wrapping_sub(KERNEL_VIRT_OFFSET);
                let freer = crate::mm::w215_diag::free_shadow_lookup(phys);
                let pusher = crate::sched::d582_cache_push_prov(base);
                crate::serial_println!(
                    "[582/ALLOC-ALIAS] source={} cand=[{:#x},{:#x}) live_tid={} \
                     live_kstack=[{:#x},{:#x}) phys={:#x} last_pmm_free={:?} \
                     cache_push={:?} — REJECT+quarantine+retry",
                    source, base, base.wrapping_add(size), live_tid,
                    kbase, kbase.wrapping_add(ksize), phys, freer, pusher,
                );
            }
            let _ = source;
            // Route the rejected (live-aliasing) frame to the gated quarantine.
            // It is freed to the PMM only once the quiescence + saved-RSP gates
            // clear — never re-issued while live, never double-freed, never
            // leaked (unless the quarantine is full, handled by the caller).
            if !crate::sched::quarantine_rejected_alloc_frame(base, size) {
                // Quarantine full: leak-with-diagnostic is strictly safer than
                // returning an aliasing frame (which crashes) or re-freeing a
                // live frame to the PMM (double-free).
                crate::serial_println!(
                    "[582/ALLOC-ALIAS] WARN quarantine full — leaking rejected \
                     frame base={:#x} size={} (safer than returning a live alias)",
                    base, size,
                );
            }
            false
        }
    }
}

/// Emergency kernel-stack floor.  No kernel stack below this size is ever
/// handed out (see [`alloc_kernel_stack`]).  These emergency stacks have no
/// guard page, so an overflow does not fault (#PF) — it silently overwrites
/// the neighbouring allocation and the bottom-of-stack canary, caught only
/// later by the periodic canary audit in `sched::schedule`, at which point the
/// machine bugchecks (`STACK_CANARY_CORRUPT`, 0xdead0001).  The measured
/// worst-case kernel call chain under memory pressure — a userspace demand
/// page-fault that misses the page cache and drives a file-backed fill through
/// the block layer (page-fault → page-cache fill → ext2 read → virtio-blk,
/// each carrying multi-KiB stack buffers) — reaches ~7 KiB, which overflows a
/// 4 KiB stack outright, is marginal inside 8 KiB, and fits 16 KiB with
/// comfortable headroom.  Refs: x86_64 SysV ABI §3.4.1 (stack-growth
/// direction; stack initialised before first use); Intel SDM Vol. 3A §6.2
/// (stack-fault behaviour).
const MIN_EMERGENCY_KSTACK_SIZE: u64 = 16 * 1024;

/// Emergency (sub-256-KiB) contiguous kernel-stack tiers, tried in order when
/// the 256 KiB fast path and the dead-stack cache are both unavailable
/// (PMM fragmented by the page cache).  The smallest tier is
/// [`MIN_EMERGENCY_KSTACK_SIZE`]; if it cannot be satisfied, [`alloc_kernel_stack`]
/// fails closed (returns `None`) rather than offer a smaller, overflow-prone
/// stack.  Ordered largest-first so the roomiest available tier wins.
const SMALL_KSTACK_TIERS: &[(usize, u64)] = &[
    (4, 16 * 1024), // 4 pages × 4 KiB = 16 KiB (overflow-safe floor)
];

// Compile-time floor guarantee: no emergency tier may drop below the 16 KiB
// overflow-safe floor.  A future edit that re-introduces an 8 KiB or 4 KiB
// tier fails the build here rather than silently reopening the
// STACK_CANARY_CORRUPT overflow window.
const _: () = {
    let mut i = 0;
    while i < SMALL_KSTACK_TIERS.len() {
        assert!(
            SMALL_KSTACK_TIERS[i].1 >= MIN_EMERGENCY_KSTACK_SIZE,
            "emergency kstack tier below the 16 KiB overflow-safe floor",
        );
        i += 1;
    }
};

/// Walk [`SMALL_KSTACK_TIERS`] largest-first, attempting each tier via
/// `try_alloc(pages) -> Option<phys>` and validating the resulting base via
/// `accept(base, span) -> bool` (the #582 alloc-side alias guard).  Returns
/// the first tier that both allocates and validates, as `(pages, phys, span)`,
/// or `None` if none can — the fail-closed path.
///
/// Because every entry in [`SMALL_KSTACK_TIERS`] is
/// `>= MIN_EMERGENCY_KSTACK_SIZE` (enforced at compile time above), any tier
/// this returns is at or above the 16 KiB overflow-safe floor; it can never
/// hand back a sub-floor stack.  Extracted so the floor + fail-closed contract
/// are unit-testable with an injected fragmentation model (see
/// `test_select_emergency_kstack_tier`).
fn select_emergency_kstack_tier<A, K>(
    mut try_alloc: A,
    mut accept: K,
) -> Option<(usize, u64, u64)>
where
    A: FnMut(usize) -> Option<u64>,
    K: FnMut(u64, u64) -> bool,
{
    for &(pages, span_bytes) in SMALL_KSTACK_TIERS {
        let Some(phys) = try_alloc(pages) else { continue };
        let base = KERNEL_VIRT_OFFSET + phys;
        if !accept(base, span_bytes) {
            // Aliases a live stack (#582 case-B); `accept` quarantined it.
            continue;
        }
        return Some((pages, phys, span_bytes));
    }
    None
}

/// Test-only: the emergency kstack tier table ([`SMALL_KSTACK_TIERS`]).
#[cfg(any(feature = "test-mode", feature = "firefox-test-core"))]
pub fn test_kstack_emergency_tiers() -> &'static [(usize, u64)] {
    SMALL_KSTACK_TIERS
}

/// Test-only: the emergency kstack overflow-safe floor
/// ([`MIN_EMERGENCY_KSTACK_SIZE`]).
#[cfg(any(feature = "test-mode", feature = "firefox-test-core"))]
pub fn test_min_emergency_kstack_size() -> u64 {
    MIN_EMERGENCY_KSTACK_SIZE
}

/// Test-only: run the real tier selector ([`select_emergency_kstack_tier`])
/// against an injected fragmentation model.  `max_pages` is the largest
/// contiguous run the modelled PMM can satisfy; the alias-guard `accept` is
/// forced true so the test exercises the floor + fail-closed contract in
/// isolation.  Returns the selected `(pages, phys, span)` or `None`.
#[cfg(any(feature = "test-mode", feature = "firefox-test-core"))]
pub fn test_select_emergency_kstack_tier(max_pages: usize) -> Option<(usize, u64, u64)> {
    select_emergency_kstack_tier(
        |pages| if pages <= max_pages { Some(0x1000u64 * pages as u64) } else { None },
        |_base, _span| true,
    )
}

fn alloc_kernel_stack() -> Option<(u64, u64)> {
    #[cfg(feature = "test-mode")]
    if exit_test_hook::stack_alloc_fails() {
        return None;
    }
    // Bound the alias-rejection retry loop.  Each rejected candidate is
    // quarantined (removed from circulation), so a bounded number of fresh
    // candidates is drawn before giving up.  In the healthy case the first
    // candidate passes; the loop only spins when consecutive candidates alias
    // live stacks (the #582 case-B hazard), which the rejection drains.
    const MAX_ALIAS_RETRIES: usize = 16;
    for _attempt in 0..MAX_ALIAS_RETRIES {
        // Try the dead-stack cache first — avoids PMM allocator overhead.
        // The cache returns the honest byte-extent stamped at push time
        // (see `sched::pop_dead_stack`).  The call-site gate in
        // `reap_dead_threads_sched` refuses any non-`KERNEL_STACK_SIZE`
        // entry, so `cached_size` is `KERNEL_STACK_SIZE` in production —
        // but using the returned size (rather than the constant) keeps the
        // pair `(base, top)` exactly bracketing the cached allocation, so
        // future loosening of the cache gate cannot silently extend
        // `stack_top` past the real allocation boundary.
        if let Some((cached_base, cached_size)) = crate::sched::pop_dead_stack() {
            // #582 alloc-side alias guard: never hand out a base that overlaps
            // a live thread's kernel stack.  A cache entry that aliases a live
            // stack is the case-B hazard — reject (quarantine) and retry.
            if !kstack_candidate_ok(cached_base, cached_size, "cache") {
                continue;
            }
            #[cfg(feature = "test-mode")]
            crate::serial_println!("[KSTACK/ALLOC] cache hit base={:#x}", cached_base);
            write_stack_canary(cached_base);
            return Some((cached_base, cached_base + cached_size));
        }
        #[cfg(feature = "test-mode")]
        {
            let cache_len = crate::sched::dead_stack_cache_len();
            crate::serial_println!("[KSTACK/ALLOC] cache miss (len={}) — PMM fallback", cache_len);
        }
        // Try contiguous allocation first (fast path).
        if let Some(phys_stack) = crate::mm::pmm::alloc_pages(KERNEL_STACK_PAGES) {
            let stack_base = KERNEL_VIRT_OFFSET + phys_stack;
            let stack_top = stack_base + KERNEL_STACK_SIZE;
            // #582 alloc-side alias guard (PMM 256 KiB path).
            if !kstack_candidate_ok(stack_base, KERNEL_STACK_SIZE, "pmm") {
                continue;
            }
            write_stack_canary(stack_base);
            return Some((stack_base, stack_top));
        }
        // Both the cache and the contiguous-256K PMM path produced nothing
        // safe this attempt; fall through to the emergency tiers (which have
        // their own guard below) and, if those also fail, end the attempt.
        break;
    }
    // Contiguous 256 KiB allocation failed (PMM fragmented by page cache).
    // Fall back to the emergency tier at the 16 KiB overflow-safe floor (see
    // `MIN_EMERGENCY_KSTACK_SIZE` for why 16 KiB and why the former 8 KiB /
    // 4 KiB last-resort tiers were removed).  If even 16 KiB contiguous is
    // unavailable, FAIL CLOSED: `select_emergency_kstack_tier` returns `None`,
    // the `?` propagates it, and the clone/thread-create caller turns it into
    // -EAGAIN/-ENOMEM for userspace — a per-thread failure the app handles,
    // strictly better than a silent kernel-stack overflow that bugchecks the
    // whole machine.  (Guard-paging these stacks so a future overflow faults at
    // the boundary is tracked separately; it needs a vmalloc-style
    // non-contiguous mapping.)  Refs: POSIX pthread_create(3), posix_spawn(3)
    // (EAGAIN/ENOMEM on resource exhaustion).
    let (pages, phys, span_bytes) = select_emergency_kstack_tier(
        |pages| if pages == 1 {
            crate::mm::pmm::alloc_page()
        } else {
            crate::mm::pmm::alloc_pages(pages)
        },
        // #582 alloc-side alias guard — run BEFORE the zero-fill below.  If an
        // emergency-tier frame aliases a live thread's kernel stack, the
        // zero-fill would tear that live owner's saved switch_context frame
        // (the original case-A signature, `memset+0x39`).  On rejection the
        // frame is quarantined and the tier is skipped.
        |base, span| kstack_candidate_ok(base, span, "pmm-emergency"),
    )?;
    let stack_base = KERNEL_VIRT_OFFSET + phys;
    let stack_top = stack_base + span_bytes;
    // Defence-in-depth: `pmm::alloc_page`/`alloc_pages` do not zero the
    // returned frame, so a frame previously occupied by the page cache (e.g. an
    // evicted libxul `.text` page) can land here with residual bytes that
    // decode as valid x86-64 instructions occupying the canary slot at
    // `stack_base`.  Zero the entire span before stamping the canary so
    // `write_stack_canary` sees a clean bottom-of-stack and any subsequent push
    // reads back zero, not a stale instruction byte.  Per x86_64 SysV ABI
    // §3.4.1 the kernel stack must be initialised before first use.
    // SAFETY: `stack_base` is a freshly allocated, exclusively-owned higher-half
    // mapping of `span_bytes` contiguous physical bytes.
    unsafe { core::ptr::write_bytes(stack_base as *mut u8, 0, span_bytes as usize); }
    write_stack_canary(stack_base);
    // Record in the emergency-stack ring so the canary-corruption diagnostic in
    // `sched::schedule` retains attribution for the emergency tier.
    record_emergency_kstack(stack_base);
    crate::serial_println!(
        "[KSTACK/TIER] base={:#x} size={}K pages={} (PMM fragmented — emergency floor)",
        stack_base, span_bytes / 1024, pages,
    );
    Some((stack_base, stack_top))
}

/// Emit a one-shot diagnostic line if `stack_base` was just handed out from
/// any of the small-stack emergency-fallback tiers (16 KiB / 8 KiB / 4 KiB).
/// Called by every `alloc_kernel_stack` consumer immediately after stamping
/// the Thread, so the operator can see which (pid, tid) is running on a
/// constrained stack and at which tier.  Per Intel SDM Vol 3A §6.2 (stack-
/// fault exceptions) and the x86_64 SysV ABI §3.4.1 (stack growth
/// direction), kernel paths on any short stack must keep total frame depth
/// ≤ `span` or risk overwriting the bottom-of-stack canary.
#[inline]
fn note_if_emergency_kstack(pid: Pid, tid: Tid, stack_base: u64, span: u64) {
    if span < KERNEL_STACK_SIZE && was_emergency_kstack(stack_base) {
        crate::serial_println!(
            "[KSTACK/EMERGENCY-THREAD] tid={} pid={} base={:#x} size={}K \
             — kernel paths must keep depth <= {}K",
            tid, pid, stack_base, span / 1024, span / 1024,
        );
    }
}

/// Magic value written at the bottom of every kernel stack for overflow
/// detection.  Matches Linux's STACK_END_MAGIC (0x57AC6E9D), extended to
/// 64 bits.  Checked in schedule() and exit_thread().
pub const STACK_END_MAGIC: u64 = 0x5741_436B_5374_4B21; // "WACkStK!"

/// Write the stack canary at the bottom of a kernel stack.
#[inline]
pub fn write_stack_canary(stack_base: u64) {
    if stack_base >= KERNEL_VIRT_OFFSET {
        unsafe { core::ptr::write_volatile(stack_base as *mut u64, STACK_END_MAGIC); }
    }
}

/// Base (overflow-guard end) of TID 0's higher-half idle kstack, published by
/// `init()` for [`verify_idle_stack_canary`].
static IDLE_STACK_BASE: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// Verify TID 0's idle-kstack overflow-guard canary is intact.  Called from
/// `main.rs::kernel_main_run` before the BSP enters the deep suite / desktop
/// path on the pivoted idle stack: a corrupt canary means the boot-phase call
/// depth overran the stack (bugcheck loudly rather than corrupt silently).
pub fn verify_idle_stack_canary() {
    let base = IDLE_STACK_BASE.load(Ordering::Acquire);
    if base == 0 {
        return; // not yet initialised (should not happen post-init)
    }
    let got = read_stack_canary(base);
    if got != STACK_END_MAGIC {
        crate::ke::bugcheck::ke_bugcheck(
            crate::ke::bugcheck::BUGCHECK_BAD_KERNEL_RSP,
            base,
            got,
            STACK_END_MAGIC,
            0,
        );
    }
}

/// Check the stack canary. Returns true if intact, false if corrupted.
#[inline]
pub fn check_stack_canary(stack_base: u64) -> bool {
    if stack_base < KERNEL_VIRT_OFFSET || stack_base == 0 { return true; } // skip for idle/untracked stacks
    unsafe { core::ptr::read_volatile(stack_base as *const u64) == STACK_END_MAGIC }
}

/// Read the live u64 stored at the kernel-stack canary slot.  Used by the
/// canary-corruption diagnostic in `sched::schedule` to emit the observed
/// bytes when the check fails — no panic path, so we can format/print.
#[inline]
pub fn read_stack_canary(stack_base: u64) -> u64 {
    if stack_base < KERNEL_VIRT_OFFSET || stack_base == 0 { return 0; }
    unsafe { core::ptr::read_volatile(stack_base as *const u64) }
}

/// Read another u64 from the canary region (offset in bytes from base).
/// Returns 0 if the address would be outside the higher-half kernel map.
///
/// `byte_offset` is asserted to be strictly less than one page (0x1000),
/// so the helper can never read more than 4 KiB above `stack_base`.  The
/// current call sites pass 8 / 16 / 24, which satisfy this trivially; the
/// assert guards against future misuse (e.g. someone passing an arbitrary
/// frame-pointer delta and accidentally walking off the canary region).
#[inline]
pub fn read_stack_word_at(stack_base: u64, byte_offset: u64) -> u64 {
    debug_assert!(byte_offset < 0x1000,
        "read_stack_word_at: byte_offset {:#x} exceeds one page", byte_offset);
    let addr = stack_base.wrapping_add(byte_offset);
    if addr < KERNEL_VIRT_OFFSET { return 0; }
    unsafe { core::ptr::read_volatile(addr as *const u64) }
}

/// Read the current CPU's RSP via inline assembly.  Safe to call from any
/// kernel context; observes only the live register.  Used by syscall-trace
/// and the canary diagnostic to compute stack depth (top - rsp).
#[inline(always)]
pub fn current_kernel_rsp_live() -> u64 {
    let rsp: u64;
    unsafe { core::arch::asm!("mov {}, rsp", out(reg) rsp, options(nomem, nostack, preserves_flags)) };
    rsp
}

// ── Emergency-stack-fallback recorder ────────────────────────────────────
//
// When `alloc_kernel_stack` falls back from the normal 256 KiB path to the
// 16 KiB emergency tier (see `SMALL_KSTACK_TIERS`), callers stamp the honest
// span into `Thread.kernel_stack_size` (PR #392, kstack-size honesty).  That
// span alone, however, doesn't say *why* a thread is on a short stack — a
// future allocator might return 16 KiB for reasons other than emergency
// fallback.  This diagnostic-only ring complements the now-honest in-
// Thread span by attributing the emergency origin even after a stack base
// is later reused: if the same base reappears within the ring's 16-entry
// window, the canary-corruption diagnostic in `sched::schedule` can still
// answer "was this thread on an emergency-tier stack?" rather than
// "merely on a short stack".  The `was_emergency_4k` label on the
// `[KSTACK/CANARY-FAIL]` line is retained for backward-compat but now means
// "an emergency-tier base" (the sole tier is 16 KiB; the sub-16-KiB tiers
// that made the label literal were removed when the overflow floor was
// raised).
//
// Lock-free SPSC-ish ring; the writer is the alloc path (one writer at a
// time under PMM_LOCK), the readers are diagnostic emitters that tolerate
// torn reads (worst-case: false negative).
const EMERGENCY_KSTACK_RING_LEN: usize = 16;
static EMERGENCY_KSTACK_RING: [AtomicU64; EMERGENCY_KSTACK_RING_LEN] =
    [const { AtomicU64::new(0) }; EMERGENCY_KSTACK_RING_LEN];
static EMERGENCY_KSTACK_HEAD: AtomicU64 = AtomicU64::new(0);

/// Record that `stack_base` was just handed out from the emergency-fallback
/// path (the 16 KiB tier).  Called from `alloc_kernel_stack`.
///
/// Visibility is `pub(crate)` — the single legitimate caller is the
/// fallback arm of `alloc_kernel_stack` within this module; the
/// readers (`was_emergency_kstack`) are also crate-local.  External
/// callers have no legitimate need to mark arbitrary bases as
/// "emergency-fallback origins".
pub(crate) fn record_emergency_kstack(stack_base: u64) {
    let slot = (EMERGENCY_KSTACK_HEAD.fetch_add(1, Ordering::Relaxed)
        as usize) % EMERGENCY_KSTACK_RING_LEN;
    EMERGENCY_KSTACK_RING[slot].store(stack_base, Ordering::Relaxed);
}

/// Return true iff `stack_base` matches a recently-recorded emergency
/// (16 KiB tier) fallback base.  Best-effort: the ring holds the last 16
/// entries.
pub fn was_emergency_kstack(stack_base: u64) -> bool {
    if stack_base == 0 { return false; }
    for i in 0..EMERGENCY_KSTACK_RING_LEN {
        if EMERGENCY_KSTACK_RING[i].load(Ordering::Relaxed) == stack_base {
            return true;
        }
    }
    false
}

/// Notification hook called by every thread-creation site immediately
/// after the new `Thread` is published to `THREAD_TABLE`, carrying the
/// just-allocated kernel stack base, total span, owning pid, and tid.
/// Currently used only by the D20 kernel-stack canary watchpoint
/// diagnostic (`subsys/linux/d20_kstack_canary_watch.rs`) to arm a DR
/// write-only breakpoint on `[stack_base, stack_base + 8)` for the
/// post-#396/#397 STACK_CANARY_CORRUPT bugcheck victim profile.
///
/// Off-feature builds compile this to a no-op — zero overhead and
/// byte-identical artefact.  Default builds (no `d20-kstack-canary-watch`)
/// elide the call entirely.
///
/// Safe to call with `stack_base == 0` / non-higher-half (the D20
/// implementation gates on the target pid before doing anything).  Per
/// Intel SDM Vol. 3B §17.2.4 the watch is on the kernel direct-map
/// linear address; `stack_base = KERNEL_VIRT_OFFSET + phys` already
/// satisfies the natural-alignment requirement (LEN=8 wants 8-byte
/// alignment, and `phys` is page-aligned from PMM).
#[inline]
pub fn note_kstack_alloc(pid: Pid, tid: Tid, stack_base: u64, span: u64) {
    #[cfg(feature = "d20-kstack-canary-watch")]
    crate::subsys::linux::d20_kstack_canary_watch::note_kstack_alloc(
        pid as u64, tid as u64, stack_base, span,
    );
    // Off-feature: zero-cost no-op.
    let _ = (pid, tid, stack_base, span);
}

/// Higher-half virtual offset.  The bootloader identity-maps the first 4 GiB
/// of RAM at both virtual 0x0 and 0xFFFF_8000_0000_0000.  Kernel stacks are
/// allocated from PMM (physical addresses) but accessed via the higher-half
/// map so they remain valid after CR3 switches to user page tables (which
/// shallow-clone PML4[256-511] from the kernel).
pub const KERNEL_VIRT_OFFSET: u64 = 0xFFFF_8000_0000_0000;

/// Default per-process soft rlimit values (mirrors `sys_getrlimit` defaults).
fn default_rlimits() -> [u64; 16] {
    const INF: u64 = u64::MAX;
    [INF, INF, INF, 8*1024*1024, INF, INF, 1024, 1024, INF, INF, INF, 0, INF, 0, 0, INF]
}

/// Initialize the process manager.
///
/// Allocates a proper higher-half kernel stack for the BSP idle thread (TID 0)
/// and switches to it.  The UEFI bootstrap stack is at a physical address in
/// the identity-mapped region (PML4[0]).  When schedule() later switches CR3
/// to a user process's page table, PML4[0] is replaced with user mappings and
/// the bootstrap stack becomes unmapped — any stack access causes a double
/// fault.  By giving TID 0 a higher-half kernel stack (PML4[256-511], shared
/// with all user page tables), this crash is prevented.
pub fn init() -> u64 {
    // Allocate a proper higher-half kernel stack for TID 0 (BSP idle thread).
    // This replaces the UEFI bootstrap stack (which is identity-mapped only)
    // with a stack that survives CR3 switches to user page tables.
    let idle_phys_stack = crate::mm::pmm::alloc_pages(IDLE_STACK_PAGES)
        .expect("Failed to allocate BSP idle kernel stack");
    let idle_stack_base = KERNEL_VIRT_OFFSET + idle_phys_stack;
    let idle_stack_top = idle_stack_base + IDLE_STACK_SIZE;
    write_stack_canary(idle_stack_base);
    IDLE_STACK_BASE.store(idle_stack_base, Ordering::Release);

    // Create the idle process (PID 0) and its main thread (TID 0).
    let idle_proc = Process {
        pid: 0,
        parent_pid: 0,
        name: {
            let mut name = [0u8; 64];
            name[..4].copy_from_slice(b"idle");
            name
        },
        state: ProcessState::Active,
        cr3: crate::mm::vmm::get_cr3(),
        threads: Vec::from([0u64]),
        exit_code: 0,
        file_descriptors: Vec::new(),
        cwd: alloc::string::String::from("/"),
        uid: 0,
        gid: 0,
        euid: 0,
        egid: 0,
        pgid: 0,
        sid: 0,
        did_exec: false,
        no_new_privs: false,
        cap_permitted: !0u64,
        cap_effective: !0u64,
        rlimits_soft: default_rlimits(),
        supplementary_groups: Vec::new(),
        umask: 0o022,
        vm_space: None,
        signal_state: None,
        linux_abi: false,
        handle_table: None,
        subsystem: crate::win32::SubsystemType::Native,
        token_id: None,
        exe_path: None,
        epoll_sets: alloc::vec::Vec::new(),
        auxv: Vec::new(),
        envp: Vec::new(),
        info: ProcInfo::starting_now(),
        alarm_deadline_ticks: 0,
        alarm_interval_ticks: 0,
        pdeath_signal: 0,
        term_signal: 0,
    };

    let idle_thread = Thread {
        tid: 0,
        pid: 0,
        state: ThreadState::Running,
        context: alloc::boxed::Box::new(CpuContext {
            rsp: 0,
            cr3: crate::mm::vmm::get_cr3(),
            ..CpuContext::default()
        }),
        kernel_stack_base: idle_stack_base,
        kernel_stack_size: IDLE_STACK_SIZE,
        wake_tick: u64::MAX,
        wait_class: WaitClass::Uninterruptible,
        name: {
            let mut name = [0u8; 32];
            name[..11].copy_from_slice(b"idle_thread");
            name
        },
        cpu_time: cputime::ThreadTime::starting_now(),
        exit_code: 0,
        fpu_state: None,
        user_entry_rip: 0,
        user_entry_rsp: 0,
        priority: PRIORITY_IDLE,
        base_priority: PRIORITY_IDLE,
        tls_base: 0,
        // Pin the BSP idle thread to CPU 0.  This prevents AP schedulers from
        // stealing it while context.rsp is still 0 (before the first
        // switch_context save), which would load RSP=0 and triple-fault.
        cpu_affinity: Some(0),
        last_cpu: 0,
        first_run: false,
        ready_since_tick: 0,
        mirror_slot: None,
        ctx_rsp_valid: alloc::boxed::Box::new(core::sync::atomic::AtomicBool::new(true)),
        clear_child_tid: 0,
        fork_user_regs: ForkUserRegs::default(),
        vfork_parent_tid: None,
        gs_base: 0,
        robust_list_head: 0,
        robust_list_len: 0,
        vfork_isolated_stack: None,
        vfork_isolated_tls: None,
        vfork_teardown_pending: false,
        idle_role: IdleRole::Boot,
    };

    PROCESS_TABLE.lock().push(idle_proc);
    THREAD_TABLE.lock().push(idle_thread);
    proc_metrics::register(0);
    set_current_tid(0);
    set_current_pid(0);

    crate::serial_println!(
        "[PROC] Process manager initialized (idle PID 0, TID 0, kstack={:#x}–{:#x})",
        idle_stack_base, idle_stack_top
    );

    // The BSP is pivoted OFF the UEFI bootstrap stack onto `idle_stack_top`
    // by `main.rs` (right before it runs kernel_main's tail — the test suite /
    // desktop path — where the first user CR3 comes into existence).  The
    // identity-mapped bootstrap stack is only safe while the kernel CR3 is
    // active; a user CR3 (or a shootdown/CoW that write-protects the shared
    // low-VA PTE) leaves it unusable, which was the SMP=2 double-fault.  This
    // higher-half kstack lives in the shared kernel half (PML4[256-511]) and is
    // present+writable under every CR3 (Intel SDM Vol. 3A §4.5).  TID 0's
    // kernel_stack_base/size (above) are also used for TSS.RSP[0] and
    // per_cpu.kernel_rsp by the scheduler.  Return the top for the pivot.

    // Initialise the global vDSO + vvar pages.  Must run after PMM and
    // refcount, before any user process is loaded — see
    // `kernel/src/proc/vdso.rs` and vdso(7).
    vdso::init();

    // Top of the higher-half idle kstack — `main.rs` pivots the BSP onto it.
    idle_stack_top
}

use crate::arch::x86_64::apic::cpu_index;

/// Get the currently running thread's TID (per-CPU).
pub fn current_tid() -> Tid {
    PER_CPU_CURRENT_TID[cpu_index()].load(Ordering::Relaxed)
}

/// Set the currently running thread's TID (per-CPU).
///
/// Published with `Release` so a cross-CPU `Acquire` reader
/// ([`is_tid_current_on_any_cpu`]) observes this CPU's current TID coherently:
/// the reaper relies on this to never free the kernel stack of a thread that
/// is still executing on another core.  The companion `current_tid()` /
/// `current_tid_on_cpu()` fast readers stay `Relaxed`/`Acquire` as before — a
/// CPU reading *its own* slot needs no barrier.
pub fn set_current_tid(tid: Tid) {
    PER_CPU_CURRENT_TID[cpu_index()].store(tid, Ordering::Release);
}

/// Read the currently running TID for an arbitrary CPU index (not necessarily
/// the calling CPU).  Used by diagnostics that survey every CPU's state from a
/// single thread (e.g. the kdb `cpu-state` op).  Returns 0 for an
/// out-of-range index.
pub fn current_tid_on_cpu(cpu: usize) -> Tid {
    if cpu < crate::arch::x86_64::apic::MAX_CPUS {
        PER_CPU_CURRENT_TID[cpu].load(Ordering::Relaxed)
    } else {
        0
    }
}

/// Returns `true` if `tid` is the thread currently executing on **any** logical
/// processor — including a CPU other than the caller's.
///
/// This is the cross-CPU analogue of comparing against [`current_tid`]: where
/// `current_tid()` only answers "is `tid` running on *my* CPU", this surveys
/// every CPU's per-CPU current-TID slot.  It is the kernel equivalent of the
/// `task_on_cpu()` predicate other SMP kernels gate teardown on: a thread's
/// kernel stack (or any other execution-state resource) must never be freed,
/// recycled, or zero-filled while the thread is still on a CPU, even if a
/// different CPU marked it Dead out-of-band (e.g. `exit_group` marking a
/// sibling Dead while that sibling is mid-syscall on another core).
///
/// `tid == 0` is the per-CPU idle/bootstrap sentinel and is never a reapable
/// user thread, so a zero query short-circuits to `false`.
///
/// Ordering: each slot is read with `Acquire` so the result synchronises-with
/// the `Release` publish performed by `set_current_tid`/the context-switch
/// path when a CPU adopts a thread as current.  A `false` result therefore
/// means no CPU had `tid` published as current at a point no earlier than this
/// call observed each slot — sufficient for the reaper, which re-checks under
/// the THREAD_TABLE lock that the thread is still Dead.
pub fn is_tid_current_on_any_cpu(tid: Tid) -> bool {
    if tid == 0 {
        return false;
    }
    let ncpus = (crate::arch::x86_64::apic::cpu_count() as usize)
        .min(crate::arch::x86_64::apic::MAX_CPUS);
    for cpu in 0..ncpus {
        if PER_CPU_CURRENT_TID[cpu].load(Ordering::Acquire) == tid {
            return true;
        }
    }
    false
}

/// Publish the thread now executing on the calling CPU's kernel stack.
///
/// Called by [`crate::sched::note_switch_completed`] from the two
/// post-`switch_context` resume points (resumed-kernel in `schedule()` and
/// first-run in `user_mode_bootstrap`).  Because it runs AFTER the stack has
/// flipped, the value it publishes (the now-current TID) is provably the thread
/// the CPU is physically on; the predecessor it replaces is provably off its
/// stack.  `Release` so a reaper on another CPU that observes the new value also
/// observes the predecessor's final stack writes as retired.  See
/// [`PER_CPU_ONSTACK_TID`].
pub fn set_onstack_tid(tid: Tid) {
    PER_CPU_ONSTACK_TID[cpu_index()].store(tid, Ordering::Release);
}

/// Returns `true` if `tid` is the thread **physically executing on the kernel
/// stack of any logical processor** — including a CPU other than the caller's.
///
/// This is the switch-OUT-window companion to [`is_tid_current_on_any_cpu`].
/// The latter surveys `PER_CPU_CURRENT_TID` (published *before* the context
/// switch, so it can already name the incoming thread while the outgoing thread
/// is still on its stack); this surveys [`PER_CPU_ONSTACK_TID`] (published
/// *after* the switch, by the successor).  Stack reclaim must gate on BOTH (their
/// union): a `false` here means no CPU is executing on `tid`'s stack, but a
/// thread freshly published current and not yet on-stack is covered by the other
/// predicate.  Together they realise a "no CPU is executing on (or about to
/// execute on) this thread" condition — the POSIX clone(2) lifecycle contract
/// that a thread's execution-state resources not be reclaimed while any CPU
/// still references them.
///
/// `tid == 0` is the per-CPU idle/bootstrap sentinel and never a reapable user
/// thread, so a zero query short-circuits to `false`.
pub fn is_tid_on_stack_any_cpu(tid: Tid) -> bool {
    if tid == 0 {
        return false;
    }
    let ncpus = (crate::arch::x86_64::apic::cpu_count() as usize)
        .min(crate::arch::x86_64::apic::MAX_CPUS);
    for cpu in 0..ncpus {
        if PER_CPU_ONSTACK_TID[cpu].load(Ordering::Acquire) == tid {
            return true;
        }
    }
    false
}

/// On-CPU dispatch interlock, classifier form.
///
/// A thread that is still live on another CPU must never be dispatched/resumed
/// here: it owns a single kernel stack, and running it on two CPUs at once lets
/// each tear the other's saved `switch_context` frame in place (the SMP
/// kernel-stack double-dispatch corruption, #655).  This is the realisation, at
/// our cooperative pick site, of the standard SMP wakeup interlock — a task
/// carries an "on-CPU" marker held across the context switch, and a remote
/// runqueue must not re-place the task until that marker clears.  Both signals
/// are published with `Release` (`set_current_tid` / `set_onstack_tid`); the
/// `Acquire` loads here pair with them so observing a CPU as no longer
/// running/holding `tid` also observes that CPU's final stack writes for `tid`
/// as retired.  `self_cpu` is excluded so a thread legitimately re-selected on
/// the very CPU it last ran on (the common no-migration case) is never
/// spuriously deferred.
///
/// This enum classifies WHY a thread is live on another CPU.
/// The interlock DECISION (defer or not) is the same for both live kinds — a
/// thread live on another CPU must never be dispatched here.  The distinction
/// exists only so diagnostics can separate the high-volume, expected
/// steady-state refusal from the rare event the interlock was actually built to
/// catch:
///
///   * [`Current`](Self::Current) — the thread is the CURRENT thread on another
///     CPU (running there, or that CPU is idle-halting *on the thread's kernel
///     stack* — no context switch leaves that stack, so `PER_CPU_CURRENT_TID`
///     legitimately still names it).  Declining to also dispatch it here is
///     ordinary "don't run one thread on two CPUs" and recurs at up to millions
///     of refusals per second when one CPU is saturated and a peer repeatedly
///     probes it for stealable work.  It is NOT the double-dispatch race.
///
///   * [`OnStack`](Self::OnStack) — the thread is no longer named current on any
///     CPU, but a CPU is still physically on its kernel stack through the
///     `switch_context_asm` epilogue (`PER_CPU_ONSTACK_TID`).  Dispatching it
///     here would resume it onto the very stack that CPU is still unwinding and
///     tear its saved switch frame in place.  This is precisely the switch-OUT
///     double-dispatch window the interlock exists to close.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OtherCpuLiveness {
    /// Not current and not on-stack on any CPU other than `self_cpu`.
    None,
    /// Named current on another CPU (running or idle-on-its-stack there).
    Current,
    /// Off-current everywhere, but a CPU is still on its kernel stack.
    OnStack,
}

/// Classify why `tid` is live on a CPU other than `self_cpu` (see
/// [`OtherCpuLiveness`]).  `Current` takes precedence over `OnStack`: a thread
/// named current somewhere is actively live regardless of any on-stack slot.
/// `tid == 0` (the idle/bootstrap sentinel) and a uniprocessor (`self_cpu` the
/// only CPU) both classify as [`OtherCpuLiveness::None`], so SMP=1 is inert.
/// Each slot is read `Acquire` to pair with the `Release` publish in
/// `set_current_tid` / `set_onstack_tid`.
pub fn other_cpu_liveness(tid: Tid, self_cpu: usize) -> OtherCpuLiveness {
    if tid == 0 {
        return OtherCpuLiveness::None;
    }
    let ncpus = (crate::arch::x86_64::apic::cpu_count() as usize)
        .min(crate::arch::x86_64::apic::MAX_CPUS);
    let mut on_stack = false;
    for cpu in 0..ncpus {
        if cpu == self_cpu {
            continue;
        }
        if PER_CPU_CURRENT_TID[cpu].load(Ordering::Acquire) == tid {
            return OtherCpuLiveness::Current;
        }
        if PER_CPU_ONSTACK_TID[cpu].load(Ordering::Acquire) == tid {
            on_stack = true;
        }
    }
    if on_stack {
        OtherCpuLiveness::OnStack
    } else {
        OtherCpuLiveness::None
    }
}

/// Read the currently running PID for an arbitrary CPU index.  See
/// [`current_tid_on_cpu`].
pub fn current_pid_on_cpu(cpu: usize) -> Pid {
    if cpu < crate::arch::x86_64::apic::MAX_CPUS {
        PER_CPU_CURRENT_PID[cpu].load(Ordering::Relaxed)
    } else {
        0
    }
}

/// Set the currently running process's PID (per-CPU).
///
/// Must be called from every `set_current_tid` call site that knows the
/// owning PID, so the PF handler's lockless `current_pid_lockless()` lookup
/// stays in sync with the THREAD_TABLE-derived authoritative answer.
pub fn set_current_pid(pid: Pid) {
    PER_CPU_CURRENT_PID[cpu_index()].store(pid, Ordering::Relaxed);
}

/// Read the currently running process's PID without taking any lock.
///
/// Designed for interrupt-context callers (page-fault handler, NMI, etc.)
/// where acquiring `THREAD_TABLE` could deadlock — a kernel-mode #PF can
/// fire while a syscall on the same CPU already holds the lock, and
/// `spin::Mutex` is not reentrant.
///
/// Returns 0 if no user thread is currently scheduled (idle thread, AP
/// startup before first context switch).  Callers that hit a 0 result
/// should treat the fault as unresolvable rather than retry-with-lock —
/// the cost of dropping the resolution attempt is a SIGSEGV at worst,
/// far better than a hard hang.
#[inline]
pub fn current_pid_lockless() -> Pid {
    PER_CPU_CURRENT_PID[cpu_index()].load(Ordering::Relaxed)
}

/// Get the currently running process's PID.
pub fn current_pid() -> Pid {
    let tid = current_tid();
    #[cfg(feature = "firefox-test-core")]
    let threads = thread_table_try_lock_or_panic(
        "proc::current_pid", THREAD_TABLE_DIAG_SPINS);
    #[cfg(not(feature = "firefox-test-core"))]
    let threads = THREAD_TABLE.lock();
    threads.iter().find(|t| t.tid == tid).map(|t| t.pid).unwrap_or(0)
}

/// Resolve the owning process pid for a given thread id `tid`.
///
/// Returns 0 if no live thread carries that tid.  Used by the `tkill(2)`
/// syscall path, which addresses a single thread by its kernel thread id;
/// AstryxOS delivers signals at process granularity (one `signal_state` per
/// process), so a thread-directed signal is resolved to its owning process
/// here (`signal::tgkill_arg`).  A thread that has ended is not found, although
/// its record remains until it is reaped.
pub fn pid_for_tid(tid: Tid) -> Pid {
    #[cfg(feature = "firefox-test-core")]
    let threads = thread_table_try_lock_or_panic(
        "proc::pid_for_tid", THREAD_TABLE_DIAG_SPINS);
    #[cfg(not(feature = "firefox-test-core"))]
    let threads = THREAD_TABLE.lock();
    threads.iter().find(|t| t.tid == tid && t.state != ThreadState::Dead).map_or(0, |t| t.pid)
}

/// Resolve the effective credentials (pid, uid, gid) of the currently
/// running process for use by syscall implementations that must record the
/// caller's identity (e.g. AF_UNIX SO_PEERCRED capture per `unix(7)`).
///
/// Returns `(pid, euid, egid)` — the effective IDs, matching Linux's
/// per-FD ucred capture which uses the credentials in effect at the time
/// of the syscall, not the real IDs.  Per `unix(7)` SO_PEERCRED and
/// POSIX.1-2017 §getsockopt.
///
/// If the PID is not in PROCESS_TABLE (kernel idle thread or transient
/// race with process teardown), returns `(0, 0, 0)` — a structurally
/// detectable "no credentials" sentinel that authorisers can compare
/// against a non-zero allowlist.
pub fn current_creds_lockless() -> (Pid, u32, u32) {
    let pid = current_pid_lockless();
    let procs = PROCESS_TABLE.lock();
    if let Some(p) = procs.iter().find(|p| p.pid == pid) {
        (pid, p.euid, p.egid)
    } else {
        (pid, 0, 0)
    }
}

/// Recover the current TID even when `PER_CPU_CURRENT_TID` is transiently 0.
///
/// `PER_CPU_CURRENT_TID[cpu]` can be 0 when the timer ISR preempts the idle
/// thread's brief window between calling `set_current_tid(new_tid)` and the
/// new thread's first instruction.  In that window, kernel-mode faults and
/// syscalls see tid=0 (idle) even though the kernel stack belongs to a real
/// user thread.  This slow-path fallback matches the kernel stack top
/// (`get_current_kernel_rsp()`) against every thread's stack range to find
/// the true owner.
///
/// **MUST NOT be called from interrupt context** — this function takes
/// `THREAD_TABLE.lock()` on the slow path.  A kernel-mode #PF or timer ISR
/// firing on a CPU that already holds `THREAD_TABLE` would re-enter the
/// non-reentrant `spin::Mutex` and deadlock the CPU permanently (see #55).
/// Interrupt handlers must use `current_tid()` (lock-free fast path) and
/// accept the transient-zero window, or use `current_pid_lockless()` which
/// is maintained per-CPU specifically for ISR consumption.
pub fn recover_current_tid() -> Tid {
    let tid = current_tid();
    if tid != 0 { return tid; }
    let kstack_top = crate::syscall::get_current_kernel_rsp();
    if kstack_top == 0 { return 0; }
    #[cfg(feature = "firefox-test-core")]
    let threads = thread_table_try_lock_or_panic(
        "proc::recover_current_tid", THREAD_TABLE_DIAG_SPINS);
    #[cfg(not(feature = "firefox-test-core"))]
    let threads = THREAD_TABLE.lock();
    threads.iter()
        .find(|t| {
            t.tid != 0
                && t.kernel_stack_base > 0
                && t.kernel_stack_base + t.kernel_stack_size == kstack_top
        })
        .map(|t| t.tid)
        .unwrap_or(0)
}

/// Create a new kernel process with a single thread.
/// Create a kernel process with the main thread initially Blocked.
/// The caller must mark the thread Ready after patching user-mode entry info.
pub fn create_kernel_process_suspended(name: &str, entry_point: u64) -> Pid {
    create_kernel_process_inner(next_pid(), name, entry_point, ThreadState::Blocked)
}

/// Process number of init(8), which adopts orphans.
pub const INIT_PID: Pid = 1;

/// Keep process number 1 for the init program: no other process gets it from
/// here on.  Must run before the first process is created.
pub fn reserve_init_pid() {
    NEXT_PID.fetch_max(INIT_PID + 1, Ordering::Relaxed);
}

/// `create_kernel_process_suspended` as process number 1.  `None` while that
/// number, or a thread of its last owner, is still in the tables.
pub fn create_init_process_suspended(name: &str, entry_point: u64) -> Option<Pid> {
    reserve_init_pid();
    if PROCESS_TABLE.lock().iter().any(|p| p.pid == INIT_PID)
        || THREAD_TABLE.lock().iter().any(|t| t.pid == INIT_PID)
    {
        return None;
    }
    Some(create_kernel_process_inner(INIT_PID, name, entry_point, ThreadState::Blocked))
}

fn next_pid() -> Pid {
    NEXT_PID.fetch_add(1, Ordering::Relaxed)
}

pub fn create_kernel_process(name: &str, entry_point: u64) -> Pid {
    create_kernel_process_inner(next_pid(), name, entry_point, ThreadState::Ready)
}

fn create_kernel_process_inner(pid: Pid, name: &str, entry_point: u64, initial_state: ThreadState) -> Pid {
    let tid = NEXT_TID.fetch_add(1, Ordering::Relaxed);

    // Allocate kernel stack (tries dead-stack cache first, then PMM).
    let (stack_base, stack_top) = alloc_kernel_stack()
        .expect("Failed to allocate kernel stack");
    // Stamp the REAL span on the Thread — not KERNEL_STACK_SIZE — so the
    // 4 KiB emergency-fallback case can't trick depth/bound math into
    // reading past the canary.  See `alloc_kernel_stack` doc-comment.
    let kstack_span = stack_top - stack_base;

    let cr3 = crate::mm::vmm::get_cr3();

    // Set up the initial stack so that when switch_context "returns" into this
    // thread, it starts at thread_entry_trampoline → entry_point.
    let initial_rsp = thread::init_thread_stack(stack_top, entry_point);

    let context = CpuContext {
        rsp: initial_rsp,
        rbp: 0,
        rbx: thread::fixup_fn_ptr(entry_point),
        r12: 0, r13: 0, r14: 0, r15: 0,
        rflags: 0x202,
        cr3,
    };

    let mut proc_name = [0u8; 64];
    let bytes = name.as_bytes();
    let len = bytes.len().min(63);
    proc_name[..len].copy_from_slice(&bytes[..len]);

    let thread_name = program_comm(name);

    let process = Process {
        pid,
        parent_pid: 0,
        name: proc_name,
        state: ProcessState::Active,
        cr3,
        threads: Vec::from([tid]),
        exit_code: 0,
        file_descriptors: {
            // Pre-populate stdin(0), stdout(1), stderr(2)
            let mut fds = Vec::new();
            fds.push(Some(crate::vfs::FileDescriptor::console_stdin()));
            fds.push(Some(crate::vfs::FileDescriptor::console_stdout()));
            fds.push(Some(crate::vfs::FileDescriptor::console_stderr()));
            fds
        },
        cwd: alloc::string::String::from("/"),
        uid: 0,
        gid: 0,
        euid: 0,
        egid: 0,
        pgid: pid as u32,
        sid: pid as u32,
        did_exec: false,
        no_new_privs: false,
        cap_permitted: !0u64,
        cap_effective: !0u64,
        rlimits_soft: default_rlimits(),
        supplementary_groups: Vec::new(),
        umask: 0o022,
        vm_space: None,
        signal_state: None,
        linux_abi: false,
        handle_table: Some(crate::ob::handle::HandleTable::new()),
        subsystem: crate::win32::SubsystemType::Aether,
        token_id: None,
        exe_path: None,
        epoll_sets: alloc::vec::Vec::new(),
        auxv: Vec::new(),
        envp: Vec::new(),
        info: ProcInfo::starting_now(),
        alarm_deadline_ticks: 0,
        alarm_interval_ticks: 0,
        pdeath_signal: 0,
        term_signal: 0,
    };

    let thread = Thread {
        tid,
        pid,
        state: initial_state,
        context: alloc::boxed::Box::new(context),
        kernel_stack_base: stack_base,
        kernel_stack_size: kstack_span,
        wake_tick: u64::MAX,
        wait_class: WaitClass::Uninterruptible,
        name: thread_name,
        cpu_time: cputime::ThreadTime::starting_now(),
        exit_code: 0,
        fpu_state: None,
        user_entry_rip: 0,
        user_entry_rsp: 0,
        priority: PRIORITY_HIGH,
        base_priority: PRIORITY_HIGH,
        tls_base: 0,
        cpu_affinity: None,
        last_cpu: 0,
        first_run: false,
        ready_since_tick: 0,
        mirror_slot: None,
        ctx_rsp_valid: alloc::boxed::Box::new(core::sync::atomic::AtomicBool::new(true)),
        clear_child_tid: 0,
        fork_user_regs: ForkUserRegs::default(),
        vfork_parent_tid: None,
        gs_base: 0,
        robust_list_head: 0,
        robust_list_len: 0,
        vfork_isolated_stack: None,
        vfork_isolated_tls: None,
        vfork_teardown_pending: false,
        idle_role: IdleRole::None,
    };

    PROCESS_TABLE.lock().push(process);
    THREAD_TABLE.lock().push(thread);
    proc_metrics::register(pid);

    crate::serial_println!("[PROC] Created kernel process '{}' PID {} TID {}", name, pid, tid);
    note_if_emergency_kstack(pid, tid, stack_base, kstack_span);
    note_kstack_alloc(pid, tid, stack_base, kstack_span);
    pid
}

/// Create a new thread in an existing process.
pub fn create_thread(pid: Pid, name: &str, entry_point: u64) -> Option<Tid> {
    let tid = NEXT_TID.fetch_add(1, Ordering::Relaxed);

    let (stack_base, stack_top) = alloc_kernel_stack()?;
    let kstack_span = stack_top - stack_base; // honest span (may be 4 KiB)

    let cr3 = {
        let procs = PROCESS_TABLE.lock();
        procs.iter().find(|p| p.pid == pid)?.cr3
    };

    let initial_rsp = thread::init_thread_stack(stack_top, entry_point);

    let context = CpuContext {
        rsp: initial_rsp,
        rbp: 0,
        rbx: entry_point,
        r12: 0, r13: 0, r14: 0, r15: 0,
        rflags: 0x202,
        cr3,
    };

    let mut thread_name = [0u8; 32];
    let bytes = name.as_bytes();
    let len = bytes.len().min(31);
    thread_name[..len].copy_from_slice(&bytes[..len]);

    let thread = Thread {
        tid,
        pid,
        state: ThreadState::Ready,
        context: alloc::boxed::Box::new(context),
        kernel_stack_base: stack_base,
        kernel_stack_size: kstack_span,
        wake_tick: u64::MAX,
        wait_class: WaitClass::Uninterruptible,
        name: thread_name,
        cpu_time: cputime::ThreadTime::starting_now(),
        exit_code: 0,
        fpu_state: None,
        user_entry_rip: 0,
        user_entry_rsp: 0,
        priority: PRIORITY_NORMAL,
        base_priority: PRIORITY_NORMAL,
        tls_base: 0,
        cpu_affinity: None,
        last_cpu: 0,
        first_run: false,
        ready_since_tick: 0,
        mirror_slot: None,
        ctx_rsp_valid: alloc::boxed::Box::new(core::sync::atomic::AtomicBool::new(true)),
        clear_child_tid: 0,
        fork_user_regs: ForkUserRegs::default(),
        vfork_parent_tid: None,
        gs_base: 0,
        robust_list_head: 0,
        robust_list_len: 0,
        vfork_isolated_stack: None,
        vfork_isolated_tls: None,
        vfork_teardown_pending: false,
        idle_role: IdleRole::None,
    };

    THREAD_TABLE.lock().push(thread);
    PROCESS_TABLE.lock().iter_mut()
        .find(|p| p.pid == pid)
        .map(|p| p.threads.push(tid));

    crate::serial_println!("[PROC] Created thread '{}' TID {} in PID {}", name, tid, pid);
    note_if_emergency_kstack(pid, tid, stack_base, kstack_span);
    note_kstack_alloc(pid, tid, stack_base, kstack_span);
    Some(tid)
}

/// Like `create_thread`, but the new thread starts in `Blocked` state so the
/// caller can safely populate `user_entry_rip` / `user_entry_rsp` / `tls_base`
/// before the scheduler can pick it up.  Caller must transition the thread to
/// `ThreadState::Ready` when it is ready to run.
pub fn create_thread_blocked(pid: Pid, name: &str, entry_point: u64) -> Option<Tid> {
    let tid = NEXT_TID.fetch_add(1, Ordering::Relaxed);

    let (stack_base, stack_top) = alloc_kernel_stack()?;
    let kstack_span = stack_top - stack_base; // honest span (may be 4 KiB)

    let cr3 = {
        let procs = PROCESS_TABLE.lock();
        procs.iter().find(|p| p.pid == pid)?.cr3
    };

    let initial_rsp = thread::init_thread_stack(stack_top, entry_point);

    let context = CpuContext {
        rsp: initial_rsp,
        rbp: 0,
        rbx: entry_point,
        r12: 0, r13: 0, r14: 0, r15: 0,
        rflags: 0x202,
        cr3,
    };

    let mut thread_name = [0u8; 32];
    let bytes = name.as_bytes();
    let len = bytes.len().min(31);
    thread_name[..len].copy_from_slice(&bytes[..len]);

    let thread = Thread {
        tid,
        pid,
        state: ThreadState::Blocked, // caller must mark Ready when prepared
        context: alloc::boxed::Box::new(context),
        kernel_stack_base: stack_base,
        kernel_stack_size: kstack_span,
        wake_tick: u64::MAX, // indefinite — caller marks Ready explicitly
        wait_class: WaitClass::Uninterruptible,
        name: thread_name,
        cpu_time: cputime::ThreadTime::starting_now(),
        exit_code: 0,
        fpu_state: None,
        user_entry_rip: 0,
        user_entry_rsp: 0,
        priority: PRIORITY_NORMAL,
        base_priority: PRIORITY_NORMAL,
        tls_base: 0,
        cpu_affinity: None,
        last_cpu: 0,
        first_run: false,
        ready_since_tick: 0,
        mirror_slot: None,
        ctx_rsp_valid: alloc::boxed::Box::new(core::sync::atomic::AtomicBool::new(true)),
        clear_child_tid: 0,
        fork_user_regs: ForkUserRegs::default(),
        vfork_parent_tid: None,
        gs_base: 0,
        robust_list_head: 0,
        robust_list_len: 0,
        vfork_isolated_stack: None,
        vfork_isolated_tls: None,
        vfork_teardown_pending: false,
        idle_role: IdleRole::None,
    };

    THREAD_TABLE.lock().push(thread);
    PROCESS_TABLE.lock().iter_mut()
        .find(|p| p.pid == pid)
        .map(|p| p.threads.push(tid));

    crate::serial_println!("[PROC] Created thread (blocked) '{}' TID {} in PID {}", name, tid, pid);
    note_if_emergency_kstack(pid, tid, stack_base, kstack_span);
    note_kstack_alloc(pid, tid, stack_base, kstack_span);
    Some(tid)
}

/// Index in `procs` of the process whose `VmSpace` describes the address space
/// `pid` runs on: its own, or, while it is a vfork(2)/CLONE_VM child
/// (`vm_space == None` with a user `cr3`), that of the process that owns those
/// page tables: its parent, a more distant ancestor if the parent is such a
/// child too, or, once the owner has ended, another such child.  The owner can
/// change whenever PROCESS_TABLE is free, so look it up again in every hold
/// (`address_space_at`).  Every lookup that serves a fault, a mapping call or
/// fork(2) must use this rule, or they disagree about what is mapped.  Such a child never
/// gets a `VmSpace` of its own over borrowed page tables: its mapping calls act
/// on the owner's record, as clone(2) specifies for CLONE_VM, and only the
/// owner releases them.  `None`: no such process, a kernel process with no address
/// space, or an owner that has already released it.
pub fn address_space_owner(procs: &[Process], pid: Pid) -> Option<usize> {
    let i = procs.iter().position(|p| p.pid == pid)?;
    if procs[i].vm_space.is_some() {
        return Some(i);
    }
    let cr3 = procs[i].cr3;
    if cr3 == 0 || cr3 == crate::mm::vmm::get_kernel_cr3() {
        return None;
    }
    space_with_cr3(procs, cr3)
}

/// Index of the process whose `VmSpace` describes the page tables `cr3`.
fn space_with_cr3(procs: &[Process], cr3: u64) -> Option<usize> {
    procs.iter().position(|o| o.vm_space.as_ref().map_or(false, |vs| vs.cr3 == cr3))
}

/// A process other than `pid` that still runs on the address space `pid` owns:
/// a vfork(2)/CLONE_VM child (clone(2)) that has neither exec'd nor finished
/// its exit.  While there is one, the page tables must not be freed: the
/// scheduler loads them whenever it resumes that process, whether or not any
/// CPU has them loaded now.
///
/// Once `pid`'s exit is claimed, `None` stays true: such a child is created
/// only by a live process on the same page tables (`publish_borrower`).
fn live_borrower(procs: &[Process], pid: Pid) -> Option<Pid> {
    let cr3 = procs.iter().find(|p| p.pid == pid)?.vm_space.as_ref()?.cr3;
    borrower_of(procs, cr3).map(|i| procs[i].pid)
}

/// Index of a process that runs on the page tables `cr3` without owning them.
fn borrower_of(procs: &[Process], cr3: u64) -> Option<usize> {
    if cr3 == 0 || cr3 == crate::mm::vmm::get_kernel_cr3() {
        return None;
    }
    procs.iter().position(|p|
        p.state != ProcessState::Zombie && p.vm_space.is_none() && p.cr3 == cr3)
}

/// The owner of `space` has stopped using it, by its exit or by execve(2).  If
/// another process still runs on it, that one becomes the owner: faults and
/// mapping calls go on finding the record, and its own exit or execve(2) releases
/// the memory.  Otherwise returns `space`, for the caller to free.
///
/// Call in the PROCESS_TABLE hold that took `space` from its owner, so that no
/// lookup finds it without one.
pub fn pass_on_address_space(
    procs: &mut [Process], space: crate::mm::vma::VmSpace,
) -> Option<crate::mm::vma::VmSpace> {
    let Some(i) = borrower_of(procs, space.cr3) else { return Some(space) };
    #[cfg(feature = "test-mode")]
    exit_test_hook::life(procs[i].pid, exit_test_hook::INHERITED);
    procs[i].vm_space = Some(space);
    None
}

/// The `VmSpace` that `pid` runs on, if its page tables are still `cr3`: for a
/// caller that has let go of PROCESS_TABLE since it read them there.
pub fn address_space_at(procs: &[Process], pid: Pid, cr3: u64) -> Option<&crate::mm::vma::VmSpace> {
    procs[address_space_owner(procs, pid)?].vm_space.as_ref().filter(|vs| vs.cr3 == cr3)
}

/// Is a thread of `pid` on another CPU, with the page tables `cr3` loaded?  A
/// killed one can be, until it leaves the system call it is in.
fn runs_elsewhere_on(pid: Pid, cr3: u64) -> bool {
    let me = crate::arch::x86_64::apic::cpu_index() as usize;
    let mask = crate::mm::tlb::active_cpu_mask(cr3);
    (0..crate::arch::x86_64::apic::MAX_CPUS)
        .any(|cpu| cpu != me && mask >> cpu & 1 != 0 && current_pid_on_cpu(cpu) == pid)
}

/// The `VmSpace` that describes the address space `pid` runs on
/// (`address_space_owner`).
pub fn address_space_mut(procs: &mut [Process], pid: Pid) -> Option<&mut crate::mm::vma::VmSpace> {
    let i = address_space_owner(procs, pid)?;
    procs[i].vm_space.as_mut()
}

/// `address_space_mut` for a call that adds mappings: gives a kernel process
/// that has none a `VmSpace` on the kernel's page tables.  Errors are negative
/// errno values: ESRCH if the process is gone or terminating, ENOMEM if its
/// address space belonged to a process that has released it.
pub fn address_space_or_kernel(
    procs: &mut [Process], pid: Pid,
) -> Result<&mut crate::mm::vma::VmSpace, i64> {
    use crate::mm::vma::VmSpace;
    let i = match address_space_owner(procs, pid) {
        Some(i) => i,
        None => {
            let i = procs.iter().position(|p| p.pid == pid).ok_or(-3i64)?;
            let p = &mut procs[i];
            if p.state.is_terminating() {
                return Err(-3); // ESRCH
            }
            if p.cr3 != 0 && p.cr3 != crate::mm::vmm::get_kernel_cr3() {
                return Err(-12); // ENOMEM
            }
            p.vm_space = Some(match crate::mm::vma::mm_sem_for_cr3(p.cr3) {
                // Keep the lock already registered for these page tables.
                Some(sem) => VmSpace::from_existing_cr3(p.cr3, sem),
                None => VmSpace::new_kernel(),
            });
            i
        }
    };
    procs[i].vm_space.as_mut().ok_or(-3)
}

/// Take ownership of `pid`'s exit and record how it ended.  Exactly one caller
/// per process gets `true`: that one releases the address space, publishes the
/// Zombie state and notifies the parent, and its status is the one a wait
/// reports (POSIX.1-2017 `_exit()`: a process terminates once, with one
/// status).  `false`: another thread owns the exit, or the process is gone.
fn claim_exit(pid: Pid, exit_code: i64, term_signal: u8) -> bool {
    let mut procs = PROCESS_TABLE.lock();
    match procs.iter_mut().find(|p| p.pid == pid) {
        Some(p) if !p.state.is_terminating() => {
            p.state = ProcessState::Exiting;
            p.exit_code = exit_code as i32;
            p.term_signal = term_signal;
            true
        }
        _ => false,
    }
}

/// Make `pid` waitable, after its address space has been released.  From here
/// on the parent can reap the process at any moment, which removes its entry
/// and marks its threads Dead; the caller, still running on its own kernel
/// stack, is protected by the reaper's on-CPU checks (`park_exited_thread`).
///
/// Returns the parent to wake and to send SIGCHLD to (0 = none).  It is read
/// here, not at the start of the exit, because the parent may have exited
/// meanwhile and handed this process to pid 1 (POSIX.1-2017 `_exit()`).  If the
/// parent is terminating or gone, pid 1 is the parent; if pid 1 is too, nobody
/// will ever wait, and the entry is removed instead of being left as a Zombie:
/// the parent's own sweep of its children may already have run.  Parent 0 is
/// the kernel, which collects its children itself.
fn publish_zombie(pid: Pid) -> Pid {
    keep_cpu_time(pid, None);
    let mut procs = PROCESS_TABLE.lock();
    let Some(i) = procs.iter().position(|p| p.pid == pid) else { return 0 };
    let can_wait = |q: Pid| q != pid
        && procs.iter().any(|p| p.pid == q && !p.state.is_terminating());
    let parent = procs[i].parent_pid;
    let parent = if parent == 0 || can_wait(parent) {
        parent
    } else if can_wait(1) {
        1
    } else {
        #[cfg(feature = "test-mode")]
        exit_test_hook::life(pid, exit_test_hook::DISCARDED);
        let entry = procs.remove(i);
        drop(procs);
        drop(entry);
        proc_metrics::unregister(pid);
        crate::serial_println!("[PROC] PID {} ended with no process left to wait for it", pid);
        return 0;
    };
    let p = &mut procs[i];
    p.parent_pid = parent;
    p.state = ProcessState::Zombie;
    // In this hold, so that the metrics report never shows a process as live
    // that a wait can already return.
    proc_metrics::mark_exited(pid);
    #[cfg(feature = "test-mode")]
    exit_test_hook::life(pid, exit_test_hook::ZOMBIE);
    parent
}

pub fn exit_thread(exit_code: i64) -> ! {
    let tid = recover_current_tid();
    let pid;
    let mut parent_pid;

    // ── Stack canary check before cleanup ────────────────────────────
    {
        let threads = THREAD_TABLE.lock();
        if let Some(t) = threads.iter().find(|t| t.tid == tid) {
            if t.kernel_stack_base > 0 && !check_stack_canary(t.kernel_stack_base) {
                crate::serial_println!(
                    "[EXIT] STACK OVERFLOW: tid={} pid={} stack_base={:#x}",
                    tid, t.pid, t.kernel_stack_base
                );
                // Don't panic — we're already exiting. Just log the warning.
            }
        }
    }

    // Do NOT mark this thread Dead yet — see exit_group() for the reasoning.
    // We get our PID here but defer the Dead transition until after all cleanup.
    {
        let threads = THREAD_TABLE.lock();
        if let Some(t) = threads.iter().find(|t| t.tid == tid) {
            pid = t.pid;
        } else {
            // Record already reaped: nothing left to tear down, but this
            // thread is still exiting and must not return to its caller.
            drop(threads);
            park_exited_thread();
        }
    }

    // Check if all OTHER threads in the process are dead.
    // IMPORTANT: Never hold THREAD_TABLE and PROCESS_TABLE simultaneously —
    // other code paths (test runner, scheduler) may acquire them in the
    // opposite order, causing an ABBA deadlock on SMP.

    // Step 1: Get thread TID list + parent_pid from PROCESS_TABLE only.
    let (thread_tids, ppid) = {
        let procs = PROCESS_TABLE.lock();
        let (tids, pp) = procs.iter().find(|p| p.pid == pid)
            .map(|p| (p.threads.clone(), p.parent_pid))
            .unwrap_or_default();
        (tids, pp)
    };
    parent_pid = ppid;

    // Step 2: Check thread states from THREAD_TABLE only.
    // Count us as Dead even though we haven't set the flag yet — we ARE exiting.
    let all_dead = {
        let threads = THREAD_TABLE.lock();
        thread_tids.iter().all(|&t| {
            if t == tid { return true; } // caller is exiting — treat as dead
            threads.iter().find(|th| th.tid == t)
                .map(|th| th.state == ThreadState::Dead)
                .unwrap_or(true)
        })
    };

    // Step 3: The last thread ends the process, unless a group exit already
    // owns that (this thread was killed on its way here).  Checked again below.
    let mut ends_process = all_dead && claim_exit(pid, exit_code, 0);
    if !ends_process { keep_cpu_time(pid, Some(tid)); }

    // If this thread is a vfork child that ends without execve(2), give back
    // the ranges mapped for it in the address space it borrows.  Before
    // `free_process_memory`, which ends the borrowing: from then on the owner
    // may free the page tables.  And before `wake_vfork_parent()`: the parent
    // must not resume, and perhaps reuse the addresses, with the unmap pending.
    release_vfork_ranges(tid);

    // CLONE_CHILD_CLEARTID: write 0 to the child_tid address and futex-wake it.
    // This is how glibc's pthread_join knows the thread has exited — it does
    // futex_wait on the tid field in the TCB until this wake arrives.
    // It walks the process's page tables, which a group exit on another CPU frees
    // as soon as no CPU has them loaded: so, like the unmapping above, it is done
    // before this CPU leaves them.
    {
        let clear_addr = {
            let threads = THREAD_TABLE.lock();
            threads.iter().find(|t| t.tid == tid)
                .map(|t| t.clear_child_tid)
                .unwrap_or(0)
        };
        #[cfg(feature = "firefox-test-trace")]
        crate::serial_println!(
            "[CLEARTID] tid={} pid={} clear_addr={:#x}",
            tid, pid, clear_addr
        );
        if clear_addr != 0 {
            // Write 0 to the tid address (in the process's user address space).
            let cr3 = {
                let procs = PROCESS_TABLE.lock();
                procs.iter().find(|p| p.pid == pid).map(|p| p.cr3).unwrap_or(0)
            };
            #[cfg(feature = "firefox-test-trace")]
            crate::serial_println!("[CLEARTID] tid={} cr3={:#x}", tid, cr3);
            if cr3 != 0 {
                #[cfg(feature = "test-mode")]
                exit_test_hook::before_cleartid(pid, cr3);
                crate::syscall::write_u32_to_user_pub(cr3, clear_addr, 0);
            }
            // Futex-wake any thread waiting on this address.
            crate::syscall::futex_wake_for_exit(pid, clear_addr, 1);
        }
    }

    // Switch to the kernel page tables before the user ones can be freed by
    // another thread that waits for this CPU to leave them.  Nothing after this
    // point may use them.  A sleep below brings them back; `free_process_memory`
    // leaves them again before it frees them.
    leave_user_address_space();
    #[cfg(feature = "test-mode")]
    if !ends_process {
        exit_test_hook::hold(pid);
        leave_user_address_space(); // the hold may have slept
    }

    // Release the address space before the process becomes a Zombie, so that a
    // parent that has collected the status finds the memory free.  No locks held.
    if ends_process {
        release_descriptors(pid);
        free_process_memory(pid);
    }

    // Everything is released: let a wait see the process.  Must precede every
    // wake of the parent below.
    if ends_process {
        parent_pid = publish_zombie(pid);
    }

    // vfork completion: if this is a vfork child exiting without exec, wake parent.
    // Per POSIX vfork(2): the parent resumes only after the child terminates
    // or has called one of the exec(3) family.
    crate::syscall::wake_vfork_parent();

    // A sibling whose own exit(2) overlapped this one was not Dead yet at the
    // check above, and neither was this thread at the sibling's.  Decide again,
    // now in the THREAD_TABLE hold in which a thread that is not the last one
    // becomes Dead: of any number of threads exiting together, exactly one
    // finds all the others Dead, and it ends the process.
    if !ends_process {
        let last = {
            let mut threads = THREAD_TABLE.lock();
            let last = threads.iter()
                .all(|t| t.pid != pid || t.tid == tid || t.state == ThreadState::Dead);
            if !last {
                if let Some(t) = threads.iter_mut().find(|t| t.tid == tid) {
                    t.state = ThreadState::Dead;
                }
            }
            last
        };
        if last && claim_exit(pid, exit_code, 0) {
            #[cfg(feature = "test-mode")]
            exit_test_hook::life(pid, exit_test_hook::LATE_CLAIM);
            // In this order, unlike above: a waiting vfork(2) parent has been
            // woken by now.  Closing descriptors can sleep, and a thread that
            // wakes up loads its process's page tables, so withdraw them
            // first: from here on this thread needs no user page tables.
            free_process_memory(pid);
            release_descriptors(pid);
            parent_pid = publish_zombie(pid);
            ends_process = true;
        }
    }

    // Wake parent threads waiting in waitpid, and mark current thread Dead.
    // Both ops are THREAD_TABLE-only with no PROCESS_TABLE access between them,
    // so one lock acquisition covers both.
    //
    // Producer-side snapshot for `ke::gp_trap_diag` is collected inside the
    // same lock so it captures the exit-time state atomically — see
    // `kernel/src/ke/gp_trap_diag.rs`.  Feature-gated; default builds are
    // byte-identical.  Cite: Intel SDM Vol. 3A §6.15 (#GP / kernel-mode trap
    // framing); POSIX clone(2) `CLONE_CHILD_CLEARTID`.
    #[cfg(feature = "kernel-gp-trap-diag")]
    let exit_snap: Option<(u64, u64, u64, u64)>;
    #[cfg(not(feature = "kernel-gp-trap-diag"))]
    let exit_snap: Option<()> = None;
    {
        let mut threads = THREAD_TABLE.lock();
        for t in threads.iter_mut() {
            if t.pid == parent_pid && t.state == ThreadState::Blocked && t.wake_tick == u64::MAX - 1 {
                // wake_tick == u64::MAX - 1  is our sentinel for "blocked in waitpid"
                t.state = ThreadState::Ready;
            }
        }
        if let Some(t) = threads.iter_mut().find(|t| t.tid == tid) {
            t.state = ThreadState::Dead;
            t.exit_code = exit_code;
            // Signal that the CPU is about to leave this thread's kernel stack.
            // switch_context_asm will set ctx_rsp_valid=true after saving RSP,
            // which is the AP's cue that the stack is safe to free.  Without
            // this, the AP can race to free the stack while BSP is still on it.
            t.ctx_rsp_valid.store(false, core::sync::atomic::Ordering::Release);

            #[cfg(feature = "kernel-gp-trap-diag")]
            {
                exit_snap = Some((
                    t.context.rsp,
                    t.kernel_stack_base,
                    t.kernel_stack_size,
                    t.clear_child_tid,
                ));
            }
        } else {
            #[cfg(feature = "kernel-gp-trap-diag")]
            { exit_snap = None; }
        }
    }
    // Commit the producer-side snapshot now that the lock is released.  The
    // `cr3` we captured earlier in the CLEARTID block was the snapshot at
    // CLEARTID time and is the value `write_u32_to_user_pub` dereferenced
    // against — re-derive it here from PROCESS_TABLE to be sure.
    #[cfg(feature = "kernel-gp-trap-diag")]
    if let Some((ctx_rsp, kstack_base, kstack_size, clear_addr)) = exit_snap {
        let cr3 = {
            let procs = PROCESS_TABLE.lock();
            procs.iter().find(|p| p.pid == pid).map(|p| p.cr3).unwrap_or(0)
        };
        crate::ke::gp_trap_diag::record_exit(
            pid, tid, cr3, clear_addr, ctx_rsp, kstack_base, kstack_size,
        );
    }

    // Deliver SIGCHLD to parent (no locks held).
    if ends_process && parent_pid != 0 {
        #[cfg(feature = "test-mode")]
        exit_test_hook::life(pid, exit_test_hook::SIGCHLD);
        let _ = crate::signal::kill(parent_pid, crate::signal::SIGCHLD);
    }

    park_exited_thread();
}

/// Terminal wait of a thread that has finished its exit: it is `Dead` (or its
/// record is already gone) and must never run another user-mode instruction.
///
/// `schedule()` is not a one-way door on its own: it returns at once while
/// the scheduler is globally disabled (`sched::disable()` is one flag for all
/// CPUs, so another CPU can flip it while this thread is mid-exit) and from
/// its halt paths when that happens during the wait.  Returning from an exit
/// path resumes the system-call or exception return, i.e. the dead thread
/// re-enters ring 3 on the kernel page tables.  This routine therefore loops:
/// retry `schedule()`, and while it keeps coming back, halt with interrupts
/// enabled so the CPU still takes timer and inter-processor interrupts.
///
/// Contract: the caller holds no lock.  The thread stays current on this CPU,
/// on its own kernel stack and on the kernel address space.  Why that stack
/// is never freed underneath it depends on how the thread got here:
///
/// * Every parked thread: `sched::reap_dead_threads_sched` reaps a Dead
///   thread only when it is neither current (`is_tid_current_on_any_cpu`)
///   nor on its stack (`is_tid_on_stack_any_cpu`) on any CPU, and when
///   `schedule()` finally switches it away it clears `ctx_rsp_valid` for the
///   non-Running outgoing thread before `switch_context_asm`, which sets it
///   again only after saving this stack's RSP.  This is the guarantee.
/// * A thread that exits itself (`exit_thread`, `exit_group`): those paths
///   also store `ctx_rsp_valid = false` before parking, a second gate.
/// * A thread a sibling killed while it was Running, parked here by
///   `park_if_killed`: its `ctx_rsp_valid` is still `true` from when it was
///   switched in, so only the first point protects it.
pub fn park_exited_thread() -> ! {
    // Idempotent: the exit paths normally did this already.
    leave_user_address_space();
    loop {
        crate::sched::schedule();
        // Still here: the scheduler is disabled or had nothing to switch to.
        crate::arch::x86_64::irq::reset_watchdog_counter();
        crate::arch::x86_64::irq::sched_wait_quantum();
        crate::hal::enable_interrupts();
    }
}

/// Load `cr3` on this CPU if it is not loaded already.
///
/// Order: set the NEW bit in the per-CR3 CPU masks, write CR3, clear the OLD
/// bit.  At every intermediate state at least one mask names this CPU, so a
/// concurrent shootdown cannot miss it; the IPI handler's running-CR3 check
/// filters out invalidations meant for the other one.
fn load_cr3(cr3: u64) {
    let cur = crate::mm::vmm::get_cr3();
    if cr3 != 0 && cur != cr3 {
        crate::mm::tlb::note_cr3_load(cr3);
        unsafe { crate::mm::vmm::switch_cr3(cr3); }
        crate::mm::tlb::note_cr3_unload(cur);
    }
}

/// Switch this CPU to the kernel page tables if it is on any others.
pub fn leave_user_address_space() {
    load_cr3(crate::mm::vmm::get_kernel_cr3());
}

/// Load the page tables of process `pid` for the current thread, one of its
/// threads that this CPU has just switched to (the kernel's if it has none).
///
/// A CPU has the page tables of a dying process loaded only while one of its
/// threads is current there, and it leaves them
/// * in `free_process_memory` at the latest, for the thread that ends the
///   process; its callers leave earlier, so that no other CPU waits for this one;
/// * in `schedule()`, for a killed thread: when another thread is picked, or,
///   if there is none, before the CPU waits for one;
/// * in `park_if_killed`, for a killed thread about to return to user mode.
/// A killed thread that has left never runs on in the system call it was in, where
/// it could use a user address: on the kernel's page tables the low half of the
/// address space maps physical memory.  A thread in `exit_thread` leaves only
/// when it has done its last walk of the process's page tables.
///
/// The wait sees only CPUs that have the page tables loaded.  Two users of them
/// are not covered: the debugger (`kdb`) walks a process's page tables from a CPU
/// that is not on them, so it can read freed ones; and execve(2) frees the old
/// address space without waiting for other threads of the process.
///
/// This function keeps a CPU from arriving late: the address is read and this
/// CPU recorded in one PROCESS_TABLE hold, and `free_process_memory` withdraws
/// the address in a hold in which it finds no CPU recorded.  So a CPU either is
/// waited for or does not see the address.  In the second case the thread has
/// been killed since it was picked, and does not come back from here.  Call
/// with no lock held.
pub fn enter_process_address_space(pid: Pid) {
    let ending = {
        let procs = PROCESS_TABLE.lock();
        let p = procs.iter().find(|p| p.pid == pid);
        load_cr3(match p.map_or(0, |p| p.cr3) {
            0 => crate::mm::vmm::get_kernel_cr3(),
            cr3 => cr3,
        });
        pid != 0 && p.map_or(true, |p| p.state.is_terminating())
    };
    if ending && current_is_dead(current_tid()) {
        park_exited_thread();
    }
}

/// If the current thread has been killed and this CPU is on a user address
/// space, leave it and wait to be switched away for good: the exit that killed
/// the thread frees that address space once no CPU has it loaded.  Called where
/// `schedule()` is about to wait with a Dead thread still current, or to return
/// without a switch because the scheduler is disabled.  No lock held.
pub fn park_if_killed_on_user_space() {
    let kernel_cr3 = crate::mm::vmm::get_kernel_cr3();
    if kernel_cr3 == 0 || crate::mm::vmm::get_cr3() == kernel_cr3 {
        return;
    }
    let tid = current_tid();
    // A record that is already gone counts as Dead.
    if !THREAD_TABLE.lock().iter().any(|t| t.tid == tid && t.state != ThreadState::Dead) {
        park_exited_thread();
    }
}

/// Test-only fault injection for the exit paths: lets a test make one exiting
/// thread observe a globally disabled scheduler at the decisive point (after
/// its teardown, right before it is switched away for good), and counts how
/// often the watched process re-enters the exit paths afterwards.  The
/// scheduler is re-enabled from the timer interrupt a few ticks later
/// (`sched::test_disable_for_ticks`), so the injection is self-healing even on
/// one CPU and cannot wedge the suite.
#[cfg(feature = "test-mode")]
pub mod exit_test_hook {
    use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

    // ── Life-cycle counts (userspace/exit_release_test.c) ──────────────────
    //
    // Per process: how often its end went through each step.  A process that
    // owned its address space must show exactly one RELEASED, or one PASSED_ON
    // if another process still ran on it, which then shows one INHERITED and
    // counts as an owner; one that ran on a borrowed one (or on the kernel's)
    // exactly one NOTHING_OWNED.  Each must show one ZOMBIE and one SIGCHLD, and
    // never REAPED_EARLY.

    /// Set while the counts are kept and the side channel below is open.
    pub static COUNTING: AtomicBool = AtomicBool::new(false);
    /// The address space was taken out of the process and is being freed.
    pub const RELEASED: u64 = 1;
    /// A release was attempted and the process owned no address space.
    pub const NOTHING_OWNED: u64 = 1 << 6;
    pub const ZOMBIE: u64 = 1 << 12;
    pub const SIGCHLD: u64 = 1 << 18;
    /// Reaped while it still owned its address space.
    pub const REAPED_EARLY: u64 = 1 << 24;
    /// Started on its parent's address space (vfork, CLONE_VM).
    pub const BORROWED: u64 = 1 << 30;
    /// Nobody could wait for it: its entry was removed instead of published.
    pub const DISCARDED: u64 = 1 << 31;
    /// The address space went to another process, which still ran on it.
    pub const PASSED_ON: u64 = 1 << 32;
    /// Became the owner of the address space it had borrowed.
    pub const INHERITED: u64 = 1 << 35;
    /// Ended by a thread that found itself the last one only at the second look
    /// in `exit_thread`; and its descriptors were then released at a point where
    /// a sleep is harmless (`after_release`).  Always both or neither.
    pub const LATE_CLAIM: u64 = 1 << 38;
    pub const LATE_RELEASE: u64 = 1 << 44;
    /// Indexed by pid modulo the length (pids only grow; the test uses ~150).
    pub static LIFE: [AtomicU64; 1024] = [const { AtomicU64::new(0) }; 1024];
    /// Address spaces about to be freed while a live process had their CR3.
    /// Must stay 0; counted from a plain scan, not from `live_borrower`.
    pub static FREED_IN_USE: AtomicU32 = AtomicU32::new(0);
    /// Waits for other CPUs to leave a dying address space that reached their
    /// bound (one `[PROC] WARN free_process_memory` line each).
    pub static DRAIN_TIMEOUTS: AtomicU32 = AtomicU32::new(0);
    /// Address spaces about to be freed, by an exit or an execve(2), while
    /// another CPU was recorded as having their page tables loaded, while the
    /// CPU that frees them had, or while a thread held in `before_cleartid` was
    /// using them.
    pub static FREED_LOADED: AtomicU32 = AtomicU32::new(0);
    /// Those of them that the CPU that frees them had loaded.  Unlike the rest
    /// this does not depend on timing: it must be 0 at the end of the suite.
    pub static FREED_LOADED_HERE: AtomicU32 = AtomicU32::new(0);
    /// (`DRAIN_TIMEOUTS`, `FREED_LOADED`), for a test to compare over its run.
    pub fn drain_counts() -> (u32, u32) {
        (DRAIN_TIMEOUTS.load(Ordering::SeqCst), FREED_LOADED.load(Ordering::SeqCst))
    }
    static HOLD: AtomicBool = AtomicBool::new(false);
    const HOLD_TICKS: u64 = 3;

    /// Points at which `group_exit_at` can end the calling process.
    pub const AT_EXEC: u64 = 1;
    pub const AT_CLONE_ENTRY: u64 = 2;
    pub const AT_CLONE_READY: u64 = 3;
    pub const AT_INT2E_END: u64 = 4;
    pub const AT_CLONE_VM_READY: u64 = 5;
    pub const AT_CLOSE: u64 = 6;
    pub const AT_VFORK_ROUND: u64 = 7;
    /// Points of `die_with_scheduler_off` and `before_cleartid`.
    pub const AT_VFORK_SCHEDULE: u64 = 8;
    pub const AT_CLEARTID: u64 = 9;
    /// An object exists and is about to be opened as a descriptor.
    pub const AT_FD_INSTALL: u64 = 10;
    /// recvmsg(2) has opened descriptors and may have others to put back.
    pub const AT_SCM_REQUEUE: u64 = 11;
    /// (point << 8 | exit status) of the one group exit to run, 0 = none.
    static GROUP_EXIT_AT: AtomicU64 = AtomicU64::new(0);
    /// Threads left able to run in a process that had begun to terminate.
    pub static LATE_THREADS: AtomicU64 = AtomicU64::new(0);
    /// Group exits of a vfork child whose parent was waiting, and how many of
    /// them found the completion token gone before they were done, i.e. the
    /// parent already woken.
    pub static VFORK_TORN_DOWN: AtomicU64 = AtomicU64::new(0);
    pub static VFORK_WOKEN_EARLY: AtomicU64 = AtomicU64::new(0);

    /// The group exit of the vfork child `pid` has unmapped its ranges, released
    /// its memory and published it.  Nothing may have woken the parent so far;
    /// checked at this last point, so a wake at any earlier one is seen.
    pub(super) fn vfork_child_torn_down(pid: super::Pid) {
        let waiting = super::THREAD_TABLE.lock().iter()
            .any(|t| t.pid == pid && t.vfork_parent_tid.is_some());
        VFORK_TORN_DOWN.fetch_add(1, Ordering::SeqCst);
        if !waiting {
            VFORK_WOKEN_EARLY.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Thread whose next kernel-stack allocation fails, once (`u64::MAX` = none).
    static STACK_FAIL_TID: AtomicU64 = AtomicU64::new(u64::MAX);
    /// The pipe to look at when it does, and the write ends it had then.
    static STACK_FAIL_PIPE: AtomicU64 = AtomicU64::new(0);
    static STACK_FAIL_WRITERS: AtomicU64 = AtomicU64::new(0);

    /// Run `f` with the calling thread's next kernel-stack allocation failing.
    /// Also returns the number of write ends `pipe` had at that moment.
    pub fn with_stack_failure<T>(pipe: u64, f: impl FnOnce() -> T) -> (T, u64) {
        STACK_FAIL_PIPE.store(pipe, Ordering::SeqCst);
        STACK_FAIL_WRITERS.store(0, Ordering::SeqCst);
        STACK_FAIL_TID.store(super::current_tid(), Ordering::SeqCst);
        let r = f();
        STACK_FAIL_TID.store(u64::MAX, Ordering::SeqCst);
        (r, STACK_FAIL_WRITERS.load(Ordering::SeqCst))
    }
    pub(super) fn stack_alloc_fails() -> bool {
        let hit = STACK_FAIL_TID.compare_exchange(super::current_tid(), u64::MAX,
            Ordering::SeqCst, Ordering::SeqCst).is_ok();
        if hit {
            let pipe = STACK_FAIL_PIPE.load(Ordering::SeqCst);
            STACK_FAIL_WRITERS.store(
                crate::ipc::pipe::debug_writer_count(pipe) as u64, Ordering::SeqCst);
        }
        hit
    }

    pub fn arm_group_exit(point: u64, status: u8) {
        GROUP_EXIT_AT.store(point << 8 | status as u64, Ordering::SeqCst);
    }

    /// Called with no lock held: if armed for `point`, run a complete group
    /// exit of the calling process here, as a sibling on another CPU could
    /// while the caller is at this point of its system call.
    pub fn group_exit_at(point: u64) {
        if let Some(status) = take_armed(point) {
            super::leave_user_address_space();
            super::exit_group_pid(super::current_pid_lockless(), status as i64);
        }
    }

    /// The status armed for `point`, once.
    fn take_armed(point: u64) -> Option<u8> {
        let armed = GROUP_EXIT_AT.load(Ordering::SeqCst);
        (armed >> 8 == point
            && GROUP_EXIT_AT.compare_exchange(armed, 0, Ordering::SeqCst, Ordering::SeqCst).is_ok())
            .then_some(armed as u8)
    }

    /// Killed threads that ran on in the kernel where they must not: back from
    /// `schedule()` on a user address space, or into the vfork diagnostics,
    /// which read user memory.
    pub static RAN_ON: AtomicU32 = AtomicU32::new(0);
    pub fn killed_thread_must_not_get_here(what: &str) {
        if super::current_is_dead(super::current_tid()) {
            RAN_ON.fetch_add(1, Ordering::SeqCst);
            crate::serial_println!("[EXIT_RELEASE] killed tid {} ran on: {}", super::current_tid(), what);
        }
    }

    /// If armed for `point`, the caller finds itself killed, still on its
    /// address space, with the scheduler disabled for a few ticks.
    pub(super) fn die_with_scheduler_off(point: u64) -> bool {
        let fires = take_armed(point).is_some();
        if fires {
            super::test_mark_dead_by_other(super::current_tid());
            crate::sched::test_disable_for_ticks(3);
        }
        fires
    }

    /// (pid << 8 | signal) to post at that process's next resolved user page
    /// fault, once; 0 = none.
    static SIGNAL_AT_FAULT: AtomicU64 = AtomicU64::new(0);
    /// A user page fault has been resolved and nothing is locked: post the
    /// signal armed for this process, as a sender on another CPU could here.
    pub fn signal_at_fault() {
        let armed = SIGNAL_AT_FAULT.load(Ordering::SeqCst);
        if armed != 0 && armed >> 8 == super::current_pid_lockless()
            && SIGNAL_AT_FAULT.compare_exchange(armed, 0, Ordering::SeqCst, Ordering::SeqCst).is_ok()
        {
            crate::hal::enable_interrupts();
            let _ = crate::signal::kill(armed >> 8, armed as u8);
            // As found, so that the check that follows opens its own window.
            crate::hal::disable_interrupts();
        }
    }

    /// Pid whose first entry to user mode is awaited; 0 once it happened.
    pub static AWAITED_ENTRY: AtomicU64 = AtomicU64::new(0);
    /// `pid`'s new thread is about to execute its first user instruction.
    pub fn entering_user_mode(pid: super::Pid) {
        let _ = AWAITED_ENTRY.compare_exchange(pid, 0, Ordering::SeqCst, Ordering::SeqCst);
    }

    /// `signal::end_process_on_fatal_signal`: times it was about to take
    /// PROCESS_TABLE, those of them with interrupts disabled, and exits it began
    /// with an earlier system call's frame still recorded for this CPU.
    static FATAL_LOOKUPS: AtomicU32 = AtomicU32::new(0);
    static FATAL_LOOKUPS_MASKED: AtomicU32 = AtomicU32::new(0);
    static FATAL_EXITS_STALE_FRAME: AtomicU32 = AtomicU32::new(0);
    pub fn fatal_lookup() {
        FATAL_LOOKUPS.fetch_add(1, Ordering::SeqCst);
        if !crate::hal::interrupts_enabled() {
            FATAL_LOOKUPS_MASKED.fetch_add(1, Ordering::SeqCst);
        }
    }
    pub fn fatal_exit() {
        let cpu = crate::arch::x86_64::apic::cpu_index();
        // SAFETY: this CPU's own slot; kernel code is not moved between CPUs here.
        if unsafe { crate::syscall::PER_CPU_SYSCALL[cpu].frame_rsp } != 0 {
            FATAL_EXITS_STALE_FRAME.fetch_add(1, Ordering::SeqCst);
        }
    }
    /// The three counts above, for a test to compare over its run.
    pub fn fatal_counts() -> [u32; 3] {
        [&FATAL_LOOKUPS, &FATAL_LOOKUPS_MASKED, &FATAL_EXITS_STALE_FRAME]
            .map(|c| c.load(Ordering::SeqCst))
    }

    /// Set while a thread waits in `before_cleartid`.
    pub static IN_CLEARTID: AtomicBool = AtomicBool::new(false);
    /// Called between the lookup of `pid`'s page tables `cr3` and the store to
    /// its memory through them.  If armed, stays there until another CPU has
    /// killed the thread (5 s at most) and had 5 ticks to go on; if the page
    /// tables were withdrawn by then, counts them in `FREED_LOADED`.
    pub(super) fn before_cleartid(pid: super::Pid, cr3: u64) {
        if take_armed(AT_CLEARTID).is_none() {
            return;
        }
        let spin_until = |ticks: u64, done: &dyn Fn() -> bool| {
            let start = crate::arch::x86_64::irq::get_ticks();
            while crate::arch::x86_64::irq::get_ticks().wrapping_sub(start) < ticks && !done() {
                for _ in 0..1000 { core::hint::spin_loop(); }
            }
        };
        let tid = super::current_tid();
        IN_CLEARTID.store(true, Ordering::SeqCst);
        spin_until(500, &|| super::current_is_dead(tid));
        spin_until(5, &|| false);
        if !super::PROCESS_TABLE.lock().iter().any(|p| p.pid == pid && p.cr3 == cr3) {
            FREED_LOADED.fetch_add(1, Ordering::SeqCst);
        }
        IN_CLEARTID.store(false, Ordering::SeqCst);
    }

    /// clone(CLONE_THREAD) finished creating `tid`: count it if the process's
    /// exit has already marked its threads Dead, the calling one included, and
    /// left this one able to run.  Not decided from the process state: between
    /// the claim of an exit and that marking, a live `tid` is no error.
    /// Then holds the caller if op 7 of the side channel asked for it (`at_syscall_end`).
    pub fn after_clone(tid: super::Tid) {
        let caller = super::current_tid();
        {
            let threads = super::THREAD_TABLE.lock();
            let state = |tid| threads.iter().find(|t| t.tid == tid).map(|t| t.state);
            let dead = Some(super::ThreadState::Dead);
            if state(caller) == dead && !matches!(state(tid), None | Some(super::ThreadState::Dead)) {
                LATE_THREADS.fetch_add(1, Ordering::SeqCst);
            }
        }
        if HOLD_CREATOR.compare_exchange(caller, 0, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
            hold_until_ended(tid);
        }
    }

    /// Thread whose next clone(CLONE_THREAD) is to be held in `after_clone`, once;
    /// 0 = none.
    static HOLD_CREATOR: AtomicU64 = AtomicU64::new(0);
    /// Creators held until their new thread had ended, and those let go because
    /// it had not within 5 s.
    static CREATORS_HELD: AtomicU32 = AtomicU32::new(0);
    static CREATOR_HOLDS_EXPIRED: AtomicU32 = AtomicU32::new(0);
    /// The two counts above, for a test to compare over its run.
    pub fn creator_holds() -> [u32; 2] {
        [&CREATORS_HELD, &CREATOR_HOLDS_EXPIRED].map(|c| c.load(Ordering::SeqCst))
    }

    /// Sleep, so that the new thread `tid` runs even on one CPU, until it is Dead:
    /// whatever its creator does after this comes too late for all of its life.
    /// No lock held, and none taken for longer than one look.
    fn hold_until_ended(tid: super::Tid) {
        let ended = || !super::THREAD_TABLE.lock().iter()
            .any(|t| t.tid == tid && t.state != super::ThreadState::Dead);
        let ticks = crate::arch::x86_64::irq::get_ticks;
        let start = ticks();
        while !ended() {
            if ticks().wrapping_sub(start) >= 500 {
                CREATOR_HOLDS_EXPIRED.fetch_add(1, Ordering::SeqCst);
                crate::serial_println!("[CLONE_TID] new thread {} has not ended after 5 s", tid);
                return;
            }
            super::sleep_ticks(1);
        }
        CREATORS_HELD.fetch_add(1, Ordering::SeqCst);
    }

    pub fn count_lives(on: bool) {
        HOLD.store(false, Ordering::SeqCst);
        HOLD_CREATOR.store(0, Ordering::SeqCst);
        if on {
            for c in &LIFE { c.store(0, Ordering::SeqCst); }
            LATE_THREADS.store(0, Ordering::SeqCst);
            VFORK_TORN_DOWN.store(0, Ordering::SeqCst);
            VFORK_WOKEN_EARLY.store(0, Ordering::SeqCst);
        }
        COUNTING.store(on, Ordering::SeqCst);
    }
    pub fn life(pid: super::Pid, step: u64) {
        if COUNTING.load(Ordering::SeqCst) {
            LIFE[pid as usize % LIFE.len()].fetch_add(step, Ordering::SeqCst);
        }
    }

    /// `pid`'s entry is about to be removed by its reaper.
    pub fn reaped(pid: super::Pid, has_space: bool) {
        if has_space {
            life(pid, REAPED_EARLY);
        }
    }

    /// The teardown of the address space `cr3` (not the kernel's) begins.
    pub(super) fn note_if_loaded_elsewhere(cr3: u64) {
        if crate::mm::tlb::cr3_active_on_other_cpu(cr3) {
            FREED_LOADED.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// The page tables `cr3` (not the kernel's) are freed now: nothing between
    /// this call and the free can sleep.
    pub(super) fn note_if_loaded_here(cr3: u64) {
        if crate::mm::vmm::get_cr3() == cr3 {
            crate::serial_println!(
                "[EXIT_RELEASE] page tables {:#x} freed while loaded on the CPU that frees them", cr3);
            FREED_LOADED.fetch_add(1, Ordering::SeqCst);
            FREED_LOADED_HERE.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// `pid`'s page tables `cr3` are about to be freed; no lock held.
    pub(super) fn freeing(pid: super::Pid, cr3: u64) {
        if cr3 != crate::mm::vmm::get_kernel_cr3() {
            note_if_loaded_elsewhere(cr3);
        }
        let user = super::PROCESS_TABLE.lock().iter()
            .find(|p| p.pid != pid && p.cr3 == cr3 && p.state != super::ProcessState::Zombie)
            .map(|p| p.pid);
        if let Some(user) = user.filter(|_| cr3 != crate::mm::vmm::get_kernel_cr3()) {
            FREED_IN_USE.fetch_add(1, Ordering::SeqCst);
            crate::serial_println!(
                "[EXIT_RELEASE] page tables {:#x} of PID {} freed while PID {} runs on them",
                cr3, pid, user);
        }
    }

    /// Called with no lock held just before `pid`'s address space is released,
    /// and when a thread that is not its process's last has begun to exit:
    /// while a hold is on, sleep a few ticks so that the parent polls, or the
    /// other thread exits, inside this window even on one CPU.  The thread can
    /// be back on the process's page tables afterwards, as after any sleep.
    pub(super) fn hold(pid: super::Pid) {
        if HOLD.load(Ordering::SeqCst)
            && super::current_pid_lockless() == pid
            && !super::current_is_dead(super::current_tid())
        {
            super::sleep_ticks(HOLD_TICKS);
        }
    }

    /// Process whose exit is to sleep in `after_release` (0 = none), and two
    /// others that it then ends.
    static SLEEP_PID: AtomicU64 = AtomicU64::new(0);
    static VICTIMS: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
    /// Exits that were back on user page tables after that sleep, and victims
    /// whose end took the page tables of the thread that ended them away.
    pub static BACK_ON_USER_SPACE: AtomicU32 = AtomicU32::new(0);
    pub static LOST_OWN_SPACE: AtomicU32 = AtomicU32::new(0);

    /// `pid` 0 disarms; an exit that already sleeps may then find no victims.
    pub fn arm_sleep_after_release(pid: super::Pid, victims: [super::Pid; 2]) {
        SLEEP_PID.store(0, Ordering::SeqCst);
        for (v, pid) in VICTIMS.iter().zip(victims) { v.store(pid, Ordering::SeqCst); }
        SLEEP_PID.store(pid, Ordering::SeqCst);
    }

    /// `pid`'s exit has dropped its descriptors; no lock held.  If armed, sleep
    /// as the last close of a file can (disk I/O), and deliberately stay on the
    /// page tables the thread wakes up with.
    ///
    /// At a `LATE_CLAIM`, check instead what could happen in such a sleep.  The
    /// shell's `kill` must not end the thread, which still has to publish the
    /// Zombie (if it does, the thread stays in here for good and the process
    /// never becomes waitable), and the wake-up must not load user page tables.
    pub(super) fn after_release(pid: super::Pid) {
        if COUNTING.load(Ordering::SeqCst)
            && LIFE[pid as usize % LIFE.len()].load(Ordering::SeqCst) & LATE_CLAIM != 0
        {
            super::kill_thread(super::current_tid());
            super::enter_process_address_space(pid);
            if crate::mm::vmm::get_cr3() == crate::mm::vmm::get_kernel_cr3() {
                life(pid, LATE_RELEASE);
            }
            return;
        }
        if super::current_pid_lockless() != pid
            || SLEEP_PID.compare_exchange(pid, 0, Ordering::SeqCst, Ordering::SeqCst).is_err()
        {
            return;
        }
        super::sleep_ticks(1);
        // schedule() did this if it switched to another thread meanwhile; do
        // the same if there was none.
        super::enter_process_address_space(pid);
        let own = crate::mm::vmm::get_cr3();
        if own != crate::mm::vmm::get_kernel_cr3() {
            BACK_ON_USER_SPACE.fetch_add(1, Ordering::SeqCst);
        }
        for victim in &VICTIMS {
            let victim = victim.swap(0, Ordering::SeqCst);
            if victim == 0 { continue; } // disarmed meanwhile; 0 is the idle process
            super::exit_group_pid(victim, 0);
            if crate::mm::vmm::get_cr3() != own {
                LOST_OWN_SPACE.fetch_add(1, Ordering::SeqCst);
                super::enter_process_address_space(pid);
            }
        }
    }

    /// Every thread of `pid`, except the calling one, is waiting for something.
    pub fn asleep(pid: super::Pid) -> bool {
        use super::ThreadState::{Blocked, Sleeping};
        let me = super::current_tid();
        super::THREAD_TABLE.lock().iter().filter(|t| t.pid == pid && t.tid != me)
            .all(|t| matches!(t.state, Blocked | Sleeping))
    }

    /// Called at the end of every Linux system call, with no lock held.
    ///
    /// Serves the test program's side channel, getpid(CTL_MAGIC, op, arg):
    /// op 1 turns the hold above on or off; op 2 makes the caller find itself
    /// killed by a group exit that ran to completion while it was in the
    /// kernel, which otherwise takes a sibling on another CPU; op 3 makes the
    /// same happen at a point inside a later system call (`arm_group_exit`,
    /// arg = point << 8 | status); op 4 waits (5 s at most) until every other
    /// thread of process `arg` is asleep, i.e. off the CPU until something wakes it;
    /// op 5 records a stop or continue of a process (`post_child_event`,
    /// arg = pid << 8 | stop signal, or 0 there for a continue); op 7 holds the
    /// caller's next clone(CLONE_THREAD) until the new thread has ended
    /// (`after_clone`).
    ///
    /// Then holds a killed thread, off its address space, until every other
    /// thread of its process is Dead (0.5 s at most), as if the CPU had been
    /// taken away from it here: whatever the dispatcher does with it next
    /// happens after the group exit has completed.
    pub fn at_syscall_end(num: u64, a1: u64, op: u64, arg: u64) {
        const CTL_MAGIC: u64 = 0x4558_4954_524c_53;
        if !COUNTING.load(Ordering::SeqCst) {
            return;
        }
        let pid = super::current_pid_lockless();
        if num == 39 && a1 == CTL_MAGIC {
            match op {
                6 => SIGNAL_AT_FAULT.store(pid << 8 | arg & 0xff, Ordering::SeqCst),
                7 => HOLD_CREATOR.store(super::current_tid(), Ordering::SeqCst),
                1 => HOLD.store(arg != 0, Ordering::SeqCst),
                2 => {
                    super::leave_user_address_space();
                    super::exit_group_pid(pid, arg as i64);
                }
                3 => arm_group_exit(arg >> 8, arg as u8),
                4 => for _ in 0..500 {
                    if asleep(arg) { break; }
                    super::sleep_ticks(1);
                },
                5 => super::post_child_event(arg >> 8, match arg as u8 {
                    0 => super::ChildEvent::Continued,
                    sig => super::ChildEvent::Stopped(sig),
                }),
                _ => {}
            }
        }
        let tid = super::current_tid();
        if super::current_is_dead(tid) {
            super::leave_user_address_space();
            let ticks = crate::arch::x86_64::irq::get_ticks;
            let start = ticks();
            while ticks().wrapping_sub(start) < 50
                && super::THREAD_TABLE.lock().iter().any(|t| t.pid == pid
                    && t.tid != tid && t.state != super::ThreadState::Dead)
            {
                for _ in 0..1000 { core::hint::spin_loop(); }
            }
        }
    }

    /// `WATCH_PID` value that counts every process.
    pub const WATCH_ANY: u64 = u64::MAX;
    /// Pid whose exit is watched/counted (0 = none).
    pub static WATCH_PID: AtomicU64 = AtomicU64::new(0);
    /// Pid whose next calling-thread `exit_group` disables the scheduler.
    pub static ARM_PID: AtomicU64 = AtomicU64::new(0);
    /// Number of times the injection fired.
    pub static FIRED: AtomicU64 = AtomicU64::new(0);
    /// Calling-thread `exit_group` entries by the watched pid.
    pub static EXIT_ENTRIES: AtomicU64 = AtomicU64::new(0);
    /// Fatal-fault / fatal-signal kills of the watched pid.
    pub static FAULT_KILLS: AtomicU64 = AtomicU64::new(0);

    pub fn arm(pid: super::Pid) {
        for c in [&FIRED, &EXIT_ENTRIES, &FAULT_KILLS] { c.store(0, Ordering::SeqCst); }
        WATCH_PID.store(pid as u64, Ordering::SeqCst);
        ARM_PID.store(pid as u64, Ordering::SeqCst);
    }
    /// Also cancels a pending timer re-enable, so a test that gives up
    /// early cannot have the scheduler re-enabled under a later test.
    pub fn disarm() {
        ARM_PID.store(0, Ordering::SeqCst);
        WATCH_PID.store(0, Ordering::SeqCst);
        crate::sched::test_cancel_reenable();
    }
    pub(super) fn note(pid: super::Pid, ctr: &AtomicU64) {
        let watched = WATCH_PID.load(Ordering::SeqCst);
        if pid != 0 && (watched == pid as u64 || watched == WATCH_ANY) {
            ctr.fetch_add(1, Ordering::SeqCst);
        }
    }
    pub(super) fn before_final_yield(pid: super::Pid) {
        if pid != 0
            && ARM_PID.compare_exchange(pid as u64, 0, Ordering::SeqCst, Ordering::SeqCst).is_ok()
        {
            FIRED.fetch_add(1, Ordering::SeqCst);
            crate::sched::test_disable_for_ticks(3);
        }
    }
}

/// Bumped whenever another thread marks a thread `Dead` (group exit, reap of
/// a zombie's threads); lets the return-to-user check skip its table lookup
/// unless some kill happened since this CPU last looked.
static GROUP_KILL_EPOCH: AtomicU64 = AtomicU64::new(0);
static GROUP_KILL_SEEN: [AtomicU64; crate::arch::x86_64::apic::MAX_CPUS] =
    [const { AtomicU64::new(0) }; crate::arch::x86_64::apic::MAX_CPUS];

/// Mark `t` Dead on behalf of another thread (group exit, reap) and bump the
/// epoch so its next return-to-user check looks it up (`park_if_killed`).
/// The bump is unconditional: a `Blocked`/`Sleeping` thread can still be
/// current on a CPU (halted inside `schedule()` with nothing else to run) and
/// unwind to the system-call return if `schedule()` comes back.  A spurious
/// bump costs one table lookup per CPU.  THREAD_TABLE held.
fn mark_dead_by_other(t: &mut Thread) {
    GROUP_KILL_EPOCH.fetch_add(1, Ordering::Release);
    t.state = ThreadState::Dead;
}

/// Give up a thread that was created `Blocked` and never made runnable: the
/// reaper frees it and its kernel stack.
pub(crate) fn kill_unstarted_thread(tid: Tid) {
    if let Some(t) = THREAD_TABLE.lock().iter_mut().find(|t| t.tid == tid) {
        mark_dead_by_other(t);
    }
}

/// Kill the thread `tid` from outside (the shell's `kill`).  A thread that runs
/// user code takes its whole process with it, as SIGKILL does (signal(7)); the
/// process releases its memory and becomes waitable.  A thread of a kernel
/// process only becomes Dead.  Nothing happens if the exit of the process has
/// begun: the thread may be the one that has yet to complete it.  Returns whether
/// the thread exists.  Call with no lock held.
pub fn kill_thread(tid: Tid) -> bool {
    let Some(pid) = THREAD_TABLE.lock().iter().find(|t| t.tid == tid).map(|t| t.pid) else {
        return false;
    };
    let kernel_cr3 = crate::mm::vmm::get_kernel_cr3();
    let (exiting, is_user) = PROCESS_TABLE.lock().iter().find(|p| p.pid == pid)
        .map_or((false, false), |p| (p.state == ProcessState::Exiting,
            p.vm_space.is_some() || (p.cr3 != 0 && p.cr3 != kernel_cr3)));
    if exiting {
        return true;
    }
    if is_user && pid != current_pid_lockless() {
        let sig = crate::signal::SIGKILL;
        exit_group_pid_signaled(pid, sig, -(sig as i64));
    } else if let Some(t) = THREAD_TABLE.lock().iter_mut().find(|t| t.tid == tid) {
        mark_dead_by_other(t);
        t.exit_code = 128 + crate::signal::SIGKILL as i64;
    }
    true
}

/// Move the calling thread `t` into a wait state (`Blocked`/`Sleeping`) with
/// `wake_tick` and `class`, unless another thread has already marked it `Dead`.
/// A Dead thread must stay Dead: overwriting the state would let a waker or a
/// timeout make it runnable again in a process that has been torn down.  On
/// `false` the caller's `schedule()` switches the Dead thread away for good
/// (while the scheduler is disabled, it parks a thread that is on a user address
/// space and returns to any other).  THREAD_TABLE held.
///
/// The thread may be made runnable for reasons that have nothing to do with
/// this wait, for instance by a wake-up aimed at an earlier one.  So after
/// `schedule()` the caller tests its condition and its deadline, and parks again
/// if neither holds.
pub fn enter_wait_unless_dead(
    t: &mut Thread, state: ThreadState, wake_tick: u64, class: WaitClass,
) -> bool {
    if t.state == ThreadState::Dead {
        return false;
    }
    t.state = state;
    t.wake_tick = wake_tick;
    t.wait_class = class;
    true
}

/// How often a vfork(2) parent that still waits for its child says so in the
/// log: every 500 ticks (~5 s at `TICK_HZ = 100`).  The wait itself has no limit
/// (vfork(2)): a parent that ran on would share its memory, and perhaps its
/// stack, with a running child.  It can be killed.
pub const VFORK_REPORT_TICKS: u64 = 500;

/// What one look at a vfork(2) parent's wait condition decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VforkWait {
    /// The child is still running: the parent is `Blocked`, call `schedule()`.
    Parked,
    /// The child has execed or exited, or its record is already reaped.
    Completed,
    /// Another thread marked the parent `Dead`, or it has taken a signal that
    /// ends its process; it must not wait or run on.
    Killed,
}

/// Per CPU: the last killed thread that found nothing else to run here.  It is
/// still the CPU's current thread, but on the kernel page tables and for good.
/// Thread ids are not reused, so an entry never needs to be cleared.
static LEFT_USER_SPACE_TID: [AtomicU64; crate::arch::x86_64::apic::MAX_CPUS] =
    [const { AtomicU64::new(0) }; crate::arch::x86_64::apic::MAX_CPUS];

/// Record that the Dead current thread `tid` has left its user address space
/// for good.  A test that is not really dead takes this back with tid 0.
pub fn note_left_user_space(tid: Tid) {
    LEFT_USER_SPACE_TID[cpu_index()].store(tid, Ordering::Release);
}

/// Whether a killed thread of process `pid` may still run in its address space:
/// it is on a CPU, in user mode or in a system call, and gives that up only at
/// its next reschedule.  In the caller's THREAD_TABLE hold.
fn killed_thread_still_runs(threads: &[Thread], pid: Pid) -> bool {
    threads.iter().any(|t| t.pid == pid && t.state == ThreadState::Dead
        && (is_tid_current_on_any_cpu(t.tid) || is_tid_on_stack_any_cpu(t.tid))
        && !LEFT_USER_SPACE_TID.iter().any(|left| left.load(Ordering::Acquire) == t.tid))
}

/// Whether thread `tid` runs no more kernel code: its record is gone, or it was
/// killed and found nothing else to run on its CPU, whose current thread it then
/// stays, unreaped, until another thread becomes ready there.
pub fn thread_is_gone(tid: Tid) -> bool {
    !THREAD_TABLE.lock().iter().any(|t| t.tid == tid && !(t.state == ThreadState::Dead
        && LEFT_USER_SPACE_TID.iter().any(|left| left.load(Ordering::Acquire) == tid)))
}

/// Whether the reaper must keep the Dead thread `t`: its vfork parent still has
/// to be woken, and another thread of its process may run in the parent's memory.
pub fn owes_vfork_wake(threads: &[Thread], t: &Thread) -> bool {
    t.vfork_parent_tid.is_some() && killed_thread_still_runs(threads, t.pid)
}

/// Report the vfork child `child_tid` as done: take its completion token and
/// make the parent runnable, in the caller's THREAD_TABLE hold.  Whoever takes
/// the token wakes the parent, so it is woken once; a parent that was killed has
/// withdrawn the token.
/// Returns the parent's tid if there was a token to take.
///
/// The parent may reuse the address space at once, so the child must be done
/// with it.  Three places call this:
/// * the child itself, from its execve(2) or at the end of its exit
///   (`syscall::wake_vfork_parent`);
/// * for a child ended by another thread, which runs none of that, the reaper,
///   when it removes the child's record;
/// * or `schedule()` (`complete_killed_vfork`), when a thread of such a child is
///   still current on a CPU with nothing else to run: the reaper would have to
///   wait for other work to arrive.
/// For a killed (`Dead`) child this does nothing while the thread that ended it
/// has yet to unmap its ranges (`vfork_teardown_pending`), or while any thread
/// of its process may still run in the address space; a later pass of one of
/// the last two completes it.
///
/// Limit: a live child that reports for itself vouches for its own thread only.
/// If its exit_group(2) kills threads of its own, one of them can still be
/// running on another CPU, until its next reschedule, when the parent resumes.
pub fn complete_vfork(threads: &mut [Thread], child_tid: Tid) -> Option<Tid> {
    let child = threads.iter().find(|t| t.tid == child_tid)?;
    let (pid, killed) = (child.pid, child.state == ThreadState::Dead);
    if child.vfork_teardown_pending || (killed && killed_thread_still_runs(threads, pid)) {
        return None;
    }
    let parent_tid = threads.iter_mut().find(|t| t.tid == child_tid)?.vfork_parent_tid.take()?;
    if let Some(p) = threads.iter_mut().find(|t| t.tid == parent_tid) {
        if p.state == ThreadState::Blocked {
            p.state = ThreadState::Ready;
        }
    }
    Some(parent_tid)
}

/// For `schedule()`, with the Dead current thread `tid` off its user address
/// space and nothing else to run: complete the killed vfork child of its
/// process, which is this thread or another one.  Returns the woken parent.
pub fn complete_killed_vfork(threads: &mut [Thread], tid: Tid) -> Option<Tid> {
    let pid = threads.iter().find(|t| t.tid == tid)?.pid;
    let child = threads.iter().find(|t| t.pid == pid && t.state == ThreadState::Dead
        && t.vfork_parent_tid.is_some())?.tid;
    complete_vfork(threads, child)
}

/// Commit the park decision of a vfork(2) parent `t` (the calling thread),
/// under the THREAD_TABLE hold in which it checked the child's completion
/// token.  `child_completed`: the parent does not park and stays runnable;
/// otherwise it waits `Blocked`, to look again at `report_at`.  Either way a
/// parent that a sibling's group exit has already marked `Dead` stays Dead (same
/// rule as [`enter_wait_unless_dead`]).  THREAD_TABLE held.
pub fn commit_vfork_parent_wait(t: &mut Thread, child_completed: bool, report_at: u64) {
    if child_completed {
        if t.state != ThreadState::Dead {
            // A parent that was switched back in is Running and stays so.
            if t.state == ThreadState::Blocked {
                t.state = ThreadState::Ready;
            }
            t.wake_tick = u64::MAX;
        }
    } else {
        enter_wait_unless_dead(t, ThreadState::Blocked, report_at, WaitClass::Killable);
    }
}

/// Check whether the vfork child `child_tid` of the calling thread
/// `parent_tid` is done, and park the parent (`Blocked`, to look again at the
/// absolute tick `report_at`) if it is not.  The completion token is the child's
/// `vfork_parent_tid`, which `complete_vfork` clears before it wakes the
/// parent, under THREAD_TABLE: check and park are one critical section here,
/// so a completion between them cannot be missed.  Takes PROCESS_TABLE (without a
/// limit only) and then THREAD_TABLE, one after the other.
///
/// A missing child record means the child is off every CPU, so resuming is
/// safe: that counts as `Completed`.
pub fn vfork_wait_round(parent_tid: Tid, child_tid: Tid, report_at: u64) -> VforkWait {
    #[cfg(feature = "test-mode")]
    exit_test_hook::group_exit_at(exit_test_hook::AT_VFORK_ROUND);
    let mut threads = THREAD_TABLE.lock();
    let completed = !threads.iter()
        .any(|t| t.tid == child_tid && t.vfork_parent_tid.is_some());
    match threads.iter_mut().find(|t| t.tid == parent_tid) {
        Some(p) if p.state != ThreadState::Dead => {
            if !completed {
                // As in `sleep_ticks`: a peer CPU that sees a wake before our
                // `schedule()` has saved this context must not use a stale RSP.
                p.ctx_rsp_valid.store(false, Ordering::Release);
            }
            commit_vfork_parent_wait(p, completed, report_at);
        }
        _ => return VforkWait::Killed,
    }
    if completed { VforkWait::Completed } else { VforkWait::Parked }
}

/// The parent stops waiting because its process is about to end: take the token
/// back, so that nothing of the child refers to it any more.  The child goes on
/// and becomes the owner of the memory (`pass_on_address_space`).
fn withdraw_vfork_token(child_tid: Tid) {
    if let Some(c) = THREAD_TABLE.lock().iter_mut().find(|t| t.tid == child_tid) {
        c.vfork_parent_tid = None;
    }
}

/// Suspend a vfork(2) parent that [`vfork_wait_round`] has parked until its
/// child execs or exits.  `schedule()` returning proves only that the thread
/// was made runnable: a waker that took its thread id off a wait list earlier
/// may deliver that wake-up late, into this wait.  So the condition is checked
/// again after every return.  From the absolute tick `report_at` on, a log line
/// every [`VFORK_REPORT_TICKS`] names the child that has not reported yet.
/// Never returns `Parked`.  Call with no lock held.
///
/// A signal that ends the process ends the wait too.  The thread has then taken
/// it (`signal::interrupted`), so on the way back to user mode it comes before
/// every other, whatever its action has become since: no handler runs on a stack
/// that the child may be using.
pub fn wait_for_vfork_child(parent_tid: Tid, child_tid: Tid, mut report_at: u64) -> VforkWait {
    loop {
        #[cfg(feature = "test-mode")]
        let died = exit_test_hook::die_with_scheduler_off(exit_test_hook::AT_VFORK_SCHEDULE);
        let slept = sleep_killable();
        #[cfg(feature = "test-mode")]
        if died { exit_test_hook::killed_thread_must_not_get_here("returned from schedule()"); }
        if slept == Slept::Interrupted && crate::signal::interrupted(WaitClass::Killable) {
            withdraw_vfork_token(child_tid);
            return VforkWait::Killed;
        }
        let now = crate::arch::x86_64::irq::get_ticks();
        let overdue = now >= report_at;
        if overdue {
            report_at = now.saturating_add(VFORK_REPORT_TICKS);
        }
        match vfork_wait_round(parent_tid, child_tid, report_at) {
            VforkWait::Parked => {}
            done => return done,
        }
        if overdue {
            crate::serial_println!(
                "[VFORK] parent tid={} still waits: child tid={} has not reported an execve or exit",
                parent_tid, child_tid);
        }
    }
}

/// Return-to-user check for a thread killed by a sibling's group exit while
/// it was executing in the kernel: if the current thread is `Dead`, park it
/// instead of returning to ring 3 (POSIX `_exit(2)`: every thread of the
/// process is terminated).  Call only with no lock held, at a point that is
/// about to return to user mode.  One relaxed load when nothing was killed.
pub fn park_if_killed() {
    let cpu = crate::arch::x86_64::apic::cpu_index() as usize;
    if cpu >= GROUP_KILL_SEEN.len() {
        return;
    }
    let epoch = GROUP_KILL_EPOCH.load(Ordering::Acquire);
    if GROUP_KILL_SEEN[cpu].load(Ordering::Relaxed) == epoch {
        return;
    }
    GROUP_KILL_SEEN[cpu].store(epoch, Ordering::Relaxed);
    if current_is_dead(current_tid()) {
        park_exited_thread();
    }
}

fn current_is_dead(tid: Tid) -> bool {
    THREAD_TABLE.lock().iter()
        .find(|t| t.tid == tid)
        .map(|t| t.state == ThreadState::Dead)
        .unwrap_or(false)
}

/// Whether thread `tid` will not run again, or not for long: it is Dead or gone.
pub fn thread_has_ended(tid: Tid) -> bool {
    !THREAD_TABLE.lock().iter().any(|t| t.tid == tid && t.state != ThreadState::Dead)
}

/// Test-only: mark `tid` Dead exactly as a sibling's group exit does.
#[cfg(feature = "test-mode")]
pub fn test_mark_dead_by_other(tid: Tid) {
    if let Some(t) = THREAD_TABLE.lock().iter_mut().find(|t| t.tid == tid) {
        mark_dead_by_other(t);
    }
}

/// Test-only: record that this CPU has seen every kill so far, as its last
/// return-to-user check would have.
#[cfg(feature = "test-mode")]
pub fn test_kill_check_sync() {
    let cpu = crate::arch::x86_64::apic::cpu_index() as usize;
    GROUP_KILL_SEEN[cpu].store(GROUP_KILL_EPOCH.load(Ordering::Acquire), Ordering::Relaxed);
}

/// Test-only: the decision `park_if_killed` would make on this CPU if `tid`
/// were the current thread (consumes the epoch like the real check).
#[cfg(feature = "test-mode")]
pub fn test_kill_check_would_park(tid: Tid) -> bool {
    let cpu = crate::arch::x86_64::apic::cpu_index() as usize;
    let epoch = GROUP_KILL_EPOCH.load(Ordering::Acquire);
    if GROUP_KILL_SEEN[cpu].load(Ordering::Relaxed) == epoch {
        return false;
    }
    GROUP_KILL_SEEN[cpu].store(epoch, Ordering::Relaxed);
    current_is_dead(tid)
}

/// Free all physical memory owned by a process (user page frames + page tables).
///
/// Walks the process's VmSpace VMAs, decrements refcounts of all present pages
/// (both anonymous and file-backed), and frees any whose refcount reaches zero.
/// Also frees the private user-half page table structures (PT → PD → PDPT → PML4).
///
/// Call as the owner of the exit (`claim_exit`), after every other thread is
/// Dead and before `publish_zombie`: a reaped process has no entry to release
/// from, and dropping a `VmSpace` frees no frames.  Runs on the exiting
/// thread's own kernel stack.  A process that borrows its parent's address
/// space (vfork child) releases nothing here: its `vm_space` stays `None` even
/// if it maps memory (`address_space_owner`).
///
/// If such a child is still alive, its owner's address space is not freed but
/// becomes the child's (`pass_on_address_space`).
pub fn free_process_memory(pid: Pid) {
    use crate::mm::{refcount, pmm, vmm};
    use crate::mm::vma::VmBacking;

    #[cfg(feature = "test-mode")]
    exit_test_hook::hold(pid);

    // ── Cross-CPU CR3 drain wait ────────────────────────────────────────────
    // `exit_group` force-marks every sibling thread `Dead` up front, but a
    // sibling can still be physically executing on another CPU with this
    // address space's CR3 loaded (in user mode, or stalled mid-`#PF`).  Freeing
    // its page tables out from under it is a use-after-free: its next PTE walk
    // or its `SYSRETQ` back to user mode lands on freed — possibly reallocated —
    // frames (Intel SDM Vol. 3A §4.10).  `exit_thread`'s `all_dead` call site
    // (unlike `exit_group_inner`'s) had no cross-CPU guard, so a sibling exiting
    // on one CPU could free while another sibling was still on-CPU faulting.
    // (Widened, not introduced, by PR #703's fault-path `drop(PROCESS_TABLE)`.)
    //
    // Wait — synchronously, here, so the free stays unconditional and no
    // deferral/retry machinery is needed — for the address space to drain off
    // every OTHER CPU before removing the `VmSpace`.  A `Dead` thread drops its
    // CR3 when it next waits, is preempted or is about to return to user mode
    // (`enter_process_address_space`), so this resolves quickly.  The wait is
    // done BEFORE the `vm_space.take()` below so a sibling faulting meanwhile
    // still finds its `VmSpace` (returns `Some`) and resolves the fault normally
    // rather than taking a spurious SIGSEGV.  It runs in the IF=1 exit context
    // with NO lock held: the not-yet-`Dead` caller (both call sites mark the caller `Dead`
    // only just before `schedule()`, after this returns) is preemptible and
    // resumes the wait after any preemption, and each sibling drains via its own
    // CPU's timer, independent of this one.  The wait is bounded by wall-clock
    // TICKS, not a raw spin count: the sibling drains when its CPU takes a timer
    // tick and reschedules off the now-`Dead` thread (~1-2 ticks), and a
    // spin-count bound is unreliable — `PAUSE` latency varies by orders of
    // magnitude across host / KVM / TCG, so a fixed count is either a
    // multi-second stall or (as observed under KVM) expires before even one
    // tick, abandoning the wait prematurely and proceeding with the CR3 still
    // live.  `get_ticks()` is TSC-derived (Intel SDM Vol. 3B §17.17,
    // constant-rate TSC), so it advances even if this CPU's LAPIC timer is dead
    // and the loop is guaranteed to terminate.  `CR3_DRAIN_MAX_TICKS` is a
    // safety valve against a sibling that legitimately holds the CR3 for a long
    // kernel excursion (this kernel does not preempt Ring 0, so a `Dead` sibling
    // finishing a slow I/O-backed `#PF` keeps its CR3 until it reaches its own
    // reschedule point) or is pathologically wedged — on expiry we log and
    // proceed to free, no worse than the pre-fix unconditional free.
    //
    // Wait for every other CPU only if this process is about to FREE the
    // address space.  If it shares it with another process (it is a
    // `CLONE_VM`/vfork child, or has one that is still alive), the CR3 is
    // legitimately live on other CPUs for as long as that process runs, so
    // waiting for them would spin to the full bound on a routine (posix_spawn /
    // failed-exec `_exit`) exit for no benefit.  Such a process waits for its
    // OWN threads only: after its exit they would no longer find the record of
    // the memory they are using.  Never wait for the kernel CR3 (a kernel-only
    // process records it; it is loaded everywhere and there is nothing to free).
    const CR3_DRAIN_MAX_TICKS: u64 = 30; // ~300 ms at 100 Hz — a few ticks + slow-I/O margin
    let start_tick = crate::arch::x86_64::irq::get_ticks();
    // Returns whether the bound was reached; every round shares it.
    let in_use = |cr3: u64, shared: bool| if shared {
        runs_elsewhere_on(pid, cr3)
    } else {
        crate::mm::tlb::cr3_active_on_other_cpu(cr3)
    };
    let wait_for_drain = |drain_cr3: u64, shared: bool| -> bool {
        let mut timed_out = false;
        let mut i: u32 = 0;
        while in_use(drain_cr3, shared) {
            core::hint::spin_loop();
            // Sample the (rdtsc-backed) clock only every ~1024 spins so the
            // inner wait stays a tight `PAUSE` loop.
            i = i.wrapping_add(1);
            if i & 0x3FF == 0
                && crate::arch::x86_64::irq::get_ticks().wrapping_sub(start_tick)
                    >= CR3_DRAIN_MAX_TICKS
            {
                timed_out = true;
                break;
            }
        }
        if timed_out {
            #[cfg(feature = "test-mode")]
            exit_test_hook::DRAIN_TIMEOUTS.fetch_add(1, Ordering::SeqCst);
            // Enrich the warning with the identity of every CPU still bookkept
            // on `drain_cr3` (excluding self) and what it is running.  A live
            // GDB/QMP autopsy proved this warning is a true positive: the
            // masked CPU's real hardware CR3 equals `drain_cr3` because a
            // sibling thread of this same process is genuinely still executing
            // in non-preemptible Ring 0 on the shared address space.  Printing
            // `cpu=N running pid=X tid=Y (same_proc=…)` lets a future occurrence
            // be triaged from the log line alone: `same_proc=true` is the
            // expected slow-sibling drain; a foreign pid would flag a genuine
            // anomaly worth investigating.  All reads here are lock-free (the
            // per-CPU current-TID slots) or non-blocking (`THREAD_TABLE`
            // try-lock, skipped on contention) — this exit path runs with
            // IF=1 but must never allocate, block, or escalate to a panic.
            //
            // `others` is re-sampled here (a separate read from the
            // `cr3_active_on_other_cpu` predicate that drove the timeout), so if
            // the sibling drains in the sub-microsecond window between the two
            // it may read 0 with no per-CPU sub-lines — a near-miss, not a
            // contradiction of the headline.
            let self_bit = 1u64 << (crate::arch::x86_64::apic::cpu_index() as u64);
            let others = crate::mm::tlb::active_cpu_mask(drain_cr3) & !self_bit;
            crate::serial_println!(
                "[PROC] WARN free_process_memory(pid={}) proceeding with CR3 {:#x} \
                 still active on another CPU after {} ticks (wedged sibling?); \
                 active_other_mask={:#x}",
                pid, drain_cr3, CR3_DRAIN_MAX_TICKS, others,
            );
            let ncpus = (crate::arch::x86_64::apic::cpu_count() as usize)
                .min(crate::arch::x86_64::apic::MAX_CPUS);
            for cpu in 0..ncpus {
                if others & (1u64 << (cpu as u64)) == 0 {
                    continue;
                }
                let other_tid = current_tid_on_cpu(cpu);
                if other_tid == 0 {
                    // Idle sentinel: the CPU drained to the per-CPU idle thread
                    // between the timeout decision and this snapshot — a benign
                    // near-miss, distinct from a lookup failure below.
                    crate::serial_println!(
                        "[PROC]   cpu={} still on CR3 {:#x} now idle (drained after the deadline)",
                        cpu, drain_cr3,
                    );
                    continue;
                }
                // Non-blocking pid resolution: never panic or spin in the WARN
                // path.  `?`-less try-lock so a contended THREAD_TABLE just
                // yields an unknown pid rather than stalling teardown.
                let other_pid = THREAD_TABLE
                    .try_lock()
                    .and_then(|threads| {
                        threads.iter().find(|t| t.tid == other_tid).map(|t| t.pid)
                    });
                match other_pid {
                    Some(op) => crate::serial_println!(
                        "[PROC]   cpu={} still on CR3 {:#x} running pid={} tid={} (same_proc={})",
                        cpu, drain_cr3, op, other_tid, op == pid,
                    ),
                    None => crate::serial_println!(
                        "[PROC]   cpu={} still on CR3 {:#x} running tid={} (pid unresolved: \
                         THREAD_TABLE contended or tid absent)",
                        cpu, drain_cr3, other_tid,
                    ),
                }
            }
        }
        timed_out
    };

    // Take the VmSpace out of the Process, in a hold in which no other CPU is
    // recorded on it, or, if it is shared, none on behalf of this process.
    // Setting cr3=0 in the same hold keeps every CPU from loading it afterwards
    // for this process (`enter_process_address_space`).
    let mut give_up = false;
    let vm_space = loop {
        let (busy_cr3, shared) = {
            let mut procs = PROCESS_TABLE.lock();
            let borrower = live_borrower(&procs, pid);
            let Some(p) = procs.iter_mut().find(|p| p.pid == pid) else { return };
            let shared = borrower.is_some() || p.vm_space.is_none();
            if give_up || p.cr3 == vmm::get_kernel_cr3() || !in_use(p.cr3, shared) {
                // That was about the other CPUs.  The caller has usually left
                // the page tables too, but schedule() loads them again whenever
                // it resumes a thread that slept since.  From here to `cr3 = 0`
                // nothing sleeps, and after it nothing loads them.  A caller
                // from another process stays on its own page tables, also when
                // `pid` only borrows those (clone(2), CLONE_VM) or shares them.
                if vmm::get_cr3() == p.cr3 && (!shared || current_pid_lockless() == pid) {
                    leave_user_address_space();
                }
                p.cr3 = 0;
                let space = p.vm_space.take();
                if let Some(borrower) = borrower {
                    let left = space.and_then(|vs| pass_on_address_space(&mut procs, vs));
                    debug_assert!(left.is_none());
                    drop(procs);
                    #[cfg(feature = "test-mode")]
                    exit_test_hook::life(pid, exit_test_hook::PASSED_ON);
                    crate::serial_println!(
                        "[PROC] PID {} memory passed on to PID {}, which still runs on it", pid, borrower);
                    return;
                }
                break space;
            }
            (p.cr3, shared)
        };
        give_up = wait_for_drain(busy_cr3, shared);
    };
    #[cfg(feature = "test-mode")]
    exit_test_hook::life(pid, if vm_space.is_some() {
        exit_test_hook::RELEASED
    } else {
        exit_test_hook::NOTHING_OWNED
    });

    let vm_space = match vm_space {
        Some(vs) => vs,
        None => return, // Kernel process or already freed
    };

    let cr3 = vm_space.cr3;
    #[cfg(feature = "test-mode")]
    exit_test_hook::freeing(pid, cr3);

    // W216 mm_sem write-lock: exclude every concurrent PTE-mutating reader
    // (page-fault demand-page, mmap/munmap/mprotect/madvise/brk) until the
    // bulk free completes.  Holding the lock across the shootdown ensures
    // no reader can race the PTE clear and resurrect a frame we are about
    // to return to the PMM.
    let _mm_write = vm_space.mm_sem.write();

    // Shoot down every TLB entry tagged with this CR3 across every CPU
    // BEFORE the backing frames are recycled.  Without this an AP that
    // briefly held the CR3 might still cache a translation pointing at
    // a frame the PMM is about to hand to a different process —
    // classic use-after-free, observable as a GPF in random user code.
    // The full-range request triggers a CR3-reload on each target
    // (cheaper than per-page invlpg over the entire user half).
    let shootdown_clean = crate::mm::tlb::shootdown_full_user(cr3);

    // Walk all VMAs and free physical frames.
    //
    // Both anonymous and file-backed VMAs have their frames ref-counted: every
    // present PTE holds one reference that was incremented when the page was
    // faulted or mapped in.  File-backed pages are shared with the page cache
    // (cache holds rc=1, each mapping PTE adds rc=1); decrementing here drops
    // the mapping ref.  If the cache also drops its ref later (eviction), rc
    // reaches zero and the frame is freed then.  Device VMAs are MMIO — they
    // have no backing frames in the PMM and must be skipped.
    //
    // Skipping file-backed PTEs (the pre-fix behaviour) left a permanent rc=1
    // from the mapping ref, preventing the cache from ever reclaiming those
    // frames.  Under Firefox bringup, every shared library segment leaked its
    // entire working set, inflating PMM pressure and increasing the probability
    // that the next-fit allocator wrapped around into frames still cached by
    // the page-aliasing path (W216 audit).
    const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;
    const PAGE_PRESENT: u64 = 1;

    // Whole-address-space teardown bypasses VmSpace::remove_range, so drop the
    // MAP_SHARED-file inode pins this process held directly.  This is the path
    // an exiting process takes when it still has shm mappings live (the common
    // case for the POSIX shm idiom: the file was unlinked while mapped, so the
    // last unpin here frees the deferred-deleted inode).  See
    // vfs::vma_pin_if_shared_file.  The unpin queues the orphan-check/free; the
    // reap below runs it (PROCESS_TABLE is not held on this path).
    for vma in &vm_space.areas {
        crate::vfs::vma_unpin_if_shared_file(vma.flags, &vma.backing);
    }
    crate::vfs::reap_pending_inodes();

    for vma in &vm_space.areas {
        // Skip MMIO device VMAs — their "physical addresses" are I/O registers,
        // not PMM-tracked frames; decrementing their refcount would corrupt the
        // PMM's bookkeeping.
        if let VmBacking::Device { .. } = &vma.backing { continue; }

        let mut addr = vma.base;
        while addr < vma.base + vma.length {
            let pte = vmm::read_pte(cr3, addr);
            // Only decrement frames the refcount table actually tracks.  A PTE
            // can be present-bit-set yet mask down to a physical address that
            // does not back a refcounted user frame — a masked phys of 0 (a
            // zeroed-but-present / special leaf entry, observed during the
            // teardown of a process that took a SIGSEGV), legacy low memory,
            // or an address beyond tracked RAM.  Decrementing slot 0 for such
            // a PTE underflows the real-mode-IVT frame's refcount.  The guard
            // mirrors the "normal page" gate that put_page-style reclaim
            // applies on POSIX systems and the bounds check in
            // refcount::page_ref_dec; it never skips a genuinely backed user
            // frame (those always mask to >= 1 MiB managed RAM).
            if pte & PAGE_PRESENT != 0 {
                let phys = pte & ADDR_MASK;
                if refcount::is_refcountable_frame(phys)
                    && refcount::page_ref_dec(phys) == 0
                {
                    // If the shootdown did not receive all ACKs, defer the
                    // PMM release until every CPU has passed through a
                    // quiescent state (timer ISR tick), guaranteeing TLB
                    // drain before the frame is recycled.
                    if shootdown_clean {
                        pmm::free_page(phys);
                    } else {
                        crate::mm::tlb::quarantine_free(phys);
                    }
                }
            }
            addr += 0x1000;
        }
    }

    // Free the private user-half page table structures.
    free_user_page_tables(cr3);

    crate::serial_println!("[PROC] PID {} memory freed", pid);
}

/// Free all physical pages and page table structures owned by a VmSpace.
///
/// This is the execve teardown path: the caller already holds the new VmSpace
/// and passes the old one in by value.  Ownership is consumed, so there is no
/// risk of double-free.
///
/// Walks every anonymous and file-backed VMA, decrements the per-page refcount,
/// and frees any physical frame whose refcount reaches zero (CoW pages shared
/// with a child are not freed until the last reference drops).  Then frees the
/// private user-half page table structures (PT → PD → PDPT → PML4).
///
/// # Safety contract for the caller
/// The caller MUST have already switched the hardware CR3 away from this
/// VmSpace before calling this function (or be about to do so imminently).
/// Because exec atomically replaces the VmSpace in the process table first and
/// THEN switches CR3, the window where the CPU might still speculatively
/// access the old page tables is eliminated by the CR3 switch that follows
/// immediately after the process-table update.
pub fn free_vm_space(vm_space: crate::mm::vma::VmSpace) {
    use crate::mm::{refcount, pmm, vmm};
    use crate::mm::vma::VmBacking;

    let cr3 = vm_space.cr3;

    // Guard: never free the kernel CR3 or a zero/already-freed one.
    let kernel_cr3 = crate::mm::vmm::get_kernel_cr3();
    if cr3 == 0 || cr3 == kernel_cr3 {
        return;
    }
    #[cfg(feature = "test-mode")]
    exit_test_hook::note_if_loaded_elsewhere(cr3);

    // W216 mm_sem write-lock: see matching commentary in
    // `free_process_memory`.  The exec teardown path is at lower risk than
    // free_process_memory because exec already replaced the cr3 in the
    // process table, but a sibling syscall in flight before the cr3 swap
    // could still hold a `mm_sem` read guard; the write here drains it
    // before any frame returns to the PMM.
    let _mm_write = vm_space.mm_sem.write();

    // Shoot down the entire user half BEFORE recycling frames; see the
    // matching comment in free_process_memory above.  Even though the
    // caller has already switched away from this CR3, sibling threads
    // on other CPUs that have not yet reached the next context-switch
    // could still hold cached translations into this address space.
    let shootdown_clean = crate::mm::tlb::shootdown_full_user(cr3);

    // Walk all VMAs and decrement/free the backing physical pages.
    //
    // Identical semantics to the free_process_memory path: both anonymous and
    // file-backed VMAs hold one refcount per mapped PTE.  File-backed mappings
    // share frames with the page cache (cache holds rc=1, PTE holds rc=1);
    // dropping the PTE ref here allows the cache to reclaim the frame on
    // eviction.  Device VMAs are MMIO and must be skipped.
    //
    // The pre-fix code skipped file-backed VMAs, leaking the PTE ref
    // permanently and preventing cache reclamation of every shared-library
    // segment loaded by execve — the dominant allocation pattern during
    // Firefox bringup (W216 audit teardown-leak finding).
    const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;
    const PAGE_PRESENT: u64 = 1;

    // Drop MAP_SHARED-file inode pins held by this (consumed) VmSpace — the
    // execve teardown counterpart of the unpin loop in free_process_memory.
    // See vfs::vma_pin_if_shared_file.  free_vm_space is, by its caller's
    // contract (sys_exec), invoked with PROCESS_TABLE released, so the reap
    // (which takes PROCESS_TABLE) is safe here.
    for vma in &vm_space.areas {
        crate::vfs::vma_unpin_if_shared_file(vma.flags, &vma.backing);
    }
    crate::vfs::reap_pending_inodes();

    for vma in &vm_space.areas {
        if let VmBacking::Device { .. } = &vma.backing { continue; }

        let mut addr = vma.base;
        while addr < vma.base + vma.length {
            let pte = vmm::read_pte(cr3, addr);
            // See free_process_memory: gate the dec on a refcountable frame so
            // a present PTE with a masked phys of 0 / low-memory / out-of-range
            // does not underflow an untracked refcount slot.  Real backed user
            // frames always mask to >= 1 MiB managed RAM and dec exactly once.
            if pte & PAGE_PRESENT != 0 {
                let phys = pte & ADDR_MASK;
                if refcount::is_refcountable_frame(phys)
                    && refcount::page_ref_dec(phys) == 0
                {
                    if shootdown_clean {
                        pmm::free_page(phys);
                    } else {
                        crate::mm::tlb::quarantine_free(phys);
                    }
                }
            }
            addr += 0x1000;
        }
    }

    // Free the private user-half page table structures (PDPT / PD / PT / PML4).
    free_user_page_tables(cr3);

    crate::serial_println!("[PROC] old VmSpace (cr3={:#x}) freed", cr3);
}

/// Free all page table structs in the user-half (PML4[0..256]) of the given
/// PML4 physical address, then free the PML4 page itself.
///
/// Only touches PML4 entries 0-255 (user space).  Entries 256-511 are
/// shallow copies of the kernel half and must not be freed.
///
/// # Safety
/// `cr3` must be a valid PML4 physical address.
/// All user page *frames* must already have been freed/unmapped before calling.
///
/// Page table entries are read via KERNEL_VIRT_OFFSET (higher-half direct map),
/// NOT the identity map.  This is safe regardless of which CR3 is active —
/// the higher-half mapping (PML4[256-511]) is shared across all page tables.
fn free_user_page_tables(cr3: u64) {
    use crate::mm::pmm;
    const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;
    const PAGE_PRESENT: u64 = 1;
    const PAGE_HUGE: u64 = 0x80;

    // Guard: don't free kernel CR3 or a zero/already-freed CR3.
    let kernel_cr3 = crate::mm::vmm::get_kernel_cr3();
    if cr3 == 0 || cr3 == kernel_cr3 { return; }
    #[cfg(feature = "test-mode")]
    exit_test_hook::note_if_loaded_here(cr3);

    // Drop the per-CR3 active-CPU tracking entry — no CPU should be
    // running on this address space any more (the caller has switched
    // every still-live thread off it before invoking the teardown
    // path), and leaving the entry would leak BTreeMap nodes across
    // the lifetime of the kernel.
    crate::mm::tlb::forget_cr3(cr3);

    // End resident-set accounting for this address space and release its
    // tracking slot (`mm::rss`).  Done here, alongside `forget_cr3`, because
    // this function is the single point both teardown paths
    // (`free_process_memory` and the execve `free_vm_space`) funnel through,
    // and it runs before the PML4 frame is recycled — a late accounting call
    // from this dying space must never land on the next occupant of the same
    // physical frame.
    crate::mm::rss::detach(cr3);

    /// Convert physical address to a kernel-accessible virtual pointer
    /// using the higher-half direct map (not identity map).
    #[inline(always)]
    unsafe fn p2v(phys: u64) -> *const u64 {
        (KERNEL_VIRT_OFFSET + phys) as *const u64
    }

    unsafe {
        let pml4 = p2v(cr3);
        for i in 0..256usize {
            let pml4e = core::ptr::read_volatile(pml4.add(i));
            if pml4e & PAGE_PRESENT == 0 { continue; }
            let pdpt_phys = pml4e & ADDR_MASK;
            let pdpt = p2v(pdpt_phys);
            for j in 0..512usize {
                let pdpte = core::ptr::read_volatile(pdpt.add(j));
                if pdpte & PAGE_PRESENT == 0 { continue; }
                if pdpte & PAGE_HUGE != 0 { continue; } // 1 GiB huge page — skip
                let pd_phys = pdpte & ADDR_MASK;
                let pd = p2v(pd_phys);
                for k in 0..512usize {
                    let pde = core::ptr::read_volatile(pd.add(k));
                    if pde & PAGE_PRESENT == 0 { continue; }
                    if pde & PAGE_HUGE != 0 { continue; } // 2 MiB huge page — skip
                    let pt_phys = pde & ADDR_MASK;
                    pmm::free_page(pt_phys);
                }
                pmm::free_page(pd_phys);
            }
            pmm::free_page(pdpt_phys);
        }
        pmm::free_page(cr3);
    }
}

/// exit_group(status) — Linux semantics: terminate ALL threads in the process,
/// then mark the process as Zombie.  Called by:
///   - the exit_group(231) syscall (cooperative termination)
///   - synchronous fatal CPU exceptions in user mode (#GP, #PF, #UD, #DE …)
///     when no signal handler is installed; see arch/x86_64/idt.rs.
///
/// POSIX (signal(7)) requires that default actions for SIGSEGV / SIGBUS /
/// SIGFPE / SIGILL terminate the **entire thread group**, not just the
/// faulting thread.  Otherwise sibling threads parked on POSIX semaphores,
/// pthread condition variables, or futexes that the dead thread was meant
/// to signal would deadlock indefinitely.
///
/// The implementation lives in `exit_group_inner`; this wrapper resolves the
/// caller's pid/tid and yields after teardown.  Tests use
/// `exit_group_pid` to drive teardown on a synthetic target process without
/// killing the test runner thread itself.
pub fn exit_group(exit_code: i64) -> ! {
    exit_group_with(exit_code, 0)
}

fn exit_group_with(exit_code: i64, term_signal: u8) -> ! {
    let tid = recover_current_tid();
    // Resolve the pid inside a SHORT `THREAD_TABLE` critical section and copy
    // it out, so the guard is released before any scheduling decision.  The
    // `None` arm below reaches `schedule()`, whose dead-thread reap prologue
    // re-acquires `THREAD_TABLE` unconditionally; entering `schedule()` while
    // this guard were still live would re-enter a non-reentrant spinlock and
    // wedge this CPU spinning on a lock it already holds (a lock the guard's
    // `Drop` can no longer release, since `Drop` runs only after `schedule()`
    // returns — which it never will).  Dropping the guard before the branch
    // keeps the whole scheduling path lock-free.
    let pid = {
        let threads = THREAD_TABLE.lock();
        threads.iter().find(|t| t.tid == tid).map(|t| t.pid)
    };
    let pid = match pid {
        Some(p) => p,
        None => {
            // This thread is no longer recorded in `THREAD_TABLE` — a sibling's
            // group teardown already reaped it while it was mid-exit.  There is
            // nothing left to tear down; park permanently with no lock held.
            park_exited_thread();
        }
    };

    // ── Firefox-test diagnostic dump ─────────────────────────────────────────
    // On non-zero exit, first dump a userspace stack snapshot (RSP/RBP,
    // 128 bytes of stack top, RBP chain up to 8 frames) so the harness can
    // resolve the call chain that led to `exit(1)`.  Then spill the
    // per-process syscall ring buffer to serial.  Both must run BEFORE any
    // teardown so the caller's CR3 and VMAs are still live.  Neither dump
    // takes locks that conflict with the teardown below.
    #[cfg(feature = "firefox-test-core")]
    {
        if pid >= 1 {
            if exit_code != 0 {
                let (user_rsp, user_rbp) = crate::syscall::get_user_rsp_rbp();
                let cr3 = crate::mm::vmm::get_cr3();
                crate::syscall::ring::dump_exit_stack(pid, cr3, user_rsp, user_rbp);
                crate::syscall::ring::dump_for_exit(pid, exit_code);
            } else {
                crate::syscall::ring::drop_ring(pid);
            }
        }
    }

    if claim_exit(pid, exit_code, term_signal) {
        exit_group_inner(pid, tid, exit_code, /* yield_self = */ true);
    } else if let Some(t) = THREAD_TABLE.lock().iter_mut()
        .find(|t| t.tid == tid && !t.has_vfork_ranges() && t.vfork_parent_tid.is_none())
    {
        // Another thread owns the exit; this one only ends itself.  Not if it
        // still has vfork ranges or a waiting vfork parent: the owner has yet to
        // see to them, and marks it Dead in that same hold.  Dead before, it
        // could be reaped with the ranges, or its parent woken too early.
        t.state = ThreadState::Dead;
        t.exit_code = exit_code;
        t.ctx_rsp_valid.store(false, core::sync::atomic::Ordering::Release);
    }
    park_exited_thread();
}

/// exit_group(2) on behalf of a fatal signal the process could not handle
/// (a user-mode CPU exception, or a pending signal whose action is to
/// terminate): records `sig` as the terminating signal so wait4(2)/waitid(2)
/// report WIFSIGNALED, then tears the group down with the kernel-internal
/// `exit_code` exactly as `exit_group` does.
pub fn exit_group_signaled(sig: u8, exit_code: i64) -> ! {
    #[cfg(feature = "test-mode")]
    exit_test_hook::note(current_pid_lockless(), &exit_test_hook::FAULT_KILLS);
    exit_group_with(exit_code, sig);
}

/// Out-of-band exit_group: terminate every thread in `pid` and mark the
/// process Zombie.  The caller is **not** assumed to be one of the dying
/// threads — useful when the test runner triggers teardown of a synthetic
/// target process, or when a future kernel watchdog needs to reap a
/// runaway process from a different context.
///
/// The calling thread is left in whatever state it was in (Running) and
/// returns normally to its caller after teardown.
///
/// Does nothing if the process is already terminating.
pub fn exit_group_pid(pid: Pid, exit_code: i64) {
    exit_group_pid_signaled(pid, 0, exit_code);
}

/// `exit_group_pid` for a process terminated by signal `sig` (0 = none).
pub fn exit_group_pid_signaled(pid: Pid, sig: u8, exit_code: i64) {
    if claim_exit(pid, exit_code, sig) {
        // calling_tid = 0 means "no thread in the dying group is special";
        // every thread gets the Dead transition in one pass.
        exit_group_inner(pid, 0, exit_code, /* yield_self = */ false);
    }
}

/// Body of a group exit.  The caller owns the exit (`claim_exit`).
fn exit_group_inner(pid: Pid, calling_tid: Tid, exit_code: i64, yield_self: bool) {
    crate::serial_println!(
        "[PROC] PID {} exit_group({}) caller_tid={}",
        pid, exit_code, calling_tid
    );
    #[cfg(feature = "test-mode")]
    if yield_self {
        exit_test_hook::note(pid, &exit_test_hook::EXIT_ENTRIES);
    }

    // Honour CLONE_CHILD_CLEARTID for every live thread in the dying
    // group BEFORE any sibling is marked Dead and BEFORE
    // `futex_drain_pid` evicts the wait queue.  Per `clone(2)`
    // ("C library/kernel ABI differences"): "When the thread terminates,
    // the kernel writes a 0 to that location, and any thread waiting on
    // a futex at that address will be woken."  Linux runs this for every
    // task that traverses `do_exit()`, including the caller of
    // `exit_group(2)` and each sibling reaped during group termination.
    //
    // Without this step, a cross-thread joiner parked in `FUTEX_WAIT` on
    // a sibling's joinstate is never woken when the group exits —
    // `futex_drain_pid` (a few lines below) silently drops the waiter
    // without delivering a wake, so `pthread_join(3)` blocks until a
    // non-existent event.  CWE-833 (Deadlock).
    //
    // Lock discipline: the helper snapshots under THREAD_TABLE.lock(),
    // drops, then performs the write + wake (which themselves acquire
    // FUTEX_WAITERS and THREAD_TABLE).  Must run with no kernel locks
    // held, which is the state at function entry.
    fire_cleartid_for_group(pid);
    keep_cpu_time(pid, None);

    // Kill every OTHER thread in the process immediately, but NOT the caller
    // (if the caller is itself a thread of this process).
    //
    // CRITICAL: interrupts are re-enabled in syscall_entry before dispatch() is
    // called (STI at step 3).  If the calling thread marks ITSELF as Dead here,
    // a timer interrupt can preempt it mid-cleanup (before Zombie is set).
    // The scheduler then sees a Dead thread and never reschedules it, so the
    // Zombie transition never completes and the parent waits forever.
    //
    // By keeping the caller in its current state (Running → Ready on preemption),
    // if preempted it will be rescheduled and finish the Zombie/parent-wake steps.
    // We mark the caller Dead last, just before calling schedule().
    //
    // INVARIANT: do NOT touch `ctx_rsp_valid` on siblings.  Sibling threads are
    // Blocked / Ready / Sleeping when we reach here, meaning their context was
    // saved long ago by switch_context_asm and `ctx_rsp_valid` is true.  The
    // reaper at `sched::reap_dead_threads_sched` filters Dead threads by
    // `ctx_rsp_valid == true` precisely so it can safely free a kernel stack
    // whose context-save has completed.  Forcing the flag false here would
    // strand every sibling as Dead-but-unreapable, leaking its 16 KiB kernel
    // stack until the process slot itself is recycled.  Mozilla's 51-thread
    // worker pool would lose ~800 KiB per teardown.  Only the caller of
    // exit_group (which is still executing on its own stack) gets
    // `ctx_rsp_valid=false`, and only on the yield_self path below where
    // switch_context_asm will re-set it after saving RSP.
    //
    // The ranges mapped for a vfork child are recorded on its first thread,
    // which need not be the one that ends the process.  Collect them in the
    // same hold: a Dead thread can be reaped, record and all, at any moment.
    let mut vfork_ranges = Vec::new();
    #[cfg(feature = "test-mode")]
    let mut parent_waits = false;
    {
        let mut threads = THREAD_TABLE.lock();
        for t in threads.iter_mut().filter(|t| t.pid == pid) {
            #[cfg(feature = "test-mode")]
            { parent_waits |= t.vfork_parent_tid.is_some(); }
            // The caller, if it is a vfork child, wakes its parent itself.
            t.vfork_teardown_pending = t.tid != calling_tid
                && (t.has_vfork_ranges() || t.vfork_parent_tid.is_some());
            if t.has_vfork_ranges() {
                vfork_ranges.push(t.take_vfork_ranges());
            }
            if t.tid != calling_tid && t.state != ThreadState::Dead {
                mark_dead_by_other(t);
                t.exit_code = exit_code;
            }
        }
    }

    // A vfork parent among them never gets to close its diagnostic window.
    #[cfg(feature = "vfork-canary-diag")]
    crate::subsys::linux::vfork_diag::close_window_of(pid);

    // Drain the futex wait queue of any entries owned by this process.  The
    // sibling threads we just marked Dead may have been parked on FUTEX_WAIT
    // (e.g. inside pthread_cond_wait / sem_wait / pthread_join).  The
    // scheduler will never reschedule a Dead thread, but leaving stale TIDs
    // in `FUTEX_WAITERS` poisons future diagnostics and would let a phantom
    // FUTEX_WAKE on the same uaddr from an unrelated process try to wake
    // dead TIDs.  Per futex(2): if the task whose stack hosts the futex
    // word dies, the kernel owes any future operation a clean state.
    crate::syscall::futex_drain_pid(pid);

    // Close pipe and socket fds before releasing memory so peers see EOF / peer-close
    // promptly.  Only the last reference tears an object down (POSIX close()).
    release_descriptors(pid);

    // Release POSIX file locks held by this process (C1).
    crate::vfs::FILE_LOCKS.lock().retain(|l| l.pid != pid);

    // Re-parent the process's live children to PID 1 (orphan adoption) so they
    // don't accumulate as un-reapable zombies.  A child that is itself Exiting
    // counts as live: it looks its parent up again when it becomes a Zombie.
    //
    // Also collect any of THIS process's own Zombie children: their would-be
    // reaper (us) is now dying, so re-parenting them to PID 1 only helps if PID 1
    // is alive and reaping.  When PID 1 is itself the exiting process — common in
    // the Firefox-on-AstryxOS case where firefox-bin is the only userspace
    // process — they would orphan to "no one" and leak their PROCESS_TABLE entry
    // and metrics slot for the rest of the kernel's lifetime.  Reap them inline
    // before yielding so the table stays bounded.
    //
    // Per POSIX wait(2): "If the parent terminates without waiting for the child,
    // the init process shall inherit the child."  Without a userspace init,
    // we play that role here for any zombie whose adoptive parent (PID 1) is
    // itself exiting or already a zombie.
    let (orphan_zombie_pids, pdeath_deliveries): (
        alloc::vec::Vec<(Pid, alloc::vec::Vec<Tid>)>,
        alloc::vec::Vec<(Pid, u8)>,
    ) = {
        let mut procs = PROCESS_TABLE.lock();
        // Determine whether the conventional adopter (PID 1) is alive and able
        // to eventually reap: if PID 1 is the dying process, missing, or itself
        // terminating, downstream zombies will never be reaped through wait4().
        // In that case promote them to "ready to reap" right here.
        let pid1_alive = pid != 1 && procs.iter().any(|p|
            p.pid == 1 && !p.state.is_terminating());
        // Re-parent surviving (non-Zombie) children to PID 1.  Their lifecycle
        // continues normally; PID 1's exit will sweep them via the same path.
        //
        // Collect children whose `pdeath_signal` is non-zero so we can deliver
        // the parent-death signal after releasing PROCESS_TABLE.  Per
        // `prctl(2)` PR_SET_PDEATHSIG: "Set the parent-death signal of the
        // calling process to arg2 (either a signal value in the range 1..maxsig,
        // or 0 to clear).  This is the signal that the calling process will get
        // when its parent dies."  Signal delivery cannot happen under the
        // PROCESS_TABLE lock — crate::signal::kill() re-enters it.
        let mut pdeath_deliveries: alloc::vec::Vec<(Pid, u8)> = alloc::vec::Vec::new();
        for p in procs.iter_mut() {
            if p.parent_pid == pid && p.state != ProcessState::Zombie {
                if p.pdeath_signal != 0 {
                    pdeath_deliveries.push((p.pid, p.pdeath_signal));
                }
                p.parent_pid = 1;
            }
        }
        // Collect Zombie children of the dying PID (and, when PID 1 cannot
        // reap, Zombie children of PID 1 too — they are about to be doubly
        // orphaned).  Returned to the caller as (pid, [tid, …]) and removed
        // from PROCESS_TABLE in the same critical section to keep observers
        // from racing against half-removed entries.
        let mut orphans: alloc::vec::Vec<(Pid, alloc::vec::Vec<Tid>)> =
            alloc::vec::Vec::new();
        let mut i = 0;
        while i < procs.len() {
            let p = &procs[i];
            let direct_orphan = p.parent_pid == pid && p.state == ProcessState::Zombie;
            let pid1_orphan = !pid1_alive
                && p.parent_pid == 1
                && p.state == ProcessState::Zombie
                && p.pid != pid;
            if direct_orphan || pid1_orphan {
                let cpid = p.pid;
                let tids = p.threads.clone();
                #[cfg(feature = "test-mode")]
                exit_test_hook::reaped(cpid, p.vm_space.is_some());
                procs.swap_remove(i);
                orphans.push((cpid, tids));
                continue;
            }
            i += 1;
        }
        (orphans, pdeath_deliveries)
    };
    // Deliver PR_SET_PDEATHSIG signals to children that requested them.
    // signal::kill() acquires PROCESS_TABLE, so this must run after the lock
    // is dropped.  Per prctl(2): "The setting is not inherited by children
    // created by fork(2)/clone(2) and is cleared when [...] the credentials
    // change."  Storage of the value is per-process; reset on exec().
    for (cpid, sig) in &pdeath_deliveries {
        let _ = crate::signal::kill(*cpid, *sig as u8);
    }
    // Hand reaped orphans' threads to the scheduler's reaper (which releases
    // their kernel stacks — see the matching note in `waitpid`) and drop their
    // metrics, outside the PROCESS_TABLE lock (lock order: PROCESS_TABLE then
    // THREAD_TABLE).
    if !orphan_zombie_pids.is_empty() {
        let mut threads = THREAD_TABLE.lock();
        for (_cpid, tids) in &orphan_zombie_pids {
            for t in threads.iter_mut().filter(|t| tids.contains(&t.tid)) {
                mark_dead_by_other(t);
            }
        }
        drop(threads);
        for (cpid, _) in &orphan_zombie_pids {
            proc_metrics::unregister(*cpid);
            crate::serial_println!(
                "[PROC] auto-reaped orphan zombie PID {} (parent {} exiting)",
                cpid, pid
            );
        }
    }

    // Switch to the kernel page tables BEFORE freeing user page tables.
    // Only for a thread of the dying process: any other caller (yield_self ==
    // false) stays on the page tables of its own.
    if yield_self {
        leave_user_address_space();
    }
    // Same reasons and order as in exit_thread.
    for ranges in vfork_ranges {
        unmap_vfork_ranges(ranges);
    }
    // Free user memory (no locks held).
    //
    // SMP coherence guard: sibling threads marked Dead at the top of this
    // function may still be mid-syscall on another CPU.  Freeing the user
    // page tables before those threads leave Running state causes a
    // use-after-free when they execute SYSRETQ back to a now-unmapped
    // user VA.  Per Intel SDM Vol. 3A §4.10, CR3-referenced PML4 entries
    // must remain valid while any logical processor has the CR3 loaded.
    //
    // Free the process's user address space.
    //
    // `free_process_memory` now self-protects against the cross-CPU teardown
    // race this site used to guard by hand: before freeing, it waits for the
    // address space to drain off every other CPU (its CR3 drain-wait), so a
    // sibling force-marked `Dead` up front but still physically executing on
    // another CPU cannot have its page tables freed out from under it — its
    // next PTE walk / `SYSRETQ` would otherwise land on freed frames (Intel SDM
    // Vol. 3A §4.10).
    //
    // The former `any_sibling_on_cpu` pre-check (a `current_pid_on_cpu` scan)
    // is therefore redundant — and it was worse than redundant: when a sibling
    // WAS on-CPU it *skipped* `free_process_memory` entirely rather than
    // deferring it, and nothing ever retried (the last sibling's own
    // `exit_thread` is the only other caller, and a sibling whose remaining
    // on-CPU execution is pure user-mode code never re-reaches it).  The
    // address space then leaked: the orphan-reap sweep / `waitpid` later drops
    // the still-`Some` `VmSpace`, whose `Drop` frees no page-table frames.
    // Calling unconditionally — and letting the drain-wait handle the on-CPU
    // sibling — closes that pre-existing leak.
    free_process_memory(pid);

    // Everything is released: let a wait see the process.  Must precede every
    // wake of the parent below.
    let parent_pid = publish_zombie(pid);
    #[cfg(feature = "test-mode")]
    if parent_waits {
        exit_test_hook::vfork_child_torn_down(pid);
    }

    // vfork completion: if the caller is a vfork child fatal-faulting mid-
    // execve (e.g. a synchronous fatal CPU exception routed here from
    // arch/x86_64/idt.rs), the parent is parked in TASK_KILLABLE-style sleep
    // on `vfork_parent_tid` and only this wake will release it.  Without it,
    // the parent stays Blocked until it is killed itself.
    // Per POSIX vfork(2): parent resumes only after child terminates or execs.
    //
    // Lock discipline: wake_vfork_parent() takes THREAD_TABLE.  We hold no
    // locks here (the sibling-Dead pass at the top released THREAD_TABLE,
    // and futex_drain_pid / PROCESS_TABLE / FILE_LOCKS sections have all
    // completed).  Out-of-band callers (yield_self == false) skip this:
    // they are healthy threads in a different process — not a vfork child.
    // A vfork child other than the caller may still be on a CPU: its parent is
    // woken when all of its threads have left (`complete_vfork`), which the hold
    // below permits.
    if yield_self {
        crate::syscall::wake_vfork_parent();
    }

    // Wake parent threads blocked in waitpid, and mark calling thread Dead
    // (only when the caller is itself a thread of the dying process).
    {
        let mut threads = THREAD_TABLE.lock();
        for t in threads.iter_mut() {
            if t.pid == parent_pid && t.state == ThreadState::Blocked && t.wake_tick == u64::MAX - 1 {
                t.state = ThreadState::Ready;
            }
            if t.pid == pid {
                t.vfork_teardown_pending = false;
            }
        }
        if yield_self {
            if let Some(t) = threads.iter_mut().find(|t| t.tid == calling_tid) {
                t.state = ThreadState::Dead;
                t.exit_code = exit_code;
                // Signal that the CPU is about to leave this thread's kernel stack.
                // switch_context_asm will set ctx_rsp_valid=true after saving RSP,
                // which is the AP's cue that the stack is safe to free.
                t.ctx_rsp_valid.store(false, core::sync::atomic::Ordering::Release);
            }
        }
    }

    // Deliver SIGCHLD to parent (no locks held).
    if parent_pid != 0 {
        #[cfg(feature = "test-mode")]
        exit_test_hook::life(pid, exit_test_hook::SIGCHLD);
        let _ = crate::signal::kill(parent_pid, crate::signal::SIGCHLD);
    }

    // The calling thread (yield_self) is now Dead: `exit_group` parks it via
    // `park_exited_thread`, which never returns.  Out-of-band callers
    // (yield_self == false) return normally; the caller is a healthy thread
    // in a different process and has more work to do.
    #[cfg(feature = "test-mode")]
    if yield_self {
        exit_test_hook::before_final_yield(pid);
    }
}

/// `schedule()` for a thread `tid` that has parked itself and will look at its
/// condition again.  While the scheduler is disabled `schedule()` returns at
/// once with the thread still marked as waiting; then this marks it `Running`
/// again and halts until the next interrupt, so that the caller's loop neither
/// spins nor returns with a running thread that the scheduler takes for a
/// waiting one.  Call with no lock held.
pub fn schedule_parked(tid: Tid) {
    let was_active = crate::sched::is_active();
    crate::sched::schedule();
    if was_active && crate::sched::is_active() {
        return;
    }
    if let Some(t) = THREAD_TABLE.lock().iter_mut().find(|t| t.tid == tid) {
        if matches!(t.state, ThreadState::Blocked | ThreadState::Sleeping) {
            t.state = ThreadState::Running;
        }
    }
    crate::arch::x86_64::irq::reset_watchdog_counter();
    crate::arch::x86_64::irq::sched_wait_quantum();
    crate::hal::enable_interrupts();
}

/// Why [`sleep_killable`] or [`sleep_interruptible`] came back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slept {
    /// Look at the condition again.  This does not say that it came true.
    Event,
    /// The same, and a signal is pending that ends this wait.
    Interrupted,
}

/// Sleep in a wait that only a signal that ends the process may cut short.
///
/// For a thread that has parked itself with [`WaitClass::Killable`]; call with
/// no lock held.  The caller then
///  1. takes itself off the list it waits on,
///  2. tests its condition once more: an event that has come wins,
///  3. after `Interrupted`, asks [`crate::signal::interrupted`], which takes the
///     signal, and returns EINTR if that says yes.  If not, another thread was
///     faster, and the wait goes on.
pub fn sleep_killable() -> Slept {
    sleep_parked(WaitClass::Killable)
}

/// [`sleep_killable`] for a thread parked with [`WaitClass::Interruptible`].
pub fn sleep_interruptible() -> Slept {
    sleep_parked(WaitClass::Interruptible)
}

/// The sender of a signal publishes it first and then, under THREAD_TABLE, looks
/// for a waiting thread.  This thread has parked under THREAD_TABLE and looks for
/// a signal afterwards.  So either the sender finds it waiting, or it finds the
/// signal here and does not go to sleep.
fn sleep_parked(class: WaitClass) -> Slept {
    let (pid, tid) = (current_pid_lockless(), current_tid());
    if crate::signal::ends_wait(pid, class) {
        if let Some(t) = THREAD_TABLE.lock().iter_mut().find(|t| t.tid == tid) {
            if matches!(t.state, ThreadState::Blocked | ThreadState::Sleeping) {
                t.state = ThreadState::Ready; // `schedule()` comes back at once
            }
        }
    }
    schedule_parked(tid);
    if crate::signal::ends_wait(pid, class) { Slept::Interrupted } else { Slept::Event }
}

/// Sleep until the tick counter has reached `deadline`, an absolute tick; do
/// nothing if it already has.  Being made runnable earlier does not end the
/// sleep.  False if a signal that ends the process cut it short: the caller
/// returns EINTR.  A kernel thread that has been killed also returns early.
#[must_use]
pub fn sleep_until(deadline: u64) -> bool {
    let tid = current_tid();
    while crate::arch::x86_64::irq::get_ticks() < deadline {
        let parked = {
            let mut threads = THREAD_TABLE.lock();
            threads.iter_mut().find(|t| t.tid == tid).is_some_and(|t| {
                // As in `sleep_ticks`.
                t.ctx_rsp_valid.store(false, Ordering::Release);
                enter_wait_unless_dead(t, ThreadState::Sleeping, deadline, WaitClass::Killable)
            })
        };
        let slept = sleep_killable();
        if !parked {
            return true;
        }
        if slept == Slept::Interrupted
            && crate::arch::x86_64::irq::get_ticks() < deadline
            && crate::signal::interrupted(WaitClass::Killable)
        {
            return false;
        }
    }
    true
}

/// Put the current thread to sleep for `ticks` timer ticks: one park, for
/// kernel loops that look at their condition again anyway.  A sleep whose
/// length matters uses [`sleep_until`].
pub fn sleep_ticks(ticks: u64) {
    let tid = current_tid();
    let current_tick = crate::arch::x86_64::irq::get_ticks();

    {
        let mut threads = THREAD_TABLE.lock();
        if let Some(t) = threads.iter_mut().find(|t| t.tid == tid) {
            // INVARIANT: Release-store ctx_rsp_valid=false BEFORE transitioning to
            // Sleeping.  A peer CPU that wakes this thread (via the scheduler tick)
            // between the state write and schedule() must not load a stale RSP.
            t.ctx_rsp_valid.store(false, core::sync::atomic::Ordering::Release);
            enter_wait_unless_dead(
                t, ThreadState::Sleeping, current_tick + ticks, WaitClass::Uninterruptible);
        }
    }

    crate::sched::schedule();
}

/// Get current process count.
pub fn process_count() -> usize {
    PROCESS_TABLE.lock().len()
}

/// Get current thread count.
pub fn thread_count() -> usize {
    THREAD_TABLE.lock().len()
}

/// Get process name by PID.
pub fn process_name(pid: Pid) -> Option<alloc::string::String> {
    let procs = PROCESS_TABLE.lock();
    procs.iter().find(|p| p.pid == pid).map(|p| {
        let len = p.name.iter().position(|&b| b == 0).unwrap_or(64);
        alloc::string::String::from_utf8_lossy(&p.name[..len]).into_owned()
    })
}

/// Return the CR3 of a process (for CLONE_CHILD_SETTID kernel writes).
pub fn get_process_cr3(pid: Pid) -> Option<u64> {
    let procs = PROCESS_TABLE.lock();
    procs.iter().find(|p| p.pid == pid).map(|p| p.cr3)
}

/// Result of a VMA lookup that transparently falls back to the parent's
/// bookkeeping for a CLONE_VM child.
///
/// Per `clone(2)` "CLONE_VM" + `vfork(2)`, the child runs with the parent's
/// page tables (same CR3) but the kernel records its `Process.vm_space` as
/// `None` so the parent retains exclusive ownership of the VMA list and the
/// child's exit path is a no-op for the parent's address space.  That works
/// for fault handling (the PFH resolves the owner of the page tables, see
/// `arch/x86_64/idt.rs::handle_page_fault`), but it misleads the
/// **diagnostic** printers: a fault inside the parent's text segment in a
/// shared-VM child reports `no_vma=1` / `vma_offset=NO_VMA` even though the
/// physical mapping is valid — because the lookup short-circuits on the
/// child's empty VMA list before consulting the parent's.
///
/// This helper looks in the VmSpace that describes the page tables the process
/// runs on (`address_space_owner`).  The `inherited` flag lets the caller
/// annotate the diagnostic line so a reader can tell at a glance which address
/// space the VMA came from.
#[derive(Copy, Clone, Default)]
pub struct VmaLookupHit {
    pub vma_base: u64,
    pub vma_end:  u64,
    pub prot:     u32,
    pub name:     &'static str,
    pub file_backed: bool,
    pub file_offset: u64,
    pub elf_load_delta: u64,
    pub mount_idx: usize,
    pub inode: u64,
    /// True when the VMA was resolved via another process's VmSpace (the calling
    /// process is a CLONE_VM child whose own bookkeeping is empty).
    pub inherited: bool,
}

/// Look up `addr` in the VmSpace `pid` runs on: its own, or the owner's when
/// `pid` is a CLONE_VM child (`address_space_owner`).
///
/// `None` means no VMA covers `addr`.
///
/// Acquires `PROCESS_TABLE` briefly; the returned value owns no borrows so
/// the caller can use it after the lock is dropped.  Diagnostic-only — the
/// PFH at `arch/x86_64/idt.rs::handle_page_fault` does its own lookup, by the
/// same rule.
pub fn find_vma_with_parent_fallback(pid: Pid, addr: u64) -> Option<VmaLookupHit> {
    use crate::mm::vma::VmBacking;

    fn extract(vma: &crate::mm::vma::VmArea, inherited: bool) -> VmaLookupHit {
        let (file_backed, file_offset, elf_load_delta, mount_idx, inode) = match vma.backing {
            VmBacking::File { offset, elf_load_delta, mount_idx, inode } => {
                (true, offset, elf_load_delta, mount_idx, inode)
            }
            _ => (false, 0u64, 0u64, 0usize, 0u64),
        };
        VmaLookupHit {
            vma_base: vma.base,
            vma_end:  vma.end(),
            prot:     vma.prot,
            name:     vma.name,
            file_backed,
            file_offset,
            elf_load_delta,
            mount_idx,
            inode,
            inherited,
        }
    }

    let procs = PROCESS_TABLE.lock();
    let owner = &procs[address_space_owner(&procs, pid)?];
    let vma = owner.vm_space.as_ref()?.find_vma(addr)?;
    Some(extract(vma, owner.pid != pid))
}

/// Store the clear_child_tid address in a thread for CLONE_CHILD_CLEARTID.
/// When that thread exits, the kernel will write 0 to that address and wake futex.
pub fn set_clear_child_tid(pid: Pid, tid: Tid, tidptr: u64) {
    let mut threads = THREAD_TABLE.lock();
    if let Some(t) = threads.iter_mut().find(|t| t.pid == pid && t.tid == tid) {
        t.clear_child_tid = tidptr;
    }
}

/// Fire the `CLONE_CHILD_CLEARTID` protocol on every non-Dead thread of
/// `pid` whose `clear_child_tid` is non-zero, then zero the per-thread
/// thread-exit ABI slots (`clear_child_tid`, `robust_list_head`,
/// `robust_list_len`) so the same write cannot be re-played by a later
/// reaper or by re-use of the `Thread` slot.
///
/// Per Linux `clone(2)` (CLONE_CHILD_CLEARTID): "When the thread
/// terminates, the kernel writes a 0 to that location, and any thread
/// waiting on a futex at that address will be woken."  Linux runs this
/// protocol on **every** task that traverses `do_exit()`, including the
/// thread that calls `exit_group(2)` and every sibling reaped during the
/// group termination.  A glibc / musl joiner parked in `FUTEX_WAIT` on a
/// sibling's joinstate (the address registered via `CLONE_CHILD_CLEARTID`)
/// is otherwise never woken when the group exits — `futex_drain_pid`
/// silently removes the waiter without delivering a wake, so the joiner's
/// `pthread_join(3)` blocks until a non-existent event.
///
/// AstryxOS's `exit_thread` already honours this protocol for the calling
/// thread on the per-thread exit path.  `exit_group_inner`, by contrast,
/// previously marked siblings (and on `yield_self == true`, the caller)
/// `Dead` without firing the wake — leaving any cross-thread joiner
/// parked indefinitely.
///
/// Lock discipline: the function snapshots `(tid, uaddr)` tuples under
/// `THREAD_TABLE.lock()`, drops the lock, performs the `write_u32_to_user`
/// + `futex_wake_for_exit` for each, then re-acquires the lock to zero
/// the slots.  `futex_wake_for_exit` itself takes `FUTEX_WAITERS.lock()`
/// then `THREAD_TABLE.lock()` to mark woken waiters `Ready`; calling it
/// while holding `THREAD_TABLE` would deadlock.  This mirrors the
/// snapshot-drop-write-wake pattern in `exit_thread` (lines 1258-1287).
///
/// Robust-list teardown is intentionally **not** performed here: AstryxOS
/// stores `robust_list_head` as an opaque user pointer and never walks it
/// (no userspace currently registers robust mutexes against the kernel —
/// the slot is round-tripped for `get_robust_list(2)` only).  We simply
/// zero the field so a future `Thread`-slot reuse cannot re-fire stale
/// values.
///
/// Caller contract: must hold no kernel-level locks (PROCESS_TABLE,
/// THREAD_TABLE, FUTEX_WAITERS, FILE_LOCKS, …).  Call once at the top of
/// the group-exit path, before any sibling is marked `Dead`.
///
/// Threat-model:
///   * CWE-833 (Deadlock) — without the wake, `pthread_join(3)` on a
///     sibling that died via `exit_group(2)` blocks forever.
///   * CWE-672 (Operation on Resource After Expiration or Release) — the
///     zeroing of the per-thread slots ensures a recycled `Thread` value
///     cannot replay an inherited `clear_child_tid` against unrelated
///     user-VA.
///
/// Refs:
///   * Linux `clone(2)` — CLONE_CHILD_CLEARTID, set_child_tid, FUTEX_WAKE
///     on task exit ("C library / kernel ABI differences").
///   * Linux `futex(2)` — NOTES on task-exit semantics.
///   * Linux `set_tid_address(2)`.
///   * POSIX-1.2017 `pthread_join(3)`, `pthread_exit(3)`.
///
/// Visibility: `pub(crate)` so the `exit_group(2)` ABI test in
/// `kernel/src/test_runner.rs` can exercise the helper without driving
/// the full `exit_group_inner` (which would tear down the test runner).
pub(crate) fn fire_cleartid_for_group(pid: Pid) {
    // (1) Snapshot user-VA writers under THREAD_TABLE.lock(): every
    //     non-Dead thread in this process with a registered CLEARTID slot.
    //     A tuple list is used (not a map) to keep ordering deterministic
    //     and to bound allocation to the live thread count.
    let writers: alloc::vec::Vec<(Tid, u64)> = {
        let threads = THREAD_TABLE.lock();
        threads
            .iter()
            .filter(|t| t.pid == pid
                     && t.state != ThreadState::Dead
                     && t.clear_child_tid != 0)
            .map(|t| (t.tid, t.clear_child_tid))
            .collect()
    };
    if writers.is_empty() {
        return;
    }
    // (2) Resolve the process's CR3 once.  All threads in the same
    //     process share the same VmSpace by construction (clone(2) without
    //     CLONE_VM produces a separate Pid), so a single CR3 covers every
    //     `clear_child_tid` user-VA in the snapshot.
    let cr3 = {
        let procs = PROCESS_TABLE.lock();
        procs.iter().find(|p| p.pid == pid).map(|p| p.cr3).unwrap_or(0)
    };
    // (3) For each writer: zero the user-VA and FUTEX_WAKE one waiter.
    //     `write_u32_to_user` is fault-immune, but NOT (as this comment
    //     previously claimed) by returning early whenever the PTE is not
    //     Present — that was the historical no-op bug, and it silently dropped
    //     the clear+wake for every merely lazily-paged target, stranding
    //     `pthread_join` waiters.  It now *resolves* a not-present or
    //     read-only PTE through the owning VmSpace and gives up only when the
    //     target is genuinely unresolvable (no VMA, non-writable VMA, or the
    //     frame allocation fails).  Fault-immunity comes from the store itself:
    //     it goes through the higher-half direct map at the resolved physical
    //     address, never through the user VA, so it cannot take a user-VA fault
    //     regardless of what a sibling CPU does to the mapping.  Giving up on
    //     an unresolvable target still matches the "best effort" semantics
    //     `exit_thread` provides for a torn-down VmSpace (clone(2)
    //     CLONE_CHILD_CLEARTID / set_tid_address(2)).
    //     `futex_wake_for_exit` is a no-op if no waiter is parked on the
    //     uaddr.
    for (tid, uaddr) in &writers {
        #[cfg(feature = "firefox-test-core")]
        crate::serial_println!(
            "[CLEARTID/group] pid={} tid={} clear_addr={:#x} cr3={:#x}",
            pid, tid, uaddr, cr3
        );
        let _ = tid; // silence unused-binding warning when feature off
        if cr3 != 0 {
            crate::syscall::write_u32_to_user_pub(cr3, *uaddr, 0);
        }
        crate::syscall::futex_wake_for_exit(pid, *uaddr, 1);
    }
    // (4) Re-acquire THREAD_TABLE briefly and zero the per-thread slots
    //     so a recycled `Thread` value cannot replay these writes against
    //     unrelated user-VA in a future image.  Mirrors the
    //     `exec_reset_thread_exit_slots` slate that `sys_exec` applies
    //     across `execve(2)`.
    let mut threads = THREAD_TABLE.lock();
    for t in threads.iter_mut().filter(|t| t.pid == pid) {
        t.clear_child_tid = 0;
        t.robust_list_head = 0;
        t.robust_list_len = 0;
    }
}

/// Store the parent's user-mode registers in the fork child's
/// thread entry so fork_child_entry() can restore them before iretq.
pub fn set_fork_user_regs(pid: Pid, tid: Tid, regs: ForkUserRegs) {
    let mut threads = THREAD_TABLE.lock();
    if let Some(t) = threads.iter_mut().find(|t| t.pid == pid && t.tid == tid) {
        t.fork_user_regs = regs;
    }
}

/// Increment the open-file-description reference count for every socket fd
/// in `fds`.
///
/// Called immediately after the fd table is duplicated during `fork(2)` /
/// `clone(2)` (without `CLONE_FILES`).  Without this bump, a `close(2)` in
/// the child or parent would decrement the count to zero and destroy the
/// shared socket object, leaving the other process with a dangling reference.
///
/// Per POSIX.1-2017 §2.14 and `man 2 fork`: "open file descriptors shall
/// be duplicated in the child process; the duplicate descriptors in the
/// child refer to the same open file descriptions as the corresponding
/// descriptors in the parent."
fn inc_socket_refs_for_fork(fds: &[Option<crate::vfs::FileDescriptor>]) {
    for fd in fds.iter().filter_map(|f| f.as_ref()) {
        // Gate on UNIX_SOCKET_FLAG (bit 23) rather than mount_idx alone:
        // AF_INET sockets also use mount_idx==usize::MAX but are tracked
        // separately and must not be passed to net::unix::inc_ref.
        if fd.file_type == crate::vfs::FileType::Socket
            && fd.flags & crate::syscall::UNIX_SOCKET_FLAG != 0
        {
            crate::net::unix::inc_ref(fd.inode);
        }
    }
}

/// Bump pipe reader/writer refcounts for every pipe fd that the child
/// inherits via fork/vfork/clone-without-`CLONE_FILES`.  Each pipe end fd
/// references the same in-kernel `Pipe` object, so a duplicate fd table
/// must add one reader (or one writer) per copied pipe end.  Without this
/// bump, the FIRST `close(2)` in either process would drop the counter to
/// zero — making the surviving end either see a premature EOF (read side)
/// or premature `EPIPE` (write side).
///
/// Per POSIX.1-2017 §2.14 and `man 2 fork`: "open file descriptors shall
/// be duplicated in the child process; the duplicate descriptors in the
/// child refer to the same open file descriptions as the corresponding
/// descriptors in the parent."  The open file description (struct file in
/// Linux terms) is the refcount-bearing entity, NOT the fd number itself.
///
/// Identifies pipe fds by the same shape used elsewhere
/// (see `proc::handle_exit_or_kill_thread` and
/// `vfs::FileDescriptor::pipe_{read,write}_end`):
/// `file_type == Pipe`, `mount_idx == usize::MAX`, `flags & 0x8000_0000 != 0`.
/// Bit 0 of `flags` distinguishes the write end (1) from the read end (0).
fn inc_pipe_refs_for_fork(fds: &[Option<crate::vfs::FileDescriptor>]) {
    for fd in fds.iter().filter_map(|f| f.as_ref()) {
        if fd.file_type == crate::vfs::FileType::Pipe
            && fd.mount_idx == usize::MAX
            && fd.flags & 0x8000_0000 != 0
        {
            if fd.flags & 1 == 1 {
                crate::ipc::pipe::pipe_add_writer(fd.inode);
            } else {
                crate::ipc::pipe::pipe_add_reader(fd.inode);
            }
        }
    }
}

/// Bump the open-file-description refcount for every eventfd and inotify fd
/// the child inherits via fork/vfork/clone-without-`CLONE_FILES`.  Same
/// rationale as `inc_socket_refs_for_fork` / `inc_pipe_refs_for_fork`:
/// per POSIX.1-2017 §2.14 and `fork(2)`, the duplicated descriptors refer
/// to the same open file description, so each inherited eventfd fd must
/// count as one more reference.  Without this bump, the child's
/// close-on-exec scrub (a plain `close(2)` loop before `execve(2)`) frees
/// the parent's live counter slot — the parent's next `write(2)` to its
/// own fd then fails EBADF, and a later `eventfd2(2)` recycles the slot
/// out from under the stale id (CWE-416 class via slot reuse).
fn inc_slot_refs_for_fork(fds: &[Option<crate::vfs::FileDescriptor>]) {
    for fd in fds.iter().filter_map(|f| f.as_ref()) {
        match fd.file_type {
            crate::vfs::FileType::EventFd => crate::ipc::eventfd::inc_ref(fd.inode),
            crate::vfs::FileType::InotifyFd => crate::ipc::inotify::inc_ref(fd.inode),
            _ => add_shared_ref(fd),
        }
    }
}

/// Descriptors beyond the first that refer to one AF_INET socket, timerfd or
/// signalfd, by object.  Their tables keep no count of their own.  May be taken
/// with `PROCESS_TABLE` held; nothing is taken while this is held.  As for an
/// eventfd, fork(2) counts just after it has copied the table: a close(2) by
/// another thread in between can still end the object.
static EXTRA_REFS: Mutex<alloc::collections::BTreeMap<(u8, u64), u32>> =
    Mutex::new(alloc::collections::BTreeMap::new());

/// For a descriptor counted in `EXTRA_REFS`: its key there, and what frees the
/// object.
fn shared_object(fd: &crate::vfs::FileDescriptor) -> Option<((u8, u64), fn(u64))> {
    use crate::syscall::{SOCKET_FLAG, UNIX_SOCKET_FLAG};
    use crate::vfs::FileType;
    match fd.file_type {
        FileType::TimerFd => Some(((1, fd.inode), crate::ipc::timerfd::close)),
        FileType::SignalFd => Some(((2, fd.inode), crate::ipc::signalfd::close)),
        _ if fd.mount_idx == usize::MAX
            && fd.flags & (SOCKET_FLAG | UNIX_SOCKET_FLAG) == SOCKET_FLAG =>
            Some(((0, fd.inode), crate::net::socket::socket_close)),
        _ => None,
    }
}

/// `fd` was duplicated, by dup(2), fork(2) or SCM_RIGHTS: count the new
/// descriptor if `shared_object` knows its type.
pub fn add_shared_ref(fd: &crate::vfs::FileDescriptor) {
    if let Some((key, _)) = shared_object(fd) {
        *EXTRA_REFS.lock().entry(key).or_insert(0) += 1;
    }
}

/// The reverse, for a descriptor that is gone: the last one frees the object.
fn drop_shared_ref(fd: &crate::vfs::FileDescriptor) {
    let Some((key, free)) = shared_object(fd) else { return };
    {
        let mut extra = EXTRA_REFS.lock();
        if let Some(n) = extra.get_mut(&key) {
            *n -= 1;
            if *n == 0 { extra.remove(&key); }
            return;
        }
    }
    free(fd.inode);
}

/// The descriptor table a child gets from `parent`.  The ends of
/// pseudo-terminals in it are counted in the same `PROCESS_TABLE` hold, so that
/// no close(2) in the parent can come first.
fn copy_descriptors(parent: &Process) -> Vec<Option<crate::vfs::FileDescriptor>> {
    parent.file_descriptors.iter().flatten().for_each(crate::drivers::pty::duplicated);
    parent.file_descriptors.clone()
}

/// Drop the pipe-end refcount associated with a single `FileDescriptor`
/// that is about to be cleared (e.g. by `close(2)`, by `execve(2)`'s
/// `FD_CLOEXEC` purge, or by `dup2(2)` overwriting an existing slot).
///
/// Per POSIX `close(2)`: "If `fildes` is the last file descriptor referring
/// to the open file description, the resources associated with the open
/// file description shall be released."  For an anonymous pipe, "release"
/// means decrementing the appropriate reader or writer count; when that
/// count reaches zero the kernel wakes any peer parked on the other end so
/// it observes EOF (`read(2)` returns 0) or `EPIPE` (`write(2)`).
///
/// Caller must have already removed the fd from the process's fd table
/// before invoking this; the helper does not touch `PROCESS_TABLE`.
pub fn close_pipe_fd(fd: &crate::vfs::FileDescriptor) {
    if fd.file_type != crate::vfs::FileType::Pipe { return; }
    if fd.mount_idx != usize::MAX { return; }
    if fd.flags & 0x8000_0000 == 0 { return; }
    if fd.flags & 1 == 1 {
        crate::ipc::pipe::pipe_close_writer(fd.inode);
    } else {
        crate::ipc::pipe::pipe_close_reader(fd.inode);
    }
}

/// Drop the open-file-description reference of a descriptor that execve(2)
/// (close-on-exec), dup2(2) (replaced slot) or a process exit has taken out of
/// a descriptor table: an anonymous pipe end, a socket, an eventfd, a timerfd, a
/// signalfd, an inotify instance or an end of a pseudo-terminal.
/// The object goes away only with its last reference (POSIX `close()`), so one
/// still open in another process is unaffected.  Other types carry no count
/// here.
///
/// The caller must not hold `PROCESS_TABLE`: dropping a last reference wakes
/// waiters and rings the poll bell, and the lock order is poll bell first,
/// `PROCESS_TABLE` second (`ipc::waitlist::wait_poll_event`).
pub fn release_detached_fd(fd: &crate::vfs::FileDescriptor) {
    match fd.file_type {
        crate::vfs::FileType::Pipe => close_pipe_fd(fd),
        crate::vfs::FileType::Socket if fd.flags & crate::syscall::UNIX_SOCKET_FLAG != 0 =>
            crate::net::unix::close(fd.inode),
        crate::vfs::FileType::EventFd => crate::ipc::eventfd::close(fd.inode),
        crate::vfs::FileType::InotifyFd => crate::ipc::inotify::close(fd.inode),
        crate::vfs::FileType::PtyMaster | crate::vfs::FileType::PtySlave =>
            crate::drivers::pty::closed(fd),
        _ => drop_shared_ref(fd),
    }
}

/// Empty `slot` if it holds a descriptor that `release_detached_fd` counts.
fn take_if_counted(slot: &mut Option<crate::vfs::FileDescriptor>) -> Option<crate::vfs::FileDescriptor> {
    use crate::vfs::FileType;
    let f = slot.as_ref()?;
    let counted = match f.file_type {
        // Anonymous pipe ends only, as in `close_pipe_fd`.
        FileType::Pipe => f.mount_idx == usize::MAX && f.flags & 0x8000_0000 != 0,
        FileType::EventFd | FileType::InotifyFd | FileType::PtyMaster | FileType::PtySlave => true,
        FileType::Socket if f.flags & crate::syscall::UNIX_SOCKET_FLAG != 0 => true,
        _ => shared_object(f).is_some(),
    };
    if counted { slot.take() } else { None }
}

/// Take descriptor `fd_num` out of `pid`'s table, for close(2), if it is one
/// that `release_detached_fd` counts.  Whoever empties the slot, in one
/// `PROCESS_TABLE` hold, owns the reference and drops it: of several threads
/// closing the descriptor, or a close(2) and the process's exit, only one does.
pub fn detach_counted_fd(pid: Pid, fd_num: usize) -> Option<crate::vfs::FileDescriptor> {
    let mut procs = PROCESS_TABLE.lock();
    let p = procs.iter_mut().find(|p| p.pid == pid)?;
    take_if_counted(p.file_descriptors.get_mut(fd_num)?)
}

/// `detach_counted_fd` for the whole table of a process that is ending.  A
/// thread of it that is already Dead but still inside close(2) on another CPU
/// either has emptied its slot before this or finds it empty.
fn detach_counted_fds(pid: Pid) -> Vec<crate::vfs::FileDescriptor> {
    PROCESS_TABLE.lock().iter_mut().find(|p| p.pid == pid)
        .map(|p| p.file_descriptors.iter_mut().filter_map(take_if_counted).collect())
        .unwrap_or_default()
}

/// Drop the counted references in `pid`'s descriptor table.  Both ways to end a
/// process do this once, after `claim_exit`: a group exit, and the exit(2) of
/// its last thread (POSIX.1-2017 `_exit()`: all open descriptors are closed).
/// Call with no lock held.  May sleep (the last close of a socket can free
/// files queued on it), after which this CPU has `pid`'s page tables loaded
/// again, even if the caller had left them, unless `free_process_memory` has
/// withdrawn them.
fn release_descriptors(pid: Pid) {
    // First, so that a session leader that has the last descriptor of its
    // pseudo-terminal still has the terminal.
    crate::drivers::pty::process_exited(pid);
    for fd in detach_counted_fds(pid) {
        release_detached_fd(&fd);
    }
    crate::drivers::tty::TTY0.process_exited(pid);
    #[cfg(feature = "test-mode")]
    exit_test_hook::after_release(pid);
}

/// `pid`'s entry, for opening a descriptor in it.  `None` if the process is gone
/// or its exit has begun: `release_descriptors` runs once, so what is opened
/// later would never be closed.  Claiming the exit, emptying the table and
/// opening a descriptor are ordered by `PROCESS_TABLE`: open it in the same
/// hold as this check.
pub fn process_for_open(procs: &mut [Process], pid: Pid) -> Option<&mut Process> {
    procs.iter_mut().find(|p| p.pid == pid && !p.state.is_terminating())
}

/// Open `fds` in `pid` at the lowest free descriptor numbers, which are
/// returned in order: all of them, or none.  On an error the caller still owns
/// the objects behind them and releases them: EMFILE if there is no number below
/// the RLIMIT_NOFILE soft limit (getrlimit(2)), ESRCH if the process is gone or ending (`process_for_open`).  A thread that gets
/// ESRCH may still run in user mode for a moment, until the exit marks it Dead.
pub fn install_fds<const N: usize>(
    pid: Pid, fds: [crate::vfs::FileDescriptor; N],
) -> Result<[usize; N], i64> {
    #[cfg(feature = "test-mode")]
    exit_test_hook::group_exit_at(exit_test_hook::AT_FD_INSTALL);
    let mut procs = PROCESS_TABLE.lock();
    let proc = process_for_open(&mut procs, pid).ok_or(-3i64)?; // ESRCH
    let limit = proc.rlimits_soft[7].min(crate::vfs::MAX_FDS_PER_PROCESS as u64) as usize;
    let table = &mut proc.file_descriptors;
    let mut nums = [0; N];
    let mut free = (0..limit)
        .filter(|&i| table.get(i).map_or(true, |f| f.is_none()));
    for n in &mut nums {
        *n = free.next().ok_or(-24i64)?; // EMFILE
    }
    drop(free);
    for (&n, fd) in nums.iter().zip(fds) {
        // Lowest first, so a number past the end is the next one.
        if n == table.len() { table.push(Some(fd)); } else { table[n] = Some(fd); }
    }
    Ok(nums)
}

/// `install_fds` for one descriptor: its number, or a negative errno.
pub fn install_fd(pid: Pid, fd: crate::vfs::FileDescriptor) -> i64 {
    install_fds(pid, [fd]).map_or_else(|errno| errno, |[n]| n as i64)
}

/// The signal state a new child of `parent_pid` starts with (see
/// `SignalState::for_child`).  A clean one if the parent has none: a kernel
/// process, or one that ended meanwhile.  Takes PROCESS_TABLE.
///
/// A function of its own because the state is over 2 KiB: it is copied straight
/// into the new `Process`, not through another local on the kernel stack.
fn signal_state_for_child(parent_pid: Pid) -> crate::signal::SignalState {
    PROCESS_TABLE.lock().iter().find(|p| p.pid == parent_pid)
        .and_then(|p| p.signal_state.as_ref())
        .map_or_else(crate::signal::SignalState::new, |ss| ss.for_child())
}

/// Fork a process: create a child that is a copy of the parent.
///
/// If the parent runs on a user address space, performs Copy-on-Write (CoW)
/// fork: both parent and child share the same physical pages, marked read-only.
/// Write faults trigger a copy via the page fault handler.  That holds for a
/// vfork(2)/CLONE_VM child too: what it forks is a copy of the address space it
/// runs on (POSIX.1-2017 `fork()`), never a third user of the original.
///
/// The child gets:
/// - New PID and TID
/// - Copy of parent's file descriptors
/// - Same CWD
/// - Its own kernel stack
/// - Parent PID set to the caller
/// - (If user-mode) Returns to the same instruction as the parent with RAX=0
///
/// Returns the child PID, or None on failure: no memory for the copy, too many
/// processes, or the parent is terminating.
pub fn fork_process(parent_pid: Pid, _parent_tid: Tid, parent_regs: &ForkUserRegs) -> Option<(Pid, Tid)> {
    let child_pid = NEXT_PID.fetch_add(1, Ordering::Relaxed);
    let child_tid = NEXT_TID.fetch_add(1, Ordering::Relaxed);

    // Copy the address space first: this is the step that can fail, and nothing
    // else has been taken yet.
    let (child_cr3, child_vm_space) = {
        let mut procs = PROCESS_TABLE.lock();
        // Enforce RLIMIT_NPROC: count non-zombie processes.
        let count = procs.iter().filter(|p| p.state != ProcessState::Zombie).count();
        let parent = procs.iter().find(|p| p.pid == parent_pid)?;
        if count >= parent.rlimits_soft[6] as usize || parent.state.is_terminating() {
            return None;
        }
        // The actual running CR3, so that clone_for_fork walks the correct page
        // tables even if the VmSpace's own copy is stale.
        let parent_cr3 = parent.cr3;
        match address_space_mut(&mut procs, parent_pid) {
            Some(parent_vs) => {
                let child_vs = parent_vs.clone_for_fork(parent_cr3)?;
                (child_vs.cr3, Some(child_vs))
            }
            // Kernel process, no user address space.
            None if parent_cr3 == 0 || parent_cr3 == crate::mm::vmm::get_kernel_cr3() =>
                (crate::mm::vmm::get_cr3(), None),
            // A vfork child whose address space its owner has released.
            None => return None,
        }
    };

    // Allocate kernel stack for the child (higher-half virtual address).
    let Some((stack_base, stack_top)) = alloc_kernel_stack() else {
        if let Some(vs) = child_vm_space {
            free_vm_space(vs);
        }
        return None;
    };
    let kstack_span = stack_top - stack_base; // honest span (may be 4 KiB)

    // Copy parent's file descriptors, CWD, and security credentials.
    let (fds, cwd, parent_name, parent_uid, parent_gid, parent_euid, parent_egid,
         parent_groups, parent_umask, parent_linux_abi, parent_subsystem, parent_token_id,
         parent_pgid, parent_sid, parent_no_new_privs, parent_cap_permitted,
         parent_cap_effective, parent_rlimits_soft, parent_exe_path) = {
        let procs = PROCESS_TABLE.lock();
        let Some(parent) = procs.iter().find(|p| p.pid == parent_pid) else {
            // Ended and reaped meanwhile (its caller was killed by a sibling).
            drop(procs);
            if let Some(vs) = child_vm_space {
                free_vm_space(vs);
            }
            return None;
        };
        (
            copy_descriptors(parent),
            parent.cwd.clone(),
            parent.name,
            parent.uid,
            parent.gid,
            parent.euid,
            parent.egid,
            parent.supplementary_groups.clone(),
            parent.umask,
            parent.linux_abi,
            parent.subsystem,
            parent.token_id,
            parent.pgid,
            parent.sid,
            parent.no_new_privs,
            parent.cap_permitted,
            parent.cap_effective,
            parent.rlimits_soft,
            parent.exe_path.clone(),
        )
    };

    // Bump the refcount on every socket fd now held by both parent and child.
    // Without this, the first close(2) from either process would drop the
    // count to zero and destroy the shared socket object, breaking the peer.
    inc_socket_refs_for_fork(&fds);
    // Same rationale for anonymous pipes — without this bump, parent's
    // posix_spawn cancel-pipe loses one writer the moment the child's exec
    // purges its CLOEXEC fd, so parent's `read` would see premature EOF
    // (or worse, refcount underflow on the second close).
    inc_pipe_refs_for_fork(&fds);
    // And eventfd and inotify slots — the child's pre-exec close-on-exec scrub must
    // not free a counter the parent still posts to (AudioIPC waker case).
    inc_slot_refs_for_fork(&fds);

    // Read the parent's user-mode return address, stack pointer, and TLS base
    // from the parent's thread struct / kernel stack.
    let (user_rip, user_rsp, parent_tls_base) = {
        let threads = THREAD_TABLE.lock();
        if let Some(parent_thread) = threads.iter().find(|t| t.tid == _parent_tid) {
            let tls = parent_thread.tls_base;
            if parent_thread.kernel_stack_base > 0 && parent_thread.kernel_stack_size > 0 {
                let kstack_top = parent_thread.kernel_stack_base + parent_thread.kernel_stack_size;
                // syscall_entry layout: offset -16 = user RIP, -24 = user RSP
                unsafe {
                    let rip = *((kstack_top - 16) as *const u64);
                    let rsp = *((kstack_top - 24) as *const u64);
                    (rip, rsp, tls)
                }
            } else {
                (0u64, 0u64, tls)
            }
        } else {
            (0u64, 0u64, 0u64)
        }
    };

    // Map the signal-return trampoline into the child's address space.
    crate::signal::map_trampoline(child_cr3);

    // Build the fork child's kernel stack with a pre-built IRETQ frame.
    // Linux pattern: copy_thread() + ret_from_fork_asm.  The child's first
    // context switch lands directly in ret_from_fork_asm (pure asm), which
    // restores TLS + RBX, zeroes scratch regs, and does IRETQ to Ring 3.
    crate::serial_println!(
        "[FORK] child PID {} stack: rip={:#x} rsp={:#x} tls={:#x} rbp={:#x} rbx={:#x}",
        child_pid, user_rip, user_rsp, parent_tls_base, parent_regs.rbp, parent_regs.rbx
    );
    // Use user_mode_bootstrap (same path as clone threads) for the fork child.
    // This ensures proper CR3 switch, TSS.RSP0, TLS setup before entering Ring 3.
    // The child's user_entry_rip starts at the original clone return point.
    // The caller (CLONE_VM handler) may override user_entry_rip/rsp after
    // fork_process returns to use the new_stack provided by glibc.
    let initial_rsp = thread::init_thread_stack(
        stack_top, crate::proc::usermode::user_mode_bootstrap as *const () as u64,
    );

    let context = CpuContext {
        rsp: initial_rsp,
        rbp: 0,
        rbx: crate::proc::thread::fixup_fn_ptr(
            crate::proc::usermode::user_mode_bootstrap as *const () as u64
        ),
        r12: 0, r13: 0, r14: 0, r15: 0,
        rflags: 0x202,
        cr3: child_cr3,
    };

    let mut child_name = [0u8; 64];
    // Copy parent name and append ".child"
    let name_len = parent_name.iter().position(|&b| b == 0).unwrap_or(parent_name.len());
    let base_len = name_len.min(57); // Leave room for ".child"
    child_name[..base_len].copy_from_slice(&parent_name[..base_len]);

    let thread_name = [0u8; 32]; // set by push_user_thread

    let mut child_proc = Process {
        pid: child_pid,
        parent_pid,
        name: child_name,
        state: ProcessState::Active,
        cr3: child_cr3,
        threads: Vec::from([child_tid]),
        exit_code: 0,
        file_descriptors: fds,
        cwd,
        uid: parent_uid,
        gid: parent_gid,
        euid: parent_euid,
        egid: parent_egid,
        pgid: parent_pgid,
        sid: parent_sid,
        did_exec: false,
        no_new_privs: parent_no_new_privs,
        cap_permitted: parent_cap_permitted,
        cap_effective: parent_cap_effective,
        rlimits_soft: parent_rlimits_soft,
        supplementary_groups: parent_groups,
        umask: parent_umask,
        vm_space: child_vm_space,
        signal_state: Some(signal_state_for_child(parent_pid)),
        linux_abi: parent_linux_abi,
        handle_table: Some(crate::ob::handle::HandleTable::new()),
        subsystem: parent_subsystem,
        token_id: parent_token_id,
        // POSIX: the executable identity survives fork(2).  /proc/self/exe in
        // the child must resolve to the same image as the parent until the
        // child calls execve(2).  Linux propagates `mm->exe_file` through
        // copy_mm()/dup_mm(); we mirror that by cloning `parent.exe_path`.
        exe_path: parent_exe_path,
        epoll_sets: alloc::vec::Vec::new(),
        auxv: Vec::new(),
        envp: Vec::new(),
        info: ProcInfo::starting_now(),
        // POSIX: alarm state is NOT inherited across fork (POSIX.1-2008 §2.4)
        alarm_deadline_ticks: 0,
        alarm_interval_ticks: 0,
        pdeath_signal: 0,
        term_signal: 0,
    };

    let child_thread = Thread {
        tid: child_tid,
        pid: child_pid,
        // Start Blocked so sys_fork_impl can write fork_user_regs before the
        // child is scheduled.  unblock_process() is called after set_fork_user_regs().
        state: ThreadState::Blocked,
        context: alloc::boxed::Box::new(context),
        kernel_stack_base: stack_base,
        kernel_stack_size: kstack_span,
        wake_tick: u64::MAX,
        wait_class: WaitClass::Uninterruptible,
        name: thread_name,
        cpu_time: cputime::ThreadTime::starting_now(),
        exit_code: 0,
        fpu_state: None,
        user_entry_rip: user_rip, // clone3 handler overrides with original_rip + func/arg
        user_entry_rsp: user_rsp,
        priority: PRIORITY_NORMAL,
        base_priority: PRIORITY_NORMAL,
        tls_base: parent_tls_base, // inherit parent's FS.base so fork child has working TLS
        cpu_affinity: None,
        last_cpu: 0,
        first_run: true, // goes through user_mode_bootstrap (CR3 switch, TSS, TLS)
        ready_since_tick: 0,
        mirror_slot: None,
        ctx_rsp_valid: alloc::boxed::Box::new(core::sync::atomic::AtomicBool::new(true)),
        clear_child_tid: 0,
        fork_user_regs: *parent_regs,
        vfork_parent_tid: None,
        gs_base: 0,
        robust_list_head: 0,
        robust_list_len: 0,
        vfork_isolated_stack: None,
        vfork_isolated_tls: None,
        vfork_teardown_pending: false,
        idle_role: IdleRole::None,
    };

    {
        let mut procs = PROCESS_TABLE.lock();
        inherit_program(&procs, &mut child_proc);
        procs.push(child_proc);
    }
    push_user_thread(child_thread, fpu_state_for_child());
    proc_metrics::register(child_pid);

    crate::serial_println!(
        "[PROC] fork: child PID {} TID {} (parent PID {}, CoW={})",
        child_pid, child_tid, parent_pid, user_rip != 0
    );
    note_if_emergency_kstack(child_pid, child_tid, stack_base, kstack_span);
    note_kstack_alloc(child_pid, child_tid, stack_base, kstack_span);

    Some((child_pid, child_tid))
}

/// Enter a new process that runs on its parent's page tables, with its one
/// thread, unless the parent is terminating or has changed address space
/// (execve(2) by another thread) since the child was given its `cr3`.  Both are
/// checked in the hold that publishes the child, so an exit that has been
/// claimed and finds no such process (`live_borrower`) can free the tables.
///
/// `false`: refused, and everything the child held has been given back.  The
/// clone(2) caller gets EAGAIN; if it is being killed it never sees it.
fn publish_borrower(mut child: Process, mut thread: Thread) -> bool {
    let pid = child.pid;
    let refused = {
        let mut procs = PROCESS_TABLE.lock();
        if procs.iter().any(|p| p.pid == child.parent_pid
            && !p.state.is_terminating() && p.cr3 == child.cr3)
        {
            #[cfg(feature = "test-mode")]
            exit_test_hook::life(pid, exit_test_hook::BORROWED);
            inherit_program(&procs, &mut child);
            procs.push(child);
            None
        } else {
            Some(child)
        }
    };
    if let Some(child) = refused {
        for fd in child.file_descriptors.iter().flatten() {
            release_detached_fd(fd);
        }
        // Never ran: the reaper frees its kernel stack.
        thread.state = ThreadState::Dead;
        THREAD_TABLE.lock().push(thread);
        return false;
    }
    push_user_thread(thread, fpu_state_for_child());
    proc_metrics::register(pid);
    true
}

/// Fork a process under `CLONE_VM` semantics: the child shares the parent's
/// virtual memory (no copy-on-write).  Writes by the child are immediately
/// visible to the parent and vice-versa.
///
/// This mirrors `fork_process` but skips the page-table clone step and instead
/// reuses the parent's `cr3` directly.  The child's `Process` carries
/// `vm_space = None` so that `free_process_memory` / `free_vm_space` are no-ops
/// on the child's exit path — the parent retains exclusive ownership of the
/// address space.
///
/// Per `clone3(2)`: when `CLONE_VM` is specified without `CLONE_THREAD`, glibc
/// uses this path to implement both `vfork(2)` and the `posix_spawn(3)`
/// fast-path (`__spawnix`).  The child typically calls `execve(2)` shortly
/// after — at which point a fresh VmSpace replaces the shared one.
///
/// The caller is responsible for:
///  - Overriding `user_entry_rsp` on the child thread before unblocking, if
///    the caller supplied a stack.
///  - Setting `vfork_parent_tid` and blocking the parent when `CLONE_VFORK`
///    is also set.
pub fn fork_process_share_vm(
    parent_pid: Pid,
    _parent_tid: Tid,
    parent_regs: &ForkUserRegs,
) -> Option<(Pid, Tid)> {
    let child_pid = NEXT_PID.fetch_add(1, Ordering::Relaxed);
    let child_tid = NEXT_TID.fetch_add(1, Ordering::Relaxed);

    // Copy parent's file descriptors, CWD, and security credentials.
    // Per clone(2)/clone3(2):
    //   - WITH CLONE_FILES, the child SHARES the parent's descriptor table
    //     (writes are mutually visible).
    //   - WITHOUT CLONE_FILES, the child gets its OWN COPY of the parent's
    //     table at clone time (independent after that point).
    // We always copy — the safer of the two semantics for callers that
    // forgot CLONE_FILES.  The posix_spawn(3) fast-path (__spawnix → execve)
    // then drops any FDs flagged O_CLOEXEC / FD_CLOEXEC at execve time;
    // FDs without CLOEXEC survive into the new image, which is the
    // intended POSIX behaviour.
    let (fds, cwd, parent_name, parent_uid, parent_gid, parent_euid, parent_egid,
         parent_groups, parent_umask, parent_linux_abi, parent_subsystem, parent_token_id,
         parent_pgid, parent_sid, parent_no_new_privs, parent_cap_permitted,
         parent_cap_effective, parent_rlimits_soft, parent_cr3, parent_exe_path) = {
        let procs = PROCESS_TABLE.lock();
        // RLIMIT_NPROC.
        let count = procs.iter().filter(|p| p.state != ProcessState::Zombie).count();
        let parent = procs.iter().find(|p| p.pid == parent_pid)?;
        if count >= parent.rlimits_soft[6] as usize {
            return None; // EAGAIN
        }
        (
            copy_descriptors(parent),
            parent.cwd.clone(),
            parent.name,
            parent.uid, parent.gid, parent.euid, parent.egid,
            parent.supplementary_groups.clone(),
            parent.umask, parent.linux_abi, parent.subsystem, parent.token_id,
            parent.pgid, parent.sid, parent.no_new_privs,
            parent.cap_permitted, parent.cap_effective, parent.rlimits_soft,
            parent.cr3,
            parent.exe_path.clone(),
        )
    };

    // Bump socket fd refcounts for the duplicated table (same rationale as
    // fork_process — POSIX.1-2017 §2.14 / man 2 fork).  Directly after the
    // copy: until it is counted, a close(2) by another thread of the parent can
    // free the object and its number can be given to somebody else's.
    inc_socket_refs_for_fork(&fds);
    // And bump pipe fd refcounts so the parent's posix_spawn cancel-pipe
    // (and any other inherited pipe end) survives until BOTH the parent's
    // copy AND the child's copy are closed.  See `inc_pipe_refs_for_fork`.
    inc_pipe_refs_for_fork(&fds);
    // And eventfd and inotify references (see `inc_slot_refs_for_fork`).
    inc_slot_refs_for_fork(&fds);

    // Allocate a fresh kernel stack for the child.  Kernel stacks are never
    // shared — only user-mode memory follows `CLONE_VM`.
    let Some((stack_base, stack_top)) = alloc_kernel_stack() else {
        for fd in fds.iter().flatten() {
            release_detached_fd(fd);
        }
        return None;
    };
    let kstack_span = stack_top - stack_base; // honest span (may be 4 KiB)

    // Read parent's user-mode return site and TLS base.  RIP/RSP from the
    // parent's syscall frame; the caller will override them per clone_args.
    let (user_rip, user_rsp, parent_tls_base) = {
        let threads = THREAD_TABLE.lock();
        if let Some(parent_thread) = threads.iter().find(|t| t.tid == _parent_tid) {
            let tls = parent_thread.tls_base;
            if parent_thread.kernel_stack_base > 0 && parent_thread.kernel_stack_size > 0 {
                let kstack_top = parent_thread.kernel_stack_base + parent_thread.kernel_stack_size;
                // syscall_entry layout: offset -16 = user RIP, -24 = user RSP
                unsafe {
                    let rip = *((kstack_top - 16) as *const u64);
                    let rsp = *((kstack_top - 24) as *const u64);
                    (rip, rsp, tls)
                }
            } else { (0u64, 0u64, tls) }
        } else { (0u64, 0u64, 0u64) }
    };

    // Map the signal-return trampoline into the (shared) parent CR3.  This is
    // idempotent — `map_trampoline` already accepts being called against a
    // CR3 that has the trampoline mapped.
    crate::signal::map_trampoline(parent_cr3);

    // Build the child's kernel stack with the standard user_mode_bootstrap
    // entry path.  user_mode_bootstrap will load user_entry_rip/rsp/rdx/r8
    // from the THREAD_TABLE and IRETQ to Ring 3.
    let initial_rsp = thread::init_thread_stack(
        stack_top, crate::proc::usermode::user_mode_bootstrap as *const () as u64,
    );

    let context = CpuContext {
        rsp: initial_rsp,
        rbp: 0,
        rbx: crate::proc::thread::fixup_fn_ptr(
            crate::proc::usermode::user_mode_bootstrap as *const () as u64
        ),
        r12: 0, r13: 0, r14: 0, r15: 0,
        rflags: 0x202,
        cr3: parent_cr3, // SHARED — same page tables as parent
    };

    // Child name = parent name + ".vm" suffix for debug logs.
    let mut child_name = [0u8; 64];
    let name_len = parent_name.iter().position(|&b| b == 0).unwrap_or(parent_name.len());
    let base_len = name_len.min(60);
    child_name[..base_len].copy_from_slice(&parent_name[..base_len]);
    let suffix = b".vm";
    let suf_len = suffix.len().min(64 - base_len);
    child_name[base_len..base_len+suf_len].copy_from_slice(&suffix[..suf_len]);

    let thread_name = [0u8; 32]; // set by push_user_thread

    let child_proc = Process {
        pid: child_pid,
        parent_pid,
        name: child_name,
        state: ProcessState::Active,
        cr3: parent_cr3, // SHARED — scheduler will load the parent's PML4
        threads: Vec::from([child_tid]),
        exit_code: 0,
        file_descriptors: fds,
        cwd,
        uid: parent_uid, gid: parent_gid, euid: parent_euid, egid: parent_egid,
        pgid: parent_pgid, sid: parent_sid, did_exec: false,
        no_new_privs: parent_no_new_privs,
        cap_permitted: parent_cap_permitted,
        cap_effective: parent_cap_effective,
        rlimits_soft: parent_rlimits_soft,
        supplementary_groups: parent_groups,
        umask: parent_umask,
        // vm_space = None signals "shared address space owned by parent".
        // free_process_memory / free_vm_space short-circuit on None, so
        // child exit never touches the parent's page tables or frames.
        vm_space: None,
        signal_state: Some(signal_state_for_child(parent_pid)),
        linux_abi: parent_linux_abi,
        handle_table: Some(crate::ob::handle::HandleTable::new()),
        subsystem: parent_subsystem,
        token_id: parent_token_id,
        // Per POSIX clone(2)/fork(2): the child's executable identity matches
        // the parent until/unless the child execve(2)s.  /proc/self/exe must
        // therefore resolve to the parent's exe path immediately after the
        // clone returns — critical for posix_spawn(3) middleware that calls
        // `readlink("/proc/self/exe")` *before* the exec stage runs.
        exe_path: parent_exe_path,
        epoll_sets: alloc::vec::Vec::new(),
        auxv: Vec::new(),
        envp: Vec::new(),
        info: ProcInfo::starting_now(),
        alarm_deadline_ticks: 0,
        alarm_interval_ticks: 0,
        pdeath_signal: 0,
        term_signal: 0,
    };

    let child_thread = Thread {
        tid: child_tid,
        pid: child_pid,
        // Start Blocked so the clone3 dispatcher can fill user_entry_*
        // before the scheduler picks the child.
        state: ThreadState::Blocked,
        context: alloc::boxed::Box::new(context),
        kernel_stack_base: stack_base,
        kernel_stack_size: kstack_span,
        wake_tick: u64::MAX,
        wait_class: WaitClass::Uninterruptible,
        name: thread_name,
        cpu_time: cputime::ThreadTime::starting_now(),
        exit_code: 0,
        fpu_state: None,
        user_entry_rip: user_rip, // overridden by clone3 dispatcher
        user_entry_rsp: user_rsp,
        priority: PRIORITY_NORMAL,
        base_priority: PRIORITY_NORMAL,
        // TLS base starts at 0 here so a CLONE_VM|CLONE_VFORK child cannot
        // read the parent's stack-protector canary at `%fs:0x28`.  See the
        // unconditional WRMSR site in `proc::usermode::enter_user_mode`
        // (~L347-353): when `tls_base == 0` the user-mode entry path
        // explicitly zeros FS.base via WRMSR before jumping to user mode.
        // Skipping that WRMSR (i.e. inheriting the parent's FS.base by
        // leaving the MSR alone) would let the child's stack-guard epilogue
        // read a valid-looking parent canary from %fs:0x28 and so corrupt
        // the SSP comparison.
        //
        // For the `posix_spawn(3)` child path, the clone(2) dispatcher
        // (kernel/src/subsys/linux/syscall.rs arm 56) immediately calls
        // `alloc_vfork_child_tls(parent_pid)` to provision a fresh, zeroed,
        // child-private TCB page mapped into the shared address space and
        // overwrites `tls_base` here with the returned VA.  The new page
        // preserves the canary-isolation invariant (its byte at +0x28 is 0,
        // not the parent's canary) while giving the child a valid `%fs:0`
        // self-pointer so the first cancellable libc syscall (`close(2)`)
        // does not fault.  See `alloc_vfork_child_tls` for the layout and
        // the System V x86_64 ABI §3.4.2 / ELF gABI §3.5 references.
        //
        // Refs: POSIX clone(2) / vfork(2) / posix_spawn(3);
        //       System V x86_64 ABI §3.4.2 (TLS / Variant II);
        //       Intel SDM Vol. 3A §3.4.4, §6.8 (WRMSR FS_BASE).
        tls_base: 0,
        cpu_affinity: None,
        last_cpu: 0,
        first_run: true,
        ready_since_tick: 0,
        mirror_slot: None,
        ctx_rsp_valid: alloc::boxed::Box::new(core::sync::atomic::AtomicBool::new(true)),
        clear_child_tid: 0,
        fork_user_regs: *parent_regs,
        vfork_parent_tid: None,
        gs_base: 0,
        robust_list_head: 0,
        robust_list_len: 0,
        vfork_isolated_stack: None,
        vfork_isolated_tls: None,
        vfork_teardown_pending: false,
        idle_role: IdleRole::None,
    };

    #[cfg(feature = "test-mode")]
    exit_test_hook::group_exit_at(exit_test_hook::AT_CLONE_VM_READY);
    if !publish_borrower(child_proc, child_thread) {
        return None;
    }

    crate::serial_println!(
        "[PROC] fork_share_vm: child PID {} TID {} (parent PID {} CR3={:#x}, shared)",
        child_pid, child_tid, parent_pid, parent_cr3
    );
    note_if_emergency_kstack(child_pid, child_tid, stack_base, kstack_span);
    note_kstack_alloc(child_pid, child_tid, stack_base, kstack_span);

    // VFORK/CHILD-STACK diagnostic — record the child's initial user RSP at
    // *clone-time*.  The value here is the parent-frame RSP as captured by
    // `fork_process_share_vm`; the caller (`syscall.rs` arm 56) substitutes
    // a kernel-allocated isolated stack via `alloc_vfork_child_stack` before
    // the child is unblocked, so the runtime `user_entry_rsp` the child
    // actually starts on is NOT the value shown here (see the subsequent
    // `[VFORK-STACK] alloc base=… top=… new_rsp=…` line for the substituted
    // RSP).  This print is therefore captured *before* the RSP swap and is
    // cosmetic only — included for the historical record of which parent
    // frame the caller passed.  Per POSIX vfork(2) and clone(2) "CLONE_VM"
    // the child shares the parent's address space; the kernel does not
    // carve out a private stack on its own, but the syscall.rs arm 56 path
    // does it for vfork-shaped clones so the child cannot overflow into
    // an SSP-instrumented parent frame (ELF gABI §6 stack-protector).
    let parent_frame_rsp_at_clone = user_rsp;
    let child_uses_parent_frame_at_clone = user_rsp != 0;
    crate::serial_println!(
        "[VFORK/CHILD-STACK] pid={} parent_pid={} parent_frame_rsp_at_clone={:#x} \
         child_uses_parent_frame_at_clone={} note=runtime_rsp_substituted_by_caller \
         parent_tls_base={:#x} child_tls_base=0",
        child_pid, parent_pid,
        parent_frame_rsp_at_clone,
        child_uses_parent_frame_at_clone,
        parent_tls_base,
    );

    Some((child_pid, child_tid))
}

/// Allocate an **isolated user-mode stack** for a `CLONE_VM|CLONE_VFORK` child
/// so that the child's stack growth cannot clobber the parent's stack region
/// while the address space is shared.
///
/// # Why this exists
///
/// Some libc `posix_spawn(3)` implementations (and the underlying
/// `posix_spawnp(3)`) place the child's stack as an on-stack local of the
/// **parent's `posix_spawn()` frame**, roughly:
///
/// ```c
/// char stack[1024+PATH_MAX];
/// pid = __clone(child, stack+sizeof stack,
///               CLONE_VM|CLONE_VFORK|SIGCHLD, &args);
/// ```
///
/// `1024 + PATH_MAX = 1024 + 4096 = 5120` bytes — small enough that the
/// child helper can overflow it after a chain of `sigaction` /
/// `pthread_sigmask` / `execve` setup calls.  Once the child's RSP descends
/// past `&stack[0]` it lands in the parent's neighbouring frame:
/// `posix_spawn()` locals (`args`, `ec`, `cs`, ...) first, then the caller
/// frame of `posix_spawn()` (typically libxul's spawn shim), and so on
/// upward through the call chain.
///
/// `CLONE_VFORK` suspends the parent — the parent does not *execute*
/// instructions while the child is alive — but the corrupted parent-stack
/// bytes are not restored when the parent resumes.  In particular,
/// stack-protector instrumented callers (SSP-enabled libxul) save the canary
/// **on the stack** in their prologue and re-read it in the epilogue; if the
/// child overwrote that copy, the epilogue compares the corrupted value
/// against `fs:0x28` and triggers `__stack_chk_fail` → `a_crash` → #GP.
///
/// # What this helper does
///
/// 1. Allocates a 64 KiB anonymous VMA in the shared address space (parent's
///    `VmSpace`, which the child is borrowing via the shared `cr3`).
/// 2. Eagerly maps the top 4 KiB page of that VMA so the kernel can write the
///    libc-pushed `arg` word into it without faulting; lower pages remain
///    demand-paged by the standard PFH.
/// 3. Reads the 8-byte word at the parent-supplied `new_stack` address —
///    the canonical x86_64 SysV `__clone` preamble writes the helper's `arg`
///    pointer there immediately before the syscall via `mov %rcx, (%rsi)`.
///    After the child wakes, its first user instructions are
///    `pop %rdi; call *%r9`, which expect `arg` to be at the very top of its
///    stack.
/// 4. Writes that `arg` word to the corresponding slot in the new isolated
///    stack so the child's `pop %rdi` reads the right value.
/// 5. Returns the new RSP value (`new_top - 8`) for the caller to install on
///    `Thread.user_entry_rsp` in place of the parent-frame `new_stack`, and
///    the range.
///
/// # Cleanup
///
/// The returned range is recorded by the caller on
/// `Thread.vfork_isolated_stack`.  It is unmapped from the parent's address
/// space in two places:
///   * `execve(2)` case (C) — `syscall::sys_exec`, before the new VmSpace is
///     installed and the parent is woken via `wake_vfork_parent()`.
///   * Vfork-child exit (`exit`, `exit_group`, or fatal signal) — from the
///     exit path.  Both go through `release_vfork_ranges()`.
///
/// # References
///
/// * POSIX `vfork(2)` / `posix_spawn(3)`
/// * Linux `clone(2)` / `clone3(2)` (ABI for the `stack` argument)
/// * x86_64 SysV ABI - calling convention for the `__clone` shim
/// * ELF gABI §6 (stack-protector canary placement)
pub fn alloc_vfork_child_stack(
    parent_pid: Pid, parent_new_stack: u64,
) -> Option<(u64, VforkRange)> {
    use crate::mm::vma::{VmArea, VmBacking, VmaError,
                         PROT_READ, PROT_WRITE, MAP_PRIVATE, MAP_ANONYMOUS, MAP_STACK,
                         page_align_up};
    use crate::mm::vmm::{PAGE_PRESENT, PAGE_WRITABLE, PAGE_USER, PAGE_NO_EXECUTE};

    // Stack size for the isolated VMA.  64 KiB is far larger than any path
    // the libc child-helper can realistically push (a few hundred bytes of
    // sigaction loops + execve preamble), but small enough that leaking one
    // per posix_spawn invocation between vfork start and execve completion
    // costs at most a few hundred KiB in steady state.
    const VFORK_STACK_SIZE: u64 = 64 * 1024;

    // -- Phase 0: validate the attacker-controlled `parent_new_stack` pointer.
    //
    // `parent_new_stack` is arg2 of `clone(2)` and is fully attacker-controlled
    // from userspace.  Phase 1 below dereferences it inside a `UserGuard`
    // (SMAP-disabled) bracket, which means a kernel-VA value would let an
    // unprivileged caller read 8 bytes of arbitrary kernel memory via the
    // ABI's normal return path.  Per Intel SDM Vol. 3A §4.6 SMAP only blocks
    // userspace pointers being dereferenced WITHOUT an explicit AC toggle;
    // the kernel is responsible for input validation before any STAC.
    //
    // Per POSIX `clone(2)`, `new_stack` must reference an address in the
    // calling process's address space; per the SysV x86_64 ABI the libc
    // `__clone` preamble writes the arg word at `(%rsi)` as a 8-byte store,
    // so an 8-byte-misaligned value cannot be the genuine output of the
    // preamble and is also rejected to keep the read path well-defined.
    //
    // Refs: POSIX clone(2), Intel SDM Vol. 3A §4.6, CWE-822, CWE-200.
    if !crate::syscall::validate_user_ptr(parent_new_stack, 8) {
        return None;
    }
    if parent_new_stack & 0x7 != 0 {
        return None;
    }

    // -- Phase 1: read the helper-arg word the libc preamble pushed onto the
    // parent stack.
    //
    // We are still executing in the parent's syscall context, so the user-VA
    // `parent_new_stack` is directly readable under SMAP.  The 8-byte read
    // is what the libc `__clone` shim wrote via `mov %rcx,(%rsi)`; the child
    // will `pop %rdi` from this slot as its first user instruction.
    let arg_word: u64 = unsafe {
        let _g = crate::arch::x86_64::smap::UserGuard::new();
        core::ptr::read(parent_new_stack as *const u64)
    };

    // ── Phase 2: locate the parent's VmSpace and pick a free address range.
    //
    // Route through `find_free_stack_range` (dedicated stack-ASLR window,
    // per-process base + per-call jitter, disjoint from the general
    // mmap downward walk) rather than the bare `find_free_range`.  This
    // matches the routing in `syscall::sys_mmap` for `MAP_STACK |
    // MAP_ANONYMOUS` non-FIXED allocations and gives the vfork child's
    // isolated stack the same per-spawn entropy.  See `mm::vma::STACK_ASLR_MIN`
    // for the layout rationale.  Falls through to `find_free_range`
    // internally when the window is full, so behaviour is at least as
    // permissive as before.
    let length = page_align_up(VFORK_STACK_SIZE);
    let (parent_cr3, base) = {
        let mut procs = PROCESS_TABLE.lock();
        let space = address_space_mut(&mut procs, parent_pid)?;
        let base = space.find_free_stack_range(length)?;

        // Insert the VMA so subsequent page-faults inside the range are
        // demand-paged by the standard handler.  We also pre-map the top
        // page below (Phase 3) so the immediate `pop %rdi` succeeds without
        // ever entering the PFH.
        let vma = VmArea {
            base,
            length,
            prot: PROT_READ | PROT_WRITE,
            flags: MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK,
            backing: VmBacking::Anonymous,
            name: "[vfork-stack]",
        };
        if let Err(VmaError::Overlap) = space.insert_vma(vma) {
            // Should never happen — find_free_range just told us this range
            // was clear.  Bail rather than corrupting the VMA list.
            return None;
        }
        (space.cr3, base)
    };

    // ── Phase 3: eagerly back the top page with a fresh frame, write the
    // helper-arg word at `top - 8`, and install a writable user PTE.
    //
    // The page must be writable + user + non-executable.  We don't bother
    // pre-mapping the rest of the VMA — the PFH will allocate frames as the
    // child grows the stack downward (typical: only the top few pages get
    // touched before the child execve's).
    let top = base + length;
    let top_page_va = top - 0x1000;
    let frame = crate::mm::pmm::alloc_page()?;
    // Zero the frame and write the arg word at offset 0xff8 (== top - 8 mod 4 KiB).
    // PHYS_OFF = higher-half physical→virtual identity offset (kernel.org
    // documents this layout informally; locally it is `0xFFFF_8000_0000_0000`).
    const PHYS_OFF: u64 = 0xFFFF_8000_0000_0000;
    unsafe {
        let kva = (PHYS_OFF + frame) as *mut u8;
        core::ptr::write_bytes(kva, 0, 4096);
        core::ptr::write((kva.add(0x1000 - 8)) as *mut u64, arg_word);
    }
    // Track B (Phase 5, 2026-05-21) — record this kernel-direct-map write
    // into the stack-page provenance ring.  The write is invisible to
    // `f3-watch`'s DR0–DR3 channel because it goes through `PHYS_OFF +
    // frame`, not through the user-VA mapping.  Per Intel SDM Vol. 3B
    // §17.2.4 data-breakpoint watchpoints trap on linear-VA only.  The
    // VA we report (`top - 8`) is what the helper-arg word will appear
    // at once the PTE below is installed — the same VA the child's
    // `pop %rdi` will read it from.
    #[cfg(feature = "stack-prov")]
    crate::mm::stack_prov::record_write(
        top - 8,
        arg_word,
        crate::mm::stack_prov::SITE_VFORK_STACK_SEED,
    );
    let flags = PAGE_PRESENT | PAGE_WRITABLE | PAGE_USER | PAGE_NO_EXECUTE;
    if !crate::mm::vmm::map_page_in(parent_cr3, top_page_va, frame, flags) {
        // Map failed — free the frame and bail.  The VMA stays in the parent's
        // list and will be cleaned up at the next address-space teardown.
        crate::mm::pmm::free_page(frame);
        return None;
    }
    // Bump the page refcount so the unmap path drops it cleanly later.
    crate::mm::refcount::page_ref_inc(frame);

    crate::serial_println!(
        "[VFORK-STACK] alloc base={:#x} top={:#x} new_rsp={:#x} arg={:#x} (parent_rsp={:#x})",
        base, top, top - 8, arg_word, parent_new_stack
    );

    Some((top - 8, VforkRange { cr3: parent_cr3, base, length }))
}

/// Unmap the ranges mapped for the vfork child `tid` in the address space it
/// borrows, and forget them.  No-op for any other thread.  Call with no lock
/// held, while the child still counts as a user of that address space
/// (`live_borrower`): until its execve(2) installs the new one, or its exit
/// clears its `cr3`.
pub fn release_vfork_ranges(tid: Tid) {
    let ranges = THREAD_TABLE.lock().iter_mut().find(|t| t.tid == tid)
        .map_or((None, None), Thread::take_vfork_ranges);
    unmap_vfork_ranges(ranges);
}

/// `(stack, tls)`, as `Thread::take_vfork_ranges` returns them.
fn unmap_vfork_ranges((stack, tls): (Option<VforkRange>, Option<VforkRange>)) {
    if let Some(range) = stack {
        vfork_isolated_stack_cleanup(range);
    }
    if let Some(range) = tls {
        vfork_isolated_tls_cleanup(range);
    }
}

/// Tear down an isolated vfork-child stack VMA in the address space it was
/// created in (see [`teardown_vfork_range`]).  Safe to call multiple times.
pub fn vfork_isolated_stack_cleanup(range: VforkRange) {
    let Some((owner, unmapped)) = teardown_vfork_range(range) else {
        return;
    };

    crate::serial_println!(
        "[VFORK-STACK] cleanup parent_pid={} cr3={:#x} base={:#x} length={:#x} unmapped_pages={}",
        owner, range.cr3, range.base, range.length, unmapped
    );
}

/// Remove the records for `range` from the address space it was created in and
/// then clear the range's page-table entries, keeping the range accounted for
/// throughout.  Returns `(owner pid, pages_unmapped)`, or `None` when that
/// address space no longer has an owner, and the range is gone with it.
///
/// # Why the records must go first
///
/// With the entries cleared first, a stale record still describes the range
/// while the clear is in flight.  A concurrent demand fault on another CPU then
/// finds a covering VMA, allocates a frame, and installs an entry — which the
/// in-flight clear wipes a moment later.  Because a later access to an
/// anonymous page is served with a fresh zero-filled frame, as mmap(2)
/// specifies for MAP_ANONYMOUS, that loss is silent.  With the records removed
/// first the same fault finds nothing covering the address and takes the
/// SIGSEGV an unmapped address is supposed to produce.  The page-fault
/// handler's lookup runs under `PROCESS_TABLE`, so the removal commits before
/// any fault can observe a half-torn-down range.
///
/// # Why the lock is dropped between them, and what covers the gap
///
/// `unmap_and_free_range_in` performs a synchronous cross-CPU TLB shootdown
/// (Intel SDM Vol. 3A 4.10.4-5) and takes `mm_sem` internally; holding
/// `PROCESS_TABLE` across it reintroduces the lock-across-shootdown stall the
/// two-phase split exists to avoid.  But once the records are gone and the lock
/// is released, nothing describes the range — and address placement consults
/// the records alone, so a concurrent `mmap` in this same address space would be
/// handed a base inside it and have its entries cleared by the sweep still
/// running.  A teardown reservation covers exactly that gap: published under
/// the lock after the removal, retired once the entries are clear, and treated
/// as occupied by placement in between.
fn teardown_vfork_range(range: VforkRange) -> Option<(Pid, usize)> {
    let VforkRange { cr3, base, length } = range;
    // ── Phase 1 (lock) — drop the records, then reserve the range they
    // described, before the lock is released.
    let (owner, teardown_slot) = {
        let mut procs = PROCESS_TABLE.lock();
        let owner = space_with_cr3(&procs, cr3)?;
        let _ = procs[owner].vm_space.as_mut()?.remove_range(base, length);
        let slot = crate::mm::vma::teardown_publish(cr3, base, base.saturating_add(length));
        (procs[owner].pid, slot)
    }; // PROCESS_TABLE released here

    // ── Phase 2 (lock-free) — clear the entries and release the frames.
    #[cfg(feature = "test-mode")]
    teardown_gap_observe(cr3, base, length);
    let unmapped = crate::mm::vmm::unmap_and_free_range_in(cr3, base, length);
    crate::mm::vma::teardown_retire(teardown_slot);

    Some((owner, unmapped))
}

/// Teardowns that were about to clear entries while a record still described the
/// range — i.e. that ran the phases in the inverse order.
#[cfg(feature = "test-mode")]
static TEARDOWN_STALE_RECORD: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
/// Teardowns that were about to clear entries with the range described by
/// neither a record nor a reservation — the window placement can be handed.
#[cfg(feature = "test-mode")]
static TEARDOWN_UNACCOUNTED: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// Sample the "continuously accounted for" invariant at the only moment it is
/// falsifiable: entries are about to be cleared, so the range must be described
/// by a reservation and NOT by a record.
///
/// This exists because the end state cannot distinguish the two orders — both
/// finish with no record and no entry.  Only this instant separates them, so
/// only a sample taken here can be red on the inverse order.
///
/// `PROCESS_TABLE` is taken and released here; it is never held across the clear
/// that follows, which would reintroduce the lock-across-shootdown stall.
///
/// A reservation is absent legitimately when the slot table was full, which
/// `vma::teardown_unreserved_count` records separately — compare the two before
/// reading a non-zero `TEARDOWN_UNACCOUNTED` as an ordering defect.
#[cfg(feature = "test-mode")]
fn teardown_gap_observe(cr3: u64, base: u64, length: u64) {
    use core::sync::atomic::Ordering;
    let still_described = PROCESS_TABLE.lock().iter().filter_map(|p| p.vm_space.as_ref())
        .any(|s| s.cr3 == cr3 && s.find_vma(base).is_some());
    if still_described {
        TEARDOWN_STALE_RECORD.fetch_add(1, Ordering::Relaxed);
    }
    let reserved = crate::mm::vma::teardown_conflict(
        cr3, base, base.saturating_add(length),
    ).is_some();
    if !still_described && !reserved {
        TEARDOWN_UNACCOUNTED.fetch_add(1, Ordering::Relaxed);
    }
}

/// Times a vfork-range teardown was about to clear entries while a record still
/// described the range — the inverse-order signature.  Must stay zero.
#[cfg(feature = "test-mode")]
pub fn teardown_stale_record_count() -> u64 {
    TEARDOWN_STALE_RECORD.load(core::sync::atomic::Ordering::Relaxed)
}

/// Times a vfork-range teardown was about to clear entries with the range
/// described by nothing at all.  Must stay zero unless the reservation table
/// was full (see `vma::teardown_unreserved_count`).
#[cfg(feature = "test-mode")]
pub fn teardown_unaccounted_count() -> u64 {
    TEARDOWN_UNACCOUNTED.load(core::sync::atomic::Ordering::Relaxed)
}

/// Allocate a **minimal per-vfork-child TLS page** so that the child's
/// `%fs:0`-relative reads do not fault before `execve(2)` can install a
/// fresh image.
///
/// # Why this exists
///
/// Per the System V x86_64 ABI §3.4.2 ("Thread-Local Storage") and the ELF
/// gABI §3.5, the Variant II TLS model on x86_64 places a "thread-control
/// block" (TCB) at the address the FS segment base points to.  The first
/// 8 bytes of the TCB are required to be a self-pointer: every TLS-relative
/// helper in libc starts by issuing `mov %fs:0,%REG` to materialise the
/// TCB address.  See also Intel SDM Vol. 3A §3.4.4 for `FS_BASE` / `GS_BASE`
/// segmentation semantics in 64-bit mode.
///
/// `CLONE_VM|CLONE_VFORK` children inherit `tls_base = 0` (set by
/// `fork_process_share_vm`).  This is the safer choice for stack-protector
/// canary isolation — see the comment on the Thread initializer there —
/// but it leaves the child unable to read its own TCB.  The first thing
/// the `posix_spawn(3)` child helper does after the `clone(2)` syscall
/// returns is invoke `close(2)` to drop the parent-pipe write fd; per
/// POSIX, `close(3)` is a cancellation point, so the libc routes through
/// its cancellable-syscall wrapper which reads `%fs:0` to materialise the
/// thread pointer.  With `tls_base == 0` that first deref faults at VA 0.
///
/// # What this helper does
///
/// 1. Allocates a 4 KiB anonymous VMA in the shared address space.
/// 2. Backs it with a fresh, zeroed page.  Zeroed bytes give the child a
///    safe-by-default TCB: a 0 canary at `%fs:0x28`, a 0 cancel flag, etc.
///    None of those values aliases the parent's, so the `tls_base = 0`
///    invariant's intent (no canary leakage from the parent's TLS) is
///    preserved.
/// 3. Writes the TCB self-pointer at offset 0 — the ABI-required field
///    every libc-TLS read starts with.
/// 4. Writes the per-thread cancel-state byte at offset 64 to a non-zero
///    value so the cancellable-syscall wrapper short-circuits to the raw
///    `__syscall(2)` path — matching the parent's own behaviour, which
///    already called `pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, …)`
///    around the `clone(2)` per POSIX `posix_spawn(3)`.
/// 5. Maps the page with PRESENT|WRITABLE|USER|NX into the parent's CR3 so
///    the child (which runs on `parent_cr3`) can read and write it without
///    invoking the page-fault handler.
/// 6. Returns the base VA (== TCB self-pointer value).  The caller stores
///    it in `Thread.tls_base` and the user-mode entry path writes it to
///    `FS_BASE` (MSR `0xC000_0100`) before IRETQ to Ring 3.
///
/// # Why this is safe vs. the canary-isolation goal
///
/// The original `tls_base = 0` choice existed to guarantee the child could
/// NOT read the parent's canary at `%fs:0x28`.  Routing the child's
/// FS.base to a fresh, zero-initialised page achieves the same isolation:
/// byte 0x28 of the new page is 0, not the parent's canary.  An
/// SSP-instrumented function inside the child pushes 0 to its frame in
/// prologue and compares against 0 in epilogue — canary self-consistent
/// within the child.  The parent never reads this page because (a) the
/// parent is blocked in `vfork(2)` until the child execs/exits, and (b)
/// on resume the parent's FS.base is its own (unchanged) TCB.
///
/// # Cleanup
///
/// The range is recorded on `Thread.vfork_isolated_tls` and unmapped together
/// with `vfork_isolated_stack`, by `release_vfork_ranges()`.
///
/// # References
///
/// * POSIX `vfork(2)` / `posix_spawn(3)` / `pthread_setcancelstate(3)`
/// * System V x86_64 ABI §3.4.2 (TLS / Variant II)
/// * ELF gABI §3.5 (Thread-local storage)
/// * Intel SDM Vol. 3A §3.4.4 (FS / GS segment base in 64-bit mode)
/// * Intel SDM Vol. 3A §4.6 (SMAP semantics)
pub fn alloc_vfork_child_tls(parent_pid: Pid) -> Option<u64> {
    use crate::mm::vma::{VmArea, VmBacking, VmaError,
                         PROT_READ, PROT_WRITE, MAP_PRIVATE, MAP_ANONYMOUS,
                         page_align_up};
    use crate::mm::vmm::{PAGE_PRESENT, PAGE_WRITABLE, PAGE_USER, PAGE_NO_EXECUTE};

    // One 4 KiB page is sufficient: the runtime TCB plus the handful of
    // bytes the cancellable-syscall path reads (`%fs:0` plus single-byte
    // fields near `+0x40`) all live within the first page.  The child
    // never enters the standard `__init_tls` block expansion before
    // `execve(2)` — execve installs a fresh image that runs its own
    // libc-init sequence.
    const VFORK_TLS_SIZE: u64 = 4096;

    // Cancel-state byte position inside the TCB.  Per POSIX
    // `pthread_setcancelstate(3)` and the SysV `<pthread.h>` ABI, the
    // `canceldisable` member of a `struct pthread` lands at byte offset 64
    // after `self`, `dtv`, `prev`, `next`, `sysinfo`, `canary` (6×8 = 48)
    // and the implementation-internal `tid`, `errno_val`, `detach_state`,
    // `cancel` (4×4 = 16).  PTHREAD_CANCEL_DISABLE == 1 per POSIX.
    const TCB_CANCELDISABLE_OFFSET: usize = 64;
    const PTHREAD_CANCEL_DISABLE: u8 = 1;

    let length = page_align_up(VFORK_TLS_SIZE);

    // ── Phase 1: locate the parent's VmSpace and find a free range.
    let (parent_cr3, base) = {
        let mut procs = PROCESS_TABLE.lock();
        let space = address_space_mut(&mut procs, parent_pid)?;
        let base = space.find_free_range(length)?;

        let vma = VmArea {
            base,
            length,
            prot: PROT_READ | PROT_WRITE,
            flags: MAP_PRIVATE | MAP_ANONYMOUS,
            backing: VmBacking::Anonymous,
            name: "[vfork-tls]",
        };
        if let Err(VmaError::Overlap) = space.insert_vma(vma) {
            return None;
        }
        (space.cr3, base)
    };

    // ── Phase 2: allocate the backing frame, zero it, and lay down the
    // minimal TCB: self-pointer at offset 0; cancel-state byte at offset 64.
    let frame = crate::mm::pmm::alloc_page()?;
    const PHYS_OFF: u64 = 0xFFFF_8000_0000_0000;
    unsafe {
        let kva = (PHYS_OFF + frame) as *mut u8;
        core::ptr::write_bytes(kva, 0, 4096);
        core::ptr::write(kva as *mut u64, base);
        *kva.add(TCB_CANCELDISABLE_OFFSET) = PTHREAD_CANCEL_DISABLE;
    }
    // Track B (Phase 5, 2026-05-21) — record the TCB self-pointer write
    // and the cancel-disable byte write into the stack-prov ring.  The
    // VA reported for the self-pointer is `base` (where the TLS page is
    // about to be mapped); for the byte write we report
    // `base + TCB_CANCELDISABLE_OFFSET`.  See `mm/stack_prov.rs` for the
    // direct-map blind-spot rationale.
    #[cfg(feature = "stack-prov")]
    {
        crate::mm::stack_prov::record_write(
            base, base, crate::mm::stack_prov::SITE_VFORK_TLS_INIT,
        );
        crate::mm::stack_prov::record_write(
            base + TCB_CANCELDISABLE_OFFSET as u64,
            PTHREAD_CANCEL_DISABLE as u64,
            crate::mm::stack_prov::SITE_VFORK_TLS_INIT,
        );
    }

    let flags = PAGE_PRESENT | PAGE_WRITABLE | PAGE_USER | PAGE_NO_EXECUTE;
    if !crate::mm::vmm::map_page_in(parent_cr3, base, frame, flags) {
        crate::mm::pmm::free_page(frame);
        if let Some(space) = address_space_mut(&mut PROCESS_TABLE.lock(), parent_pid) {
            let _ = space.remove_range(base, length);
        }
        return None;
    }
    crate::mm::refcount::page_ref_inc(frame);

    crate::serial_println!(
        "[VFORK-TLS] alloc parent_pid={} cr3={:#x} base={:#x} length={:#x} \
         self_ptr={:#x} canceldisable_off={} canceldisable=1",
        parent_pid, parent_cr3, base, length, base, TCB_CANCELDISABLE_OFFSET
    );

    Some(base)
}

/// Tear down the per-vfork-child TLS page.  Symmetric to
/// `vfork_isolated_stack_cleanup`; safe to call multiple times.
pub fn vfork_isolated_tls_cleanup(range: VforkRange) {
    let Some((owner, unmapped)) = teardown_vfork_range(range) else {
        return;
    };

    crate::serial_println!(
        "[VFORK-TLS] cleanup parent_pid={} cr3={:#x} base={:#x} length={:#x} unmapped_pages={}",
        owner, range.cr3, range.base, range.length, unmapped
    );
}

/// Apply `CLONE_CLEAR_SIGHAND` semantics to a process's signal-action table.
///
/// Per `clone3(2)`: every signal whose current handler is not `SIG_IGN` is
/// reset to `SIG_DFL`.  `SIG_IGN` is preserved.
///
/// Returns `true` if the process was found and modified; `false` otherwise.
pub fn clear_sighand(pid: Pid) -> bool {
    let mut procs = PROCESS_TABLE.lock();
    let state = procs.iter_mut().find(|p| p.pid == pid).and_then(|p| p.signal_state.as_mut());
    let Some(ss) = state else { return false };
    ss.reset_caught_for_pid(pid);
    true
}

/// Create a vfork child: new process (new PID) sharing the parent's address space.
///
/// Unlike `fork_process` (CoW clone), this shares the parent's CR3 directly.
/// The child MUST call execve() or _exit() — writing to shared memory is
/// undefined behavior (but works in practice for the vfork+exec pattern).
///
/// Linux equivalent: copy_process() with CLONE_VM flag.
pub fn vfork_process(parent_pid: Pid, parent_tid: Tid, parent_regs: &ForkUserRegs) -> Option<(Pid, Tid)> {
    let child_pid = NEXT_PID.fetch_add(1, Ordering::Relaxed);
    let child_tid = NEXT_TID.fetch_add(1, Ordering::Relaxed);

    let (stack_base, stack_top) = alloc_kernel_stack()?;
    let kstack_span = stack_top - stack_base; // honest span (may be 4 KiB)

    // Copy parent's file descriptors and credentials.
    let (fds, cwd, parent_name, parent_cr3, parent_tls_base,
         parent_linux_abi, parent_pgid, parent_sid, parent_exe_path) = {
        let procs = PROCESS_TABLE.lock();
        let parent = procs.iter().find(|p| p.pid == parent_pid)?;
        let fds = copy_descriptors(parent);
        let cwd = parent.cwd.clone();
        let name = parent.name;
        (fds, cwd, name, parent.cr3, 0u64, parent.linux_abi, parent.pgid, parent.sid,
         parent.exe_path.clone())
    };

    // Bump socket fd refcounts for the duplicated table (same rationale as
    // fork_process — POSIX.1-2017 §2.14 / man 2 fork).
    inc_socket_refs_for_fork(&fds);
    // And pipe fd refcounts.
    inc_pipe_refs_for_fork(&fds);
    // And eventfd and inotify references (see `inc_slot_refs_for_fork`).
    inc_slot_refs_for_fork(&fds);

    // Get parent's TLS base from thread struct.
    let parent_tls = {
        let threads = THREAD_TABLE.lock();
        threads.iter().find(|t| t.tid == parent_tid)
            .map(|t| t.tls_base).unwrap_or(0)
    };

    // Read user RIP/RSP from parent's kernel stack (syscall frame).
    let (user_rip, user_rsp) = {
        let threads = THREAD_TABLE.lock();
        if let Some(pt) = threads.iter().find(|t| t.tid == parent_tid) {
            if pt.kernel_stack_base > 0 && pt.kernel_stack_size > 0 {
                let kstack_top = pt.kernel_stack_base + pt.kernel_stack_size;
                // syscall_entry layout: offset -16 = user RIP, -24 = user RSP
                unsafe {
                    let rip = *((kstack_top - 16) as *const u64);
                    let rsp = *((kstack_top - 24) as *const u64);
                    (rip, rsp)
                }
            } else { (0, 0) }
        } else { (0, 0) }
    };

    // The parent called clone() via glibc's __clone wrapper. The child's user_rip
    // from get_user_rip() points to the instruction AFTER the `syscall` in __clone:
    //   syscall            ; ← parent was here
    //   test rax, rax      ; ← user_rip points here (saved by SYSCALL hardware)
    //   jl .error
    //   je .child           ; ← child path: pop rax; pop rdi; call *rax (WRONG for vfork!)
    //   ret                 ; ← parent path: return to caller with RAX=child_pid
    //
    // The child path expects fn/arg on the stack (pushed by __clone's prologue).
    // But for vfork, the child shares the parent's stack which has no fn/arg.
    // Calling *rax would jump to garbage → crash.
    //
    // FIX: Skip the child path entirely. Set user_rip to the `ret` instruction
    // (parent return path). The child returns from clone() to the caller with
    // RAX=0, and the caller (Firefox) checks RAX to know it's the child.
    //
    // Layout: test(3B) + jl(2B) + je(2B) = 7 bytes from user_rip to ret.
    let child_rip = user_rip + 7; // skip test;jl;je → land on `ret`

    crate::serial_println!(
        "[VFORK] child PID {} CR3={:#x} rip={:#x}(+7={:#x}) rsp={:#x} tls={:#x}",
        child_pid, parent_cr3, user_rip, child_rip, user_rsp, parent_tls
    );

    // Build the fork child's kernel stack with pre-built IRETQ frame.
    // Child uses parent's RSP (shared address space). The child's `ret` from
    // clone() pops the correct return address from the parent's stack frame.
    // Note: the child may corrupt the parent's stack canary (causing "stack
    // smashing detected" in the child), but the parent continues fine.
    let initial_rsp = thread::init_fork_child_stack(
        stack_top, child_rip, user_rsp, parent_tls, parent_regs,
    );

    // Use the normal thread_entry_trampoline → user_mode_bootstrap path.
    // user_mode_bootstrap handles CR3 switch, TSS.RSP0, TLS, then IRETQ.
    // This avoids the ret_from_fork_asm CR3-skip bug.
    let initial_rsp = thread::init_thread_stack(
        stack_top, crate::proc::usermode::user_mode_bootstrap as *const () as u64,
    );

    let context = CpuContext {
        rsp: initial_rsp,
        rbp: 0,
        rbx: crate::proc::usermode::user_mode_bootstrap as *const () as u64,
        r12: 0, r13: 0, r14: 0, r15: 0,
        rflags: 0x202,
        cr3: parent_cr3,
    };

    let mut child_name = [0u8; 64];
    let name_len = parent_name.iter().position(|&b| b == 0).unwrap_or(parent_name.len()).min(57);
    child_name[..name_len].copy_from_slice(&parent_name[..name_len]);
    let suffix = b".vfork";
    let suf_len = suffix.len().min(64 - name_len);
    child_name[name_len..name_len+suf_len].copy_from_slice(&suffix[..suf_len]);

    let thread_name = [0u8; 32]; // set by push_user_thread

    let child_proc = Process {
        pid: child_pid,
        parent_pid,
        name: child_name,
        state: ProcessState::Active,
        cr3: parent_cr3, // SHARED with parent
        threads: Vec::from([child_tid]),
        exit_code: 0,
        file_descriptors: fds,
        cwd,
        uid: 0, gid: 0, euid: 0, egid: 0,
        pgid: parent_pgid, sid: parent_sid, did_exec: false,
        no_new_privs: false,
        cap_permitted: 0, cap_effective: 0,
        rlimits_soft: default_rlimits(),
        supplementary_groups: Vec::new(),
        umask: 0o022,
        vm_space: None, // No VmSpace — shares parent's page tables directly
        signal_state: Some(signal_state_for_child(parent_pid)),
        linux_abi: parent_linux_abi,
        handle_table: Some(crate::ob::handle::HandleTable::new()),
        subsystem: crate::win32::SubsystemType::Native,
        token_id: None,
        // vfork child inherits the parent's executable identity until exec(2);
        // see fork_process for rationale (POSIX clone(2)/fork(2)).
        exe_path: parent_exe_path,
        epoll_sets: alloc::vec::Vec::new(),
        auxv: Vec::new(),
        envp: Vec::new(),
        info: ProcInfo::starting_now(),
        alarm_deadline_ticks: 0,
        alarm_interval_ticks: 0,
        pdeath_signal: 0,
        term_signal: 0,
    };

    let child_thread = Thread {
        tid: child_tid,
        pid: child_pid,
        state: ThreadState::Ready, // Ready immediately (parent blocks itself)
        context: alloc::boxed::Box::new(context),
        kernel_stack_base: stack_base,
        kernel_stack_size: kstack_span,
        wake_tick: u64::MAX,
        wait_class: WaitClass::Uninterruptible,
        name: thread_name,
        cpu_time: cputime::ThreadTime::starting_now(),
        exit_code: 0,
        fpu_state: None,
        user_entry_rip: child_rip, // skip clone child path → land on `ret`
        user_entry_rsp: user_rsp,  // parent's stack (shared vfork)
        priority: PRIORITY_NORMAL,
        base_priority: PRIORITY_NORMAL,
        tls_base: parent_tls,
        cpu_affinity: None,
        last_cpu: 0,
        first_run: true,  // Goes through user_mode_bootstrap (handles CR3, TSS, TLS)
        ready_since_tick: 0,
        mirror_slot: None,
        ctx_rsp_valid: alloc::boxed::Box::new(core::sync::atomic::AtomicBool::new(true)),
        clear_child_tid: 0,
        fork_user_regs: *parent_regs,
        vfork_parent_tid: None,
        gs_base: 0,
        robust_list_head: 0,
        robust_list_len: 0,
        vfork_isolated_stack: None,
        vfork_isolated_tls: None,
        vfork_teardown_pending: false,
        idle_role: IdleRole::None,
    };

    #[cfg(feature = "test-mode")]
    exit_test_hook::group_exit_at(exit_test_hook::AT_CLONE_VM_READY);
    if !publish_borrower(child_proc, child_thread) {
        return None;
    }
    note_if_emergency_kstack(child_pid, child_tid, stack_base, kstack_span);
    note_kstack_alloc(child_pid, child_tid, stack_base, kstack_span);

    Some((child_pid, child_tid))
}

/// Redirect a newly-spawned process's stdout (fd=1) and stderr (fd=2) to
/// the write-end of an anonymous pipe.  Call this immediately after
/// `create_user_process_with_args` returns, before the first scheduler tick
/// lets the child run.
///
/// The caller owns the pipe's read-end and must close it when done
/// (via `crate::ipc::pipe::pipe_close_reader`).
pub fn attach_stdout_pipe(pid: Pid, pipe_id: u64) {
    let write_fd = crate::vfs::FileDescriptor::pipe_write_end(pipe_id);
    // Also increment writers count so the pipe stays alive while both
    // fd=1 and fd=2 hold a reference.
    crate::ipc::pipe::pipe_add_writer(pipe_id);

    let mut procs = PROCESS_TABLE.lock();
    if let Some(proc) = procs.iter_mut().find(|p| p.pid == pid) {
        while proc.file_descriptors.len() <= 2 {
            proc.file_descriptors.push(None);
        }
        proc.file_descriptors[1] = Some(write_fd.clone());
        proc.file_descriptors[2] = Some(write_fd);
    }
}

/// Mark the initial thread of a process as Ready so the scheduler can run it.
///
/// Used together with `create_kernel_process_suspended` (or
/// `create_user_process_with_args_blocked`) to allow the caller to perform
/// setup (e.g. attaching pipe fds) before the thread can be scheduled.
pub fn unblock_process(pid: Pid) {
    let mut threads = THREAD_TABLE.lock();
    if let Some(t) = threads.iter_mut().find(|t| t.pid == pid && t.state == ThreadState::Blocked) {
        t.state = ThreadState::Ready;
    }
}

/// Which children a wait call is interested in (POSIX.1-2017 waitpid(),
/// "pid" argument; waitid() idtype/id).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitSelector {
    /// The child whose process ID is this value.
    Pid(Pid),
    /// Any child.
    Any,
    /// Any child whose process group ID equals the caller's.
    CallerGroup,
    /// Any child whose process group ID is this value.
    Group(u32),
}

impl WaitSelector {
    /// Decode a wait4(2)/waitpid(2) `pid` argument: `> 0` that child, `-1` any
    /// child, `0` any child in the caller's process group, `< -1` any child in
    /// process group `-pid`.
    pub fn from_wait4(pid: i32) -> Self {
        match pid {
            p if p > 0 => WaitSelector::Pid(p as Pid),
            -1 => WaitSelector::Any,
            0 => WaitSelector::CallerGroup,
            // `-pid` cannot overflow: i32::MIN is rejected by the caller
            // (ESRCH), and every other negative value negates into range.
            p => WaitSelector::Group(p.unsigned_abs()),
        }
    }

    fn matches(self, child: &Process, caller_pgid: Option<u32>) -> bool {
        match self {
            WaitSelector::Pid(pid) => child.pid == pid,
            WaitSelector::Any => true,
            WaitSelector::CallerGroup => Some(child.pgid) == caller_pgid,
            WaitSelector::Group(g) => child.pgid == g,
        }
    }
}

/// How a reaped (or, with WNOWAIT, inspected) child ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChildExit {
    pub pid: Pid,
    /// Value passed to exit(2)/exit_group(2) (kernel-internal codes for a
    /// signal death; meaningful only when `term_signal == 0`).
    pub exit_code: i32,
    /// Terminating signal, or 0 for a normal exit.
    pub term_signal: u8,
    /// Real user ID of the child (waitid(2) `si_uid`).
    pub uid: u32,
}

impl ChildExit {
    /// The status word wait4(2) stores through `wstatus`, in the encoding the
    /// <sys/wait.h> macros decode: a normal exit carries the low 8 bits of the
    /// exit status in bits 8..15 (WIFEXITED / WEXITSTATUS); a signal death
    /// carries the signal number in bits 0..6 (WIFSIGNALED / WTERMSIG).
    pub fn wait_status(&self) -> i32 {
        if self.term_signal != 0 {
            (self.term_signal & 0x7f) as i32
        } else {
            (self.exit_code & 0xff) << 8
        }
    }

    /// waitid(2) `(si_code, si_status)`: `(CLD_EXITED, exit status)` or
    /// `(CLD_KILLED, signal number)`.
    pub fn siginfo_code_status(&self) -> (i32, i32) {
        const CLD_EXITED: i32 = 1;
        const CLD_KILLED: i32 = 2;
        if self.term_signal != 0 {
            (CLD_KILLED, self.term_signal as i32)
        } else {
            (CLD_EXITED, self.exit_code & 0xff)
        }
    }
}

/// A state change of a live child that its parent may collect with WUNTRACED,
/// WSTOPPED or WCONTINUED (POSIX.1-2017 waitpid(), waitid()).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(feature = "test-mode"), allow(dead_code))] // see `post_child_event`
pub enum ChildEvent {
    /// Stopped by this signal.
    Stopped(u8),
    /// Continued by SIGCONT.
    Continued,
}

impl ChildEvent {
    /// The wait4(2) status word: WIFSTOPPED with WSTOPSIG in bits 8..15, or
    /// WIFCONTINUED.
    fn wait_status(self) -> i32 {
        match self {
            ChildEvent::Stopped(sig) => (sig as i32) << 8 | 0x7f,
            ChildEvent::Continued => 0xffff,
        }
    }

    /// waitid(2) `(si_code, si_status)`: `(CLD_STOPPED, stop signal)` or
    /// `(CLD_CONTINUED, SIGCONT)`.
    fn siginfo_code_status(self) -> (i32, i32) {
        const CLD_STOPPED: i32 = 5;
        const CLD_CONTINUED: i32 = 6;
        match self {
            ChildEvent::Stopped(sig) => (CLD_STOPPED, sig as i32),
            ChildEvent::Continued => (CLD_CONTINUED, crate::signal::SIGCONT as i32),
        }
    }
}

/// A live child with a stop or continue to report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChildChange {
    pub pid: Pid,
    /// Real user ID (waitid(2) `si_uid`).
    pub uid: u32,
    pub event: ChildEvent,
}

/// What a wait call reports about one child.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChildReport {
    /// It terminated.
    Exited(ChildExit),
    /// It is alive, and stopped or continued.
    Changed(ChildChange),
}

impl ChildReport {
    /// The child, and its real user ID (waitid(2) `si_pid`, `si_uid`).
    pub fn pid_uid(&self) -> (Pid, u32) {
        match *self {
            ChildReport::Exited(c) => (c.pid, c.uid),
            ChildReport::Changed(c) => (c.pid, c.uid),
        }
    }

    /// The status word wait4(2) stores through `wstatus`.
    pub fn wait_status(&self) -> i32 {
        match self {
            ChildReport::Exited(c) => c.wait_status(),
            ChildReport::Changed(c) => c.event.wait_status(),
        }
    }

    /// waitid(2) `(si_code, si_status)`.
    pub fn siginfo_code_status(&self) -> (i32, i32) {
        match self {
            ChildReport::Exited(c) => c.siginfo_code_status(),
            ChildReport::Changed(c) => c.event.siginfo_code_status(),
        }
    }
}

/// What a child scan reports and whether it reaps (wait4/waitid `options`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitMode {
    /// Report terminated children (WEXITED; always set for wait4/waitpid).
    /// Without it only stop/continue events are wanted, and a terminated
    /// child is no longer an eligible child at all: it can never stop or
    /// continue again (POSIX.1-2017 waitid()).
    pub exited: bool,
    /// Report children that stopped (WUNTRACED, WSTOPPED).
    pub stopped: bool,
    /// Report children that continued (WCONTINUED).
    pub continued: bool,
    /// Take the report: reap a terminated child, forget a stop or continue
    /// (false for waitid WNOWAIT, which leaves it to be reported again).
    pub consume: bool,
}

impl WaitMode {
    /// wait4/waitpid without options: report and reap terminated children.
    pub const REAP: WaitMode =
        WaitMode { exited: true, stopped: false, continued: false, consume: true };

    fn wants(self, event: ChildEvent) -> bool {
        match event {
            ChildEvent::Stopped(_) => self.stopped,
            ChildEvent::Continued => self.continued,
        }
    }
}

/// Result of one scan of the caller's children.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitScan {
    /// A terminated child matched; it has been reaped unless the scan was
    /// asked not to consume it (WNOWAIT).
    Reaped(ChildExit),
    /// None has terminated, but a matching child stopped or continued; the
    /// event has been cleared unless the scan was asked not to consume it.
    Changed(ChildChange),
    /// At least one child matches but none has anything to report yet.
    NotYet,
    /// No child matches the selector at all (ECHILD).
    NoChild,
}

/// Wait for a child process to exit (reap a zombie) — kernel-internal form.
///
/// `parent_pid`: the calling process.
/// `wait_pid`: specific PID to wait for, or any negative value for any child.
///
/// Returns `Some((child_pid, exit_code))` if a zombie child is found, or `None`.
pub fn waitpid(parent_pid: Pid, wait_pid: i64) -> Option<(Pid, i32)> {
    let selector = if wait_pid < 0 { WaitSelector::Any } else { WaitSelector::Pid(wait_pid as Pid) };
    match wait_child(parent_pid, selector, WaitMode::REAP) {
        WaitScan::Reaped(c) => Some((c.pid, c.exit_code)),
        // REAP asks for no stop or continue.
        WaitScan::Changed(_) | WaitScan::NotYet | WaitScan::NoChild => None,
    }
}

/// Scan `parent_pid`'s children for one matching `selector` that has
/// terminated or, if none has, for one with a stop or continue `mode` asks for.
/// With `mode.consume` a terminated child is reaped (its process entry and
/// threads removed) and a stop or continue is cleared, the child living on;
/// without it (waitid WNOWAIT) it is only reported and stays waitable.
/// Distinguishes "no matching child" (ECHILD) from "matching children, nothing
/// to report yet" so callers never have to guess.  Without `mode.exited`
/// terminated children are neither reported nor counted, so the scan is
/// `NotYet` while a matching child is alive and `NoChild` otherwise.
pub fn wait_child(parent_pid: Pid, selector: WaitSelector, mode: WaitMode) -> WaitScan {
    // Step 1: Find and remove zombie child from PROCESS_TABLE.
    // Collect thread TIDs while we have the lock, but do NOT lock THREAD_TABLE
    // simultaneously — that causes ABBA deadlocks on SMP.
    let (child_pid, exit, thread_tids) = {
        let mut procs = PROCESS_TABLE.lock();

        let caller_pgid = procs.iter().find(|p| p.pid == parent_pid).map(|p| p.pgid);
        let mut any_match = false;
        let mut zombie_idx = None;
        let mut changed = None;
        for (i, p) in procs.iter().enumerate() {
            if p.parent_pid != parent_pid || p.pid == parent_pid
                || !selector.matches(p, caller_pgid)
                || (p.state == ProcessState::Zombie && !mode.exited)
            {
                continue;
            }
            any_match = true;
            if p.state == ProcessState::Zombie {
                zombie_idx = Some(i);
                break;
            }
            // A child on its way out reports its end next, nothing before it.
            if changed.is_none() && !p.state.is_terminating() {
                changed = p.signal_state.as_ref()
                    .and_then(|ss| ss.child_event)
                    .filter(|&event| mode.wants(event))
                    .map(|event| (i, event));
            }
        }
        let idx = match (zombie_idx, changed) {
            (Some(i), _) => i,
            (None, Some((i, event))) => {
                let child = &mut procs[i];
                if mode.consume {
                    if let Some(ss) = child.signal_state.as_mut() {
                        ss.child_event = None;
                    }
                }
                return WaitScan::Changed(ChildChange { pid: child.pid, uid: child.uid, event });
            }
            (None, None) if any_match => return WaitScan::NotYet,
            (None, None) => return WaitScan::NoChild,
        };

        let child = &procs[idx];
        let pid = child.pid;
        let exit = ChildExit {
            pid,
            exit_code: child.exit_code,
            term_signal: child.term_signal,
            uid: child.uid,
        };
        if !mode.consume {
            return WaitScan::Reaped(exit);
        }
        let tids: Vec<Tid> = child.threads.clone();
        #[cfg(feature = "test-mode")]
        exit_test_hook::reaped(pid, child.vm_space.is_some());

        // Remove the child process entry.
        procs.remove(idx);

        (pid, exit, tids)
    }; // PROCESS_TABLE lock dropped

    // Step 2: hand the child's threads to the scheduler's reaper rather than
    // dropping their records here.  `sched::reap_dead_threads_sched` removes a
    // Dead record once no CPU is on its kernel stack and releases that stack
    // through the dead-stack cache or the gated free quarantine; removing the
    // record here instead would bypass both, so the kernel stack would never be
    // freed.  A zombie's threads are normally already Dead; the one that
    // published the Zombie state may still be on its way out, and is marked
    // Dead here, as `exit_group` does for an exiting group's siblings.
    {
        let mut threads = THREAD_TABLE.lock();
        for t in threads.iter_mut().filter(|t| thread_tids.contains(&t.tid)) {
            mark_dead_by_other(t);
        }
    }

    // Free per-process metrics slot so the PID can be reused.
    proc_metrics::unregister(child_pid);

    crate::serial_println!(
        "[PROC] waitpid: reaped PID {} (exit_code={} term_signal={})",
        child_pid, exit.exit_code, exit.term_signal
    );

    WaitScan::Reaped(exit)
}

/// Flip every thread of `parent_pid` that is parked in wait4/waitid back to
/// Ready so it rescans its children.  The exit paths do this inline; this is
/// for the few places that mark a process Zombie directly, and for a child that
/// stops or continues (`post_child_event`).  Takes THREAD_TABLE only — call with
/// PROCESS_TABLE released.
pub fn wake_child_waiters(parent_pid: Pid) {
    let mut threads = THREAD_TABLE.lock();
    for t in threads.iter_mut() {
        if t.pid == parent_pid && t.state == ThreadState::Blocked
            && t.wake_tick == WAIT_CHILD_SENTINEL
        {
            t.state = ThreadState::Ready;
        }
    }
}

/// Record that `pid` has stopped or continued and tell its parent: threads
/// parked in wait4/waitid rescan their children, and SIGCHLD is generated unless
/// the parent's SIGCHLD action has SA_NOCLDSTOP (POSIX.1-2017 sigaction()).  A
/// new event replaces one that was not collected.  A process that has begun to
/// terminate reports only its end, so nothing is recorded for it.
///
/// The event is written under PROCESS_TABLE and the waiters are woken under
/// THREAD_TABLE afterwards, as at a child's exit; `syscall::wait_child_round`
/// says why no wake-up is lost.  Call with no lock held.
///
/// Nothing in the kernel stops a process yet, so only the test suite calls this.
#[cfg_attr(not(feature = "test-mode"), allow(dead_code))]
pub fn post_child_event(pid: Pid, event: ChildEvent) {
    use crate::signal::{SA_NOCLDSTOP, SIGCHLD};
    let (parent_pid, send_sigchld) = {
        let mut procs = PROCESS_TABLE.lock();
        let Some(child) = procs.iter_mut().find(|p| p.pid == pid && !p.state.is_terminating())
        else { return };
        let Some(ss) = child.signal_state.as_mut() else { return };
        ss.child_event = Some(event);
        let parent_pid = child.parent_pid;
        let wants_signal = procs.iter().find(|p| p.pid == parent_pid)
            .and_then(|p| p.signal_state.as_ref())
            .map_or(false, |ss| ss.action_flags[SIGCHLD as usize] & SA_NOCLDSTOP == 0);
        (parent_pid, wants_signal)
    };
    wake_child_waiters(parent_pid);
    if send_sigchld {
        let _ = crate::signal::kill(parent_pid, SIGCHLD);
    }
}

/// `wake_tick` value marking a thread parked in wait4/waitid for a child state
/// change.  Never a real deadline: the scheduler's timed-wake scan skips it, so
/// only a child's exit (or `wake_child_waiters`) makes the thread runnable.
pub const WAIT_CHILD_SENTINEL: u64 = u64::MAX - 1;

/// Count how many threads in `THREAD_TABLE` still belong to `pid`, and how
/// many of those are not yet `Dead`.  Returns `(total, live)`.
///
/// A crash-recovery supervisor uses this to confirm a crashed process is fully
/// torn down before relaunch: `(0, 0)` means the thread group has been reaped
/// (every Dead thread freed by `sched::reap_dead_threads_sched`); a non-zero
/// `total` with `live == 0` means teardown is complete and only stale Dead
/// slots await the reaper; `live > 0` means siblings are still draining.
///
/// Uses `try_lock` so a momentarily-contended `THREAD_TABLE` (e.g. the AP is
/// mid-`exit_group`) never stalls the caller — it returns `None` and the
/// caller retries next tick.  This is the bounded, wedge-immune query the
/// supervisor's pre-relaunch drain loop is built on.
pub fn process_thread_counts(pid: Pid) -> Option<(usize, usize)> {
    let threads = THREAD_TABLE.try_lock()?;
    let mut total = 0usize;
    let mut live = 0usize;
    for t in threads.iter().filter(|t| t.pid == pid) {
        total += 1;
        if t.state != ThreadState::Dead {
            live += 1;
        }
    }
    Some((total, live))
}

/// Assign an access token to a process by PID.
pub fn assign_token(pid: u64, token_id: u64) {
    let mut procs = PROCESS_TABLE.lock();
    if let Some(p) = procs.iter_mut().find(|p| p.pid == pid) {
        p.token_id = Some(token_id);
    }
}

/// Set the priority of a thread by TID.
/// Returns the previous priority, or `None` if the thread doesn't exist.
pub fn set_thread_priority(tid: Tid, priority: u8) -> Option<u8> {
    let priority = priority.min(PRIORITY_MAX);
    let mut threads = THREAD_TABLE.lock();
    if let Some(t) = threads.iter_mut().find(|t| t.tid == tid) {
        let prev = t.priority;
        t.priority = priority;
        t.base_priority = priority;
        Some(prev)
    } else {
        None
    }
}

/// Get the priority of a thread by TID.
pub fn get_thread_priority(tid: Tid) -> Option<u8> {
    let threads = THREAD_TABLE.lock();
    threads.iter().find(|t| t.tid == tid).map(|t| t.priority)
}

/// Wait for a thread to exit.  Blocks the caller until the target thread
/// is in the Dead state.  Returns the exit code.
///
/// Uses true blocking via short sleeps and re-checking.
pub fn thread_join(target_tid: Tid) -> Option<i64> {
    loop {
        {
            let threads = THREAD_TABLE.lock();
            if let Some(t) = threads.iter().find(|t| t.tid == target_tid) {
                if t.state == ThreadState::Dead {
                    return Some(t.exit_code);
                }
            } else {
                return None; // thread doesn't exist (already reaped)
            }
        }
        // Sleep briefly (5 ticks = 50ms) and re-check.
        sleep_ticks(5);
    }
}

// ── TLS (Thread-Local Storage) ──────────────────────────────────────────────

/// MSR for FS base address (per-thread TLS).
const IA32_FS_BASE: u32 = 0xC000_0100;
/// MSR for GS base address (per-CPU data).
const IA32_GS_BASE: u32 = 0xC000_0101;
/// MSR for kernel GS base (swapped with SWAPGS).
const IA32_KERNEL_GS_BASE: u32 = 0xC000_0102;

/// Size of the per-thread TLS area in bytes.
pub const TLS_SIZE: usize = 256;

/// Allocate a TLS area for the given thread and set its FS base.
/// Returns the base address, or None on allocation failure.
pub fn alloc_tls(tid: Tid) -> Option<u64> {
    let pages = (TLS_SIZE + 4095) / 4096;
    let base = crate::mm::pmm::alloc_pages(pages)?;
    // Zero the area.
    unsafe {
        core::ptr::write_bytes(base as *mut u8, 0, TLS_SIZE);
    }
    let mut threads = THREAD_TABLE.lock();
    if let Some(t) = threads.iter_mut().find(|t| t.tid == tid) {
        t.tls_base = base;
    }
    Some(base)
}

/// Write the FS base MSR (per-thread TLS pointer).
///
/// # Safety
/// Must only be called with a valid virtual address.
pub unsafe fn write_fs_base(base: u64) {
    // FS_BASE-trace probe: record (old_fs, new_fs, caller_rip) into the
    // per-boot ring BEFORE the WRMSR so a later SSP-canary `#GP` can dump
    // the trapping TID's FS.base history.  Captures every write that
    // routes through this canonical kernel API: `restore_tls_for_current`
    // (scheduler context-switch, sched/mod.rs) and `enter_user_mode`
    // (boot, exec, fork-child bootstrap via `user_mode_bootstrap`).
    // Diagnostic-only; gated behind `fs-base-trace`.  Intel SDM Vol. 3A
    // §3.4.4.1 (`IA32_FS_BASE` MSR).
    #[cfg(feature = "fs-base-trace")]
    {
        let old_fs = crate::hal::rdmsr(IA32_FS_BASE);
        // Best-effort caller RIP: use the current `RIP` indirectly via
        // a return-address read.  The kernel-mode return address sits
        // at `[rsp + 0]` for an inlined frame, but `write_fs_base` is
        // marked `#[inline(never)]`-implicit via `pub unsafe fn`; just
        // pass 0 as the site marker — the kind+old/new pair already
        // names the path well enough.
        crate::subsys::linux::fs_base_trace::record_event(
            crate::subsys::linux::fs_base_trace::KIND_WRITE_FS_BASE,
            old_fs,
            base,
            0,
        );
    }

    // D7 PT_TLS BSS-slot watcher arm.  Triggered exactly once per boot
    // on the first qualifying `write_fs_base()` (pid=1, tid=1, zero →
    // non-zero transition), i.e. immediately before the firefox-bin
    // init thread first enters Ring 3.  All gating lives inside
    // `try_arm_after_fs_base_write`; the call site is unconditional
    // when the feature is enabled so a single read of FS.base feeds
    // both probes.  Diagnostic-only; gated behind `d7-bss-watch`.
    // Refs: Intel SDM Vol. 3B §17.2.4; ELF gABI §5.2; PSE Phase 4
    // dispatch in `docs/SC1171_PSE_END_TO_END_2026-05-22.md`.
    #[cfg(feature = "d7-bss-watch")]
    {
        let old_fs = crate::hal::rdmsr(IA32_FS_BASE);
        let pid = current_pid_lockless();
        let tid = current_tid();
        crate::subsys::linux::d7_bss_watch::try_arm_after_fs_base_write(
            pid as u64, tid as u64, old_fs, base,
        );
    }

    let lo = base as u32;
    let hi = (base >> 32) as u32;
    core::arch::asm!(
        "wrmsr",
        in("ecx") IA32_FS_BASE,
        in("eax") lo,
        in("edx") hi,
        options(nomem, nostack)
    );
}

/// Write the GS base MSR (per-CPU data pointer).
///
/// # Safety
/// Must only be called with a valid virtual address.
pub unsafe fn write_gs_base(base: u64) {
    let lo = base as u32;
    let hi = (base >> 32) as u32;
    core::arch::asm!(
        "wrmsr",
        in("ecx") IA32_GS_BASE,
        in("eax") lo,
        in("edx") hi,
        options(nomem, nostack)
    );
}

/// Restore the FS base for the current thread (called after context switch).
pub fn restore_tls_for_current() {
    let tid = current_tid();
    let base = {
        let threads = THREAD_TABLE.lock();
        threads.iter().find(|t| t.tid == tid).map(|t| t.tls_base).unwrap_or(0)
    };
    // Write unconditionally: if base==0 (vfork/CLONE_VM child that was never
    // assigned a TLS block) we must zero FS.base explicitly.  Skipping the
    // WRMSR would leave the previous thread's FS.base on this CPU, causing the
    // SSP epilogue to read the *parent's* canary and raise #GP.
    unsafe { write_fs_base(base); }
}

// ── Thread Reaper ───────────────────────────────────────────────────────────

/// Reap (remove) dead threads from the thread table, freeing their resources.
///
/// Skips the per-CPU idle threads (see `Thread::is_reapable`).
/// Returns the number of threads reaped.
pub fn reap_dead_threads() -> usize {
    let mut reaped = 0;
    let mut threads = THREAD_TABLE.lock();

    // Collect indices of dead threads to remove (skip idle threads).
    let dead_indices: Vec<usize> = threads.iter().enumerate()
        .filter(|(_, t)| t.is_reapable())
        .map(|(i, _)| i)
        .collect();

    // Remove in reverse order to keep indices stable.
    for &idx in dead_indices.iter().rev() {
        let t = &threads[idx];
        let stack_base = t.kernel_stack_base;
        let stack_pages = if t.kernel_stack_size > 0 {
            (t.kernel_stack_size as usize + 4095) / 4096
        } else {
            0
        };
        let tls = t.tls_base;

        // Drop any still-mirrored entry from the per-CPU runqueues before the
        // record disappears (Perf P2 phase 2a — see `percpu::mirror_forget`).
        // A reapable thread is Dead, so a `mirror_maintain` pass would already
        // have drained it; this closes the window where reap beats that pass.
        crate::sched::percpu::mirror_forget(t.mirror_slot, t.tid);

        // Remove from table
        threads.swap_remove(idx);
        reaped += 1;

        // Free kernel stack pages (convert higher-half back to physical).
        //
        // Zero each page before returning it to PMM.  A dead thread's
        // kernel stack contains saved register state (RIP, RSP, callee-
        // saved GPRs) and local kernel pointers that look like valid
        // kernel-space addresses (0xFFFF_8000… range).  PMM does not
        // zero on free or alloc, so a subsequent pmm::alloc_page call
        // from the page-cache fill path (or any other path that performs
        // a partial write) could expose these bytes to user-space.  The
        // unconditional wipe makes freed kernel-stack pages opaque — any
        // future short-read or partial-copy path sees zeros rather than
        // kernel pointer fragments.  Per Intel SDM Vol. 3A §4.10.5, the
        // hardware applies no such guarantee.
        if stack_base > 0 && stack_pages > 0 {
            let phys_base = if stack_base >= KERNEL_VIRT_OFFSET {
                stack_base - KERNEL_VIRT_OFFSET
            } else {
                stack_base // Legacy physical-address stacks (TID 0)
            };
            for p in 0..stack_pages {
                let pa = phys_base + (p * 4096) as u64;
                // SAFETY: the virtual address KERNEL_VIRT_OFFSET + pa is the
                // higher-half direct-map alias of this physical page.  The
                // thread has been removed from THREAD_TABLE; no other CPU
                // holds a reference to this stack (the context-switch path
                // ensures the thread is not scheduled after is_reapable()).
                unsafe {
                    core::ptr::write_bytes(
                        (KERNEL_VIRT_OFFSET + pa) as *mut u8,
                        0,
                        4096,
                    );
                }
                crate::mm::pmm::free_page(pa);
            }
        }

        // Free TLS area (1 page)
        if tls > 0 {
            crate::mm::pmm::free_page(tls);
        }
    }

    reaped
}
