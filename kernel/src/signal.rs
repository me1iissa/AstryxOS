//! POSIX Signal Handling
//!
//! Provides signal delivery, pending masks, signal action tables, and the
//! signal-delivery trampoline for returning from user-mode signal handlers.

extern crate alloc;

use alloc::boxed::Box;
use core::sync::atomic::{AtomicU64, Ordering};
use crate::proc::{WaitClass, INIT_PID};

// Signal numbers (Linux x86_64 compatible)
pub const SIGHUP: u8 = 1;
pub const SIGINT: u8 = 2;
pub const SIGQUIT: u8 = 3;
pub const SIGILL: u8 = 4;
pub const SIGTRAP: u8 = 5;
pub const SIGABRT: u8 = 6;
pub const SIGBUS: u8 = 7;
pub const SIGFPE: u8 = 8;
pub const SIGKILL: u8 = 9;
pub const SIGUSR1: u8 = 10;
pub const SIGSEGV: u8 = 11;
pub const SIGUSR2: u8 = 12;
pub const SIGPIPE: u8 = 13;
pub const SIGALRM: u8 = 14;
pub const SIGTERM: u8 = 15;
pub const SIGCHLD: u8 = 17;
pub const SIGCONT: u8 = 18;
pub const SIGSTOP: u8 = 19;
pub const SIGTSTP: u8 = 20;
pub const SIGTTIN: u8 = 21;
pub const SIGTTOU: u8 = 22;
pub const SIGURG: u8 = 23;
pub const SIGWINCH: u8 = 28;
// Per signal(7) on x86_64 Linux, _NSIG = 64 (32 standard + 32 real-time).
// glibc uses signal numbers 32 (SIGCANCEL) and 33 (SIGSETXID) for its internal
// thread-cancellation and setuid-broadcast machinery, both of which fail with
// EINVAL when MAX_SIGNAL is 32 — a soft incompatibility that surfaces as
// startup oddities on first thread-team initialisation.  Raising the cap to 64
// matches the public POSIX/Linux ABI without changing on-the-wire behaviour:
// `pending` and `blocked` are u64 so all 64 valid signal bits already fit.
pub const MAX_SIGNAL: u8 = 64;

// ── Signal sets ─────────────────────────────────────────────────────────────
//
// Every set of signals in the kernel — pending, blocked, `sa_mask`, a
// signalfd's mask, the mask saved in a signal frame — is a `u64` holding
// signal N at bit N-1.  That is the x86-64 `sigset_t` layout sigsetops(3)
// builds, so sets cross the user boundary unchanged.  `sigbit` and
// `lowest_signal` are the only places that convert between a signal number
// and a bit; do not open-code the shift.

/// The set containing only signal `sig`, or the empty set if `sig` is not a
/// signal number (0, or above 64).
pub const fn sigbit(sig: u8) -> u64 {
    if sig == 0 || sig > 64 { 0 } else { 1u64 << (sig - 1) }
}

/// The lowest-numbered signal in `set`; the inverse of [`sigbit`].
pub const fn lowest_signal(set: u64) -> Option<u8> {
    if set == 0 { None } else { Some(set.trailing_zeros() as u8 + 1) }
}

/// The signal number in a system-call argument register, or `None` if it is not
/// one.  The argument is a C `int` (kill(2)), so only the low 32 bits count, but
/// all of them do: narrowing straight to `u8` would turn 266 into SIGUSR1.
/// 0 is returned as is; it means "no signal" to kill(2).
pub const fn signal_arg(arg: u64) -> Option<u8> {
    let sig = arg as u32;
    if sig > 64 { None } else { Some(sig as u8) }
}

/// Signals that can be neither blocked nor taken through a signalfd
/// (sigprocmask(2), signalfd(2)).
pub const UNBLOCKABLE_SIGNALS: u64 = sigbit(SIGKILL) | sigbit(SIGSTOP);

/// Signal whose default action describes a user-mode CPU exception the kernel
/// cannot hand to a handler, by IDT vector (Intel SDM Vol. 3A §6.15).  Used to
/// record how a process killed by such a fault terminated, so wait4(2) reports
/// it as WIFSIGNALED with the signal a POSIX program expects: SIGFPE for
/// arithmetic faults, SIGILL for an invalid opcode, SIGTRAP for debug traps,
/// SIGBUS for alignment checks and SIGSEGV for the protection faults.
pub fn signal_for_fault_vector(vector: u64) -> u8 {
    match vector {
        0 | 16 | 19 => SIGFPE,  // #DE, #MF, #XM
        1 | 3 => SIGTRAP,       // #DB, #BP
        6 => SIGILL,            // #UD
        17 => SIGBUS,           // #AC
        _ => SIGSEGV,           // #GP, #SS, #NP, #BR, #PF and the rest
    }
}

/// RFLAGS a user signal handler starts with, given the interrupted RFLAGS.
///
/// A handler is entered as a function, and the System V AMD64 psABI (section
/// 3.2.1) requires the direction flag (bit 10, Intel SDM Vol. 1 section 3.4.3)
/// to be clear on function entry; the interrupted code may have set it.  Every
/// delivery path loads this value into the handler and stores the unmodified
/// flags in the signal frame, from which sigreturn(2) restores them.
const fn handler_entry_rflags(interrupted: u64) -> u64 {
    interrupted & !(1 << 10)
}

/// Virtual address where the signal-return trampoline is mapped for every
/// user-mode process.  The page contains two entry points:
///   offset 0:  AstryxOS sigreturn (syscall 39)
///   offset 16: Linux rt_sigreturn  (syscall 15)
pub const TRAMPOLINE_VADDR: u64 = 0x0000_7FFF_FFFF_F000;

/// Linux ABI trampoline entry is at offset 16 within the trampoline page.
pub const TRAMPOLINE_LINUX_OFFSET: u64 = 16;

/// Physical address of the trampoline page (set once during init).
static TRAMPOLINE_PHYS: AtomicU64 = AtomicU64::new(0);

/// Counts how many times signal_check_on_syscall_return took the fast path
/// (no pending signals, no PROCESS_TABLE lock acquired).  Used by Test 201.
pub static SIGNAL_FAST_PATH_COUNT: AtomicU64 = AtomicU64::new(0);

// ── Per-tid signal-delivered counter (diagnostic only) ─────────────────────
//
// Direct-mapped, lock-free, lossy cache from `tid` to delivery count.
// Used by `subsys::linux::ssp_diag` to discriminate sigreturn-mid-frame
// from normal canary-fail flow at a CPL-3 `#GP` (POSIX.1-2017
// sigaction(2) / sigreturn(2)).  On TID collision the slot is overwritten
// and the count restarts at 1; a reader hitting a non-matching slot
// returns `None` (surfaced as "unknown" — not "zero" — to the caller).
const SIGNAL_DELIVERED_SLOTS: usize = 64;
static SIGNAL_DELIVERED_TID: [AtomicU64; SIGNAL_DELIVERED_SLOTS] =
    [const { AtomicU64::new(0) }; SIGNAL_DELIVERED_SLOTS];
static SIGNAL_DELIVERED_COUNT: [AtomicU64; SIGNAL_DELIVERED_SLOTS] =
    [const { AtomicU64::new(0) }; SIGNAL_DELIVERED_SLOTS];

/// Record that one signal has been delivered to user space for thread
/// `tid`.  Called at the success-edge of both
/// [`signal_check_on_syscall_return`] and [`deliver_sigsegv_from_isr`].
pub fn record_signal_delivered(tid: u64) {
    let i = (tid as usize) & (SIGNAL_DELIVERED_SLOTS - 1);
    let owner = SIGNAL_DELIVERED_TID[i].load(Ordering::Relaxed);
    if owner == tid {
        SIGNAL_DELIVERED_COUNT[i].fetch_add(1, Ordering::Relaxed);
    } else {
        SIGNAL_DELIVERED_TID[i].store(tid, Ordering::Relaxed);
        SIGNAL_DELIVERED_COUNT[i].store(1, Ordering::Relaxed);
    }
}

/// Read the current delivery count for `tid`.  `Some(n)` when the cache
/// slot is still owned by `tid` (n includes the deliveries since the
/// last eviction); `None` when the slot has been evicted (surface as
/// "unknown" — neither confirms nor refutes any prior delivery).
pub fn signal_delivered_count(tid: u64) -> Option<u64> {
    let i = (tid as usize) & (SIGNAL_DELIVERED_SLOTS - 1);
    let owner = SIGNAL_DELIVERED_TID[i].load(Ordering::Relaxed);
    if owner == tid {
        Some(SIGNAL_DELIVERED_COUNT[i].load(Ordering::Relaxed))
    } else {
        None
    }
}

/// Signal frame pushed onto the user stack when delivering a signal to a
/// user-mode handler.  The handler sees RSP pointing at `restorer` (which
/// acts as its return address).  On `ret`, execution jumps to the trampoline
/// which issues `syscall` with the appropriate sigreturn number.
#[repr(C)]
pub struct SignalFrame {
    pub restorer: u64,      // return address → trampoline
    pub sig_num: u64,       // signal number
    pub saved_mask: u64,    // blocked-signal mask before delivery
    pub saved_rsp: u64,     // original user RSP
    pub saved_r15: u64,
    pub saved_r14: u64,
    pub saved_r13: u64,
    pub saved_r12: u64,
    pub saved_rbx: u64,
    pub saved_rbp: u64,
    // The interrupted thread's TRUE R11 and RCX.  These are *not* the saved
    // RIP/RFLAGS: on the SYSCALL entry path the two pairs happen to coincide
    // (the SYSCALL instruction itself copies RIP into RCX and RFLAGS into R11,
    // and the psABI therefore lets the kernel treat both as dead), but a
    // signal delivered from a fault or interrupt interrupts arbitrary user
    // code where RCX and R11 hold live values.  Conflating the two pairs made
    // every fault-delivered signal destroy the interrupted RCX/R11 on return.
    // See `saved_rip` / `saved_rflags` below.
    pub saved_r11: u64,     // original user R11
    pub saved_rcx: u64,     // original user RCX
    pub saved_rax: u64,     // syscall return value
    // Caller-saved argument registers.  A signal is asynchronous: it can
    // interrupt user code at ANY instruction, where these registers may
    // hold live values (a `this` pointer, a memcpy dest/src/count, etc.).
    // The x86-64 System V psABI §3.2.3 signal-return contract requires the
    // FULL interrupted register set be restored on handler return — unlike a
    // *syscall* boundary, where the ABI permits the kernel to clobber these.
    // Omitting them left a returning handler resuming with garbage in
    // rdi/rsi/rdx/r8/r9/r10 → a deref of the garbage pointer (SIGSEGV) or a
    // store through a stale destination pointer (silent memory corruption).
    pub saved_rdi: u64,
    pub saved_rsi: u64,
    pub saved_rdx: u64,
    pub saved_r8:  u64,
    pub saved_r9:  u64,
    pub saved_r10: u64,
    // User-VA of the interrupted thread's saved FPU/SSE/AVX state (a 64-byte
    // aligned XSAVE/FXSAVE area reserved just above this frame on the user
    // stack), or 0 if no FPU state was saved.  A signal can interrupt user
    // code mid-SIMD (glibc/musl use AVX pervasively — memcpy/memset/strlen),
    // and the handler + sigreturn would otherwise clobber the interrupted
    // YMM/XMM/x87 state.  The x86-64 psABI signal-return contract requires the
    // full FPU register file be restored on handler return, the same as the
    // GPRs above.  Restored via XRSTOR/FXRSTOR in `sys_sigreturn`.
    pub fpstate: u64,
    // Interrupted RIP and RFLAGS, carried independently of `saved_rcx` /
    // `saved_r11`.  POSIX.1-2017 sigaction(2) requires the interrupted context
    // to be restored when the handler returns, and the x86-64 System V psABI
    // §3.2.3 places RCX and R11 in the saved general-register set, so the two
    // pairs must round-trip separately.  `saved_rflags` is the value the
    // kernel will reinstate as EFLAGS (sanitised in `sys_sigreturn`);
    // `saved_r11` is a plain general register and is restored verbatim.
    pub saved_rip: u64,
    pub saved_rflags: u64,  // keeps the struct at 22 × 8 = 176 bytes (16-aligned)
}

const _SIGNAL_FRAME_SIZE_CHECK: () = {
    assert!(core::mem::size_of::<SignalFrame>() == 176);
};

/// In `SignalFrame::sig_num`: a filled-in `ucontext_t` follows, and the context to
/// go back to is taken from there.
const HAS_UCONTEXT: u64 = 1 << 32;

impl SignalFrame {
    /// The handler was installed with SA_SIGINFO: replace the saved registers and
    /// the saved blocked set by those in the `ucontext_t` it was given, which it
    /// may have changed (sigaction(2), `<ucontext.h>`).  `base` is the address of
    /// the frame that `self` is a copy of.  Returns `false` if it is unreadable.
    ///
    /// The segment registers are not looked at: a return is always to the user
    /// segments.  All else comes from the program, like the frame itself, and the
    /// caller checks it as such.
    #[inline(never)]
    pub fn load_ucontext(&mut self, base: u64) -> bool {
        if self.sig_num & HAS_UCONTEXT == 0 {
            return true;
        }
        self.sig_num &= !HAS_UCONTEXT;
        let mut uc = [0u64; UCONTEXT_SIZE as usize / 8];
        // SAFETY: the bytes of a local array of integers.
        let bytes = unsafe {
            core::slice::from_raw_parts_mut(uc.as_mut_ptr() as *mut u8, UCONTEXT_SIZE as usize)
        };
        if crate::mm::uaccess::copy_in_user(bytes, base.wrapping_add(FRAME_UC_OFFSET)).is_err() {
            return false;
        }
        let gregs = &uc[core::mem::offset_of!(UContext, gregs) / 8..];
        [self.saved_r8, self.saved_r9, self.saved_r10, self.saved_r11,
         self.saved_r12, self.saved_r13, self.saved_r14, self.saved_r15,
         self.saved_rdi, self.saved_rsi, self.saved_rbp, self.saved_rbx,
         self.saved_rdx, self.saved_rax, self.saved_rcx, self.saved_rsp,
         self.saved_rip, self.saved_rflags] = core::array::from_fn(|reg| gregs[reg]);
        self.saved_mask = uc[core::mem::offset_of!(UContext, uc_sigmask) / 8];
        true
    }
}

/// Bytes directly below the interrupted stack pointer that belong to the
/// interrupted function (System V AMD64 psABI §3.2.2, the red zone).
const RED_ZONE: u64 = 128;

/// What a handler finds at its stack pointer.  Built in kernel memory and
/// copied out as one piece by [`store_frame`].
#[repr(C)]
struct FrameImage {
    frame: SignalFrame,
    uc: UContext,
    info: [u8; 128],
}

const FRAME_IMAGE_SIZE: u64 = core::mem::size_of::<FrameImage>() as u64;
const FRAME_UC_OFFSET: u64 = core::mem::offset_of!(FrameImage, uc) as u64;
const FRAME_INFO_OFFSET: u64 = core::mem::offset_of!(FrameImage, info) as u64;

impl FrameImage {
    fn zeroed() -> Self {
        // SAFETY: integers and integer arrays only, without padding.
        unsafe { core::mem::zeroed() }
    }
}

/// Choose the addresses of a frame below `user_rsp`: `(fpstate, new_rsp)`.
/// The red zone is skipped; `fpstate` is 64-byte aligned (Intel SDM Vol. 1
/// §13.7); `new_rsp % 16 == 8`, as after a CALL (psABI §3.2.2).  The arithmetic
/// wraps: [`store_frame`] refuses whatever is not user memory.
fn place_frame(user_rsp: u64, len: u64) -> (u64, u64) {
    let area = crate::arch::x86_64::XSAVE_AREA_SIZE as u64;
    let fpstate = user_rsp.wrapping_sub(RED_ZONE + area) & !0x3F;
    (fpstate, (fpstate.wrapping_sub(len) & !0xF).wrapping_sub(8))
}

/// Store the floating-point registers at user address `fpstate` and the first
/// `len` bytes of `image` at `new_rsp`.  Returns `false` if the program itself
/// could not have written there: no mapping, no write permission, or below the
/// stack limit.  A page not present yet, or still shared after fork(2), is
/// faulted in or copied like for any other store by the program.
///
/// Call with no lock held: the store can fault, and the fault can read a file
/// or wait for memory (see [`crate::mm::uaccess`]).
fn store_frame(fpstate: u64, new_rsp: u64, image: &FrameImage, len: u64) -> bool {
    // SAFETY: `len` is at most the size of `image`, which has no padding.
    let bytes = unsafe {
        core::slice::from_raw_parts(image as *const FrameImage as *const u8,
                                    len.min(FRAME_IMAGE_SIZE) as usize)
    };
    store_fpstate(fpstate) && crate::mm::uaccess::copy_out_user(new_rsp, bytes).is_ok()
}

/// The registers still hold the interrupted thread's values: the kernel does not
/// use them, and a context switch saves and restores them.  The buffer starts
/// zeroed because XSAVE leaves the reserved header bytes as they were, and
/// sigreturn refuses an image in which they are not 0 (Intel SDM Vol. 1 §13.7,
/// §13.8).  Not inlined, to keep the buffer off the caller's stack frame.
#[inline(never)]
fn store_fpstate(fpstate: u64) -> bool {
    let mut area = crate::proc::FpuState::new_zeroed();
    // SAFETY: an aligned kernel buffer of XSAVE_AREA_SIZE bytes.
    unsafe { crate::arch::x86_64::fpu_save(area.data.as_mut_ptr()) };
    crate::mm::uaccess::copy_out_user(fpstate, &area.data).is_ok()
}

/// Default action for a signal.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SigDefault {
    Terminate,
    Ignore,
    CoreDump,
    Stop,
    Continue,
}

/// What happens when a signal is delivered.
#[derive(Debug, Clone, Copy)]
pub enum SigAction {
    /// Use the default action for this signal.
    Default,
    /// Ignore the signal completely.
    Ignore,
    /// Call a user-mode handler at the given virtual address.
    /// Fields: handler address, restorer address (0 = use kernel trampoline).
    Handler { addr: u64, restorer: u64 },
}

/// A signal taken off the pending set by a call that waits for one, to be
/// delivered to that thread when the call returns (see [`claim_signal`]).
struct ClaimedSignal {
    tid: u64,
    sig: u8,
    /// The blocked set the thread waited with.  Its handler starts with this
    /// set; the return from the handler goes back to the thread's own.
    wait_mask: u64,
    /// It ends the process.  Decided when it was claimed, because the thread left
    /// its wait on that ground (a vfork parent must not run on beside its child):
    /// an action set by another thread since then comes too late for it.
    fatal: bool,
    /// It was pending for this thread alone.
    alone: bool,
}

/// What is a thread's own in the signal state of its process.
struct ThreadSignals {
    tid: u64,
    /// Its blocked set: pthread_sigmask(3), clone(2).
    blocked: u64,
    /// The signals pending for this thread alone (tgkill(2)).  Each thread and the
    /// process as a whole can have an instance of the same signal (signal(7)).
    pending: u64,
}

/// Per-process signal state.
pub struct SignalState {
    /// Set of the signals pending for the process as a whole (see [`sigbit`]); those
    /// for one thread are in `threads`.  Neither holds a signal that is ignored and
    /// that a thread could take, so what is pending and not blocked means "something
    /// is going to happen to this process" and a blocking call may return EINTR
    /// for it.  `send`, `set_blocked` and `set_action_for_pid` keep that true;
    /// change `pending`, `blocked` or `actions` through them.
    pub pending: u64,
    /// Set of the signals that every thread blocks: the blocked set of the only
    /// thread, or what those of all `threads` have in common.  A signal outside it
    /// acts on the process, whichever thread notices it.  Change it through
    /// [`SignalState::set_blocked_by`] or [`SignalState::set_blocked`], which keep
    /// SIGKILL and SIGSTOP out.
    pub blocked: u64,
    /// One entry per thread, from the creation of the second one or the first signal
    /// for one thread on.  While it is empty the only thread's blocked set is
    /// `blocked`.  A thread that is not in it while others are has ended, or is left
    /// over from before execve(2): it takes no signal and changes no set.
    threads: alloc::vec::Vec<ThreadSignals>,
    /// A signal that will end the process although no thread is left that could
    /// take it, see [`SignalState::remove_thread`].
    ending: Option<u8>,
    /// Action table indexed by signal number (0..MAX_SIGNAL).
    pub actions: [SigAction; MAX_SIGNAL as usize],
    /// `sa_flags` value most recently installed for each signal via
    /// `rt_sigaction(2)`.  Per `man 2 sigaction`, this is the bitwise-OR of
    /// flags such as `SA_RESTART`, `SA_SIGINFO`, `SA_NOCLDSTOP`, etc.
    /// Stored verbatim so that `getact` can round-trip the value.  Future
    /// signal-delivery work consumes this (e.g. `SA_RESTART` to retry the
    /// interrupted syscall, `SA_SIGINFO` to choose the 3-arg handler ABI).
    pub action_flags: [u64; MAX_SIGNAL as usize],
    /// `sa_mask` value most recently installed for each signal — the set
    /// of additional signals to block while this signal's handler runs.
    /// Per `man 2 sigaction`, this mask is implicitly augmented with the
    /// signal being delivered unless `SA_NODEFER` is set.
    pub action_mask: [u64; MAX_SIGNAL as usize],
    /// The latest stop or continue of this process that its parent has not yet
    /// collected with wait4/waitid.  Written by [`crate::proc::post_child_event`]
    /// and cleared by [`crate::proc::wait_child`].  It belongs to this process
    /// alone: a fork child starts with `None`.
    pub child_event: Option<crate::proc::ChildEvent>,
    /// At most one entry per thread, removed when that thread returns to user
    /// mode; empty unless a thread is between the two.
    claimed: alloc::vec::Vec<ClaimedSignal>,
}

impl SignalState {
    pub fn new() -> Self {
        Self {
            pending: 0,
            blocked: 0,
            threads: alloc::vec::Vec::new(),
            ending: None,
            actions: [SigAction::Default; MAX_SIGNAL as usize],
            action_flags: [0u64; MAX_SIGNAL as usize],
            action_mask:  [0u64; MAX_SIGNAL as usize],
            child_event: None,
            claimed: alloc::vec::Vec::new(),
        }
    }

    /// The state a new process starts with: its creator's actions, the blocked
    /// set of the thread `creator`, no pending signal and no stop or continue to
    /// report (POSIX.1-2017 fork(), clone(2)).
    pub fn for_child(&self, creator: u64) -> Self {
        Self {
            pending: 0,
            blocked: self.blocked_by(creator),
            threads: alloc::vec::Vec::new(),
            ending: None,
            actions: self.actions,
            action_flags: self.action_flags,
            action_mask: self.action_mask,
            child_event: None,
            claimed: alloc::vec::Vec::new(),
        }
    }

    /// The blocked set of thread `tid`.
    pub fn blocked_by(&self, tid: u64) -> u64 {
        self.threads.iter().find(|t| t.tid == tid).map_or(self.blocked, |t| t.blocked)
    }

    /// The signals pending for thread `tid` alone.
    pub fn pending_alone(&self, tid: u64) -> u64 {
        self.threads.iter().find(|t| t.tid == tid).map_or(0, |t| t.pending)
    }

    /// Those, and the ones that are pending for any thread.
    pub fn pending_for(&self, tid: u64) -> u64 {
        self.pending | self.pending_alone(tid)
    }

    /// The signals that thread `tid` can take.
    fn deliverable(&self, tid: u64) -> u64 {
        if !self.threads.is_empty() && self.threads.iter().all(|t| t.tid != tid) {
            return 0;
        }
        self.pending_for(tid) & !self.blocked_by(tid)
    }

    /// Bring `blocked` up to date with `threads`.
    fn threads_changed(&mut self, pid: u64) {
        if let Some(set) = self.threads.iter().map(|t| t.blocked).reduce(|a, b| a & b) {
            self.set_blocked_for_pid(set, pid);
        }
    }

    /// Thread `creator` creates thread `tid`, which starts with its blocked set
    /// (clone(2)).  Call before the new one can run.
    pub fn add_thread(&mut self, creator: u64, tid: u64) {
        let blocked = self.blocked;
        if self.threads.is_empty() {
            self.threads.push(ThreadSignals { tid: creator, blocked, pending: 0 });
        }
        if let Some(blocked) = self.threads.iter().find(|t| t.tid == creator).map(|t| t.blocked) {
            self.threads.push(ThreadSignals { tid, blocked, pending: 0 });
        }
    }

    /// Thread `tid` ends while others go on.  The signals pending for it alone go
    /// with it; those for the process wait for a thread that can take them.
    ///
    /// But a signal that ends the process and could be taken does so from the moment
    /// it is sent, also if this was the only thread that could and it had not looked
    /// yet.  Returns true in that case: the caller wakes the others for it
    /// ([`announce_posted`]), which may have looked before.
    pub fn remove_thread(&mut self, tid: u64, pid: u64) -> bool {
        let Some(i) = self.threads.iter().position(|t| t.tid == tid) else { return false };
        let fatal = self.fatal_pending();
        self.threads.swap_remove(i);
        self.threads_changed(pid);
        if self.fatal_pending().is_some() || fatal.is_none() {
            return false;
        }
        self.ending = fatal;
        self.publish_hint(pid);
        true
    }

    /// Thread `tid` goes on alone, in a new program image (execve(2)).  Its own set
    /// and signals are what counts from now on.
    pub fn keep_only_thread(&mut self, tid: u64, pid: u64) {
        self.threads.retain(|t| t.tid == tid);
        self.threads_changed(pid);
    }

    /// Replace the blocked set of thread `tid`, as [`SignalState::set_blocked`].
    pub fn set_blocked_by(&mut self, tid: u64, set: u64, pid: u64) {
        if self.threads.is_empty() {
            self.set_blocked_for_pid(set, pid);
        } else if let Some(t) = self.threads.iter_mut().find(|t| t.tid == tid) {
            t.blocked = set & !UNBLOCKABLE_SIGNALS;
            self.threads_changed(pid);
        }
    }

    /// Set every caught signal back to the default action; ignored ones stay
    /// ignored.  For execve(2), because a handler is an address in the program
    /// image that is gone (POSIX.1-2017 exec), and for CLONE_CLEAR_SIGHAND
    /// (clone3(2)).  The blocked set is kept, and so are the pending signals,
    /// except an unblocked one that the default action ignores.
    pub fn reset_caught_for_pid(&mut self, pid: u64) {
        for action in self.actions.iter_mut() {
            if matches!(action, SigAction::Handler { .. }) {
                *action = SigAction::Default;
            }
        }
        // Set by the old program, for its own actions.
        self.action_flags.fill(0);
        self.action_mask.fill(0);
        // Not through `set_action_for_pid`: that is sigaction(), which discards
        // a blocked signal too.  This applies the rule stated at `pending`.
        self.set_blocked_for_pid(self.blocked, pid);
    }

    /// Is the action for `sig` to ignore it: SIG_IGN, or SIG_DFL for a signal
    /// ignored by default?  Never true of SIGKILL and SIGSTOP (sigaction(2)).
    fn is_ignored(&self, sig: u8) -> bool {
        if sigbit(sig) & UNBLOCKABLE_SIGNALS != 0 {
            return false;
        }
        match self.actions[sig as usize] {
            SigAction::Ignore => true,
            SigAction::Default => Self::default_action(sig) == SigDefault::Ignore,
            SigAction::Handler { .. } => false,
        }
    }

    /// Generate a signal.  Every posting path ends here.
    ///
    /// An ignored signal is discarded on the spot unless it is blocked
    /// (POSIX.1-2017 XSH 2.4.1).  POSIX leaves the blocked case open; it is
    /// kept pending because sigpending(2), sigwaitinfo(2) and signalfd(2) are
    /// defined on blocked pending signals, and a program that takes SIGCHLD
    /// from a signalfd need never install a handler for it.
    pub fn send(&mut self, sig: u8) {
        if sig == 0 || sig >= MAX_SIGNAL {
            return;
        }
        if self.blocked & sigbit(sig) == 0 && self.is_ignored(sig) {
            return;
        }
        self.pending |= sigbit(sig);
    }

    /// Publish the fast-path hint for `pid`: non-zero while a signal is pending for
    /// the process or any thread, or claimed, so that a return to user mode looks
    /// for it.  Bit 63 stands for a claimed one; no signal is ever pending there
    /// (see `send`).
    pub fn publish_hint(&self, pid: u64) {
        let claimed = if self.claimed.is_empty() { 0 } else { 1 << 63 };
        let ending = self.ending.map_or(0, sigbit);
        let pending = self.threads.iter().fold(self.pending, |set, t| set | t.pending);
        crate::proc::signal_pending_hint_set(pid, pending | claimed | ending);
    }

    /// Generate a signal and update the fast-path hint for `pid`.
    pub fn send_for_pid(&mut self, sig: u8, pid: u64) {
        self.send(sig);
        self.spare_init(pid);
        self.publish_hint(pid);
    }

    /// Generate a signal for thread `tid` alone, as [`SignalState::send`].  Nothing
    /// happens if the thread has ended.
    fn send_to_thread(&mut self, sig: u8, tid: u64, pid: u64) {
        if self.threads.is_empty() {
            self.threads.push(ThreadSignals { tid, blocked: self.blocked, pending: 0 });
        }
        let ignored = self.is_ignored(sig);
        if let Some(t) = self.threads.iter_mut().find(|t| t.tid == tid) {
            if !ignored || t.blocked & sigbit(sig) != 0 {
                t.pending |= sigbit(sig);
            }
        }
        self.spare_init(pid);
        self.publish_hint(pid);
    }

    /// Discard every pending signal that a thread could take and for which `inert`
    /// holds.
    fn discard(&mut self, inert: impl Fn(&Self, u8) -> bool) {
        let any = self.threads.iter().fold(self.pending, |set, t| set | t.pending);
        if any == 0 {
            return;
        }
        let gone = (1..MAX_SIGNAL).filter(|&sig| any & sigbit(sig) != 0 && inert(self, sig))
            .fold(0, |set, sig| set | sigbit(sig));
        self.pending &= self.blocked | !gone;
        self.threads.iter_mut().for_each(|t| t.pending &= t.blocked | !gone);
    }

    /// Discard what would end or stop process 1 by default action: it only gets
    /// the signals it has a handler for (kill(2)).  A blocked one stays pending,
    /// as in `send`.  SIGKILL is pending only if the kernel sent it, and acts.
    fn spare_init(&mut self, pid: u64) {
        if pid != INIT_PID {
            return;
        }
        self.discard(|ss, sig| sig != SIGKILL && matches!(ss.actions[sig as usize], SigAction::Default));
    }

    /// Install the action for `sig` and update the fast-path hint for `pid`.
    /// If the new action is to ignore the signal, a pending instance is
    /// discarded, blocked or not (XSH 2.4.3, sigaction()).
    pub fn set_action_for_pid(&mut self, sig: u8, action: SigAction, pid: u64) {
        self.actions[sig as usize] = action;
        if self.is_ignored(sig) {
            self.pending &= !sigbit(sig);
            self.threads.iter_mut().for_each(|t| t.pending &= !sigbit(sig));
        }
        self.spare_init(pid);
        self.publish_hint(pid);
    }

    /// Dequeue the highest-priority deliverable signal.
    /// Returns the signal number if one is pending and not blocked.
    pub fn dequeue(&mut self) -> Option<u8> {
        let sig = lowest_signal(self.pending & !self.blocked)?;
        self.pending &= !sigbit(sig);
        Some(sig)
    }

    /// Dequeue and clear the fast-path hint for `pid`.
    pub fn dequeue_for_pid(&mut self, pid: u64) -> Option<u8> {
        let sig = lowest_signal(self.pending & !self.blocked)?;
        self.pending &= !sigbit(sig);
        self.publish_hint(pid);
        Some(sig)
    }

    /// Dequeue the lowest signal that thread `tid` can take.
    fn dequeue_by(&mut self, tid: u64, pid: u64) -> Option<u8> {
        self.take_from_set(tid, self.deliverable(tid), pid)
    }

    /// Dequeue the lowest pending signal that ends the process: SIGKILL, or one
    /// that a thread could take and whose default action, to terminate, is in
    /// effect.  Others stay pending, for a return to user mode that can deliver
    /// them.
    fn dequeue_fatal_for_pid(&mut self, pid: u64) -> Option<u8> {
        let sig = self.fatal_pending()?;
        self.forget(sig, pid);
        Some(sig)
    }

    /// Remove every instance of `sig`, which now ends the process.
    fn forget(&mut self, sig: u8, pid: u64) {
        self.ending = None;
        self.pending &= !sigbit(sig);
        self.threads.iter_mut().for_each(|t| t.pending &= !sigbit(sig));
        self.publish_hint(pid);
    }

    /// Replace the blocked set.  SIGKILL and SIGSTOP are silently left out
    /// (sigprocmask(2)).  A pending signal this unblocks is discarded here if
    /// its action is to ignore it: it would be dropped at delivery anyway, and
    /// until then it would make a blocking call return EINTR.
    pub fn set_blocked(&mut self, set: u64) {
        self.blocked = set & !UNBLOCKABLE_SIGNALS;
        self.discard(Self::is_ignored);
    }

    /// [`SignalState::set_blocked`], updating the fast-path hint for `pid`.
    pub fn set_blocked_for_pid(&mut self, set: u64, pid: u64) {
        self.set_blocked(set);
        self.spare_init(pid);
        self.publish_hint(pid);
    }

    /// Block what must stay blocked while the handler for `sig` runs: the set
    /// `mask` in effect when it was delivered, `sig` itself and the `sa_mask`
    /// it was installed with (sigaction(2)).  The caller has already saved the
    /// set to go back to in the signal frame, from which sigreturn restores
    /// it.  SA_NODEFER is not honoured yet: `sig` is always blocked.
    pub(crate) fn block_for_handler(&mut self, tid: u64, mask: u64, sig: u8, pid: u64) {
        self.set_blocked_by(tid, mask | self.action_mask[sig as usize] | sigbit(sig), pid);
    }

    /// Take the signal thread `tid` claimed.
    fn take_claimed(&mut self, tid: u64, pid: u64) -> Option<ClaimedSignal> {
        let i = self.claimed.iter().position(|c| c.tid == tid)?;
        let c = self.claimed.swap_remove(i);
        self.publish_hint(pid);
        Some(c)
    }

    /// Take the lowest signal in `set` that is pending for thread `tid` or for any
    /// thread, blocked or not, without running its action (sigwaitinfo(2),
    /// signalfd(2)).  Of two instances the thread's own goes first.
    pub fn take_from_set(&mut self, tid: u64, set: u64, pid: u64) -> Option<u8> {
        let sig = lowest_signal(self.pending_for(tid) & set)?;
        match self.threads.iter_mut().find(|t| t.tid == tid && t.pending & sigbit(sig) != 0) {
            Some(t) => t.pending &= !sigbit(sig),
            None => self.pending &= !sigbit(sig),
        }
        self.publish_hint(pid);
        Some(sig)
    }

    /// Check if any signal is pending and not blocked.
    pub fn has_pending(&self) -> bool {
        (self.pending & !self.blocked) != 0
    }

    /// Does `sig` end the process: SIGKILL, or a signal whose action is the
    /// default and whose default is to terminate?
    fn ends_process(&self, sig: u8) -> bool {
        sig == SIGKILL
            || matches!(self.actions[sig as usize], SigAction::Default)
                && matches!(Self::default_action(sig), SigDefault::Terminate | SigDefault::CoreDump)
    }

    /// The lowest signal that some thread can take and that will end the process.
    pub fn fatal_pending(&self) -> Option<u8> {
        if self.ending.is_some() {
            return self.ending;
        }
        let deliverable = self.threads.iter()
            .fold(self.pending & !self.blocked, |set, t| set | t.pending & !t.blocked);
        (1..MAX_SIGNAL).find(|&sig| deliverable & sigbit(sig) != 0 && self.ends_process(sig))
    }

    /// Would a signal that thread `tid` can take run a handler?
    fn handler_pending(&self, tid: u64) -> bool {
        let deliverable = self.deliverable(tid);
        (1..MAX_SIGNAL).any(|sig| deliverable & sigbit(sig) != 0
            && matches!(self.actions[sig as usize], SigAction::Handler { .. }))
    }

    /// Move the pending signal `sig` to thread `tid`, see [`ClaimedSignal`].
    fn claim(&mut self, tid: u64, sig: u8, wait_mask: u64, pid: u64) {
        let alone = self.pending_alone(tid) & sigbit(sig) != 0;
        let fatal = self.ending == Some(sig) || self.ends_process(sig);
        if fatal { self.forget(sig, pid) } else { self.take_from_set(tid, sigbit(sig), pid); }
        self.claimed.retain(|c| c.tid != tid);
        self.claimed.push(ClaimedSignal { tid, sig, wait_mask, fatal, alone });
        self.publish_hint(pid);
    }

    /// Get the default action for a signal (signal(7), POSIX.1-2017
    /// `<signal.h>`).  Job control is not implemented: `Stop` only records
    /// [`crate::proc::ProcessState::Waiting`] and suspends no thread, so it
    /// cannot leave a process stopped with nothing able to continue it.
    pub fn default_action(sig: u8) -> SigDefault {
        match sig {
            SIGCHLD | SIGWINCH | SIGCONT | SIGURG => SigDefault::Ignore,
            SIGSTOP | SIGTSTP | SIGTTIN | SIGTTOU => SigDefault::Stop,
            SIGQUIT | SIGILL | SIGABRT | SIGFPE | SIGBUS | SIGSEGV | SIGTRAP => SigDefault::CoreDump,
            _ => SigDefault::Terminate,
        }
    }
}

// ── Trampoline Initialization ───────────────────────────────────────────────

/// Allocate the trampoline physical page and write the signal-return machine
/// code into it.  Must be called once during kernel init (before any user
/// process is created).
pub fn init_trampoline() {
    let phys = crate::mm::pmm::alloc_page()
        .expect("[SIGNAL] Failed to allocate trampoline page");

    // Zero the page first.
    unsafe {
        core::ptr::write_bytes(phys as *mut u8, 0, 4096);
    }

    // Offset 0: AstryxOS sigreturn — `mov rax, 39; syscall; int3`
    let astryx_tramp: [u8; 10] = [
        0x48, 0xc7, 0xc0, 0x27, 0x00, 0x00, 0x00, // mov rax, 39
        0x0f, 0x05,                                  // syscall
        0xcc,                                        // int3 (safety)
    ];

    // Offset 16: Linux rt_sigreturn — `mov rax, 15; syscall; int3`
    let linux_tramp: [u8; 10] = [
        0x48, 0xc7, 0xc0, 0x0f, 0x00, 0x00, 0x00, // mov rax, 15
        0x0f, 0x05,                                  // syscall
        0xcc,                                        // int3
    ];

    unsafe {
        let base = phys as *mut u8;
        core::ptr::copy_nonoverlapping(astryx_tramp.as_ptr(), base, astryx_tramp.len());
        core::ptr::copy_nonoverlapping(linux_tramp.as_ptr(), base.add(16), linux_tramp.len());
    }

    TRAMPOLINE_PHYS.store(phys, Ordering::Release);
    crate::serial_println!(
        "[SIGNAL] Trampoline page allocated at phys {:#x}, vaddr {:#x}",
        phys, TRAMPOLINE_VADDR
    );
}

/// Return the physical address of the trampoline page (0 if not yet inited).
pub fn trampoline_phys() -> u64 {
    TRAMPOLINE_PHYS.load(Ordering::Acquire)
}

/// Map the signal-return trampoline into a user-mode page table.
///
/// The page is mapped as **user + present + read-only** (no NX — must be
/// executable).  Call this from `create_user_process` and `fork_process`.
///
/// The one physical page is shared by every process, never written after
/// `init_trampoline` and never freed.  No `VmArea` covers it and its mappings are
/// not counted (`VmSpace::clone_for_fork` skips it too), so its reference count
/// stays 0 and no unmap can free it (`refcount::page_ref_put`).
pub fn map_trampoline(cr3: u64) {
    let phys = trampoline_phys();
    if phys == 0 {
        // Trampoline not yet initialised (early kernel-mode processes).
        return;
    }

    use crate::mm::vmm::{PAGE_PRESENT, PAGE_USER};
    // Flags: present + user, NOT writable, NOT no-execute (so it's executable).
    let flags = PAGE_PRESENT | PAGE_USER;
    crate::mm::vmm::map_page_in(cr3, TRAMPOLINE_VADDR, phys, flags);
}

// ── Signal Subsystem Init ───────────────────────────────────────────────────

/// Initialize the signal subsystem.
pub fn init() {
    init_trampoline();
    crate::serial_println!("[SIGNAL] Signal subsystem initialized");
}

/// The capability to signal any process (capabilities(7)), as a set.
const CAP_KILL: u64 = 1 << 5;
const EPERM: i64 = -1;
const ESRCH: i64 = -3;
const EINVAL: i64 = -22;

/// The processes a signal is for, as kill(2) names them.
#[derive(Clone, Copy)]
pub(crate) enum Addressee {
    Process(u64),
    /// One thread of a process: its process ID and its number.
    Thread(u64, u64),
    Group(u32),
    /// The sender's own process group.
    OwnGroup,
    /// Every process but the sender, process 1 and the kernel's own.
    Everyone,
}

/// What a program that sends a signal is allowed to do depends on this.
#[derive(Clone, Copy)]
struct Sender {
    pid: u64,
    uid: u32,
    euid: u32,
    pgid: u32,
    sid: u32,
    privileged: bool,
}

impl Sender {
    /// kill(2): the real or effective user ID of the sender is the real or saved
    /// set-user-ID of the target, or the sender is privileged, or it sends
    /// SIGCONT within its session.  execve(2) sets the saved ID to the effective
    /// one and no later call changes either, so `euid` stands for both.
    fn may_signal(&self, target: &crate::proc::Process, sig: u8) -> bool {
        let theirs = [target.uid, target.euid];
        self.pid == target.pid
            || self.privileged
            || theirs.contains(&self.uid)
            || theirs.contains(&self.euid)
            || (sig == SIGCONT && self.sid == target.sid)
    }
}

/// What is left to do for a process that a signal ends, once PROCESS_TABLE is
/// released.  The first two are for one without signal state.
pub(crate) enum EndDue {
    /// It owns an address space, which the full group exit releases.
    GroupExit,
    /// It is a zombie already, made without passing through the exit paths,
    /// which normally wake a parent parked in wait4/waitid.
    WakeParent(u64),
    /// The pending signal ends it once a thread of it runs ([`announce_posted`]).
    WakeThread,
}

/// Does `p` run in the kernel only?  No program can signal such a process.
fn is_kernel_process(p: &crate::proc::Process) -> bool {
    p.vm_space.is_none() && (p.cr3 == 0 || p.cr3 == crate::mm::vmm::get_kernel_cr3())
}

/// Make `sig` pending for `p`, or take its default action if `p` has no signal
/// state.  A zombie is past both.  `thread`: for this one only.
fn post(p: &mut crate::proc::Process, sig: u8, thread: Option<u64>) -> Option<EndDue> {
    if p.state == crate::proc::ProcessState::Zombie {
        return None;
    }
    if let Some(ss) = p.signal_state.as_mut() {
        match thread {
            Some(tid) => ss.send_to_thread(sig, tid, p.pid),
            None => ss.send_for_pid(sig, p.pid),
        }
        return ss.fatal_pending().map(|_| EndDue::WakeThread);
    }
    let ends = matches!(SignalState::default_action(sig), SigDefault::Terminate | SigDefault::CoreDump);
    if !ends || p.state.is_terminating() {
        return None;
    }
    if p.vm_space.is_some() {
        return Some(EndDue::GroupExit);
    }
    p.state = crate::proc::ProcessState::Zombie;
    p.exit_code = -(sig as i32);
    p.term_signal = sig;
    crate::proc::proc_metrics::mark_exited(p.pid);
    Some(EndDue::WakeParent(p.parent_pid))
}

/// Post `sig` to the processes in `procs` that `to` names; 0 posts nothing and
/// only checks.  `from` is the program that sends it, or `None` for a signal of
/// the kernel, which needs no permission.
///
/// Fails with ESRCH if there is no such process, a zombie being one, and with
/// EPERM if the sender may signal none of them (kill(2)).  The caller holds
/// PROCESS_TABLE and does what is returned after releasing it.
pub(crate) fn post_signal(
    procs: &mut [crate::proc::Process], to: Addressee, sig: u8, from: Option<u64>,
) -> Result<alloc::vec::Vec<(u64, EndDue)>, i64> {
    let sender = match from {
        None => None,
        Some(pid) => {
            let p = procs.iter().find(|p| p.pid == pid).ok_or(ESRCH)?;
            let privileged = p.cap_effective & CAP_KILL != 0;
            Some(Sender { pid, uid: p.uid, euid: p.euid, pgid: p.pgid, sid: p.sid, privileged })
        }
    };
    let mut due = alloc::vec::Vec::new();
    let mut result = Err(ESRCH);
    for p in procs.iter_mut() {
        let addressed = match to {
            Addressee::Process(pid) | Addressee::Thread(pid, _) => p.pid == pid,
            Addressee::Group(pgid) => p.pgid == pgid,
            Addressee::OwnGroup => sender.is_some_and(|s| s.pgid == p.pgid),
            Addressee::Everyone => p.pid > INIT_PID && from != Some(p.pid) && !is_kernel_process(p),
        };
        if !addressed {
            continue;
        }
        if sender.is_some_and(|s| !s.may_signal(p, sig)) {
            if result.is_err() { result = Err(EPERM); }
            continue;
        }
        result = Ok(());
        // A program can neither end nor stop process 1, not even with a signal
        // that cannot be caught; `spare_init` sees to the others.
        let immune = is_kernel_process(p)
            || (p.pid == INIT_PID
                && (sigbit(sig) & UNBLOCKABLE_SIGNALS != 0 || p.signal_state.is_none()));
        if sig == 0 || (sender.is_some() && immune) {
            continue;
        }
        let thread = if let Addressee::Thread(_, tid) = to { Some(tid) } else { None };
        if let Some(end) = post(p, sig, thread) {
            due.push((p.pid, end));
        }
    }
    result.map(|()| due)
}

/// Send a signal: [`post_signal`] on the process table, then, with the table
/// released, whatever takes other locks.
fn send_signal(to: Addressee, sig: u8, from: Option<u64>) -> i64 {
    if sig >= MAX_SIGNAL {
        return EINVAL;
    }
    let posted = post_signal(&mut crate::proc::PROCESS_TABLE.lock()[..], to, sig, from);
    let due = match posted {
        Ok(due) => due,
        Err(errno) => return errno,
    };
    if sig == 0 {
        return 0;
    }
    let me = crate::proc::current_pid_lockless();
    let mut end_self = false;
    let mut ending = alloc::vec::Vec::new();
    for (pid, end) in due {
        match end {
            EndDue::GroupExit if pid == me => end_self = true, // last: it does not return
            EndDue::GroupExit => { crate::proc::exit_group_pid_signaled(pid, sig, -(sig as i64)); }
            EndDue::WakeParent(parent) => { crate::proc::wake_child_waiters(parent); }
            EndDue::WakeThread => ending.push(pid),
        }
    }
    // Wake any `epoll_pwait*`, `pselect6`, `ppoll` or signalfd-driven `read`
    // that the change of `pending` makes ready or interrupts.
    announce_posted(&ending);
    if end_self {
        crate::proc::exit_group_signaled(sig, -(sig as i64));
    }
    0
}

/// kill(2), with the arguments as the system call got them.  Both are C `int`s,
/// so only the low 32 bits of each count.
pub fn kill_arg(target: u64, sig: u64) -> i64 {
    let Some(sig) = signal_arg(sig) else { return EINVAL };
    let to = match target as i32 {
        0 => Addressee::OwnGroup,
        -1 => Addressee::Everyone,
        pid if pid > 0 => Addressee::Process(pid as u64),
        // INT_MIN too: 2^31 is a number that no group has, so ESRCH.
        group => Addressee::Group(group.unsigned_abs()),
    };
    send_signal(to, sig, Some(crate::proc::current_pid_lockless()))
}

/// tgkill(2), or tkill(2) if `tgid` is `None`, with the arguments as the system
/// call got them.  The thread must exist, and belong to the process if one is
/// given.  The signal is pending for that thread alone: only there does it run a
/// handler, interrupt a call, or show in sigpending(2), and it is gone when the
/// thread ends.  One that ends the process does so whichever thread notices it.
///
/// A handled signal is not brought to a thread that stays where it is: asleep in
/// futex(2), nanosleep(2), wait4(2) or a read(2) of a pipe or an eventfd, or
/// running in user mode.  The handler runs at that thread's next return from a
/// system call that looks for signals; no other thread runs it instead.
///
/// tkill(2) knows a thread by the number gettid(2) returns, and by no other.
/// For a first thread that should be the process ID, but here it can differ,
/// and tkill of the process ID then finds no thread, or another process's.  With
/// no `tgid` to compare, the number does not show which of the two was meant.
pub fn tgkill_arg(tgid: Option<u64>, tid: u64, sig: u64) -> i64 {
    let tid = tid as i32;
    let tgid = tgid.map(|t| t as i32);
    let Some(sig) = signal_arg(sig) else { return EINVAL };
    if tid <= 0 || tgid.is_some_and(|t| t <= 0) {
        return EINVAL;
    }
    // The process ID names the first thread (gettid(2)), whatever number that
    // thread was given here.
    let (pid, tid) = match tgid {
        Some(tgid) if tgid == tid => (tgid as u64, crate::proc::first_thread(tgid as u64)),
        _ => (crate::proc::pid_for_tid(tid as u64), tid as u64),
    };
    if pid == 0 || tgid.is_some_and(|t| t as u64 != pid) {
        return ESRCH;
    }
    send_signal(Addressee::Thread(pid, tid), sig, Some(crate::proc::current_pid_lockless()))
}

/// Send a signal of the kernel's own to a process.  Returns 0 or a negative
/// errno.  No permission is needed.
///
/// A negative number names a process group, -1 being group 1 and not every
/// process: this is not the kill(2) call, which is [`kill_arg`].
pub fn kill(target: u64, sig: u8) -> i64 {
    let target = target as i64;
    if target >= 0 {
        return send_signal(Addressee::Process(target as u64), sig, None);
    }
    match u32::try_from(target.unsigned_abs()) {
        Ok(pgid) => signal_group(pgid, sig),
        Err(_) => ESRCH,
    }
}

/// Send a signal of the kernel's own to every member of a process group, such
/// as one a terminal generates.  Returns 0, or ESRCH if the group is empty.
pub fn signal_group(pgid: u32, sig: u8) -> i64 {
    send_signal(Addressee::Group(pgid), sig, None)
}

/// The second half of posting a signal, for every sender in thread context, once
/// PROCESS_TABLE is released: wake a thread of each process in `ending`, which
/// the signal ends (`SignalState::fatal_pending`), for one that sleeps notices
/// it only if a thread of it runs; then ring the poll bell, attributed to
/// `PollBellSource::SignalInject`, and wake the threads that read or write a
/// terminal: a signal for a handler ends their call too (read(2), EINTR).
pub fn announce_posted(ending: &[u64]) {
    for &pid in ending {
        crate::ipc::waitlist::wake_for_fatal_signal(pid);
    }
    crate::ipc::waitlist::ring_poll_bell_for(
        crate::ipc::waitlist::PollBellSource::SignalInject);
    // signalfd readability is a direct function of `pending`, so the
    // same fire also represents a Signalfd readiness change.  Counted
    // separately so the kdb `bell-stats` table shows both attributions.
    crate::ipc::waitlist::BELL_RINGS_BY_SOURCE
        [crate::ipc::waitlist::PollBellSource::Signalfd as usize]
        .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    crate::drivers::tty::TTY0.wake_sleepers();
    crate::drivers::pty::wake_sleepers();
}

// ── Waiting for a signal ────────────────────────────────────────────────────
//
// pause(), sigsuspend() and pselect() end when a signal is delivered that runs
// a handler or ends the process (POSIX.1-2017), and the last two wait with a
// signal mask of their own.  It is not installed as the thread's blocked set while
// the thread waits: the thread tests `pending` against it and, under the same
// lock hold, claims the signal that ends its wait.  Nothing sent between the
// test and the sleep is lost, because posting a signal rings the poll bell and
// the test is repeated under the bell's lock (`waitlist::wait_poll_event`).
//
// The handler does run under that mask: from its start until sigreturn the mask,
// with `sa_mask` and the signal itself, is the blocked set of its thread.

/// The lowest signal pending for thread `tid` of `proc` and not in `mask` whose
/// delivery runs a handler or ends the process.  A lower one that does neither (a
/// stop signal) has its action applied here, as on the way back to user mode.
/// Process 1 gets
/// only the signals it has a handler for: one that `mask` lets through and that
/// would take its default action is discarded.  [`SignalState::spare_init`] goes
/// by the threads' own blocked sets and has let it stay.
fn next_interrupting_signal(proc: &mut crate::proc::Process, tid: u64, mask: u64) -> Option<u8> {
    let pid = proc.pid;
    loop {
        let ss = proc.signal_state.as_mut()?;
        if ss.ending.is_some() { return ss.ending; }
        let sig = lowest_signal(ss.pending_for(tid) & !mask)?;
        let default = SignalState::default_action(sig);
        let inert = match ss.actions[sig as usize] {
            _ if sig == SIGKILL => false,
            SigAction::Handler { .. } => false,
            SigAction::Ignore => true,
            SigAction::Default => pid == INIT_PID
                || !matches!(default, SigDefault::Terminate | SigDefault::CoreDump),
        };
        if !inert { return Some(sig); }
        let stops = matches!(ss.actions[sig as usize], SigAction::Default)
            && default == SigDefault::Stop && pid != INIT_PID;
        ss.take_from_set(tid, sigbit(sig), pid);
        if stops && !proc.state.is_terminating() {
            proc.state = crate::proc::ProcessState::Waiting;
        }
    }
}

/// If a signal would end a wait of the calling thread, take it, to be delivered
/// when the current system call returns, and return true; the call must then
/// return EINTR.  `wait_mask` is the blocked set of the wait, or `None` for the
/// thread's own.
pub fn claim_signal(pid: u64, wait_mask: Option<u64>) -> bool {
    let mut procs = crate::proc::PROCESS_TABLE.lock();
    let Some(proc) = procs.iter_mut().find(|p| p.pid == pid) else { return false };
    claim_from(proc, crate::proc::current_tid(), wait_mask)
}

/// [`claim_signal`] for thread `tid` of `proc`.
pub(crate) fn claim_from(proc: &mut crate::proc::Process, tid: u64, wait_mask: Option<u64>) -> bool {
    let pid = proc.pid;
    let Some(blocked) = proc.signal_state.as_ref().map(|ss| ss.blocked_by(tid)) else { return false };
    let wait_mask = wait_mask.map_or(blocked, |m| m & !UNBLOCKABLE_SIGNALS);
    let Some(sig) = next_interrupting_signal(proc, tid, wait_mask) else { return false };
    if let Some(ss) = proc.signal_state.as_mut() {
        ss.claim(tid, sig, wait_mask, pid);
    }
    true
}

/// Is a signal pending for process `pid` that ends a wait of class `class`, or
/// has the calling thread already taken one?  Only looks; the answer is a hint
/// for the caller to test its condition and then ask [`interrupted`].
/// Takes PROCESS_TABLE, unless the lock-free hint says that nothing is pending.
pub fn ends_wait(pid: u64, class: WaitClass) -> bool {
    if class == WaitClass::Uninterruptible || crate::proc::signal_pending_hint_get(pid) == 0 {
        return false;
    }
    let tid = crate::proc::current_tid();
    crate::proc::PROCESS_TABLE.lock().iter().find(|p| p.pid == pid)
        .and_then(|p| p.signal_state.as_ref())
        .is_some_and(|ss| ss.claimed.iter().any(|c| c.tid == tid)
            || ss.fatal_pending().is_some()
            || (class == WaitClass::Interruptible && ss.handler_pending(tid)))
}

/// Does a signal end the calling thread's wait of class `class`?  If so the
/// thread has taken it ([`claim_signal`]), and the system call returns EINTR, or
/// what it has done so far; the signal acts on the way back to user mode.
///
/// Ask after the last test of the wait's condition, so that an event that has
/// come wins over a signal, and with no wait-list lock held.
pub fn interrupted(class: WaitClass) -> bool {
    let pid = crate::proc::current_pid_lockless();
    if !ends_wait(pid, class) {
        return false;
    }
    let tid = crate::proc::current_tid();
    {
        let mut procs = crate::proc::PROCESS_TABLE.lock();
        let Some(ss) = procs.iter_mut().find(|p| p.pid == pid)
            .and_then(|p| p.signal_state.as_mut()) else { return false };
        if ss.claimed.iter().any(|c| c.tid == tid) {
            return true;
        }
        // One that ends the process goes before one that only runs a handler.
        if let Some(sig) = ss.fatal_pending() {
            ss.claim(tid, sig, ss.blocked_by(tid), pid);
            return true;
        }
    }
    class == WaitClass::Interruptible && claim_signal(pid, None)
}

/// For the ways out of a system call that deliver no signals, `int 0x80` and
/// `int 0x2E`: end the process if a signal that does so is claimed or pending.
/// Pending ones count because this thread may be the one that was woken for it,
/// and its call may have ended by an event all the same.  A claimed signal for a
/// handler becomes pending again.
pub fn finish_wait_without_frame() {
    let pid = crate::proc::current_pid_lockless();
    if crate::proc::signal_pending_hint_get(pid) == 0 {
        return;
    }
    let (fatal, put_back) = {
        let mut procs = crate::proc::PROCESS_TABLE.lock();
        let Some(ss) = procs.iter_mut().find(|p| p.pid == pid)
            .and_then(|p| p.signal_state.as_mut()) else { return };
        let tid = crate::proc::current_tid();
        match ss.take_claimed(tid, pid) {
            Some(c) if c.fatal => (Some(c.sig), false),
            Some(c) => {
                if c.alone { ss.send_to_thread(c.sig, tid, pid) } else { ss.send_for_pid(c.sig, pid) }
                (ss.fatal_pending(), true)
            }
            None => (ss.fatal_pending(), false),
        }
    };
    if let Some(sig) = fatal {
        crate::serial_println!("[SIGNAL] Process {} ended by signal {} (in a wait)", pid, sig);
        crate::proc::exit_group_signaled(sig, -(sig as i64));
    }
    if put_back {
        // Another thread may have looked while it was claimed, and sleep again.
        announce_posted(&[]);
    }
}

/// One look of sigtimedwait(2): `Ok(sig)` takes a pending signal of `set`,
/// `Err(true)` says that another signal's action ends the wait.
pub fn take_or_interrupted(pid: u64, set: u64) -> Result<u8, bool> {
    let mut procs = crate::proc::PROCESS_TABLE.lock();
    let Some(proc) = procs.iter_mut().find(|p| p.pid == pid) else { return Err(true) };
    let Some(ss) = proc.signal_state.as_mut() else { return Err(false) };
    let tid = crate::proc::current_tid();
    if let Some(sig) = ss.take_from_set(tid, set & !UNBLOCKABLE_SIGNALS, pid) {
        return Ok(sig);
    }
    let blocked = ss.blocked_by(tid);
    Err(next_interrupting_signal(proc, tid, blocked).is_some())
}

/// Check and deliver pending signals for the current process.
/// Called from the scheduler before returning to user mode.
/// Returns true if a signal was handled (process may have been terminated).
pub fn check_signals() -> bool {
    let pid = crate::proc::current_pid();
    
    let mut procs = crate::proc::PROCESS_TABLE.lock();
    let proc = match procs.iter_mut().find(|p| p.pid == pid) {
        Some(p) => p,
        None => return false,
    };

    let sig_state = match proc.signal_state.as_mut() {
        Some(s) => s,
        None => return false,
    };

    let sig = match sig_state.dequeue_for_pid(pid) {
        Some(s) => s,
        None => return false,
    };

    // SIGKILL and SIGSTOP cannot be caught or ignored
    if sig == SIGKILL {
        crate::serial_println!("[SIGNAL] Process {} killed by SIGKILL", pid);
        drop(procs);
        // Per `signal(7)` ("Standard signals"): a lethal signal terminates
        // every thread in the target process, not just the thread that
        // observes it.  Conceptually equivalent to `exit_group(2)`, so
        // every sibling owes a CLEARTID write + FUTEX_WAKE per `clone(2)`
        // ("C library/kernel ABI differences", CLONE_CHILD_CLEARTID) and
        // `futex(2)` (NOTES on task-exit semantics) — otherwise a cross-
        // thread joiner parked in `FUTEX_WAIT` on a sibling's joinstate
        // never wakes (CWE-833 Deadlock).  Helper from PR #375 already
        // covers `exit_group(2)`; this is the K1 audit's lethal-signal
        // companion (F1b).
        crate::proc::exit_group_signaled(sig, -(sig as i64));
    }

    match sig_state.actions[sig as usize] {
        SigAction::Ignore => {
            // Do nothing
            false
        }
        SigAction::Default => {
            match SignalState::default_action(sig) {
                SigDefault::Terminate | SigDefault::CoreDump => {
                    crate::serial_println!("[SIGNAL] Process {} terminated by signal {}", pid, sig);
                    drop(procs);
                    // See SIGKILL branch above: a default-action terminate
                    // (`signal(7)` "Term"/"Core") is also a group exit per
                    // POSIX-1.2017 `_exit(2)` / `kill(2)` and Linux
                    // `clone(2)`; CLEARTID for every sibling is required.
                    crate::proc::exit_group_signaled(sig, -(sig as i64));
                }
                SigDefault::Stop => {
                    // Never take an exit another thread has begun back.
                    if !proc.state.is_terminating() {
                        proc.state = crate::proc::ProcessState::Waiting;
                    }
                    crate::serial_println!("[SIGNAL] Process {} stopped by signal {}", pid, sig);
                    true
                }
                SigDefault::Continue => {
                    if proc.state == crate::proc::ProcessState::Waiting {
                        proc.state = crate::proc::ProcessState::Active;
                    }
                    false
                }
                SigDefault::Ignore => false,
            }
        }
        SigAction::Handler { .. } => {
            // Handler delivery is done by signal_check_on_syscall_return().
            // If we reach here (called from scheduler), just log and skip.
            crate::serial_println!("[SIGNAL] Process {} has handler for signal {} (delivery via syscall return path)", pid, sig);
            // Re-queue the signal so the syscall-return path can pick it up.
            sig_state.send_for_pid(sig, pid);
            false
        }
    }
}

// ── SA_SIGINFO flag constant (per POSIX.1-2017 sigaction(2)) ────────────────

/// Handler is SA_SIGINFO style: void handler(int, siginfo_t *, ucontext_t *).
/// Stored in SignalState::action_flags[]; value matches Linux x86_64 ABI.
pub const SA_SIGINFO: u64 = 0x0000_0004;
/// In the SIGCHLD action: no SIGCHLD when a child stops or continues.  It says
/// nothing about a child's end, nor about wait4/waitid.
pub const SA_NOCLDSTOP: u64 = 0x0000_0001;

// ── sigaction(2) handler-address bound ──────────────────────────────────────

/// `SIG_DFL` as encoded in `sigaction.sa_handler` (POSIX.1-2017 `<signal.h>`).
pub const SIG_DFL: u64 = 0;
/// `SIG_IGN` as encoded in `sigaction.sa_handler` (POSIX.1-2017 `<signal.h>`).
pub const SIG_IGN: u64 = 1;

/// Is `handler` an address the kernel may install as a `sigaction(2)`
/// disposition?
///
/// A registered handler address is not merely dereferenced.  Signal delivery
/// writes it into the RIP (and RCX) slot of the syscall-return frame, where a
/// Ring-0 control transfer consumes it — and both SYSRETQ and IRETQ raise #GP
/// **at CPL 0** on a non-canonical target (Intel SDM Vol. 2B `SYSRET`;
/// Vol. 3A §6.14.4), with the user RSP already loaded and no IST stack on
/// vector 13.  An unbounded handler address is therefore a kernel fault
/// reachable by any process that calls `sigaction(2)` — CWE-617, the
/// CVE-2012-0217 shape.
///
/// Bounding the address at registration establishes the invariant that
/// whatever reaches those instructions is always canonical user space.
/// `sys_sigreturn` enforces the same bound, from the same constant, on the
/// resume RIP it reads back out of the (user-writable) signal frame, so the
/// invariant holds end to end.
///
/// The `SIG_DFL` / `SIG_IGN` sentinels are dispositions rather than code
/// addresses and never reach a control transfer, so they are always accepted.
#[inline]
pub fn is_installable_handler(handler: u64) -> bool {
    handler == SIG_DFL
        || handler == SIG_IGN
        || handler < crate::syscall::USER_VA_LIMIT
}

// ── ucontext_t layout (x86_64 System V ABI / POSIX.1-2017) ─────────────────
//
// Per the x86_64 System V psABI §3.4 and POSIX.1-2017 <ucontext.h>:
//
//   offset   0: uc_flags  (u64)
//   offset   8: uc_link   (u64, pointer to chained ucontext_t)
//   offset  16: uc_stack  (stack_t, 24 bytes: ss_sp u64, ss_flags i32+pad, ss_size u64)
//   offset  40: uc_mcontext (mcontext_t, 256 bytes):
//                 offset  40: gregs[23] (long long [23], 184 bytes) — REG_R8..REG_CR2
//                 offset 224: fpregs    (u64, pointer to fpregset_t; NULL = no FPU state)
//                 offset 232: __reserved1 ([u64; 8], 64 bytes)
//   offset 296: uc_sigmask (sigset_t, 128 bytes — glibc uses 128 B; kernel uses 8 B)
//
// Total: 424 bytes.  We allocate this much on the user stack for correctness;
// only the fields listed below need valid data for the handlers we care about.
//
// gregs[] index constants (from <sys/ucontext.h>, x86_64):
//   REG_R8=0  REG_R9=1  REG_R10=2  REG_R11=3  REG_R12=4  REG_R13=5  REG_R14=6  REG_R15=7
//   REG_RDI=8  REG_RSI=9  REG_RBP=10  REG_RBX=11  REG_RDX=12  REG_RAX=13  REG_RCX=14
//   REG_RSP=15  REG_RIP=16  REG_EFL=17  REG_CSGSFS=18  REG_ERR=19  REG_TRAPNO=20
//   REG_OLDMASK=21  REG_CR2=22
//
// The struct is part of the [`FrameImage`] that is built in kernel memory and
// copied out; #[repr(C)] guarantees the layout matches the ABI.

#[repr(C)]
pub(crate) struct UContext {
    uc_flags:         u64,       //   0
    uc_link:          u64,       //   8
    uc_stack_ss_sp:   u64,       //  16
    uc_stack_ss_flags: u32,      //  24
    _pad_stack:       u32,       //  28
    uc_stack_ss_size: u64,       //  32
    // uc_mcontext.gregs[23] starts at offset 40
    gregs:            [u64; 23], //  40..224   (184 bytes)
    fpregs:           u64,       // 224        (pointer to fpregset, NULL = none)
    _reserved:        [u64; 8],  // 232..296   (64 bytes)
    // uc_sigmask: glibc sigset_t is 128 bytes (16 × u64); only [0] is meaningful
    uc_sigmask:       [u64; 16], // 296..424   (128 bytes)
}

const _UCONTEXT_SIZE_CHECK: () = {
    assert!(core::mem::size_of::<UContext>() == 424);
};

/// Stack allocation needed for one ucontext_t.
pub(crate) const UCONTEXT_SIZE: u64 = 424;

/// Re-exported for test_runner (test 18c).
pub type UContextExport = UContext;
/// Re-exported for test_runner (test 18c).
pub const UCONTEXT_SIZE_EXPORT: u64 = UCONTEXT_SIZE;

// ── Fatal signals on the other returns to user mode ─────────────────────────

/// End the current process if a signal is pending whose action is to do so.
///
/// For the returns to user mode that are not the end of a system call: the
/// timer tick, a resolved page fault, and a thread's first entry.  A program
/// that makes no system calls is ended here, within one tick (POSIX.1-2017 XSH
/// 2.4.1, signal(7)).  Signals with a handler, and stop signals, are left for
/// [`signal_check_on_syscall_return`].
///
/// Call only when about to enter user mode on the current thread's kernel stack
/// and its process's address space, with no lock held.  Costs two loads if the
/// process's pending hint is zero.  Otherwise it enables interrupts before it
/// takes PROCESS_TABLE, whose holder may be waiting for this CPU to answer a TLB
/// shootdown, and returns with them disabled.  That is the path of every call
/// while a blocked or handled signal stays pending, and always for a pid at or
/// above [`SIGNAL_HINT_TABLE_SIZE`](crate::proc::SIGNAL_HINT_TABLE_SIZE), which
/// has no hint of its own.
pub fn end_process_on_fatal_signal() {
    let pid = crate::proc::current_pid_lockless();
    if crate::proc::signal_pending_hint_get(pid) == 0 {
        return;
    }
    crate::hal::enable_interrupts();
    #[cfg(feature = "test-mode")]
    crate::proc::exit_test_hook::fatal_lookup();
    let fatal = crate::proc::PROCESS_TABLE.lock().iter_mut()
        .find(|p| p.pid == pid)
        .and_then(|p| p.signal_state.as_mut())
        .and_then(|s| s.dequeue_fatal_for_pid(pid));
    if let Some(sig) = fatal {
        crate::serial_println!("[SIGNAL] Process {} ended by signal {} (in user mode)", pid, sig);
        // Not a system call: the frame recorded for this CPU is an earlier
        // one's, since overwritten, and the exit's diagnostics would read it.
        crate::syscall::invalidate_syscall_frame();
        #[cfg(feature = "test-mode")]
        crate::proc::exit_test_hook::fatal_exit();
        crate::proc::exit_group_signaled(sig, -(sig as i64));
    }
    crate::hal::disable_interrupts();
}

// ── Signal Delivery on Syscall Return ───────────────────────────────────────

/// Called from the `syscall_entry` assembly stub after `dispatch()` returns.
///
/// `frame` points to the saved register state on the kernel stack.  After the
/// rdi/rsi saves were added (PR #186) the layout is:
///
/// ```text
/// frame[0]  = saved RAX (syscall result)
/// frame[1]  = saved RDI (user rdi — syscall arg1)
/// frame[2]  = saved RSI (user rsi — syscall arg2)
/// frame[3]  = saved RDX (user rdx — syscall arg3)
/// frame[4]  = saved R8  (user r8  — syscall arg5)
/// frame[5]  = saved R9  (user r9  — syscall arg6)
/// frame[6]  = saved R10 (user r10 — syscall arg4)
/// frame[7]  = saved R15
/// frame[8]  = saved R14
/// frame[9]  = saved R13
/// frame[10] = saved R12
/// frame[11] = saved RBX
/// frame[12] = saved RBP
/// frame[13] = saved R11 (user R11)
/// frame[14] = saved RCX (user RCX)
/// frame[15] = saved user RSP
/// frame[16] = interrupted RIP
/// frame[17] = interrupted RFLAGS
/// ```
///
/// Slots 13/14 and 16/17 are independent even though the SYSCALL instruction
/// leaves them pairwise equal on entry (it copies RIP→RCX and RFLAGS→R11 per
/// Intel SDM Vol. 2B).  `sys_sigreturn` can reinstate a context in which they
/// differ; `syscall_entry`'s epilogue selects SYSRETQ or IRETQ accordingly.
///
/// If a pending signal has a user handler, this function builds a `SignalFrame`
/// on the user stack and rewrites the RIP slots `frame[14]`/`frame[16]` (→
/// handler), `frame[15]` (RSP → signal frame) and the RFLAGS slots
/// `frame[13]`/`frame[17]` (see [`handler_entry_rflags`]).  For SA_SIGINFO
/// handlers it also builds a `ucontext_t` and patches `frame[2]` (RSI →
/// &siginfo_t) and `frame[3]` (RDX → &ucontext_t).
///
/// Returns the signal number (> 0) when a handler was delivered so the asm
/// stub can place it in RDI.  Returns 0 when no signal was delivered.
#[no_mangle]
pub extern "C" fn signal_check_on_syscall_return(frame: *mut u64) -> u64 {
    // ── Lock-free fast path ─────────────────────────────────────────────────
    // Read the per-PID hint atomically (Acquire) before touching any lock.
    // If the hint is zero, no signals are pending: Release store in
    // send_for_pid/dequeue_for_pid guarantees visibility.
    let pid = crate::proc::current_pid_lockless();
    if crate::proc::signal_pending_hint_get(pid) == 0 {
        SIGNAL_FAST_PATH_COUNT.fetch_add(1, Ordering::Relaxed);
        return 0;
    }

    // ── Slow path: at least one signal may be pending ───────────────────────
    let pid = crate::proc::current_pid();

    let mut procs = crate::proc::PROCESS_TABLE.lock();
    let proc_entry = match procs.iter_mut().find(|p| p.pid == pid) {
        Some(p) => p,
        None => return 0,
    };

    let is_linux = proc_entry.linux_abi
        || proc_entry.subsystem == crate::win32::SubsystemType::Linux;

    let sig_state = match proc_entry.signal_state.as_mut() {
        Some(s) => s,
        None => return 0,
    };

    // A signal this thread's own wait ended with comes first, and is delivered
    // under the set it waited with.
    let tid = crate::proc::current_tid();
    let blocked = sig_state.blocked_by(tid);
    let (sig, mask, fatal) = match sig_state.take_claimed(tid, pid) {
        Some(c) => (c.sig, c.wait_mask, c.fatal),
        None => match sig_state.dequeue_by(tid, pid) {
            Some(s) => (s, blocked, s == SIGKILL),
            // One that this thread blocks and another does not ends the process
            // all the same, and this may be the thread that was woken for it.
            None => match sig_state.dequeue_fatal_for_pid(pid) {
                Some(s) => (s, blocked, true),
                None => return 0,
            },
        },
    };

    // SIGKILL, or a signal that this thread left its wait for because it ends the
    // process (`ClaimedSignal::fatal`) — terminate immediately.
    if fatal {
        crate::serial_println!("[SIGNAL] Process {} killed by signal {} (syscall return)", pid, sig);
        drop(procs);
        // Mirror of the `check_signals()` SIGKILL branch.  Per `signal(7)`
        // a lethal signal kills the whole thread group; CLEARTID must
        // fire for every sibling before any of them is reaped, otherwise
        // `pthread_join(3)` waiters on this group block indefinitely
        // (CWE-833).  See `clone(2)` CLONE_CHILD_CLEARTID and `futex(2)`
        // NOTES on task-exit semantics.
        crate::proc::exit_group_signaled(sig, -(sig as i64));
    }

    let action = sig_state.actions[sig as usize];

    match action {
        SigAction::Ignore => 0,
        // Claimed for a handler that another thread has removed since.
        SigAction::Default if pid == INIT_PID => 0,
        SigAction::Default => {
            match SignalState::default_action(sig) {
                SigDefault::Terminate | SigDefault::CoreDump => {
                    crate::serial_println!(
                        "[SIGNAL] Process {} terminated by signal {} (syscall return)",
                        pid, sig
                    );
                    drop(procs);
                    // Default-action terminate is also a group exit; see
                    // the SIGKILL branch above for the full citation.
                    crate::proc::exit_group_signaled(sig, -(sig as i64));
                }
                SigDefault::Stop => {
                    // As in `check_signals`: an exit already begun stands.
                    if !proc_entry.state.is_terminating() {
                        proc_entry.state = crate::proc::ProcessState::Waiting;
                    }
                    0
                }
                SigDefault::Continue => {
                    if proc_entry.state == crate::proc::ProcessState::Waiting {
                        proc_entry.state = crate::proc::ProcessState::Active;
                    }
                    0
                }
                SigDefault::Ignore => 0,
            }
        }
        SigAction::Handler { addr: handler_addr, restorer } => {
            // ── Build signal frame on user stack ────────────────────────
            //
            // Frame layout (see syscall_entry in arch/x86_64/idt.rs):
            //   frame[0]=rax  frame[1]=rdi  frame[2]=rsi  frame[3]=rdx
            //   frame[4]=r8   frame[5]=r9   frame[6]=r10
            //   frame[7]=r15  frame[8]=r14  frame[9]=r13  frame[10]=r12
            //   frame[11]=rbx frame[12]=rbp
            //   frame[13]=r11 frame[14]=rcx frame[15]=user_RSP
            //   frame[16]=user_RIP  frame[17]=user_RFLAGS

            let saved_rax = unsafe { *frame.add(0) };
            let saved_rdi = unsafe { *frame.add(1) };
            let saved_rsi = unsafe { *frame.add(2) };
            let saved_rdx = unsafe { *frame.add(3) };
            let saved_r8  = unsafe { *frame.add(4) };
            let saved_r9  = unsafe { *frame.add(5) };
            let saved_r10 = unsafe { *frame.add(6) };
            let saved_r15 = unsafe { *frame.add(7) };
            let saved_r14 = unsafe { *frame.add(8) };
            let saved_r13 = unsafe { *frame.add(9) };
            let saved_r12 = unsafe { *frame.add(10) };
            let saved_rbx = unsafe { *frame.add(11) };
            let saved_rbp = unsafe { *frame.add(12) };
            let saved_r11 = unsafe { *frame.add(13) }; // user R11
            let saved_rcx = unsafe { *frame.add(14) }; // user RCX
            let saved_rsp = unsafe { *frame.add(15) }; // user RSP
            let saved_rip = unsafe { *frame.add(16) }; // interrupted RIP
            let saved_rflags = unsafe { *frame.add(17) }; // interrupted RFLAGS
            let saved_mask = blocked;

            let action_flags = sig_state.action_flags[sig as usize];
            let want_siginfo = (action_flags & SA_SIGINFO) != 0;

            // Determine the restorer (trampoline) address.
            let restorer_addr = if restorer != 0 {
                restorer
            } else if is_linux {
                TRAMPOLINE_VADDR + TRAMPOLINE_LINUX_OFFSET
            } else {
                TRAMPOLINE_VADDR
            };

            // The choice is made: `sig` is taken and blocked together with what
            // its handler asked for, in this hold, so no other thread sees the
            // one without the other.  The frame is written without the lock.
            sig_state.block_for_handler(tid, mask, sig, pid);
            drop(procs);

            // ── User stack layout (growing downward) ─────────────────────
            //   red zone, floating-point state (`fpstate_va`), then at new_rsp
            //   the FrameImage: SignalFrame, and for SA_SIGINFO handlers also
            //   ucontext_t and siginfo_t.
            let payload = if want_siginfo { FRAME_IMAGE_SIZE } else { FRAME_UC_OFFSET };
            let (fpstate_va, new_rsp) = place_frame(saved_rsp, payload);
            let total = saved_rsp.wrapping_sub(new_rsp);
            let ucontext_va = new_rsp.wrapping_add(FRAME_UC_OFFSET);
            let siginfo_va = new_rsp.wrapping_add(FRAME_INFO_OFFSET);
            let mut image = FrameImage::zeroed();
            let sig_frame_ptr = &mut image.frame as *mut SignalFrame;

            // W215 axis-B probe: signal-frame delivery into a user stack
            // that happens to back onto a cache-resident frame (e.g. a
            // libxul mmap aliasing the worker thread's signal stack).
            #[cfg(feature = "firefox-test-core")]
            crate::mm::w215_diag::probe(
                crate::mm::w215_diag::Writer::Sigframe,
                new_rsp as *const u8,
                total as usize,
            );

            unsafe {
                (*sig_frame_ptr).restorer   = restorer_addr;
                (*sig_frame_ptr).sig_num    = sig as u64;
                (*sig_frame_ptr).saved_mask = saved_mask;
                (*sig_frame_ptr).saved_rsp  = saved_rsp;
                (*sig_frame_ptr).saved_r15  = saved_r15;
                (*sig_frame_ptr).saved_r14  = saved_r14;
                (*sig_frame_ptr).saved_r13  = saved_r13;
                (*sig_frame_ptr).saved_r12  = saved_r12;
                (*sig_frame_ptr).saved_rbx  = saved_rbx;
                (*sig_frame_ptr).saved_rbp  = saved_rbp;
                (*sig_frame_ptr).saved_r11  = saved_r11;
                (*sig_frame_ptr).saved_rcx  = saved_rcx;
                (*sig_frame_ptr).saved_rax  = saved_rax;
                // Caller-saved args — see SignalFrame doc + psABI §3.2.3.
                (*sig_frame_ptr).saved_rdi  = saved_rdi;
                (*sig_frame_ptr).saved_rsi  = saved_rsi;
                (*sig_frame_ptr).saved_rdx  = saved_rdx;
                (*sig_frame_ptr).saved_r8   = saved_r8;
                (*sig_frame_ptr).saved_r9   = saved_r9;
                (*sig_frame_ptr).saved_r10  = saved_r10;
                // Where `store_frame` puts the interrupted FPU/SSE/AVX
                // registers; sys_sigreturn restores them from there.
                (*sig_frame_ptr).fpstate    = fpstate_va;
                // Interrupted RIP/RFLAGS, carried separately from RCX/R11 so
                // that sigreturn restores all four (psABI §3.2.3).
                (*sig_frame_ptr).saved_rip    = saved_rip;
                (*sig_frame_ptr).saved_rflags = saved_rflags;
            }

            if want_siginfo {
                image.frame.sig_num |= HAS_UCONTEXT;
                // ── Write ucontext_t ──────────────────────────────────────
                // Per x86_64 System V psABI §3.4 and POSIX.1-2017 sigaction(2):
                // the third argument to an SA_SIGINFO handler is a pointer to a
                // ucontext_t populated with the interrupted register state.
                {
                    let uc = &mut image.uc;
                    // uc_flags, uc_link, uc_stack — all zero (no alt-stack)
                    // Populate gregs[]; indices per <sys/ucontext.h> x86_64:
                    //   0=R8 1=R9 2=R10 3=R11 4=R12 5=R13 6=R14 7=R15
                    //   8=RDI 9=RSI 10=RBP 11=RBX 12=RDX 13=RAX 14=RCX
                    //   15=RSP 16=RIP 17=EFL 18=CSGSFS 19=ERR 20=TRAPNO
                    //   21=OLDMASK 22=CR2
                    uc.gregs[0]  = saved_r8;
                    uc.gregs[1]  = saved_r9;
                    uc.gregs[2]  = saved_r10;
                    uc.gregs[3]  = saved_r11; // REG_R11 = user R11
                    uc.gregs[4]  = saved_r12;
                    uc.gregs[5]  = saved_r13;
                    uc.gregs[6]  = saved_r14;
                    uc.gregs[7]  = saved_r15;
                    uc.gregs[8]  = saved_rdi;
                    uc.gregs[9]  = saved_rsi;
                    uc.gregs[10] = saved_rbp;
                    uc.gregs[11] = saved_rbx;
                    uc.gregs[12] = saved_rdx;
                    uc.gregs[13] = saved_rax;
                    uc.gregs[14] = saved_rcx; // REG_RCX = user RCX
                    uc.gregs[15] = saved_rsp;
                    uc.gregs[16] = saved_rip;    // REG_RIP = interrupted RIP
                    uc.gregs[17] = saved_rflags; // REG_EFL = interrupted RFLAGS
                    // REG_CSGSFS (18): CS=0x33 for user; GS/FS managed by kernel
                    uc.gregs[18] = 0x33;
                    // REG_ERR (19) = 0 (no hardware error code for syscall path)
                    // REG_TRAPNO (20) = 0 (not a hardware trap)
                    uc.gregs[21] = saved_mask; // REG_OLDMASK
                    // REG_CR2 (22) = 0 (not a page fault)
                    // fpregs = NULL (no FPU state saved on syscall path)
                    uc.uc_sigmask[0] = saved_mask;
                }

                // ── Write minimal siginfo_t ───────────────────────────────
                // POSIX.1-2017 §2.4.3: si_signo, si_errno, si_code.
                // For software-posted signals (kill/tgkill/sigqueue), si_code = SI_USER (0).
                image.info[0..4].copy_from_slice(&(sig as i32).to_ne_bytes());
                // si_errno = 0, si_code = 0 (SI_USER)

                // Patch RSI and RDX in the kernel frame for the 3-arg ABI.
                unsafe {
                    *frame.add(2) = siginfo_va;   // RSI → &siginfo_t
                    *frame.add(3) = ucontext_va;  // RDX → &ucontext_t
                }
            }

            if !store_frame(fpstate_va, new_rsp, &image, payload) {
                // signal(7): a frame that cannot be set up ends the process
                // with SIGSEGV, whatever its action for SIGSEGV is.
                crate::serial_println!(
                    "[SIGNAL] Process {} signal {}: no writable stack for the handler \
                     frame at {:#x}+{}; terminating with SIGSEGV",
                    pid, sig, new_rsp, total
                );
                crate::proc::exit_group_signaled(SIGSEGV, -(SIGSEGV as i64));
            }

            // Rewrite the kernel stack frame so the epilogue enters the handler.
            // Both the RIP slot and the RCX slot are set, and both the RFLAGS
            // slot and the R11 slot: keeping each pair equal keeps this return
            // on the cheap SYSRETQ path (which takes RIP from RCX and RFLAGS
            // from R11 — Intel SDM Vol. 2B).  RCX/R11 at handler *entry* are
            // caller-saved and therefore undefined per the psABI, so
            // overwriting them costs nothing; the handler's own return goes
            // through sigreturn, which reinstates the true values.
            let entry_rflags = handler_entry_rflags(saved_rflags);
            unsafe {
                *frame.add(1)  = sig as u64;   // RDI = signo (first arg)
                *frame.add(13) = entry_rflags; // R11 → handler RFLAGS
                *frame.add(14) = handler_addr; // RCX → handler RIP
                *frame.add(15) = new_rsp;      // user RSP → signal frame
                *frame.add(16) = handler_addr; // RIP  → handler
                *frame.add(17) = entry_rflags; // RFLAGS → handler RFLAGS
            }

            crate::serial_println!(
                "[SIGNAL] Delivering signal {} to PID {} handler={:#x} frame={:#x} siginfo={}",
                sig, pid, handler_addr, new_rsp,
                if want_siginfo { "SA_SIGINFO" } else { "classic" }
            );

            // Bump the per-tid delivery counter so the SSP-diag
            // RIP-disambiguator can tell sigreturn-mid-frame from
            // normal canary-fail flow.  Best-effort lossy cache; see
            // [`record_signal_delivered`] for semantics.
            record_signal_delivered(crate::proc::current_tid());

            // The store may have slept: do not enter the handler in a thread
            // that a sibling's group exit killed meanwhile.
            crate::proc::park_if_killed();

            sig as u64
        }
    }
}

// ── SIGSEGV Delivery from Hardware Exception ISR ─────────────────────────────

/// Attempt to deliver SIGSEGV to the current process from a page-fault ISR.
///
/// Called when `handle_page_fault` returns `false` for a Ring-3 fault.  If the
/// process has a `SigAction::Handler` for SIGSEGV, this function:
///
/// 1. Builds a [`SignalFrame`] on the user stack (callee-saved GPRs zeroed —
///    acceptable because SIGSEGV handlers either `siglongjmp` or terminate).
/// 2. Writes a minimal 128-byte `siginfo_t` with `si_addr = cr2` above the
///    signal frame so that `RSI` can point to it.
/// 3. Modifies `frame.rip` → handler address and `frame.rsp` → new stack so
///    that `iretq` in the ISR stub lands directly in the user handler, and
///    clears the direction flag in `frame.rflags` ([`handler_entry_rflags`]).
/// 4. Patches the saved `RDI`/`RSI` on the kernel ISR stack so the handler
///    receives `(signo=11, siginfo_ptr, 0)` per the Linux SA_SIGINFO ABI.
///
/// Returns `true` if delivery was set up; `false` if the process has no
/// handler, or its frame cannot be stored: the caller ends the process.
///
/// # Safety
/// * `frame` must be the `InterruptFrame` produced by the `isr_with_error`
///   or `isr_no_error` naked stub.  The 128 bytes *below* `frame` in memory
///   (lower virtual addresses) are the 15 pushed GPRs followed by the error
///   code (or fake zero), as documented in `arch/x86_64/idt.rs`:
///     frame[-1]=error_code, frame[-2]=rax, frame[-3]=rcx, frame[-4]=rdx,
///     frame[-5]=rsi,  frame[-6]=rdi,  frame[-7]=r8,   frame[-8]=r9,
///     frame[-9]=r10,  frame[-10]=r11, frame[-11]=rbx, frame[-12]=rbp,
///     frame[-13]=r12, frame[-14]=r13, frame[-15]=r14, frame[-16]=r15.
/// * No lock may be held: storing the frame can fault (see [`store_frame`]).
pub unsafe fn deliver_sigsegv_from_isr(
    cr2: u64,
    error_code: u64,
    frame: *mut crate::arch::x86_64::idt::InterruptFrame,
) -> bool {
    // SEGV_MAPERR (1, not-present) / SEGV_ACCERR (2, protection) per
    // POSIX.1-2017 §2.4.2; chosen here from the #PF error-code present bit.
    //
    // Except for an address in the kernel half: no user mapping can exist
    // there, so the fault is always reported as SEGV_MAPERR with the error
    // code's P bit forced on.  Passing the hardware P bit through would tell
    // ring 3 which kernel pages are present (ACCERR for a mapped kernel page,
    // MAPERR for a hole such as a heap guard page) — a probe of the kernel
    // layout that costs one fault per page.  Reporting every kernel-half
    // fault identically leaks nothing.
    let (si_code, error_code): (i32, u64) = if cr2 >= crate::syscall::USER_VA_LIMIT {
        (1, error_code | 1)
    } else if error_code & 1 != 0 {
        (2, error_code)
    } else {
        (1, error_code)
    };
    deliver_fault_signal_from_isr(SIGSEGV, si_code, cr2, error_code, frame)
}

/// Deliver a synchronous fault signal (SIGSEGV or SIGBUS) to the faulting
/// Ring-3 thread from the page-fault ISR by synthesising a signal frame on the
/// user stack and redirecting IRET to the installed handler.  Returns `false`
/// if the process has no user handler installed for `signo` (Default/Ignore), or
/// if the frame cannot be stored (see [`store_frame`]) — the caller then kills
/// the process.
///
/// `signo` is the signal number (`SIGSEGV` for an unmapped/protection fault,
/// `SIGBUS` per POSIX `mmap(2)` for a reference to a portion of a file mapping
/// that has no backing — e.g. a still-live `MAP_SHARED` mapping whose backing
/// inode was truncated/removed).  `si_code` is the `siginfo_t.si_code` (e.g.
/// `SEGV_MAPERR`/`SEGV_ACCERR` for SIGSEGV, `BUS_ADRERR`=3 for SIGBUS).
pub unsafe fn deliver_fault_signal_from_isr(
    signo: u8,
    si_code: i32,
    cr2: u64,
    error_code: u64,
    frame: *mut crate::arch::x86_64::idt::InterruptFrame,
) -> bool {
    deliver_trap_signal_from_isr(signo, si_code, cr2, error_code, 14, frame)
}

/// Test-only: waits for the process table in fault delivery during which a TLB
/// shootdown ran out of time.  With two CPUs only the waiting one can have
/// failed to answer it.
#[cfg(feature = "test-mode")]
pub static DELIVERY_WAITS_UNANSWERED: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// [`deliver_fault_signal_from_isr`] for a trap other than #PF: `trapno` is
/// the IDT vector reported in `uc_mcontext.gregs[REG_TRAPNO]` (Intel SDM
/// Vol. 3A §6.15).  The ISR frame below `frame` must have the 16-slot layout
/// of the exception stubs (error code, then RAX..R15).
pub unsafe fn deliver_trap_signal_from_isr(
    signo: u8,
    si_code: i32,
    cr2: u64,
    error_code: u64,
    trapno: u64,
    frame: *mut crate::arch::x86_64::idt::InterruptFrame,
) -> bool {
    let pid = crate::proc::current_pid();
    // Interrupts can be off here (the #PF gate): a sibling in fork(2) may hold
    // the table while it waits for this CPU to acknowledge a TLB shootdown.
    #[cfg(feature = "test-mode")]
    let timeouts = crate::mm::tlb::stats().ack_timeouts;
    let mut procs = crate::proc::lock_process_table_draining();
    #[cfg(feature = "test-mode")]
    if crate::mm::tlb::stats().ack_timeouts != timeouts {
        DELIVERY_WAITS_UNANSWERED.fetch_add(1, Ordering::Relaxed);
    }
    let proc_entry = match procs.iter_mut().find(|p| p.pid == pid) {
        Some(p) => p,
        None => return false,
    };

    let is_linux = proc_entry.linux_abi
        || proc_entry.subsystem == crate::win32::SubsystemType::Linux;

    let user_rip = (*frame).rip;

    // Snapshot the VMA containing user_rip plus up to a handful of
    // executable file-backed neighbours.  Done now, BEFORE we reborrow
    // `proc_entry.signal_state`, so the snapshot does not alias the
    // later `&mut sig_state` borrow.  The actual print happens at the
    // end of this function so PROCESS_TABLE is not held across the
    // serial writes.  See the `[SIGNAL/VMA]` emission block below.
    let vma_snapshot = signal_vma_snapshot(proc_entry.vm_space.as_ref(), user_rip, cr2);

    let sig_state = match proc_entry.signal_state.as_mut() {
        Some(s) => s,
        None => return false,
    };

    let action = sig_state.actions[signo as usize];
    let (handler_addr, restorer) = match action {
        SigAction::Handler { addr, restorer } => (addr, restorer),
        _ => return false, // Default or Ignore — caller kills the process
    };

    let user_rsp = (*frame).rsp;
    let user_rflags = (*frame).rflags;
    let tid = crate::proc::current_tid();
    let saved_mask = sig_state.blocked_by(tid);

    let restorer_addr = if restorer != 0 {
        restorer
    } else if is_linux {
        TRAMPOLINE_VADDR + TRAMPOLINE_LINUX_OFFSET
    } else {
        TRAMPOLINE_VADDR
    };

    let action_flags = sig_state.action_flags[signo as usize];
    let want_siginfo = (action_flags & SA_SIGINFO) != 0;

    // As on the system-call path: block for the handler in the hold that chose
    // it, then let the lock go before the frame is written.
    sig_state.block_for_handler(tid, saved_mask, signo, pid);
    drop(procs);

    // ── User stack layout (growing downward) ─────────────────────────────────
    // Red zone, floating-point state, then the whole FrameImage at new_rsp.  Per
    // POSIX.1-2017 sigaction(2), SA_SIGINFO handlers receive (int signo,
    // siginfo_t *info, ucontext_t *uctx) in (RDI, RSI, RDX).
    let (fpstate_va, new_rsp) = place_frame(user_rsp, FRAME_IMAGE_SIZE);
    let total = user_rsp.wrapping_sub(new_rsp);
    let ucontext_va = new_rsp.wrapping_add(FRAME_UC_OFFSET);
    let siginfo_va = new_rsp.wrapping_add(FRAME_INFO_OFFSET);
    let mut image = FrameImage::zeroed();
    let sig_frame_ptr = &mut image.frame as *mut SignalFrame;

    // ── Read all saved GPRs from the ISR kernel stack ────────────────────────
    // Layout documented in arch/x86_64/idt.rs (from InterruptFrame* base):
    //   base[-1]=error_code  base[-2]=rax   base[-3]=rcx   base[-4]=rdx
    //   base[-5]=rsi         base[-6]=rdi   base[-7]=r8    base[-8]=r9
    //   base[-9]=r10         base[-10]=r11  base[-11]=rbx  base[-12]=rbp
    //   base[-13]=r12        base[-14]=r13  base[-15]=r14  base[-16]=r15
    let frame_u64 = frame as u64;
    // Caller-saved (pushed by isr stubs):
    let isr_rax = *((frame_u64 - 16)  as *const u64);
    let isr_rcx = *((frame_u64 - 24)  as *const u64);
    let isr_rdx = *((frame_u64 - 32)  as *const u64);
    let isr_rsi = *((frame_u64 - 40)  as *const u64);
    let isr_rdi = *((frame_u64 - 48)  as *const u64);
    let isr_r8  = *((frame_u64 - 56)  as *const u64);
    let isr_r9  = *((frame_u64 - 64)  as *const u64);
    let isr_r10 = *((frame_u64 - 72)  as *const u64);
    let isr_r11 = *((frame_u64 - 80)  as *const u64);
    // Callee-saved (pushed by isr stubs since PR #187):
    let isr_rbx = *((frame_u64 - 88)  as *const u64);
    let isr_rbp = *((frame_u64 - 96)  as *const u64);
    let isr_r12 = *((frame_u64 - 104) as *const u64);
    let isr_r13 = *((frame_u64 - 112) as *const u64);
    let isr_r14 = *((frame_u64 - 120) as *const u64);
    let isr_r15 = *((frame_u64 - 128) as *const u64);

    // W215 axis-B probe: SIGSEGV synth-frame delivery into a user stack
    // backed by a cache-resident frame.  Same Writer::Sigframe counter as
    // the regular delivery path; the per-writer first-line gate de-dupes.
    #[cfg(feature = "firefox-test-core")]
    crate::mm::w215_diag::probe(
        crate::mm::w215_diag::Writer::Sigframe,
        new_rsp as *const u8,
        total as usize,
    );

    // ── Fill in SignalFrame ───────────────────────────────────────────────────
    (*sig_frame_ptr).restorer    = restorer_addr;
    (*sig_frame_ptr).sig_num     = signo as u64;
    (*sig_frame_ptr).saved_mask  = saved_mask;
    (*sig_frame_ptr).saved_rsp   = user_rsp;
    (*sig_frame_ptr).saved_r15   = isr_r15;
    (*sig_frame_ptr).saved_r14   = isr_r14;
    (*sig_frame_ptr).saved_r13   = isr_r13;
    (*sig_frame_ptr).saved_r12   = isr_r12;
    (*sig_frame_ptr).saved_rbx   = isr_rbx;
    (*sig_frame_ptr).saved_rbp   = isr_rbp;
    // A fault/interrupt interrupts arbitrary user code, so RCX and R11 hold
    // live values here — unlike the SYSCALL path, where the SYSCALL
    // instruction has already overwritten them with RIP/RFLAGS.  Carry the
    // true registers; the interrupted RIP/RFLAGS go in their own slots below.
    (*sig_frame_ptr).saved_r11   = isr_r11;
    (*sig_frame_ptr).saved_rcx   = isr_rcx;
    (*sig_frame_ptr).saved_rax   = isr_rax;
    // Caller-saved args — a fault-delivered signal interrupts arbitrary user
    // code where these are live; restore the full set on return (psABI §3.2.3).
    (*sig_frame_ptr).saved_rdi   = isr_rdi;
    (*sig_frame_ptr).saved_rsi   = isr_rsi;
    (*sig_frame_ptr).saved_rdx   = isr_rdx;
    (*sig_frame_ptr).saved_r8    = isr_r8;
    (*sig_frame_ptr).saved_r9    = isr_r9;
    (*sig_frame_ptr).saved_r10   = isr_r10;
    // Where `store_frame` puts the interrupted FPU/SSE/AVX registers;
    // sys_sigreturn restores them from there.
    (*sig_frame_ptr).fpstate     = fpstate_va;
    (*sig_frame_ptr).saved_rip    = user_rip;
    (*sig_frame_ptr).saved_rflags = user_rflags;

    // ── Write ucontext_t (SA_SIGINFO handlers only) ───────────────────────────
    // Per x86_64 System V psABI §3.4 and POSIX.1-2017 sigaction(2):
    // an SA_SIGINFO handler is called as handler(signo, siginfo_t*, ucontext_t*).
    // RDX must point to a valid ucontext_t with the interrupted machine state.
    if want_siginfo {
        image.frame.sig_num |= HAS_UCONTEXT;
        let uc = &mut image.uc;
        // uc_flags, uc_link, uc_stack — all zero (no alternate signal stack)
        // gregs[]: indices per <sys/ucontext.h> x86_64:
        //   0=R8 1=R9 2=R10 3=R11 4=R12 5=R13 6=R14 7=R15
        //   8=RDI 9=RSI 10=RBP 11=RBX 12=RDX 13=RAX 14=RCX
        //   15=RSP 16=RIP 17=EFL 18=CSGSFS 19=ERR 20=TRAPNO
        //   21=OLDMASK 22=CR2
        uc.gregs[0]  = isr_r8;
        uc.gregs[1]  = isr_r9;
        uc.gregs[2]  = isr_r10;
        uc.gregs[3]  = isr_r11;
        uc.gregs[4]  = isr_r12;
        uc.gregs[5]  = isr_r13;
        uc.gregs[6]  = isr_r14;
        uc.gregs[7]  = isr_r15;
        uc.gregs[8]  = isr_rdi;
        uc.gregs[9]  = isr_rsi;
        uc.gregs[10] = isr_rbp;
        uc.gregs[11] = isr_rbx;
        uc.gregs[12] = isr_rdx;
        uc.gregs[13] = isr_rax;
        uc.gregs[14] = isr_rcx;
        uc.gregs[15] = user_rsp;
        uc.gregs[16] = user_rip;   // REG_RIP = faulting instruction
        uc.gregs[17] = user_rflags; // REG_EFL
        // REG_CSGSFS (18): pack CS (low 16 b) from InterruptFrame; GS/FS = 0
        uc.gregs[18] = (*frame).cs & 0xFFFF;
        uc.gregs[19] = error_code;  // REG_ERR (page-fault error code bits)
        uc.gregs[20] = trapno;      // REG_TRAPNO (14 = #PF, 13 = #GP; Intel SDM Vol. 3A §6.15)
        uc.gregs[21] = saved_mask;  // REG_OLDMASK
        uc.gregs[22] = cr2;         // REG_CR2 = faulting virtual address
        // fpregs = NULL (no FPU state; Mozilla does not read it in the fault path)
        uc.uc_sigmask[0] = saved_mask;
    }

    // ── Write siginfo_t (Linux x86_64 layout, POSIX.1-2017 §2.4.2) ──────────
    // offset  0: si_signo (i32) = signo (SIGSEGV / SIGBUS)
    // offset  4: si_errno (i32) = 0
    // offset  8: si_code  (i32) = SEGV_MAPERR/ACCERR (SIGSEGV) or BUS_ADRERR (SIGBUS)
    // offset 16: si_addr  (u64) = cr2 (faulting virtual address)
    image.info[0..4].copy_from_slice(&(signo as i32).to_ne_bytes());
    image.info[8..12].copy_from_slice(&si_code.to_ne_bytes());
    image.info[16..24].copy_from_slice(&cr2.to_ne_bytes());

    if !store_frame(fpstate_va, new_rsp, &image, FRAME_IMAGE_SIZE) {
        // Every caller ends the process with interrupts on.  They come on before
        // the lock and the print below: with them off, waiting for either could
        // block an owner that needs this CPU.
        crate::hal::enable_interrupts();
        // signal(7): the process is terminated by SIGSEGV even if it catches or
        // blocks it.  With the default action back in place the caller, which
        // ends the process when there is no handler, reports exactly that.
        if let Some(ss) = crate::proc::PROCESS_TABLE.lock().iter_mut()
            .find(|p| p.pid == pid).and_then(|p| p.signal_state.as_mut())
        {
            ss.set_action_for_pid(SIGSEGV, SigAction::Default, pid);
        }
        crate::serial_println!(
            "[SIGNAL] Process {} signal {}: no writable stack for the handler frame \
             at {:#x}+{}; terminating with SIGSEGV",
            pid, signo, new_rsp, total
        );
        return false;
    }

    // ── Redirect IRET ─────────────────────────────────────────────────────────
    (*frame).rip = handler_addr;
    (*frame).rsp = new_rsp;
    (*frame).rflags = handler_entry_rflags(user_rflags);

    // ── Patch saved RDI/RSI/RDX on the ISR kernel stack ──────────────────────
    // After iretq, the ISR stub pops these back into the live registers, so
    // patching them here sets the handler's RDI/RSI/RDX at entry.
    // Offsets per arch/x86_64/idt.rs layout (frame = InterruptFrame*):
    //   RDI at frame[-6] = frame_u64 - 48
    //   RSI at frame[-5] = frame_u64 - 40
    //   RDX at frame[-4] = frame_u64 - 32
    let p_rdi = (frame_u64 - 48) as *mut u64;
    let p_rsi = (frame_u64 - 40) as *mut u64;
    *p_rdi = signo as u64;              // RDI = signo (arg1, always set)
    *p_rsi = siginfo_va;                // RSI = &siginfo_t (arg2, always set)
    if want_siginfo {
        let p_rdx = (frame_u64 - 32) as *mut u64;
        *p_rdx = ucontext_va;           // RDX = &ucontext_t (arg3, SA_SIGINFO only)
    }

    crate::serial_println!(
        "[SIGNAL] sig={} ISR delivery: PID={} CR2={:#x} user_rip={:#x} handler={:#x} new_rsp={:#x} siginfo={} r14={:#x} rbp={:#x} rbx={:#x} rsi={:#x}",
        signo, pid, cr2, user_rip, handler_addr, new_rsp,
        if want_siginfo { "SA_SIGINFO" } else { "classic" },
        isr_r14, isr_rbp, isr_rbx, isr_rsi
    );
    emit_signal_vma_banner(pid, user_rip, cr2, &vma_snapshot);
    // A tiny fault address is the signature of dereferencing a metadata
    // pointer that read back as zero.  Check the registers that could hold the
    // object the pointer was read OUT of against the recorded range advices —
    // an advice covering that page explains the zero without any kernel bug,
    // and the absence of one is equally informative.
    {
        let cr3_now: u64;
        unsafe {
            core::arch::asm!("mov {}, cr3", out(reg) cr3_now,
                             options(nomem, nostack, preserves_flags));
        }
        emit_metadata_fault_attribution(
            pid, cr3_now, cr2,
            &[("rcx", isr_rcx), ("rsi", isr_rsi), ("rbx", isr_rbx)],
        );
    }

    // ── [FAULT/PHYS] + [FAULT/RIP-CONTENT] — physical-frame identity ─────────
    // Aliasing-detection diagnostic.  Two fault deliveries with the same
    // (vma_offset, library) must resolve to the same physical frame backing
    // the user RIP page; if they differ we have proven the executable page is
    // aliased between processes.  See W196 / W190-H_A.
    {
        let cr3_now: u64;
        core::arch::asm!("mov {}, cr3", out(reg) cr3_now, options(nomem, nostack, preserves_flags));
        emit_fault_phys_diagnostic(pid, user_rip, Some(cr2), cr3_now, &vma_snapshot);
    }

    // Bump the per-tid delivery counter (SSP-diag discriminator).  See
    // [`record_signal_delivered`].
    record_signal_delivered(crate::proc::current_tid());

    // As on the system-call path: the store may have slept.
    crate::proc::park_if_killed();

    true
}

/// Compact VMA descriptor captured at SIGSEGV delivery time.
///
/// `name` is `&'static str` (the same lifetime as `VmArea::name`), so the
/// snapshot is cheap to build and carry across the lock drop.
///
/// `file_offset` is the byte offset within the backing file of the VMA's
/// first byte (zero for anonymous/device mappings).  Combined with
/// `user_rip - base` it gives the file offset that `objdump -d --start-address`
/// expects when symbolicating a shared-library RIP.
#[derive(Copy, Clone)]
pub(crate) struct VmaSnap {
    pub(crate) base: u64,
    pub(crate) end: u64,
    pub(crate) prot: u32,
    pub(crate) name: &'static str,
    pub(crate) file_backed: bool,
    pub(crate) anonymous: bool,
    pub(crate) file_offset: u64,
    /// `(p_vaddr & !0xfff) - (p_offset & !0xfff)` for ELF PT_LOAD segments;
    /// 0 for non-ELF or anonymous mappings.  Lets addr2line-based symbolication
    /// convert `offset_in_file` to the link-time ELF virtual address without
    /// offline arithmetic.  See `VmBacking::File::elf_load_delta`.
    pub(crate) elf_load_delta: u64,
    pub(crate) contains_rip: bool,
    pub(crate) contains_cr2: bool,
    /// Cache-key identity for file-backed VMAs: (mount_idx, inode) from
    /// `VmBacking::File`.  Both are 0 for anonymous / device VMAs.
    /// Used by the W215 action-(C) diagnostic to classify the corrupted
    /// physical frame's cache-entry state.
    pub(crate) mount_idx: usize,
    pub(crate) inode: u64,
}

/// Highest user-space address (one byte past).  Anything `>=` this is in the
/// kernel half (PML4 entries 256-511, base `0xFFFF_8000_0000_0000`).
const USER_ADDR_END: u64 = 0x0000_8000_0000_0000;

/// Capture the VMA covering `user_rip` (and, if distinct, the VMA covering
/// `cr2`) plus a small number of executable, file-backed neighbours that are
/// likely shared-library load segments.
///
/// Capped at 8 entries to keep serial volume bounded — emitting every VMA
/// of a libxul-loading process would push hundreds of lines per fault.  The
/// RIP-containing and CR2-containing VMAs are always preserved even when the
/// cap is otherwise hit, so the symbolicating investigator never loses them
/// to neighbour overflow.
///
/// Visible to `test_runner` via `pub(crate)` so the snapshot policy can
/// be unit-tested against a synthetic `VmSpace` without standing up a
/// full `Process`.
pub(crate) fn signal_vma_snapshot(
    space: Option<&crate::mm::vma::VmSpace>,
    user_rip: u64,
    cr2: u64,
) -> alloc::vec::Vec<VmaSnap> {
    use crate::mm::vma::{PROT_EXEC, VmBacking};
    let mut out: alloc::vec::Vec<VmaSnap> = alloc::vec::Vec::new();
    let space = match space {
        Some(s) => s,
        None => return out,
    };
    for a in space.areas.iter() {
        let (file_backed, file_offset, elf_load_delta, mount_idx, inode) = match a.backing {
            VmBacking::File { offset, elf_load_delta, mount_idx, inode } => {
                (true, offset, elf_load_delta, mount_idx, inode)
            }
            _ => (false, 0u64, 0u64, 0usize, 0u64),
        };
        let anonymous = matches!(a.backing, VmBacking::Anonymous);
        let contains_rip = a.contains(user_rip);
        let contains_cr2 = a.contains(cr2);
        // Always include the VMA(s) containing user_rip / cr2.  For
        // neighbours, only include executable file-backed mappings
        // (shared-library text segments) — those are the symbolication-
        // useful ones.
        let keep = contains_rip
            || contains_cr2
            || (file_backed && (a.prot & PROT_EXEC) != 0);
        if !keep {
            continue;
        }
        // RIP/CR2-containing entries bypass the cap so we never lose them
        // to neighbour overflow.  Neighbour-only entries respect the cap.
        if !contains_rip && !contains_cr2 && out.len() >= 8 {
            continue;
        }
        out.push(VmaSnap {
            base: a.base,
            end: a.end(),
            prot: a.prot,
            name: a.name,
            file_backed,
            anonymous,
            file_offset,
            elf_load_delta,
            contains_rip,
            contains_cr2,
            mount_idx,
            inode,
        });
    }
    out
}

/// Emit `[SIGNAL/VMA]` lines for the snapshot captured at fault time.
///
/// Format (one line per kept VMA):
///   `[SIGNAL/VMA] pid=<n> name=<label> base=<vaddr> end=<vaddr> size=<bytes> prot=<rwx> file=<0|1> rip=<0|1> cr2=<0|1> [offset_in_vma=<…> offset_in_file=<…>] [anon=1]`
///
/// `rip=1` marks the VMA that contains `user_rip`; `cr2=1` marks the VMA
/// that contains the faulting address.  When the same VMA contains both
/// `user_rip` and `cr2` a single entry is emitted with `rip=1 cr2=1` and
/// the per-address offsets are split into `rip_offset_in_vma=…
/// cr2_offset_in_vma=…` (plus `rip_offset_in_file=…` when file-backed).
///
/// Special cases (emitted before iterating the snapshot):
///   * `user_rip >= 0xFFFF_8000_…` — kernel-side RIP (signal-from-IRQ
///     delivery path).  We log a kernel-RIP banner and SKIP the user-VMA
///     iteration around RIP.
///   * `user_rip` has no containing VMA — emit `rip_unmapped=1`.  We still
///     iterate the snapshot so the CR2-containing entry (e.g. stack) and
///     neighbours can be inspected.
fn emit_signal_vma_banner(pid: u64, user_rip: u64, cr2: u64, snap: &[VmaSnap]) {
    use crate::mm::vma::{PROT_EXEC, PROT_READ, PROT_WRITE};

    // ── RIP locality pre-amble ───────────────────────────────────────────────
    let rip_in_kernel = user_rip >= USER_ADDR_END;
    let rip_vma_present = snap.iter().any(|v| v.contains_rip);
    if rip_in_kernel {
        crate::serial_println!(
            "[SIGNAL/VMA] pid={} user_rip={:#x} rip_in_kernel=1 (signal-from-IRQ or kernel-mode fault)",
            pid, user_rip
        );
    } else if !rip_vma_present {
        // RIP is in user space but no VMA covers it — likely jump to an
        // unmapped page (poisoned function pointer, freed shared-object
        // text, etc.).  This is the single most useful symbolication clue
        // in that scenario.
        crate::serial_println!(
            "[SIGNAL/VMA] pid={} user_rip={:#x} rip_unmapped=1 (no VMA covers RIP — possible jump to unmapped page)",
            pid, user_rip
        );
    }

    if snap.is_empty() {
        crate::serial_println!(
            "[SIGNAL/VMA] pid={} user_rip={:#x} cr2={:#x} no_vma_match=1",
            pid, user_rip, cr2
        );
        return;
    }

    for v in snap.iter() {
        let r = if v.prot & PROT_READ  != 0 { 'r' } else { '-' };
        let w = if v.prot & PROT_WRITE != 0 { 'w' } else { '-' };
        let x = if v.prot & PROT_EXEC  != 0 { 'x' } else { '-' };
        let anon_tag = if v.anonymous { " anon=1" } else { "" };
        let rip_flag = v.contains_rip as u8;
        let cr2_flag = v.contains_cr2 as u8;

        if v.contains_rip && v.contains_cr2 {
            // Same VMA covers both RIP and CR2 — emit one combined line.
            let rip_off_vma = user_rip - v.base;
            let cr2_off_vma = cr2 - v.base;
            if v.file_backed {
                let rip_off_file = rip_off_vma + v.file_offset;
                let rip_vaddr_elf = rip_off_file.wrapping_add(v.elf_load_delta);
                let elf_tag = if v.elf_load_delta != 0 {
                    alloc::format!(" vaddr_in_elf={:#x}", rip_vaddr_elf)
                } else {
                    alloc::string::String::new()
                };
                crate::serial_println!(
                    "[SIGNAL/VMA] pid={} name={} base={:#x} end={:#x} size={:#x} prot={}{}{} file=1 rip=1 cr2=1 rip_offset_in_vma={:#x} rip_offset_in_file={:#x} cr2_offset_in_vma={:#x}{}{}",
                    pid, v.name, v.base, v.end, v.end - v.base, r, w, x,
                    rip_off_vma, rip_off_file, cr2_off_vma, elf_tag, anon_tag
                );
            } else {
                crate::serial_println!(
                    "[SIGNAL/VMA] pid={} name={} base={:#x} end={:#x} size={:#x} prot={}{}{} file=0 rip=1 cr2=1 rip_offset_in_vma={:#x} cr2_offset_in_vma={:#x}{}",
                    pid, v.name, v.base, v.end, v.end - v.base, r, w, x,
                    rip_off_vma, cr2_off_vma, anon_tag
                );
            }
        } else if v.contains_rip {
            let off_vma = user_rip - v.base;
            if v.file_backed {
                let off_file = off_vma + v.file_offset;
                let vaddr_elf = off_file.wrapping_add(v.elf_load_delta);
                let elf_tag = if v.elf_load_delta != 0 {
                    alloc::format!(" vaddr_in_elf={:#x}", vaddr_elf)
                } else {
                    alloc::string::String::new()
                };
                crate::serial_println!(
                    "[SIGNAL/VMA] pid={} name={} base={:#x} end={:#x} size={:#x} prot={}{}{} file=1 rip=1 cr2=0 offset_in_vma={:#x} offset_in_file={:#x}{}{}",
                    pid, v.name, v.base, v.end, v.end - v.base, r, w, x,
                    off_vma, off_file, elf_tag, anon_tag
                );
            } else {
                crate::serial_println!(
                    "[SIGNAL/VMA] pid={} name={} base={:#x} end={:#x} size={:#x} prot={}{}{} file=0 rip=1 cr2=0 offset_in_vma={:#x}{}",
                    pid, v.name, v.base, v.end, v.end - v.base, r, w, x,
                    off_vma, anon_tag
                );
            }
        } else if v.contains_cr2 {
            let off_vma = cr2 - v.base;
            if v.file_backed {
                let off_file = off_vma + v.file_offset;
                let vaddr_elf = off_file.wrapping_add(v.elf_load_delta);
                let elf_tag = if v.elf_load_delta != 0 {
                    alloc::format!(" vaddr_in_elf={:#x}", vaddr_elf)
                } else {
                    alloc::string::String::new()
                };
                crate::serial_println!(
                    "[SIGNAL/VMA] pid={} name={} base={:#x} end={:#x} size={:#x} prot={}{}{} file=1 rip=0 cr2=1 offset_in_vma={:#x} offset_in_file={:#x}{}{}",
                    pid, v.name, v.base, v.end, v.end - v.base, r, w, x,
                    off_vma, off_file, elf_tag, anon_tag
                );
            } else {
                crate::serial_println!(
                    "[SIGNAL/VMA] pid={} name={} base={:#x} end={:#x} size={:#x} prot={}{}{} file=0 rip=0 cr2=1 offset_in_vma={:#x}{}",
                    pid, v.name, v.base, v.end, v.end - v.base, r, w, x,
                    off_vma, anon_tag
                );
            }
        } else {
            // Neighbour (executable file-backed, not containing rip/cr2).
            crate::serial_println!(
                "[SIGNAL/VMA] pid={} name={} base={:#x} end={:#x} size={:#x} prot={}{}{} file={} rip={} cr2={}{}",
                pid, v.name, v.base, v.end, v.end - v.base, r, w, x,
                v.file_backed as u8, rip_flag, cr2_flag, anon_tag
            );
        }
    }
}

// ── W215 action-(C): cache-key 3-bucket diagnostic counters ─────────────────
//
// These three counters classify every FAULT/PHYS event (W215 cluster) by the
// relationship between the corrupted physical frame and the page cache:
//
//   Bucket A — "same-key in-place corruption": the cache still holds the frame
//     under the correct (mount,inode,page_offset) key.  The frame content was
//     corrupted in place by an in-kernel or user MAP_SHARED+RW writer while
//     the cache entry was live.
//
//   Bucket B — "cross-key aliased": the cache holds the frame, but under a
//     *different* key.  The PTE was installed from one cache entry; the cache
//     entry was later evicted + re-used for a different file page; the PTE now
//     refers to the wrong content.
//
//   Bucket C — "post-evict stale PTE": the frame is not in the cache at all.
//     The cache evicted the entry without shooting down the PTE; subsequent
//     PMM recycling may have overwritten the frame.
//
// All counters are `#[cfg(feature = "firefox-test-core")]`-gated and `Relaxed` —
// they are read by the kdb `fault-cache-keys` op at human pace, never under
// timing pressure.  ISR-safe: no allocation, no sleeping locks.
#[cfg(feature = "firefox-test-core")]
pub static FAULT_CACHE_KEY_BUCKET_A: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "firefox-test-core")]
pub static FAULT_CACHE_KEY_BUCKET_B: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "firefox-test-core")]
pub static FAULT_CACHE_KEY_BUCKET_C: AtomicU64 = AtomicU64::new(0);
//   Clean — "not a cache-content fault": the RIP frame's cache key matches its
//     installed phys (so the code page is the page the cache says it should be),
//     but the *faulting access itself* — the linear address in CR2 — does not
//     implicate that frame.  The classic case is an ordinary userspace
//     NULL-deref (e.g. `mov [0x0], esi` at a perfectly-valid libxul RIP,
//     CR2=0x0): the instruction page is fine, the fault is a write to address 0.
//     Per Intel SDM Vol. 3A §4.7, CR2 holds the linear address that faulted and
//     the error-code W/I bits describe the access; a key-matching code page is
//     not evidence of in-place corruption when the fault is against an unrelated
//     (e.g. NULL) address.  Counting these as bucket-A poisoned W215 triage —
//     investigators chased a cache-corruption ghost for an ordinary NULL-deref.
#[cfg(feature = "firefox-test-core")]
pub static FAULT_CACHE_KEY_CLEAN: AtomicU64 = AtomicU64::new(0);

/// Verdict of the [FAULT/CACHE-KEY] bucket classifier for a key-matching
/// RIP frame (`is_phys_in_cache(rip_phys) == Some(expected_key)`).
///
/// A key match alone is NOT sufficient to declare bucket-A "in-place
/// corruption": the cache key only proves the *code page* the RIP runs from is
/// the page the cache believes it should be.  Whether the *fault* implicates
/// that page is determined by CR2 (the linear address that faulted, Intel SDM
/// Vol. 3A §4.7):
///
///   * CR2 in the first page (`< 0x1000`) → a NULL / near-NULL deref.  The
///     instruction page is valid; the fault is an access to address ~0.  This
///     is NOT cache corruption → [`KeyMatchVerdict::CleanNullDeref`].
///   * CR2 known and NOT on the same page as `user_rip` → the faulting access
///     is to a different page than the (key-matching) code page; the match says
///     nothing about the faulting address → [`KeyMatchVerdict::CleanOtherPage`].
///   * CR2 on the same page as `user_rip` (an execute / same-page access fault
///     on the very frame we matched), or CR2 unknown → the key-matching frame
///     genuinely is the page implicated by the fault, so an in-place content
///     corruption of that frame is the live hypothesis → [`KeyMatchVerdict::BucketA`].
///
/// Pure (no I/O, no locks) so it is unit-testable in `test_runner.rs`.
#[cfg(feature = "firefox-test-core")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyMatchVerdict {
    /// Real same-key in-place corruption candidate (fault implicates this frame).
    BucketA,
    /// Ordinary NULL / near-NULL deref — code page is fine, fault is at ~0.
    CleanNullDeref,
    /// Fault is against a different page than the key-matching code frame.
    CleanOtherPage,
}

/// Decide whether a key-matching RIP frame is a genuine bucket-A corruption
/// candidate or a clean userspace access fault.  See [`KeyMatchVerdict`].
#[cfg(feature = "firefox-test-core")]
pub fn classify_key_match(user_rip: u64, cr2: Option<u64>) -> KeyMatchVerdict {
    match cr2 {
        // NULL / near-NULL deref: the fault address is in the first page.  The
        // executing code page can be perfectly valid; this is never cache
        // corruption of that page.
        Some(addr) if addr < 0x1000 => KeyMatchVerdict::CleanNullDeref,
        // Fault against a page other than the one the RIP executes from.  The
        // cache-key match on the code frame does not describe this fault.
        Some(addr) if (addr & !0xFFF) != (user_rip & !0xFFF) => {
            KeyMatchVerdict::CleanOtherPage
        }
        // Same-page (execute or in-page access) fault on the matched frame, or
        // CR2 unavailable: the matched frame is the one implicated → bucket-A.
        //
        // This preserves the genuine W215 symptom — an instruction-fetch fault
        // on a zeroed/corrupt code page.  Per Intel SDM Vol. 3A §6.15, on an
        // instruction-fetch #PF (error-code I=1) CR2 holds the fetched linear
        // address, which is the faulting instruction address itself — so it
        // lands on the same page as `user_rip` and is correctly kept as
        // bucket-A rather than demoted to "clean".
        _ => KeyMatchVerdict::BucketA,
    }
}

/// Read-only accessor for the kdb `fault-cache-keys` op.
#[cfg(feature = "firefox-test-core")]
pub fn fault_cache_key_bucket_counts() -> (u64, u64, u64, u64) {
    (
        FAULT_CACHE_KEY_BUCKET_A.load(Ordering::Relaxed),
        FAULT_CACHE_KEY_BUCKET_B.load(Ordering::Relaxed),
        FAULT_CACHE_KEY_BUCKET_C.load(Ordering::Relaxed),
        FAULT_CACHE_KEY_CLEAN.load(Ordering::Relaxed),
    )
}

/// Extract the expected cache key `(mount_idx, inode, page_aligned_file_offset)`
/// for the page that backs `fault_va` in a file-backed VmaSnap.
///
/// `fault_va` is the raw user virtual address of the faulting instruction.
/// The returned page_offset is page-aligned (bottom 12 bits clear) and equals
/// `vma.file_offset + (fault_va_page - vma.base)`.
///
/// Returns `None` for anonymous or device VMAs (no cache entry exists for them).
#[cfg(feature = "firefox-test-core")]
fn vma_file_key(vma: &VmaSnap, fault_va: u64) -> Option<(usize, u64, u64)> {
    if !vma.file_backed {
        return None;
    }
    // Page-aligned offset of fault_va within the VMA.
    let vma_page_off = (fault_va & !0xFFF).saturating_sub(vma.base & !0xFFF);
    // Page-aligned file offset: VMA's file_offset is already page-aligned per
    // how mmap(2) and the ELF loader construct VMAs (POSIX §2.5.3).
    let file_page_off = vma.file_offset.wrapping_add(vma_page_off);
    Some((vma.mount_idx, vma.inode, file_page_off))
}

/// Emit `[FAULT/PHYS]` + `[FAULT/RIP-CONTENT]` for fatal Ring-3 faults.
///
/// Convenience entry point for the `idt.rs` paths that kill the process
/// without delivering a signal (no installed handler, or fatal #UD/#GP/#PF).
/// Builds the VMA snapshot internally so callers do not need to plumb one
/// through.  Acquires `PROCESS_TABLE` briefly to read the VmSpace; lock is
/// released before the diagnostic prints.
///
/// `cr3` is the live CR3 read by the caller in ISR context (always equal
/// to the faulting process's PML4 phys; we cannot derive it from the VmSpace
/// here without re-acquiring locks already dropped).
/// D13 (2026-05-22): dump per-phys provenance for likely user-pointer GPRs
/// at fatal-#PF time.  Complements `[D13/CR2-PROV]` (which queries only the
/// fault address `cr2`); a NULL-deref of `[rdi+8]` shows `cr2=8` but the
/// real pointer of interest is in `rdi`.  Useful when the faulting
/// instruction is a load through a register that should have held a heap
/// pointer (e.g. `mov r8, [rdi+0x8]` with `rdi=0` after `rdi = *(fp+0x88)`,
/// the D11/D12 `_IO_link_in` pattern).
///
/// Bounded: up to 6 candidate GPRs (rdi, rsi, rdx, rcx, r8, r9 — the SysV
/// AMD64 ABI argument registers per §3.2.3) are queried.  Each emits at
/// most one `[D13/GPR-PROV]` line plus shadow lookups; ring lookups are
/// O(1).  Skips: kernel VAs, sub-page pointers, the nullptr page.
///
/// Cite: Intel SDM Vol. 3A §4.6 (paging walk); System V AMD64 ABI §3.2.3
/// (argument-register conventions).
pub fn emit_fault_gpr_phys_for_fatal(
    pid: u64,
    cr3: u64,
    candidates: &[(&'static str, u64)],
) {
    #[cfg(feature = "firefox-test-core")]
    {
        const KERNEL_BASE: u64 = 0x0000_8000_0000_0000;
        let tid = crate::proc::current_tid();
        for (name, val) in candidates.iter() {
            let v = *val;
            // Skip kernel pointers and the nullptr page; we only care
            // about pointers into the user heap / stack / code arenas.
            if v < 0x1000 || v >= KERNEL_BASE {
                continue;
            }
            let page = v & !0xFFFu64;
            match crate::mm::vmm::virt_to_phys_in(cr3, page) {
                Some(phys) => {
                    crate::serial_println!(
                        "[D13/GPR-PROV] pid={} tid={} reg={} val={:#x} \
                         page={:#x} phys={:#x}",
                        pid, tid, name, v, page, phys,
                    );
                    crate::mm::w215_diag::dump_free_shadow_for_phys(phys);
                    crate::mm::w215_diag::dump_alloc_shadow_for_phys(phys);
                }
                None => {
                    // Unmapped GPR pointer is itself informative — likely
                    // the upstream that produced the NULL/garbage that
                    // triggered the fault.
                    crate::serial_println!(
                        "[D13/GPR-PROV] pid={} tid={} reg={} val={:#x} \
                         page={:#x} phys=UNMAPPED",
                        pid, tid, name, v, page,
                    );
                }
            }
        }
        // Silence unused-variable warning when no candidates pass the
        // filter.
        let _ = (pid, cr3, tid);
    }
    #[cfg(not(feature = "firefox-test-core"))]
    let _ = (pid, cr3, candidates);
}

/// Recent `MADV_DONTNEED` / `MADV_FREE` ranges, per address space.
///
/// Those advices are served by clearing page-table entries and letting each
/// page re-fault, so an anonymous page inside a recently advised range comes
/// back ZERO-FILLED (madvise(2): "subsequent accesses ... will succeed, but
/// will result in ... zero-fill-on-demand pages").  That is indistinguishable,
/// after the fact, from memory whose contents were destroyed by a kernel bug —
/// unless the advice itself is on record.  This ring puts it on record, so a
/// fault caused by an allocator reading back its own lost metadata can be
/// attributed to (or cleared of) an advice that covered the address.
///
/// Lock-free by construction: a monotonically increasing slot counter and
/// relaxed stores.  A torn read across a wrapped slot can only produce a
/// spurious miss or a stale hit, both of which are visible in the emitted
/// tick, so no diagnostic conclusion rests on a single racy slot.
#[cfg(feature = "firefox-test-core")]
mod madv_ring {
    use core::sync::atomic::AtomicU64;
    pub const SLOTS: usize = 128;
    pub static CR3:   [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];
    pub static START: [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];
    pub static END:   [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];
    pub static TICK:  [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];
    pub static NEXT:  AtomicU64 = AtomicU64::new(0);
}

/// Record one `MADV_DONTNEED` / `MADV_FREE` range that actually cleared PTEs.
pub fn madv_note_range(cr3: u64, start: u64, end: u64) {
    #[cfg(feature = "firefox-test-core")]
    {
        use core::sync::atomic::Ordering;
        let i = (madv_ring::NEXT.fetch_add(1, Ordering::Relaxed) as usize)
            % madv_ring::SLOTS;
        let tick = crate::arch::x86_64::irq::TICK_COUNT.load(Ordering::Relaxed);
        madv_ring::START[i].store(start, Ordering::Relaxed);
        madv_ring::END[i].store(end, Ordering::Relaxed);
        madv_ring::TICK[i].store(tick, Ordering::Relaxed);
        // CR3 last: a reader that sees a non-zero CR3 has the rest.
        madv_ring::CR3[i].store(cr3, Ordering::Release);
    }
    #[cfg(not(feature = "firefox-test-core"))]
    let _ = (cr3, start, end);
}

/// Most recent recorded advice covering `va` in `cr3`, as `(start, end, tick)`.
#[cfg(feature = "firefox-test-core")]
fn madv_lookup(cr3: u64, va: u64) -> Option<(u64, u64, u64)> {
    use core::sync::atomic::Ordering;
    let mut best: Option<(u64, u64, u64)> = None;
    for i in 0..madv_ring::SLOTS {
        if madv_ring::CR3[i].load(Ordering::Acquire) != cr3 {
            continue;
        }
        let start = madv_ring::START[i].load(Ordering::Relaxed);
        let end = madv_ring::END[i].load(Ordering::Relaxed);
        if va < start || va >= end {
            continue;
        }
        let tick = madv_ring::TICK[i].load(Ordering::Relaxed);
        if best.map_or(true, |(_, _, t)| tick > t) {
            best = Some((start, end, tick));
        }
    }
    best
}

/// Attribute an allocator-metadata fault to a recent range advice, if any.
///
/// The shape this targets: an allocator reads a back-pointer out of an in-band
/// header, gets zero because the page it lives on was re-faulted zero-filled,
/// and then dereferences it at a small fixed offset — so the fault address is
/// a tiny constant rather than a plausible pointer.  Reports, for each
/// candidate register, whether its page is currently mapped and whether a
/// recorded advice covered it.
pub fn emit_metadata_fault_attribution(
    pid: u64,
    cr3: u64,
    cr2: u64,
    candidates: &[(&'static str, u64)],
) {
    #[cfg(feature = "firefox-test-core")]
    {
        const KERNEL_BASE: u64 = 0x0000_8000_0000_0000;
        // Only the "dereferenced a zeroed metadata pointer" shape.
        if cr2 == 0 || cr2 >= 0x1000 {
            return;
        }
        use core::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        if n >= 24 && n % 256 != 0 {
            return;
        }
        for (name, val) in candidates.iter() {
            let v = *val;
            if v < 0x1000 || v >= KERNEL_BASE {
                continue;
            }
            let page = v & !0xFFF;
            let mapped = crate::mm::vmm::virt_to_phys_in(cr3, page);
            let advice = madv_lookup(cr3, page);
            match (mapped, advice) {
                (m, Some((s, e, t))) => crate::serial_println!(
                    "[B12/ATTR] #{} pid={} cr2={:#x} reg={} val={:#x} \
                     phys={:#x} ADVISED range=[{:#x},{:#x}) tick={}",
                    n, pid, cr2, name, v, m.unwrap_or(0), s, e, t,
                ),
                (Some(phys), None) => crate::serial_println!(
                    "[B12/ATTR] #{} pid={} cr2={:#x} reg={} val={:#x} \
                     phys={:#x} no-advice-on-record",
                    n, pid, cr2, name, v, phys,
                ),
                (None, None) => crate::serial_println!(
                    "[B12/ATTR] #{} pid={} cr2={:#x} reg={} val={:#x} \
                     phys=UNMAPPED no-advice-on-record",
                    n, pid, cr2, name, v,
                ),
            }
            // This face — a small constant fault address, reached by
            // dereferencing a back-pointer that read back as zero — is the
            // most common one, and it carries the header's own address in a
            // register.  Ask the clear-provenance record who cleared that
            // page's entry, and follow the record -> header indirection too,
            // since which register holds which depends on the assertion.
            crate::mm::w215_diag::dump_clear_stamp_for_va(name, page);
            if v & 0x7 == 0 {
                if let Some(grp) = read_user_word_via_cr3(cr3, v + 0x10, 8) {
                    if grp >= 0x1000 && grp < KERNEL_BASE && grp & 0xF == 0 {
                        crate::mm::w215_diag::dump_clear_stamp_for_va(
                            "via_mem", grp & !0xFFF,
                        );
                    }
                }
            }
        }
    }
    #[cfg(not(feature = "firefox-test-core"))]
    let _ = (pid, cr3, cr2, candidates);
}

/// Read up to 8 bytes of user memory through an explicit CR3.
///
/// Resolves the page with a software walk of the target page tables and reads
/// through the kernel's higher-half physical window, so it is safe to call from
/// ISR context on a dying process: an unmapped page yields `None` rather than a
/// nested fault.  Intel SDM Vol. 3A §4.5 (4-level paging).
#[cfg(feature = "firefox-test-core")]
fn read_user_word_via_cr3(cr3: u64, va: u64, len: usize) -> Option<u64> {
    const PHYS_OFF: u64 = 0xFFFF_8000_0000_0000;
    if len == 0 || len > 8 {
        return None;
    }
    // Refuse a read that would straddle a page boundary — the second page can
    // have a different (or absent) translation.
    if (va & 0xFFF) + len as u64 > 0x1000 {
        return None;
    }
    let phys = crate::mm::vmm::virt_to_phys_in(cr3, va & !0xFFF)?;
    let src = (PHYS_OFF + phys + (va & 0xFFF)) as *const u8;
    let mut buf = [0u8; 8];
    // SAFETY: `virt_to_phys_in` just proved the page is present in `cr3`, and
    // the higher-half window maps all managed RAM, so `src .. src+len` is
    // readable kernel memory.  The read is bounded to one page above.
    unsafe { core::ptr::copy_nonoverlapping(src, buf.as_mut_ptr(), len) };
    Some(u64::from_le_bytes(buf))
}

/// Physical provenance of the allocator "group" page behind a Ring-3 `hlt`.
///
/// A `hlt` executed at CPL 3 raises #GP (Intel SDM Vol. 2B, HLT), so a libc
/// whose integrity assertions compile to `hlt` reports a failed allocator
/// invariant as a fatal #GP.  In the mallocng-style layout used by the musl
/// build in the Firefox image, the failing invariants read a 16-byte in-band
/// header at the head of an anonymous mapping, reached from a metadata record
/// at `record + 0x10`.  When that header reads back as something the allocator
/// never wrote, the question that decides the class is not *what* it holds but
/// *which physical frame* now backs the page:
///
///   * a frame allocated LONG BEFORE the fault, contemporaneous with the
///     metadata record, means the mapping kept its frame and the frame's
///     contents were destroyed in place;
///   * a RECENTLY allocated frame means a second frame was installed for the
///     virtual address after the allocator wrote the header, so reads now go
///     to different memory than the writes did;
///   * a recent FREE before that allocation means the frame was recycled while
///     the mapping still pointed at it.
///
/// Emits `[B12/GROUP]` and `[B12/RECORD]` plus the existing alloc/free shadow
/// lines, so the three cases are separable from the serial log alone.  Reads
/// only, bounded to the supplied candidates, `firefox-test-core` only.
pub fn emit_acrash_group_provenance(
    pid: u64,
    cr3: u64,
    user_rip: u64,
    records: &[(&'static str, u64)],
) {
    #[cfg(feature = "firefox-test-core")]
    {
        const KERNEL_BASE: u64 = 0x0000_8000_0000_0000;
        // Only for the assertion-trap shape: the faulting instruction must be
        // a `hlt` (opcode F4).  A #GP raised by a non-canonical effective
        // address is a different failure and must not be dressed up as this
        // one — the two share an exit status and have been conflated before.
        if read_user_word_via_cr3(cr3, user_rip, 1) != Some(0xF4) {
            return;
        }
        let tid = crate::proc::current_tid();
        for (name, rec) in records.iter() {
            let rec = *rec;
            // A metadata record is a naturally-aligned user pointer.  The
            // earlier 16-byte requirement here was measurably too strict:
            // records are packed at a stride that leaves many of them only
            // 8-byte aligned, and every such fault was silently skipped.
            if rec < 0x1000 || rec >= KERNEL_BASE || rec & 0x7 != 0 {
                continue;
            }
            let grp = match read_user_word_via_cr3(cr3, rec + 0x10, 8) {
                Some(g) => g,
                None => continue,
            };
            // A group that owns a whole mapping starts at a page boundary, but
            // a small group nested inside a larger one does not — requiring
            // page alignment here discarded the nested case entirely.  Accept
            // any plausibly-aligned user pointer and resolve the page it lives
            // on; `grp_aligned` records which of the two shapes this is.
            if grp < 0x1000 || grp >= KERNEL_BASE || grp & 0xF != 0 {
                continue;
            }
            let grp_page = grp & !0xFFFu64;
            let hdr_lo = read_user_word_via_cr3(cr3, grp, 8).unwrap_or(0);
            let hdr_hi = read_user_word_via_cr3(cr3, grp + 8, 8).unwrap_or(0);
            match crate::mm::vmm::virt_to_phys_in(cr3, grp_page) {
                Some(phys) => {
                    crate::serial_println!(
                        "[B12/GROUP] pid={} tid={} via={} rec={:#x} grp={:#x} \
                         grp_aligned={} phys={:#x} hdr0={:#018x} hdr8={:#018x} \
                         back_ptr_ok={}",
                        pid, tid, name, rec, grp,
                        (grp & 0xFFF == 0) as u8, phys, hdr_lo, hdr_hi,
                        (hdr_lo == rec) as u8,
                    );
                    crate::mm::w215_diag::dump_free_shadow_for_phys(phys);
                    crate::mm::w215_diag::dump_alloc_shadow_for_phys(phys);
                }
                None => {
                    crate::serial_println!(
                        "[B12/GROUP] pid={} tid={} via={} rec={:#x} grp={:#x} \
                         grp_aligned={} phys=UNMAPPED",
                        pid, tid, name, rec, grp, (grp & 0xFFF == 0) as u8,
                    );
                }
            }
            // Absent or present-but-zeroed, the question is the same: was this
            // page's entry cleared, and by which call site.  A recorded site
            // names the path directly; no record at all means the entry was
            // never cleared, which moves the question to how it was installed.
            crate::mm::w215_diag::dump_clear_stamp_for_va("group", grp_page);
            // The record's own frame is the control: it is allocated in the
            // same era as the group and is known-healthy here, so its alloc
            // tick is the reference the group's tick is compared against.
            if let Some(rec_phys) =
                crate::mm::vmm::virt_to_phys_in(cr3, rec & !0xFFF)
            {
                crate::serial_println!(
                    "[B12/RECORD] pid={} tid={} via={} rec={:#x} phys={:#x}",
                    pid, tid, name, rec, rec_phys,
                );
                crate::mm::w215_diag::dump_alloc_shadow_for_phys(rec_phys);
            }
        }
        let _ = (pid, cr3, tid);
    }
    #[cfg(not(feature = "firefox-test-core"))]
    let _ = (pid, cr3, user_rip, records);
}

pub fn emit_fault_phys_for_fatal(pid: u64, user_rip: u64, cr2: u64, cr3: u64) {
    // D13 (2026-05-22): cr2 was previously dropped at the call boundary;
    // forward it through so `emit_fault_phys_diagnostic` can query
    // phys-shadows on the DATA fault address (not just the instruction
    // page).  See D12 sc=201 verdict and the [D13/CR2-PROV] line below.
    // Snapshot under the PROCESS_TABLE lock, then release before printing.
    //
    // For a CLONE_VM child (`vm_space == None`, shared CR3 with parent —
    // see `clone(2)` "CLONE_VM" + `vfork(2)`) the child's own VMA list is
    // empty by design.  Use the owner's VmSpace so the
    // `[FAULT/PHYS]` diagnostic reports `vma_offset=<off>` instead of
    // `vma_offset=NO_VMA` when the fault lies inside a parent-mapped
    // segment (library text, anon code page, etc.).  The PFH resolves the
    // actual fault by the same rule (`proc::address_space_owner`).
    let snap = {
        let procs = crate::proc::PROCESS_TABLE.lock();
        let space = crate::proc::address_space_owner(&procs, pid)
            .and_then(|i| procs[i].vm_space.as_ref());
        signal_vma_snapshot(space, user_rip, cr2)
    };
    emit_fault_phys_diagnostic(pid, user_rip, Some(cr2), cr3, &snap);
}

/// Emit `[FAULT/PHYS]` and `[FAULT/RIP-CONTENT]` diagnostic lines.
///
/// `[FAULT/PHYS]` exposes the physical frame backing the user RIP page so
/// two trials with identical `vma_offset` can be cross-checked: a healthy
/// page cache returns the same `rip_phys` for the same (mount, inode,
/// page_offset); aliasing produces different `rip_phys` values.
///
/// Format:
///   `[FAULT/PHYS] pid=<n> tid=<n> rip=<vaddr> rip_phys=<paddr|UNMAPPED> vma_offset=<off|NO_VMA>`
///
/// `[FAULT/RIP-CONTENT]` dumps the first 16 bytes at the user RIP so the
/// executed instruction stream can be compared against the on-disk libxul.
/// A mismatch confirms page aliasing or content corruption.
///
/// Format:
///   `[FAULT/RIP-CONTENT] rip=<vaddr> bytes=<32 hex chars + spaces>`
///   `[FAULT/RIP-CONTENT] rip=<vaddr> unmapped_or_fault`
///
/// Cite: Intel SDM Vol. 3A §4.10 (TLB / paging-structure caches), §4.5
/// (4-Level Paging).
///
/// Lock-safe: callable from ISR context (no PROCESS_TABLE / MOUNTS).
/// Uses `virt_to_phys_in` directly off `cr3`, mirroring the existing
/// `[UD/RIP-BYTES]` pattern in `arch/x86_64/idt.rs`.
pub(crate) fn emit_fault_phys_diagnostic(
    pid: u64,
    user_rip: u64,
    cr2: Option<u64>,
    cr3: u64,
    vma_snapshot: &[VmaSnap],
) {
    // D13: `cr2` is consumed only by the firefox-test gated block below
    // (see [D13/CR2-PROV]).  Silence the unused-variable warning when the
    // feature is off — default builds stay byte-identical.
    #[cfg(not(feature = "firefox-test-core"))]
    let _ = cr2;
    const PHYS_OFF: u64 = 0xFFFF_8000_0000_0000;
    const KERNEL_BASE: u64 = 0x0000_8000_0000_0000;
    let tid = crate::proc::current_tid();

    // ── [FAULT/PHYS] ────────────────────────────────────────────────────────
    let rip_page = user_rip & !0xFFFu64;
    let rip_phys = if user_rip < KERNEL_BASE {
        crate::mm::vmm::virt_to_phys_in(cr3, rip_page)
    } else {
        None
    };

    // Find the VMA containing user_rip in the snapshot to report
    // vma_offset (the in-VMA byte offset of the faulting instruction).
    // Cross-trial equality of vma_offset is the prerequisite for the
    // rip_phys mismatch test to be conclusive.
    let mut vma_off: Option<u64> = None;
    for v in vma_snapshot.iter() {
        if v.contains_rip {
            vma_off = Some(user_rip - v.base);
            break;
        }
    }

    match (rip_phys, vma_off) {
        (Some(p), Some(off)) => {
            crate::serial_println!(
                "[FAULT/PHYS] pid={} tid={} rip={:#x} rip_phys={:#x} vma_offset={:#x}",
                pid, tid, user_rip, p, off,
            );
        }
        (Some(p), None) => {
            crate::serial_println!(
                "[FAULT/PHYS] pid={} tid={} rip={:#x} rip_phys={:#x} vma_offset=NO_VMA",
                pid, tid, user_rip, p,
            );
        }
        (None, Some(off)) => {
            crate::serial_println!(
                "[FAULT/PHYS] pid={} tid={} rip={:#x} rip_phys=UNMAPPED vma_offset={:#x}",
                pid, tid, user_rip, off,
            );
        }
        (None, None) => {
            crate::serial_println!(
                "[FAULT/PHYS] pid={} tid={} rip={:#x} rip_phys=UNMAPPED vma_offset=NO_VMA",
                pid, tid, user_rip,
            );
        }
    }

    // ── [FAULT/PHYS/FREESHADOW] direct-addressed free-shadow lookup (Phase D) ─
    // The 256×16 hashed `PROV_TABLE` ring rotates out entries every ~16
    // unrelated phys in the same hash bucket — by the time a deeper boot
    // (e.g. sc≈1233 musl Firefox) faults, the original FREE event for the
    // faulting frame has typically been displaced.  Phase D's dedicated
    // `FREE_SHADOW` table is direct-mapped by `pfn % 64K` so per-pfn
    // collisions are observable (via a global displacement counter) instead
    // of silent.  Emit one line per fault so the operator can correlate the
    // fault's `rip_phys` with the unmap caller-RIP that released the frame.
    #[cfg(feature = "firefox-test-core")]
    if let Some(rp) = rip_phys {
        crate::mm::w215_diag::dump_free_shadow_for_phys(rp);
        // W215 task#23: also dump the ALLOC side and the combined
        // free→recycle-vs-in-place verdict for the instruction page.  For a
        // "code page served with garbage/ASCII bytes → #PF/#UD/#GP" fault the
        // corrupt content lives in rip_phys itself, so this is the primary
        // classification site.
        crate::mm::w215_diag::dump_alloc_shadow_for_phys(rp);
        crate::mm::w215_diag::dump_w215_verdict_for_phys(rp);
    }

    // ── [D13/CR2-PROV] phys-shadow lookup on the DATA fault address ─────────
    // D12 (sc=201 glibc `_IO_link_in` NULL-deref of `fp->_lock`, 2026-05-22)
    // identified that the existing `[FAULT/PHYS/FREESHADOW]` /
    // `[FAULT/PHYS/ALLOCSHADOW]` / `[FAULT/PHYS/PROV]` dumps query only
    // `rip_phys` (the instruction-page phys), never the data-page phys.
    // For heap-class faults the corrupted byte lives in the data page, not
    // the code page, so the only diagnostic available was a single
    // `caller_rip=glibc.text` line — uselessly redundant with the RIP itself.
    //
    // D13 closes that gap: when `cr2` is known (always true for a #PF; see
    // `emit_fault_phys_for_fatal` + `deliver_sigsegv_from_isr`), translate
    // `cr2 & ~0xFFF` through the faulting CR3 and dump per-phys
    // FREE/ALLOC/PROV provenance.  Per Intel SDM Vol. 3A §4.6 (paging walk)
    // a successful `virt_to_phys_in` resolves the same physical frame the
    // CPU's translation produced; per §4.10.5 the most-recent free + most-
    // recent alloc together name the upstream of any use-after-recycle.
    //
    // Output format mirrors the existing `[FAULT/PHYS/…]` family so the
    // qemu-harness grep pattern is invariant.  `cr2 < KERNEL_BASE` guards
    // against kernel-mode CR2 (which would not have a user CR3 mapping
    // anyway, but cheap to be explicit).
    #[cfg(feature = "firefox-test-core")]
    if let Some(cr2_va) = cr2 {
        if cr2_va < KERNEL_BASE && cr2_va >= 0x1000 {
            let cr2_page = cr2_va & !0xFFFu64;
            match crate::mm::vmm::virt_to_phys_in(cr3, cr2_page) {
                Some(data_phys) => {
                    crate::serial_println!(
                        "[D13/CR2-PROV] pid={} tid={} cr2={:#x} cr2_page={:#x} \
                         data_phys={:#x}",
                        pid, tid, cr2_va, cr2_page, data_phys,
                    );
                    crate::mm::w215_diag::dump_free_shadow_for_phys(data_phys);
                    crate::mm::w215_diag::dump_alloc_shadow_for_phys(data_phys);
                    crate::mm::w215_diag::dump_w215_verdict_for_phys(data_phys);
                    crate::mm::w215_diag::dump_prov_for_phys(data_phys);
                    // GATE-A (2026-05-30) — if the faulting data address is in
                    // the main-stack TOP window (the argv/envp/auxv block,
                    // e.g. `cr2=0x7fff_fffe_fa38` for a zeroed `argv[1]`
                    // pointer slot), scan the stack-prov rings for the writer
                    // that stored into that frame and name its RIP.  This is
                    // the trap-time mirror of the synchronous capture-time
                    // `[STACK-PROV/ARGV-WRITER]` emit; together they
                    // deterministically link the SIGSEGV to its out-of-band
                    // writer.
                    #[cfg(feature = "stack-prov")]
                    if crate::mm::stack_prov::in_top_window(cr2_va) {
                        crate::mm::stack_prov::dump_argv_writer_for_phys(data_phys);
                    }
                }
                None => {
                    crate::serial_println!(
                        "[D13/CR2-PROV] pid={} tid={} cr2={:#x} cr2_page={:#x} \
                         data_phys=UNMAPPED",
                        pid, tid, cr2_va, cr2_page,
                    );
                }
            }
        }
    }

    // ── [FAULT/PHYS/PROV] unconditional dump (Phase D 2026-05-20) ──────────
    // The bucket-A cache-key classifier below only fires for file-backed
    // VMAs.  W215-class recurrences on `VmBacking::Anonymous` VMAs (e.g.
    // musl's `mmap(MAP_ANONYMOUS) + read()` ld-musl bootstrap, the
    // `[elf]` PT_LOAD VMAs from `proc::elf::load_elf`, and posix_spawn
    // helper stacks) bypass the cache lookup entirely — yet exhibit the
    // exact same fingerprint of "same VMA + same offset + DIFFERENT
    // rip_phys per boot + wrong content" that the original W215 saga
    // produced for file-backed faults.  Phase C revalidation (2026-05-20)
    // documented one such recurrence at `ld-musl+0x1c7f9` with HLT;RET
    // bytes on a `<anon>` VMA.
    //
    // To name the writer for those classes, dump the per-phys provenance
    // ring unconditionally whenever `rip_phys` is known on a user-mode
    // fault.  The ring records ALLOC / REFINC / REFDEC / FREE
    // (Phase D addition — `KIND_FREE` carries the upstream caller-RIP),
    // INSERT / EVICT / PFH_INSTALL events.  Per Intel SDM Vol. 3A §4.10.5,
    // the most-recent FREE before the fault is the most-likely upstream
    // of a use-after-recycle, so its caller-RIP is the locus of the bug.
    //
    // The bucket-A path below ALSO calls `dump_prov_for_phys` (kept for
    // backward compatibility with PR #255's W215 H2 verifier).  Double-dumps
    // for file-backed faults are bounded by the ring's 16 entries per
    // bucket, so the cost is at most two ~16-line bursts on a fatal fault
    // — negligible relative to the existing FAULT/PHYS noise.
    #[cfg(feature = "firefox-test-core")]
    if let Some(rp) = rip_phys {
        crate::serial_println!(
            "[FAULT/PHYS/PROV] kind=unconditional pid={} tid={} rip={:#x} rip_phys={:#x}",
            pid, tid, user_rip, rp,
        );
        crate::mm::w215_diag::dump_prov_for_phys(rp);
    }

    // ── [FAULT/CACHE-KEY] (W215 action-(C) diagnostic) ──────────────────────
    // Classify the corrupted physical frame into one of three exhaustive buckets
    // based on its current presence in the page cache.  Only emitted for
    // firefox-test builds and only when (a) rip_phys is known and (b) the
    // faulting VMA is file-backed — anonymous fault pages are never cached so
    // the lookup would always return None, which would spuriously inflate
    // bucket-C and produce a misleading soak verdict.
    //
    // ISR-safe: `is_phys_in_cache` takes PAGE_CACHE.lock() (spin, no sleep).
    // `vma_file_key` is pure arithmetic.  No allocation.
    #[cfg(feature = "firefox-test-core")]
    if let Some(rip_phys) = rip_phys {
        // Find the VMA that contains user_rip so we know its file identity.
        let rip_vma = vma_snapshot.iter().find(|v| v.contains_rip);
        if let Some(vma) = rip_vma {
            if let Some(expected_key) = vma_file_key(vma, user_rip) {
                match crate::mm::cache::is_phys_in_cache(rip_phys) {
                    Some(actual_key) if actual_key == expected_key => {
                        // A key match proves only that the code page the RIP
                        // runs from is the page the cache believes it should
                        // be.  Whether the *fault* implicates that page is
                        // decided by CR2 (the linear address that faulted,
                        // Intel SDM Vol. 3A §4.7).  A bare key match was being
                        // mislabelled bucket-A "in-place corruption" even for
                        // ordinary userspace NULL-derefs (`mov [0x0], esi` at a
                        // valid libxul RIP, CR2=0x0) — poisoning W215 triage.
                        match classify_key_match(user_rip, cr2) {
                            KeyMatchVerdict::BucketA => {
                                FAULT_CACHE_KEY_BUCKET_A.fetch_add(1, Ordering::Relaxed);
                                crate::serial_println!(
                                    "[FAULT/CACHE-KEY] bucket=A (same-key in-place corruption) \
                                     rip_phys={:#x} key=(mount={},inode={:#x},off={:#x})",
                                    rip_phys,
                                    actual_key.0, actual_key.1, actual_key.2,
                                );
                                // W215 diagnostic Arm-1: dump the per-phys
                                // provenance ring so the corrupting writer's
                                // history is visible at the moment of fault.
                                // Per Intel SDM Vol. 3A §4.10.5, the page must
                                // have been alive in the cache continuously
                                // from insert to fault — the ring reveals which
                                // other operations touched it in that window.
                                crate::mm::w215_diag::dump_prov_for_phys(rip_phys);
                            }
                            verdict => {
                                // Clean userspace access fault on a frame whose
                                // code page is well-formed.  NOT cache
                                // corruption — do not poison the bucket-A count.
                                FAULT_CACHE_KEY_CLEAN.fetch_add(1, Ordering::Relaxed);
                                let reason = match verdict {
                                    KeyMatchVerdict::CleanNullDeref => "null-deref",
                                    KeyMatchVerdict::CleanOtherPage => "fault-off-code-page",
                                    KeyMatchVerdict::BucketA => "bucket-a", // unreachable
                                };
                                crate::serial_println!(
                                    "[FAULT/CACHE-KEY] bucket=clean ({}) \
                                     rip_phys={:#x} cr2={:#x} key=(mount={},inode={:#x},off={:#x})",
                                    reason,
                                    rip_phys,
                                    cr2.unwrap_or(0),
                                    actual_key.0, actual_key.1, actual_key.2,
                                );
                            }
                        }
                    }
                    Some(actual_key) => {
                        FAULT_CACHE_KEY_BUCKET_B.fetch_add(1, Ordering::Relaxed);
                        crate::serial_println!(
                            "[FAULT/CACHE-KEY] bucket=B (cross-key aliased) \
                             rip_phys={:#x} \
                             expected=(mount={},inode={:#x},off={:#x}) \
                             actual=(mount={},inode={:#x},off={:#x})",
                            rip_phys,
                            expected_key.0, expected_key.1, expected_key.2,
                            actual_key.0, actual_key.1, actual_key.2,
                        );
                    }
                    None => {
                        FAULT_CACHE_KEY_BUCKET_C.fetch_add(1, Ordering::Relaxed);
                        crate::serial_println!(
                            "[FAULT/CACHE-KEY] bucket=C (not in cache; post-evict stale PTE) \
                             rip_phys={:#x} \
                             expected=(mount={},inode={:#x},off={:#x})",
                            rip_phys,
                            expected_key.0, expected_key.1, expected_key.2,
                        );
                    }
                }
            }
        }
    }

    // ── [FAULT/PHYS/RAW16] kernel-side PHYS_OFF sniff (Phase D) ────────────
    // Reads the same 16 bytes as [FAULT/RIP-CONTENT] below, but through the
    // higher-half identity-map at `PHYS_OFF + rip_phys + (user_rip & 0xFFF)`
    // — bypassing the user-mode page tables entirely.  If [FAULT/RIP-CONTENT]
    // and [FAULT/PHYS/RAW16] agree byte-for-byte, the wrong content is
    // physically present in the frame (writer is in a kernel path that
    // touched the frame after the original load — pmm::free + re-alloc, or
    // a kernel-side PHYS_OFF write).  If they disagree, the user-mode PTE
    // points at a different frame than the one we resolved through
    // `virt_to_phys_in` (a stale TLB or a torn PT walk).  Per Intel SDM
    // Vol. 3A §4.10.5 the two views must agree under normal conditions.
    if let Some(rp) = rip_phys {
        const N: usize = 16;
        let mut buf = [0u8; N];
        let mut got = 0usize;
        let page_off = (user_rip & 0xFFF) as usize;
        for i in 0..N {
            if page_off + i >= 0x1000 { break; } // stay inside the same phys page
            let kva = (PHYS_OFF + rp) as *const u8;
            buf[i] = unsafe { core::ptr::read_volatile(kva.add(page_off + i)) };
            got += 1;
        }
        if got > 0 {
            const HEX: &[u8] = b"0123456789abcdef";
            let mut hex = [0u8; N * 3];
            for i in 0..got {
                hex[i * 3]     = HEX[(buf[i] >> 4) as usize];
                hex[i * 3 + 1] = HEX[(buf[i] & 0xF) as usize];
                hex[i * 3 + 2] = b' ';
            }
            // SAFETY: HEX bytes are ASCII; got >= 1 by the early-break check.
            let hex_str = unsafe {
                core::str::from_utf8_unchecked(&hex[..got * 3 - 1])
            };
            crate::serial_println!(
                "[FAULT/PHYS/RAW16] rip={:#x} phys={:#x} bytes={}",
                user_rip, rp, hex_str,
            );
        }
    }

    // ── [FAULT/RIP-CONTENT] ─────────────────────────────────────────────────
    // 16 bytes at the user RIP, mirroring the [UD/RIP-BYTES] format.  A
    // healthy libxul .text page must show the same opcode bytes across
    // trials at the same vma_offset; a mismatch is direct evidence the
    // physical page contents differ from what the ELF says (aliasing or
    // post-load corruption).
    if user_rip < KERNEL_BASE {
        const N: usize = 16;
        let mut buf = [0u8; N];
        let mut got = 0usize;
        for i in 0..N {
            let va = user_rip.wrapping_add(i as u64);
            if va >= KERNEL_BASE { break; }
            match crate::mm::vmm::virt_to_phys_in(cr3, va) {
                Some(phys) => {
                    buf[i] = unsafe {
                        core::ptr::read_volatile((PHYS_OFF + phys) as *const u8)
                    };
                    got += 1;
                }
                None => break,
            }
        }
        if got > 0 {
            const HEX: &[u8] = b"0123456789abcdef";
            let mut hex = [0u8; N * 3];
            for i in 0..got {
                hex[i * 3]     = HEX[(buf[i] >> 4) as usize];
                hex[i * 3 + 1] = HEX[(buf[i] & 0xF) as usize];
                hex[i * 3 + 2] = b' ';
            }
            // SAFETY: HEX bytes are ASCII; trailing space exists for got >= 1.
            let hex_str = unsafe {
                core::str::from_utf8_unchecked(&hex[..got * 3 - 1])
            };
            crate::serial_println!(
                "[FAULT/RIP-CONTENT] rip={:#x} bytes={}",
                user_rip, hex_str,
            );
        } else {
            crate::serial_println!(
                "[FAULT/RIP-CONTENT] rip={:#x} unmapped_or_fault",
                user_rip,
            );
        }
    }
}
