//! Vfork canary snapshot-pair + sibling-syscall tagger diagnostic.
//!
//! Diagnostic-only instrumentation that names the writer of the parent's SSP
//! canary slots during the `CLONE_VM|CLONE_VFORK` window.  No functional
//! behaviour change — every code path here is gated behind the
//! `vfork-canary-diag` Cargo feature.
//!
//! # Channels
//!
//!  1. **Parent saved-canary `[rbp-8]` snapshot pair** — at vfork pre-block /
//!     post-wake, read the canary slot that the parent's *caller* frame
//!     stored in its function prologue (`mov rax, fs:0x28 ; mov [rbp-8], rax`).
//!     The parent's RBP at syscall entry points at the libc syscall wrapper's
//!     frame; chasing one saved-RBP link lands at the libxul caller's frame,
//!     whose `[rbp-8]` slot is the SSP location the epilogue will re-read.
//!     Per System V AMD64 ABI §3.4.5.2 + GCC SSP convention.
//!
//!  2. **Master canary `%fs:0x28` snapshot pair** — at the same two points,
//!     re-read the live `IA32_FS_BASE` MSR (Intel SDM Vol. 3A §6.8) plus
//!     `*(fs_base + 0x28)`.  Divergence across the window means the master
//!     canary itself was rewritten, not just an individual stack copy.
//!
//!  3. **Sibling-thread syscall tagging** — between the vfork-block and the
//!     parent's wake, every syscall entry from a thread whose
//!     `(tid != parent.tid && pid == parent.pid)` emits a `[VFORK-SIB]`
//!     line carrying its RIP, RSP, syscall number, and CR3.  Bounded at
//!     200 lines per vfork window via a `static AtomicUsize` counter that
//!     is reset on each window enter.
//!
//!  4. **`[STACK-CANARY-WALK]` (axis-N+1)** — at pre-block, walk up to
//!     16 frames of the parent's RBP chain and emit each frame's
//!     `[rbp-8]` slot.  Locates the SSP-instrumented frame whose canary
//!     the epilogue will re-read on return; many libxul frames are
//!     SSP-instrumented and a downstream post-processor wants to pick
//!     the doomed one.  Per System V AMD64 ABI §3.4.1.
//!
//!  5. **`[STACK-CANARY-FINEGRAIN]` (axis-N+1)** — 32×256-byte Fletcher-32
//!     CRC of the parent's stack window at pre-block / post-wake.  The
//!     8 KiB-wide `vfork_canary_snapshot` CRC only proves identity over
//!     the whole window; chunking localises any sub-window write to a
//!     256-byte band.
//!
//!  6. **`[STACK-PAGE-PROV]` (axis-N+1)** — at pre-block / post-wake, for
//!     each 4 KiB page in the parent's stack window, dump
//!     `(page_va, page_pa, refcount, present, writable)`.  W215-class
//!     aliasing on the user-stack VMA shows up as a `(page_va same,
//!     page_pa changed)` row across the wait — i.e. a different physical
//!     frame is now mapped at the same virtual address than was mapped
//!     when the SSP prologue stored the canary.
//!
//!  7. **`fs:0x28` DR0 write-watch** — re-arm `DR0` (write-only, 8 bytes)
//!     on the master canary slot for the duration of the vfork window.
//!     Per System V x86_64 ABI §6.4 (TLS variant II), `fs:0x28` is
//!     `__stack_chk_guard` and must never be written outside `__init_ssp`.
//!     Any `#DB` from this region during vfork names the kernel-mode
//!     writer corrupting the master canary.  Intel SDM Vol. 3B §17.2.4.
//!
//! # Why a separate module
//!
//! This file owns all of the vfork-window state so the snapshot helper can
//! call `enter_vfork_window` / `exit_vfork_window` without crossing module
//! boundaries, and so the per-syscall hot path
//! (`maybe_log_sibling_syscall`) can be a single inline atomic load with
//! no string formatting on the off-path (i.e. when no vfork is active).
//!
//! # Refs
//!  - POSIX vfork(2): pubs.opengroup.org/onlinepubs/9699919799/functions/vfork.html
//!  - POSIX clone(2): linux man-pages-5.13 clone(2)
//!  - Intel SDM Vol. 3A §6.8 (IA32_FS_BASE MSR)
//!  - System V AMD64 ABI §3.4.5.2 (SSP / stack-protector frame layout)

#![cfg(feature = "vfork-canary-diag")]

extern crate alloc;

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use spin::Mutex;

/// Active vfork-window parent identity, packed as `(pid << 32) | (tid & 0xFFFF_FFFF)`.
/// Zero = no vfork in flight.  Single AtomicU64 instead of two atomics so that
/// `maybe_log_sibling_syscall` can do a single relaxed load on the fast path.
static VFORK_ACTIVE_PACKED: AtomicU64 = AtomicU64::new(0);

/// Bounded per-window sibling-syscall log counter.  Reset to 0 on
/// `enter_vfork_window`.  Capped at `MAX_SIB_LOGS` to keep serial-log volume
/// bounded even if the parent stays blocked for many seconds.
static SIB_LOG_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Hard cap on `[VFORK-SIB]` lines per vfork window.
const MAX_SIB_LOGS: usize = 200;

/// Begin tracking the vfork window.  Stores the parent's identity for the
/// sibling-syscall tagger and resets the per-window log budget.
///
/// Safe to call from the parent's syscall body just before `schedule()`.
pub fn enter_vfork_window(parent_pid: u64, parent_tid: u64) {
    let packed = (parent_pid << 32) | (parent_tid & 0xFFFF_FFFF);
    VFORK_ACTIVE_PACKED.store(packed, Ordering::Release);
    SIB_LOG_COUNT.store(0, Ordering::Release);
    crate::serial_println!(
        "[VFORK-WIN-ENTER] parent_pid={} parent_tid={}",
        parent_pid, parent_tid
    );
}

/// End tracking.  Subsequent sibling-syscall checks become no-ops.
pub fn exit_vfork_window() {
    let prev = VFORK_ACTIVE_PACKED.swap(0, Ordering::AcqRel);
    let logs = SIB_LOG_COUNT.load(Ordering::Acquire);
    let prev_pid = prev >> 32;
    let prev_tid = prev & 0xFFFF_FFFF;
    crate::serial_println!(
        "[VFORK-WIN-EXIT] parent_pid={} parent_tid={} sib_logs_total={}",
        prev_pid, prev_tid, logs
    );
}

/// Close the window and disarm the canary watch if they belong to a parent in
/// process `pid`, which is ending: a killed parent does not return to do it.
pub fn close_window_of(pid: u64) {
    if VFORK_ACTIVE_PACKED.load(Ordering::Acquire) >> 32 == pid {
        disarm_master_canary_watch();
        exit_vfork_window();
    }
}

/// Sibling-syscall tagger.  Called once per syscall entry from the Linux
/// dispatcher.  Off-path cost is a single relaxed atomic load + branch.
///
/// When a vfork window is active AND the calling thread is in the parent's
/// process AND the calling thread is NOT the parent thread itself, emit one
/// `[VFORK-SIB]` line (bounded at `MAX_SIB_LOGS` lines per window).
///
/// `caller_rip` is the leaf user RIP (from `get_user_rip`) — i.e. the
/// instruction immediately after the `syscall` instruction.  `user_rsp` is
/// the userland stack pointer at syscall entry.
#[inline]
pub fn maybe_log_sibling_syscall(syscall_nr: u64) {
    let packed = VFORK_ACTIVE_PACKED.load(Ordering::Acquire);
    if packed == 0 {
        return; // No vfork window active — fast path.
    }
    let parent_pid = packed >> 32;
    let parent_tid = packed & 0xFFFF_FFFF;

    let my_pid = crate::proc::current_pid_lockless();
    let my_tid = crate::proc::current_tid();

    // Same-process, different-thread (the parent itself is blocked on
    // schedule() while the window is open, so its own syscalls cannot reach
    // here; but the explicit tid check guards against any future relaxation
    // of that invariant).
    if my_pid != parent_pid || my_tid == parent_tid {
        return;
    }

    let n = SIB_LOG_COUNT.fetch_add(1, Ordering::Relaxed);
    if n >= MAX_SIB_LOGS {
        // Once cap is hit, emit one summary line and then silently drop.
        if n == MAX_SIB_LOGS {
            crate::serial_println!(
                "[VFORK-SIB-CAP] parent_pid={} parent_tid={} cap={}",
                parent_pid, parent_tid, MAX_SIB_LOGS
            );
        }
        return;
    }

    // Read the sibling thread's userland frame.  `get_user_rsp_rbp` returns
    // (user_rsp, user_rbp); `get_user_rip` returns the RIP stashed by the
    // syscall stub before dispatch.
    let user_rip = unsafe { crate::syscall::get_user_rip() };
    let (user_rsp, user_rbp) = crate::syscall::get_user_rsp_rbp();
    let cr3 = crate::mm::vmm::get_cr3();

    crate::serial_println!(
        "[VFORK-SIB] parent_pid={} parent_tid={} sib_tid={} sib_pid={} \
         nr={} rip={:#x} rsp={:#x} rbp={:#x} cr3={:#x} idx={}",
        parent_pid, parent_tid, my_tid, my_pid,
        syscall_nr, user_rip, user_rsp, user_rbp, cr3, n
    );
}

/// Three-channel canary snapshot.  Emits:
///   `[VFORK-CANARY-PRE/POST]   pid=… tid=… rbp=… saved_canary_addr=… \
///                              saved_canary_val=… saved_canary_phys=…`
///   `[VFORK-FSCANARY-PRE/POST] pid=… tid=… fs_base=… fs28_addr=… \
///                              fs28_val=… fs28_phys=…`
///
/// `label` is one of `"PRE"` / `"POST"` and selects the line-tag suffix.
/// The function reads the parent's userland frame to locate `[rbp-8]`; if
/// the chain cannot be walked it emits a `state=…` diagnostic in place of
/// the missing values so the post-processor still gets a row.
pub fn snapshot_canaries(label: &str, parent_pid: u64, parent_tid: u64) {
    // ── Channel 2: master canary (fs:0x28) ───────────────────────────────────
    let fs_base = unsafe { crate::hal::rdmsr(0xC000_0100) };
    let fs28_addr = fs_base.wrapping_add(0x28);
    let (fs28_val_str, fs28_phys_str) = read_userland_qword(fs28_addr);

    crate::serial_println!(
        "[VFORK-FSCANARY-{}] pid={} tid={} fs_base={:#x} fs28_addr={:#x} \
         fs28_val={} fs28_phys={}",
        label, parent_pid, parent_tid,
        fs_base, fs28_addr, fs28_val_str, fs28_phys_str
    );

    // ── Channel 1: parent saved-canary [rbp-8] ────────────────────────────────
    //
    // Resolve (user_rsp, user_rbp) from the parent thread's saved syscall
    // frame at the top of its kernel stack — NOT from the per-CPU
    // `frame_rsp` slot, which is overwritten by every subsequent syscall
    // on that CPU (so by the time the POST snapshot runs after
    // `schedule()` the slot may belong to an unrelated sibling syscall).
    // Per `syscall_entry`'s save layout, the user_rsp slot is at
    // `kstack_top - 24` and user_rbp is at `kstack_top - 48`; both are
    // stable across pre-block and post-wake because the scheduler does
    // not modify the saved syscall frame.
    //
    // user_rbp at this point is the libc syscall wrapper's frame
    // pointer; the wrapper's prologue did `push rbp; mov rbp, rsp`, so
    // `*(user_rbp) = saved_RBP_of_caller`.  The caller is typically the
    // libxul function that issued the spawn — and ITS `[rbp-8]` slot
    // (= `*(user_rbp) - 8`) is the SSP slot the epilogue will compare
    // against `fs:0x28`.  We dump BOTH the wrapper-frame `[rbp-8]` and
    // the caller-frame `[rbp-8]` so the post-processor can pick whichever
    // frame the SSP-instrumented function actually owns.
    let (user_rsp, user_rbp) = get_parent_user_rsp_rbp(parent_tid);
    if user_rbp == 0 {
        crate::serial_println!(
            "[VFORK-CANARY-{}] pid={} tid={} state=no_user_frame rsp={:#x}",
            label, parent_pid, parent_tid, user_rsp
        );
        return;
    }

    // Wrapper-frame [rbp-8]: the SSP slot of the libc syscall wrapper itself.
    let wrap_canary_addr = user_rbp.wrapping_sub(8);
    let (wrap_val_str, wrap_phys_str) = read_userland_qword(wrap_canary_addr);

    // Walk one frame up: saved_caller_rbp = *(user_rbp).
    let caller_rbp_opt = read_userland_qword_raw(user_rbp).map(|(v, _phys)| v);
    let (caller_rbp_str, caller_canary_addr_str,
         caller_val_str, caller_phys_str) = match caller_rbp_opt {
        Some(0) | None => (
            alloc::string::String::from("?"),
            alloc::string::String::from("?"),
            alloc::string::String::from("?"),
            alloc::string::String::from("?"),
        ),
        Some(crbp) => {
            let caller_addr = crbp.wrapping_sub(8);
            let (val_s, phys_s) = read_userland_qword(caller_addr);
            (
                alloc::format!("{:#x}", crbp),
                alloc::format!("{:#x}", caller_addr),
                val_s,
                phys_s,
            )
        }
    };

    crate::serial_println!(
        "[VFORK-CANARY-{}] pid={} tid={} rsp={:#x} rbp={:#x} \
         wrap_addr={:#x} wrap_val={} wrap_phys={} \
         caller_rbp={} caller_addr={} caller_val={} caller_phys={}",
        label, parent_pid, parent_tid,
        user_rsp, user_rbp,
        wrap_canary_addr, wrap_val_str, wrap_phys_str,
        caller_rbp_str, caller_canary_addr_str, caller_val_str, caller_phys_str
    );
}

/// Read a userland u64 + resolve its physical address.  Returns
/// `("?", "?")` if the address is unmapped / non-canonical.
///
/// **Fault-immune**: the actual read goes through the kernel direct
/// physical map (`PHYS_OFF + phys`), NOT through the user virtual
/// address.  This eliminates the failure mode where a corrupt RBP chain
/// points at a user VA that passes `validate_user_ptr` (in-range,
/// aligned) but whose page is not present — a STAC-bracketed user-VA
/// deref in that case faults inside the kernel with no `__ex_table`
/// recovery and panics the box with KERNEL_PAGE_FAULT (CR2 = the bad
/// user VA), defeating the diagnostic.
///
/// Mirrors the `fletcher32_user_page` pattern already in this module:
/// resolve `va -> phys` under the caller's CR3, then read the value at
/// `PHYS_OFF + phys + (va & 0xFFF)` — a kernel-VA read that never
/// faults on a not-present user PTE.  Per Intel SDM Vol. 3A §4.6
/// (paging) the virt→phys walker checks the present bit at every
/// level, so a not-present leaf simply returns `None`.
///
/// No SMAP bracket needed: the load is through the kernel direct map,
/// not a user VA, so `AC=0` is the correct EFLAGS state.
fn read_userland_qword(addr: u64) -> (alloc::string::String, alloc::string::String) {
    if !crate::syscall::validate_user_ptr(addr, 8) {
        return (
            alloc::string::String::from("?"),
            alloc::string::String::from("?"),
        );
    }
    match read_userland_qword_raw(addr) {
        Some((val, phys)) => (
            alloc::format!("{:#x}", val),
            alloc::format!("{:#x}", phys),
        ),
        None => (
            alloc::string::String::from("?"),
            alloc::string::String::from("?"),
        ),
    }
}

/// Fault-immune raw read.  Returns `Some((value, phys))` if the user
/// page is present under the current CR3, `None` otherwise.  Read goes
/// through the kernel direct physical map — see `read_userland_qword`
/// for the rationale.
///
/// 8-byte qword reads only — splitting across a page boundary returns
/// `None`.  Per Intel SDM Vol. 3A §4.6: a single-byte access can never
/// span a page boundary, and an 8-byte access spans only when the low
/// 12 bits of the base address exceed `0x1000 - 8`.  The vfork-canary
/// slots in libxul prologues are 8-byte-aligned (System V AMD64 ABI
/// §3.4.5.2), so the cross-page case here is a corruption signal worth
/// reporting as "?" rather than silently stitching two phys reads.
fn read_userland_qword_raw(addr: u64) -> Option<(u64, u64)> {
    const PHYS_OFF: u64 = 0xFFFF_8000_0000_0000;
    if !crate::syscall::validate_user_ptr(addr, 8) {
        return None;
    }
    // Reject reads that straddle a 4 KiB boundary — see docstring.
    if (addr & 0xFFF) > 0x1000 - 8 {
        return None;
    }
    let cr3 = crate::mm::vmm::get_cr3();
    let phys = crate::mm::vmm::virt_to_phys_in(cr3, addr)?;
    // Read from the kernel direct map — never faults on a not-present
    // *user* PTE, because the read VA itself is a kernel VA whose phys
    // backing we just confirmed.
    let val = unsafe {
        core::ptr::read_volatile((PHYS_OFF + phys) as *const u64)
    };
    Some((val, phys))
}

// ─── Helper: per-thread (user_rsp, user_rbp) from saved syscall frame ────────
//
// `crate::syscall::get_user_rsp_rbp()` reads the *current* CPU's per-CPU
// `frame_rsp` slot, which is overwritten by every subsequent syscall on
// that CPU.  By the time `snapshot_..._post` runs (after `schedule()`
// returns), the per-CPU slot may belong to any sibling syscall that ran
// during the wait, so the lookup returns `(0, 0)` and the snapshot
// reports `state=no_rsp` even though the parent's saved frame is still
// intact on its kernel stack.
//
// This helper resolves (user_rsp, user_rbp) by walking THREAD_TABLE for
// the requested `parent_tid` and reading from the saved syscall frame at
// the top of that thread's kernel stack:
//
//   kstack_top - 3*8  = saved user_rsp   (frame slot 14)
//   kstack_top - 6*8  = saved user_rbp   (frame slot 11)
//
// Per the `syscall_entry` save layout in `kernel/src/syscall/mod.rs`
// (frame slots [rdi, rsi, rdx, r8, r9, r10, r15, r14, r13, r12, rbx,
// rbp, r11, rcx, user_rsp, rip, rflags]).  Stable across pre-block and post-wake
// because `schedule()` does not modify the saved syscall frame.
fn get_parent_user_rsp_rbp(parent_tid: u64) -> (u64, u64) {
    let kstack_top = {
        let threads = crate::proc::THREAD_TABLE.lock();
        threads.iter().find(|t| t.tid == parent_tid)
            .map(|t| t.kernel_stack_base + t.kernel_stack_size)
            .unwrap_or(0)
    };
    if kstack_top == 0 {
        return (0, 0);
    }
    // SAFETY: the kernel stack is in the kernel's virtual address space
    // (always present, always writable from CPL 0).  The two reads are
    // from `kstack_top - 24` and `kstack_top - 48` which are both within
    // the 17 qwords pushed by `syscall_entry` — i.e. within the
    // thread's own kernel stack span.  No user-memory access.
    let user_rsp = unsafe { *((kstack_top - 24) as *const u64) };
    let user_rbp = unsafe { *((kstack_top - 48) as *const u64) };
    (user_rsp, user_rbp)
}

// ─── Axis-N+1: three additional stack-provenance channels ────────────────────
//
// Tech-lead cross-walk verdict (W215 axis-N+1): the SSP-canary mismatch on
// vfork-parent wake is consistent with the parent's saved-canary slot at
// `[rbp-8]` of some SSP-instrumented frame already being zero BEFORE the
// vfork window opened.  The existing 8 KiB-wide window CRC only proves no
// NEW writes happened in the window, not that the slot was non-zero on
// entry.  These three channels expose enough state to discriminate
// (a) pre-existing zero vs (b) in-window kernel write vs (c) W215-class
// page-aliasing on the user-stack VMA.
//
// Refs:
//  - System V AMD64 ABI §3.4.1 (frame-pointer chain)
//  - System V x86_64 psABI §6.4 (TLS variant II — `__stack_chk_guard` at
//    `fs:0x28`)
//  - Intel SDM Vol. 3B §17.2.4 / §17.2.5 (debug-register breakpoints)

/// Maximum frames emitted by `[STACK-CANARY-WALK]`.  Sized to cover the
/// libxul `posix_spawn`-caller chain plus a few callee frames; the W215
/// axis-N+1 cliff fires somewhere around `[rbp-8] + 0x1d60` above the
/// vfork-entry RSP, so 16 frames is generous.
const MAX_WALK_FRAMES: usize = 16;

/// Maximum 256-byte chunks emitted by `[STACK-CANARY-FINEGRAIN]`.  8 KiB /
/// 256 B = 32 chunks — matches the existing 8 KiB window the surrounding
/// `vfork_canary_snapshot` already captures.
const FINEGRAIN_CHUNKS: usize = 32;
const FINEGRAIN_CHUNK_SIZE: usize = 256;
const FINEGRAIN_WIN_SIZE: usize = FINEGRAIN_CHUNKS * FINEGRAIN_CHUNK_SIZE; // 8 KiB

/// Maximum 4 KiB pages emitted by `[STACK-PAGE-PROV]`.  Matches the
/// finegrain window so the two channels stay alignable in post-processing.
const PAGE_PROV_PAGES: usize = FINEGRAIN_WIN_SIZE / 4096; // 2 pages

/// Walk up to `MAX_WALK_FRAMES` of the parent's user RBP chain at vfork
/// pre-block and emit, for each frame, the `[rbp-8]` slot the SSP epilogue
/// will check on return.  Locates the doomed SSP frame for a downstream
/// post-processor that knows which libxul caller is mismatching.
///
/// Per System V AMD64 ABI §3.4.1, with `-fno-omit-frame-pointer` every
/// frame has `[rbp+0] = saved_rbp` and `[rbp+8] = saved_rip`.  GCC SSP
/// (`-fstack-protector*`) writes the canary at `[rbp-8]` in the prologue
/// (`mov rax, fs:0x28 ; mov [rbp-8], rax`) and the epilogue re-reads it
/// before the function returns.
pub fn snapshot_stack_canary_walk(label: &str, parent_pid: u64, parent_tid: u64) {
    let (user_rsp, user_rbp) = get_parent_user_rsp_rbp(parent_tid);
    if user_rbp == 0 {
        crate::serial_println!(
            "[STACK-CANARY-WALK] {} pid={} tid={} state=no_user_frame rsp={:#x}",
            label, parent_pid, parent_tid, user_rsp,
        );
        return;
    }

    let mut rbp = user_rbp;
    for frame_idx in 0..MAX_WALK_FRAMES {
        // Sanity guards — same shape as `proc::stack_walk::stack_walk_user`.
        // `USER_ADDR_END` matches the kernel-wide constant.
        const USER_ADDR_END: u64 = 0x0000_8000_0000_0000;
        const USER_ADDR_MIN: u64 = 0x1000;
        if rbp == 0 {
            crate::serial_println!(
                "[STACK-CANARY-WALK] {} pid={} tid={} frame_idx={} state=rbp_zero",
                label, parent_pid, parent_tid, frame_idx,
            );
            return;
        }
        if rbp & 0x7 != 0 || rbp < USER_ADDR_MIN || rbp >= USER_ADDR_END {
            crate::serial_println!(
                "[STACK-CANARY-WALK] {} pid={} tid={} frame_idx={} \
                 state=rbp_bad rbp={:#x}",
                label, parent_pid, parent_tid, frame_idx, rbp,
            );
            return;
        }

        let saved_rbp = match read_userland_qword_raw(rbp) {
            Some((v, _phys)) => v,
            None => {
                crate::serial_println!(
                    "[STACK-CANARY-WALK] {} pid={} tid={} frame_idx={} \
                     state=read_fault_rbp rbp={:#x}",
                    label, parent_pid, parent_tid, frame_idx, rbp,
                );
                return;
            }
        };
        let saved_rip = read_userland_qword_raw(rbp.wrapping_add(8))
            .map(|(v, _phys)| v)
            .unwrap_or(0);
        let canary = read_userland_qword_raw(rbp.wrapping_sub(8))
            .map(|(v, _phys)| v);

        let canary_str = canary
            .map(|v| alloc::format!("{:#x}", v))
            .unwrap_or_else(|| alloc::string::String::from("?"));
        crate::serial_println!(
            "[STACK-CANARY-WALK] {} pid={} tid={} frame_idx={} rbp={:#x} \
             saved_rbp_at_rbp={:#x} saved_rip_at_rbp+8={:#x} canary_at_rbp-8={}",
            label, parent_pid, parent_tid, frame_idx, rbp,
            saved_rbp, saved_rip, canary_str,
        );

        // Per §3.4.1: stack grows downward, so caller's RBP must be at a
        // higher address than callee's.  A non-advancing chain means a
        // leaf without -fno-omit-frame-pointer or a corrupted slot —
        // stop walking, don't loop.
        if saved_rbp <= rbp {
            crate::serial_println!(
                "[STACK-CANARY-WALK] {} pid={} tid={} frame_idx={} \
                 state=did_not_advance saved_rbp={:#x}",
                label, parent_pid, parent_tid, frame_idx + 1, saved_rbp,
            );
            return;
        }
        rbp = saved_rbp;
    }
    crate::serial_println!(
        "[STACK-CANARY-WALK] {} pid={} tid={} state=max_depth depth={}",
        label, parent_pid, parent_tid, MAX_WALK_FRAMES,
    );
}

/// Emit a Fletcher-32 CRC per 256-byte chunk over the 8 KiB window above
/// the parent's RSP at vfork-entry.  Identity across all 32 chunks rules
/// in pre-existing corruption; any single-chunk delta pre→post localises
/// the kernel write to a 256-byte band.
///
/// Fletcher-32 is the same checksum used by the surrounding
/// `vfork_canary_snapshot` window CRC — keeps the two channels
/// numerically comparable.
pub fn snapshot_stack_finegrain(label: &str, parent_pid: u64, parent_tid: u64) {
    let (user_rsp, _user_rbp) = get_parent_user_rsp_rbp(parent_tid);
    if user_rsp == 0 {
        crate::serial_println!(
            "[STACK-CANARY-FINEGRAIN] {} pid={} tid={} state=no_rsp",
            label, parent_pid, parent_tid,
        );
        return;
    }
    let win_base = user_rsp;
    if !crate::syscall::validate_user_ptr(win_base, FINEGRAIN_WIN_SIZE) {
        crate::serial_println!(
            "[STACK-CANARY-FINEGRAIN] {} pid={} tid={} state=win_unmapped base={:#x}",
            label, parent_pid, parent_tid, win_base,
        );
        return;
    }
    let buf = match unsafe { crate::syscall::user_slice_snapshot(win_base, FINEGRAIN_WIN_SIZE) } {
        Some(b) => b,
        None => {
            crate::serial_println!(
                "[STACK-CANARY-FINEGRAIN] {} pid={} tid={} state=snapshot_failed base={:#x}",
                label, parent_pid, parent_tid, win_base,
            );
            return;
        }
    };
    debug_assert_eq!(buf.len(), FINEGRAIN_WIN_SIZE);

    for chunk_idx in 0..FINEGRAIN_CHUNKS {
        let start = chunk_idx * FINEGRAIN_CHUNK_SIZE;
        let end = start + FINEGRAIN_CHUNK_SIZE;
        let chunk = &buf[start..end];
        // Fletcher-32 (matches the surrounding 8 KiB-window CRC formula
        // in syscall.rs::vfork_canary_snapshot — modulo 65535 over u8
        // stream).  Stable, no_std-friendly, no heap alloc.
        let mut sum1: u32 = 0;
        let mut sum2: u32 = 0;
        for b in chunk {
            sum1 = (sum1.wrapping_add(*b as u32)) % 65535;
            sum2 = (sum2.wrapping_add(sum1)) % 65535;
        }
        let crc: u32 = (sum2 << 16) | sum1;
        let lo = win_base + start as u64;
        let hi = win_base + end as u64;
        crate::serial_println!(
            "[STACK-CANARY-FINEGRAIN] {} pid={} tid={} chunk_idx={} crc={:#x} \
             range={:#x}..{:#x}",
            label, parent_pid, parent_tid, chunk_idx, crc, lo, hi,
        );
    }
}

/// Per-4-KiB-page provenance dump for the parent stack window.  Emits
/// `(page_va, page_pa, refcount, present, writable)` for each page.
///
/// W215-class aliasing shape: `page_va` identical pre/post but `page_pa`
/// differs → a different physical frame is mapped at the same VA.
/// Refcount mismatch (e.g. 1 → 0 or 1 → 2) indicates an in-window
/// `clone_for_fork` / cache-share / unmap raced the parent.
///
/// CR3 read inside the helper so a future caller from a different code
/// path needn't pass it.  All reads go through `virt_to_phys_in` so an
/// unmapped slot reports `phys=?` instead of faulting.
pub fn snapshot_stack_page_prov(label: &str, parent_pid: u64, parent_tid: u64) {
    let (user_rsp, _user_rbp) = get_parent_user_rsp_rbp(parent_tid);
    if user_rsp == 0 {
        crate::serial_println!(
            "[STACK-PAGE-PROV] when={} pid={} tid={} state=no_rsp",
            label, parent_pid, parent_tid,
        );
        return;
    }
    let cr3 = crate::mm::vmm::get_cr3();
    let win_base = user_rsp & !0xFFF; // page-align down

    for i in 0..PAGE_PROV_PAGES {
        let page_va = win_base + (i as u64) * 4096;
        // Translate via the per-CR3 walker (matches `proc::stack_walk`).
        let (phys_str, present, writable) =
            match crate::mm::vmm::virt_to_phys_in(cr3, page_va) {
                Some(phys) => {
                    // virt_to_phys_in only returns Some when the leaf PTE is
                    // present.  We don't have a direct "is writable" read,
                    // so we infer it via a second walk that checks for a
                    // not-present-then-walked slot vs returning Some.  For
                    // simplicity report `present=true writable=?` — the
                    // page-fault path is the authoritative writable test.
                    (alloc::format!("{:#x}", phys), true, infer_writable(cr3, page_va))
                }
                None => (alloc::string::String::from("?"), false, false),
            };
        let refcount = match crate::mm::vmm::virt_to_phys_in(cr3, page_va) {
            Some(phys) => crate::mm::refcount::page_ref_count(phys),
            None => 0,
        };
        crate::serial_println!(
            "[STACK-PAGE-PROV] when={} pid={} tid={} page_va={:#x} page_pa={} \
             refcount={} present={} writable={}",
            label, parent_pid, parent_tid, page_va, phys_str,
            refcount, present, writable,
        );
    }
}

/// Best-effort PTE-writability probe for `[STACK-PAGE-PROV]`.  Walks the
/// PML4→PDPT→PD→PT chain and AND-reduces the W bit at every level (per
/// Intel SDM Vol. 3A §4.6.1: the effective permission is the AND of all
/// intermediate W bits).  Returns `false` on any unmapped intermediate.
fn infer_writable(cr3: u64, va: u64) -> bool {
    // Constants mirror `mm::vmm`: PAGE_PRESENT=1, PAGE_WRITABLE=2,
    // ADDR_MASK extracts the 4 KiB-aligned phys.
    const PAGE_PRESENT: u64 = 1 << 0;
    const PAGE_WRITABLE: u64 = 1 << 1;
    const PAGE_HUGE: u64 = 1 << 7;
    const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;
    const PHYS_OFF: u64 = 0xFFFF_8000_0000_0000;

    let pml4_idx = ((va >> 39) & 0x1FF) as usize;
    let pdpt_idx = ((va >> 30) & 0x1FF) as usize;
    let pd_idx = ((va >> 21) & 0x1FF) as usize;
    let pt_idx = ((va >> 12) & 0x1FF) as usize;

    unsafe {
        let pml4_entry = *(((cr3 & ADDR_MASK) + PHYS_OFF) as *const u64).add(pml4_idx);
        if pml4_entry & PAGE_PRESENT == 0 { return false; }
        let mut writable = pml4_entry & PAGE_WRITABLE != 0;
        let pdpt_entry = *(((pml4_entry & ADDR_MASK) + PHYS_OFF) as *const u64).add(pdpt_idx);
        if pdpt_entry & PAGE_PRESENT == 0 { return false; }
        writable &= pdpt_entry & PAGE_WRITABLE != 0;
        if pdpt_entry & PAGE_HUGE != 0 { return writable; }
        let pd_entry = *(((pdpt_entry & ADDR_MASK) + PHYS_OFF) as *const u64).add(pd_idx);
        if pd_entry & PAGE_PRESENT == 0 { return false; }
        writable &= pd_entry & PAGE_WRITABLE != 0;
        if pd_entry & PAGE_HUGE != 0 { return writable; }
        let pt_entry = *(((pd_entry & ADDR_MASK) + PHYS_OFF) as *const u64).add(pt_idx);
        if pt_entry & PAGE_PRESENT == 0 { return false; }
        writable & (pt_entry & PAGE_WRITABLE != 0)
    }
}

/// Compute Fletcher-32 (RFC 1146, modulus 65535) over the 4-KiB user page
/// containing `va` under the given `cr3`.  Returns `(phys, crc)` on a present
/// page, or `None` if the page is unmapped.
///
/// Reads through the kernel direct physical map (no SMAP bracket required)
/// so the helper is safe to call from a fault-immune ISR context.  The CRC
/// formula matches the per-256 B `[STACK-CANARY-FINEGRAIN]` chunks and the
/// 8 KiB-window `vfork_canary_snapshot` so the `#GP`-time value is
/// directly comparable with the pre/post snapshot pair without
/// re-implementing the hash.
///
/// Diagnostic-only.  Callers may pass an unaligned `va`; the helper masks
/// to a page boundary internally.
///
/// Refs:
///  - RFC 1146 §1 (Fletcher-32, mod 65535)
///  - Intel SDM Vol. 3A §4.6 (paging, virt→phys translation)
pub fn fletcher32_user_page(cr3: u64, va: u64) -> Option<(u64, u32)> {
    const PHYS_OFF: u64 = 0xFFFF_8000_0000_0000;
    // Diagnostic helper is documented as USER-half only; callers in this
    // module always pass a user VA.  Refuse a kernel-half VA defensively
    // — `virt_to_phys_in` resolves kernel VAs against the same PML4 and
    // would happily return a phys, but the CRC then describes a kernel
    // page rather than a user page, which is meaningless for the
    // SSP-canary diagnostic.  Per `crate::syscall::USER_VA_LIMIT` and
    // System V AMD64 ABI §3.5.7 (process layout).
    debug_assert!(
        va < crate::syscall::USER_VA_LIMIT,
        "fletcher32_user_page called with non-user VA {:#x}", va,
    );
    let page_va = va & !0xFFFu64;
    let phys = crate::mm::vmm::virt_to_phys_in(cr3, page_va)?;
    let mut s1: u32 = 0;
    let mut s2: u32 = 0;
    for i in 0..4096u64 {
        let b = unsafe {
            core::ptr::read_volatile((PHYS_OFF + phys + i) as *const u8)
        };
        s1 = s1.wrapping_add(b as u32) % 65535;
        s2 = s2.wrapping_add(s1) % 65535;
    }
    Some((phys, (s2 << 16) | s1))
}

/// Re-arm a hardware write-only watchpoint (8 bytes) on `fs:0x28`
/// (the master canary slot, `__stack_chk_guard` per System V x86_64
/// psABI §6.4) for the duration of the vfork window.  Any kernel-mode
/// store to that slot fires a `#DB` and emits `[W215/DR-WATCH-FIRE]`
/// naming the writer.
///
/// Uses `arm_phys_slot_watchpoint` which prefers DR1/DR2/DR3 (the
/// pre-insert pool); falls back to DR0 only when all three are busy.
/// This avoids clobbering the W215 cache walker's DR0 in the common
/// case where the walker has already armed (the CRC walker arms DR0
/// during cache::insert hotpaths very early in boot).
///
/// Belt-and-braces channel — the master canary slot should NEVER be
/// written outside `__init_ssp`.  Any fire here is a separate
/// corruption channel worth knowing about, orthogonal to the
/// saved-`[rbp-8]` story.  Tracks the armed slot in
/// `FS28_WATCH_SLOT` so `disarm_master_canary_watch` can release the
/// correct DR.
static FS28_WATCH_SLOT: core::sync::atomic::AtomicI8 =
    core::sync::atomic::AtomicI8::new(-1);

pub fn arm_master_canary_watch() {
    let fs_base = unsafe { crate::hal::rdmsr(0xC000_0100) };
    if fs_base == 0 {
        return;
    }
    let fs28_addr = fs_base.wrapping_add(0x28);
    if !crate::syscall::validate_user_ptr(fs28_addr, 8) {
        return;
    }
    let cr3 = crate::mm::vmm::get_cr3();
    let phys = match crate::mm::vmm::virt_to_phys_in(cr3, fs28_addr) {
        Some(p) => p,
        None => {
            crate::serial_println!(
                "[VFORK-FS28-WATCH] state=fs28_unmapped fs_base={:#x} fs28_addr={:#x}",
                fs_base, fs28_addr,
            );
            return;
        }
    };
    let frame_phys = phys & !0xFFF;
    let off_in_frame = fs28_addr & 0xFFF;
    use crate::arch::x86_64::debug_reg::{arm_phys_slot_watchpoint, ArmPhysResult};
    let result = arm_phys_slot_watchpoint(frame_phys, off_in_frame, 8);
    let (state, slot_val) = match result {
        ArmPhysResult::Armed(s) => ("armed", s as i8),
        ArmPhysResult::PoolExhausted => ("pool_exhausted", -1),
        ArmPhysResult::NotAligned    => ("not_aligned", -1),
        ArmPhysResult::OutOfRange    => ("out_of_range", -1),
    };
    FS28_WATCH_SLOT.store(slot_val, core::sync::atomic::Ordering::Release);
    crate::serial_println!(
        "[VFORK-FS28-WATCH] state={} fs_base={:#x} fs28_addr={:#x} phys={:#x} \
         frame_phys={:#x} off={:#x} slot={}",
        state, fs_base, fs28_addr, phys, frame_phys, off_in_frame, slot_val,
    );
}

/// Disarm the master-canary watch if the vfork window closes without
/// the watch firing.  Idempotent — safe to call when the slot is
/// unowned or when the watch was a one-shot consumed by `#DB`.
pub fn disarm_master_canary_watch() {
    let slot = FS28_WATCH_SLOT.swap(-1, core::sync::atomic::Ordering::AcqRel);
    if slot < 0 {
        return;
    }
    crate::arch::x86_64::debug_reg::release_slot(slot as usize);
}

// ─── Axis-O: #GP-entry stack snapshot + launcher-frame canary identification ─
//
// Tech-lead cross-walk verdict 2026-05-19 (post-PR-#336): the existing 8 KiB
// `[vfork_canary_snapshot]` window starts at the parent's RSP **at vfork
// entry** and runs upward by 8 KiB.  Empirically the launcher frame whose
// SSP canary is failing sits ABOVE that window — the parent unwinds many
// frames between vfork-return and the `__stack_chk_fail` call, so the
// failing `[rbp-8]` slot is in a frame the PRE/POST window does not cover.
//
// This channel takes a SECOND snapshot at `#GP`-entry from user mode, with
// two windows sized to bracket the launcher frame regardless of where it
// landed:
//
//   * `[RSP_at_GP, RSP_at_GP + 4096)` — 4 KiB upward from the current
//     user RSP.  Captures the SSP frame's return-address chain + locals.
//   * `[RBP_at_GP - 4096, RBP_at_GP)` — 4 KiB downward from the current
//     user RBP.  Captures the launcher caller's frame including the
//     `[rbp-8]` canary slot that the failing epilogue re-read.
//
// For each 8-aligned qword in the window we emit the VA, the value at
// `#GP`-time, and (if the slot also lies inside the stored PRE/POST 8 KiB
// snapshot range) the PRE_VAL and POST_VAL captured by
// `store_pre_snapshot` / `store_post_snapshot`.  A post-processor then
// classifies each qword's writer history:
//
//   PRE == POST == GPF  → never written across the timeline (prologue value)
//   PRE != POST == GPF  → written inside the vfork window, stable since wake
//   PRE == POST != GPF  → written AFTER the wake but BEFORE the #GP
//                         (i.e. by the launcher's continued userspace work)
//   PRE != POST != GPF  → written in window AND post-wake (two writers)
//
// The "writer identity" rows (kernel RIP per write) are then provided by
// the DR watchpoint pool: candidate canary slots (any qword that differs
// from PRE within the window) are armed with `arm_phys_slot_watchpoint`
// at POST_WAKE; the existing `[W215/DR-WATCH-FIRE]` line names the
// writer RIP when a hit fires.  This is a strictly additive use of the
// existing DR-fire path — no new exception handler code is needed.
//
// Bucket disambiguation (per tech-lead brief):
//   α — slot only ever written by launcher prologue → TLS-base / arch_prctl
//       audit (launcher's `[rbp-8]` and `fs:0x28` reading different memory)
//   β — slot written by a kernel RIP in a CLONE_VFORK wake / sibling TID
//       mutation path → kernel fix
//   γ — slot written by another user thread (not the launcher) → CLONE_VM
//       shared-AS userspace mutation, possibly TID 4 sibling write
//   δ — slot never explicitly written → master canary `fs:0x28` is what
//       changed; TLS-base swap mid-flight
//
// Refs:
//  - Intel SDM Vol. 3A §6.15 (#GP exception)
//  - System V AMD64 ABI §6.4 (SSP / `__stack_chk_guard` at `fs:0x28`)
//  - System V AMD64 ABI §3.4.1 (frame-pointer chain)
//  - POSIX clone(2) / vfork(2) man pages (CLONE_VM / CLONE_VFORK semantics)

const GPF_WIN_PAGES: usize = 1;
const GPF_WIN_SIZE: usize  = GPF_WIN_PAGES * 4096;
const SNAP_BYTES:    usize = 0x2000; // 8 KiB — matches `vfork_canary_snapshot`.

/// Hard cap on `[GPF-WIN-Q]` dump invocations.  Without this guard, a tight
/// `#GP`-handler-IRET-#GP loop (which can happen if the user mode RIP stays
/// at the faulting instruction across retry) would emit ~1024 lines per
/// iteration and drown the serial log.  Per Intel SDM Vol. 3A §6.15: #GP
/// is a fault, so the saved RIP is the faulting instruction — without a
/// kernel-side fix the trap re-fires on every iret.
const GPF_DUMP_MAX: u64 = 3;
static GPF_DUMP_COUNT: AtomicU64 = AtomicU64::new(0);

/// Stored PRE/POST 8 KiB snapshot for the active vfork parent.  Used by the
/// `#GP`-entry handler to compute per-qword writer history.
struct StashedSnapshot {
    parent_tid: u64,
    parent_pid: u64,
    win_base: u64,
    pre:  Option<alloc::vec::Vec<u8>>,
    post: Option<alloc::vec::Vec<u8>>,
}

/// At-most-one stashed snapshot at a time (vforks are serialised inside a
/// single posix_spawn caller frame).  Replaced on each `store_pre_snapshot`
/// call.  A Mutex<Option<…>> rather than a per-tid map keeps the lookup
/// O(1) and the static footprint bounded.
static STASHED: Mutex<Option<StashedSnapshot>> =
    Mutex::new(None);

/// Snapshot the parent's 8 KiB stack window at vfork pre-block and stash
/// the bytes for the #GP-entry handler to diff against.  Called from
/// `syscall.rs` next to the existing `snapshot_stack_finegrain("pre", ...)`
/// call.  No new userland reads — uses the same `user_slice_snapshot`
/// SMAP-bracketed helper that `vfork_canary_snapshot` uses.
pub fn store_pre_snapshot(parent_pid: u64, parent_tid: u64) {
    let (user_rsp, _user_rbp) = get_parent_user_rsp_rbp(parent_tid);
    if user_rsp == 0 {
        crate::serial_println!(
            "[GPF-STASH-PRE] pid={} tid={} state=no_rsp", parent_pid, parent_tid);
        return;
    }
    if !crate::syscall::validate_user_ptr(user_rsp, SNAP_BYTES) {
        crate::serial_println!(
            "[GPF-STASH-PRE] pid={} tid={} state=win_unmapped base={:#x}",
            parent_pid, parent_tid, user_rsp);
        return;
    }
    let buf = unsafe { crate::syscall::user_slice_snapshot(user_rsp, SNAP_BYTES) };
    let mut guard = STASHED.lock();
    *guard = Some(StashedSnapshot {
        parent_tid,
        parent_pid,
        win_base: user_rsp,
        pre:  buf,
        post: None,
    });
    crate::serial_println!(
        "[GPF-STASH-PRE] pid={} tid={} win_base={:#x} bytes={}",
        parent_pid, parent_tid, user_rsp,
        guard.as_ref().and_then(|s| s.pre.as_ref()).map(|b| b.len()).unwrap_or(0));
}

/// Snapshot the parent's 8 KiB stack window at vfork post-wake.  Called
/// from `syscall.rs` next to the existing `snapshot_stack_finegrain
/// ("post", ...)` call.  Updates the stash in-place; preserves the PRE
/// buffer so the `#GP` handler can three-way diff PRE / POST / GPF.
pub fn store_post_snapshot(parent_pid: u64, parent_tid: u64) {
    let (user_rsp, _user_rbp) = get_parent_user_rsp_rbp(parent_tid);
    if user_rsp == 0 {
        crate::serial_println!(
            "[GPF-STASH-POST] pid={} tid={} state=no_rsp", parent_pid, parent_tid);
        return;
    }
    let buf = if crate::syscall::validate_user_ptr(user_rsp, SNAP_BYTES) {
        unsafe { crate::syscall::user_slice_snapshot(user_rsp, SNAP_BYTES) }
    } else {
        None
    };
    let mut guard = STASHED.lock();
    if let Some(stash) = guard.as_mut() {
        if stash.parent_tid == parent_tid && stash.win_base == user_rsp {
            stash.post = buf;
            crate::serial_println!(
                "[GPF-STASH-POST] pid={} tid={} win_base={:#x} bytes={}",
                parent_pid, parent_tid, user_rsp,
                stash.post.as_ref().map(|b| b.len()).unwrap_or(0));
            return;
        }
    }
    // PRE was never captured or win_base shifted (RSP unwound).  Stash POST
    // alone — the `#GP` handler will still emit GPF values, just without
    // PRE/POST history.
    *guard = Some(StashedSnapshot {
        parent_tid, parent_pid, win_base: user_rsp,
        pre: None, post: buf,
    });
    crate::serial_println!(
        "[GPF-STASH-POST] pid={} tid={} win_base={:#x} state=replaced_pre",
        parent_pid, parent_tid, user_rsp);
}

/// Look up the stashed PRE/POST qword values at VA `addr`, if `addr` lies
/// inside the stashed `[win_base, win_base + SNAP_BYTES)` range.  Returns
/// `(pre_val, post_val)` as `Option<u64>` pairs; either side may be `None`
/// if that snapshot wasn't captured (e.g. fault occurred between PRE and
/// POST sites, or VA is outside the stashed range).
fn stashed_pre_post_at(addr: u64) -> (Option<u64>, Option<u64>) {
    let guard = STASHED.lock();
    let stash = match guard.as_ref() { Some(s) => s, None => return (None, None) };
    if addr < stash.win_base || addr + 8 > stash.win_base + SNAP_BYTES as u64 {
        return (None, None);
    }
    let off = (addr - stash.win_base) as usize;
    let read = |bytes: &alloc::vec::Vec<u8>| -> u64 {
        u64::from_le_bytes([
            bytes[off],     bytes[off + 1], bytes[off + 2], bytes[off + 3],
            bytes[off + 4], bytes[off + 5], bytes[off + 6], bytes[off + 7],
        ])
    };
    let pre  = stash.pre.as_ref().map(read);
    let post = stash.post.as_ref().map(read);
    (pre, post)
}

/// Classify a single qword's writer history into one of the
/// (α/β/γ/δ) buckets per tech-lead brief.  Returns a 4-char tag so the
/// post-processor can grep `bucket=α` (utf-8 `\xCE\xB1`) cheaply; for
/// readability the kernel emits the ASCII-safe codes `prol|inwin|postwk|both|stable|gpf_only|nodata`.
fn classify_qword(pre: Option<u64>, post: Option<u64>, gpf: u64) -> &'static str {
    match (pre, post) {
        (None,     None)             => "nodata",        // No snapshot history.
        (Some(p),  None)     if p == gpf => "stable_pre", // PRE matches GPF; no POST.
        (Some(_p), None)              => "post_unk",      // PRE != GPF, POST missing.
        (None,     Some(q))  if q == gpf => "stable_post",
        (None,     Some(_q))          => "post_gpf_diff", // POST != GPF.
        (Some(p),  Some(q))  => match (p == q, q == gpf, p == gpf) {
            (true,  true,  _)     => "prol",     // PRE==POST==GPF: prologue value, never written.
            (false, true,  _)     => "inwin",    // PRE!=POST==GPF: written in vfork window only.
            (true,  false, _)     => "postwk",   // PRE==POST!=GPF: written post-wake.
            (false, false, false) => "both",     // All three differ.
            (false, false, true)  => "gpf_back", // GPF matches PRE but not POST — write+revert.
        },
    }
}

/// Snapshot two 4 KiB windows at `#GP`-entry from user mode and emit
/// per-qword (VA, value, writer-history) rows.  Called from the user-mode
/// `#GP` arm in `exception_handler` (vec=13, CPL=3).  Fault-immune: all
/// reads go through `read_userland_qword_raw` (kernel direct-map deref of
/// the resolved phys; never faults on a not-present user PTE).
///
/// Also performs **launcher-frame canary identification**: at `#GP`-entry
/// the SSP-instrumented function that called `__stack_chk_fail` has its
/// canary slot at `[rbp_at_GP - 8]` (per System V AMD64 ABI §6.4 SSP).
/// We compare that slot's value with `rax_at_gp` (which holds the master
/// canary `fs:0x28` value at the point of the failing `cmp` per GCC's
/// SSP-epilogue convention — see GCC `-fstack-protector` codegen docs).
/// The mismatch identifies the doomed slot.
///
/// Per tech-lead 2026-05-19 brief.
///
/// # Parameters
/// * `tid`         — current TID (from `current_tid()`, atomic read).
/// * `rip_at_gp`   — faulting RIP (frame.rip).
/// * `rsp_at_gp`   — user RSP at trap (frame.rsp).
/// * `rbp_at_gp`   — user RBP at trap (from saved-RBP in ISR frame).
/// * `rax_at_gp`   — user RAX at trap (from saved-RAX in ISR frame).
///
/// # Refs
///  - Intel SDM Vol. 3A §6.15 (#GP exception, error code semantics)
///  - System V AMD64 ABI §6.4 (TLS Variant II, `__stack_chk_guard`)
///  - System V AMD64 ABI §3.4.1 (frame-pointer chain)
pub fn gpf_entry_snapshot(
    tid: u64,
    rip_at_gp: u64,
    rsp_at_gp: u64,
    rbp_at_gp: u64,
    rax_at_gp: u64,
) {
    // One-shot guard: cap total dump invocations.  An IRET-storm of #GPs
    // would otherwise emit ~1024 lines × N iterations.
    let prev = GPF_DUMP_COUNT.fetch_add(1, Ordering::Relaxed);
    if prev >= GPF_DUMP_MAX {
        if prev == GPF_DUMP_MAX {
            crate::serial_println!(
                "[GPF-WIN] state=cap_reached cap={} (further #GP dumps suppressed)",
                GPF_DUMP_MAX);
        }
        return;
    }
    const USER_ADDR_END: u64 = 0x0000_8000_0000_0000;
    let cr3 = crate::mm::vmm::get_cr3();

    crate::serial_println!(
        "[GPF-CANARY-FRAME] tid={} rip={:#x} rsp_at_gp={:#x} rbp_at_gp={:#x} \
         rax_at_gp={:#x} cr3={:#x}",
        tid, rip_at_gp, rsp_at_gp, rbp_at_gp, rax_at_gp, cr3);

    // ── Launcher-frame canary identification ──────────────────────────────
    //
    // Per System V AMD64 ABI §6.4: SSP-instrumented function prologue does
    // `mov rax, fs:0x28; mov [rbp-8], rax`.  Epilogue does
    // `mov rax, fs:0x28; xor rax, [rbp-8]; jne __stack_chk_fail`.
    // On reaching `__stack_chk_fail`, RAX = `fs:0x28 XOR canary_at_rbp-8`
    // (or, on some codegen variants, RAX = the canary slot value itself —
    // depends on compiler version).  We dump both `[rbp_at_gp - 8]` and
    // current `fs:0x28`, and emit `diff_bits` so the post-processor can
    // decide which variant codegen was used and whether the diff is
    // structural (e.g. single bit flipped, upper 32 bits zeroed).
    if rbp_at_gp != 0 && rbp_at_gp < USER_ADDR_END && rbp_at_gp & 0x7 == 0 {
        let canary_va = rbp_at_gp.wrapping_sub(8);
        let canary = read_userland_qword_raw(canary_va);
        let fs_base = unsafe { crate::hal::rdmsr(0xC000_0100) };
        let fs28_va = fs_base.wrapping_add(0x28);
        let fs28 = read_userland_qword_raw(fs28_va);

        let (canary_str, canary_phys_str) = match canary {
            Some((v, p)) => (alloc::format!("{:#x}", v), alloc::format!("{:#x}", p)),
            None         => (alloc::string::String::from("?"),
                             alloc::string::String::from("?")),
        };
        let (fs28_str, fs28_phys_str) = match fs28 {
            Some((v, p)) => (alloc::format!("{:#x}", v), alloc::format!("{:#x}", p)),
            None         => (alloc::string::String::from("?"),
                             alloc::string::String::from("?")),
        };
        let diff_bits_str = match (canary, fs28) {
            (Some((c, _)), Some((f, _))) => alloc::format!("{:#x}", c ^ f),
            _ => alloc::string::String::from("?"),
        };
        crate::serial_println!(
            "[GPF-CANARY-FRAME] tid={} rip={:#x} canary_va={:#x} \
             canary_val={} canary_phys={} fs28_va={:#x} fs28_val={} \
             fs28_phys={} diff_bits={}",
            tid, rip_at_gp, canary_va, canary_str, canary_phys_str,
            fs28_va, fs28_str, fs28_phys_str, diff_bits_str);
    } else {
        crate::serial_println!(
            "[GPF-CANARY-FRAME] tid={} rip={:#x} state=bad_rbp rbp={:#x}",
            tid, rip_at_gp, rbp_at_gp);
    }

    // ── Window A: [RSP, RSP+4096) ─────────────────────────────────────────
    emit_window("RSP", tid, rip_at_gp, cr3, rsp_at_gp, GPF_WIN_SIZE as u64);

    // ── Window B: [RBP-4096, RBP) ─────────────────────────────────────────
    if rbp_at_gp != 0 && rbp_at_gp >= GPF_WIN_SIZE as u64 && rbp_at_gp < USER_ADDR_END {
        emit_window("RBP", tid, rip_at_gp, cr3,
                    rbp_at_gp - GPF_WIN_SIZE as u64, GPF_WIN_SIZE as u64);
    } else {
        crate::serial_println!(
            "[GPF-WIN] tag=RBP tid={} state=skipped rbp={:#x}", tid, rbp_at_gp);
    }
}

/// Emit a 4 KiB window of (VA, val, history) rows.  Per-qword the helper
/// reads the GPF value via `read_userland_qword_raw` (fault-immune), looks
/// up PRE/POST values from `STASHED`, and classifies each slot's bucket.
///
/// Output volume: 4096 / 8 = 512 lines per window.  At ~80 bytes/line that's
/// ~40 KiB serial per window — large but bounded, fires only at `#GP`-entry
/// (i.e. once per wedge).  Cheap relative to the existing 8 KiB
/// `[STACK-CANARY-FINEGRAIN]` × 32 chunks per snapshot pair (~64 lines × 2).
fn emit_window(tag: &str, tid: u64, rip: u64, cr3: u64, base: u64, len: u64) {
    if !crate::syscall::validate_user_ptr(base, len as usize) {
        crate::serial_println!(
            "[GPF-WIN] tag={} tid={} state=unmapped base={:#x} len={}",
            tag, tid, base, len);
        return;
    }
    crate::serial_println!(
        "[GPF-WIN] tag={} tid={} rip={:#x} base={:#x} len={} cr3={:#x}",
        tag, tid, rip, base, len, cr3);
    let mut off: u64 = 0;
    while off + 8 <= len {
        let va = base + off;
        match crate::mm::vmm::virt_to_phys_in(cr3, va) {
            Some(phys) => {
                let val = unsafe {
                    core::ptr::read_volatile(
                        (0xFFFF_8000_0000_0000u64 + phys) as *const u64)
                };
                let (pre, post) = stashed_pre_post_at(va);
                let bucket = classify_qword(pre, post, val);
                let pre_s  = pre .map(|v| alloc::format!("{:#x}", v))
                    .unwrap_or_else(|| alloc::string::String::from("?"));
                let post_s = post.map(|v| alloc::format!("{:#x}", v))
                    .unwrap_or_else(|| alloc::string::String::from("?"));
                crate::serial_println!(
                    "[GPF-WIN-Q] tag={} tid={} va={:#x} val={:#x} pre={} \
                     post={} bucket={}",
                    tag, tid, va, val, pre_s, post_s, bucket);
            }
            None => {
                crate::serial_println!(
                    "[GPF-WIN-Q] tag={} tid={} va={:#x} state=unmapped", tag, tid, va);
            }
        }
        off += 8;
    }
}

/// Arm hardware write-watchpoints on the candidate canary slots identified
/// at vfork POST_WAKE.  Called from `syscall.rs` immediately after
/// `store_post_snapshot` returns.  Uses up to 3 DR slots (DR0 is held by
/// `arm_master_canary_watch` for `fs:0x28`; remaining DR1/DR2/DR3 are
/// available via the existing `arm_phys_slot_watchpoint` pool).
///
/// **Candidate-slot policy**: scan the 8 KiB stashed PRE/POST snapshots
/// for qwords that changed (PRE != POST) — these are the slots written
/// during the vfork window AND ALSO are the slots most likely to be
/// re-written post-wake (cache-aliased pages, sibling-thread mutation).
/// Cap at 3 candidates (DR slot budget).  If fewer than 3 changed, arm
/// the first non-zero PRE slot below the launcher's expected `[rbp-8]`
/// area as a control.
///
/// When a hit fires, the existing `[W215/DR-WATCH-FIRE]` line in
/// `arch/x86_64/debug_reg.rs::handle_db_exception` names the writer RIP
/// and the CR3, identifying whether the writer is kernel-mode (vfork wake
/// path, sibling syscall) or user-mode (TID 4 worker, or the launcher
/// itself).  No new exception handler code — strict reuse.
///
/// Diagnostic-only, bounded LOC; gated on `vfork-canary-diag`.
pub fn arm_launcher_canary_watches(parent_pid: u64, parent_tid: u64) {
    use crate::arch::x86_64::debug_reg::{arm_phys_slot_watchpoint, ArmPhysResult};
    let guard = STASHED.lock();
    let stash = match guard.as_ref() {
        Some(s) if s.parent_tid == parent_tid => s,
        _ => {
            crate::serial_println!(
                "[GPF-LAUNCHER-WATCH] pid={} tid={} state=no_stash",
                parent_pid, parent_tid);
            return;
        }
    };
    let (pre, post) = match (stash.pre.as_ref(), stash.post.as_ref()) {
        (Some(p), Some(q)) => (p, q),
        _ => {
            crate::serial_println!(
                "[GPF-LAUNCHER-WATCH] pid={} tid={} state=incomplete_stash",
                parent_pid, parent_tid);
            return;
        }
    };
    let cr3 = crate::mm::vmm::get_cr3();
    let mut armed = 0;
    let mut off = 0usize;
    let win_base = stash.win_base;
    while off + 8 <= SNAP_BYTES && armed < 3 {
        let pv = u64::from_le_bytes([
            pre[off],     pre[off + 1], pre[off + 2], pre[off + 3],
            pre[off + 4], pre[off + 5], pre[off + 6], pre[off + 7],
        ]);
        let qv = u64::from_le_bytes([
            post[off],     post[off + 1], post[off + 2], post[off + 3],
            post[off + 4], post[off + 5], post[off + 6], post[off + 7],
        ]);
        if pv != qv {
            let va = win_base + off as u64;
            if let Some(phys) = crate::mm::vmm::virt_to_phys_in(cr3, va) {
                let frame_phys = phys & !0xFFFu64;
                let off_in_frame = va & 0xFFFu64;
                let result = arm_phys_slot_watchpoint(frame_phys, off_in_frame, 8);
                let (state, slot_val) = match result {
                    ArmPhysResult::Armed(s)       => ("armed", s as i32),
                    ArmPhysResult::PoolExhausted  => ("pool_exhausted", -1),
                    ArmPhysResult::NotAligned     => ("not_aligned", -1),
                    ArmPhysResult::OutOfRange     => ("out_of_range", -1),
                };
                crate::serial_println!(
                    "[GPF-LAUNCHER-WATCH] pid={} tid={} candidate_idx={} \
                     va={:#x} pre={:#x} post={:#x} phys={:#x} slot={} state={}",
                    parent_pid, parent_tid, armed, va, pv, qv, phys, slot_val, state);
                if matches!(result, ArmPhysResult::Armed(_)) {
                    armed += 1;
                } else if matches!(result, ArmPhysResult::PoolExhausted) {
                    break;
                }
            }
        }
        off += 8;
    }
    crate::serial_println!(
        "[GPF-LAUNCHER-WATCH] pid={} tid={} armed_total={}", parent_pid, parent_tid, armed);
}
