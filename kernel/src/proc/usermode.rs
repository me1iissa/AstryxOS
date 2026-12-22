//! User-mode (Ring 3) Transition Support
//!
//! Provides primitives for:
//! - Creating user-mode processes from ELF binaries
//! - Transitioning from kernel mode (Ring 0) to user mode (Ring 3)
//! - The kernel-side bootstrap that runs when a user thread is first scheduled
//!
//! # Architecture
//! User-mode entry is via IRETQ (pushes SS, RSP, RFLAGS, CS, RIP and pops them
//! atomically, switching privilege level). Return from user mode is via SYSCALL
//! (handled by syscall_entry) or interrupts (handled via IDT + TSS.rsp[0]).

extern crate alloc;
use crate::arch::x86_64::gdt;
use crate::proc::{self, elf, PROCESS_TABLE, THREAD_TABLE};
use core::arch::asm;

/// Create a user-mode thread in an existing process (for clone(CLONE_THREAD)).
///
/// Allocates a kernel stack, starts the thread at `user_mode_bootstrap`,
/// which will IRETQ to `user_rip` with RSP = `user_rsp` and FS.base = `tls`
/// (if `tls != 0`).
///
/// Returns the new thread's TID on success.
pub fn create_user_thread(
    pid: proc::Pid,
    user_rip: u64,
    user_rsp: u64,
    tls: u64,
    entry_rdx: u64,
    entry_r8: u64,
) -> Option<proc::Tid> {
    // Capture the parent's register snapshot from the syscall entry frame
    // before creating anything, so a missing frame fails the clone cleanly.
    // The child of clone(CLONE_THREAD) must observe the same R9 (and
    // callee-saves) the parent had at the syscall instruction so that musl's
    // `__clone` epilogue can dispatch through R9 to the entry function.  See
    // `crate::syscall::read_fork_user_regs` and the doc on `ForkUserRegs::r9`.
    let parent_regs = crate::syscall::read_fork_user_regs()?;
    #[cfg(feature = "test-mode")]
    proc::exit_test_hook::group_exit_at(proc::exit_test_hook::AT_CLONE_ENTRY);

    // Create the thread as Blocked so the scheduler cannot run it before
    // user_entry_rip / user_entry_rsp / tls_base are set.
    let tid = proc::create_thread_blocked(pid, "clone-child", user_mode_bootstrap as *const () as u64)?;

    // A sibling's group exit marks Dead the threads it finds in THREAD_TABLE.
    // The new one is there now: an exit claimed after this check will find it,
    // one claimed before is seen here and the thread must not start.
    let cr3 = {
        let procs = PROCESS_TABLE.lock();
        procs.iter().find(|p| p.pid == pid && !p.state.is_terminating()).map(|p| p.cr3)
    };
    let Some(cr3) = cr3 else {
        proc::kill_unstarted_thread(tid);
        return None;
    };

    // The creator's floating-point environment (POSIX pthread_create); taken
    // here, in the creator's own system call, where its state is live.
    let fpu = proc::fpu_state_for_child();
    #[cfg(feature = "test-mode")]
    proc::exit_test_hook::group_exit_at(proc::exit_test_hook::AT_CLONE_READY);

    // Populate the run-time fields and mark the thread Ready in one lock region.
    {
        let mut threads = THREAD_TABLE.lock();
        if let Some(t) = threads.iter_mut().find(|t| t.tid == tid) {
            proc::attach_fpu_state(t, fpu);
            // Route the first dispatch through the scheduler's first-run FPU
            // load, so the copied state is live from the thread's first
            // instruction (see `sched::schedule`).
            t.first_run      = true;
            t.user_entry_rip = user_rip;
            t.user_entry_rsp = user_rsp;
            t.user_entry_rdx = entry_rdx;
            t.user_entry_r8  = entry_r8;
            t.tls_base       = tls;
            t.context.cr3    = cr3;
            t.fork_user_regs = parent_regs;
            // Safe to schedule now, unless a group exit has marked it Dead.
            if t.state == proc::ThreadState::Blocked {
                t.state = proc::ThreadState::Ready;
            }
        }
    }

    #[cfg(feature = "test-mode")]
    proc::exit_test_hook::after_clone(pid, tid);

    // Per-thread clone-create trace: fires once per pthread_create, so it
    // spikes during Firefox thread-churn phases.  Diagnostic only — gate it
    // behind the full-trace profile so the lean `firefox-test-core` perf/CI
    // boot stays quiet.  `[USER] Bootstrap` (per thread first-schedule) is
    // deliberately kept on the lean profile as the harness CR3 fallback.
    #[cfg(feature = "firefox-test-trace")]
    crate::serial_println!(
        "[USER] Created clone thread TID {} in PID {}: RIP={:#x} RSP={:#x} TLS={:#x} RDX={:#x} R8={:#x} R9={:#x}",
        tid, pid, user_rip, user_rsp, tls, entry_rdx, entry_r8, parent_regs.r9
    );
    Some(tid)
}

/// Create a user-mode process from an ELF binary.
///
/// This parses the ELF, creates a per-process page table via VmSpace::new_user(),
/// maps PT_LOAD segments with PAGE_USER into the new address space, allocates a
/// user stack, and creates a kernel thread whose entry is `user_mode_bootstrap`.
/// When scheduled, the thread transitions to Ring 3 via IRETQ.
///
/// Returns the PID on success.
pub fn create_user_process(name: &str, elf_data: &[u8]) -> Result<proc::Pid, elf::ElfError> {
    create_user_process_with_args(name, elf_data, &[name], &["HOME=/", "PATH=/bin:/disk/bin"])
}

/// Like `create_user_process` but passes explicit `argv` and `envp` to the
/// new process's initial stack (System V AMD64 ABI layout).
///
/// The thread is immediately marked Ready so the scheduler can run it.
pub fn create_user_process_with_args(
    name: &str,
    elf_data: &[u8],
    argv: &[&str],
    envp: &[&str],
) -> Result<proc::Pid, elf::ElfError> {
    create_user_process_impl(name, elf_data, argv, envp, true, true)
}

/// Like `create_user_process_with_args` but leaves the initial thread
/// in `Blocked` state so the caller can perform setup (e.g. attaching pipe
/// fds) before the process can be scheduled.
///
/// Call `proc::unblock_process(pid)` when ready to allow scheduling.
pub fn create_user_process_with_args_blocked(
    name: &str,
    elf_data: &[u8],
    argv: &[&str],
    envp: &[&str],
) -> Result<proc::Pid, elf::ElfError> {
    create_user_process_impl(name, elf_data, argv, envp, false, true)
}

/// Create a native AstryxOS (Aether) user-mode process from an ELF binary.
///
/// Unlike `create_user_process`, the resulting process has `linux_abi = false`
/// and `SubsystemType::Aether`, so its syscalls dispatch through
/// `subsys/aether/syscall.rs` and use the small AstryxOS numbering scheme
/// (`SYS_EXIT=0`, `SYS_WRITE=1`, ...).  Use this for binaries built against
/// `userspace/libsys/` — e.g. the QGA daemon (Phase QGA-2).
///
/// The thread is immediately marked Ready so the scheduler can run it.
pub fn create_aether_process(
    name: &str,
    elf_data: &[u8],
) -> Result<proc::Pid, elf::ElfError> {
    create_user_process_impl(
        name,
        elf_data,
        &[name],
        &["HOME=/", "PATH=/bin:/disk/bin"],
        true,   // start_ready
        false,  // linux_abi = false → Aether dispatch
    )
}

fn create_user_process_impl(
    name: &str,
    elf_data: &[u8],
    argv: &[&str],
    envp: &[&str],
    start_ready: bool,
    linux_abi: bool,
) -> Result<proc::Pid, elf::ElfError> {
    crate::serial_println!("[USER] Loading ELF binary '{}' ({} bytes)", name, elf_data.len());

    // Create a fresh user address space with its own PML4.
    let mut vm_space = crate::mm::vma::VmSpace::new_user()
        .ok_or(elf::ElfError::OutOfMemory)?;


    // Load ELF into the new page table with the provided argv/envp.
    let result = elf::load_elf_with_args(elf_data, vm_space.cr3, argv, envp)?;

    crate::serial_println!(
        "[USER] ELF loaded: entry={:#x}, stack={:#x}, range={:#x}-{:#x}, {} pages, {} VMAs",
        result.entry_point, result.user_stack_ptr,
        result.load_base, result.load_end,
        result.allocated_pages.len(), result.vmas.len()
    );

    // Insert VMAs into the VmSpace.
    vm_space.insert_loader_vmas(result.vmas);

    let user_cr3 = vm_space.cr3;
    let entry_rip = result.entry_point;
    let entry_rsp = result.user_stack_ptr;

    // Map the signal-return trampoline into the new address space.
    crate::signal::map_trampoline(user_cr3);

    // Create the process with its thread initially Blocked so no AP can
    // schedule it before we patch in the correct RIP/RSP/CR3.
    let pid = proc::create_kernel_process_suspended(name, user_mode_bootstrap as *const () as u64);

    // Patch the process with our per-process page table and exe path.
    // Set linux_abi / subsystem HERE (before the thread is marked Ready) to
    // eliminate the race where the AP schedules the thread before the
    // caller can set it.  Aether-native callers (e.g. the QGA daemon)
    // pass linux_abi=false so syscalls dispatch through
    // `subsys/aether/syscall.rs` with the small AstryxOS numbering.
    {
        let mut procs = PROCESS_TABLE.lock();
        if let Some(p) = procs.iter_mut().find(|p| p.pid == pid) {
            p.cr3 = user_cr3;
            p.vm_space = Some(vm_space);
            p.exe_path = Some(alloc::string::String::from(name));
            p.linux_abi = linux_abi;
            p.subsystem = if linux_abi {
                crate::win32::SubsystemType::Linux
            } else {
                crate::win32::SubsystemType::Aether
            };
            // Store auxv/envp for /proc/self/auxv and /proc/self/environ.
            p.auxv = result.auxv.clone();
            p.envp = envp.iter().map(|s| alloc::string::String::from(*s)).collect();
            // Initialize signal state for Linux user processes.
            // Without this, rt_sigaction returns -1 and signal handlers
            // (SIGSEGV, SIGBUS, etc.) are never installed — processes get
            // killed on first NULL deref instead of invoking their handler.
            if p.signal_state.is_none() {
                p.signal_state = Some(crate::signal::SignalState::new());
            }
        }
    }

    // A new program image starts with the initial FPU state (System V AMD64
    // psABI §3.4.1), never with whatever another thread left in the registers.
    let fpu = alloc::boxed::Box::new(proc::FpuState::initial());

    // Patch the thread's user-mode entry info and CR3.
    // Mark Ready only if start_ready — callers that need post-spawn setup
    // (e.g. pipe attachment) pass false and call unblock_process() later.
    {
        let mut threads = THREAD_TABLE.lock();
        if let Some(t) = threads.iter_mut().find(|t| t.pid == pid) {
            proc::attach_fpu_state(t, fpu);
            t.user_entry_rip = entry_rip;
            t.user_entry_rsp = entry_rsp;
            t.context.cr3 = user_cr3;
            // Set initial FS.base from PT_TLS (0 = no TLS segment).
            if result.tls_base != 0 {
                t.tls_base = result.tls_base;
            }
            // Mark first_run so schedule() withholds the CR3 switch until
            // user_mode_bootstrap() explicitly switches to the user CR3.
            // Without this, schedule() switches CR3 before switch_context,
            // but the new kernel stack may not be mapped in the user PML4.
            t.first_run = true;
            if start_ready {
                t.state = proc::ThreadState::Ready;
            }
            // else: remains Blocked — caller owns the Ready transition
        }
    }

    crate::serial_println!(
        "[USER] Process '{}' PID {} {} (cr3={:#x}, {} physical pages)",
        name, pid,
        if start_ready { "ready for Ring 3" } else { "suspended (blocked)" },
        user_cr3, result.allocated_pages.len()
    );

    // K2b F3 foreign-frame writer trap arm — gated on `f3-watch` and on a
    // path-substring match against `"firefox-bin"`.  This is the
    // kernel-spawned launch path (case-A in `crate::syscall::sys_exec`'s
    // taxonomy); the user-mode `execve(2)` replace path (cases B/C) has
    // its own equivalent arm in `sys_exec` post-`switch_cr3`.  Arming at
    // process-create time runs strictly before any Ring 3 instruction in
    // the new image, so the first `[W215/DR-WATCH-FIRE] kind_tag=1 …`
    // captures the libxul prologue's canary store.
    //
    // Note: at this site the *current* CR3 is still the caller's
    // (BSP/init thread's), not `user_cr3` — that switch only happens when
    // the new thread first runs in `user_mode_bootstrap`.  The DR arm is
    // a linear-address watch (not address-space-scoped), and the per-CPU
    // lazy-gen sync propagates the new DR{slot}/DR7 to every CPU within
    // one timer tick — so by the time the new thread's CR3 is loaded on
    // any CPU, the watchpoint is live.  See `arch/x86_64/debug_reg.rs`
    // module docs and Intel SDM Vol. 3B §17.2.4.
    #[cfg(feature = "f3-watch")]
    crate::subsys::linux::f3_watch::arm_after_execve(
        name, user_cr3, entry_rip, entry_rsp,
    );

    // D16 SSP-canary PHYS_OFF channel arm at process-create time.
    // Mirrors the F3 hook above — the eager phys-anchored DR catches
    // the libxul/musl SSP prologue store on the deterministic backing
    // frame `0x127114c0` without depending on the user stack page
    // being mapped yet.  See `subsys/linux/d16_canary_watch.rs` and
    // Intel SDM Vol. 3B §17.2.4 for the DR-arm contract.
    #[cfg(feature = "d16-canary-watch")]
    crate::subsys::linux::d16_canary_watch::arm_after_execve(
        name, user_cr3, entry_rip, entry_rsp,
    );

    Ok(pid)
}

/// Bootstrap function for user-mode threads.
///
/// This runs in Ring 0 on the thread's kernel stack when the thread is
/// first scheduled. It:
/// 1. Reads the user-mode entry point and stack pointer from the thread struct.
/// 2. Switches to the per-process page table (CR3).
/// 3. Configures TSS.rsp[0] and SYSCALL_KERNEL_RSP for Ring 3 → Ring 0 transitions.
/// 4. Performs IRETQ to enter Ring 3.
pub fn user_mode_bootstrap() {
    // A first-run thread reaches here via `switch_context_asm`'s `ret`, so
    // this CPU has just completed a context switch onto this (the new)
    // thread's kernel stack.  Bump the per-CPU switch generation — the
    // resumed-kernel path bumps at the post-`switch_context` resume point in
    // `schedule()`, but first-run threads never return there, so without
    // this a CPU that only ever launches first-run threads would never
    // advance its generation and the dead-stack quiescence gate's gen
    // condition could stall.  See `sched::CPU_SWITCH_GEN`.
    crate::sched::note_switch_completed();

    crate::serial_println!("[BOOT] tid={} entering bootstrap", crate::proc::current_tid());

    // Clear first_run immediately so that if this thread is ever re-scheduled
    // (after returning from user mode via a future syscall exit path), schedule()
    // will correctly switch CR3 for it. This also pairs with the first_run guard
    // in schedule() that skipped the premature CR3 switch on our first dispatch.
    {
        let tid = proc::current_tid();
        let mut threads = THREAD_TABLE.lock();
        if let Some(t) = threads.iter_mut().find(|t| t.tid == tid) {
            t.first_run = false;
        }
    }

    let (entry_rip, entry_rsp, entry_rdx, entry_r8, kernel_stack_top, mut user_cr3, tls_base, gs_base, pid, fork_regs) = {
        let tid = proc::current_tid();
        let threads = THREAD_TABLE.lock();
        let thread = match threads.iter().find(|t| t.tid == tid) {
            Some(t) => t,
            None => {
                crate::serial_println!("[BOOT] FATAL: tid={} not found in THREAD_TABLE!", tid);
                drop(threads);
                proc::exit_thread(-1);
            }
        };
        (
            thread.user_entry_rip,
            thread.user_entry_rsp,
            thread.user_entry_rdx,
            thread.user_entry_r8,
            thread.kernel_stack_base + thread.kernel_stack_size,
            thread.context.cr3,
            thread.tls_base,
            thread.gs_base,
            thread.pid,
            // Snapshot fork_user_regs by value while the lock is held; we
            // pass it by pointer below, but copying onto our own stack means
            // the pointer remains valid after the THREAD_TABLE lock drops
            // even if the Vec reallocates.
            thread.fork_user_regs,
        )
    };

    // Defensive: if the thread's context.cr3 was never propagated by the
    // creator (e.g. a future code path creates the thread before the
    // owning process's cr3 is known, or a fork/clone helper forgets to
    // copy it), fall back to the owning process's cr3.  Without this
    // recovery user_mode_bootstrap would IRETQ with stale-or-zero CR3
    // and #PF immediately on the first user instruction.  Persist the
    // value back to the thread so any subsequent re-entry into bootstrap
    // (or schedule()'s CR3 switch) sees a consistent non-zero cr3.
    if user_cr3 == 0 {
        let p_cr3 = {
            let procs = PROCESS_TABLE.lock();
            procs.iter().find(|p| p.pid == pid).map(|p| p.cr3).unwrap_or(0)
        };
        if p_cr3 != 0 {
            crate::serial_println!(
                "[BOOT] tid={} pid={}: context.cr3 was 0, propagating from process cr3={:#x}",
                proc::current_tid(), pid, p_cr3
            );
            user_cr3 = p_cr3;
            let tid = proc::current_tid();
            let mut threads = THREAD_TABLE.lock();
            if let Some(t) = threads.iter_mut().find(|t| t.tid == tid) {
                t.context.cr3 = p_cr3;
            }
        }
    }

    crate::serial_println!(
        "[USER] Bootstrap tid={}: Ring 3 at RIP={:#x} RSP={:#x} CR3={:#x} RDX={:#x} R8={:#x}",
        proc::current_tid(), entry_rip, entry_rsp, user_cr3, entry_rdx, entry_r8
    );

    // Switch to the per-process page table.
    let current_cr3 = crate::mm::vmm::get_cr3();
    if user_cr3 != 0 && user_cr3 != current_cr3 {
        // Bracket the CR3 write with active-CPU mask updates so the
        // TLB shootdown protocol can target this CPU correctly.
        // Order: set NEW bit → write CR3 → clear OLD bit.  This avoids
        // the "neither bit set" window in which a concurrent shootdown
        // for the new CR3 could miss this CPU.  See mm/tlb.rs.
        crate::mm::tlb::note_cr3_load(user_cr3);
        unsafe { crate::mm::vmm::switch_cr3(user_cr3); }
        crate::mm::tlb::note_cr3_unload(current_cr3);
    }

    // Set kernel stack for Ring 3 → Ring 0 transitions.
    unsafe {
        gdt::update_tss_rsp0(kernel_stack_top);
        crate::syscall::set_kernel_rsp(kernel_stack_top);
    }

    // Set per-thread TLS (FS.base).  Write unconditionally — even when tls_base
    // is 0 — so that a vfork/CLONE_VM child (which has tls_base=0) explicitly
    // zeros FS.base on the CPU.  If we skip the WRMSR when tls_base==0 the CPU
    // retains the parent thread's FS.base value; the child's stack-guard epilogue
    // then reads a valid-looking (parent's) canary from %fs:0x28, corrupting the
    // comparison and raising #GP in __stack_chk_fail.
    unsafe { proc::write_fs_base(tls_base); }

    // Set GS.base to TEB address for Win32 threads.
    if gs_base != 0 {
        unsafe { proc::write_gs_base(gs_base); }
    }

    // Load this thread's FPU/SSE/AVX state for its first Ring-3 instruction.
    //
    // Creation attached one (`FpuState::initial()` for a new program image,
    // the creator's copy for fork/vfork/clone) and the scheduler loaded it
    // before dispatching us; this is the backstop for any Ring-3 entry path
    // that did not attach one, so no thread ever reaches Ring 3 with another
    // thread's registers.  Interrupts stay off from here to IRETQ (which sets
    // IF from the frame): a preemption between "attach the area" and "load
    // it" would otherwise save foreign register contents into the new area.
    // Every image is checked where it is attached (`proc::attach_fpu_state`)
    // and again by the scheduler before its first restore; the initial image
    // attached here is well-formed by construction.
    crate::hal::disable_interrupts();
    {
        let tid = proc::current_tid();
        let mut threads = THREAD_TABLE.lock();
        if let Some(t) = threads.iter_mut().find(|t| t.tid == tid) {
            if t.fpu_state.is_none() {
                proc::attach_fpu_state(t, alloc::boxed::Box::new(proc::FpuState::initial()));
            }
            let fpu = t.fpu_state.as_ref().unwrap();
            unsafe { crate::arch::x86_64::fpu_restore(fpu.data.as_ptr()); }
        } else {
            unsafe { crate::arch::x86_64::fpu_load_init(); }
        }
    }

    // Jump to user mode via IRETQ. This never returns.
    //
    // `fork_regs` is `ForkUserRegs::default()` (all zeros) for every code path
    // except fork/vfork/clone3 children — in those cases it holds the parent's
    // callee-saved register snapshot (RBP/RBX/R12-R15) captured in the syscall
    // entry frame.  Propagating them is required by POSIX clone(2): the child
    // sees the same register state the parent had at the clone() callsite, so
    // glibc's `_Fork` epilogue (which reads `-0x18(%rbp)` for its stack canary)
    // does not fault on a NULL base pointer.
    //
    // Pass a pointer to the on-stack snapshot rather than the values directly
    // — `jump_to_user_mode` is a 4-arg naked function and we already use all
    // four argument registers (RDI/RSI/RDX/RCX) for RIP/RSP/RDX_val/R8_val.
    crate::serial_println!(
        "[BOOT] jump_to_user_mode: rip={:#x} rsp={:#x} rdx={:#x} r8={:#x} fork_regs=[rbp={:#x} rbx={:#x} r12={:#x}]",
        entry_rip, entry_rsp, entry_rdx, entry_r8,
        fork_regs.rbp, fork_regs.rbx, fork_regs.r12);
    unsafe { jump_to_user_mode(entry_rip, entry_rsp, entry_rdx, entry_r8, &fork_regs as *const _); }
}

/// Transition to user mode (Ring 3) via IRETQ.
///
/// Pushes an interrupt return frame onto the current stack and executes
/// IRETQ to atomically switch to Ring 3 with the given RIP, RSP, RDX, and R8.
///
/// `fork_regs` carries the parent's callee-saved register snapshot for fork /
/// vfork / clone3 children.  For brand-new processes / threads (initial exec,
/// `create_user_thread`), the caller passes a pointer to an all-zero
/// `ForkUserRegs` so the child enters userspace with cleared callee-saves —
/// preserving the original kernel-data-leak protection.
///
/// # Arguments
/// RDI = entry_rip, RSI = entry_rsp, RDX = entry_rdx, RCX = entry_r8,
/// R8 (incoming, SysV arg 5) = pointer to ForkUserRegs
///
/// # Safety
/// - `entry_rip` must point to valid, executable, Ring 3-accessible code.
/// - `entry_rsp` must point to a valid, Ring 3-accessible stack.
/// - `entry_rdx` / `entry_r8`: thread function and argument for glibc clone3 children
///   (glibc 2.34+ passes `func` in RDX and `arg` in R8 through the clone3 syscall;
///   set both to 0 for initial processes and clone2-style threads).
/// - `fork_regs` must be a valid pointer to a `ForkUserRegs` (`#[repr(C)]`,
///   6 × u64 in order rbp/rbx/r12/r13/r14/r15) that lives at least until iretq.
/// - This function never returns.
#[unsafe(naked)]
pub unsafe extern "C" fn jump_to_user_mode(
    _entry_rip: u64,
    _entry_rsp: u64,
    _entry_rdx: u64,
    _entry_r8: u64,
    _fork_regs: *const crate::proc::ForkUserRegs,
) -> ! {
    core::arch::naked_asm!(
        // Args (System V AMD64 ABI):
        //   rdi = rip, rsi = rsp, rdx = rdx_val, rcx = r8_val, r8 = fork_regs ptr
        //
        // Strategy:
        //   1. Build IRETQ frame from rdi/rsi (caller-saved by ABI, free to clobber).
        //   2. Move r8_val into r8 — but r8 currently holds fork_regs.  Use r9 as
        //      a scratch first: stash fork_regs in r9 (also caller-saved), then
        //      mov r8 = rcx (r8_val), then load callee-saves from [r9 + offsets].
        //   3. After loading all callee-saves and arg-pass regs, xor the caller-
        //      saved scratch regs (rax/rcx/rdi/rsi/r9/r10/r11) and iretq.
        //
        // ForkUserRegs layout (#[repr(C)] — see proc/mod.rs):
        //   +0  = rbp, +8  = rbx, +16 = r12, +24 = r13, +32 = r14, +40 = r15
        //   +48 = r9 (parent's R9 at syscall site — musl __clone func pointer)
        //
        // Build IRETQ frame.
        "push 0x1B",        // SS = USER_DATA_SELECTOR
        "push rsi",         // RSP = user stack pointer (arg2)
        "push 0x202",       // RFLAGS (IF set)
        "push 0x23",        // CS = USER_CODE_SELECTOR
        "push rdi",         // RIP = entry point (arg1)
        // Stash fork_regs pointer in r9 before clobbering r8.
        "mov r9, r8",
        // r8 = entry_r8 value (from arg4 / rcx).
        "mov r8, rcx",
        // Load callee-saved registers from the ForkUserRegs struct pointed to by r9.
        // For fresh processes the caller passes an all-zero struct, so this is a
        // no-op (and the protection of zeroing kernel data is preserved).
        "mov rbp, [r9 + 0]",     // ForkUserRegs.rbp
        "mov rbx, [r9 + 8]",     // ForkUserRegs.rbx
        "mov r12, [r9 + 16]",    // ForkUserRegs.r12
        "mov r13, [r9 + 24]",    // ForkUserRegs.r13
        "mov r14, [r9 + 32]",    // ForkUserRegs.r14
        "mov r15, [r9 + 40]",    // ForkUserRegs.r15
        // R9 must be loaded LAST because it is also our pointer to ForkUserRegs.
        // For brand-new processes the saved value is zero, preserving the old
        // info-leak protection.  For clone(CLONE_THREAD) children this carries
        // the parent's R9 = musl `__clone` entry-function pointer.
        // See ForkUserRegs::r9 doc comment.
        "mov r9, [r9 + 48]",     // ForkUserRegs.r9
        // Zero the remaining caller-saved regs that might still hold kernel data.
        // RDX, R8, and R9 already hold the values the child expects to see.
        "xor eax, eax",
        "xor esi, esi",
        "xor edi, edi",
        "xor ecx, ecx",
        "xor r10d, r10d",
        "xor r11d, r11d",
        "iretq",
    );
}

/// Create a Win32 user-mode process from a PE32+ binary.
///
/// Allocates a fresh user address space, maps a per-process NT syscall
/// trampoline page at `NT_STUB_PAGE_VA`, builds a minimal TEB at
/// `0x7FFE_F000`, loads the PE image, and starts the initial thread.
///
/// Returns the PID on success.
pub fn create_win32_process(name: &str, pe_data: &[u8]) -> Result<proc::Pid, crate::proc::pe::PeError> {
    crate::serial_println!("[WIN32] Loading PE binary '{}' ({} bytes)", name, pe_data.len());

    // ── 1. Create a fresh user address space ─────────────────────────────────
    let mut vm_space = crate::mm::vma::VmSpace::new_user()
        .ok_or(crate::proc::pe::PeError::MappingFailed)?;
    let user_cr3 = vm_space.cr3;

    // ── 2. Allocate and map the NT stub trampoline page ───────────────────────
    let tramp_phys = crate::mm::pmm::alloc_page()
        .ok_or(crate::proc::pe::PeError::MappingFailed)?;
    // Physical addresses must be accessed via the higher-half PHYS_OFF mapping —
    // the identity map (PML4[0]) may have been modified by earlier user processes.
    const PHYS_OFF: u64 = 0xFFFF_8000_0000_0000;
    unsafe { core::ptr::write_bytes((PHYS_OFF + tramp_phys) as *mut u8, 0, crate::mm::pmm::PAGE_SIZE); }

    // Write MOV RAX / INT 0x2E / RET stubs for every NT_STUB_TABLE entry.
    unsafe { crate::nt::build_stub_trampoline_page((PHYS_OFF + tramp_phys) as *mut u8); }

    // Map trampoline page at NT_STUB_PAGE_VA as user-readable+executable.
    if !crate::mm::vmm::map_page_in(
        user_cr3,
        crate::nt::NT_STUB_PAGE_VA,
        tramp_phys,
        crate::mm::vmm::PAGE_PRESENT | crate::mm::vmm::PAGE_USER,
        // PAGE_NO_EXECUTE intentionally omitted — trampoline must be executable
    ) {
        return Err(crate::proc::pe::PeError::MappingFailed);
    }

    // Register trampoline VMA.
    let _ = vm_space.insert_vma(crate::mm::vma::VmArea {
        base:    crate::nt::NT_STUB_PAGE_VA,
        length:  crate::mm::pmm::PAGE_SIZE as u64,
        prot:    crate::mm::vma::PROT_READ | crate::mm::vma::PROT_EXEC,
        flags:   crate::mm::vma::MAP_PRIVATE | crate::mm::vma::MAP_ANONYMOUS,
        backing: crate::mm::vma::VmBacking::Anonymous,
        name:    "[nt-trampoline]",
    });

    // ── 3a. Map KUSER_SHARED_DATA at the canonical user VA 0x7FFE_0000 ───────
    // The kernel owns one statically-allocated 4 KiB page (see
    // `crate::nt::kuser_shared`) that backs `KUSER_SHARED_DATA` for every
    // Win32 process.  Map it read-only/NX into the new address space at
    // the documented canonical VA so user-mode reads of time, version,
    // and processor-feature fields work without an INT 0x2E round trip.
    //
    // Reference: `_KUSER_SHARED_DATA at 7ffe0000` — WinDbg `!kuser`
    // extension (<https://learn.microsoft.com/windows-hardware/drivers/debuggercmds/-kuser>).
    let kuser_phys = crate::nt::kuser_shared::physical_address();
    if !crate::mm::vmm::map_page_in(
        user_cr3,
        crate::nt::kuser_shared::KUSER_SHARED_DATA_VA,
        kuser_phys,
        // PAGE_PRESENT | PAGE_USER (read-only, NX) — user-mode must not
        // be able to forge fields the kernel reads back.  No WRITE bit.
        crate::mm::vmm::PAGE_PRESENT | crate::mm::vmm::PAGE_USER | crate::mm::vmm::PAGE_NO_EXECUTE,
    ) {
        return Err(crate::proc::pe::PeError::MappingFailed);
    }
    // Disjoint-refcount contract (see `ipc::sysv_shm` for the reference
    // definition of this pattern): `kuser_phys` is ONE global, kernel-BSS-
    // resident physical frame shared read-only by every Win32 process, never
    // `page_ref_inc`'d anywhere, and never individually freed — it lives for
    // the life of the kernel. Tagging it `VmBacking::Device` (rather than
    // `Anonymous`) makes `proc::free_process_memory` / `free_vm_space` skip
    // it in their per-VMA teardown walk, exactly as they already do for
    // SysV SHM segments, instead of calling `refcount::page_ref_dec` on a
    // frame whose count was never bumped. Before this fix the VMA was
    // `Anonymous`, so exit's normal teardown walk did NOT skip it: it called
    // `page_ref_dec(kuser_phys)`, which found the count already at 0 and (per
    // its own documented underflow-refusal contract) returned 0 — the exact
    // signal the walk treats as "safe to free" — so `pmm::free_page` ran on
    // a frame inside the running kernel's own image. `pmm::free_page` has no
    // guard against freeing a kernel-static frame (`is_kernel_static_phys` is
    // only consulted by the page-cache insert path), so the very first Win32
    // process to exit returned this frame to the general allocator while
    // every other Win32 process still mapped it read-only and the kernel's
    // own periodic time-refresh writer kept writing into it via its separate,
    // always-live kernel-mode mapping — corrupting whatever the frame was
    // reallocated to, indefinitely. See `KUSER_SHARED_DATA` (ntddk.h):
    // <https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-kuser_shared_data>.
    let _ = vm_space.insert_vma(crate::mm::vma::VmArea {
        base:    crate::nt::kuser_shared::KUSER_SHARED_DATA_VA,
        length:  crate::mm::pmm::PAGE_SIZE as u64,
        prot:    crate::mm::vma::PROT_READ,
        flags:   crate::mm::vma::MAP_PRIVATE | crate::mm::vma::MAP_ANONYMOUS,
        backing: crate::mm::vma::VmBacking::Device { phys_base: kuser_phys },
        name:    "[kuser-shared]",
    });

    // ── 3b. Allocate a minimal TEB at 0x7FFE_F000 ─────────────────────────────
    const TEB_VA: u64 = 0x7FFE_F000;
    let teb_phys = crate::mm::pmm::alloc_page()
        .ok_or(crate::proc::pe::PeError::MappingFailed)?;
    unsafe { core::ptr::write_bytes((PHYS_OFF + teb_phys) as *mut u8, 0, crate::mm::pmm::PAGE_SIZE); }
    unsafe {
        let teb = (PHYS_OFF + teb_phys) as *mut u64;
        core::ptr::write_unaligned(teb.add(0),  0xFFFF_FFFF_FFFF_FFFFu64); // ExceptionList
        core::ptr::write_unaligned(teb.add(6),  TEB_VA);                   // NT_TIB.Self (+0x30)
        // ClientId.UniqueProcess at +0x68 = index 13
        core::ptr::write_unaligned(teb.add(13), crate::proc::current_pid() as u64);
    }
    if !crate::mm::vmm::map_page_in(
        user_cr3, TEB_VA, teb_phys,
        crate::mm::vmm::PAGE_PRESENT | crate::mm::vmm::PAGE_USER | crate::mm::vmm::PAGE_WRITABLE | crate::mm::vmm::PAGE_NO_EXECUTE,
    ) {
        return Err(crate::proc::pe::PeError::MappingFailed);
    }
    let _ = vm_space.insert_vma(crate::mm::vma::VmArea {
        base:    TEB_VA,
        length:  crate::mm::pmm::PAGE_SIZE as u64,
        prot:    crate::mm::vma::PROT_READ | crate::mm::vma::PROT_WRITE,
        flags:   crate::mm::vma::MAP_PRIVATE | crate::mm::vma::MAP_ANONYMOUS,
        backing: crate::mm::vma::VmBacking::Anonymous,
        name:    "[teb]",
    });
    // ── 4. Load the PE image into the new address space ───────────────────────
    // No CR3 switch needed: load_pe writes all data via PHYS_OFF, same as ELF loader.
    let result = crate::proc::pe::load_pe(pe_data, user_cr3, crate::nt::NT_STUB_PAGE_VA);
    let pe = result?;

    crate::serial_println!(
        "[WIN32] PE loaded: entry={:#x}, stack={:#x}, image_base={:#x}",
        pe.entry_point, pe.stack_top, pe.load_base
    );

    // ── 5. Map signal trampoline (needed for POSIX signals even in Win32) ─────
    crate::signal::map_trampoline(user_cr3);

    // ── 6. Create process ─────────────────────────────────────────────────────
    let pid = proc::create_kernel_process_suspended(name, user_mode_bootstrap as *const () as u64);

    {
        let mut procs = PROCESS_TABLE.lock();
        if let Some(p) = procs.iter_mut().find(|p| p.pid == pid) {
            p.cr3      = user_cr3;
            p.vm_space = Some(vm_space);
            p.exe_path = Some(alloc::string::String::from(name));
            p.linux_abi = false; // Win32 process
            p.subsystem = crate::win32::SubsystemType::Win32;
        }
    }

    {
        let mut threads = THREAD_TABLE.lock();
        if let Some(t) = threads.iter_mut().find(|t| t.pid == pid) {
            t.user_entry_rip = pe.entry_point;
            t.user_entry_rsp = pe.stack_top;
            t.context.cr3    = user_cr3;
            t.gs_base        = TEB_VA; // Win32 convention: GS.base = TEB
            t.first_run      = true;
            t.state          = proc::ThreadState::Ready;
        }
    }

    crate::serial_println!("[WIN32] Process '{}' PID {} ready (cr3={:#x})", name, pid, user_cr3);
    Ok(pid)
}
