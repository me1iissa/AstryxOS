//! Interrupt Descriptor Table (IDT) for x86_64.
//!
//! Handles CPU exceptions and hardware interrupts.
//! Supports IST (Interrupt Stack Table) for critical exceptions.

extern crate alloc;

use alloc::sync::Arc;
use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};
use spin::Once;

/// Global page fault counter for heartbeat diagnostics.
static PAGE_FAULT_TOTAL: AtomicU64 = AtomicU64::new(0);
pub fn page_fault_count() -> u64 { PAGE_FAULT_TOTAL.load(Ordering::Relaxed) }

/// W215 H3a diagnostic: number of times a writable PTE install aliased a
/// physical frame that is simultaneously held as a *different* key in the page
/// cache.  A non-zero value means some caller is installing a PAGE_WRITABLE PTE
/// whose backing frame the cache knows under a different (mount,inode,offset)
/// tuple — i.e., a MAP_SHARED+PROT_WRITE mapping of a cache-resident file page,
/// where the installer's intent differs from the cache's recorded key.
///
/// Only armed in `firefox-test` builds; zero cost in all others.
#[cfg(feature = "firefox-test-core")]
pub(crate) static PFH_WRITABLE_ALIAS_CACHE: AtomicU64 = AtomicU64::new(0);

#[cfg(feature = "firefox-test-core")]
pub fn pfh_writable_alias_cache_count() -> u64 {
    PFH_WRITABLE_ALIAS_CACHE.load(Ordering::Relaxed)
}

/// Number of IDT entries (256 vectors).
const IDT_ENTRIES: usize = 256;

/// IDT entry (16 bytes for x86_64).
#[repr(C, packed)]
#[derive(Clone, Copy)]
struct IdtEntry {
    offset_low: u16,
    selector: u16,
    ist: u8,        // IST offset (bits 0-2), rest zero
    type_attr: u8,  // Type and attributes
    offset_mid: u16,
    offset_high: u32,
    _reserved: u32,
}

impl IdtEntry {
    const fn empty() -> Self {
        Self {
            offset_low: 0,
            selector: 0,
            ist: 0,
            type_attr: 0,
            offset_mid: 0,
            offset_high: 0,
            _reserved: 0,
        }
    }

    /// Set the handler for this IDT entry.
    fn set_handler(&mut self, handler: u64, selector: u16, ist: u8, ring: u8) {
        self.offset_low = handler as u16;
        self.offset_mid = (handler >> 16) as u16;
        self.offset_high = (handler >> 32) as u32;
        self.selector = selector;
        self.ist = ist;
        // Present | Interrupt Gate (0xE) | DPL (ring)
        self.type_attr = 0x80 | ((ring & 3) << 5) | 0x0E;
        self._reserved = 0;
    }
}

/// IDT pointer for LIDT instruction.
#[repr(C, packed)]
struct IdtPointer {
    limit: u16,
    base: u64,
}

/// The static IDT.
static mut IDT: [IdtEntry; IDT_ENTRIES] = [IdtEntry::empty(); IDT_ENTRIES];

static IDT_INIT: Once<()> = Once::new();

/// CPU exception names for debugging.
static EXCEPTION_NAMES: [&str; 32] = [
    "Division Error",
    "Debug",
    "Non-Maskable Interrupt",
    "Breakpoint",
    "Overflow",
    "Bound Range Exceeded",
    "Invalid Opcode",
    "Device Not Available",
    "Double Fault",
    "Coprocessor Segment Overrun",
    "Invalid TSS",
    "Segment Not Present",
    "Stack-Segment Fault",
    "General Protection Fault",
    "Page Fault",
    "Reserved",
    "x87 Floating-Point",
    "Alignment Check",
    "Machine Check",
    "SIMD Floating-Point",
    "Virtualization",
    "Control Protection",
    "Reserved",
    "Reserved",
    "Reserved",
    "Reserved",
    "Reserved",
    "Reserved",
    "Hypervisor Injection",
    "VMM Communication",
    "Security Exception",
    "Reserved",
];

/// Interrupt frame pushed by CPU on interrupt/exception.
#[repr(C)]
pub struct InterruptFrame {
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

/// Vector of the `int 0x80` system-call gate (DPL 3).
pub const INT80_SYSCALL_VECTOR: u8 = 0x80;

/// Vector of the NT `int 0x2E` system-call gate (DPL 3).  Fixed ABI: the
/// PE loader's system-service stubs encode `int 0x2E`, so this vector can
/// never be handed to a device.
pub const NT_SYSCALL_VECTOR: u8 = 0x2E;

/// One gate the kernel installs in the IDT.
#[derive(Clone, Copy)]
pub(crate) struct Gate {
    pub(crate) vector: u8,
    pub(crate) name: &'static str,
    pub(crate) handler: extern "C" fn(),
    /// IST slot (0 = none).
    ist: u8,
    /// Descriptor privilege level: 3 lets ring 3 raise it with `int n`.
    dpl: u8,
}

const fn gate(vector: u8, name: &'static str, handler: extern "C" fn(), ist: u8, dpl: u8) -> Gate {
    Gate { vector, name, handler, ist, dpl }
}

/// Every IDT entry the kernel installs.  `init` writes exactly these and
/// nothing else, so this table IS the vector inventory: a vector claimed by
/// two rows is rejected at compile time by `assert_distinct_vectors` below,
/// instead of the later write silently replacing the earlier handler.
///
/// Device and IPI vectors come from the constants their owners program into
/// the IO-APIC / ICR, so a gate and its routing cannot drift apart (the one
/// literal, e1000's 43, is a vector nothing programs; see its row).  Intel
/// SDM Vol. 3A §6.2: vectors 0-31 are architecture-defined exceptions;
/// §11.8.3.1: a vector's priority class is its upper four bits, and an
/// in-service vector masks every vector of the same or a lower class until
/// its EOI.  The device interrupts share class 2 (0x20-0x2F) with the timer;
/// the IPIs sit in class 15 (0xF0-0xFF).
pub(crate) const GATES: &[Gate] = &[
    // CPU exceptions (0-31).
    gate(0, "#DE divide error", isr_divide_error, 0, 0),
    gate(1, "#DB debug", isr_debug, 0, 0),
    gate(2, "NMI", isr_nmi, 0, 0),
    gate(3, "#BP breakpoint", isr_breakpoint, 0, 3), // int3 allowed from ring 3
    gate(4, "#OF overflow", isr_overflow, 0, 0),
    gate(5, "#BR bound range", isr_bound_range, 0, 0),
    gate(6, "#UD invalid opcode", isr_invalid_opcode, 0, 0),
    gate(7, "#NM device not available", isr_device_not_available, 0, 0),
    gate(8, "#DF double fault", isr_double_fault, 2, 0), // IST 2
    gate(10, "#TS invalid TSS", isr_invalid_tss, 0, 0),
    gate(11, "#NP segment not present", isr_segment_not_present, 0, 0),
    gate(12, "#SS stack-segment fault", isr_stack_segment, 0, 0),
    gate(13, "#GP general protection", isr_general_protection, 0, 0),
    gate(14, "#PF page fault", isr_page_fault, 0, 0),
    gate(16, "#MF x87 FP", isr_x87_fp, 0, 0),
    gate(17, "#AC alignment check", isr_alignment_check, 0, 0),
    gate(18, "#MC machine check", isr_machine_check, 0, 0),
    gate(19, "#XM SIMD FP", isr_simd_fp, 0, 0),
    // Device interrupts (priority class 2).  Vector 32 is both the remapped
    // 8259 IRQ0 (PIT, before the LAPIC is up) and the LAPIC timer.
    gate(super::apic::TIMER_VECTOR, "timer", super::irq::irq_timer_handler, 0, 0),
    gate(super::apic::KEYBOARD_VECTOR, "keyboard (ISA IRQ1)", super::irq::irq_keyboard_handler, 0, 0),
    // e1000: no owner programs this vector.  The driver runs with IMS=0
    // (polled) and nothing routes an IO-APIC pin here; 43 is the 8259's
    // remapped IRQ11 slot, which `irq::init` leaves masked.
    gate(43, "e1000", super::irq::irq_e1000_handler, 0, 0),
    gate(super::apic::MOUSE_VECTOR, "mouse (ISA IRQ12)", super::irq::irq_mouse_handler, 0, 0),
    gate(crate::drivers::virtio_blk::VIRTIO_BLK_IRQ_VECTOR, "virtio-blk",
         super::irq::irq_virtio_blk_handler, 0, 0),
    gate(super::irq::VIRTIO_SERIAL_VECTOR, "virtio-serial",
         super::irq::irq_virtio_serial_handler, 0, 0),
    // Cross-CPU IPIs (priority class 15).  0xF0 TLB shootdown (mm/tlb.rs);
    // 0xF1 diagnostic DR0/DR7 sync, only wired under `w215-diag` but its
    // vector stays reserved in every build; 0xF2 reschedule
    // (`sched::RESCHED_VECTOR`); 0xF3 timer-wake poke for a sibling whose
    // LAPIC timer went stale (Intel SDM Vol. 3A §11.5.4).
    gate(crate::mm::tlb::TLB_SHOOTDOWN_VECTOR, "TLB shootdown IPI",
         super::irq::irq_tlb_shootdown_handler, 0, 0),
    #[cfg(feature = "w215-diag")]
    gate(super::debug_reg::W215_DR_SYNC_VECTOR, "DR sync IPI",
         super::irq::irq_w215_dr_sync_handler, 0, 0),
    gate(crate::sched::RESCHED_VECTOR, "reschedule IPI", super::irq::irq_resched_handler, 0, 0),
    gate(super::irq::TIMER_WAKE_VECTOR, "timer-wake IPI", super::irq::irq_timer_wake_handler, 0, 0),
    // System-call gates (DPL 3).
    gate(INT80_SYSCALL_VECTOR, "int 0x80 system call", isr_syscall_int80, 0, 3),
    // NT gate (0x2E): Windows INT 0x2E compatibility.  DPL 3 so NT processes
    // can reach it; `nt::dispatch_nt_int2e` refuses every non-NT caller with
    // SIGSEGV, as for #GP.
    gate(NT_SYSCALL_VECTOR, "NT int 0x2E system call", isr_syscall_int2e, 0, 3),
];

/// Compile-time check that no two rows of `GATES` claim the same vector.
const fn assert_distinct_vectors(gates: &[Gate]) {
    let mut i = 0;
    while i < gates.len() {
        let mut j = i + 1;
        while j < gates.len() {
            if gates[i].vector == gates[j].vector {
                panic!("two IDT gates claim the same vector (see GATES in arch/x86_64/idt.rs)");
            }
            j += 1;
        }
        i += 1;
    }
}
const _: () = assert_distinct_vectors(GATES);

/// Handler address installed at `vector`, or `None` if the entry is not
/// present.  Used by the IDT inventory self-test.
pub(crate) fn installed_handler(vector: u8) -> Option<u64> {
    // SAFETY: read-only access to a 16-byte entry that is written only by
    // `init`, before any reader runs.
    let e = unsafe { (&raw const IDT[vector as usize]).read() };
    if e.type_attr & 0x80 == 0 {
        return None;
    }
    Some(e.offset_low as u64 | (e.offset_mid as u64) << 16 | (e.offset_high as u64) << 32)
}

/// Per-vector count of entries whose Rust handler began with RFLAGS.DF set.
/// Any non-zero count is a bug in that vector's stub.  Test builds only.
#[cfg(feature = "test-mode")]
pub(crate) static ENTRIES_WITH_DF: [AtomicU64; IDT_ENTRIES] =
    [const { AtomicU64::new(0) }; IDT_ENTRIES];

/// First statement of every handler a gate stub calls: count the entry if the
/// stub left the direction flag set.  Compiled out of non-test builds.
#[inline(always)]
pub(crate) fn note_entry_direction_flag(_vector: u8) {
    #[cfg(feature = "test-mode")]
    {
        let rflags: u64;
        // SAFETY: stack-balanced read of RFLAGS; changes no flag.
        unsafe { asm!("pushfq", "pop {}", out(reg) rflags, options(preserves_flags)); }
        if rflags & (1 << 10) != 0 {
            ENTRIES_WITH_DF[_vector as usize].fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Per-vector count of ring-3 entries whose INTERRUPTED code had DF set, read
/// from the RFLAGS the CPU pushed.  It shows that a test reached the vector
/// with DF=1 at all: `ENTRIES_WITH_DF` is also 0 for an entry that never
/// happened.  Counted for exceptions and the timer.  Test builds only.
#[cfg(feature = "test-mode")]
pub(crate) static USER_DF_INTERRUPTED: [AtomicU64; IDT_ENTRIES] =
    [const { AtomicU64::new(0) }; IDT_ENTRIES];

/// Count an entry from ring 3 whose saved RFLAGS has DF set.  Compiled out of
/// non-test builds.
#[inline(always)]
pub(crate) fn note_interrupted_direction_flag(_vector: u8, _frame: &InterruptFrame) {
    #[cfg(feature = "test-mode")]
    if _frame.cs & 3 == 3 && _frame.rflags & (1 << 10) != 0 {
        USER_DF_INTERRUPTED[_vector as usize].fetch_add(1, Ordering::Relaxed);
    }
}

/// Address `init` writes into the IDT for `handler` (mcmodel=kernel fixup
/// applied).
pub(crate) fn gate_address(handler: extern "C" fn()) -> u64 {
    crate::proc::thread::fixup_fn_ptr(handler as *const () as u64)
}

/// Initialize the IDT with exception and IRQ handlers.
pub fn init() {
    IDT_INIT.call_once(|| {
        let kernel_cs = super::gdt::KERNEL_CODE_SELECTOR;

        // SAFETY: We're in single-threaded init. Setting up IDT entries.
        unsafe {
            for g in GATES {
                IDT[g.vector as usize].set_handler(gate_address(g.handler), kernel_cs, g.ist, g.dpl);
            }

            // Load IDT — fix truncated base address from mcmodel=kernel
            let idt_ptr = IdtPointer {
                limit: (core::mem::size_of::<[IdtEntry; IDT_ENTRIES]>() - 1) as u16,
                base: crate::proc::thread::fixup_fn_ptr((&raw const IDT) as *const IdtEntry as u64),
            };
            asm!(
                "lidt [{}]",
                in(reg) &idt_ptr,
                options(readonly, nostack, preserves_flags)
            );
        }
    });

    // Verify IDT handler addresses are higher-half (mcmodel=kernel fixup check)
    unsafe {
        let pf_entry = &IDT[14];
        let handler = pf_entry.offset_low as u64
            | ((pf_entry.offset_mid as u64) << 16)
            | ((pf_entry.offset_high as u64) << 32);
        let timer_entry = &IDT[32];
        let timer_handler = timer_entry.offset_low as u64
            | ((timer_entry.offset_mid as u64) << 16)
            | ((timer_entry.offset_high as u64) << 32);
        let sc_entry = &IDT[0x80];
        let sc_handler = sc_entry.offset_low as u64
            | ((sc_entry.offset_mid as u64) << 16)
            | ((sc_entry.offset_high as u64) << 32);
        crate::serial_println!(
            "[IDT] PF={:#x} Timer={:#x} INT80={:#x} (should be 0xFFFF8000...)",
            handler, timer_handler, sc_handler
        );
    }
    crate::serial_println!("[IDT] Initialized with {} vectors", IDT_ENTRIES);
}

// ============================================================
// Exception handlers (naked functions to properly save state)
// ============================================================

/// Make a fault taken by an IRETQ to ring 3 a fault of the ring-3 context.
///
/// IRETQ to a non-canonical RIP raises #GP before it leaves ring 0, on the
/// kernel stack, with RSP still at the five words it was to pop (Intel SDM
/// Vol. 2A IRET, Vol. 3A §6.14.4).  By then every general register holds the
/// user's value again, so with those words put in place of the exception frame
/// this is the exception the same context would have raised one step later, in
/// ring 3, and it ends as that one does: the program is killed or signalled.
/// This covers every IRETQ in the kernel (system-call epilogue, INT gates,
/// exceptions, interrupts, first entry to ring 3) without a check on any of
/// those paths.  A faulting IRETQ to ring 0 is left alone: a kernel bug.
fn attribute_iretq_fault_to_user(vector: u64, frame: &mut InterruptFrame) {
    extern "C" {
        static __text_start: u8;
        static __text_end: u8;
    }
    const IRETQ: [u8; 2] = [0x48, 0xCF];
    // #NP, #SS, #GP: what IRETQ can raise about the context it returns to.
    if !(11..=13).contains(&vector) || frame.cs & 3 != 0 {
        return;
    }
    let (text, text_end) = (&raw const __text_start as u64, &raw const __text_end as u64);
    if frame.rip < text || frame.rip > text_end - 2 || frame.rsp < astryx_shared::KERNEL_VIRT_BASE {
        return;
    }
    // SAFETY: RIP is inside the kernel's own text.  If the instruction there is
    // IRETQ, RSP is its kernel stack, from which it has just read these words.
    unsafe {
        if *(frame.rip as *const [u8; 2]) != IRETQ {
            return;
        }
        let target = core::ptr::read(frame.rsp as *const InterruptFrame);
        if target.cs & 3 == 3 {
            *frame = target;
        }
    }
}

/// Common exception handler called from stubs.
#[no_mangle]
extern "C" fn exception_handler(vector: u64, error_code: u64, frame: &mut InterruptFrame) {
    attribute_iretq_fault_to_user(vector, frame);
    note_entry_direction_flag(vector as u8);
    note_interrupted_direction_flag(vector as u8, frame);
    // W215 Arm-1 diagnostic: a `#DB` (vector 1) trap may originate from the
    // hardware write-watchpoint armed by the cache CRC walker.  Dispatch
    // to the W215 handler first; if it consumes the trap, return to the
    // interrupted RIP without printing any further diagnostics.  Per
    // Intel SDM Vol. 3B §17.2.5 (Debug Status Register DR6), B0..B3
    // identify which DRn triggered.  Diagnostic-only; gated on
    // `w215-diag` (the CRC walker) or `582-diag` (the RFLAGS-slot probe)
    // so non-diagnostic builds carry no DR0 dispatch.
    #[cfg(any(feature = "w215-diag", feature = "582-diag"))]
    if vector == 1 {
        // Reconstruct the saved-GPR slice from the ISR-stub stack frame.
        // Per the layout documented above `isr_no_error!`:
        //   `frame[-16]` = r15, `frame[-15]` = r14, …, `frame[-2]` = rax.
        // Index into the slice using the same r15-first / rax-last
        // ordering exposed via `debug_reg::Gprs`.
        //
        // SAFETY: the ISR macro guarantees 15 GPR qwords are stored
        // immediately below the InterruptFrame (between `frame[-16]`
        // and `frame[-2]`); reading them through a `*const u64`
        // formed from `frame as *const _ as *const u64` is in-bounds
        // for the ISR-stub stack region.  Slice lifetime is bound
        // to the borrow of `frame`.
        let gprs: &crate::arch::x86_64::debug_reg::Gprs = unsafe {
            let frame_ptr = frame as *const InterruptFrame as *const u64;
            let gpr_base = frame_ptr.offset(-16);
            &*(gpr_base as *const crate::arch::x86_64::debug_reg::Gprs)
        };
        if crate::arch::x86_64::debug_reg::handle_db_exception(
            frame.rip, frame.rsp, frame.rflags, frame.cs, Some(gprs),
        ) {
            return;
        }
    }

    // CoW-private userspace breakpoint re-arm (debug-only).  A #DB (vector 1)
    // from Ring 3 may be the TF single-step trap that a re-armable ubreak set
    // after restoring the original byte; re-plant the int3 and clear TF.  Per
    // Intel SDM Vol. 3B §17.3.1.1 (single-step), the #DB fires AFTER the stepped
    // instruction with the saved RFLAGS.TF still set.  Runs after the (optional)
    // w215-diag DR-watch #DB handler above — they never both claim the same
    // trap (a re-arm is only ever pending from our own #BP path).
    #[cfg(feature = "kdb")]
    if vector == 1 && frame.cs & 3 == 3 {
        let cr3_raw: u64;
        unsafe { core::arch::asm!("mov {}, cr3", out(reg) cr3_raw, options(nomem, nostack)); }
        let cr3 = cr3_raw & 0x000F_FFFF_FFFF_F000;
        if crate::arch::x86_64::ubreak::on_debug_trap(cr3) {
            // Clear TF so single-stepping stops (we only wanted one step).
            frame.rflags &= !(1u64 << 8);
            return;
        }
    }

    // CoW-private userspace breakpoint (debug-only).  A #BP (vector 3) from
    // Ring 3 may be a planted `int3` belonging to a registered userspace
    // breakpoint (see `arch::x86_64::ubreak`).  Match the faulting
    // `(CR3, RIP-1)`; on a hit, capture the register/memory snapshot, restore
    // the original byte (one-shot), rewind RIP so the original instruction
    // re-executes, and return WITHOUT any serial output (so an investigator
    // can break on a hot path without flooding the log).  Per Intel SDM
    // Vol. 2A (INT3), the saved RIP points one byte past the 0xCC.
    #[cfg(feature = "kdb")]
    if vector == 3 && frame.cs & 3 == 3 {
        let cr3_raw: u64;
        unsafe { core::arch::asm!("mov {}, cr3", out(reg) cr3_raw, options(nomem, nostack)); }
        // Mask to the page-frame bits (drop PCID / PWT / PCD low bits) so the
        // comparison matches the masked CR3 stored at arm time (proc.cr3).
        let cr3 = cr3_raw & 0x000F_FFFF_FFFF_F000;
        let gpr = unsafe {
            let base = frame as *const InterruptFrame as *const u64;
            crate::arch::x86_64::ubreak::read_gprs_from_frame(base)
        };
        let mut new_rip = frame.rip;
        let action = crate::arch::x86_64::ubreak::on_breakpoint(
            cr3, frame.rip, frame.rsp, &gpr, &mut new_rip,
        );
        match action {
            crate::arch::x86_64::ubreak::BpAction::Handled => {
                frame.rip = new_rip;
                return;
            }
            crate::arch::x86_64::ubreak::BpAction::HandledRearm => {
                // Re-armable: the original byte is restored and RIP rewound; set
                // RFLAGS.TF (Intel SDM Vol. 3B §17.3.1.1) so the CPU raises #DB
                // after the original instruction re-executes, where the vector-1
                // hook re-plants the int3.  TF bit = 1<<8.
                frame.rip = new_rip;
                frame.rflags |= 1 << 8;
                return;
            }
            crate::arch::x86_64::ubreak::BpAction::NotOurs => {}
        }
        // Unmatched #BP from Ring 3 with auto-arm enabled: emit one bounded
        // diagnostic so a mismatch (cr3/va) can be diagnosed, then fall through.
        {
            static UB_MISS: core::sync::atomic::AtomicU64 =
                core::sync::atomic::AtomicU64::new(0);
            let n = UB_MISS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            if n < 8 {
                crate::serial_println!(
                    "[UBREAK/miss] #BP live_cr3={:#x} rip={:#x} bp_va={:#x}",
                    cr3, frame.rip, frame.rip.wrapping_sub(1));
                crate::arch::x86_64::ubreak::list_serial();
            }
        }
    }

    // Debug trace for non-page-fault exceptions from user mode.
    if frame.cs & 3 == 3 && vector != 14 {
        crate::serial_println!(
            "[EXC] vec={} err={:#x} RIP={:#x} CS={:#x} RSP={:#x}",
            vector, error_code, frame.rip, frame.cs, frame.rsp
        );
        // For #GP from user mode: dump the qword window around RSP so the
        // post-processor can see the return-address chain on the stack
        // (the SSP failing-frame's `__stack_chk_fail` call leaves the
        // SSP-instrumented caller's return-addr at the top of stack even
        // though `__stack_chk_fail` itself sets up no RBP).  This is the
        // axis-N+1 successor to the prior `0x37e18` ldlinux dump (musl
        // doesn't use that `_rtld_global_ro+0x378` slot — qa-engineer
        // verdict 2026-05-19).  TODO: re-gate to glibc-only when the
        // glibc personality track returns.
        if vector == 13 {
            // SAFETY: current_tid() is a lock-free atomic read — safe in ISR context.
            // Do NOT call current_pid() here: it acquires THREAD_TABLE lock which can
            // deadlock if the exception fires while another CPU holds that lock.
            let tid = crate::proc::current_tid();
            let cr3: u64;
            unsafe { core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack)); }
            let rsp = frame.rsp;
            crate::serial_println!("[GPF-DBG] tid={} RSP={:#x} CR3={:#x}", tid, rsp, cr3);
            for i in 0..8usize {
                // RSP is whatever ring 3 loaded: read user memory only.
                let addr = rsp.wrapping_add((i * 8) as u64);
                if addr >= crate::syscall::USER_VA_LIMIT { break; }
                if let Some(phys) = crate::mm::vmm::virt_to_phys_in(cr3, addr) {
                    let val = unsafe {
                        core::ptr::read_volatile(
                            (0xFFFF_8000_0000_0000u64 + phys) as *const u64
                        )
                    };
                    crate::serial_println!("[GPF-DBG]   [RSP+{:#03x}]={:#018x}", i*8, val);
                }
            }

            // Fletcher-32 CRC over the user-stack page containing fault RSP.
            // Pairs with the `[STACK-CANARY-FINEGRAIN]` and `[STACK-PAGE-PROV]`
            // snapshots emitted PRE/POST the vfork window by
            // `subsys::linux::vfork_diag`.  A post-processor compares the
            // `#GP`-time CRC against the POST snapshot at the same VA to
            // discriminate:
            //
            //   * `crc == POST && phys == POST` → page contents stable from
            //     POST through `#GP`; the faulting write came from userspace
            //     after the vfork window closed (userspace memory-safety
            //     bug — e.g. STL write past end overwriting saved SSP slot).
            //   * `crc != POST && phys == POST` → kernel mutated the page
            //     between POST snapshot and `#GP` (axis-O kernel-side
            //     post-vfork stack-page corruption).
            //   * `phys != POST`               → page aliasing (axis-N+1
            //     class — VA stable but a different physical frame is now
            //     mapped).
            //
            // Diagnostic-only; gated behind `vfork-canary-diag` so master
            // builds remain byte-identical and the trap path retains its
            // existing fault-immune shape.
            //
            // Refs: Intel SDM Vol. 3A §6.15 (#GP), RFC 1146 (Fletcher-32).
            #[cfg(feature = "vfork-canary-diag")]
            {
                let stack_page = rsp & !0xFFFu64;
                match crate::subsys::linux::vfork_diag::fletcher32_user_page(
                    cr3, stack_page,
                ) {
                    Some((phys, crc)) => crate::serial_println!(
                        "[GPF-STACK-CRC] tid={} stack_page={:#x} phys={:#x} crc={:#010x}",
                        tid, stack_page, phys, crc,
                    ),
                    None => crate::serial_println!(
                        "[GPF-STACK-CRC] tid={} stack_page={:#x} state=unmapped",
                        tid, stack_page,
                    ),
                }

                // Axis-O `#GP`-entry stack snapshot (tech-lead 2026-05-19):
                // capture two 4 KiB windows around the launcher frame — one
                // upward from user RSP, one downward from user RBP — and
                // emit per-qword (VA, value, PRE/POST writer-history)
                // rows.  Identifies the failing SSP-canary slot at
                // `[rbp_at_GP - 8]` plus its writer history.
                //
                // Saved user RBP lives at `frame[-12]`, saved user RAX at
                // `frame[-2]` per the `isr_with_error!` macro stack layout
                // documented above.  Both reads target the ISR's own
                // kernel-stack frame slots (always present, always mapped)
                // so they cannot fault.
                //
                // Ref: Intel SDM Vol. 3A §6.15 (#GP), System V AMD64 ABI §6.4
                // (SSP / `__stack_chk_guard` at `fs:0x28`).
                let frame_ptr = frame as *const InterruptFrame as *const u64;
                // SAFETY: `frame` is a valid `&mut InterruptFrame` pushed
                // by the ISR stub.  The slots at `frame_ptr.sub(12)` and
                // `frame_ptr.sub(2)` are within the ISR's saved-GPR
                // window per the layout documented above the
                // `isr_with_error!` macro.  Reading them is a
                // kernel-internal load; no user-memory access.
                let user_rbp = unsafe { *frame_ptr.sub(12) };
                let user_rax = unsafe { *frame_ptr.sub(2) };
                crate::subsys::linux::vfork_diag::gpf_entry_snapshot(
                    tid, frame.rip, rsp, user_rbp, user_rax);
            }

            // ── SSP-canary divergence diagnostic ─────────────────────────
            // For every CPL-3 `#GP` we call the content-gated SSP probe:
            // it itself confirms the trap RIP points at a `HLT; RET`
            // (`0xF4 0xC3`) two-byte stub (per Intel SDM Vol. 2A — `HLT`
            // at CPL 3 raises `#GP` per Vol. 3A §6.15) before emitting any
            // diagnostic.  This is robust to ELF `PT_LOAD` offset shifts
            // (SysV gABI / `elf(5)`) and to future libc rebuilds.
            //
            // What the probe captures: (1) live `IA32_FS_BASE` + master
            // canary at `fs:0x28`; (2) saved canary in the SSP caller's
            // frame at `[caller_rsp + 0x50]`; (3) 5-qword window around
            // the canary slot; (4) the RIP-disambiguator block — return
            // address into caller, prologue-signature walk for `SUB RSP,
            // 0x58 ; MOV %fs:0x28, %rax ; MOV %rax, 0x50(%rsp)` per System
            // V AMD64 ABI §3.4.5.2, RBP chain (AMD64 ABI §3.2.2), and a
            // per-thread signal-delivered counter snapshot (POSIX.1-2017
            // sigaction(2)).
            //
            // Recovery via the ISR-saved frame: `isr_with_error` pushes in
            // order rax, rcx, rdx, ..., r15; RAX is at frame[-2] and RBP
            // is at frame[-12].  See the [SMAP/FAULT/regs] block below
            // for the matching layout.
            //
            // Bounded to 8 events per boot (see ssp_diag::SSP_DIAG_MAX),
            // attribution-clean, gated behind `ssp-canary-diag` so master
            // builds are byte-identical.
            //
            // Refs: Intel SDM Vol. 3A §3.4.4.1 (IA32_FS_BASE), §6.15 (#GP);
            //       Intel SDM Vol. 2A (HLT, RET, SUB, MOV opcode encoding);
            //       System V AMD64 ABI §3.2.2, §3.4.5.2 (frame layout);
            //       POSIX.1-2017 sigaction(2).
            #[cfg(feature = "ssp-canary-diag")]
            {
                let base = frame as *const InterruptFrame as *const u64;
                let rax_at_gp = unsafe { *base.sub(2) };
                let user_rbp_at_gp = unsafe { *base.sub(12) };
                crate::subsys::linux::ssp_diag::probe_gp_at_ssp_fail(
                    frame.rip, frame.rsp, rax_at_gp, user_rbp_at_gp,
                );
            }

            // ── CLONE-ARGS smoking-gun diagnostic ────────────────────────
            // Looks up the trapping (pid, tid) against the per-boot
            // clone-args ring populated at successful clone(2) /
            // clone3(2) syscall exit.  Emits framing-falsifier observables
            // distinguishing F1 (pre-clone userspace corruption — value
            // was already `0x1c7f9`) from F2 (mid-flight kernel page
            // aliasing — W215 axis-N continuation per PR #270 / PR #327)
            // from F3 (no ring match — trap arrived by a different
            // control-flow mechanism).  See clone_args_diag.rs module
            // docstring + tech-lead cross-walk verdict 2026-05-20.
            //
            // Bounded (4 [CLONE-CHECK] + 4 [CLONE-SMOKING-GUN] per boot)
            // and feature-gated so master builds are byte-identical.
            //
            // Refs: POSIX pthread_create(3), clone(2), clone3(2);
            //       AMD64 SysV ABI §3.4; Intel SDM Vol. 3A §6.15.
            #[cfg(feature = "clone-args-diag")]
            crate::subsys::linux::clone_args_diag::probe_gp_clone_args(
                frame.rip, frame.rsp,
            );
        }
    }

    let name = if (vector as usize) < EXCEPTION_NAMES.len() {
        EXCEPTION_NAMES[vector as usize]
    } else {
        "Unknown"
    };

    // Page fault handler — try to resolve via VMA/CoW before panicking
    if vector == 14 {
        crate::perf::record_page_fault();
        let cr2: u64;
        unsafe {
            asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack, preserves_flags));
        }

        // ── Tier-0 trace: one self-contained line per page fault ─────────────
        // Emitted BEFORE resolution so we see every fault, not just unresolved
        // ones.  Grepped by qemu-harness.py via `^\[PF\] `.
        //
        // We read tid from per-CPU atomics only and resolve pid via a
        // try-locked walk of THREAD_TABLE.  If the lock is contended (e.g.
        // the fault happened while another CPU is editing the thread table),
        // we emit `pid=?` rather than block — the trace is diagnostic, not
        // load-bearing.
        #[cfg(feature = "pf-trace")]
        {
            let tid = crate::proc::current_tid();
            // Resolve pid without blocking: if THREAD_TABLE is contended we
            // emit pid=0 rather than deadlock.  Trace is diagnostic-only.
            let pid = match crate::proc::THREAD_TABLE.try_lock() {
                Some(threads) => threads.iter()
                    .find(|t| t.tid == tid).map(|t| t.pid).unwrap_or(0),
                None => 0,
            };
            crate::serial_println!(
                "[PF] cr2={:#x} rip={:#x} code={:#x} pid={} tid={}",
                cr2, frame.rip, error_code, pid, tid,
            );
        }

        #[cfg(feature = "firefox-test-core")]
        {
            use core::sync::atomic::{AtomicU64, Ordering};
            static PF_TOTAL_LOG: AtomicU64 = AtomicU64::new(0);
            static PF_WRITE: AtomicU64 = AtomicU64::new(0);
            static PF_NOTPRESENT: AtomicU64 = AtomicU64::new(0);
            let tot = PF_TOTAL_LOG.fetch_add(1, Ordering::Relaxed);
            if error_code & 2 != 0 { PF_WRITE.fetch_add(1, Ordering::Relaxed); }
            else { PF_NOTPRESENT.fetch_add(1, Ordering::Relaxed); }
            if tot > 0 && tot % 1_000_000 == 0 {
                crate::serial_println!(
                    "[PF/stat] total={} write={} notpresent={} err_sample={:#x} cr2={:#x}",
                    tot,
                    PF_WRITE.load(Ordering::Relaxed),
                    PF_NOTPRESENT.load(Ordering::Relaxed),
                    error_code, cr2
                );
            }
        }

        // ── SMAP-fault triage ─────────────────────────────────────────────
        // Per Intel SDM Vol. 3A §4.6, when CR4.SMAP=1 and EFLAGS.AC=0, a
        // supervisor-mode access to a user-mapped page (PTE.U=1) faults with
        // the same #PF error-code shape as an ordinary access fault.  The
        // CoW / demand-paging arms below "resolve" such a fault by tweaking
        // the PTE, but the PTE was never the problem — AC=0 is — so the
        // retry on IRET re-fires the same fault.  Result: 400M+ #PF / sec
        // until the scheduler watchdog bugchecks (observed: PID 2 glxtest
        // stuck >60K ticks at CR2=0x7ffffffedfe8).  Catch the loop here:
        // when the fault is from supervisor mode (error bit 2 clear) AND
        // SMAP is enabled AND the faulting frame had AC=0 AND the PTE has
        // U=1 AND the CR2 is a user-half address, this is a kernel bug —
        // a kernel codepath dereferenced a user pointer without bracketing
        // it in `crate::arch::x86_64::smap::UserGuard`.  Surface the RIP
        // and bugcheck so the offending site is named in the dump rather
        // than burning the CPU in a silent retry storm.
        if (error_code & 4) == 0
            && crate::arch::x86_64::smap::SMAP_ENABLED.load(Ordering::Relaxed)
            && (frame.rflags & (1u64 << 18)) == 0
            && cr2 < 0x0000_8000_0000_0000
        {
            // Inspect the PTE: only flag this as SMAP if the page is user-mapped
            // (PTE.U=1).  A supervisor access to a kernel page (PTE.U=0) is a
            // genuine kernel bug of a different class (e.g. NULL deref); let
            // the normal handler path take it through the bugcheck.
            let cr3_now: u64;
            unsafe { asm!("mov {}, cr3", out(reg) cr3_now, options(nomem, nostack, preserves_flags)); }
            let page_addr = cr2 & !0xFFF;
            let pte = crate::mm::vmm::read_pte(cr3_now, page_addr);
            // PAGE_USER = 1 << 2; PAGE_PRESENT = 1 << 0.
            if pte & 1 != 0 && pte & 4 != 0 {
                // Dump the ISR-saved GPRs BEFORE invoking ke_bugcheck (which
                // clobbers them).  Layout per isr_with_error macro:
                //   frame[-2]=rax  frame[-3]=rcx  frame[-4]=rdx  frame[-5]=rsi
                //   frame[-6]=rdi  frame[-7]=r8   frame[-8]=r9   frame[-9]=r10
                //   frame[-10]=r11 frame[-11]=rbx frame[-12]=rbp frame[-13]=r12
                //   frame[-14]=r13 frame[-15]=r14 frame[-16]=r15
                // The faulting RIP almost always pinpoints the inner copy
                // primitive; the caller is recovered from RDI/RSI (the
                // copy_nonoverlapping dst/src) and the RBP-chain backtrace.
                let base = frame as *const InterruptFrame as *const u64;
                let (rax, rcx, rdx, rsi, rdi, r8, r9, r10, r11,
                     rbx, rbp, r12, r13, r14, r15) = unsafe {(
                    *base.sub(2),  *base.sub(3),  *base.sub(4),
                    *base.sub(5),  *base.sub(6),  *base.sub(7),
                    *base.sub(8),  *base.sub(9),  *base.sub(10),
                    *base.sub(11), *base.sub(12), *base.sub(13),
                    *base.sub(14), *base.sub(15), *base.sub(16),
                )};
                crate::serial_println!(
                    "\n[SMAP/FAULT] supervisor access to user page \
                     cr2={:#x} rip={:#x} code={:#x} pte={:#x} cr3={:#x} \
                     rflags={:#x} cpu={} pid={} tid={}",
                    cr2, frame.rip, error_code, pte, cr3_now, frame.rflags,
                    crate::arch::x86_64::apic::cpu_index(),
                    crate::proc::current_pid_lockless(),
                    crate::proc::current_tid(),
                );
                crate::serial_println!(
                    "[SMAP/FAULT/regs] rax={:#018x} rcx={:#018x} rdx={:#018x} rsi={:#018x}",
                    rax, rcx, rdx, rsi);
                crate::serial_println!(
                    "[SMAP/FAULT/regs] rdi={:#018x} r8 ={:#018x} r9 ={:#018x} r10={:#018x}",
                    rdi, r8, r9, r10);
                crate::serial_println!(
                    "[SMAP/FAULT/regs] r11={:#018x} rbx={:#018x} rbp={:#018x} r12={:#018x}",
                    r11, rbx, rbp, r12);
                crate::serial_println!(
                    "[SMAP/FAULT/regs] r13={:#018x} r14={:#018x} r15={:#018x} rsp={:#018x}",
                    r13, r14, r15, frame.rsp);
                // Walk a few kernel return addresses from the saved RBP so
                // the caller chain is visible without GDB attach.  Stops at
                // first non-canonical / unmapped frame.
                {
                    let mut bp = rbp;
                    for depth in 0..8 {
                        if bp == 0 || bp < 0xFFFF_8000_0000_0000
                                   || bp > 0xFFFF_FFFF_FFFF_F000 {
                            break;
                        }
                        let saved_rip = unsafe {
                            core::ptr::read_volatile((bp + 8) as *const u64)
                        };
                        let next_bp = unsafe {
                            core::ptr::read_volatile(bp as *const u64)
                        };
                        crate::serial_println!(
                            "[SMAP/FAULT/bt] #{} rbp={:#x} ret={:#x}",
                            depth, bp, saved_rip);
                        if next_bp <= bp { break; }
                        bp = next_bp;
                    }
                }
                // RBP may be 0 or a non-pointer (memcpy's `rep` setup blows
                // it away in many compilations).  As a fallback dump a few
                // u64s near the top of the kernel stack — the immediate
                // memcpy caller's return address is at [RSP] (it pushed
                // nothing) and surrounding slots often pin the actual
                // calling frame for slow-stepping.
                {
                    let ksp = frame.rsp;
                    if ksp >= 0xFFFF_8000_0000_0000 && ksp < 0xFFFF_FFFF_FFFF_F000 {
                        for i in 0..16usize {
                            let addr = ksp + (i * 8) as u64;
                            let v = unsafe {
                                core::ptr::read_volatile(addr as *const u64)
                            };
                            crate::serial_println!(
                                "[SMAP/FAULT/stk] +{:#04x} {:#x} = {:#x}",
                                i*8, addr, v);
                        }
                    }
                }
                // W215 task#23: this SMAP-triage bugcheck (supervisor access to
                // a present user-mapped page) intercepts exactly the user-half
                // CR2 class the classifier can resolve — e.g. a truncated
                // kernel pointer (high dword zeroed) landing on a live user
                // page. Classify it before the banner, via the same lock-free
                // emit as the other kernel-fatal sites.
                #[cfg(feature = "firefox-test-core")]
                {
                    let cr3_now: u64;
                    unsafe {
                        core::arch::asm!("mov {}, cr3", out(reg) cr3_now,
                            options(nomem, nostack, preserves_flags));
                    }
                    crate::mm::w215_diag::emit_kernel_fatal_verdict(14, frame.rip, cr2, cr3_now);
                }
                crate::ke::bugcheck::ke_bugcheck(
                    crate::ke::bugcheck::BUGCHECK_KERNEL_PAGE_FAULT,
                    cr2,
                    error_code,
                    frame.rip,
                    pte,
                );
            }
        }

        // Fault at a user-access instruction (arch::x86_64::uaccess)?  Decided
        // AFTER the SMAP triage above, so a routine that forgot its STAC is
        // still reported with its RIP, and before the resolver, which runs
        // exactly as for any other fault.  A fault the resolver cannot satisfy
        // resumes at the routine's landing pad (EFAULT) instead of bugchecking.
        let uaccess_action = crate::arch::x86_64::uaccess::classify_kernel_fault(
            crate::arch::x86_64::uaccess::fixup_for(frame.rip).is_some(), error_code, cr2);
        let uaccess_recoverable =
            uaccess_action == crate::arch::x86_64::uaccess::KernelFaultAction::ResolveOrRedirect;

        if handle_page_fault(cr2, error_code, frame) {
            if uaccess_recoverable {
                crate::arch::x86_64::uaccess::note_resolved();
            }
            // Deferred preemption: check if a reschedule is pending.
            // This is a safe point — all locks released, returning to user mode.
            // This replaces the broken ISR-direct schedule() approach.
            if frame.cs & 3 == 3 {
                crate::sched::check_reschedule();
                crate::proc::park_if_killed();
                #[cfg(feature = "test-mode")]
                crate::proc::exit_test_hook::signal_at_fault();
                crate::signal::end_process_on_fatal_signal();
            }
            return; // Fault resolved
        }

        if uaccess_recoverable
            && crate::arch::x86_64::uaccess::on_unresolved(&mut frame.rip, &mut frame.rflags)
        {
            return; // resumed at the landing pad
        }

        // Unresolvable — print diagnostics
        crate::serial_println!(
            "\n!!! Page Fault (error_code=0x{:x})",
            error_code
        );
        crate::serial_println!("  CR2 (fault addr): 0x{:016x}", cr2);
        crate::serial_println!("  RIP: 0x{:016x}", frame.rip);
        crate::serial_println!("  CS:  0x{:04x}", frame.cs);
        crate::serial_println!("  RSP: 0x{:016x}", frame.rsp);
        crate::serial_println!(
            "  Flags: {} {} {} {}",
            if error_code & 1 != 0 { "PRESENT" } else { "not-present" },
            if error_code & 2 != 0 { "WRITE" } else { "READ" },
            if error_code & 4 != 0 { "USER" } else { "KERNEL" },
            if error_code & 16 != 0 { "IFETCH" } else { "" },
        );

        // Dump all 16 user GPRs saved on the ISR stack (below the InterruptFrame).
        //
        // isr_with_error push order (see macro comment for full layout):
        //   rax, rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, r12, r13, r14, r15
        // frame[-1]=error_code, frame[-2]=rax, ..., frame[-16]=r15
        //
        // Gate: user-mode faults, OR kernel-mode faults on a *user* address.
        //
        // The second class is the one that most needs this dump and used to get
        // nothing.  A ring-0 fault on a user VA that reaches here is fatal to the
        // machine (there is no kernel fault-fixup path), and it is raised by a
        // kernel-mediated bulk copy into a user buffer — so these ISR-pushed
        // registers are the only surviving record of that copy's operands: for a
        // `REP MOVS` body RDI is the destination, RSI the source and RCX the
        // remaining element count (Intel SDM Vol. 2B, MOVS/MOVSB and REP
        // prefixes).  The registers printed by the bugcheck banner are captured
        // later, inside the bugcheck path itself, and no longer hold them.
        //
        // No rate limit is required: this block sits after `handle_page_fault`
        // has already declined the fault, so it runs only on the fatal /
        // SIGSEGV-bound path, never on the (hot) resolvable demand-paging path.
        //
        // A kernel-mode fault on a *kernel* address is a genuine wild pointer
        // and keeps the previous behaviour (no user-GPR dump) — the ISR-pushed
        // set is not meaningful there.
        let user_mode_fault = error_code & 4 != 0;
        let kernel_fault_on_user_addr =
            !user_mode_fault && cr2 < 0x0000_8000_0000_0000;
        if user_mode_fault || kernel_fault_on_user_addr {
            let base = frame as *const InterruptFrame as *const u64;
            let (rax, rcx, rdx, rsi, rdi, r8,
                 r9,  r10, r11, rbx, rbp, r12, r13, r14, r15,
                 fs_base, gs_base) = unsafe {
                let rax = *base.sub(2);
                let rcx = *base.sub(3);
                let rdx = *base.sub(4);
                let rsi = *base.sub(5);
                let rdi = *base.sub(6);
                let r8  = *base.sub(7);
                let r9  = *base.sub(8);
                let r10 = *base.sub(9);
                let r11 = *base.sub(10);
                let rbx = *base.sub(11);
                let rbp = *base.sub(12);
                let r12 = *base.sub(13);
                let r13 = *base.sub(14);
                let r14 = *base.sub(15);
                let r15 = *base.sub(16);
                // FS.base (IA32_FS_BASE, MSR 0xC000_0100) — used for TLS base
                // Intel SDM Vol 3A §10.6: RDMSR is safe at CPL 0.
                let fs_base = crate::hal::rdmsr(0xC000_0100);
                // GS.base (IA32_GS_BASE, MSR 0xC000_0101) — used for per-CPU/TLS
                let gs_base = crate::hal::rdmsr(0xC000_0101);
                (rax, rcx, rdx, rsi, rdi, r8,
                 r9, r10, r11, rbx, rbp, r12, r13, r14, r15,
                 fs_base, gs_base)
            };
            crate::serial_println!(
                "[#PF/regs] rax={:#018x} rcx={:#018x} rdx={:#018x} rsi={:#018x}",
                rax, rcx, rdx, rsi
            );
            crate::serial_println!(
                "[#PF/regs] rdi={:#018x} r8 ={:#018x} r9 ={:#018x} r10={:#018x}",
                rdi, r8, r9, r10
            );
            crate::serial_println!(
                "[#PF/regs] r11={:#018x} rbx={:#018x} rbp={:#018x} r12={:#018x}",
                r11, rbx, rbp, r12
            );
            crate::serial_println!(
                "[#PF/regs] r13={:#018x} r14={:#018x} r15={:#018x}",
                r13, r14, r15
            );
            crate::serial_println!(
                "[#PF/regs] fs_base={:#018x} gs_base={:#018x}",
                fs_base, gs_base
            );
        }

        // If the fault came from Ring 3, try to deliver SIGSEGV first.
        if error_code & 4 != 0 {
            // D8 fault-time TLS-slot dump (sc=1171 Z1 disposition).
            // Content-gated on (cr2=0x20, opcode `49 8b 5e 20`, pid=1)
            // per docs/SC1171_PSE_END_TO_END_2026-05-22.md.  Runs BEFORE
            // SIGSEGV delivery so the dump captures every matching
            // fault regardless of whether the process has a SEGV handler
            // installed.  Single-shot (`D8_FIRE_MAX = 1`), no PT mutation.
            // See `kernel/src/subsys/linux/d8_fault_tls_dump.rs` and
            // Intel SDM Vol. 3A 3.4.4 (IA32_FS_BASE).
            #[cfg(feature = "d8-tls-fault-dump")]
            {
                let base = frame as *const InterruptFrame as *const u64;
                let (rax_, rcx_, rdx_, rsi_, rdi_, r8_, r9_, r10_, r11_,
                     rbx_, rbp_, r12_, r13_, r14_, r15_) = unsafe {(
                    *base.sub(2),  *base.sub(3),  *base.sub(4),
                    *base.sub(5),  *base.sub(6),  *base.sub(7),
                    *base.sub(8),  *base.sub(9),  *base.sub(10),
                    *base.sub(11), *base.sub(12), *base.sub(13),
                    *base.sub(14), *base.sub(15), *base.sub(16),
                )};
                let pid_ = crate::proc::current_pid_lockless();
                let tid_ = crate::proc::current_tid();
                crate::subsys::linux::d8_fault_tls_dump::try_dump_at_fault(
                    cr2, frame.rip,
                    rax_, rbx_, rcx_, rdx_,
                    rsi_, rdi_, rbp_, frame.rsp,
                    r8_, r9_, r10_, r11_,
                    r12_, r13_, r14_, r15_,
                    pid_, tid_,
                );
            }

            let delivered = unsafe {
                crate::signal::deliver_sigsegv_from_isr(
                    cr2,
                    error_code,
                    frame as *mut InterruptFrame,
                )
            };
            if delivered {
                return; // IRET will go to the signal handler
            }
            // Re-enable interrupts BEFORE any serial prints: serial_println! spins on
            // SERIAL mutex. If the BSP holds SERIAL (e.g. during ELF loading output)
            // and the AP ISR tries to print with interrupts disabled, we deadlock.
            // Enabling interrupts here also allows idle thread's `hlt` to wake after
            // schedule() is called from exit_thread.
            crate::hal::enable_interrupts();
            crate::serial_println!("  Killing user process (page fault in Ring 3, no handler)");
            // Dump user stack to aid crash analysis
            {
                let rsp = frame.rsp;
                let cr3: u64;
                unsafe { core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags)); }
                crate::serial_println!("  Stack dump (RSP={:#x} CR3={:#x}):", rsp, cr3);
                for i in 0..16usize {
                    // RSP is whatever ring 3 loaded: read user memory only.
                    let addr = rsp.wrapping_add((i * 8) as u64);
                    if addr >= crate::syscall::USER_VA_LIMIT { break; }
                    if let Some(phys) = crate::mm::vmm::virt_to_phys_in(cr3, addr) {
                        let virt = phys + astryx_shared::KERNEL_VIRT_BASE;
                        let val = unsafe { core::ptr::read_volatile(virt as *const u64) };
                        crate::serial_println!("    [RSP+{:#04x}] {:#018x} = {:#018x}", i*8, addr, val);
                    } else {
                        crate::serial_println!("    [RSP+{:#04x}] {:#018x} = (unmapped)", i*8, addr);
                    }
                }
                // Dump IRET frame fields
                crate::serial_println!("  RFLAGS={:#018x}", frame.rflags);
            }
            // Walk the RBP-linked frame chain to emit a caller-chain backtrace.
            // RBP is saved at frame[-12] by the ISR push sequence:
            //   frame[-2]=rax … frame[-11]=rbx frame[-12]=rbp (see isr_with_error layout).
            // Per System V AMD64 ABI §3.4.1, with -fno-omit-frame-pointer each
            // frame satisfies [rbp+0]=saved_rbp, [rbp+8]=return_address.
            {
                let base = frame as *const InterruptFrame as *const u64;
                let rbp_at_fault = unsafe { *base.sub(12) };
                let pid = crate::proc::current_pid_lockless();
                let tid = crate::proc::current_tid();
                crate::proc::stack_walk::stack_walk_user(pid, tid, frame.rip, rbp_at_fault);
            }
            // Aliasing-detection diagnostic: emit [FAULT/PHYS] +
            // [FAULT/RIP-CONTENT] so two trials with the same vma_offset
            // can be cross-checked for physical-frame identity.  Different
            // rip_phys at the same vma_offset proves the libxul code page
            // is aliased into multiple address spaces (W196 / W190-H_A).
            // Cite: Intel SDM Vol. 3A §4.10 (paging-structure caches).
            {
                let cr3_now: u64;
                unsafe { core::arch::asm!("mov {}, cr3", out(reg) cr3_now, options(nomem, nostack, preserves_flags)); }
                let pid = crate::proc::current_pid_lockless();
                crate::signal::emit_fault_phys_for_fatal(pid, frame.rip, cr2, cr3_now);
                // D13 (2026-05-22): also dump per-phys provenance for the
                // SysV AMD64 argument registers — the GPRs most likely to
                // hold a user pointer at the moment of fault.  Reads from
                // the ISR push frame (see push order in `isr_with_error!`
                // — frame layout: rsp+128 = InterruptFrame, descending
                // pushes below it).  Offsets below mirror the existing
                // `rbp_at_fault` deref above (frame.sub(12)).
                //
                // SAFETY: the ISR stub guarantees the GPR pushes occupy
                // the 16 u64 slots immediately below `frame` (see the
                // `isr_with_error!` macro definition lower in this file).
                // Reads are 8-byte aligned and within the kernel stack
                // page we are executing on.
                #[cfg(feature = "firefox-test-core")]
                {
                    let base = frame as *const InterruptFrame as *const u64;
                    let rdx = unsafe { *base.sub(4) };
                    let rsi = unsafe { *base.sub(5) };
                    let rdi = unsafe { *base.sub(6) };
                    let r8  = unsafe { *base.sub(7) };
                    let r9  = unsafe { *base.sub(8) };
                    let rcx = unsafe { *base.sub(3) };
                    crate::signal::emit_fault_gpr_phys_for_fatal(
                        pid, cr3_now,
                        &[("rdi", rdi), ("rsi", rsi), ("rdx", rdx),
                          ("rcx", rcx), ("r8", r8), ("r9", r9)],
                    );
                }
                // PSE 2026-05-20: full VMA enumeration to anchor PIE-ASLR
                // bases (libxul, ld-musl, anonymous JIT) at fatal-user-#PF
                // time.  Bounded 4 dumps/boot; see `mm::vma_dump`.
                #[cfg(feature = "vma-dump-on-gp")]
                crate::mm::vma_dump::dump_for_fault(pid, cr3_now);
            }
            // POSIX signal(7): the default action for SIGSEGV is "terminate
            // the process (core dump)" — the entire thread group, not just
            // the faulting thread.  Calling exit_thread would leave sibling
            // threads parked on the dead thread's condvars / semaphores /
            // futexes indefinitely.  Use exit_group so the whole thread
            // group is torn down.
            //
            // Invalidate the per-CPU saved-syscall-frame pointer first: we
            // did NOT pass through `syscall_entry`, so any value still
            // sitting in `frame_rsp` belongs to a prior syscall on this CPU
            // and points at kernel memory that has since been reused.  The
            // firefox-test diagnostic dump inside `exit_group` reads that
            // slot via `syscall::get_user_rsp_rbp()`; without this clear
            // the deref produced a KERNEL_PAGE_FAULT bugcheck (W86).
            crate::syscall::invalidate_syscall_frame();
            crate::proc::exit_group_signaled(crate::signal::SIGSEGV, -11i64);
        }

        // Kernel-mode page fault → bugcheck (structured crash report).
        // See companion `dump_for_kernel_trap` call near the #GP/UNEXPECTED
        // bugcheck below for the W215 axis-N producer/consumer probe.
        #[cfg(feature = "kernel-gp-trap-diag")]
        crate::ke::gp_trap_diag::dump_for_kernel_trap(
            14, frame.rip, frame.rsp, error_code,
        );
        // W215 task#23: classify the RIP page and the `cr2` data page before we
        // bugcheck, extending the Ring-3 `[W215/VERDICT]` coverage to a
        // kernel-mode `#PF` (a `cr2` pointing at a corrupted-but-live kernel
        // structure gets a real in-place-vs-recycle verdict). The emit is
        // lock-free / no-alloc / no-`PROCESS_TABLE` and bounds its page walk
        // against the direct map, so it can never hang or nested-fault before
        // the bugcheck banner (see `w215_diag::emit_kernel_fatal_verdict`).
        #[cfg(feature = "firefox-test-core")]
        {
            let cr3_now: u64;
            unsafe {
                core::arch::asm!("mov {}, cr3", out(reg) cr3_now,
                    options(nomem, nostack, preserves_flags));
            }
            crate::mm::w215_diag::emit_kernel_fatal_verdict(14, frame.rip, cr2, cr3_now);
        }
        crate::ke::bugcheck::ke_bugcheck(
            crate::ke::bugcheck::BUGCHECK_KERNEL_PAGE_FAULT,
            cr2,             // P1: fault address
            error_code,      // P2: error code
            frame.rip,       // P3: instruction that faulted
            frame.rsp,       // P4: stack pointer at fault
        );
    }

    // Enable interrupts early for Ring 3 exceptions so serial_println! can acquire
    // the SERIAL mutex without deadlocking (BSP may hold it during ELF loading).
    // For kernel-mode exceptions we keep interrupts disabled until halt.
    if frame.cs & 3 == 3 {
        crate::hal::enable_interrupts();
    }

    crate::serial_println!(
        "\n!!! Exception #{}: {} (error_code=0x{:x}) cpu={} tid={}",
        vector,
        name,
        error_code,
        crate::arch::x86_64::apic::cpu_index(),
        crate::proc::current_tid(),
    );
    crate::serial_println!("  RIP: 0x{:016x}", frame.rip);
    crate::serial_println!("  CS:  0x{:04x}", frame.cs);
    crate::serial_println!("  RFLAGS: 0x{:016x}", frame.rflags);
    crate::serial_println!("  RSP: 0x{:016x}", frame.rsp);
    crate::serial_println!("  SS:  0x{:04x}", frame.ss);

    // Double Fault diagnostics: print TSS.RSP[0] and per_cpu.kernel_rsp
    // to identify whether the corruption is in the TSS or SYSCALL path.
    if vector == 8 {
        let tss_rsp0 = unsafe { crate::arch::x86_64::gdt::read_tss_rsp0() };
        let kern_rsp = crate::syscall::get_current_kernel_rsp();
        crate::serial_println!("  TSS.RSP[0]={:#x}  per_cpu.kernel_rsp={:#x}", tss_rsp0, kern_rsp);
    }

    if vector == 3 {
        // Breakpoint — continue execution
        return;
    }

    // If the fault came from Ring 3, kill the process instead of halting
    if frame.cs & 3 == 3 {
        // Print all 16 saved GPRs from ISR stack for debugging.
        // See isr_with_error / isr_no_error macro comments for the full stack layout.
        // frame[-1]=error_code, frame[-2]=rax, ..., frame[-16]=r15
        let base = frame as *const InterruptFrame as *const u64;
        let (rax, rcx, rdx, rsi, rdi, r8,
             r9, r10, r11, rbx, rbp, r12, r13, r14, r15) = unsafe {
            (
                *base.sub(2),   // RAX
                *base.sub(3),   // RCX
                *base.sub(4),   // RDX
                *base.sub(5),   // RSI
                *base.sub(6),   // RDI
                *base.sub(7),   // R8
                *base.sub(8),   // R9
                *base.sub(9),   // R10
                *base.sub(10),  // R11
                *base.sub(11),  // RBX
                *base.sub(12),  // RBP
                *base.sub(13),  // R12
                *base.sub(14),  // R13
                *base.sub(15),  // R14
                *base.sub(16),  // R15
            )
        };
        crate::serial_println!(
            "  [exc/regs] rax={:#018x} rcx={:#018x} rdx={:#018x} rsi={:#018x}",
            rax, rcx, rdx, rsi);
        crate::serial_println!(
            "  [exc/regs] rdi={:#018x} r8 ={:#018x} r9 ={:#018x} r10={:#018x}",
            rdi, r8, r9, r10);
        crate::serial_println!(
            "  [exc/regs] r11={:#018x} rbx={:#018x} rbp={:#018x} r12={:#018x}",
            r11, rbx, rbp, r12);
        crate::serial_println!(
            "  [exc/regs] r13={:#018x} r14={:#018x} r15={:#018x}",
            r13, r14, r15);
        crate::serial_println!("  Killing user process (exception in Ring 3)");

        // For Ring-3 #UD (vector 6) emit three diagnostic lines:
        //
        //   [UD/VMA]       — VMA range + ELF virtual address for addr2line
        //   [UD/RIP-BYTES] — 16 bytes at RIP (distinguishes ud2/vtable/garbage)
        //   [UD/RDI-BYTES] — 64 bytes at RDI (C++ `this` pointer; vtable at [0])
        //
        // Together the three lines let an investigator run addr2line directly on
        // `vaddr_in_elf` without offline arithmetic, identify whether the fault
        // is a `ud2` (0f 0b) macro, a vtable dispatch (48 8b 07 ff 60 XX), or a
        // mid-instruction jump to garbage, and inspect the object header for
        // heap-corruption signatures (0xe2e2..., 0xdeadbeef, NUL pad, etc.).
        //
        // Lock ordering: PROCESS_TABLE is not held on any path that delivers a
        // Ring-3 #UD; the snapshot and byte reads are done before the lock is
        // dropped and before invalidate_syscall_frame / exit_group.
        //
        // RIP/RDI reads use virt_to_phys_in + PHYS_OFF — the same safe-user-read
        // pattern used elsewhere in this file.  A non-canonical or unmapped
        // address emits `unmapped_or_fault` rather than panicking.
        if vector == 6 {
            // Read current CR3 for user page-table walks.
            let ud_cr3: u64;
            unsafe { core::arch::asm!("mov {}, cr3", out(reg) ud_cr3, options(nomem, nostack)); }

            let rip = frame.rip;
            let pid = crate::proc::current_pid_lockless();
            let tid = crate::proc::current_tid();
            // CLONE_VM-aware lookup: falls through to the parent's VmSpace
            // for a vfork / posix_spawn child whose own bookkeeping is None
            // by design (see `clone(2)` "CLONE_VM").  Returns owned data so
            // PROCESS_TABLE is released before the prints.
            let hit = crate::proc::find_vma_with_parent_fallback(pid, rip);
            match hit {
                Some(v) => {
                    let file_name = if v.file_backed { v.name } else { "<anon>" };
                    let offset_in_vma  = rip - v.vma_base;
                    let offset_in_file = if v.file_backed {
                        v.file_offset + offset_in_vma
                    } else {
                        0
                    };
                    // vaddr_in_elf: the link-time ELF virtual address, i.e. the
                    // value addr2line expects.  Defined by ELF-64 §3 (Program
                    // Loading): for each PT_LOAD segment, runtime_va - bias =
                    // p_vaddr, and file_offset = p_offset + (runtime_va - bias -
                    // p_vaddr + p_offset_page).  The delta encodes
                    // (p_vaddr_page - p_offset_page) which is constant for the
                    // segment.
                    let suffix = if v.inherited { " inherited_from_parent=1" } else { "" };
                    if v.file_backed && v.elf_load_delta != 0 {
                        let vaddr_in_elf = offset_in_file.wrapping_add(v.elf_load_delta);
                        crate::serial_println!(
                            "[UD/VMA] pid={} tid={} rip={:#x} vma_base={:#x} vma_end={:#x} \
                             file={} offset_in_file={:#x} offset_in_vma={:#x} vaddr_in_elf={:#x}{}",
                            pid, tid, rip, v.vma_base, v.vma_end,
                            file_name, offset_in_file, offset_in_vma, vaddr_in_elf, suffix,
                        );
                    } else {
                        crate::serial_println!(
                            "[UD/VMA] pid={} tid={} rip={:#x} vma_base={:#x} vma_end={:#x} \
                             file={} offset_in_file={:#x} offset_in_vma={:#x}{}",
                            pid, tid, rip, v.vma_base, v.vma_end,
                            file_name, offset_in_file, offset_in_vma, suffix,
                        );
                    }
                }
                None => {
                    crate::serial_println!(
                        "[UD/VMA] pid={} tid={} rip={:#x} no_vma_match=1",
                        pid, tid, rip,
                    );
                }
            }
            // PROCESS_TABLE was released by find_vma_with_parent_fallback
            // before it returned; subsequent work uses ud_cr3 directly.

            // ── [UD/RIP-BYTES]: 16 bytes at RIP ────────────────────────────────
            // Allows instant classification:
            //   0f 0b      → ud2 (MOZ_CRASH / MOZ_RELEASE_ASSERT macro)
            //   48 8b 07 ff 60 XX → vtable slot XX/8 indirect call (C++ vtable dispatch)
            //   other      → mid-instruction jump-to-garbage / stack smash / etc.
            //
            // Intel SDM Vol 2B §4.3: UD2 encoding is 0F 0B.
            {
                const N: usize = 16;
                const PHYS_OFF: u64 = 0xFFFF_8000_0000_0000;
                const KERNEL_BASE: u64 = 0x0000_8000_0000_0000;

                if rip < KERNEL_BASE {
                    let mut buf = [0u8; N];
                    let mut got = 0usize;
                    for i in 0..N {
                        let va = rip.wrapping_add(i as u64);
                        if va >= KERNEL_BASE { break; }
                        match crate::mm::vmm::virt_to_phys_in(ud_cr3, va) {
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
                        // Format as space-separated hex pairs (e.g. "0f 0b 66 2e").
                        let mut hex = [0u8; N * 3];
                        const HEX: &[u8] = b"0123456789abcdef";
                        for i in 0..got {
                            hex[i * 3]     = HEX[(buf[i] >> 4) as usize];
                            hex[i * 3 + 1] = HEX[(buf[i] & 0xF) as usize];
                            hex[i * 3 + 2] = b' ';
                        }
                        // SAFETY: hex contains only ASCII bytes from HEX + spaces.
                        let hex_str = unsafe {
                            core::str::from_utf8_unchecked(&hex[..got * 3 - 1])
                        };
                        crate::serial_println!(
                            "[UD/RIP-BYTES] rip={:#x} bytes={}",
                            rip, hex_str,
                        );
                    } else {
                        crate::serial_println!(
                            "[UD/RIP-BYTES] rip={:#x} unmapped_or_fault",
                            rip,
                        );
                    }
                }
            }

            // ── [UD/RDI-BYTES]: 64 bytes at RDI ────────────────────────────────
            // x86_64 System V ABI §3.2.3: the first integer/pointer argument
            // (and the C++ implicit `this` pointer for member functions) is
            // passed in %rdi.  The vtable pointer of a polymorphic C++ object
            // lives at offset 0 of `this`, so the first 8 bytes give the vtable
            // address.  The remaining bytes expose object fields that may show
            // heap-corruption patterns (0xe2e2…, 0xdeadbeef, ASCII slop).
            {
                const N: usize = 64;
                const PHYS_OFF: u64 = 0xFFFF_8000_0000_0000;
                const KERNEL_BASE: u64 = 0x0000_8000_0000_0000;

                if rdi < KERNEL_BASE && rdi != 0 {
                    let mut buf = [0u8; N];
                    let mut got = 0usize;
                    for i in 0..N {
                        let va = rdi.wrapping_add(i as u64);
                        if va >= KERNEL_BASE { break; }
                        match crate::mm::vmm::virt_to_phys_in(ud_cr3, va) {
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
                        // Emit as four lines of 16 hex pairs each for readability.
                        const HEX: &[u8] = b"0123456789abcdef";
                        let rows = (got + 15) / 16;
                        for row in 0..rows {
                            let start = row * 16;
                            let end   = (start + 16).min(got);
                            let mut hex = [0u8; 16 * 3];
                            let row_len = end - start;
                            for i in 0..row_len {
                                hex[i * 3]     = HEX[(buf[start + i] >> 4) as usize];
                                hex[i * 3 + 1] = HEX[(buf[start + i] & 0xF) as usize];
                                hex[i * 3 + 2] = b' ';
                            }
                            let hex_str = unsafe {
                                core::str::from_utf8_unchecked(&hex[..row_len * 3 - 1])
                            };
                            crate::serial_println!(
                                "[UD/RDI-BYTES] rdi={:#x} off={:#x} bytes={}",
                                rdi, start, hex_str,
                            );
                        }
                    } else {
                        crate::serial_println!(
                            "[UD/RDI-BYTES] rdi={:#x} unmapped_or_fault",
                            rdi,
                        );
                    }
                } else if rdi == 0 {
                    crate::serial_println!("[UD/RDI-BYTES] rdi=0x0 null_this_pointer");
                } else {
                    crate::serial_println!(
                        "[UD/RDI-BYTES] rdi={:#x} kernel_address_skip",
                        rdi,
                    );
                }
            }
        }

        // Walk the RBP-linked frame chain to emit a caller-chain backtrace
        // before tearing down the process.  RBP is at frame[-12] in the
        // ISR push sequence (see isr_with_error / isr_no_error layout).
        // Per System V AMD64 ABI §3.4.1, with -fno-omit-frame-pointer each
        // frame satisfies [rbp+0]=saved_rbp, [rbp+8]=return_address.
        {
            let base = frame as *const InterruptFrame as *const u64;
            let rbp_at_fault = unsafe { *base.sub(12) };
            let pid = crate::proc::current_pid_lockless();
            let tid = crate::proc::current_tid();
            crate::proc::stack_walk::stack_walk_user(pid, tid, frame.rip, rbp_at_fault);
        }
        // Aliasing-detection diagnostic: emit [FAULT/PHYS] +
        // [FAULT/RIP-CONTENT] for fatal #UD/#GP/#AC so the same mismatch
        // test that applies to fatal #PF (Ring-3 SIGSEGV path above) also
        // covers exceptions whose terminal cause may be aliased text bytes
        // misinterpreted as opcodes.  cr2 has no meaning for non-#PF
        // vectors here, so pass 0.  Cite: Intel SDM Vol. 3A §4.10.
        {
            let cr3_now: u64;
            unsafe { core::arch::asm!("mov {}, cr3", out(reg) cr3_now, options(nomem, nostack, preserves_flags)); }
            let pid = crate::proc::current_pid_lockless();
            crate::signal::emit_fault_phys_for_fatal(pid, frame.rip, 0, cr3_now);
            // D13 (2026-05-22): mirror the user-#PF site — dump per-phys
            // provenance for the SysV AMD64 argument registers.  A #UD on
            // a `call [rdi]` through a freed vtable is named by the
            // FREE-shadow on `rdi`'s page just as well here as it would be
            // at the corresponding #PF.  See SysV AMD64 ABI §3.2.3.
            #[cfg(feature = "firefox-test-core")]
            {
                let base = frame as *const InterruptFrame as *const u64;
                let rdx = unsafe { *base.sub(4) };
                let rsi = unsafe { *base.sub(5) };
                let rdi = unsafe { *base.sub(6) };
                let r8  = unsafe { *base.sub(7) };
                let r9  = unsafe { *base.sub(8) };
                let rcx = unsafe { *base.sub(3) };
                crate::signal::emit_fault_gpr_phys_for_fatal(
                    pid, cr3_now,
                    &[("rdi", rdi), ("rsi", rsi), ("rdx", rdx),
                      ("rcx", rcx), ("r8", r8), ("r9", r9)],
                );
            }
            // PSE 2026-05-20: full VMA enumeration to anchor PIE-ASLR
            // bases (libxul, ld-musl, anonymous JIT) at fatal-user-#UD /
            // #GP / #AC time.  Bounded 4 dumps/boot; see `mm::vma_dump`.
            #[cfg(feature = "vma-dump-on-gp")]
            crate::mm::vma_dump::dump_for_fault(pid, cr3_now);
        }
        // POSIX signal(7): synchronous fatal CPU exceptions in user mode
        // (#DE → SIGFPE, #UD → SIGILL, #DF / #SS / #GP / #AC / #MC → SIGBUS|SIGSEGV)
        // default to thread-group termination.  Calling exit_thread would
        // leave sibling threads in the same process parked on condvars,
        // semaphores, or futexes that the dead thread was meant to signal.
        //
        // Invalidate the per-CPU saved-syscall-frame pointer first.  See
        // the matching call in the user-mode #PF SIGSEGV path above for
        // the full rationale: `exit_group`'s firefox-test diagnostic dump
        // reads `syscall::PER_CPU_SYSCALL[cpu].frame_rsp` which was set
        // by a prior syscall and now aliases freed-or-overwritten kernel
        // memory.  Without the clear, the dump's raw deref produced a
        // KERNEL_PAGE_FAULT bugcheck under firefox-test (W86).
        crate::syscall::invalidate_syscall_frame();
        // exit_code keeps the raw vector (kernel diagnostics key on it); the
        // wait status reports the signal the fault maps to.
        crate::proc::exit_group_signaled(
            crate::signal::signal_for_fault_vector(vector as u64),
            -(vector as i64),
        );
    }

    // Fatal kernel exception → bugcheck.  Deliberately no exception-table
    // lookup for #GP: the user-access API range-checks the user operand to
    // the canonical user half first, so a #GP at a user-access instruction
    // can only come from its kernel operand (see `arch::x86_64::uaccess`).
    let bugcode = if vector == 8 {
        crate::ke::bugcheck::BUGCHECK_DOUBLE_FAULT
    } else if vector == 13 {
        crate::ke::bugcheck::BUGCHECK_KERNEL_GPF
    } else {
        crate::ke::bugcheck::BUGCHECK_UNEXPECTED_TRAP
    };
    // Producer/consumer probe for the W215 axis-N continuation:
    // kernel-mode #GP/#PF with a low (< 0x10000) RIP shortly after a sibling
    // thread's CLEARTID/FUTEX_WAKE_EXIT.  See `ke::gp_trap_diag` for the
    // gate semantics and the framing-falsifier observable.  Diagnostic-only,
    // bounded emission, feature-gated.
    #[cfg(feature = "kernel-gp-trap-diag")]
    crate::ke::gp_trap_diag::dump_for_kernel_trap(
        vector, frame.rip, frame.rsp, error_code,
    );
    // W215 task#23: classify the RIP page before we bugcheck, extending the
    // Ring-3 `[W215/VERDICT]` coverage to kernel-mode fatal exceptions
    // (#DF/#GP/#UD/…). `cr2` is meaningless for non-#PF vectors (Intel SDM
    // Vol. 3A §6.15), so pass 0 — the emit records an explicit "no CR2 data
    // datum" breadcrumb rather than a silent nothing, and classifies the RIP
    // page. NOTE: for a `#DF` (vector 8) the corruptor is a pointer-slot
    // writer, not a content frame, so the RIP-page verdict names the (valid)
    // code page only; naming that writer needs a hardware watchpoint. The emit
    // is lock-free / no-alloc and bounds its walk (see
    // `w215_diag::emit_kernel_fatal_verdict`).
    #[cfg(feature = "firefox-test-core")]
    {
        let cr3_now: u64;
        unsafe {
            core::arch::asm!("mov {}, cr3", out(reg) cr3_now,
                options(nomem, nostack, preserves_flags));
        }
        crate::mm::w215_diag::emit_kernel_fatal_verdict(vector, frame.rip, 0, cr3_now);
    }
    crate::ke::bugcheck::ke_bugcheck(
        bugcode,
        vector as u64,      // P1: exception vector
        error_code as u64,  // P2: error code
        frame.rip,          // P3: RIP
        frame.rsp,          // P4: RSP
    );
}

/// Re-validate that the VMA covering `faulting_addr` STILL describes the same
/// file backing captured before a demand-page allocation/I/O, returning the
/// generation observed at the moment of confirmation.
///
/// `VmSpace::generation` is a COARSE whole-address-space sequence: it advances
/// on ANY VMA mutation anywhere in the process — a sibling thread's unrelated
/// `mmap`/`mprotect`/stack growth, a `clone` spawning a worker thread — not
/// only on a change to the faulting VMA.  The demand-page install path samples
/// this counter before its allocation/copy and re-checks it before installing
/// the PTE, so that a concurrent `MAP_FIXED`/`munmap` that replaced the
/// faulting VMA cannot make us install old-file content at a VA whose backing
/// has changed (the MAP_PRIVATE anti-aliasing guarantee).
///
/// A bare "generation moved → abort" however false-aborts a perfectly valid
/// demand-page whenever it merely races a concurrent *unrelated* mapping.
/// Because an aborted demand-page returns `false` from [`handle_page_fault`]
/// (which delivers a fatal SIGSEGV — there is no re-fault path), that
/// false-abort kills the process.  Under SMP, with a thread pool spawning
/// (each `clone` mmaps a stack + TLS = a generation bump) concurrently with a
/// loader relocation sweep, the window is hit deterministically.
///
/// This helper turns the coarse check into a precise one on the slow
/// (mismatch) path: it re-confirms the specific `(mount, inode, offset, base,
/// end)` tuple under PROCESS_TABLE and returns `Some(generation)` if the VMA
/// is unchanged (the caller may resync its baseline to the returned value and
/// proceed — the bump was unrelated), or `None` if the VMA was removed or
/// replaced (the caller must abort to preserve the anti-aliasing guarantee).
///
/// Lock ordering: takes PROCESS_TABLE only (top of order); callers hold no
/// other lock at the call sites.  Intel SDM Vol. 3A §8.2.3: the Acquire load
/// pairs with the Release generation bump performed by the VMA mutators.
/// True iff `v` is a file-backed VMA whose identity exactly matches the
/// captured `(mount_idx, inode, file_base_offset, base, end)` tuple.  This is
/// the precise W216 anti-aliasing invariant: a demand-page install may proceed
/// only against the same file region it read content for.  Extracted as a pure
/// predicate so it is unit-testable without a live process / page table.
pub(crate) fn file_vma_identity_matches(
    v: &crate::mm::vma::VmArea,
    mount_idx: usize,
    inode: u64,
    file_base_offset: u64,
    vma_base: u64,
    vma_end: u64,
) -> bool {
    matches!(&v.backing,
        crate::mm::vma::VmBacking::File {
            mount_idx: m, inode: ino, offset: o, ..
        } if *m == mount_idx && *ino == inode && *o == file_base_offset)
    && v.base == vma_base
    && v.base + v.length == vma_end
}

fn revalidate_file_vma_generation(
    pid: u64,
    cr3: u64,
    faulting_addr: u64,
    mount_idx: usize,
    inode: u64,
    file_base_offset: u64,
    vma_base: u64,
    vma_end: u64,
) -> Option<u64> {
    let _pt_mark = crate::proc::mark_process_table_held();
    let procs = crate::proc::PROCESS_TABLE.lock();
    let vs = crate::proc::address_space_at(&procs, pid, cr3)?;
    let gen = vs.generation.load(core::sync::atomic::Ordering::Acquire);
    let still_ours = vs.find_vma(faulting_addr)
        .map(|v| file_vma_identity_matches(
            v, mount_idx, inode, file_base_offset, vma_base, vma_end))
        .unwrap_or(false);
    if still_ours { Some(gen) } else { None }
}

/// True iff `v` is an anonymous VMA whose extent exactly matches the captured
/// `(base, end)` pair.  The anonymous counterpart of
/// [`file_vma_identity_matches`]: an anonymous mapping has no file identity, so
/// "same mapping" is decided by backing kind, exact extent, AND protection.
/// Extracted as a pure predicate so it is unit-testable without a live process
/// / page table.
///
/// `prot` is part of the identity because the install flags (`vma.to_page_flags`)
/// are derived from it and captured *before* the allocation.  A whole-VMA
/// `mprotect(2)` landing during the release window leaves base/end/backing
/// unchanged, so an extent-only check would pass and the arm would then install
/// stale flags — writable pages for a range just made read-only (a genuine
/// permission violation), or read-only pages for a range just made writable (a
/// needless extra fault).  Treating a `prot` change as a replacement aborts the
/// install; the fault re-evaluates against the current VMA on the next access,
/// where the permission gate (`mm::vma::fault_access_permitted`) decides
/// correctly.  The direction that matters — write-widening RW→RO — cannot be
/// distinguished cheaply from the benign one, so both abort.
pub(crate) fn anon_vma_identity_matches(
    v: &crate::mm::vma::VmArea,
    vma_prot: crate::mm::vma::VmProt,
    vma_base: u64,
    vma_end: u64,
) -> bool {
    matches!(v.backing, crate::mm::vma::VmBacking::Anonymous)
        && v.prot == vma_prot
        && v.base == vma_base
        && v.base + v.length == vma_end
}

/// Install `phys`, a frame nobody else has, as the private page at `page_addr`,
/// unless another CPU has mapped one there meanwhile; then `phys` is freed and the
/// access runs again on the other one.  Returns whether `phys` was installed.
///
/// The entry's reference is counted before the entry can be seen: from then on a
/// fork may share the frame (POSIX.1-2017 fork()), and adds its own reference to
/// the count that it finds.
fn install_private_frame(cr3: u64, page_addr: u64, page_flags: u64, phys: u64) -> bool {
    use crate::mm::refcount::{page_ref_dec, page_ref_set};
    page_ref_set(phys, 1);
    let installed = crate::mm::vmm::map_page_in_if_absent(cr3, page_addr, phys, page_flags);
    if !installed {
        let _ = page_ref_dec(phys);
        crate::mm::pmm::free_page(phys);
    }
    crate::mm::vmm::invlpg(page_addr);
    installed
}

/// Re-confirm, under a fresh `PROCESS_TABLE` acquisition, that the anonymous
/// VMA an in-flight demand-page allocation was made for is still the same
/// mapping — the anonymous counterpart of [`revalidate_file_vma_generation`].
///
/// The anonymous demand-fault arm releases `PROCESS_TABLE` across its
/// `alloc_page` (so that an exhausted allocator can actually reach the OOM
/// killer — see the arm's own comment), which opens the same window the
/// file-backed arm has always had across its I/O: a sibling CPU running
/// `sys_munmap` / `MAP_FIXED` Phase 2b / `MADV_DONTNEED` can remove or replace
/// the VMA while the frame is being allocated and zeroed.  Installing into a
/// mapping that no longer exists would leak a frame into a dead address range,
/// so the install is gated on this re-check.
///
/// Returns `Some(generation)` when the mapping is unchanged and the caller may
/// install, or `None` when it was removed or replaced and the caller must free
/// its frame and abort.  Testing identity directly is strictly more precise
/// than comparing the `VmSpace` generation: the generation bumps on *any*
/// address-space mutation, so an unrelated sibling `mmap` (a thread pool
/// spawning worker stacks) would otherwise abort a perfectly good fault and
/// deliver a spurious SIGSEGV.
///
/// Lock ordering: takes `PROCESS_TABLE` only (top of order); the caller holds
/// no lock at the call site.  The acquire drains this CPU's incoming
/// TLB-shootdown slot while it spins, because the caller runs on an interrupt
/// gate with IF=0 and must not present as dead weight to a peer's shootdown
/// (Intel SDM Vol. 3A §6.8.1/§6.12.1; see `proc::lock_process_table_draining`).
/// Intel SDM Vol. 3A §8.2.3: the Acquire load pairs with the Release
/// generation bump performed by the VMA mutators.
/// Zero a freshly-allocated frame and publish it as the anonymous mapping for
/// `page_addr`, backing out cleanly if a sibling CPU won the same fault.
///
/// Shared by both allocation paths of the anonymous demand-fault arm (the fast
/// path that keeps `PROCESS_TABLE` held, and the exhaustion path that releases
/// it), which differ only in how they obtain the frame and re-validate the VMA.
/// Takes only `Copy` scalars, so it is callable with or without the process
/// table held.  Returns `true` in both the won and lost cases: the fault is
/// resolved either way, since a lost race means the winner's mapping is
/// already live at this VA.
///
/// # The aliasing hazard this closes
///
/// Anti-aliasing re-check (POSIX mmap(2) demand paging; Intel SDM Vol. 3A
/// §4.10.4.3 "Optional Invalidation").  On a shared address space (CLONE_VM /
/// vfork — multiple threads on one CR3, one per logical processor), two CPUs
/// can take a not-present `#PF` on the SAME anonymous VA at the same time.  The
/// hardware page-fault error code the arm branched on was latched at fault
/// time; by the time this install runs the *other* CPU may already have
/// allocated a frame and written the PTE.  Installing our own freshly-zeroed
/// frame now would overwrite the winner's PTE with a DIFFERENT physical frame,
/// leaving the winning CPU's TLB caching the first frame while the page table
/// points at the second — a single VA backed by two frames.  A subsequent store
/// by the loser's thread (e.g. a release-store to a shared control word) lands
/// on the second frame, but the winner keeps reading the first through its
/// stale TLB entry, so the store is never observed: a silent cross-CPU
/// store-visibility failure on the shared stack page.
///
/// `map_page_in_if_absent` performs the install atomically-with-present-check
/// under `VMM_LOCK`, writing nothing if a sibling already published a PTE for
/// this VA.  This is the standard demand-paging re-validation: re-check the PTE
/// under the page-table lock immediately before writing it, and discard the
/// loser's frame rather than aliasing the mapping.  The file-backed readahead
/// arm carries the same back-out.
fn install_anon_frame(cr3: u64, page_addr: u64, page_flags: u64, phys: u64) -> bool {
    const PHYS_OFF: u64 = 0xFFFF_8000_0000_0000;
    // Zero before publishing: the frame may carry another process's data, and
    // POSIX mmap(2) requires MAP_ANONYMOUS pages to read as zero.
    unsafe {
        core::ptr::write_bytes(
            (PHYS_OFF + phys) as *mut u8, 0, crate::mm::pmm::PAGE_SIZE);
    }
    if install_private_frame(cr3, page_addr, page_flags, phys) { return true; }
    // Lost the race: a sibling CPU already mapped this VA, and our frame is freed.
    #[cfg(feature = "firefox-test-core")]
    {
        static RACE: core::sync::atomic::AtomicU64 =
            core::sync::atomic::AtomicU64::new(0);
        let n = RACE.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        if n < 10 || n % 500 == 0 {
            crate::serial_println!(
                "[PF/anon-race] #{} addr={:#x} sibling already mapped — \
                 dropping our frame {:#x}",
                n, page_addr, phys);
        }
    }
    true
}

/// True when the present 4 KiB entry `pte`, read for `page_addr`, may be treated
/// as a VMA-less copy-on-write orphan by the write-fault arm of
/// [`handle_page_fault`].  The caller has ruled out a large page.
///
/// The only such page fork creates is an ordinary 4 KiB user leaf that
/// `VmSpace::clone_for_fork` write-protected, so require exactly that: an
/// entry with U/S = 1 (Intel SDM Vol. 3A §4.6) that is not a leaf of the
/// kernel's low 1:1 identity map.  Anything else has no claim to become
/// user-writable on a write fault.
///
/// The entry must also not map one of the kernel's system-wide read-only user
/// frames (see [`crate::mm::vma::is_global_shared_user_frame`]).  Those are installed without
/// a VMA or outside page-reference accounting, so neither the absence of a
/// VMA nor their reference count says anything about who else maps them: a
/// count of 1 on one of them is not sole ownership, and copying one away
/// would drop a reference this address space never took.  A store to one is
/// a store to a read-only special mapping and gets SIGSEGV.
fn orphan_leaf_ok(pte: u64, page_addr: u64) -> bool {
    let phys = pte & crate::mm::vmm::ADDR_MASK;
    pte & crate::mm::vmm::PAGE_USER != 0
        && !crate::mm::vmm::is_identity_map_phys(page_addr, phys)
        && !crate::mm::vma::is_global_shared_user_frame(phys)
}

fn revalidate_anon_vma_generation(
    pid: u64,
    faulting_addr: u64,
    cr3: u64,
    vma_prot: crate::mm::vma::VmProt,
    vma_base: u64,
    vma_end: u64,
) -> Option<u64> {
    let _pt_mark = crate::proc::mark_process_table_held();
    let procs = crate::proc::lock_process_table_draining();
    // Re-confirm the address space itself has not been swapped out from under
    // the captured `cr3` (a concurrent `execve` on a sibling thread replaces the
    // whole `VmSpace`).  Installing into the pre-release `cr3` after such a swap
    // would publish a PTE into a page table no thread of this process still
    // runs on.  `page_addr` and `cr3` were captured together before the release,
    // so they must still describe the same live space here.
    let vs = crate::proc::address_space_at(&procs, pid, cr3)?;
    let gen = vs.generation.load(core::sync::atomic::Ordering::Acquire);
    let still_ours = vs.find_vma(faulting_addr)
        .map(|v| anon_vma_identity_matches(v, vma_prot, vma_base, vma_end))
        .unwrap_or(false);
    if still_ours { Some(gen) } else { None }
}

/// Test-only seam around the page-fault handler's read of the entry it decides
/// on.  A test installs a callback that changes the entry at `page_addr` just
/// before the read (`after_read` false) or between the read and the store that
/// follows from it (`after_read` true), as another CPU can.  It is called for
/// every present-page fault that gets that far, with interrupts disabled and
/// `PROCESS_TABLE` held, so it must filter by address space and take no lock
/// but those of the entry writers in `mm::vmm`.
#[cfg(feature = "test-mode")]
pub(crate) mod fault_entry_test_hook {
    use core::sync::atomic::{AtomicUsize, Ordering};
    static HOOK: AtomicUsize = AtomicUsize::new(0);

    /// Install `f(after_read, cr3, page_addr)`.
    pub fn set(f: fn(bool, u64, u64)) {
        HOOK.store(f as usize, Ordering::SeqCst);
    }
    pub fn clear() {
        HOOK.store(0, Ordering::SeqCst);
    }
    pub(super) fn fire(after_read: bool, cr3: u64, page_addr: u64) {
        let f = HOOK.load(Ordering::SeqCst);
        if f != 0 {
            let f: fn(bool, u64, u64) = unsafe { core::mem::transmute(f) };
            f(after_read, cr3, page_addr);
        }
    }
}

/// Attempt to handle a page fault.
///
/// Returns `true` if the fault was successfully resolved (demand-paging, CoW),
/// `false` if it's a genuine fault that should kill the process or panic.
///
/// # Error code bits
/// - Bit 0: Present (1 = protection violation, 0 = not-present)
/// - Bit 1: Write (1 = write, 0 = read)
/// - Bit 2: User (1 = user mode, 0 = kernel mode)
/// - Bit 4: Instruction fetch
fn handle_page_fault(faulting_addr: u64, error_code: u64, frame: &mut InterruptFrame) -> bool {
    PAGE_FAULT_TOTAL.fetch_add(1, Ordering::Relaxed);
    // Per-process PF counter.  Lockless: takes neither THREAD_TABLE nor
    // PROCESS_TABLE; one bounds-check + one Acquire load + one Relaxed
    // bump in the live-PID path.  Safe from interrupt context.
    {
        let _pf_pid = crate::proc::current_pid_lockless();
        if _pf_pid >= 1 {
            crate::proc::proc_metrics::bump_page_fault(_pf_pid);
        }
    }
    let is_present = error_code & 1 != 0;
    let is_write = error_code & 2 != 0;
    let is_user = error_code & 4 != 0;

    // === Kernel half: never resolved here ===
    //
    // Every arm below resolves a fault against the faulting process's user
    // address space (its VMAs and its PML4[0..256] page tables).  An address
    // in the kernel half belongs to no process: it is mapped identically in
    // every address space through the shared PML4[256..512] tables, and those
    // mappings are never demand-paged, copied-on-write or write-protected, so
    // there is nothing here to repair.  Handing such an address to the arms
    // below is actively harmful: the copy-on-write arm would treat a present,
    // read-only kernel entry as a VMA-less CoW orphan and rewrite it as
    // present + writable + user (or, for an address covered by a large page,
    // store a PTE value into the data frame the large page maps).
    //
    // A ring-3 access to a kernel-half (supervisor) page is not stopped by the
    // CPU before this point: it raises #PF with the U/S bit set in the error
    // code (Intel SDM Vol. 3A §4.6 access rights, §4.7 page-fault error code).
    // Returning `false` for it sends the caller down the user-fault path, which
    // delivers SIGSEGV with si_addr = the faulting address (POSIX signal
    // concepts; sigaction(2)) or terminates the thread group — never a
    // bugcheck, since that path is taken whenever the error code's U/S bit is
    // set.  A kernel-mode fault here is a kernel bug and stays fatal.
    if faulting_addr >= crate::syscall::USER_VA_LIMIT {
        // === Kernel Heap Guard Page Detection ===
        //
        // The 4 KiB pages immediately below and above the kernel heap are
        // mapped not-present to catch heap underflow and overflow at the page
        // boundary.  A kernel-mode hit means kernel heap corruption, not a
        // recoverable page fault, so panic loudly.  A user-mode access to the
        // same address is just a wild user pointer into the kernel half and is
        // handled like any other (SIGSEGV), not as heap corruption.
        if !is_user {
            use crate::mm::heap::{heap_guard_below_va, heap_guard_above_va, heap_start, HEAP_SIZE};
            let below = heap_guard_below_va();
            let above = heap_guard_above_va();
            // `heap_start() == 0` means `heap::init()` has not run yet — no
            // guard is installed, so skip the check entirely.
            let base = heap_start();
            if base != 0 {
                let is_below_guard = faulting_addr >= below && faulting_addr < below + 0x1000;
                let is_above_guard = faulting_addr >= above && faulting_addr < above + 0x1000;
                if is_below_guard || is_above_guard {
                    // Do not hold any lock — panic is unrecoverable.
                    panic!(
                        "[KERNEL HEAP GUARD] overflow at {:#x} (heap range: {:#x}..{:#x})",
                        faulting_addr,
                        base as u64,
                        (base + HEAP_SIZE) as u64,
                    );
                }
            }
        }
        return false;
    }

    // Lockless PID lookup: the page-fault handler runs in interrupt context
    // (IF=0 on entry via the interrupt gate).  A kernel-mode #PF can fire
    // while a syscall on the same CPU already holds THREAD_TABLE — taking
    // the lock here would either deadlock the same CPU on its own held lock
    // (spin::Mutex is not reentrant) or, under panic=abort, surface a stuck
    // 0x01 lock byte forever after any earlier panic stranded the guard.
    // The per-CPU PID atomic is updated at every context switch (see
    // proc::set_current_pid) so this read is always current for a non-idle
    // thread.  An idle thread on this CPU (pid=0) has no VmSpace to consult,
    // so we bail out and let the existing PROCESS_TABLE.iter().find() miss
    // path return false.
    let pid = crate::proc::current_pid_lockless();

    // Find the VmSpace that describes the address space this process runs on,
    // by the rule the mapping calls use (`proc::address_space_owner`): its own,
    // or, for a vfork(2)/CLONE_VM child, the one of whichever process owns the
    // page tables.  That need not be the direct parent, which may itself be
    // such a child.  The re-checks below look it up again, because the owner can
    // change meanwhile (`proc::address_space_at`).
    //
    // IF=0 fault-entry acquire: drain incoming shootdowns while spinning so
    // a peer `clone_for_fork` holding PROCESS_TABLE across its CoW shootdown
    // cannot deadlock against us (see `proc::lock_process_table_draining`).
    let _pt_mark = crate::proc::mark_process_table_held();
    let mut procs = crate::proc::lock_process_table_draining();
    let proc = match crate::proc::address_space_owner(&procs, pid) {
        Some(i) => &mut procs[i],
        None => return false,
    };
    let vm_space = match proc.vm_space.as_mut() {
        Some(vs) => vs,
        None => return false,
    };

    let page_addr = crate::mm::vma::page_align_down(faulting_addr);
    let cr3 = vm_space.cr3;

    // === Copy-on-Write (early path): present+write faults must be handled
    // even when the VMA list is incomplete (e.g., fork child whose parent
    // vm_space.areas was stale). Check this before the VMA lookup so that
    // pages CoW'd via clone_for_fork are always writable by their sole owner.
    if is_present && is_write {
        use crate::mm::vmm::{LeafSize, LeafUpgrade, PAGE_PRESENT, PAGE_WRITABLE, PAGE_USER};
        const PHYS_OFF_COW: u64 = 0xFFFF_8000_0000_0000;

        // W216 H_5j-B (unified concurrency): sample VmSpace generation before
        // the CoW copy + install sequence.  A sibling CPU running
        // `sys_munmap` / `MAP_FIXED` Phase 2b / `MADV_DONTNEED` /
        // `clone_for_fork` can mutate the address space — and free `old_phys`
        // — while we are mid-copy.  Re-checking the generation immediately
        // before the install ensures we abort instead of installing a PTE
        // pointing at a frame the sibling has just queued for free.  See
        // `VmSpace::generation` doc-comment.
        let gen_at_start = vm_space.generation.load(core::sync::atomic::Ordering::Acquire);

        // Read the entry once, and decide everything below on this one value.
        // No lock that its writers use is held, so it may be out of date
        // already: each store below is made only if the entry is still the one
        // read here, and otherwise the access is retried.
        #[cfg(feature = "test-mode")]
        fault_entry_test_hook::fire(false, cr3, page_addr);
        let leaf = crate::mm::vmm::read_leaf(cr3, page_addr);
        #[cfg(feature = "test-mode")]
        fault_entry_test_hook::fire(true, cr3, page_addr);

        // Determine page flags from the VMA if available; fall back to RW|User
        // for pages with no registered VMA (orphaned CoW pages after fork).
        //
        // `is_shared_writable` distinguishes a MAP_SHARED writable mapping from
        // a MAP_PRIVATE one.  Copy-on-write is correct ONLY for private
        // mappings: per POSIX mmap(2), a store through a MAP_SHARED mapping
        // "shall be visible in all mappings of the same region" and (for a
        // file-backed mapping) is carried through to the underlying object.
        // CoW-copying a shared page to a private frame would strand the store
        // in a frame no other mapper can see — the exact failure behind two
        // mappings of one recycled memfd diverging (a writer's blob landing in
        // a private copy while a reader keeps seeing the shared cache frame).
        // Default for a VMA-less orphan page (post-fork CoW): copy-on-write.
        let mut write_action = crate::mm::vma::WriteFaultAction::CopyOnWrite;
        // Set when no VMA vouches for this address: the in-place sub-arm
        // below then has only the frame's reference count to go on (see
        // `orphan_leaf_ok` and the rc == 1 rule there).
        let mut vma_less = false;
        let page_flags = match vm_space.find_vma(faulting_addr) {
            Some(vma) => {
                if vma.prot & crate::mm::vma::PROT_WRITE == 0 {
                    return false; // Genuine write-protection fault — SIGSEGV
                }
                write_action = crate::mm::vma::write_fault_action(vma.flags);
                vma.to_page_flags()
            }
            None => {
                // No VMA but page is present (CoW orphan after fork).  With no
                // VMA there is no declared protection to consult, so the only
                // evidence that this is a user page at all is the entry
                // itself: it must be already user-accessible (U/S = 1; Intel
                // SDM Vol. 3A §4.6).  A supervisor entry is not something
                // fork ever write-protected, and rewriting it as RW|User would
                // hand ring 3 a mapping it never had.
                if leaf.is_some_and(|(pte, _)| !orphan_leaf_ok(pte, page_addr)) {
                    return false;
                }
                vma_less = true;
                PAGE_PRESENT | PAGE_WRITABLE | PAGE_USER
            }
        };
        let pte = match leaf {
            Some((pte, LeafSize::Page4K)) => pte,
            // The entry has gone since the CPU found it present: another CPU
            // is replacing the page (`vmm::cow_break_if_unchanged` keeps the
            // entry at zero while it flushes) or has unmapped it.  Retry the
            // access.  It succeeds on the new page, or faults as not present
            // and is resolved, or refused, by the arms for that below.
            None => return true,
            // User mappings are made of 4 KiB pages only, and nothing below
            // can change a large one (Intel SDM Vol. 3A §4.5: PS = 1).
            Some(_) => return false,
        };
        let old_phys = pte & 0x000F_FFFF_FFFF_F000;
        // One decision, shared with mprotect(2): write through, write in place,
        // copy, or refuse.  See `mm::vma::resolve_present_write`.
        let resolution = crate::mm::vma::resolve_present_write(write_action, old_phys, vma_less);
        let is_shared_writable = resolution == crate::mm::vma::PresentWrite::WriteThrough;

        // MAP_SHARED + writable: write THROUGH the shared frame.  Never CoW —
        // the store must be visible to every other mapping of this region
        // (POSIX mmap(2); the canonical write-fault rule "do not copy-on-write
        // a shared writable mapping").  Mark the existing PTE writable in
        // place; the faulting store then lands in the shared (cache-resident)
        // frame, which every other mapper already aliases.  A cross-CPU
        // shootdown drops any sibling's stale read-only translation so its
        // next write also write-throughs instead of faulting forever.
        if is_shared_writable {
            if !crate::mm::vmm::upgrade_leaf_if_unchanged(
                cr3, page_addr, old_phys, LeafUpgrade::WriteShared(page_flags)) {
                return true; // the entry changed: retry the access
            }
            // Release PROCESS_TABLE before the cross-CPU shootdown.  The
            // shootdown IPI needs every target CPU to run its handler to ACK,
            // but any peer CPU that is itself in `handle_page_fault` spins on
            // PROCESS_TABLE with interrupts disabled (#PF is an interrupt
            // gate).  While we hold this lock that target can never take the
            // IPI, so we spin the full 10M-iter ACK bound — a lock-vs-IPI
            // cross-CPU deadlock that stalls every concurrent fault and shows
            // up as the residual `[TLB/TIMEOUT]` stream on SMP.  The PTE write
            // above is already published and nothing below reads the process
            // table; the shootdown takes only the Copy `cr3`/`page_addr` — so
            // drop the lock first, exactly as the file-backed demand path below
            // already does before its VFS work.  (Intel SDM Vol. 3A §10.6.1:
            // IPI delivery to a CPU that cannot service it is the sender's
            // responsibility; here we remove the reason it cannot service.)
            drop(procs);
            crate::mm::tlb::shootdown_page(cr3, page_addr);
            // NOTE: this does not set the PTE dirty bit nor mark the backing
            // page-cache frame dirty.  Inert today (VFS writeback is not yet
            // implemented; shared/memfd reads come back through the same
            // frame), but once disk-backed MAP_SHARED writeback (msync/munmap
            // flush) lands, an mmap-written-but-never-write(2)'d page would be
            // skipped by a dirty-driven flush — mark the frame dirty here then.
            return true;
        }

        if resolution == crate::mm::vma::PresentWrite::Copy {
            // Shared page — make a private copy
            if let Some(new_phys) = crate::mm::pmm::alloc_page() {
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        (PHYS_OFF_COW + old_phys) as *const u8,
                        (PHYS_OFF_COW + new_phys) as *mut u8,
                        crate::mm::pmm::PAGE_SIZE,
                    );
                }
                // Re-check generation right before install — Acquire pairs
                // with the Release fetch_add in `bump_generation_for_cr3`
                // and `VmSpace::*` mutators (Intel SDM Vol. 3A §8.2.3).
                let gen_now = vm_space.generation.load(core::sync::atomic::Ordering::Acquire);
                if gen_now != gen_at_start {
                    // The whole-address-space generation moved.  The CoW install
                    // below (`cow_break_if_unchanged`) re-validates under
                    // `mm_sem` and breaks the mapping only if the leaf PTE still
                    // maps the `old_phys` we copied, so it already refuses to
                    // install over
                    // a sibling's teardown (munmap clears the PTE → CAS fails →
                    // loser path).  The generation is a COARSE whole-vmspace
                    // counter that also bumps on UNRELATED concurrent mappings;
                    // a bare "moved → return false" delivers a fatal SIGSEGV (no
                    // re-fault path) on every such unrelated race.  PROCESS_TABLE
                    // is HELD here, so re-confirm the faulting VMA still exists
                    // via the already-borrowed `vm_space`; abort only if it is
                    // gone, otherwise proceed and let the CAS be the guard.
                    if vm_space.find_vma(page_addr).is_none() {
                        #[cfg(feature = "firefox-test-core")]
                        {
                            static CNT: core::sync::atomic::AtomicU64 =
                                core::sync::atomic::AtomicU64::new(0);
                            let n = CNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                            if n < 5 || n % 500 == 0 {
                                crate::serial_println!(
                                    "[PF/gen-abort] COW-COPY #{} addr={:#x} \
                                     gen_at_start={} gen_now={} — VMA gone, \
                                     dropping new frame",
                                    n, page_addr, gen_at_start, gen_now);
                            }
                        }
                        crate::mm::pmm::free_page(new_phys);
                        return false;
                    }
                    // else: unrelated bump — proceed; the CAS guards the install.
                }
                // Release PROCESS_TABLE before the break-flush-make sequence
                // below (same lock-vs-IPI deadlock as the MAP_SHARED arm
                // above): that sequence sends a shootdown IPI, and a target CPU
                // that is itself in `handle_page_fault` spins on PROCESS_TABLE
                // with interrupts disabled, so it could never acknowledge while
                // we hold it.  All uses of `vm_space` — including the gen-abort
                // re-check — are complete; `cow_break_if_unchanged` takes this
                // address space's `mm_sem` itself and the refcount ops carry
                // their own locking, so none of this needs the process table.
                // Lock order is preserved: PROCESS_TABLE is released strictly
                // before `mm_sem` is taken, never nested the other way.
                //
                // The generation counter outlives the lock (it is shared by
                // `Arc`): the break re-checks it under `mm_sem` so a VMA change
                // made after this point — mprotect(2) removing PROT_WRITE —
                // cannot be overtaken by an install with the old `page_flags`.
                let generation = vm_space.generation.clone();
                drop(procs);
                // The held mark describes this thread (it follows it across a
                // block or migration) and nothing below re-takes the table, so
                // release it with the guard: otherwise the OOM killer declines
                // for this thread's allocations under `mm_sem`.
                drop(_pt_mark);
                // The private copy (new_phys) takes sole ownership; mark it
                // before publishing so a concurrent faulter that observes the
                // installed PTE never sees a 0-refcount frame.
                crate::mm::refcount::page_ref_set(new_phys, 1);
                // Break-before-make.  `cow_break_if_unchanged` re-validates the
                // leaf against the frame we sampled and copied (old_phys), then
                // CLEARS it, shoots the old translation down on every CPU, and
                // only then publishes new_phys.
                //
                // The re-validation is what keeps this safe on a shared CR3
                // (CLONE_VM / vfork, threads across CPUs) where two CPUs can
                // CoW-fault the same page concurrently: an unconditional install
                // would let the loser overwrite the winner's PTE with a
                // *different* private frame -- one VA, two frames, a silent
                // cross-CPU store-visibility failure (cf. the d4fb7fa
                // anonymous-fault fix; the standard page-table-lock `pte_same`
                // re-check in a CoW copy).
                //
                // The ORDERING is what keeps it correct across CPUs.  Publishing
                // new_phys before invalidating old_phys leaves a window in which
                // a sibling CPU that re-walks caches the new frame while another
                // still holds the old one — one address space observing two
                // different contents for one address (Intel SDM Vol. 3A
                // §4.10.4.3).  Clearing and flushing first removes that window
                // at no extra IPI cost: a not-present entry is never cached
                // (§4.10.2.3), so the subsequent publish needs no second
                // shootdown.
                match crate::mm::vmm::cow_break_if_unchanged(
                    cr3, page_addr, new_phys, page_flags, old_phys,
                    Some((&generation, gen_at_start)),
                ) {
                    crate::mm::vmm::CowBreak::Installed { .. } => {
                        // We won: the mapping that referenced old_phys is gone,
                        // so release this process's reference to it (it may
                        // remain shared with the parent, in which case the dec
                        // is harmless).
                        //
                        // This dec MUST follow the break flush — and now does,
                        // because `cow_break_if_unchanged` issues that flush
                        // before returning.  Our reference is the only thing
                        // keeping old_phys out of the PMM free list while
                        // another mapper still holds one: the moment we drop it,
                        // a concurrent munmap or exit on the other side of the
                        // fork can take the count to zero and free the frame.
                        // Dropping it before the flush would let that happen
                        // while sibling CPUs in *this* address space can still
                        // reach old_phys through a cached entry, so they would
                        // read — and, with any stale writable entry, write — a
                        // frame the PMM had already handed to someone else.
                        //
                        // `flush_acked` is deliberately not consulted.  This arm
                        // frees nothing, so it has no frame to route through
                        // `quarantine_free`; on an ACK timeout `shootdown_range`
                        // posts a deferred force-flush to each unacknowledged
                        // CPU, which is the same guarantee every other
                        // non-freeing PTE mutator here relies on.
                        let _ = crate::mm::refcount::page_ref_dec(old_phys);
                    }
                    crate::mm::vmm::CowBreak::Lost => {
                        // A sibling CPU already CoW-copied this page and
                        // published its own private frame, the entry was made
                        // writable in place, or the mapping changed (generation
                        // moved).  Our copy is redundant or stale: drop it and
                        // leave old_phys's reference untouched (the sibling's
                        // install accounted for removing the old mapping, or
                        // the entry still maps old_phys).  Nothing was written
                        // and no flush was issued; the faulting store
                        // re-executes on return and faults again if the current
                        // entry or mapping still does not allow it.  Undo the refcount we set above (1 -> 0) so
                        // free_page's pte_share_count==0 invariant is satisfied;
                        // new_phys was never installed in any page table.
                        let _ = crate::mm::refcount::page_ref_dec(new_phys);
                        crate::mm::pmm::free_page(new_phys);
                    }
                }
                return true;
            }
            return false; // OOM
        } else {
            // A VMA-less orphan is made writable in place only when its
            // reference count is exactly 1.  With no VMA, the count is the only
            // ownership record left, and it is meaningful only for frames whose
            // mappers are counted (fork's write-protect pass takes one
            // reference per address space that inherits the leaf).  The
            // system-wide special frames whose counts do not track mappers —
            // the signal trampoline, vDSO/vvar and kernel-image frames — were
            // already refused by `orphan_leaf_ok`.  A frame the page cache
            // holds never reaches here: the cache keeps its own reference to
            // every resident frame (`mm::cache::insert`), so a cache frame
            // mapped here counts at least 2 and took the copy arm above.  A
            // count of 0 means the frame is outside page-reference accounting
            // altogether (device or kernel memory), so
            // refuse rather than grant write access to it.  A VMA-backed fault
            // keeps the old rule: its VMA already declared the page writable.
            // Count 0 or 1 here.  `resolve_present_write` refuses a VMA-less
            // entry unless the count is exactly 1, and any system-wide special
            // frame; a VMA-backed count-0 frame (`Unaccounted`) keeps the old
            // rule and is upgraded in place.
            if resolution == crate::mm::vma::PresentWrite::Refuse {
                return false;
            }
            // Single owner: make the entry writable, if it still maps this
            // frame and the frame is still ours alone.  Storing the entry as
            // read above, without that check, would undo a copy another CPU has
            // published meanwhile, and the program would lose its data.
            if !crate::mm::vmm::upgrade_leaf_if_unchanged(
                cr3, page_addr, old_phys, LeafUpgrade::WriteExclusive(page_flags)) {
                return true; // the entry changed: retry the access
            }
            // Release PROCESS_TABLE before the shootdown (lock-vs-IPI deadlock;
            // see the MAP_SHARED arm above).
            drop(procs);
            crate::mm::tlb::shootdown_page(cr3, page_addr);
            return true;
        }
    }

    // === Demand Paging: VMA required ===
    let vma = match vm_space.find_vma(faulting_addr) {
        Some(v) => v,
        None => return false, // Fault outside any VMA — SIGSEGV
    };

    // === Permission-match gate (POSIX) ===========================================
    // Before allocating any frame or touching the PTE we verify the fault class
    // against the VMA's declared protection.  Demand-paging is only legitimate
    // when the access matches a permission the VMA actually grants; otherwise we
    // must surface SIGSEGV so user code sees a deterministic failure instead of
    // silently acquiring a page it was never entitled to.
    //
    // Without this gate the handler would still allocate a zero page (or load a
    // file page) and install a PTE whose effective permissions happen to match
    // the VMA — the access would then proceed on the retry, papering over the
    // userspace bug and, for unknown-VMA faults, leaking kernel frames into the
    // address space.  The `find_vma` miss path above already returns false; this
    // additional check hardens the in-VMA case and covers PROT_NONE guard pages.
    //
    // The decision policy lives in `mm::vma::fault_access_permitted` so the unit
    // tests and the handler share one source of truth.
    let access = crate::mm::vma::FaultAccess::from_error_code(error_code);
    if !crate::mm::vma::fault_access_permitted(vma.prot, access) {
        return false;
    }

    let is_ifetch = matches!(access, crate::mm::vma::FaultAccess::InstructionFetch);

    // === NX fixup: page is PRESENT but marked NX, VMA says PROT_EXEC ===
    // This happens when a page was demand-faulted for read/write before the
    // execute permission was needed, or after mprotect changed permissions.
    if is_present && is_ifetch && (vma.prot & crate::mm::vma::PROT_EXEC != 0) {
        use crate::mm::vmm::{LeafSize, LeafUpgrade, ADDR_MASK, PAGE_NO_EXECUTE, PAGE_USER};
        #[cfg(feature = "test-mode")]
        fault_entry_test_hook::fire(false, cr3, page_addr);
        let leaf = crate::mm::vmm::read_leaf(cr3, page_addr);
        #[cfg(feature = "test-mode")]
        fault_entry_test_hook::fire(true, cr3, page_addr);
        match leaf {
            // Gone since the CPU found it present: retry, as for a write.
            None => return true,
            Some((pte, LeafSize::Page4K)) if pte & PAGE_NO_EXECUTE != 0 => {
                // Clear NX bit to allow execution, unless the entry changed
                // meanwhile; then retry the fetch.  Cross-CPU shootdown
                // because another thread on another CPU might be holding
                // an NX-marked TLB entry for the same page and #PF on the
                // first ifetch.
                if crate::mm::vmm::upgrade_leaf_if_unchanged(
                    cr3, page_addr, pte & ADDR_MASK, LeafUpgrade::Execute)
                {
                    // Release PROCESS_TABLE before the shootdown (lock-vs-IPI
                    // deadlock; see the MAP_SHARED arm above).  `vma` is not
                    // read past its PROT_EXEC test in the guard, so the borrow
                    // is already released.
                    drop(procs);
                    crate::mm::tlb::shootdown_page(cr3, page_addr);
                }
                return true;
            }
            // Another CPU has just cleared NX: the entry allows the fetch, so
            // the retry succeeds.  Ring 3 only, since a kernel fetch from a
            // user page faults whatever NX says (SMEP; §4.6).
            Some((pte, LeafSize::Page4K)) if is_user && pte & PAGE_USER != 0 => return true,
            Some(_) => {}
        }
    }

    let page_flags = vma.to_page_flags();

    if !is_present {
        // === Demand Paging: page not yet mapped ===

        // For file-backed VMAs we must drop the PROCESS_TABLE lock before
        // accessing the VFS (which takes MOUNTS), so extract the info first.
        // We also capture MAP_SHARED here: a writable MAP_SHARED file mapping
        // must alias the cache page directly (so other mappers see writes —
        // posix mmap(2) MAP_SHARED contract).  MAP_PRIVATE writable mappings
        // get the per-process COW copy that protects the cache from GOT/PLT
        // relocations bleeding between independent loads of the same .so.
        let file_info = match &vma.backing {
            crate::mm::vma::VmBacking::File { mount_idx, inode, offset, elf_load_delta } => {
                let is_shared = vma.flags & crate::mm::vma::MAP_SHARED != 0;
                Some((*mount_idx, *inode, *offset, vma.base, vma.base + vma.length, is_shared, *elf_load_delta))
            }
            _ => None,
        };

        if let Some((mount_idx, inode, file_base_offset, vma_base, vma_end, is_shared, elf_load_delta)) = file_info {
            // Release PROCESS_TABLE to avoid deadlock with MOUNTS.
            drop(procs);
            // ...and the held mark with it: it follows this thread across the
            // blocking file I/O below, where it would make the OOM killer and
            // the user-write pre-flight treat the thread as still owning the
            // table.  Each re-acquisition below binds its own mark.
            drop(_pt_mark);

            // Enable interrupts during the file read so the timer ISR can
            // fire. ATA PIO reads can take 10-100ms; without re-enabling
            // interrupts, the CPU appears dead (no heartbeat, no scheduling).
            // Safe: all kernel locks are released at this point.
            crate::hal::enable_interrupts();

            let page_offset_in_vma = page_addr - vma_base;
            let file_page_offset = file_base_offset + page_offset_in_vma;

            // Debug-only userspace-breakpoint auto-arm: compute the ELF load
            // base for this file-backed mapping so the ubreak hook can plant a
            // breakpoint at `load_base + <astryx.ubreak=offset>` once that
            // page is installed.  Per ELF-64 §3: vaddr_in_elf = file_offset +
            // elf_load_delta, so load_base = page_va - vaddr_in_elf.  Cheap
            // single-atomic fast-path when auto-arm is disabled.  See
            // arch::x86_64::ubreak::maybe_auto_arm.  Called at the install-
            // success epilogue below (after the PTE is mapped).
            #[cfg(feature = "kdb")]
            let ubreak_load_base: u64 = {
                let vaddr_in_elf = file_page_offset.wrapping_add(elf_load_delta);
                page_addr.wrapping_sub(vaddr_in_elf)
            };
            #[cfg(not(feature = "kdb"))]
            let _ = elf_load_delta; // only consumed by the kdb auto-arm hook
            // Per-fault scan: on ANY file-backed (libxul) demand-fault, try to
            // arm the target offset if its page is already present in this CR3.
            // This catches targets that were demand-faulted before the offset
            // was set, brought in via readahead, or sit in a hot pre-faulted
            // page (the install-time `maybe_auto_arm` below only fires when the
            // freshly-faulted page IS itself a target).  Cheap early-out when
            // auto-arm is disabled.
            #[cfg(feature = "kdb")]
            crate::arch::x86_64::ubreak::maybe_auto_arm_scan(ubreak_load_base, cr3);

            #[cfg(feature = "firefox-test-trace")]
            {
                static PF_FILE_N: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
                let n = PF_FILE_N.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                if n < 20 {
                    let hw_cr3: u64;
                    unsafe { core::arch::asm!("mov {}, cr3", out(reg) hw_cr3, options(nomem, nostack)); }
                    // Higher-half physical accessor (safe: PML4[256-511] shallow-copied to user CR3)
                    const PHYS_OFF: u64 = 0xFFFF_8000_0000_0000;
                    let pml4i = ((page_addr >> 39) & 0x1FF) as usize;
                    let pdpti = ((page_addr >> 30) & 0x1FF) as usize;
                    let pdi   = ((page_addr >> 21) & 0x1FF) as usize;
                    let pti   = ((page_addr >> 12) & 0x1FF) as usize;
                    let cr3p  = hw_cr3 & 0x000F_FFFF_FFFF_F000;
                    let (pml4e, pdpte, pde, pte_hw) = unsafe {
                        let pml4e = *((PHYS_OFF + cr3p + pml4i as u64 * 8) as *const u64);
                        let pdpte = if pml4e & 1 != 0 {
                            *((PHYS_OFF + (pml4e & 0x000F_FFFF_FFFF_F000) + pdpti as u64 * 8) as *const u64)
                        } else { 0 };
                        let pde = if pdpte & 1 != 0 && pdpte & (1<<7) == 0 {
                            *((PHYS_OFF + (pdpte & 0x000F_FFFF_FFFF_F000) + pdi as u64 * 8) as *const u64)
                        } else { 0 };
                        let pte_hw = if pde & 1 != 0 && pde & (1<<7) == 0 {
                            *((PHYS_OFF + (pde & 0x000F_FFFF_FFFF_F000) + pti as u64 * 8) as *const u64)
                        } else { 0 };
                        (pml4e, pdpte, pde, pte_hw)
                    };
                    crate::serial_println!("[PF/file] #{} err={:#x} addr={:#x} hw_cr3={:#x} vm_cr3={:#x}",
                        n, error_code, page_addr, hw_cr3, cr3);
                    crate::serial_println!("[PF/walk] PML4[{}]={:#x} PDPT[{}]={:#x} PD[{}]={:#x} PT[{}]={:#x}",
                        pml4i, pml4e, pdpti, pdpte, pdi, pde, pti, pte_hw);
                }
            }

            // 1. Check the page cache (atomic lookup-and-acquire)
            //
            // `lookup_and_acquire` increments the physical frame's reference
            // count while the cache lock is still held.  This closes the
            // W190-H_A race: a bare `cache::lookup` followed by a separate
            // `page_ref_inc` admits a window in which a concurrent
            // `cache::insert` collision can evict the entry (dropping the
            // cache's ref), a sibling `munmap`/`execve` can drop the last PTE
            // ref (driving rc → 0), and `pmm::alloc_page` can recycle the
            // frame before this CPU reaches its own `page_ref_inc`.  By
            // acquiring the guard ref under the cache lock that window is
            // reduced to zero: no insert eviction can execute against the
            // same key while we hold the lock, so no munmap can concurrently
            // drive rc to zero.
            //
            // Per Intel SDM Vol. 3A §4.10.5 and POSIX mmap(2), every PTE
            // installation must guarantee the target frame is alive at the
            // moment of install.  The guard ref from `lookup_and_acquire`
            // satisfies that guarantee for all three sub-arms below.
            if let Some(cached_phys) = crate::mm::cache::lookup_and_acquire(mount_idx, inode, file_page_offset) {
                // === W216 H_4h fix: re-validate VMA before installing cache-hit PTE ===
                //
                // PROCESS_TABLE was dropped at line ~1071 and interrupts re-enabled
                // before this branch.  A concurrent sys_mmap(MAP_FIXED) on a sibling
                // CPU could have replaced the captured VMA between that drop and now:
                //   Phase 2a — old VMA removed from VmSpace, frames unmapped+freed
                //   Phase 2b — pages returned to PMM; PMM may re-issue them
                //   Phase 3  — new VMA (different backing) inserted
                //
                // Without this check we would install `cached_phys` — content valid
                // for the OLD (inode, file_page_offset) — at a VA whose current VMA
                // describes a different backing object.  Because libxul is fully
                // prepopulated, `cached_phys` holds non-zero bytes from the PREVIOUS
                // offset rather than kernel-page bytes, which is exactly the "non-zero
                // bytes from a different libxul offset" symptom observed in the W215
                // post-all-4-fixes verifier.
                //
                // The fix mirrors the identical guard PR #226 (W216 Hypothesis-V)
                // applied to the readahead and single-page paths: re-acquire
                // PROCESS_TABLE briefly, confirm the (mount_idx, inode,
                // file_base_offset, vma_base, vma_end) tuple still matches the
                // snapshot captured before interrupts were re-enabled, and abandon
                // if it has changed.
                //
                // If the VMA is stale we release the guard ref from
                // `lookup_and_acquire` so the cache's own reference remains the sole
                // holder (freeing the frame only if the cache has also evicted it).
                // The user will re-fault against the new VMA and receive correct data.
                //
                // Lock ordering preserved: PROCESS_TABLE (top) → nothing else.
                // MOUNTS is NOT held here; cache/PMM locks are NOT held here.
                // W216 H_5j-B (unified concurrency): capture the VmSpace
                // generation Arc + post-revalidate sample under the same
                // PROCESS_TABLE critical section as the revalidate.  Re-checked
                // immediately before each `map_page_in` in the install sub-arms
                // below to catch sibling-CPU VMA mutations that fire between
                // this revalidate and the install.
                let mut ch_vm_generation:
                    Option<alloc::sync::Arc<core::sync::atomic::AtomicU64>> = None;
                let mut ch_gen_at_revalidate: u64 = 0;
                let still_valid = {
                    let _pt_mark = crate::proc::mark_process_table_held();
                    let procs = crate::proc::PROCESS_TABLE.lock();
                    let vs_opt = crate::proc::address_space_at(&procs, pid, cr3);
                    if let Some(vs) = vs_opt {
                        ch_vm_generation = Some(vs.generation.clone());
                        ch_gen_at_revalidate =
                            vs.generation.load(core::sync::atomic::Ordering::Acquire);
                    }
                    vs_opt
                        .and_then(|vs| vs.find_vma(faulting_addr))
                        .map(|v| {
                            matches!(&v.backing,
                                crate::mm::vma::VmBacking::File {
                                    mount_idx: m, inode: ino, offset: o, ..
                                } if *m == mount_idx && *ino == inode && *o == file_base_offset)
                            && v.base == vma_base
                            && v.base + v.length == vma_end
                        })
                        .unwrap_or(false)
                };
                if !still_valid {
                    // Release the guard ref — cache's own ref keeps the frame
                    // alive, or frees it if the cache evicted the entry between
                    // our lookup and now.
                    let _ = crate::mm::refcount::page_ref_dec(cached_phys);
                    #[cfg(feature = "firefox-test-core")]
                    crate::serial_println!(
                        "[PF/revalidate] CACHE-HIT VMA stale addr={:#x} \
                         mount={} inode={} foff={:#x} — abandoning",
                        faulting_addr, mount_idx, inode, file_page_offset);
                    return false;
                }

                // Closure: per-arm generation re-check.  Returns true if the
                // caller should abort (and the caller must release `cached_phys`
                // appropriately before returning false).  The CoW-copy sub-arm
                // additionally frees its freshly-allocated `private_phys` via
                // its own check immediately before installing.
                let gen_unchanged = || -> bool {
                    match ch_vm_generation.as_ref() {
                        Some(g) => {
                            let now = g.load(core::sync::atomic::Ordering::Acquire);
                            now == ch_gen_at_revalidate
                        }
                        None => true,
                    }
                };

                // MAP_PRIVATE + writable: give the process a private copy so
                // writes (e.g., GOT/PLT relocations) don't corrupt the shared
                // cache page. Without this, a second process loading the same
                // library sees PID 1's relocated pointers as garbage.
                //
                // MAP_SHARED + writable: per mmap(2), writes through the
                // mapping must be visible to all other mappings of the same
                // file region.  Aliasing the cache page directly satisfies
                // the contract — a subsequent MAP_SHARED|PROT_READ mapping of
                // the same inode/offset hits the same cache frame and sees
                // the writes.  Mozilla's freeze-shmem dance (memfd_create →
                // ftruncate → MAP_SHARED|RW write → seal → MAP_SHARED|RO
                // read in the same process) depends on this aliasing.
                let is_writable = page_flags & crate::mm::vmm::PAGE_WRITABLE != 0;
                let needs_private_copy = is_writable && !is_shared;
                if needs_private_copy {
                    if let Some(private_phys) = crate::mm::pmm::alloc_page() {
                        const COW_OFF: u64 = 0xFFFF_8000_0000_0000;
                        unsafe {
                            // SAFETY: `lookup_and_acquire` guarantees `cached_phys`
                            // is alive for the duration of this block by holding a
                            // guard ref.  The copy reads from the cache frame and
                            // writes to the freshly-allocated `private_phys` frame;
                            // there is no aliasing between source and destination.
                            core::ptr::copy_nonoverlapping(
                                (COW_OFF + cached_phys) as *const u8,
                                (COW_OFF + private_phys) as *mut u8,
                                crate::mm::pmm::PAGE_SIZE,
                            );
                        }
                        // W216 H_5j-B (unified concurrency): re-check generation
                        // immediately before install — see arm-level closure.
                        if !gen_unchanged()
                            && revalidate_file_vma_generation(
                                pid, cr3, faulting_addr, mount_idx, inode,
                                file_base_offset, vma_base, vma_end).is_none()
                        {
                            // Generation moved AND the faulting VMA was genuinely
                            // replaced/removed — abort to preserve the
                            // MAP_PRIVATE anti-aliasing guarantee.  An unrelated
                            // bump (the common case: a sibling thread's mmap /
                            // clone) leaves the specific VMA intact, so we fall
                            // through to install rather than return false (which
                            // would deliver a fatal SIGSEGV with no re-fault).
                            #[cfg(feature = "firefox-test-core")]
                            {
                                static CNT: core::sync::atomic::AtomicU64 =
                                    core::sync::atomic::AtomicU64::new(0);
                                let n = CNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                                if n < 5 || n % 500 == 0 {
                                    crate::serial_println!(
                                        "[PF/gen-abort] CACHE-PRIVATE #{} addr={:#x} \
                                         gen_at_rev={} — VMA replaced, releasing \
                                         private+cache refs",
                                        n, page_addr, ch_gen_at_revalidate);
                                }
                            }
                            crate::mm::pmm::free_page(private_phys);
                            let _ = crate::mm::refcount::page_ref_dec(cached_phys);
                            return false;
                        }
                        // Anti-aliasing install (POSIX mmap(2) MAP_PRIVATE;
                        // Intel SDM Vol. 3A §4.10.4.3 "Optional Invalidation").
                        // On a shared address space (CLONE_VM / vfork — several
                        // threads on one CR3 across logical processors) two CPUs
                        // can take a not-present #PF on the SAME private-writable
                        // VA (a libxul GOT/PLT/.data/.bss page) concurrently;
                        // each mints its own `private_phys`.  An unconditional
                        // `map_page_in` here would let the loser overwrite the
                        // winner's leaf PTE with a DIFFERENT frame: the winner
                        // keeps reading its frame through its stale local TLB
                        // entry while the loser's relocation store lands on the
                        // other frame and is never observed — the same cross-CPU
                        // store-visibility failure the anonymous arm carries.
                        // Per MAP_PRIVATE a private VA in a shared address space
                        // must resolve to exactly ONE backing frame.
                        //
                        // `install_private_frame` re-checks under VMM_LOCK.
                        if install_private_frame(cr3, page_addr, page_flags, private_phys) {
                            // Release the guard ref acquired by
                            // `lookup_and_acquire`.  The PTE now refers to
                            // `private_phys`, not `cached_phys`; the cache still
                            // holds its own independent reference to
                            // `cached_phys`, so this dec will not free the frame.
                            let _ = crate::mm::refcount::page_ref_dec(cached_phys);
                            // Debug-only: auto-arm a userspace breakpoint if this
                            // freshly-installed libxul code page is the requested
                            // target (no-op when auto-arm is disabled).
                            #[cfg(feature = "kdb")]
                            crate::arch::x86_64::ubreak::maybe_auto_arm(
                                cr3, ubreak_load_base, page_addr);
                            return true;
                        }
                        // Lost the race: a sibling CPU already published a PTE
                        // for this VA, and `private_phys` is freed.  Release the
                        // guard ref exactly as the winner path does (the cache's
                        // own ref keeps `cached_phys` alive) and report success, so
                        // that the faulting instruction re-walks to the winner's PTE.
                        #[cfg(feature = "firefox-test-core")]
                        {
                            static RACE: core::sync::atomic::AtomicU64 =
                                core::sync::atomic::AtomicU64::new(0);
                            let n = RACE.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                            if n < 10 || n % 500 == 0 {
                                crate::serial_println!(
                                    "[PF/cache-private-race] #{} addr={:#x} sibling \
                                     already mapped — dropping private frame {:#x}",
                                    n, page_addr, private_phys);
                            }
                        }
                        let _ = crate::mm::refcount::page_ref_dec(cached_phys);
                        return true;
                    } else {
                        // PMM exhausted: cannot allocate a private copy.
                        //
                        // Aliasing the shared cache page with PAGE_WRITABLE set
                        // is unsafe — a subsequent write (e.g., ld-linux GOT
                        // relocation) would corrupt the cache frame, which may
                        // be concurrently mapped read-only into other processes.
                        // Those processes would inherit PIE-biased pointers from
                        // an unrelated address space, producing SIGSEGV / #GP at
                        // random virtual addresses (W184/W185 root cause).
                        //
                        // Fail the fault instead.  Per POSIX mmap(2) and
                        // Intel SDM Vol. 3A §4.10.5, demand-paging is permitted
                        // to signal the faulting thread (SIGSEGV) when physical
                        // backing cannot be allocated, giving the same visible
                        // behaviour as an ENOMEM mmap failure.
                        //
                        // Release the guard ref before returning so the cache's
                        // reference remains the sole holder.  If the cache entry
                        // was evicted between our lookup and now this dec may
                        // be the last ref; the frame is freed correctly.
                        let _ = crate::mm::refcount::page_ref_dec(cached_phys);
                        return false;
                    }
                } else {
                    // MAP_SHARED writable, or any read-only mapping: alias
                    // the cache page directly so writes are visible to other
                    // mappers and reads see the latest content.
                    //
                    // The guard ref from `lookup_and_acquire` IS the PTE's
                    // reference — do NOT call `page_ref_inc` again here.
                    // Steady state after install: cache holds one ref,
                    // this PTE holds one ref (the promoted guard ref) = rc ≥ 2.
                    //
                    // W216 H_5j-B (unified concurrency): re-check generation
                    // immediately before install.  On abort we release the
                    // guard ref so the cache's own reference remains the sole
                    // holder of `cached_phys`.
                    if !gen_unchanged()
                        && revalidate_file_vma_generation(
                            pid, cr3, faulting_addr, mount_idx, inode,
                            file_base_offset, vma_base, vma_end).is_none()
                    {
                        // See the CACHE-PRIVATE arm: abort only when THIS VMA
                        // was genuinely replaced, not on an unrelated whole-
                        // address-space generation bump (which would otherwise
                        // deliver a fatal SIGSEGV with no re-fault path).
                        #[cfg(feature = "firefox-test-core")]
                        {
                            static CNT: core::sync::atomic::AtomicU64 =
                                core::sync::atomic::AtomicU64::new(0);
                            let n = CNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                            if n < 5 || n % 500 == 0 {
                                crate::serial_println!(
                                    "[PF/gen-abort] CACHE-ALIAS #{} addr={:#x} \
                                     gen_at_rev={} — VMA replaced, releasing guard ref",
                                    n, page_addr, ch_gen_at_revalidate);
                            }
                        }
                        let _ = crate::mm::refcount::page_ref_dec(cached_phys);
                        return false;
                    }
                    // W215 H3a diagnostic: check whether cached_phys is held
                    // under a different key in the cache — which would mean a
                    // MAP_SHARED+PROT_WRITE PTE is about to alias a page the cache
                    // knows under a different (mount,inode,offset) identity.
                    // Only file-backed installs (is_shared && is_writable) reach
                    // this arm; anonymous frames are never in the cache.
                    #[cfg(feature = "firefox-test-core")]
                    if is_writable {
                        if let Some((c_mount, c_inode, c_off)) =
                            crate::mm::cache::is_phys_in_cache(cached_phys)
                        {
                            // The cache key recorded at insert time should match
                            // our installer's key.  A mismatch means the frame has
                            // been re-inserted under a different identity since the
                            // readahead/prepopulate inserted it, or a concurrent
                            // cache::insert replaced our entry with a different frame
                            // and then re-used this phys under a new key — both
                            // are aliasing bugs.
                            if c_mount != mount_idx || c_inode != inode || c_off != file_page_offset {
                                PFH_WRITABLE_ALIAS_CACHE.fetch_add(1, Ordering::Relaxed);
                                crate::serial_println!(
                                    "[H3a] ALIAS-CACHE writable phys={:#x} \
                                     cache_key=({},{:#x},{:#x}) installer_key=({},{:#x},{:#x}) \
                                     rip={:#x}",
                                    cached_phys,
                                    c_mount, c_inode, c_off,
                                    mount_idx, inode, file_page_offset,
                                    frame.rip,
                                );
                            }
                        }
                    }
                    // Anti-aliasing install (POSIX mmap(2) MAP_SHARED / read-
                    // only alias; Intel SDM Vol. 3A §4.10.4.3).  This arm
                    // installs the SHARED cache frame directly.  Two CPUs on a
                    // shared CR3 can reach this install for the same VA
                    // concurrently; the unconditional `map_page_in` would let
                    // the loser re-write a PTE the winner already published.
                    // Because both would install the SAME `cached_phys` the
                    // resulting PTE value is identical, so there is no two-frame
                    // aliasing hazard here — but the refcount accounting double-
                    // promotes the guard ref (one guard ref per CPU promoted to
                    // "the" PTE ref for one PTE).  Use the present-recheck so
                    // exactly one CPU promotes its guard ref to the PTE ref and
                    // the loser releases its now-redundant guard ref, keeping the
                    // cache-frame refcount at the cache(1)+PTE(1) steady state.
                    if crate::mm::vmm::map_page_in_if_absent(
                        cr3, page_addr, cached_phys, page_flags)
                    {
                        crate::mm::vmm::invlpg(page_addr);
                        // Won: guard ref is intentionally NOT released — it has
                        // been promoted to the PTE reference.
                    } else {
                        // Lost: a sibling CPU already published the PTE for this
                        // VA (and, being the SAME cache frame, promoted its own
                        // guard ref to the PTE ref).  Our guard ref is now
                        // redundant: release it so the frame nets cache(1) +
                        // sibling-PTE(1) = 2.  Do NOT free the cache frame — it
                        // is shared and still referenced.  Refresh THIS CPU's
                        // TLB and report success.
                        #[cfg(feature = "firefox-test-core")]
                        {
                            static RACE: core::sync::atomic::AtomicU64 =
                                core::sync::atomic::AtomicU64::new(0);
                            let n = RACE.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                            if n < 10 || n % 500 == 0 {
                                crate::serial_println!(
                                    "[PF/cache-alias-race] #{} addr={:#x} phys={:#x} \
                                     sibling already mapped — releasing guard ref",
                                    n, page_addr, cached_phys);
                            }
                        }
                        let _ = crate::mm::refcount::page_ref_dec(cached_phys);
                        crate::mm::vmm::invlpg(page_addr);
                        #[cfg(feature = "kdb")]
                        crate::arch::x86_64::ubreak::maybe_auto_arm(
                            cr3, ubreak_load_base, page_addr);
                        return true;
                    }
                }
                // Debug-only: auto-arm a userspace breakpoint if this freshly-
                // installed cache-backed page (read-only code alias OR the
                // private-copy win that fell through to here) is the requested
                // target.  Covers libxul r-x code pages (which take the RO-alias
                // arm, not the writable private-copy arm).  No-op when disabled.
                #[cfg(feature = "kdb")]
                crate::arch::x86_64::ubreak::maybe_auto_arm(
                    cr3, ubreak_load_base, page_addr);
                #[cfg(feature = "firefox-test-trace")]
                {
                    static PF_CACHED_N: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
                    let n2 = PF_CACHED_N.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                    if n2 < 20 {
                        const PHYS_OFF: u64 = 0xFFFF_8000_0000_0000;
                        let pml4i = ((page_addr >> 39) & 0x1FF) as usize;
                        let pdpti = ((page_addr >> 30) & 0x1FF) as usize;
                        let pdi   = ((page_addr >> 21) & 0x1FF) as usize;
                        let pti   = ((page_addr >> 12) & 0x1FF) as usize;
                        let hw_cr3: u64;
                        unsafe { core::arch::asm!("mov {}, cr3", out(reg) hw_cr3, options(nomem, nostack)); }
                        let cr3p  = hw_cr3 & 0x000F_FFFF_FFFF_F000;
                        let (pml4e, pdpte, pde, pte_hw) = unsafe {
                            let pml4e = *((PHYS_OFF + cr3p + pml4i as u64 * 8) as *const u64);
                            let pdpte = if pml4e & 1 != 0 {
                                *((PHYS_OFF + (pml4e & 0x000F_FFFF_FFFF_F000) + pdpti as u64 * 8) as *const u64)
                            } else { 0 };
                            let pde = if pdpte & 1 != 0 && pdpte & (1<<7) == 0 {
                                *((PHYS_OFF + (pdpte & 0x000F_FFFF_FFFF_F000) + pdi as u64 * 8) as *const u64)
                            } else { 0 };
                            let pte_hw = if pde & 1 != 0 && pde & (1<<7) == 0 {
                                *((PHYS_OFF + (pde & 0x000F_FFFF_FFFF_F000) + pti as u64 * 8) as *const u64)
                            } else { 0 };
                            (pml4e, pdpte, pde, pte_hw)
                        };
                        crate::serial_println!("[PF/cache] #{} addr={:#x} phys={:#x}", n2, page_addr, cached_phys);
                        crate::serial_println!("[PF/after] PML4[{}]={:#x} PDPT[{}]={:#x} PD[{}]={:#x} PT[{}]={:#x}",
                            pml4i, pml4e, pdpti, pdpte, pdi, pde, pti, pte_hw);
                    }
                }
                return true;
            }

            // ── Defensive: dead / truncated backing inode → SIGBUS ───────────
            //
            // The page was not in the cache, so its contents (if any) must come
            // from the backing inode.  If `stat` on that inode fails the inode
            // no longer exists in the filesystem — e.g. a still-live MAP_SHARED
            // mapping whose backing tmpfs/shm inode was freed.  POSIX mmap(2)
            // specifies SIGBUS for "a reference to a portion of [a file] mapping
            // that does not correspond to the file" (a truncated / removed
            // backing).  Without this guard the readahead path below would see
            // `file_size == 0`, map no page, and return an *unserviced* fault
            // that the caller converts to a silent SIGSEGV (or, worse, a
            // zero-filled page) — making any residual inode-lifetime bug a
            // mystery crash instead of a loud, spec-correct SIGBUS.
            //
            // Only the faulting page matters here (pure readahead is best-
            // effort and simply retries), and only Ring-3 faults are eligible
            // for signal delivery; a kernel-mode fault on a dead inode falls
            // through to the existing unresolved-fault path.
            {
                let inode_alive = {
                    let fs_for_stat: Option<Arc<dyn crate::vfs::FileSystemOps>> =
                        crate::vfs::MOUNTS.try_lock()
                            .and_then(|m| m.get(mount_idx).map(|mt| mt.fs.clone()));
                    match fs_for_stat {
                        // Contended MOUNTS: cannot prove the inode is dead, so
                        // do NOT synthesise SIGBUS — fall through and let the
                        // normal path (which re-tries the lock) decide.
                        None => true,
                        Some(fs) => fs.stat(inode).is_ok(),
                    }
                };
                if !inode_alive {
                    crate::serial_println!(
                        "[PF/SIGBUS] dead file-backing inode={} mount={} foff={:#x} cr2={:#x} shared={}",
                        inode, mount_idx, file_page_offset, faulting_addr, is_shared);
                    if error_code & 4 != 0 {
                        // BUS_ADRERR = 3 (physical address valid but no object).
                        let delivered = unsafe {
                            crate::signal::deliver_fault_signal_from_isr(
                                crate::signal::SIGBUS, 3,
                                faulting_addr, error_code,
                                frame as *mut InterruptFrame,
                            )
                        };
                        // Delivered → IRET runs the handler (handled).  No
                        // handler → return false so the caller default-kills
                        // the process (the correct default action for SIGBUS).
                        return delivered;
                    }
                    return false;
                }
            }

            // 2. Not cached — allocate pages and read from the filesystem.
            // READAHEAD: Read 32 pages (128 KB) at once to amortize disk I/O.
            // On WSL2/KVM, each ATA PIO sector read costs ~100µs. By reading
            // 256 sectors (128 KB) in one batch instead of 8 (4 KB), we reduce
            // 47,000 page faults for a 194 MB library to ~1,500 batches.
            const PHYS_OFF_FILE: u64 = 0xFFFF_8000_0000_0000;
            const READAHEAD_PAGES: u64 = 32; // 128 KB readahead

            // Allocate the faulting page + readahead pages (best effort).
            // Fixed-size array to avoid alloc dependency in the ISR path.
            let mut pages_to_map: [(u64, u64, u64); READAHEAD_PAGES as usize] = [(0, 0, 0); READAHEAD_PAGES as usize];
            // W215 source-content reference snapshot — first 64 bytes of
            // each readahead page's file contents captured immediately
            // after `fs.read` returns Ok.  Passed through to
            // `cache::insert_with_expected` so the post-install guard can
            // detect a sibling-CPU writer that mutated the frame between
            // the FS read and the cache install.  Diagnostic-only.
            #[cfg(feature = "w215-diag")]
            let mut pages_snapshot: [[u8; 64]; READAHEAD_PAGES as usize] =
                [[0u8; 64]; READAHEAD_PAGES as usize];
            let mut n_pages = 0usize;
            // Recursive-lock hazard avoidance (closes #78, mirrors the
            // PROCESS_TABLE fix from PR #77 / issue #76):
            //
            // If the holder of `MOUNTS` is currently executing a VFS syscall
            // whose buffer pages are not yet faulted in, that syscall will
            // generate a kernel-mode #PF on its way through `copy_to_user`
            // / `copy_from_user`.  The PF handler then needs `MOUNTS` to
            // service the demand-page; under a blocking `lock()` the same
            // CPU spins forever on a lock its current syscall already owns.
            //
            // `try_lock()` sidesteps the hazard: on contention we skip
            // readahead entirely and let the slower single-page fallback
            // below decide between spin-yield and graceful retry.  The
            // skipped readahead is not a correctness loss — it merely
            // forfeits the I/O batching opportunity for this one fault.
            // Snapshot the FS handle once and drop MOUNTS before any FS
            // dispatch.  Holding MOUNTS across `stat`/`read` re-introduces
            // the cross-CPU hazard PR #81 closed *and* the same-thread
            // hazard issue #82 closed.  Once the Arc is cloned out, the
            // FS object stays alive even if another CPU racily umounts.
            let fs_opt: Option<Arc<dyn crate::vfs::FileSystemOps>> = {
                if let Some(mounts) = crate::vfs::MOUNTS.try_lock() {
                    mounts.get(mount_idx).map(|m| m.fs.clone())
                } else {
                    // Contended: skip readahead entirely (lost batching, not
                    // correctness — the single-page fallback below will
                    // handle the faulting page).
                    None
                }
            };
            if let Some(fs) = fs_opt {
                let file_size = fs.stat(inode).map(|s| s.size).unwrap_or(0);

                // BULK READAHEAD READ
                // --------------------
                // The readahead window is one contiguous file extent from
                // `file_page_offset`.  Issuing the FS read once for the whole
                // span — instead of once per 4 KiB page — lets the ext2 layer
                // coalesce the physically-contiguous blocks into a single
                // multi-sector block-device request (see
                // ext2::read_inode_data).  For a 32-page (128 KiB) window over
                // a well-laid-out shared object this collapses 32 device
                // round-trips into one, which is the dominant latency on the
                // dynamic-loader relocation sweep.  This is a pure batching of
                // the *read*; per-page frame allocation, cache install, and the
                // already-present skip below are unchanged, so semantics
                // (sparse→zero, EOF clamp, per-page SIGSEGV on I/O failure) are
                // preserved.  Conceptually mmap(2) + madvise(2) MADV_SEQUENTIAL.
                //
                // Clamp the bulk span to the VMA end and to EOF, and to the
                // window.  If `file_page_offset` itself is at/after EOF there is
                // nothing to read.
                let window_end_va = (page_addr + READAHEAD_PAGES * 0x1000).min(vma_end);
                let window_pages = window_end_va.saturating_sub(page_addr) / 0x1000;
                let span_by_file = file_size.saturating_sub(file_page_offset);
                let span_bytes =
                    (window_pages * 0x1000).min(span_by_file) as usize;
                // Scratch holding the contiguous extent.  Heap-backed (the
                // kernel heap is physically contiguous); the 128 KiB worst
                // case is negligible.  `None` means the bulk read
                // was skipped or failed → the per-page loop falls back to an
                // individual `fs.read` for every page, preserving old behaviour.
                let mut bulk: Option<alloc::vec::Vec<u8>> = None;
                if span_bytes > 0 {
                    let mut scratch = alloc::vec![0u8; span_bytes];
                    match fs.read(inode, file_page_offset, &mut scratch) {
                        Ok(got) if got == span_bytes => bulk = Some(scratch),
                        // Short read: the tail past `got` (e.g. an EOF partial
                        // page or a mid-file hole the FS short-returned on) is
                        // not covered.  Keep what we have; pages beyond `got`
                        // fall back to the per-page path which re-reads them
                        // (and zero-fills holes / clamps EOF correctly).
                        Ok(got) => {
                            scratch.truncate(got);
                            bulk = Some(scratch);
                        }
                        Err(_) => { /* fall back to per-page reads */ }
                    }
                }

                for pg_idx in 0..READAHEAD_PAGES {
                    let vaddr = page_addr + pg_idx * 0x1000;
                    let foff = file_page_offset + pg_idx * 0x1000;
                    // Don't readahead past VMA boundary (different VMAs may have different permissions)
                    if vaddr >= vma_end { break; }
                    // Don't read past end of file
                    if foff >= file_size { break; }
                    // Don't readahead pages that are already cached/mapped
                    if pg_idx > 0 {
                        if crate::mm::cache::lookup(mount_idx, inode, foff).is_some() { continue; }
                        // Check if already mapped in PTE
                        let existing = crate::mm::vmm::read_pte(cr3, vaddr);
                        if existing & 1 != 0 { continue; } // already present
                    }
                    if let Some(phys) = crate::mm::pmm::alloc_page() {
                        unsafe {
                            core::ptr::write_bytes((PHYS_OFF_FILE + phys) as *mut u8, 0, 0x1000);
                        }
                        // W215 diagnostic Arm-1+2: open the pre-insert
                        // race window for `phys` at the readahead site.
                        #[cfg(feature = "firefox-test-core")]
                        {
                            crate::mm::w215_diag::prov_record(
                                phys,
                                crate::mm::w215_diag::KIND_PHYS_OFF_WRITE_PRE_INSERT,
                                crate::mm::w215_diag::pack_cache_key(inode, foff),
                            );
                            crate::mm::w215_diag::preins_register(
                                phys,
                                crate::mm::w215_diag::SITE_PFH_READAHEAD,
                                mount_idx, inode, foff,
                            );
                        }
                        let buf = unsafe {
                            core::slice::from_raw_parts_mut(
                                (PHYS_OFF_FILE + phys) as *mut u8, 0x1000)
                        };
                        // Filesystem-read failures (e.g. transient block-device
                        // timeouts) MUST NOT silently produce a zero-filled
                        // mapping: the page cache treats whatever frame we
                        // hand it as the authoritative file contents, so a
                        // single failed read poisons the cache for every
                        // subsequent mapper of (mount,inode,offset).  POSIX
                        // ABI on file-backed I/O failure during demand-page
                        // is a SIGBUS / SIGSEGV; we deliver SIGSEGV by
                        // failing the page-fault below, releasing the frame
                        // here so it can be reused.  For pg_idx > 0 (pure
                        // readahead) the fault will retry on next access; for
                        // pg_idx == 0 (the faulting page) the user-mode
                        // signal handler observes the failure rather than
                        // executing against zeroed-out code/data.
                        // Prefer the bulk-read scratch when it covers this
                        // page; otherwise read the page individually (bulk read
                        // was skipped, failed, or short-returned before this
                        // page).  Either way `buf` ends up holding the exact
                        // file bytes for `foff`, identical to the old per-page
                        // path — only the number of device requests changes.
                        let span_off = (foff - file_page_offset) as usize;
                        let covered = bulk.as_ref()
                            .map(|b| span_off + 0x1000 <= b.len())
                            .unwrap_or(false);
                        if covered {
                            // SAFETY-equivalent to a slice copy; lengths checked
                            // by `covered`.  The page was already zeroed above,
                            // so a partial tail (never hit here since covered
                            // requires a full page) would remain zero-padded.
                            let src = &bulk.as_ref().unwrap()[span_off..span_off + 0x1000];
                            buf.copy_from_slice(src);
                        } else if fs.read(inode, foff, buf).is_err() {
                            crate::mm::pmm::free_page(phys);
                            #[cfg(feature = "firefox-test-core")]
                            crate::serial_println!(
                                "[PF/io-err] readahead read failed inode={} foff={:#x} pg_idx={}",
                                inode, foff, pg_idx);
                            // Stop the readahead burst — sequential pages from
                            // the same backing file are likely to fail too.
                            break;
                        }
                        // W215 reference snapshot: capture the first 64 bytes
                        // of the just-read page right now, before any
                        // intervening kernel work (VMA revalidate, gen-check,
                        // sibling readahead iterations).  This is the moment
                        // the kernel KNOWS the frame holds the file bytes;
                        // any later divergence at cache::insert time is the
                        // W215 writer.  See cache::insert_with_expected.
                        #[cfg(feature = "w215-diag")]
                        unsafe {
                            let src = (PHYS_OFF_FILE + phys) as *const u8;
                            for b in 0..64 {
                                pages_snapshot[n_pages][b] =
                                    core::ptr::read_volatile(src.add(b));
                            }
                        }
                        pages_to_map[n_pages] = (vaddr, phys, foff);
                        n_pages += 1;
                    } else {
                        break; // OOM — stop readahead
                    }
                }
            }

            // === W216 Hypothesis-V fix: post-I/O VMA re-validation (readahead path) ===
            //
            // The PROCESS_TABLE lock was dropped at line ~1071 before the
            // filesystem read(s) above.  During the I/O, a sibling CPU could have
            // executed sys_mmap(MAP_FIXED) Phase 2a+2b — removing the old VMA from
            // the VmSpace and unmapping+freeing the underlying physical frames —
            // before installing the replacement VMA in Phase 3.  If we proceed to
            // install freshly-read frames into PTEs whose VMA has been replaced, the
            // user will see old-file bytes at an address that now belongs to an
            // anonymous or different-file mapping, replicating the W215 aliasing
            // observed as [FAULT/PHYS] events in libxul's 0x4b*-region.
            //
            // === W216 H_5j-A escalation: the install loop also needs exclusion ===
            //
            // PR #226 added the cheap revalidate immediately below as an early-out
            // for the case where the VMA was already replaced during I/O.  That
            // closes the racing TEARDOWN-then-INSTALL ordering.  It does NOT close
            // the racing INSTALL-then-TEARDOWN ordering: after a successful
            // revalidate, the up-to-32-iteration `cache::insert` + `map_page_in`
            // loop below runs with no exclusion against a concurrent munmap /
            // MAP_FIXED Phase 2b on a sibling CPU.  `map_page_in` internally takes
            // `mm_sem` in read mode, and `unmap_and_free_range_in` also takes it in
            // read mode — `spin::RwLock` admits unbounded concurrent readers, so
            // the two paths are NOT mutually exclusive.  A sibling CPU can drain
            // frames between our iterations, leaving our late-loop PTEs aliasing
            // recycled physical frames (the residual 5th-class aliasing that
            // remained after PRs #222 / #225 / #226 / #230).
            //
            // Lock ordering preserved: PROCESS_TABLE (top) → nothing else here.
            // MOUNTS is NOT held at this point; cache/PMM locks are NOT held yet.
            // W216 H_5j-B: also capture the VmSpace generation Arc + a
            // post-revalidate sample so we can detect any further VMA-list
            // mutation that happens BETWEEN this revalidate and each
            // cache::insert + map_page_in iteration in the install loop
            // below.  PR #226's revalidate alone catches mutations that
            // happened during the I/O phase; the install loop itself can
            // span microseconds during which a sibling CPU running
            // sys_munmap / MAP_FIXED Phase 2b / MADV_DONTNEED can drain
            // frames out from under us.  See `VmSpace::generation`.
            let mut vm_generation: Option<alloc::sync::Arc<core::sync::atomic::AtomicU64>> = None;
            let mut gen_at_revalidate: u64 = 0;
            if n_pages > 0 {
                let still_valid = {
                    let _pt_mark = crate::proc::mark_process_table_held();
                    let procs = crate::proc::PROCESS_TABLE.lock();
                    let vs_opt = crate::proc::address_space_at(&procs, pid, cr3);
                    if let Some(vs) = vs_opt {
                        vm_generation = Some(vs.generation.clone());
                        gen_at_revalidate =
                            vs.generation.load(core::sync::atomic::Ordering::Acquire);
                    }
                    vs_opt
                        .and_then(|vs| vs.find_vma(faulting_addr))
                        .map(|v| {
                            matches!(&v.backing,
                                crate::mm::vma::VmBacking::File {
                                    mount_idx: m, inode: ino, offset: o, ..
                                } if *m == mount_idx && *ino == inode && *o == file_base_offset)
                            && v.base == vma_base
                            && v.base + v.length == vma_end
                        })
                        .unwrap_or(false)
                };
                if !still_valid {
                    // VMA replaced or removed during I/O.  Free all frames we
                    // allocated, then abandon the fault.  The user will re-fault
                    // against the new VMA and receive correct data.
                    #[cfg(feature = "firefox-test-core")]
                    crate::serial_println!(
                        "[PF/revalidate] READAHEAD VMA stale after I/O addr={:#x} \
                         mount={} inode={} foff={:#x} — dropping {} pages",
                        faulting_addr, mount_idx, inode, file_base_offset, n_pages);
                    for i in 0..n_pages {
                        let (_vaddr, phys, _foff) = pages_to_map[i];
                        crate::mm::pmm::free_page(phys);
                    }
                    return false;
                }
            }

            // Map all readahead pages and insert into cache.  Three regimes
            // need to be distinguished and the per-arm logic below must match
            // the cache-hit path (lines ~786-820):
            //
            // - MAP_PRIVATE + writable: give the process a private COPY of
            //   the cache page so its writes (GOT relocations, BSS init, etc.)
            //   don't corrupt the cache for parallel loaders of the same .so.
            //   Without this, ld-linux's GOT relocations would observably
            //   poison subsequent processes (cpp_hello saw glibc_hello's
            //   relocated pointers in libc's .dynamic section).
            // - MAP_SHARED + writable: ALIAS the cache page so that writes
            //   are visible to other mappers of the same (mount,inode,off).
            //   Required by mmap(2)'s MAP_SHARED contract; Mozilla's
            //   freeze-shmem dance (rw-then-ro re-mmap of a memfd) breaks
            //   silently if violated.
            // - Read-only mappings (private or shared): alias the cache page;
            //   no write visibility question and aliasing saves memory.
            const PHYS_COW: u64 = 0xFFFF_8000_0000_0000;
            let is_writable_vma = page_flags & crate::mm::vmm::PAGE_WRITABLE != 0;
            let needs_private_copy_vma = is_writable_vma && !is_shared;
            let mapped_faulting = n_pages > 0;

            for i in 0..n_pages {
                let (vaddr, phys, foff) = pages_to_map[i];

                // W215 diagnostic Arm-1: record the install event for the
                // provenance ring.  The install-race witness probe is
                // deferred to AFTER `cache::insert` below — by then this
                // CPU's own pre-insert witness has been cleared by
                // `preins_clear_on_insert`, so a remaining witness means
                // a DIFFERENT CPU is mid-write on the same phys.
                #[cfg(feature = "firefox-test-core")]
                crate::mm::w215_diag::prov_record(
                    phys,
                    crate::mm::w215_diag::KIND_PFH_INSTALL,
                    crate::mm::w215_diag::pack_cache_key(inode, foff),
                );

                // W216 H_5j-B: per-iteration generation re-check.  Any sibling
                // CPU that mutated the address space (sys_munmap, MAP_FIXED
                // Phase 2b, MADV_DONTNEED, mprotect, sysv_shm push/remove,
                // brk grow/shrink, clone_for_fork CoW write-protect) since
                // the post-revalidate sample bumps `vm_space.generation`.
                // A mismatch means the snapshot we computed before this
                // iteration is no longer authoritative — abort the install
                // loop, free remaining frames, return false so the user
                // re-faults against the new VMA.  Per Intel SDM Vol. 3A
                // §8.2.3, this Acquire load pairs with the Release fetch_add
                // in `bump_generation_for_cr3` and `VmSpace::*` mutators.
                if let Some(g) = vm_generation.as_ref() {
                    let gen_now = g.load(core::sync::atomic::Ordering::Acquire);
                    if gen_now != gen_at_revalidate {
                        // The whole-address-space generation moved since our
                        // post-I/O revalidate.  This is USUALLY an unrelated
                        // concurrent mapping (a sibling thread's mmap, or a
                        // `clone` mmapping a worker stack/TLS), NOT a change to
                        // the faulting VMA.  Re-confirm the specific (mount,
                        // inode, offset, base, end) tuple before aborting: a
                        // coarse "generation moved → return false" delivers a
                        // fatal SIGSEGV (there is no re-fault path), killing the
                        // process on every unrelated race — observed
                        // deterministically when a llvmpipe thread pool spawns
                        // concurrently with the loader's relocation sweep.  Only
                        // a genuine teardown/replace of THIS VMA must abort (the
                        // MAP_PRIVATE anti-aliasing guarantee — see
                        // `revalidate_file_vma_generation`).
                        match revalidate_file_vma_generation(
                            pid, cr3, faulting_addr, mount_idx, inode,
                            file_base_offset, vma_base, vma_end)
                        {
                            Some(new_gen) => {
                                // Unrelated mutation — our VMA is unchanged.
                                // Resync the baseline and proceed with the
                                // install; `map_page_in_if_absent` below remains
                                // the atomic guard against a concurrent PTE
                                // publish for this VA.
                                gen_at_revalidate = new_gen;
                            }
                            None => {
                                #[cfg(feature = "firefox-test-core")]
                                crate::serial_println!(
                                    "[PF/gen-abort] READAHEAD addr={:#x} mount={} \
                                     inode={} foff={:#x} gen_at_rev={} gen_now={} \
                                     — VMA replaced, releasing {} unmapped frames",
                                    faulting_addr, mount_idx, inode, file_base_offset,
                                    gen_at_revalidate, gen_now,
                                    n_pages.saturating_sub(i));
                                // Release every frame we have not yet installed.
                                // Frames already installed in earlier iterations
                                // (i' < i) are reachable via PTE refs and the
                                // cache, so they remain valid; the user keeps
                                // observing them through the existing PTEs.
                                for j in i..n_pages {
                                    let (_v, p, _f) = pages_to_map[j];
                                    crate::mm::pmm::free_page(p);
                                }
                                return false;
                            }
                        }
                    }
                }

                // ---- Bug-B fix: guard reference ----------------------------
                // Acquire a guard reference on `phys` BEFORE inserting it into
                // the page cache.  Without this, the following race is possible
                // on SMP systems:
                //
                //  CPU-A: cache::insert(foff, phys_A)  → cache ref = 1
                //  CPU-B: cache::insert(foff, phys_B)  → evicts phys_A
                //                                        cache ref(phys_A) → 0
                //                                        PMM frees phys_A
                //  CPU-A: page_ref_inc(phys_A)         → refcount resurrected
                //  CPU-A: map_page_in(vaddr, phys_A)   → PTE → kernel frame
                //
                // Holding a guard ref keeps phys alive even if the cache
                // evicts our entry before we finish installing the PTE.
                // The guard ref is released after the PTE install is complete
                // (or after we decide to discard the frame), restoring the
                // steady-state of cache-ref(1) + PTE-ref(1) = 2 for aliased
                // pages, or cache-ref(1) for private-copy paths.
                crate::mm::refcount::page_ref_inc(phys);

                // Always insert the clean page into the shared cache.
                // Pass the reference snapshot captured immediately after
                // fs.read so cache::insert can detect a sibling-CPU
                // writer that mutated the frame in the window between
                // the FS read and this cache install (W215 wrong-content
                // guard).  On non-diag builds the snapshot array does
                // not exist and we fall through to the plain insert.
                #[cfg(feature = "w215-diag")]
                crate::mm::cache::insert_with_expected(
                    mount_idx, inode, foff, phys, Some(&pages_snapshot[i]),
                );
                #[cfg(not(feature = "w215-diag"))]
                crate::mm::cache::insert(mount_idx, inode, foff, phys);

                // W215 diagnostic: MAP_SHARED + PROT_WRITE pages are expected
                // to mutate in-place (POSIX mmap(2) MAP_SHARED contract).  Mark
                // the shadow CRC entry so the walker suppresses false-positive
                // CRC-MISMATCH emission for these legitimate aliased writers.
                #[cfg(feature = "w215-diag")]
                if is_shared && is_writable_vma {
                    crate::mm::w215_crc::mark_writable_shared(phys);
                }

                // W215 diagnostic Arm-2: my own pre-insert witness is now
                // cleared (by preins_clear_on_insert inside cache::insert).
                // If a witness for this phys is STILL present, a sibling
                // CPU registered a pre-insert for the same phys — the
                // smoking-gun race for axis A.
                #[cfg(feature = "firefox-test-core")]
                crate::mm::w215_diag::preins_check_install(
                    phys, mount_idx, inode, foff,
                );

                // If another CPU already installed a PTE for this address,
                // discard our redundant frame: remove our cache entry (only if
                // it still names our phys — a concurrent insert may have
                // already replaced it with a different frame) and drop the
                // guard ref.  With the guard still held, phys cannot have been
                // handed to the PMM yet, so the dec-to-zero here is safe.
                let existing_pte = crate::mm::vmm::read_pte(cr3, vaddr);
                if existing_pte & crate::mm::vmm::PAGE_PRESENT != 0 {
                    // Another CPU won the race for this vaddr.  Our frame is
                    // redundant.  Conditionally evict from cache (only if our
                    // phys is still the cached value) then release the guard.
                    crate::mm::cache::evict_if_phys(mount_idx, inode, foff, phys);
                    // Guard ref + the ref we'd have used for the PTE both drop;
                    // cache::evict_if_phys already released the cache ref if it
                    // matched, so we only need to release the guard ref here.
                    // page_ref_dec returns the new count; if zero, the frame has
                    // no remaining holders and must be returned to the PMM.
                    if crate::mm::refcount::page_ref_dec(phys) == 0 {
                        crate::mm::pmm::free_page(phys);
                    }
                    crate::mm::vmm::invlpg(vaddr);
                    continue;
                }

                // MAP_PRIVATE + writable: give this process a private copy so
                // writes (GOT relocations, BSS init, etc.) don't corrupt the
                // cache page (which a parallel loader of the same .so still
                // expects to be the unrelocated file contents).
                //
                // MAP_SHARED + writable: alias the cache page so writes are
                // visible to other mappers — required by mmap(2) MAP_SHARED.
                //
                // Read-only VMAs: alias the cache page (saves memory).
                if needs_private_copy_vma {
                    if let Some(private_phys) = crate::mm::pmm::alloc_page() {
                        unsafe {
                            core::ptr::copy_nonoverlapping(
                                (PHYS_COW + phys) as *const u8,
                                (PHYS_COW + private_phys) as *mut u8,
                                crate::mm::pmm::PAGE_SIZE,
                            );
                        }
                        // Anti-aliasing install (POSIX mmap(2) MAP_PRIVATE;
                        // Intel SDM Vol. 3A §4.10.4.3).  The `existing_pte`
                        // present-check above (the `continue` back-out) and
                        // this install are not one atomic step, so a sibling
                        // CPU on a shared CR3 can publish a PTE for `vaddr`
                        // between them.  An unconditional `map_page_in` would
                        // then overwrite the winner's leaf PTE with our DIFFERENT
                        // `private_phys` frame — the cross-CPU store-visibility
                        // failure on a libxul private-writable page.
                        // `install_private_frame` re-checks under VMM_LOCK.
                        if install_private_frame(cr3, vaddr, page_flags, private_phys) {
                            // Cache keeps its ref to phys (the clean shared copy).
                            // Drop guard ref — steady state: cache ref(phys) = 1.
                            let _ = crate::mm::refcount::page_ref_dec(phys);
                        } else {
                            // Lost the race: a sibling already published this VA,
                            // and `private_phys` is freed.  Release the guard ref on
                            // the cache frame exactly as the winner path does, and
                            // move to the next readahead page.
                            #[cfg(feature = "firefox-test-core")]
                            {
                                static RACE: core::sync::atomic::AtomicU64 =
                                    core::sync::atomic::AtomicU64::new(0);
                                let n = RACE.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                                if n < 10 || n % 500 == 0 {
                                    crate::serial_println!(
                                        "[PF/ra-private-race] #{} vaddr={:#x} sibling \
                                         already mapped — dropping private frame {:#x}",
                                        n, vaddr, private_phys);
                                }
                            }
                            let _ = crate::mm::refcount::page_ref_dec(phys);
                            continue;
                        }
                    } else {
                        // PMM exhausted: cannot allocate a private copy.
                        //
                        // Aliasing the shared cache page with PAGE_WRITABLE set
                        // is unsafe: a subsequent ld-linux GOT relocation would
                        // corrupt the cache frame, which may be concurrently
                        // mapped read-only into other processes.  Those processes
                        // would inherit PIE-biased pointers, producing SIGSEGV /
                        // #GP at random VAs (W184/W185 root cause).
                        //
                        // Fail the fault instead.  Per POSIX mmap(2) and
                        // Intel SDM Vol. 3A §4.10.5, demand-paging is permitted
                        // to signal the faulting thread (SIGSEGV) when physical
                        // backing cannot be allocated.
                        //
                        // Refcount accounting: guard ref acquired at the top of
                        // this iteration must be released; cache::insert already
                        // holds the cache ref (rc → 1 steady state after drop).
                        let _ = crate::mm::refcount::page_ref_dec(phys);
                        return false;
                    }
                } else {
                    // MAP_SHARED writable, or any read-only mapping: alias
                    // the cache page directly.
                    //
                    // W215 H3a diagnostic: the cache entry for (mount,inode,foff)
                    // was just inserted by us (cache::insert above), so under
                    // normal operation the cache key WILL match our installer key.
                    // A mismatch here means another CPU raced in with a different
                    // key for the same phys between our insert and this check —
                    // a structural aliasing bug distinct from the MAP_SHARED case
                    // in the cache-hit arm above.
                    #[cfg(feature = "firefox-test-core")]
                    if is_writable_vma {
                        if let Some((c_mount, c_inode, c_off)) =
                            crate::mm::cache::is_phys_in_cache(phys)
                        {
                            if c_mount != mount_idx || c_inode != inode || c_off != foff {
                                PFH_WRITABLE_ALIAS_CACHE.fetch_add(1, Ordering::Relaxed);
                                crate::serial_println!(
                                    "[H3a] ALIAS-CACHE readahead phys={:#x} \
                                     cache_key=({},{:#x},{:#x}) installer_key=({},{:#x},{:#x}) \
                                     rip={:#x}",
                                    phys,
                                    c_mount, c_inode, c_off,
                                    mount_idx, inode, foff,
                                    frame.rip,
                                );
                            }
                        }
                    }
                    // Anti-aliasing install (POSIX mmap(2) MAP_SHARED / read-
                    // only alias; Intel SDM Vol. 3A §4.10.4.3).  The loop-top
                    // `existing_pte` present-check and this install are not one
                    // atomic step, so a sibling CPU on a shared CR3 can publish
                    // a PTE for `vaddr` in between.  `phys` is THIS CPU's fresh
                    // readahead frame; an unconditional `map_page_in` would
                    // overwrite the sibling's already-published PTE (which may
                    // reference a DIFFERENT frame) with ours — a two-frame alias.
                    // Install with a present-recheck atomic under VMM_LOCK; the
                    // PTE ref is taken (inc) only on a successful install.
                    if crate::mm::vmm::map_page_in_if_absent(
                        cr3, vaddr, phys, page_flags)
                    {
                        crate::mm::refcount::page_ref_inc(phys); // PTE reference
                        // Drop guard ref — steady state: cache(1) + PTE(1) = 2.
                        let _ = crate::mm::refcount::page_ref_dec(phys);
                        crate::mm::vmm::invlpg(vaddr);
                    } else {
                        // Lost the race: a sibling already published this VA.
                        // Our `phys` is the redundant frame — mirror the loop-top
                        // back-out: conditionally evict our cache entry (only if
                        // it still names our phys), drop the guard ref, free the
                        // frame if it reached zero, refresh THIS CPU's TLB, and
                        // move to the next readahead page.  No PTE ref is taken.
                        #[cfg(feature = "firefox-test-core")]
                        {
                            static RACE: core::sync::atomic::AtomicU64 =
                                core::sync::atomic::AtomicU64::new(0);
                            let n = RACE.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                            if n < 10 || n % 500 == 0 {
                                crate::serial_println!(
                                    "[PF/ra-alias-race] #{} vaddr={:#x} phys={:#x} \
                                     sibling already mapped — discarding our frame",
                                    n, vaddr, phys);
                            }
                        }
                        crate::mm::cache::evict_if_phys(mount_idx, inode, foff, phys);
                        if crate::mm::refcount::page_ref_dec(phys) == 0 {
                            crate::mm::pmm::free_page(phys);
                        }
                        crate::mm::vmm::invlpg(vaddr);
                        continue;
                    }
                }
            }

            // Log progress periodically
            #[cfg(feature = "firefox-test-trace")]
            {
                static PF_VERIFY_N: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
                let vn = PF_VERIFY_N.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                if vn % 100 == 0 || vn < 5 {
                    crate::serial_println!(
                        "[PF/readahead] #{} addr={:#x} readahead={} pages",
                        vn, page_addr, n_pages);
                }
            }

            if mapped_faulting {
                return true;  // Readahead handled the faulting page + extras.
            }

            // Fallback: readahead failed entirely — allocate single page.
            if let Some(phys) = crate::mm::pmm::alloc_page() {
                unsafe {
                    core::ptr::write_bytes((PHYS_OFF_FILE + phys) as *mut u8, 0, 0x1000);
                }
                // W215 diagnostic Arm-1+2: open the pre-insert race window
                // for `phys` at the single-page fallback site.
                #[cfg(feature = "firefox-test-core")]
                {
                    crate::mm::w215_diag::prov_record(
                        phys,
                        crate::mm::w215_diag::KIND_PHYS_OFF_WRITE_PRE_INSERT,
                        crate::mm::w215_diag::pack_cache_key(inode, file_page_offset),
                    );
                    crate::mm::w215_diag::preins_register(
                        phys,
                        crate::mm::w215_diag::SITE_PFH_SINGLEPAGE,
                        mount_idx, inode, file_page_offset,
                    );
                }
                // Snapshot the FS handle out of MOUNTS (one short critical
                // section) and dispatch the read with the lock released.
                // This is the fix for issues #78 (cross-CPU contention) and
                // #82 (same-thread recursion when the FS read itself faults
                // on a kernel buffer): once we hold an Arc, the FS object
                // is alive without us blocking any other CPU and without
                // re-entering MOUNTS from the nested PF handler.
                //
                // If MOUNTS happens to be momentarily contended we spin
                // briefly; cross-CPU contention is bounded because no FS
                // dispatches happen under the lock anymore — only the Arc
                // clone, which is a couple of atomic ops.
                let mut spin_iters: u32 = 0;
                const SPIN_BOUND: u32 = 1 << 24;
                let fs_opt: Option<Arc<dyn crate::vfs::FileSystemOps>> = loop {
                    if let Some(mounts) = crate::vfs::MOUNTS.try_lock() {
                        break mounts.get(mount_idx).map(|m| m.fs.clone());
                    }
                    core::hint::spin_loop();
                    spin_iters += 1;
                    // Bounded spin (defence-in-depth): if a non-VFS callsite
                    // ever holds MOUNTS across an FS dispatch and the FS
                    // dispatch faults on a kernel buffer, the same-thread
                    // recursion would wedge here.  Drop the page rather than
                    // wedge — `cache::insert` and the map_page_in below will
                    // skip on the None path.
                    if spin_iters >= SPIN_BOUND {
                        crate::serial_println!(
                            "[PF] MOUNTS spin exceeded bound at faulting_addr={:#x} \
                             rip={:#x} — leaving page unread (likely same-thread \
                             MOUNTS recursion outside vfs::*; see #82 follow-up)",
                            faulting_addr, frame.rip,
                        );
                        break None;
                    }
                };
                // W215 single-page reference snapshot — populated right
                // after fs.read returns Ok, consumed by the
                // cache::insert_with_expected call below.  See readahead-
                // path snapshot for rationale.  Diagnostic-only.
                #[cfg(feature = "w215-diag")]
                let mut sp_snapshot: [u8; 64] = [0u8; 64];
                if let Some(fs) = fs_opt {
                    let buf = unsafe {
                        core::slice::from_raw_parts_mut(
                            (PHYS_OFF_FILE + phys) as *mut u8, 0x1000)
                    };
                    // See readahead-path commentary above: a failed
                    // filesystem read here MUST NOT install a zero-filled
                    // page into the cache, since later mappers of the same
                    // (mount,inode,offset) will accept the cached frame as
                    // authoritative file contents.  Free the frame and let
                    // the page-fault propagate as SIGSEGV — POSIX-equivalent
                    // behaviour for I/O errors during demand-page.
                    //
                    // PFH-RETRY-1: ride out a *transient* backing-store stall
                    // before surfacing the fault as a SIGSEGV.  Under a heavy
                    // fork/teardown storm (e.g. the GTK/X11 GUI launch path
                    // spawning ~200 threads plus a vfork glxtest child) a
                    // HEALTHY block device can miss its per-request
                    // no-progress deadline simply because its request queue is
                    // momentarily saturated — the same transient condition the
                    // ext2 read path already tolerates with a bounded
                    // yield-then-retry (see `Ext2Fs::read_sectors_retry`).  The
                    // single `fs.read` below, however, gives up after exactly
                    // ONE such window and delivers SIGSEGV, killing the faulting
                    // process even though its code/data page is perfectly
                    // readable a moment later.  On a real kernel a demand-fault
                    // that races a transient device stall blocks and retries the
                    // I/O; it does NOT SIGBUS the process unless the device is
                    // genuinely, durably wedged.  We approximate that here with a
                    // bounded outer retry: on a failed read we `yield_cpu()` so
                    // the device's in-flight requests can drain and the storm
                    // subsides, then re-issue.  The budget is bounded so a truly
                    // dead device still fails the fault in finite time (POSIX
                    // SIGBUS/SIGSEGV on a durable I/O error during demand-page).
                    //
                    // The freshly-allocated `phys` frame is reused across
                    // attempts; it was zero-filled once above and a failed
                    // `fs.read` leaves the slice's contents unspecified but never
                    // installs them, so re-reading into it is sound.
                    const PFH_READ_ATTEMPTS: u32 = 8;
                    let mut read_ok = false;
                    for attempt in 0..PFH_READ_ATTEMPTS {
                        if fs.read(inode, file_page_offset, buf).is_ok() {
                            read_ok = true;
                            break;
                        }
                        // Give the contended device room to drain before the
                        // next attempt.  Never allocates, never takes a sleeping
                        // lock — safe on the page-fault path.  Skip the yield on
                        // the final attempt (nothing follows it).
                        if attempt + 1 < PFH_READ_ATTEMPTS {
                            crate::sched::yield_cpu();
                        }
                    }
                    if !read_ok {
                        crate::mm::pmm::free_page(phys);
                        #[cfg(feature = "firefox-test-core")]
                        crate::serial_println!(
                            "[PF/io-err] single-page read failed inode={} foff={:#x} addr={:#x} (after {} attempts)",
                            inode, file_page_offset, page_addr, PFH_READ_ATTEMPTS);
                        return false;
                    }
                    // Snapshot the first 64 bytes immediately.  Any later
                    // divergence at cache::insert is a sibling-CPU writer.
                    #[cfg(feature = "w215-diag")]
                    unsafe {
                        let src = (PHYS_OFF_FILE + phys) as *const u8;
                        for b in 0..64 {
                            sp_snapshot[b] = core::ptr::read_volatile(src.add(b));
                        }
                    }
                } else {
                    // We never even reached the FS dispatch (MOUNTS spin
                    // bound exhausted).  Don't poison the cache with a
                    // zero page — fail the fault.
                    crate::mm::pmm::free_page(phys);
                    return false;
                }
                // === W216 Hypothesis-V fix: post-I/O VMA re-validation (single-page path) ===
                //
                // Same race as the readahead path above.  Between the PROCESS_TABLE
                // drop (before I/O) and here, a sibling CPU running sys_mmap
                // MAP_FIXED Phase 2b may have freed the frames backing this VA and
                // replaced the VMA with a new one.  Re-validate before installing.
                // W216 H_5j-B: capture the VmSpace generation post-revalidate
                // and re-check it just before the cache::insert + map_page_in
                // below.  Single-page path has one install, but a sibling CPU
                // can still mutate the address space between the revalidate
                // critical section and the install — same race class as the
                // readahead arm above.  See `VmSpace::generation` doc comment.
                let mut sp_vm_generation:
                    Option<alloc::sync::Arc<core::sync::atomic::AtomicU64>> = None;
                let mut sp_gen_at_revalidate: u64 = 0;
                {
                    let still_valid = {
                        let _pt_mark = crate::proc::mark_process_table_held();
                        let procs = crate::proc::PROCESS_TABLE.lock();
                        let vs_opt = crate::proc::address_space_at(&procs, pid, cr3);
                        if let Some(vs) = vs_opt {
                            sp_vm_generation = Some(vs.generation.clone());
                            sp_gen_at_revalidate =
                                vs.generation.load(core::sync::atomic::Ordering::Acquire);
                        }
                        vs_opt
                            .and_then(|vs| vs.find_vma(faulting_addr))
                            .map(|v| {
                                matches!(&v.backing,
                                    crate::mm::vma::VmBacking::File {
                                        mount_idx: m, inode: ino, offset: o, ..
                                    } if *m == mount_idx && *ino == inode && *o == file_base_offset)
                                && v.base == vma_base
                                && v.base + v.length == vma_end
                            })
                            .unwrap_or(false)
                    };
                    if !still_valid {
                        // VMA replaced during I/O.  Release the frame and let
                        // the user re-fault against the replacement VMA.
                        #[cfg(feature = "firefox-test-core")]
                        crate::serial_println!(
                            "[PF/revalidate] SINGLE-PAGE VMA stale after I/O addr={:#x} \
                             mount={} inode={} foff={:#x} — dropping frame",
                            faulting_addr, mount_idx, inode, file_page_offset);
                        crate::mm::pmm::free_page(phys);
                        return false;
                    }
                }
                // W216 H_5j-B: re-check generation immediately before install.
                if let Some(g) = sp_vm_generation.as_ref() {
                    let gen_now = g.load(core::sync::atomic::Ordering::Acquire);
                    if gen_now != sp_gen_at_revalidate {
                        // Coarse whole-address-space bump: re-confirm the
                        // specific VMA before aborting (a bare abort returns
                        // false → fatal SIGSEGV, with no re-fault path).  Only
                        // a genuine teardown/replace of THIS VMA must abort.
                        match revalidate_file_vma_generation(
                            pid, cr3, faulting_addr, mount_idx, inode,
                            file_base_offset, vma_base, vma_end)
                        {
                            Some(new_gen) => { sp_gen_at_revalidate = new_gen; }
                            None => {
                                #[cfg(feature = "firefox-test-core")]
                                crate::serial_println!(
                                    "[PF/gen-abort] SINGLE-PAGE addr={:#x} mount={} \
                                     inode={} foff={:#x} gen_at_rev={} gen_now={} \
                                     — VMA replaced, dropping frame",
                                    faulting_addr, mount_idx, inode, file_page_offset,
                                    sp_gen_at_revalidate, gen_now);
                                crate::mm::pmm::free_page(phys);
                                return false;
                            }
                        }
                    }
                }
                // Bug-B fix (single-page fallback): hold a guard reference
                // before inserting into the cache, mirroring the readahead-
                // path fix above.  Without the guard, a concurrent cache::insert
                // for the same (mount,inode,offset) can evict our entry and
                // drop phys's refcount to zero — handing the frame to the PMM
                // for reuse — in the window between cache::insert returning and
                // the PTE installation below.
                crate::mm::refcount::page_ref_inc(phys);
                // Pass the post-fs.read snapshot so the cache insert can
                // detect a sibling-CPU writer that mutated the frame in
                // the window between the FS read and this install.
                #[cfg(feature = "w215-diag")]
                crate::mm::cache::insert_with_expected(
                    mount_idx, inode, file_page_offset, phys, Some(&sp_snapshot),
                );
                #[cfg(not(feature = "w215-diag"))]
                crate::mm::cache::insert(mount_idx, inode, file_page_offset, phys);

                // W215 diagnostic: mark MAP_SHARED + PROT_WRITE pages as
                // legitimate aliased writers so the CRC walker suppresses
                // false-positive mismatch emission.  `is_writable_spf` is
                // declared below; inline the flag expression here to keep
                // this block in the natural insert-call sequence.
                #[cfg(feature = "w215-diag")]
                if is_shared && (page_flags & crate::mm::vmm::PAGE_WRITABLE != 0) {
                    crate::mm::w215_crc::mark_writable_shared(phys);
                }

                // W215 diagnostic Arm-2 (single-page fallback): same
                // semantic as the readahead path — own witness now cleared,
                // a residual witness is a sibling-CPU race on the same phys.
                #[cfg(feature = "firefox-test-core")]
                crate::mm::w215_diag::preins_check_install(
                    phys, mount_idx, inode, file_page_offset,
                );

                // Bug-C fix (single-page fallback): MAP_PRIVATE + writable
                // mappings must receive a private copy of the cache page, not
                // an alias.  Aliasing the shared frame with PAGE_WRITABLE set
                // allows ld-linux GOT relocations to corrupt the cache page,
                // which any concurrent MAP_PRIVATE reader of the same
                // (mount,inode,offset) will inherit — yielding PIE-biased
                // pointers that fault at random virtual addresses depending on
                // which process's base they were computed for (W184/W185/W188
                // root cause).
                //
                // Mirrors the same guard applied in the cache-hit path
                // (lines ~1098-1122) and the readahead OOM-fallback path
                // (lines ~1349-1370).  Per POSIX mmap(2) and Intel SDM
                // Vol. 3A §4.10.5, demand-paging may fail with SIGSEGV when
                // physical backing cannot be obtained — observable behaviour
                // identical to ENOMEM from mmap(2).
                let is_writable_spf = page_flags & crate::mm::vmm::PAGE_WRITABLE != 0;
                let needs_private_copy_spf = is_writable_spf && !is_shared;
                if needs_private_copy_spf {
                    if let Some(private_phys) = crate::mm::pmm::alloc_page() {
                        const COW_SPF: u64 = 0xFFFF_8000_0000_0000;
                        unsafe {
                            core::ptr::copy_nonoverlapping(
                                (COW_SPF + phys) as *const u8,
                                (COW_SPF + private_phys) as *mut u8,
                                crate::mm::pmm::PAGE_SIZE,
                            );
                        }
                        // Anti-aliasing install (POSIX mmap(2) MAP_PRIVATE;
                        // Intel SDM Vol. 3A §4.10.4.3).  On a shared CR3 two CPUs
                        // can take a not-present #PF on the SAME private-writable
                        // VA (a libxul GOT/PLT/.data/.bss page) concurrently and
                        // each reach this single-page fallback with its own
                        // `private_phys`.  An unconditional `map_page_in` lets
                        // the loser overwrite the winner's leaf PTE with a
                        // DIFFERENT frame — the cross-CPU store-visibility
                        // failure.  `install_private_frame` re-checks under VMM_LOCK.
                        if install_private_frame(cr3, page_addr, page_flags, private_phys) {
                            // Cache keeps its own ref to phys (clean shared copy).
                            // Release guard — steady state: cache ref(phys) = 1.
                            let _ = crate::mm::refcount::page_ref_dec(phys);
                            return true;
                        }
                        // Lost the race: a sibling already published this VA, and
                        // `private_phys` is freed.  Release the guard ref on the cache
                        // frame exactly as the winner path does, and report success so
                        // the faulting instruction re-walks to the winner's PTE.
                        #[cfg(feature = "firefox-test-core")]
                        {
                            static RACE: core::sync::atomic::AtomicU64 =
                                core::sync::atomic::AtomicU64::new(0);
                            let n = RACE.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                            if n < 10 || n % 500 == 0 {
                                crate::serial_println!(
                                    "[PF/spf-private-race] #{} addr={:#x} sibling \
                                     already mapped — dropping private frame {:#x}",
                                    n, page_addr, private_phys);
                            }
                        }
                        let _ = crate::mm::refcount::page_ref_dec(phys);
                        return true;
                    } else {
                        // PMM exhausted: cannot allocate a private copy.
                        //
                        // Aliasing the shared cache page with PAGE_WRITABLE set
                        // is unsafe — a subsequent write (e.g., ld-linux GOT
                        // relocation) would corrupt the cache frame for all
                        // other concurrent mappers of this (mount,inode,offset).
                        // Fail the fault instead.  Per POSIX mmap(2) and
                        // Intel SDM Vol. 3A §4.10.5, demand-paging is permitted
                        // to signal the faulting thread (SIGSEGV) when physical
                        // backing cannot be allocated.
                        //
                        // Refcount accounting: cache::insert holds the cache ref
                        // (rc → 1 steady state after guard drop); release only
                        // the guard ref acquired above.
                        let _ = crate::mm::refcount::page_ref_dec(phys);
                        return false;
                    }
                } else {
                    // MAP_SHARED writable, or any read-only mapping: alias the
                    // cache page directly.  Writes via MAP_SHARED are visible to
                    // all other mappers — required by mmap(2) MAP_SHARED contract.
                    //
                    // W215 H3a diagnostic: mirror the readahead-arm check.
                    // The single-page path inserts under (mount_idx, inode,
                    // file_page_offset); if is_phys_in_cache returns a different
                    // key, a concurrent re-insertion race has occurred.
                    #[cfg(feature = "firefox-test-core")]
                    if is_writable_spf {
                        if let Some((c_mount, c_inode, c_off)) =
                            crate::mm::cache::is_phys_in_cache(phys)
                        {
                            if c_mount != mount_idx || c_inode != inode || c_off != file_page_offset {
                                PFH_WRITABLE_ALIAS_CACHE.fetch_add(1, Ordering::Relaxed);
                                crate::serial_println!(
                                    "[H3a] ALIAS-CACHE single-page phys={:#x} \
                                     cache_key=({},{:#x},{:#x}) installer_key=({},{:#x},{:#x}) \
                                     rip={:#x}",
                                    phys,
                                    c_mount, c_inode, c_off,
                                    mount_idx, inode, file_page_offset,
                                    frame.rip,
                                );
                            }
                        }
                    }
                    // W215 diagnostic Arm-1 (single-page alias install
                    // — install-race witness already probed above after
                    // cache::insert).
                    #[cfg(feature = "firefox-test-core")]
                    crate::mm::w215_diag::prov_record(
                        phys,
                        crate::mm::w215_diag::KIND_PFH_INSTALL,
                        crate::mm::w215_diag::pack_cache_key(inode, file_page_offset),
                    );
                    // Anti-aliasing install (POSIX mmap(2) MAP_SHARED / read-
                    // only alias; Intel SDM Vol. 3A §4.10.4.3).  `phys` is THIS
                    // CPU's fresh single-page frame.  On a shared CR3 a sibling
                    // can publish a PTE for `page_addr` (referencing a possibly-
                    // DIFFERENT frame) between this CPU's fault and this install;
                    // an unconditional `map_page_in` would overwrite it with our
                    // frame — a two-frame alias.  Install with a present-recheck
                    // atomic under VMM_LOCK; the PTE ref is taken only on a
                    // successful install.
                    if crate::mm::vmm::map_page_in_if_absent(
                        cr3, page_addr, phys, page_flags)
                    {
                        crate::mm::refcount::page_ref_inc(phys); // PTE reference
                        crate::mm::vmm::invlpg(page_addr);
                        // Release guard — steady state: cache(1) + PTE(1) = 2.
                        let _ = crate::mm::refcount::page_ref_dec(phys);
                        return true;
                    }
                    // Lost the race: a sibling already published this VA.  Our
                    // `phys` is the redundant frame — conditionally evict our
                    // cache entry (only if it still names our phys), release the
                    // guard ref, free the frame if it reached zero, refresh THIS
                    // CPU's TLB, and report success.  No PTE ref is taken.
                    #[cfg(feature = "firefox-test-core")]
                    {
                        static RACE: core::sync::atomic::AtomicU64 =
                            core::sync::atomic::AtomicU64::new(0);
                        let n = RACE.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                        if n < 10 || n % 500 == 0 {
                            crate::serial_println!(
                                "[PF/spf-alias-race] #{} addr={:#x} phys={:#x} \
                                 sibling already mapped — discarding our frame",
                                n, page_addr, phys);
                        }
                    }
                    crate::mm::cache::evict_if_phys(mount_idx, inode, file_page_offset, phys);
                    if crate::mm::refcount::page_ref_dec(phys) == 0 {
                        crate::mm::pmm::free_page(phys);
                    }
                    crate::mm::vmm::invlpg(page_addr);
                    return true;
                }
                return true;
            }
            return false; // OOM
        }

        // Use the stable higher-half mapping (PHYS_OFF) for all physical
        // memory accesses — the identity map in PML4[0] may have been
        // corrupted by user mmap() operations splitting 2MiB huge pages.
        const PHYS_OFF: u64 = 0xFFFF_8000_0000_0000;

        match &vma.backing {
            crate::mm::vma::VmBacking::Anonymous => {
                // Capture the faulting VMA's identity for the precise
                // re-validation below.  PROCESS_TABLE is released across the
                // allocation, so every value carried over the gap must be a
                // `Copy` scalar extracted here, while the borrow is still live.
                // `prot` is captured because `page_flags` is derived from it and
                // a concurrent mprotect must invalidate the install (see
                // `anon_vma_identity_matches`).
                let anon_vma_base = vma.base;
                let anon_vma_end = vma.end();
                let anon_vma_prot = vma.prot;
                #[cfg(feature = "firefox-test-core")]
                {
                    static ANON_PF_N: core::sync::atomic::AtomicU64
                        = core::sync::atomic::AtomicU64::new(0);
                    let n = ANON_PF_N.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                    // Sample every 500K anonymous faults to see address distribution.
                    if n % 500_000 == 0 {
                        crate::serial_println!(
                            "[PF/anon] #{} addr={:#x} vma=[{:#x}..{:#x}] is_write={}",
                            n, page_addr, vma.base, vma.end(), is_write
                        );
                    }
                }
                // W216 H_5j-B (unified concurrency): sample the VmSpace
                // generation before the allocation+zero+install sequence.
                // Anonymous faults have a narrower race window than file-backed
                // (no I/O drop of PROCESS_TABLE) but a sibling-CPU
                // sys_munmap / MAP_FIXED Phase 2b can still mutate the VMA list
                // between the find_vma above and the install below; the check
                // keeps the abort-and-retry invariant uniform across all PFH
                // install arms.  See `VmSpace::generation`.
                let gen_at_start =
                    vm_space.generation.load(core::sync::atomic::Ordering::Acquire);

                // ── Fast path: allocate WITHOUT releasing PROCESS_TABLE ───────
                //
                // `try_alloc_page` is the plain bitmap allocation with no
                // OOM-killer escalation, so it never reaches the code that
                // needs this lock released.  Keeping the common case on this
                // path matters: the anonymous demand fault is one of the
                // hottest paths in the kernel, and a lock release plus
                // re-acquisition plus re-validation on every fault would be a
                // permanent cost paid to handle a condition that only arises
                // under exhaustion.  So the hot path keeps exactly the cost and
                // exactly the generation check it always had.
                if let Some(phys) = crate::mm::pmm::try_alloc_page() {
                    // Re-check generation immediately before install.
                    let gen_now =
                        vm_space.generation.load(core::sync::atomic::Ordering::Acquire);
                    if gen_now != gen_at_start {
                        // The whole-address-space generation moved.  This is
                        // USUALLY an unrelated concurrent mapping (a sibling
                        // thread's mmap, or a `clone` mmapping a worker stack),
                        // NOT a change to the faulting VMA.  A bare "generation
                        // moved → return false" delivers a fatal SIGSEGV (no
                        // re-fault path), killing the process on every unrelated
                        // race — observed when a llvmpipe thread pool spawns
                        // concurrently with a loader heap/.bss demand-fault.
                        // Re-confirm the specific VMA is still an anonymous
                        // mapping covering this VA before aborting.  PROCESS_TABLE
                        // is HELD on this path, so re-validate via the
                        // already-borrowed `vm_space` directly — re-locking
                        // PROCESS_TABLE would self-deadlock.  Only a genuine
                        // teardown/replace (VMA gone, or no longer Anonymous at
                        // the same base/end) must abort.
                        let still_anon = vm_space.find_vma(page_addr)
                            .map(|v| anon_vma_identity_matches(
                                v, anon_vma_prot, anon_vma_base, anon_vma_end))
                            .unwrap_or(false);
                        if !still_anon {
                            #[cfg(feature = "firefox-test-core")]
                            {
                                static CNT: core::sync::atomic::AtomicU64 =
                                    core::sync::atomic::AtomicU64::new(0);
                                let n = CNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                                if n < 5 || n % 500 == 0 {
                                    crate::serial_println!(
                                        "[PF/gen-abort] ANON #{} addr={:#x} \
                                         gen_at_start={} gen_now={} — VMA replaced, \
                                         releasing frame",
                                        n, page_addr, gen_at_start, gen_now);
                                }
                            }
                            crate::mm::pmm::free_page(phys);
                            return false;
                        }
                        // else: unrelated bump — fall through and install.
                    }
                    return install_anon_frame(cr3, page_addr, page_flags, phys);
                }

                // ── Slow path: the frame bitmap is full ───────────────────────
                //
                // Release PROCESS_TABLE before retrying through `alloc_page`,
                // which escalates to the OOM killer.  The killer cannot read
                // the process table through a lock this CPU already owns: it
                // declines immediately (`mm::oom`, "caller already owns
                // PROCESS_TABLE") and the allocation fails without any reclaim
                // ever being attempted.  A failed allocation here makes
                // `handle_page_fault` return `false`.  For a ring-3 fault that
                // costs one process — recoverable.  For a *ring-0* fault it is
                // machine-fatal: this handler does not consult CPL, and a
                // kernel-mediated bulk copy writing into a not-yet-faulted user
                // page has no fault-fixup path to return to, so the fault
                // escalates to a bugcheck.  Holding the table across the
                // escalation therefore converts survivable memory pressure into
                // a dead machine, while suppressing the one mechanism that
                // could have satisfied the request.  The copy-on-write arm and
                // the file-backed arm both already release before their
                // fault-time work; this brings the anonymous arm to the same
                // discipline, and pays for it only when memory is actually out.
                //
                // Why releasing here is SAFE.  What the lock protects on this
                // path is the `Process` entry and the `VmSpace`/VMA list read
                // through it; every value carried across the gap is a `Copy`
                // scalar already extracted (`cr3`, `page_addr`, `page_flags`,
                // and the VMA identity captured above).  The address space
                // cannot be torn down underneath us, because the thread running
                // this handler *is* a thread of the faulting process and
                // teardown cannot complete while it is executing.  What a
                // sibling CPU *can* do is mutate the VMA list (`sys_munmap`,
                // `MAP_FIXED` Phase 2b, `MADV_DONTNEED`) — which is precisely
                // what the re-validation below detects, and the install itself
                // is separately CAS-guarded by `map_page_in_if_absent`.  Lock
                // ordering is unchanged: PROCESS_TABLE is the top of the order
                // and is re-acquired alone, never while holding anything else
                // (#703 / #708).
                drop(procs);
                // The held-*mark*, not the guard, is what the allocator's OOM
                // path reads (`proc::process_table_held_here`).  It is bound at
                // function scope so that it deliberately outlives each arm's
                // guard, which means dropping the guard alone would leave the
                // OOM killer still declining and change nothing.  Release both.
                drop(_pt_mark);
                let phys = match crate::mm::pmm::alloc_page() {
                    Some(p) => p,
                    None => return false, // genuinely out of memory after reclaim
                };
                // Re-validate under a fresh acquisition before installing: the
                // generation lives in the `VmSpace` we just released, so the
                // identity test replaces the generation compare here.  The
                // decision is the same in all three cases — nothing changed, an
                // unrelated sibling mmap bumped the generation (proceed either
                // way), or this VMA was itself removed/replaced (abort).
                if revalidate_anon_vma_generation(
                    pid, page_addr, cr3, anon_vma_prot,
                    anon_vma_base, anon_vma_end).is_none()
                {
                    #[cfg(feature = "firefox-test-core")]
                    {
                        static CNT: core::sync::atomic::AtomicU64 =
                            core::sync::atomic::AtomicU64::new(0);
                        let n = CNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                        if n < 5 || n % 500 == 0 {
                            crate::serial_println!(
                                "[PF/gen-abort] ANON-slow #{} addr={:#x} \
                                 vma=[{:#x}..{:#x}] — VMA replaced, releasing frame",
                                n, page_addr, anon_vma_base, anon_vma_end);
                        }
                    }
                    crate::mm::pmm::free_page(phys);
                    return false;
                }
                // Like the file-backed arm, this narrows the race rather than
                // closing it: `revalidate_anon_vma_generation` drops its guard
                // before returning, so a `munmap` landing between the re-check
                // and this install still publishes into a range being torn down.
                // `map_page_in_if_absent` inside `install_anon_frame` guards
                // double-install, not VMA liveness; full closure needs the
                // fault-fixup mechanism this tree still lacks.
                return install_anon_frame(cr3, page_addr, page_flags, phys);
            }
            crate::mm::vma::VmBacking::Device { phys_base } => {
                // Identity-map device memory (no allocation needed)
                let offset = page_addr - vma.base;
                let phys = phys_base + offset;
                crate::mm::vmm::map_page_in_fault_path(cr3, page_addr, phys, page_flags | crate::mm::vmm::PAGE_NO_CACHE);
                crate::mm::vmm::invlpg(page_addr);
                return true;
            }
            // The segment's own frame, with PROCESS_TABLE held since the lookup.
            crate::mm::vma::VmBacking::Shm { shmid, offset } => {
                let offset = offset + (page_addr - vma.base);
                return crate::ipc::sysv_shm::map_page(cr3, page_addr, *shmid, offset, page_flags,
                    crate::mm::vmm::map_page_in_if_absent);
            }
            crate::mm::vma::VmBacking::File { .. } => unreachable!(),
        }
    }

    false
}

// ISR stub macro — creates a naked function that pushes state and calls exception_handler.
//
// Stack layout on entry to exception_handler (addresses increase upward):
//
//   [rsp+0]   r15   ← last pushed (lowest addr)
//   [rsp+8]   r14
//   [rsp+16]  r13
//   [rsp+24]  r12
//   [rsp+32]  rbp
//   [rsp+40]  rbx
//   [rsp+48]  r11
//   [rsp+56]  r10
//   [rsp+64]  r9
//   [rsp+72]  r8
//   [rsp+80]  rdi
//   [rsp+88]  rsi
//   [rsp+96]  rdx
//   [rsp+104] rcx
//   [rsp+112] rax   ← first pushed (highest addr before InterruptFrame)
//   [rsp+120] error_code (real for isr_with_error, 0 for isr_no_error)
//   [rsp+128] InterruptFrame { rip, cs, rflags, rsp, ss }  ← rdx arg to handler
//
// Equivalently, from an `InterruptFrame*` pointer `frame`:
//   frame[-1] = error_code
//   frame[-2] = rax
//   frame[-3] = rcx
//   frame[-4] = rdx
//   frame[-5] = rsi
//   frame[-6] = rdi
//   frame[-7] = r8
//   frame[-8] = r9
//   frame[-9] = r10
//   frame[-10]= r11
//   frame[-11]= rbx
//   frame[-12]= rbp
//   frame[-13]= r12
//   frame[-14]= r13
//   frame[-15]= r14
//   frame[-16]= r15
//
// ── Direction flag ──────────────────────────────────────────────────────────
// The first instruction of EVERY gate stub, here and in irq.rs, is CLD.  An
// interrupt or trap gate clears TF, NT, RF and VM (and IF for an interrupt
// gate) but leaves DF as the interrupted code had it (Intel SDM Vol. 3A, "Flag
// Usage By Exception- or Interrupt-Handler Procedure").  DF is not privileged,
// and the kernel's own backwards memmove sets it too, so either can be
// interrupted with DF=1.  Compiled code assumes DF=0 at every call (System V
// AMD64 psABI §3.2.1): with DF=1 a REP MOVS/STOS writes below its target and
// leaves the target itself unwritten.  CLD is unconditional — unlike CLAC it
// exists on every CPU — and IRETQ reloads the interrupted RFLAGS, so the
// interrupted code keeps its own DF.  SYSCALL clears DF through IA32_FMASK.
macro_rules! isr_no_error {
    ($name:ident, $vector:expr) => {
        #[unsafe(naked)]
        extern "C" fn $name() {
            // Naked ISR stub. Saves all GPRs, calls handler, restores, irets.
            core::arch::naked_asm!(
                "cld",              // DF=0 for compiled code (see "Direction flag" above)
                // ── SMAP entry guard ────────────────────────────────────
                // Force EFLAGS.AC=0 at the gate.  An IDT entry leaves AC
                // at whatever the interrupted context held; for a ring-3
                // entry an attacker may have set AC=1 from userspace
                // (the AC bit is not privileged — CWE-269 / CWE-693).
                // Without this clear, any latent unbracketed kernel-side
                // user-pointer deref runs with SMAP disabled, converting
                // a fail-stop fault into an arbitrary-kernel-write
                // primitive.  Per Intel SDM Vol. 2A (CLAC) the
                // instruction raises #UD if CR4.SMAP=0, so we gate the
                // emit on the `SMAP_ENABLED` runtime flag.
                "cmp byte ptr [rip + {smap_enabled}], 0",
                "je 90f",
                "clac",
                "90:",
                "push 0",           // Fake error code
                // caller-saved (scratch) registers
                "push rax",
                "push rcx",
                "push rdx",
                "push rsi",
                "push rdi",
                "push r8",
                "push r9",
                "push r10",
                "push r11",
                // callee-saved registers (needed for full GPR dump)
                "push rbx",
                "push rbp",
                "push r12",
                "push r13",
                "push r14",
                "push r15",
                "mov rdi, {vector}",   // arg1: vector
                "mov rsi, 0",          // arg2: error code (0)
                "lea rdx, [rsp + 128]", // arg3: pointer to InterruptFrame
                "call {handler}",
                "pop r15",
                "pop r14",
                "pop r13",
                "pop r12",
                "pop rbp",
                "pop rbx",
                "pop r11",
                "pop r10",
                "pop r9",
                "pop r8",
                "pop rdi",
                "pop rsi",
                "pop rdx",
                "pop rcx",
                "pop rax",
                "add rsp, 8",       // Pop fake error code
                "iretq",
                vector = const $vector,
                handler = sym exception_handler,
                smap_enabled = sym crate::arch::x86_64::smap::SMAP_ENABLED,
            );
        }
    };
}

macro_rules! isr_with_error {
    ($name:ident, $vector:expr) => {
        #[unsafe(naked)]
        extern "C" fn $name() {
            // Naked ISR stub for exceptions that push an error code.
            core::arch::naked_asm!(
                "cld",              // DF=0 for compiled code (see "Direction flag" above)
                // ── SMAP entry guard ────────────────────────────────────
                // See `isr_no_error!` for the threat model.  Same
                // rationale: clear EFLAGS.AC at the IDT gate so a
                // ring-3 attacker cannot inherit AC=1 into the kernel
                // and bypass SMAP on any unbracketed user-pointer
                // deref.  Intel SDM Vol. 3A §4.6.1 (SMAP), §6.4
                // (interrupt RFLAGS preserve), Vol. 2A (CLAC #UD on
                // CR4.SMAP=0 — hence the runtime gate).
                "cmp byte ptr [rip + {smap_enabled}], 0",
                "je 90f",
                "clac",
                "90:",
                // Error code already on stack from CPU
                // caller-saved (scratch) registers
                "push rax",
                "push rcx",
                "push rdx",
                "push rsi",
                "push rdi",
                "push r8",
                "push r9",
                "push r10",
                "push r11",
                // callee-saved registers (needed for full GPR dump)
                "push rbx",
                "push rbp",
                "push r12",
                "push r13",
                "push r14",
                "push r15",
                "mov rdi, {vector}",    // arg1: vector
                "mov rsi, [rsp + 120]", // arg2: error code (rax×8 + callee×6 = 15×8 = 120 above rsp)
                "lea rdx, [rsp + 128]", // arg3: pointer to InterruptFrame (15 regs + error = 128)
                "call {handler}",
                "pop r15",
                "pop r14",
                "pop r13",
                "pop r12",
                "pop rbp",
                "pop rbx",
                "pop r11",
                "pop r10",
                "pop r9",
                "pop r8",
                "pop rdi",
                "pop rsi",
                "pop rdx",
                "pop rcx",
                "pop rax",
                "add rsp, 8",       // Pop error code
                "iretq",
                vector = const $vector,
                handler = sym exception_handler,
                smap_enabled = sym crate::arch::x86_64::smap::SMAP_ENABLED,
            );
        }
    };
}

// Generate ISR stubs
isr_no_error!(isr_divide_error, 0u64);
isr_no_error!(isr_debug, 1u64);
isr_no_error!(isr_nmi, 2u64);
isr_no_error!(isr_breakpoint, 3u64);
isr_no_error!(isr_overflow, 4u64);
isr_no_error!(isr_bound_range, 5u64);
isr_no_error!(isr_invalid_opcode, 6u64);
isr_no_error!(isr_device_not_available, 7u64);
isr_with_error!(isr_double_fault, 8u64);
isr_with_error!(isr_invalid_tss, 10u64);
isr_with_error!(isr_segment_not_present, 11u64);
isr_with_error!(isr_stack_segment, 12u64);
isr_with_error!(isr_general_protection, 13u64);
isr_with_error!(isr_page_fault, 14u64);
isr_no_error!(isr_x87_fp, 16u64);
isr_with_error!(isr_alignment_check, 17u64);
isr_no_error!(isr_machine_check, 18u64);
isr_no_error!(isr_simd_fp, 19u64);

/// INT 0x80 system-call gate: the same calls, numbers and argument registers as
/// SYSCALL (RAX; RDI, RSI, RDX, R10, R8, R9), result in RAX, and every other
/// register preserved, RCX and R11 too.  It builds no `syscall_entry` frame, so
/// calls that need one are refused: see `syscall::dispatch_int80`.
#[unsafe(naked)]
extern "C" fn isr_syscall_int80() {
    core::arch::naked_asm!(
        "cld",              // DF=0 for compiled code (see "Direction flag" above)
        // ── SMAP entry guard ────────────────────────────────────────────
        // INT 0x80 enters from ring 3 with the user RFLAGS preserved per
        // Intel SDM Vol. 3A §6.4 (interrupt RFLAGS preserve).  An
        // attacker may set EFLAGS.AC=1 from userspace (the AC bit is not
        // privileged — CWE-269 / CWE-693) and call INT 0x80 to enter the
        // kernel with SMAP silently lifted.  Force AC=0 at the gate; the
        // companion FMASK setting in `kernel/src/syscall/mod.rs` covers
        // the SYSCALL path, which bypasses the IDT.  CLAC raises #UD on
        // CR4.SMAP=0 (Intel SDM Vol. 2A), so the emit is gated on the
        // runtime `SMAP_ENABLED` flag.
        "cmp byte ptr [rip + {smap_enabled}], 0",
        "je 90f",
        "clac",
        "90:",
        // Save all scratch registers
        "push 0",           // Fake error code placeholder (for uniform frame)
        "push rax",         // Save syscall number
        "push rcx",
        "push rdx",
        "push rsi",
        "push rdi",
        "push r8",
        "push r9",
        "push r10",
        "push r11",

        // Call dispatch_int80(num=rax, a1=rdi, a2=rsi, a3=rdx, a4=r10, a5=r8, a6=r9)
        // Map to C calling convention: rdi, rsi, rdx, rcx, r8, r9, [rsp].  From
        // here: [rsp] = a6, then the ten slots above, RAX's at +72.  With the
        // CPU's five words that is 16 in all, so RSP is 16-byte aligned at the
        // call (psABI section 3.2.2).
        "push r9",          // a6 (7th param)
        "mov r9, r8",       // a5 -> r9 (6th param)
        "mov r8, r10",      // a4 -> r8 (5th param)
        "mov rcx, rdx",     // a3 -> rcx (4th param)
        "mov rdx, rsi",     // a2 -> rdx (3rd param)
        "mov rsi, rdi",     // a1 -> rsi (2nd param)
        "mov rdi, [rsp + 72]", // num (saved rax) -> rdi (1st param)
        "call {dispatch}",

        // Result in RAX — store it where RAX was saved on the stack
        "mov [rsp + 72], rax",
        "add rsp, 8",       // a6

        "pop r11",
        "pop r10",
        "pop r9",
        "pop r8",
        "pop rdi",
        "pop rsi",
        "pop rdx",
        "pop rcx",
        "pop rax",          // Restored to be the return value
        "add rsp, 8",       // Pop fake error code
        "iretq",

        dispatch = sym crate::syscall::dispatch_int80,
        smap_enabled = sym crate::arch::x86_64::smap::SMAP_ENABLED,
    );
}
/// INT 0x2E syscall handler — NT-ABI gate for Win32 compatibility.
///
/// NT ABI register convention: RAX = service number, RCX/RDX/R8/R9 =
/// arguments 1-4; the NTSTATUS comes back in RAX and every other register is
/// preserved.
///
/// The stub saves the same 16-slot frame as the exception stubs (a zero error
/// code, then RAX..R11, RBX, RBP, R12..R15) and passes its address to
/// `nt::dispatch_nt_int2e`.  The uniform layout lets the dispatcher refuse a
/// non-NT caller exactly as a general-protection fault would be reported —
/// including handing a SIGSEGV to a user handler, which needs every GPR.
#[unsafe(naked)]
extern "C" fn isr_syscall_int2e() {
    core::arch::naked_asm!(
        "cld",              // DF=0 for compiled code (see "Direction flag" above)
        // ── SMAP entry guard ────────────────────────────────────────────
        // Same threat model as isr_syscall_int80 above: a ring-3
        // attacker can pre-set EFLAGS.AC=1 and INT 0x2E into the kernel
        // with SMAP silently lifted (CWE-269 / CWE-693).  Clear AC at
        // the gate; gate on `SMAP_ENABLED` to avoid #UD on non-SMAP
        // CPUs (Intel SDM Vol. 2A — CLAC).
        "cmp byte ptr [rip + {smap_enabled}], 0",
        "je 90f",
        "clac",
        "90:",
        "push 0",           // error-code slot
        "push rax",
        "push rcx",
        "push rdx",
        "push rsi",
        "push rdi",
        "push r8",
        "push r9",
        "push r10",
        "push r11",
        "push rbx",
        "push rbp",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "mov rdi, rsp",     // arg1: saved-register frame (R15 at slot 0)
        "call {dispatch}",  // writes the NTSTATUS into the saved RAX slot
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbp",
        "pop rbx",
        "pop r11",
        "pop r10",
        "pop r9",
        "pop r8",
        "pop rdi",
        "pop rsi",
        "pop rdx",
        "pop rcx",
        "pop rax",
        "add rsp, 8",       // pop error-code slot
        "iretq",

        dispatch = sym crate::nt::dispatch_nt_int2e,
        smap_enabled = sym crate::arch::x86_64::smap::SMAP_ENABLED,
    );
}
