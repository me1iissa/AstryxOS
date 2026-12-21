//! Per-CPU control-register baseline: CR0, CR4, EFER and XCR0.
//!
//! Every logical processor has its own CR0, CR4, EFER and XCR0, and nothing
//! written on one CPU reaches another (Intel SDM Vol. 3A §2.5).  An
//! application processor leaves INIT with CR0 = 6000_0010H — caching disabled
//! (CD = NW = 1), WP = 0, NE = 0 (Intel SDM Vol. 3A §10.1.1, Table 10-1) — and
//! with CR4 = 0, so any bit the kernel depends on is present on a CPU only if
//! that CPU set it itself.  The boot CPU, by contrast, inherits whatever the
//! firmware left behind.
//!
//! [`init_this_cpu`] is the one routine every CPU runs (the boot CPU from
//! `arch::x86_64::init`, each application processor from `ap_rust_entry`)
//! before it enables interrupts or takes any work.  It writes CR0 as an
//! absolute value, writes CR4 from an absolute base before the feature
//! enables in `enable_sse` / `enable_cpu_security_features` add to it, sets the
//! EFER bits, reads every register back, and stops the boot — naming the CPU
//! and the register — if a required bit did not take.  The read-back value is
//! recorded in a per-CPU slot ([`snapshot`]) for tests and the kdb `cpu-state`
//! query; each application processor is compared with the boot CPU's record.
//!
//! What the kernel relies on, and why each bit is required:
//!
//! * CR0.WP (bit 16): with WP = 0 a supervisor-mode store to a present,
//!   read-only page succeeds instead of faulting (Intel SDM Vol. 3A §4.6.1).
//!   The kernel write-protects copy-on-write pages and maps page-cache frames
//!   read-only; a system call that stores into such a page must fault so the
//!   page-fault handler can give the process its own copy.
//! * CR0.NE (bit 5): selects native x87 error reporting through #MF
//!   (vector 16, which the IDT handles).  With NE = 0 the processor uses the
//!   external FERR#/IGNNE# convention instead (Intel SDM Vol. 1 §8.7, Vol. 3A
//!   §2.5), so an unmasked x87 exception never reaches the handler.
//! * CR0.CD / CR0.NW (bits 30, 29) clear: normal write-back cache operation
//!   (Intel SDM Vol. 3A §12.5.1, Table 12-5).  INIT leaves both set.
//! * CR0.EM / CR0.TS clear, CR0.MP set: SSE/x87 execute without #UD or #NM;
//!   the kernel saves FPU state eagerly and has no lazy-switch #NM path.
//! * CR0.PE / CR0.PG / CR0.ET: long mode (Intel SDM Vol. 3A §10.8.5).
//! * CR4.PAE, CR4.OSFXSR, CR4.OSXMMEXCPT: long-mode paging and SSE.
//! * CR4.MCE (when CPUID.01H:EDX[7]): the IDT installs a #MC handler; with
//!   MCE = 0 a machine check shuts the processor down instead (Intel SDM
//!   Vol. 3A §2.5, CR4.MCE).
//! * CR4.OSXSAVE + XCR0 = x87|SSE|AVX when `enable_sse` turns AVX on; CR4.SMEP,
//!   CR4.SMAP and CR4.UMIP when `enable_cpu_security_features` turns them on.
//! * CR4.TSD, CR4.PCIDE, CR4.FSGSBASE clear: user-mode RDTSC/RDTSCP (the vDSO
//!   clock) must not fault; CR3 is written without a PCID; FS/GS bases are
//!   switched through the MSRs, so user-mode WRFSBASE must stay disabled.
//! * CR4.LA57 clear: the kernel builds 4-level page tables only.  LA57 cannot
//!   be changed while IA-32e mode is active (MOV to CR4 raises #GP; Intel SDM
//!   Vol. 3A §2.5, §4.1.1), so a CPU found with it set is stopped with a
//!   message instead of having it cleared.
//! * EFER.SCE, EFER.LME, EFER.LMA, EFER.NXE (Intel SDM Vol. 3A §2.2.1).
//!
//! CR4.DE (when CPUID.01H:EDX[2]) is also set, matching the boot CPU's
//! firmware state; the kernel does not depend on it, so it is not required.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use crate::arch::x86_64::apic::MAX_CPUS;

pub const CR0_PE: u64 = 1 << 0;
pub const CR0_MP: u64 = 1 << 1;
pub const CR0_EM: u64 = 1 << 2;
pub const CR0_TS: u64 = 1 << 3;
pub const CR0_ET: u64 = 1 << 4;
pub const CR0_NE: u64 = 1 << 5;
pub const CR0_WP: u64 = 1 << 16;
pub const CR0_AM: u64 = 1 << 18;
pub const CR0_NW: u64 = 1 << 29;
pub const CR0_CD: u64 = 1 << 30;
pub const CR0_PG: u64 = 1 << 31;

pub const CR4_TSD: u64 = 1 << 2;
pub const CR4_DE: u64 = 1 << 3;
pub const CR4_PAE: u64 = 1 << 5;
pub const CR4_MCE: u64 = 1 << 6;
pub const CR4_PGE: u64 = 1 << 7;
pub const CR4_OSFXSR: u64 = 1 << 9;
pub const CR4_OSXMMEXCPT: u64 = 1 << 10;
pub const CR4_UMIP: u64 = 1 << 11;
pub const CR4_LA57: u64 = 1 << 12;
pub const CR4_FSGSBASE: u64 = 1 << 16;
pub const CR4_PCIDE: u64 = 1 << 17;
pub const CR4_OSXSAVE: u64 = 1 << 18;
pub const CR4_SMEP: u64 = 1 << 20;
pub const CR4_SMAP: u64 = 1 << 21;

pub const EFER_SCE: u64 = 1 << 0;
pub const EFER_LME: u64 = 1 << 8;
pub const EFER_LMA: u64 = 1 << 10;
pub const EFER_NXE: u64 = 1 << 11;

const MSR_EFER: u32 = 0xC000_0080;
const MSR_STAR: u32 = 0xC000_0081;
const MSR_LSTAR: u32 = 0xC000_0082;
const MSR_FMASK: u32 = 0xC000_0084;
const MSR_TSC_AUX: u32 = 0xC000_0103;
const MSR_PAT: u32 = 0x277;
const MSR_APIC_BASE: u32 = 0x1B;
/// IA32_APIC_BASE[8]: set only on the bootstrap processor (Intel SDM Vol. 3A
/// §11.4.4; AMD APM Vol. 2 §16.3.1).
const APIC_BASE_BSP: u64 = 1 << 8;

/// The CR0 value every CPU runs with.  AM stays clear (no CPU has had it).
pub const CR0_VALUE: u64 = CR0_PE | CR0_MP | CR0_ET | CR0_NE | CR0_WP | CR0_PG;

/// Bits each register must have set, and bits it must have clear.  The CR4
/// and XCR0 sets depend on CPUID, which is identical on every CPU of the
/// machine, so this is one answer for all CPUs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Required {
    pub cr0_set: u64,
    pub cr0_clear: u64,
    pub cr4_set: u64,
    pub cr4_clear: u64,
    pub efer_set: u64,
    /// Exact XCR0 value, or 0 when CR4.OSXSAVE is not used.
    pub xcr0: u64,
}

/// What the kernel requires on every CPU (see the module documentation).
pub fn required() -> Required {
    let edx1 = core::arch::x86_64::__cpuid(1).edx;
    let (smep, smap, umip) = super::security_feature_support();
    let mut cr4_set = CR4_PAE | CR4_OSFXSR | CR4_OSXMMEXCPT;
    if edx1 & (1 << 7) != 0 {
        cr4_set |= CR4_MCE;
    }
    let xsave = super::XSAVE_AVX_ENABLED.load(Ordering::Acquire);
    if xsave {
        cr4_set |= CR4_OSXSAVE;
    }
    if smep {
        cr4_set |= CR4_SMEP;
        if smap { cr4_set |= CR4_SMAP; }
        if umip { cr4_set |= CR4_UMIP; }
    }
    Required {
        cr0_set: CR0_VALUE,
        cr0_clear: CR0_EM | CR0_TS | CR0_NW | CR0_CD,
        cr4_set,
        cr4_clear: CR4_TSD | CR4_PCIDE | CR4_FSGSBASE | CR4_LA57,
        efer_set: EFER_SCE | EFER_LME | EFER_LMA | EFER_NXE,
        xcr0: if xsave { super::XCR0_X87 | super::XCR0_SSE | super::XCR0_AVX } else { 0 },
    }
}

/// One CPU's recorded state.  `msrs_valid` turns true once
/// `syscall::init_ap` has programmed and recorded the system-call MSRs.
#[derive(Clone, Copy, Debug, Default)]
pub struct CpuCtrl {
    pub cr0: u64,
    pub cr4: u64,
    pub efer: u64,
    pub xcr0: u64,
    pub msrs_valid: bool,
    pub star: u64,
    pub lstar: u64,
    pub fmask: u64,
    pub tsc_aux: u64,
    pub pat: u64,
}

struct Slot {
    /// Set as the CPU enters [`init_this_cpu`], before anything can fail.
    entered: AtomicBool,
    valid: AtomicBool,
    msrs_valid: AtomicBool,
    cr0: AtomicU64,
    cr4: AtomicU64,
    efer: AtomicU64,
    xcr0: AtomicU64,
    star: AtomicU64,
    lstar: AtomicU64,
    fmask: AtomicU64,
    tsc_aux: AtomicU64,
    pat: AtomicU64,
}

static SLOTS: [Slot; MAX_CPUS] = [const {
    Slot {
        entered: AtomicBool::new(false),
        valid: AtomicBool::new(false),
        msrs_valid: AtomicBool::new(false),
        cr0: AtomicU64::new(0),
        cr4: AtomicU64::new(0),
        efer: AtomicU64::new(0),
        xcr0: AtomicU64::new(0),
        star: AtomicU64::new(0),
        lstar: AtomicU64::new(0),
        fmask: AtomicU64::new(0),
        tsc_aux: AtomicU64::new(0),
        pat: AtomicU64::new(0),
    }
}; MAX_CPUS];

/// The state CPU `cpu` recorded at bring-up, or `None` if it never ran
/// [`init_this_cpu`].
pub fn snapshot(cpu: usize) -> Option<CpuCtrl> {
    let s = SLOTS.get(cpu)?;
    if !s.valid.load(Ordering::Acquire) {
        return None;
    }
    Some(CpuCtrl {
        cr0: s.cr0.load(Ordering::Relaxed),
        cr4: s.cr4.load(Ordering::Relaxed),
        efer: s.efer.load(Ordering::Relaxed),
        xcr0: s.xcr0.load(Ordering::Relaxed),
        msrs_valid: s.msrs_valid.load(Ordering::Acquire),
        star: s.star.load(Ordering::Relaxed),
        lstar: s.lstar.load(Ordering::Relaxed),
        fmask: s.fmask.load(Ordering::Relaxed),
        tsc_aux: s.tsc_aux.load(Ordering::Relaxed),
        pat: s.pat.load(Ordering::Relaxed),
    })
}

/// `true` if CPU `cpu` started [`init_this_cpu`].  A CPU that entered it but
/// never came online was lost during bring-up.
pub fn entered(cpu: usize) -> bool {
    SLOTS.get(cpu).map_or(false, |s| s.entered.load(Ordering::Acquire))
}

/// The first control-register failure an application processor recorded:
/// (cpu, register index 0 CR0 / 1 CR4 / 2 EFER / 3 XCR0, value, offending
/// bits).  `FAIL_CPU` is `u64::MAX` until a failure is published.
static FAIL_CPU: AtomicU64 = AtomicU64::new(u64::MAX);
static FAIL_REG: AtomicU64 = AtomicU64::new(0);
static FAIL_VALUE: AtomicU64 = AtomicU64::new(0);
static FAIL_BITS: AtomicU64 = AtomicU64::new(0);

/// Initial APIC ID of the bootstrap processor, recorded by that CPU as it
/// enters [`init_this_cpu`] (`u32::MAX` until then), and the slot it used.
static BOOT_APIC_ID: AtomicU32 = AtomicU32::new(u32::MAX);
static BOOT_SLOT: AtomicUsize = AtomicUsize::new(0);

/// This CPU's initial APIC ID, CPUID.01H:EBX[31:24] (Intel SDM Vol. 2A, CPUID).
fn this_apic_id() -> u32 {
    core::arch::x86_64::__cpuid(1).ebx >> 24
}

/// The bootstrap processor's initial APIC ID as recorded at bring-up, or
/// `None` before the boot CPU has run [`init_this_cpu`].
pub fn boot_apic_id() -> Option<u32> {
    let id = BOOT_APIC_ID.load(Ordering::Acquire);
    (id != u32::MAX).then_some(id)
}

/// The slot the boot CPU recorded its state in (see [`snapshot`]).
pub fn boot_slot() -> usize {
    BOOT_SLOT.load(Ordering::Acquire)
}

/// `true` on the bootstrap processor: this CPU's APIC ID is the one the boot
/// CPU recorded.  Decided by identity, not by slot number, so a machine whose
/// boot CPU does not have APIC ID 0 is not misrouted.
fn on_boot_cpu() -> bool {
    boot_apic_id().map_or(true, |id| id == this_apic_id())
}

/// CR4 bits the kernel cannot run with and cannot clear in IA-32e mode: a
/// non-zero result stops [`init_this_cpu`] before it writes CR4.
pub fn unclearable_cr4_bits(cr4: u64) -> u64 {
    cr4 & CR4_LA57
}

/// A control-register failure recorded by an application processor, as
/// (cpu, register index, value, offending bits), or `None`.
pub fn ap_failure() -> Option<(u64, u64, u64, u64)> {
    let cpu = FAIL_CPU.load(Ordering::Acquire);
    if cpu == u64::MAX {
        return None;
    }
    Some((cpu, FAIL_REG.load(Ordering::Relaxed), FAIL_VALUE.load(Ordering::Relaxed),
        FAIL_BITS.load(Ordering::Relaxed)))
}

/// Stop the boot for a control-register failure on `cpu`.
///
/// The boot CPU (identified by its recorded APIC ID, see [`on_boot_cpu`])
/// panics, which halts the only CPU running.  An application
/// processor cannot stop the machine by halting itself: the boot CPU would
/// time out waiting for it and carry on with one CPU fewer.  So the AP
/// publishes the failure and halts, and `apic::start_aps`, which checks
/// [`ap_failure`] after waiting for each AP, bugchecks the machine on the
/// boot CPU with `BUGCHECK_CPU_CTRL_MISMATCH`.
fn fatal(cpu: usize, reg: usize, value: u64, bits: u64) -> ! {
    if on_boot_cpu() {
        panic!("boot cpu {}: {} = {:#x}: offending bits {:#x}", cpu, REG_NAMES[reg], value, bits);
    }
    if FAIL_CPU.load(Ordering::Acquire) == u64::MAX {
        FAIL_REG.store(reg as u64, Ordering::Relaxed);
        FAIL_VALUE.store(value, Ordering::Relaxed);
        FAIL_BITS.store(bits, Ordering::Relaxed);
        FAIL_CPU.store(cpu as u64, Ordering::Release);
    }
    loop {
        unsafe { core::arch::asm!("cli; hlt", options(nomem, nostack)); }
    }
}

const REG_NAMES: [&str; 4] = ["CR0", "CR4", "EFER", "XCR0"];

#[inline]
pub fn read_cr0() -> u64 {
    let v: u64;
    unsafe { core::arch::asm!("mov {}, cr0", out(reg) v, options(nomem, nostack, preserves_flags)); }
    v
}

#[inline]
pub fn read_cr4() -> u64 {
    let v: u64;
    unsafe { core::arch::asm!("mov {}, cr4", out(reg) v, options(nomem, nostack, preserves_flags)); }
    v
}

/// XCR0 via XGETBV, or 0 when CR4.OSXSAVE is clear (XGETBV would #UD).
pub fn read_xcr0() -> u64 {
    if read_cr4() & CR4_OSXSAVE == 0 {
        return 0;
    }
    let (lo, hi): (u32, u32);
    unsafe {
        core::arch::asm!("xgetbv", in("ecx") 0u32, out("eax") lo, out("edx") hi,
            options(nomem, nostack, preserves_flags));
    }
    (hi as u64) << 32 | lo as u64
}

/// Bring this CPU's CR0, CR4, EFER and XCR0 to the kernel baseline, verify
/// it, and record it in slot `cpu`.  Runs with interrupts disabled, before the
/// CPU enables interrupts or runs any thread.  Does not return if a required
/// bit could not be established (see [`fatal`]).
pub fn init_this_cpu(cpu: usize) {
    if let Some(s) = SLOTS.get(cpu) {
        s.entered.store(true, Ordering::Release);
    }
    let is_boot = unsafe { crate::hal::rdmsr(MSR_APIC_BASE) } & APIC_BASE_BSP != 0;
    if is_boot {
        BOOT_SLOT.store(cpu, Ordering::Release);
        BOOT_APIC_ID.store(this_apic_id(), Ordering::Release);
    }
    let edx1 = core::arch::x86_64::__cpuid(1).edx;
    // Refuse, rather than attempt to clear, a CR4 bit that cannot change in
    // IA-32e mode: the absolute CR4 write below would raise #GP.
    let cr4_now = read_cr4();
    let bad = unclearable_cr4_bits(cr4_now);
    if bad != 0 {
        crate::serial_println!(
            "[CPU-CTRL] FATAL cpu {}: CR4={:#x} has LA57 set (5-level paging); the kernel \
             supports 4-level paging only and LA57 cannot be cleared in IA-32e mode",
            cpu, cr4_now);
        fatal(cpu, 1, cr4_now, bad);
    }
    unsafe {
        // CR0 as an absolute value: nothing firmware or INIT left behind
        // survives.  Clearing CD and NW selects normal cache operation
        // (Intel SDM Vol. 3A §12.5.1, Table 12-5).
        core::arch::asm!("mov cr0, {}", in(reg) CR0_VALUE, options(nostack, preserves_flags));

        // CR4 from an absolute base; `enable_sse` and
        // `enable_cpu_security_features` below add OSXSAVE, SMEP, SMAP, UMIP.
        let mut cr4 = CR4_PAE | CR4_OSFXSR | CR4_OSXMMEXCPT;
        if edx1 & (1 << 2) != 0 { cr4 |= CR4_DE; }
        if edx1 & (1 << 7) != 0 { cr4 |= CR4_MCE; }
        core::arch::asm!("mov cr4, {}", in(reg) cr4, options(nostack, preserves_flags));

        let efer = crate::hal::rdmsr(MSR_EFER);
        crate::hal::wrmsr(MSR_EFER, efer | EFER_SCE | EFER_NXE);
    }
    super::enable_sse();
    super::enable_cpu_security_features();

    let got = CpuCtrl {
        cr0: read_cr0(),
        cr4: read_cr4(),
        efer: unsafe { crate::hal::rdmsr(MSR_EFER) },
        xcr0: read_xcr0(),
        ..CpuCtrl::default()
    };
    let req = required();
    check_required(cpu, &got, &req);

    if let Some(s) = SLOTS.get(cpu) {
        s.cr0.store(got.cr0, Ordering::Relaxed);
        s.cr4.store(got.cr4, Ordering::Relaxed);
        s.efer.store(got.efer, Ordering::Relaxed);
        s.xcr0.store(got.xcr0, Ordering::Relaxed);
        s.valid.store(true, Ordering::Release);
    }
    crate::serial_println!(
        "[CPU-CTRL] cpu {} CR0={:#x} CR4={:#x} EFER={:#x} XCR0={:#x}",
        cpu, got.cr0, got.cr4, got.efer, got.xcr0);

    if !is_boot {
        if let Some(bsp) = snapshot(boot_slot()) {
            compare_with_boot_cpu(cpu, &got, &bsp, &req);
        }
    }
}

/// Stop the boot if `got` lacks a required bit.
fn check_required(cpu: usize, got: &CpuCtrl, req: &Required) {
    let checks: [(u64, u64, u64); 4] = [
        (got.cr0, req.cr0_set, req.cr0_clear),
        (got.cr4, req.cr4_set, req.cr4_clear),
        (got.efer, req.efer_set, 0),
        (got.xcr0, req.xcr0, if req.xcr0 != 0 { !req.xcr0 } else { 0 }),
    ];
    for (reg, (value, set, clear)) in checks.into_iter().enumerate() {
        let missing = set & !value;
        let stray = value & clear;
        if missing != 0 || stray != 0 {
            crate::serial_println!(
                "[CPU-CTRL] FATAL cpu {}: {}={:#x} — required bits missing {:#x}, \
                 forbidden bits set {:#x}",
                cpu, REG_NAMES[reg], value, missing, stray);
            fatal(cpu, reg, value, missing | stray);
        }
    }
}

/// Compare an application processor's state with the boot CPU's record: a
/// difference in a required bit stops the boot, any other difference is
/// reported once.
fn compare_with_boot_cpu(cpu: usize, got: &CpuCtrl, bsp: &CpuCtrl, req: &Required) {
    let regs: [(u64, u64, u64); 4] = [
        (got.cr0, bsp.cr0, req.cr0_set | req.cr0_clear),
        (got.cr4, bsp.cr4, req.cr4_set | req.cr4_clear),
        (got.efer, bsp.efer, req.efer_set),
        (got.xcr0, bsp.xcr0, u64::MAX),
    ];
    for (reg, (mine, boot, required_mask)) in regs.into_iter().enumerate() {
        let diff = mine ^ boot;
        if diff & required_mask != 0 {
            crate::serial_println!(
                "[CPU-CTRL] FATAL cpu {}: {}={:#x} differs from boot CPU {:#x} in required bits {:#x}",
                cpu, REG_NAMES[reg], mine, boot, diff & required_mask);
            fatal(cpu, reg, mine, diff & required_mask);
        }
        if diff != 0 {
            crate::serial_println!(
                "[CPU-CTRL] WARN cpu {}: {}={:#x} differs from boot CPU {:#x} (bits {:#x}, not required)",
                cpu, REG_NAMES[reg], mine, boot, diff);
        }
    }
}

/// Record this CPU's system-call MSRs, TSC_AUX and PAT in slot `cpu`.
/// Called by `syscall::init_ap` once it has programmed them.
pub fn record_msrs(cpu: usize) {
    let Some(s) = SLOTS.get(cpu) else { return };
    unsafe {
        s.star.store(crate::hal::rdmsr(MSR_STAR), Ordering::Relaxed);
        s.lstar.store(crate::hal::rdmsr(MSR_LSTAR), Ordering::Relaxed);
        s.fmask.store(crate::hal::rdmsr(MSR_FMASK), Ordering::Relaxed);
        s.tsc_aux.store(crate::hal::rdmsr(MSR_TSC_AUX), Ordering::Relaxed);
        s.pat.store(crate::hal::rdmsr(MSR_PAT), Ordering::Relaxed);
    }
    s.msrs_valid.store(true, Ordering::Release);
}
