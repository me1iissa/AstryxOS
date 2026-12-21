//! Fault-recoverable user-memory access routines and their exception table.
//!
//! The leaf routines below are the ONLY kernel instructions permitted to fault
//! on a user address.  Each instruction that may touch user memory has an
//! exception-table entry naming a landing pad.  When a kernel-mode page fault
//! at one of those instructions cannot be resolved (no mapping, a protection
//! violation, exhaustion), the page-fault handler resumes execution at the
//! landing pad instead of stopping the machine, and the routine reports how
//! much of the request was not transferred.  Every caller goes through the
//! range-checked API in [`crate::mm::uaccess`]; nothing else calls these
//! routines.
//!
//! # Layout
//!
//! All routines live in one `global_asm!` block, in the input section
//! `.text.astryx_uaccess`, which `kernel/linker.ld` places between
//! `__astryx_uaccess_text_start` / `__astryx_uaccess_text_end`.  Table entries
//! are emitted from the same block into `.astryx_uaccess_extable`, which the
//! linker script KEEPs between `__astryx_uaccess_extable_start` / `_end`.
//! An entry is two `i32` offsets, each relative to its own field: the faulting
//! instruction, then the landing pad.  [`self_check`] runs on the boot CPU and
//! stops the boot if the section was dropped or mangled by the link, so a bad
//! link fails at boot rather than at the first bad user pointer.
//!
//! The routines use no stack and follow the SysV AMD64 calling convention
//! (psABI §3.2).  `rep movsb` / `rep stosb` leave RCX/RSI/RDI describing the
//! progress made when they fault (Intel SDM Vol. 1 §7.3.9.3, Vol. 2B REP),
//! but fast-string operation may complete stores in groups, so on a fault the
//! remainder is retried one byte at a time under their own table entries:
//! the "bytes not transferred" count is exact whatever the chunking.  Single
//! values are moved with ONE `mov`, so an aligned 32- or 64-bit access stays
//! single-copy atomic (Intel SDM Vol. 3A §9.1.1, guaranteed atomic operations).
//!
//! # SMAP
//!
//! STAC/CLAC are issued only inside these routines, gated on
//! [`super::smap::SMAP_ENABLED`] exactly as the interrupt stubs gate CLAC
//! (STAC/CLAC raise #UD when CR4.SMAP is clear; Intel SDM Vol. 2A).  Every
//! exit path issues the gated CLAC; a redirect also clears EFLAGS.AC in the
//! saved RFLAGS.  The one non-terminal pad (the bytewise resume after a
//! faulting `rep` string instruction) re-issues the gated STAC because the
//! redirect cleared AC.
//!
//! # Fault decision
//!
//! [`classify_kernel_fault`] is the pure decision the #PF handler applies; see
//! its documentation.  A #GP at a table RIP is NOT recovered: the API proves
//! the user operand is canonical and below the user limit before calling in,
//! so a #GP there can only come from the kernel operand and stays a bugcheck.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::syscall::USER_VA_LIMIT;

core::arch::global_asm!(
    // Assembler helpers.  `\@` makes each expansion's label unique.
    ".macro ASTRYX_UA_AC insn",
    "    cmp byte ptr [rip + {smap}], 0",
    "    je .Lastryx_ua_ac_skip\\@",
    "    \\insn",
    ".Lastryx_ua_ac_skip\\@:",
    ".endm",
    ".macro ASTRYX_UA_EXTABLE insn, pad",
    "    .pushsection .astryx_uaccess_extable, \"a\", @progbits",
    "    .balign 4",
    "    .long \\insn - .",
    "    .long \\pad - .",
    "    .popsection",
    ".endm",

    ".pushsection .text.astryx_uaccess, \"ax\", @progbits",
    ".balign 16",

    // usize astryx_uaccess_copy(dst rdi, src rsi, len rdx) -> bytes NOT copied
    ".globl astryx_uaccess_copy",
    "astryx_uaccess_copy:",
    "    ASTRYX_UA_AC stac",
    "    cld",
    "    mov rcx, rdx",
    ".Lastryx_ua_copy_rep:",
    "    rep movsb",
    ".Lastryx_ua_copy_out:",
    "    ASTRYX_UA_AC clac",
    "    mov rax, rcx",
    "    ret",
    ".Lastryx_ua_copy_resume:",
    "    ASTRYX_UA_AC stac",
    ".Lastryx_ua_copy_byte:",
    "    test rcx, rcx",
    "    jz .Lastryx_ua_copy_out",
    ".Lastryx_ua_copy_ld:",
    "    mov al, byte ptr [rsi]",
    ".Lastryx_ua_copy_st:",
    "    mov byte ptr [rdi], al",
    "    inc rsi",
    "    inc rdi",
    "    dec rcx",
    "    jmp .Lastryx_ua_copy_byte",
    "    ASTRYX_UA_EXTABLE .Lastryx_ua_copy_rep, .Lastryx_ua_copy_resume",
    "    ASTRYX_UA_EXTABLE .Lastryx_ua_copy_ld, .Lastryx_ua_copy_out",
    "    ASTRYX_UA_EXTABLE .Lastryx_ua_copy_st, .Lastryx_ua_copy_out",

    // usize astryx_uaccess_zero(dst rdi, len rsi) -> bytes NOT zeroed
    ".globl astryx_uaccess_zero",
    "astryx_uaccess_zero:",
    "    ASTRYX_UA_AC stac",
    "    cld",
    "    mov rcx, rsi",
    "    xor eax, eax",
    ".Lastryx_ua_zero_rep:",
    "    rep stosb",
    ".Lastryx_ua_zero_out:",
    "    ASTRYX_UA_AC clac",
    "    mov rax, rcx",
    "    ret",
    ".Lastryx_ua_zero_resume:",
    "    ASTRYX_UA_AC stac",
    ".Lastryx_ua_zero_byte:",
    "    test rcx, rcx",
    "    jz .Lastryx_ua_zero_out",
    ".Lastryx_ua_zero_st:",
    "    mov byte ptr [rdi], 0",
    "    inc rdi",
    "    dec rcx",
    "    jmp .Lastryx_ua_zero_byte",
    "    ASTRYX_UA_EXTABLE .Lastryx_ua_zero_rep, .Lastryx_ua_zero_resume",
    "    ASTRYX_UA_EXTABLE .Lastryx_ua_zero_st, .Lastryx_ua_zero_out",

    // isize astryx_uaccess_strncpy(kdst rdi, usrc rsi, max rdx)
    //   -> index of the NUL (string length), `max` if none within `max`
    //      bytes, -1 on an unrecoverable fault.  Bytes up to and including
    //      the NUL (or `max` bytes) are stored to `kdst`.
    ".globl astryx_uaccess_strncpy",
    "astryx_uaccess_strncpy:",
    "    ASTRYX_UA_AC stac",
    "    xor eax, eax",
    ".Lastryx_ua_str_loop:",
    "    cmp rax, rdx",
    "    jae .Lastryx_ua_str_out",
    ".Lastryx_ua_str_ld:",
    "    movzx ecx, byte ptr [rsi + rax]",
    "    mov byte ptr [rdi + rax], cl",
    "    test ecx, ecx",
    "    jz .Lastryx_ua_str_out",
    "    inc rax",
    "    jmp .Lastryx_ua_str_loop",
    ".Lastryx_ua_str_out:",
    "    ASTRYX_UA_AC clac",
    "    ret",
    ".Lastryx_ua_str_fault:",
    "    ASTRYX_UA_AC clac",
    "    mov rax, -1",
    "    ret",
    "    ASTRYX_UA_EXTABLE .Lastryx_ua_str_ld, .Lastryx_ua_str_fault",

    // u64 astryx_uaccess_get_u{64,32}(kdst rdi, usrc rsi) -> 0 ok, 1 fault
    ".globl astryx_uaccess_get_u64",
    "astryx_uaccess_get_u64:",
    "    ASTRYX_UA_AC stac",
    ".Lastryx_ua_get64:",
    "    mov rax, qword ptr [rsi]",
    "    ASTRYX_UA_AC clac",
    "    mov qword ptr [rdi], rax",
    "    xor eax, eax",
    "    ret",
    ".globl astryx_uaccess_get_u32",
    "astryx_uaccess_get_u32:",
    "    ASTRYX_UA_AC stac",
    ".Lastryx_ua_get32:",
    "    mov eax, dword ptr [rsi]",
    "    ASTRYX_UA_AC clac",
    "    mov dword ptr [rdi], eax",
    "    xor eax, eax",
    "    ret",
    // u64 astryx_uaccess_put_u{64,32}(udst rdi, value rsi) -> 0 ok, 1 fault
    ".globl astryx_uaccess_put_u64",
    "astryx_uaccess_put_u64:",
    "    ASTRYX_UA_AC stac",
    ".Lastryx_ua_put64:",
    "    mov qword ptr [rdi], rsi",
    "    ASTRYX_UA_AC clac",
    "    xor eax, eax",
    "    ret",
    ".globl astryx_uaccess_put_u32",
    "astryx_uaccess_put_u32:",
    "    ASTRYX_UA_AC stac",
    ".Lastryx_ua_put32:",
    "    mov dword ptr [rdi], esi",
    "    ASTRYX_UA_AC clac",
    "    xor eax, eax",
    "    ret",
    ".Lastryx_ua_word_fault:",
    "    ASTRYX_UA_AC clac",
    "    mov eax, 1",
    "    ret",
    "    ASTRYX_UA_EXTABLE .Lastryx_ua_get64, .Lastryx_ua_word_fault",
    "    ASTRYX_UA_EXTABLE .Lastryx_ua_get32, .Lastryx_ua_word_fault",
    "    ASTRYX_UA_EXTABLE .Lastryx_ua_put64, .Lastryx_ua_word_fault",
    "    ASTRYX_UA_EXTABLE .Lastryx_ua_put32, .Lastryx_ua_word_fault",

    ".popsection",
    ".purgem ASTRYX_UA_AC",
    ".purgem ASTRYX_UA_EXTABLE",
    smap = sym super::smap::SMAP_ENABLED,
);

extern "C" {
    pub(crate) fn astryx_uaccess_copy(dst: *mut u8, src: *const u8, len: usize) -> usize;
    pub(crate) fn astryx_uaccess_zero(dst: *mut u8, len: usize) -> usize;
    pub(crate) fn astryx_uaccess_strncpy(dst: *mut u8, src: *const u8, max: usize) -> isize;
    pub(crate) fn astryx_uaccess_get_u64(dst: *mut u64, src: *const u64) -> u64;
    pub(crate) fn astryx_uaccess_get_u32(dst: *mut u32, src: *const u32) -> u64;
    pub(crate) fn astryx_uaccess_put_u64(dst: *mut u64, value: u64) -> u64;
    pub(crate) fn astryx_uaccess_put_u32(dst: *mut u32, value: u32) -> u64;

    static __astryx_uaccess_text_start: u8;
    static __astryx_uaccess_text_end: u8;
    static __astryx_uaccess_extable_start: u8;
    static __astryx_uaccess_extable_end: u8;
}

/// Number of faultable instructions in the block above (copy 3, zero 2,
/// strncpy 1, get/put 4).  [`self_check`] refuses any other count.
pub const EXPECTED_ENTRIES: usize = 10;

#[repr(C)]
struct ExEntry {
    insn: i32,
    pad: i32,
}

fn text_range() -> (u64, u64) {
    // SAFETY: linker-script symbols; only their addresses are taken.
    unsafe {
        (&__astryx_uaccess_text_start as *const u8 as u64,
         &__astryx_uaccess_text_end as *const u8 as u64)
    }
}

fn entries() -> &'static [ExEntry] {
    // SAFETY: the linker script places only `.astryx_uaccess_extable` input
    // sections, each a whole number of 8-byte, 4-aligned entries, between
    // these two symbols.
    unsafe {
        let s = &__astryx_uaccess_extable_start as *const u8 as usize;
        let e = &__astryx_uaccess_extable_end as *const u8 as usize;
        core::slice::from_raw_parts(s as *const ExEntry, (e - s) / core::mem::size_of::<ExEntry>())
    }
}

/// `(instruction, landing pad)` absolute addresses of one entry.
fn resolve(e: &ExEntry) -> (u64, u64) {
    let base = e as *const ExEntry as u64;
    (base.wrapping_add(e.insn as i64 as u64),
     (base + 4).wrapping_add(e.pad as i64 as u64))
}

/// Landing pad for a faulting instruction at `rip`, if `rip` is one of the
/// table's instructions.  Two compares reject every RIP outside the uaccess
/// text; inside it, a linear scan of [`EXPECTED_ENTRIES`] entries.
#[inline]
pub fn fixup_for(rip: u64) -> Option<u64> {
    let (ts, te) = text_range();
    if rip < ts || rip >= te {
        return None;
    }
    entries().iter().map(resolve).find(|&(insn, _)| insn == rip).map(|(_, pad)| pad)
}

/// Boot-time integrity check of the exception table (boot CPU, once).
/// Panics — stopping the boot — if the table is empty, has an unexpected
/// number of entries, or names an instruction or pad outside the uaccess text.
pub fn self_check() {
    let (ts, te) = text_range();
    let n = entries().len();
    if ts >= te || n != EXPECTED_ENTRIES {
        panic!("[UACCESS] exception table invalid: {} entries (want {}), text {:#x}..{:#x}",
            n, EXPECTED_ENTRIES, ts, te);
    }
    for (i, e) in entries().iter().enumerate() {
        let (insn, pad) = resolve(e);
        if insn < ts || insn >= te || pad < ts || pad >= te {
            panic!("[UACCESS] exception entry {} outside uaccess text: insn {:#x} pad {:#x} ({:#x}..{:#x})",
                i, insn, pad, ts, te);
        }
    }
    crate::serial_println!("[UACCESS] exception table OK: {} entries in {:#x}..{:#x}", n, ts, te);
}

/// What the #PF handler does with a kernel-mode fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelFaultAction {
    /// Not a uaccess fault: the handler behaves exactly as it did before the
    /// exception table existed.
    Unchanged,
    /// At a table RIP but never recoverable: the existing fatal path.
    Fatal,
    /// At a table RIP on a user-half address: run the normal resolver; if it
    /// cannot resolve the fault, resume at the landing pad (EFAULT).
    ResolveOrRedirect,
}

/// #PF error-code bits (Intel SDM Vol. 3A §4.7).
const PF_USER: u64 = 1 << 2;
const PF_RSVD: u64 = 1 << 3;
const PF_IFETCH: u64 = 1 << 4;

/// Pure decision for a page fault (Intel SDM Vol. 3A §4.7 error code).
///
/// * RIP not in the table, or a user-mode fault: unchanged.
/// * Reserved-bit or instruction-fetch fault at a table RIP: fatal.  Neither
///   can come from a data access to a well-formed user mapping.
/// * CR2 at or above [`USER_VA_LIMIT`] (kernel half or non-canonical hole):
///   fatal.  The API has already proved the whole user operand lies below the
///   limit, so such a fault can only come from the KERNEL operand — a guard
///   page overrun, a freed buffer — and redirecting it would hide a kernel bug.
///   For the same reason there is no #GP hook: a #GP at a table RIP is a
///   bugcheck.
/// * Otherwise: resolve, else redirect.
pub fn classify_kernel_fault(rip_in_table: bool, error_code: u64, cr2: u64) -> KernelFaultAction {
    if !rip_in_table || error_code & PF_USER != 0 {
        KernelFaultAction::Unchanged
    } else if error_code & (PF_RSVD | PF_IFETCH) != 0 || cr2 >= USER_VA_LIMIT {
        KernelFaultAction::Fatal
    } else {
        KernelFaultAction::ResolveOrRedirect
    }
}

// ── Observability ─────────────────────────────────────────────────────────
/// Faults at a table RIP that were redirected to a landing pad (EFAULT).
pub static REDIRECTS: AtomicU64 = AtomicU64::new(0);
/// Faults at a table RIP that the resolver satisfied (demand paging, CoW).
pub static RESOLVED: AtomicU64 = AtomicU64::new(0);
/// Unresolved faults given one more attempt before redirecting (see
/// [`on_unresolved`]).
pub static RETRIES: AtomicU64 = AtomicU64::new(0);
/// User operands rejected by the API range check (no access attempted).
pub static RANGE_REJECTS: AtomicU64 = AtomicU64::new(0);

/// `(redirects, resolved, retries, range_rejects)`.
pub fn stats() -> (u64, u64, u64, u64) {
    (REDIRECTS.load(Ordering::Relaxed), RESOLVED.load(Ordering::Relaxed),
     RETRIES.load(Ordering::Relaxed), RANGE_REJECTS.load(Ordering::Relaxed))
}

// ── Second-chance record ──────────────────────────────────────────────────
//
// Some of the resolver's refusals are transient: a sibling CPU replaced the
// faulting VMA while this fault was between its lookup and its install (the
// generation-abort and post-I/O revalidation arms), a bounded MOUNTS spin
// expired, or the allocator was momentarily empty.  A ring-3 access recovers
// from those by faulting again; turning the first refusal into EFAULT would
// fail a system call that a retry would have satisfied.  So the first refusal
// at a given (thread, RIP, page) re-executes the instruction, and only a
// second consecutive refusal at the same triple is redirected.  A permanent
// refusal (no VMA, PROT mismatch, no process) costs one extra resolver pass.
// The record is per CPU and written only by that CPU with interrupts off (the
// #PF gate), so Relaxed is sufficient.
const MAX_CPUS: usize = crate::arch::x86_64::apic::MAX_CPUS;
static LAST_TID: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(u64::MAX) }; MAX_CPUS];
static LAST_RIP: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
static LAST_PAGE: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

/// The resolver satisfied a fault at a table RIP.
pub fn note_resolved() {
    RESOLVED.fetch_add(1, Ordering::Relaxed);
    let cpu = crate::arch::x86_64::apic::cpu_index() % MAX_CPUS;
    LAST_TID[cpu].store(u64::MAX, Ordering::Relaxed);
}

/// The resolver refused a fault classified [`KernelFaultAction::ResolveOrRedirect`].
/// Either leaves the frame untouched (second chance) or points it at the
/// landing pad with EFLAGS.AC cleared.  Returns false only if `rip` has no
/// table entry, which the classification has already excluded.
pub fn on_unresolved(rip: &mut u64, rflags: &mut u64, cr2: u64) -> bool {
    let pad = match fixup_for(*rip) {
        Some(p) => p,
        None => return false,
    };
    let cpu = crate::arch::x86_64::apic::cpu_index() % MAX_CPUS;
    let tid = crate::proc::current_tid();
    let page = cr2 & !0xFFF;
    let repeat = LAST_TID[cpu].load(Ordering::Relaxed) == tid
        && LAST_RIP[cpu].load(Ordering::Relaxed) == *rip
        && LAST_PAGE[cpu].load(Ordering::Relaxed) == page;
    if !repeat {
        LAST_TID[cpu].store(tid, Ordering::Relaxed);
        LAST_RIP[cpu].store(*rip, Ordering::Relaxed);
        LAST_PAGE[cpu].store(page, Ordering::Relaxed);
        RETRIES.fetch_add(1, Ordering::Relaxed);
        return true;
    }
    LAST_TID[cpu].store(u64::MAX, Ordering::Relaxed);
    REDIRECTS.fetch_add(1, Ordering::Relaxed);
    *rip = pad;
    *rflags &= !(1u64 << 18); // EFLAGS.AC
    true
}
