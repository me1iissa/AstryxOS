//! x86_64 architecture-specific code.

pub mod apic;
// DR0 W-watchpoint plumbing for the W215 Arm-1 CRC walker (and the #582
// RFLAGS-slot probe).  Gated behind `w215-diag` (the walker) or `582-diag`
// (the #582 probe) since both consume the shared DR0–DR3 facility.
#[cfg(any(feature = "w215-diag", feature = "582-diag"))]
pub mod debug_reg;
// #582 torn-saved-RFLAGS-slot writer classifier.  Fire path for the DR0
// data-write watch the scheduler arms on switch victims.  Gated behind
// `582-diag` (which pulls in the `w215-diag` DR plumbing).
#[cfg(feature = "582-diag")]
pub mod db582;
pub mod gdt;
pub mod idt;
pub mod irq;
pub mod smap;
pub mod uaccess;
// CoW-private userspace execution breakpoints (debug-only).  Gated behind
// `kdb` since the only consumer is the KDB `ubreak` op surface.
#[cfg(feature = "kdb")]
pub mod ubreak;

/// Initialize all x86_64 architecture components.
pub fn init() {
    gdt::init();
    idt::init();
    uaccess::self_check();
    irq::init();
    enable_sse();
    enable_cpu_security_features();
    crate::serial_println!("[x86_64] Architecture initialized (GDT, IDT, IRQ, SSE, SMEP, SMAP)");
}

/// Enable SSE/SSE2 support on the current CPU.
///
/// This sets CR4.OSFXSR (bit 9) and CR4.OSXMMEXCPT (bit 10) so the OS
/// advertises FXSAVE/FXRSTOR support, and clears CR0.EM (bit 2) while
/// setting CR0.MP (bit 1) so SSE instructions execute without #UD.
pub fn enable_sse() {
    unsafe {
        let cr4: u64;
        core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack));
        // Set OSFXSR (bit 9) and OSXMMEXCPT (bit 10)
        let cr4 = cr4 | (1 << 9) | (1 << 10);
        core::arch::asm!("mov cr4, {}", in(reg) cr4, options(nostack));

        let cr0: u64;
        core::arch::asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack));
        // Clear EM (bit 2), set MP (bit 1)
        let cr0 = (cr0 & !(1u64 << 2)) | (1u64 << 1);
        core::arch::asm!("mov cr0, {}", in(reg) cr0, options(nostack));

        // ── XSAVE + AVX enablement ─────────────────────────────────────────
        // The legacy FXSAVE/FXRSTOR above save only x87 + SSE (XMM0-15); they
        // do NOT preserve the upper 128 bits of the AVX YMM registers.  With
        // AVX advertised (host-passthrough CPUID) but XSAVE/XCR0 left disabled,
        // a userspace IFUNC resolver that selects an AVX code path on the CPUID
        // bit alone executes a VEX-encoded instruction and takes #UD.  Enable
        // OSXSAVE + XCR0(x87|SSE|AVX) so AVX is usable and its state is carried
        // across context switches by XSAVE/XRSTOR (see `fpu_save`/`fpu_restore`).
        //
        // Runs on every CPU (BSP via `init`, each AP via `ap_rust_entry`);
        // CR4 and XCR0 are per-logical-processor and do not propagate.
        //
        // Intel SDM Vol. 1 §13.2-13.3 (XSAVE/XCR0), Vol. 3A §2.6 (OSXSAVE).
        let leaf1 = core::arch::x86_64::__cpuid(1);
        let have_xsave = leaf1.ecx & (1 << 26) != 0;
        let have_avx = leaf1.ecx & (1 << 28) != 0;
        if have_xsave && have_avx {
            // CR4.OSXSAVE (bit 18): enables XGETBV/XSETBV/XSAVE/XRSTOR and
            // makes CPUID.1:ECX.OSXSAVE (bit 27) report OS support, so
            // userspace feature detection selects AVX paths correctly.
            let cr4b: u64;
            core::arch::asm!("mov {}, cr4", out(reg) cr4b, options(nomem, nostack));
            core::arch::asm!(
                "mov cr4, {}",
                in(reg) cr4b | (1u64 << 18),
                options(nostack),
            );
            // XSETBV XCR0 = x87 | SSE | AVX.  ECX=0 selects XCR0; the value is
            // in EDX:EAX.  x87 (bit 0) is mandatory and SSE (bit 1) must be set
            // whenever AVX (bit 2) is (Intel SDM Vol. 1 §13.3).
            let xcr0: u64 = XCR0_X87 | XCR0_SSE | XCR0_AVX;
            core::arch::asm!(
                "xsetbv",
                in("ecx") 0u32,
                in("eax") xcr0 as u32,
                in("edx") (xcr0 >> 32) as u32,
                options(nomem, nostack, preserves_flags),
            );
            // CPUID.(EAX=0DH,ECX=0):EBX = the XSAVE-area size for the state set
            // now enabled in XCR0.  A per-thread `FpuState` smaller than this
            // would let XSAVE write past the allocation — fail loudly at boot
            // rather than corrupt memory later.
            let d0 = core::arch::x86_64::__cpuid_count(0x0D, 0);
            assert!(
                (d0.ebx as usize) <= XSAVE_AREA_SIZE,
                "XSAVE area {} exceeds FpuState {} (enable AVX-512? resize XSAVE_AREA_SIZE)",
                d0.ebx, XSAVE_AREA_SIZE,
            );
            XSAVE_AVX_ENABLED.store(true, core::sync::atomic::Ordering::Release);
        }

        // ── x87 error-pointer leak (AMD) ───────────────────────────────────
        // On AMD processors that do not report CPUID Fn8000_0008_EBX[2]
        // (XSaveErPtr), FXSAVE/FXRSTOR and the x87 part of XSAVE/XRSTOR save
        // and restore the last-instruction and last-data pointers (FIP, FDP)
        // and the opcode (FOP) only while an unmasked x87 exception is
        // pending (FSW.ES = 1).  Otherwise a restore leaves the previous
        // thread's values in place, readable with FNSTENV/FXSAVE (AMD64 APM
        // Vol. 5, FXSAVE/FXRSTOR; CPUID Fn8000_0008_EBX).  `fpu_restore`
        // overwrites them with fixed values first on such a CPU.
        if cpu_leaks_x87_error_pointers() {
            FXSAVE_LEAKS_ERROR_PTRS.store(true, core::sync::atomic::Ordering::Release);
        }
    }
}

/// `true` on an AMD processor (family 6 or later) whose FXRSTOR/XRSTOR leave
/// FIP/FDP/FOP untouched unless FSW.ES = 1: CPUID Fn8000_0008_EBX[2]
/// (XSaveErPtr, "always save/restore error pointers") is clear.
fn cpu_leaks_x87_error_pointers() -> bool {
    let l0 = core::arch::x86_64::__cpuid(0);
    let l1 = core::arch::x86_64::__cpuid(1);
    let lx = core::arch::x86_64::__cpuid(0x8000_0000);
    // "AuthenticAMD" in EBX, EDX, ECX order.
    let amd = l0.ebx == 0x6874_7541 && l0.edx == 0x6974_6E65 && l0.ecx == 0x444D_4163;
    if !amd {
        return false;
    }
    let base_family = (l1.eax >> 8) & 0xF;
    let family = if base_family == 0xF { base_family + ((l1.eax >> 20) & 0xFF) } else { base_family };
    let xsave_err_ptr = lx.eax >= 0x8000_0008
        && core::arch::x86_64::__cpuid(0x8000_0008).ebx & (1 << 2) != 0;
    family >= 6 && !xsave_err_ptr
}

/// Set at boot when [`cpu_leaks_x87_error_pointers`] holds; [`fpu_restore`]
/// then puts FIP/FDP/FOP in a fixed state before every restore so that no
/// thread can read another thread's last x87 instruction and operand
/// addresses.  `pub` so a test can force the scrub path on any CPU.
pub static FXSAVE_LEAKS_ERROR_PTRS: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Operand of the dummy x87 load that overwrites FIP/FDP/FOP: a fixed,
/// kernel-owned address, so the values left behind reveal nothing.
static X87_SCRUB_OPERAND: u32 = 0;

/// Put the x87 error pointers in a fixed state: FNCLEX clears any pending
/// exception (so the load cannot raise one), EMMS marks every x87 register
/// empty (so the load cannot overflow the stack), and FILD then sets FIP,
/// FDP and FOP to this code and `X87_SCRUB_OPERAND`.  The restore that
/// follows replaces every other x87 field.
#[inline(always)]
unsafe fn x87_scrub_error_pointers() {
    core::arch::asm!(
        "fnclex",
        "emms",
        "fild dword ptr [{}]",
        in(reg) &X87_SCRUB_OPERAND as *const u32,
        options(nostack, readonly, preserves_flags),
    );
}

/// `true` once XSAVE + AVX have been enabled (CR4.OSXSAVE + XCR0) on the boot
/// path.  When `false` the FPU context-switch path falls back to FXSAVE/FXRSTOR
/// (legacy x87+SSE only), e.g. on a CPU that does not advertise XSAVE/AVX.
pub static XSAVE_AVX_ENABLED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Size in bytes of the per-thread `FpuState` XSAVE area.  Must be a multiple
/// of 64 and >= CPUID.(EAX=0DH,ECX=0):EBX for the enabled XCR0 set
/// (x87|SSE|AVX = 832 bytes); 1 KiB leaves headroom and is asserted against
/// CPUID at boot.  FXSAVE (the non-AVX fallback) uses only the first 512 bytes.
/// Intel SDM Vol. 1 §13.4 (XSAVE area layout).
pub const XSAVE_AREA_SIZE: usize = 1024;

const XCR0_X87: u64 = 1 << 0;
const XCR0_SSE: u64 = 1 << 1;
const XCR0_AVX: u64 = 1 << 2;

/// Save the current FPU/SSE/AVX register state into `area` (>= `XSAVE_AREA_SIZE`
/// bytes, 64-byte aligned).  Uses XSAVE (x87+SSE+AVX) when AVX is enabled,
/// otherwise FXSAVE (x87+SSE only).
///
/// # Safety
/// `area` must point to a writable, 64-byte-aligned buffer of at least
/// `XSAVE_AREA_SIZE` bytes.  Intel SDM Vol. 1 §13.7 (XSAVE) / §10.5 (FXSAVE).
#[inline]
pub unsafe fn fpu_save(area: *mut u8) {
    if XSAVE_AVX_ENABLED.load(core::sync::atomic::Ordering::Acquire) {
        // EDX:EAX = requested-feature bitmap; all-ones saves every component
        // enabled in XCR0 (the AND with XCR0 restricts it to x87|SSE|AVX).
        core::arch::asm!(
            "xsave [{}]",
            in(reg) area,
            in("eax") 0xFFFF_FFFFu32,
            in("edx") 0xFFFF_FFFFu32,
            options(nostack, preserves_flags),
        );
    } else {
        core::arch::asm!(
            "fxsave [{}]",
            in(reg) area,
            options(nostack, preserves_flags),
        );
    }
}

/// Restore FPU/SSE/AVX register state saved by [`fpu_save`] from `area`.
///
/// # Safety
/// `area` must point to a readable, 64-byte-aligned XSAVE/FXSAVE image of at
/// least `XSAVE_AREA_SIZE` bytes produced by [`fpu_save`] (or
/// [`FPU_INIT_IMAGE`] for the initial state — a zeroed area is NOT the
/// initial state, it loads MXCSR = 0).  Intel SDM Vol. 1 §13.8.
#[inline]
pub unsafe fn fpu_restore(area: *const u8) {
    if FXSAVE_LEAKS_ERROR_PTRS.load(core::sync::atomic::Ordering::Relaxed) {
        x87_scrub_error_pointers();
    }
    if XSAVE_AVX_ENABLED.load(core::sync::atomic::Ordering::Acquire) {
        core::arch::asm!(
            "xrstor [{}]",
            in(reg) area,
            in("eax") 0xFFFF_FFFFu32,
            in("edx") 0xFFFF_FFFFu32,
            options(nostack, preserves_flags),
        );
    } else {
        core::arch::asm!(
            "fxrstor [{}]",
            in(reg) area,
            options(nostack, preserves_flags),
        );
    }
}

/// x87 FPU control word a new program image starts with: every x87 exception
/// masked, 64-bit (double extended) precision, round to nearest.  This is the
/// value FNINIT loads (Intel SDM Vol. 1 §8.1.5) and the one the System V
/// AMD64 psABI §3.4.1 specifies for process entry.
pub const FCW_INIT: u16 = 0x037F;

/// MXCSR a new program image starts with: every SIMD floating-point exception
/// masked, round to nearest, FTZ/DAZ clear, no flags raised (Intel SDM Vol. 1
/// §10.2.3.1 power-up value; System V AMD64 psABI §3.4.1).
pub const MXCSR_INIT: u32 = 0x1F80;

/// The architectural initial FPU/SSE/AVX state as a save image that both
/// [`fpu_restore`] paths accept.
///
/// * FXRSTOR (no XSAVE): FCW = `FCW_INIT`, FSW = 0, abridged tag word = 0
///   (every x87 register empty), MXCSR = `MXCSR_INIT`, ST0-7 and XMM0-15 = 0.
/// * XRSTOR (standard form): the header's XSTATE_BV is 0, so every state
///   component enabled in XCR0 is put in its initial configuration (x87 init
///   has FCW = 037FH; SSE and AVX init zero XMM0-15 and the YMM upper halves),
///   and MXCSR is loaded from the legacy region because RFBM[1] is set.
///   Intel SDM Vol. 1 §13.6 (init values) and §13.8.1 (standard-form XRSTOR).
///
/// An all-zero image is NOT this state: it loads MXCSR = 0 and, on the FXRSTOR
/// path, FCW = 0 — every floating-point exception unmasked.
pub static FPU_INIT_IMAGE: crate::proc::FpuState = crate::proc::FpuState::initial();

/// Load the architectural initial FPU/SSE/AVX state into this CPU's registers.
///
/// # Safety
/// Clobbers the live x87/SSE/AVX registers; the caller must own them (they
/// belong to the current thread, or no thread needs them).
#[inline]
pub unsafe fn fpu_load_init() {
    fpu_restore(FPU_INIT_IMAGE.data.as_ptr());
}

/// Cheap structural check that `image` is safe to hand to [`fpu_restore`]:
/// MXCSR has no reserved bit set (Intel SDM Vol. 1 §10.5.1.1) and, on the
/// XSAVE path, the header names only XCR0 components in standard form
/// (§13.8 `#GP` conditions).  XRSTOR/FXRSTOR fault in Ring 0 on a malformed
/// image, so a creation path asserts this before the first restore.
pub fn fpu_image_is_well_formed(image: &crate::proc::FpuState) -> bool {
    let d = &image.data;
    let mxcsr = u32::from_le_bytes([d[24], d[25], d[26], d[27]]);
    if mxcsr & 0xFFFF_0000 != 0 {
        return false;
    }
    if XSAVE_AVX_ENABLED.load(core::sync::atomic::Ordering::Acquire) {
        let mut b = [0u8; 8];
        b.copy_from_slice(&d[512..520]);
        let xstate_bv = u64::from_le_bytes(b);
        b.copy_from_slice(&d[520..528]);
        let xcomp_bv = u64::from_le_bytes(b);
        if xstate_bv & !(XCR0_X87 | XCR0_SSE | XCR0_AVX) != 0 || xcomp_bv != 0 {
            return false;
        }
        if d[528..576].iter().any(|&x| x != 0) {
            return false;
        }
    }
    true
}

/// Restore FPU/SSE/AVX state from a **user-supplied** XSAVE image (the
/// `sigreturn` path) without ever letting XRSTOR/FXRSTOR fault in kernel mode.
///
/// XRSTOR executed at CPL0 on a user-controlled image is a ring-3 → ring-0
/// crash primitive: a malformed header raises `#GP` and an unmapped page raises
/// `#PF`, both *in the kernel*, which has no CPL0 fault-recovery path (see
/// `idt.rs`: only CPL3 faults kill the process).  Rather than XRSTOR the user
/// bytes in place, copy the image into a kernel buffer through the
/// presence-confirming direct map (translate each page via `virt_to_phys_in`
/// and read through `PHYS_OFF` — the same fault-immune idiom the ssp/canary
/// diagnostics use, never touching an unmapped user page), validate the XSAVE
/// header + MXCSR so XRSTOR cannot `#GP`, then restore from the stable,
/// always-mapped kernel buffer.  This also removes the TOCTOU a
/// validate-then-XRSTOR-in-place scheme would carry (a sibling thread unmapping
/// the page between the check and the XRSTOR).
///
/// Returns `true` if the state was restored, `false` if the image was rejected
/// (null/misaligned, unmapped, or malformed); on reject the caller leaves the
/// current FPU state untouched.
///
/// # Safety
/// Reads guest memory of the current address space via the kernel direct map;
/// `user_va` is otherwise untrusted.  Intel SDM Vol. 1 §13.8 (XRSTOR + its
/// `#GP` conditions), §10.5.1.1 (MXCSR reserved bits).
pub unsafe fn fpu_restore_from_user(user_va: u64) -> bool {
    // Reject any non-user address BEFORE walking the page tables.  This is
    // essential, not cosmetic: `virt_to_phys_in` below confirms only a PTE's
    // PRESENT bit, NOT its US (user/supervisor) bit, and the kernel half + the
    // direct map are present in every process CR3 (shared PML4[256..512]).
    // Without this gate a ring-3 process could set `fpstate` to a 64-aligned
    // KERNEL VA; we would copy 1 KiB of kernel memory into `kbuf` and XRSTOR it
    // into the caller's XMM/YMM — kernel-memory disclosure (and, via PHYS_OFF,
    // effectively arbitrary-physical read).  `validate_user_ptr` requires the
    // whole `[user_va, user_va+len)` range to lie below USER_VA_LIMIT
    // (0x0000_8000_0000_0000) with no wrap, excluding the kernel half + direct
    // map, and rejects null.
    if !crate::syscall::validate_user_ptr(user_va, XSAVE_AREA_SIZE) {
        return false;
    }
    // XRSTOR/FXRSTOR require a 64-byte-aligned operand.
    if (user_va & 0x3F) != 0 {
        return false;
    }
    const PHYS_OFF: u64 = 0xFFFF_8000_0000_0000;
    #[repr(C, align(64))]
    struct Scratch([u8; XSAVE_AREA_SIZE]);
    let mut kbuf = Scratch([0u8; XSAVE_AREA_SIZE]);

    // Copy the whole reserved area from user memory via the fault-immune direct
    // map: an unmapped user page yields a clean reject, not a kernel `#PF`.
    let cr3 = crate::mm::vmm::get_cr3();
    let mut done = 0usize;
    while done < XSAVE_AREA_SIZE {
        let va = user_va.wrapping_add(done as u64);
        let page = va & !0xFFFu64;
        let phys = match crate::mm::vmm::virt_to_phys_in(cr3, page) {
            Some(p) => p,
            None => return false,
        };
        let off = (va & 0xFFF) as usize;
        let n = core::cmp::min(0x1000 - off, XSAVE_AREA_SIZE - done);
        core::ptr::copy_nonoverlapping(
            (PHYS_OFF + phys + off as u64) as *const u8,
            kbuf.0.as_mut_ptr().add(done),
            n,
        );
        done += n;
    }

    let base = kbuf.0.as_ptr();
    // MXCSR (legacy region offset 24): reserved bits 31..16 must be clear or
    // XRSTOR/FXRSTOR `#GP` (Intel SDM Vol. 1 §10.5.1.1).  NB: strictly, a set
    // bit in 15..0 that is not in the CPU's MXCSR_MASK also `#GP`s; that cannot
    // occur on the AVX/XSAVE target this path runs on (MXCSR_MASK covers 15..0
    // on every SSE2+ CPU), so we validate only the architected reserved region.
    // A fully-CPU-general check would AND against the boot-snapshotted
    // MXCSR_MASK (FXSAVE+28) — a hardening follow-up, not reachable here.
    let mxcsr = core::ptr::read_unaligned(base.add(24) as *const u32);
    if (mxcsr & 0xFFFF_0000) != 0 {
        return false;
    }
    if XSAVE_AVX_ENABLED.load(core::sync::atomic::Ordering::Acquire) {
        // XSAVE header (standard, non-compacted form): XSTATE_BV must be a
        // subset of XCR0, XCOMP_BV must be 0, and the reserved header bytes
        // [528, 576) must be 0 — any violation `#GP`s XRSTOR (SDM Vol. 1 §13.8).
        let xstate_bv = core::ptr::read_unaligned(base.add(512) as *const u64);
        let xcomp_bv  = core::ptr::read_unaligned(base.add(520) as *const u64);
        let xcr0 = XCR0_X87 | XCR0_SSE | XCR0_AVX;
        if (xstate_bv & !xcr0) != 0 || xcomp_bv != 0 {
            return false;
        }
        let mut i = 528usize;
        while i < 576 {
            if *base.add(i) != 0 {
                return false;
            }
            i += 1;
        }
    }

    // Restore from the validated, always-mapped kernel buffer: cannot `#PF`
    // (kernel memory) and cannot `#GP` (header + MXCSR validated).
    fpu_restore(base);
    true
}

/// Enable hardware-enforced kernel/user separation features in CR4.
///
/// Currently enables CR4.SMEP (bit 20) — Supervisor Mode Execution
/// Prevention. With SMEP set, any attempt to fetch and execute an
/// instruction from a user-mapped page (PTE.U/S=1) while CPL<3 causes a
/// page fault. This neutralises the ret2usr class of kernel exploits
/// where a corrupted kernel function pointer is steered into ROP/JOP
/// gadgets staged in attacker-controlled user memory.
///
/// SMEP availability is reported via CPUID.(EAX=07H,ECX=00H):EBX[bit 7]
/// per Intel SDM Vol. 2A §3.2 (CPUID — CPU Identification) and Vol. 3A
/// §2.5 (Control Registers — CR4). Setting CR4.SMEP on a CPU that does
/// not advertise the feature raises #GP, so the bit is gated on the
/// CPUID probe.
///
/// Also enables CR4.SMAP (bit 21) when CPUID.(EAX=07H,ECX=00H):EBX[bit
/// 20] advertises support and after the STAC/CLAC bracketing in the
/// syscall layer has been audited (see `arch::x86_64::smap` module).
/// With SMAP set, the CPU raises #PF on any supervisor-mode access to
/// a user-mapped page (PTE.U/S=1) unless EFLAGS.AC=1.  Per Intel SDM
/// Vol. 3A §4.6, this defeats the class of kernel bugs that
/// inadvertently dereference an attacker-controlled user pointer —
/// converting an arbitrary-write primitive into a fail-stop fault.
///
/// SMAP enablement publishes `smap::SMAP_ENABLED = true`; every
/// legitimate user-pointer access in the kernel goes through a
/// `UserGuard` (or `stac_if_smap`/`clac_if_smap`) which reads that
/// atomic and issues STAC/CLAC accordingly.  Tests / kernel paths that
/// drive a syscall handler with a kernel-VA buffer are unaffected:
/// SMAP only fires on user-mapped pages.
///
/// Also enables CR4.UMIP (bit 11) — User-Mode Instruction Prevention —
/// when CPUID.(EAX=07H,ECX=00H):ECX[bit 2] advertises support.  Per
/// Intel SDM Vol. 3A §2.5 and Vol. 2A entries for SGDT/SIDT/SLDT/STR/
/// SMSW, with UMIP=1 each of those five instructions raises #GP when
/// executed at CPL>0.  The instructions are otherwise unprivileged and
/// leak CPL-0 internal state to user mode:
///
///   - SGDT — linear address of the GDT (defeats kernel-base randomisation)
///   - SIDT — linear address of the IDT
///   - SLDT — selector of the current LDT
///   - STR  — selector of the current task register
///   - SMSW — image of the lower 16 bits of CR0 (PE/MP/EM/TS/ET/NE bits)
///
/// These leaks form the recon primitive in the SLDT-info-leak class
/// (CVE-2017-15281 / CVE-2017-0911 / Hertzbleed-style fingerprinting)
/// and are a prerequisite for any future ROP-into-kernel exploit that
/// depends on the IDT/GDT base.  Closing the leak at the CPU level is
/// strictly stronger than any software mitigation (the CPU enforces
/// the #GP unconditionally regardless of which path the user took to
/// reach the instruction).  CWE-200 (Exposure of Sensitive Information
/// to an Unauthorized Actor) / CWE-203 (Observable Discrepancy).
///
/// Called on the BSP from `init()` and on each AP from `apic::ap_main`.
///
/// Mitigates: CVE-2017-7308-class kernel-pointer-corruption exploits
/// (CWE-119 / CWE-269) by removing the user-mapped-page execution
/// primitive even when a kernel UAF or vtable confusion gives the
/// attacker control of an indirect-branch target.  SMAP additionally
/// closes the BadIRET / ret2usr-data class (CVE-2014-9322) by
/// converting unintentional user-pointer dereferences into faults.
/// UMIP closes the kernel-address-leak recon class that those exploits
/// depend on to locate their target gadgets.
pub fn enable_cpu_security_features() {
    let (smep_supported, smap_supported, umip_supported) = unsafe {
        let ebx: u32;
        let ecx: u32;
        // CPUID leaf 7, sub-leaf 0: structured extended feature flags.
        // EBX bit 7  = SMEP   (Intel SDM Vol. 2A §3.2)
        // EBX bit 20 = SMAP   (Intel SDM Vol. 2A §3.2)
        // ECX bit 2  = UMIP   (Intel SDM Vol. 2A §3.2 — leaf 7 ECX flags)
        // RBX is reserved as the PIC base — save/restore it manually.
        core::arch::asm!(
            "push rbx",
            "cpuid",
            "mov {ebx:e}, ebx",
            "pop rbx",
            ebx = out(reg) ebx,
            inout("eax") 7u32 => _,
            inout("ecx") 0u32 => ecx,
            out("edx") _,
        );
        (
            (ebx & (1 << 7))  != 0,
            (ebx & (1 << 20)) != 0,
            (ecx & (1 << 2))  != 0,
        )
    };

    if !smep_supported {
        crate::serial_println!("[x86_64] SMEP not advertised by CPU — skipping (insecure CPU)");
        return;
    }

    unsafe {
        let mut cr4: u64;
        core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack));
        cr4 |= 1u64 << 20; // CR4.SMEP
        if smap_supported {
            cr4 |= 1u64 << 21; // CR4.SMAP
        }
        if umip_supported {
            cr4 |= 1u64 << 11; // CR4.UMIP
        }
        core::arch::asm!("mov cr4, {}", in(reg) cr4, options(nostack));
    }

    if smap_supported {
        // Publish AFTER CR4 has actually been written so any STAC issued
        // through a UserGuard cannot precede the SMAP-on transition.
        // `Relaxed` is sufficient: bracketing helpers do their own
        // dependent loads on the same atomic, and the publication
        // happens once per CPU, on that CPU, before any user pointer is
        // dereferenced — there is no cross-thread visibility ordering
        // to enforce (the atomic exists to gate runtime instruction
        // emission, not to synchronise data).
        smap::SMAP_ENABLED.store(true, core::sync::atomic::Ordering::Relaxed);
        crate::serial_println!("[x86_64] SMAP enabled (CR4.SMAP=1, EFLAGS.AC gated by STAC/CLAC)");
    } else {
        crate::serial_println!("[x86_64] SMAP not advertised by CPU — skipping");
    }
    if umip_supported {
        // Per Intel SDM Vol. 3A §2.5 (CR4.UMIP) and Vol. 2A entries for
        // SGDT/SIDT/SLDT/STR/SMSW, once CR4.UMIP=1 those five
        // instructions raise #GP from CPL>0.  The publication is for
        // diagnostic visibility only; nothing in the kernel branches on
        // a runtime UMIP_ENABLED flag — the CPU enforces it unconditionally.
        UMIP_ENABLED.store(true, core::sync::atomic::Ordering::Relaxed);
        crate::serial_println!("[x86_64] UMIP enabled (CR4.UMIP=1, SGDT/SIDT/SLDT/STR/SMSW #GP at CPL>0)");
    } else {
        crate::serial_println!("[x86_64] UMIP not advertised by CPU — skipping");
    }
}

/// Diagnostic indicator: set once CR4.UMIP has been written on at least
/// one CPU.  Not consulted by any hot path — the CPU enforces UMIP at
/// every instruction boundary regardless of this flag.  Exists so the
/// test runner and `kdb cpu-features` can confirm enablement.
pub static UMIP_ENABLED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
