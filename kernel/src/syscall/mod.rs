//! Syscall Interface
//!
//! Provides the system call entry point and dispatch table.
//! Supports both `int 0x80` (IDT-based) and `syscall`/`sysret` (MSR-based).
//!
//! # GDT Layout for SYSRET
//! - 0x08: Kernel Code, 0x10: Kernel Data
//! - 0x18: User Data, 0x20: User Code
//! STAR[47:32] = 0x08 (kernel CS; kernel SS = 0x08+8 = 0x10)
//! STAR[63:48] = 0x10 (user SS = 0x10+8 = 0x18|3; user CS = 0x10+16 = 0x20|3)
//!
//! # Ring 3 Support
//! When a SYSCALL instruction is executed from Ring 3, the CPU does NOT switch
//! stacks. The entry point must manually swap to the kernel stack using the
//! SYSCALL_KERNEL_RSP global, then restore the user stack on SYSRETQ.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use astryx_shared::syscall::*;
use spin::Mutex;

/// Per-process syscall ring buffer (firefox-test diagnostic aid).  Active
/// code is feature-gated inside; the module itself compiles out cleanly when
/// the feature is off because nothing outside the module references it.
///
/// Compiled under `test-mode` in addition to `firefox-test-core` so the
/// in-kernel test suite (which boots `test-mode`) can exercise the ring's
/// wake-source annotation and gap-end freeze-trigger plumbing directly.
/// Under pure `test-mode` no PID is ever tracked (`enable_for` is only
/// called on the firefox-test path), so the real module behaves exactly like
/// the stub for production callers — `is_tracked` returns false, no ring is
/// allocated — while remaining reachable from unit tests.
#[cfg(any(feature = "firefox-test-core", feature = "test-mode"))]
pub mod ring;

/// Stub `ring` module for builds without the firefox-test / test-mode
/// feature.  Provides the `is_tracked()` predicate so generic syscall-trace
/// gates can compile uniformly; always returns false because no PIDs are
/// tracked outside of the firefox-test diagnostic build.
#[cfg(not(any(feature = "firefox-test-core", feature = "test-mode")))]
pub mod ring {
    #[inline]
    pub fn is_tracked(_pid: u64) -> bool { false }
}

// ═══════════════════════════════════════════════════════════════════════════════
// W215 H3a diagnostic counters
// ═══════════════════════════════════════════════════════════════════════════════

/// Number of `mmap(MAP_SHARED|PROT_WRITE, fd≥0)` calls on file-backed fds.
///
/// A non-zero count indicates that some caller created a MAP_SHARED+writable
/// mapping of a regular file (not a memfd, not /dev/*).  If the file is the
/// libxul binary, any write through this mapping lands directly in the page
/// cache frame, corrupting the content every other MAP_PRIVATE reader copies
/// from the cache — which is precisely the W215 H3a failure chain.
///
/// Only armed in `firefox-test` builds.  Zero cost in all others.
#[cfg(feature = "firefox-test-core")]
static SYS_MMAP_SHARED_WRITE_FILEBACKED: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

#[cfg(feature = "firefox-test-core")]
pub fn sys_mmap_shared_write_filebacked_count() -> u64 {
    SYS_MMAP_SHARED_WRITE_FILEBACKED.load(core::sync::atomic::Ordering::Relaxed)
}

/// Slot count for the `[FFTEST/mmap-so]` first-arrival filter.  A Firefox boot
/// maps ~46 distinct DSOs across ~8 processes, so 1024 slots keeps the table
/// under 40% occupancy — short probe chains, and 8 KiB of BSS.
#[cfg(any(feature = "firefox-test-core", feature = "test-mode-trace"))]
const SO_TRACE_SEEN_SLOTS: usize = 1024;

/// Open-addressed set of `(pid, path)` keys already printed to the load-base
/// table.  Lockless and never cleared: a pid is only reused after the old
/// process is gone, and a stale key costs one missing duplicate line, not a
/// missing base — the entry for a reused pid's DSO is re-claimed on its own
/// first arrival because the hash mixes the path in.
#[cfg(any(feature = "firefox-test-core", feature = "test-mode-trace"))]
static SO_TRACE_SEEN: [core::sync::atomic::AtomicU64; SO_TRACE_SEEN_SLOTS] = {
    const Z: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    [Z; SO_TRACE_SEEN_SLOTS]
};

/// True the first time this `(pid, path)` pair is seen, so the load-base table
/// carries one line per process per DSO instead of one per mapped segment.
///
/// Fails OPEN — a full table or a long probe chain returns `true` and prints.
/// The asymmetry is deliberate: a duplicate line costs bytes, a dropped line
/// costs the symboliser a load base it cannot recover.
#[cfg(any(feature = "firefox-test-core", feature = "test-mode-trace"))]
fn so_trace_first_arrival(pid: u64, path: &str) -> bool {
    use core::sync::atomic::Ordering;
    // FNV-1a over the path, then mixed with the pid so the same DSO in two
    // processes occupies two slots (each process has its own load base).
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in path.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h ^= pid.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    // 0 marks an empty slot, so it can never be a live key.
    let key = if h == 0 { 1 } else { h };
    let mut idx = (key as usize) & (SO_TRACE_SEEN_SLOTS - 1);
    for _ in 0..16 {
        match SO_TRACE_SEEN[idx].compare_exchange(
            0, key, Ordering::Relaxed, Ordering::Relaxed)
        {
            Ok(_) => return true,                        // claimed it: first arrival
            Err(seen) if seen == key => return false,    // already in the table
            Err(_) => idx = (idx + 1) & (SO_TRACE_SEEN_SLOTS - 1),
        }
    }
    true
}

/// Floor of the budget a `MAP_FIXED` placement may spend waiting for a teardown
/// covering the address the caller named, before it gives up and returns ENOMEM.
///
/// A tick budget rather than a spin count: what is being waited for is a
/// page-table sweep, whose duration is set by the size of the range being
/// cleared, not by how often this thread manages to get scheduled.  `TICK_HZ`
/// is 100, so the floor is 2 s.
const MMAP_FIXED_TEARDOWN_WAIT_TICKS: u64 = 200;

/// Extra wait budget granted per unit of the conflicting teardown's extent: one
/// tick (10 ms) per 2 MiB being swept, added to the floor above.
///
/// The SHAPE is the argued part, and it matters more than the constant.  A sweep
/// costs O(pages), so ANY fixed budget is guaranteed to expire on a large enough
/// range, and this tree produces very large ones — the `[UNMAP/HUGE]` diagnostic
/// exists because unmaps of 64 MiB and up occur, and an execve teardown can
/// unmap hundreds of MiB.  A budget proportional to the extent cannot be
/// outgrown that way; a constant one can, and the failure it produces is a
/// spurious ENOMEM on a caller that has no alternative address.
///
/// The constant's margin, stated so a reader can check it rather than trust it:
/// one tick per 2 MiB is 512 pages per 10 ms, so it expires only if the sweep
/// runs slower than ~20 µs per page.  A page-table walk plus a refcount
/// decrement is one to two orders of magnitude faster than that, even under TCG
/// with a cross-CPU shootdown per batch.  This has NOT been measured on
/// hardware: if `MMAP_FIXED_TEARDOWN_DENIED` is ever seen non-zero, measure the
/// sweep rate and set this constant from the measurement rather than raising it.
const MMAP_FIXED_TEARDOWN_TICKS_PER_2MIB: u64 = 1;

/// Rounds spent waiting for a teardown, summed over all `MAP_FIXED` placements.
/// Incremented once per re-check, so one placement that waits out its whole
/// budget contributes many.
static MMAP_FIXED_TEARDOWN_WAITS: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
/// `MAP_FIXED` placements refused with ENOMEM because the wait budget was spent.
/// Non-zero means a teardown outlived a budget scaled to its own extent, which
/// should not happen and is worth seeing.
static MMAP_FIXED_TEARDOWN_DENIED: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// Rounds spent waiting for a teardown across all `MAP_FIXED` placements.
pub fn mmap_fixed_teardown_wait_count() -> u64 {
    MMAP_FIXED_TEARDOWN_WAITS.load(core::sync::atomic::Ordering::Relaxed)
}

/// `MAP_FIXED` placements refused because a teardown outlived the wait bound.
pub fn mmap_fixed_teardown_denied_count() -> u64 {
    MMAP_FIXED_TEARDOWN_DENIED.load(core::sync::atomic::Ordering::Relaxed)
}

// ═══════════════════════════════════════════════════════════════════════════════
// User pointer validation
// ═══════════════════════════════════════════════════════════════════════════════

/// Validate that a user-space pointer is safe to access from the kernel.
///
/// Returns `true` if the entire range `[ptr, ptr+len)` lies in the
/// canonical user half (below `USER_VA_LIMIT`), is non-null, and does
/// not wrap around.
///
/// # Canonical-address discipline (CWE-119 / CWE-823)
///
/// On x86_64 the linear address space is split into two canonical halves
/// separated by a non-canonical hole (per Intel SDM Vol. 3A §3.3.7.1):
///
/// - `[0x0000_0000_0000_0000, 0x0000_8000_0000_0000)` — user canonical
/// - `[0x0000_8000_0000_0000, 0xFFFF_8000_0000_0000)` — non-canonical hole
/// - `[0xFFFF_8000_0000_0000, 0xFFFF_FFFF_FFFF_FFFF]` — kernel canonical
///
/// Any deref of a non-canonical address raises #GP, not #PF.  The kernel
/// page-fault handler cannot recover #GP cleanly, so a syscall arm that
/// dereferences a non-canonical user pointer (e.g. one just below the
/// kernel half because a length check rolled `end` into the kernel half
/// but the *base* sat in the non-canonical hole) panics the kernel.
///
/// Pre-cycle-3, this helper only checked `end <= KERNEL_VIRT_BASE`,
/// which silently admitted the entire non-canonical hole — so a base
/// like `KERNEL_VIRT_BASE - 8` with `len=4` passed validation and the
/// subsequent deref #GP-panicked.  This is the same CWE class as the
/// audit's C2 finding (iovec kernel-VA, closed in PR #242), generalised
/// from "kernel half" to "anything outside the user canonical half".
///
/// The strict bound is now `ptr < USER_VA_LIMIT` and `end <= USER_VA_LIMIT`,
/// where `USER_VA_LIMIT = 0x0000_8000_0000_0000`.  No legitimate user
/// process can hold a mapping in `[USER_VA_LIMIT, KERNEL_VIRT_BASE)` —
/// the CPU itself rejects loads/stores there — so the tighter bound has
/// no false-positive surface.
pub const USER_VA_LIMIT: u64 = 0x0000_8000_0000_0000;

#[inline]
pub(crate) fn validate_user_ptr(ptr: u64, len: usize) -> bool {
    if ptr == 0 || len == 0 {
        return len == 0 && ptr == 0; // null + zero-length is acceptable
    }
    user_range_end(ptr, len as u64).is_ok()
}

/// Why [`user_range_end`] / [`user_page_range`] refused a range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UserRangeError {
    /// `addr + len` does not fit in 64 bits (a "negative" length).
    Wraps,
    /// Some byte of the range is at or above [`USER_VA_LIMIT`]: the
    /// non-canonical hole or the kernel half, which every address space shares.
    OutsideUserHalf,
}

/// The one user-address-range check: `[addr, addr+len)` must not wrap and
/// must lie wholly below [`USER_VA_LIMIT`].  Returns the exclusive end.
///
/// The end may equal `USER_VA_LIMIT` (a range ending at the last byte of the
/// user half is valid).  A wrap is reported ahead of an out-of-range address
/// so callers whose specification distinguishes a negative length (EINVAL)
/// from an address outside the process's address space (ENOMEM) can do so.
#[inline]
pub(crate) fn user_range_end(addr: u64, len: u64) -> Result<u64, UserRangeError> {
    let end = addr.checked_add(len).ok_or(UserRangeError::Wraps)?;
    if addr >= USER_VA_LIMIT || end > USER_VA_LIMIT {
        return Err(UserRangeError::OutsideUserHalf);
    }
    Ok(end)
}

/// Page-granular form of [`user_range_end`] for the memory-management calls
/// (mmap, munmap, mprotect, madvise, mremap, msync, mincore, mlock, brk,
/// shmat): returns `(addr rounded down, addr+len rounded up)` to 4 KiB, both
/// inside the user half.  Address 0 is a valid start here, unlike for
/// [`validate_user_ptr`]; a zero length yields an empty range.
///
/// Because `USER_VA_LIMIT` is page-aligned, an end that fits below it still
/// does so after rounding up, so the rounded end cannot wrap or pass the
/// limit.  These calls take a range of the caller's own address space; a range
/// reaching the shared kernel half names page tables no process owns
/// (Intel SDM Vol. 3A §4.5: PML4 entries 256-511 are common to every CR3).
#[inline]
pub(crate) fn user_page_range(addr: u64, len: u64) -> Result<(u64, u64), UserRangeError> {
    let end = user_range_end(addr, len)?;
    Ok((addr & !0xFFF, (end + 0xFFF) & !0xFFF))
}

/// User-buffer gate for syscall arms that in-kernel test dispatch legitimately
/// drives with KERNEL-RESIDENT buffers (e.g. a stack buffer on the test-runner
/// thread's now-higher-half kstack).  Equivalent to [`validate_user_ptr`]
/// EXCEPT it also honours the calling thread's kernel-dispatch bypass.
///
/// Shape is load-bearing: `user_ptr_check_bypassed() || validate_user_ptr(p,n)`.
/// The bypass short-circuits ONLY under a [`KernelDispatchGuard`] — set solely
/// by the in-kernel test harness (`test-mode`-gated `test_runner`), never by
/// real user SYSCALL traffic (asm entry) and never in `firefox-test-core` (which
/// does not compile `test_runner`).  In production `user_ptr_check_bypassed()`
/// is compile-time `false`, so this reduces to a plain `validate_user_ptr` call
/// (dead-code-eliminated) and non-bypass / production behaviour is preserved BY
/// CONSTRUCTION.
///
/// Opt-in policy (grep this name to see every opt-in site): use ONLY on arms
/// whose in-kernel test expects SUCCESS with a trusted harness buffer.  Arms
/// whose test expects a kernel-VA pointer to be REJECTED (the CWE-822 canaries,
/// e.g. sysinfo(2)/getrusage(2)) MUST keep calling [`validate_user_ptr`] so the
/// rejection stays provable.
#[inline]
pub(crate) fn validate_user_or_kdispatch_ptr(ptr: u64, len: usize) -> bool {
    user_ptr_check_bypassed() || validate_user_ptr(ptr, len)
}

/// [`validate_user_or_kdispatch_ptr`] for a buffer whose length may be zero: an
/// empty transfer touches no memory, so its address is not looked at.  NULL
/// with a non-zero length is refused, under the test bypass too; a call that
/// documents its pointer as optional tests for NULL first.
#[inline]
pub(crate) fn user_buf_ok(ptr: u64, len: usize) -> bool {
    len == 0 || (ptr != 0 && validate_user_or_kdispatch_ptr(ptr, len))
}

/// Most bytes one receive transfers.  A larger length asks for this many, as
/// read(2) documents: the range check uses the clamped length, so `SIZE_MAX`
/// with a valid buffer is not refused merely because the sum wraps.
pub(crate) const MAX_RW_COUNT: usize = 0x7FFF_F000;

/// Snapshot a user buffer into a kernel-resident `Vec<u8>` under one
/// SMAP bracket.
///
/// This is the **preferred** helper for any caller that intends to read
/// every byte of a user buffer — it eliminates the footgun shape of
/// returning a borrowed `&[u8]` whose backing memory is still a user
/// page (which faults under SMAP, per Intel SDM Vol. 3A §4.6, once the
/// caller's `UserGuard` scope ends).
///
/// On invalid pointer / overflow returns `None` (caller should surface
/// EFAULT to the user).  On `len == 0` returns `Some(empty)`.
///
/// # Safety
///
/// Caller must ensure no concurrent kernel thread is writing to the
/// same user page during the snapshot — the snapshot is non-atomic.
#[inline]
pub(crate) unsafe fn user_slice_snapshot(ptr: u64, len: usize) -> Option<alloc::vec::Vec<u8>> {
    if len == 0 { return Some(alloc::vec::Vec::new()); }
    if !validate_user_ptr(ptr, len) { return None; }
    let buf: alloc::vec::Vec<u8> = {
        let _g = crate::arch::x86_64::smap::UserGuard::new();
        core::slice::from_raw_parts(ptr as *const u8, len).to_vec()
    };
    Some(buf)
}

/// Validate and create a *borrowed* slice over user memory.
///
/// **Footgun warning**: the returned `&[u8]` borrows directly from a
/// user page.  This function brackets the *materialisation* with
/// STAC/CLAC, but the bracket drops on return — any caller that
/// reads from the returned slice afterwards needs its **own**
/// `UserGuard` scope wrapping those reads, or the access will fault
/// under SMAP (Intel SDM Vol. 3A §4.6).  Prefer
/// [`user_slice_snapshot`] when the caller will hold the data past
/// a single tight bracket.
///
/// # Safety
///
/// In addition to the SMAP discipline above, the caller assumes
/// responsibility for ensuring the underlying user memory remains
/// mapped and unmodified for the slice's borrow lifetime (TOCTOU).
#[inline]
pub(crate) unsafe fn user_slice_unbracketed<'a>(ptr: u64, len: usize) -> Option<&'a [u8]> {
    if len == 0 { return Some(&[]); }
    if !validate_user_ptr(ptr, len) { return None; }
    let _g = crate::arch::x86_64::smap::UserGuard::new();
    Some(core::slice::from_raw_parts(ptr as *const u8, len))
}

/// Mutable counterpart to [`user_slice_unbracketed`] — same footgun
/// warning applies.  The caller MUST wrap any writes through the
/// returned `&mut [u8]` in a `UserGuard` scope (or use a bracketed
/// copy helper).  Prefer copy-out-then-copy-in patterns when the
/// write set is bounded.
#[inline]
pub(crate) unsafe fn user_slice_mut_unbracketed<'a>(ptr: u64, len: usize) -> Option<&'a mut [u8]> {
    if len == 0 { return Some(&mut []); }
    if !validate_user_ptr(ptr, len) { return None; }
    let _g = crate::arch::x86_64::smap::UserGuard::new();
    Some(core::slice::from_raw_parts_mut(ptr as *mut u8, len))
}

/// Read a u32 from a validated user address. Returns None on bad address.
///
/// STAC/CLAC bracketed (per Intel SDM Vol. 3A §4.6): when SMAP is
/// enabled, the deref runs with EFLAGS.AC=1 and AC is cleared on
/// return.  When SMAP is not enabled (older CPU / TCG without `+smap`)
/// the bracket collapses to a single relaxed load + branch.
#[inline]
pub(crate) unsafe fn user_read_u32(addr: u64) -> Option<u32> {
    if !validate_user_ptr(addr, 4) { return None; }
    if addr % 4 != 0 { return None; } // alignment check
    let _g = crate::arch::x86_64::smap::UserGuard::new();
    Some(core::ptr::read_volatile(addr as *const u32))
}

/// [`user_read_u32`] variant that honours the kernel-dispatch bypass, for
/// syscall arms that in-kernel test dispatch legitimately drives with a
/// kernel-resident futex word (e.g. FUTEX_CMP_REQUEUE's `*uaddr` comparison
/// read on a test-runner stack word).  See [`validate_user_or_kdispatch_ptr`]:
/// the bypass is test-only, production-DCE'd, and never set for real user
/// SYSCALL traffic, so in production/firefox-test this is byte-identical to
/// [`user_read_u32`].
#[inline]
pub(crate) unsafe fn user_read_u32_or_kdispatch(addr: u64) -> Option<u32> {
    if !validate_user_or_kdispatch_ptr(addr, 4) { return None; }
    if addr % 4 != 0 { return None; } // alignment check
    let _g = crate::arch::x86_64::smap::UserGuard::new();
    Some(core::ptr::read_volatile(addr as *const u32))
}

/// Write a u32 to a validated user address in the CURRENT address space.
/// Returns `true` on success, `false` on a bad / non-canonical / kernel-half
/// or misaligned address (caller should surface EFAULT).
///
/// Symmetric with [`user_read_u32`]: a direct volatile store under an SMAP
/// bracket, used where the target word lives in the *caller's own* address
/// space (same CR3) — e.g. `FUTEX_WAKE_OP`'s modify of `*uaddr2`.  This is
/// distinct from [`write_u32_to_user`], which walks an arbitrary CR3 and
/// resolves through the owning `VmSpace` for the cross-address-space
/// CLONE_CHILD_CLEARTID exit path; that machinery is unnecessary (and, for a
/// page that is present+writable but not VMA-tracked, can refuse the write)
/// when the writer is the page's own process.
#[inline]
pub(crate) unsafe fn user_write_u32(addr: u64, val: u32) -> bool {
    if !validate_user_ptr(addr, 4) { return false; }
    if addr % 4 != 0 { return false; } // alignment check
    let _g = crate::arch::x86_64::smap::UserGuard::new();
    core::ptr::write_volatile(addr as *mut u32, val);
    true
}

/// [`user_write_u32`] variant that honours the kernel-dispatch bypass, for
/// syscall arms that in-kernel test dispatch legitimately drives with a
/// kernel-resident futex word (e.g. FUTEX_WAKE_OP's atomic modify of `*uaddr2`
/// on a test-runner stack word).  See [`validate_user_or_kdispatch_ptr`]: the
/// bypass is test-only, production-DCE'd, and never set for real user SYSCALL
/// traffic, so in production/firefox-test this is byte-identical to
/// [`user_write_u32`].
#[inline]
pub(crate) unsafe fn user_write_u32_or_kdispatch(addr: u64, val: u32) -> bool {
    if !validate_user_or_kdispatch_ptr(addr, 4) { return false; }
    if addr % 4 != 0 { return false; } // alignment check
    let _g = crate::arch::x86_64::smap::UserGuard::new();
    core::ptr::write_volatile(addr as *mut u32, val);
    true
}

/// Read a u64 from a validated user address. Returns None on bad address.
///
/// SMAP-bracketed — see [`user_read_u32`].
#[inline]
pub(crate) unsafe fn user_read_u64(addr: u64) -> Option<u64> {
    if !validate_user_ptr(addr, 8) { return None; }
    if addr % 8 != 0 { return None; } // alignment check
    let _g = crate::arch::x86_64::smap::UserGuard::new();
    Some(core::ptr::read_volatile(addr as *const u64))
}

/// Read a Linux `struct timespec` (two consecutive `u64` fields,
/// `tv_sec` and `tv_nsec`) from a validated user address under a
/// **single** SMAP bracket.
///
/// The naive shape — `user_read_u64(p)` + `user_read_u64(p + 8)` —
/// pays two `STAC` + `CLAC` pairs and two `validate_user_ptr` calls
/// for what should be one bracket and one range check.  This helper
/// validates the full 16-byte range once and reads both fields under
/// one [`UserGuard`].  Per Intel SDM Vol. 3A §4.6 the bracket cost is
/// the CR4-class CPU state toggle, which dominates the per-read cost
/// for these tiny reads.
///
/// Returns `None` (caller surfaces `-EFAULT`) on a misaligned or
/// out-of-range pointer.  Returns the raw `(tv_sec, tv_nsec)` pair;
/// callers must apply the POSIX `timespec` validity check
/// (`tv_nsec < 1_000_000_000`) themselves since the appropriate error
/// code (`EINVAL` vs caller-specific) is syscall-dependent.
#[inline]
pub(crate) unsafe fn user_read_timespec(addr: u64) -> Option<(u64, u64)> {
    if !validate_user_ptr(addr, 16) { return None; }
    if addr % 8 != 0 { return None; } // alignment check
    let _g = crate::arch::x86_64::smap::UserGuard::new();
    let p = addr as *const u64;
    let tv_sec  = core::ptr::read_volatile(p);
    let tv_nsec = core::ptr::read_volatile(p.add(1));
    Some((tv_sec, tv_nsec))
}

/// [`user_read_timespec`] variant that honours the kernel-dispatch bypass, for
/// syscall arms that in-kernel test dispatch legitimately drives with a
/// kernel-resident `struct timespec` (e.g. FUTEX_WAIT_BITSET's timeout on a
/// test-runner stack `[u64; 2]`).  See [`validate_user_or_kdispatch_ptr`]: the
/// bypass is test-only, production-DCE'd, and never set for real user SYSCALL
/// traffic, so in production/firefox-test this is byte-identical to
/// [`user_read_timespec`].
#[inline]
pub(crate) unsafe fn user_read_timespec_or_kdispatch(addr: u64) -> Option<(u64, u64)> {
    if !validate_user_or_kdispatch_ptr(addr, 16) { return None; }
    if addr % 8 != 0 { return None; } // alignment check
    let _g = crate::arch::x86_64::smap::UserGuard::new();
    let p = addr as *const u64;
    let tv_sec  = core::ptr::read_volatile(p);
    let tv_nsec = core::ptr::read_volatile(p.add(1));
    Some((tv_sec, tv_nsec))
}

// ═══════════════════════════════════════════════════════════════════════════════
// Futex wait queue — keyed by (pid, uaddr)
// ═══════════════════════════════════════════════════════════════════════════════
//
// Key shape: `(pid, uaddr)` — the FUTEX_PRIVATE key per `futex(2)`.
//
// Per `futex(2)` (Linux man-pages, "FUTEX_PRIVATE_FLAG" and "Priority-inheritance
// futexes"):
//
//   * FUTEX_PRIVATE futexes are scoped to a single process and identified by
//     the tuple `(mm_struct, virtual address)`.  We approximate `mm_struct`
//     with `pid` — correct because every process has its own page tables and
//     no two processes share the `mm` of a Linux task on AstryxOS.
//
//   * FUTEX_SHARED futexes are scoped to a backing object and identified by
//     the tuple `(inode, page offset within file)` for file-backed mappings
//     or by an anonymous-mapping anchor for `MAP_SHARED|MAP_ANONYMOUS`.
//     Two processes that map the same shared region at different virtual
//     addresses must still hash to the same key, otherwise a
//     `pthread_mutex_lock` in process A and the matching wake in process B
//     will miss.
//
// This implementation uses the FUTEX_PRIVATE key shape for ALL futex
// operations, including those with the FUTEX_PRIVATE_FLAG clear.  This is
// correct in practice when:
//
//   (a) The futex is FUTEX_PRIVATE (FUTEX_PRIVATE_FLAG set, or implied by
//       the caller's intent — `pthread_mutexattr_setpshared(_, PROCESS_PRIVATE)`
//       and similar default to FUTEX_PRIVATE).
//   (b) The futex is FUTEX_SHARED AND both processes have mapped the shared
//       region at the same `uaddr` (common when a parent forks and the child
//       inherits identical mappings, or when both ends explicitly request
//       MAP_FIXED at the same VA).
//
// Cross-process FUTEX_SHARED synchronisation across DIFFERENT virtual
// addresses is NOT supported.  No upstream binary on the current demo path
// (musl-FF strace differential 2026-05-20) uses it.  When a use case
// emerges, change `(u64, u64)` to a `FutexKey` enum with `Private(pid, va)`
// and `Shared(mount_idx, inode, page_off)` variants, derive the shared
// variant from `vma::lookup(pid, uaddr)` on every WAIT/WAKE/REQUEUE entry,
// and back-fill tests with a two-process MAP_SHARED+pthread_mutex case.
//
// Refs: `futex(2)` Linux man-pages; POSIX.1-2017 §pthread_mutexattr_getpshared.
pub(crate) static FUTEX_WAITERS: Mutex<BTreeMap<(u64, u64), Vec<u64>>> = Mutex::new(BTreeMap::new());

/// Destination key for waiters that a `FUTEX_REQUEUE` / `FUTEX_CMP_REQUEUE`
/// moved off their original WAIT queue.
///
/// A thread parked in the `FUTEX_WAIT` branch records its *original* `uaddr`
/// in its on-stack frame and, after `schedule()` returns, removes itself from
/// the `(pid, uaddr)` bucket.  But a `FUTEX_REQUEUE` may have meanwhile moved
/// that TID into the `(pid, uaddr2)` bucket — per `futex(2)`, requeue updates
/// the waiter's queue key to `uaddr2` (the kernel-internal "`q->key = key2`"
/// invariant).  Without tracking that move, a timeout-after-requeue would scan
/// the wrong bucket and (a) leave a stale waiter orphaned in `(pid, uaddr2)`
/// for a later wake to spuriously pop, and (b) misclassify the timeout as a
/// successful wake (returning 0 instead of ETIMEDOUT).
///
/// This map records `(pid, tid) → dest_key` for exactly the window between a
/// requeue moving the TID and that TID's WAIT branch running its post-wake
/// cleanup.  The cleanup consults it to scan the bucket the waiter actually
/// sits in, then removes the entry.  The value is the full destination
/// wait-queue *key* (`FutexKey`, see [`futex_key`]) rather than a bare
/// `uaddr2`, so a requeue of a PROCESS_SHARED waiter — whose bucket is keyed
/// by the physical identity of the word, `(FUTEX_SHARED_NS, phys2)`, not by
/// `(pid, uaddr2)` — is cleaned up from the correct bucket.  Keyed by
/// `(pid, tid)`: a TID is unique within a process and at most one requeue
/// destination is live per parked waiter.  Lock order: acquired only while NOT holding `FUTEX_WAITERS` for
/// the requeue insert (insert happens after the `FUTEX_WAITERS` critical
/// section in the REQUEUE branch) and acquired *inside* the `FUTEX_WAITERS`
/// critical section in the WAIT cleanup — to keep a single, consistent order
/// (`FUTEX_WAITERS` → `FUTEX_REQUEUE_DEST`), the requeue insert takes
/// `FUTEX_REQUEUE_DEST` while still holding `FUTEX_WAITERS`.
///
/// Ref: `futex(2)` Linux man-pages (FUTEX_REQUEUE / FUTEX_CMP_REQUEUE).
pub(crate) static FUTEX_REQUEUE_DEST: Mutex<BTreeMap<(u64, u64), FutexKey>> = Mutex::new(BTreeMap::new());

/// Reserved pid-namespace marker for PROCESS_SHARED futex wait-queue keys.
///
/// Per `futex(2)`, a PROCESS_SHARED futex (FUTEX_PRIVATE_FLAG clear) MUST be
/// keyed by the *physical identity* of the futex word, because the processes
/// sharing it have distinct address spaces and may map the word at different
/// virtual addresses; a `(pid, uaddr)` key would then differ between waiter and
/// waker and the wake would reach nobody (a permanent lost wake).  AstryxOS
/// keys the shared wait queue by `(FUTEX_SHARED_NS, phys)` where
/// `phys = frame_phys | (uaddr & 0xFFF)`.  A real process id is a small value
/// handed out by the pid allocator and never reaches `u64::MAX`, so a
/// `(FUTEX_SHARED_NS, phys)` key can never alias any private `(pid, uaddr)` key.
///
/// Ref: `futex(2)` "Private futexes"; POSIX.1-2017 pthread_mutexattr_getpshared.
pub(crate) const FUTEX_SHARED_NS: u64 = u64::MAX;

/// A futex wait-queue key.  The queue itself is keyed by a `(u64, u64)` pair so
/// the private fast path stays byte-identical to the historical key and every
/// existing test continues to index the map as `(pid, uaddr)`; this alias names
/// the two arms of that pair for clarity at the computation sites.
///   * Private: `(pid, uaddr)`   — one mm per pid (the hot intra-process path).
///   * Shared:  `(FUTEX_SHARED_NS, phys)` — physical identity of the word.
pub(crate) type FutexKey = (u64, u64);

/// Construct the PROCESS_SHARED wait-queue key for a resolved physical address.
///
/// This is the single point that stamps the shared namespace, so both the WAIT
/// register path and every WAKE / WAKE_OP / REQUEUE path land in one bucket for
/// the same physical word.  Exposed to the test harness so the cross-mm
/// regression test drives the exact key the production paths use.
#[inline]
pub(crate) fn futex_shared_key_from_phys(phys: u64) -> FutexKey {
    (FUTEX_SHARED_NS, phys)
}

/// Resolve a PROCESS_SHARED futex word's virtual address to its physical
/// identity, or `None` when the word has no stable shared physical identity
/// (not MAP_SHARED, not yet faulted in, or the caller's mm is unknown).
///
/// The classification (is the containing VMA `MAP_SHARED`?) and the page-table
/// walk both run under one short `PROCESS_TABLE` snapshot — the same discipline
/// [`resolve_user_write_page`] uses to read VMA protection — and the snapshot is
/// fully released before this returns.  Because the whole step completes before
/// the futex code ever takes `FUTEX_WAITERS`, it cannot nest a memory-manager
/// lock inside `FUTEX_WAITERS` and so leaves the existing
/// `FUTEX_WAITERS → THREAD_TABLE` order untouched.  A concurrent sibling
/// `munmap` must take `PROCESS_TABLE` to mutate the `VmSpace`, so it cannot tear
/// the page tables between the MAP_SHARED test and the translation.
///
/// Falling back to `None` (→ the private `(pid, uaddr)` key) for a MAP_PRIVATE
/// or copy-on-write or unfaulted word is deliberate: such a word either has no
/// cross-process identity or has a per-process frame, so the private key is both
/// correct and never worse than the historical behaviour.
fn futex_shared_phys(uaddr: u64) -> Option<u64> {
    let cr3 = crate::mm::vmm::get_cr3();
    if cr3 == 0 {
        return None;
    }
    let page = crate::mm::vma::page_align_down(uaddr);
    let procs = crate::proc::PROCESS_TABLE.lock();
    let vs = procs
        .iter()
        .find(|p| p.cr3 == cr3)
        .and_then(|p| p.vm_space.as_ref())?;
    let vma = vs.find_vma(page)?;
    if vma.flags & crate::mm::vma::MAP_SHARED == 0 {
        return None; // MAP_PRIVATE / anon-private — private key is correct.
    }
    // `virt_to_phys_in` already ORs the in-page offset, yielding
    // `frame_phys | (uaddr & 0xFFF)`.  The futex word is 4-byte aligned per
    // futex(2), so it never straddles a page boundary.
    let phys = crate::mm::vmm::virt_to_phys_in(cr3, uaddr);
    drop(procs);
    phys
}

/// Compute the wait-queue key for a futex operation, once, at the op's entry.
///
/// `private` is `(futex_op & FUTEX_PRIVATE_FLAG) != 0`.  A private op keeps the
/// exact historical `(pid, uaddr)` key with zero extra work.  A shared op
/// resolves the word to its physical identity via [`futex_shared_phys`]; only a
/// genuine MAP_SHARED, present page gets the `(FUTEX_SHARED_NS, phys)` key —
/// everything else falls back to `(pid, uaddr)`.
///
/// Ref: `futex(2)` (FUTEX_PRIVATE_FLAG, "Private futexes").
pub(crate) fn futex_key(private: bool, pid: u64, uaddr: u64) -> FutexKey {
    if private {
        return (pid, uaddr);
    }
    match futex_shared_phys(uaddr) {
        Some(phys) => futex_shared_key_from_phys(phys),
        None => (pid, uaddr),
    }
}

/// Wake up to `max_wake` **live Blocked** waiters parked on `key`, returning the
/// TIDs actually transitioned `Blocked → Ready`.
///
/// A wake slot is spent only on a live Blocked waiter.  A stale non-live entry
/// — most importantly a **Dead** TID left in a `(FUTEX_SHARED_NS, phys)` bucket
/// by a process that was OOM-killed while parked on a cross-process shared futex
/// before [`futex_drain_pid`] swept it — is discarded from the bucket WITHOUT
/// consuming a wake slot, so the wake still reaches the live cross-process waiter
/// behind it.  Counting a Dead pop toward the budget is exactly what would drop a
/// `nr=1` shared wake (a `CrossProcessMutex` unlock / `pthread_cond_signal`) and
/// re-open the permanent lost-wake this futex-key work is meant to close.
///
/// The pop, the liveness check, and the `Blocked → Ready` transition run under a
/// single `FUTEX_WAITERS → THREAD_TABLE` critical section (the established kernel
/// lock order).  The caller must already hold `FUTEX_WAITERS` and pass the guard
/// as `waiters`; this routine acquires `THREAD_TABLE` itself.  A woken waiter
/// gets the wake-preemption boost, and a reschedule is requested if any woken
/// thread out-ranks the waker (`cur_tid`) — mirroring the historical per-arm
/// wake epilogue.
///
/// Refs: `futex(2)` (FUTEX_WAKE); `pthread_cond_signal(3p)`.
pub(crate) fn futex_wake_bucket_live(
    waiters: &mut BTreeMap<FutexKey, Vec<u64>>,
    key: FutexKey,
    max_wake: u64,
    cur_tid: u64,
) -> Vec<u64> {
    let mut woken: Vec<u64> = Vec::new();
    let mut max_woken_prio = 0u8;
    let cur_prio;
    {
        let mut threads = crate::proc::THREAD_TABLE.lock();
        cur_prio = threads
            .iter()
            .find(|th| th.tid == cur_tid)
            .map(|th| th.priority)
            .unwrap_or(0);
        if let Some(list) = waiters.get_mut(&key) {
            let mut i = 0;
            while i < list.len() && (woken.len() as u64) < max_wake {
                let tid = list[i];
                let is_live_blocked = threads
                    .iter_mut()
                    .find(|th| th.tid == tid)
                    .map(|th| {
                        if th.state == crate::proc::ThreadState::Blocked {
                            th.state = crate::proc::ThreadState::Ready;
                            th.wake_tick = 0;
                            crate::proc::apply_wake_boost(th);
                            max_woken_prio = max_woken_prio.max(th.priority);
                            true
                        } else {
                            false
                        }
                    })
                    .unwrap_or(false);
                if is_live_blocked {
                    // Woke a live waiter: remove it and count the slot.
                    list.remove(i);
                    woken.push(tid);
                } else {
                    // Dead / already-woken / unknown TID: drop it from the
                    // bucket without spending a wake slot, and keep scanning.
                    list.remove(i);
                }
            }
            if list.is_empty() {
                waiters.remove(&key);
            }
        }
    }
    if max_woken_prio > cur_prio {
        crate::sched::request_reschedule();
    }
    woken
}

/// Outcome of `futex_wait_check_and_enqueue`.
#[derive(Debug)]
pub(crate) enum FutexWaitOutcome {
    /// Caller is now enqueued and marked Blocked; caller MUST call schedule().
    Enqueued,
    /// `*uaddr != val` — caller should return EAGAIN without parking.
    ValueMismatch,
    /// User-pointer read failed — caller should return EFAULT without parking.
    Fault,
}

/// Atomic check-then-queue for FUTEX_WAIT.
///
/// Performs the value-vs-`val` comparison and the wait-queue enqueue under a
/// single `FUTEX_WAITERS` critical section, then transitions the calling
/// thread to `Blocked` under `THREAD_TABLE` while still holding
/// `FUTEX_WAITERS`.  This is the single atomic step the lost-wakeup fix
/// hinges on: any concurrent FUTEX_WAKE on `(pid, uaddr)` either runs before
/// us (and updates `*uaddr` so we observe `ValueMismatch`) or after (and
/// finds us already in the queue + Blocked).  No window for `woken=0` on a
/// thread that is on the verge of registering as a waiter.
///
/// Lock order: `FUTEX_WAITERS` → `THREAD_TABLE`.  Both are released on
/// return; the caller invokes `schedule()` after this returns `Enqueued`.
///
/// `read_u32` is called *under* `FUTEX_WAITERS` to read the futex word.
/// For the Linux syscall path it wraps `user_read_u32(uaddr)`; the test
/// path uses a kernel-mode reader so the same critical section is exercised
/// without needing a real user mapping.  The closure must be cheap and must
/// not acquire any kernel locks.
pub(crate) fn futex_wait_check_and_enqueue<R>(
    key: FutexKey,
    val: u64,
    tid: u64,
    wake_tick: u64,
    read_u32: R,
) -> FutexWaitOutcome
where
    R: FnOnce() -> Option<u32>,
{
    let mut waiters = FUTEX_WAITERS.lock();

    let current = match read_u32() {
        Some(v) => v,
        None => return FutexWaitOutcome::Fault,
    };
    // Per futex(2): "The futex word is a 32-bit field."  The FUTEX_WAIT
    // comparison is `*uaddr == val` over those 32 bits only — the kernel
    // must ignore any bits the caller placed above bit 31 of the `val`
    // syscall argument.  This matters because the futex `val` argument is
    // typed `int` in the C library wrappers (e.g. pthread_mutex_timedlock's
    // `__timedwait(addr, val, …)` where `val` carries the mutex word with
    // bit 31 — the contended-waiters bit — set).  Widening a negative `int`
    // to the 64-bit syscall register sign-extends it: a futex word of
    // 0x8000_0010 arrives as 0xFFFF_FFFF_8000_0010.  Comparing the
    // zero-extended 32-bit `*uaddr` (0x0000_0000_8000_0010) against the full
    // 64-bit `val` would then mismatch in the high half on every call,
    // returning EAGAIN forever and never parking the waiter — a contended
    // mutex's owner-handoff wait spins instead of sleeping.  Truncate `val`
    // to 32 bits before the compare, matching the 32-bit futex-word contract.
    if current != (val as u32) {
        return FutexWaitOutcome::ValueMismatch;
    }

    waiters.entry(key).or_insert_with(Vec::new).push(tid);

    // Mark Blocked under THREAD_TABLE while still holding FUTEX_WAITERS.
    //
    // Race hazard guarded here: between our `waiters.push(tid)` above and the
    // THREAD_TABLE acquisition below, a peer CPU running `exit_group_inner`
    // for this process can have already taken THREAD_TABLE, transitioned us
    // to Dead, released THREAD_TABLE, and be spinning on FUTEX_WAITERS (which
    // we still hold).  Without the guard below we would unconditionally
    // overwrite Dead with Blocked, leaving a "Blocked but not in any wait
    // queue" thread that schedule() never picks and the reaper never reaps.
    //
    // Defensive: if state is already Dead, undo our queue push (exit_group's
    // `futex_drain_pid` will run when we release FUTEX_WAITERS, but draining
    // is keyed on (pid, _) and we have just made the queue non-empty under a
    // valid key — the drain still works, but it costs an extra branch.  Pop
    // explicitly so the queue is clean immediately).  Skip the state write.
    // Returning Enqueued is the right outcome: the caller will call
    // schedule(), which will skip this Dead thread, and the next pass of
    // reap_dead_threads_sched will reclaim it.
    {
        let mut threads = crate::proc::THREAD_TABLE.lock();
        if let Some(t) = threads.iter_mut().find(|t| t.tid == tid) {
            if t.state == crate::proc::ThreadState::Dead {
                // Undo the queue push we just made.
                if let Some(list) = waiters.get_mut(&key) {
                    if let Some(pos) = list.iter().rposition(|&x| x == tid) {
                        list.remove(pos);
                    }
                    if list.is_empty() {
                        waiters.remove(&key);
                    }
                }
            } else {
                t.state = crate::proc::ThreadState::Blocked;
                t.wake_tick = wake_tick;
                t.wait_class = crate::proc::WaitClass::Uninterruptible;
            }
        }
    }

    FutexWaitOutcome::Enqueued
}

/// Why a futex waiter that runs again may stop waiting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FutexWaitEnd {
    /// Its queue entry is gone: a wake-up was spent on it.
    Woken,
    /// The entry was still there at the deadline, and has been removed.
    TimedOut,
}

/// Times a futex waiter was made runnable with its queue entry still there and
/// its deadline still ahead, and went back to waiting.  Shown by the kdb
/// `bell-stats` op (`futex_stray_wakes`) and at the end of a browser run.
pub static FUTEX_STRAY_WAKES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Decide, after `schedule()` has returned to the futex waiter `tid`, whether
/// its wait is over.  `None`: it is not, and the thread is parked again.
///
/// Running again proves nothing by itself: a wake-up meant for an earlier wait
/// of this thread can arrive now.  futex(2) has ETIMEDOUT only for a time-out
/// that was given and has expired.  What does prove something is the queue
/// entry, which every wake removes.
///
/// The thread parks again in place.  Its entry keeps its position in the queue,
/// and the futex word is not read again: it is compared once, to decide whether
/// the wait begins.  Check and park are one FUTEX_WAITERS hold, like the first
/// park, so a wake cannot fall between them.
///
/// The entry may have been moved by FUTEX_REQUEUE.  The record that says where
/// to is only read while the wait goes on, and dropped when it ends.  It is kept
/// under the pid of the process that requeued.  For a PROCESS_SHARED futex that
/// can be another process, which may even have exited since and taken its records
/// along; such a waiter looks for its entry in every queue before it takes the
/// entry for gone.
///
/// Lock order: FUTEX_WAITERS → FUTEX_REQUEUE_DEST, FUTEX_WAITERS → THREAD_TABLE.
pub(crate) fn futex_wait_end_or_repark(
    pid: u64, wait_key: FutexKey, tid: u64, wake_tick: u64,
) -> Option<FutexWaitEnd> {
    use core::sync::atomic::Ordering;
    let mut waiters = FUTEX_WAITERS.lock();
    let mut key = FUTEX_REQUEUE_DEST.lock().get(&(pid, tid)).copied().unwrap_or(wait_key);
    let mut listed = waiters.get(&key).is_some_and(|list| list.contains(&tid));
    // Only waiters on the queue of a shared word can be moved by another process.
    let shared = wait_key.0 == FUTEX_SHARED_NS || key.0 == FUTEX_SHARED_NS;
    if !listed && shared {
        if let Some((&found, _)) = waiters.iter().find(|(_, list)| list.contains(&tid)) {
            key = found;
            listed = true;
        }
    }
    let timed_out = listed && crate::arch::x86_64::irq::get_ticks() >= wake_tick;
    if listed && !timed_out {
        let mut threads = crate::proc::THREAD_TABLE.lock();
        if let Some(t) = threads.iter_mut().find(|t| t.tid == tid) {
            // As in `proc::sleep_ticks`: a peer CPU that sees a wake before our
            // `schedule()` has saved this context must not use a stale RSP.
            t.ctx_rsp_valid.store(false, Ordering::Release);
            if crate::proc::enter_wait_unless_dead(t, crate::proc::ThreadState::Blocked,
                wake_tick, crate::proc::WaitClass::Uninterruptible)
            {
                FUTEX_STRAY_WAKES.fetch_add(1, Ordering::Relaxed);
                return None;
            }
        }
        // Killed meanwhile: leave the queue; the thread does not get back to
        // user mode.
    }
    if shared {
        // Thread ids are unique in the system: every record of `tid` is ours.
        FUTEX_REQUEUE_DEST.lock().retain(|&(_, t), _| t != tid);
    } else {
        FUTEX_REQUEUE_DEST.lock().remove(&(pid, tid));
    }
    if listed {
        if let Some(list) = waiters.get_mut(&key) {
            list.retain(|&t| t != tid);
            if list.is_empty() {
                waiters.remove(&key);
            }
        }
    }
    Some(if timed_out { FutexWaitEnd::TimedOut } else { FutexWaitEnd::Woken })
}

/// SCM_RIGHTS pending fd transfers.
///
/// One entry = one ancillary-data batch sent by a `sendmsg(2)` carrying an
/// `SCM_RIGHTS` control message.  Per `recvmsg(2)` / `unix(7)` /
/// POSIX.1-2017, such a frame is a *readable message* in its own right — even
/// when its data payload is empty (`iov_len == 0`, a control-only fd handoff)
/// — and `recvmsg` must return it with the cmsg attached.
///
/// Each batch is bound to the receiving socket's absolute recv-stream
/// position (`byte_offset`) captured at enqueue time, so that:
///   * an ancillary-only frame still confers read-readiness (it sits at the
///     stream tail with no preceding unread bytes, hence is immediately
///     deliverable), and
///   * a reader draining an earlier *data-only* frame does not prematurely
///     receive a *later* frame's fds — the batch is withheld until the reader
///     has consumed every byte that preceded it (`recv_consumed >=
///     byte_offset`).  This keys delivery on a stream *position* rather than
///     merely on the receiver uid.
struct ScmBatch {
    receiver_id: u64,
    byte_offset: u64,
    fds: Vec<crate::vfs::FileDescriptor>,
}
static PENDING_SCM: Mutex<Vec<ScmBatch>> = Mutex::new(Vec::new());

/// Queue an `SCM_RIGHTS` fd batch for delivery when `receiver_id`'s drained-byte
/// count reaches `byte_offset` (see [`scm_dequeue`]: the deliver predicate is
/// `consumed >= byte_offset`).  `byte_offset` is the stream position the reader
/// must have reached to have *touched* (begun consuming) the frame the fds
/// accompany — the first-byte-touch delivery contract (recvmsg(2) / unix(7) /
/// POSIX.1-2017 §2.14: ancillary data is delivered with the recvmsg that returns
/// the data it accompanies):
///   * for a DATA-bearing frame starting at stream position T, the caller binds
///     to `T + 1` — deliverable the instant the reader pops the frame's first
///     byte (`consumed` advances T → T+1), and NOT before any byte of the frame
///     is read;
///   * for an ancillary-ONLY frame (no data bytes), the fds sit at the current
///     stream tail T with nothing to touch, so the caller binds to `T` and the
///     batch is immediately deliverable as a 0-byte readable message.
///
/// The single `>=` predicate covers both because the caller does the `+1`
/// adjustment for data frames at enqueue time (see the sendmsg(2) SCM path).
pub fn scm_queue(receiver_id: u64, byte_offset: u64, fds: Vec<crate::vfs::FileDescriptor>) {
    PENDING_SCM.lock().push(ScmBatch { receiver_id, byte_offset, fds });
}

/// Revoke a *just-queued* `SCM_RIGHTS` batch that turned out to carry no data
/// byte — the `sendmsg(2)` push short-wrote to zero (the peer recv ring was
/// full → EAGAIN), so per `unix(7)` / `recvmsg(2)` SCM_RIGHTS ("ancillary data
/// is delivered with the message data it accompanies") no fds were actually
/// committed and the caller must roll the queue back.
///
/// Removes the MOST-RECENTLY-queued matching `(receiver_id, byte_offset)` batch
/// and returns its descriptors so the caller can balance the per-object
/// reference / inode pin it took at enqueue time (via [`scm_drop_fds`]).
/// Returns `None` if no matching batch is queued — and the `None` case is
/// load-bearing, not just a teardown nicety.  In the common single-sender case a
/// zero-byte send has not advanced the peer's read position, so the batch is
/// still present; but under SMP a *concurrent* sender's byte (pushed into the
/// slot this send could not fill) can be popped by the receiver, satisfying the
/// deliver predicate and letting a `recvmsg` dequeue this batch before the
/// revoke runs.  In that race the fds were legitimately delivered (the receiver
/// now owns them); `None` then correctly skips the ref-balancing drop, so no
/// double-free occurs — the only effect is that the duplicate-prevention did not
/// fire that once (a missed optimisation, never a safety bug).
///
/// The "most recent" tie-break matters because the gecko IPC channel retries an
/// EAGAIN'd frame with the SAME fds: without revoke each retry would push a
/// fresh duplicate batch at the same offset; with revoke, every EAGAIN return
/// leaves the queue exactly as it was, so a retry that finally succeeds commits
/// exactly one batch.
pub fn scm_revoke(receiver_id: u64, byte_offset: u64) -> Option<Vec<crate::vfs::FileDescriptor>> {
    let mut q = PENDING_SCM.lock();
    // Search from the back for the latest matching batch (the one we just pushed).
    let pos = q.iter().rposition(|b| b.receiver_id == receiver_id && b.byte_offset == byte_offset)?;
    Some(q.remove(pos).fds)
}

/// Returns true if `receiver_id` has at least one `SCM_RIGHTS` batch that is
/// already deliverable — its bound `byte_offset` has been reached by the
/// reader (`consumed >= byte_offset`).  This is the readiness predicate that
/// makes a control-only ancillary frame surface as `POLLIN`/`EPOLLIN`, since
/// such a frame carries no recv-ring bytes for `has_data()` to see.
///
/// `consumed` is the receiver's absolute drained-byte count
/// (`net::unix::recv_consumed`); passed in by the caller so this module does
/// not have to reach back into the net layer while holding PENDING_SCM.
pub fn has_scm_deliverable(receiver_id: u64, consumed: u64) -> bool {
    let q = PENDING_SCM.lock();
    q.iter().any(|b| b.receiver_id == receiver_id && consumed >= b.byte_offset)
}

/// Test-only: number of `SCM_RIGHTS` batches currently queued for `receiver_id`.
/// Used by the regression test that pins the "commit fds only with their first
/// byte" invariant — a `sendmsg(2)` that accepts zero data bytes (the recv ring
/// was full → EAGAIN) must NOT leave an fd batch in this queue, and a retry of
/// the same frame must not accumulate duplicates.  Per `unix(7)` /
/// `recvmsg(2)` SCM_RIGHTS, ancillary fds are delivered with the message bytes
/// they accompany; a zero-byte send carries no bytes and therefore no fds.
#[cfg(any(feature = "test-mode", feature = "firefox-test-core"))]
pub fn scm_pending_count(receiver_id: u64) -> usize {
    let q = PENDING_SCM.lock();
    q.iter().filter(|b| b.receiver_id == receiver_id).count()
}

/// Lowest pending `SCM_RIGHTS` batch bound-offset for `receiver_id` that the
/// reader has NOT yet reached (`byte_offset > consumed`).  Returns None when no
/// pending batch sits ahead of the reader's current drained position.
///
/// This is the recv-side read CAP for AF_UNIX SOCK_STREAM: a `recvmsg(2)` must
/// not drain bytes *past* the stream position at which the next queued fd batch
/// becomes deliverable, because each `scm_dequeue` hands back exactly ONE batch.
/// A byte-stream reader (e.g. a length-prefixed IPC channel) reads up to a large
/// fixed buffer per `recvmsg`, so without a cap a single recvmsg can drain bytes
/// that span MULTIPLE fd-bearing frames while only ONE batch is delivered — the
/// reader then parses a later frame whose descriptors were silently withheld and
/// aborts ("needs unreceived descriptors").  Capping the drain at the next
/// batch's deliver-offset makes each recvmsg return the bytes up to exactly one
/// fd batch and deliver that batch, then stop — mirroring the AF_UNIX stream
/// recv that stops at each fd-bearing message boundary (recvmsg(2), unix(7)
/// SCM_RIGHTS: ancillary data is delivered with the data it accompanies, one
/// message's fds per recv).
pub fn scm_next_batch_offset(receiver_id: u64, consumed: u64) -> Option<u64> {
    let q = PENDING_SCM.lock();
    q.iter()
        .filter(|b| b.receiver_id == receiver_id && b.byte_offset > consumed)
        .map(|b| b.byte_offset)
        .min()
}

/// Pop the *earliest* deliverable `SCM_RIGHTS` batch for `receiver_id` — the
/// deliverable batch with the LOWEST bound `byte_offset` (the stream-position
/// nearest the reader), among those whose offset the reader has now reached
/// (`consumed >= byte_offset`).  Returns None if nothing is pending or every
/// pending batch still sits beyond the reader's current position (the reader
/// must drain the intervening data bytes first).  Delivering the lowest-offset
/// batch keeps fds attached to their originating stream frame.
///
/// Selecting by minimum `byte_offset` — rather than by Vec push order — is
/// load-bearing for correctness under concurrent `sendmsg(2)` to the same
/// peer.  The send path captures the bind offset (under the unix TABLE lock)
/// and pushes the batch (under the PENDING_SCM lock) in two separate critical
/// sections, so two interleaved senders can push their batches into the Vec in
/// the opposite order to their byte offsets.  A naive "first matching Vec
/// entry" pop would then hand the reader the LATER frame's fds first, attaching
/// the wrong descriptors to a frame — a data-integrity bug.  Per `unix(7)` /
/// `recvmsg(2)` SCM_RIGHTS, ancillary data attaches to a stream *position*; we
/// therefore deliver strictly in byte-offset order regardless of push order.
pub fn scm_dequeue(receiver_id: u64, consumed: u64) -> Option<Vec<crate::vfs::FileDescriptor>> {
    let mut q = PENDING_SCM.lock();
    // Pick the deliverable batch with the smallest byte_offset.  Ties (two
    // batches bound to the exact same offset, e.g. two control-only frames
    // racing at the same stream tail) fall back to Vec push order via the
    // stable `min_by_key`, which is the best available approximation of send
    // order when the offsets are indistinguishable.
    let pos = q.iter().enumerate()
        .filter(|(_, b)| b.receiver_id == receiver_id && consumed >= b.byte_offset)
        .min_by_key(|(_, b)| b.byte_offset)
        .map(|(i, _)| i)?;
    Some(q.remove(pos).fds)
}

/// Like [`scm_dequeue`] but also returns the popped batch's bound
/// `byte_offset`.  The caller needs the offset to re-queue an *un-installed
/// remainder* at the SAME stream position via [`scm_queue`] when the receiver's
/// `msg_control` buffer was too small for the whole batch.
///
/// Per `recvmsg(2)` / `cmsg(3)`: when the ancillary buffer cannot hold every
/// passed descriptor, the kernel delivers as many as fit and raises
/// `MSG_CTRUNC`; the descriptors that did not fit are NOT silently dropped — a
/// subsequent `recvmsg` with a larger control buffer must be able to receive
/// them.  This helper lets the recvmsg path pop the batch, install the prefix
/// that fits, then re-queue the tail at its original `byte_offset` (via
/// [`scm_queue`]) so it stays attached to the same stream frame and is
/// delivered on the next call rather than orphaned (CWE-772).
pub fn scm_dequeue_with_offset(
    receiver_id: u64,
    consumed: u64,
) -> Option<(u64, Vec<crate::vfs::FileDescriptor>)> {
    let mut q = PENDING_SCM.lock();
    let pos = q.iter().enumerate()
        .filter(|(_, b)| b.receiver_id == receiver_id && consumed >= b.byte_offset)
        .min_by_key(|(_, b)| b.byte_offset)
        .map(|(i, _)| i)?;
    let batch = q.remove(pos);
    Some((batch.byte_offset, batch.fds))
}

/// Drain *all* pending `SCM_RIGHTS` batches destined for `receiver_id` and
/// return their queued `FileDescriptor`s, removing the batches from the queue.
///
/// Called when a receiver socket is torn down (final `close(2)` / process
/// exit) before it has `recvmsg`'d the queued ancillary data.  Per the AF_UNIX
/// SCM_RIGHTS contract, fds that were placed in a receive queue but never
/// delivered must be released when that queue is destroyed (each underlying
/// open file description gets the matching reference drop, mirroring the
/// `close(2)` of a delivered copy).  Without this drain the references that
/// [`scm_queue`]'s callers took at enqueue time leak (CWE-772): the passed
/// socket / pipe / file is never torn down and its peer never observes the
/// hang-up.  The caller is responsible for balancing each returned descriptor's
/// underlying-object reference via [`scm_drop_fds`].
pub fn scm_drain_receiver(receiver_id: u64) -> Vec<crate::vfs::FileDescriptor> {
    let mut q = PENDING_SCM.lock();
    let mut out = Vec::new();
    // Retain only the batches NOT destined for this receiver; collect the rest.
    let mut i = 0;
    while i < q.len() {
        if q[i].receiver_id == receiver_id {
            let batch = q.remove(i);
            out.extend(batch.fds);
        } else {
            i += 1;
        }
    }
    out
}

/// Release the underlying-object reference for each `FileDescriptor` that was
/// queued for SCM_RIGHTS delivery but never received (see
/// [`scm_drain_receiver`]).  This is the exact inverse of the reference bumped
/// at enqueue time in the `sendmsg(2)` SCM path and must mirror that per-type
/// dispatch so no socket / pipe reference leaks (CWE-772):
///
///   * AF_UNIX socket fd → `net::unix::close` drops one open-file-description
///     reference; the last drop tears the slot down and hangs up the peer.
///   * anonymous pipe end → drop the reader/writer count so the pipe's other
///     end observes EOF / EPIPE per `read(2)` / `write(2)`.
///   * regular file / memfd → drop the inode pin taken at enqueue time
///     (`vfs::pin_inode`); when that was the last reference to a deferred-
///     deleted (unlinked) memfd, the inode is freed by `unpin_inode`.  Without
///     this the pin (and thus the inode) would leak forever.
///   * eventfd, inotify → drop one open-file-description reference
///     (`ipc::eventfd::close`, `ipc::inotify::close`); the slot is freed on the
///     last drop.
///   * AF_INET socket, timerfd, signalfd → the same (`proc::release_detached_fd`).
///
/// MUST be called with no unix `TABLE` / `PENDING_SCM` lock held — it re-enters
/// `net::unix::close`, which takes the unix TABLE lock.
pub fn scm_drop_fds(fds: Vec<crate::vfs::FileDescriptor>) {
    for fd in fds {
        if fd.file_type == crate::vfs::FileType::Socket
            && fd.flags & UNIX_SOCKET_FLAG != 0
        {
            crate::net::unix::close(fd.inode);
        } else if fd.file_type == crate::vfs::FileType::Pipe
            && fd.mount_idx == usize::MAX
            && fd.flags & 0x8000_0000 != 0
        {
            if fd.flags & 1 == 1 {
                crate::ipc::pipe::pipe_close_writer(fd.inode);
            } else {
                crate::ipc::pipe::pipe_close_reader(fd.inode);
            }
        } else if fd.file_type == crate::vfs::FileType::RegularFile
            && fd.mount_idx != usize::MAX
        {
            crate::vfs::unpin_inode(fd.mount_idx, fd.inode);
        } else if fd.file_type == crate::vfs::FileType::EventFd {
            // Balance the inc_ref taken at SCM enqueue time.
            crate::ipc::eventfd::close(fd.inode);
        } else if fd.file_type == crate::vfs::FileType::InotifyFd {
            crate::ipc::inotify::close(fd.inode); // as for an eventfd
        } else {
            crate::proc::release_detached_fd(&fd); // AF_INET socket, timerfd, signalfd
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// Per-CPU SYSCALL data — replaces the old global statics for SMP safety.
//
// Each CPU has its own `PerCpuSyscallData` slot so that concurrent SYSCALL
// instructions on different cores do not clobber each other's saved RSP/RIP.
//
// The `syscall_entry` naked-asm stub uses SWAPGS to load GS with a pointer
// to the active CPU's slot, then uses GS-relative addressing (offsets 0, 8,
// 16) to swap stacks and save the return RIP.
//
// `set_kernel_rsp()` and `get_user_rip()` index the array by LAPIC-ID-based
// cpu_index(), safe because each CPU only accesses its own slot.
//
// NOTE: if user-space ever uses ARCH_SET_GS / ARCH_GET_GS, the scheduler
// must also save/restore IA32_KERNEL_GS_BASE on context switch to keep per-
// thread GS state correct.  Currently no user code sets GS.
// ═══════════════════════════════════════════════════════════════════════════════

use crate::arch::x86_64::apic::MAX_CPUS;

/// Per-CPU scratch data for the SYSCALL entry stub.
/// Must be `#[repr(C)]` so the assembly can rely on fixed offsets.
#[repr(C, align(64))] // cache-line aligned to avoid false sharing
pub struct PerCpuSyscallData {
    /// Kernel stack top for this CPU's current user thread (offset 0).
    pub kernel_rsp: u64,
    /// Saved user RSP on SYSCALL entry (offset 8).
    pub user_rsp: u64,
    /// Saved user RIP (RCX) on SYSCALL entry (offset 16).
    pub user_rip: u64,
    /// Kernel RSP after all user-reg pushes (offset 24).
    /// Points at: [rdi, rsi, rdx, r8, r9, r10, r15, r14, r13, r12, rbx, rbp, r11, rcx, user_rsp]
    /// Written by syscall_entry naked_asm; read by read_fork_user_regs().
    pub frame_rsp: u64,
}

/// Per-CPU array.  Indexed by `cpu_index()` (LAPIC ID >> 24, capped at MAX_CPUS).
#[no_mangle]
pub static mut PER_CPU_SYSCALL: [PerCpuSyscallData; MAX_CPUS] = {
    const INIT: PerCpuSyscallData = PerCpuSyscallData {
        kernel_rsp: 0,
        user_rsp: 0,
        user_rip: 0,
        frame_rsp: 0,
    };
    [INIT; MAX_CPUS]
};

use crate::arch::x86_64::apic::cpu_index;

/// Set the kernel RSP for syscall handling on the **current** CPU.
/// Called by the scheduler on every context switch to a user-mode thread.
///
/// # Safety
/// Must only be called with a valid kernel stack top address.
pub unsafe fn set_kernel_rsp(rsp: u64) {
    // Validate: must be 0 (idle thread) or a higher-half kernel address.
    if rsp != 0 && rsp < 0xFFFF_8000_0000_0000 {
        crate::serial_println!(
            "[KERN_RSP] PANIC: bad value {:#x} cpu={}",
            rsp, cpu_index()
        );
        panic!("set_kernel_rsp: non-higher-half value");
    }
    let cpu = cpu_index();
    PER_CPU_SYSCALL[cpu].kernel_rsp = rsp;
}

/// The part of a CPU's [`PerCpuSyscallData`] that describes ONE thread's
/// current system call: written by `syscall_entry` on the CPU the thread
/// entered on, read later in the same call (clone/fork register capture,
/// `sigreturn`, diagnostics).  A thread can sleep inside a system call and
/// other threads then enter system calls on that CPU, so the record is
/// carried across the context switch with the thread: see
/// [`take_entry_state`] / [`restore_entry_state`], which the scheduler runs
/// around its single `switch_context` call through
/// `proc::stash_thread_cpu_state` / `proc::restore_thread_cpu_state`.
/// INVARIANT: the per-CPU record always describes the system call the thread
/// running on that CPU entered through `SYSCALL`, or is zero: for a thread
/// that has not entered one since it started, and for a call that entered
/// through the `INT 0x80` gate, which saves no such record and clears it
/// ([`dispatch_int80`]).  A reader later in the same call therefore sees its
/// own thread's entry or nothing, never a previous call's.  Exception: the
/// `INT 0x2E` gate (`nt::dispatch_nt_int2e`) does not write the record or
/// clear it on entry, so during such a call it may still describe the
/// thread's previous `SYSCALL`.  Only diagnostics read it there (the trace
/// features in the Linux dispatcher, which NT services call); a functional
/// reader added there must clear the record on entry first, as
/// `dispatch_int80` does.
#[derive(Clone, Copy)]
pub struct SyscallEntryState {
    user_rsp: u64,
    user_rip: u64,
    frame_rsp: u64,
}

/// Detach the current CPU's syscall entry record from the outgoing thread
/// and clear it, so a thread that starts fresh on this CPU never sees it.
/// Called by the scheduler with interrupts disabled, immediately before
/// `switch_context`.
#[inline]
pub fn take_entry_state() -> SyscallEntryState {
    let cpu = cpu_index();
    // SAFETY: this CPU's slot; interrupts are disabled, and `syscall_entry`
    // (the only other writer) runs only on this CPU with interrupts off.
    unsafe {
        let pcs = &raw mut PER_CPU_SYSCALL[cpu];
        let s = SyscallEntryState {
            user_rsp: (*pcs).user_rsp,
            user_rip: (*pcs).user_rip,
            frame_rsp: (*pcs).frame_rsp,
        };
        (*pcs).user_rsp = 0;
        (*pcs).user_rip = 0;
        (*pcs).frame_rsp = 0;
        s
    }
}

/// Re-install a resumed thread's syscall entry record on the CPU it resumed
/// on (which may differ from the one it slept on).  Called by the scheduler
/// with interrupts disabled, immediately after `switch_context` returns.
#[inline]
pub fn restore_entry_state(s: SyscallEntryState) {
    let cpu = cpu_index();
    // SAFETY: as for `take_entry_state`.
    unsafe {
        let pcs = &raw mut PER_CPU_SYSCALL[cpu];
        (*pcs).user_rsp = s.user_rsp;
        (*pcs).user_rip = s.user_rip;
        (*pcs).frame_rsp = s.frame_rsp;
    }
}

/// Dispatch a system call that entered through the `INT 0x80` gate
/// (`arch::x86_64::idt`).  That gate builds no `syscall_entry` frame, so the
/// entry record left by this thread's previous `SYSCALL` is cleared first:
/// fork/clone then fail cleanly (`read_fork_user_regs`) instead of starting
/// a child from that earlier call's registers.  Entered with interrupts
/// disabled (interrupt gate), so the clear cannot race a context switch.
pub extern "C" fn dispatch_int80(num: u64, arg1: u64, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> i64 {
    crate::arch::x86_64::idt::note_entry_direction_flag(
        crate::arch::x86_64::idt::INT80_SYSCALL_VECTOR);
    let _ = take_entry_state();
    dispatch(num, arg1, arg2, arg3, arg4, arg5, 0)
}

/// Read the saved user RIP for the **current** CPU.
/// Used by clone() to know where the child should resume.
#[inline]
pub unsafe fn get_user_rip() -> u64 {
    let cpu = cpu_index();
    PER_CPU_SYSCALL[cpu].user_rip
}

/// Read the user RSP / RBP values captured at syscall entry on the current
/// CPU.  Returns `(0, 0)` if no syscall frame is active — e.g. when called
/// from a context that did not enter via SYSCALL (int 0x80 path, test
/// harness, IDT exception path).  The values come from the per-CPU
/// `frame_rsp` slot populated by `syscall_entry`; see its frame-layout
/// comment for offsets.
///
/// SAFETY: `frame_rsp` is written by `syscall_entry` and is NEVER cleared
/// on SYSRETQ — it remains stale across the syscall return.  A caller that
/// reaches this function from outside the syscall path (most importantly
/// the IDT exception path that calls `proc::exit_group` on a fatal user
/// fault, per PR #166) would otherwise dereference a pointer to whatever
/// kernel memory used to host the prior syscall's saved-register frame,
/// which has since been overwritten by ISR pushes, scheduler context
/// saves, or — in the worst case — freed entirely with its underlying
/// physical pages reallocated to unrelated kernel objects.  A raw deref
/// in that state produced a KERNEL_PAGE_FAULT bugcheck under firefox-test
/// when the corrupted return path eventually IRET'd to RIP=0 (W86).
///
/// Defence: validate that the saved frame pointer lies inside the **current
/// thread's** kernel stack range before dereferencing.  The current
/// thread's kernel stack top is `PER_CPU_SYSCALL[cpu].kernel_rsp`; the
/// stack extends downward by `KERNEL_STACK_SIZE_BYTES`.  If `frame_rsp`
/// falls outside this window, treat it as stale and return `(0, 0)` —
/// downstream callers (`dump_exit_stack`, `dump_for_exit`) treat zero as
/// "no usable frame" and emit empty diagnostic output rather than fault.
///
/// Used by the firefox-test exit-time stack snapshot.
pub fn get_user_rsp_rbp() -> (u64, u64) {
    let cpu = cpu_index();
    let pcs = unsafe { &PER_CPU_SYSCALL[cpu as usize] };
    let rsp = pcs.frame_rsp;
    let kstack_top = pcs.kernel_rsp;
    if rsp == 0 { return (0, 0); }

    // The frame must occupy 17 u64 slots starting at `rsp`, so the entire
    // window [rsp, rsp + 17*8) must lie within the current thread's
    // kernel stack [kstack_top - KERNEL_STACK_SIZE_BYTES, kstack_top).
    // Reject anything outside that window as a stale pointer left behind
    // by a prior syscall on a different thread (or by a context that did
    // not pass through `syscall_entry` at all).
    const FRAME_TOP_OFF: u64 = 17 * 8;
    let stack_low = kstack_top.saturating_sub(KERNEL_STACK_SIZE_BYTES);
    if kstack_top == 0
        || rsp < stack_low
        || rsp.saturating_add(FRAME_TOP_OFF) > kstack_top
        || rsp & 0x7 != 0
    {
        return (0, 0);
    }
    unsafe {
        let p = rsp as *const u64;
        // Frame layout from syscall_entry:
        //   [11]=rbp   [14]=user_rsp
        (*p.add(14), *p.add(11))
    }
}

/// Maximum kernel-stack span used by `get_user_rsp_rbp` / `read_fork_user_regs`
/// to validate a saved syscall frame pointer.  Mirrors the per-thread
/// `KERNEL_STACK_PAGES * 4096` allocation in `proc::mod` (64 pages = 256 KiB).
/// Kept private here to avoid a cross-module `pub` of an internal constant;
/// any drift will be caught by Test 211 (which exercises both the in-range
/// and out-of-range branches).
const KERNEL_STACK_SIZE_BYTES: u64 = 64 * 4096;

/// Mark the per-CPU syscall frame as invalid.  Called from the IDT exception
/// path (`arch/x86_64/idt.rs`) just before delivering a fatal user-mode
/// signal via `proc::exit_group`, so that the firefox-test diagnostic dump
/// inside `exit_group` does not consult the previous syscall's saved frame
/// (which has since been overwritten or freed; see `get_user_rsp_rbp` for
/// the full rationale and W86 for the user-visible symptom).
///
/// Idempotent and lock-free.  Safe to call from any context where
/// `cpu_index()` is valid.
#[inline]
pub fn invalidate_syscall_frame() {
    let cpu = cpu_index();
    unsafe { PER_CPU_SYSCALL[cpu as usize].frame_rsp = 0; }
}

/// Read the user-mode caller return address at `[rsp]`.  For System V x86_64,
/// the C `syscall()` wrapper (`libc/sysdeps/unix/sysv/linux/x86_64/syscall.S`)
/// issues the hardware `syscall` instruction directly; `syscall` does NOT
/// push a return address, so the top-of-stack at syscall entry is still the
/// return address to the wrapper's caller.  This gives us an immediate "who
/// called the libc syscall wrapper" frame without needing a full stack walk.
///
/// Returns `0` if the frame is not active or the read is unsafe.
///
/// NOTE: the read walks the active user CR3 (we are still on the user page
/// tables at the first instruction of the syscall handler, before any CR3
/// switch).  If the stack page is not mapped we return 0.  The read is
/// unguarded — a subsequent page fault would be fatal — so callers should
/// only invoke this from the syscall entry path where user_rsp is provably
/// mapped.
pub fn get_user_caller_rip() -> u64 {
    let (user_rsp, _) = get_user_rsp_rbp();
    if user_rsp == 0 { return 0; }
    // Sanity bounds: must be in a plausible user-space range and 8-byte
    // aligned.  Anything else is a corrupted frame; return 0 rather than
    // fault.
    if user_rsp < 0x1000 || !validate_user_ptr(user_rsp, 8) { return 0; }
    if user_rsp & 0x7 != 0 { return 0; }
    // Fault-safe deref: walk the current process's page table.  A raw
    // *(user_rsp) deref hangs the syscall handler if user_rsp is in an
    // mmap'd-but-not-demand-paged stack page (the deref page-faults
    // inside the syscall path, observed during dlopen of libXfixes
    // which mmaps a fresh stack page just before issuing the next
    // syscall).  Returning 0 is acceptable — caller_rip is diagnostic
    // only and never load-bearing.
    const PHYS_OFF: u64 = 0xFFFF_8000_0000_0000;
    let cr3 = crate::mm::vmm::get_cr3();
    match crate::mm::vmm::virt_to_phys_in(cr3, user_rsp) {
        Some(phys) => unsafe {
            core::ptr::read_unaligned((PHYS_OFF + phys) as *const u64)
        },
        None => 0,
    }
}

/// Return the kernel RSP set for the current CPU's active user thread.
/// Used by exit_group / current_tid_reliable to recover from a scheduling
/// race where PER_CPU_CURRENT_TID was transiently set to 0 by the idle path.
pub fn get_current_kernel_rsp() -> u64 {
    unsafe { PER_CPU_SYSCALL[cpu_index()].kernel_rsp }
}

/// Set the per-CPU logical CPU index in `IA32_TSC_AUX` (MSR 0xC0000103).
///
/// Must be called once per CPU **before** any call to `cpu_index()` / `current_tid()`.
/// The BSP calls this with `0` inside `syscall::init()`; each AP calls this
/// with its true APIC ID (read via LAPIC MMIO while the kernel CR3 is still
/// active) at the very start of `ap_rust_entry()`.
///
/// After this call `cpu_index()` / `current_apic_id()` return the correct
/// per-CPU index via `RDTSCP` (which reads `IA32_TSC_AUX` into ECX without
/// a VMEXIT — see `arch::x86_64::apic::cpu_index` for the rationale).
/// That path works regardless of which CR3 is loaded.
pub fn set_per_cpu_id(cpu_id: u8) {
    unsafe {
        crate::hal::wrmsr(0xC000_0103, cpu_id as u64);
    }
}

/// When set to a non-zero value, every Linux syscall made by the process
/// with that PID is printed to the serial console (used for debugging).
pub static DEBUG_TRACE_PID: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// Global Linux syscall counter for the Firefox oracle test.
/// Incremented on every Linux syscall dispatch from any user-mode PID.
/// Reset to zero by the test before spawning Firefox, then read after
/// the process exits (or times out) to report progress.
pub static FIREFOX_SYSCALL_COUNT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// Initialize the syscall interface.
pub fn init() {
    // BSP is always CPU 0.  Setting IA32_TSC_AUX = 0 here ensures that
    // current_apic_id() returns 0 for the BSP from now on, even while a
    // user-process page table is active.
    set_per_cpu_id(0);
    init_ap();
    crate::serial_println!("[SYSCALL] Initialized (int 0x80 + syscall/sysret)");
}

/// Configure the per-CPU syscall MSRs (EFER.SCE, STAR, LSTAR, SFMASK).
///
/// Must be called on **every** logical CPU (BSP and each AP) before that CPU
/// can run Ring-3 threads.  `init()` calls this for the BSP; `ap_rust_entry`
/// calls this for each AP.
pub fn init_ap() {
    unsafe {
        // Enable SCE (System Call Extensions) and NXE (No-Execute Enable) in IA32_EFER.
        // SCE = bit 0: required for syscall/sysret.
        // NXE = bit 11: required so the NX (bit 63) page-table flag is honoured
        //       instead of triggering a reserved-bit page fault.
        let efer = crate::hal::rdmsr(0xC000_0080);
        crate::hal::wrmsr(0xC000_0080, efer | (1 << 0) | (1 << 11));

        // IA32_STAR — Segment selectors for syscall/sysret
        // SYSCALL: CS = STAR[47:32], SS = STAR[47:32]+8
        // SYSRET:  SS = STAR[63:48]+8, CS = STAR[63:48]+16 (with RPL=3 added by CPU)
        // We want: kernel CS=0x08, SS=0x10; user CS=0x20|3, SS=0x18|3
        // So STAR[47:32]=0x08, STAR[63:48]=0x10
        let star_value = (0x08u64 << 32) | (0x10u64 << 48);
        crate::hal::wrmsr(0xC000_0081, star_value);

        // IA32_LSTAR — Syscall entry point
        // Fix truncated function pointer from mcmodel=kernel.
        crate::hal::wrmsr(0xC000_0082, crate::proc::thread::fixup_fn_ptr(syscall_entry as *const () as u64));

        // IA32_FMASK — RFLAGS bits to clear on SYSCALL entry.
        //
        // Per Intel SDM Vol. 3A §5.8.8 (SYSCALL flag-masking) every bit set in
        // FMASK is cleared in RFLAGS by the CPU as part of the SYSCALL
        // transition into ring 0.  We mask:
        //   - bit  8 (TF) — kernel must not run with single-step on a user-
        //                   controlled bit.
        //   - bit  9 (IF) — kernel must enter with interrupts disabled until
        //                   the entry stub has switched to the kernel stack.
        //   - bit 10 (DF) — System V AMD64 ABI requires DF=0 on call boundaries.
        //   - bit 14 (NT) — IRETQ raises #GP(0) while NT is set (Intel SDM
        //                   Vol. 2A, IRET, 64-bit mode exceptions).  POPFQ can
        //                   set NT in ring 3, and the epilogue leaves through
        //                   IRETQ after a sigreturn from a fault, so an
        //                   unmasked NT lets any program bugcheck the kernel.
        //   - bit 18 (AC) — CWE-269 / CWE-693.  Without this bit masked, an
        //                   unprivileged ring-3 process can set EFLAGS.AC=1
        //                   from userspace (the AC bit is not privileged) and
        //                   issue SYSCALL.  The kernel then runs every code-
        //                   path that lacks an explicit UserGuard with SMAP
        //                   silently disabled, converting any latent
        //                   unbracketed user-pointer dereference from a
        //                   fail-stop fault into an arbitrary-kernel-write
        //                   primitive.  Masking AC here forces the kernel to
        //                   enter with AC=0 regardless of the user RFLAGS,
        //                   so SMAP only relaxes via an explicit STAC from
        //                   inside [`crate::arch::x86_64::smap::UserGuard`].
        //                   The companion fix at the IDT-gate level
        //                   (SMAP-gated CLAC prologue at the top of every
        //                   ring-3-callable IDT stub in
        //                   `kernel/src/arch/x86_64/idt.rs`) covers the
        //                   INT 0x80 / INT 0x2E / exception entry paths,
        //                   which bypass FMASK.
        const FMASK: u64 = 0x44700;
        crate::hal::wrmsr(0xC000_0084, FMASK);

        // ── Per-CPU data for SWAPGS ─────────────────────────────────
        // Set IA32_KERNEL_GS_BASE (0xC000_0102) to this CPU's slot in
        // PER_CPU_SYSCALL.  On SYSCALL entry, `swapgs` will load GS
        // from this MSR so the stub can use GS-relative addressing.
        let cpu = cpu_index();
        let base = &PER_CPU_SYSCALL[cpu] as *const PerCpuSyscallData as u64;
        crate::hal::wrmsr(0xC000_0102, base);

        // Record what was programmed so a test and the kdb `cpu-state`
        // query can compare every CPU (arch::x86_64::cpu_ctrl).
        crate::arch::x86_64::cpu_ctrl::record_msrs(cpu);
    }
}

/// Syscall dispatch — thin router, called from the asm `syscall_entry` stub and
/// the `int 0x80` IDT handler.
///
/// Routes to the correct subsystem handler based on the `SubsystemType` of the
/// current process. Public API for external callers lives in `crate::subsys::*`.
///
/// # ABI (Linux x86_64 register convention, shared by Aether and Linux paths)
/// - RAX: syscall number; RDI/RSI/RDX/R10/R8/R9: args 1–6
/// Global syscall counter for heartbeat diagnostics.
static SYSCALL_TOTAL: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
pub fn syscall_count() -> u64 { SYSCALL_TOTAL.load(core::sync::atomic::Ordering::Relaxed) }

pub fn dispatch(num: u64, arg1: u64, arg2: u64, arg3: u64, arg4: u64, arg5: u64, arg6: u64) -> i64 {
    SYSCALL_TOTAL.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    crate::perf::record_syscall(num);

    // kdb syscall-trend ring: append (tick, pid, nr) so the kdb
    // `syscall-trend` op can produce a per-PID histogram of recent activity.
    // Wait-free; no allocation — but the producer reads `get_ticks()`
    // (rdtsc + a 64-bit divide) on EVERY syscall, which at a busy process's
    // ~10^5 syscalls/sec is a measurable fast-path tax.  Gate it behind the
    // explicit `syscall-trace` opt-in (in addition to `kdb`, which owns the
    // ring storage) so a plain `kdb` boot — the common fast profiling build —
    // pays nothing.  `kdb syscall-trend` therefore requires `syscall-trace`.
    #[cfg(all(feature = "kdb", feature = "syscall-trace"))]
    {
        let pid = crate::proc::current_pid_lockless();
        crate::perf::record_syscall_event(pid, num);
    }

    // Userspace-RIP-sampler bookkeeping: stamp the current CPU's
    // last-syscall tick so the timer ISR can detect threads that have
    // not issued any syscall for SILENT_THRESHOLD_TICKS while still
    // running in Ring 3 (W149 / W152).  Also stash the syscall nr and
    // arg0 so kdb `thread-park-audit` (PNG-1) can classify what each
    // blocked thread is parked inside without a syscall-ring walk.
    // Lock-free; four relaxed atomic stores. Behind firefox-test so
    // production builds pay nothing.
    #[cfg(feature = "firefox-test-core")]
    {
        let tid = crate::proc::current_tid();
        let tick = crate::arch::x86_64::irq::TICK_COUNT
            .load(core::sync::atomic::Ordering::Relaxed);
        crate::proc::sample::record_syscall(tid, tick, num, arg1);
    }

    let result = if crate::subsys::linux::syscall::is_linux_abi() {
        dispatch_linux(num, arg1, arg2, arg3, arg4, arg5, arg6)
    } else {
        dispatch_aether(num, arg1, arg2, arg3, arg4, arg5, arg6)
    };

    // Deferred preemption: check if the timer ISR set NEED_RESCHEDULE during
    // syscall execution.  We do this HERE (not from the timer ISR) to avoid
    // a self-deadlock: syscall handlers hold THREAD_TABLE with interrupts
    // enabled; if the ISR fires mid-lock and calls schedule() →
    // THREAD_TABLE.lock(), the same CPU spins forever on its own lock.
    // At this call site all syscall locks have been released.
    crate::sched::check_reschedule();
    // A thread killed by a sibling's group exit while in this syscall must
    // not return to user mode.
    crate::proc::park_if_killed();

    result
}

/// Aether native syscall handler — for processes with `SubsystemType::Aether`.
///
/// Implements all native AstryxOS system calls (`SYS_EXIT` .. `SYS_SYNC`).
/// Exposed as `pub` so `crate::subsys::aether` can wrap it without creating a
/// circular dependency.  Prefer routing through `crate::syscall::dispatch()`.
///
/// # Phase 0.1 boundary
/// The match body will migrate to `crate::subsys::aether::syscall` in Phase 1.
/// Aether native syscall dispatch — delegates to `subsys/aether/syscall.rs`.
///
/// Exposed as `pub` so `crate::subsys::aether` can wrap it and so that
/// the test runner can call `crate::syscall::dispatch_aether()` directly.
/// The implementation body lives in `crate::subsys::aether::syscall::dispatch`.
pub fn dispatch_aether(num: u64, arg1: u64, arg2: u64, arg3: u64, arg4: u64, arg5: u64, arg6: u64) -> i64 {
    crate::subsys::aether::syscall::dispatch(num, arg1, arg2, arg3, arg4, arg5, arg6)
}

/// Syscall entry point for the `syscall` instruction.
///
/// This handles syscalls from BOTH Ring 0 (kernel) and Ring 3 (user).
/// For Ring 3, the CPU does NOT switch stacks, so we must do it manually.
///
/// On entry (set by CPU):
///   RCX = return RIP
///   R11 = return RFLAGS
///   RSP = user stack (UNCHANGED by SYSCALL instruction)
///   RAX = syscall number
///   RDI, RSI, RDX, R10, R8, R9 = arguments
/// Read the registers a new process or thread starts with (see
/// `proc::ForkUserRegs`) from the current CPU's syscall entry frame.
/// syscall_entry stores kernel RSP (after all user-reg pushes) in per-CPU
/// slot gs:[24] (PerCpuSyscallData::frame_rsp).
///
/// Frame layout (u64 slots from frame_rsp, low → high):
///   [0]=rdi  [1]=rsi  [2]=rdx  [3]=r8  [4]=r9  [5]=r10
///   [6]=r15  [7]=r14  [8]=r13  [9]=r12  [10]=rbx  [11]=rbp
///   [12]=r11  [13]=rcx  [14]=user_rsp  [15]=rip  [16]=rflags
///
/// Returns `None`, after one log line, when the current thread has no
/// syscall entry frame inside its own kernel stack (it did not enter
/// through `syscall_entry`); the caller fails the fork/clone rather than
/// start a child from registers that are not its parent's.
pub(crate) fn read_fork_user_regs() -> Option<crate::proc::ForkUserRegs> {
    let cpu = cpu_index();
    let pcs = unsafe { &PER_CPU_SYSCALL[cpu as usize] };
    let rsp = pcs.frame_rsp;
    let kstack_top = pcs.kernel_rsp;
    // Same bounds check as `get_user_rsp_rbp`: refuse to read from a
    // saved-frame pointer that does not lie inside the current thread's
    // kernel stack, which would otherwise risk a kernel #PF if the page
    // were unmapped or returning garbage if it had been overwritten by
    // unrelated kernel work since the prior syscall.  The 17-slot frame
    // span matches the syscall_entry pushes (see layout comment above).
    const FRAME_TOP_OFF: u64 = 17 * 8;
    let stack_low = kstack_top.saturating_sub(KERNEL_STACK_SIZE_BYTES);
    if rsp == 0
        || kstack_top == 0
        || rsp < stack_low
        || rsp.saturating_add(FRAME_TOP_OFF) > kstack_top
        || rsp & 0x7 != 0
    {
        crate::serial_println!(
            "[FORK] no syscall entry frame for tid={} (frame_rsp={:#x} kstack_top={:#x}); refusing to clone",
            crate::proc::current_tid(), rsp, kstack_top,
        );
        return None;
    }
    unsafe {
        let p = rsp as *const u64;
        Some(crate::proc::ForkUserRegs {
            rbp: *p.add(11),
            rbx: *p.add(10),
            r12: *p.add(9),
            r13: *p.add(8),
            r14: *p.add(7),
            r15: *p.add(6),
            r10: *p.add(5),
            r9:  *p.add(4),
            r8:  *p.add(3),
            rdx: *p.add(2),
            rsi: *p.add(1),
            rdi: *p,
        })
    }
}

///
/// Callee-saved registers (RBX, RBP, R12-R15) are preserved.
/// Caller-saved registers (RDI, RSI, RDX, R10, R8, R9) may be clobbered.
#[unsafe(naked)]
extern "C" fn syscall_entry() {
    core::arch::naked_asm!(
        // ── Step 1: Switch to kernel stack (per-CPU via SWAPGS) ─────
        // SWAPGS loads GS with KERNEL_GS_BASE → points at this CPU's
        // PerCpuSyscallData.  Save user RSP at offset 8, load kernel
        // RSP from offset 0, save user RIP (RCX) at offset 16.
        "swapgs",
        "mov gs:[8], rsp",               // per_cpu.user_rsp = user RSP
        "mov rsp, gs:[0]",               // RSP = per_cpu.kernel_rsp
        "mov gs:[16], rcx",              // per_cpu.user_rip = user RIP

        // ── Step 2: Save user context on kernel stack ───────────────
        // The interrupted RIP/RFLAGS and the user's RCX/R11 get one slot
        // each.  SYSCALL leaves them pairwise equal on entry (RIP→RCX,
        // RFLAGS→R11 — Intel SDM Vol. 2B), but `sys_sigreturn` reinstates
        // contexts captured from a fault, where RCX and R11 were live and
        // are unrelated to RIP/RFLAGS.  Keeping four independent slots is
        // what lets the epilogue restore all four (psABI §3.2.3).
        "push r11",                      // interrupted RFLAGS
        "push rcx",                      // interrupted RIP
        "push qword ptr gs:[8]",         // saved user RSP
        "push rcx",                      // user RCX
        "push r11",                      // user R11
        // Done with GS-relative accesses; swap back so kernel code
        // runs with the user's GS (harmless — kernel never uses GS).
        // This also ensures KERNEL_GS_BASE is back to the per-CPU
        // pointer for the next SWAPGS at entry.
        "swapgs",
        // Callee-saved registers (user expects these preserved):
        "push rbp",
        "push rbx",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        // Linux syscall ABI: ALL registers except RAX/RCX/R11 must be preserved.
        // Caller-saved in C ABI (RDX, R8, R9, R10) are clobbered by our arg
        // rearrangement and by the dispatch Rust function, so save them here.
        // 17 pushes total × 8 = 136 bytes; 136 % 16 = 8, so RSP % 16 == 8
        // here and the `sub rsp, 8` below restores 16-byte alignment for the
        // `call` (System V AMD64 ABI §3.2.2).
        // These are kept on the stack THROUGH signal_check so that signal_check
        // (a Rust function that follows the C ABI) cannot clobber r8/r9/r10/rdx.
        // The frame signal_check sees (after `push rax`) is therefore:
        //   frame[0]  = rax (syscall result)
        //   frame[1]  = rdi … frame[6] = r10
        //   frame[7]  = r15 … frame[12] = rbp
        //   frame[13] = r11  frame[14] = rcx  frame[15] = user RSP
        //   frame[16] = interrupted RIP   frame[17] = interrupted RFLAGS
        "push r10",
        "push r9",
        "push r8",
        "push rdx",
        // Save RSI and RDI — Linux syscall ABI requires ALL regs except
        // RAX/RCX/R11 to be preserved.  Without saving these, kernel
        // addresses leak into user space after SYSRET, causing crashes
        // when glibc stores the leaked values in data structures.
        "push rsi",
        "push rdi",
        // Save frame RSP into per-CPU slot for fork/clone to capture parent's
        // callee-saved regs.  At this point GS → user_gs_base (post-swapgs above),
        // so we must swapgs→kernel_gs, write, swapgs→user_gs.
        // Interrupts are still disabled (no sti yet), so the swapgs sequence is safe.
        // RSP points to:
        //   [rdi,rsi,rdx,r8,r9,r10,r15,r14,r13,r12,rbx,rbp,r11,rcx,user_rsp,rip,rflags]
        "swapgs",              // GS → KERNEL_GS_BASE (per-CPU struct)
        "mov gs:[24], rsp",    // per_cpu.frame_rsp = frame RSP
        "swapgs",              // GS → user_gs_base (restore)

        // ── Step 3: Re-enable interrupts for syscall handling ───────
        "sti",

        // ── Step 4: Set up C calling convention for dispatch() ──────
        // Linux syscall ABI:  rax=num, rdi=a1, rsi=a2, rdx=a3, r10=a4, r8=a5, r9=a6
        // C calling convention (System V AMD64):
        //   rdi=num, rsi=a1, rdx=a2, rcx=a3, r8=a4, r9=a5, [rsp+8]=a6
        // We push a6 (R9) onto the stack as the 7th argument before shuffling,
        // so dispatch(num,a1,a2,a3,a4,a5,a6) gets all six syscall args.
        "sub rsp, 8",       // align + make room for arg6 on stack
        "mov [rsp], r9",    // arg6 (R9) → stack slot
        "mov r9, r8",       // arg5 -> r9
        "mov r8, r10",      // arg4 -> r8
        "mov rcx, rdx",     // arg3 -> rcx
        "mov rdx, rsi",     // arg2 -> rdx
        "mov rsi, rdi",     // arg1 -> rsi
        "mov rdi, rax",     // num  -> rdi
        "call {dispatch}",
        "add rsp, 8",       // pop the arg6 stack slot
        // Result in RAX.
        // NOTE: do NOT pop rdx/r8/r9/r10 yet — they must survive signal_check.

        // ── Step 5: Check for pending signals before returning ──────
        // Push RAX (syscall result) onto the stack so signal_check can
        // see it as frame[0], with frame[1..4]=rdx/r8/r9/r10 and frame[5..13].
        "push rax",
        "mov rdi, rsp",                 // arg1 = pointer to frame
        "call {signal_check}",
        // RAX = signal number (>0) if a handler was set up, 0 otherwise.
        "test rax, rax",
        "jz 2f",
        // Signal delivered: put signal number in RDI for the handler.
        "mov rdi, rax",
        "pop rax",                       // discard saved result
        "jmp 3f",
        "2:",
        "pop rax",                       // restore original syscall result
        "3:",

        // ── Step 4b: Restore caller-saved scratch regs ──────────────
        // Pop AFTER signal_check so the Rust function cannot clobber them.
        "pop rdi",
        "pop rsi",
        "pop rdx",
        "pop r8",
        "pop r9",
        "pop r10",

        // ── Step 6: Disable interrupts before touching user state ───
        "cli",

        // ── Step 6b: Choose the Ring-3 return instruction ───────────
        // SYSRETQ takes RIP from RCX and RFLAGS from R11 (Intel SDM Vol. 2B,
        // SYSRET), so it can only express a context in which the RCX/R11
        // slots equal the RIP/RFLAGS slots.  That holds for every ordinary
        // syscall return (SYSCALL made them equal on entry) and for signal
        // delivery (which writes both RIP and RCX), but not for a
        // `sigreturn` reinstating a context captured from a fault, where
        // RCX and R11 were live user data.  Those return through IRETQ
        // (Intel SDM Vol. 3A §6.14), which sources RIP/RFLAGS/RSP from a
        // stack frame and leaves every general register to us.
        //
        // r11/rcx are free scratch until the pops below reload them.  The
        // verdict is parked in ZF and consumed after the pops — POP does not
        // write flags — which is why this sits after the CLI: with interrupts
        // masked, nothing between the compare and the branch can disturb ZF.
        // Frame offsets from RSP (which points at the R15 slot):
        //   +48 R11  +56 RCX  +64 user RSP  +72 RIP  +80 RFLAGS
        "mov r11, [rsp + 56]",      // user RCX slot
        "xor r11, [rsp + 72]",      //   ^ interrupted RIP
        "mov rcx, [rsp + 48]",      // user R11 slot
        "xor rcx, [rsp + 80]",      //   ^ interrupted RFLAGS
        "or  r11, rcx",             // ZF = 1 iff both pairs coincide

        // ── Step 7: Restore user context ────────────────────────────
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbx",
        "pop rbp",
        // RSP now points at the R11 slot; the remaining five slots are
        //   [rsp]=R11  [rsp+8]=RCX  [rsp+16]=user RSP  [rsp+24]=RIP
        //   [rsp+32]=RFLAGS
        "jnz 4f",           // RCX/R11 diverge from RIP/RFLAGS → IRETQ

        // ── Step 8a: Return to Ring 3 via SYSRETQ (fast path) ───────
        "pop r11",          // RFLAGS for SYSRETQ
        "pop rcx",          // RIP for SYSRETQ
        "pop rsp",          // Restore user RSP (switches back to user stack)
        "sysretq",

        // ── Step 8b: Return to Ring 3 via IRETQ ─────────────────────
        // Build the interrupt-return frame (RIP, CS, RFLAGS, RSP, SS —
        // Intel SDM Vol. 3A §6.14.4) in the 40 bytes below the saved
        // context, so the five source slots stay readable while we write.
        // Interrupts are already masked and GS already holds the user base
        // (the entry stub swapped it back), exactly as for SYSRETQ.
        "4:",
        "sub rsp, 40",
        "mov r11, [rsp + 64]",                  // interrupted RIP
        "mov [rsp], r11",
        "mov qword ptr [rsp + 8], {user_cs}",   // CS
        "mov r11, [rsp + 72]",                  // interrupted RFLAGS
        "mov [rsp + 16], r11",
        "mov r11, [rsp + 56]",                  // user RSP
        "mov [rsp + 24], r11",
        "mov qword ptr [rsp + 32], {user_ss}",  // SS
        "mov r11, [rsp + 40]",                  // user R11 (restored verbatim)
        "mov rcx, [rsp + 48]",                  // user RCX (restored verbatim)
        "iretq",

        dispatch = sym dispatch,
        signal_check = sym crate::signal::signal_check_on_syscall_return,
        user_cs = const crate::arch::x86_64::gdt::USER_CODE_SELECTOR as u64,
        user_ss = const crate::arch::x86_64::gdt::USER_DATA_SELECTOR as u64,
    );
}

/// Dispatch a syscall from the int 0x80 IDT handler.
/// Called by the generic exception handler with vector=0x80.
/// The caller's registers are on the interrupt frame.
#[no_mangle]
pub extern "C" fn syscall_int80_dispatch(
    num: u64, arg1: u64, arg2: u64, arg3: u64, arg4: u64, arg5: u64
) -> i64 {
    dispatch(num, arg1, arg2, arg3, arg4, arg5, 0)
}

// ===== exec() Implementation ================================================

/// Set a process's syscall personality (`linux_abi` + `subsystem`) from the
/// `EI_OSABI` byte of the ELF image it is about to run.
///
/// This is the single decision point shared by both `exec()` install paths
/// — the kernel-caller "create new process" arm and the user-mode
/// "replace image" arm — so the two can never disagree.
///
/// Routing contract (see `crate::subsys::elf_is_aether_native`):
/// - `EI_OSABI == 0xFF` (the AstryxOS native marker) → `Aether`,
///   `linux_abi = false`; syscalls dispatch through the native
///   `dispatch_aether` arm using the `astryx_shared::syscall` numbering.
/// - **everything else** — System-V (`0`), GNU/Linux (`3`), any unknown
///   value, or a bare static ELF — stays on the **Linux** personality
///   (`linux_abi = true`).
///
/// The Linux default is load-bearing: AstryxOS runs upstream Linux binaries
/// (glibc, musl, libxul) unmodified, and those carry `EI_OSABI` of `0` or
/// `3` with no native marker — they must never be routed to Aether.  Per
/// the ELF gABI, `e_ident[EI_OSABI]` (`0x40..=0xFF` reserved for
/// architecture/OS-specific use) is the right channel for a private marker.
pub(crate) fn apply_exec_subsystem(p: &mut crate::proc::Process, elf_data: &[u8]) {
    if crate::subsys::elf_is_aether_native(elf_data) {
        p.linux_abi = false;
        p.subsystem = crate::win32::SubsystemType::Aether;
        crate::serial_println!(
            "[SYSCALL] exec: PID {} → Aether native ABI (EI_OSABI=0xFF)",
            p.pid
        );
    } else {
        p.linux_abi = true;
        p.subsystem = crate::win32::SubsystemType::Linux;
        crate::serial_println!(
            "[SYSCALL] exec: PID {} → Linux personality (linux_abi=true)",
            p.pid
        );
    }
}

/// Execute a new program, replacing the current process image.
///
/// Execute a new program, replacing the current process image.
///
/// When called from user mode (via SYSCALL), this replaces the caller's
/// address space with the new program. On success it never returns —
/// execution continues at the new program's entry point.
///
/// When called from kernel mode (e.g., test dispatch), it falls back to
/// creating a new user-mode process (since there is no SYSCALL frame to return through).
///
/// Arguments: path pointer and length; a relative path starts at `dirfd`
/// (execveat(2)), AT_FDCWD being the working directory.
pub(crate) fn sys_exec(dirfd: u64, path_ptr: u64, path_len: u64, argv_ptr: u64, envp_ptr: u64) -> i64 {
    // Copy the path into a kernel-resident String under a SMAP bracket so
    // subsequent uses (logging, VFS lookup, shebang resolution) do not
    // re-enter user space.  Anonymising the user borrow this way means we
    // only need ONE UserGuard scope for the path read regardless of how
    // far downstream the value travels.
    let path_owned = {
        let _g = unsafe { crate::arch::x86_64::smap::UserGuard::new() };
        let slice = unsafe {
            core::slice::from_raw_parts(path_ptr as *const u8, path_len as usize)
        };
        match core::str::from_utf8(slice) {
            Ok(s) => alloc::string::String::from(s),
            Err(_) => return -22, // EINVAL
        }
    };
    use crate::subsys::linux::syscall::{resolve_at_str, AT_FDCWD};
    let full_path = match resolve_at_str(dirfd, &path_owned) {
        Ok(p) => p,
        Err(e) => return e,
    };
    // What a script's interpreter is given to open: the name as the caller wrote
    // it, unless that is relative to a descriptor the interpreter knows nothing of.
    let path = if dirfd as i32 == AT_FDCWD as i32 { path_owned.as_str() } else { full_path.as_str() };

    crate::serial_println!("[SYSCALL] exec(\"{}\")", path);

    // Read the target file from VFS.
    let file_data = match crate::vfs::read_file(&full_path) {
        Ok(data) => data,
        Err(e) => {
            crate::serial_println!("[SYSCALL] exec: file not found: {:?}", e);
            return match e {
                crate::vfs::VfsError::IsADirectory => -13, // EACCES: not a regular file
                e => crate::subsys::linux::errno::vfs_err(e),
            };
        }
    };

    // Read argv and envp arrays from user memory (null ptr → empty; an address
    // outside the user half → EFAULT).
    use crate::subsys::linux::syscall::read_user_argv;
    let (Some(mut argv_owned), Some(envp_owned)) =
        (read_user_argv(argv_ptr), read_user_argv(envp_ptr)) else { return -14 };

    // Default argv to [path] if caller passed NULL — before shebang resolution,
    // because `resolve_shebang` needs argv[0] to rewrite the new argv tail.
    if argv_owned.is_empty() {
        argv_owned.push(alloc::string::String::from(path));
    }

    // Resolve `#!` shebangs. If the file is already an ELF, this is a no-op.
    // Otherwise it reads the interpreter chain (up to SHEBANG_MAX_RECURSION
    // levels), rewrites argv, and returns the final interpreter ELF + argv.
    //
    // `final_path` is what `/proc/self/exe` and AT_EXECFN should resolve to —
    // i.e. the interpreter for a shebang-dispatched script, or the user-
    // requested path for a direct ELF execve(2).  Per Linux `proc(5)`:
    //   "/proc/[pid]/exe is a symbolic link containing the actual pathname
    //    of the executed command."
    let (elf_data, argv_owned, final_path) = {
        let argv_refs: alloc::vec::Vec<&str> = argv_owned.iter().map(|s| s.as_str()).collect();
        match crate::proc::elf::resolve_shebang(path, file_data, &argv_refs) {
            Ok(r) => match resolve_at_str(AT_FDCWD, &r.interp_path) {
                Ok(exe) => (r.elf_data, r.argv, exe),
                Err(e) => return e,
            },
            Err(e) => {
                crate::serial_println!("[SYSCALL] exec: shebang/load error: {}", e);
                return e;
            }
        }
    };

    // Log the final argv so content-process roles (--contentproc <type> <fd>)
    // are visible in the serial trace.  Truncated to 16 args and 2 KiB
    // cumulative bytes to avoid log spam on deeply-nested command lines while
    // still capturing rich Mozilla/Firefox child-process command lines that
    // typically run to 12-14 args including JSON/--appdir/--profile pairs
    // (W120/W121 motivating case).  If truncation occurs, an `[EXEC argv-cont]`
    // continuation line emits the remaining args' tail.
    {
        const MAX_ARGS_SHOWN: usize = 16;
        const BYTE_BUDGET: usize = 2048;
        const BUF: usize = 2304; // headroom for quotes/spaces/binary placeholders
        let pid = crate::proc::current_pid_lockless();
        let tid = crate::proc::current_tid();
        let total_args = argv_owned.len();
        // Build a compact representation into a fixed-size stack buffer.
        // We use a simple byte-array writer to stay no_std / no-alloc.
        let mut buf = [0u8; BUF];
        let mut pos = 0usize;
        let mut byte_budget: usize = BYTE_BUDGET;
        let mut args_shown: usize = 0;

        macro_rules! push_byte {
            ($b:expr) => {
                if pos < BUF - 1 {
                    buf[pos] = $b;
                    pos += 1;
                }
            };
        }
        macro_rules! push_str {
            ($s:expr) => {
                for b in $s.as_bytes() {
                    push_byte!(*b);
                }
            };
        }

        for (i, arg) in argv_owned.iter().enumerate() {
            if i >= MAX_ARGS_SHOWN || byte_budget == 0 {
                break;
            }
            if i > 0 {
                push_byte!(b' ');
            }
            push_byte!(b'"');
            // Check for non-printable bytes; if any, emit <binary len=N> instead.
            let all_print = arg.bytes().all(|b| b >= 0x20 && b < 0x7f);
            if all_print {
                let take = arg.len().min(byte_budget);
                for b in arg.as_bytes()[..take].iter() {
                    push_byte!(*b);
                }
                byte_budget = byte_budget.saturating_sub(arg.len());
            } else {
                // Non-printable: emit placeholder without counting against budget.
                push_str!("<binary len=");
                // Emit decimal length inline.
                let n = arg.len();
                if n >= 1000 { push_byte!(b'0' + ((n / 1000) % 10) as u8); }
                if n >= 100  { push_byte!(b'0' + ((n / 100) % 10) as u8); }
                if n >= 10   { push_byte!(b'0' + ((n / 10) % 10) as u8); }
                push_byte!(b'0' + (n % 10) as u8);
                push_byte!(b'>');
            }
            push_byte!(b'"');
            args_shown += 1;
        }

        // NUL-terminate for safety, then convert the used slice.
        buf[pos] = 0;
        let shown = unsafe { core::str::from_utf8_unchecked(&buf[..pos]) };
        let truncated = total_args > args_shown || byte_budget == 0;
        if truncated {
            crate::serial_println!(
                "[EXEC] pid={} tid={} argv={} ({} of {} args shown)",
                pid, tid, shown, args_shown, total_args
            );
            // Emit a continuation line if there are more args to show — keeps
            // long Mozilla command lines (~14 args including IPC fds, JSON
            // prefs, etc.) fully greppable from the serial trace.
            if total_args > args_shown {
                let mut cont = [0u8; BUF];
                let mut cpos = 0usize;
                let mut cbudget: usize = BYTE_BUDGET;
                macro_rules! cpush_byte {
                    ($b:expr) => {
                        if cpos < BUF - 1 {
                            cont[cpos] = $b;
                            cpos += 1;
                        }
                    };
                }
                for (j, arg) in argv_owned.iter().enumerate().skip(args_shown) {
                    if j - args_shown >= MAX_ARGS_SHOWN || cbudget == 0 {
                        break;
                    }
                    if cpos > 0 { cpush_byte!(b' '); }
                    cpush_byte!(b'"');
                    let all_print = arg.bytes().all(|b| b >= 0x20 && b < 0x7f);
                    if all_print {
                        let take = arg.len().min(cbudget);
                        for b in arg.as_bytes()[..take].iter() { cpush_byte!(*b); }
                        cbudget = cbudget.saturating_sub(arg.len());
                    } else {
                        for b in b"<binary>" { cpush_byte!(*b); }
                    }
                    cpush_byte!(b'"');
                }
                cont[cpos] = 0;
                let cshown = unsafe { core::str::from_utf8_unchecked(&cont[..cpos]) };
                crate::serial_println!(
                    "[EXEC argv-cont] pid={} tid={} argv={}",
                    pid, tid, cshown
                );
            }
        } else {
            crate::serial_println!(
                "[EXEC] pid={} tid={} argv={} ({} args)",
                pid, tid, shown, total_args
            );
        }

        // Content-process spawn MILESTONE (low-frequency, DEFAULT-ON). The
        // `[EXEC] …-isForBrowser …` argv line above is already functional and
        // default-on, but it is a per-exec line; emit a single stable
        // `[GATE] content-procs` the first time a `-isForBrowser` content
        // process is launched so the fast-profile gate monitor has an
        // unambiguous marker (the bare `isForBrowser` substring also appears in
        // FF's cached JS, hence the dedicated kernel-emitted gate). Fires once.
        #[cfg(feature = "firefox-test-core")]
        {
            use core::sync::atomic::{AtomicBool, Ordering};
            static CONTENTPROC_GATE_SEEN: AtomicBool = AtomicBool::new(false);
            let is_content = argv_owned.iter().any(|a| a == "-isForBrowser")
                || argv_owned.iter().any(|a| a == "-contentproc");
            if is_content && !CONTENTPROC_GATE_SEEN.swap(true, Ordering::Relaxed) {
                crate::serial_println!("[GATE] content-procs");
            }
        }
    }

    // Validate it's an ELF binary (resolve_shebang guarantees this on Ok).
    if !crate::proc::elf::is_elf(&elf_data) {
        crate::serial_println!("[SYSCALL] exec: not an ELF binary");
        return -8; // ENOEXEC
    }

    // Build &[&str] slices valid for the duration of this call.
    let argv_strs: alloc::vec::Vec<&str> = argv_owned.iter().map(|s| s.as_str()).collect();
    let envp_strs: alloc::vec::Vec<&str> = envp_owned.iter().map(|s| s.as_str()).collect();

    let argv_slice: &[&str] = &argv_strs;
    let envp_slice: &[&str] = if envp_strs.is_empty() {
        &["HOME=/", "PATH=/bin:/disk/bin"]
    } else {
        &envp_strs
    };

    let pid = crate::proc::current_pid_lockless();

    // Classify the caller into one of three execve(2) dispatch cases:
    //
    //   (A) Kernel-mode caller — no user address space at all.  We synthesise
    //       a fresh user process from the ELF (legacy path).  Identified by:
    //       `vm_space.is_none() && (cr3 == 0 || cr3 == kernel_cr3)`.
    //
    //   (B) User-mode caller that owns its own VmSpace.  Standard execve(2):
    //       build a new VmSpace, swap it in, free the old.  Identified by:
    //       `vm_space.is_some()`.
    //
    //   (C) User-mode caller in a shared-VM state — the canonical
    //       `posix_spawn(3) / vfork(2)` shape after `fork_process_share_vm`:
    //       no owned VmSpace but a user CR3 inherited from the parent.  We
    //       build a fresh VmSpace, install it, switch CR3 — but we MUST NOT
    //       free the old CR3 (it belongs to the parent and is still in use).
    //       Identified by: `vm_space.is_none() && cr3 != kernel_cr3 && cr3 != 0`.
    //
    // Per POSIX `posix_spawn(3)` and `vfork(2)`, the parent unblocks the
    // moment the child successfully installs a new image — case (C) calls
    // `wake_vfork_parent()` once the new CR3 is loaded, closing the
    // parent-unblock latency from the 500-tick safety timeout to a few µs.
    let kernel_cr3 = crate::mm::vmm::get_kernel_cr3();
    let (has_vm_space, proc_cr3) = {
        let procs = crate::proc::PROCESS_TABLE.lock();
        match procs.iter().find(|p| p.pid == pid) {
            Some(p) => (p.vm_space.is_some(), p.cr3),
            None    => (false, 0),
        }
    };
    let is_shared_vm_child =
        !has_vm_space && proc_cr3 != 0 && proc_cr3 != kernel_cr3;

    if !has_vm_space && !is_shared_vm_child {
        // (A) Kernel caller — create a new user process (legacy path).
        // Use `final_path` (post-shebang interpreter path) so /proc/self/exe
        // resolves to the actual ELF that runs, not the script entry point.
        match crate::proc::usermode::create_user_process_with_args(final_path.as_str(), &elf_data, argv_slice, envp_slice) {
            Ok(new_pid) => {
                // Select the syscall personality from the ELF's EI_OSABI
                // marker (see `apply_exec_subsystem`).  Disk-loaded ELFs
                // default to the Linux personality; only an explicit
                // AstryxOS native marker (EI_OSABI=0xFF) routes to Aether.
                {
                    let mut procs = crate::proc::PROCESS_TABLE.lock();
                    if let Some(p) = procs.iter_mut().find(|p| p.pid == new_pid) {
                        apply_exec_subsystem(p, &elf_data);
                    }
                }
                return new_pid as i64;
            }
            Err(e) => {
                crate::serial_println!("[SYSCALL] exec: ELF load failed: {:?}", e);
                return -22;
            }
        }
    }

    // ── User-mode exec: replace the current process image ──────────
    // Both (B) and (C) share most of the replace-image work.  The only
    // difference is the post-condition handling of the old address space:
    //   (B): `old_vm_space = Some(_)` → must be freed.
    //   (C): `old_vm_space = None`    → nothing to free; parent retains its
    //        page tables.  We log the shared-VM exec so the timeline of a
    //        posix_spawn cycle is greppable.
    if is_shared_vm_child {
        crate::serial_println!(
            "[SYSCALL] exec: shared-VM child PID {} cr3={:#x} → installing fresh VmSpace",
            pid, proc_cr3,
        );
    }

    // 1. Create a fresh address space and load the new ELF into it.
    let mut new_vm_space = match crate::mm::vma::VmSpace::new_user() {
        Some(vs) => vs,
        None => return -12, // ENOMEM
    };

    let result = match crate::proc::elf::load_elf_with_args(&elf_data, new_vm_space.cr3, argv_slice, envp_slice) {
        Ok(r) => r,
        Err(e) => {
            crate::serial_println!("[SYSCALL] exec: ELF load failed: {:?}", e);
            return -22;
        }
    };

    // Insert VMAs into the new VmSpace.
    new_vm_space.insert_loader_vmas(result.vmas);

    let new_cr3 = new_vm_space.cr3;
    let entry_rip = result.entry_point;
    let entry_rsp = result.user_stack_ptr;
    // Capture the new image's TCB VA before the SYSRET-frame rewrite at
    // step 6 — step 5d below WRMSRs this into `IA32_FS_BASE` so the new
    // image's `_start` enters user mode with FS.base pointing at PT_TLS
    // (not the launcher's freed TCB).  Per ELF gABI §3.5 / System V
    // AMD64 ABI §3.4.2; `0` for static binaries with no PT_TLS segment.
    let entry_tls_base = result.tls_base;

    crate::serial_println!(
        "[SYSCALL] exec: replacing PID {} image → entry={:#x} stack={:#x} cr3={:#x}",
        pid, entry_rip, entry_rsp, new_cr3
    );

    // 1a. Case (C): give back the ranges the kernel mapped for this vfork child
    //     in the address space it borrows (`proc::alloc_vfork_child_stack`).
    //     Nothing of the old image is read after this point, and the parent is
    //     still blocked.  It must precede the swap: from then on this process no
    //     longer counts as a user of those page tables, and their owner may free
    //     them.
    if is_shared_vm_child {
        crate::proc::release_vfork_ranges(crate::proc::current_tid());
    }

    // 2. Update the process's address space, atomically swapping in the new
    //    VmSpace and extracting the old one so we can free it afterwards.
    //
    //    We do NOT free the old VmSpace while holding PROCESS_TABLE lock —
    //    free_vm_space walks page tables and calls into the PMM (which has its
    //    own lock).  Holding two locks in that order could deadlock with the
    //    PMM's internal locking.  Instead we take ownership of the old VmSpace
    //    here, release PROCESS_TABLE, and free afterwards (below).
    //
    //    A sibling thread may be ending the process on another CPU
    //    (exit_group(2)).  Its claim and this swap are ordered by
    //    PROCESS_TABLE.  If the claim came first, nothing is installed: the
    //    exit has taken, or is about to take, the old address space and would
    //    never see the new one.  If the swap comes first, the exit releases the
    //    new address space and must wait for this CPU to leave it, so this CPU
    //    is recorded on the new page tables before they are published.
    #[cfg(feature = "test-mode")]
    crate::proc::exit_test_hook::group_exit_at(crate::proc::exit_test_hook::AT_EXEC);
    #[cfg(feature = "test-mode")]
    let audit = exec_audit::begin(is_shared_vm_child);
    let mut cloexec_fds: alloc::vec::Vec<crate::vfs::FileDescriptor> = alloc::vec::Vec::new();
    crate::mm::tlb::note_cr3_load(new_cr3);
    let old_vm_space = {
        let mut procs = crate::proc::PROCESS_TABLE.lock();
        let extracted;
        if let Some(p) = procs.iter_mut().find(|p| p.pid == pid && !p.state.is_terminating()) {
            // Swap in the new address space.
            p.cr3 = new_cr3;
            p.did_exec = true;
            // Option::replace returns the prior value:
            //   (B) `Some(old)` — the previous private VmSpace, must be freed.
            //   (C) `None`      — the shared-VM child case: there was nothing
            //                     here, and the parent still owns its own
            //                     `vm_space` + `cr3`.  We must NOT touch those.
            extracted = p.vm_space.replace(new_vm_space);
            // Select the syscall personality from the new image's EI_OSABI
            // marker (see `apply_exec_subsystem`).  Disk-loaded ELFs default
            // to the Linux personality; only an explicit AstryxOS native
            // marker (EI_OSABI=0xFF) routes to Aether.
            apply_exec_subsystem(p, &elf_data);
            // Update /proc/self/exe to the new image's path.  Per `proc(5)`,
            // the symlink target follows the executed program across
            // execve(2) — including the case where the caller forked from
            // another binary (posix_spawn fast path, vfork+exec).  Without
            // this update, readlink("/proc/self/exe") in the new image would
            // return the *parent's* path (or the fallback for case-C), which
            // breaks any program that derives sibling resource paths from
            // its own location (Mozilla's dependentlibs.list is the W120
            // motivating case).
            p.exe_path = Some(final_path.clone());
            // Handlers are addresses in the old image: caught signals go back
            // to the default action (POSIX.1-2017 exec).  In the same lock hold
            // as the swap, so no signal finds the new image with old handlers,
            // and a call that fails has changed nothing.
            if let Some(ss) = p.signal_state.as_mut() {
                ss.reset_caught_for_pid(pid);
            }
            p.info.cmdline = crate::proc::join_strings(&argv_owned);
            p.envp = envp_owned;
            p.auxv = result.auxv;
            // Take every descriptor marked close-on-exec out of the table;
            // the objects behind them are released below, once PROCESS_TABLE
            // is free.
            for fd_slot in p.file_descriptors.iter_mut() {
                if fd_slot.as_ref().map_or(false, |f| f.cloexec) {
                    cloexec_fds.extend(fd_slot.take());
                }
            }
        } else {
            drop(procs);
            crate::mm::tlb::note_cr3_unload(new_cr3);
            crate::proc::free_vm_space(new_vm_space);
            // Not seen by the program: this thread is parked at the end of the
            // system call (`proc::park_if_killed`).
            return -3; // ESRCH
        }
        extracted
    };

    // 2a. Release the close-on-exec descriptors.
    //
    //     Pipes, unix sockets and eventfds need their open-file-description
    //     count dropped, not just the fd slot cleared.  Without this, the
    //     canonical musl posix_spawn(3) cancel-pipe pattern hangs: the parent
    //     calls `pipe2(O_CLOEXEC)` then clones; the child execve(2) into the
    //     new image purges its CLOEXEC fds but never tells the pipe that one
    //     writer just left, so the parent's blocked `read(2)` on the other end
    //     never observes EOF (per POSIX `read(2)`: "If no process has the pipe
    //     open for writing, read() shall return 0 to indicate end-of-file").
    //
    //     No lock may be held here: dropping the last reference wakes waiters
    //     and rings the poll bell, and pollers take PROCESS_TABLE while
    //     holding the bell (`ipc::waitlist::wait_poll_event`).  It runs before
    //     the vfork parent is woken (step 5b), so the parent finds the
    //     descriptors already closed.
    for fd in cloexec_fds {
        crate::proc::release_detached_fd(&fd);
    }

    // The thread is named after the program: the one asked for, also if it is a
    // script (proc_pid_comm(5)).
    crate::proc::set_program_comm(crate::proc::current_tid(), path);

    // 3. Get kernel stack info for this thread.
    let kstack_top = {
        let tid = crate::proc::current_tid();
        let threads = crate::proc::THREAD_TABLE.lock();
        let t = threads.iter().find(|t| t.tid == tid)
            .expect("sys_exec: current thread not found");
        t.kernel_stack_base + t.kernel_stack_size
    };

    // 4. Switch to the new page table.
    //    This MUST happen before free_vm_space() so the hardware CR3 no longer
    //    references the old page tables when we free their backing frames.
    //
    //    The load is bracketed with the active-CPU bookkeeping that TLB
    //    shootdown and address-space teardown rely on, in the usual order: set
    //    the NEW bit (done in step 2, before the new space was published), write
    //    CR3, clear the OLD bit, so at least one of the two sets names this CPU
    //    at every point (see `mm::tlb`; Intel SDM Vol. 3A §4.10.5).  For a
    //    shared-VM child the old space is the parent's, which lives on: a bit
    //    left there would name a CPU that no longer runs it.
    let old_cr3 = crate::mm::vmm::get_cr3();
    unsafe { crate::mm::vmm::switch_cr3(new_cr3); }
    if old_cr3 != new_cr3 {
        crate::mm::tlb::note_cr3_unload(old_cr3);
    }

    // 4a. K2b F3 foreign-frame writer trap arm — gated on `f3-watch` and
    //     additionally guarded by the F3 module's own path-substring check
    //     against `"firefox-bin"` plus a per-boot `F3_ARM_MAX` cap.  Posts
    //     two `[F3-WATCH]` lines (one per channel: user-VA and PHYS_OFF)
    //     and arms persistent DR write-only watchpoints on the canary
    //     slot at `0x7ffffffee4c0`.  Subsequent writes from any CPU emit
    //     `[W215/DR-WATCH-FIRE] kind_tag=1|2 …` naming the writer RIP +
    //     CR3 — see `subsys/linux/f3_watch.rs` for the F3-mode → RIP map.
    //
    //     Diagnostic-only; no behavioural change to the execve path.
    //     Refs: Intel SDM Vol. 3B §17.2.4 (DR0–DR3, DR7); System V AMD64
    //     ABI §6.4 (SSP / `__stack_chk_guard`); POSIX execve(2).
    #[cfg(feature = "f3-watch")]
    crate::subsys::linux::f3_watch::arm_after_execve(
        final_path.as_str(), new_cr3, entry_rip, entry_rsp,
    );

    // 4a.bis. D16 SSP-canary PHYS_OFF channel arm.  Anchors on the
    //     deterministic backing phys `0x127114c0` observed byte-identical
    //     across 3 KVM trials post-PR #368.  Eager arm at execve time
    //     means the prologue's first store will fire on the PHYS_OFF
    //     channel without needing the user stack page to be demand-paged
    //     first.  The complementary user-VA channel is late-armed from
    //     the Linux syscall-entry hook (`subsys/linux/syscall::dispatch`).
    //
    //     Diagnostic-only; no behavioural change to the execve path.
    //     Refs: Intel SDM Vol. 3B §17.2.4 (DR0–DR3, DR7); Intel SDM
    //     Vol. 3A §4.10 (TLB / PHYS_OFF coherence); System V AMD64 ABI
    //     §3.4.1 (SSP / `__stack_chk_guard`); POSIX execve(2).
    #[cfg(feature = "d16-canary-watch")]
    crate::subsys::linux::d16_canary_watch::arm_after_execve(
        final_path.as_str(), new_cr3, entry_rip, entry_rsp,
    );

    // 4b. Reclaim the old address space now that the hardware no longer uses it.
    //     free_vm_space() walks old VMAs, decrements CoW refcounts, frees any
    //     anonymous pages whose refcount reaches zero, and releases the old PT
    //     structures (PT/PD/PDPT/PML4) back to the PMM.
    //     This is safe: we hold no locks, the new CR3 is active, and the old
    //     VmSpace is local (not referenced by any other thread or CPU).
    //
    //     For Case (C) — shared-VM child — `old_vm_space` is None.  The
    //     parent still owns the page tables we were borrowing, and the
    //     `if let` arm is skipped: we do NOT free anything.  This is the
    //     invariant that keeps vfork(2)/posix_spawn(3) safe.
    if let Some(old_space) = old_vm_space {
        crate::proc::free_vm_space(old_space);
    }

    // 5. Update kernel stack pointers for Ring 3 transitions.
    unsafe {
        crate::arch::x86_64::gdt::update_tss_rsp0(kstack_top);
        set_kernel_rsp(kstack_top);
    }

    // 5b. vfork completion: wake the blocked parent NOW.  The new mm is
    //     installed, the old one is reclaimed, the CR3 is loaded, and the
    //     kernel stack is rebound to TSS — the child is fully ready to run
    //     the new image even before we finish patching the syscall return
    //     frame below.  Waking here closes the parent-unblock latency to
    //     a few µs (vs the 500-tick safety timeout that previously masked
    //     this).  Per `vfork(2)` and the POSIX `posix_spawn(3)` contract,
    //     the parent must unblock when the child successfully installs a
    //     new image — reaching this point in execve(2) is that moment.
    wake_vfork_parent();

    // 5c. Reset the per-thread thread-exit protocol slots on the surviving
    //     thread per `execve(2)` ABI.  The new image must start with a
    //     clean `clear_child_tid` and `robust_list` slate — if it cares
    //     about either, it will re-register via `set_tid_address(2)` and
    //     `set_robust_list(2)` from its own startup code (glibc/musl
    //     `__libc_setup_tls` and the pthread bootstrap).
    //
    //     Why this matters: the calling thread's `clear_child_tid` was
    //     registered by the *previous* image against a user VA that is
    //     about to be unmapped and replaced.  If the slot survives the
    //     exec, the kernel's eventual `exit_thread` zero-store +
    //     `FUTEX_WAKE` (the CLONE_CHILD_CLEARTID protocol per
    //     `clone(2)`) would land on whatever VA the new image happens to
    //     have at that offset — under firefox-bin the worst case is
    //     BaseProfiler's `RegisteredThread::mThreadInfo` storage, where
    //     a stale zero-store produces an unrelated NULL deref far away
    //     from any exit path.  The same shape applies to
    //     `robust_list_head` / `robust_list_len` per `set_robust_list(2)`
    //     /`get_robust_list(2)`: the kernel would walk a head pointer
    //     into the new image's memory at the next exit.
    //
    //     Threat-model: CWE-672 (Operation on Resource After Expiration
    //     or Release).  Stale per-thread state surviving exec violates
    //     the `execve(2)` process-image cleanslate guarantee.
    //
    //     Note: `tls_base` / FS.base is handled separately in step 5d
    //     below; see the rationale there.  (An earlier rev of this code
    //     deferred FS.base entirely to the new image's
    //     `arch_prctl(ARCH_SET_FS, ...)`; that window proved to be a
    //     CWE-908 use-of-uninitialised-resource hazard because the old
    //     image's TCB VA had already been unmapped at step 4b.)
    exec_reset_thread_exit_slots(crate::proc::current_tid());

    // 5d. Point FS.base at the NEW image's PT_TLS TCB before SYSRETQ.
    //
    //     The previous image's FS.base still lives in the CPU's
    //     `IA32_FS_BASE` MSR (`0xC000_0100`) at this point — SYSCALL
    //     does NOT touch it (Intel SDM Vol. 2B `SYSCALL`/`SYSRETQ`).
    //     But the previous image's TLS pages are gone: step 4 swapped
    //     CR3 to the new VmSpace and step 4b called `free_vm_space()`,
    //     which decremented refcounts on the old VMAs, freed any
    //     anonymous pages whose refcount reached zero, and released
    //     the old PT structures back to the PMM (see
    //     `proc::free_vm_space`).  Leaving FS.base pointing into the
    //     freed TCB VA opens a window between the SYSRETQ into the
    //     new `_start` and the new image's first
    //     `arch_prctl(ARCH_SET_FS, ...)` (or musl's `__init_tls`)
    //     during which any TLS-relative read or write — including
    //     dynamic linker code paths, early constructors with
    //     `__thread` storage, and stack-protector epilogue checks at
    //     `%fs:0x28` (System V AMD64 ABI §6.4) — lands in
    //     uninitialised or reused physical memory at the new VA's
    //     PT_TLS template.  Empirically (sc=1171 firefox-bin gate)
    //     the read returns plausible-looking-but-residual data and
    //     the offending function (`GetThreadRegistrationTime`,
    //     mozglue BaseProfiler) faults later at
    //     `mov rbx,[r14+0x20]` with `r14 == NULL`.
    //
    //     The fix mirrors the existing FS.base setup on the initial
    //     `enter_user_mode` path (`proc/usermode.rs` — the WRMSR at
    //     the bootstrap site).  After this point FS.base names the
    //     new image's TCB; once the new image runs and issues its own
    //     `arch_prctl(ARCH_SET_FS, ...)` (or musl `__set_thread_area`
    //     under glibc-compat) the MSR is overwritten with the
    //     userspace-chosen TCB — there is no conflict.
    //
    //     Threat-model: CWE-908 (Use of Uninitialized Resource).
    //
    //     Refs:
    //       * Intel SDM Vol. 3A §3.4.4 / §3.4.4.1 (`IA32_FS_BASE` MSR,
    //         FS segment loading; SYSCALL/SYSRETQ do not modify it)
    //       * Intel SDM Vol. 2B (`SYSCALL`, `SYSRETQ`)
    //       * `execve(2)` — process-image replacement (new image's
    //         TLS template comes from PT_TLS per the ELF gABI §3.5)
    //       * `arch_prctl(2)` (ARCH_SET_FS / ARCH_GET_FS)
    //       * `clone(2)` (CLONE_SETTLS interaction)
    //       * System V AMD64 ABI §3.4.2 (Thread-Local Storage variant II)
    exec_set_thread_tls_base(crate::proc::current_tid(), entry_tls_base);
    unsafe { crate::proc::write_fs_base(entry_tls_base); }

    // 5e. The new image starts with the initial FPU/SSE/AVX state (System V
    //     AMD64 psABI §3.4.1: x87 control word 037FH, MXCSR 1F80H, vector
    //     registers cleared).  The kernel is built soft-float, so without
    //     this the old image's x87/XMM/YMM contents and control state would
    //     reach the new image's entry point intact.
    crate::proc::fpu_reset_for_exec();

    // 6. Modify the syscall return frame on the kernel stack so that when
    //    we return through syscall_entry's epilogue, SYSRETQ jumps to the
    //    new entry point with the new stack.
    //    Layout (from syscall_entry):
    //      kstack_top - 8  = RFLAGS
    //      kstack_top - 16 = RIP
    //      kstack_top - 24 = user RSP
    //      kstack_top - 32 = RCX
    //      kstack_top - 40 = R11
    //      kstack_top - 48 = RBP
    //      kstack_top - 56 = RBX
    //      kstack_top - 64 = R12
    //      kstack_top - 72 = R13
    //      kstack_top - 80 = R14
    //      kstack_top - 88 = R15
    //
    //    RIP is written to both the RIP slot and the RCX slot (and RFLAGS to
    //    both its slot and R11) so the two pairs coincide and the epilogue
    //    takes the SYSRETQ path; a fresh process image has no interrupted
    //    RCX/R11 to preserve.
    unsafe {
        *((kstack_top - 8)  as *mut u64) = 0x202;       // RFLAGS (IF set)
        *((kstack_top - 16) as *mut u64) = entry_rip;   // user RIP
        *((kstack_top - 24) as *mut u64) = entry_rsp;   // user RSP
        *((kstack_top - 32) as *mut u64) = entry_rip;   // RCX
        *((kstack_top - 40) as *mut u64) = 0x202;       // R11
        *((kstack_top - 48) as *mut u64) = 0;           // RBP
        *((kstack_top - 56) as *mut u64) = 0;           // RBX
        *((kstack_top - 64) as *mut u64) = 0;           // R12
        *((kstack_top - 72) as *mut u64) = 0;           // R13
        *((kstack_top - 80) as *mut u64) = 0;           // R14
        *((kstack_top - 88) as *mut u64) = 0;           // R15
    }

    #[cfg(feature = "test-mode")]
    audit.finish(new_cr3);

    crate::serial_println!("[SYSCALL] exec: process image replaced, returning to new entry");

    // (vfork wake already happened in step 5b above — see comment there.)

    // Return 0 — dispatch puts this in RAX. When syscall_entry does SYSRETQ,
    // it restores the modified frame and jumps to the new entry point.
    // Note: for a true exec, the return value in RAX is irrelevant because
    // the new process image doesn't expect a return value from exec.
    0
}

/// Test builds only: what one execve(2) left behind, recorded by `sys_exec`
/// itself because a context switch or the parent's next run repairs a wrong
/// active-CPU set before any other thread could look.  Kernel code is not
/// preempted, so everything between `begin` and `finish` runs on one CPU.
#[cfg(feature = "test-mode")]
pub mod exec_audit {
    use crate::ipc::waitlist::{BELL_RINGS_BY_SOURCE, PollBellSource};
    use core::sync::atomic::{AtomicBool, Ordering};

    pub static ARMED: AtomicBool = AtomicBool::new(false);
    pub static RECORDS: spin::Mutex<alloc::vec::Vec<Record>> =
        spin::Mutex::new(alloc::vec::Vec::new());

    /// The sources a close-on-exec pipe, AF_UNIX socket and eventfd ring.
    const SOURCES: [PollBellSource; 3] =
        [PollBellSource::Pipe, PollBellSource::UnixShutdown, PollBellSource::Eventfd];

    #[derive(Clone, Copy, Debug)]
    pub struct Record {
        /// The caller had borrowed its parent's address space.
        pub shared_vm: bool,
        old_cr3: u64,
        /// This CPU was in the old space's set when the exec began.
        pub old_set_before: bool,
        /// This CPU is still in the old space's set at the end.
        pub old_set_after: bool,
        /// This CPU is in the new space's set at the end.
        pub new_set_after: bool,
        /// Bell rings during the exec, in `SOURCES` order.
        pub rings: [u64; 3],
    }

    fn this_cpu_in(cr3: u64) -> bool {
        crate::mm::tlb::active_cpu_mask(cr3) >> crate::arch::x86_64::apic::cpu_index() & 1 != 0
    }

    fn rings() -> [u64; 3] {
        SOURCES.map(|s| BELL_RINGS_BY_SOURCE[s as usize].load(Ordering::Relaxed))
    }

    pub(super) fn begin(shared_vm: bool) -> Record {
        let old_cr3 = crate::mm::vmm::get_cr3();
        Record {
            shared_vm, old_cr3, old_set_before: this_cpu_in(old_cr3),
            old_set_after: false, new_set_after: false, rings: rings(),
        }
    }

    impl Record {
        pub(super) fn finish(mut self, new_cr3: u64) {
            if !ARMED.load(Ordering::Acquire) { return; }
            self.old_set_after = this_cpu_in(self.old_cr3);
            self.new_set_after = this_cpu_in(new_cr3);
            let now = rings();
            for i in 0..now.len() { self.rings[i] = now[i] - self.rings[i]; }
            RECORDS.lock().push(self);
        }
    }
}

/// Wake the vfork parent if the current thread is a vfork child.
/// Called from sys_exec() and the exit paths; see `proc::complete_vfork`.
pub fn wake_vfork_parent() {
    let tid = crate::proc::current_tid();
    let parent_tid = crate::proc::complete_vfork(&mut crate::proc::THREAD_TABLE.lock(), tid);
    if let Some(ptid) = parent_tid {
        crate::serial_println!("[VFORK] child tid={} woke parent tid={}", tid, ptid);
    }
}

/// Reset the per-thread thread-exit protocol slots on `execve(2)`.
///
/// Per `execve(2)`, the new image starts with no `CLONE_CHILD_CLEARTID`
/// address registered and no robust-futex list; if the new image cares
/// about either it will re-register via `set_tid_address(2)` and
/// `set_robust_list(2)` from its own startup code (glibc/musl pthread
/// bootstrap).  Carrying the old image's values across exec would let a
/// later `exit_thread` zero-store + `FUTEX_WAKE` (the
/// `CLONE_CHILD_CLEARTID` protocol per `clone(2)`) land on whatever VA
/// the new image happens to have at that offset — under firefox-bin the
/// worst case is BaseProfiler's `RegisteredThread::mThreadInfo` storage,
/// where a stale zero-store produces an unrelated NULL deref far away
/// from any exit path.  The robust-list head/len fields have the same
/// shape per `set_robust_list(2)`/`get_robust_list(2)`: the kernel would
/// walk a stale head pointer at the next exit.
///
/// Threat-model: CWE-672 (Operation on Resource After Expiration or
/// Release).  Stale per-thread state surviving exec violates the
/// `execve(2)` process-image cleanslate guarantee.
///
/// Called by `sys_exec` (post-image-install, pre-SYSRET-frame-rewrite)
/// and by the `execve(2)` ABI test in `test_runner.rs`.
pub(crate) fn exec_reset_thread_exit_slots(tid: crate::proc::Tid) {
    let mut threads = crate::proc::THREAD_TABLE.lock();
    if let Some(t) = threads.iter_mut().find(|t| t.tid == tid) {
        t.clear_child_tid  = 0;
        t.robust_list_head = 0;
        t.robust_list_len  = 0;
    }
}

/// Point the surviving thread's `tls_base` (and, via the companion
/// `proc::write_fs_base` call at the `sys_exec` site, the CPU's
/// `IA32_FS_BASE` MSR) at the new image's PT_TLS TCB virtual address.
///
/// Required to satisfy the `execve(2)` cleanslate contract: SYSCALL on
/// x86-64 does not touch FS.base (Intel SDM Vol. 2B `SYSCALL` /
/// `SYSRETQ`), so without this, SYSRETQ would return into the new
/// image's `_start` with the **previous** image's FS.base loaded — and
/// that VA's backing pages were freed at the prior `free_vm_space`
/// step.  The first TLS-relative load (`%fs:0x28` stack-protector
/// canary, ELF `.tdata` access, dynamic linker `_dl_*` thread-local,
/// or musl `__init_tls` self-check) would read uninitialised or
/// reused physical memory.
///
/// `new_tls_base` is `result.tls_base` from `proc::elf::load_elf_*`:
/// the TCB self-pointer VA computed during PT_TLS layout, or `0` for
/// a static binary with no PT_TLS.  When `0`, the helper still stores
/// the value and the caller still WRMSRs `0` — mirroring the
/// unconditional write at the initial `enter_user_mode` site so
/// CLONE_VM children with no TLS explicitly zero the CPU MSR rather
/// than inheriting a stale ancestor value.
///
/// Threat-model: CWE-908 (Use of Uninitialized Resource) — without
/// this, the kernel returns to user mode with FS.base pointing into
/// memory that was just freed.
///
/// Refs:
///   * Intel SDM Vol. 3A §3.4.4 / §3.4.4.1 — IA32_FS_BASE MSR
///   * Intel SDM Vol. 2B — SYSCALL/SYSRETQ (no MSR side effects)
///   * `execve(2)` — process-image replacement
///   * `arch_prctl(2)` — ARCH_SET_FS / ARCH_GET_FS
///   * `clone(2)` — CLONE_SETTLS
///   * System V AMD64 ABI §3.4.2 / §6.4 — TLS variant II, stack
///     protector at `%fs:0x28`
///   * ELF gABI §3.5 — Thread-local storage
pub(crate) fn exec_set_thread_tls_base(tid: crate::proc::Tid, new_tls_base: u64) {
    let mut threads = crate::proc::THREAD_TABLE.lock();
    if let Some(t) = threads.iter_mut().find(|t| t.tid == tid) {
        t.tls_base = new_tls_base;
    }
}

/// Kernel-callable exec: load and run an ELF binary from the VFS.
///
/// This is called from the kernel shell for `exec` commands. Unlike the
/// syscall version, this blocks until the process exits (cooperative).
pub fn kernel_exec(path: &str) -> Result<crate::proc::Pid, i64> {
    crate::serial_println!("[EXEC] Loading '{}'...", path);

    let elf_data = match crate::vfs::read_file(path) {
        Ok(data) => data,
        Err(e) => {
            crate::serial_println!("[EXEC] File not found: {:?}", e);
            return Err(crate::subsys::linux::errno::vfs_err(e));
        }
    };

    if !crate::proc::elf::is_elf(&elf_data) {
        crate::serial_println!("[EXEC] Not an ELF binary");
        return Err(-8);
    }

    match crate::proc::usermode::create_user_process(path, &elf_data) {
        Ok(pid) => {
            crate::serial_println!("[EXEC] Process PID {} created, scheduling...", pid);
            // Yield to let the new process run.
            crate::sched::yield_cpu();
            Ok(pid)
        }
        Err(e) => {
            crate::serial_println!("[EXEC] ELF load failed: {:?}", e);
            Err(-22)
        }
    }
}

// ===== fork() Implementation ================================================

/// Fork the current process.
///
/// Creates a new process that is a copy of the current one. Both processes
/// share the same address space (since we use a single page table currently).
///
/// Returns:
/// - In parent: child PID (> 0)
/// - In child: 0
/// - On error: negative errno
///
/// Note: Since AstryxOS currently uses a single shared address space (one CR3),
/// fork creates a new process + thread that shares the same code/data pages.
/// This is similar to vfork() semantics — the child should call exec() promptly.
pub(crate) fn sys_fork() -> i64 {
    sys_fork_impl(0, 0)
}

/// Fork implementation shared by sys_fork() (syscall 57) and clone()-style fork (syscall 56).
/// `clone_flags` and `child_tidptr` are only used when called from clone() or clone3().
pub(crate) fn sys_fork_impl(clone_flags: u64, child_tidptr: u64) -> i64 {
    const CLONE_CHILD_SETTID: u64 = 0x01000000;
    const CLONE_CHILD_CLEARTID: u64 = 0x00200000;
    const CLONE_CLEAR_SIGHAND: u64 = 0x1_0000_0000; // clone3(2) only

    let parent_pid = crate::proc::current_pid_lockless();
    let parent_tid = crate::proc::current_tid();

    // Capture the parent's registers from the syscall entry frame BEFORE
    // fork_process() takes THREAD_TABLE lock (which changes the frame context).
    let parent_regs = match read_fork_user_regs() {
        Some(r) => r,
        None => return -11, // EAGAIN
    };

    crate::serial_println!("[SYSCALL] fork() from PID {} TID {}", parent_pid, parent_tid);

    // Create a new process (child) with a new PID and thread.
    match crate::proc::fork_process(parent_pid, parent_tid, &parent_regs) {
        Some((child_pid, child_tid)) => {
            crate::serial_println!("[SYSCALL] fork: child PID {} created", child_pid);

            // CLONE_CHILD_SETTID: write child TID to child_tidptr in child's address space.
            // Since child shares physical pages with parent (CoW, not yet written), writing
            // through the child's CR3 is equivalent to writing to the shared physical page.
            if clone_flags & CLONE_CHILD_SETTID != 0 && child_tidptr != 0 {
                let child_cr3 = crate::proc::get_process_cr3(child_pid).unwrap_or(0);
                if child_cr3 != 0 {
                    write_u32_to_user(child_cr3, child_tidptr, child_tid as u32);
                    crate::serial_println!("[FORK] CLONE_CHILD_SETTID: wrote tid={} to {:#x}", child_tid, child_tidptr);
                }
            }

            // CLONE_CHILD_CLEARTID: store child_tidptr in thread so exit() can futex-wake it.
            if clone_flags & CLONE_CHILD_CLEARTID != 0 && child_tidptr != 0 {
                crate::proc::set_clear_child_tid(child_pid, child_tid, child_tidptr);
            }

            if clone_flags & CLONE_CLEAR_SIGHAND != 0 {
                crate::proc::clear_sighand(child_pid);
            }

            // Now that fork_user_regs are written, unblock the child so the scheduler
            // can pick it up.  The child was created Blocked to prevent an AP from
            // scheduling it before its register state was initialised.
            crate::proc::unblock_process(child_pid);

            child_pid as i64 // Return child PID to parent
        }
        None => {
            crate::serial_println!("[SYSCALL] fork: failed to create child");
            -12 // ENOMEM
        }
    }
}

/// Write a 32-bit value to a virtual address in the CURRENT process's page tables.
/// Used for CLONE_CHILD_SETTID / CLONE_PARENT_SETTID in the clone3 thread path
/// (CLONE_VM: parent and child share address space → same CR3).
pub(crate) unsafe fn write_u32_to_user_current(vaddr: u64, val: u32) {
    let cr3 = crate::mm::vmm::get_cr3();
    write_u32_to_user(cr3, vaddr, val);
}

/// Public wrapper for CLONE_CHILD_CLEARTID in exit path (proc/mod.rs).
pub fn write_u32_to_user_pub(cr3: u64, vaddr: u64, val: u32) {
    write_u32_to_user(cr3, vaddr, val);
}

/// Drain all FUTEX_WAITERS entries belonging to `pid`.
///
/// Called from `proc::exit_group` (and its synchronous-fault callers) once
/// every thread of the dying process has been marked `Dead`.  The dead
/// threads are already unschedulable, but leaving their TIDs in the wait
/// queue would:
///   1. Poison diagnostics — `kdb futex` and the `[FUTEX_WAKE_EXIT]` trace
///      would show ghost waiters that can never be woken.
///   2. Cause future `futex_wake` calls on the same `(pid, uaddr)` key
///      (possible if a future PID-reuse occurs before the key is GC'd) to
///      attempt to wake threads that no longer exist.
///
/// Per futex(2) NOTES: "If a process exits while threads of that process
/// are blocked on a futex, those threads are woken (with a wake-up
/// indicating the futex is in an inconsistent state)."  We achieve the
/// equivalent here: the threads themselves are already Dead, so we just
/// clean up the queue keyed by `(pid, _)`.
pub fn futex_drain_pid(pid: u64) {
    let mut waiters = FUTEX_WAITERS.lock();
    // Drain the dying process's PRIVATE `(pid, _)` buckets.
    let dead_keys: alloc::vec::Vec<(u64, u64)> = waiters
        .keys()
        .filter(|&&(p, _)| p == pid && p != FUTEX_SHARED_NS)
        .copied()
        .collect();
    for key in dead_keys {
        waiters.remove(&key);
    }
    // Also evict this process's TIDs from the pid-independent PROCESS_SHARED
    // buckets `(FUTEX_SHARED_NS, phys)`.  A thread parked on a cross-process
    // shared futex is keyed by the physical word, not by pid, so the `(pid, _)`
    // sweep above cannot reach it.  Leaving a stale Dead TID there is NOT inert:
    // a later `nr=1` shared wake (a `CrossProcessMutex` unlock /
    // `pthread_cond_signal`) would pop the Dead TID, spend its one wake slot on
    // it (it stays Dead), and never reach the LIVE cross-process waiter behind
    // it — the exact permanent lost-wake this futex-key work closes.  Reachable
    // in practice because the OOM killer can terminate a process mid-shared-wait.
    // Collect the process's TIDs (its threads are all marked Dead by exit_group
    // before this runs and are still present in THREAD_TABLE) and remove them
    // from every shared bucket.  Lock order: FUTEX_WAITERS → THREAD_TABLE (the
    // established kernel order; the exit_group caller holds no lock here).
    {
        let dying_tids: alloc::vec::Vec<u64> = {
            let threads = crate::proc::THREAD_TABLE.lock();
            threads.iter().filter(|t| t.pid == pid).map(|t| t.tid).collect()
        };
        if !dying_tids.is_empty() {
            let shared_keys: alloc::vec::Vec<FutexKey> = waiters
                .range((FUTEX_SHARED_NS, u64::MIN)..=(FUTEX_SHARED_NS, u64::MAX))
                .map(|(&k, _)| k)
                .collect();
            for key in shared_keys {
                if let Some(list) = waiters.get_mut(&key) {
                    list.retain(|t| !dying_tids.contains(t));
                    if list.is_empty() {
                        waiters.remove(&key);
                    }
                }
            }
        }
    }
    // Drain any lingering requeue-destination records for this pid so a
    // PID-reuse cannot inherit a stale `(pid, tid) → uaddr2` mapping.  Same
    // FUTEX_WAITERS → FUTEX_REQUEUE_DEST lock order as the requeue/WAIT paths.
    let mut dest = FUTEX_REQUEUE_DEST.lock();
    let dead_dest: alloc::vec::Vec<(u64, u64)> = dest
        .keys()
        .filter(|&&(p, _)| p == pid)
        .copied()
        .collect();
    for key in dead_dest {
        dest.remove(&key);
    }
}

/// Wake futex waiters from the exit path (CLONE_CHILD_CLEARTID).
/// This is called from proc::exit_thread when a thread with clear_child_tid exits.
///
/// The `clear_child_tid` word is always process-local (a joining thread parks on
/// it with a PROCESS_PRIVATE futex per set_tid_address(2)), so this path keys by
/// the private `(pid, uaddr)` bucket and never needs the shared physical key.
pub fn futex_wake_for_exit(pid: u64, uaddr: u64, max_wake: u64) {
    #[cfg(feature = "firefox-test-core")]
    let key_present;
    let tids_to_wake: alloc::vec::Vec<u64> = {
        let mut waiters = FUTEX_WAITERS.lock();
        #[cfg(feature = "firefox-test-core")]
        {
            key_present = waiters.contains_key(&(pid, uaddr));
        }
        if let Some(list) = waiters.get_mut(&(pid, uaddr)) {
            let mut result = alloc::vec::Vec::new();
            let mut woken = 0u64;
            while !list.is_empty() && woken < max_wake {
                result.push(list.remove(0));
                woken += 1;
            }
            if list.is_empty() {
                waiters.remove(&(pid, uaddr));
            }
            result
        } else {
            alloc::vec::Vec::new()
        }
    };
    #[cfg(feature = "firefox-test-trace")]
    {
        // Snapshot remaining keys for diagnosis if our lookup missed.
        let waiters = FUTEX_WAITERS.lock();
        let other_keys: alloc::vec::Vec<(u64, u64)> = waiters
            .keys()
            .filter(|&&(p, _)| p == pid)
            .copied()
            .collect();
        crate::serial_println!(
            "[FUTEX_WAKE_EXIT] pid={} uaddr={:#x} key_present={} woken={:?} remaining_pid_keys={:?}",
            pid, uaddr, key_present, tids_to_wake, other_keys
        );
    }
    // Wake the threads (no lock held).
    let mut threads = crate::proc::THREAD_TABLE.lock();
    for wake_tid in tids_to_wake {
        if let Some(t) = threads.iter_mut().find(|t| t.tid == wake_tid) {
            if t.state == crate::proc::ThreadState::Blocked {
                t.state = crate::proc::ThreadState::Ready;
            }
        }
    }
}

/// Write a 32-bit value to a virtual address through the given CR3's page tables.
///
/// Used for CLONE_CHILD_SETTID and — critically — for CLONE_CHILD_CLEARTID on
/// the thread-exit path (`proc::exit_thread`).  Per clone(2)
/// `CLONE_CHILD_CLEARTID` and `set_tid_address(2)`, the kernel must zero the
/// `clear_child_tid` word in the *dying thread's* address space and then
/// futex-wake any waiter — this is how a surviving thread that parked on that
/// word (e.g. via a `while (*addr == val) futex(FUTEX_WAIT, …)` loop) learns the
/// thread has gone.  If the write is dropped, the woken waiter re-reads the old
/// value and re-parks forever (POSIX futex(2) semantics: a wake without the
/// guarded value actually changing is a spurious wake the waiter ignores).
///
/// The target word is not guaranteed to be backed by a present, writable PTE at
/// exit time: the page may be lazily demand-paged (never touched in this CR3),
/// or present-but-read-only after a copy-on-write fork.  Silently skipping the
/// write in those cases is the bug this function guards against.  We therefore
/// resolve the page the same way a hardware write fault would — demand-fault an
/// anonymous page in, or break COW — before performing the store, mirroring the
/// page-fault handler's anonymous/COW install logic (Intel SDM Vol. 3A §4.10.5,
/// §8.2.3 for the ordering used around the install).
pub(crate) fn write_u32_to_user(cr3: u64, vaddr: u64, val: u32) {
    const PHYS_OFF: u64 = 0xFFFF_8000_0000_0000;
    use crate::mm::vmm::{read_pte, ADDR_MASK, PAGE_PRESENT, PAGE_WRITABLE};

    let mut pte = read_pte(cr3, vaddr);

    // Slow path: the PTE is non-present (lazily demand-paged) or present but
    // not writable (copy-on-write).  Resolve it through the owning VmSpace so
    // the store below always lands on the exact frame the surviving thread
    // reads.  On any unrecoverable condition (no VMA, non-writable VMA, OOM)
    // `resolve_user_write_page` returns false and we fall through without
    // writing — the same observable outcome as the historical no-op, but only
    // for genuinely-unmapped targets rather than every lazily-paged one.
    if pte & PAGE_PRESENT == 0 || pte & PAGE_WRITABLE == 0 {
        if !resolve_user_write_page(cr3, vaddr) {
            return;
        }
        pte = read_pte(cr3, vaddr);
        // If resolution still did not leave us a present, writable PTE, abort
        // rather than write through a stale/RO translation.
        if pte & PAGE_PRESENT == 0 || pte & PAGE_WRITABLE == 0 {
            return;
        }
    }

    let phys = (pte & ADDR_MASK) + (vaddr & 0xFFF);
    // W215 axis-B probe: check if the resolved phys page is cache-resident.
    // This writer hits via PHYS_OFF direct map, bypassing user-PTE permission
    // bits — a candidate W215 corruption path.
    #[cfg(feature = "firefox-test-core")]
    {
        let phys_page = phys & !0xFFFu64;
        if let Some(key) = crate::mm::cache::is_phys_in_cache(phys_page) {
            use core::sync::atomic::Ordering;
            crate::mm::w215_diag::CLEARTID_OVER_CACHE.fetch_add(1, Ordering::Relaxed);
            // Per-writer first-line gate handled internally by the
            // `probe` helper; we replicate that here because we already
            // have the phys/key in hand and don't want to re-walk.
            static FIRST: core::sync::atomic::AtomicBool =
                core::sync::atomic::AtomicBool::new(false);
            if !FIRST.swap(true, Ordering::Relaxed) {
                let pid = crate::proc::current_pid_lockless();
                crate::serial_println!(
                    "[H_W/clear-tid] pid={} vaddr={:#x} phys={:#x} key=({},{:#x},{:#x})",
                    pid, vaddr, phys_page, key.0, key.1, key.2,
                );
            }
        }
    }
    // GATE-A (2026-05-30) — observability-only: if this u32 store lands in the
    // main-stack TOP window (where the argc/argv/envp/auxv block lives), record
    // the kernel-direct-map write with its writer-RIP BEFORE the store mutates
    // the slot.  CLONE_CHILD_CLEARTID writes `0`; if `clear_child_tid` ever
    // points at (or aliases) a non-zero argv pointer slot, this names the
    // out-of-band argv-zeroing writer.  No-op (≤1 cmp+branch) for the
    // overwhelming common case where `vaddr` is a libc `.bss`/`.data` word
    // outside the TOP window — the hot CLEARTID path is untouched.
    #[cfg(feature = "stack-prov")]
    crate::mm::stack_prov::record_top_window_write_cr3(
        vaddr, val as u64, cr3, crate::mm::stack_prov::SITE_CLEARTID,
    );
    unsafe {
        core::ptr::write_volatile((PHYS_OFF + phys) as *mut u32, val);
    }
    // Publish the store before any subsequent futex wake.  The dying thread's
    // CLEARTID write is the userspace unlock the surviving waiter is parked on
    // (clone(2) CLONE_CHILD_CLEARTID); the waiter re-checks `*addr == val`
    // after being woken (POSIX futex(2)), so the zero must be globally visible
    // before `futex_wake_for_exit` runs or the waiter re-parks.  A release
    // fence orders this store ahead of the wake's queue mutation (Intel SDM
    // Vol. 3A §8.2.2 — stores are not reordered with older stores, but the
    // fence also forbids the compiler from sinking the write past the wake).
    core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
}

/// Demand-fault (or COW-break) the user page containing `vaddr` in the address
/// space identified by `cr3`, so a subsequent direct write through the PHYS_OFF
/// direct map lands on a present, writable, process-private frame.
///
/// This is the non-interrupt-context analogue of the write-fault arms of
/// `arch::x86_64::idt::handle_page_fault`: it is invoked from the thread-exit
/// path (`write_u32_to_user` → CLONE_CHILD_CLEARTID) where no real `#PF` will
/// be taken because the write goes through the kernel direct map rather than
/// the user PTE.  It reproduces only the two arms reachable for a
/// `clear_child_tid` target — which musl/glibc guarantee is a writable libc
/// global (anonymous `.bss`/`.data`) or a COW page after fork:
///
///   * **not-present + writable anonymous VMA** → allocate a zeroed frame and
///     install it RW|User (clone(2) guarantees the word is mapped; an unwritten
///     `.bss`/lock word reads as zero, which is the correct content).
///   * **present + read-only COW** → if the frame is shared (`refcount > 1`)
///     copy it to a private frame, else flip the existing frame writable;
///     shoot down stale read-only TLB entries on sibling CPUs.
///
/// # Concurrency (CLONE_VM shared CR3)
///
/// `exit_thread` runs fully concurrently with a sibling thread's genuine
/// hardware write-`#PF` on the *identical* VA (CLONE_VM/vfork threads share one
/// CR3 across logical processors — clone(2)).  Both would resolve the same
/// page.  Every install here therefore goes through the SAME CAS-guarded
/// primitives the `#PF` handler uses — `map_page_in_cow_if_unchanged` (Arm A)
/// and `map_page_in_if_absent` (Arm B) — which install only if the leaf PTE
/// still holds the value the arm's decision was based on.  A sibling that
/// resolved first wins; this side observes the guard's `false` return, frees
/// its now-redundant frame (undoing any refcount it set, so the frame frees at
/// share-count 0), leaves the winner's frame accounting untouched, and retries.
/// `page_ref_dec(old_phys)` in the shared-copy arm happens ONLY after a
/// successful CAS install — never speculatively — so the decrement is always
/// exactly the single live-PTE transition this break performed.  Without this,
/// an unconditional install/dec races the `#PF` CoW arm: a double-dec can drop
/// a frame a fork sibling still maps to refcount 0 while live, and a blind
/// overwrite can replace the sibling's published PTE (losing its writes,
/// leaking its frame) — the refcount-invisible-alias class this guards against.
///
/// Returns `true` if the page is now present and writable, `false` for any
/// unrecoverable case (no covering VMA, a non-writable VMA, OOM) — in which
/// case the caller declines the write, preserving the historical no-op outcome
/// but only for genuinely-unresolvable targets.
///
/// Locking: takes `PROCESS_TABLE` only in short snapshot critical sections and
/// drops it before the install primitives (which take the per-CR3 `mm_sem` in
/// read mode via the shootdown-draining acquire).  It is called from
/// `exit_thread` with no table lock held, so no lock-order inversion is
/// introduced.  Cite Intel SDM Vol. 3A §4.10.4.3 (optional invalidation),
/// §4.10.5 (TLB/paging-structure caches) and §8.2.3 (memory-ordering of stores).
/// Test-only injection seam for `resolve_user_write_page` (test-mode builds).
///
/// A unit test can install a callback that fires once inside the shared-copy
/// arm — after the private frame is allocated + refcounted, before the CAS
/// install — to flip the PTE out from under the call (simulating a sibling
/// CPU's `#PF` CoW-break winning the race) and thereby drive the PRODUCTION
/// CAS-loss / back-out / retry branch end-to-end.  Compiled out of every
/// shipping build.
#[cfg(feature = "test-mode")]
pub(crate) mod cleartid_cow_test_hook {
    use core::sync::atomic::{AtomicUsize, Ordering};
    static HOOK: AtomicUsize = AtomicUsize::new(0);

    /// Install a `fn(cr3, page_addr, new_phys)` fired before the shared-arm CAS.
    pub fn set(f: fn(u64, u64, u64)) {
        HOOK.store(f as usize, Ordering::SeqCst);
    }
    /// Remove the callback (subsequent resolves run unmodified).
    pub fn clear() {
        HOOK.store(0, Ordering::SeqCst);
    }
    pub(super) fn fire(cr3: u64, page_addr: u64, new_phys: u64) {
        let f = HOOK.load(Ordering::SeqCst);
        if f != 0 {
            let g: fn(u64, u64, u64) = unsafe { core::mem::transmute(f) };
            g(cr3, page_addr, new_phys);
        }
    }
}

/// Pre-fault a **user** destination range so that a kernel-mediated bulk copy
/// into it cannot take a ring-0 page fault the kernel is unable to recover
/// from.
///
/// Returns the number of bytes at the FRONT of `[base, base + len)` that are
/// now backed by a present, writable user translation: `len` when the whole
/// range resolved, a smaller value (possibly `0`) when resolution failed at
/// some page.  Resolution is page-granular and the returned count is clamped to
/// the requested range, so a caller may copy exactly that many bytes and stop.
///
/// # Why this is needed
///
/// A demand-paged user buffer is legitimately not-present on first touch, and
/// the normal resolution is the page-fault handler itself, which services a
/// ring-0 fault on a user address exactly as it does a ring-3 one.  That works
/// — right up until the handler *cannot* resolve the fault; the dominant cause
/// is a frame allocator with nothing left to hand out.  At that point the two
/// privilege levels diverge sharply: a ring-3 fault costs one process
/// (SIGSEGV), whereas a ring-0 fault has nowhere to return to, because this
/// tree has no exception-table / fault-fixup mechanism, and so it takes the
/// machine down with a bugcheck.
///
/// Resolving the destination up-front converts exactly that failure from an
/// unrecoverable ring-0 fault into an ordinary `false` return the caller can
/// render as a short count or an error.  The frame allocation still has to
/// happen — this is not an optimisation and buys no work back — it simply
/// happens somewhere the failure is *representable*.
///
/// # What it does NOT do
///
/// This narrows the window; it does not close it.  Between resolving a page
/// here and the copy touching it, a sibling thread sharing the address space
/// can unmap it or drop its write permission — an ordinary `munmap`/`mprotect`
/// in another thread is enough, no adversarial intent required — and the copy
/// then takes the very fault this helper exists to avoid.  No check performed
/// at one instant can observe a change that happens at the next; closing the
/// residue requires re-validating at the moment of access, which is what an
/// exception table provides and what this kernel still lacks.
///
/// Callers must therefore treat this as hardening, not as a guarantee, and
/// must still be correct if the copy faults anyway.
pub(crate) fn preflight_user_write_range(cr3: u64, base: u64, len: usize) -> usize {
    let end = base.saturating_add(len as u64);
    let mut va = crate::mm::vma::page_align_down(base);
    let mut resolved = 0usize;
    while va < end {
        if !resolve_user_write_page(cr3, va) {
            break;
        }
        let page_end = va.saturating_add(crate::mm::pmm::PAGE_SIZE as u64);
        resolved = core::cmp::min(end, page_end).saturating_sub(base) as usize;
        va = page_end;
    }
    resolved
}

/// True when this CPU must not attempt a user-write pre-flight: the resolver
/// acquires `PROCESS_TABLE`, so calling it from a context that already owns the
/// table would self-deadlock.  Callers fail open — skipping the pre-flight is
/// exactly the behaviour that predates it, so the guard can only forgo the
/// hardening, never introduce a new failure mode.
pub(crate) fn preflight_would_deadlock() -> bool {
    crate::proc::process_table_held_here()
}

pub(crate) fn resolve_user_write_page(cr3: u64, vaddr: u64) -> bool {
    use crate::mm::vmm::{
        read_pte, ADDR_MASK, PAGE_PRESENT, PAGE_WRITABLE, PAGE_USER,
    };
    const PHYS_OFF: u64 = 0xFFFF_8000_0000_0000;
    let page_addr = crate::mm::vma::page_align_down(vaddr);

    // Bounded resolve-and-retry.  Every install below is CAS-guarded: it takes
    // effect only if the leaf PTE still holds the value the arm's decision was
    // based on, so a sibling CPU's genuine hardware `#PF` on the SAME VA
    // (CLONE_VM threads share one CR3 across logical processors — clone(2)) can
    // never be clobbered.  On such a loss the guard writes nothing and the PTE
    // is already resolved by the winner; we drop any redundant frame and retry.
    //
    // Convergence / why MAX_ATTEMPTS == 4 suffices: every retry is triggered by
    // a concurrent winner, and each winner's transition is monotone toward
    // "present + writable": a sibling `#PF` CoW-break or anon-fault installs a
    // present (usually writable) PTE, so the immediately-following iteration's
    // Arm-A `writable` check returns `true`; a fork-race refusal in the
    // sole-owner arm leaves the PTE present+RO but raises the refcount, so the
    // next pass takes the shared-copy arm and its CAS then wins deterministically
    // (fork does not move the frame, so `expected == old_phys` still holds).
    // Thus at most one productive retry per racing CPU; with the dual-core
    // ceiling that is ≤3 iterations, and 4 gives margin.  On the (practically
    // unreachable) exhaustion the loop falls through to the truthful current-
    // state re-read below and the caller declines the store — per clone(2)
    // CLONE_CHILD_CLEARTID / set_tid_address(2) that drops the clear+wake, which
    // can strand a `pthread_join` waiter, so the bound is deliberately generous
    // rather than minimal; it is never hit outside adversarial same-VA churn.
    const MAX_ATTEMPTS: u32 = 4;
    for _ in 0..MAX_ATTEMPTS {
        let pte = read_pte(cr3, page_addr);

        // ── Arm A: present-but-read-only — break copy-on-write ──────────────
        if pte & PAGE_PRESENT != 0 {
            if pte & PAGE_WRITABLE != 0 {
                return true; // already writable (possibly a sibling just did it)
            }
            // Confirm the VMA actually permits writes before breaking COW; a
            // genuinely read-only mapping (e.g. a const .rodata word) must not
            // be promoted — that would be a real protection error.
            let writable_vma = {
                let procs = crate::proc::PROCESS_TABLE.lock();
                procs.iter()
                    .find(|p| p.cr3 == cr3)
                    .and_then(|p| p.vm_space.as_ref())
                    .and_then(|vs| vs.find_vma(page_addr))
                    .map(|vma| vma.prot & crate::mm::vma::PROT_WRITE != 0)
                    .unwrap_or(false)
            };
            if !writable_vma {
                return false;
            }
            let old_phys = pte & ADDR_MASK;
            let flags = (pte & !ADDR_MASK) | PAGE_PRESENT | PAGE_WRITABLE | PAGE_USER;

            if crate::mm::refcount::page_ref_count(old_phys) > 1 {
                // Shared frame — copy to a private one, then install ONLY if the
                // leaf PTE still maps old_phys.  This mirrors the hardware
                // write-fault CoW arm in `handle_page_fault` exactly: on a
                // shared CR3 a sibling CPU can CoW-break the same VA
                // concurrently; an unconditional install would overwrite its
                // freshly-published private PTE with a second private frame (one
                // VA, two frames — a silent lost cross-CPU store) and double-dec
                // old_phys (dropping a frame a fork sibling still maps).
                //
                // The inverse stale read (refcount sampled >1 here but dropped to
                // 1 before the CAS, e.g. a sibling exited) is benign: we make an
                // unnecessary private copy, but copying is correct for ANY
                // refcount, so no invariant is violated — only the dangerous
                // 1→2 direction (handled by the sole-owner arm below) can corrupt.
                let new_phys = match crate::mm::pmm::alloc_page() {
                    Some(p) => p,
                    None => return false,
                };
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        (PHYS_OFF + old_phys) as *const u8,
                        (PHYS_OFF + new_phys) as *mut u8,
                        crate::mm::pmm::PAGE_SIZE,
                    );
                }
                // Mark the private copy before publishing so a concurrent
                // faulter that observes the installed PTE never sees a
                // 0-refcount frame.
                crate::mm::refcount::page_ref_set(new_phys, 1);
                // Test-only seam (test-mode builds): lets a unit test flip the
                // PTE out from under this call — simulating a sibling CPU's #PF
                // CoW-break winning the race — to drive the PRODUCTION CAS-loss
                // back-out branch below end-to-end.  No-op / zero-cost in every
                // shipping build.
                #[cfg(feature = "test-mode")]
                cleartid_cow_test_hook::fire(cr3, page_addr, new_phys);
                // Break-before-make, identical to the hardware write-fault CoW
                // arm: clear the leaf, invalidate the old translation on every
                // CPU, then publish — and release the old frame's reference only
                // afterwards.  Publishing first would let one CPU cache the new
                // frame while another still held the old one, and releasing the
                // reference first would let a concurrent munmap or exit on the
                // other side of the fork take old_phys's count to zero and
                // recycle it while this address space could still reach it
                // through a cached entry (Intel SDM Vol. 3A §4.10.4.3).
                //
                // The lock context here differs from the `#PF` caller and is
                // worth stating.  This runs on the CLONE_CHILD_CLEARTID
                // thread-exit path, and whether interrupts are enabled for it
                // depends on how the exiting thread entered the kernel:
                //
                //   * SYSCALL — `IA32_FMASK` clears IF at the transition (Intel
                //     SDM Vol. 3A §5.8.8), but the entry stub re-enables it with
                //     `sti` once it is on the kernel stack, so IF=1 here.
                //   * INT 0x80 / INT 0x2E — both vectors are installed as 64-bit
                //     **interrupt** gates (type 0xE), and an interrupt gate
                //     clears IF on entry where a trap gate does not (Intel SDM
                //     Vol. 3A §6.12.1.2).  Neither stub issues `sti`, so the
                //     whole kernel-side call runs with IF=0.
                //
                // On those two gates the draining acquire inside
                // `cow_break_if_unchanged` is therefore **load-bearing**, not
                // merely superset-safe: with IF=0 a plain spin for `mm_sem`
                // could never acknowledge a peer's shootdown IPI, so a peer
                // waiting on our acknowledgement while holding the lock we spin
                // for would wedge both CPUs.  Draining while spinning is what
                // breaks that cycle — the same reason the `#PF` caller needs it.
                //
                // No lock is held across the call: the `PROCESS_TABLE` borrow
                // taken for the VMA check above is scoped and already released,
                // and `mm_sem` is not held on this path — `free_process_memory`,
                // the one `mm_sem.write()` holder on thread exit, has returned
                // well before the CLEARTID store is attempted.
                match crate::mm::vmm::cow_break_if_unchanged(
                    cr3, page_addr, new_phys, flags, old_phys, None,
                ) {
                    crate::mm::vmm::CowBreak::Installed { .. } => {
                        // Won: release this address space's reference to
                        // old_phys — and ONLY now, after the break flush has
                        // completed, never before, so the dec is exactly the
                        // single live-PTE transition this break performed.
                        let _ = crate::mm::refcount::page_ref_dec(old_phys);
                        return true;
                    }
                    crate::mm::vmm::CowBreak::Lost => {
                        // Lost: a sibling CoW-broke this VA first and published
                        // its own private frame.  Drop our redundant copy (undo
                        // the ref we set, 1→0, so free_page's share-count==0
                        // invariant holds) and leave old_phys's count UNTOUCHED —
                        // the sibling's install already accounted for removing
                        // the old mapping.  Nothing was written and no shootdown
                        // was issued.  Retry: the PTE is now present+writable and
                        // the next pass returns true.
                        let _ = crate::mm::refcount::page_ref_dec(new_phys);
                        crate::mm::pmm::free_page(new_phys);
                        continue;
                    }
                }
            }

            // Sole owner (refcount sampled == 1) — flip writable in place.  The
            // refcount was sampled WITHOUT a lock, so a concurrent `fork()`
            // (`clone_for_fork`, under `mm_sem.write()`) can raise old_phys's
            // share-count 1→2 and mirror a read-only child PTE — WITHOUT moving
            // the frame — between that sample and this install.  A phys-only CAS
            // is blind to it and would flip a now-fork-shared frame writable (a
            // silent CoW violation).  `flip_writable_if_sole_owner` therefore
            // re-validates `pte_share_count <= 1` atomically under `VMM_LOCK`,
            // where the held `mm_sem` read lock excludes the fork's `mm_sem`
            // write walk (the W216 invariant).  On refusal — the frame is now
            // fork-shared, or the PTE was remapped — retry: the top-of-loop
            // re-samples the refcount and takes the shared-copy arm (correct for
            // any refcount).  Same phys ⇒ no refcount change on success.
            if crate::mm::vmm::flip_writable_if_sole_owner(
                cr3, page_addr, old_phys, flags,
            ) {
                crate::mm::tlb::shootdown_page(cr3, page_addr);
                return true;
            }
            continue;
        }

        // ── Arm B: not present — demand-fault an anonymous frame ────────────
        // Look up the covering VMA and require it to be writable (a
        // clear_child_tid target is always a writable libc global per clone(2)).
        // We install a zeroed RW|User frame; for an untouched .bss/lock word
        // zero IS the correct file/anon content, and the caller immediately
        // overwrites it with the CLEARTID value anyway.
        let install_flags = {
            let procs = crate::proc::PROCESS_TABLE.lock();
            match procs.iter()
                .find(|p| p.cr3 == cr3)
                .and_then(|p| p.vm_space.as_ref())
                .and_then(|vs| vs.find_vma(page_addr))
            {
                Some(vma) if vma.prot & crate::mm::vma::PROT_WRITE != 0 => {
                    // Build flags from the VMA but force writable+user+present;
                    // the VMA's own to_page_flags already encodes NX correctly.
                    vma.to_page_flags() | PAGE_PRESENT | PAGE_WRITABLE | PAGE_USER
                }
                _ => return false, // no VMA, or non-writable VMA → real error
            }
        };
        let phys = match crate::mm::pmm::alloc_page() {
            Some(p) => p,
            None => return false,
        };
        unsafe {
            core::ptr::write_bytes((PHYS_OFF + phys) as *mut u8, 0, crate::mm::pmm::PAGE_SIZE);
        }
        // Install atomically-with-present-check: a sibling CPU may have faulted
        // the same anonymous VA in first.  `map_page_in_if_absent` writes
        // nothing (returns false) in that case, so we never overwrite its frame
        // with our zero page (which would drop its populated data and leak its
        // frame at refcount 1).  Set the refcount AFTER a successful install so
        // a lost race leaves the frame at 0 and frees cleanly (pmm::free_page
        // refuses a frame whose share-count is non-zero).
        if crate::mm::vmm::map_page_in_if_absent(cr3, page_addr, phys, install_flags) {
            crate::mm::refcount::page_ref_set(phys, 1);
            crate::mm::vmm::invlpg(page_addr);
            return true;
        }
        // Lost: a sibling already mapped this VA.  Our frame was never installed
        // (refcount still 0) so it frees cleanly; retry to observe the winner's
        // PTE (present → Arm A returns true if it is writable).
        crate::mm::pmm::free_page(phys);
        crate::mm::vmm::invlpg(page_addr);
        continue;
    }

    // Retries exhausted (pathological concurrent churn on this VA): report the
    // current resolved state rather than risk a duplicate install.
    let pte = read_pte(cr3, page_addr);
    pte & PAGE_PRESENT != 0 && pte & PAGE_WRITABLE != 0
}

// ===== waitpid() Implementation =============================================

// ===== wait4 / waitpid / waitid =============================================
//
// POSIX.1-2017 wait(), waitpid(), waitid(); wait4(2) and waitid(2) for the
// Linux argument layout.  A child's end, stop (WUNTRACED / WSTOPPED) and
// continue (WCONTINUED) are reported, the last two from what
// `proc::post_child_event` recorded.  Nothing calls that yet outside the test
// suite: a default-action stop signal marks the process
// `ProcessState::Waiting`, but nothing suspends its threads (the scheduler
// does not consult that state), so no child is ever really stopped and there
// is no truthful stop to record.

/// wait4/waitid `options` bits (<sys/wait.h>, <linux/wait.h>).
pub(crate) mod wait_flags {
    pub const WNOHANG: u32 = 0x0000_0001;
    pub const WUNTRACED: u32 = 0x0000_0002; // == WSTOPPED for waitid
    pub const WSTOPPED: u32 = 0x0000_0002;
    pub const WEXITED: u32 = 0x0000_0004;
    pub const WCONTINUED: u32 = 0x0000_0008;
    pub const WNOWAIT: u32 = 0x0100_0000;
    pub const WNOTHREAD: u32 = 0x2000_0000;
    pub const WALL: u32 = 0x4000_0000;
    pub const WCLONE: u32 = 0x8000_0000;
}

/// x86-64 `sizeof(siginfo_t)` and `sizeof(struct rusage)`.
const SIGINFO_SIZE: usize = 128;
const RUSAGE_SIZE: usize = 144;
const ECHILD: i64 = -10;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
const ESRCH: i64 = -3;

/// Copy `src` to the user address `dst`.  Returns `false` — the caller reports
/// EFAULT — when `dst..dst+len` is not a user range or cannot be made present
/// and writable (unmapped, read-only, or no frame available).  The destination
/// is resolved before the copy so those cases become a return value instead of
/// a ring-0 page fault; see `preflight_user_write_range` for the residual
/// window this narrows but cannot close.
pub(crate) fn copy_to_user(dst: u64, src: &[u8]) -> bool {
    let len = src.len();
    if len == 0 {
        return true;
    }
    if user_ptr_check_bypassed() {
        // In-kernel test dispatch passes kernel-resident buffers.
        // SAFETY: the bypass is only active under a test-mode
        // KernelDispatchGuard, whose caller owns `dst..dst+len`.
        unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), dst as *mut u8, len) };
        return true;
    }
    if !validate_user_ptr(dst, len) {
        return false;
    }
    if !preflight_would_deadlock()
        && preflight_user_write_range(crate::mm::vmm::get_cr3(), dst, len) < len
    {
        return false;
    }
    // SAFETY: `dst..dst+len` lies in the user half and every page of it was
    // just resolved present + writable in the current address space.  The
    // UserGuard sets EFLAGS.AC so the supervisor store is permitted under SMAP
    // (Intel SDM Vol. 3A §4.6).
    unsafe {
        let _g = crate::arch::x86_64::smap::UserGuard::new();
        core::ptr::copy_nonoverlapping(src.as_ptr(), dst as *mut u8, len);
    }
    true
}

/// Mark the calling thread parked in a child wait (`park == true`), or leave
/// the wait (`park == false`): undo the park if nothing has woken it yet, and
/// in every case clear the sentinel — the exit-path wake flips the thread to
/// Ready but leaves `wake_tick` alone, and a stale sentinel would let a later
/// child exit spuriously wake this thread out of an unrelated block.
fn set_child_wait_park(tid: crate::proc::Tid, park: bool) {
    use crate::proc::{ThreadState, WAIT_CHILD_SENTINEL};
    let mut threads = crate::proc::THREAD_TABLE.lock();
    if let Some(t) = threads.iter_mut().find(|t| t.tid == tid) {
        if park {
            crate::proc::enter_wait_unless_dead(
                t, ThreadState::Blocked, WAIT_CHILD_SENTINEL, crate::proc::WaitClass::Uninterruptible);
        } else if t.wake_tick == WAIT_CHILD_SENTINEL {
            if t.state == ThreadState::Blocked {
                t.state = ThreadState::Ready;
            }
            t.wake_tick = u64::MAX;
        }
    }
}

/// Outcome of a child wait: `Ok(Some(report))` for a child that terminated
/// (reaped unless the mode says not to), stopped or continued, `Ok(None)` for
/// WNOHANG with nothing to report, `Err(errno)` otherwise.
pub(crate) type ChildWaitResult = Result<Option<crate::proc::ChildReport>, i64>;

/// One prepare-to-wait round of a blocking child wait, for thread `tid` of
/// process `parent_pid`: commit the park, then scan the children.  Returns
/// `Some(result)` — with the park undone and the sentinel cleared — when the
/// scan decides the wait (a child to report, or ECHILD); returns `None` with
/// the thread left Blocked on `WAIT_CHILD_SENTINEL`, ready for `schedule()`,
/// when matching children exist but none is reportable yet.
///
/// Lost-wake-up freedom: the park is committed under THREAD_TABLE BEFORE the
/// scan reads PROCESS_TABLE.  The exit path writes Zombie into PROCESS_TABLE
/// first and only then flips the parent's parked threads to Ready under
/// THREAD_TABLE.  So either the scan sees the zombie, or the zombie is written
/// after the scan — in which case the Blocked commit precedes it and the exit
/// path's flip finds this thread Blocked and wakes it.  A stop or continue is
/// published in the same order (`proc::post_child_event`).  The two tables are
/// never held together (THREAD_TABLE, release, PROCESS_TABLE, release),
/// matching the exit path's ordering, so no new lock-order edge is introduced.
pub(crate) fn wait_child_round(
    parent_pid: crate::proc::Pid,
    tid: crate::proc::Tid,
    selector: crate::proc::WaitSelector,
    mode: crate::proc::WaitMode,
) -> Option<ChildWaitResult> {
    set_child_wait_park(tid, true);
    let result = decide_child_scan(crate::proc::wait_child(parent_pid, selector, mode))?;
    set_child_wait_park(tid, false);
    Some(result)
}

fn decide_child_scan(scan: crate::proc::WaitScan) -> Option<ChildWaitResult> {
    use crate::proc::{ChildReport, WaitScan};
    match scan {
        WaitScan::Reaped(c) => Some(Ok(Some(ChildReport::Exited(c)))),
        WaitScan::Changed(c) => Some(Ok(Some(ChildReport::Changed(c)))),
        WaitScan::NoChild => Some(Err(ECHILD)),
        WaitScan::NotYet => None,
    }
}

/// Wait until a child matching `selector` has a reportable state change.
///
/// * `Ok(Some(report))` — a child that terminated, stopped or continued, as
///   `mode` asks (a terminated one is reaped unless `!mode.consume`).
/// * `Ok(None)` — `nohang` and matching children exist but none is reportable
///   (wait4 returns 0).
/// * `Err(ECHILD)` — no child matches at all; decided by a scan, so it is
///   returned at once when the caller has no matching child, and otherwise
///   only once the last matching child is gone (never on a retry budget).
///
/// A blocking wait parks until a child changes state; there is no retry budget, so a
/// long-running child can never produce a spurious ECHILD.  See
/// `wait_child_round` for why the park cannot lose a wake-up.
fn wait_for_child(
    selector: crate::proc::WaitSelector,
    mode: crate::proc::WaitMode,
    nohang: bool,
) -> ChildWaitResult {
    let parent_pid = crate::proc::current_pid_lockless();
    if nohang {
        return decide_child_scan(crate::proc::wait_child(parent_pid, selector, mode))
            .unwrap_or(Ok(None));
    }
    let tid = crate::proc::current_tid();
    loop {
        if let Some(result) = wait_child_round(parent_pid, tid, selector, mode) {
            return result;
        }
        // Woken by a child's state change (or spuriously): rescan from the top.
        crate::sched::schedule();
    }
}

/// wait4(pid, wstatus, options, rusage).  Returns the child's PID, 0 for
/// WNOHANG with nothing to report, or a negative errno.
pub(crate) fn sys_wait4(pid: i32, wstatus: u64, options: u32, rusage: u64) -> i64 {
    use wait_flags::*;
    if options & !(WNOHANG | WUNTRACED | WCONTINUED | WNOTHREAD | WCLONE | WALL) != 0 {
        return EINVAL;
    }
    if pid == i32::MIN {
        return ESRCH; // -INT_MIN is not a process group
    }
    // Refuse a kernel-half or wrapping pointer before touching any child.
    if (wstatus != 0 && !validate_user_or_kdispatch_ptr(wstatus, 4))
        || (rusage != 0 && !validate_user_or_kdispatch_ptr(rusage, RUSAGE_SIZE))
    {
        return EFAULT;
    }
    let mode = crate::proc::WaitMode {
        stopped: options & WUNTRACED != 0,
        continued: options & WCONTINUED != 0,
        ..crate::proc::WaitMode::REAP
    };
    let child = match wait_for_child(
        crate::proc::WaitSelector::from_wait4(pid), mode, options & WNOHANG != 0,
    ) {
        Ok(Some(c)) => c,
        Ok(None) => return 0,
        Err(e) => return e,
    };
    if wstatus != 0 && !copy_to_user(wstatus, &child.wait_status().to_ne_bytes()) {
        return EFAULT;
    }
    // Per-child resource accounting is not kept, so report zeros — the same
    // answer getrusage(RUSAGE_CHILDREN) gives.
    if rusage != 0 && !copy_to_user(rusage, &[0u8; RUSAGE_SIZE]) {
        return EFAULT;
    }
    child.pid_uid().0 as i64
}

/// waitid(idtype, id, infop, options, rusage).  Returns 0 or a negative errno.
pub(crate) fn sys_waitid(idtype: u32, id: i32, infop: u64, options: u32, rusage: u64) -> i64 {
    use crate::proc::WaitSelector;
    use wait_flags::*;
    const P_ALL: u32 = 0;
    const P_PID: u32 = 1;
    const P_PGID: u32 = 2;
    if options & !(WNOHANG | WSTOPPED | WEXITED | WCONTINUED | WNOWAIT
                   | WNOTHREAD | WCLONE | WALL) != 0
    {
        return EINVAL;
    }
    if options & (WEXITED | WSTOPPED | WCONTINUED) == 0 {
        return EINVAL;
    }
    let selector = match idtype {
        P_ALL => WaitSelector::Any,
        P_PID if id > 0 => WaitSelector::Pid(id as crate::proc::Pid),
        P_PGID if id == 0 => WaitSelector::CallerGroup,
        P_PGID if id > 0 => WaitSelector::Group(id as u32),
        _ => return EINVAL,
    };
    if (infop != 0 && !validate_user_or_kdispatch_ptr(infop, SIGINFO_SIZE))
        || (rusage != 0 && !validate_user_or_kdispatch_ptr(rusage, RUSAGE_SIZE))
    {
        return EFAULT;
    }
    // A WSTOPPED/WCONTINUED-only wait is valid: it waits on live matching
    // children and returns ECHILD once none is left.
    let mode = crate::proc::WaitMode {
        exited: options & WEXITED != 0,
        stopped: options & WSTOPPED != 0,
        continued: options & WCONTINUED != 0,
        consume: options & WNOWAIT == 0,
    };
    let child = match wait_for_child(selector, mode, options & WNOHANG != 0) {
        Ok(c) => c,
        Err(e) => return e,
    };
    // siginfo_t, x86-64 layout: si_signo@0, si_errno@4, si_code@8, then the
    // SIGCHLD member at 16: si_pid@16, si_uid@20, si_status@24.  With WNOHANG
    // and nothing to report every field is zero, so si_pid == 0 tells the
    // caller no child was waitable.
    let mut info = [0u8; SIGINFO_SIZE];
    if let Some(c) = child {
        let (code, status) = c.siginfo_code_status();
        let (pid, uid) = c.pid_uid();
        info[0..4].copy_from_slice(&(crate::signal::SIGCHLD as i32).to_ne_bytes());
        info[8..12].copy_from_slice(&code.to_ne_bytes());
        info[16..20].copy_from_slice(&(pid as i32).to_ne_bytes());
        info[20..24].copy_from_slice(&uid.to_ne_bytes());
        info[24..28].copy_from_slice(&status.to_ne_bytes());
    }
    if infop != 0 && !copy_to_user(infop, &info) {
        return EFAULT;
    }
    if child.is_some() && rusage != 0 && !copy_to_user(rusage, &[0u8; RUSAGE_SIZE]) {
        return EFAULT;
    }
    0
}

/// Native (Aether) waitpid(pid, options): wait4 without status or rusage.
pub(crate) fn sys_waitpid(pid: i64, options: u32) -> i64 {
    sys_wait4(pid as i32, 0, options & wait_flags::WNOHANG, 0)
}

// ===== ioctl dispatcher =====================================================

/// ioctl — dispatch based on which device the fd refers to.
pub(crate) fn sys_ioctl(fd_num: usize, request: u64, arg_ptr: *mut u8) -> i64 {
    // Look up the fd's open_path and file_type FIRST.  Historically fds
    // 0..=2 were short-circuited to `tty_ioctl` on the assumption they
    // were always the kernel console, but a process that closes its
    // stdio and then opens `/dev/ptmx` (or any other char device) can
    // legitimately receive fd 0/1/2 back from the open path — POSIX
    // `open(2)` guarantees the lowest free descriptor.  Routing by
    // file_type instead of by fd number keeps the per-pair termios
    // contract intact for those callers.
    let (open_path, file_type, inode, is_console, fd_present, flags) = {
        let pid = crate::proc::current_pid_lockless();
        let procs = crate::proc::PROCESS_TABLE.lock();
        let fd_opt = procs.iter()
            .find(|p| p.pid == pid)
            .and_then(|p| p.file_descriptors.get(fd_num))
            .and_then(|f| f.as_ref());
        match fd_opt {
            Some(f) => (f.open_path.clone(), f.file_type, f.inode, f.is_console, true, f.flags),
            None    => (alloc::string::String::new(), crate::vfs::FileType::RegularFile, 0, false, false, crate::vfs::flags::O_RDWR),
        }
    };

    // Console fds (is_console=true) → TTY0.  This is set by the kernel
    // init path on the initial stdio fds for processes inheriting the
    // physical console, and stays distinct from /dev/ptmx PTY masters.
    //
    // Legacy stdio fall-back: if the caller targets fd 0/1/2 but the
    // process has no fd table populated (kernel test threads, very early
    // boot, or callers that never inherited stdio), route to `TTY0`
    // anyway.  This preserves POSIX `tty(4)` semantics for TIOCGPGRP /
    // TIOCGETSID / TIOCGWINSZ on stdio in environments where the kernel
    // is the sole driver of the physical console.  A real fd with
    // `is_console=false` (e.g. an `open("/dev/ptmx")` that happens to
    // land on fd 0 after `close(0)`) still routes by file_type below.
    if is_console || (!fd_present && fd_num <= 2) {
        let may_read = flags & 3 != crate::vfs::flags::O_WRONLY;
        return crate::drivers::tty::TTY0.ioctl(request, arg_ptr as u64, may_read);
    }

    // PTY ioctls.  Both ends route through per-pair handlers so a TUI
    // setting raw mode on its slave does not perturb the kernel-console
    // `TTY0` (which `drivers::tty::tty_ioctl` mutates).  See POSIX
    // `termios(3)` for the per-fd attribute model and `pty(7)` for the
    // master/slave distinction.
    match file_type {
        crate::vfs::FileType::PtyMaster => {
            return sys_pty_master_ioctl(inode as u8, request, arg_ptr);
        }
        crate::vfs::FileType::PtySlave => {
            return sys_pty_slave_ioctl(inode as u8, request, arg_ptr);
        }
        _ => {}
    }

    if open_path == "/dev/fb0" {
        sys_fbdev_ioctl(request, arg_ptr)
    } else if open_path.starts_with("/dev/input/") {
        sys_input_ioctl(request, arg_ptr)
    } else if open_path.starts_with("/dev/pts") {
        crate::drivers::tty::tty_ioctl(request, arg_ptr)
    } else if open_path == "/dev/dsp" {
        sys_dsp_ioctl(request, arg_ptr)
    } else {
        0 // silently accept unknown ioctls
    }
}

/// Ioctls for the PTY master side (/dev/ptmx).
///
/// The master handles PTY-management ioctls (`TIOCGPTN`, `TIOCSPTLCK`,
/// `TIOCGPTLCK`) and the winsize accessors (`TIOCGWINSZ`, `TIOCSWINSZ`).
/// `TCGETS` / `TCSETS` on the master end are routed to the same per-pair
/// `Termios` the slave sees, which is the documented Linux semantics for
/// PTY pairs — `man pty(7)` and `Documentation/admin-guide/devices.txt`
/// section "PTY major/minor allocation".
pub(crate) fn sys_pty_master_ioctl(pty_n: u8, request: u64, arg_ptr: *mut u8) -> i64 {
    // TIOCGPTN (0x80045430) — get slave number
    const TIOCGPTN:   u64 = 0x8004_5430;
    // TIOCSPTLCK (0x40045431) — set slave lock (0 = unlock)
    const TIOCSPTLCK: u64 = 0x4004_5431;
    // TIOCGPTLCK (0x80045439) — get lock state
    const TIOCGPTLCK: u64 = 0x8004_5439;
    // Per-pair termios + winsize accessors shared with the slave path.
    use crate::drivers::tty::{
        TCGETS, TCSETS, TCSETSW, TCSETSF,
        TIOCGWINSZ, TIOCSWINSZ, TIOCGPGRP, TIOCSPGRP,
        TIOCSCTTY, TIOCNOTTY, TIOCGETSID,
        Winsize,
    };

    let arg_len = match request {
        TIOCGPTN | TIOCSPTLCK | TIOCGPTLCK => 4,
        _ => crate::drivers::tty::ioctl_arg_len(request),
    };
    if !user_buf_ok(arg_ptr as u64, arg_len) { return -14; } // EFAULT — ioctl(2)

    // SMAP bracket — arg_ptr is a user-VA from the syscall arg.
    // Bracketing once at the top covers all match arms.
    let _g = unsafe { crate::arch::x86_64::smap::UserGuard::new() };
    match request {
        TIOCGPTN => {
            if !arg_ptr.is_null() {
                unsafe { core::ptr::write(arg_ptr as *mut u32, pty_n as u32); }
            }
            0
        }
        TIOCSPTLCK => {
            if !arg_ptr.is_null() {
                let lock_val = unsafe { core::ptr::read(arg_ptr as *const i32) };
                if lock_val == 0 {
                    crate::drivers::pty::unlock_slave(pty_n);
                }
            }
            0
        }
        TIOCGPTLCK => {
            if !arg_ptr.is_null() {
                unsafe { core::ptr::write(arg_ptr as *mut i32, 0i32); } // unlocked
            }
            0
        }
        TIOCGWINSZ => {
            if !arg_ptr.is_null() {
                let ws = crate::drivers::pty::get_winsize_full(pty_n);
                unsafe { core::ptr::write_unaligned(arg_ptr as *mut Winsize, ws); }
            }
            0
        }
        TIOCSWINSZ => {
            if !arg_ptr.is_null() {
                let ws = unsafe { core::ptr::read_unaligned(arg_ptr as *const Winsize) };
                crate::drivers::pty::set_winsize_full(pty_n, ws);
            }
            0
        }
        TCGETS => pty_tcgets(pty_n, arg_ptr),
        TCSETS  => pty_tcsets(pty_n, arg_ptr, /*flush=*/false),
        TCSETSW => pty_tcsets(pty_n, arg_ptr, /*flush=*/false),
        TCSETSF => pty_tcsets(pty_n, arg_ptr, /*flush=*/true),
        TIOCGPGRP => {
            if !arg_ptr.is_null() {
                let pgid = crate::drivers::pty::get_fg_pgid(pty_n) as i32;
                unsafe { core::ptr::write_unaligned(arg_ptr as *mut i32, pgid); }
            }
            0
        }
        TIOCSPGRP => {
            if !arg_ptr.is_null() {
                let pgid = unsafe { core::ptr::read_unaligned(arg_ptr as *const i32) };
                let sid = crate::drivers::tty::Caller::current().map_or(0, |c| c.sid);
                crate::drivers::pty::set_fg_pgid(pty_n, pgid as u32, sid);
            }
            0
        }
        TIOCSCTTY | TIOCNOTTY => 0,  // controlling-tty stubs
        TIOCGETSID => {
            if !arg_ptr.is_null() {
                let pid = crate::proc::current_pid() as i32;
                unsafe { core::ptr::write_unaligned(arg_ptr as *mut i32, pid); }
            }
            0
        }
        _ => 0, // Accept all other ioctls silently
    }
}

/// Ioctls for the PTY slave side (/dev/pts/N).
///
/// Mirror image of `sys_pty_master_ioctl` minus the PTMX-specific
/// requests (`TIOCGPTN`, `TIOCSPTLCK`).  Per POSIX `termios(3)` and
/// `pty(7)`, `tcgetattr`/`tcsetattr` on a slave fd MUST operate on the
/// same `Termios` the master sees — both ends share the line-discipline
/// configuration.
pub(crate) fn sys_pty_slave_ioctl(pty_n: u8, request: u64, arg_ptr: *mut u8) -> i64 {
    use crate::drivers::tty::{
        TCGETS, TCSETS, TCSETSW, TCSETSF,
        TIOCGWINSZ, TIOCSWINSZ, TIOCGPGRP, TIOCSPGRP,
        TIOCSCTTY, TIOCNOTTY, TIOCGETSID,
        Winsize,
    };

    if !user_buf_ok(arg_ptr as u64, crate::drivers::tty::ioctl_arg_len(request)) {
        return -14; // EFAULT — ioctl(2)
    }
    let _g = unsafe { crate::arch::x86_64::smap::UserGuard::new() };
    match request {
        TCGETS => pty_tcgets(pty_n, arg_ptr),
        TCSETS  => pty_tcsets(pty_n, arg_ptr, /*flush=*/false),
        TCSETSW => pty_tcsets(pty_n, arg_ptr, /*flush=*/false),
        TCSETSF => pty_tcsets(pty_n, arg_ptr, /*flush=*/true),
        TIOCGWINSZ => {
            if !arg_ptr.is_null() {
                let ws = crate::drivers::pty::get_winsize_full(pty_n);
                unsafe { core::ptr::write_unaligned(arg_ptr as *mut Winsize, ws); }
            }
            0
        }
        TIOCSWINSZ => {
            if !arg_ptr.is_null() {
                let ws = unsafe { core::ptr::read_unaligned(arg_ptr as *const Winsize) };
                crate::drivers::pty::set_winsize_full(pty_n, ws);
            }
            0
        }
        TIOCGPGRP => {
            if !arg_ptr.is_null() {
                // Until the caller's session sets a foreground group, its
                // processes are in the foreground.  An interactive shell sends
                // itself SIGTTIN until tcgetpgrp() is its own group, so any
                // other answer keeps it from starting.
                use crate::drivers::pty::{fg_pgid_set_by_session, get_fg_pgid};
                let pgid = match crate::drivers::tty::Caller::current() {
                    Some(c) => fg_pgid_set_by_session(pty_n, c.sid).unwrap_or(c.pgid),
                    None => get_fg_pgid(pty_n),
                } as i32;
                unsafe { core::ptr::write_unaligned(arg_ptr as *mut i32, pgid); }
            }
            0
        }
        TIOCSPGRP => {
            if !arg_ptr.is_null() {
                let pgid = unsafe { core::ptr::read_unaligned(arg_ptr as *const i32) };
                let sid = crate::drivers::tty::Caller::current().map_or(0, |c| c.sid);
                crate::drivers::pty::set_fg_pgid(pty_n, pgid as u32, sid);
            }
            0
        }
        TIOCSCTTY | TIOCNOTTY => 0,
        TIOCGETSID => {
            if !arg_ptr.is_null() {
                let pid = crate::proc::current_pid() as i32;
                unsafe { core::ptr::write_unaligned(arg_ptr as *mut i32, pid); }
            }
            0
        }
        _ => 0,  // Accept all other ioctls silently (e.g. TIOCMGET, FIONREAD)
    }
}

/// Shared TCGETS handler — copies the pair's `Termios` into `arg_ptr`.
/// Must be called inside an enclosing `UserGuard` bracket (the caller
/// `sys_pty_*_ioctl` brackets the whole match).
fn pty_tcgets(pty_n: u8, arg_ptr: *mut u8) -> i64 {
    use crate::drivers::tty::Termios;
    if arg_ptr.is_null() { return -14; } // EFAULT
    let t = crate::drivers::pty::get_termios(pty_n);
    unsafe { core::ptr::write_unaligned(arg_ptr as *mut Termios, t); }
    0
}

/// Shared TCSETS / TCSETSW / TCSETSF handler.  `flush=true` selects the
/// TCSETSF (TCSAFLUSH) variant which also discards both ring buffers
/// before applying the new attributes — POSIX `termios(3)`.
fn pty_tcsets(pty_n: u8, arg_ptr: *const u8, flush: bool) -> i64 {
    use crate::drivers::tty::Termios;
    if arg_ptr.is_null() { return -14; } // EFAULT
    let t = unsafe { core::ptr::read_unaligned(arg_ptr as *const Termios) };
    if flush {
        crate::drivers::pty::set_termios_flush(pty_n, t);
    } else {
        crate::drivers::pty::set_termios(pty_n, t);
    }
    0
}

// ===== fbdev ioctls =========================================================

/// FBIOGET_VSCREENINFO / FBIOPUT_VSCREENINFO / FBIOGET_FSCREENINFO
///
/// Writes Linux-compatible `fb_var_screeninfo` (160 bytes) and
/// `fb_fix_screeninfo` (80 bytes) structs into user space when queried.
pub(crate) fn sys_fbdev_ioctl(request: u64, arg_ptr: *mut u8) -> i64 {
    const FBIOGET_VSCREENINFO: u64 = 0x4600;
    const FBIOPUT_VSCREENINFO: u64 = 0x4601;
    const FBIOGET_FSCREENINFO: u64 = 0x4602;
    // FBIOPAN_DISPLAY
    const FBIOPAN_DISPLAY:     u64 = 0x4606;

    let arg_len = match request {
        FBIOGET_VSCREENINFO => 160,
        FBIOPUT_VSCREENINFO => 8, // only xres and yres are read
        FBIOGET_FSCREENINFO => 80,
        _ => 0,
    };
    if !user_buf_ok(arg_ptr as u64, arg_len) { return -14; } // EFAULT — ioctl(2)

    // Get current display parameters from the SVGA driver.
    let (fb_phys, width, height, pitch) =
        match crate::drivers::vmware_svga::get_framebuffer() {
            Some(v) => v,
            None    => return -6, // ENXIO
        };
    let bpp:    u32 = 32;
    let line_length: u32 = pitch * (bpp / 8); // bytes per line

    // SMAP bracket — arg_ptr is a user-VA for the syscall arg.
    let _g = unsafe { crate::arch::x86_64::smap::UserGuard::new() };
    match request {
        FBIOGET_VSCREENINFO => {
            // struct fb_var_screeninfo — 160 bytes
            if arg_ptr.is_null() { return -14; } // EFAULT
            unsafe {
                core::ptr::write_bytes(arg_ptr, 0, 160);
                write_u32(arg_ptr, 0,  width);          // xres
                write_u32(arg_ptr, 4,  height);         // yres
                write_u32(arg_ptr, 8,  width);          // xres_virtual
                write_u32(arg_ptr, 12, height);         // yres_virtual
                write_u32(arg_ptr, 24, bpp);            // bits_per_pixel
                // Red:   offset=16, length=8
                write_u32(arg_ptr, 32, 16); write_u32(arg_ptr, 36, 8);
                // Green: offset=8,  length=8
                write_u32(arg_ptr, 40, 8);  write_u32(arg_ptr, 44, 8);
                // Blue:  offset=0,  length=8
                write_u32(arg_ptr, 48, 0);  write_u32(arg_ptr, 52, 8);
                // Alpha: offset=24, length=8
                write_u32(arg_ptr, 56, 24); write_u32(arg_ptr, 60, 8);
            }
            0
        }
        FBIOPUT_VSCREENINFO => {
            // Parse requested width/height from the struct and try to set mode.
            if arg_ptr.is_null() { return -14; }
            let (req_w, req_h) = unsafe {
                (read_u32(arg_ptr, 0), read_u32(arg_ptr, 4))
            };
            if req_w > 0 && req_h > 0 {
                crate::drivers::vmware_svga::set_mode(req_w, req_h, bpp);
            }
            0
        }
        FBIOGET_FSCREENINFO => {
            // struct fb_fix_screeninfo — 80 bytes
            if arg_ptr.is_null() { return -14; }
            unsafe {
                core::ptr::write_bytes(arg_ptr, 0, 80);
                // id[0..16]: "AstryxFB"
                let id = b"AstryxFB";
                core::ptr::copy_nonoverlapping(id.as_ptr(), arg_ptr, id.len());
                // smem_start (phys base) at offset 16 — 8-byte pointer
                core::ptr::write_unaligned(arg_ptr.add(16) as *mut u64, fb_phys.to_le());
                // smem_len = height * line_length
                let smem_len = height * line_length;
                write_u32(arg_ptr, 24, smem_len);
                // visual = 2 (TRUECOLOR) at offset 36
                write_u32(arg_ptr, 36, 2);
                // line_length at offset 48
                write_u32(arg_ptr, 48, line_length);
            }
            0
        }
        FBIOPAN_DISPLAY => 0, // silently accept panning requests
        _ => -25, // ENOTTY for unknown fb ioctls
    }
}

/// Write a little-endian u32 at `offset` bytes from `base`.
#[inline(always)]
pub(crate) unsafe fn write_u32(base: *mut u8, offset: usize, val: u32) {
    core::ptr::write_unaligned(base.add(offset) as *mut u32, val.to_le());
}

/// Read a little-endian u32 at `offset` bytes from `base`.
#[inline(always)]
pub(crate) unsafe fn read_u32(base: *const u8, offset: usize) -> u32 {
    u32::from_le(core::ptr::read_unaligned(base.add(offset) as *const u32))
}

// ===== input device (evdev) ioctls ==========================================

pub(crate) fn sys_input_ioctl(request: u64, arg_ptr: *mut u8) -> i64 {
    // EVIOCGVERSION = _IOR('E', 0x01, int) = 0x80044501
    const EVIOCGVERSION: u64 = 0x80044501;
    // EVIOCGID = _IOR('E', 0x02, struct input_id) = 0x80084502  (16 bytes)
    const EVIOCGID:      u64 = 0x80084502;
    // EVIOCGNAME(n) — ioctl cmd varies with size; match the top byte
    // Typically 0x80nn4506 where nn = buffer len
    // We just check bits 0-23 (type + nr, ignore size).
    let req_lo = request & 0x0000_FFFF; // direction+type+nr stripped of size

    let arg_len = match request {
        EVIOCGVERSION => 4,
        EVIOCGID => 8,
        _ if req_lo == 0x4506 => 1, // EVIOCGNAME stores only the terminating NUL
        _ => 0,
    };
    if !user_buf_ok(arg_ptr as u64, arg_len) { return -14; } // EFAULT — ioctl(2)

    // SMAP bracket — arg_ptr is a user-VA.
    let _g = unsafe { crate::arch::x86_64::smap::UserGuard::new() };
    match request {
        EVIOCGVERSION => {
            if !arg_ptr.is_null() {
                // EV_VERSION = 0x010001
                unsafe { core::ptr::write_unaligned(arg_ptr as *mut u32, 0x0001_0001u32.to_le()); }
            }
            0
        }
        EVIOCGID => {
            // struct input_id { u16 bustype, vendor, product, version }
            if !arg_ptr.is_null() {
                unsafe {
                    core::ptr::write_bytes(arg_ptr, 0, 8);
                    // bustype = BUS_VIRTUAL (6)
                    core::ptr::write_unaligned(arg_ptr as *mut u16, 6u16.to_le());
                }
            }
            0
        }
        _ if req_lo == 0x4506 => {
            // EVIOCGNAME — return empty string
            if !arg_ptr.is_null() {
                unsafe { *arg_ptr = 0; }
            }
            1 // number of bytes written
        }
        _ => 0, // silently accept all other evdev ioctls
    }
}

// ===== /dev/dsp (OSS audio) ioctls =========================================

/// OSS SNDCTL_DSP_* ioctls for the AC97 audio device (/dev/dsp).
///
/// Supported commands (minimal OSS subset):
///   SNDCTL_DSP_SPEED   (0xC0045002) — set sample rate (44100 and 48000 only)
///   SNDCTL_DSP_SETFMT  (0xC0045005) — set sample format (AFMT_S16_LE only)
///   SNDCTL_DSP_CHANNELS(0xC0045006) — set channel count (stereo = 2 only)
///
/// Any other ioctl is accepted silently (returns 0) so programs that probe
/// optional capabilities don't abort.
pub(crate) fn sys_dsp_ioctl(request: u64, arg_ptr: *mut u8) -> i64 {
    // OSS ioctl numbers — _IOWR('P', N, int)
    // SNDCTL_DSP_SPEED    = 0xC004_5002
    // SNDCTL_DSP_SETFMT   = 0xC004_5005
    // SNDCTL_DSP_CHANNELS = 0xC004_5006
    const SNDCTL_DSP_SPEED:    u64 = 0xC004_5002;
    const SNDCTL_DSP_SETFMT:   u64 = 0xC004_5005;
    const SNDCTL_DSP_CHANNELS: u64 = 0xC004_5006;
    // AFMT_S16_LE format tag
    const AFMT_S16_LE: i32 = 0x0000_0010;

    let arg_len = match request {
        SNDCTL_DSP_SPEED | SNDCTL_DSP_SETFMT | SNDCTL_DSP_CHANNELS => 4,
        _ => 0,
    };
    // NULL keeps its EINVAL below.
    if !arg_ptr.is_null() && !user_buf_ok(arg_ptr as u64, arg_len) {
        return -14; // EFAULT — ioctl(2)
    }

    // SMAP bracket — arg_ptr is a user-VA.
    let _g = unsafe { crate::arch::x86_64::smap::UserGuard::new() };
    match request {
        SNDCTL_DSP_SPEED => {
            // arg_ptr points to an int (sample rate); on success the driver
            // writes back the actual rate it will use.  We accept 44100 and
            // 48000; the AC97 hardware is always configured for 48000.
            if arg_ptr.is_null() { return -22; } // EINVAL
            let rate = unsafe { core::ptr::read_unaligned(arg_ptr as *const i32) };
            match rate {
                44100 | 48000 => {
                    // Write back 48000 — that is what the hardware runs at.
                    unsafe { core::ptr::write_unaligned(arg_ptr as *mut i32, 48000i32); }
                    0
                }
                _ => -22, // EINVAL — unsupported rate
            }
        }
        SNDCTL_DSP_SETFMT => {
            // arg_ptr points to an int (format); write back accepted format or EINVAL.
            if arg_ptr.is_null() { return -22; }
            let fmt = unsafe { core::ptr::read_unaligned(arg_ptr as *const i32) };
            if fmt == AFMT_S16_LE {
                // Accepted — write back the same value.
                unsafe { core::ptr::write_unaligned(arg_ptr as *mut i32, AFMT_S16_LE); }
                0
            } else {
                -22 // EINVAL — only 16-bit LE PCM supported
            }
        }
        SNDCTL_DSP_CHANNELS => {
            // arg_ptr points to an int (channel count); stereo (2) only.
            if arg_ptr.is_null() { return -22; }
            let channels = unsafe { core::ptr::read_unaligned(arg_ptr as *const i32) };
            if channels == 2 {
                unsafe { core::ptr::write_unaligned(arg_ptr as *mut i32, 2i32); }
                0
            } else {
                -22 // EINVAL — only stereo supported
            }
        }
        _ => 0, // Accept unknown DSP ioctls silently (e.g. capability probes)
    }
}

// ===== mmap / munmap / brk ==================================================

/// mmap — Map virtual memory into the current process's address space.
///
/// Supports both anonymous (MAP_ANONYMOUS) and file-backed mappings.
/// Actual physical pages are allocated on demand via the page-fault handler.
pub(crate) fn sys_mmap(addr_hint: u64, length: u64, prot: u32, flags: u32, fd: u64, offset: u64) -> i64 {
    use crate::mm::vma::*;

    if length == 0 {
        return -22; // EINVAL
    }
    // A length that cannot fit in the user half once rounded up is ENOMEM
    // (POSIX mmap: "insufficient room in the address space"); checking it
    // here also keeps the page rounding below from wrapping to zero.
    let length = match user_page_range(0, length) {
        Ok((_, end)) => end,
        Err(_) => return -12, // ENOMEM
    };
    let pid = crate::proc::current_pid_lockless();

    // MAP_FIXED_NOREPLACE (Linux 4.17+, flag 0x100000): like MAP_FIXED but the
    // kernel should return EEXIST if the range is already mapped.  Modern glibc
    // (2.31+) and ld-linux use this flag when loading library segments so that
    // they can detect address-space conflicts.  Without recognising it we fell
    // through to find_free_range() and silently placed the library at a
    // completely different address — corrupting all relocation offsets and
    // producing non-canonical pointers that caused a GPF later.
    //
    // For our purposes: honour the requested address just like MAP_FIXED.
    // For NOREPLACE semantics: if the range overlaps an existing VMA, return
    // EEXIST.  ld-linux never pre-reserves with PROT_NONE when using
    // MAP_FIXED_NOREPLACE, so this check is safe.
    const MAP_FIXED_NOREPLACE: u32 = 0x0010_0000;
    let is_fixed = flags & (MAP_FIXED as u32 | MAP_FIXED_NOREPLACE) != 0;
    let is_noreplace = flags & MAP_FIXED_NOREPLACE != 0;
    // MAP_STACK | MAP_ANONYMOUS non-FIXED: route through the dedicated
    // stack-ASLR window with per-call fresh entropy (see
    // `mm::vma::STACK_ASLR_MIN` / `find_free_stack_range`).
    let is_stack_alloc = !is_fixed
        && (flags & MAP_STACK as u32 != 0)
        && (flags & MAP_ANONYMOUS as u32 != 0);
    // A fixed placement must lie wholly in the user half: POSIX mmap gives
    // ENOMEM when "MAP_FIXED was specified, and the range [addr,addr+len)
    // exceeds that allowed for the address space of a process".  Without this
    // the MAP_FIXED replacement below would unmap-and-free kernel-half entries.
    // A non-fixed hint is never honoured outside the user half: placement
    // below chooses the address itself.
    if is_fixed && user_page_range(page_align_down(addr_hint), length).is_err() {
        return -12; // ENOMEM
    }

    // ── Phase 1 — choose base address, resolve fd, build the VMA. ────────────
    //
    // Lock is held only while we read the per-process state we need.  We
    // capture cr3 plus the resolved VmBacking and decided base address, then
    // drop the lock so the bulk page-table edit (Phase 2) and the heavy
    // unmap-and-free loop don't block other CPUs' page faults / kdb queries.
    //
    // For MAP_FIXED-without-NOREPLACE the unmap loop is the long-running
    // step (one VMM_LOCK + PMM_LOCK round-trip per page); previously it ran
    // with PROCESS_TABLE held, which froze the rest of the kernel for the
    // duration of every library-segment overlay during ld-linux's load.
    //
    // (backing, name, base, cr3) is computed atomically under the lock so
    // address-space invariants are preserved at decision time.
    let mmap_setup = {
        let mut procs = crate::proc::PROCESS_TABLE.lock();

        // The address space the caller runs on.  A vfork child's is its
        // parent's: the mapping is placed among, and recorded with, the
        // parent's own.  A kernel process gets a VmSpace on first use.
        let space = match crate::proc::address_space_or_kernel(&mut procs, pid) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let space_cr3 = space.cr3;

        // Choose base address.
        //
        // For non-FIXED `MAP_STACK | MAP_ANONYMOUS` allocations route through
        // `find_free_stack_range`, which places the VMA inside the dedicated
        // stack-ASLR window with per-call fresh entropy rather than the
        // deterministic-after-libxul `find_free_range` downward walk.  See
        // `mm::vma::STACK_ASLR_MIN` for the layout rationale.  POSIX mmap(2)
        // gives the kernel full latitude over the chosen VA when
        // `addr == NULL` and `MAP_FIXED` is unset, so this routing is
        // ABI-conformant.
        let chosen_base = if is_fixed {
            let b = page_align_down(addr_hint);
            if b == 0 {
                return -22; // EINVAL
            }
            if is_noreplace {
                let conflict = space.areas.iter().any(|vma| vma.overlaps(b, length));
                if conflict {
                    return -17; // EEXIST
                }
            }
            b
        } else if is_stack_alloc {
            match space.find_free_stack_range(length) {
                Some(b) => b,
                None => return -12, // ENOMEM
            }
        } else {
            match space.find_free_range(length) {
                Some(b) => b,
                None => return -12, // ENOMEM
            }
        };

        // Is this address inside a range whose page-table entries are, right
        // now, still being cleared by an unmap that has already dropped its
        // VMA records?  If so, the mapping about to be created here will have
        // its entries cleared out from under it by that pass.  Rare by
        // construction; the serial write under the lock is the price of
        // observing the window at the moment it opens.
        #[cfg(feature = "firefox-test-core")]
        if let Some((lo, hi, u_tid, u_tick)) =
            crate::mm::w215_diag::inflight_unmap_check(space.cr3, chosen_base, length)
        {
            crate::serial_println!(
                "[UNMAP/RACE] pid={} tid={} place=[{:#x},{:#x}) inside \
                 in-flight unmap=[{:#x},{:#x}) by tid={} since_tick={}",
                pid, crate::proc::current_tid(), chosen_base,
                chosen_base.saturating_add(length), lo, hi, u_tid, u_tick,
            );
        }

        // Resolve backing type while we still hold the lock (fd lookup needs
        // proc.file_descriptors, which are the caller's own).
        let proc = match procs.iter().find(|p| p.pid == pid) {
            Some(p) => p,
            None => return -3, // ESRCH
        };
        let is_anon = flags & MAP_ANONYMOUS as u32 != 0
            || fd == u64::MAX
            || fd as i64 == -1;

        // Capture the resolved fd path (for shared-library files only) so we
        // can emit a `[FFTEST/mmap-so]` trace AFTER dropping the lock.  Letting
        // the print happen under PROCESS_TABLE could block other CPUs on a
        // slow serial port.  The capture is gated to match the emit cfg
        // below — `firefox-test-core` (the lean profile also needs the
        // load-base table for harness user-RIP symbolisation) or `test-mode` —
        // so on a bare default kernel neither the per-mmap String allocation
        // nor the serial line is paid.
        #[cfg(any(feature = "firefox-test-core", feature = "test-mode-trace"))]
        let so_trace_path: Option<alloc::string::String> = {
            let fd_num = fd as usize;
            proc.file_descriptors
                .get(fd_num)
                .and_then(|f| f.as_ref())
                .and_then(|e| {
                    let p = &e.open_path;
                    if p.ends_with(".so") || p.contains(".so.") {
                        Some(alloc::string::String::from(p.as_str()))
                    } else { None }
                })
        };

        let (vma_backing, vma_name) = if is_anon {
            (VmBacking::Anonymous, "[mmap]")
        } else {
            let fd_num = fd as usize;
            match proc.file_descriptors.get(fd_num).and_then(|f| f.as_ref()) {
                Some(fd_entry) if fd_entry.open_path == "/dev/fb0" => {
                    if let Some((phys_base, _w, _h, _pitch)) =
                        crate::drivers::vmware_svga::get_framebuffer()
                    {
                        (VmBacking::Device { phys_base }, "[fb0]")
                    } else {
                        return -6; // ENXIO
                    }
                }
                Some(fd_entry) if fd_entry.open_path.starts_with("/dev/dri/") => {
                    (VmBacking::Anonymous, "[dri-stub]")
                }
                Some(fd_entry) if !fd_entry.is_console => {
                    let page_offset = offset & !0xFFF;
                    // For MAP_FIXED / MAP_FIXED_NOREPLACE file mappings the
                    // caller (typically the dynamic linker) places the segment
                    // at the ELF link-time virtual address, so we can recover
                    // the segment's p_vaddr from the chosen base.  The delta
                    // `(p_vaddr & !0xfff) - (p_offset & !0xfff)` is a constant
                    // across the whole segment and is used by the #UD / #GP
                    // diagnostic paths to convert `offset_in_file` → the ELF
                    // virtual address that addr2line expects.
                    //
                    // For auto-placed (non-fixed) mappings there is no ELF
                    // relationship — set delta to 0.
                    //
                    // Ref: ELF-64 Object File Format §3 (Program Loading).
                    let elf_load_delta = if is_fixed {
                        chosen_base.wrapping_sub(page_offset)
                    } else {
                        0
                    };
                    (VmBacking::File {
                        mount_idx: fd_entry.mount_idx,
                        inode: fd_entry.inode,
                        offset: page_offset,
                        elf_load_delta,
                    }, "[mmap-file]")
                }
                _ => return -9, // EBADF
            }
        };

        #[cfg(any(feature = "firefox-test-core", feature = "test-mode-trace"))]
        {
            (space_cr3, vma_backing, vma_name, chosen_base, so_trace_path)
        }
        #[cfg(not(any(feature = "firefox-test-core", feature = "test-mode-trace")))]
        {
            (space_cr3, vma_backing, vma_name, chosen_base)
        }
    };
    #[cfg(any(feature = "firefox-test-core", feature = "test-mode-trace"))]
    let (cr3, backing, name, base, so_trace_path_out) = mmap_setup;
    #[cfg(not(any(feature = "firefox-test-core", feature = "test-mode-trace")))]
    let (cr3, backing, name, base) = mmap_setup;

    // W215 H3a diagnostic: count MAP_SHARED+PROT_WRITE file-backed mappings.
    //
    // The check is after argument decode and backing resolution (above), but
    // before any phase-2/3 VMA edit, so the metadata is stable.  Per POSIX
    // mmap(2), MAP_SHARED+PROT_WRITE on a regular file installs a user PTE
    // that aliases the page-cache frame directly with PAGE_WRITABLE set — any
    // store through the mapping writes into the cache frame itself.  If the
    // file is a shared library (.so), subsequent MAP_PRIVATE+PROT_WRITE
    // demand-page faults copy the already-written (e.g. relocated) content
    // into their private frame, producing wrong code bytes at the original
    // file offset (the W215 H3a hypothesis).
    #[cfg(feature = "firefox-test-core")]
    if (flags & MAP_SHARED as u32 != 0) && (prot & PROT_WRITE != 0) {
        if let VmBacking::File { mount_idx: m, inode: ino, .. } = &backing {
            SYS_MMAP_SHARED_WRITE_FILEBACKED
                .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            crate::serial_println!(
                "[H3a/mmap] SHARED+WRITE filebacked mount={} inode={:#x} fd={} len={:#x} off={:#x} pid={}",
                m, ino, fd, length, offset, pid,
            );
        }
    }

    // Emit shared-library mmap trace AFTER the PROCESS_TABLE lock is dropped
    // so a slow serial path cannot block the process table.  Format:
    //   [FFTEST/mmap-so] pid=<n> base=<vaddr> len=<bytes> off=<file-off>
    //                    prot=<prot> fd=<fd> path=<path>
    // The first executable LOAD segment for a given .so is the load base;
    // later segments are placed by ld-linux at base+seg_vaddr via MAP_FIXED.
    //
    // The host symboliser in `qemu-harness.py` (`rip-sample --symbolise`,
    // `ustack`, `autopsy`, `rip-trace-resolve`) consumes these lines to build
    // the RIP→DSO load-base map and resolve user RIPs to `<library>+offset`.
    // Emit on any of:
    //   - `firefox-test-core` (the lean perf/render/CI profile): user-RIP
    //     symbolisation must work on lean boots too, so the load-base table is
    //     part of the functional core, not the trace superset.
    //   - `test-mode` (headless dynamic-linker tests verify placement)
    //
    // The table the symboliser consumes is one entry per (process, DSO): the
    // load base and total length, i.e. ld-linux's first mapping of that object
    // at file offset 0.  Every later segment lands inside that same range and
    // tells the symboliser nothing new — but it does cost serial bytes, and on
    // this port those are paid in wall clock.  An earlier revision of this
    // comment estimated "~80 lines total across a Firefox boot"; the measured
    // count on a Wikipedia Main_Page boot is 1671 (186 KB), because every
    // content process re-maps the whole DSO closure.  So the fast profile
    // prints first-arrival only, and `firefox-trace-verbose` keeps the full
    // per-segment stream for callers that want the complete mapping list.
    #[cfg(any(feature = "firefox-test-core", feature = "test-mode-trace"))]
    if let Some(path) = so_trace_path_out {
        if cfg!(feature = "firefox-trace-verbose") || so_trace_first_arrival(pid, &path) {
            crate::serial_println!(
                "[FFTEST/mmap-so] pid={} base={:#x} len={:#x} off={:#x} prot={:#x} fd={} path={}",
                pid, base, length, offset, prot, fd, path
            );
        }
    }

    // ── MAP_FIXED replacement: split into three phases ──────────────────────
    //
    // POSIX mmap(2) requires MAP_FIXED to silently replace any existing
    // mappings that overlap [base, base+length).  We perform the
    // replacement under separate lock acquisitions so the writer never
    // blocks faults on a heavy bulk page-table edit (libxul's execve
    // teardown unmaps hundreds of MiB):
    //
    //   Phase 2a (lock):       remove the overlapping VMA records.
    //   Phase 2b (lock-free):  unmap_and_free_range_in clears the PTEs
    //                          and decrements/frees the backing frames.
    //   Phase 3  (lock):       insert the new VMA record.
    //
    // The race window admitted by an earlier ordering (Phase 2b first,
    // Phase 2a second — i.e. PT cleared while a stale VMA still describes
    // the range) is closed by performing the VMA removal FIRST.  A fault
    // arriving after Phase 2a runs find_vma under PROCESS_TABLE and finds
    // no covering VMA, returning false → SIGSEGV — the expected outcome
    // for a concurrent access into a region the user has just asked the
    // kernel to replace.  A fault arriving before Phase 2a sees the old
    // VMA, demand-pages into the range, and the PTE it installs is cleared
    // by Phase 2b a moment later — also expected MAP_FIXED-replacement
    // behaviour.  See arch::x86_64::idt::handle_page_fault for the lookup.
    //
    // ── File-backed safety: the page cache holds its own refcount ──
    //
    // For file-backed mappings the "before-Phase-2a" sub-case deserves an
    // explicit safety argument because Phase 2b runs lock-free.  Sequence:
    //
    //   T0  CPU1 #PF on `addr` ∈ [base, base+length).  find_vma returns
    //       the OLD file-backed VMA.
    //   T1  CPU1 demand-pages: cache::lookup hits, returns frame F.
    //       page_ref_inc(F) → rc=2 (cache's ref + new PTE's ref).
    //       (If the cache miss path: pmm::alloc_page → cache::insert,
    //        which does its own page_ref_inc(F) → rc=1 for the cache;
    //        the demand-page code then does a second page_ref_inc(F) →
    //        rc=2 before installing the PTE.  See idt.rs::handle_page_fault.)
    //   T2  CPU0 Phase 2a: remove_range under PROCESS_TABLE.
    //   T3  CPU0 Phase 2b: unmap_and_free_range_in walks PTEs lock-free,
    //       finds F installed by CPU1, page_ref_dec(F) → rc=1.
    //       rc != 0 ⇒ pmm::free_page(F) is NOT called; F stays alive.
    //   T4  Cache still owns its reference to F; subsequent lookups still
    //       hit; Phase 3 installs the new VMA describing the same range.
    //
    // The invariant — "every PTE pointing at a cached frame F holds its
    // own ref on F, distinct from the cache's ref" — is enforced by
    // every map_page_in call site in handle_page_fault: each is paired
    // with a page_ref_inc (or, for MAP_PRIVATE-writable, an alloc_page
    // + page_ref_set(_, 1) for a private copy whose lifetime is tied
    // to that PTE alone).  See kernel/src/mm/cache.rs and
    // kernel/src/mm/refcount.rs.
    //
    // Non-MAP_FIXED skips Phases 2a/2b entirely — there is nothing to
    // clear.
    if is_fixed && !is_noreplace {
        // Phase 2a — remove the overlapping VMA records under PROCESS_TABLE,
        // and reserve the range before the lock is released.
        //
        // Between the record removal and the entry clear below, nothing
        // describes these addresses.  That is the same gap `sys_munmap` has,
        // and it admits the same loss: address placement consults the VMA list
        // alone, so a concurrent mmap in this address space is handed a base
        // inside the range, faults pages in, and the clear below wipes them.
        // Nothing reports an error — a later access to an anonymous page is
        // served with a fresh zero-filled frame, as mmap(2) specifies for
        // MAP_ANONYMOUS — so userspace reads back zeroes where it wrote data.
        //
        // The reservation keeps the range continuously accounted for: first by
        // its records, then by its reservation.  See `vma::teardown_publish`.
        //
        // The publish is UNCONDITIONAL, and that is deliberate — do not "save" a
        // slot by gating it on whether a record actually overlapped.  It looks
        // free, because the commonest MAP_FIXED (a loader laying a PT_LOAD
        // segment into a fresh region) overlaps nothing, and it is wrong.
        //
        // The hazard is not the entries already present when the sweep starts;
        // it is the entries created DURING it.  Phase 2b walks every page of the
        // range whether or not anything was mapped — `unmap_and_free_range_in`
        // has no empty-range short circuit — so with nothing published a
        // concurrent KERNEL-CHOSEN mmap reads the range as free, is placed
        // inside it, inserts its VMA and demand-faults a page to refcount 1, and
        // the sweep still in flight then reaches that page, decrements it to 0
        // and returns the frame to the allocator underneath a live mapping.
        // That this MAP_FIXED would evict the intruder in Phase 3 does not
        // rescue it: a kernel-chosen placement must never be HANDED a range an
        // in-flight teardown is claiming.
        //
        // Slot pressure is not a reason to gate it either.  A slot is held only
        // across a sweep and never across a block or a yield, so live
        // reservations are bounded by the number of threads simultaneously
        // INSIDE a sweep — concurrency, not call frequency.  If occupancy is
        // ever in question, read `teardown_in_flight_count` through the
        // `mm-teardown` kdb op rather than trading the window away for it.
        //
        // Publish and sweep are bound to ONE cr3, carried out of the lock
        // together, so the range reserved is provably the range cleared even if
        // a VmSpace were swapped between the phases.
        let (teardown_slot, teardown_cr3) = {
            let mut procs = crate::proc::PROCESS_TABLE.lock();
            let mut slot = crate::mm::vma::TEARDOWN_NO_SLOT;
            let mut sweep_cr3 = cr3;
            if let Some(space) = crate::proc::address_space_mut(&mut procs, pid) {
                sweep_cr3 = space.cr3;
                let _ = space.remove_range(base, length);
                slot = crate::mm::vma::teardown_publish(
                    sweep_cr3, base, base.saturating_add(length),
                );
            }
            (slot, sweep_cr3)
        }; // PROCESS_TABLE released here

        // Phase 2b — clear the PTEs and release the backing frames without
        // holding PROCESS_TABLE.  unmap_and_free_range_in serialises on
        // VMM_LOCK + PMM_LOCK internally; concurrent kdb proc-list /
        // proc <pid> queries can still progress (they use try_lock_brief
        // — see kdb.rs).
        crate::mm::vmm::unmap_and_free_range_in(teardown_cr3, base, length);
        // The entries are clear: the range is genuinely free and may be placed.
        // This retires before Phase 3 runs, so this call's own reservation can
        // never be the conflict Phase 3 observes.
        crate::mm::vma::teardown_retire(teardown_slot);
    }

    // The VMA record is constructed inside Phase 3 (below) rather than here:
    // for a non-FIXED placement the base may need to be re-chosen under the
    // Phase 3 lock if a concurrent same-VmSpace mmap claimed the gap in the
    // window after Phase 1 dropped the lock (the SMP TOCTOU closed below), so
    // `backing` must remain available to clone for each insert attempt.

    // `[MMAP]` is verbose: every dlopen / runtime malloc / JIT page emits a
    // line, which under the demo workload runs into the thousands.  Gate it
    // behind `firefox-trace-verbose`; the `[SC]` / `[SC-RET]` pair under
    // `syscall-trace` already records the mmap return value and length.
    #[cfg(all(feature = "firefox-test-core", feature = "firefox-trace-verbose"))]
    {
        let r = if prot & PROT_READ  != 0 { 'r' } else { '-' };
        let w = if prot & PROT_WRITE != 0 { 'w' } else { '-' };
        let x = if prot & PROT_EXEC  != 0 { 'x' } else { '-' };
        crate::serial_println!("[MMAP] pid={} base={:#x} len={:#x} prot={}{}{} fd={} off={:#x} {}",
            pid, base, length, r, w, x, fd as i64, offset, name);
    }

    // Phase 3 — install the new VMA under PROCESS_TABLE.  The block yields the
    // syscall result rather than returning directly so the reap below always
    // runs (Phase 2a above may have queued an inode free even on the rare
    // process-exited-between-phases path).
    //
    // Two placement TOCTOU windows are closed here.  Both are opened because
    // Phase 1 (base selection) and Phase 2b (MAP_FIXED PTE clear) release
    // PROCESS_TABLE before this point, so on SMP a sibling thread on the shared
    // CR3 can claim the range in between:
    //
    //   * non-FIXED — the base was picked by find_free_range /
    //     find_free_stack_range in Phase 1 under a lock since released.  A
    //     racing sibling mmap can take the gap, so a bare insert here would
    //     wrongly return ENOMEM while free address space remains — a spurious
    //     failure POSIX mmap(2) forbids for a kernel-chosen address.  Re-pick
    //     and re-insert under the lock we now hold (find→insert is atomic while
    //     held, so the retry cannot itself race).  Safe because a non-FIXED
    //     mmap installs NO page-table entries — the base lives only in the VMA
    //     record.
    //
    //   * MAP_FIXED — POSIX/Linux mmap(2): "if the memory region specified by
    //     addr and len overlaps pages of any existing mapping(s), then the
    //     overlapping part of the existing mapping(s) will be discarded."  So
    //     MAP_FIXED must EVICT any overlap and place at the caller's exact
    //     base — it must not fail on overlap.  Phase 2a/2b already cleared the
    //     range, but a sibling can race a mapping back into it in the
    //     lock-dropped window; the insert then hits Overlap.  Evict that raced
    //     mapping and retry (bounded, ≤2×, then ENOMEM — a wrong success is
    //     worse than ENOMEM, and the bound is livelock-safe against a sibling
    //     that keeps re-racing).  The eviction MIRRORS the Phase 2a/2b split:
    //     remove the VMA record under PROCESS_TABLE, then DROP the lock before
    //     `unmap_and_free_range_in`, which issues a synchronous cross-CPU TLB
    //     shootdown and acquires mm_sem internally — holding PROCESS_TABLE (or
    //     mm_sem) across it would reintroduce the lock-across-shootdown
    //     deadlock class closed on the #PF path.  MAP_FIXED_NOREPLACE is
    //     excluded: its overlap is a genuine caller error, not a race to evict.
    let result = 'phase3: {
        enum Step { Done(Option<u64>), Evict(usize, u64), AwaitTeardown }

        let mut cur_base = base;
        let mut fixed_evict_attempts = 0u32;
        // Set on the first wait, so the budget covers the whole placement rather
        // than restarting on every round.
        let mut fixed_teardown_deadline: Option<u64> = None;

        let installed: Option<u64> = 'evict: loop {
            // Re-acquire PROCESS_TABLE each `'evict` iteration so a MAP_FIXED
            // eviction can drop it before the lock-free shootdown, then retry.
            let step = {
                let mut procs = crate::proc::PROCESS_TABLE.lock();
                let space = match crate::proc::address_space_mut(&mut procs, pid) {
                    Some(s) => s,
                    // ESRCH (process exited between phases) — insert_vma never
                    // ran, so bypass the `[MMAP-ERR]` insert-failure arm below.
                    None => break 'phase3 -3,
                };

                // The non-FIXED re-pick loop runs entirely under this held lock
                // so find→insert stays atomic.
                let mut attempts = 0u32;
                loop {
                    // A range whose teardown is in flight is not free, and a
                    // reservation is not a VMA — so `insert_vma` will happily
                    // accept it.  The Phase-1 placement check cannot settle
                    // this on its own: PROCESS_TABLE is dropped between there
                    // and here, and a munmap may publish a reservation
                    // covering `cur_base` in that gap.  This check is exact,
                    // because a reservation is published under the same lock
                    // this phase holds.
                    //
                    // MAP_FIXED cannot re-pick — the caller named the address,
                    // so there is nowhere else to put it — but it must not be
                    // exempt from the check either: committing a VMA over a
                    // range whose entries are still being cleared produces
                    // exactly the silent loss this reservation exists to
                    // prevent, and MAP_FIXED reaches that outcome by a shorter
                    // route than a kernel-chosen base, since it also bypasses
                    // the Phase-1 placement search entirely.  Its two available
                    // resolutions are to WAIT for the teardown or to FAIL; it
                    // waits, off the lock, and fails closed if the wait is
                    // spent.  See the `AwaitTeardown` arm below.
                    let under_teardown = crate::mm::vma::teardown_conflict(
                        space.cr3, cur_base, cur_base.saturating_add(length),
                    ).is_some();
                    // MAP_FIXED_NOREPLACE is neither of those.  `is_fixed` is
                    // true for it, so it must be split out ahead of the wait:
                    // its whole contract per mmap(2) is to place at the named
                    // address or report the collision IMMEDIATELY, without
                    // destroying anything and without blocking — it is the
                    // non-destructive probe callers use in a retry loop, so
                    // stalling it for the wait budget would be a liveness
                    // regression on the one flag that exists to avoid waiting.
                    // Nor may it fall through to the re-pick arm below, which
                    // would RELOCATE the mapping and violate the flag outright.
                    //
                    // Errno: mmap(2) specifies EEXIST for a NOREPLACE
                    // collision, and this returns ENOMEM.  That is deliberate
                    // rather than an oversight — the adjacent overlap arm
                    // (`Err(_) => Step::Done(None)`) already returns ENOMEM for
                    // the ordinary NOREPLACE collision, so returning EEXIST only
                    // here would make the same "this address is taken" answer
                    // depend on whether the occupant happened to be a record or
                    // a reservation.  The deviation is pre-existing and tree-
                    // wide; it should be corrected for both arms at once, not
                    // half-corrected here.
                    if under_teardown && is_noreplace {
                        break Step::Done(None);
                    }
                    if under_teardown && is_fixed {
                        break Step::AwaitTeardown;
                    }
                    if under_teardown {
                        // Out of re-picks with a conflict still standing: fail
                        // here, do NOT fall through to the insert.  The bound
                        // must be tested inside the branch rather than as part
                        // of the guard above: as part of the guard it would
                        // SKIP the check once the budget was spent and return a
                        // base inside a range whose entries are being cleared —
                        // exactly what this check exists to prevent.  The
                        // overlap arm below degrades to ENOMEM the same way, so
                        // every check in this loop now fails closed.
                        if attempts >= 8 {
                            break Step::Done(None);
                        }
                        attempts += 1;
                        let repick = if is_stack_alloc {
                            space.find_free_stack_range(length)
                        } else {
                            space.find_free_range(length)
                        };
                        match repick {
                            Some(nb) => { cur_base = nb; continue; }
                            None => break Step::Done(None),
                        }
                    }
                    let vma = VmArea {
                        base: cur_base,
                        length,
                        prot,
                        flags,
                        backing: backing.clone(),
                        name,
                    };
                    match space.insert_vma(vma) {
                        Ok(()) => {
                            // Lower `mmap_hint` only for the NULL-hint
                            // downward-walk regime (neither MAP_FIXED nor a
                            // MAP_STACK kernel-chosen allocation): a MAP_FIXED at
                            // a PIE-biased load base would otherwise destroy the
                            // per-process entropy seeded by
                            // `randomised_mmap_hint()` (POSIX mmap(2), CWE-330).
                            let hint_before = space.mmap_hint;
                            space.note_mmap_placement(cur_base, is_fixed, is_stack_alloc);
                            let hint_after = space.mmap_hint;
                            #[cfg(all(feature = "firefox-test-core", feature = "firefox-trace-verbose"))]
                            crate::serial_println!(
                                "[MMAP-HINT] pid={} base={:#x} hint_before={:#x} hint_after={:#x} is_fixed={} is_stack_alloc={} attempts={} fixed_evict={}",
                                pid, cur_base, hint_before, hint_after, is_fixed as u8, is_stack_alloc as u8, attempts, fixed_evict_attempts
                            );
                            let _ = (hint_before, hint_after);
                            break Step::Done(Some(cur_base));
                        }
                        Err(crate::mm::vma::VmaError::Overlap) if !is_fixed && attempts < 8 => {
                            attempts += 1;
                            let repick = if is_stack_alloc {
                                space.find_free_stack_range(length)
                            } else {
                                space.find_free_range(length)
                            };
                            match repick {
                                Some(nb) => { cur_base = nb; continue; }
                                None => break Step::Done(None), // address-space exhaustion
                            }
                        }
                        Err(crate::mm::vma::VmaError::Overlap)
                            if is_fixed && !is_noreplace && fixed_evict_attempts < 2 =>
                        {
                            // MAP_FIXED must evict the raced overlap.  Remove the
                            // VMA record now (under the lock); the PTE clear +
                            // cross-CPU shootdown runs lock-free after we drop it.
                            // Reserve the range across that gap for the same
                            // reason Phase 2a does — this eviction has the same
                            // shape and admits the same loss without it.
                            // This arm is reached only on Overlap, so a record
                            // definitely covered the range — the publish is
                            // never speculative here.  The cr3 is carried out
                            // with the slot so the range reserved is provably
                            // the range swept.
                            let evict_cr3 = space.cr3;
                            let _ = space.remove_range(cur_base, length);
                            let slot = crate::mm::vma::teardown_publish(
                                evict_cr3, cur_base, cur_base.saturating_add(length),
                            );
                            break Step::Evict(slot, evict_cr3);
                        }
                        Err(_) => break Step::Done(None),
                    }
                }
            }; // PROCESS_TABLE released here

            match step {
                Step::Done(r) => break 'evict r,
                Step::AwaitTeardown => {
                    // A sibling teardown covers the address this MAP_FIXED
                    // named.  Wait for it: once the reservation retires its
                    // entry clear is complete, so a VMA committed afterwards
                    // cannot have its entries swept by it.  The wait happens
                    // HERE, with PROCESS_TABLE released — waiting under the
                    // lock would block the shootdown the teardown is running,
                    // which is the lock-across-shootdown deadlock this two-phase
                    // structure exists to avoid.
                    //
                    // Bounded, and fails CLOSED when the bound is spent: an
                    // mmap that reports success at an address being cleared is
                    // silent data loss, while ENOMEM is a documented mmap(2)
                    // failure the caller can see and act on.
                    //
                    // Be clear about what that failure costs, because the errno
                    // alone understates it: Phases 2a/2b have ALREADY removed
                    // the records and cleared the entries for this range, so a
                    // denial here returns ENOMEM having irreversibly discarded
                    // whatever the caller had at that address.  The caller is
                    // NOT left where it started.  (The class is pre-existing —
                    // the Overlap arm reaches the same ENOMEM after the same
                    // destruction — but this path can be reached by a race, so
                    // the budget below is sized to make it unreachable in
                    // practice rather than merely rare.)
                    MMAP_FIXED_TEARDOWN_WAITS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                    let now = crate::sched::total_ticks();
                    // Size the budget to the work being waited on, not to a
                    // constant: the sweep is O(pages), so a fixed budget expires
                    // on a large enough range however large it is.  Computed
                    // once, on the first wait, from the widest conflicting
                    // reservation.
                    let deadline = *fixed_teardown_deadline.get_or_insert_with(|| {
                        let extent = crate::mm::vma::teardown_conflict_extent(
                            cr3, cur_base, cur_base.saturating_add(length),
                        )
                        .map_or(0, |(lo, hi)| hi.saturating_sub(lo));
                        let scaled = (extent >> 21)
                            .saturating_mul(MMAP_FIXED_TEARDOWN_TICKS_PER_2MIB);
                        now.saturating_add(
                            MMAP_FIXED_TEARDOWN_WAIT_TICKS.saturating_add(scaled),
                        )
                    });
                    if now >= deadline {
                        MMAP_FIXED_TEARDOWN_DENIED
                            .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                        crate::serial_println!(
                            "[MMAP] pid={} MAP_FIXED at base={:#x} len={:#x} denied: a teardown of \
                             this range was still in flight at its deadline (tick {}) — returning \
                             ENOMEM rather than placing inside it.  The range was already cleared \
                             by phase 2, so the caller's previous mapping is gone.",
                            pid, cur_base, length, deadline,
                        );
                        break 'evict None;
                    }
                    // Re-check at most once per tick.  The obvious form of this
                    // wait — yield, spin, retry — re-takes PROCESS_TABLE at full
                    // CPU rate, and PROCESS_TABLE is the lock the page-fault
                    // handler acquires on EVERY user fault, from interrupt
                    // context with interrupts disabled.  One waiting placement
                    // would then convoy every demand fault on every CPU for the
                    // whole budget, including faults belonging to the very
                    // teardown being waited for.  Throttling to one re-check per
                    // tick costs at most a few hundred acquisitions instead of
                    // however many fit in the budget, and loses nothing: what is
                    // being waited on is a page-table sweep, not a sub-tick
                    // event, which is the same reasoning that makes the budget a
                    // tick budget.
                    //
                    // The tick spin uses `yield_cpu` + `spin_loop` rather than
                    // `hlt`: this wait is deadline-bounded and must keep
                    // re-checking, and a bare `hlt` would park the thread on a
                    // wake that never comes — a reservation retires without
                    // signalling anyone.
                    let tick_in = crate::sched::total_ticks();
                    while crate::sched::total_ticks() == tick_in
                        && crate::sched::total_ticks() < deadline
                    {
                        crate::sched::yield_cpu();
                        core::hint::spin_loop();
                    }
                    continue 'evict; // re-acquire the lock, re-check at the same base
                }
                Step::Evict(teardown_slot, evict_cr3) => {
                    // Lock-free, mirroring Phase 2b: `unmap_and_free_range_in`
                    // performs its own cross-CPU shootdown + mm_sem — no lock is
                    // held across it.
                    crate::mm::vmm::unmap_and_free_range_in(evict_cr3, cur_base, length);
                    crate::mm::vma::teardown_retire(teardown_slot);
                    fixed_evict_attempts += 1;
                    // Rare event (a MAP_FIXED that lost the Phase-2a→Phase-3 race
                    // to a sibling and had to re-evict): log unconditionally, same
                    // as the `[MMAP-ERR]` error line, so a race caught-and-fixed is
                    // observable without a debug feature flag.
                    crate::serial_println!(
                        "[MMAP] pid={} MAP_FIXED re-evicted a raced overlap at base={:#x} len={:#x} (attempt {})",
                        pid, cur_base, length, fixed_evict_attempts
                    );
                    continue 'evict; // re-acquire the lock, retry at the same base
                }
            }
        };

        match installed {
            Some(b) => b as i64,
            None => {
                crate::serial_println!(
                    "[MMAP-ERR] pid={} insert_vma failed: base={:#x} len={:#x} flags={:#x} fd={} fixed_evict_attempts={}",
                    pid, cur_base, length, flags, fd as i64, fixed_evict_attempts
                );
                -12 // ENOMEM
            }
        }
    };

    // A MAP_FIXED replacement (Phase 2a above) may have dropped the last pin of
    // an unlinked shm inode under PROCESS_TABLE; free it now that the lock is
    // released.  No-op when nothing was unpinned.  See vfs::reap_pending_inodes.
    crate::vfs::reap_pending_inodes();
    result
}

/// munmap — Unmap a region of the current process's address space.
///
/// For each mapped page the reference count is decremented.  When it
/// reaches zero the physical frame is returned to the PMM.
/// `#[track_caller]` so the clear-provenance stamp names where the unmap was
/// requested — the `munmap(2)` dispatch, or one of the `mremap(2)` shrink/move
/// paths that reuse this routine — rather than this function's own body.
#[track_caller]
pub(crate) fn sys_munmap(addr: u64, length: u64) -> i64 {
    let from = core::panic::Location::caller();

    if length == 0 || addr & 0xFFF != 0 {
        return -22; // EINVAL
    }
    // POSIX munmap: EINVAL when "addresses in the range [addr,addr+len) are
    // outside the valid range for the address space of a process".  Refused
    // before any lock or page-table access; the walker below would otherwise
    // clear entries of the shared kernel half.
    let length = match user_page_range(addr, length) {
        Ok((_, end)) => end - addr,
        Err(_) => return -22, // EINVAL
    };
    let pid = crate::proc::current_pid_lockless();

    // ── Phase 1 (lock) — capture cr3 AND remove the VMA records first. ────
    //
    // The remove_range call MUST happen before the lock-free PTE clear so
    // that a concurrent page fault on another CPU cannot find a stale VMA
    // covering the range and demand-page a fresh frame into it.  The
    // page-fault handler's `find_vma` lookup runs under PROCESS_TABLE
    // (see arch::x86_64::idt::handle_page_fault), so once Phase 1 commits
    // a fault on the unmapped range will return None → SIGSEGV (the
    // expected outcome for an unmapped address).
    //
    // Phase 2 (the bulk PTE clear + frame free) runs WITHOUT the lock so
    // unmapping a large region (e.g. ld-linux's libxul placeholder during
    // execve teardown) doesn't stall every other CPU's page-fault handler
    // or freeze kdb introspection.
    let (cr3, owned_lo, owned_hi, teardown_slot) = {
        let mut procs = crate::proc::PROCESS_TABLE.lock();
        let space = match crate::proc::address_space_mut(&mut procs, pid) {
            Some(s) => s,
            None => return 0, // No address space — nothing to unmap.
        };
        let cr3 = space.cr3;
        // Diagnostic only: sample the union extent of the caller's own
        // mappings inside the requested range, before they are removed, so a
        // later fault on a page this call cleared can tell whether that page
        // was one the caller actually held.  Read-only; does not affect what
        // is removed or cleared.
        #[cfg(feature = "firefox-test-core")]
        let (owned_lo, owned_hi) = {
            let end = addr.saturating_add(length);
            let mut lo = u64::MAX;
            let mut hi = 0u64;
            let mut n = 0u64;
            let mut covered = 0u64;
            for vma in space.areas.iter() {
                let (vb, ve) = (vma.base, vma.base.saturating_add(vma.length));
                if vb < end && ve > addr {
                    lo = lo.min(vb.max(addr));
                    hi = hi.max(ve.min(end));
                    n += 1;
                    covered += ve.min(end) - vb.max(addr);
                }
            }
            // An unmap spanning far more address space than the mappings it
            // actually covers is worth seeing in full: it is the shape that
            // would sweep an unrelated live mapping placed in one of the holes.
            // Rare by construction, so the serial cost is bounded.
            if length >= (64u64 << 20) {
                crate::serial_println!(
                    "[UNMAP/HUGE] pid={} tid={} from={}:{} addr={:#x} len={:#x} \
                     n_vmas={} covered={:#x} hole={:#x} extent=[{:#x},{:#x})",
                    pid, crate::proc::current_tid(), from.file(), from.line(),
                    addr, length, n, covered, length.saturating_sub(covered),
                    if hi > lo { lo } else { 0 }, if hi > lo { hi } else { 0 },
                );
            }
            if hi > lo { (lo, hi) } else { (0, 0) }
        };
        #[cfg(not(feature = "firefox-test-core"))]
        let (owned_lo, owned_hi) = (0u64, 0u64);
        let _ = space.remove_range(addr, length);
        // Reserve the range before the lock is released.  From here until the
        // Phase 2 clear below, no VMA describes these addresses, so without a
        // reservation `find_free_range` would hand them to a concurrent mmap
        // in this same address space — and Phase 2 would then clear the new
        // mapping's entries.  See `vma::teardown_publish`.
        let slot = crate::mm::vma::teardown_publish(
            cr3,
            addr,
            addr.saturating_add(length),
        );
        (cr3, owned_lo, owned_hi, slot)
    }; // PROCESS_TABLE released here

    // remove_range above (run under PROCESS_TABLE) may have dropped the last pin
    // of an unlinked shm inode; free it now that the lock is released.  No-op
    // when nothing was unpinned.  See vfs::reap_pending_inodes.  This is the
    // POSIX shm teardown moment: munmap of the final mapping of an already
    // shm_unlink'd region frees the inode here.
    crate::vfs::reap_pending_inodes();

    // ── Phase 2 (lock-free) — clear PTEs and release backing frames. ──────
    // Publish the range while it is being cleared so the placement path can
    // observe an address being handed out inside it.
    #[cfg(feature = "firefox-test-core")]
    let inflight_slot = crate::mm::w215_diag::inflight_unmap_begin(
        cr3, addr, addr.saturating_add(length),
    );
    crate::mm::vmm::unmap_and_free_range_in_ctx(
        cr3,
        addr,
        length,
        Some(crate::mm::vmm::ClearCtx {
            req_lo: addr,
            req_hi: addr.saturating_add(length),
            rm_lo: owned_lo,
            rm_hi: owned_hi,
        }),
        from,
    );
    #[cfg(feature = "firefox-test-core")]
    crate::mm::w215_diag::inflight_unmap_end(inflight_slot);
    // The entries are clear: the range is now genuinely free and may be placed.
    crate::mm::vma::teardown_retire(teardown_slot);

    0
}

/// brk — Adjust the program break (heap end).
///
/// If `new_brk` is 0, returns the current break.
/// Otherwise sets the break and returns the new value.
pub(crate) fn sys_brk(new_brk: u64) -> i64 {
    let pid = crate::proc::current_pid_lockless();
    // A break outside the user half is refused the way brk(2) reports any
    // failure: the current break is returned unchanged.  Treating it as the
    // query form keeps the heap record from ever describing kernel-half
    // addresses (which a later shrink would hand to the unmap walker).
    let new_brk = if user_page_range(0, new_brk).is_ok() { new_brk } else { 0 };

    // ── kstack-depth probe at brk entry ──────────────────────────────
    // The STACK_CANARY_CORRUPT investigation (post-task #229) needs to
    // know how deep the kernel stack is when `sys_brk` runs, so the
    // brk path can be correlated with later canary-fail events.  We
    // capture the live RSP and emit a single structured line under
    // `syscall-trace`.  The probe is `#[inline(never)]` indirectly via
    // the function boundary so the captured RSP includes this frame.
    #[cfg(feature = "syscall-trace")]
    {
        let tid = crate::proc::current_tid();
        let rsp_live = crate::proc::current_kernel_rsp_live();
        let (kstack_base, kstack_size) = {
            let threads = crate::proc::THREAD_TABLE.lock();
            threads.iter().find(|t| t.tid == tid)
                .map(|t| (t.kernel_stack_base, t.kernel_stack_size))
                .unwrap_or((0, 0))
        };
        let kstack_top = kstack_base.wrapping_add(kstack_size);
        let depth_used = if kstack_base > 0 {
            kstack_top.wrapping_sub(rsp_live)
        } else { 0 };
        let was_emergency = crate::proc::was_emergency_kstack(kstack_base);
        crate::serial_println!(
            "[BRK/ENTRY] tid={} pid={} new_brk={:#x} rsp={:#x} base={:#x} size={:#x} top={:#x} depth={:#x} was_emergency_4k={}",
            tid, pid, new_brk, rsp_live, kstack_base, kstack_size, kstack_top, depth_used, was_emergency,
        );
    }

    let mut procs = crate::proc::PROCESS_TABLE.lock();
    // A vfork child moves its parent's break (`address_space_owner`).
    let space = match crate::proc::address_space_or_kernel(&mut procs, pid) {
        Ok(s) => s,
        Err(e) => return e,
    };

    if new_brk == 0 {
        return space.brk as i64;
    }

    space.adjust_brk(new_brk) as i64
}

// ===== Identity / credential syscalls =======================================

pub(crate) fn sys_getppid() -> i64 {
    let pid = crate::proc::current_pid_lockless();
    let procs = crate::proc::PROCESS_TABLE.lock();
    match procs.iter().find(|p| p.pid == pid) {
        Some(p) => p.parent_pid as i64,
        None => -3,
    }
}

pub(crate) fn sys_getuid() -> i64 {
    let pid = crate::proc::current_pid_lockless();
    let procs = crate::proc::PROCESS_TABLE.lock();
    match procs.iter().find(|p| p.pid == pid) {
        Some(p) => p.uid as i64,
        None => -3,
    }
}

pub(crate) fn sys_getgid() -> i64 {
    let pid = crate::proc::current_pid_lockless();
    let procs = crate::proc::PROCESS_TABLE.lock();
    match procs.iter().find(|p| p.pid == pid) {
        Some(p) => p.gid as i64,
        None => -3,
    }
}

pub(crate) fn sys_geteuid() -> i64 {
    let pid = crate::proc::current_pid_lockless();
    let procs = crate::proc::PROCESS_TABLE.lock();
    match procs.iter().find(|p| p.pid == pid) {
        Some(p) => p.euid as i64,
        None => -3,
    }
}

pub(crate) fn sys_getegid() -> i64 {
    let pid = crate::proc::current_pid_lockless();
    let procs = crate::proc::PROCESS_TABLE.lock();
    match procs.iter().find(|p| p.pid == pid) {
        Some(p) => p.egid as i64,
        None => -3,
    }
}

pub(crate) fn sys_umask(new_mask: u32) -> i64 {
    let pid = crate::proc::current_pid_lockless();
    let mut procs = crate::proc::PROCESS_TABLE.lock();
    match procs.iter_mut().find(|p| p.pid == pid) {
        Some(p) => {
            let old = p.umask;
            p.umask = new_mask & 0o777;
            old as i64
        }
        None => -3,
    }
}

// ===== VFS syscalls =========================================================

/// getcwd(buf, size) → length of the path, without its NUL.
///
/// getcwd(3): EINVAL for a zero `size`, ERANGE if the path and its NUL do not
/// fit, EFAULT for a bad `buf` (NULL included), ENOENT if the directory has been
/// removed.
pub(crate) fn sys_getcwd(buf: *mut u8, size: usize) -> i64 {
    if size == 0 {
        return -22; // EINVAL
    }

    // Snapshot the path: the page-fault handler needs PROCESS_TABLE, so it must
    // not be held across the store.
    let pid = crate::proc::current_pid_lockless();
    let mut cwd = {
        let procs = crate::proc::PROCESS_TABLE.lock();
        match procs.iter().find(|p| p.pid == pid) {
            Some(p) if p.cwd.len() >= size => return -34, // ERANGE
            Some(p) => {
                let mut v = alloc::vec::Vec::with_capacity(p.cwd.len() + 1);
                v.extend_from_slice(p.cwd.as_bytes());
                v
            }
            None => return -3,
        }
    };
    // How the VFS marks a removed directory, unless one is really called that.
    if cwd.ends_with(b" (deleted)")
        && core::str::from_utf8(&cwd).map_or(true, |d| crate::vfs::canonical_dir(d).is_err())
    {
        return -2; // ENOENT
    }
    cwd.push(0);
    match crate::mm::uaccess::copy_out_user(buf as u64, &cwd) {
        Ok(()) => cwd.len() as i64 - 1,
        Err(e) => e.errno(),
    }
}

/// Copy in a pathname given by address and length, and make it absolute.
fn copy_path(path_ptr: *const u8, path_len: usize) -> Result<alloc::string::String, i64> {
    // Owned copy under SMAP bracket — same pattern as sys_exec, so the
    // downstream stat/PROCESS_TABLE work runs against a kernel String.
    let path_owned = {
        let _g = unsafe { crate::arch::x86_64::smap::UserGuard::new() };
        let slice = unsafe { core::slice::from_raw_parts(path_ptr, path_len) };
        match core::str::from_utf8(slice) {
            Ok(s) => alloc::string::String::from(s),
            Err(_) => return Err(-22),
        }
    };
    use crate::subsys::linux::syscall::{resolve_at_str, AT_FDCWD};
    resolve_at_str(AT_FDCWD, &path_owned)
}

/// chdir: the working directory is kept as the canonical name of the directory,
/// which is what getcwd(3) has to return.
pub(crate) fn sys_chdir(path_ptr: *const u8, path_len: usize) -> i64 {
    let cwd = match copy_path(path_ptr, path_len) {
        Ok(p) => crate::vfs::canonical_dir(&p),
        Err(e) => return e,
    };
    let cwd = match cwd {
        Ok(d) => d,
        Err(e) => return crate::subsys::linux::errno::vfs_err(e),
    };

    let pid = crate::proc::current_pid_lockless();
    let mut procs = crate::proc::PROCESS_TABLE.lock();
    match procs.iter_mut().find(|p| p.pid == pid) {
        Some(p) => {
            p.cwd = cwd;
            0
        }
        None => -3,
    }
}

pub(crate) fn sys_mkdir(path_ptr: *const u8, path_len: usize) -> i64 {
    match copy_path(path_ptr, path_len).map(|p| crate::vfs::mkdir(&p)) {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => crate::subsys::linux::errno::vfs_err(e),
        Err(e) => e,
    }
}

/// rmdir or unlink, as `kind` says.
pub(crate) fn sys_remove(path_ptr: *const u8, path_len: usize, kind: crate::vfs::Unlink) -> i64 {
    match copy_path(path_ptr, path_len).map(|p| crate::vfs::unlink(&p, kind)) {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => crate::subsys::linux::errno::vfs_err(e),
        Err(e) => e,
    }
}

/// Kernel stat buffer layout (64 bytes, matches what userspace expects):
/// Offsets (all little-endian):
///   0: u64  inode
///   8: u32  file_type (0=regular, 1=dir, 2=symlink, 3=chardev, 4=blkdev, 5=pipe)
///  12: u32  permissions
///  16: u64  size
///  24: u64  (reserved)
///  32: u64  (reserved)
///  40..64: padding
const STAT_BUF_SIZE: usize = 64;

/// Store that structure at user address `buf`: 0, or `-EFAULT`.
#[inline(never)] // keeps its buffer out of the frame the file-system call runs in
fn put_stat_buf(st: &crate::vfs::FileStat, buf: *mut u8) -> i64 {
    let mut out = [0u8; STAT_BUF_SIZE];
    let ino = st.inode.to_le_bytes();
    out[0..8].copy_from_slice(&ino);

    let ft: u32 = match st.file_type {
        crate::vfs::FileType::RegularFile => 0,
        crate::vfs::FileType::Directory => 1,
        crate::vfs::FileType::SymLink => 2,
        crate::vfs::FileType::CharDevice => 3,
        crate::vfs::FileType::BlockDevice => 4,
        crate::vfs::FileType::Pipe => 5,
        crate::vfs::FileType::EventFd => 5,    // report as FIFO
        crate::vfs::FileType::TimerFd | crate::vfs::FileType::SignalFd |
        crate::vfs::FileType::InotifyFd => 5,  // report as FIFO
        crate::vfs::FileType::PtyMaster | crate::vfs::FileType::PtySlave => 3, // character device
        crate::vfs::FileType::Socket  => 12,   // DT_SOCK substitute
    };
    out[8..12].copy_from_slice(&ft.to_le_bytes());
    out[12..16].copy_from_slice(&st.permissions.to_le_bytes());
    out[16..24].copy_from_slice(&st.size.to_le_bytes());
    match crate::mm::uaccess::copy_out_user(buf as u64, &out) {
        Ok(()) => 0,
        Err(e) => e.errno(),
    }
}

pub(crate) fn sys_stat(path_ptr: *const u8, path_len: usize, stat_buf: *mut u8) -> i64 {
    match copy_path(path_ptr, path_len).map(|p| crate::vfs::stat(&p)) {
        Ok(Ok(st)) => put_stat_buf(&st, stat_buf),
        Ok(Err(e)) => crate::subsys::linux::errno::vfs_err(e),
        Err(e) => e,
    }
}

pub(crate) fn sys_fstat(fd_num: usize, stat_buf: *mut u8) -> i64 {
    let pid = crate::proc::current_pid_lockless();
    let procs = crate::proc::PROCESS_TABLE.lock();
    let proc = match procs.iter().find(|p| p.pid == pid) {
        Some(p) => p,
        None => return -3,
    };

    let fd = match proc.file_descriptors.get(fd_num).and_then(|f| f.as_ref()) {
        Some(fd) => fd,
        None => return -9, // EBADF
    };

    if fd.is_console {
        // Synthesize a stat for console fds
        let st = crate::vfs::FileStat {
            inode: 0,
            file_type: crate::vfs::FileType::CharDevice,
            size: 0,
            permissions: 0o666,
            created: 0,
            modified: 0,
            accessed: 0,
        };
        drop(procs); // the page-fault handler needs it
        return put_stat_buf(&st, stat_buf);
    }
    if let Some(object) = fd.object_stat() {
        drop(procs);
        return put_stat_buf(&object.stat, stat_buf);
    }

    let mount_idx = fd.mount_idx;
    let inode = fd.inode;
    drop(procs);

    // Snapshot the Arc<FS> under MOUNTS and drop the lock before dispatching
    // stat().  Block-backed FS stat() reaches virtio I/O which calls
    // schedule(); holding the non-yielding MOUNTS spinlock across that point
    // produces a cross-thread spinlock deadlock on SMP (confirmed GDB autopsy
    // — see PR #476).  Per POSIX fstat(2): the implementation must not hold a
    // non-reentrant kernel lock across a potentially blocking I/O operation.
    match crate::vfs::fs_at(mount_idx) {
        Some((fs, _)) => match fs.stat(inode) {
            Ok(st) => put_stat_buf(&st, stat_buf),
            Err(e) => crate::subsys::linux::errno::vfs_err(e),
        },
        None => -9,
    }
}

pub(crate) fn sys_lseek(fd_num: usize, offset: i64, whence: u32) -> i64 {
    const SEEK_SET: u32 = 0;
    const SEEK_CUR: u32 = 1;
    const SEEK_END: u32 = 2;

    let pid = crate::proc::current_pid_lockless();

    // ── SEEK_SET / SEEK_CUR: no FS I/O needed ─────────────────────────────
    // Handle these entirely under PROCESS_TABLE and return early.  All
    // borrows from `procs` end when the enclosing block closes, which lets us
    // take the lock again below for SEEK_END without confusing the borrow
    // checker.
    if whence == SEEK_SET || whence == SEEK_CUR {
        let mut procs = crate::proc::PROCESS_TABLE.lock();
        let proc = match procs.iter_mut().find(|p| p.pid == pid) {
            Some(p) => p,
            None => return -3,
        };
        let fd = match proc.file_descriptors.get_mut(fd_num).and_then(|f| f.as_mut()) {
            Some(fd) => fd,
            None => return -9,
        };
        if fd.is_console {
            return -29; // ESPIPE
        }
        if whence == SEEK_SET {
            if offset < 0 {
                return -22; // EINVAL
            }
            fd.offset = offset as u64;
            return offset;
        } else {
            // SEEK_CUR
            let new_off = fd.offset as i64 + offset;
            if new_off < 0 {
                return -22;
            }
            fd.offset = new_off as u64;
            return new_off;
        }
    }

    if whence != SEEK_END {
        return -22; // EINVAL — unknown whence
    }

    // ── SEEK_END: must query file size via FS stat() ──────────────────────
    // Block-backed filesystems (ext2, fat32, ntfs) reach virtio block I/O
    // which calls schedule(); holding the non-yielding PROCESS_TABLE or
    // MOUNTS spinlock across that yields a cross-thread SMP deadlock
    // (GDB-confirmed: PR #476).
    //
    // Per POSIX lseek(2) §DESCRIPTION: the new offset for SEEK_END is
    // the file size plus the signed adjustment `offset`.
    //
    // Protocol:
    //   Step A — acquire PROCESS_TABLE; validate fd; snapshot mount_idx +
    //             inode (Copy types — no borrows escape the block); drop.
    //   Step B — call fs_at() + stat() with NO spinlocks held.
    //   Step C — reacquire PROCESS_TABLE; re-validate fd identity (the fd
    //             may have been closed or recycled while we were in stat());
    //             store the new offset.

    // Step A: snapshot under PROCESS_TABLE (all borrows end at block close).
    let (mount_idx, inode) = {
        let procs = crate::proc::PROCESS_TABLE.lock();
        let proc = match procs.iter().find(|p| p.pid == pid) {
            Some(p) => p,
            None => return -9,
        };
        let fd = match proc.file_descriptors.get(fd_num).and_then(|f| f.as_ref()) {
            Some(fd) => fd,
            None => return -9, // EBADF
        };
        if fd.is_console {
            return -29; // ESPIPE
        }
        (fd.mount_idx, fd.inode)
    }; // PROCESS_TABLE released here

    // Step B: stat() with no kernel spinlocks held.
    // fs_at() acquires MOUNTS, clones the Arc<FS>, drops MOUNTS, returns.
    let file_size = match crate::vfs::fs_at(mount_idx) {
        Some((fs, _)) => match fs.stat(inode) {
            Ok(st) => st.size,
            Err(_) => return -9, // EIO / stat failed
        },
        None => return -9, // mount entry disappeared
    };

    let new_off = file_size as i64 + offset;
    if new_off < 0 {
        return -22; // EINVAL — per POSIX lseek(2)
    }

    // Step C: reacquire and re-validate.  close(2) on another thread while
    // lseek(2) is in-flight is valid per POSIX; return EBADF for stale fds.
    let mut procs = crate::proc::PROCESS_TABLE.lock();
    let proc = match procs.iter_mut().find(|p| p.pid == pid) {
        Some(p) => p,
        None => return -9, // process exited between steps A and C
    };
    let fd = match proc.file_descriptors.get_mut(fd_num).and_then(|f| f.as_mut()) {
        Some(f) => f,
        None => return -9, // fd closed while stat was in-flight (EBADF)
    };
    // Identity guard: if the slot was recycled to a different file the
    // computed offset is stale — treat as EBADF.
    if fd.mount_idx != mount_idx || fd.inode != inode {
        return -9;
    }
    fd.offset = new_off as u64;
    new_off
}

pub(crate) fn sys_dup(old_fd: usize) -> i64 {
    dup_from(old_fd, 0, false)
}

/// Duplicate `old_fd` to the lowest free number that is at least `min`, with
/// close-on-exec set to `cloexec`: dup(2), and fcntl(2) F_DUPFD and
/// F_DUPFD_CLOEXEC.  POSIX.1-2017 fcntl(): EINVAL if `min` is not below the
/// limit on open descriptors, EMFILE if no number from `min` up is free.
pub(crate) fn dup_from(old_fd: usize, min: usize, cloexec: bool) -> i64 {
    let pid = crate::proc::current_pid_lockless();
    let mut procs = crate::proc::PROCESS_TABLE.lock();
    let proc = match crate::proc::process_for_open(&mut procs, pid) {
        Some(p) => p,
        None => return -3,
    };

    let mut fd_clone = match proc.file_descriptors.get(old_fd).and_then(|f| f.as_ref()) {
        Some(fd) => fd.clone(),
        None => return -9,
    };

    let limit = proc.rlimits_soft[7].min(crate::vfs::MAX_FDS_PER_PROCESS as u64) as usize;
    if min > 0 && min >= limit {
        return -22; // EINVAL
    }

    // Per POSIX dup(2): "The duplicate descriptor shall have its
    // close-on-exec flag cleared."  Only F_DUPFD_CLOEXEC sets it.
    fd_clone.cloexec = cloexec;

    // Choose the lowest free slot before taking the reference below, so a
    // full table (EMFILE) leaves the object's count alone.  A reference no
    // descriptor owns would keep the pipe or socket open for good, and its
    // peer would never see the last close.
    let slot = match (min..limit)
        .find(|&i| proc.file_descriptors.get(i).map_or(true, |f| f.is_none()))
    {
        Some(i) => i,
        None => return -24, // EMFILE
    };
    while proc.file_descriptors.len() <= slot {
        proc.file_descriptors.push(None);
    }

    // Bump the underlying resource's open-file-description refcount so
    // that a close(2) on either the old or new fd does not prematurely
    // destroy the shared object.  Per POSIX.1-2017 §2.14 and dup(2):
    // "the duplicate and original file descriptors refer to the same open
    // file description".  Gate on UNIX_SOCKET_FLAG rather than mount_idx
    // alone: AF_INET sockets also use mount_idx==usize::MAX but have a
    // distinct refcount path.
    if fd_clone.file_type == crate::vfs::FileType::Socket
        && fd_clone.flags & UNIX_SOCKET_FLAG != 0
    {
        crate::net::unix::inc_ref(fd_clone.inode);
    }
    // Same for anonymous pipe ends — the duplicate must count as an
    // independent reader/writer reference.  Without this, `close(2)` on
    // either fd drops the pipe's count to zero and the still-open end
    // observes a phantom EOF / EPIPE.
    if fd_clone.file_type == crate::vfs::FileType::Pipe
        && fd_clone.mount_idx == usize::MAX
        && fd_clone.flags & 0x8000_0000 != 0
    {
        if fd_clone.flags & 1 == 1 {
            crate::ipc::pipe::pipe_add_writer(fd_clone.inode);
        } else {
            crate::ipc::pipe::pipe_add_reader(fd_clone.inode);
        }
    }
    // And eventfd slots — the duplicate is one more reference to the same
    // open file description (POSIX.1-2017 §2.14 / dup(2)); close(2) frees
    // the counter slot only when the last reference drops.
    if fd_clone.file_type == crate::vfs::FileType::EventFd {
        crate::ipc::eventfd::inc_ref(fd_clone.inode);
    }
    // And inotify instances, for the same reason.
    if fd_clone.file_type == crate::vfs::FileType::InotifyFd {
        crate::ipc::inotify::inc_ref(fd_clone.inode);
    }
    crate::proc::add_shared_ref(&fd_clone);

    proc.file_descriptors[slot] = Some(fd_clone);
    slot as i64
}

pub(crate) fn sys_dup2(old_fd: usize, new_fd: usize) -> i64 {
    let pid = crate::proc::current_pid_lockless();
    let mut procs = crate::proc::PROCESS_TABLE.lock();
    let proc = match crate::proc::process_for_open(&mut procs, pid) {
        Some(p) => p,
        None => return -3,
    };

    if old_fd == new_fd {
        // Check old_fd is valid
        return match proc.file_descriptors.get(old_fd).and_then(|f| f.as_ref()) {
            Some(_) => new_fd as i64,
            None => -9,
        };
    }

    let mut fd_clone = match proc.file_descriptors.get(old_fd).and_then(|f| f.as_ref()) {
        Some(fd) => fd.clone(),
        None => return -9,
    };

    // POSIX dup2(): EBADF if `fildes2` is negative or not below {OPEN_MAX}
    // (the soft RLIMIT_NOFILE, as for open(2)).  A negative int arrives here
    // as a huge usize.  Checked before a reference is taken and before the
    // table is grown to reach `new_fd`.
    let limit = proc.rlimits_soft[7].min(crate::vfs::MAX_FDS_PER_PROCESS as u64);
    if new_fd as u64 >= limit {
        return -9;
    }

    // Per POSIX dup2(2): the duplicate's close-on-exec flag is cleared.
    fd_clone.cloexec = false;

    // Bump the underlying resource's open-file-description refcount.
    // Same rationale as sys_dup above (POSIX.1-2017 §2.14 / dup2(2)).
    // Use UNIX_SOCKET_FLAG to exclude AF_INET sockets (W216 review).
    if fd_clone.file_type == crate::vfs::FileType::Socket
        && fd_clone.flags & UNIX_SOCKET_FLAG != 0
    {
        crate::net::unix::inc_ref(fd_clone.inode);
    }
    // Same for anonymous pipe ends.
    if fd_clone.file_type == crate::vfs::FileType::Pipe
        && fd_clone.mount_idx == usize::MAX
        && fd_clone.flags & 0x8000_0000 != 0
    {
        if fd_clone.flags & 1 == 1 {
            crate::ipc::pipe::pipe_add_writer(fd_clone.inode);
        } else {
            crate::ipc::pipe::pipe_add_reader(fd_clone.inode);
        }
    }
    // And eventfd slots (same open-file-description rule as sys_dup).
    if fd_clone.file_type == crate::vfs::FileType::EventFd {
        crate::ipc::eventfd::inc_ref(fd_clone.inode);
    }
    // And inotify instances, for the same reason.
    if fd_clone.file_type == crate::vfs::FileType::InotifyFd {
        crate::ipc::inotify::inc_ref(fd_clone.inode);
    }
    crate::proc::add_shared_ref(&fd_clone);

    // Grow the table if needed
    while proc.file_descriptors.len() <= new_fd {
        proc.file_descriptors.push(None);
    }

    // Close existing fd at new_fd: per POSIX dup2(2), "If `fildes2` is
    // already a valid open file descriptor, it shall be closed first,
    // unless `fildes` is equal to `fildes2`."  The slot changes hands under
    // the lock; the displaced descriptor's object is released after it,
    // because the release may ring the poll bell (see
    // `proc::release_detached_fd`).
    let displaced = proc.file_descriptors[new_fd].replace(fd_clone);
    drop(procs);
    if let Some(prev) = displaced {
        crate::proc::release_detached_fd(&prev);
    }
    new_fd as i64
}

/// pipe(pipefd[2]) — create a pipe.
///
/// Writes exactly 8 bytes: `int pipefd[2]` = two 4-byte signed integers,
/// as specified by pipe(2) — https://man7.org/linux/man-pages/man2/pipe.2.html
/// and POSIX.1-2017.  The previous `*mut u64` signature wrote 16 bytes
/// (2 × u64), which overran the caller's 8-byte buffer (CWE-787).
///
/// A `fds_out` that cannot be written, NULL included, is EFAULT.
pub(crate) fn sys_pipe(fds_out: u64) -> i64 {
    match open_pipe(fds_out, 0) {
        Ok((ri, wi, pipe_id)) => {
            crate::serial_println!("[SYSCALL] pipe() -> [{}, {}] (pipe_id={})", ri, wi, pipe_id);
            0
        }
        Err(errno) => errno,
    }
}

/// Create a pipe, store its two descriptor numbers at user address `fds_out`
/// and open the descriptors.  Returns (read fd, write fd, pipe ID), or an errno
/// with neither a descriptor nor the pipe left behind (pipe(2), pipe2(2)).
/// `extra_flags` holds O_CLOEXEC (0x0008_0000) and O_NONBLOCK (0x0800).
pub(crate) fn open_pipe(fds_out: u64, extra_flags: u32) -> Result<(usize, usize, u64), i64> {
    let pipe_id = crate::ipc::pipe::create_pipe();
    match install_pipe(pipe_id, fds_out, extra_flags) {
        Ok((ri, wi)) => Ok((ri, wi, pipe_id)),
        Err(errno) => {
            // The reader last: that is the close that frees the pipe.
            crate::ipc::pipe::pipe_close_writer(pipe_id);
            crate::ipc::pipe::pipe_close_reader(pipe_id);
            Err(errno)
        }
    }
}

/// The descriptor half of [`open_pipe`].
///
/// The numbers are stored BEFORE the descriptors are opened: descriptors that
/// were already open could be used, closed or replaced by another thread
/// before a failed store took them back.  The store may take a page fault,
/// which needs PROCESS_TABLE, so it runs with the lock dropped; if another
/// thread took one of the two slots meanwhile, choose and store again.
fn install_pipe(pipe_id: u64, fds_out: u64, extra_flags: u32) -> Result<(usize, usize), i64> {
    let end = |which: u32| crate::vfs::FileDescriptor {
        mount_idx: usize::MAX,
        inode: pipe_id,
        offset: 0,
        flags: 0x8000_0000 | which | extra_flags, // which: 0 read end, 1 write end
        is_console: false,
        cloexec: extra_flags & 0x0008_0000 != 0,
        file_type: crate::vfs::FileType::Pipe,
        open_path: alloc::string::String::new(),
    };
    let pid = crate::proc::current_pid_lockless();
    let mut stored = None;
    loop {
        let mut procs = crate::proc::PROCESS_TABLE.lock();
        let proc = crate::proc::process_for_open(&mut procs, pid).ok_or(-3i64)?; // ESRCH
        let fds = &mut proc.file_descriptors;
        // The two lowest free slots, in or just past the table.
        let mut free = (0..crate::vfs::MAX_FDS_PER_PROCESS)
            .filter(|&i| fds.get(i).map_or(true, |f| f.is_none()));
        let (ri, wi) = match (free.next(), free.next()) {
            (Some(r), Some(w)) => (r, w),
            _ => return Err(-24), // EMFILE
        };
        drop(free);
        if stored != Some((ri, wi)) {
            drop(procs);
            // int pipefd[2] = 8 bytes.
            let mut out = [0u8; 8];
            out[..4].copy_from_slice(&(ri as u32).to_ne_bytes());
            out[4..].copy_from_slice(&(wi as u32).to_ne_bytes());
            crate::mm::uaccess::copy_out_user(fds_out, &out).map_err(|e| e.errno())?;
            stored = Some((ri, wi));
            #[cfg(feature = "test-mode")]
            crate::proc::exit_test_hook::group_exit_at(crate::proc::exit_test_hook::AT_FD_INSTALL);
            continue;
        }
        while fds.len() <= wi { fds.push(None); }
        fds[ri] = Some(end(0));
        fds[wi] = Some(end(1));
        return Ok((ri, wi));
    }
}

/// Check if a file descriptor is a pipe.
pub(crate) fn is_pipe_fd(pid: u64, fd_num: usize) -> bool {
    let procs = crate::proc::PROCESS_TABLE.lock();
    procs.iter().find(|p| p.pid == pid)
        .and_then(|p| p.file_descriptors.get(fd_num))
        .and_then(|f| f.as_ref())
        .map(|f| f.mount_idx == usize::MAX && f.flags & 0x8000_0000 != 0)
        .unwrap_or(false)
}

/// Check if a file descriptor is a socket.
pub(crate) fn is_socket_fd(pid: u64, fd_num: usize) -> bool {
    let procs = crate::proc::PROCESS_TABLE.lock();
    procs.iter().find(|p| p.pid == pid)
        .and_then(|p| p.file_descriptors.get(fd_num))
        .and_then(|f| f.as_ref())
        .map(|f| f.mount_idx == usize::MAX && f.flags & 0x4000_0000 != 0)
        .unwrap_or(false)
}

/// Allocate a new socket fd for the given process, returning the fd number.
///
/// `cloexec` and `nonblock` are extracted from the `type` argument of
/// `socket(2)` (SOCK_CLOEXEC = 0x80000, SOCK_NONBLOCK = 0x800) and must be
/// applied to the resulting fd atomically — POSIX.1-2017 socket(2).
/// O_NONBLOCK is stored as bit 0x0800 in the fd flags field so that
/// subsequent `fcntl(F_GETFL)` calls see it correctly.
pub(crate) fn alloc_socket_fd(
    pid: u64,
    socket_id: u64,
    sock_type: u32,
    cloexec: bool,
    nonblock: bool,
) -> i64 {
    let mut flag_bits: u32 = SOCKET_FLAG | (sock_type & 0x03);
    if nonblock {
        flag_bits |= 0x0800; // O_NONBLOCK
    }
    let fd = crate::vfs::FileDescriptor {
        mount_idx: usize::MAX,
        inode: socket_id,
        offset: 0,
        flags: flag_bits,
        is_console: false,
        cloexec,
        file_type: crate::vfs::FileType::CharDevice,
        open_path: alloc::string::String::new(),
    };
    crate::proc::install_fd(pid, fd)
}

/// Get the pipe_id for a pipe file descriptor.
pub(crate) fn get_pipe_id(pid: u64, fd_num: usize) -> u64 {
    let procs = crate::proc::PROCESS_TABLE.lock();
    procs.iter().find(|p| p.pid == pid)
        .and_then(|p| p.file_descriptors.get(fd_num))
        .and_then(|f| f.as_ref())
        .map(|f| f.inode)
        .unwrap_or(0)
}

/// Get the socket_id for a socket file descriptor.
pub(crate) fn get_socket_id(pid: u64, fd_num: usize) -> u64 {
    let procs = crate::proc::PROCESS_TABLE.lock();
    procs.iter().find(|p| p.pid == pid)
        .and_then(|p| p.file_descriptors.get(fd_num))
        .and_then(|f| f.as_ref())
        .map(|f| f.inode)
        .unwrap_or(u64::MAX)
}

/// Check if a file descriptor is an eventfd.
pub(crate) fn is_eventfd_fd(pid: u64, fd_num: usize) -> bool {
    let procs = crate::proc::PROCESS_TABLE.lock();
    procs.iter().find(|p| p.pid == pid)
        .and_then(|p| p.file_descriptors.get(fd_num))
        .and_then(|f| f.as_ref())
        .map(|f| f.file_type == crate::vfs::FileType::EventFd)
        .unwrap_or(false)
}

/// Get the eventfd slot ID for a file descriptor.
pub(crate) fn get_eventfd_id(pid: u64, fd_num: usize) -> u64 {
    let procs = crate::proc::PROCESS_TABLE.lock();
    procs.iter().find(|p| p.pid == pid)
        .and_then(|p| p.file_descriptors.get(fd_num))
        .and_then(|f| f.as_ref())
        .map(|f| f.inode)
        .unwrap_or(u64::MAX)
}

// ── timerfd / signalfd / inotifyfd helpers ────────────────────────────────────

pub(crate) fn is_timerfd_fd(pid: u64, fd_num: usize) -> bool {
    let procs = crate::proc::PROCESS_TABLE.lock();
    procs.iter().find(|p| p.pid == pid)
        .and_then(|p| p.file_descriptors.get(fd_num))
        .and_then(|f| f.as_ref())
        .map(|f| f.file_type == crate::vfs::FileType::TimerFd)
        .unwrap_or(false)
}

pub(crate) fn get_timerfd_id(pid: u64, fd_num: usize) -> u64 {
    let procs = crate::proc::PROCESS_TABLE.lock();
    procs.iter().find(|p| p.pid == pid)
        .and_then(|p| p.file_descriptors.get(fd_num))
        .and_then(|f| f.as_ref())
        .map(|f| f.inode)
        .unwrap_or(u64::MAX)
}

pub(crate) fn is_signalfd_fd(pid: u64, fd_num: usize) -> bool {
    let procs = crate::proc::PROCESS_TABLE.lock();
    procs.iter().find(|p| p.pid == pid)
        .and_then(|p| p.file_descriptors.get(fd_num))
        .and_then(|f| f.as_ref())
        .map(|f| f.file_type == crate::vfs::FileType::SignalFd)
        .unwrap_or(false)
}

pub(crate) fn get_signalfd_id(pid: u64, fd_num: usize) -> u64 {
    let procs = crate::proc::PROCESS_TABLE.lock();
    procs.iter().find(|p| p.pid == pid)
        .and_then(|p| p.file_descriptors.get(fd_num))
        .and_then(|f| f.as_ref())
        .map(|f| f.inode)
        .unwrap_or(u64::MAX)
}

pub(crate) fn is_inotify_fd(pid: u64, fd_num: usize) -> bool {
    let procs = crate::proc::PROCESS_TABLE.lock();
    procs.iter().find(|p| p.pid == pid)
        .and_then(|p| p.file_descriptors.get(fd_num))
        .and_then(|f| f.as_ref())
        .map(|f| f.file_type == crate::vfs::FileType::InotifyFd)
        .unwrap_or(false)
}

pub(crate) fn get_inotify_id(pid: u64, fd_num: usize) -> u64 {
    let procs = crate::proc::PROCESS_TABLE.lock();
    procs.iter().find(|p| p.pid == pid)
        .and_then(|p| p.file_descriptors.get(fd_num))
        .and_then(|f| f.as_ref())
        .map(|f| f.inode)
        .unwrap_or(u64::MAX)
}

// ── Poll fd readiness helper ──────────────────────────────────────────────────

/// Compute revents for a single fd given the requested events mask.
/// Returns 0 if fd is not ready for any of the requested events.
///
/// `POLLHUP` is *unconditional* per POSIX `poll(2)` — it is reported
/// regardless of whether the caller requested it in `events`.  On a pipe
/// read-end whose every writer has closed, the kernel must set
/// `POLLHUP`; if data is still buffered it must coexist with `POLLIN`
/// so userspace can drain the remainder before observing EOF.
pub(crate) fn poll_revents(pid: u64, fd: usize, events: u16) -> u16 {
    const POLLIN:    u16 = 0x0001;
    const POLLOUT:   u16 = 0x0004;
    const POLLHUP:   u16 = 0x0010;
    const POLLRDHUP: u16 = 0x2000;
    // Treat fd 0/1/2 as the console stdin/stdout/stderr ONLY when they are
    // genuinely a console fd or are not open at all.  A process may
    // `close()` a standard descriptor and `socketpair()` / `pipe()` / `dup()`
    // a typed fd back into slot 0, 1, or 2 (POSIX guarantees the lowest free
    // descriptor is reused — IEEE 1003.1-2017 §2.14).  Special-casing by fd
    // *number* alone would shadow that real fd and report it as a plain
    // console stream, dropping POLLHUP/POLLIN/POLLRDHUP — the very edge
    // `poll(2)` must surface.  This mirrors the `is_console || (!fd_present
    // && fd_num <= 2)` test used by the TTY/ioctl path, and the `is_console`
    // dispatch in `epoll_poll_events`.
    // A console descriptor of any number is ready when a read of the terminal
    // would return; output never blocks.
    if fd_is_console(pid, fd) {
        let readable = events & POLLIN != 0 && crate::drivers::tty::TTY0.readable_by(pid);
        return events & if readable { POLLIN | POLLOUT } else { POLLOUT };
    }
    if fd <= 2 && fd_is_console_or_absent(pid, fd) {
        return if fd == 0 { events & POLLIN } else { events & POLLOUT };
    }
    if is_eventfd_fd(pid, fd) {
        if crate::ipc::eventfd::is_readable(get_eventfd_id(pid, fd)) { events & POLLIN } else { 0 }
    } else if is_unix_socket_fd(pid, fd) {
        let uid = get_unix_socket_id(pid, fd);
        let has_d = crate::net::unix::has_data(uid);
        let has_p = crate::net::unix::has_pending(uid);
        // A queued SCM_RIGHTS batch whose bound stream offset the reader has
        // reached makes the socket readable even with an empty data ring: a
        // control-only ancillary frame (iov_len==0) IS a readable message per
        // recvmsg(2) / unix(7) / POSIX.1-2017 SCM_RIGHTS, and recvmsg must
        // return it.  Without this, the receiver parks in poll() forever on a
        // pure fd handoff (e.g. an IPC channel/shared-memory fd pass).
        let has_scm = has_scm_deliverable(uid, crate::net::unix::recv_consumed(uid));
        let readable = has_d || has_p || has_scm;
        // [UNIXPOLL] fires on every poll(2) revents computation for an AF_UNIX
        // fd with POLLIN interest — the single highest-frequency syscall-side
        // emitter under Firefox (event-loop poll fan-out across ~100 threads),
        // tens of thousands of lines per boot that saturate serial and throttle
        // the system below the 60 Hz software-vsync cadence.  Trace profile only;
        // `firefox-test-core` is the fast, low-serial functional profile.
        #[cfg(any(feature = "firefox-test-trace", feature = "xeyes-test"))]
        if pid >= 1 && events & POLLIN != 0 {
            crate::serial_println!("[UNIXPOLL] pid={} fd={} uid={} has_data={} avail={} events={:#x}",
                pid, fd, uid, has_d, crate::net::unix::bytes_available(uid), events);
        }
        let mut rev = 0u16;
        if readable { rev |= events & POLLIN; }
        // POLLOUT only when a `write()` would make progress — i.e. the peer's
        // recv ring has room (or the write side can no longer block, e.g.
        // SHUT_WR / peer-gone / not-connected, where `write()` returns -EPIPE
        // / -ENOTCONN without blocking).  Advertising writable unconditionally
        // makes a producer blocked on a full socket busy-spin poll→write→EAGAIN
        // — the stuck-producer pattern `poll(2)` exists to avoid (`man 2 poll`,
        // `man 7 unix`).
        if crate::net::unix::writable(uid) { rev |= events & POLLOUT; }
        // `poll(2)` distinguishes a read-side half-close from a full
        // hang-up, so we report them separately (matching the `epoll(7)`
        // EPOLLRDHUP / EPOLLHUP split):
        if crate::net::unix::read_shutdown(uid) {
            // Read-side half-close (peer `shutdown(SHUT_WR)`, or we did
            // `shutdown(SHUT_RD)`; the connection is still up and still
            // writable).  The read end becomes readable — `read()` returns
            // 0 (EOF) — so `POLLIN` is raised even with an empty buffer, and
            // `POLLRDHUP` ("read EOF, write still valid") is reported when
            // the caller asked for it.  POLLOUT (above) stays set.  No
            // POLLHUP: the connection is not fully dead.  POLLIN is the bit
            // NSPR's wait loop keys on.
            rev |= events & POLLIN;
            rev |= events & POLLRDHUP;
        }
        if crate::net::unix::fully_hung_up(uid) {
            // Full hang-up (SHUT_RDWR both directions, or either endpoint
            // fully closed).  Per POSIX `poll(2)`, `POLLHUP` is reported
            // unconditionally (independent of the requested `events`), and
            // coexists with `POLLIN` while a draining reader observes EOF —
            // mirroring the pipe read-end branch below.
            rev |= POLLHUP;
            rev |= events & POLLIN;
        }
        rev
    } else if is_socket_fd(pid, fd) {
        let sid = get_socket_id(pid, fd);
        let mut rev = 0u16;
        // POLLIN is the data-OR-EOF superset (`socket_read_ready`), not the
        // data-only `socket_has_data`: a TCP connection whose peer FINned
        // with an empty receive buffer (CLOSE-WAIT etc.) must be reported
        // readable so the next recv() returns 0 (EOF) instead of the poller
        // blocking forever (RFC 9293 §3.5 orderly close; `man 2 poll`).
        if crate::net::socket::socket_read_ready(sid) { rev |= events & POLLIN; }
        // `poll(2)` distinguishes a read-side half-close from a full hang-up
        // (mirroring the `epoll(7)` EPOLLRDHUP / EPOLLHUP split and the
        // AF_UNIX branch above).
        let (rdhup, hup) = crate::net::socket::socket_hangup_status(sid);
        if rdhup {
            // Peer FIN received (or local SHUT_RD): read side at EOF.  Raise
            // POLLRDHUP when requested and force POLLIN so a draining reader
            // observes the EOF.  POLLOUT is unaffected — the write direction
            // may still be valid.
            rev |= events & POLLRDHUP;
            rev |= events & POLLIN;
        }
        if hup {
            // Full hang-up: POLLHUP is reported unconditionally (independent
            // of the requested events) and coexists with a draining POLLIN.
            // It is mutually exclusive with POLLOUT, so do not advertise
            // writable for a fully-closed connection.
            rev |= POLLHUP;
            rev |= events & POLLIN;
        } else if crate::net::socket::socket_write_ready(sid) {
            // POLLOUT only when a send() would make progress: the send
            // buffer has room (or the write side can no longer block).  A
            // full send buffer clears POLLOUT so a producer is not woken to
            // a send() that would merely re-block (`man 2 poll`).
            rev |= events & POLLOUT;
        }
        rev
    } else if is_pipe_fd(pid, fd) {
        let pipe_id = get_pipe_id(pid, fd);
        let is_read_end = {
            let procs = crate::proc::PROCESS_TABLE.lock();
            procs.iter().find(|p| p.pid == pid)
                .and_then(|p| p.file_descriptors.get(fd))
                .and_then(|f| f.as_ref())
                .map(|f| f.flags & 0x1 == 0)
                .unwrap_or(false)
        };
        if is_read_end {
            // Per POSIX `poll(2)`:
            //   * `POLLIN`  — data is available to read.
            //   * `POLLHUP` — the peer (writer) has closed; reported even
            //                 when the caller did not request it.  When
            //                 buffered data remains, `POLLHUP` is set
            //                 alongside `POLLIN` so a draining reader can
            //                 consume the tail before observing EOF.
            let mut rev = 0u16;
            if crate::ipc::pipe::pipe_has_data(pipe_id) {
                rev |= events & POLLIN;
            }
            if crate::ipc::pipe::pipe_writer_closed(pipe_id) {
                rev |= POLLHUP;
            }
            rev
        } else {
            events & POLLOUT
        }
    } else if is_timerfd_fd(pid, fd) {
        if crate::ipc::timerfd::is_readable(get_timerfd_id(pid, fd)) { events & POLLIN } else { 0 }
    } else if is_signalfd_fd(pid, fd) {
        if crate::ipc::signalfd::is_readable(get_signalfd_id(pid, fd)) { events & POLLIN } else { 0 }
    } else if is_inotify_fd(pid, fd) {
        if crate::ipc::inotify::is_readable(get_inotify_id(pid, fd)) { events & POLLIN } else { 0 }
    } else {
        events & (POLLIN | POLLOUT) // regular file always ready
    }
}

/// Returns true if `fd` is a console fd or is not currently open in `pid`.
///
/// Used by `poll_revents` to decide whether fds 0/1/2 should be treated as
/// the default console stdin/stdout/stderr.  A descriptor that has been
/// re-bound to a socket/pipe/eventfd (after `close()` + reuse of the low
/// slot) is `is_console == false` *and* present, so this returns false and
/// the typed-fd readiness logic runs instead.  Mirrors the
/// `is_console || (!fd_present && fd_num <= 2)` predicate in the TTY/ioctl
/// path (IEEE 1003.1-2017 §2.14, lowest-free-descriptor reuse).
fn fd_is_console_or_absent(pid: u64, fd: usize) -> bool {
    let procs = crate::proc::PROCESS_TABLE.lock();
    match procs.iter().find(|p| p.pid == pid)
        .and_then(|p| p.file_descriptors.get(fd))
    {
        // Slot present and occupied: console only if explicitly flagged.
        Some(Some(f)) => f.is_console,
        // Slot absent or closed: fall back to the default-console assumption.
        _ => true,
    }
}

/// Returns true if `fd` is open in `pid` and refers to the system console.
pub(crate) fn fd_is_console(pid: u64, fd: usize) -> bool {
    console_fd_flags(pid, fd).is_some()
}

/// The open flags of `fd` in `pid` if it refers to the system console.
pub(crate) fn console_fd_flags(pid: u64, fd: usize) -> Option<u32> {
    let procs = crate::proc::PROCESS_TABLE.lock();
    procs.iter().find(|p| p.pid == pid)
        .and_then(|p| p.file_descriptors.get(fd)?.as_ref())
        .filter(|f| f.is_console)
        .map(|f| f.flags)
}

/// read(2) (`write` false) or write(2) on a console descriptor; `None` if `fd`
/// is something else.  The caller has range-checked the buffer.
pub(crate) fn console_rw(pid: u64, fd: usize, buf: u64, count: usize, write: bool) -> Option<i64> {
    let flags = console_fd_flags(pid, fd)?;
    let refused = if write { crate::vfs::flags::O_RDONLY } else { crate::vfs::flags::O_WRONLY };
    let tty = &crate::drivers::tty::TTY0;
    Some(if flags & 3 == refused {
        -9 // EBADF: not open for this
    } else if write {
        tty.write_user(buf as *const u8, count)
    } else {
        tty.read_user(buf as *mut u8, count, flags & 0x0800 != 0)
    })
}

// ── AF_UNIX socket helpers ────────────────────────────────────────────────────

pub(crate) const SOCKET_FLAG: u32 = 0x4000_0000; // bit 30: fd is a socket of any family
pub(crate) const UNIX_SOCKET_FLAG: u32 = 0x0080_0000; // bit 23: fd is an AF_UNIX socket

/// Check if a file descriptor is an AF_UNIX socket.
pub(crate) fn is_unix_socket_fd(pid: u64, fd_num: usize) -> bool {
    let procs = crate::proc::PROCESS_TABLE.lock();
    procs.iter().find(|p| p.pid == pid)
        .and_then(|p| p.file_descriptors.get(fd_num))
        .and_then(|f| f.as_ref())
        .map(|f| f.mount_idx == usize::MAX
              && f.flags & 0x4000_0000 != 0
              && f.flags & UNIX_SOCKET_FLAG != 0)
        .unwrap_or(false)
}

/// Get the unix socket id for a file descriptor.
pub(crate) fn get_unix_socket_id(pid: u64, fd_num: usize) -> u64 {
    let procs = crate::proc::PROCESS_TABLE.lock();
    procs.iter().find(|p| p.pid == pid)
        .and_then(|p| p.file_descriptors.get(fd_num))
        .and_then(|f| f.as_ref())
        .map(|f| f.inode)
        .unwrap_or(u64::MAX)
}

/// Allocate a new AF_UNIX socket fd, returning the fd number or negative errno.
///
/// `cloexec` sets `FD_CLOEXEC` on the new fd (per `socket(2)` `SOCK_CLOEXEC`).
/// `nonblock` sets `O_NONBLOCK` in the fd's status flags so subsequent
/// read/write calls return -EAGAIN instead of blocking (per `socket(2)`
/// `SOCK_NONBLOCK`).
pub(crate) fn alloc_unix_socket_fd(pid: u64, unix_id: u64, cloexec: bool, nonblock: bool) -> i64 {
    crate::proc::install_fd(pid, unix_socket_fd(unix_id, cloexec, nonblock))
}

/// The descriptor that [`alloc_unix_socket_fd`] opens.
pub(crate) fn unix_socket_fd(unix_id: u64, cloexec: bool, nonblock: bool) -> crate::vfs::FileDescriptor {
    // O_NONBLOCK = 0x800 (Linux ABI).  Stored in the lower 12 bits of
    // `flags` so fcntl(F_GETFL/F_SETFL) round-trips and read/write paths
    // can branch on it.
    let mut flag_bits: u32 = 0x4000_0000 | UNIX_SOCKET_FLAG; // SOCKET_FD | UNIX_FLAG
    if nonblock { flag_bits |= 0x0800; }
    crate::vfs::FileDescriptor {
        mount_idx: usize::MAX,
        inode: unix_id,
        offset: 0,
        flags: flag_bits,
        is_console: false,
        cloexec,
        file_type: crate::vfs::FileType::Socket,
        open_path: alloc::string::String::new(),
    }
}

/// uname buffer layout (5 fields, 65 bytes each = 325 bytes):
///   sysname, nodename, release, version, machine
///
/// We report sysname="Linux" with a Linux-shaped release string so that
/// glibc, NSS, NSPR, and applications such as Mozilla Firefox take their
/// regular Linux code paths (their feature detection branches on
/// `uname.sysname == "Linux"` and parses release as
/// `<major>.<minor>.<patch>`; values < 3.0 disable modern features).
/// The Linux-compatible release embeds an "-astryx" suffix so the OS is
/// still self-identifying, and the version field carries the AstryxOS
/// branding for any caller that prints it.  Per POSIX `uname(2)`.
pub(crate) fn sys_uname(buf: u64) -> i64 {
    const FIELD_LEN: usize = 65;
    const TOTAL_LEN: usize = FIELD_LEN * 5; // 325 bytes (5 × utsname fields)

    let fields: [&[u8]; 5] = [
        b"Linux",                       // sysname
        b"astryx",                      // nodename
        b"5.15.0-astryx",               // release (Linux-compat, parses as 5.15.0)
        b"#1 SMP AstryxOS Aether",      // version
        b"x86_64",                      // machine
    ];

    let mut out = [0u8; TOTAL_LEN];
    for (i, field) in fields.iter().enumerate() {
        let offset = i * FIELD_LEN;
        let len = field.len().min(FIELD_LEN - 1);
        out[offset..offset + len].copy_from_slice(&field[..len]);
    }

    // Both ABIs (Linux 63, native 25) end here; EFAULT is uname(2)'s error.
    match crate::mm::uaccess::copy_out_user(buf, &out) {
        Ok(()) => 0,
        Err(e) => e.errno(),
    }
}

pub(crate) fn sys_nanosleep(milliseconds: u64) -> i64 {
    if milliseconds == 0 {
        crate::sched::yield_cpu();
        return 0;
    }

    // Convert milliseconds to timer ticks (assuming ~1000 Hz PIT).
    let ticks = if milliseconds == 0 { 1 } else { milliseconds };
    crate::proc::sleep_until(crate::arch::x86_64::irq::get_ticks().saturating_add(ticks));
    0
}

pub(crate) fn sys_sigaction(sig: u8, handler_addr: u64) -> i64 {
    use crate::signal::{SigAction, SIGKILL, SIGSTOP, MAX_SIGNAL};
    
    if sig == 0 || sig >= MAX_SIGNAL || sig == SIGKILL || sig == SIGSTOP {
        return -22; // EINVAL — can't change SIGKILL/SIGSTOP
    }

    // A handler address is consumed by a Ring-0 control transfer at delivery
    // time; reject anything outside the canonical user half before it can be
    // installed.  See `signal::is_installable_handler`.
    if !crate::signal::is_installable_handler(handler_addr) {
        return -crate::subsys::linux::errno::EFAULT;
    }

    let pid = crate::proc::current_pid_lockless();
    let mut procs = crate::proc::PROCESS_TABLE.lock();
    let proc = match procs.iter_mut().find(|p| p.pid == pid) {
        Some(p) => p,
        None => return -3,
    };

    let sig_state = match proc.signal_state.as_mut() {
        Some(s) => s,
        None => return -1, // EPERM — kernel process
    };

    let action = match handler_addr {
        0 => SigAction::Default,
        1 => SigAction::Ignore,
        addr => SigAction::Handler { addr, restorer: 0 },
    };

    sig_state.set_action_for_pid(sig, action, pid);
    0
}

/// Native (Aether) sigprocmask.  `new_mask` and the returned old mask hold
/// signal N at bit N-1, as every signal set does (see `signal::sigbit`).
pub(crate) fn sys_sigprocmask(how: u32, new_mask: u64) -> i64 {
    const SIG_BLOCK: u32 = 0;
    const SIG_UNBLOCK: u32 = 1;
    const SIG_SETMASK: u32 = 2;

    let pid = crate::proc::current_pid_lockless();
    let mut procs = crate::proc::PROCESS_TABLE.lock();
    let proc = match procs.iter_mut().find(|p| p.pid == pid) {
        Some(p) => p,
        None => return -3,
    };

    let sig_state = match proc.signal_state.as_mut() {
        Some(s) => s,
        None => return -1,
    };

    let old_mask = sig_state.blocked;

    match how {
        SIG_BLOCK => sig_state.set_blocked_for_pid(old_mask | new_mask, pid),
        SIG_UNBLOCK => sig_state.set_blocked_for_pid(old_mask & !new_mask, pid),
        SIG_SETMASK => sig_state.set_blocked_for_pid(new_mask, pid),
        _ => return -22,
    }

    old_mask as i64
}

/// End the process as signal(7) has it for a signal frame that cannot be
/// accessed: SIGSEGV, whatever the action or the mask for it.
fn sigreturn_unreadable(addr: u64) -> ! {
    crate::serial_println!(
        "[SIGNAL] Process {} sigreturn: cannot read the signal frame at {:#x}; terminating with SIGSEGV",
        crate::proc::current_pid_lockless(), addr
    );
    crate::proc::exit_group_signaled(crate::signal::SIGSEGV, -(crate::signal::SIGSEGV as i64));
}

/// sigreturn — Restore the process context saved by signal delivery.
///
/// When the signal trampoline calls `syscall` with SYS_SIGRETURN (39) or
/// Linux's rt_sigreturn (15), the user RSP points into the signal frame
/// (past the popped restorer address).  We read the saved registers from
/// the frame, write them back onto the kernel stack so that the normal
/// epilogue restores the original user context (via SYSRETQ when the
/// restored RCX/R11 coincide with RIP/RFLAGS, via IRETQ otherwise).
///
/// Returns the original `saved_rax` value which dispatch() puts into RAX.
pub(crate) fn sys_sigreturn() -> i64 {
    // The user RSP at syscall entry (saved per-CPU before we switched
    // stacks) is in PER_CPU_SYSCALL[cpu].user_rsp.  After the handler's
    // `ret` popped the restorer and the trampoline issued `syscall`, RSP
    // points at the SignalFrame.sig_num field (restorer was consumed by ret).
    let user_rsp = unsafe { PER_CPU_SYSCALL[cpu_index()].user_rsp };

    // Read the signal frame from user memory.
    // user_rsp points to sig_num (offset 8 in SignalFrame).
    // restorer was consumed by ret → it's at user_rsp - 8.
    let frame_base = user_rsp.wrapping_sub(8);
    // Copy the whole frame in before looking at any field.  The checked copy
    // refuses an address outside user space, which would otherwise let ring 3
    // read kernel memory through the fields below, and faults in a page that is
    // not present.  sigreturn(2) has no error return, so a frame that cannot be
    // read ends the process.
    let mut image = [0u64; core::mem::size_of::<crate::signal::SignalFrame>() / 8];
    // SAFETY: the bytes of a local array of integers.
    let bytes = unsafe {
        core::slice::from_raw_parts_mut(image.as_mut_ptr() as *mut u8, core::mem::size_of_val(&image))
    };
    if crate::mm::uaccess::copy_in_user(bytes, frame_base).is_err() {
        sigreturn_unreadable(frame_base);
    }
    let frame_ptr = image.as_ptr() as *const crate::signal::SignalFrame;

    let (sig_num, saved_mask, saved_rsp, saved_r15, saved_r14, saved_r13,
         saved_r12, saved_rbx, saved_rbp, saved_r11, saved_rcx, saved_rax,
         saved_rdi, saved_rsi, saved_rdx, saved_r8, saved_r9, saved_r10);
    let saved_rip: u64;
    let saved_rflags: u64;
    let fpstate: u64;
    // SAFETY: `image` has the size and alignment of a SignalFrame, which holds
    // nothing but integers.
    unsafe {
        sig_num   = (*frame_ptr).sig_num;
        saved_mask = (*frame_ptr).saved_mask;
        saved_rsp = (*frame_ptr).saved_rsp;
        saved_r15 = (*frame_ptr).saved_r15;
        saved_r14 = (*frame_ptr).saved_r14;
        saved_r13 = (*frame_ptr).saved_r13;
        saved_r12 = (*frame_ptr).saved_r12;
        saved_rbx = (*frame_ptr).saved_rbx;
        saved_rbp = (*frame_ptr).saved_rbp;
        saved_r11 = (*frame_ptr).saved_r11;
        saved_rcx = (*frame_ptr).saved_rcx;
        saved_rax = (*frame_ptr).saved_rax;
        // Caller-saved args — restored to the syscall_entry frame below so
        // the SYSRETQ epilogue reinstates the FULL interrupted register set
        // (x86-64 System V psABI §3.2.3 signal-return contract).
        saved_rdi = (*frame_ptr).saved_rdi;
        saved_rsi = (*frame_ptr).saved_rsi;
        saved_rdx = (*frame_ptr).saved_rdx;
        saved_r8  = (*frame_ptr).saved_r8;
        saved_r9  = (*frame_ptr).saved_r9;
        saved_r10 = (*frame_ptr).saved_r10;
        fpstate   = (*frame_ptr).fpstate;
        // Interrupted RIP/RFLAGS — independent of the RCX/R11 above.
        saved_rip    = (*frame_ptr).saved_rip;
        saved_rflags = (*frame_ptr).saved_rflags;
    }

    // The resume RIP and RSP come from a user-writable stack frame and are
    // consumed by a control transfer that runs in Ring 0 (SYSRETQ or IRETQ).
    // Both instructions raise #GP *in the kernel* on a non-canonical target
    // (Intel SDM Vol. 2B SYSRET, Vol. 3A §6.14.4), which unprivileged
    // userspace could otherwise use to force a kernel fault — CWE-617
    // (reachable assertion) via a crafted signal frame.  Reject the frame
    // instead; the caller resumes at the trampoline's trap instruction.
    // Same bound as `signal::is_installable_handler` applies at sigaction(2)
    // registration time — together they keep every value that can reach
    // SYSRETQ/IRETQ inside the canonical user half.
    if saved_rip >= USER_VA_LIMIT || saved_rsp >= USER_VA_LIMIT {
        crate::serial_println!(
            "[SIGNAL] sigreturn: rejecting frame with non-user rip={:#x} rsp={:#x}",
            saved_rip, saved_rsp
        );
        return -crate::subsys::linux::errno::EFAULT;
    }

    // Restore the interrupted FPU/SSE/AVX register file that signal delivery
    // saved via `fpu_save`.  `fpstate` is on the user stack and therefore
    // attacker-controllable: `fpu_restore_from_user` copies the image into a
    // kernel buffer with the checked copy and validates the XSAVE header +
    // MXCSR before XRSTOR, so neither an unmapped page (#PF) nor a malformed
    // header (#GP) can fault the kernel — XRSTOR at CPL0 has no fault-recovery
    // path.  A malformed image leaves the current FPU untouched, one that cannot
    // be read ends the process like the frame itself (skip on fpstate == 0: the
    // handler saved none).
    if fpstate != 0 && unsafe { crate::arch::x86_64::fpu_restore_from_user(fpstate) }.is_err() {
        sigreturn_unreadable(fpstate);
    }

    crate::serial_println!(
        "[SIGNAL] sigreturn: restoring context for signal {} (rip={:#x}, rsp={:#x}, rcx={:#x}, r11={:#x})",
        sig_num, saved_rip, saved_rsp, saved_rcx, saved_r11
    );

    // Restore the blocked-signal mask.
    {
        let pid = crate::proc::current_pid_lockless();
        let mut procs = crate::proc::PROCESS_TABLE.lock();
        if let Some(proc_entry) = procs.iter_mut().find(|p| p.pid == pid) {
            if let Some(ref mut ss) = proc_entry.signal_state {
                ss.set_blocked_for_pid(saved_mask, pid);
            }
        }
    }

    // Write the original registers back onto the kernel stack frame.
    // The kernel stack frame layout (from syscall_entry's 17 pushes)
    // relative to the per-CPU kernel_rsp:
    //   ksp -   8 = interrupted RFLAGS ┐ consumed by the epilogue's return
    //   ksp -  16 = interrupted RIP    ┘ instruction (SYSRETQ or IRETQ)
    //   ksp -  24 = user RSP
    //   ksp -  32 = RCX   ┐ true user registers, independent of RIP/RFLAGS
    //   ksp -  40 = R11   ┘ above (psABI §3.2.3)
    //   ksp -  48 = RBP
    //   ksp -  56 = RBX
    //   ksp -  64 = R12
    //   ksp -  72 = R13
    //   ksp -  80 = R14
    //   ksp -  88 = R15
    //   ksp -  96 = R10   ┐ caller-saved argument registers — restored so
    //   ksp - 104 = R9    │ the epilogue reinstates the FULL interrupted
    //   ksp - 112 = R8    │ register set (psABI §3.2.3).  These slots are
    //   ksp - 120 = RDX   │ the last six syscall_entry pushes (rdi lowest);
    //   ksp - 128 = RSI   │ the epilogue pops them in Step 4b.
    //   ksp - 136 = RDI   ┘
    let ksp = unsafe { PER_CPU_SYSCALL[cpu_index()].kernel_rsp };
    // Sanitise RFLAGS before restoring it as the user's EFLAGS via SYSRETQ.
    // The signal frame is user-controlled memory; a crafted handler can
    // request RFLAGS.IOPL=3 (bits 13:12) to enable IN/OUT/CLI/STI from
    // ring 3 — a privilege escalation to ring-0-equivalent I/O capability.
    // We also clear NT (bit 14), RF (bit 16), VM (bit 17), and AC (bit 18,
    // SMAP-bypass when SMAP becomes active), and force IF (bit 9) so a
    // sigreturn cannot leave the user with interrupts permanently masked.
    // Per Intel SDM Vol. 3A §3.4.3 (EFLAGS register) and the BadIRET class
    // (CVE-2014-9322); CWE-269 (Improper Privilege Management).
    const RFLAGS_USER_MASK: u64 = !((0x3u64 << 12)   // IOPL
                                  | (1u64 << 14)     // NT
                                  | (1u64 << 16)     // RF
                                  | (1u64 << 17)     // VM
                                  | (1u64 << 18));   // AC
    // The sanitiser applies to the RFLAGS the CPU will load, never to R11.
    // R11 is an ordinary general register whose value carries no privilege,
    // and the psABI requires it to round-trip through the handler unchanged.
    let sanitised_rflags = (saved_rflags & RFLAGS_USER_MASK)
        | (1u64 << 9)   // force IF
        | (1u64 << 1);  // reserved bit 1 reads as 1 (Intel SDM Vol. 1 §3.4.3)
    unsafe {
        *((ksp -   8) as *mut u64) = sanitised_rflags;
        *((ksp -  16) as *mut u64) = saved_rip;
        *((ksp -  24) as *mut u64) = saved_rsp;
        *((ksp -  32) as *mut u64) = saved_rcx;  // true user RCX
        *((ksp -  40) as *mut u64) = saved_r11;  // true user R11
        *((ksp -  48) as *mut u64) = saved_rbp;
        *((ksp -  56) as *mut u64) = saved_rbx;
        *((ksp -  64) as *mut u64) = saved_r12;
        *((ksp -  72) as *mut u64) = saved_r13;
        *((ksp -  80) as *mut u64) = saved_r14;
        *((ksp -  88) as *mut u64) = saved_r15;
        // Caller-saved argument registers (see layout comment above).
        *((ksp -  96) as *mut u64) = saved_r10;
        *((ksp - 104) as *mut u64) = saved_r9;
        *((ksp - 112) as *mut u64) = saved_r8;
        *((ksp - 120) as *mut u64) = saved_rdx;
        *((ksp - 128) as *mut u64) = saved_rsi;
        *((ksp - 136) as *mut u64) = saved_rdi;
    }

    // Return original RAX — dispatch() returns this, the asm puts it
    // into RAX, and the signal check after dispatch will see the restored
    // frame.  If another signal is pending it will be delivered (correct
    // nested-signal behaviour).
    saved_rax as i64
}

/// getrandom — Fill a buffer with pseudo-random bytes.
///
/// Per getrandom(2): on success returns the number of bytes filled, which
/// equals `count` when called without GRND_NONBLOCK and no signal interrupts.
///
/// Flags (Linux `<sys/random.h>` / `<linux/random.h>`):
///   GRND_NONBLOCK (0x01) — return EAGAIN if the entropy pool is not ready.
///                          We treat our PRNG as always ready, so this flag
///                          is accepted but never causes EAGAIN.
///   GRND_RANDOM   (0x02) — draw from /dev/random pool (legacy). We have one
///                          pool, so this is accepted and ignored.
///   GRND_INSECURE (0x04) — return possibly-non-cryptographic bytes without
///                          blocking.  Accepted; our PRNG path is already
///                          identical for the secure / insecure cases.
///
/// Any flag outside the documented set returns EINVAL, matching the Linux
/// kernel since v5.6 (commit 91e2cef "random: return EINVAL for invalid
/// flags").  Silently accepting unknown flag bits is a CWE-20 (Improper
/// Input Validation) hazard: a future flag that introduces
/// security-sensitive semantics (e.g. a "must be in a particular pool"
/// guarantee) would be honoured-by-name but not by behaviour, leaving
/// callers with a false sense of compliance.  Failing-closed on unknown
/// bits forces the question to surface as an explicit ABI update.
///
/// Implementation: the bytes are made a chunk at a time in a kernel buffer
/// ([`RandomSource`]) and copied out.  A fault part-way returns the number of
/// bytes in the chunks already delivered, or EFAULT if there are none.  The
/// chunk is 256 bytes because getrandom(2) promises that a request of up to 256
/// bytes is never answered with a short count: such a request is one chunk, so
/// it succeeds in full or fails.
pub(crate) fn sys_getrandom(buf: u64, count: usize, flags: u32) -> i64 {
    // Reject unknown flag bits — per getrandom(2) ERRORS and the Linux
    // kernel implementation (drivers/char/random.c::sys_getrandom).
    // GRND_NONBLOCK=0x01 | GRND_RANDOM=0x02 | GRND_INSECURE=0x04.
    const GRND_KNOWN_MASK: u32 = 0x01 | 0x02 | 0x04;
    if flags & !GRND_KNOWN_MASK != 0 {
        return -22; // EINVAL
    }
    if count == 0 {
        return -22; // EINVAL
    }
    // Range-validate that the WHOLE destination is in user space before
    // delivering any of it (NULL included; EFAULT per getrandom(2)).
    // Without this check a process can pass a kernel address (e.g. the
    // kernel heap base) and obtain a kernel-mode write primitive whose
    // contents are attacker-influenceable via repeated calls — CWE-119
    // (Improper Restriction of Operations within the Bounds of a Memory
    // Buffer); see also CWE-823 (Use of Out-of-range Pointer Offset).
    if !validate_user_or_kdispatch_ptr(buf, count) {
        return -14; // EFAULT
    }

    #[cfg(feature = "firefox-test-core")]
    crate::mm::w215_diag::probe(crate::mm::w215_diag::Writer::Getrandom, buf as *const u8, count);

    let mut chunk = [0u8; 256];
    let mut random = RandomSource::new(buf);
    let mut done = 0;
    while done < count {
        let n = (count - done).min(chunk.len());
        random.fill(&mut chunk[..n]);
        if let Err(e) = crate::mm::uaccess::copy_out_user(buf + done as u64, &chunk[..n]) {
            return if done > 0 { done as i64 } else { e.errno() };
        }
        done += n;
    }
    count as i64
}

/// Where one [`sys_getrandom`] request gets its bytes.
///
/// Record/replay: use the deterministic kernel PRNG instead of RDRAND / the
/// TSC-seeded xorshift.  This is the same chokepoint that ASLR and AT_RANDOM
/// funnel through via `security::rand::rand_u64`, so the bytes are stable
/// across runs with the same `astryx.rng_seed=` cmdline value.  See
/// `crate::record_replay` for the protocol.
#[cfg(feature = "record-replay")]
pub(crate) struct RandomSource;

#[cfg(feature = "record-replay")]
impl RandomSource {
    pub(crate) fn new(_user_buf: u64) -> Self { Self }

    pub(crate) fn fill(&mut self, out: &mut [u8]) {
        for word in out.chunks_mut(8) {
            let n = word.len();
            word.copy_from_slice(&crate::security::rand::rand_u64().to_le_bytes()[..n]);
        }
    }
}

/// Where one [`sys_getrandom`] request gets its bytes: RDRAND, or, once that is
/// found absent or exhausted, a xorshift64 PRNG for the rest of the request.
#[cfg(not(feature = "record-replay"))]
pub(crate) struct RandomSource {
    /// RDRAND exists and has not run dry.
    pub(crate) rdrand: bool,
    /// State of the PRNG; never 0.
    pub(crate) state: u64,
}

#[cfg(not(feature = "record-replay"))]
impl RandomSource {
    /// One per request, not per chunk: CPUID always exits to the hypervisor
    /// under hardware virtualisation (Intel SDM Vol. 3C, "Instructions That
    /// Cause VM Exits Unconditionally").
    ///
    /// The PRNG seed is the TSC, XORed with the caller's own buffer address to
    /// tell apart concurrent callers that read the same TSC value.  xorshift64
    /// is linear, so the caller can compute the seed from a few bytes of
    /// output: nothing it may not know, such as a kernel address, may go in.
    pub(crate) fn new(user_buf: u64) -> Self {
        // SAFETY: CPUID leaf 1 and RDTSC exist on every x86_64 CPU and only
        // write the registers named (Intel SDM Vol. 2).
        let (ecx, tsc) = unsafe {
            let ecx: u32;
            // rbx is reserved by LLVM as the PIC base; save/restore manually.
            core::arch::asm!(
                "push rbx",
                "cpuid",
                "pop rbx",
                inout("eax") 1u32 => _,
                lateout("ecx") ecx,
                out("edx") _,
            );
            (ecx, core::arch::x86_64::_rdtsc())
        };
        let state = match tsc ^ user_buf {
            0 => 0xDEAD_BEEF_CAFE_BABE,
            seed => seed,
        };
        // RDRAND support is CPUID leaf 1, ECX bit 30.
        Self { rdrand: ecx & (1 << 30) != 0, state }
    }

    pub(crate) fn fill(&mut self, out: &mut [u8]) {
        self.rdrand = self.rdrand && Self::fill_rdrand(out);
        if self.rdrand {
            return;
        }
        for byte in out.iter_mut() {
            self.state ^= self.state << 13;
            self.state ^= self.state >> 7;
            self.state ^= self.state << 17;
            *byte = self.state as u8;
        }
    }

    /// Returns false if some word got no value.  Intel recommends up to 10
    /// attempts; if all fail the hardware RNG is busy, and the caller falls back
    /// rather than spin forever.
    fn fill_rdrand(out: &mut [u8]) -> bool {
        out.chunks_mut(8).all(|word| {
            for _ in 0..10 {
                let val: u64;
                let ok: u8;
                // SAFETY: `new` found RDRAND in CPUID.
                unsafe {
                    core::arch::asm!(
                        "rdrand {val}",
                        "setc {ok}",
                        val = out(reg) val,
                        ok = out(reg_byte) ok,
                    );
                }
                if ok != 0 {
                    let n = word.len();
                    word.copy_from_slice(&val.to_le_bytes()[..n]);
                    return true;
                }
            }
            false
        })
    }
}

// ===== Linux Syscall ABI Compatibility Layer ================================
//
// The Linux dispatch body and all Linux-specific helpers have moved to
// `kernel/src/subsys/linux/syscall.rs`.  This section provides:
//   - `dispatch_linux()` — thin delegating stub for backward compat
//   - Re-exports of functions called directly by test_runner.rs

/// Linux compatibility syscall dispatch — delegates to `subsys/linux/syscall.rs`.
///
/// Exposed as `pub` so that `crate::subsys::linux::dispatch()` and the test
/// runner can call it directly by the old name.  The implementation body lives
/// in `crate::subsys::linux::syscall::dispatch`.
pub fn dispatch_linux(num: u64, arg1: u64, arg2: u64, arg3: u64, arg4: u64, arg5: u64, arg6: u64) -> i64 {
    crate::subsys::linux::syscall::dispatch(num, arg1, arg2, arg3, arg4, arg5, arg6)
}

// Re-export Linux-specific functions that are called directly from test_runner.rs
// and from other kernel modules via `crate::syscall::`.
pub use crate::subsys::linux::syscall::{
    sys_arch_prctl,
    sys_set_tid_address,
    sys_clock_gettime,
    sys_writev,
    sys_futex_linux,
};

// ===== Kernel-internal test helpers =========================================
//
// These thin public wrappers expose syscall internals to the headless test
// suite without going through the full syscall dispatch path.  They are
// only used from test_runner.rs and are safe to call from kernel context
// (current_pid() returns the test process PID, which is always valid).

// ── Kernel-dispatch bypass machinery (test-mode only) ─────────────────────────
//
// In-kernel tests (`test_runner`, compiled only under `test-mode`) drive Linux
// syscall arms with kernel-resident buffers under a [`KernelDispatchGuard`].
// The bypass is a property of the THREAD holding the guard: its nesting depth
// is cached in a per-CPU slot (one lock-free load per check), and the scheduler
// carries it with the thread — before every context switch the outgoing thread
// keeps its depth on its own stack and leaves the slot zero, and reinstalls it
// on whichever CPU it resumes (`proc::stash_thread_cpu_state`).  A holder that
// blocks or migrates therefore never lends the bypass to the next thread on its
// old CPU — above all never to a ring-3 caller, whose pointers must be
// validated and accessed under the SMAP guard (Intel SDM Vol. 3A §4.6).  A new
// thread starts at zero and a thread that never resumes takes its depth with
// it, so ID or stack reuse cannot inherit it.  Kernel code is never preempted,
// so reading the CPU index and then the slot cannot straddle a switch.  Without
// `test-mode` (including `firefox-test-core`, which has no in-kernel dispatch
// caller) none of this exists and `user_ptr_check_bypassed()` is constant false.
#[cfg(feature = "test-mode")]
static KERNEL_DISPATCH_BYPASS: [core::sync::atomic::AtomicU64; MAX_CPUS] =
    [const { core::sync::atomic::AtomicU64::new(0) }; MAX_CPUS];

/// Replace the running thread's cached bypass depth on this CPU, returning the
/// old one.  Scheduler hand-off only, with interrupts disabled.
#[cfg(feature = "test-mode")]
pub(crate) fn kdispatch_depth_swap(depth: u64) -> u64 {
    KERNEL_DISPATCH_BYPASS[cpu_index()].swap(depth, core::sync::atomic::Ordering::AcqRel)
}

/// Test-only: the depth cached for whichever thread is running on `cpu`.
#[cfg(feature = "test-mode")]
pub fn kdispatch_depth_on_cpu(cpu: usize) -> u64 {
    KERNEL_DISPATCH_BYPASS.get(cpu).map_or(0, |d| d.load(core::sync::atomic::Ordering::Acquire))
}

/// Returns `true` if the calling thread holds a [`KernelDispatchGuard`], so the
/// per-arm user-pointer validation should be skipped.  Constant `false`
/// without `test-mode`; the surrounding dead branches are eliminated.
#[inline]
pub fn user_ptr_check_bypassed() -> bool {
    #[cfg(feature = "test-mode")]
    {
        KERNEL_DISPATCH_BYPASS[cpu_index()].load(core::sync::atomic::Ordering::Relaxed) > 0
    }
    #[cfg(not(feature = "test-mode"))]
    {
        false
    }
}

/// RAII guard that enables [`user_ptr_check_bypassed`] for the calling thread
/// for its lifetime; used by [`dispatch_linux_kernel`].  Not `Send`: the
/// thread that makes it drops it, on whichever CPU it is running by then.
#[cfg(feature = "test-mode")]
pub struct KernelDispatchGuard {
    _not_send: core::marker::PhantomData<*const ()>,
}

#[cfg(feature = "test-mode")]
impl KernelDispatchGuard {
    #[inline]
    pub fn new() -> Self {
        KERNEL_DISPATCH_BYPASS[cpu_index()].fetch_add(1, core::sync::atomic::Ordering::AcqRel);
        Self { _not_send: core::marker::PhantomData }
    }
}

#[cfg(feature = "test-mode")]
impl Drop for KernelDispatchGuard {
    #[inline]
    fn drop(&mut self) {
        use core::sync::atomic::Ordering;
        // Never wrap: a u64::MAX depth would leave the bypass on for every
        // later thread on this CPU.  An unbalanced drop is reported instead.
        if KERNEL_DISPATCH_BYPASS[cpu_index()]
            .fetch_update(Ordering::AcqRel, Ordering::Relaxed, |v| v.checked_sub(1)).is_err()
        {
            crate::proc::report_thread_cpu_state_violation("dispatch bypass release below zero", 0);
        }
    }
}

/// Test-only park point: the process the suite arms here sleeps for
/// [`TEST_PARK_TICKS`] at each call of [`test_park_point`], so a test can
/// hold one of its threads inside a system call at a chosen point while a
/// sibling thread runs other system calls on the same CPU.  0 = disarmed.
#[cfg(feature = "test-mode")]
pub static TEST_PARK_PID: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

#[cfg(feature = "test-mode")]
const TEST_PARK_TICKS: u64 = 10;

/// Strings copied in from user memory by Linux system calls so far, for the
/// test that a call reads its pathname exactly once.
#[cfg(feature = "test-mode")]
pub static TEST_STRING_COPIES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// See [`TEST_PARK_PID`].  Must be called with no lock held.
#[cfg(feature = "test-mode")]
pub fn test_park_point() {
    let armed = TEST_PARK_PID.load(core::sync::atomic::Ordering::Acquire);
    if armed != 0 && armed == crate::proc::current_pid_lockless() as u64 {
        crate::proc::sleep_ticks(TEST_PARK_TICKS);
    }
}

/// Kernel-test wrapper around [`dispatch_linux`] that bypasses the
/// user-pointer range checks for its duration.  Use this from
/// `test_runner.rs` when driving a syscall with kernel-resident buffers
/// (e.g. `b"/etc/passwd\0".as_ptr()`).
///
/// Real user-mode SYSCALL traffic must NOT use this — it would defeat
/// the CWE-823 validation gates.
///
/// Only present in `test-mode` builds.
#[cfg(feature = "test-mode")]
pub fn dispatch_linux_kernel(num: u64, arg1: u64, arg2: u64, arg3: u64,
                              arg4: u64, arg5: u64, arg6: u64) -> i64 {
    let _g = KernelDispatchGuard::new();
    dispatch_linux(num, arg1, arg2, arg3, arg4, arg5, arg6)
}

/// Open a file from a kernel string literal.  Equivalent to `open(path, flags, 0)`
/// but callable without a user-space address-space context.  Test builds
/// only: the pathname is kernel-resident, which the copy-in accepts only under
/// a [`KernelDispatchGuard`], and that guard exists only in test builds.
#[cfg(feature = "test-mode")]
pub fn sys_open_test(path: &str, flags: u32) -> i64 {
    // Append a NUL so the pathname copy-in can find the end.  The string is
    // kernel-resident, so lift the user-range rule for the call.
    let _g = KernelDispatchGuard::new();
    use alloc::vec;
    let mut buf = vec![0u8; path.len() + 1];
    buf[..path.len()].copy_from_slice(path.as_bytes());
    // buf ends with 0 already (vec![] zero-initialises).
    crate::subsys::linux::syscall::sys_open_linux(buf.as_ptr() as u64, flags as u64, 0)
}

/// Write `count` bytes from kernel buffer `buf` to file descriptor `fd_num`.
#[cfg(feature = "test-mode")]
pub fn sys_write_test(fd_num: usize, buf: *const u8, count: usize) -> i64 {
    let _g = KernelDispatchGuard::new(); // `buf` is kernel-resident
    crate::subsys::linux::syscall::sys_write_linux(fd_num as u64, buf as u64, count as u64)
}

/// Close file descriptor `fd_num` in the current process.
pub fn sys_close_test(fd_num: usize) -> i64 {
    let pid = crate::proc::current_pid_lockless();
    match crate::vfs::close(pid, fd_num) {
        Ok(()) => 0,
        Err(e) => crate::subsys::linux::errno::vfs_err(e),
    }
}

/// Issue an ioctl on `fd_num`.  arg_ptr may point into kernel memory.
#[cfg(feature = "test-mode")]
pub fn sys_ioctl_test(fd_num: usize, request: u64, arg_ptr: *mut u8) -> i64 {
    let _g = KernelDispatchGuard::new();
    sys_ioctl(fd_num, request, arg_ptr)
}

/// Call the /dev/dsp ioctl handler directly (no fd lookup required).
/// Used by tests when AC97 is absent and a real fd cannot be opened.
#[cfg(feature = "test-mode")]
pub fn dsp_ioctl_test(request: u64, arg_ptr: *mut u8) -> i64 {
    let _g = KernelDispatchGuard::new();
    sys_dsp_ioctl(request, arg_ptr)
}

/// Mount a filesystem at `target`.  Callable from kernel test context.
pub fn sys_mount_test(source: &str, target: &str, fstype: &str, flags: u64) -> i64 {
    crate::vfs::sys_mount(source, target, fstype, flags, "")
}

/// Unmount the filesystem at `target`.  Callable from kernel test context.
pub fn sys_umount_test(target: &str) -> i64 {
    crate::vfs::sys_umount(target, 0)
}

/// Read `count` bytes from file descriptor `fd_num` into kernel buffer `buf`.
#[cfg(feature = "test-mode")]
pub fn sys_read_test(fd_num: usize, buf: *mut u8, count: usize) -> i64 {
    let _g = KernelDispatchGuard::new(); // `buf` is kernel-resident
    crate::subsys::linux::syscall::sys_read_linux(fd_num as u64, buf as u64, count as u64)
}
