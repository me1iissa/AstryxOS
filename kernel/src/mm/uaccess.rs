//! Range-checked, fault-recoverable access to user memory.
//!
//! Every function here, for a non-empty transfer, first proves that the WHOLE
//! user operand lies below [`crate::syscall::USER_VA_LIMIT`] without wrapping,
//! the rule of
//! [`crate::syscall::validate_user_ptr`], including its test-only in-kernel
//! dispatch bypass, and only then calls the leaf routines in
//! [`crate::arch::x86_64::uaccess`].  A fault on the user operand that the
//! page-fault handler can resolve (demand paging, copy-on-write) is resolved
//! transparently; one it cannot resolve resumes at the routine's landing pad
//! and surfaces here as [`UserAccessError::Fault`], which a system call
//! reports as `EFAULT` (POSIX.1-2017 errno definitions; e.g. clock_getres(2)).
//!
//! Rules for callers:
//! * Locking: do not hold `PROCESS_TABLE` (or any lock the page-fault
//!   resolver takes) across a call — a fault taken with it held cannot be
//!   resolved.  Lock-ownership tracking is not part of this step.
//! * SMAP: a call may be made inside an open `smap::UserGuard` bracket.  The
//!   routines clear EFLAGS.AC on every exit, so each function here samples
//!   AC first and re-opens the bracket afterwards ([`nest_safe`]).
//! * Kernel operand: the kernel-side buffer must lie in the kernel half.  The
//!   #PF decision treats a fault at or above the user limit as fatal because
//!   only the kernel operand can be there; a kernel buffer in the user half
//!   (the low identity map, a truncated pointer) would instead be silently
//!   redirected, so the functions here refuse one with a panic.
//! * Refused faults: the resolver refuses a fault permanently (no mapping,
//!   the protection denies the access), transiently (a racing VMA change,
//!   the post-I/O revalidation, a bounded lock spin) or for exhaustion or an
//!   I/O failure (no frame, a failed file read).  A call cannot tell these
//!   apart, so it re-issues the remainder once from its own stack frame
//!   ([`transfer_with_retry`]); a second refusal at the same byte is final.
//!   The comment beside that helper says what the caller sees for each kind.
//! * Zero length: a zero-length call returns `Ok` before any range check and
//!   touches nothing, so it does NOT validate the pointer.
//!   `validate_user_ptr`, by contrast, refuses a non-NULL pointer of length
//!   0.  A caller that must reject a bad address even for an empty transfer
//!   has to check the address itself.
//!
//! These are distinct from, and do not replace yet, the older
//! `crate::syscall::copy_to_user` and the destination pre-flight helpers.
//! Those check the mapping before an unprotected access, which is racy
//! against a concurrent unmap; the routines here need no pre-flight because
//! the access itself is recoverable, so they will subsume both.

use core::mem::MaybeUninit;
use core::sync::atomic::Ordering::Relaxed;

use crate::arch::x86_64::uaccess as raw;

/// Why a user access did not complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserAccessError {
    /// The user range is not entirely below the user limit, wraps, or is NULL
    /// with a non-zero length.  Nothing was accessed.
    BadRange,
    /// The user operand could not be accessed in full.  For the counted
    /// transfers (copy, zero, get, put) a fault the resolver could not
    /// satisfy stopped the access, and `not_copied` is the exact number of
    /// trailing bytes of the request NOT transferred, never 0.  The bounded
    /// string copy-in ([`strncpy_in_user`]) cannot know the length of a
    /// string it did not finish reading, so it reports `not_copied: 0`, both
    /// for a fault and for a string that reaches the user limit without a
    /// NUL.
    Fault { not_copied: usize },
}

impl UserAccessError {
    /// The negated errno a system call returns: always `-EFAULT` (14).
    pub const fn errno(self) -> i64 {
        -14
    }
}

/// The range rule of `validate_user_ptr` (with its test-only bypass).  NULL is
/// refused under the bypass too: it is never a caller's kernel buffer, and the
/// boot identity map would let the access through.
fn check(ptr: u64, len: usize) -> Result<(), UserAccessError> {
    if ptr != 0 && crate::syscall::validate_user_or_kdispatch_ptr(ptr, len) {
        Ok(())
    } else {
        raw::RANGE_REJECTS.fetch_add(1, Relaxed);
        Err(UserAccessError::BadRange)
    }
}

/// First kernel-half address (canonical upper half, Intel SDM Vol. 1 §3.3.7.1).
const KERNEL_HALF: u64 = 0xFFFF_8000_0000_0000;

/// Whether `[ptr, ptr + len)` lies wholly in the kernel half (it may end
/// exactly at the top of the address space).
pub(crate) fn kernel_operand_ok(ptr: u64, len: usize) -> bool {
    ptr >= KERNEL_HALF && (len as u64) <= 0u64.wrapping_sub(ptr)
}

/// Refuse a kernel operand outside the kernel half (see the module rules).
/// Skipped under the test-only dispatch bypass, where both operands are
/// kernel memory and the user-half rule does not apply.
fn kcheck(ptr: *const u8, len: usize) {
    if !crate::syscall::user_ptr_check_bypassed() && !kernel_operand_ok(ptr as u64, len) {
        panic!("[UACCESS] kernel operand {:#x}+{} is not in the kernel half", ptr as u64, len);
    }
}

/// Run one transfer without disturbing an enclosing SMAP bracket: if AC was
/// set on entry, set it again after the routine's exit CLAC (or a redirect)
/// cleared it.
#[inline(always)]
fn nest_safe<T>(f: impl FnOnce() -> T) -> T {
    let outer = crate::arch::x86_64::smap::ac_is_set();
    let r = f();
    if outer {
        // SAFETY: restores the AC=1 state the caller already held.
        unsafe { crate::arch::x86_64::smap::reopen_ac() };
    }
    r
}

// Why the page-fault resolver refuses a fault on the user operand, and what
// a caller of this module sees for each kind of refusal.  `transfer_with_retry`
// cannot tell them apart; it re-issues the remainder once and lets a second
// refusal at the same byte stand.  The sites named are the ones present when
// this was written, as a guide to the kinds; whatever the site, the caller
// sees one of the outcomes below.
//
// * Permanent: the address is at or above the user limit; there is no
//   current process or address space; an orphan leaf entry is refused; a
//   VMA-less entry has a share count other than one; no VMA covers the
//   address; the VMA's protection denies the access; the file behind the
//   mapping no longer exists.  The retry re-faults at the same byte, so the
//   call returns `Fault` (EFAULT) after exactly one retry.  The first of
//   these never reaches the resolver from here: the
//   range check refuses such a user operand first (`BadRange`), and a fault
//   at or above the limit can only be the kernel operand, which is fatal.
// * Transient: a generation abort or a VMA replaced while the fault was
//   being resolved; a stale revalidation after the file read; the bounded
//   spin on the mount table giving up; a page-table level removed by a
//   concurrent unmap before the entry could be rewritten.  The retry
//   normally completes the transfer (`Ok`); only the same race recurring
//   at the same byte turns it into `Fault` (EFAULT).
// * Exhaustion or I/O failure: no physical frame available; the file read
//   failed after its own retries.  Retried once like the others; if it
//   persists the call returns `Fault` (EFAULT), not ENOMEM or SIGBUS: the
//   system call fails and the process is not signalled.

/// Drive `op(offset)`, which transfers bytes `offset..total` of a request
/// and returns how many of them it did NOT transfer, until the request is
/// complete or two attempts in a row stop at the same byte.  Returns the
/// final count not transferred.  The only state is local to this call, so a
/// retry is never lost or spent by another thread, another CPU, or an earlier
/// call.  Terminates: every further attempt follows strict progress.
pub(crate) fn transfer_with_retry(total: usize, mut op: impl FnMut(usize) -> usize) -> usize {
    let mut left = op(0);
    let mut prev = usize::MAX; // `left <= total < usize::MAX` after the range check
    while left != 0 && left != prev {
        prev = left;
        raw::RETRIES.fetch_add(1, Relaxed);
        left = op(total - left);
    }
    left
}

fn done(not_copied: usize) -> Result<(), UserAccessError> {
    if not_copied == 0 { Ok(()) } else { Err(UserAccessError::Fault { not_copied }) }
}

/// Copy `src` to user address `dst`.
pub fn copy_out_user(dst: u64, src: &[u8]) -> Result<(), UserAccessError> {
    if src.is_empty() {
        return Ok(());
    }
    check(dst, src.len())?;
    kcheck(src.as_ptr(), src.len());
    let n = src.len();
    // SAFETY: `src` is a valid kernel slice; `dst` was range-checked and any
    // fault on it is recovered by the exception table.
    done(nest_safe(|| transfer_with_retry(n, |off| unsafe {
        raw::astryx_uaccess_copy((dst + off as u64) as *mut u8, src.as_ptr().add(off), n - off)
    })))
}

/// Copy `dst.len()` bytes from user address `src` into `dst`.  On a fault the
/// untransferred tail of `dst` is left as it was.
pub fn copy_in_user(dst: &mut [u8], src: u64) -> Result<(), UserAccessError> {
    if dst.is_empty() {
        return Ok(());
    }
    check(src, dst.len())?;
    kcheck(dst.as_ptr(), dst.len());
    let n = dst.len();
    let d = dst.as_mut_ptr();
    // SAFETY: as for `copy_out_user`, with the roles swapped.
    done(nest_safe(|| transfer_with_retry(n, |off| unsafe {
        raw::astryx_uaccess_copy(d.add(off), (src + off as u64) as *const u8, n - off)
    })))
}

/// Copy `len` bytes from user address `src` to user address `dst`, without a
/// kernel buffer, from the lowest address up.  The error does not tell which of
/// the two ranges could not be accessed.  Neither mapping is held in place: if
/// another thread unmaps or protects either one meanwhile, the copy stops there
/// and reports a fault like any other.
pub fn copy_user_to_user(dst: u64, src: u64, len: usize) -> Result<(), UserAccessError> {
    if len == 0 {
        return Ok(());
    }
    check(dst, len)?;
    check(src, len)?;
    // SAFETY: both ranges were checked, and both the load and the store of the
    // routine have exception-table entries, so a fault on either is recovered.
    done(nest_safe(|| transfer_with_retry(len, |off| unsafe {
        raw::astryx_uaccess_copy((dst + off as u64) as *mut u8, (src + off as u64) as *const u8, len - off)
    })))
}

/// Zero `len` bytes at user address `dst`.
pub fn zero_user(dst: u64, len: usize) -> Result<(), UserAccessError> {
    if len == 0 {
        return Ok(());
    }
    check(dst, len)?;
    // SAFETY: range-checked user destination; faults are recovered.
    done(nest_safe(|| transfer_with_retry(len, |off| unsafe {
        raw::astryx_uaccess_zero((dst + off as u64) as *mut u8, len - off)
    })))
}

/// Copy a NUL-terminated string of at most `dst.len()` bytes from user
/// address `src`.  Returns its length (the NUL is stored), or `dst.len()` if
/// no NUL occurs within `dst.len()` bytes.  The range check covers only the
/// bytes actually read, so a short string near the end of the user half is
/// accepted; a string that reaches the user limit without a NUL is a fault,
/// exactly as the next byte would have been.  A fault reports
/// `not_copied = 0` because the length is unknown.
pub fn strncpy_in_user(dst: &mut [u8], src: u64) -> Result<usize, UserAccessError> {
    strncpy_in_user_below(dst, src, crate::syscall::USER_VA_LIMIT)
}

/// [`strncpy_in_user`] into a buffer that need not be initialised first.  On
/// `Ok(n)` the first `n` bytes of `dst` (and the NUL, if `n < dst.len()`)
/// are initialised; after a fault none may be assumed to be.
pub fn strncpy_in_user_uninit(dst: &mut [MaybeUninit<u8>], src: u64) -> Result<usize, UserAccessError> {
    strncpy_below(dst, src, crate::syscall::USER_VA_LIMIT)
}

/// [`strncpy_in_user`] with the end of the readable range as a parameter, so
/// the limit rule can be tested at a boundary the test builds itself.
pub(crate) fn strncpy_in_user_below(dst: &mut [u8], src: u64, limit: u64) -> Result<usize, UserAccessError> {
    // SAFETY: same layout; `strncpy_below` only ever stores initialised bytes.
    let dst = unsafe { core::slice::from_raw_parts_mut(dst.as_mut_ptr() as *mut MaybeUninit<u8>, dst.len()) };
    strncpy_below(dst, src, limit)
}

fn strncpy_below(dst: &mut [MaybeUninit<u8>], src: u64, limit: u64) -> Result<usize, UserAccessError> {
    if dst.is_empty() {
        return Ok(0);
    }
    let max = if crate::syscall::user_ptr_check_bypassed() {
        dst.len() // in-kernel test dispatch: a kernel source is legitimate
    } else {
        (limit.saturating_sub(src) as usize).min(dst.len())
    };
    check(src, max.max(1))?;
    let d = dst.as_mut_ptr() as *mut u8;
    kcheck(d, dst.len());
    let mut r = -1isize;
    // SAFETY: the read is bounded by `max`, which keeps it below the limit.
    nest_safe(|| transfer_with_retry(1, |_| {
        r = unsafe { raw::astryx_uaccess_strncpy(d, src as *const u8, max) };
        (r < 0) as usize
    }));
    if r < 0 {
        return Err(UserAccessError::Fault { not_copied: 0 });
    }
    if r as usize == max && max < dst.len() {
        // No NUL before the limit: at the user limit the string continues
        // into the non-canonical hole.  Refused by the range rule.
        raw::RANGE_REJECTS.fetch_add(1, Relaxed);
        return Err(UserAccessError::Fault { not_copied: 0 });
    }
    Ok(r as usize)
}

/// One single-`mov` routine (`0` ok, `1` fault) under the retry rule.
fn word(size: usize, op: impl Fn() -> u64) -> Result<(), UserAccessError> {
    done(nest_safe(|| transfer_with_retry(size, |_| op() as usize * size)))
}

/// Store one `u64` at user address `dst` with a single access.
pub fn put_user_u64(dst: u64, value: u64) -> Result<(), UserAccessError> {
    check(dst, 8)?;
    // SAFETY: range-checked user destination; faults are recovered.
    word(8, || unsafe { raw::astryx_uaccess_put_u64(dst as *mut u64, value) })
}

/// Store one `u32` at user address `dst` with a single access.
pub fn put_user_u32(dst: u64, value: u32) -> Result<(), UserAccessError> {
    check(dst, 4)?;
    // SAFETY: as for `put_user_u64`.
    word(4, || unsafe { raw::astryx_uaccess_put_u32(dst as *mut u32, value) })
}

/// Load one `u64` from user address `src` with a single access.
pub fn get_user_u64(src: u64) -> Result<u64, UserAccessError> {
    check(src, 8)?;
    let v = core::cell::Cell::new(0u64);
    kcheck(v.as_ptr() as *const u8, 8);
    // SAFETY: range-checked user source; `v` is a kernel local.
    word(8, || unsafe { raw::astryx_uaccess_get_u64(v.as_ptr(), src as *const u64) }).map(|_| v.get())
}

/// Load one `u32` from user address `src` with a single access.
pub fn get_user_u32(src: u64) -> Result<u32, UserAccessError> {
    check(src, 4)?;
    let v = core::cell::Cell::new(0u32);
    kcheck(v.as_ptr() as *const u8, 4);
    // SAFETY: as for `get_user_u64`.
    word(4, || unsafe { raw::astryx_uaccess_get_u32(v.as_ptr(), src as *const u32) }).map(|_| v.get())
}
