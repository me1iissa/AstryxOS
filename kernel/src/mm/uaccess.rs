//! Range-checked, fault-recoverable access to user memory.
//!
//! Every function here first proves that the WHOLE user operand lies below
//! [`crate::syscall::USER_VA_LIMIT`] without wrapping — the rule of
//! [`crate::syscall::validate_user_ptr`], including its test-only in-kernel
//! dispatch bypass — and only then calls the leaf routines in
//! [`crate::arch::x86_64::uaccess`].  A fault on the user operand that the
//! page-fault handler can resolve (demand paging, copy-on-write) is resolved
//! transparently; one it cannot resolve resumes at the routine's landing pad
//! and surfaces here as [`UserAccessError::Fault`], which a system call
//! reports as `EFAULT` (POSIX.1-2017 errno definitions; e.g. clock_getres(2)).
//!
//! Locking rule for callers: do not hold `PROCESS_TABLE` (or any lock the
//! page-fault resolver takes) across a call — a fault taken with it held
//! cannot be resolved.  Lock-ownership tracking is not part of this step.
//!
//! These are distinct from, and do not replace yet, the older
//! `crate::syscall::copy_to_user` and the destination pre-flight helpers.
//! Those check the mapping before an unprotected access, which is racy
//! against a concurrent unmap; the routines here need no pre-flight because
//! the access itself is recoverable, so they will subsume both.

use crate::arch::x86_64::uaccess as raw;

/// Why a user access did not complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserAccessError {
    /// The user range is not entirely below the user limit, wraps, or is NULL
    /// with a non-zero length.  Nothing was accessed.
    BadRange,
    /// A fault on the user operand could not be resolved.  `not_copied` is
    /// the exact number of trailing bytes of the request NOT transferred
    /// (0 is never reported here).
    Fault { not_copied: usize },
}

impl UserAccessError {
    /// The negated errno a system call returns: always `-EFAULT` (14).
    pub const fn errno(self) -> i64 {
        -14
    }
}

/// The range rule of `validate_user_ptr` (with its test-only bypass).
fn check(ptr: u64, len: usize) -> Result<(), UserAccessError> {
    if crate::syscall::validate_user_or_kdispatch_ptr(ptr, len) {
        Ok(())
    } else {
        raw::RANGE_REJECTS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        Err(UserAccessError::BadRange)
    }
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
    // SAFETY: `src` is a valid kernel slice; `dst` was range-checked and any
    // fault on it is recovered by the exception table.
    done(unsafe { raw::astryx_uaccess_copy(dst as *mut u8, src.as_ptr(), src.len()) })
}

/// Copy `dst.len()` bytes from user address `src` into `dst`.  On a fault the
/// untransferred tail of `dst` is left as it was.
pub fn copy_in_user(dst: &mut [u8], src: u64) -> Result<(), UserAccessError> {
    if dst.is_empty() {
        return Ok(());
    }
    check(src, dst.len())?;
    // SAFETY: as for `copy_out_user`, with the roles swapped.
    done(unsafe { raw::astryx_uaccess_copy(dst.as_mut_ptr(), src as *const u8, dst.len()) })
}

/// Zero `len` bytes at user address `dst`.
pub fn zero_user(dst: u64, len: usize) -> Result<(), UserAccessError> {
    if len == 0 {
        return Ok(());
    }
    check(dst, len)?;
    // SAFETY: range-checked user destination; faults are recovered.
    done(unsafe { raw::astryx_uaccess_zero(dst as *mut u8, len) })
}

/// Copy a NUL-terminated string of at most `dst.len()` bytes from user
/// address `src`.  Returns its length (the NUL is stored), or `dst.len()` if
/// no NUL occurs within `dst.len()` bytes.  The range check covers only the
/// bytes actually read, so a short string near the end of the user half is
/// accepted; a fault reports `not_copied = 0` because the length is unknown.
pub fn strncpy_in_user(dst: &mut [u8], src: u64) -> Result<usize, UserAccessError> {
    if dst.is_empty() {
        return Ok(0);
    }
    let max = if crate::syscall::user_ptr_check_bypassed() {
        dst.len() // in-kernel test dispatch: a kernel source is legitimate
    } else {
        (crate::syscall::USER_VA_LIMIT.saturating_sub(src) as usize).min(dst.len())
    };
    check(src, max.max(1))?;
    // SAFETY: the read is bounded by `max`, which keeps it below the limit.
    let r = unsafe { raw::astryx_uaccess_strncpy(dst.as_mut_ptr(), src as *const u8, max) };
    if r < 0 { Err(UserAccessError::Fault { not_copied: 0 }) } else { Ok(r as usize) }
}

/// Store one `u64` at user address `dst` with a single access.
pub fn put_user_u64(dst: u64, value: u64) -> Result<(), UserAccessError> {
    check(dst, 8)?;
    // SAFETY: range-checked user destination; faults are recovered.
    done(unsafe { raw::astryx_uaccess_put_u64(dst as *mut u64, value) } as usize * 8)
}

/// Store one `u32` at user address `dst` with a single access.
pub fn put_user_u32(dst: u64, value: u32) -> Result<(), UserAccessError> {
    check(dst, 4)?;
    // SAFETY: as for `put_user_u64`.
    done(unsafe { raw::astryx_uaccess_put_u32(dst as *mut u32, value) } as usize * 4)
}

/// Load one `u64` from user address `src` with a single access.
pub fn get_user_u64(src: u64) -> Result<u64, UserAccessError> {
    check(src, 8)?;
    let mut v = 0u64;
    // SAFETY: range-checked user source; `v` is a kernel local.
    done(unsafe { raw::astryx_uaccess_get_u64(&mut v, src as *const u64) } as usize * 8).map(|_| v)
}

/// Load one `u32` from user address `src` with a single access.
pub fn get_user_u32(src: u64) -> Result<u32, UserAccessError> {
    check(src, 4)?;
    let mut v = 0u32;
    // SAFETY: as for `get_user_u64`.
    done(unsafe { raw::astryx_uaccess_get_u32(&mut v, src as *const u32) } as usize * 4).map(|_| v)
}
