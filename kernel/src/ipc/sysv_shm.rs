//! SysV Shared Memory — shmget / shmat / shmdt / shmctl
//!
//! Implements kernel-side shared memory segments.  Each segment has a key,
//! a size (rounded up to page granularity), and a physically contiguous
//! backing region.  `shmat` records a `VmBacking::Shm` VMA and maps the pages;
//! `shmdt` removes both, and so do munmap(2), mmap(2) with MAP_FIXED, exec and
//! exit, each in whole or in part.
//!
//! Maximum 64 concurrent segments (sufficient for Firefox/compositor use).
//!
//! ## Who owns the frames
//!
//! The frames are reference-counted like any others (`mm::refcount`): the
//! segment holds one reference on each while it exists, and every page-table
//! entry that maps a frame holds another.  The paths that take pages away from
//! an address space therefore need not know about segments: they drop the
//! entry's reference, and the frame is freed by whoever drops the last one.
//!
//! The segment itself is counted in VMAs ([`ShmSegment::nattch`]), through
//! `VmArea::opened` and `VmArea::closed`, wherever a VMA joins or leaves an
//! address space.  An attachment of which munmap(2) or mprotect(2) made several
//! parts counts once for each.  A segment removed with IPC_RMID exists until
//! nothing is attached and no [`SegmentPin`] is left (shmctl(2)); then its
//! references go.  Entries that are still being cleared at that moment keep their
//! frames until they are done.
//!
//! The entries of a segment are never made copy-on-write: every process that is
//! attached sees every store (POSIX `shmat()`, `fork()`).
//!
//! Lock order: PROCESS_TABLE, then SEGMENTS.  Nothing is locked under SEGMENTS but
//! the frame allocator.

extern crate alloc;

use alloc::vec::Vec;
use spin::Mutex;
use core::sync::atomic::{AtomicU32, Ordering};

/// IPC_PRIVATE — create a new (non-keyed) segment.
pub const IPC_PRIVATE: i32 = 0;
/// IPC_CREAT — create segment if it doesn't exist.
pub const IPC_CREAT: i32 = 0o1000;
/// IPC_EXCL — fail if segment exists (used with IPC_CREAT).
pub const IPC_EXCL: i32 = 0o2000;
/// IPC_RMID — remove the segment.
pub const IPC_RMID: i32 = 0;
/// IPC_STAT — copy info to shmid_ds.
pub const IPC_STAT: i32 = 2;

/// SHM_REMAP — shmat replaces the mappings in the range.
pub const SHM_REMAP: i32 = 0o40000;

const MAX_SEGMENTS: usize = 64;
const PAGE_SIZE: u64 = 4096;

#[derive(Clone)]
pub struct ShmSegment {
    pub id:         u32,   // shmid (== slot index for simplicity)
    pub key:        i32,
    pub size:       u64,   // in bytes (page-aligned)
    pub segsz:      u64,   // in bytes, as the creating shmget asked for
    pub phys_base:  u64,   // physical base of backing pages
    pub nattch:     u32,   // number of VMAs that map it
    pub pins:       u32,   // number of live SegmentPins
    pub removed:    bool,  // IPC_RMID came; the last VMA or pin takes it along
    pub in_use:     bool,
}

impl ShmSegment {
    const fn empty() -> Self {
        Self { id: 0, key: 0, size: 0, segsz: 0, phys_base: 0, nattch: 0, pins: 0, removed: false, in_use: false }
    }
}

static SEGMENTS: Mutex<[ShmSegment; MAX_SEGMENTS]> =
    Mutex::new([const { ShmSegment::empty() }; MAX_SEGMENTS]);

/// The segment `shmid`.  One that was removed can still be used through its
/// identifier while something is attached to it, but has no key any more.
fn find(segs: &mut [ShmSegment], shmid: u32) -> Option<&mut ShmSegment> {
    segs.iter_mut().find(|s| s.in_use && s.id == shmid && !(s.removed && s.nattch == 0))
}

/// Change the segment `shmid`, and free it if that was the last use of a removed
/// one.  `None` if there is no such segment.
fn update(shmid: u32, change: impl FnOnce(&mut ShmSegment)) -> Option<()> {
    let ended = {
        let mut segs = SEGMENTS.lock();
        let seg = segs.iter_mut().find(|s| s.in_use && s.id == shmid)?;
        change(seg);
        if !seg.removed || seg.nattch != 0 || seg.pins != 0 { return Some(()); }
        core::mem::replace(seg, ShmSegment::empty())
    };
    put_frames(ended.phys_base, ended.size);
    Some(())
}

/// Drop the segment's reference on each of its frames.
fn put_frames(phys_base: u64, size: u64) {
    for phys in (phys_base..phys_base + size).step_by(PAGE_SIZE as usize) {
        if crate::mm::refcount::page_ref_put(phys) { crate::mm::pmm::free_page(phys); }
    }
}

/// A VMA that maps `shmid` was added to an address space.
pub fn attached(shmid: u32) {
    let _ = update(shmid, |seg| seg.nattch += 1);
}

/// A VMA that maps `shmid` left an address space.
pub fn detached(shmid: u32) {
    let _ = update(shmid, |seg| {
        debug_assert!(seg.nattch > 0, "[SHM] id {} detached more often than attached", seg.id);
        seg.nattch = seg.nattch.saturating_sub(1);
    });
}

/// Map the page at `offset` of the segment `shmid` at `va` with `install`, which
/// says what becomes of an entry that is there already.  The caller holds
/// PROCESS_TABLE, marked as held, and has seen a VMA of the segment that covers
/// `va`, so neither can go away meanwhile.  `false`: not a page of the segment, or
/// no memory for the page table.
pub fn map_page(
    cr3: u64, va: u64, shmid: u32, offset: u64, flags: u64,
    install: fn(u64, u64, u64, u64) -> bool,
) -> bool {
    let phys = match find(&mut *SEGMENTS.lock(), shmid) {
        Some(seg) if offset < seg.size => seg.phys_base + offset,
        _ => return false,
    };
    if !crate::mm::refcount::page_ref_share(phys) { return false; }
    if install(cr3, va, phys, flags) { return true; }
    let last = crate::mm::refcount::page_ref_put(phys);
    debug_assert!(!last, "[SHM] frame {:#x} of an attached segment had no owner", phys);
    crate::mm::vmm::virt_to_phys_in(cr3, va).is_some()
}

static NEXT_ID: AtomicU32 = AtomicU32::new(1);

fn pages_for(size: u64) -> u64 {
    (size + PAGE_SIZE - 1) / PAGE_SIZE
}

/// `shmget(key, size, shmflg)` — get or create a shared memory segment.
/// Returns shmid (≥ 0) on success, negative errno on error.
pub fn shmget(key: i32, size: u64, flags: i32) -> i64 {
    if size == 0 {
        return -22; // EINVAL
    }
    let size_aligned = pages_for(size) * PAGE_SIZE;
    // The answer that needs no new segment, if there is one.
    let answer = |segs: &[ShmSegment]| -> Option<i64> {
        if key != IPC_PRIVATE {
            // Look for existing segment with this key
            if let Some(seg) = segs.iter().find(|s| s.in_use && !s.removed && s.key == key) {
                if flags & IPC_CREAT != 0 && flags & IPC_EXCL != 0 {
                    return Some(-17); // EEXIST
                }
                return Some(seg.id as i64);
            }
            // Not found — require IPC_CREAT
            if flags & IPC_CREAT == 0 {
                return Some(-2); // ENOENT
            }
        }
        if segs.iter().all(|s| s.in_use) { Some(-28) } else { None } // ENOSPC
    };
    if let Some(answer) = answer(&*SEGMENTS.lock()) {
        return answer;
    }

    // Allocate physical pages.  Without the lock, which page faults take: clearing
    // a large segment is slow.
    let n_pages = pages_for(size_aligned);
    let phys_base = match crate::mm::pmm::alloc_pages(n_pages as usize) {
        Some(p) => p,
        None => return -12, // ENOMEM
    };

    // Zero the backing memory through the higher-half physical map.
    //
    // `alloc_pages` returns a *physical* base.  The CPU must reach it through
    // a mapped virtual address: the kernel's higher-half direct map at
    // `PHYS_OFF + phys` covers every physical frame (0 .. 4 GiB), whereas the
    // low identity map (virtual == physical) only covers the first 1 GiB of
    // RAM.  Dereferencing the bare physical address therefore faults the
    // instant `alloc_pages` hands back a frame above 1 GiB — exactly what a
    // large MIT-SHM segment triggers on a >1 GiB guest.  See Intel SDM Vol. 3A
    // §4.5 (4-level paging): a linear address is translated only if every
    // paging-structure entry on its walk is present; the identity range past
    // 1 GiB has no such entries, so the access is a not-present #PF.
    unsafe {
        core::ptr::write_bytes(phys_to_kvirt(phys_base), 0, size_aligned as usize);
    }
    // The segment's own references.
    for i in 0..n_pages {
        crate::mm::refcount::page_ref_set(phys_base + i * PAGE_SIZE, 1);
    }

    // Another thread may have created the segment or taken the last slot meanwhile.
    let mut segs = SEGMENTS.lock();
    let slot = segs.iter().position(|s| !s.in_use);
    let (None, Some(slot)) = (answer(&*segs), slot) else {
        let answer = answer(&*segs).unwrap_or(-28); // ENOSPC
        drop(segs);
        put_frames(phys_base, size_aligned);
        return answer;
    };
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    segs[slot] = ShmSegment {
        id,
        key,
        size: size_aligned,
        segsz: size,
        phys_base,
        nattch: 0,
        pins: 0,
        removed: false,
        in_use: true,
    };
    drop(segs);

    crate::serial_println!(
        "[SHM] shmget key={} size={} → id={} phys={:#x}",
        key, size_aligned, id, phys_base
    );

    id as i64
}

/// `shmat(shmid, shmaddr, shmflg)` — attach a shared memory segment.
/// Returns the virtual address where the segment was mapped, or -errno.
pub fn shmat(shmid: u32, shmaddr: u64, shmflg: i32) -> i64 {
    use crate::mm::vma::{teardown_conflict, VmArea, VmBacking, MAP_SHARED, PROT_READ, PROT_WRITE};
    let pid = crate::proc::current_pid();
    let Some(segment) = SegmentPin::new(shmid) else { return -22 }; // EINVAL (bad shmid)
    let size = segment.size as u64;
    let named = shmaddr & !(PAGE_SIZE - 1);
    // POSIX shmat: EINVAL when shmaddr "is an illegal address for attaching
    // shared memory": the whole segment must lie in the user half.
    if shmaddr != 0 && crate::syscall::user_mapping_range(named, size).is_err() {
        return -22; // EINVAL
    }
    // shmat(2), SHM_REMAP: replace what is mapped at shmaddr, which must be given.
    if shmflg & SHM_REMAP != 0 && (named == 0 || crate::syscall::sys_munmap(named, size) != 0) {
        return -22; // EINVAL
    }

    // One hold of the lock from the choice of the address to the last page, so
    // that no other thread is given the address and none can take it away half
    // mapped.
    let base = {
        let _held = crate::proc::mark_process_table_held();
        let mut procs = crate::proc::PROCESS_TABLE.lock();
        let vs = match crate::proc::address_space_or_kernel(&mut procs, pid) {
            Ok(vs) => vs,
            Err(e) => return e,
        };
        let base = if shmaddr != 0 { named } else { pick_vaddr(vs, size) };
        if base == 0 {
            return if shmaddr != 0 { -22 } else { -12 }; // EINVAL, ENOMEM
        }
        let vma = VmArea {
            base,
            length: size,
            prot: PROT_READ | PROT_WRITE,
            flags: MAP_SHARED,
            backing: VmBacking::Shm { shmid, offset: 0 },
            name: "[shm]",
        };
        let flags = vma.to_page_flags();
        // shmat(2), EINVAL: the range at shmaddr is in use.  One that is still
        // being cleared for munmap(2) is, too.
        if teardown_conflict(vs.cr3, base, base + size).is_some() || vs.insert_vma(vma).is_err() {
            return -22; // EINVAL
        }
        // An entry that is there already belongs to no mapping (the kernel's own
        // page tables, which a kernel thread runs on, have some) and is replaced.
        // A page left out here is mapped when it is first used.
        for offset in (0..size).step_by(PAGE_SIZE as usize) {
            if !map_page(vs.cr3, base + offset, shmid, offset, flags, crate::mm::vmm::map_page_in) { break; }
        }
        base
    }; // PROCESS_TABLE released here

    crate::serial_println!(
        "[SHM] shmat id={} → vaddr={:#x} (pid={})",
        shmid, base, pid
    );
    base as i64
}

/// `shmdt(shmaddr)` — detach the shared memory segment attached at `shmaddr`, or
/// what munmap(2) left of it.
pub fn shmdt(shmaddr: u64) -> i64 {
    use crate::mm::vma::{teardown_publish, teardown_retire, VmBacking};
    let pid = crate::proc::current_pid();

    // Remove the records and reserve the range in one hold of the lock, then clear
    // the entries without it, as munmap(2) does (`syscall::sys_munmap`).
    let mut parts: Vec<(u64, u64)> = Vec::new();
    let mut id = None; // one segment, not another that was attached in a hole
    let (cr3, slot) = {
        let mut procs = crate::proc::PROCESS_TABLE.lock();
        let Some(vs) = crate::proc::address_space_mut(&mut procs, pid) else { return -22 };
        // A part starts as far into the attachment as into the segment.
        for vma in &vs.areas {
            if let VmBacking::Shm { shmid, offset } = vma.backing {
                if vma.base.checked_sub(offset) == Some(shmaddr) && *id.get_or_insert(shmid) == shmid {
                    parts.push((vma.base, vma.length));
                }
            }
        }
        let (Some(&(first, _)), Some(&(last, len))) = (parts.first(), parts.last())
            else { return -22 }; // EINVAL — not the start of an attachment
        for &(base, length) in &parts {
            let _ = vs.remove_range(base, length);
        }
        (vs.cr3, teardown_publish(vs.cr3, first, last + len))
    }; // PROCESS_TABLE released here

    #[cfg(feature = "test-mode")]
    crate::proc::teardown_gap_observe(cr3, parts[0].0, parts[0].1);
    for (base, length) in parts {
        crate::mm::vmm::unmap_and_free_range_in(cr3, base, length);
    }
    teardown_retire(slot);

    crate::serial_println!("[SHM] shmdt vaddr={:#x} (pid={})", shmaddr, pid);
    0
}

/// The `struct shmid_ds` of a segment, as shmctl(2) `IPC_STAT` returns it.
///
/// x86-64 layout, from the member types and the alignment rules of the System V
/// AMD64 psABI §3.1.2: `shm_perm` (48 bytes, `__key` first), `shm_segsz` at 48
/// (the size given to shmget(2), not rounded up to pages), the three times at 56,
/// 64 and 72, `shm_cpid` and `shm_lpid` at 80 and 84, `shm_nattch` at 88, two
/// reserved words.  What a segment does not record (owner, mode, times, process
/// IDs) is zero.
fn shmid_ds_bytes(seg: &ShmSegment) -> [u8; 112] {
    let mut ds = [0u8; 112];
    ds[0..4].copy_from_slice(&seg.key.to_le_bytes());
    ds[48..56].copy_from_slice(&seg.segsz.to_le_bytes());
    ds[88..96].copy_from_slice(&(seg.nattch as u64).to_le_bytes());
    ds
}

/// `shmctl(shmid, cmd, buf)` — control shared memory.
pub fn shmctl(shmid: u32, cmd: i32, buf: u64) -> i64 {
    match cmd {
        IPC_RMID => {
            // POSIX shmctl(): the identifier goes, and the segment with it once
            // nothing is attached any more.
            if find(&mut *SEGMENTS.lock(), shmid).is_none() {
                return -22; // EINVAL
            }
            let _ = update(shmid, |seg| seg.removed = true);
            crate::serial_println!("[SHM] shmctl IPC_RMID id={}", shmid);
            0
        }
        IPC_STAT => {
            // Built under the lock, copied out after it: a fault on `buf` may
            // block, and must not do so with the table locked.
            let ds = find(&mut *SEGMENTS.lock(), shmid).map(|seg| shmid_ds_bytes(seg));
            match ds {
                Some(ds) => match crate::mm::uaccess::copy_out_user(buf, &ds) {
                    Ok(()) => 0,
                    Err(e) => e.errno(),
                },
                None => -22, // EINVAL: "shmid is not a valid identifier"
            }
        }
        _ => 0, // Ignore unknown cmds
    }
}

/// Keeps the frames of a segment allocated while the kernel uses them: an
/// IPC_RMID in the meantime takes effect when the last pin is dropped.  The table
/// is not locked in between.
pub struct SegmentPin { id: u32, base: *const u8, size: usize }

impl SegmentPin {
    /// Pin the segment `shmid`; `None` if there is none.
    pub fn new(shmid: u32) -> Option<Self> {
        let mut segs = SEGMENTS.lock();
        let seg = find(&mut *segs, shmid)?;
        seg.pins += 1;
        Some(SegmentPin { id: shmid, base: phys_to_kvirt(seg.phys_base), size: seg.size as usize })
    }

    /// `len` bytes from `offset`, or `None` if they do not lie in the segment.
    /// Programs that have the segment attached may change them at any time.
    pub fn bytes(&self, offset: usize, len: usize) -> Option<&[u8]> {
        if offset.checked_add(len)? > self.size { return None; }
        // SAFETY: the segment is `size` contiguous bytes behind `base` in the
        // direct map, which stays mapped, and the range was just checked.  The
        // frames are not freed before this pin is dropped, which the borrow of
        // `self` rules out while the slice is in use.
        Some(unsafe { core::slice::from_raw_parts(self.base.add(offset), len) })
    }
}

impl Drop for SegmentPin {
    fn drop(&mut self) {
        let _ = update(self.id, |seg| seg.pins -= 1);
    }
}

/// Look up a segment by its shmid and return its raw `(phys_base, size)`.
///
/// The backing pages are physically contiguous.  The returned value is a
/// *physical* address — suitable for installing a page-table entry, but NOT
/// for direct CPU dereference (the low identity map only covers the first
/// 1 GiB of RAM).  Callers that need to read or write the segment bytes from
/// kernel mode must use [`segment_kvirt`], which returns a higher-half virtual
/// base valid for any frame.  Returns `None` if no in-use segment has that id.
pub fn segment_phys(shmid: u32) -> Option<(u64, u64)> {
    find(&mut *SEGMENTS.lock(), shmid)
        .map(|s| (s.phys_base, s.size))
}

/// Look up a segment by its shmid and return its kernel-readable
/// `(virt_base, size)`.
///
/// `virt_base` is the segment's physical base mapped through the kernel's
/// higher-half direct map (`PHYS_OFF + phys`), so it is dereferenceable from
/// kernel mode regardless of where the frame lives in physical memory.  Nothing
/// keeps the frames allocated: to read a segment that a program may remove, use
/// [`SegmentPin`].
/// Returns `None` if no in-use segment has that id.
///
/// Per Intel SDM Vol. 3A §4.5, the higher-half direct map is the only mapping
/// guaranteed present for physical addresses above the 1 GiB identity range, so
/// the raw `phys_base` must never be dereferenced directly.
pub fn segment_kvirt(shmid: u32) -> Option<(u64, u64)> {
    find(&mut *SEGMENTS.lock(), shmid)
        .map(|s| (phys_to_kvirt(s.phys_base) as u64, s.size))
}

/// Convert a physical frame base into a kernel-dereferenceable pointer via the
/// higher-half direct map.  The map covers physical 0 .. 4 GiB (`PHYS_OFF`),
/// unlike the low identity map which stops at 1 GiB.
#[inline]
fn phys_to_kvirt(phys: u64) -> *mut u8 {
    (crate::mm::vmm::PHYS_OFF + phys) as *mut u8
}

// ── Helpers ───────────────────────────────────────────────────────────────────

/// Find a free virtual address region of `size` bytes in `vs`, or 0.
fn pick_vaddr(vs: &crate::mm::vma::VmSpace, size: u64) -> u64 {
    let hint_base = 0x6000_0000u64;
    let hint_end  = 0x7000_0000u64;

    // Scan candidate addresses
    let mut candidate = hint_base;
    while candidate + size < hint_end {
        let conflict = vs.areas.iter().any(|a| {
            candidate < a.base + a.length && candidate + size > a.base
        }) || crate::mm::vma::teardown_conflict(vs.cr3, candidate, candidate + size).is_some();
        if !conflict {
            return candidate;
        }
        candidate += size;
    }
    0
}
