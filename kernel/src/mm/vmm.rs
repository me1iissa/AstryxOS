//! Virtual Memory Manager (VMM)
//!
//! Manages x86_64 4-level page tables for the Aether kernel.
//! Provides page mapping/unmapping and virtual address space management.
//! Supports both the kernel's page table and per-process page tables.

use super::pmm;
use core::arch::asm;
use spin::Mutex;

/// Page table entry flags.
pub const PAGE_PRESENT: u64 = 1 << 0;
pub const PAGE_WRITABLE: u64 = 1 << 1;
pub const PAGE_USER: u64 = 1 << 2;
pub const PAGE_WRITE_THROUGH: u64 = 1 << 3;
pub const PAGE_NO_CACHE: u64 = 1 << 4;
pub const PAGE_HUGE: u64 = 1 << 7;
pub const PAGE_GLOBAL: u64 = 1 << 8;
pub const PAGE_NO_EXECUTE: u64 = 1 << 63;

/// Address mask for page table entries (bits 12-51).
pub const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

/// Physical-to-virtual offset for the kernel's higher-half identity map.
///
/// The bootloader maps all physical RAM at both virtual 0 (identity map, via
/// PML4[0]) AND at PHYS_OFF (higher-half, via PML4[256-511]).  User-process
/// page tables shallow-copy PML4[256-511] from the kernel, so the higher-half
/// is ALWAYS accessible regardless of which CR3 is active.
///
/// The identity map (PML4[0]) is deep-cloned per-process and its PT entries
/// are overwritten when ELF segments are loaded at low virtual addresses
/// (e.g. 0x400000).  Any physical address that falls within a region the ELF
/// occupies can no longer be reached via `phys as *mut u64` while the user
/// CR3 is active.  Using `PHYS_OFF + phys` avoids this problem entirely.
pub(crate) const PHYS_OFF: u64 = 0xFFFF_8000_0000_0000;

/// Convert a physical page-table address to a kernel-accessible virtual pointer.
#[inline(always)]
unsafe fn p2v(phys: u64) -> *mut u64 {
    (PHYS_OFF + phys) as *mut u64
}

/// Where the two parts of an operand of `len` bytes at `va` lie in physical
/// memory: `(first, second)`, with `second` the start of the next page's frame.
/// Pages that follow each other in an address space need not do so in physical
/// memory, so each is looked up with `frame_of(page address)`.  For an operand
/// within one page, `second` is `first` and is not used.  `len` is at most a page.
/// `None` if either page has no frame, or the operand wraps around.
pub fn operand_frames(va: u64, len: usize, frame_of: impl Fn(u64) -> Option<u64>) -> Option<(u64, u64)> {
    let page = va & !0xFFF;
    let last_page = va.checked_add((len as u64).checked_sub(1)?)? & !0xFFF;
    let first = frame_of(page)? + (va & 0xFFF);
    Some((first, if last_page == page { first } else { frame_of(last_page)? }))
}

/// Length of the part of an operand of `len` bytes that lies in its first page.
fn first_part(first: u64, len: usize) -> usize {
    len.min(0x1000 - (first & 0xFFF) as usize)
}

/// Store `bytes` to the operand at `frames`, see [`operand_frames`].
///
/// # Safety
/// Both frames are RAM that the caller may write.
pub unsafe fn write_operand(frames: (u64, u64), bytes: &[u8]) {
    let (head, tail) = bytes.split_at(first_part(frames.0, bytes.len()));
    core::ptr::copy_nonoverlapping(head.as_ptr(), (PHYS_OFF + frames.0) as *mut u8, head.len());
    core::ptr::copy_nonoverlapping(tail.as_ptr(), (PHYS_OFF + frames.1) as *mut u8, tail.len());
}

/// Load the `N` bytes of the operand at `frames`, see [`operand_frames`].
///
/// # Safety
/// Both frames are RAM.
pub unsafe fn read_operand<const N: usize>(frames: (u64, u64)) -> [u8; N] {
    let mut bytes = [0u8; N];
    let (head, tail) = bytes.split_at_mut(first_part(frames.0, N));
    core::ptr::copy_nonoverlapping((PHYS_OFF + frames.0) as *const u8, head.as_mut_ptr(), head.len());
    core::ptr::copy_nonoverlapping((PHYS_OFF + frames.1) as *const u8, tail.as_mut_ptr(), tail.len());
    bytes
}

/// VMM lock.
static VMM_LOCK: Mutex<()> = Mutex::new(());

/// Caller-RIP capture for the Track K PTE-change ring, by walking one frame
/// up through RBP.
///
/// ## This is only meaningful in a frame-pointer build — read before using it
///
/// `[rbp+8]` holds a return address only when the caller maintains a frame
/// pointer.  This kernel's release profile does NOT emit them; RBP is an
/// ordinary scratch register at the call site, so it holds whatever the caller
/// last put there.  The direct-map range guard below does not save us: a
/// scratch RBP frequently holds a kernel pointer that passes the guard, so the
/// failure mode is a plausible-looking WRONG address, not a detectable zero.
///
/// An earlier version of this comment claimed the omit-frame-pointer case
/// simply "returns 0".  That was wrong, and every caller-RIP this helper has
/// ever reported in a default build should be treated as noise — including the
/// `installer_rip` field of the per-pfn alias detector.
///
/// So the walk is now compiled only when the `frame-pointers` feature is on,
/// which `scripts/qemu-harness.py` enables together with
/// `-C force-frame-pointers=yes` (`ASTRYX_FORCE_FRAME_POINTERS=1`).  Otherwise
/// it returns 0, and every consumer reports the field as `unavailable` rather
/// than printing a number that cannot be trusted.
///
/// Prefer `#[track_caller]` for new call-site provenance: it is exact,
/// independent of codegen flags, and costs nothing at runtime.
#[cfg(feature = "firefox-test-core")]
#[inline(never)]
fn ring_caller_rip() -> u64 {
    // Without frame pointers there is no frame to walk; report "unknown" (0)
    // rather than a number a reader would take at face value.
    #[cfg(not(feature = "frame-pointers"))]
    {
        return 0;
    }
    #[cfg(feature = "frame-pointers")]
    {
    let rbp: u64;
    // SAFETY: reading the frame pointer is always safe; the subsequent
    // dereference is guarded by the alignment + range checks below.
    unsafe {
        core::arch::asm!(
            "mov {}, rbp",
            out(reg) rbp,
            options(nomem, nostack, preserves_flags),
        );
    }
    const DIRECT_MAP_BASE: u64 = crate::proc::KERNEL_VIRT_OFFSET;
    // 4 GiB direct map (matches `pmm::MAX_PAGES * PAGE_SIZE = 1Mi × 4 KiB`).
    // Hard-coded here to keep this helper visible without needing `pub`
    // exposure on PMM internals.
    const DIRECT_MAP_END:  u64 = DIRECT_MAP_BASE + (1u64 << 32);
    if rbp == 0
        || (rbp & 7) != 0
        || rbp < DIRECT_MAP_BASE
        || rbp.saturating_add(8) >= DIRECT_MAP_END
    {
        return 0;
    }
    // [rbp+8] is the return address INTO map_page_in/unmap_page_in/
    // write_pte itself. addr2line + #[inline(never)] on these wrappers
    // ensures the symbol resolves cleanly.
    // SAFETY: rbp+8 is within the higher-half direct map.
    unsafe { core::ptr::read_volatile((rbp + 8) as *const u64) }
    }
}

/// The kernel's primary page table CR3, captured during VMM init.
/// Used to restore the CR3 on CPUs that were using a user process's page
/// table when that process exits (e.g. AP idle after a user thread dies).
static KERNEL_CR3: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// Return the kernel's primary page table CR3.
/// Returns 0 if VMM has not been initialised yet (safe — callers check != 0).
#[inline]
pub fn get_kernel_cr3() -> u64 {
    KERNEL_CR3.load(core::sync::atomic::Ordering::Relaxed)
}

/// Top of the kernel's low 1:1 identity window (PML4[0]).
///
/// The bootloader identity-maps the first 4 GiB of physical address space at
/// virtual address 0 (`bootloader/src/paging.rs`: four 1 GiB PDs of 2 MiB
/// huge pages).  Any leaf whose virtual address is below this bound and whose
/// masked physical address equals its virtual address is part of that map.
///
/// This bound is COUPLED to that bootloader extent — it is the single source
/// of truth.  If the bootloader is ever changed to identity-map beyond 4 GiB,
/// this constant MUST be raised in lockstep; otherwise `is_identity_map_phys`
/// under-covers and the fork/mprotect guards would write-protect or retag the
/// now-uncovered identity leaves (the exact fault class task#4 closes).
pub const IDENTITY_WINDOW_TOP: u64 = 0x1_0000_0000;

/// True when a leaf (or large-page) mapping `va → phys` belongs to the
/// kernel's low 1:1 identity map (PML4[0]).
///
/// The 1:1 property (`phys == va`, within the identity window) is the
/// discriminator.  Fork-CoW (`VmSpace::clone_for_fork`) and `mprotect`(2) must
/// never write-protect or retag such a leaf when they run on `kernel_cr3`:
/// the running kernel writes through the identity map (e.g. the BSP bootstrap
/// stack), so clearing `PAGE_WRITABLE` there faults the kernel itself.
///
/// Only the in-kernel test runner (`vm_space == None`, running on
/// `kernel_cr3`) can name these mappings — a normal user address space never
/// shares a page-table page with the kernel identity map and never maps
/// `phys == va`, so a low-VA user `mmap`/`mprotect` (e.g. an in-kernel
/// mprotect test) is left to the normal path.  See fork(2) / mprotect(2).
#[inline]
pub fn is_identity_map_phys(va: u64, phys: u64) -> bool {
    va < IDENTITY_WINDOW_TOP && phys == va
}

/// Initialize the VMM.
///
/// 1. Reserves the physical pages that back the higher-half kernel heap
///    (so `alloc_page` never hands them out).
/// 2. Creates independent PD copies for the higher-half mapping
///    (PML4[256]) so that splitting 2 MiB huge pages via the identity
///    map (PML4[0]) for user ELF loading does not corrupt the kernel
///    heap mapping.
pub fn init() {
    // Reserve physical pages that back the higher-half kernel heap.
    //
    // The heap layout (virtual base + phys range) is computed from the
    // linker's `__kernel_end` symbol so it always sits above BSS — see
    // `mm/heap.rs::compute_heap_layout()` for the alignment rules.  Default
    // builds (BSS < 8 MiB) get phys_start = 0x80_0000 / VA 0xFFFF_8000_0080_0000
    // for byte-identical behaviour; heavy-diagnostic builds (e.g.
    // `firefox-test,w215-diag,f3-watch`) push the heap above the inflated
    // BSS, preventing the silent free-list overlap surfaced by Phase 2 QA
    // on 2026-05-21.
    //
    // This reservation MUST run before any `pmm::alloc_page()` below so
    // PD copies and the 1..4 GiB extension cannot land in the heap region.
    let (_heap_va, heap_phys_start, heap_phys_end) = super::heap::compute_heap_layout();
    pmm::reserve_range(heap_phys_start, heap_phys_end);

    // Reserve the two heap *guard* frames here as well, not just in
    // `heap::init_guard_pages()` (which runs after this function).  The
    // guard frames bracket the heap-backing range: the below-guard is the
    // page under `heap_phys_start`, the above-guard is `heap_phys_end`
    // itself.  The `reserve_range` above is END-EXCLUSIVE, so it covers
    // neither.  Without reserving them up-front, the very next `alloc_page()`
    // in `separate_higher_half_pds()` / `extend_higher_half_to_4gib()` — or
    // any later 2 MiB-split for MMIO — can return the above-guard frame (it is
    // the first free frame past the just-reserved heap) and use it as a
    // page-table page; once `heap::init_guard_pages()` makes that frame's
    // higher-half VA not-present, the next write to that page table — a PD/PT
    // entry write during MMIO mapping, or the LAPIC MMIO PD entry in
    // `apic::init()` (Intel SDM Vol. 3A §10.4.4) — faults on the guard page
    // during early boot.  The trigger is PMM-cursor-/feature-order-sensitive,
    // so the symptom presents as a flaky boot panic on some builds and a
    // deterministic one on others; reserving both frames before any allocation
    // closes the window for every BSS size / feature combination.  Intel SDM
    // Vol. 3A §4.10.5: paging-structure frames must stay reserved against
    // recycling.
    let (below_guard_phys, above_guard_phys) = super::heap::compute_guard_phys();
    pmm::reserve_range(below_guard_phys, below_guard_phys + 0x1000);
    pmm::reserve_range(above_guard_phys, above_guard_phys + 0x1000);

    // Separate the PD pages between the identity map (PML4[0]) and the
    // higher-half map (PML4[256]).  The bootloader sets both PDPTs to
    // share the same PD0-PD3 pages.  Without this separation, splitting
    // a 2 MiB huge page for user ELF loading via the identity map would
    // also corrupt the corresponding higher-half mapping.
    unsafe { separate_higher_half_pds(); }

    // Extend the higher-half physical map to cover physical addresses 1-4 GiB.
    //
    // The bootloader only maps 0..RAM (≤1 GiB) at PHYS_OFF.  Physical addresses
    // above 1 GiB are MMIO (framebuffer at ~2 GiB, LAPIC at 0xFEE00000, IOAPIC
    // at 0xFEC00000, etc.) and are not yet mapped.
    //
    // Without this, kernel MMIO writes that use `PHYS_OFF + phys` fail when the
    // kernel interrupt handler runs with a user-process CR3 (which inherits only
    // PML4[256-511] from the kernel, not PML4[0] the identity map).
    //
    // We add 2 MiB huge-page entries for PDPT[1], PDPT[2], PDPT[3] under
    // PML4[256] (PHYS_OFF range).  Specific MMIO drivers that need stronger
    // cache attributes (e.g. LAPIC uses PAGE_NO_CACHE) will later split the
    // relevant 2 MiB entry into 4 KiB pages via `map_page()`.
    unsafe { extend_higher_half_to_4gib(); }

    // Capture the kernel's page table root so any CPU that departs a user
    // address space can restore to a known-good kernel CR3.
    let cr3: u64;
    unsafe { core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack)); }
    KERNEL_CR3.store(cr3, core::sync::atomic::Ordering::Relaxed);

    crate::serial_println!("[VMM] Virtual memory manager initialized");
}

/// Clone the PD pages under PML4[256] (higher-half) so they are
/// independent of the identity-map PDs under PML4[0].
///
/// # Safety
/// Must be called once during early init, before the heap is used.
unsafe fn separate_higher_half_pds() {
    let cr3 = get_cr3();

    // Read PML4[256] → PDPT_HIGHER
    let pml4_256 = *p2v(cr3).add(256);
    if pml4_256 & PAGE_PRESENT == 0 {
        return;
    }

    let pdpt_phys = pml4_256 & ADDR_MASK;

    for i in 0..512 {
        let pdpt_entry = *p2v(pdpt_phys).add(i);
        if pdpt_entry & PAGE_PRESENT == 0 {
            continue;
        }
        // 1 GiB huge page — leave as-is (uncommon in our setup).
        if pdpt_entry & PAGE_HUGE != 0 {
            continue;
        }

        // Allocate a fresh PD page and copy the original contents.
        let old_pd_phys = pdpt_entry & ADDR_MASK;
        let new_pd = match pmm::alloc_page() {
            Some(p) => p,
            None => {
                crate::serial_println!("[VMM] WARN: cannot alloc PD copy for higher-half");
                return;
            }
        };
        core::ptr::copy_nonoverlapping(
            (PHYS_OFF + old_pd_phys) as *const u8,
            (PHYS_OFF + new_pd) as *mut u8,
            4096,
        );

        // Update PDPT_HIGHER to point to the cloned PD, preserving flags.
        let flags = pdpt_entry & !ADDR_MASK;
        *p2v(pdpt_phys).add(i) = new_pd | flags;
    }

    // Flush TLB so all higher-half accesses use the new PD pages.
    flush_tlb();
}

/// Extend the kernel's higher-half physical map to cover 1 GiB – 4 GiB.
///
/// The bootloader maps physical 0..RAM (≤ 1 GiB) at PHYS_OFF via PML4[256].
/// Physical addresses above 1 GiB (MMIO: framebuffer, LAPIC, IOAPIC, etc.)
/// are not mapped.  This function adds PDPT entries [1], [2], [3] under
/// PML4[256] so that `PHYS_OFF + phys` is valid for ANY physical address
/// 0 < phys < 4 GiB.
///
/// Each PDPT entry points to a new PD filled with 512 × 2 MiB write-back
/// huge pages.  Drivers that require stronger cache attributes (e.g. LAPIC
/// needs PAGE_NO_CACHE) should call `map_page()` afterwards to split the
/// relevant 2 MiB entry into 4 KiB pages.
///
/// # Safety
/// Must be called once from `vmm::init()`, after `separate_higher_half_pds()`.
unsafe fn extend_higher_half_to_4gib() {
    let cr3 = get_cr3();
    let pml4_entry = *p2v(cr3).add(256);
    if pml4_entry & PAGE_PRESENT == 0 {
        crate::serial_println!("[VMM] WARN: PML4[256] not present — cannot extend higher-half");
        return;
    }
    let pdpt_phys = pml4_entry & ADDR_MASK;

    // PDPT entries 1, 2, 3 cover physical 1 GiB – 4 GiB.
    for pdpt_idx in 1usize..=3 {
        // Skip if already present (e.g. machine has > 1 GiB RAM mapped by bootloader).
        if *p2v(pdpt_phys).add(pdpt_idx) & PAGE_PRESENT != 0 {
            continue;
        }

        // Allocate a fresh PD page.
        let new_pd = match pmm::alloc_page() {
            Some(p) => p,
            None => {
                crate::serial_println!("[VMM] WARN: OOM extending higher-half (pdpt_idx={})", pdpt_idx);
                continue;
            }
        };

        // Fill PD with 512 × 2 MiB write-back huge pages covering this 1 GiB chunk.
        let chunk_base = (pdpt_idx as u64) * 0x4000_0000; // 1 GiB per PDPT entry
        let pd_ptr = p2v(new_pd);
        for pd_i in 0usize..512 {
            let phys = chunk_base + (pd_i as u64) * 0x0020_0000; // 2 MiB per PD entry
            *pd_ptr.add(pd_i) = phys | PAGE_PRESENT | PAGE_WRITABLE | PAGE_HUGE;
        }

        // Install PDPT entry.
        *p2v(pdpt_phys).add(pdpt_idx) = new_pd | PAGE_PRESENT | PAGE_WRITABLE;
    }

    flush_tlb();
    crate::serial_println!("[VMM] Higher-half extended to cover physical 0..4 GiB");
}

/// Get the current PML4 (CR3) physical address.
pub fn get_cr3() -> u64 {
    let cr3: u64;
    // SAFETY: Reading CR3 is safe; it just returns the current page table root.
    unsafe {
        asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
    }
    cr3 & ADDR_MASK
}

/// Map a virtual page to a physical page.
///
/// # Arguments
/// * `virt_addr` - Virtual address to map (must be page-aligned).
/// * `phys_addr` - Physical address to map to (must be page-aligned).
/// * `flags` - Page table entry flags (PRESENT, WRITABLE, USER, etc.).
///
/// # Returns
/// `true` if the mapping was successful, `false` on failure (e.g., out of memory).
pub fn map_page(virt_addr: u64, phys_addr: u64, flags: u64) -> bool {
    let _lock = VMM_LOCK.lock();

    let pml4_phys = get_cr3();

    // Extract page table indices from virtual address
    let pml4_idx = ((virt_addr >> 39) & 0x1FF) as usize;
    let pdpt_idx = ((virt_addr >> 30) & 0x1FF) as usize;
    let pd_idx = ((virt_addr >> 21) & 0x1FF) as usize;
    let pt_idx = ((virt_addr >> 12) & 0x1FF) as usize;

    // SAFETY: We hold the VMM lock. We walk and potentially allocate page table pages.
    unsafe {
        // Walk PML4 -> PDPT
        let pdpt_phys = match get_or_create_entry(pml4_phys, pml4_idx, flags) {
            Some(addr) => addr,
            None => return false,
        };

        // Walk PDPT -> PD
        let pd_phys = match get_or_create_entry(pdpt_phys, pdpt_idx, flags) {
            Some(addr) => addr,
            None => return false,
        };

        // Walk PD -> PT
        let pt_phys = match get_or_create_entry(pd_phys, pd_idx, flags) {
            Some(addr) => addr,
            None => return false,
        };

        // Set the final page table entry
        let pt_ptr = p2v(pt_phys);
        let entry_ptr = pt_ptr.add(pt_idx);
        let old_pte = *entry_ptr;
        let new_pte = (phys_addr & ADDR_MASK) | flags | PAGE_PRESENT;
        *entry_ptr = new_pte;
        // This variant writes the *active* page table; callers are kernel
        // mappings (MMIO, guard pages) so it is normally a double no-op, but
        // accounting it keeps every leaf-write path uniform.
        account_leaf_pte(pml4_phys, virt_addr, old_pte, new_pte);
    }

    true
}

/// Install a not-present (guard) PTE at `virt_addr` in the *kernel* page table.
///
/// Creates the intermediate PT levels as needed (so the walk succeeds), but
/// writes a zero final PTE — keeping the present bit clear.  Any access to this
/// address will raise a page fault.
///
/// The caller must separately call `pmm::reserve_range` for the physical frame
/// that would correspond to this virtual address (`virt_addr - PHYS_OFF`) so
/// that the PMM never hands that frame out and creates a direct-map alias.
pub fn install_not_present_guard(virt_addr: u64) -> bool {
    let _lock = VMM_LOCK.lock();

    let pml4_phys = get_cr3();

    let pml4_idx = ((virt_addr >> 39) & 0x1FF) as usize;
    let pdpt_idx = ((virt_addr >> 30) & 0x1FF) as usize;
    let pd_idx   = ((virt_addr >> 21) & 0x1FF) as usize;
    let pt_idx   = ((virt_addr >> 12) & 0x1FF) as usize;

    // SAFETY: We hold VMM_LOCK. We walk and potentially allocate PT pages, then
    // write a zero (not-present) PTE to the leaf slot.  Intermediate entries are
    // created without PAGE_USER so the guard is kernel-only.
    unsafe {
        // Walk PML4 → PDPT
        let pdpt_phys = match get_or_create_entry(pml4_phys, pml4_idx, 0) {
            Some(a) => a,
            None => return false,
        };
        // Walk PDPT → PD
        let pd_phys = match get_or_create_entry(pdpt_phys, pdpt_idx, 0) {
            Some(a) => a,
            None => return false,
        };
        // Walk PD → PT (may split a 2 MiB huge page if one exists here)
        let pt_phys = match get_or_create_entry(pd_phys, pd_idx, 0) {
            Some(a) => a,
            None => return false,
        };

        // Write a zero PTE — present bit is clear, so any access faults.
        // We do NOT encode a physical address: the guard page has no backing.
        let pt_ptr = p2v(pt_phys);
        *pt_ptr.add(pt_idx) = 0;

        // Ensure the CPU's TLB reflects the not-present entry (it may have
        // cached a stale entry from a previous mapping at this VA).
        invlpg(virt_addr);
    }

    true
}

/// Unmap a virtual page.
pub fn unmap_page(virt_addr: u64) {
    let _lock = VMM_LOCK.lock();

    let pml4_phys = get_cr3();

    let pml4_idx = ((virt_addr >> 39) & 0x1FF) as usize;
    let pdpt_idx = ((virt_addr >> 30) & 0x1FF) as usize;
    let pd_idx = ((virt_addr >> 21) & 0x1FF) as usize;
    let pt_idx = ((virt_addr >> 12) & 0x1FF) as usize;

    // SAFETY: We hold the VMM lock. Walking page tables to clear an entry.
    unsafe {
        let pml4_entry = *p2v(pml4_phys).add(pml4_idx);
        if pml4_entry & PAGE_PRESENT == 0 { return; }

        let pdpt_entry = *p2v(pml4_entry & ADDR_MASK).add(pdpt_idx);
        if pdpt_entry & PAGE_PRESENT == 0 { return; }

        let pd_entry = *p2v(pdpt_entry & ADDR_MASK).add(pd_idx);
        if pd_entry & PAGE_PRESENT == 0 { return; }

        let leaf = p2v(pd_entry & ADDR_MASK).add(pt_idx);
        let old_pte = *leaf;
        *leaf = 0;
        account_leaf_pte(pml4_phys, virt_addr, old_pte, 0);

        // Flush TLB for this address
        invlpg(virt_addr);
    }
}

/// Flush a TLB entry for a specific virtual address.
pub fn invlpg(virt_addr: u64) {
    // SAFETY: INVLPG is safe to call; it just invalidates one TLB entry.
    unsafe {
        asm!("invlpg [{}]", in(reg) virt_addr, options(nostack, preserves_flags));
    }
}

/// Flush the entire TLB by reloading CR3.
pub fn flush_tlb() {
    // SAFETY: Reloading CR3 flushes the TLB. This is a standard operation.
    unsafe {
        let cr3 = get_cr3();
        asm!("mov cr3, {}", in(reg) cr3, options(nostack, preserves_flags));
    }
}

/// Get or create a page table entry, returning the physical address of the next-level table.
///
/// If the existing entry is a 2 MiB huge page (PRESENT + HUGE), it is *split*
/// into 512 × 4 KiB page-table entries so that individual sub-pages can be
/// remapped (e.g., overlaying user ELF pages onto the kernel identity map).
///
/// # Safety
/// Caller must hold VMM_LOCK. The `table_phys` must point to a valid page table.
unsafe fn get_or_create_entry(table_phys: u64, index: usize, flags: u64) -> Option<u64> {
    // Access via higher-half so ELF-loaded identity-map overwrites don't affect us.
    let table_ptr = p2v(table_phys);
    let entry = *table_ptr.add(index);

    if entry & PAGE_PRESENT != 0 {
        // Check for a 2 MiB huge page that needs splitting.
        if entry & PAGE_HUGE != 0 {
            // Allocate a new 4 KiB page table.
            let new_pt = pmm::alloc_page()?;
            let pt_ptr = p2v(new_pt);

            // Compute the base physical address of the 2 MiB range.
            let huge_base = entry & 0x000F_FFFF_FFE0_0000; // 2 MiB aligned
            // Preserve per-entry flags from the huge page (minus HUGE).
            let per_entry_flags = (entry & !ADDR_MASK) & !PAGE_HUGE;

            // Fill all 512 × 4 KiB entries identically.
            for i in 0..512 {
                let phys = huge_base + (i as u64) * 0x1000;
                *pt_ptr.add(i) = phys | per_entry_flags;
            }

            // Replace the PD entry: pointer to new PT, drop HUGE flag,
            // keep PRESENT + WRITABLE + USER if set.
            let mut new_flags = (entry & !ADDR_MASK) & !PAGE_HUGE;
            // Propagate PAGE_USER from the caller's flags so Ring 3 can
            // access pages under this intermediate entry.
            if flags & PAGE_USER != 0 {
                new_flags |= PAGE_USER;
            }
            *table_ptr.add(index) = new_pt | new_flags;

            return Some(new_pt);
        }

        // Normal (non-huge) entry — propagate PAGE_USER if the caller
        // requests it and the entry doesn't already have it.  x86_64
        // requires PAGE_USER at every level for Ring 3 access.
        if flags & PAGE_USER != 0 && entry & PAGE_USER == 0 {
            *table_ptr.add(index) = entry | PAGE_USER;
        }
        Some(entry & ADDR_MASK)
    } else {
        // Allocate a new page table page
        let new_page = pmm::alloc_page()?;

        // Zero the new page via higher-half (identity-map may be corrupted).
        core::ptr::write_bytes((PHYS_OFF + new_page) as *mut u8, 0, pmm::PAGE_SIZE);

        // Set the entry via higher-half.
        *table_ptr.add(index) = new_page | PAGE_PRESENT | PAGE_WRITABLE | (flags & PAGE_USER);

        Some(new_page)
    }
}
/// Translate a virtual address to a physical address.
/// Returns None if the address is not mapped.
pub fn virt_to_phys(virt_addr: u64) -> Option<u64> {
    let pml4_phys = get_cr3();

    let pml4_idx = ((virt_addr >> 39) & 0x1FF) as usize;
    let pdpt_idx = ((virt_addr >> 30) & 0x1FF) as usize;
    let pd_idx = ((virt_addr >> 21) & 0x1FF) as usize;
    let pt_idx = ((virt_addr >> 12) & 0x1FF) as usize;
    let offset = virt_addr & 0xFFF;

    unsafe {
        let pml4_entry = *p2v(pml4_phys).add(pml4_idx);
        if pml4_entry & PAGE_PRESENT == 0 { return None; }

        let pdpt_entry = *p2v(pml4_entry & ADDR_MASK).add(pdpt_idx);
        if pdpt_entry & PAGE_PRESENT == 0 { return None; }
        if pdpt_entry & PAGE_HUGE != 0 {
            return Some((pdpt_entry & 0x000F_FFFF_C000_0000) | (virt_addr & 0x3FFF_FFFF));
        }

        let pd_entry = *p2v(pdpt_entry & ADDR_MASK).add(pd_idx);
        if pd_entry & PAGE_PRESENT == 0 { return None; }
        if pd_entry & PAGE_HUGE != 0 {
            return Some((pd_entry & 0x000F_FFFF_FFE0_0000) | (virt_addr & 0x1F_FFFF));
        }

        let pt_entry = *p2v(pd_entry & ADDR_MASK).add(pt_idx);
        if pt_entry & PAGE_PRESENT == 0 { return None; }

        Some((pt_entry & ADDR_MASK) | offset)
    }
}

// ============================================================================
// Per-Process Page Table Operations
// ============================================================================

/// True if `virt_addr` lies in the user half of the address space
/// (PML4[0..256], i.e. below the non-canonical hole).  The kernel half is
/// shared by every address space and belongs to no process's resident set.
#[inline]
fn is_user_va(virt_addr: u64) -> bool {
    virt_addr < 0x0000_8000_0000_0000
}

/// Record a leaf-PTE present-bit transition against the owning address
/// space's resident-set counter (`mm::rss`).
///
/// Called from directly beside each leaf write, while `VMM_LOCK` is still
/// held, because that is the only point at which the old and new entries are
/// known to describe the same PTE — a re-read after the lock is dropped can
/// observe a sibling CPU's subsequent change and account for it twice.
///
/// No-op for kernel VAs, for CR3s that `mm::rss` does not track (kernel and
/// bootstrap address spaces), and for writes that leave the present bit
/// unchanged — flag-only rewrites (CoW write-protect, `mprotect`) and
/// same-address CoW installs move no page in or out of the resident set.
///
/// Also a no-op for a kernel identity leaf (`phys == va` inside the identity
/// window).  Those are aliases of kernel memory that no process teardown
/// frees, so they must not enter a score whose purpose is to predict how much
/// memory killing the process returns.  The same exclusion is applied by
/// `VmSpace::clone_for_fork` and by `mm::rss::walk_resident_pages`; keeping the
/// rule identical in all three is what lets the counter be checked against the
/// walk.  The transition is judged against whichever side of the write is
/// present, so an identity leaf that is skipped on install is also skipped on
/// clear and the counter stays balanced.
#[inline]
fn account_leaf_pte(pml4_phys: u64, virt_addr: u64, old_pte: u64, new_pte: u64) {
    if !is_user_va(virt_addr) {
        return;
    }
    let was_present = old_pte & PAGE_PRESENT != 0;
    let now_present = new_pte & PAGE_PRESENT != 0;
    if was_present == now_present {
        return;
    }
    let live_pte = if now_present { new_pte } else { old_pte };
    if is_identity_map_phys(virt_addr, live_pte & ADDR_MASK) {
        return;
    }
    crate::mm::rss::account(pml4_phys, if now_present { 1 } else { -1 });
}

/// Map a virtual page in an arbitrary page table (identified by `pml4_phys`).
///
/// This does NOT modify the current CR3 — it writes to the specified page table.
/// Used for setting up mappings in a new process's address space.
///
/// # W216 mm_sem invariant
///
/// The per-VmSpace `mm_sem` (looked up by `pml4_phys` via the
/// `mm::vma::MM_REGISTRY`) is held in read mode for the duration of the
/// PTE write so that a concurrent `VmSpace::clone_for_fork` on this
/// address space (which holds the same lock in write mode) cannot race
/// the PTE walk and resurrect a PTE pointing at a frame that another
/// path is about to return to the PMM.  See `kernel/src/mm/vma.rs`.
///
/// # Safety
/// `pml4_phys` must point to a valid PML4 page table.
pub fn map_page_in(pml4_phys: u64, virt_addr: u64, phys_addr: u64, flags: u64) -> bool {
    // Acquire the per-VmSpace address-space read lock if this `cr3` is
    // registered.  Kernel-only CR3s, the bootstrap CR3, and the AP idle
    // path may invoke `map_page_in` without a registered VmSpace; the
    // `None` arm is a no-op (no concurrent fork to serialise against).
    let _mm_guard = crate::mm::vma::mm_sem_for_cr3(pml4_phys);
    let _mm_read = _mm_guard.as_ref().map(|s| s.read());
    map_page_in_impl(pml4_phys, virt_addr, phys_addr, flags)
}

/// `#PF`-fast-path variant of [`map_page_in`] — identical semantics, used by
/// the single install site inside `handle_page_fault` that runs with IF=0
/// (the `PAGE_NO_CACHE` MMIO-mapping arm).  Acquires `mm_sem` via
/// [`crate::mm::vma::mm_sem_read_draining`] instead of a plain blocking
/// `RwLock::read()` — see that function's docs for the mm_sem/shootdown
/// reentrancy deadlock this avoids.  Every other `map_page_in` call site
/// (ELF/PE loading, fork, `vdso`/`usermode` bring-up, `sysv_shm`, the signal
/// trampoline) runs with interrupts enabled and stays on the plain
/// `map_page_in` above.
///
/// # Safety
/// `pml4_phys` must point to a valid PML4 page table.
pub fn map_page_in_fault_path(pml4_phys: u64, virt_addr: u64, phys_addr: u64, flags: u64) -> bool {
    let _mm_guard = crate::mm::vma::mm_sem_for_cr3(pml4_phys);
    let _mm_read = _mm_guard
        .as_ref()
        .map(|s| crate::mm::vma::mm_sem_read_draining(s));
    map_page_in_impl(pml4_phys, virt_addr, phys_addr, flags)
}

/// Shared body of [`map_page_in`] / [`map_page_in_fault_path`] — everything
/// after the `mm_sem` acquisition, which the two wrappers perform differently.
/// Takes `VMM_LOCK` itself, preserving the `mm_sem` (outer) → `VMM_LOCK`
/// (inner) ordering documented on `VmSpace::mm_sem`.
///
/// A user mapping above the user half is refused, whatever the caller checked:
/// its page tables would be the kernel's, which every address space shares, or,
/// for a non-canonical address, the entry of some other address (the walk only
/// looks at bits 47:12; Intel SDM Vol. 3A §4.5).
fn map_page_in_impl(pml4_phys: u64, virt_addr: u64, phys_addr: u64, flags: u64) -> bool {
    if flags & PAGE_USER != 0 && virt_addr >> 47 != 0 {
        crate::serial_println!("[VMM] refused a user mapping at {:#x}", virt_addr);
        return false;
    }
    let _lock = VMM_LOCK.lock();

    let pml4_idx = ((virt_addr >> 39) & 0x1FF) as usize;
    let pdpt_idx = ((virt_addr >> 30) & 0x1FF) as usize;
    let pd_idx = ((virt_addr >> 21) & 0x1FF) as usize;
    let pt_idx = ((virt_addr >> 12) & 0x1FF) as usize;

    // Track K diagnostic: capture old phys (pre-change) for the user-stack
    // PTE-change ring.  Cheap branchless walk — short-circuited inside
    // `pte_change_record` when the VA is outside the user-stack window.
    // Best-effort pre-mutation snapshot: a concurrent CPU may race between
    // snapshot and the write below, so old_phys_for_ring can be stale.
    // Diagnostic-only.
    #[cfg(feature = "firefox-test-core")]
    let old_phys_for_ring = read_pte(pml4_phys, virt_addr) & ADDR_MASK;

    unsafe {
        let pdpt_phys = match get_or_create_entry(pml4_phys, pml4_idx, flags) {
            Some(addr) => addr,
            None => return false,
        };
        let pd_phys = match get_or_create_entry(pdpt_phys, pdpt_idx, flags) {
            Some(addr) => addr,
            None => return false,
        };
        let pt_phys = match get_or_create_entry(pd_phys, pd_idx, flags) {
            Some(addr) => addr,
            None => return false,
        };

        let pt_ptr = p2v(pt_phys);
        // Unconditional write, so the entry may or may not have been present;
        // sample it under the lock to tell a fresh install from an overwrite.
        let old_pte = *pt_ptr.add(pt_idx);
        let new_pte = (phys_addr & ADDR_MASK) | flags | PAGE_PRESENT;
        *pt_ptr.add(pt_idx) = new_pte;
        account_leaf_pte(pml4_phys, virt_addr, old_pte, new_pte);
    }

    // Track K (2026-05-20): record PTE-change events for user-stack VAs
    // (no-op outside the window).  `caller_rip` via the same frame-pointer
    // trick used by `pmm::caller_rip()` — see Intel SDM Vol. 3A §4.10.5 for
    // the underlying TLB-coherence invariant whose violation produces the
    // F3 fingerprint.
    #[cfg(feature = "firefox-test-core")]
    {
        crate::mm::w215_diag::pte_change_record(
            virt_addr,
            phys_addr & ADDR_MASK,
            old_phys_for_ring,
            crate::mm::w215_diag::PTE_KIND_MAP,
            ring_caller_rip(),
            pml4_phys,
        );
        crate::mm::w215_diag::alias_install_check(
            virt_addr, phys_addr & ADDR_MASK, pml4_phys, ring_caller_rip());
    }

    true
}

/// Install `phys_addr` at `virt_addr` in `pml4_phys` **only if the leaf PTE is
/// not already present**, performing the present-check and the install as one
/// indivisible operation under `VMM_LOCK`.
///
/// Returns `true` if this call installed the mapping, `false` if a sibling CPU
/// had already made the page present (in which case nothing is written and the
/// caller's frame is redundant — it must be freed by the caller).
///
/// # Why this exists
///
/// `map_page_in` writes the leaf PTE unconditionally.  On a shared address
/// space (CLONE_VM / vfork — several threads on one CR3, scheduled across
/// logical processors), two CPUs can take a not-present `#PF` on the *same*
/// anonymous virtual address concurrently.  Each allocates and zero-fills its
/// own frame; whichever calls `map_page_in` second overwrites the leaf PTE
/// with a *different* physical frame.  The first installer's CPU still caches
/// the first frame in its TLB (its local `invlpg` only covered its own CPU and
/// fired before the overwrite), so that CPU keeps reading the first frame while
/// the page table — and every later faulting CPU — sees the second.  A store by
/// one thread to a shared control word then lands on one frame and is never
/// observed by the thread reading the other: a silent cross-CPU
/// store-visibility failure on the shared stack page.
///
/// Doing the present-check atomically with the install closes the window: the
/// loser observes the winner's already-present PTE under the same lock that
/// serialises the install and backs out without aliasing the mapping.  This is
/// the standard demand-paging re-validation (re-check the PTE under the
/// page-table lock immediately before writing it).  Per Intel SDM Vol. 3A
/// §4.10.4.3, no cross-CPU invalidation is required for the not-present →
/// present transition itself; the hazard here is the second *frame*, which this
/// guard prevents.
pub fn map_page_in_if_absent(
    pml4_phys: u64,
    virt_addr: u64,
    phys_addr: u64,
    flags: u64,
) -> bool {
    // mm_sem/shootdown reentrancy: the hot callers of this function run inside
    // `handle_page_fault` (IF=0), so the plain `RwLock::read()` used elsewhere
    // in this file risks the mm_sem-vs-shootdown-ACK deadlock documented on
    // `mm::vma::mm_sem_read_draining` — use the draining acquire unconditionally
    // here rather than forking a `_fault_path` sibling.  The draining acquire is
    // a superset-safe acquire (it services incoming shootdowns while spinning),
    // so the one non-fault-path caller — `syscall::resolve_user_write_page` on
    // the CLONE_CHILD_CLEARTID exit path — is equally correct on it, and in
    // fact requires it whenever that thread entered through the INT 0x80 /
    // INT 0x2E gates: both are 64-bit interrupt gates, which clear IF on entry
    // where a trap gate does not (Intel SDM Vol. 3A §6.12.1.2), and neither
    // stub re-enables it, so that caller can reach here with IF=0 too.
    let _mm_guard = crate::mm::vma::mm_sem_for_cr3(pml4_phys);
    let _mm_read = _mm_guard
        .as_ref()
        .map(|s| crate::mm::vma::mm_sem_read_draining(s));
    let _lock = VMM_LOCK.lock();

    let pml4_idx = ((virt_addr >> 39) & 0x1FF) as usize;
    let pdpt_idx = ((virt_addr >> 30) & 0x1FF) as usize;
    let pd_idx = ((virt_addr >> 21) & 0x1FF) as usize;
    let pt_idx = ((virt_addr >> 12) & 0x1FF) as usize;

    unsafe {
        let pdpt_phys = match get_or_create_entry(pml4_phys, pml4_idx, flags) {
            Some(addr) => addr,
            None => return false,
        };
        let pd_phys = match get_or_create_entry(pdpt_phys, pdpt_idx, flags) {
            Some(addr) => addr,
            None => return false,
        };
        let pt_phys = match get_or_create_entry(pd_phys, pd_idx, flags) {
            Some(addr) => addr,
            None => return false,
        };

        let pt_ptr = p2v(pt_phys);
        // Atomic-with-install present check: if a sibling won the race and
        // already published a PTE for this VA, do NOT overwrite it.
        let existing = *pt_ptr.add(pt_idx);
        if existing & PAGE_PRESENT != 0 {
            return false;
        }
        let new_pte = (phys_addr & ADDR_MASK) | flags | PAGE_PRESENT;
        *pt_ptr.add(pt_idx) = new_pte;
        // Reached only on the not-present → present transition (the check
        // above returns otherwise), so this is always a resident-set gain.
        account_leaf_pte(pml4_phys, virt_addr, existing, new_pte);
    }

    #[cfg(feature = "firefox-test-core")]
    {
        crate::mm::w215_diag::pte_change_record(
            virt_addr,
            phys_addr & ADDR_MASK,
            0,
            crate::mm::w215_diag::PTE_KIND_MAP,
            ring_caller_rip(),
            pml4_phys,
        );
        crate::mm::w215_diag::alias_install_check(
            virt_addr, phys_addr & ADDR_MASK, pml4_phys, ring_caller_rip());
    }

    #[cfg(feature = "test-mode")]
    crate::syscall::map_fixed_test_hook::run(
        &crate::syscall::map_fixed_test_hook::IN_INSTALL, virt_addr, phys_addr);

    true
}

/// Replace the present leaf PTE at `virt_addr` with `phys_addr`/`flags` **only
/// if the PTE still maps `expected_phys` and is still present** -- performing the
/// re-check and the install as one indivisible operation under `VMM_LOCK`.
///
/// Returns `true` if this call installed the mapping, `false` if a sibling CPU
/// had already replaced the PTE (it no longer maps `expected_phys`, or has gone
/// not-present).  On `false` the caller's freshly-allocated frame is redundant
/// and the caller must free it (and undo any refcount it set on it).
///
/// # Why this exists
///
/// The copy-on-write write-fault handler samples the faulting PTE (`old_phys`),
/// allocates a private frame, copies `old_phys` into it, then installs the
/// private frame.  On a shared address space (CLONE_VM / vfork -- several threads
/// on one CR3 across logical processors) two CPUs can take the write-protection
/// `#PF` on the *same* CoW page concurrently.  Both observe the page shared,
/// both allocate and copy, and whichever installs second overwrites the leaf PTE
/// with a *different* private frame.  The first installer's CPU still caches the
/// first frame in its TLB (its local invalidation only covered its own CPU and
/// fired before the overwrite), so that CPU keeps writing the first frame while
/// the page table -- and every later faulting CPU -- sees the second: a silent
/// cross-CPU store-visibility failure on the now-private page (one VA, two
/// frames).  `map_page_in_if_absent` cannot guard this transition because the
/// CoW PTE *is* present; the correct guard is "install only if the PTE is still
/// the value I sampled", i.e. the standard demand-paging re-validation: re-read
/// the leaf PTE under the page-table lock immediately before writing it and
/// abort if it changed (cf. the page-table-lock `pte_same` re-check in a CoW
/// copy).  The loser observes the winner's already-replaced PTE under the same
/// lock that serialises the install and backs out without aliasing the mapping.
/// Per Intel SDM Vol. 3A 4.10.4.3 the not-present -> present invalidation of the
/// other CPUs is handled by the caller's TLB shootdown; the hazard this guard
/// prevents is the second *frame*.
pub fn map_page_in_cow_if_unchanged(
    pml4_phys: u64,
    virt_addr: u64,
    phys_addr: u64,
    flags: u64,
    expected_phys: u64,
) -> bool {
    // mm_sem/shootdown reentrancy: the hot caller of this function is the
    // write-fault CoW arm inside `handle_page_fault` (IF=0) — see
    // `mm::vma::mm_sem_read_draining` for the deadlock this closes.  The draining
    // acquire is used unconditionally rather than forking a sibling function; it
    // is a superset-safe acquire (services incoming shootdowns while spinning),
    // so the one non-fault-path caller — `syscall::resolve_user_write_page` on
    // the CLONE_CHILD_CLEARTID exit path — is equally correct on it, and in
    // fact requires it whenever that thread entered through the INT 0x80 /
    // INT 0x2E gates: both are 64-bit interrupt gates, which clear IF on entry
    // where a trap gate does not (Intel SDM Vol. 3A §6.12.1.2), and neither
    // stub re-enables it, so that caller can reach here with IF=0 too.
    let _mm_guard = crate::mm::vma::mm_sem_for_cr3(pml4_phys);
    let _mm_read = _mm_guard
        .as_ref()
        .map(|s| crate::mm::vma::mm_sem_read_draining(s));
    let _lock = VMM_LOCK.lock();

    let pml4_idx = ((virt_addr >> 39) & 0x1FF) as usize;
    let pdpt_idx = ((virt_addr >> 30) & 0x1FF) as usize;
    let pd_idx = ((virt_addr >> 21) & 0x1FF) as usize;
    let pt_idx = ((virt_addr >> 12) & 0x1FF) as usize;

    unsafe {
        let pdpt_phys = match get_or_create_entry(pml4_phys, pml4_idx, flags) {
            Some(addr) => addr,
            None => return false,
        };
        let pd_phys = match get_or_create_entry(pdpt_phys, pdpt_idx, flags) {
            Some(addr) => addr,
            None => return false,
        };
        let pt_phys = match get_or_create_entry(pd_phys, pd_idx, flags) {
            Some(addr) => addr,
            None => return false,
        };

        let pt_ptr = p2v(pt_phys);
        // Re-validate: the PTE must still be present AND still map the exact
        // frame the CoW handler sampled before its copy.  If a sibling CPU
        // already CoW-copied this page, the PTE now maps a different (private)
        // frame and is writable; we must not clobber it with our own copy.
        let existing = *pt_ptr.add(pt_idx);
        if existing & PAGE_PRESENT == 0 || (existing & ADDR_MASK) != (expected_phys & ADDR_MASK) {
            return false;
        }
        // No `account_leaf_pte`: the guard above proves the entry was already
        // present and the write leaves it present.  A CoW break swaps which
        // frame backs the page, not how many pages are resident.
        *pt_ptr.add(pt_idx) = (phys_addr & ADDR_MASK) | flags | PAGE_PRESENT;
    }

    #[cfg(feature = "firefox-test-core")]
    {
        crate::mm::w215_diag::pte_change_record(
            virt_addr,
            phys_addr & ADDR_MASK,
            expected_phys & ADDR_MASK,
            crate::mm::w215_diag::PTE_KIND_MAP,
            ring_caller_rip(),
            pml4_phys,
        );
        crate::mm::w215_diag::alias_install_check(
            virt_addr, phys_addr & ADDR_MASK, pml4_phys, ring_caller_rip());
    }

    true
}

/// Leaf-PTE value observed at the instant [`cow_break_if_unchanged`] issued its
/// TLB shootdown, recorded so a test can assert the break-before-make ordering
/// directly rather than inferring it from the end state.
///
/// The whole point of the sequence is that the old translation is invalidated
/// while the leaf is **not present** — so this must read back as `0` after a
/// successful break.  An install-then-flush ordering would leave the freshly
/// published entry here instead, which is what
/// `test_cow_break_flushes_before_install` checks for.  Diagnostic only
/// (test builds only); never consulted by the running kernel.
///
/// Gated on `test-mode` OR `firefox-test-core`: CI's suite job builds the kernel
/// with `--features test-mode` alone, so a `firefox-test-core`-only gate would
/// compile both this witness and Test 98g2b out of the very build that is meant
/// to enforce them.
#[cfg(any(feature = "test-mode", feature = "firefox-test-core"))]
pub static COW_BREAK_PTE_AT_FLUSH: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(u64::MAX);

/// Outcome of [`cow_break_if_unchanged`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CowBreak {
    /// The private copy was published at `virt_addr`.  The payload is the
    /// `shootdown_range` return value for the break flush: `true` when every
    /// target CPU acknowledged, `false` when one or more timed out (in which
    /// case a deferred force-flush was posted to them — see
    /// `mm::tlb::shootdown_range`).
    Installed { flush_acked: bool },
    /// The leaf no longer mapped `expected_phys` read-only (a sibling CPU
    /// CoW-broke the same page first, the mapping was torn down, or the entry
    /// was made writable in place), or the address space's generation moved
    /// since the caller sampled it.  Nothing was written and no flush was
    /// issued; the caller must drop its copy and let the access retry.
    Lost,
}

/// Break-before-make CoW install: replace the leaf PTE at `virt_addr` with
/// `new_phys`, **invalidating the old translation on every CPU before the new
/// one is observable**, and only if the leaf still maps `expected_phys`.
///
/// Sequence, entirely under this address space's `mm_sem` in **write** mode:
///
/// 1. **Re-validate + break** — under `VMM_LOCK`, confirm the leaf is present,
///    still read-only and still maps `expected_phys`, and (when `generation`
///    is given) that the address space's generation still equals the caller's
///    sample; then clear it to zero.  A mismatch returns [`CowBreak::Lost`]
///    having written nothing.
/// 2. **Flush** — release `VMM_LOCK`, then `tlb::shootdown_page`.  After this
///    returns, no CPU holds a cached translation from `virt_addr` to
///    `expected_phys`.
/// 3. **Make** — retake `VMM_LOCK` and publish `new_phys | flags | PRESENT`.
///
/// # Why not install-then-flush
///
/// Writing the new PTE first and flushing afterwards leaves a window in which
/// one CPU has already re-walked and cached the *new* frame while another still
/// holds the *old* one — two CPUs in a single address space disagreeing about
/// the contents of one virtual address.  Clearing and flushing first collapses
/// that window: a not-present entry is never cached (Intel SDM Vol. 3A
/// §4.10.2.3 — the processor does not create a TLB entry for a linear address
/// whose translation would fault), so between steps 1 and 3 no CPU can hold
/// *any* translation for `virt_addr`, and the step-3 store therefore needs no
/// second shootdown (§4.10.4.3: a not-present → present transition requires no
/// invalidation).  The IPI cost is identical to the install-then-flush
/// ordering — one shootdown per CoW break — it is simply issued earlier.
///
/// # Why `mm_sem` in write mode
///
/// Between steps 1 and 3 the leaf is not present while a live VMA still covers
/// `virt_addr`.  A concurrent faulter on a sibling CPU that observed that hole
/// would take the demand-paging path and install a *zero* (or freshly
/// file-read) frame over the copy this call is about to publish — the copied
/// contents would be silently lost.  Holding `mm_sem` in write mode across all
/// three steps excludes every other PTE mutator for this address space (the
/// acquisition rules on [`crate::mm::vma::VmSpace`] require read mode for
/// single-page edits including every page-fault install arm), so the hole is
/// never observable to another installer.  A faulter that sampled the PTE
/// *before* step 1 and blocks in its own install primitive resolves correctly
/// on release: its `map_page_in_if_absent` / `map_page_in_cow_if_unchanged`
/// re-validation sees the published `new_phys`, refuses, and the faulting
/// access simply re-executes against the new mapping.
///
/// # Lock-vs-IPI
///
/// Step 2 sends an IPI while `mm_sem` is held in write mode.  That combination
/// is already load-bearing in this kernel (`clone_for_fork`,
/// `free_process_memory` and `free_vm_space` all shoot down under
/// `mm_sem.write()`), and it is deadlock-free because every acquirer that can
/// be an IPI target services its own incoming shootdown slot while it spins:
/// readers via `vma::mm_sem_read_draining`, and this call's own writer
/// acquisition via `vma::mm_sem_write_draining`.  `VMM_LOCK` is explicitly
/// **not** held across step 2 — it is a global leaf lock taken by every address
/// space, so holding it across an IPI would stall a target CPU that cannot then
/// acknowledge.  `PROCESS_TABLE` must likewise already be released by the
/// caller (the write-fault arm in `arch/x86_64/idt.rs` drops it first).
///
/// # Frame lifetime
///
/// The caller must release its reference on `expected_phys` **after** this
/// returns `Installed`, never before: until the step-2 flush completes this
/// address space can still reach the frame through a cached entry, and dropping
/// the reference earlier would let a concurrent holder's decrement reach zero
/// and return the frame to the PMM while those entries are live.
pub fn cow_break_if_unchanged(
    pml4_phys: u64,
    virt_addr: u64,
    new_phys: u64,
    flags: u64,
    expected_phys: u64,
    generation: Option<(&core::sync::atomic::AtomicU64, u64)>,
) -> CowBreak {
    // Draining write acquire: this can run inside the `#PF` handler with IF=0, so
    // a plain blocking `write()` would make this CPU unserviceable to a peer's
    // shootdown for the whole wait.  See `vma::mm_sem_write_draining`.
    //
    // An unregistered CR3 yields no lock and therefore no exclusion, exactly as
    // in the sibling primitives above.  Every address space that can take a
    // user CoW write-fault registers its `mm_sem` at construction
    // (`VmSpace::new_user`; `from_existing_cr3` shares the parent's), so this
    // only degrades for CR3s that never reach this arm.
    let _mm_guard = crate::mm::vma::mm_sem_for_cr3(pml4_phys);
    let _mm_write = _mm_guard
        .as_ref()
        .map(|s| crate::mm::vma::mm_sem_write_draining(s));
    cow_break_locked(_mm_write.as_ref(), pml4_phys, virt_addr, new_phys, flags, expected_phys, generation)
}

/// [`cow_break_if_unchanged`] for a caller that already has this address space's
/// `mm_sem` for writing (`None`: it has no `mm_sem`).  A caller that took it under
/// `PROCESS_TABLE`, together with its look at the mapping, needs no `generation`: a
/// change of the mapping since then has yet to change the entry, for which it needs
/// `mm_sem`.  `PROCESS_TABLE` must be released by now, as above.
pub fn cow_break_locked(
    _mm_write: Option<&spin::RwLockWriteGuard<'_, ()>>,
    pml4_phys: u64,
    virt_addr: u64,
    new_phys: u64,
    flags: u64,
    expected_phys: u64,
    generation: Option<(&core::sync::atomic::AtomicU64, u64)>,
) -> CowBreak {
    let pml4_idx = ((virt_addr >> 39) & 0x1FF) as usize;
    let pdpt_idx = ((virt_addr >> 30) & 0x1FF) as usize;
    let pd_idx = ((virt_addr >> 21) & 0x1FF) as usize;
    let pt_idx = ((virt_addr >> 12) & 0x1FF) as usize;

    // --- Step 1: re-validate and break, under VMM_LOCK. ---
    //
    // The leaf pointer resolved here stays valid across step 2 without a
    // re-walk: `mm_sem` is held in write mode, which excludes `clone_for_fork`,
    // `free_process_memory`, `free_vm_space` and every read-mode PTE mutator,
    // so no page-table page in this walk can be freed or replaced meanwhile.
    let pt_ptr = unsafe {
        let _lock = VMM_LOCK.lock();

        let pdpt_phys = match get_or_create_entry(pml4_phys, pml4_idx, flags) {
            Some(addr) => addr,
            None => return CowBreak::Lost,
        };
        let pd_phys = match get_or_create_entry(pdpt_phys, pdpt_idx, flags) {
            Some(addr) => addr,
            None => return CowBreak::Lost,
        };
        let pt_phys = match get_or_create_entry(pd_phys, pd_idx, flags) {
            Some(addr) => addr,
            None => return CowBreak::Lost,
        };

        let pt_ptr = p2v(pt_phys);
        let existing = *pt_ptr.add(pt_idx);
        if existing & PAGE_PRESENT == 0 || (existing & ADDR_MASK) != (expected_phys & ADDR_MASK) {
            // A sibling CPU already replaced this mapping, or it was torn
            // down.  Nothing broken, nothing to flush.
            return CowBreak::Lost;
        }
        // Still the same frame, but already writable: since the caller copied
        // it, the frame became this address space's alone and the entry was
        // upgraded in place (a sibling's in-place write fault, or mprotect(2)).
        // Stores may already have landed in it, after the copy was taken, so
        // installing the copy would silently discard them.
        if existing & PAGE_WRITABLE != 0 {
            return CowBreak::Lost;
        }
        // The caller's `flags` came from the VMA as it stood when the fault was
        // decided.  A VMA change since then (mprotect(2) dropping PROT_WRITE,
        // or the range being remapped) bumps the generation before it touches
        // any entry, and its own entry rewrite needs `mm_sem`, which this call
        // holds for writing.  So if the generation has not moved, the flags are
        // still current for the whole break; if it has, give up and let the
        // store fault again against the new mapping.
        if let Some((gen, sampled)) = generation {
            if gen.load(core::sync::atomic::Ordering::Acquire) != sampled {
                return CowBreak::Lost;
            }
        }
        // Break: the old translation is now unreachable by a page walk.  Any
        // CPU that already cached it is retired by the flush below.
        *pt_ptr.add(pt_idx) = 0;
        pt_ptr
    };

    // --- Step 2: flush, with VMM_LOCK released. ---
    #[cfg(any(feature = "test-mode", feature = "firefox-test-core"))]
    COW_BREAK_PTE_AT_FLUSH.store(
        unsafe { *pt_ptr.add(pt_idx) },
        core::sync::atomic::Ordering::Relaxed,
    );
    let flush_acked = crate::mm::tlb::shootdown_page(pml4_phys, virt_addr);

    // --- Step 3: make. ---
    unsafe {
        let _lock = VMM_LOCK.lock();
        *pt_ptr.add(pt_idx) = (new_phys & ADDR_MASK) | flags | PAGE_PRESENT;
    }

    #[cfg(feature = "firefox-test-core")]
    {
        crate::mm::w215_diag::pte_change_record(
            virt_addr,
            new_phys & ADDR_MASK,
            expected_phys & ADDR_MASK,
            crate::mm::w215_diag::PTE_KIND_MAP,
            ring_caller_rip(),
            pml4_phys,
        );
        crate::mm::w215_diag::alias_install_check(
            virt_addr, new_phys & ADDR_MASK, pml4_phys, ring_caller_rip());
    }

    CowBreak::Installed { flush_acked }
}

/// The access right [`upgrade_leaf_if_unchanged`] adds to an entry.  The writing
/// forms carry the page flags of the mapping, which must include
/// [`PAGE_WRITABLE`] and [`PAGE_USER`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeafUpgrade {
    /// Write to a private page: only while no one else has the frame.
    WriteExclusive(u64),
    /// Write through a MAP_SHARED mapping, whoever else has the frame.
    WriteShared(u64),
    /// Instruction fetch: clear NX.
    Execute,
}

/// Add an access right to the 4 KiB user entry for `virt_addr`, **only if** the
/// entry is still the one the caller's decision was made for: present, mapping
/// `expected_phys`, not yet allowing the access and, for
/// [`LeafUpgrade::WriteExclusive`], on a frame with a share count of at most 1.
/// Only the R/W, U/S and NX bits change.
///
/// `true`: the entry was changed, and the caller must shoot the old translation
/// down.  `false`: nothing was written; the caller must let the access retry,
/// or read the entry again.
///
/// # The rule
///
/// An entry read without a lock may be out of date by the time of the store: a
/// copy-on-write break on another CPU ([`cow_break_if_unchanged`]) replaces the
/// frame, and holds the entry at zero while it flushes.  Storing "the entry I
/// read, plus a right" would then replace the copy with a value that no longer
/// describes the page, and lose what the program wrote.  So the check and the
/// store are one locked compare-and-exchange (Intel SDM Vol. 3A §8.1.2) on the
/// entry.  The locks alone are not enough: not every writer takes `VMM_LOCK`
/// ([`write_pte`]), and the processor itself sets the accessed flag (§4.8).
///
/// The count is checked in the same critical section because fork(2) shares a
/// frame without moving it.  `VmSpace::clone_for_fork` holds `mm_sem` for
/// writing, so no fork can be under way here: the count cannot rise from 1
/// between the check and the store.
///
/// # A refusal is followed by progress
///
/// #PF removes the faulting address from the TLB of the CPU that takes it
/// (§4.10.4.1), so the retried access uses the entry as it is now:
///
/// * absent: the access faults as not present, and is resolved as such;
/// * another frame: the access succeeds or is decided anew for that frame;
/// * the right is already there: the access succeeds.  For a write that means
///   R/W **and** U/S; an entry that lacks either is upgraded, not refused;
/// * count above 1: the next decision is to copy.  A count of 0 (device memory)
///   is not a reason to refuse;
/// * a large page (none exists in a user address space): the fault handler
///   ends such a fault itself.
///
/// Locks: `mm_sem` (read, draining: the callers can run with IF = 0), then
/// `VMM_LOCK`, as every page-table writer; the caller may hold `PROCESS_TABLE`.
/// No memory is allocated and no interrupt is sent under them.  `virt_addr` must
/// be a user address (the callers have looked it up, or refused the kernel half).
#[must_use = "false means the entry was NOT changed: retry the access"]
pub fn upgrade_leaf_if_unchanged(
    pml4_phys: u64,
    virt_addr: u64,
    expected_phys: u64,
    upgrade: LeafUpgrade,
) -> bool {
    use core::sync::atomic::{AtomicU64, Ordering};
    const RIGHTS: u64 = PAGE_WRITABLE | PAGE_USER | PAGE_NO_EXECUTE;
    const WRITE: u64 = PAGE_WRITABLE | PAGE_USER;

    let _mm_guard = crate::mm::vma::mm_sem_for_cr3(pml4_phys);
    let _mm_read = _mm_guard
        .as_ref()
        .map(|s| crate::mm::vma::mm_sem_read_draining(s));
    let _lock = VMM_LOCK.lock();

    let mut table = pml4_phys;
    for shift in [39, 30, 21] {
        let entry = unsafe { *p2v(table).add(((virt_addr >> shift) & 0x1FF) as usize) };
        // PS is reserved, and so 0, in a PML4 entry.
        if entry & PAGE_PRESENT == 0 || entry & PAGE_HUGE != 0 {
            return false;
        }
        table = entry & ADDR_MASK;
    }
    // SAFETY: `table` is a live page table: page-table pages are freed only
    // with `mm_sem` held for writing or after the last thread has gone.
    let leaf = unsafe { AtomicU64::from_ptr(p2v(table).add(((virt_addr >> 12) & 0x1FF) as usize)) };

    let mut cur = leaf.load(Ordering::Acquire);
    loop {
        if cur & PAGE_PRESENT == 0 || cur & ADDR_MASK != expected_phys & ADDR_MASK {
            return false;
        }
        let new = match upgrade {
            LeafUpgrade::Execute => cur & !PAGE_NO_EXECUTE,
            LeafUpgrade::WriteExclusive(_)
                if crate::mm::refcount::pte_share_count(expected_phys) > 1 => return false,
            LeafUpgrade::WriteExclusive(_) | LeafUpgrade::WriteShared(_)
                if cur & WRITE == WRITE => return false,
            LeafUpgrade::WriteExclusive(flags) | LeafUpgrade::WriteShared(flags) =>
                (cur & !RIGHTS) | (flags & RIGHTS),
        };
        if new == cur {
            return false;
        }
        // Present before and after, on the same frame: the resident set does
        // not change, so no `account_leaf_pte`.
        match leaf.compare_exchange(cur, new, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => break,
            Err(now) => cur = now, // changed this instant: check it again
        }
    }

    #[cfg(feature = "firefox-test-core")]
    crate::mm::w215_diag::pte_change_record(
        virt_addr,
        expected_phys & ADDR_MASK,
        expected_phys & ADDR_MASK,
        crate::mm::w215_diag::PTE_KIND_WRITE,
        ring_caller_rip(),
        pml4_phys,
    );

    true
}

/// Rewrite the access-right bits of every present 4 KiB user leaf in
/// `[lo, hi)`, deciding each new value from the current one in the same
/// critical section that writes it.  Reports whether any entry changed and
/// whether any present leaf was visited at all (see [`Reprotected`]).
///
/// `decide` receives a present leaf and returns the replacement; it may change
/// only the R/W, U/S and XD bits (Intel SDM Vol. 3A §4.5, Table 4-19).  Every
/// other bit — the frame address, present, accessed, dirty, PWT/PCD/PAT and the
/// ignored bits — is carried over from the current entry whatever `decide`
/// returns, so a protection change never drops a caching attribute or the
/// hardware's accessed/dirty record.  Absent leaves are not visited, and a
/// range whose upper-level entry is absent is skipped at that entry's
/// granularity (512 GiB, 1 GiB or 2 MiB) without visiting its pages.  A
/// large-page (PS = 1) entry is skipped as well: this per-page rewrite cannot
/// change its access rights without splitting it.
///
/// Locking: `mm_sem` in read mode once for the whole range (draining acquire,
/// so a caller that holds `PROCESS_TABLE` stays shootdown-responsive while it
/// waits), then `VMM_LOCK` per page-table page, the order every page-table
/// writer uses.  `mm_sem` read excludes `VmSpace::clone_for_fork` and
/// `cow_break_if_unchanged` (both take it for writing), so a frame's reference
/// count cannot be raised by a fork, nor the entry replaced by a copy-on-write
/// break, between `decide` reading an entry and the write.  The caller
/// performs the TLB shootdown (§4.10.4.2).
pub fn reprotect_user_range(
    pml4_phys: u64,
    lo: u64,
    hi: u64,
    mut decide: impl FnMut(u64) -> u64,
) -> Reprotected {
    const RIGHTS: u64 = PAGE_WRITABLE | PAGE_USER | PAGE_NO_EXECUTE;
    const SPAN_PT: u64 = 1 << 21;
    const SPAN_PD: u64 = 1 << 30;
    const SPAN_PDPT: u64 = 1 << 39;
    let lo = lo & !0xFFF;
    let mut out = Reprotected { changed: false, present: false };
    if hi <= lo || crate::syscall::user_page_range(lo, hi - lo).is_err() {
        return out;
    }
    let _mm_guard = crate::mm::vma::mm_sem_for_cr3(pml4_phys);
    let _mm_read = _mm_guard
        .as_ref()
        .map(|s| crate::mm::vma::mm_sem_read_draining(s));

    let next = |va: u64, span: u64| (va & !(span - 1)).saturating_add(span).min(hi);
    let mut va = lo;
    while va < hi {
        let _lock = VMM_LOCK.lock();
        let pml4_idx = ((va >> 39) & 0x1FF) as usize;
        let pdpt_idx = ((va >> 30) & 0x1FF) as usize;
        let pd_idx = ((va >> 21) & 0x1FF) as usize;
        unsafe {
            let pml4_entry = *p2v(pml4_phys).add(pml4_idx);
            if pml4_entry & PAGE_PRESENT == 0 {
                va = next(va, SPAN_PDPT);
                continue;
            }
            let pdpt_entry = *p2v(pml4_entry & ADDR_MASK).add(pdpt_idx);
            if pdpt_entry & PAGE_PRESENT == 0 || pdpt_entry & PAGE_HUGE != 0 {
                va = next(va, SPAN_PD);
                continue;
            }
            let pd_entry = *p2v(pdpt_entry & ADDR_MASK).add(pd_idx);
            if pd_entry & PAGE_PRESENT == 0 || pd_entry & PAGE_HUGE != 0 {
                va = next(va, SPAN_PT);
                continue;
            }
            // One page-table page under one VMM_LOCK hold.
            let pt = p2v(pd_entry & ADDR_MASK);
            let stop = next(va, SPAN_PT);
            while va < stop {
                let leaf = pt.add(((va >> 12) & 0x1FF) as usize);
                let old = *leaf;
                if old & PAGE_PRESENT != 0 {
                    out.present = true;
                    let new = (old & !RIGHTS) | (decide(old) & RIGHTS);
                    if new != old {
                        // Present to present on the same frame: nothing enters
                        // or leaves the resident set, so no `account_leaf_pte`.
                        *leaf = new;
                        out.changed = true;
                        #[cfg(feature = "firefox-test-core")]
                        crate::mm::w215_diag::pte_change_record(
                            va,
                            new & ADDR_MASK,
                            old & ADDR_MASK,
                            crate::mm::w215_diag::PTE_KIND_WRITE,
                            ring_caller_rip(),
                            pml4_phys,
                        );
                    }
                }
                va += 0x1000;
            }
        }
    }
    out
}

/// What [`reprotect_user_range`] found.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reprotected {
    /// At least one entry was rewritten.
    pub changed: bool,
    /// At least one present 4 KiB leaf was visited, changed or not.  A caller
    /// that reduced access rights must flush the range whenever this is set,
    /// not only when `changed` is: an entry it found already reduced may have
    /// been reduced by a concurrent call that has not flushed yet.
    pub present: bool,
}

/// Reason a user page-table entry was cleared.
///
/// Mirrors the `PTE_KIND_*` codes the diagnostic ring records, but lives here
/// so the clearing primitives' signatures do not depend on a module that is
/// compiled out of default builds.
pub const CLEAR_KIND_UNMAP: u8 = 2;
pub const CLEAR_KIND_WRITE: u8 = 3;
pub const CLEAR_KIND_BULK_UNMAP: u8 = 4;

/// Range context for a clear performed on behalf of an explicit user request.
///
/// `req` is the range the caller asked to unmap; `rm` is the union extent of
/// the caller's own mappings inside it, sampled before they were removed.
/// Purely descriptive — it is recorded, never acted on.
#[derive(Clone, Copy)]
pub struct ClearCtx {
    pub req_lo: u64,
    pub req_hi: u64,
    pub rm_lo: u64,
    pub rm_hi: u64,
}

/// Unmap a virtual page in an arbitrary page table, and return the frame that its
/// entry mapped, or `None` if there was no 4 KiB entry.
///
/// The entry is read and cleared in one hold of `VMM_LOCK`, so of several CPUs that
/// give up the same page only one is told the frame.  A caller that drops the
/// entry's reference must go by this answer: a frame it has looked up before may
/// have been given up by another thread since.
///
/// See `map_page_in` for the W216 `mm_sem` read-lock invariant.
///
/// `#[track_caller]` so the diagnostic clear-stamp records the call site that
/// requested the unmap rather than this function's own location; see
/// [`crate::mm::w215_diag::clear_stamp_record`].
#[track_caller]
pub fn unmap_page_in(pml4_phys: u64, virt_addr: u64) -> Option<u64> {
    unmap_page_in_at(
        pml4_phys,
        virt_addr,
        CLEAR_KIND_UNMAP,
        core::panic::Location::caller(),
        None,
    )
}

/// Body of [`unmap_page_in`], with the originating call site passed in
/// explicitly so a bulk caller can attribute each page it clears to itself
/// instead of to the loop inside `unmap_and_free_range_in`.
fn unmap_page_in_at(
    pml4_phys: u64,
    virt_addr: u64,
    kind: u8,
    site: &'static core::panic::Location<'static>,
    ctx: Option<ClearCtx>,
) -> Option<u64> {
    // Most pages of a sparse range have no entry: no lock for those.
    if read_pte(pml4_phys, virt_addr) & PAGE_PRESENT == 0 { return None; }
    #[cfg(feature = "test-mode")]
    crate::syscall::map_fixed_test_hook::run(
        &crate::syscall::map_fixed_test_hook::IN_CLEAR, virt_addr, 0x1000);
    let _mm_guard = crate::mm::vma::mm_sem_for_cr3(pml4_phys);
    let _mm_read = _mm_guard.as_ref().map(|s| s.read());
    let _lock = VMM_LOCK.lock();

    let pml4_idx = ((virt_addr >> 39) & 0x1FF) as usize;
    let pdpt_idx = ((virt_addr >> 30) & 0x1FF) as usize;
    let pd_idx = ((virt_addr >> 21) & 0x1FF) as usize;
    let pt_idx = ((virt_addr >> 12) & 0x1FF) as usize;

    // Track K diagnostic: capture old phys (pre-unmap) for the user-stack
    // PTE-change ring.  Lookup is short-circuited by the ring-window guard
    // inside `pte_change_record`; the `read_pte` walk runs only when the
    // diagnostic feature is on.
    // Best-effort pre-mutation snapshot: a concurrent CPU may race between
    // snapshot and the write below, so old_phys_for_ring can be stale.
    // Diagnostic-only.
    #[cfg(feature = "firefox-test-core")]
    let old_phys_for_ring = read_pte(pml4_phys, virt_addr) & ADDR_MASK;

    let old_pte = unsafe {
        let pml4_entry = *p2v(pml4_phys).add(pml4_idx);
        if pml4_entry & PAGE_PRESENT == 0 { return None; }

        let pdpt_entry = *p2v(pml4_entry & ADDR_MASK).add(pdpt_idx);
        if pdpt_entry & (PAGE_PRESENT | PAGE_HUGE) != PAGE_PRESENT { return None; }

        let pd_entry = *p2v(pdpt_entry & ADDR_MASK).add(pd_idx);
        if pd_entry & (PAGE_PRESENT | PAGE_HUGE) != PAGE_PRESENT { return None; }

        let leaf = p2v(pd_entry & ADDR_MASK).add(pt_idx);
        let old_pte = *leaf;
        *leaf = 0;
        account_leaf_pte(pml4_phys, virt_addr, old_pte, 0);
        old_pte
    };

    #[cfg(feature = "firefox-test-core")]
    {
        crate::mm::w215_diag::pte_change_record(
            virt_addr,
            0,
            old_phys_for_ring,
            kind,
            ring_caller_rip(),
            pml4_phys,
        );
        crate::mm::w215_diag::clear_stamp_record(
            virt_addr,
            old_phys_for_ring,
            pml4_phys,
            kind,
            site,
            ctx,
        );
    }
    #[cfg(not(feature = "firefox-test-core"))]
    let _ = (kind, site, ctx);

    (old_pte & PAGE_PRESENT != 0).then_some(old_pte & ADDR_MASK)
}

/// Unmap every present page in `[base, base+length)` from an arbitrary page
/// table, drop one reference on the underlying physical frame, and free the
/// frame when the last reference goes away.
///
/// This helper exists so the upper-level mmap / munmap paths can run the
/// expensive bulk-unmap loop **without holding `PROCESS_TABLE`**.  It only
/// needs the PML4 physical address and the VMM/PMM/refcount globals it
/// already serialises on internally.
///
/// `base` and `length` are caller-validated to be page-aligned and bounded
/// to a user-process VMA range.
///
/// ## SMP ordering invariant (Intel SDM Vol. 3A §4.10.5)
///
/// Paging-structure changes must be propagated to all processors before the
/// physical frames are returned to the allocator.  The required sequence is:
///
/// 1. Clear the PTE(s) on the modifying processor.
/// 2. **Synchronously shootdown TLB entries on every sibling CPU** — via IPI,
///    waiting for acknowledgement from each target before continuing.
/// 3. Only then return physical frames to the PMM.
///
/// Freeing a frame before step 2 completes creates a window where a sibling
/// user-mode thread — sharing the same CR3 — still holds a stale TLB entry
/// mapping a user VA to the recycled frame.  If the kernel allocates that
/// frame in the meantime (e.g. for a heap Vec, a cache chunk, or a page-table
/// level), the sibling thread can read kernel data through the stale mapping.
/// This is NOT prevented by any critical-section discipline: user-mode threads
/// on other CPUs run concurrently with the syscall handler on this CPU.
///
/// The implementation below uses a fixed-size batch buffer to avoid allocator
/// dependence in this low-level path.  For ranges larger than `BATCH` pages,
/// it performs multiple shootdown-then-free rounds, each covering at most
/// `BATCH` pages, so the IPI overhead is bounded.
///
/// Returns the number of frames actually freed (rc reached zero).  Pages
/// that were never demand-paged are skipped.
#[track_caller]
pub fn unmap_and_free_range_in(pml4_phys: u64, base: u64, length: u64) -> usize {
    unmap_and_free_range_in_ctx(
        pml4_phys, base, length, None, core::panic::Location::caller(),
    )
}

/// [`unmap_and_free_range_in`] with diagnostic range context attached.
///
/// Callers that know which of the user's own mappings the range covered pass
/// it here, so the clear-provenance record can distinguish clearing a page the
/// caller owned from clearing past everything it owned. Behaviourally
/// identical to [`unmap_and_free_range_in`].
pub fn unmap_and_free_range_in_ctx(
    pml4_phys: u64,
    base: u64,
    length: u64,
    ctx: Option<ClearCtx>,
    site: &'static core::panic::Location<'static>,
) -> usize {
    // Attribute every entry this range clears to the caller of the range, not
    // to the per-page loop below — the loop is the same line for munmap, brk
    // shrink, MAP_FIXED replacement and teardown alike, so it names nothing.
    let _ = &ctx;

    // Every caller tears down part of a process's own address space.  A range
    // reaching the kernel half would clear entries every address space shares
    // (Intel SDM Vol. 3A §4.5; PML4 entries 256-511) and hand kernel frames to
    // the allocator, so it is refused whole, whatever the caller validated.
    if crate::syscall::user_page_range(base, length).is_err() {
        crate::serial_println!(
            "[MM/RANGE] unmap_and_free refused non-user range base={:#x} len={:#x} from {}:{}",
            base, length, site.file(), site.line(),
        );
        return 0;
    }
    // Maximum physical addresses to defer per shootdown round.
    //
    // Sized to bound on-stack pressure on the brk-shrink / munmap path, which
    // can be entered on the 4 KiB emergency-fallback kernel stack.  At
    // `BATCH = 128`, `cleared = [0u64; BATCH]` consumes 1024 bytes — leaving
    // headroom for the surrounding call chain (PTE walk, refcount dec, TLB
    // shootdown, PMM free).  An earlier value of 1024 (8192 bytes) was the
    // dominant source of STACK_CANARY_CORRUPT bugchecks under brk(2) shrink
    // by glibc/musl when the emergency-fallback kstack was in use.
    //
    // Trade-off: shrinking the batch increases TLB-shootdown IPI rounds for
    // very large `munmap` ranges (8× more IPIs per 1024 pages).  Typical
    // brk-shrink and process-teardown ranges are small (≤16 pages), so the
    // practical IPI cost is unchanged; only multi-MiB munmap calls see the
    // extra rounds, and per Intel SDM Vol. 3A §4.10.4-5 each round is
    // bounded by the per-CPU acknowledgement latency.
    //
    // Cite: brk(2) (POSIX 2017); Intel SDM Vol. 3A §4.10.4-5.
    const BATCH: usize = 128;

    // W216 mm_sem read-lock: held across PTE clear → shootdown → free so a
    // sibling CPU executing `clone_for_fork` on the same address space (which
    // holds the same lock in write mode) cannot resurrect a PTE for one of
    // the frames this loop is about to return to the PMM.  Re-acquisition by
    // the inner `unmap_page_in` is a recursive read; spin::RwLock supports
    // multiple readers concurrently, so the nested acquire is safe.
    let _mm_guard = crate::mm::vma::mm_sem_for_cr3(pml4_phys);
    let _mm_read = _mm_guard.as_ref().map(|s| s.read());

    // W216 H_5j-B: notify any in-flight PFH install loop that frames in this
    // address space are being freed.  The PFH samples the generation after
    // the post-I/O VMA revalidate (PR #226 / #230) and re-checks before each
    // cache::insert + map_page_in iteration; bumping here ensures the loop
    // aborts before it can install a PTE pointing at a frame this routine
    // has just queued for free.
    crate::mm::vma::bump_generation_for_cr3(pml4_phys);

    let mut freed = 0usize;
    let mut pg = base;
    let end = base.saturating_add(length);

    while pg < end {
        // --- Pass 1: clear PTEs and collect the frames they mapped. ---
        // Keep the references for now: TLB entries on sibling CPUs still point
        // at the frames and must be invalidated first (see invariant above).
        let batch_start = pg;
        let mut cleared = [0u64; BATCH];
        let mut n = 0usize;

        while pg < end && n < BATCH {
            if let Some(phys) = unmap_page_in_at(
                pml4_phys, pg, CLEAR_KIND_BULK_UNMAP, site, ctx)
            {
                cleared[n] = phys;
                n += 1;
            }
            pg += 0x1000;
        }
        let batch_end = pg; // exclusive upper bound for this batch

        if batch_end > batch_start {
            // --- Pass 2: synchronous TLB shootdown across all CPUs. ---
            // shootdown_range spins until every target CPU has acknowledged
            // the IPI and executed invlpg (or a CR3 reload).  On return,
            // no CPU holds a cached translation for [batch_start, batch_end).
            let shootdown_clean =
                crate::mm::tlb::shootdown_range(pml4_phys, batch_start, batch_end);

            // --- Pass 3: drop the references, and return the frames that had
            // no other owner to the PMM (`refcount::page_ref_put`). ---
            //
            // If the shootdown completed cleanly (all ACKs received),
            // every stale TLB entry for [batch_start, batch_end) has
            // been evicted and the frames are safe to recycle immediately.
            //
            // If the shootdown timed out on one or more CPUs, those CPUs
            // may still hold live TLB entries for freed virtual addresses.
            // Recycling the physical frames now would allow those CPUs to
            // read or write the new owner's data through the stale mapping.
            // Instead, route frames through `quarantine_free`: the frame
            // is held until every CPU has passed through a timer ISR
            // (quiescent state), guaranteeing TLB drain before PMM reuse.
            // Per Intel SDM Vol. 3A §4.10.5, page-table writes must be
            // globally visible before the physical frame is repurposed.
            for &phys in &cleared[..n] {
                if !crate::mm::refcount::page_ref_put(phys) { continue; }
                if shootdown_clean {
                    pmm::free_page(phys);
                } else {
                    crate::mm::tlb::quarantine_free(phys);
                }
                freed += 1;
            }
        }
    }

    freed
}

/// Read a PTE from an arbitrary page table.
/// Returns the raw PTE value, or 0 if unmapped.
pub fn read_pte(pml4_phys: u64, virt_addr: u64) -> u64 {
    let pml4_idx = ((virt_addr >> 39) & 0x1FF) as usize;
    let pdpt_idx = ((virt_addr >> 30) & 0x1FF) as usize;
    let pd_idx = ((virt_addr >> 21) & 0x1FF) as usize;
    let pt_idx = ((virt_addr >> 12) & 0x1FF) as usize;

    unsafe {
        let pml4_entry = *p2v(pml4_phys).add(pml4_idx);
        if pml4_entry & PAGE_PRESENT == 0 { return 0; }

        let pdpt_entry = *p2v(pml4_entry & ADDR_MASK).add(pdpt_idx);
        if pdpt_entry & PAGE_PRESENT == 0 { return 0; }
        if pdpt_entry & PAGE_HUGE != 0 { return pdpt_entry; }

        let pd_entry = *p2v(pdpt_entry & ADDR_MASK).add(pd_idx);
        if pd_entry & PAGE_PRESENT == 0 { return 0; }
        if pd_entry & PAGE_HUGE != 0 { return pd_entry; }

        *p2v(pd_entry & ADDR_MASK).add(pt_idx)
    }
}

/// Size of the translation that maps a virtual address, as reported by
/// [`read_leaf`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeafSize {
    /// A 4 KiB page-table entry (PT level).
    Page4K,
    /// A 2 MiB page-directory entry with PS=1.
    Page2M,
    /// A 1 GiB page-directory-pointer entry with PS=1.
    Page1G,
}

/// Walk `pml4_phys` for `virt_addr` and return the entry that maps it together
/// with the level it was found at, or `None` if the walk hits a not-present
/// entry.
///
/// Unlike [`read_pte`], which returns a large-page entry indistinguishably from
/// a 4 KiB one, this reports the level, so a caller that is about to rewrite a
/// 4 KiB leaf can refuse when the address is actually covered by a PS=1 entry
/// (Intel SDM Vol. 3A §4.5, Table 4-15 / 4-17: bit 7 is PS in a PDPTE or PDE
/// but PAT in a PTE, so the bit alone cannot tell the two apart).
pub fn read_leaf(pml4_phys: u64, virt_addr: u64) -> Option<(u64, LeafSize)> {
    let pml4_idx = ((virt_addr >> 39) & 0x1FF) as usize;
    let pdpt_idx = ((virt_addr >> 30) & 0x1FF) as usize;
    let pd_idx = ((virt_addr >> 21) & 0x1FF) as usize;
    let pt_idx = ((virt_addr >> 12) & 0x1FF) as usize;

    unsafe {
        let pml4_entry = *p2v(pml4_phys).add(pml4_idx);
        if pml4_entry & PAGE_PRESENT == 0 { return None; }

        let pdpt_entry = *p2v(pml4_entry & ADDR_MASK).add(pdpt_idx);
        if pdpt_entry & PAGE_PRESENT == 0 { return None; }
        if pdpt_entry & PAGE_HUGE != 0 { return Some((pdpt_entry, LeafSize::Page1G)); }

        let pd_entry = *p2v(pdpt_entry & ADDR_MASK).add(pd_idx);
        if pd_entry & PAGE_PRESENT == 0 { return None; }
        if pd_entry & PAGE_HUGE != 0 { return Some((pd_entry, LeafSize::Page2M)); }

        let pt_entry = *p2v(pd_entry & ADDR_MASK).add(pt_idx);
        if pt_entry & PAGE_PRESENT == 0 { return None; }
        Some((pt_entry, LeafSize::Page4K))
    }
}

/// Write a PTE in an arbitrary page table (used for CoW flag manipulation).
/// Does NOT create intermediate table levels — the mapping must already exist.
///
/// Returns `true` if the entry was written.  `false` means a level was not
/// present, or `virt_addr` is outside the user half: this per-page rewrite
/// serves user mappings only (mprotect, copy-on-write, breakpoints),
/// and the kernel half is shared by every address space.
///
/// The result is `#[must_use]`: a caller that goes on to move a frame
/// reference, flush or shoot down a translation for an entry that was never
/// written would corrupt the reference counts, so every caller must act on it.
///
/// See `map_page_in` for the W216 `mm_sem` read-lock invariant.
#[track_caller]
#[must_use = "false means the entry was NOT written; skip any refcount or TLB work for it"]
pub fn write_pte(pml4_phys: u64, virt_addr: u64, pte: u64) -> bool {
    let site = core::panic::Location::caller();
    if !write_pte_va_allowed(virt_addr, site) { return false; }
    let _mm_guard = crate::mm::vma::mm_sem_for_cr3(pml4_phys);
    let _mm_read = _mm_guard.as_ref().map(|s| s.read());
    write_pte_impl(pml4_phys, virt_addr, pte, site)
}

/// Address gate of [`write_pte`], run before it takes `mm_sem`: a refused
/// address touches no lock and no table.
fn write_pte_va_allowed(
    virt_addr: u64,
    site: &'static core::panic::Location<'static>,
) -> bool {
    if crate::syscall::user_page_range(virt_addr, 1).is_err() {
        crate::serial_println!(
            "[MM/RANGE] write_pte refused non-user va={:#x} from {}:{}",
            virt_addr, site.file(), site.line(),
        );
        return false;
    }
    true
}

/// Body of [`write_pte`]: everything after the address gate and the `mm_sem`
/// acquisition.
fn write_pte_impl(
    pml4_phys: u64,
    virt_addr: u64,
    pte: u64,
    site: &'static core::panic::Location<'static>,
) -> bool {
    let pml4_idx = ((virt_addr >> 39) & 0x1FF) as usize;
    let pdpt_idx = ((virt_addr >> 30) & 0x1FF) as usize;
    let pd_idx = ((virt_addr >> 21) & 0x1FF) as usize;
    let pt_idx = ((virt_addr >> 12) & 0x1FF) as usize;

    // Track K: capture old PTE (pre-write) for the user-stack PTE-change
    // ring.  Mirrors the pattern in `map_page_in` / `unmap_page_in`.
    // Best-effort pre-mutation snapshot: a concurrent CPU may race between
    // snapshot and the write below, so old_phys_for_ring can be stale.
    // Diagnostic-only.
    #[cfg(feature = "firefox-test-core")]
    let old_phys_for_ring = read_pte(pml4_phys, virt_addr) & ADDR_MASK;

    unsafe {
        let pml4_entry = *p2v(pml4_phys).add(pml4_idx);
        if pml4_entry & PAGE_PRESENT == 0 { return false; }

        let pdpt_entry = *p2v(pml4_entry & ADDR_MASK).add(pdpt_idx);
        if pdpt_entry & PAGE_PRESENT == 0 { return false; }

        let pd_entry = *p2v(pdpt_entry & ADDR_MASK).add(pd_idx);
        if pd_entry & PAGE_PRESENT == 0 { return false; }

        let leaf = p2v(pd_entry & ADDR_MASK).add(pt_idx);
        let old_pte = *leaf;
        *leaf = pte;
        // Most callers here rewrite flags on a present entry (CoW
        // write-protect, `mprotect`) and account for nothing; the ones that
        // write a not-present value destroy the mapping and must decrement.
        account_leaf_pte(pml4_phys, virt_addr, old_pte, pte);
    }

    #[cfg(feature = "firefox-test-core")]
    {
        crate::mm::w215_diag::pte_change_record(
            virt_addr,
            pte & ADDR_MASK,
            old_phys_for_ring,
            crate::mm::w215_diag::PTE_KIND_WRITE,
            ring_caller_rip(),
            pml4_phys,
        );
        // A rewrite that leaves the entry not-present destroys the mapping just
        // as an unmap does, and is served the same way on the next access, so
        // it belongs in the clear-provenance record. Flag-only rewrites (CoW
        // write-protect, accessed/dirty) keep the frame and are not stamped.
        if pte & PAGE_PRESENT == 0 && old_phys_for_ring != 0 {
            crate::mm::w215_diag::clear_stamp_record(
                virt_addr,
                old_phys_for_ring,
                pml4_phys,
                crate::mm::w215_diag::PTE_KIND_WRITE,
                site,
                None,
            );
        }
    }
    #[cfg(not(feature = "firefox-test-core"))]
    let _ = site;
    true
}

/// Switch the active page table (CR3).
///
/// # Safety
/// The new CR3 must point to a valid PML4 with the kernel half mapped.
pub unsafe fn switch_cr3(new_cr3: u64) {
    asm!("mov cr3, {}", in(reg) new_cr3, options(nostack, preserves_flags));
}

/// Translate a virtual address to physical using a specific page table.
pub fn virt_to_phys_in(pml4_phys: u64, virt_addr: u64) -> Option<u64> {
    let pml4_idx = ((virt_addr >> 39) & 0x1FF) as usize;
    let pdpt_idx = ((virt_addr >> 30) & 0x1FF) as usize;
    let pd_idx = ((virt_addr >> 21) & 0x1FF) as usize;
    let pt_idx = ((virt_addr >> 12) & 0x1FF) as usize;
    let offset = virt_addr & 0xFFF;

    unsafe {
        let pml4_entry = *p2v(pml4_phys).add(pml4_idx);
        if pml4_entry & PAGE_PRESENT == 0 { return None; }

        let pdpt_entry = *p2v(pml4_entry & ADDR_MASK).add(pdpt_idx);
        if pdpt_entry & PAGE_PRESENT == 0 { return None; }
        if pdpt_entry & PAGE_HUGE != 0 {
            return Some((pdpt_entry & 0x000F_FFFF_C000_0000) | (virt_addr & 0x3FFF_FFFF));
        }

        let pd_entry = *p2v(pdpt_entry & ADDR_MASK).add(pd_idx);
        if pd_entry & PAGE_PRESENT == 0 { return None; }
        if pd_entry & PAGE_HUGE != 0 {
            return Some((pd_entry & 0x000F_FFFF_FFE0_0000) | (virt_addr & 0x1F_FFFF));
        }

        let pt_entry = *p2v(pd_entry & ADDR_MASK).add(pt_idx);
        if pt_entry & PAGE_PRESENT == 0 { return None; }

        Some((pt_entry & ADDR_MASK) | offset)
    }
}

/// Look up the raw 4 KiB-leaf page-table entry for `virt_addr` in the
/// given PML4.  Returns `None` if any level is non-present or if the
/// translation terminates at a 2 MiB / 1 GiB huge page.  Used by tests
/// that need to assert on flag bits (PAGE_USER / PAGE_WRITABLE / NX).
pub fn lookup_pte_in(pml4_phys: u64, virt_addr: u64) -> Option<u64> {
    let pml4_idx = ((virt_addr >> 39) & 0x1FF) as usize;
    let pdpt_idx = ((virt_addr >> 30) & 0x1FF) as usize;
    let pd_idx = ((virt_addr >> 21) & 0x1FF) as usize;
    let pt_idx = ((virt_addr >> 12) & 0x1FF) as usize;

    unsafe {
        let pml4_entry = *p2v(pml4_phys).add(pml4_idx);
        if pml4_entry & PAGE_PRESENT == 0 { return None; }

        let pdpt_entry = *p2v(pml4_entry & ADDR_MASK).add(pdpt_idx);
        if pdpt_entry & PAGE_PRESENT == 0 || pdpt_entry & PAGE_HUGE != 0 { return None; }

        let pd_entry = *p2v(pdpt_entry & ADDR_MASK).add(pd_idx);
        if pd_entry & PAGE_PRESENT == 0 || pd_entry & PAGE_HUGE != 0 { return None; }

        let pt_entry = *p2v(pd_entry & ADDR_MASK).add(pt_idx);
        if pt_entry & PAGE_PRESENT == 0 { return None; }

        Some(pt_entry)
    }
}
