//! Which shared library is mapped where: the `[FFTEST/mmap-so]` load-base lines.
//!
//! A user RIP means `<library>+<offset>` only with the load base at hand, so
//! `mmap` logs one line per process and library for the harness symbolisers
//! (`rip-sample`, `rip-walk`, `ustack`, `parked-stacks`, ...).  A Firefox boot
//! has some 1300 of them, so they go where the detail lines go
//! (`serial_detail_println!`): outside the full-trace profiles, to the RAM ring.
//! When a fault or an error exit ends a process, the ranges it has mapped are
//! printed on the serial port, next to its user stack; kdb `so-map` reads them
//! from a live one.

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use spin::Mutex;

use crate::mm::vma::{VmArea, VmBacking};
use crate::proc::{address_space_owner, Process};

/// Keys a [`Seen`] set has room for: about three times what a Firefox boot uses.
const SLOTS: usize = 4096;

/// Lockless open-addressed set of 64-bit keys, never cleared.
pub(crate) struct Seen([AtomicU64; SLOTS]);

impl Seen {
    pub(crate) const fn new() -> Self {
        Seen([const { AtomicU64::new(0) }; SLOTS])
    }

    /// True the first time `key` is seen.  Also true if the set is full around
    /// it: a repeated line costs bytes, a missing one costs a load base.
    pub(crate) fn first(&self, key: u64) -> bool {
        let key = key.max(1); // 0 marks an empty slot
        for i in 0..64 {
            let slot = &self.0[(key as usize).wrapping_add(i) % SLOTS];
            match slot.compare_exchange(0, key, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => return true,
                Err(seen) if seen == key => return false,
                Err(_) => {}
            }
        }
        true
    }
}

static LOGGED: Seen = Seen::new();

/// FNV-1a over the path, then over the numbers.
pub(crate) fn key(path: &str, numbers: [u64; 3]) -> u64 {
    path.bytes()
        .chain(numbers.iter().flat_map(|n| n.to_le_bytes()))
        .fold(0xcbf2_9ce4_8422_2325, |h, b| {
            (h ^ b as u64).wrapping_mul(0x0000_0100_0000_01b3)
        })
}

/// (mount, inode, path) of every library mapped so far: a memory area records
/// the first two only.
static NAMES: Mutex<Vec<(usize, u64, String)>> = Mutex::new(Vec::new());

/// Note a file mapping of `path` and say whether it is worth a line.  `fixed`: a
/// further segment, which lies inside the range the first one covered.
pub(crate) fn note(
    pid: u64, path: &str, backing: &VmBacking, base: u64, len: u64, fixed: bool,
) -> bool {
    if let VmBacking::File { mount_idx, inode, .. } = *backing {
        let mut names = NAMES.lock();
        if !names.iter().any(|(m, i, _)| (*m, *i) == (mount_idx, inode)) {
            names.push((mount_idx, inode, String::from(path)));
        }
    }
    cfg!(feature = "firefox-trace-verbose")
        || (!fixed && LOGGED.first(key(path, [pid, base, len])))
}

/// One library in one address space.
pub(crate) struct Lib {
    pub mount: usize,
    pub inode: u64,
    pub base: u64,
    pub end: u64,
    /// File offset at `base`: 0 unless the first segment is not mapped any more.
    pub offset: u64,
    /// File offset of the last segment merged in.
    last: u64,
}

/// Merge the file mappings of `areas` (in address order) into one entry per
/// load: segments of one file follow each other with rising file offsets, or
/// touch and share a file page (all of a tiny library fits in the first one).
pub(crate) fn libs_of(areas: &[VmArea]) -> Vec<Lib> {
    let mut libs: Vec<Lib> = Vec::new();
    for a in areas {
        let VmBacking::File { mount_idx, inode, offset, .. } = a.backing else { continue };
        match libs.last_mut() {
            Some(l) if (l.mount, l.inode) == (mount_idx, inode)
                && (offset > l.last || (offset == l.last && a.base == l.end)) =>
            {
                l.end = a.end();
                l.last = offset;
            }
            _ => libs.push(Lib {
                mount: mount_idx, inode, base: a.base, end: a.end(), offset, last: offset,
            }),
        }
    }
    libs
}

/// The libraries `pid` runs with.  A vfork(2)/CLONE_VM child has no areas of its
/// own: those of the address space's owner are what it sees (clone(2)).
pub(crate) fn libs_of_process(procs: &[Process], pid: u64) -> Option<Vec<Lib>> {
    let owner = address_space_owner(procs, pid)?;
    procs[owner].vm_space.as_ref().map(|vs| libs_of(&vs.areas))
}

/// The path `lib` was mapped by, if it is a shared library.
pub(crate) fn path_of(lib: &Lib) -> Option<String> {
    NAMES.lock().iter()
        .find(|(m, i, _)| (*m, *i) == (lib.mount, lib.inode))
        .map(|(_, _, p)| p.clone())
}

/// Print where every library of `pid` is mapped: called when a fault or an
/// error exit ends the process, while it still has its memory areas.  The
/// protection and descriptor fields say nothing here.  Takes `PROCESS_TABLE`.
#[cfg(feature = "firefox-test-core")]
pub(crate) fn print_process(pid: u64) {
    let libs = libs_of_process(&crate::proc::PROCESS_TABLE.lock(), pid).unwrap_or_default();
    for l in &libs {
        if let Some(path) = path_of(l) {
            crate::serial_println!(
                "[FFTEST/mmap-so] pid={} base={:#x} len={:#x} off={:#x} prot=0x0 fd=0 path={}",
                pid, l.base, l.end - l.base, l.offset, path
            );
        }
    }
}
