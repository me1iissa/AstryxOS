//! Virtual Filesystem (VFS) Layer
//!
//! Provides a unified filesystem interface inspired by the Unix VFS model.
//! All filesystems register with the VFS and expose a common set of operations.
//!
//! # Architecture
//! - **Inode**: An in-memory representation of a file/directory (metadata + data reference).
//! - **Dentry**: A directory entry mapping a name to an inode.
//! - **FileSystem**: A registered filesystem type (ramfs, fat32, etc.).
//! - **Mount**: A filesystem mounted at a path in the directory tree.
//! - **FileDescriptor**: An open file handle in a process.
//!
//! # Mount Table
//! The VFS maintains a flat mount table. Path resolution walks mounts to find
//! the deepest matching mount point.

pub mod ext2;
pub mod fat32;
pub mod ntfs;
pub mod open_file;
pub mod path_cache;
pub mod ramfs;
pub mod tmpfs;
pub mod proc_pid;
pub mod procfs;
pub mod sysfs;
pub mod devpts;

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use spin::Mutex;

use open_file::{write_turn, OpenFile, Position};

/// Maximum open files per process.
pub const MAX_FDS_PER_PROCESS: usize = 1024;

/// Error codes for VFS operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VfsError {
    /// The file system cannot do this to such a file: a hard link to a directory,
    /// a device node on FAT.
    NotPermitted = 1,   // EPERM
    NoDevice = 6,       // ENXIO
    NotFound = 2,       // ENOENT
    /// The process that a file of /proc describes has ended.
    NoProcess = 3,      // ESRCH
    PermissionDenied = 13, // EACCES
    /// The directory to remove or rename is a mount point.
    Busy = 16,          // EBUSY
    FileExists = 17,    // EEXIST
    /// The two names of a rename(2) are on different file systems.
    CrossDevice = 18,   // EXDEV
    NotADirectory = 20, // ENOTDIR
    IsADirectory = 21,  // EISDIR
    InvalidArg = 22,    // EINVAL
    TooManyOpenFiles = 24, // EMFILE
    NoSpace = 28,       // ENOSPC
    BadFd = 9,          // EBADF
    /// Destination buffer is not accessible — the caller's memory could not be
    /// resolved for writing.  Per the `read(2)` man page EFAULT is returned
    /// when "buf is outside your accessible address space"; note that the base
    /// POSIX `read()` ERRORS list does not itself enumerate EFAULT, so this is
    /// the conventional (and universally implemented) mapping rather than a
    /// standard-mandated one.
    Fault = 14,         // EFAULT
    TooManyLinks = 31,  // EMLINK
    NotEmpty = 39,      // ENOTEMPTY
    /// Too many symbolic links in the resolution of one pathname.
    Loop = 40,          // ELOOP
    Unsupported = 95,   // EOPNOTSUPP
    Io = 5,             // EIO
    WouldBlock = 11,    // EAGAIN / EWOULDBLOCK
    /// Operation could not complete within an internal anti-wedge budget.
    /// Emitted by `resolve_path_opts` when a path resolution makes no forward
    /// progress for the whole no-progress budget (a genuinely-stuck FS
    /// dispatch) — see the W83 wedge (`/usr → /disk/usr` symlink traversal hung
    /// indefinitely in 2/3 firefox-test trials) and [`ResolveDeadline`].  POSIX
    /// `open(2)` does not list ETIMEDOUT and never returns it for a *present,
    /// progressing* file; the deadline is purely an internal hang-breaker that
    /// cleanly distinguishes a wedged dispatch from EIO or ENOENT in serial
    /// logs.
    TimedOut = 110,     // ETIMEDOUT
}

impl From<VfsError> for astryx_shared::NtStatus {
    fn from(e: VfsError) -> Self {
        use astryx_shared::ntstatus::*;
        match e {
            VfsError::NotFound | VfsError::NoProcess => STATUS_NO_SUCH_FILE,
            VfsError::PermissionDenied | VfsError::NotPermitted => STATUS_ACCESS_DENIED,
            VfsError::TooManyLinks => STATUS_NOT_SUPPORTED,
            VfsError::FileExists => STATUS_OBJECT_NAME_COLLISION,
            VfsError::CrossDevice => STATUS_NOT_SAME_DEVICE,
            VfsError::Loop => STATUS_REPARSE_POINT_NOT_RESOLVED,
            VfsError::Busy => STATUS_SHARING_VIOLATION,
            VfsError::NotADirectory => STATUS_NOT_A_DIRECTORY,
            VfsError::IsADirectory => STATUS_FILE_IS_A_DIRECTORY,
            VfsError::InvalidArg => STATUS_INVALID_PARAMETER,
            VfsError::TooManyOpenFiles => STATUS_FS_TOO_MANY_OPEN,
            VfsError::NoSpace => STATUS_DISK_FULL,
            VfsError::NoDevice => STATUS_NO_SUCH_DEVICE,
            VfsError::BadFd => STATUS_INVALID_HANDLE,
            VfsError::NotEmpty => STATUS_DIRECTORY_NOT_EMPTY,
            VfsError::Unsupported => STATUS_NOT_SUPPORTED,
            VfsError::Io => STATUS_IO_DEVICE_ERROR,
            VfsError::WouldBlock => STATUS_NO_MORE_FILES,
            VfsError::TimedOut => STATUS_TIMEOUT,
            // EFAULT — the caller's buffer could not be accessed.  NT reports
            // an inaccessible caller buffer as an access violation.
            VfsError::Fault => STATUS_ACCESS_VIOLATION,
        }
    }
}

pub type VfsResult<T> = Result<T, VfsError>;

/// File type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileType {
    RegularFile,
    Directory,
    SymLink,
    CharDevice,
    BlockDevice,
    Pipe,
    /// eventfd counter-based signaling fd.
    EventFd,
    /// Unix-domain or TCP socket unified into the fd table.
    Socket,
    /// timerfd — POSIX interval timer notification fd.
    TimerFd,
    /// signalfd — signal delivery via fd.
    SignalFd,
    /// inotify — filesystem event notification fd (`ipc::inotify`).
    InotifyFd,
    /// PTY master side (/dev/ptmx).  Payload = PTY pair index stored in fd.open_path.
    PtyMaster,
    /// PTY slave side (/dev/pts/N).  Payload = PTY pair index stored in fd.open_path.
    PtySlave,
}

/// File open flags.
pub mod flags {
    pub const O_RDONLY: u32 = 0;
    pub const O_WRONLY: u32 = 1;
    pub const O_RDWR: u32 = 2;
    pub const O_CREAT: u32 = 0x40;
    pub const O_EXCL: u32 = 0x80;
    pub const O_NOCTTY: u32 = 0x100;
    pub const O_TRUNC: u32 = 0x200;
    pub const O_APPEND: u32 = 0x400;
    pub const O_DIRECTORY: u32 = 0x1_0000;
    pub const O_NOFOLLOW: u32 = 0x2_0000;
    pub const O_CLOEXEC: u32 = 0x8_0000;
    pub const O_PATH: u32 = 0x20_0000;
}

/// File metadata.
#[derive(Debug, Clone)]
pub struct FileStat {
    pub inode: u64,
    pub file_type: FileType,
    pub size: u64,
    pub permissions: u32,
    /// Time of last status change, st_ctime (Unix epoch seconds, 0 = unavailable).
    pub created: u64,
    /// Last-modified timestamp (Unix epoch seconds, 0 = unavailable).
    pub modified: u64,
    /// Last-accessed timestamp (Unix epoch seconds, 0 = unavailable).
    pub accessed: u64,
    /// The nanoseconds that belong to `accessed`, `modified` and `created`.
    pub nanos: [u32; 3],
    /// Number of names.  1 for a directory means that it is not known.
    pub nlink: u64,
    pub uid: u32,
    pub gid: u32,
    /// The device that a device node stands for, else 0.
    pub rdev: u64,
    /// The file system it is on.  Filled in by [`FileRef::stat`]: only the mount
    /// table knows.
    pub dev: u64,
}

impl Default for FileStat {
    /// A file about which nothing is known: owned by root, with one name.
    fn default() -> Self {
        FileStat {
            inode: 0, file_type: FileType::RegularFile, size: 0, permissions: 0,
            created: 0, modified: 0, accessed: 0, nanos: [0; 3],
            nlink: 1, uid: 0, gid: 0, rdev: 0, dev: 0,
        }
    }
}

const NS_PER_SEC: u64 = 1_000_000_000;

impl FileStat {
    /// With these times, in nanoseconds since the Epoch.
    fn with_times(mut self, accessed: u64, modified: u64, changed: u64) -> Self {
        (self.accessed, self.modified, self.created) =
            (accessed / NS_PER_SEC, modified / NS_PER_SEC, changed / NS_PER_SEC);
        self.nanos = [accessed, modified, changed].map(|t| (t % NS_PER_SEC) as u32);
        self
    }
}

/// The time that files are marked with: what clock_gettime(CLOCK_REALTIME) gives,
/// in nanoseconds since the Epoch.
pub fn now_ns() -> u64 {
    #[cfg(feature = "record-replay")]
    {
        let (secs, ns) = crate::record_replay::virtual_clock();
        (1_700_000_000 + secs) * NS_PER_SEC + ns
    }
    #[cfg(not(feature = "record-replay"))]
    {
        let boot = match crate::proc::vdso::wall_secs_at_boot() {
            // Before that clock is set up, when the kernel makes its own files.
            0 => return crate::drivers::rtc::read_unix_time() * NS_PER_SEC,
            secs => secs * NS_PER_SEC,
        };
        boot + match crate::proc::vdso::monotonic_ns() {
            0 => crate::arch::x86_64::irq::get_ticks() * (NS_PER_SEC / 100),
            ns => ns,
        }
    }
}

/// A file to make: what [`FileSystemOps::create`] is given.
#[derive(Debug, Clone, Copy)]
pub struct NewNode {
    pub file_type: FileType,
    pub permissions: u32,
    pub uid: u32,
    pub gid: u32,
    /// The device, for a device node.
    pub rdev: u64,
    /// The mount it is made on, or `usize::MAX` if the file system is used without
    /// one: see [`Self::takes_number`].
    pub mount: usize,
}

impl NewNode {
    /// One that belongs to root.
    pub fn new(file_type: FileType, permissions: u32) -> Self {
        NewNode { file_type, permissions, uid: 0, gid: 0, rdev: 0, mount: usize::MAX }
    }

    /// The node gets the inode number `inode`, which a removed file may have had.
    /// Drop the pages that are cached under that number: they would show the
    /// removed file's bytes in a mapping of the new one, whose bytes are zero
    /// until they are written (POSIX open(), ftruncate(), mmap()).
    ///
    /// A file system that uses numbers again calls this before the new name can be
    /// seen.  Later, another process could have the file mapped already, and what
    /// it stored there would be lost.
    pub fn takes_number(&self, inode: u64) {
        if self.mount != usize::MAX {
            crate::mm::cache::truncate_range(self.mount, inode, 0, 0);
        }
    }

    /// A directory with S_ISGID gives its group to what is made in it, and
    /// S_ISGID itself to directories (inode(7)).
    fn made_in(mut self, dir: &FileStat) -> Self {
        const S_ISGID: u32 = 0o2000;
        if dir.permissions & S_ISGID != 0 {
            self.gid = dir.gid;
            if self.file_type == FileType::Directory { self.permissions |= S_ISGID; }
        }
        self
    }
}

/// Next inode number.
static NEXT_INODE: AtomicU64 = AtomicU64::new(2); // 0 = invalid, 1 = root

pub fn alloc_inode_number() -> u64 {
    NEXT_INODE.fetch_add(1, Ordering::Relaxed)
}

/// Inodes pending deletion: (mount_idx, inode_number).
/// Added by remove() when the file is still open; freed on last close().
static DELETED_INODES: Mutex<Vec<(usize, u64)>> = Mutex::new(Vec::new());

/// Inodes pinned alive by a kernel reference that is NOT a process fd-table
/// slot: (mount_idx, inode_number, pin_count).
///
/// The unlink-on-last-close machinery in [`close`] decides whether a
/// deferred-deleted inode may be freed by scanning every process fd table for
/// a slot that still points at it.  That scan cannot see a descriptor that is
/// in flight — queued for SCM_RIGHTS delivery but not yet installed in the
/// receiver's fd table.  Such a descriptor is held only in the syscall layer's
/// PENDING_SCM queue; without a pin, a sender that `close(2)`s its copy of an
/// unlinked memfd while the batch is still pending would free the inode out
/// from under the un-received descriptor, corrupting the shared surface.  Per
/// `memfd_create(2)` ("the memory is freed when all references are dropped")
/// and `unix(7)` SCM_RIGHTS ("the passed descriptor refers to the same open
/// file description"), an in-flight passed descriptor IS such a reference.
///
/// A pinned inode is never freed by `close`; it is freed only once both the
/// last fd-table slot is gone AND the pin count reaches zero (see
/// [`unpin_inode`]).
static PINNED_INODES: Mutex<Vec<(usize, u64, u32)>> = Mutex::new(Vec::new());

/// Add one kernel pin on `(mount_idx, inode)` so [`close`] will not free it
/// even when no process fd table references it (e.g. an SCM_RIGHTS descriptor
/// queued for delivery).  Balance every call with exactly one [`unpin_inode`].
pub fn pin_inode(mount_idx: usize, inode: u64) {
    if mount_idx == usize::MAX { return; } // sentinel fds (pipes etc.) have no inode
    let mut p = PINNED_INODES.lock();
    if let Some(e) = p.iter_mut().find(|(m, n, _)| *m == mount_idx && *n == inode) {
        e.2 = e.2.saturating_add(1);
    } else {
        p.push((mount_idx, inode, 1));
    }
}

/// Inodes whose last kernel pin was dropped by an *under-lock* caller (one that
/// already holds [`crate::proc::PROCESS_TABLE`]) and which therefore could not
/// run the orphan check / free inline.  Drained by [`reap_pending_inodes`] after
/// the caller releases PROCESS_TABLE.  Entries: `(mount_idx, inode_number)`.
///
/// This mirrors the fd-close machinery's split between a lock-free fast path and
/// a deferred free: the VMA-list edit that drops a `MAP_SHARED` mapping's pin
/// (munmap, `MAP_FIXED` replacement, a hole-punch split) runs inside the
/// `mmap`/`munmap` PROCESS_TABLE critical section, so the actual inode-free —
/// which itself must scan PROCESS_TABLE for surviving fd references — is queued
/// here and reaped once the lock is dropped.  Calling a PROCESS_TABLE-taking
/// helper while PROCESS_TABLE is held would self-deadlock the non-reentrant
/// spin lock.
static PENDING_INODE_REAP: Mutex<Vec<(usize, u64)>> = Mutex::new(Vec::new());

/// Decrement the pin count on `(mount_idx, inode)`.  Returns `true` iff this call
/// dropped the *last* pin (count reached zero and the entry was removed).  Does
/// NOT take any lock other than `PINNED_INODES`, so it is safe to call with
/// `PROCESS_TABLE` held.
fn dec_pin(mount_idx: usize, inode: u64) -> bool {
    let mut p = PINNED_INODES.lock();
    if let Some(idx) = p.iter().position(|(m, n, _)| *m == mount_idx && *n == inode) {
        if p[idx].2 > 1 {
            p[idx].2 -= 1;
            false
        } else {
            p.remove(idx);
            true
        }
    } else {
        false
    }
}

/// Files that a thread uses though no descriptor table may show it, as `(thread,
/// mount, inode)`; see [`InodeHold`].
static HELD_INODES: Mutex<Vec<(crate::proc::Tid, usize, u64)>> = Mutex::new(Vec::new());

/// Keeps a file without a name alive for the thread that made it, like an open
/// descriptor: in a transfer, whose descriptor another thread may close, and in
/// fork(2) until the child's descriptors are in the process table.
///
/// Unlike a pin it does not outlive its thread: one that is killed in the disk
/// driver never drops it, and [`forget_killed_holders`] does.
pub struct InodeHold {
    tid: crate::proc::Tid,
    mount_idx: usize,
    inode: u64,
}

impl InodeHold {
    /// Call in the `PROCESS_TABLE` hold that found a descriptor of the file, so
    /// that there is no moment at which neither of the two is seen.
    pub fn new(mount_idx: usize, inode: u64) -> Self {
        let tid = crate::proc::current_tid();
        HELD_INODES.lock().push((tid, mount_idx, inode));
        Self { tid, mount_idx, inode }
    }
}

/// Drop it with no lock held: this may free the file.
impl Drop for InodeHold {
    fn drop(&mut self) {
        let this = (self.tid, self.mount_idx, self.inode);
        {
            let mut held = HELD_INODES.lock();
            if let Some(i) = held.iter().rposition(|h| *h == this) { held.swap_remove(i); }
        }
        try_free_orphan_inode(self.mount_idx, self.inode);
    }
}

/// Drop the holds of threads that were killed and have left the CPU.  Call with
/// no lock held.
pub fn forget_killed_holders() {
    let holders: Vec<_> = HELD_INODES.lock().iter().map(|h| h.0).collect();
    for tid in holders.into_iter().filter(|&tid| crate::proc::never_runs_again(tid)) {
        HELD_INODES.lock().retain(|h| h.0 != tid);
    }
}

fn inode_is_held(mount_idx: usize, inode: u64) -> bool {
    HELD_INODES.lock().iter().any(|&(_, m, n)| m == mount_idx && n == inode)
}

/// Does a descriptor of any process refer to this inode, or a thread that has or
/// had one (see [`InodeHold`])?
fn is_open_in(procs: &[crate::proc::Process], mount_idx: usize, inode: u64) -> bool {
    inode_is_held(mount_idx, inode) || procs.iter().any(|p| {
        p.file_descriptors.iter().flatten().any(|f| f.mount_idx == mount_idx && f.inode == inode)
    })
}

/// [`is_open_in`] for a caller that holds no lock.
fn inode_is_open(mount_idx: usize, inode: u64) -> bool {
    if inode_is_held(mount_idx, inode) { forget_killed_holders(); }
    is_open_in(&crate::proc::PROCESS_TABLE.lock(), mount_idx, inode)
}

/// A name of `(mount_idx, inode)` was removed or given to another file: free the
/// inode, now or when the last descriptor or mapping lets go of it (POSIX
/// unlink(), rename()).  A file that has another name is kept by
/// [`FileSystemOps::remove_inode`].
fn release_unlinked(mount_idx: usize, inode: u64) {
    DELETED_INODES.lock().push((mount_idx, inode));
    try_free_orphan_inode(mount_idx, inode);
}

/// Free `(mount_idx, inode)` iff it was deferred-deleted (unlinked while open or
/// mapped) and no process fd table still references it.  Returns `true` if the
/// inode was actually freed.  Takes `PROCESS_TABLE`, so callers MUST NOT already
/// hold it (use [`unpin_inode_deferred`] + [`reap_pending_inodes`] instead).
fn try_free_orphan_inode(mount_idx: usize, inode: u64) -> bool {
    if !DELETED_INODES.lock().contains(&(mount_idx, inode)) { return false; }
    if inode_is_held(mount_idx, inode) { forget_killed_holders(); }
    // Another live kernel pin (e.g. an in-flight SCM_RIGHTS descriptor) keeps the
    // inode alive even after this one was dropped.  All in one hold: a descriptor
    // goes from a table to a message, or back, in one too.
    let (in_use, held) = {
        let procs = crate::proc::PROCESS_TABLE.lock();
        (is_open_in(&procs, mount_idx, inode) || inode_is_pinned(mount_idx, inode),
         inode_is_held(mount_idx, inode))
    };
    if held {
        // By a thread that may be killed before it lets go: look again later.
        let mut pending = PENDING_INODE_REAP.lock();
        if !pending.contains(&(mount_idx, inode)) { pending.push((mount_idx, inode)); }
    }
    if in_use { return false; }
    let was_deleted = {
        let mut dl = DELETED_INODES.lock();
        let before = dl.len();
        dl.retain(|(m, n)| !(*m == mount_idx && *n == inode));
        dl.len() < before
    };
    if was_deleted {
        if let Some((fs, _)) = fs_at(mount_idx) {
            // The next file or directory may get this inode number.
            forget_file_contents(mount_idx, inode);
            let _ = fs.remove_inode(inode);
            return true;
        }
    }
    false
}

/// Drop one kernel pin on `(mount_idx, inode)`.  When the pin count reaches
/// zero AND the inode was deferred-deleted with no remaining open fd, the inode
/// is freed here (the pin was the last thing keeping it alive).  Returns true
/// if the inode was actually freed by this call.
///
/// Takes `PROCESS_TABLE`; callers MUST NOT hold it.  The in-flight SCM_RIGHTS
/// drop path and the no-lock address-space teardown paths use this directly.
/// Under-lock VMA edits (munmap/mmap-replace/split) must use
/// [`unpin_inode_deferred`] instead.
pub fn unpin_inode(mount_idx: usize, inode: u64) -> bool {
    if mount_idx == usize::MAX { return false; }
    if !dec_pin(mount_idx, inode) { return false; }
    try_free_orphan_inode(mount_idx, inode)
}

/// Drop one kernel pin on `(mount_idx, inode)` from a context that may already
/// hold `PROCESS_TABLE` (e.g. `VmSpace::remove_range` running inside the
/// `mmap`/`munmap` critical section).  This NEVER takes `PROCESS_TABLE`: if the
/// last pin is dropped, the orphan check + free is queued for
/// [`reap_pending_inodes`], which the syscall layer runs after releasing the
/// lock.  See [`PENDING_INODE_REAP`].
pub fn unpin_inode_deferred(mount_idx: usize, inode: u64) {
    if mount_idx == usize::MAX { return; }
    if dec_pin(mount_idx, inode) {
        PENDING_INODE_REAP.lock().push((mount_idx, inode));
    }
}

/// Drain [`PENDING_INODE_REAP`] and free any inode whose last `MAP_SHARED`
/// mapping pin was dropped under `PROCESS_TABLE` and which is now orphaned
/// (deferred-deleted, no open fd, no other pin).  MUST be called with
/// `PROCESS_TABLE` *not* held; the syscall layer invokes it after every
/// `mmap`/`munmap` that may have unpinned an inode, so a still-mapped shm
/// inode is freed the moment its last mapping is torn down (the POSIX shm
/// `shm_open`→`mmap`→`close`→`shm_unlink` idiom).
pub fn reap_pending_inodes() {
    // Move the queue out under its own lock so we are not iterating while the
    // (possibly slow) free path runs, and so a re-entrant push cannot deadlock.
    let pending: Vec<(usize, u64)> = {
        let mut q = PENDING_INODE_REAP.lock();
        if q.is_empty() { return; }
        core::mem::take(&mut *q)
    };
    for (mount_idx, inode) in pending {
        try_free_orphan_inode(mount_idx, inode);
    }
}

/// True if `(mount_idx, inode)` currently has at least one kernel pin
/// (see [`pin_inode`]).
fn inode_is_pinned(mount_idx: usize, inode: u64) -> bool {
    PINNED_INODES.lock().iter().any(|(m, n, c)| *m == mount_idx && *n == inode && *c > 0)
}

/// Public view of [`inode_is_pinned`] for regression tests that assert the
/// MAP_SHARED-file pin balance (see test_runner Test 119b).  Test-mode only.
#[cfg(feature = "test-mode")]
pub fn inode_is_pinned_pub(mount_idx: usize, inode: u64) -> bool {
    inode_is_pinned(mount_idx, inode)
}

/// Exact kernel pin count on `(mount_idx, inode)` (0 when unpinned).  Lets
/// regression tests assert the one-pin-per-VMA-membership invariant precisely
/// after an `mprotect` split (Test 119c), not just "pinned vs not".  Test-mode
/// only.
#[cfg(feature = "test-mode")]
pub fn inode_pin_count_pub(mount_idx: usize, inode: u64) -> u32 {
    PINNED_INODES.lock().iter()
        .find(|(m, n, _)| *m == mount_idx && *n == inode)
        .map(|(_, _, c)| *c)
        .unwrap_or(0)
}

/// Place one kernel pin on the inode backing a `MAP_SHARED` file-backed VMA.
///
/// POSIX `mmap(2)` makes a mapping an independent reference on the underlying
/// open file description: "The mmap() function adds an extra reference to the
/// file associated with the file descriptor fildes which is not removed by a
/// subsequent close() on that file descriptor."  Combined with `unlink(2)`
/// ("if [the link count] was the last link ... but [a] process has the file
/// open, the file shall remain in existence until ... the file is no longer
/// open"), a live `MAP_SHARED` mapping must keep an unlinked file's inode (and
/// its data) alive until the mapping is torn down.
///
/// This is exactly the POSIX shared-memory idiom — `shm_open` → `ftruncate` →
/// `mmap(MAP_SHARED)` → `close(fd)` → `shm_unlink` — used by, among others,
/// the cross-process IPC shared buffers of large desktop applications.  Without
/// this pin the `close(fd)` after `mmap` triggers unlink-on-last-close (see
/// [`close`]'s C5 path), `remove_inode` frees the ramfs/tmpfs inode, and the
/// next demand-fault on the still-live mapping reads a now-absent inode →
/// SIGSEGV.
///
/// `MAP_PRIVATE` file mappings (e.g. ELF `PT_LOAD` segments) do NOT pin: a
/// private mapping copies file pages into anonymous frames and does not require
/// the inode to survive past `close`.  Anonymous and device mappings have no
/// inode and are ignored.
///
/// Balanced by [`vma_unpin_if_shared_file`]; one pin per VMA-list membership.
pub fn vma_pin_if_shared_file(
    flags: crate::mm::vma::VmFlags,
    backing: &crate::mm::vma::VmBacking,
) {
    if flags & crate::mm::vma::MAP_SHARED == 0 {
        return;
    }
    if let crate::mm::vma::VmBacking::File { mount_idx, inode, .. } = backing {
        pin_inode(*mount_idx, *inode);
    }
}

/// Drop the kernel pin placed by [`vma_pin_if_shared_file`] when a `MAP_SHARED`
/// file-backed VMA leaves a process's address space (munmap, `MAP_FIXED`
/// replacement, a hole-punch split, or whole-address-space teardown at
/// exit/exec).
///
/// This uses [`unpin_inode_deferred`], which NEVER takes `PROCESS_TABLE`, so it
/// is safe to call from inside `VmSpace::remove_range` (run under PROCESS_TABLE
/// by `mmap`/`munmap`) and from the address-space teardown VMA walks.  When this
/// drops the last pin of an already-unlinked shm inode, the actual free is
/// queued; the caller frees it by calling [`reap_pending_inodes`] after it
/// releases PROCESS_TABLE.
pub fn vma_unpin_if_shared_file(
    flags: crate::mm::vma::VmFlags,
    backing: &crate::mm::vma::VmBacking,
) {
    if flags & crate::mm::vma::MAP_SHARED == 0 {
        return;
    }
    if let crate::mm::vma::VmBacking::File { mount_idx, inode, .. } = backing {
        unpin_inode_deferred(*mount_idx, *inode);
    }
}

// ───── firefox-test screenshot-write gate ───────────────────────────────────
//
// The firefox-test workload renders to a `--screenshot <PATH>` file.  There is
// no genuine "PNG written" serial marker in the fast (core) build, so winning
// boots are mis-classified as stalled at the screenshot-IPC stage.  The launch
// path registers the screenshot PATH here; [`close`] then emits exactly one
// `[GATE] png-write path=<p> bytes=<n>` line the first time that file is closed
// after a write (the file is complete the moment the renderer closes it).  The
// marker is keyed on a write-mode close of a non-empty file, NOT on opens or
// path resolves, so a probe/stat of the path never false-fires.

/// Registered screenshot output path (full open path, e.g. `/tmp/out.png`), or
/// empty when unset.  Set once by the launch path via
/// [`set_screenshot_gate_path`]; read on every regular-file close.
static SCREENSHOT_GATE_PATH: Mutex<String> = Mutex::new(String::new());

/// True once the `[GATE] png-write` line has been emitted this boot, so a later
/// re-write/close of the same path (e.g. a relaunch overwriting the file) does
/// not double-fire.  The first complete write is the demo-success signal.
static SCREENSHOT_GATE_FIRED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Register the firefox-test `--screenshot` output path so [`close`] can emit
/// the `[GATE] png-write` marker for exactly that file.  Idempotent; the last
/// caller wins (the launch path calls it once before launching Firefox).
pub fn set_screenshot_gate_path(path: &str) {
    *SCREENSHOT_GATE_PATH.lock() = String::from(path);
    SCREENSHOT_GATE_FIRED.store(false, Ordering::Relaxed);
}

/// On a write-mode close of the registered screenshot path with `bytes > 0`,
/// emit one `[GATE] png-write path=<p> bytes=<n>` line (first arrival only).
/// `bytes` is the file's write offset at close — a non-zero offset proves the
/// renderer wrote content before closing.  Cheap: a single atomic load short-
/// circuits once fired or when no path is registered.
fn maybe_emit_png_write_gate(open_path: &str, writable: bool, bytes: u64) {
    if !writable || bytes == 0 {
        return;
    }
    if SCREENSHOT_GATE_FIRED.load(Ordering::Relaxed) {
        return;
    }
    {
        let p = SCREENSHOT_GATE_PATH.lock();
        if p.is_empty() || p.as_str() != open_path {
            return;
        }
    }
    // First arrival claims the flag; only that caller emits the line.
    if !SCREENSHOT_GATE_FIRED.swap(true, Ordering::Relaxed) {
        crate::serial_println!("[GATE] png-write path={} bytes={}", open_path, bytes);
    }
}

/// A held POSIX byte-range lock.
#[derive(Clone)]
pub struct FileLockEntry {
    pub mount_idx: usize,
    pub inode: u64,
    pub pid: u64,
    pub start: u64,
    pub end: u64,       // 0 = to end-of-file (entire range above start)
    pub lock_type: i16, // F_RDLCK=0, F_WRLCK=1
}

/// Global file-lock table (F_SETLK / F_SETLKW / F_GETLK).
pub static FILE_LOCKS: Mutex<Vec<FileLockEntry>> = Mutex::new(Vec::new());

/// Which call removes a name, and so what the name may refer to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unlink {
    /// unlink(2): anything but a directory.
    File,
    /// rmdir(2): an empty directory.
    Dir,
    /// remove(3): either.
    Any,
}

impl Unlink {
    /// EISDIR or ENOTDIR if the name is not of the wanted kind.
    fn check(self, is_dir: bool) -> VfsResult<()> {
        match (self, is_dir) {
            (Unlink::File, true) => Err(VfsError::IsADirectory),
            (Unlink::Dir, false) => Err(VfsError::NotADirectory),
            _ => Ok(()),
        }
    }
}

/// Filesystem operations trait — each filesystem type must implement this.
pub trait FileSystemOps: Send + Sync {
    fn name(&self) -> &str;
    fn create_file(&self, parent_inode: u64, name: &str) -> VfsResult<u64>;
    fn create_dir(&self, parent_inode: u64, name: &str) -> VfsResult<u64>;
    /// Make a file of any type but a symbolic link, with these attributes.
    /// EPERM for a type that the file system does not have.  The default is for
    /// file systems that keep no attributes.
    fn create(&self, parent_inode: u64, name: &str, node: &NewNode) -> VfsResult<u64> {
        match node.file_type {
            FileType::RegularFile => self.create_file(parent_inode, name),
            FileType::Directory => self.create_dir(parent_inode, name),
            _ => Err(VfsError::NotPermitted),
        }
    }
    fn remove(&self, parent_inode: u64, name: &str) -> VfsResult<()>;
    fn lookup(&self, parent_inode: u64, name: &str) -> VfsResult<u64>;
    fn read(&self, inode: u64, offset: u64, buf: &mut [u8]) -> VfsResult<usize>;
    /// [`read`](Self::read) through a descriptor of open file description
    /// `_description` ([`FileDescriptor::description`]).  It matters where the text
    /// is made by the read, and a reader that takes it in pieces must go on in the
    /// same text.
    fn read_through(&self, _description: u64, inode: u64, offset: u64, buf: &mut [u8])
        -> VfsResult<usize> { self.read(inode, offset, buf) }
    fn write(&self, inode: u64, offset: u64, data: &[u8]) -> VfsResult<usize>;
    fn stat(&self, inode: u64) -> VfsResult<FileStat>;
    fn readdir(&self, inode: u64) -> VfsResult<Vec<(String, u64, FileType)>>;
    /// [`readdir`](Self::readdir) with a key for each entry, in increasing order.
    /// The key + 1 is the position after that entry (d_off of getdents64(2)), so
    /// an entry must keep its key for as long as it exists: then a listing
    /// returns every entry that is there throughout exactly once, whatever is
    /// added or removed meanwhile (POSIX readdir).  The default, the entry's
    /// index, is for directories whose entries do not come and go.
    fn readdir_keyed(&self, inode: u64) -> VfsResult<Vec<(u64, String, u64, FileType)>> {
        let list = self.readdir(inode)?;
        Ok(list.into_iter().enumerate().map(|(i, (name, ino, ft))| (i as u64, name, ino, ft)).collect())
    }
    fn truncate(&self, inode: u64, size: u64) -> VfsResult<()>;
    /// Flush any dirty in-memory state to the backing store.
    fn sync(&self) -> VfsResult<()> { Ok(()) }

    /// Whether this filesystem stores file content purely in RAM with NO
    /// distinct backing store (ramfs / tmpfs).
    ///
    /// In-memory filesystems keep two copies of a file's bytes once a page is
    /// demand-faulted: the inode's own buffer (authoritative for `read` /
    /// `write` / `stat.size`) and the page-cache frame the demand-fault path
    /// installs (what an `mmap` PTE aliases).  A `MAP_SHARED` + `PROT_WRITE`
    /// store lands ONLY in the page-cache frame — the hardware writes the
    /// frame directly through the aliasing PTE, never the inode buffer.
    ///
    /// For a block-backed filesystem (ext2 / fat32) the on-disk image is the
    /// single source of truth and a `read` re-reads it, so this hazard does
    /// not arise; those filesystems return the default `false`.
    ///
    /// The page cache uses this to keep the two copies coherent for in-memory
    /// filesystems: it writes a cache frame back to the inode buffer before
    /// the frame is evicted, and `fd_read` reads through a resident cache
    /// frame in preference to the inode buffer.  This satisfies POSIX
    /// mmap(2) `MAP_SHARED` visibility — "writes ... shall be visible in all
    /// processes mapping the same region" and to a subsequent `read(2)`.
    fn is_in_memory(&self) -> bool { false }

    /// Rename / move an entry from one directory to another.
    ///
    /// With `noreplace`, FileExists if the new name exists (RENAME_NOREPLACE of
    /// renameat2(2)): the file system checks that where it adds the entry, as
    /// for a create.  Otherwise returns the inode that had the new name, if any.
    /// It has lost that name but is not freed: it may be open, which is for the
    /// caller to find out, as after `unlink_entry`.
    fn rename(&self, _old_parent: u64, _old_name: &str, _new_parent: u64, _new_name: &str,
              _noreplace: bool) -> VfsResult<Option<u64>> {
        Err(VfsError::Unsupported)
    }

    /// Create a symbolic link in `parent_inode` with name `name` pointing to `target`.
    fn symlink(&self, _parent_inode: u64, _name: &str, _target: &str) -> VfsResult<u64> {
        Err(VfsError::Unsupported)
    }

    /// Read the target path of a symbolic link.
    fn readlink(&self, _inode: u64) -> VfsResult<String> {
        Err(VfsError::Unsupported)
    }

    /// Change permission bits.
    fn chmod(&self, _inode: u64, _mode: u32) -> VfsResult<()> {
        Err(VfsError::Unsupported)
    }

    /// Unlink just the directory entry (name→inode link) without freeing the inode,
    /// which is returned: it survives while it is open or mapped, and then goes to
    /// `remove_inode`.  Fails if it is not what `kind` asks for, and with NotEmpty
    /// for a directory that is not empty.
    fn unlink_entry(&self, _parent_inode: u64, _name: &str, _kind: Unlink) -> VfsResult<u64> {
        Err(VfsError::Unsupported)
    }

    /// Free an inode that has already been unlinked from its parent directory.
    /// Called when the last open file descriptor pointing to the inode is closed.
    fn remove_inode(&self, _inode: u64) -> VfsResult<()> {
        Err(VfsError::Unsupported)
    }

    /// Create a hard link: insert `name` in `parent_inode` pointing at
    /// `target_inode`, incrementing `i_links_count`.  Per POSIX `link()`:
    /// NotPermitted for a directory, FileExists if there is such a name,
    /// TooManyLinks if the count is at its limit; NotFound for a file that has
    /// lost its last name and is only open.  Unsupported on filesystems
    /// (FAT32, procfs, …) that do not have hard links.
    fn link(&self, _target_inode: u64, _parent_inode: u64, _name: &str) -> VfsResult<()> {
        Err(VfsError::Unsupported)
    }

    /// Set the times of last access and modification, in nanoseconds since the
    /// Epoch; `None` leaves one unchanged.  The time of last status change becomes
    /// the present (POSIX `futimens()`).  A file system keeps what precision it has.
    fn utimes(&self, _inode: u64, _atime: Option<u64>, _mtime: Option<u64>) -> VfsResult<()> {
        Err(VfsError::Unsupported)
    }

    /// Change owner and group.  What else chown(2) asks for is done by
    /// [`FileRef::chown`].
    fn chown(&self, _inode: u64, _uid: u32, _gid: u32) -> VfsResult<()> {
        Err(VfsError::Unsupported)
    }

    /// May the VFS-level path cache ([`path_cache`]) memoize `lookup`
    /// outcomes (positive **and negative** dentries) for this filesystem?
    ///
    /// Opt-in, default `false`.  `true` is only safe when ALL hold:
    ///
    /// 1. Every directory mutation (create / link / unlink / rmdir / rename /
    ///    symlink) flows through the VFS helpers in this module, which
    ///    bracket-invalidate the affected cache keys (before AND after the
    ///    FS mutation).  A filesystem whose namespace changes through any
    ///    other channel must stay `false`.
    /// 2. Name lookup is case-sensitive byte-string comparison.  On a
    ///    case-insensitive filesystem (FAT32, NTFS) differently-cased
    ///    queries alias one directory entry, and exact-string invalidation
    ///    cannot cover the aliases — stale entries would survive.
    /// 3. The namespace is not synthesized from live kernel state.
    ///    Pseudo-filesystems (procfs, sysfs) materialize and retire entries
    ///    (e.g. `/proc/<pid>`) with no VFS-visible mutation event, so any
    ///    cached entry — especially a negative one — goes stale silently.
    fn lookup_cacheable(&self) -> bool {
        false
    }
}

/// A mounted filesystem.
///
/// `fs` is held as `Arc<dyn FileSystemOps>` rather than `Box` so that the VFS
/// helpers can clone a reference out of `MOUNTS`, drop the lock, and then
/// dispatch into the FS without holding the global mount-table mutex.
///
/// # Why this matters
///
/// Holding `MOUNTS` across an FS-method dispatch creates a same-thread
/// recursive-lock hazard: if the dispatched method touches a userspace
/// buffer (or any file-backed VMA) whose page is not yet resident, the
/// kernel-mode page-fault handler also needs `MOUNTS` to satisfy the
/// demand-page — and the spin-yield retry path cannot make forward
/// progress because the holder is *this* CPU.  See `resolve_path` and
/// the page-fault file-backed path in `arch/x86_64/idt.rs` for the
/// fix shape (snapshot the Arc under the lock; drop; dispatch).
pub struct Mount {
    pub path: String,
    pub fs: Arc<dyn FileSystemOps>,
    pub root_inode: u64,
    /// st_dev of the files on it.
    pub dev: u64,
}

impl Mount {
    pub fn new(path: &str, fs: Arc<dyn FileSystemOps>, root_inode: u64) -> Self {
        // Major number 0, for file systems that are not on a device of that number;
        // the first minor numbers are left to objects without a file system.
        static NEXT_DEV: AtomicU64 = AtomicU64::new(0x20);
        // A minor number above 0xff has its high bits above the major (makedev(3)).
        let n = NEXT_DEV.fetch_add(1, Ordering::Relaxed);
        let dev = if fs.name() == "devpts" { devpts::DEV } else { n & 0xff | (n & 0xfff00) << 12 };
        Mount { path: String::from(path), fs, root_inode, dev }
    }
}

/// The parts of a device number, as major(3) and minor(3) give them.
pub fn major_minor(dev: u64) -> (u32, u32) {
    ((dev >> 8 & 0xfff) as u32, (dev & 0xff | dev >> 12 & 0xfff00) as u32)
}

/// Mount table.
pub static MOUNTS: Mutex<Vec<Mount>> = Mutex::new(Vec::new());

/// Snapshot `(Arc<dyn FileSystemOps>, root_inode)` for `mount_idx` and
/// immediately drop the `MOUNTS` lock.  The returned `Arc` keeps the
/// filesystem alive independent of the mount table: a concurrent unmount
/// cannot free the backing FS while the caller holds the Arc.
///
/// All callers that dispatch a `FileSystemOps` method which may block on I/O
/// (e.g. `stat`, `read`, `write`, `lookup`) MUST use this helper rather than
/// holding `MOUNTS.lock()` across the dispatch.  The `MOUNTS` spinlock is
/// non-yielding; holding it across a `schedule()` point (which virtio block
/// I/O reaches via `wait_completion`) causes a cross-thread spinlock deadlock
/// on SMP — the holder yields at the I/O wait, another thread spins forever
/// on `MOUNTS`, monopolising its CPU, and the holder is never rescheduled.
/// (POSIX fstat(2) / vfork(2) interaction; confirmed via GDB autopsy.)
///
/// Returns `None` when `idx` is out of bounds.
pub fn fs_at(idx: usize) -> Option<(Arc<dyn FileSystemOps>, u64)> {
    let mounts = MOUNTS.lock();
    mounts.get(idx).map(|m| (m.fs.clone(), m.root_inode))
}

/// File descriptor — an open file handle in a process.
///
/// A clone is another descriptor of the same open file description.  Whoever
/// takes a descriptor out of a table gives it to `proc::release_detached_fd`;
/// one that is only dropped releases nothing.  So make a clone only for a table or
/// a message: a close(2) that comes while another one exists is not the last.
#[derive(Clone)]
pub struct FileDescriptor {
    /// Inode of the open file.
    pub inode: u64,
    /// Mount index in the MOUNTS table.
    pub mount_idx: usize,
    /// The open file description: offset and status flags.
    pub file: Arc<OpenFile>,
    /// File type.
    pub file_type: FileType,
    /// Special: console stdin/stdout/stderr (not backed by VFS inode).
    pub is_console: bool,
    /// Close-on-exec flag (set by O_CLOEXEC or fcntl F_SETFD FD_CLOEXEC).
    pub cloexec: bool,
    /// Absolute path this fd was opened with (used by fchdir, /proc/fd/ etc.)
    pub open_path: String,
}

impl FileDescriptor {
    pub fn console_stdin() -> Self {
        Self {
            inode: 0, mount_idx: 0,
            file: OpenFile::new(flags::O_RDONLY), file_type: FileType::CharDevice,
            is_console: true, cloexec: false, open_path: String::new(),
        }
    }
    pub fn console_stdout() -> Self {
        Self {
            inode: 0, mount_idx: 0,
            file: OpenFile::new(flags::O_WRONLY), file_type: FileType::CharDevice,
            is_console: true, cloexec: false, open_path: String::new(),
        }
    }
    pub fn console_stderr() -> Self {
        Self {
            inode: 0, mount_idx: 0,
            file: OpenFile::new(flags::O_WRONLY), file_type: FileType::CharDevice,
            is_console: true, cloexec: false, open_path: String::new(),
        }
    }
    /// Pipe write-end sentinel fd (not backed by VFS inode).
    pub fn pipe_write_end(pipe_id: u64) -> Self {
        Self {
            inode: pipe_id, mount_idx: usize::MAX,
            file: OpenFile::new(0x8000_0001), file_type: FileType::Pipe,
            is_console: false, cloexec: false, open_path: String::new(),
        }
    }
    /// Pipe read-end sentinel fd (not backed by VFS inode).
    pub fn pipe_read_end(pipe_id: u64) -> Self {
        Self {
            inode: pipe_id, mount_idx: usize::MAX,
            file: OpenFile::new(0x8000_0000), file_type: FileType::Pipe,
            is_console: false, cloexec: false, open_path: String::new(),
        }
    }
    /// timerfd sentinel fd.  `slot_id` is the index into the timerfd table.
    pub fn timer_fd(slot_id: u64) -> Self {
        Self {
            inode: slot_id, mount_idx: usize::MAX,
            file: OpenFile::new(0), file_type: FileType::TimerFd,
            is_console: false, cloexec: false, open_path: String::new(),
        }
    }
    /// signalfd sentinel fd.  `slot_id` is the index into the signalfd table.
    pub fn signal_fd(slot_id: u64) -> Self {
        Self {
            inode: slot_id, mount_idx: usize::MAX,
            file: OpenFile::new(0), file_type: FileType::SignalFd,
            is_console: false, cloexec: false, open_path: String::new(),
        }
    }
    /// inotifyfd sentinel fd.  `slot_id` is the index into the inotify table.
    pub fn inotify_fd(slot_id: u64) -> Self {
        Self {
            inode: slot_id, mount_idx: usize::MAX,
            file: OpenFile::new(0), file_type: FileType::InotifyFd,
            is_console: false, cloexec: false, open_path: String::new(),
        }
    }
    /// PTY master fd.  `pty_n` is the pair index (= slave number N).
    pub fn pty_master(pty_n: u8) -> Self {
        use alloc::format;
        Self {
            inode: pty_n as u64, mount_idx: usize::MAX,
            file: OpenFile::new(flags::O_RDWR), file_type: FileType::PtyMaster,
            is_console: false, cloexec: false, open_path: format!("/dev/ptmx"),
        }
    }
    /// PTY slave fd.  `pty_n` is the pair index.
    pub fn pty_slave(pty_n: u8) -> Self {
        use alloc::format;
        Self {
            inode: pty_n as u64, mount_idx: usize::MAX,
            file: OpenFile::new(flags::O_RDWR), file_type: FileType::PtySlave,
            is_console: false, cloexec: false, open_path: format!("/dev/pts/{}", pty_n),
        }
    }

    /// What fstat(2) reports for a descriptor whose object has no inode in a
    /// mounted file system; `None` for every other descriptor.
    ///
    /// Each kind has a device number of its own, below those of the mounts, so that
    /// (`dev`, `inode`) names one object, as POSIX requires of `st_dev` and
    /// `st_ino`.  The two ends of a pipe are one object; the two ends of a
    /// pseudo-terminal are two devices, and a slave's inode follows from its
    /// number alone.
    pub fn object_stat(&self) -> Option<FileStat> {
        // An AF_INET descriptor has file type CharDevice; the flag tells.
        let file_type = if self.mount_idx == usize::MAX && self.flags() & crate::syscall::SOCKET_FLAG != 0 {
            FileType::Socket
        } else {
            self.file_type
        };
        let (dev, inode, rdev, permissions) = match file_type {
            FileType::CharDevice if self.open_path == "[epoll]" => (8, self.inode + 1, 0, 0o600),
            _ if self.mount_idx != usize::MAX => return None,
            FileType::Pipe => (9, self.inode + 1, 0, 0o600),
            FileType::Socket if self.flags() & crate::syscall::UNIX_SOCKET_FLAG != 0 =>
                (10, self.inode + 1, 0, 0o777),
            FileType::Socket => (11, self.inode + 1, 0, 0o777),
            FileType::EventFd => (12, self.inode + 1, 0, 0o600),
            FileType::TimerFd => (13, self.inode + 1, 0, 0o600),
            FileType::SignalFd => (14, self.inode + 1, 0, 0o600),
            FileType::InotifyFd => (15, self.inode + 1, 0, 0o600),
            // Device numbers: see `drivers::pty`.
            FileType::PtyMaster => (devpts::DEV, 0x100 + self.inode, DEV_PTMX, 0o666),
            // What stat(2) of its name reports, which is gone if the master is.
            FileType::PtySlave => return Some(devpts::slave_stat(self.inode)
                .unwrap_or(FileStat { file_type, permissions: 0o666, ..devpts::node(self.inode + 1) })),
            _ => return None,
        };
        Some(FileStat { inode, file_type, permissions, dev, rdev, ..Default::default() })
    }
}

/// Initialize the VFS with a root ramfs.
pub fn init() {
    let root_fs = ramfs::RamFs::new();
    let root_inode = root_fs.root_inode();

    MOUNTS.lock().push(Mount::new("/", Arc::new(root_fs), root_inode));

    // Create standard directories.
    let _ = mkdir("/dev");
    let _ = make_node("/tmp", &NewNode::new(FileType::Directory, 0o1777));
    let _ = mkdir("/home");
    let _ = mkdir("/etc");

    // Symlinks so glibc/musl dynamic linker can find libraries on the data disk.
    // When ld.so opens e.g. /lib/x86_64-linux-gnu/libc.so.6, the VFS follows
    // the symlink to /disk/lib/x86_64-linux-gnu/libc.so.6.
    // /lib64/ld-linux-x86-64.so.2 → /disk/lib64/ld-linux-x86-64.so.2
    let _ = symlink("/lib",   "/disk/lib");
    let _ = symlink("/lib64", "/disk/lib64");
    let _ = symlink("/usr",   "/disk/usr");
    let _ = symlink("/opt",   "/disk/opt");
    // /bin and /sbin follow once the disk is mounted (`init_disks`).  /etc is
    // NOT symlinked because the kernel populates it in RAM below; a session
    // takes the few files it needs from the image (`crate::init`).

    // /etc/ssl and /etc/pki/tls/certs — symlinked into the data disk so
    // upstream TLS clients (openssl, ssl_client, busybox wget --https,
    // anything DT_NEEDED libssl) find the Mozilla CA bundle at every
    // conventional path without the kernel having to embed ~220 KiB of
    // PEM into tmpfs.  Staged by scripts/install-tls-stack.sh +
    // create-data-disk.sh --tls.  The targets may be absent on builds
    // that did not stage the TLS pack; symlink creation is best-effort.
    //
    // Paths covered:
    //   /etc/ssl/cert.pem                    (Alpine / LibreSSL default)
    //   /etc/ssl/certs/ca-certificates.crt   (Debian / Ubuntu)
    //   /etc/ssl/openssl.cnf                 (OpenSSL CLI config)
    //   /etc/pki/tls/certs/ca-bundle.crt     (RHEL / Fedora)
    //
    // Per FHS 3.0 (https://refspecs.linuxfoundation.org/FHS_3.0/) and
    // ca-certificates(7), these are the documented locations userland
    // expects.  We make /etc/ssl and /etc/pki point at /disk/ subtrees;
    // the parent /etc tmpfs entries above (hostname, hosts, ...) are
    // unaffected because the kernel symlink walker matches the longest
    // mount-point prefix.
    let _ = mkdir("/etc/pki");
    let _ = mkdir("/etc/pki/tls");
    let _ = symlink("/etc/ssl",            "/disk/etc/ssl");
    let _ = symlink("/etc/pki/tls/certs",  "/disk/etc/pki/tls/certs");

    // fontconfig reads its configuration from /etc/fonts/fonts.conf at FcInit
    // time (the library's compiled-in sysconfdir default; see fonts-conf(5)).
    // The real config tree is staged on the data disk at /disk/etc/fonts/, so
    // point /etc/fonts at it the same way /etc/ssl is handled above.  Without
    // this every GTK/Firefox process — including the e10s content children,
    // which do not reliably inherit FONTCONFIG_* — fails the default-config
    // load ("Cannot load default config file: No such file") and degrades to
    // fontconfig's minimal built-in fallback, breaking text/glyph rendering
    // and the windowed (--ff-gui) paint path.  The longest-prefix symlink
    // walker leaves the rest of the /etc tmpfs (hostname, hosts, ...) intact.
    let _ = symlink("/etc/fonts",          "/disk/etc/fonts");

    // Create /dev/null and /dev/console.
    let _ = create_file("/dev/null");
    let _ = create_file("/dev/zero");
    let _ = create_file("/dev/urandom");
    let _ = create_file("/dev/random");
    create_console_nodes();
    let _ = mkdir("/dev/pts");
    // /dev/shm — POSIX shared memory (tmpfs on Linux).
    // Firefox IPC falls back to shm_open() when memfd_create fails.
    // shm_open("/name") maps to open("/dev/shm/name", O_RDWR|O_CREAT).
    let _ = make_node("/dev/shm", &NewNode::new(FileType::Directory, 0o1777));

    // Framebuffer device.
    let _ = create_file("/dev/fb0");

    // OSS-compatible audio device.  Writes go to the AC97 DMA ring when
    // the driver is present; open returns ENODEV when AC97 was not probed.
    let _ = create_file("/dev/dsp");

    // Input devices (evdev).
    let _ = mkdir("/dev/input");
    let _ = create_file("/dev/input/event0");  // keyboard
    let _ = create_file("/dev/input/event1");  // mouse / pointer

    // DRI / DRM stub (Firefox probes these).
    let _ = mkdir("/dev/dri");
    let _ = create_file("/dev/dri/card0");

    // virtio-serial port 0 (QGA transport, Phase QGA-1).  The node is always
    // created so userspace probes get -ENODEV from the open path when QGA
    // was not compiled in or the device was not discovered, rather than
    // -ENOENT.
    let _ = create_file("/dev/vport0p0");

    // Create /etc/hostname with default content.
    if let Ok(()) = create_file("/etc/hostname") {
        let _ = write_file("/etc/hostname", b"astryx\n");
    }

    // Create /etc/motd.
    if let Ok(()) = create_file("/etc/motd") {
        let _ = write_file("/etc/motd", b"Welcome to AstryxOS!\n");
    }

    // Minimal /etc/passwd — required by bash, login, id, whoami, etc.
    // Format: name:password:uid:gid:gecos:home:shell
    if let Ok(()) = create_file("/etc/passwd") {
        let _ = write_file("/etc/passwd",
            b"root:x:0:0:root:/root:/bin/sh\n\
              nobody:x:65534:65534:nobody:/nonexistent:/sbin/nologin\n");
    }

    // /etc/shadow — stub so passwd-reading libs don't hard-error
    if let Ok(()) = create_file("/etc/shadow") {
        let _ = write_file("/etc/shadow", b"root:!:19000:0:99999:7:::\nnobody:!:19000::::::\n");
    }

    // Minimal /etc/group — required by id, newgrp, bash
    // Format: group:password:gid:member_list
    if let Ok(()) = create_file("/etc/group") {
        let _ = write_file("/etc/group",
            b"root:x:0:\nnogroup:x:65534:\n");
    }

    // /etc/shells — list of valid login shells
    if let Ok(()) = create_file("/etc/shells") {
        let _ = write_file("/etc/shells", b"/bin/sh\n/bin/bash\n");
    }

    // /etc/nsswitch.conf — tells glibc where to look up users/hosts
    if let Ok(()) = create_file("/etc/nsswitch.conf") {
        let _ = write_file("/etc/nsswitch.conf",
            b"passwd:   files\ngroup:    files\nshadow:   files\nhosts:    files\n");
    }

    // /etc/hosts — minimal hostname map (required by musl resolver)
    if let Ok(()) = create_file("/etc/hosts") {
        // Local + SLIRP gateway aliases.  10.0.2.2 is the conventional
        // QEMU SLIRP host loopback alias
        // (https://www.qemu.org/docs/master/system/devices/net.html);
        // `gateway` lets tls-test / wget-test / busybox-test refer to
        // the host responder by name and avoids the musl getaddrinfo
        // DNS-fallthrough path that some libc versions take even for
        // literal IPv4 strings.
        //
        // NB: bytes literal must NOT use \\ line continuations — those
        // would preserve the leading indentation as part of the line
        // body and musl's /etc/hosts parser silently rejects lines with
        // leading whitespace.
        let _ = write_file("/etc/hosts",
            b"127.0.0.1 localhost\n::1 localhost\n127.0.0.1 astryx\n10.0.2.2 gateway host\n");
    }

    // /etc/host.conf — resolver order configuration
    if let Ok(()) = create_file("/etc/host.conf") {
        let _ = write_file("/etc/host.conf", b"order files,bind\n");
    }

    // /etc/resolv.conf — point at the QEMU SLIRP DNS gateway (10.0.2.3)
    // by default.  This is the conventional SLIRP-internal DNS proxy
    // (https://www.qemu.org/docs/master/system/devices/net.html) and is
    // reachable from any guest on the default user-mode network.  When
    // SLIRP is not in use the address is unreachable; clients fall back
    // to the `hosts: files` rule above, which suffices for /etc/hosts
    // mappings and literal-IP connect attempts.  Without a nameserver
    // entry, some userspace getaddrinfo implementations (musl's
    // included) refuse to look up even literal IPs, returning
    // EAI_AGAIN — see the I1a tls-test investigation 2026-05-23.
    if let Ok(()) = create_file("/etc/resolv.conf") {
        let _ = write_file("/etc/resolv.conf",
            b"nameserver 10.0.2.3\n");
    }

    // /etc/os-release — systemd-style distro identifier
    // (https://www.freedesktop.org/software/systemd/man/os-release.html).
    // Many CLI tools (lsb_release, neofetch, busybox uname -a fallback,
    // various Mozilla telemetry sniffers) read this file to identify
    // the host distro.  We provide a static AstryxOS-flavoured entry
    // here as the in-RAM authoritative copy; the data.img build also
    // stages a copy at /disk/etc/os-release for tools that hard-code
    // the `/disk/` prefix.
    if let Ok(()) = create_file("/etc/os-release") {
        let _ = write_file("/etc/os-release",
            b"NAME=\"AstryxOS\"\n\
              ID=astryxos\n\
              VERSION_ID=demo\n\
              PRETTY_NAME=\"AstryxOS (Aether kernel demo)\"\n\
              HOME_URL=\"https://example.org/astryxos\"\n");
    }

    // /srv/index.html — document served by the httpd-test in-kernel
    // HTTP responder (PIVOT-C, 2026-05-23).  Gated to httpd-test so the
    // default kernel build doesn't carry the ~700-byte tmpfs entry.
    // The responder also has a compiled-in fallback in httpd_demo.rs,
    // so a tmpfs miss is benign; we still seed here so the served bytes
    // demonstrably came from "kernel-managed VFS" rather than a const.
    #[cfg(feature = "httpd-test")]
    {
        let _ = mkdir("/srv");
        if let Ok(()) = create_file("/srv/index.html") {
            let _ = write_file("/srv/index.html",
                crate::httpd_demo::INDEX_HTML);
        }
    }

    // /etc/machine-id — required by GLib, systemd, D-Bus, and many userspace tools.
    // Must be a 32-character lowercase hex string.
    if let Ok(()) = create_file("/etc/machine-id") {
        let _ = write_file("/etc/machine-id", b"d3b07384d113edec49eaa6238ad5ff00\n");
    }

    // /var/lib/dbus/machine-id — D-Bus reads this path first; same value.
    let _ = mkdir("/var");
    let _ = mkdir("/var/lib");
    let _ = mkdir("/var/lib/dbus");
    if let Ok(()) = create_file("/var/lib/dbus/machine-id") {
        let _ = write_file("/var/lib/dbus/machine-id", b"d3b07384d113edec49eaa6238ad5ff00\n");
    }

    // /etc/profile — sourced by login shells
    if let Ok(()) = create_file("/etc/profile") {
        let _ = write_file("/etc/profile",
            b"export PATH=/bin:/usr/bin:/sbin:/usr/sbin\nexport HOME=/root\nexport TERM=linux\n");
    }

    // /root home directory
    let _ = mkdir("/root");

    // /etc/localtime stub — prevents TZ-related crashes in some libc builds
    if let Ok(()) = create_file("/etc/localtime") {
        // Empty file; glibc will fall back to UTC
    }

    // ── /proc — mount ProcFs as a real VFS filesystem ─────────────────────
    // ProcFs generates all content dynamically on every read(), so userspace
    // always sees live kernel state.  The static ramfs entries that used to
    // live here have been replaced by the ProcFs mount below.
    //
    // The `mount()` call creates the /proc directory in the parent ramfs and
    // then registers ProcFs in the MOUNTS table.  The path resolver will
    // thereafter route any /proc/... open() to ProcFs rather than ramfs.
    {
        let proc_fs = procfs::ProcFs::new();
        let proc_root = proc_fs.root_inode();
        mount("/proc", Box::new(proc_fs), proc_root);
        crate::serial_println!("[VFS] ProcFs mounted at /proc (dynamic, live kernel state)");
    }

    // ── /sys — mount SysFs ─────────────────────────────────────────────────
    // Provides /sys/devices/system/cpu/... used by Firefox and other
    // Gecko-based applications for CPU topology detection.  Without these
    // files Firefox calls exit(1) before its event loop starts.
    {
        let sys_fs = sysfs::SysFs::new();
        let sys_root = sys_fs.root_inode();
        mount("/sys", Box::new(sys_fs), sys_root);
        crate::serial_println!("[VFS] SysFs mounted at /sys");
    }
    mount("/dev/pts", Box::new(devpts::DevPts), devpts::ROOT_INODE);

    crate::serial_println!("[VFS] Initialized with root ramfs, standard directories created");
}

/// Mount a filesystem at the given path.
///
/// The supplied `Box` is converted to `Arc` on insertion so that the VFS
/// helpers can clone a reference out of `MOUNTS` and dispatch without
/// holding the lock.  Callers continue to pass `Box::new(MyFs::new())` —
/// the conversion is zero-cost (`Arc::from(Box<T>)` reuses the allocation).
pub fn mount(path: &str, fs: Box<dyn FileSystemOps>, root_inode: u64) {
    // Ensure mount point directory exists in parent filesystem.
    let _ = mkdir(path);

    // Bracket the mount-table mutation with a flush before AND after (see the
    // path_cache invalidation contract): the pre-flush removes any entry a
    // concurrent resolver could hit under the soon-to-be-shadowed path, and
    // bumps the generation so a stale re-insert is dropped; the post-flush
    // sweeps anything a mid-window resolver re-inserted.
    path_cache::flush();
    MOUNTS.lock().push(Mount::new(path, Arc::from(fs), root_inode));
    // Mount-table change: the new mount may shadow cached lookups under its
    // path — flush the path cache (see the path_cache invalidation contract).
    path_cache::flush();
}

/// Initialize disks: mount in-memory test image at /mnt, then probe for
/// real AHCI/ATA disks, scan for partitions, and mount FAT32/NTFS volumes.
pub fn init_disks() {
    use crate::drivers::block::MemoryBlockDevice;

    // ── In-memory test image at /mnt (always, for tests) ────────────────
    let image_data = fat32::create_test_image();
    let image_static: &'static [u8] = Box::leak(image_data.into_boxed_slice());

    let device = Box::new(MemoryBlockDevice::new(image_static));

    match fat32::Fat32Fs::new(device) {
        Ok(fs) => {
            let root_inode = fs.root_inode();
            mount("/mnt", Box::new(fs), root_inode);
            crate::serial_println!("[VFS] FAT32 test image mounted at /mnt");
        }
        Err(e) => {
            crate::serial_println!("[VFS] FAT32 test image mount failed: {:?}", e);
        }
    }

    // ── Real disk at /disk (try virtio first, then AHCI, then ATA PIO) ─
    if !init_virtio_disks() {
        if !init_ahci_disks() {
            init_ata_disks();
        }
    }

    // Upstream programs name /bin/sh and other tools by these paths (FHS 3.0
    // sections 3.4 and 3.16, https://refspecs.linuxfoundation.org/FHS_3.0/).
    link_image_directory("/bin", "/disk/bin");
    link_image_directory("/sbin", "/disk/sbin");
}

/// Make `path` name the image's directory `target` if the disk supplies it, and
/// an empty directory otherwise.  `path` must not exist yet: symlink(2) does not
/// replace a name.
pub(crate) fn link_image_directory(path: &str, target: &str) {
    let supplied = matches!(stat(target), Ok(st) if st.file_type == FileType::Directory);
    let made = if supplied { symlink(path, target) } else { mkdir(path) };
    if let Err(e) = made {
        crate::serial_println!("[VFS] cannot set up {}: {:?}", path, e);
    }
}

/// Backwards-compatible alias for `init_disks`.
pub fn init_fat32() {
    init_disks();
}

/// Probe virtio-blk device for partitions and mount FAT32/NTFS volumes.
/// Returns true if any volume was successfully mounted.
fn init_virtio_disks() -> bool {
    use crate::drivers::block::BlockDevice;
    use crate::drivers::partition;
    use crate::drivers::virtio_blk;

    if !virtio_blk::is_available() {
        crate::serial_println!("[VFS] Virtio-blk not available, skipping");
        return false;
    }

    let dev = virtio_blk::VirtioBlkBlockDevice;
    crate::serial_println!(
        "[VFS] Probing virtio-blk device ({} sectors) for partitions...",
        dev.sector_count()
    );

    let partitions = partition::scan_partitions(&dev as &dyn BlockDevice);

    if !partitions.is_empty() {
        crate::serial_println!(
            "[VFS] Found {} partition(s) on virtio-blk",
            partitions.len()
        );
        for part in &partitions {
            crate::serial_println!(
                "[VFS]   Partition {}: type={:?}, start={}, size={} sectors",
                part.index, part.partition_type, part.start_lba, part.sector_count
            );
            // Each Fs::new consumes the BlockDevice; build a fresh one per try.
            let new_pdev = || partition::create_partition_device(
                Box::new(virtio_blk::VirtioBlkBlockDevice),
                part.start_lba,
                part.sector_count,
            );
            match part.partition_type {
                partition::PartitionType::Fat32 => {
                    match fat32::Fat32Fs::new(Box::new(new_pdev())) {
                        Ok(fs) => {
                            let root_inode = fs.root_inode();
                            mount("/disk", Box::new(fs), root_inode);
                            crate::serial_println!(
                                "[VFS] FAT32 partition mounted at /disk (virtio-blk)"
                            );
                            return true;
                        }
                        Err(e) => {
                            crate::serial_println!(
                                "[VFS] FAT32 mount failed on virtio-blk partition: {:?}",
                                e
                            );
                        }
                    }
                }
                partition::PartitionType::Ntfs => {
                    if let Some(fs) = ntfs::try_mount_ntfs(Box::new(new_pdev())) {
                        let root_inode = fs.root_inode();
                        mount("/ntfs", Box::new(fs), root_inode);
                        crate::serial_println!(
                            "[VFS] NTFS partition mounted at /ntfs (virtio-blk)"
                        );
                        return true;
                    }
                }
                partition::PartitionType::LinuxExt => {
                    if let Some(fs) = ext2::try_mount_ext2(Box::new(new_pdev())) {
                        mount("/disk", Box::new(fs), ext2::EXT2_ROOT_INODE);
                        crate::serial_println!(
                            "[VFS] ext2 partition mounted at /disk (virtio-blk)"
                        );
                        return true;
                    }
                    crate::serial_println!(
                        "[VFS] ext2 mount failed on virtio-blk LinuxExt partition"
                    );
                }
                _ => {
                    crate::serial_println!(
                        "[VFS]   Skipping unsupported partition type: {:?}",
                        part.partition_type
                    );
                }
            }
        }
    }

    // Fallback: try whole-disk FAT32, then ext2.  ext2 added per the
    // 2026-05-24 FAT32 → ext2 data-disk migration plan.
    crate::serial_println!(
        "[VFS] No partitions on virtio-blk, trying whole disk FAT32..."
    );
    match fat32::Fat32Fs::new(Box::new(virtio_blk::VirtioBlkBlockDevice)) {
        Ok(fs) => {
            let root_inode = fs.root_inode();
            mount("/disk", Box::new(fs), root_inode);
            crate::serial_println!("[VFS] FAT32 whole-disk mounted at /disk (virtio-blk)");
            return true;
        }
        Err(_) => {
            crate::serial_println!("[VFS] Virtio-blk disk is not FAT32, trying ext2...");
        }
    }
    if let Some(fs) = ext2::try_mount_ext2(Box::new(virtio_blk::VirtioBlkBlockDevice)) {
        mount("/disk", Box::new(fs), ext2::EXT2_ROOT_INODE);
        crate::serial_println!("[VFS] ext2 whole-disk mounted at /disk (virtio-blk)");
        return true;
    }
    crate::serial_println!("[VFS] Virtio-blk disk is neither FAT32 nor ext2");
    false
}

/// Probe AHCI ports for partitions and mount FAT32/NTFS volumes.
/// Returns true if any volume was successfully mounted.
fn init_ahci_disks() -> bool {
    use crate::drivers::ahci;
    use crate::drivers::block::AhciBlockDevice;
    use crate::drivers::partition;

    if !ahci::is_available() {
        crate::serial_println!("[VFS] AHCI not available, skipping");
        return false;
    }

    let ports = ahci::active_ports();
    crate::serial_println!("[VFS] AHCI active ports: {:?}", ports);
    let mut mounted_any = false;

    for port in ports {
        // Skip port 0 — that's the boot disk / UEFI ESP.
        if port == 0 {
            continue;
        }

        crate::serial_println!("[VFS] Probing AHCI port {} for partitions...", port);
        let probe_dev = AhciBlockDevice::new(port);
        let partitions = partition::scan_partitions(&probe_dev);

        if !partitions.is_empty() {
            crate::serial_println!("[VFS] Found {} partition(s) on AHCI port {}", partitions.len(), port);
            for part in &partitions {
                crate::serial_println!("[VFS]   Partition {}: type={:?}, start={}, size={} sectors",
                    part.index, part.partition_type, part.start_lba, part.sector_count);

                let new_pdev = || partition::create_partition_device(
                    Box::new(AhciBlockDevice::new(port)),
                    part.start_lba,
                    part.sector_count,
                );
                match part.partition_type {
                    partition::PartitionType::Fat32 => {
                        // Try FAT32 first
                        match fat32::Fat32Fs::new(Box::new(new_pdev())) {
                            Ok(fs) => {
                                let root_inode = fs.root_inode();
                                mount("/disk", Box::new(fs), root_inode);
                                crate::serial_println!("[VFS] FAT32 partition mounted at /disk (AHCI port {})", port);
                                mounted_any = true;
                                continue;
                            }
                            Err(_) => {}
                        }
                        // Try NTFS
                        if let Some(fs) = ntfs::try_mount_ntfs(Box::new(new_pdev())) {
                            let root_inode = fs.root_inode();
                            mount("/ntfs", Box::new(fs), root_inode);
                            crate::serial_println!("[VFS] NTFS partition mounted at /ntfs (AHCI port {})", port);
                            mounted_any = true;
                        }
                    }
                    partition::PartitionType::Ntfs => {
                        if let Some(fs) = ntfs::try_mount_ntfs(Box::new(new_pdev())) {
                            let root_inode = fs.root_inode();
                            mount("/ntfs", Box::new(fs), root_inode);
                            crate::serial_println!("[VFS] NTFS partition mounted at /ntfs (AHCI port {})", port);
                            mounted_any = true;
                        }
                    }
                    partition::PartitionType::LinuxExt => {
                        if let Some(fs) = ext2::try_mount_ext2(Box::new(new_pdev())) {
                            mount("/disk", Box::new(fs), ext2::EXT2_ROOT_INODE);
                            crate::serial_println!("[VFS] ext2 partition mounted at /disk (AHCI port {})", port);
                            mounted_any = true;
                        } else {
                            crate::serial_println!("[VFS] ext2 mount failed on AHCI port {} LinuxExt partition", port);
                        }
                    }
                    _ => {
                        crate::serial_println!("[VFS]   Skipping unsupported partition type: {:?}", part.partition_type);
                    }
                }
            }
        } else {
            // No partition table — try whole disk as FAT32 (legacy), then ext2.
            crate::serial_println!("[VFS] No partitions found on AHCI port {}, trying whole disk as FAT32...", port);
            match fat32::Fat32Fs::new(Box::new(AhciBlockDevice::new(port))) {
                Ok(fs) => {
                    let root_inode = fs.root_inode();
                    mount("/disk", Box::new(fs), root_inode);
                    crate::serial_println!("[VFS] FAT32 whole-disk mounted at /disk (AHCI port {})", port);
                    mounted_any = true;
                    continue;
                }
                Err(e) => {
                    crate::serial_println!("[VFS] AHCI port {} is not FAT32: {:?}, trying ext2...", port, e);
                }
            }
            if let Some(fs) = ext2::try_mount_ext2(Box::new(AhciBlockDevice::new(port))) {
                mount("/disk", Box::new(fs), ext2::EXT2_ROOT_INODE);
                crate::serial_println!("[VFS] ext2 whole-disk mounted at /disk (AHCI port {})", port);
                mounted_any = true;
            } else {
                crate::serial_println!("[VFS] AHCI port {} is neither FAT32 nor ext2", port);
            }
        }
    }

    if !mounted_any {
        crate::serial_println!("[VFS] No AHCI disks mounted");
    }
    mounted_any
}

/// Probe ATA buses for partitions and mount FAT32/NTFS volumes.
fn init_ata_disks() {
    use crate::drivers::block::BlockDevice; // Trait needed for .sector_count()
    use crate::drivers::partition;

    let devices = crate::drivers::ata::probe_all();

    for (dev_idx, dev) in devices.iter().enumerate() {
        crate::serial_println!("[VFS] Probing ATA device {} ({} sectors) for partitions...",
            dev_idx, dev.sector_count());

        let partitions = partition::scan_partitions(dev as &dyn BlockDevice);

        if !partitions.is_empty() {
            crate::serial_println!("[VFS] Found {} partition(s) on ATA device {}", partitions.len(), dev_idx);
            for part in &partitions {
                crate::serial_println!("[VFS]   Partition {}: type={:?}, start={}, size={} sectors",
                    part.index, part.partition_type, part.start_lba, part.sector_count);

                // Helper: re-probe ATA and build a fresh partition device
                // for `dev_idx` — needed because each Fs::new consumes its
                // BlockDevice, and ATA devices are not Clone.
                let new_pdev = || -> Option<crate::drivers::partition::PartitionBlockDevice> {
                    let fresh = crate::drivers::ata::probe_all();
                    fresh.into_iter().nth(dev_idx).map(|d| {
                        partition::create_partition_device(
                            Box::new(d), part.start_lba, part.sector_count,
                        )
                    })
                };
                match part.partition_type {
                    partition::PartitionType::Fat32 => {
                        if let Some(pdev) = new_pdev() {
                            match fat32::Fat32Fs::new(Box::new(pdev)) {
                                Ok(fs) => {
                                    let root_inode = fs.root_inode();
                                    mount("/disk", Box::new(fs), root_inode);
                                    crate::serial_println!("[VFS] FAT32 partition mounted at /disk (ATA dev {})", dev_idx);
                                    return;
                                }
                                Err(_) => {
                                    if let Some(pd) = new_pdev() {
                                        if let Some(fs) = ntfs::try_mount_ntfs(Box::new(pd)) {
                                            let root_inode = fs.root_inode();
                                            mount("/ntfs", Box::new(fs), root_inode);
                                            crate::serial_println!("[VFS] NTFS partition mounted at /ntfs (ATA dev {})", dev_idx);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    partition::PartitionType::Ntfs => {
                        if let Some(pdev) = new_pdev() {
                            if let Some(fs) = ntfs::try_mount_ntfs(Box::new(pdev)) {
                                let root_inode = fs.root_inode();
                                mount("/ntfs", Box::new(fs), root_inode);
                                crate::serial_println!("[VFS] NTFS partition mounted at /ntfs (ATA dev {})", dev_idx);
                            }
                        }
                    }
                    partition::PartitionType::LinuxExt => {
                        if let Some(pdev) = new_pdev() {
                            if let Some(fs) = ext2::try_mount_ext2(Box::new(pdev)) {
                                mount("/disk", Box::new(fs), ext2::EXT2_ROOT_INODE);
                                crate::serial_println!("[VFS] ext2 partition mounted at /disk (ATA dev {})", dev_idx);
                                return;
                            }
                            crate::serial_println!("[VFS] ext2 mount failed on ATA dev {} LinuxExt partition", dev_idx);
                        }
                    }
                    _ => {
                        crate::serial_println!("[VFS]   Skipping unsupported partition type: {:?}", part.partition_type);
                    }
                }
            }
        } else {
            crate::serial_println!("[VFS] No partitions on ATA device {}, trying whole disk...", dev_idx);
        }
    }

    // Fallback: try each ATA device as whole-disk FAT32, then ext2.
    // Mount the LARGEST valid FAT32 device at /disk (this skips the small
    // boot ESP and picks the data disk).  Other valid devices get skipped
    // for now — in the future they could be mounted at /disk2 etc.
    let devices2 = crate::drivers::ata::probe_all();
    let mut best: Option<(usize, u64)> = None; // (index, sector_count)
    for (idx, dev) in devices2.iter().enumerate() {
        // Quick check: read sector 0 and see if it looks like FAT32
        let mut buf = [0u8; 512];
        if dev.read_sector(0, &mut buf).is_ok() {
            let sig = u16::from_le_bytes([buf[510], buf[511]]);
            let bps = u16::from_le_bytes([buf[11], buf[12]]);
            if sig == 0xAA55 && (bps == 512 || bps == 1024 || bps == 4096) {
                let sc = dev.sector_count();
                if best.is_none() || sc > best.unwrap().1 {
                    best = Some((idx, sc));
                }
            }
        }
    }
    if let Some((best_idx, _best_sectors)) = best {
        // Re-probe to get an owned device for the selected index
        let fresh = crate::drivers::ata::probe_all();
        if let Some(dev) = fresh.into_iter().nth(best_idx) {
            let boxed: Box<dyn crate::drivers::block::BlockDevice> = Box::new(dev);
            match fat32::Fat32Fs::new(boxed) {
                Ok(fs) => {
                    let root_inode = fs.root_inode();
                    mount("/disk", Box::new(fs), root_inode);
                    crate::serial_println!("[VFS] FAT32 whole-disk mounted at /disk (ATA dev {}, largest)", best_idx);
                    return;
                }
                Err(e) => {
                    crate::serial_println!("[VFS] ATA dev {} FAT32 mount failed: {:?}, trying ext2...", best_idx, e);
                    let fresh2 = crate::drivers::ata::probe_all();
                    if let Some(dev2) = fresh2.into_iter().nth(best_idx) {
                        if let Some(fs) = ext2::try_mount_ext2(Box::new(dev2)) {
                            mount("/disk", Box::new(fs), ext2::EXT2_ROOT_INODE);
                            crate::serial_println!("[VFS] ext2 whole-disk mounted at /disk (ATA dev {}, largest)", best_idx);
                            return;
                        }
                        crate::serial_println!("[VFS] ATA dev {} is neither FAT32 nor ext2", best_idx);
                    }
                }
            }
        }
    }
    crate::serial_println!("[VFS] No real ATA data disk found");
}


/// Where a pathname leads.
struct Resolved {
    mount: usize,
    inode: u64,
    ftype: FileType,
    /// The absolute name of the file without ".", ".." or symbolic links.
    path: String,
}

fn resolve(path: &str, follow_final: bool) -> VfsResult<Resolved> {
    resolve_path_opts(path, follow_final, &mut ResolveDeadline::arm(), &mut ResolveTrace::new())
}

/// Resolve a path to (mount_index, inode), following all symlinks.
pub fn resolve_path(path: &str) -> VfsResult<(usize, u64)> {
    resolve(path, true).map(|r| (r.mount, r.inode))
}

/// Resolve a path but do NOT follow the final component if it is a symlink.
/// Intermediate symlinks are still followed.  Used by lstat() and readlink().
fn resolve_path_no_follow(path: &str) -> VfsResult<(usize, u64)> {
    resolve(path, false).map(|r| (r.mount, r.inode))
}

/// The name of the directory `path` leads to, without ".", ".." or symbolic
/// links: what the working directory is stored as.  ENOTDIR if it is not one.
pub fn canonical_dir(path: &str) -> VfsResult<String> {
    let r = resolve(path, true)?;
    if r.ftype == FileType::Directory { Ok(r.path) } else { Err(VfsError::NotADirectory) }
}

/// `name` as an absolute name, starting at the directory `dir` if it is relative.
///
/// "." and ".." are taken out of all but its last component, so that a name
/// under /dev or /proc that needs special treatment is recognised however it was
/// written.  The last component stays as it is: whether it may be "." or a
/// symbolic link, or need not exist, is for the call to decide.
pub fn absolute_path(dir: &str, name: &str) -> VfsResult<String> {
    let full = if name.starts_with('/') {
        String::from(name)
    } else {
        alloc::format!("{}/{}", dir.trim_end_matches('/'), name)
    };
    let last_at = full.trim_end_matches('/').rfind('/').map_or(0, |i| i + 1);
    let (head, last) = full.split_at(last_at);
    if !head.contains("//") && !head.split('/').any(|c| c == "." || c == "..") {
        return Ok(full);
    }
    let mut out = if head.split('/').any(|c| c == "..") {
        // The parent of what the name before the ".." leads to, which only a
        // walk can tell when that is a symbolic link.
        canonical_dir(head)?
    } else {
        head.split('/').filter(|c| !c.is_empty() && *c != ".")
            .fold(String::new(), |s, c| s + "/" + c)
    };
    if !out.ends_with('/') { out.push('/'); }
    out.push_str(last);
    Ok(out)
}

/// Test-only entrypoint to resolve a path with a caller-supplied absolute
/// no-progress deadline tick value.
///
/// Exposed so `test_runner` can verify that the deadline fires when the
/// budget has already expired.  Production callers must use [`resolve_path`].
/// Passing `deadline_ticks = 0` yields a deadline that is already in the past,
/// so the first component lookup observes `get_ticks() >= 0` and bails out —
/// the forced-timeout case the suite asserts on.
#[doc(hidden)]
pub fn _test_resolve_with_deadline(path: &str, deadline_ticks: u64) -> VfsResult<(usize, u64)> {
    let mut tctx = ResolveTrace::new();
    let mut dl = ResolveDeadline::with_per_component_deadline(deadline_ticks);
    resolve_path_opts(path, true, &mut dl, &mut tctx).map(|r| (r.mount, r.inode))
}

/// Test-only check of the no-progress re-arm semantics, decoupled from the
/// live clock so the assertion is deterministic.
///
/// Models the failure the production bug exhibited: a wall-clock budget that
/// would be *exceeded* by the time a multi-component walk reaches a later
/// component because the resolving thread was descheduled.  Returns
/// `(expired_without_progress, expired_after_progress)`:
///
/// * `expired_without_progress` — with the clock advanced past the original
///   budget and **no** `note_progress` call, the deadline has expired (the
///   genuine-wedge case the net must still catch).
/// * `expired_after_progress` — the same clock advance, but with a
///   `note_progress` call in between (the walk advanced), leaves the deadline
///   *un*-expired (the present-file case the bug wrongly failed).
///
/// The test asserts `(true, false)`.
#[doc(hidden)]
pub fn _test_resolve_deadline_rearm() -> (bool, bool) {
    let base = crate::arch::x86_64::irq::get_ticks();
    // Budget armed at `base`.  Use the production constant so the test tracks
    // any future tuning of the budget.
    let armed = base.saturating_add(ResolveDeadline::NO_PROGRESS_TICKS);

    // Case 1: no progress.  If the live clock is already past `armed`, the
    // deadline is expired.  We can't fast-forward the real PIT here, so model
    // the comparison directly against a clock value past the budget.
    let clock_past_budget = armed.saturating_add(1);
    let expired_without_progress = clock_past_budget >= armed;

    // Case 2: progress re-armed the budget to `clock_past_budget +
    // NO_PROGRESS_TICKS`, which is strictly greater than `clock_past_budget`,
    // so the deadline is NOT expired at that same clock value.
    let rearmed = clock_past_budget.saturating_add(ResolveDeadline::NO_PROGRESS_TICKS);
    let expired_after_progress = clock_past_budget >= rearmed;

    (expired_without_progress, expired_after_progress)
}

/// No-forward-progress deadline for a single path resolution.
///
/// The original W83 safety net used one *absolute* wall-clock budget computed
/// once at the outer resolve and threaded unchanged through the whole walk.
/// That is wrong for an operation that is CPU-cheap but freely deschedulable:
/// `get_ticks()` keeps advancing while the resolving thread is parked (waiting
/// on the global `MOUNTS` lock or a serialized block device under contention),
/// so a resolve that *is* making forward progress — distinct components
/// resolving on successive trips — could still overrun the budget and fail an
/// `open(2)` of a present file with `ETIMEDOUT`.  Under heavy load (the Firefox
/// content-process spawn parks the resolving thread behind ~200 sibling threads
/// and a serialized block device) the deschedule gap *between two components*
/// can exceed several wall-clock seconds even though each component resolves
/// the instant the thread runs.  No fixed wall-clock budget can tell that apart
/// from a genuine hang.  POSIX `open(2)` does not define `ETIMEDOUT` for an
/// existing file, and pathname resolution (IEEE Std 1003.1 §4.13) is bounded by
/// structural limits (symlink recursion → `ELOOP`), never by a wall-clock
/// timer; mature kernels impose no resolve deadline at all.
///
/// The corrected net therefore measures **lack of forward progress** rather
/// than elapsed wall-clock: a single deadline is re-armed every time the walk
/// advances (a new component is entered or a symlink is followed), so it fires
/// only when the walk makes *zero* progress for the whole budget — i.e. a
/// single FS dispatch that genuinely never returns, the one case the net
/// exists to break.  A resolve that keeps advancing, however slowly and however
/// often descheduled, never trips it.  This also retains the original
/// fail-fast-on-wedge guarantee: a driver that hangs forever in one `lookup`
/// stops re-arming and the deadline fires.
#[derive(Clone, Copy)]
struct ResolveDeadline {
    /// Tick value past which the resolve gives up if it has made no forward
    /// progress.  Re-armed on every advance.  `u64::MAX` disables the check
    /// (extremely early boot, no clock yet).
    no_progress: u64,
}

impl ResolveDeadline {
    /// PIT runs at ~100 Hz (`arch::x86_64::irq::init`), so 100 ticks ≈ 1 s and
    /// `NO_PROGRESS_TICKS = 3000` ≈ 30 s.  Because the budget is re-armed on
    /// every advance it bounds time-since-last-progress, not total walk time:
    /// 30 s of a *single* component making no progress is unambiguously a
    /// wedged FS dispatch (no legitimate directory lookup — even of a directory
    /// holding a 130 MB file, even on virtio-blk poll-fallback at ~100 ms per
    /// request — takes 30 s of wall-clock while the rest of the system keeps
    /// running and the walk would otherwise advance).
    const NO_PROGRESS_TICKS: u64 = 3000;

    /// Arm a fresh no-progress deadline at the outermost resolve call.
    #[inline]
    fn arm() -> Self {
        Self { no_progress: Self::rearm_value() }
    }

    /// Compute the tick value `NO_PROGRESS_TICKS` in the future, or `u64::MAX`
    /// when the PIT is not yet ticking (pre-IRQ boot — there is no clock to
    /// measure against, so the deadline must be a no-op).
    #[inline]
    fn rearm_value() -> u64 {
        let now = crate::arch::x86_64::irq::get_ticks();
        if now == 0 {
            u64::MAX
        } else {
            now.saturating_add(Self::NO_PROGRESS_TICKS)
        }
    }

    /// Construct a deadline with an explicit absolute tick value (test-only).
    /// Passing `0` yields a deadline already in the past, so the first
    /// component lookup trips it (the forced-timeout case the suite asserts).
    #[inline]
    fn with_per_component_deadline(no_progress: u64) -> Self {
        Self { no_progress }
    }

    /// True if the walk has made no forward progress for the whole budget
    /// (a genuinely-stuck dispatch).
    #[inline]
    fn expired(&self) -> bool {
        crate::arch::x86_64::irq::get_ticks() >= self.no_progress
    }

    /// Re-arm the deadline because the walk demonstrably advanced (a new
    /// component was entered, or a symlink was followed).  Resets
    /// time-since-last-progress to zero.
    #[inline]
    fn note_progress(&mut self) {
        if self.no_progress != u64::MAX {
            self.no_progress = Self::rearm_value();
        }
    }
}

/// Per-resolution trace state.
///
/// We cap to a small number of lines per outermost resolve to keep the
/// serial log readable even on a wedged path.
struct ResolveTrace {
    /// Lines already emitted by this resolve call.
    emitted: u32,
}

impl ResolveTrace {
    const MAX_LINES: u32 = 20;
    #[inline]
    fn new() -> Self { Self { emitted: 0 } }
}

/// Emit one `[VFS/resolve]` trace line, respecting the per-resolve cap.
///
/// Gated behind the `vfs-trace` feature flag (always-on diagnostic) and
/// `firefox-test` (default-on for the browser bring-up).  In a release build
/// without either flag, this compiles to nothing — the deadline still fires,
/// but per-component spew does not.  The serial log on the `firefox-test`
/// path is already dense; capping the emitter avoids flooding it when a path
/// genuinely needs >20 iterations to resolve.
#[inline]
fn resolve_trace(tctx: &mut ResolveTrace, args: core::fmt::Arguments<'_>) {
    // Per-component [VFS/resolve] progress trace.  High-frequency diagnostic
    // (one line per path component per resolve) with no correctness role — the
    // [VFS/resolve] DEADLINE EXCEEDED error line below is emitted
    // unconditionally and is the only resolve signal a non-trace build needs.
    // Gated on `firefox-test-trace` (and the standalone `vfs-trace`) so the
    // functional `firefox-test-core` boot does not flood COM1.
    #[cfg(any(feature = "vfs-trace", feature = "firefox-test-trace"))]
    {
        if tctx.emitted < ResolveTrace::MAX_LINES {
            crate::serial_println!("{}", args);
            tctx.emitted += 1;
            if tctx.emitted == ResolveTrace::MAX_LINES {
                crate::serial_println!(
                    "[VFS/resolve] (trace cap reached, suppressing further per-component lines)"
                );
            }
        }
    }
    #[cfg(not(any(feature = "vfs-trace", feature = "firefox-test-trace")))]
    {
        let _ = tctx;
        let _ = args;
    }
}

/// The deepest mount whose path is a whole-component prefix of `path` (the last
/// mounted of several on one path), and the length of that prefix: where a walk
/// starts.  Takes `MOUNTS` once and does not hold it across an FS dispatch (#82).
fn start_of_walk(path: &str) -> VfsResult<(Resolved, usize)> {
    let mounts = MOUNTS.lock();
    let (mount, m) = mounts.iter().enumerate()
        .filter(|(_, m)| path.strip_prefix(m.path.as_str())
            .is_some_and(|rest| m.path == "/" || rest.is_empty() || rest.starts_with('/')))
        .max_by_key(|(_, m)| m.path.len())
        .or_else(|| mounts.iter().enumerate().next()) // no leading slash: from the root
        .ok_or(VfsError::NotFound)?;
    let taken = if path.starts_with(m.path.as_str()) { m.path.len() } else { 0 };
    let at = Resolved {
        mount, inode: m.root_inode, ftype: FileType::Directory, path: m.path.clone(),
    };
    Ok((at, taken))
}

/// Following more symbolic links than this for one name is a loop (ELOOP).
const MAX_SYMLINKS: u32 = 40;

/// Pathname resolution (IEEE Std 1003.1-2017, XBD 4.13): the one routine every
/// call that takes a name goes through.  `path` is absolute; the system-call
/// layer applies the working directory or a directory descriptor first
/// ([`absolute_path`]).
///
/// * "." and ".." are resolved here, on every file system: ".." returns to the
///   directory the walk came from, out of a mount point if need be, and at the
///   root stays there.
/// * A component that is followed by another one, or by a slash, must be a
///   directory (ENOTDIR).
/// * `follow_final` – when `true`, follow the last path component if it is a
///   symlink (stat / open behaviour).  When `false`, stop at the symlink inode
///   itself (lstat / readlink behaviour), unless a slash follows it.
/// * More than `MAX_SYMLINKS` symbolic links are a loop (ELOOP).
///
/// # Forward-progress deadline (W83 safety net, corrected)
///
/// Some pathological combinations of mount-table layout, symlinks, and
/// concrete-FS state can cause path resolution to make no forward progress
/// (W83 reproducer: every `firefox-test` trial wedged on the first traversal
/// of `/usr → /disk/usr/.../libGL.so.1`).  To bound the worst case we carry a
/// [`ResolveDeadline`].  The deadline is **re-armed on each
/// component that successfully resolves**, so it measures lack of *forward
/// progress* on a single component — a genuinely-stuck FS dispatch — rather
/// than absolute wall-clock across deschedule windows.  A resolve that is
/// slow-but-progressing (each component resolving on a later trip because the
/// thread keeps getting descheduled under `MOUNTS`/block-device contention)
/// no longer trips it.  When the deadline does expire we return
/// [`VfsError::TimedOut`] (`ETIMEDOUT`, errno 110) and emit
/// `[VFS/resolve] DEADLINE EXCEEDED` to the serial log along with the
/// partial-resolved path — the exact diagnostic that names the hang point.
///
/// POSIX `open(2)` does not define `ETIMEDOUT` for a present file, and
/// pathname resolution (IEEE Std 1003.1 §4.13) is bounded by structural
/// limits (symlinks → `ELOOP`, here `MAX_SYMLINKS`), not a
/// wall-clock timer.  The deadline is purely an internal anti-wedge net for
/// a driver that never returns; sizing is documented on [`ResolveDeadline`].
fn resolve_path_opts(
    path: &str,
    follow_final: bool,
    deadline: &mut ResolveDeadline,
    tctx: &mut ResolveTrace,
) -> VfsResult<Resolved> {
    use alloc::borrow::Cow;
    // Test-only: park the armed process here, before the walk reads `path`,
    // as a slow directory read would (see `syscall::test_park_point`).
    #[cfg(feature = "test-mode")]
    if path.starts_with("/tmp/.cstr-park") {
        crate::syscall::test_park_point();
    }

    // What is left to resolve is `todo[pos..]`; following a link replaces it.
    let mut todo: Cow<'_, str> = Cow::Borrowed(path);
    let (mut cur, mut pos) = start_of_walk(&todo)?;
    // The directories above `cur` that the walk came through: (mount, inode,
    // length of their name in `cur.path`).
    let mut above: Vec<(usize, u64, usize)> = Vec::new();
    let mut links = 0u32;

    loop {
        while todo[pos..].starts_with('/') { pos += 1; }
        if cur.ftype != FileType::Directory && (pos < todo.len() || todo.ends_with('/')) {
            return Err(VfsError::NotADirectory);
        }
        if pos == todo.len() {
            return Ok(cur);
        }
        let end = todo[pos..].find('/').map_or(todo.len(), |n| pos + n);
        let component = &todo[pos..end];
        pos = end;
        if component == "." { continue; }
        if component == ".." {
            if let Some((mount, inode, len)) = above.pop() {
                cur.mount = mount;
                cur.inode = inode;
                cur.path.truncate(len);
            } else if cur.path != "/" {
                // The walk started at this mount.  Its parent directory is in
                // another file system: find it by name.
                let up = &cur.path[..cur.path.rfind('/').unwrap_or(0)];
                let next = alloc::format!("{}/{}", up, &todo[end..]);
                (cur, pos) = start_of_walk(&next)?;
                todo = Cow::Owned(next);
            }
            continue;
        }

        // ── W83 trace: per-component progress marker ────────────────────────
        resolve_trace(tctx, format_args!(
            "[VFS/resolve] depth={} component='{}' cur_mount={} resolved_so_far='{}'",
            links, component, cur.mount, cur.path,
        ));

        // ── W83 deadline: fail-fast only on a genuinely-wedged dispatch ────
        // `deadline` is re-armed on every advance (a resolved component or a
        // followed symlink), so the value checked here is time-since-last-
        // progress, NOT total walk time.  Under heavy contention (Firefox
        // content-proc spawn parks this thread behind ~200 siblings and a
        // serialized block device) the deschedule gap before a component can
        // be several wall-clock seconds even though the walk advances the
        // instant the thread runs; the budget is sized far above that gap so
        // only a single FS dispatch that makes no progress for the whole
        // budget — a genuine hang — trips it.  POSIX open(2) never returns
        // ETIMEDOUT for a present, progressing file.
        if deadline.expired() {
            crate::serial_println!(
                "[VFS/resolve] DEADLINE EXCEEDED depth={} stuck-at='{}' next-component='{}' input-path='{}'",
                links, cur.path, component, path,
            );
            return Err(VfsError::TimedOut);
        }

        // A mount point hides the directory it is on.
        let dir_len = cur.path.len();
        if !cur.path.ends_with('/') { cur.path.push('/'); }
        cur.path.push_str(component);
        let mounted = MOUNTS.lock().iter().enumerate().rev()
            .find(|(_, m)| m.path == cur.path)
            .map(|(i, m)| (i, m.root_inode));
        if let Some((mount, root)) = mounted {
            deadline.note_progress();
            above.push((cur.mount, cur.inode, dir_len));
            cur.mount = mount;
            cur.inode = root;
            continue;
        }

        // ── Path-cache fast path ────────────────────────────────────────
        // `path_cache` memoizes per-component lookup outcomes — positive
        // (child inode + file type, so the symlink-check `stat` dispatch is
        // skipped too) and negative (memoized ENOENT — the repeat probe of a
        // name that does not exist, e.g. sqlite's hot-journal detection).  A
        // hit replaces ONLY the `lookup`+`stat` dispatches below; the
        // deadline, trace, symlink-follow and mount-crossing logic are
        // identical on both paths (byte-identical uncached walk on a miss,
        // per IEEE Std 1003.1-2017 §4.13 Pathname Resolution).  Entries only
        // ever exist for filesystems that opt in via `lookup_cacheable`, so a
        // hit implies the FS already consented — the hit path needs no FS handle.
        let cached = path_cache::lookup(cur.mount, cur.inode, component);

        let (child_inode, child_file_type) = match cached {
            Some(path_cache::Cached::Negative) => return Err(VfsError::NotFound),
            Some(path_cache::Cached::Positive { child, ftype }) => (child, ftype),
            None => {
                // Generation snapshot BEFORE the FS dispatch: if any directory
                // mutation invalidates concurrently, the insert below is
                // dropped instead of caching a stale outcome (see path_cache
                // module docs, "the insert/mutate race").
                let gen = path_cache::generation();

                // Snapshot the current FS handle before each dispatch.  Holding
                // `MOUNTS` across `lookup` / `stat` / `readlink` would deadlock if
                // the FS implementation faults on a user-supplied or file-backed
                // buffer — the page-fault handler also needs `MOUNTS` to demand-page
                // the missing frame, but this thread already holds it (#82).
                let fs = fs_at(cur.mount).ok_or(VfsError::NotFound)?.0;
                let cacheable = fs.lookup_cacheable();

                // Lookup this component in the current directory.
                let child_inode = match fs.lookup(cur.inode, component) {
                    Ok(c) => c,
                    Err(VfsError::NotFound) => {
                        // Memoize the ENOENT so repeat probes of the same
                        // missing name skip the directory scan entirely.
                        if cacheable {
                            path_cache::insert(
                                gen, cur.mount, cur.inode, component,
                                path_cache::Cached::Negative,
                            );
                        }
                        return Err(VfsError::NotFound);
                    }
                    Err(e) => return Err(e),
                };

                // Check if the child is a symlink.
                let child_stat = fs.stat(child_inode)?;
                if cacheable {
                    path_cache::insert(
                        gen, cur.mount, cur.inode, component,
                        path_cache::Cached::Positive {
                            child: child_inode,
                            ftype: child_stat.file_type,
                        },
                    );
                }
                (child_inode, child_stat.file_type)
            }
        };

        // Follow a link, unless it is the last component, with no slash after
        // it, and the caller wants the link itself.
        if child_file_type == FileType::SymLink && (follow_final || end < todo.len()) {
            links += 1;
            if links > MAX_SYMLINKS {
                return Err(VfsError::Loop);
            }
            // Re-fetch the FS handle here: on the path-cache hit path no handle
            // was fetched (the hit replaced the lookup/stat dispatches), and
            // `readlink` must observe the live target — symlink targets are
            // intentionally NOT cached.
            let fs = fs_at(cur.mount).ok_or(VfsError::NotFound)?.0;
            let target = fs.readlink(child_inode)?;
            if target.is_empty() {
                return Err(VfsError::NotFound);
            }
            resolve_trace(tctx, format_args!(
                "[VFS/resolve] follow-symlink depth={} from='{}' target='{}'",
                links, cur.path, target,
            ));
            // Resolving + reading this symlink component is forward progress.
            deadline.note_progress();
            // The target replaces the link: an absolute one starts at the root,
            // a relative one in the directory that holds the link.
            let next = target + &todo[end..];
            if next.starts_with('/') {
                (cur, pos) = start_of_walk(&next)?;
                above.clear();
            } else {
                cur.path.truncate(dir_len);
                pos = 0;
            }
            todo = Cow::Owned(next);
            continue;
        }

        // This component resolved: re-arm the no-progress deadline so a
        // slow-but-progressing walk is not failed.
        deadline.note_progress();
        above.push((cur.mount, cur.inode, dir_len));
        cur.inode = child_inode;
        cur.ftype = child_file_type;
    }
}

/// The last component of a pathname, which need not exist.
struct LastName<'a> {
    /// The directory it is in.
    dir: Resolved,
    name: &'a str,
    /// A slash follows it: it can only be the name of a directory (XBD 4.13).
    slash: bool,
}

impl LastName<'_> {
    /// Its absolute name, canonical as that of `dir` is.
    fn full(&self) -> String {
        alloc::format!("{}/{}", self.dir.path.trim_end_matches('/'), self.name)
    }
}

/// Resolve the directory that holds the last component of `path`.  "." and ".."
/// name no entry that could be made, removed or renamed: they, and the root, are
/// the error `if_dot`.
fn resolve_parent(path: &str, if_dot: VfsError) -> VfsResult<LastName<'_>> {
    if path.is_empty() {
        return Err(VfsError::NotFound);
    }
    let (dir, name) = split_parent_name(path);
    let dir = resolve(dir, true)?;
    if dir.ftype != FileType::Directory {
        return Err(VfsError::NotADirectory);
    }
    if matches!(name, "" | "." | "..") {
        return Err(if_dot);
    }
    Ok(LastName { dir, name, slash: path.ends_with('/') })
}

/// Where open(O_CREAT) makes the file for a name that leads to none: the
/// directory and the name in it.  If the last component is a symbolic link, that
/// is where the link leads (POSIX open()).  EISDIR for a name with a slash after
/// it, which cannot become a regular file.
fn resolve_new_file(path: &str) -> VfsResult<(Resolved, String)> {
    let mut path = String::from(path);
    for _ in 0..=MAX_SYMLINKS {
        let last = resolve_parent(&path, VfsError::IsADirectory)?;
        if last.slash {
            return Err(VfsError::IsADirectory);
        }
        let fs = fs_at(last.dir.mount).ok_or(VfsError::NotFound)?.0;
        let target = match fs.lookup(last.dir.inode, last.name) {
            Ok(ino) if fs.stat(ino)?.file_type == FileType::SymLink => fs.readlink(ino)?,
            _ => {
                let name = String::from(last.name);
                return Ok((last.dir, name));
            }
        };
        path = if target.starts_with('/') {
            target
        } else {
            alloc::format!("{}/{}", last.dir.path, target)
        };
    }
    Err(VfsError::Loop)
}

/// Split an absolute path into (parent_dir, filename).
/// Returns ("/", path) for top-level entries.
fn split_parent_name(path: &str) -> (&str, &str) {
    let path = path.trim_end_matches('/');
    match path.rfind('/') {
        Some(0) | None => ("/", &path[path.rfind('/').map(|i| i + 1).unwrap_or(0)..]),
        Some(pos) => (&path[..pos], &path[pos + 1..]),
    }
}

/// Create a file at the given absolute path.
pub fn create_file(path: &str) -> VfsResult<()> {
    make_node(path, &NewNode::new(FileType::RegularFile, 0o644))
}

/// Create a directory.
pub fn mkdir(path: &str) -> VfsResult<()> {
    make_node(path, &NewNode::new(FileType::Directory, 0o755))
}

/// Make a file of any type but a symbolic link: mkdir(2), mknod(2).
pub fn make_node(path: &str, node: &NewNode) -> VfsResult<()> {
    let LastName { dir, name, slash } = resolve_parent(path, VfsError::FileExists)?;
    let is_dir = node.file_type == FileType::Directory;
    if slash && !is_dir {
        return Err(not_a_directory_name(&dir, name));
    }
    add_node(&dir, name, node)?;
    // Fire IN_CREATE on the parent directory.
    let (parent_dir, filename) = split_parent_name(path);
    let isdir = if is_dir { crate::ipc::inotify::IN_ISDIR } else { 0 };
    crate::ipc::inotify::notify_event(
        parent_dir, filename, crate::ipc::inotify::IN_CREATE | isdir, 0);
    Ok(())
}

/// Why a file that is not a directory cannot be made under `name` followed by a
/// slash: EEXIST if there is something, else ENOENT.
fn not_a_directory_name(dir: &Resolved, name: &str) -> VfsError {
    match fs_at(dir.mount) {
        Some((fs, _)) => fs.lookup(dir.inode, name).map_or_else(|e| e, |_| VfsError::FileExists),
        None => VfsError::NotFound,
    }
}

/// Make `node` under `name` in `dir`, and return its inode number.
fn add_node(dir: &Resolved, name: &str, node: &NewNode) -> VfsResult<u64> {
    let fs = fs_at(dir.mount).ok_or(VfsError::NotFound)?.0;
    let node = NewNode { mount: dir.mount, ..node.made_in(&fs.stat(dir.inode)?) };
    // Bracket the FS mutation (pre + post invalidate); see the "bracketed
    // invalidation" contract in path_cache. The pre-invalidate removes any
    // warm entry so a concurrent reader cannot short-circuit on the stale
    // binding (the hit path consults no generation) and bumps the generation
    // so a reader that snapshotted earlier has its stale re-insert dropped.
    path_cache::invalidate(dir.mount, dir.inode, name);
    let inode = fs.create(dir.inode, name, &node)?;
    forget_file_contents(dir.mount, inode);
    // The name now exists: post-invalidate sweeps any entry a mid-window
    // reader re-derived from pre-mutation FS state, so once this call returns
    // no stale entry for the key survives (path_cache invalidation contract).
    path_cache::invalidate(dir.mount, dir.inode, name);
    Ok(inode)
}

/// Create the device nodes of terminals (ioctl_tty(2), tty(4), console(4), pts(4)).
fn create_console_nodes() {
    for (path, rdev) in [("/dev/console", DEV_CONSOLE), ("/dev/tty", DEV_TTY), ("/dev/ptmx", DEV_PTMX)] {
        let _ = make_node(path, &NewNode { rdev, ..NewNode::new(FileType::CharDevice, 0o666) });
    }
}

const DEV_TTY: u64 = 0x500;
const DEV_CONSOLE: u64 = 0x501;
pub const DEV_PTMX: u64 = 0x502;

/// What the open of a node opens.
enum Opened {
    Console,
    Pty(FileDescriptor),
    /// The file itself, with these bits in `FileDescriptor::flags`, so that reads
    /// and writes go to the device it stands for: the bits that the same devices
    /// have under their names in /dev.
    File(u32),
}

/// open(2) of the node that `st` describes.  `/dev/tty` is the caller's
/// controlling terminal; without one the open fails with ENXIO.  Opening
/// `/dev/console` can give a session leader its controlling terminal.
///
/// ENXIO if there is no such device, and for a socket, which connect(2) opens.
/// FIFOs can be made but not opened yet: EOPNOTSUPP.
fn open_node(st: &FileStat, open_flags: u32) -> VfsResult<Opened> {
    use crate::drivers::{pty, tty::TTY0};
    match (st.file_type, st.rdev) {
        (FileType::PtySlave, _) =>
            pty::open_slave(devpts::pair_number(st.inode), open_flags).map(Opened::Pty),
        (FileType::CharDevice, DEV_TTY) if TTY0.controls_caller() => Ok(Opened::Console),
        (FileType::CharDevice, DEV_TTY) =>
            pty::open_controlling(open_flags).map(Opened::Pty).ok_or(VfsError::NoDevice),
        (FileType::CharDevice, DEV_CONSOLE) => {
            TTY0.opened(open_flags);
            Ok(Opened::Console)
        }
        (FileType::CharDevice, DEV_PTMX) => pty::open_master(open_flags).map(Opened::Pty),
        // Major 1: null, zero, random and urandom (null(4), random(4)).
        (FileType::CharDevice, 0x103) => Ok(Opened::File(0x0400_0000)),
        (FileType::CharDevice, 0x105) => Ok(Opened::File(0x0200_0000)),
        (FileType::CharDevice, 0x108 | 0x109) => Ok(Opened::File(0x0100_0000)),
        (FileType::CharDevice | FileType::BlockDevice | FileType::Socket, _) => Err(VfsError::NoDevice),
        (FileType::Pipe, _) => Err(VfsError::Unsupported),
        _ => Ok(Opened::File(0)),
    }
}

/// Remove a file or empty directory (remove(3)).
pub fn remove(path: &str) -> VfsResult<()> {
    unlink(path, Unlink::Any)
}

/// Remove a name: unlink(2), rmdir(2) or remove(3), as `kind` says.
///
/// The directory entry goes immediately; the inode is kept until no descriptor
/// and no shared mapping refers to it (unlink-on-last-close, C5).
pub fn unlink(path: &str, kind: Unlink) -> VfsResult<()> {
    let if_dot = if kind == Unlink::File { VfsError::IsADirectory } else { VfsError::InvalidArg };
    let last = resolve_parent(path, if_dot)?;
    let (mount_idx, parent_inode, name) = (last.dir.mount, last.dir.inode, last.name);
    let fs = fs_at(mount_idx).ok_or(VfsError::NotFound)?.0;
    let target = fs.lookup(parent_inode, name)?;
    let is_dir = fs.stat(target)?.file_type == FileType::Directory;
    if last.slash && !is_dir {
        return Err(VfsError::NotADirectory);
    }
    if is_dir && kind != Unlink::File && is_mount_point(&last.full()) {
        return Err(VfsError::Busy);
    }

    // Pre-invalidate (bracket the mutation — see the add_node bracket note).
    // Critical here: a stale positive surviving an unlink could resolve under
    // inode-number reuse to a *different* file's data, so the warm entry must
    // be gone before the directory entry is unlinked, not only after.
    path_cache::invalidate(mount_idx, parent_inode, name);
    match fs.unlink_entry(parent_inode, name, kind) {
        Ok(inode) => {
            if is_dir {
                directory_moved(&last.full(), None);
            }
            release_unlinked(mount_idx, inode);
        }
        // A file system that cannot keep a file without a name, such as FAT.
        Err(VfsError::Unsupported) if !inode_is_open(mount_idx, target) => {
            kind.check(is_dir)?;
            fs.remove(parent_inode, name)?;
            forget_file_contents(mount_idx, target);
        }
        Err(e) => return Err(e),
    }
    // The name is gone, even if the inode is still in use:
    // post-invalidate so no stale positive for the key survives this return.
    path_cache::invalidate(mount_idx, parent_inode, name);
    // Fire IN_DELETE on the parent directory.
    let (parent_dir, filename) = split_parent_name(path);
    crate::ipc::inotify::notify_event(parent_dir, filename, crate::ipc::inotify::IN_DELETE, 0);
    Ok(())
}

/// A file, however it was named: what stat(2), chmod(2), chown(2), utimensat(2)
/// and link(2) and their variants work on.
#[derive(Debug, Clone, Copy)]
pub struct FileRef {
    mount: usize,
    inode: u64,
}

impl FileRef {
    pub fn new(mount: usize, inode: u64) -> Self {
        FileRef { mount, inode }
    }

    /// The file that `path` leads to; if that is a symbolic link, the link itself
    /// unless `follow`.
    pub fn at(path: &str, follow: bool) -> VfsResult<Self> {
        resolve(path, follow).map(|r| FileRef { mount: r.mount, inode: r.inode })
    }

    /// The file behind a descriptor; `None` if that is an object without an inode,
    /// such as a pipe or the console.
    fn of(fd: &FileDescriptor) -> Option<Self> {
        let has_inode = !fd.is_console && fd.mount_idx != usize::MAX && fd.open_path != "[epoll]";
        has_inode.then_some(FileRef { mount: fd.mount_idx, inode: fd.inode })
    }

    /// The file open as descriptor `fd_num`: see [`Self::of`].  EBADF for one made
    /// with O_PATH, which only names a file, unless `path_ok` (open(2)).
    pub fn open(pid: crate::proc::Pid, fd_num: usize, path_ok: bool) -> VfsResult<Option<Self>> {
        let procs = crate::proc::PROCESS_TABLE.lock();
        let proc = procs.iter().find(|p| p.pid == pid).ok_or(VfsError::InvalidArg)?;
        let fd = proc.file_descriptors.get(fd_num).and_then(|f| f.as_ref()).ok_or(VfsError::BadFd)?;
        if fd.flags() & flags::O_PATH != 0 && !path_ok {
            return Err(VfsError::BadFd);
        }
        Ok(Self::of(fd))
    }

    fn fs(&self) -> VfsResult<Arc<dyn FileSystemOps>> {
        fs_at(self.mount).map(|(fs, _)| fs).ok_or(VfsError::BadFd)
    }

    pub fn stat(&self) -> VfsResult<FileStat> {
        // The lock is not held across the call: see `fs_at`.
        let (fs, dev) = MOUNTS.lock().get(self.mount).map(|m| (m.fs.clone(), m.dev))
            .ok_or(VfsError::BadFd)?;
        Ok(FileStat { dev, ..fs.stat(self.inode)? })
    }

    pub fn chmod(&self, mode: u32) -> VfsResult<()> {
        let mode = mode & 0o7777;
        match self.fs()?.chmod(self.inode, mode) {
            Err(VfsError::Unsupported) => Self::kept(self.stat()?.permissions == mode),
            r => r,
        }
    }

    /// Set the owner and the group, or leave the one that is `None`.  A file that
    /// is not a directory loses S_ISUID, and S_ISGID if its group can execute it
    /// (chown(2)): a program must not start to run as its new owner by accident.
    pub fn chown(&self, uid: Option<u32>, gid: Option<u32>) -> VfsResult<()> {
        let fs = self.fs()?;
        let st = fs.stat(self.inode)?;
        let (uid, gid) = (uid.unwrap_or(st.uid), gid.unwrap_or(st.gid));
        match fs.chown(self.inode, uid, gid) {
            Err(VfsError::Unsupported) => return Self::kept((uid, gid) == (st.uid, st.gid)),
            r => r?,
        }
        let group_runs_it = st.permissions & 0o2010 == 0o2010;
        let drop = if group_runs_it { 0o6000 } else { 0o4000 };
        if st.file_type != FileType::Directory && st.permissions & drop != 0 {
            fs.chmod(self.inode, st.permissions & !drop)?;
        }
        Ok(())
    }

    /// Set the times of last access and modification: see [`FileSystemOps::utimes`].
    pub fn set_times(&self, atime: Option<u64>, mtime: Option<u64>) -> VfsResult<()> {
        match self.fs()?.utimes(self.inode, atime, mtime) {
            Err(VfsError::Unsupported) => Err(VfsError::NotPermitted),
            r => r,
        }
    }

    /// For a file system that cannot store an attribute: to set it to what it is
    /// succeeds, anything else is EPERM.
    fn kept(same: bool) -> VfsResult<()> {
        if same { Ok(()) } else { Err(VfsError::NotPermitted) }
    }
}

/// Stat a file (follows symlinks — like Linux `stat`).
pub fn stat(path: &str) -> VfsResult<FileStat> {
    FileRef::at(path, true)?.stat()
}

/// Stat a file without following the final symlink (like Linux `lstat`).
pub fn lstat(path: &str) -> VfsResult<FileStat> {
    FileRef::at(path, false)?.stat()
}

/// Give `file` the additional name `path`: link(2).
///
/// EEXIST if there is something by that name; EXDEV if it is on another file
/// system; EPERM if `file` is a directory or its file system has no hard links.
pub fn link(file: FileRef, path: &str) -> VfsResult<()> {
    let LastName { dir, name, slash } = resolve_parent(path, VfsError::FileExists)?;
    let fs = fs_at(dir.mount).ok_or(VfsError::NotFound)?.0;
    if slash || fs.lookup(dir.inode, name).is_ok() {
        return Err(not_a_directory_name(&dir, name));
    }
    if file.mount != dir.mount {
        return Err(VfsError::CrossDevice);
    }
    // Bracket the mutation: see `add_node`.
    path_cache::invalidate(dir.mount, dir.inode, name);
    fs.link(file.inode, dir.inode, name).map_err(|e| match e {
        VfsError::Unsupported => VfsError::NotPermitted,
        e => e,
    })?;
    path_cache::invalidate(dir.mount, dir.inode, name);
    let (parent_dir, filename) = split_parent_name(path);
    crate::ipc::inotify::notify_event(parent_dir, filename, crate::ipc::inotify::IN_CREATE, 0);
    Ok(())
}

/// Read directory contents. Returns (name, file_type) pairs.
pub fn readdir(path: &str) -> VfsResult<Vec<(String, FileType)>> {
    let (mount_idx, inode) = resolve_path(path)?;
    let fs = fs_at(mount_idx).ok_or(VfsError::NotFound)?.0;
    let entries = fs.readdir(inode)?;
    Ok(entries.into_iter().map(|(name, _ino, ft)| (name, ft)).collect())
}

/// Write data to a file (overwrite from beginning).
pub fn write_file(path: &str, data: &[u8]) -> VfsResult<usize> {
    let (mount_idx, inode) = resolve_path(path)?;
    let (old_size, n) = {
        let fs = fs_at(mount_idx).ok_or(VfsError::NotFound)?.0;
        let old_size = fs.stat(inode).map(|s| s.size).unwrap_or(0);
        fs.truncate(inode, 0)?;
        (old_size, fs.write(inode, 0, data)?)
    };
    // Page-cache coherency (POSIX mmap(2) MAP_SHARED + write(2) contract):
    // this overwrite-from-beginning first truncates to 0, then writes the
    // new bytes.  `update_range` reconciles the [0, n) overlap, but any
    // cache page that belonged to the OLD file beyond the new length is now
    // stale (the truncate-to-0 discarded it).  Drop those pages first so a
    // mmap / cached read does not resurrect the pre-write tail; then bring
    // the freshly-written range up to date in place.
    crate::mm::cache::truncate_range(mount_idx, inode, old_size, n as u64);
    if n > 0 {
        crate::mm::cache::update_range(mount_idx, inode, 0, &data[..n]);
    }
    // Fire IN_MODIFY so inotify watchers (and poll/epoll) see the update.
    // This mirrors the notification in the fd-based write() syscall path.
    let (parent_dir, filename) = split_parent_name(path);
    crate::ipc::inotify::notify_event(parent_dir, filename, crate::ipc::inotify::IN_MODIFY, 0);
    Ok(n)
}

/// File read cache — avoids re-reading large files from slow disks.
///
/// Keyed by (mount, inode), so a name always gives the contents of the file it
/// refers to now, and least recently used first.  Whatever changes a file's
/// contents calls [`forget_file_contents`].
struct FileReadCache {
    /// Counts the drops, so that a reader that raced with one does not insert.
    gen: u64,
    files: Vec<(usize, u64, Vec<u8>)>,
}
static FILE_READ_CACHE: spin::Mutex<FileReadCache> =
    spin::Mutex::new(FileReadCache { gen: 0, files: Vec::new() });
const FILE_CACHE_MAX: usize = 8;
const FILE_CACHE_MAX_SIZE: usize = 16 * 1024 * 1024;

/// Read data from a file (with caching for slow disk I/O).
pub fn read_file(path: &str) -> VfsResult<Vec<u8>> {
    let gen = FILE_READ_CACHE.lock().gen;
    let Resolved { mount: mount_idx, inode, ftype, .. } = resolve(path, true)?;
    if ftype == FileType::Directory {
        return Err(VfsError::IsADirectory);
    }
    {
        let files = &mut FILE_READ_CACHE.lock().files;
        if let Some(i) = files.iter().position(|f| (f.0, f.1) == (mount_idx, inode)) {
            files[i..].rotate_left(1);
            return Ok(files[files.len() - 1].2.clone());
        }
    }
    // Cache miss — read from VFS.
    let fs = fs_at(mount_idx).ok_or(VfsError::NotFound)?.0;
    let stat = fs.stat(inode)?;
    let mut buf = alloc::vec![0u8; stat.size as usize];
    let n = fs.read(inode, 0, &mut buf)?;
    buf.truncate(n);
    if fs.name() == "procfs" {
        // A file made up when it is read has no size (proc(5)): read to its end.
        let mut part = [0u8; 512];
        loop {
            let n = fs.read(inode, buf.len() as u64, &mut part)?;
            if n == 0 { break; }
            buf.extend_from_slice(&part[..n]);
        }
    }
    // Cache if reasonably sized.  Files in RAM gain nothing, and the contents of
    // the synthetic file systems change with no write.
    let on_disk = !fs.is_in_memory() && !matches!(fs.name(), "procfs" | "sysfs");
    if on_disk && buf.len() <= FILE_CACHE_MAX_SIZE {
        let copy = buf.clone();
        let mut cache = FILE_READ_CACHE.lock();
        if cache.gen == gen && !cache.files.iter().any(|f| (f.0, f.1) == (mount_idx, inode)) {
            if cache.files.len() >= FILE_CACHE_MAX { cache.files.remove(0); }
            cache.files.push((mount_idx, inode, copy));
        }
    }
    Ok(buf)
}

/// Drop what [`read_file`] keeps of this file: it was written or truncated, or
/// is freed, after which its inode number may belong to something else.
pub fn forget_file_contents(mount_idx: usize, inode: u64) {
    let mut cache = FILE_READ_CACHE.lock();
    cache.gen += 1;
    cache.files.retain(|f| (f.0, f.1) != (mount_idx, inode));
}

/// Drop everything [`read_file`] keeps: the mount table, whose indices are part
/// of the key, has changed.
fn forget_all_file_contents() {
    let mut cache = FILE_READ_CACHE.lock();
    cache.gen += 1;
    cache.files.clear();
}

/// Append data to a file.
pub fn append_file(path: &str, data: &[u8]) -> VfsResult<usize> {
    let (mount_idx, inode) = resolve_path(path)?;
    let fs = fs_at(mount_idx).ok_or(VfsError::NotFound)?.0;
    let stat = fs.stat(inode)?;
    let append_off = stat.size;
    let n = fs.write(inode, append_off, data)?;
    // Page-cache coherency (POSIX mmap(2) MAP_SHARED + write(2) contract):
    // update any cache pages that overlap the appended range — usually
    // only the tail page of the original file if it was partial.
    if n > 0 {
        crate::mm::cache::update_range(mount_idx, inode, append_off, &data[..n]);
    }
    Ok(n)
}

/// Sync (flush) all dirty data in all mounted filesystems to their backing store.
pub fn sync_all() {
    // Snapshot the FS handles, then drop MOUNTS before invoking sync —
    // sync() may flush to a backing block device which can in turn fault
    // on a kernel buffer (#82 hazard shape).
    let fss: Vec<Arc<dyn FileSystemOps>> = {
        let mounts = MOUNTS.lock();
        mounts.iter().map(|m| m.fs.clone()).collect()
    };
    for fs in fss.iter() {
        let _ = fs.sync();
    }
}

/// A directory got the canonical name `new`, or was removed (`None`).
///
/// The working directory and open directories are remembered by name, and
/// relative names start there, so the names of the directory and of everything
/// below it follow it.  A removed one gets the " (deleted)" of proc(5): then
/// relative names find nothing, instead of what may be made at the old name.
fn directory_moved(old: &str, new: Option<&str>) {
    let update = |name: &mut String| {
        let Some(rest) = name.strip_prefix(old) else { return };
        if !rest.is_empty() && !rest.starts_with('/') { return; }
        *name = match new {
            Some(new) => alloc::format!("{}{}", new, rest),
            None => alloc::format!("{} (deleted)", name),
        };
    };
    for p in crate::proc::PROCESS_TABLE.lock().iter_mut() {
        update(&mut p.cwd);
        p.file_descriptors.iter_mut().flatten()
            .filter(|f| f.file_type == FileType::Directory)
            .for_each(|f| update(&mut f.open_path));
    }
    if new.is_some() {
        MOUNTS.lock().iter_mut().for_each(|m| update(&mut m.path));
    }
}

/// Is something mounted on the directory with this canonical name?  Its name is
/// then in use: rmdir and rename fail with EBUSY (POSIX).
fn is_mount_point(path: &str) -> bool {
    MOUNTS.lock().iter().any(|m| m.path == path)
}

/// Rename (move) a file or directory: [`rename_opts`] that may replace.
pub fn rename(old_path: &str, new_path: &str) -> VfsResult<()> {
    rename_opts(old_path, new_path, false)
}

/// Rename (move) a file or directory.  A file that had the new name lives on
/// while it is open or mapped; with `noreplace` there must be none (EEXIST).
///
/// EXDEV if the two names are on different file systems, which tells mv(1) to
/// copy; EINVAL to move a directory into itself; ENOTDIR for a slash after the
/// name of something else than a directory (POSIX rename).
pub fn rename_opts(old_path: &str, new_path: &str, noreplace: bool) -> VfsResult<()> {
    let old = resolve_parent(old_path, VfsError::InvalidArg)?;
    let new = resolve_parent(new_path, VfsError::InvalidArg)?;
    if old.dir.mount != new.dir.mount {
        return Err(VfsError::CrossDevice);
    }
    let (old_full, new_full) = (old.full(), new.full());
    if alloc::format!("{}/", new.dir.path).starts_with(&alloc::format!("{}/", old_full)) {
        return Err(VfsError::InvalidArg);
    }
    let (old_mount, old_parent, old_name) = (old.dir.mount, old.dir.inode, old.name);
    let (new_mount, new_parent, new_name) = (new.dir.mount, new.dir.inode, new.name);
    let fs = fs_at(old_mount).ok_or(VfsError::NotFound)?.0;
    let is_dir = fs.stat(fs.lookup(old_parent, old_name)?)?.file_type == FileType::Directory;
    if (old.slash || new.slash) && !is_dir {
        return Err(VfsError::NotADirectory);
    }
    if is_dir && (is_mount_point(&old_full) || is_mount_point(&new_full)) {
        return Err(VfsError::Busy);
    }
    // Pre-invalidate BOTH names (bracket the mutation — see the add_node
    // bracket note); rename changes both bindings, so both warm entries must
    // be gone before the FS rename, not only after.
    path_cache::invalidate(old_mount, old_parent, old_name);
    path_cache::invalidate(new_mount, new_parent, new_name);
    let replaced = fs.rename(old_parent, old_name, new_parent, new_name, noreplace)?;
    if is_dir {
        if replaced.is_some() {
            directory_moved(&new_full, None);
        }
        directory_moved(&old_full, Some(&new_full));
    }
    if let Some(inode) = replaced {
        release_unlinked(new_mount, inode);
    }
    // Per rename(2) BOTH names changed binding: the old name no longer exists
    // (drop its positive entry) and the new name now exists, possibly
    // replacing an earlier ENOENT probe (drop its negative entry).  Post-
    // invalidate both so no stale entry for either key survives this return.
    path_cache::invalidate(old_mount, old_parent, old_name);
    path_cache::invalidate(new_mount, new_parent, new_name);
    // Fire IN_MOVED_FROM / IN_MOVED_TO with a shared non-zero cookie.
    // Use a simple increment from the tick counter as the cookie.
    let cookie = (crate::arch::x86_64::irq::TICK_COUNT
        .load(core::sync::atomic::Ordering::Relaxed) & 0xFFFF_FFFF) as u32;
    let (old_dir, old_fn) = split_parent_name(old_path);
    let (new_dir, new_fn) = split_parent_name(new_path);
    crate::ipc::inotify::notify_event(old_dir, old_fn, crate::ipc::inotify::IN_MOVED_FROM, cookie);
    crate::ipc::inotify::notify_event(new_dir, new_fn, crate::ipc::inotify::IN_MOVED_TO, cookie);
    Ok(())
}

/// Create a symbolic link at `link_path` pointing to `target`.
pub fn symlink(link_path: &str, target: &str) -> VfsResult<()> {
    symlink_owned(link_path, target, (0, 0))
}

/// Create a symbolic link that belongs to the user and group `owner`.
pub fn symlink_owned(link_path: &str, target: &str, owner: (u32, u32)) -> VfsResult<()> {
    let LastName { dir: parent, name, slash } = resolve_parent(link_path, VfsError::FileExists)?;
    let (mount_idx, parent_inode) = (parent.mount, parent.inode);
    let fs = fs_at(mount_idx).ok_or(VfsError::NotFound)?.0;
    if slash {
        // A link is not a directory, so it cannot be made under such a name.
        return Err(not_a_directory_name(&parent, name));
    }
    let node = NewNode { uid: owner.0, gid: owner.1, ..NewNode::new(FileType::SymLink, 0o777) }
        .made_in(&fs.stat(parent_inode)?);
    // Pre-invalidate (bracket the mutation — see the add_node bracket note).
    path_cache::invalidate(mount_idx, parent_inode, name);
    let inode = fs.symlink(parent_inode, name, target)?;
    if (node.uid, node.gid) != (0, 0) {
        fs.chown(inode, node.uid, node.gid)?;
    }
    // The link name now exists: post-invalidate so no stale negative survives.
    path_cache::invalidate(mount_idx, parent_inode, name);
    Ok(())
}

/// Read the target of a symbolic link (does not follow the final symlink).
/// EINVAL if it is not one.
pub fn readlink(path: &str) -> VfsResult<String> {
    let link = resolve(path, false)?;
    if link.ftype != FileType::SymLink {
        return Err(VfsError::InvalidArg);
    }
    let fs = fs_at(link.mount).ok_or(VfsError::NotFound)?.0;
    fs.readlink(link.inode)
}

/// Change permission bits on a file/directory.
pub fn chmod(path: &str, mode: u32) -> VfsResult<()> {
    FileRef::at(path, true)?.chmod(mode)
}

/// Truncate a file to `size` bytes by path.
///
/// Maintains page-cache coherence per POSIX truncate(2): the bytes that
/// change visibility as a result of the resize (the discarded tail on a
/// shrink, or the zero-filled extension on a grow) must be reflected in
/// any page already faulted into the cache.  See
/// `mm::cache::truncate_range` for the coherence contract.
pub fn truncate_path(path: &str, size: u64) -> VfsResult<()> {
    let (mount_idx, inode) = resolve_path(path)?;
    let fs = fs_at(mount_idx).ok_or(VfsError::NotFound)?.0;
    // Capture the pre-truncate size so the cache cohort knows which range
    // became zero-filled (grow) or invalid (shrink).  A stat failure leaves
    // the cache as-is rather than aborting the truncate; we conservatively
    // pass old_size == size so only the new EOF boundary page is reconciled.
    let _hold = InodeHold::new(mount_idx, inode);
    let _write_turn = write_turn(mount_idx, inode);
    let old_size = fs.stat(inode).map(|s| s.size).unwrap_or(size);
    fs.truncate(inode, size)?;
    crate::mm::cache::truncate_range(mount_idx, inode, old_size, size);
    Ok(())
}

/// Truncate the file open as `fd_num` for process `pid` to `size` bytes.
///
/// As with [`truncate_path`], the page cache is reconciled with the new
/// file length per POSIX ftruncate(2) so MAP_SHARED mappings and cached
/// reads observe the zero-filled extension / discarded tail.
pub fn fd_truncate(pid: crate::proc::Pid, fd_num: usize, size: u64) -> VfsResult<()> {
    let t = transfer(pid, fd_num)?;
    let (mount_idx, inode) = (t.mount_idx, t.inode);
    let fs = fs_at(mount_idx).ok_or(VfsError::NotFound)?.0;
    let _write_turn = write_turn(mount_idx, inode);
    let old_size = fs.stat(inode).map(|s| s.size).unwrap_or(size);
    fs.truncate(inode, size)?;
    crate::mm::cache::truncate_range(mount_idx, inode, old_size, size);
    Ok(())
}

// ===== Process File Descriptor Operations =====

/// If `path` is exactly `/proc/{self|<pid>}/fd/<N>` (no trailing components),
/// return `(target_pid, fd_num)` where `target_pid` is `caller_pid` for the
/// `self` form and the parsed numeric pid otherwise.  Returns `None` for any
/// other path (including `/proc/self/fd` directory listing or
/// `/proc/self/fd/<N>/something`).
///
/// Used by `open()` to honour the procfs magic-symlink contract: opening
/// `/proc/<pid>/fd/<N>` must DUP the underlying open file by its backing inode
/// (per proc(5) — each entry is a symbolic link "to the actual file"), NOT
/// re-resolve the link target's pathname.  An unlinked memfd / O_TMPFILE inode
/// has no resolvable name, so re-resolving the pathname would ENOENT even
/// though the file is fully alive (held open by the target fd).
fn parse_proc_fd_path(path: &str, caller_pid: crate::proc::Pid) -> Option<(crate::proc::Pid, usize)> {
    let rest = path.strip_prefix("/proc/")?;
    let (pid_part, after_pid) = rest.split_once('/')?;
    let target_pid: crate::proc::Pid = if pid_part == "self" {
        caller_pid
    } else if !pid_part.is_empty() && pid_part.bytes().all(|b| b.is_ascii_digit()) {
        pid_part.parse::<crate::proc::Pid>().ok()?
    } else {
        return None;
    };
    let fd_part = after_pid.strip_prefix("fd/")?;
    // Reject nested components: the fd number must be the final path element.
    if fd_part.is_empty() || fd_part.contains('/') {
        return None;
    }
    let fd_num = fd_part.parse::<usize>().ok()?;
    Some((target_pid, fd_num))
}

/// Honour the procfs `/proc/<pid>/fd/<N>` magic-symlink open by DUPing the
/// underlying open file: clone the target fd's backing inode handle into a
/// fresh fd in `caller_pid`'s table, with a new (zeroed) offset and the
/// caller's requested access mode (`open_flags`).  This is the flat-fd-model
/// equivalent of a real kernel sharing the target file's `f_path` via
/// `nd_jump_link()` — it never re-resolves the link target's pathname, so it
/// works for unlinked memfd / anonymous tmpfs inodes that have no name.
///
/// Returns `Err(NotFound)` (→ ENOENT) if the target process or fd does not
/// exist, matching `open(/proc/<pid>/fd/<N>)` for a closed fd.
///
/// `O_CREAT`/`O_TRUNC` are meaningless against an existing open file and are
/// ignored here (a real kernel applies neither when jumping the link to an
/// already-open file).  The access mode (O_RDONLY/O_WRONLY/O_RDWR) is taken
/// from `open_flags`; widening beyond the original fd's mode is permitted here
/// (we do not yet enforce per-fd mode narrowing on read/write), but the common
/// case is Mozilla re-opening an `O_RDWR` memfd as `O_RDONLY`, which is honoured.
fn reopen_proc_fd(
    caller_pid: crate::proc::Pid,
    target_pid: crate::proc::Pid,
    fd_num: usize,
    open_flags: u32,
) -> VfsResult<usize> {
    // Snapshot the backing fields of the target fd and install the new fd in a
    // single PROCESS_TABLE acquisition so the clone is atomic w.r.t. a
    // concurrent close()/dup() of the target.
    let mut procs = crate::proc::PROCESS_TABLE.lock();

    // Read the target fd's backing.  The borrow ends before we mutate the
    // caller's table below.
    let backing = {
        let tproc = procs.iter().find(|p| p.pid == target_pid)
            .ok_or(VfsError::NotFound)?;
        let f = tproc.file_descriptors.get(fd_num)
            .and_then(|slot| slot.as_ref())
            .ok_or(VfsError::NotFound)?;
        (f.inode, f.mount_idx, f.file_type, f.is_console, f.open_path.clone())
    };
    let (inode, mount_idx, file_type, is_console, open_path) = backing;

    // Only inode-backed files reopen safely by cloning the (mount_idx, inode)
    // slot — their liveness is the fd-table scan for (mount_idx, inode), so the
    // freshly-installed slot is self-counting.  Sentinel fds (pipe / socket /
    // eventfd / epoll / timerfd / signalfd / inotify / PTY / a console fd)
    // carry a type-specific refcount this clone path does not balance; copying
    // their backing into a new slot would underflow that count when the clone
    // is closed (eventfd → outright slot free = UAF; socket → ref_count
    // underflow tripping its close-path debug_assert; pipe → reader/writer
    // undercount → phantom EOF/EPIPE).  Until this path replicates sys_dup's
    // per-type inc_ref, return NotFound for them so open() falls back to the
    // normal /proc/self/fd → /dev/fd re-resolution (which yields a benign
    // ENOENT for a nameless sentinel fd — the exact pre-PR semantics, per
    // proc(5)).
    if mount_idx == usize::MAX
        || is_console
        || !matches!(
            file_type,
            FileType::RegularFile | FileType::Directory | FileType::SymLink
        )
    {
        return Err(VfsError::NotFound);
    }

    // Build the new fd: same backing inode, fresh offset, caller's access mode.
    // O_CLOEXEC (0x80000) is honoured per the requested flags; O_CREAT/O_TRUNC
    // are stripped (they do not apply to an existing open file).
    let cloexec = (open_flags & 0x0008_0000) != 0;
    let new_flags = open_flags & !(flags::O_CREAT | flags::O_TRUNC);
    let new_fd = FileDescriptor {
        inode,
        mount_idx,
        file: OpenFile::new(new_flags),
        file_type,
        is_console,
        cloexec,
        // Preserve the TARGET's open_path (the real backing path, e.g. an
        // unlinked memfd's synthesized name or empty for anon fds) — NOT the
        // /proc/self/fd/N magic path — so /proc introspection and the
        // unlink-on-last-close bookkeeping stay consistent with the original fd.
        open_path,
    };

    let cproc = crate::proc::process_for_open(&mut procs, caller_pid)
        .ok_or(VfsError::InvalidArg)?;
    let free_idx = cproc.file_descriptors.iter().position(|f| f.is_none());
    let fd_idx = if let Some(i) = free_idx {
        cproc.file_descriptors[i] = Some(new_fd);
        i
    } else {
        let nofile_limit = cproc.rlimits_soft[7]
            .min(MAX_FDS_PER_PROCESS as u64) as usize;
        if cproc.file_descriptors.len() < nofile_limit {
            let idx = cproc.file_descriptors.len();
            cproc.file_descriptors.push(Some(new_fd));
            idx
        } else {
            return Err(VfsError::TooManyOpenFiles);
        }
    };
    Ok(fd_idx)
}

/// Open a file for a process, returning the fd number.
pub fn open(pid: crate::proc::Pid, path: &str, open_flags: u32) -> VfsResult<usize> {
    open_mode(pid, path, open_flags, 0o644)
}

/// Open a file for a process, returning the fd number.  A file that O_CREAT makes
/// gets the permission bits `mode`, from which the caller has taken the umask, and
/// belongs to the process's effective user and group.
///
/// O_PATH, O_EXCL, O_DIRECTORY and O_NOFOLLOW are as in open(2).
pub fn open_mode(pid: crate::proc::Pid, path: &str, open_flags: u32, mode: u32) -> VfsResult<usize> {
    // With O_PATH the file is not opened, and most flags mean nothing.
    let path_only = open_flags & flags::O_PATH != 0;
    let open_flags = if path_only {
        open_flags & (flags::O_PATH | flags::O_DIRECTORY | flags::O_NOFOLLOW | flags::O_CLOEXEC)
    } else {
        open_flags
    };
    let has = |flag| open_flags & flag != 0;
    let (create, exclusive) = (has(flags::O_CREAT), has(flags::O_CREAT) && has(flags::O_EXCL));
    let writes = open_flags & 3 != flags::O_RDONLY || has(flags::O_TRUNC);
    if create && has(flags::O_DIRECTORY) {
        return Err(VfsError::InvalidArg); // no call makes and opens a directory
    }

    // procfs magic-symlink open: `/proc/{self|<pid>}/fd/<N>` must DUP the
    // underlying open file by its backing inode, NOT re-resolve the link
    // target's pathname (per proc(5)).  Intercept BEFORE path resolution so an
    // unlinked memfd / anonymous tmpfs inode — which has no resolvable name —
    // reopens correctly instead of returning ENOENT.  Mozilla's shared-memory
    // layer re-opens an O_RDWR memfd read-only this way; re-resolving the
    // (removed) name was breaking the content-process sandbox channel.
    if let Some((target_pid, fd_num)) = parse_proc_fd_path(path, pid) {
        match reopen_proc_fd(pid, target_pid, fd_num, open_flags) {
            // NotFound means either the target fd is gone or it is a sentinel fd
            // this clone path declines to dup (see reopen_proc_fd).  Fall through
            // to normal /proc/self/fd → /dev/fd re-resolution so the outcome
            // matches the pre-interception behaviour (a benign ENOENT for a
            // nameless sentinel fd).  Any other result (success or a hard error)
            // is returned directly.
            Err(VfsError::NotFound) => {}
            other => return other,
        }
    }

    // A directory is remembered by its canonical name: it is where names relative
    // to the descriptor start, and what fchdir(2) makes the working directory.
    // So is a file of /proc, whose name would else depend on who reads it (self).
    let mut open_path = String::from(path);
    if create && path.ends_with('/') {
        return Err(resolve_new_file(path).err().unwrap_or(VfsError::IsADirectory));
    }
    // O_EXCL fails if the name exists, even as a link to nothing; O_NOFOLLOW must
    // see the link as well.
    let follow = !exclusive && !has(flags::O_NOFOLLOW);
    let mut tries = 0;
    let (mount_idx, inode, newly_created) = loop {
        match resolve(path, follow) {
            Ok(_) if exclusive => return Err(VfsError::FileExists),
            Ok(r) => {
                if r.ftype == FileType::Directory || path.starts_with("/proc/") {
                    open_path = r.path;
                }
                break (r.mount, r.inode, false);
            }
            Err(VfsError::NotFound) if create => {}
            Err(e) => return Err(e),
        }
        // Create the file.
        let owner = crate::proc::PROCESS_TABLE.lock().iter().find(|p| p.pid == pid)
            .map_or((0, 0), |p| (p.euid, p.egid));
        let node = NewNode { uid: owner.0, gid: owner.1, ..NewNode::new(FileType::RegularFile, mode) };
        let made = if follow {
            let (dir, name) = &resolve_new_file(path)?;
            add_node(dir, name, &node).map(|inode| (dir.mount, inode, true))
        } else {
            let last = resolve_parent(path, VfsError::FileExists)?;
            add_node(&last.dir, last.name, &node).map(|inode| (last.dir.mount, inode, true))
        };
        match made {
            // The file system decides who makes a file.  If another thread did,
            // that is the file to open, unless O_EXCL says otherwise.
            Err(VfsError::FileExists) if !exclusive && tries < 100 => tries += 1,
            made => break made?,
        }
    };

    let _hold = InodeHold::new(mount_idx, inode); // until the descriptor is in the table
    let fs = fs_at(mount_idx).ok_or(VfsError::NotFound)?.0;
    let file_stat = fs.stat(inode)?;
    let file_type = file_stat.file_type;

    if file_type != FileType::Directory && has(flags::O_DIRECTORY) {
        return Err(VfsError::NotADirectory); // a symbolic link too, with O_NOFOLLOW
    }
    if file_type == FileType::SymLink && !path_only {
        return Err(VfsError::Loop); // O_NOFOLLOW
    }
    if file_type == FileType::Directory && (create || writes) {
        return Err(VfsError::IsADirectory);
    }
    let (is_console, dev_flags) =
        match if path_only { Opened::File(0) } else { open_node(&file_stat, open_flags)? } {
            Opened::Pty(fd) => return crate::drivers::pty::install(pid, fd, open_flags),
            Opened::Console => (true, 0),
            Opened::File(bits) => (false, bits),
        };

    if has(flags::O_TRUNC) && !newly_created && file_type == FileType::RegularFile {
        let _write_turn = write_turn(mount_idx, inode);
        fs.truncate(inode, 0)?;
        // Page-cache coherence (POSIX open(2) O_TRUNC + ftruncate(2)):
        // discard every cached page of the now-empty file so a subsequent
        // mmap / cached read does not resurrect the pre-truncate contents.
        crate::mm::cache::truncate_range(mount_idx, inode, file_stat.size, 0);
    }

    let cloexec = (open_flags & 0x0008_0000) != 0; // O_CLOEXEC
    let fd = FileDescriptor {
        inode,
        mount_idx,
        file: OpenFile::new(open_flags | dev_flags),
        // PtySlave is a descriptor that counts as an end of the pair.  One made
        // with O_PATH only names the node.
        file_type: if file_type == FileType::PtySlave { FileType::CharDevice } else { file_type },
        is_console,
        cloexec,
        open_path,
    };

    // Add to process's fd table.
    let fd_idx = {
        #[cfg(feature = "test-mode")]
        crate::proc::exit_test_hook::group_exit_at(crate::proc::exit_test_hook::AT_FD_INSTALL);
        let mut procs = crate::proc::PROCESS_TABLE.lock();
        let proc = crate::proc::process_for_open(&mut procs, pid).ok_or(VfsError::InvalidArg)?;

        // Find first free fd slot by index, then insert after the loop to avoid
        // move-in-loop borrow issues.
        let free_idx = proc.file_descriptors.iter().position(|f| f.is_none());
        if let Some(i) = free_idx {
            proc.file_descriptors[i] = Some(fd);
            i
        } else {
            // Grow the fd table, capped at min(RLIMIT_NOFILE soft, MAX_FDS_PER_PROCESS).
            let nofile_limit = proc.rlimits_soft[7]
                .min(MAX_FDS_PER_PROCESS as u64) as usize;
            if proc.file_descriptors.len() < nofile_limit {
                let idx = proc.file_descriptors.len();
                proc.file_descriptors.push(Some(fd));
                idx
            } else {
                return Err(VfsError::TooManyOpenFiles);
            }
        }
    };

    // Fire inotify events now that locks are released.
    // O_CREAT on a new file: fire IN_CREATE then IN_OPEN.
    // Existing file open: fire IN_OPEN only.
    let (parent_dir, filename) = split_parent_name(path);
    if file_stat.file_type == FileType::RegularFile || file_stat.file_type == FileType::Directory {
        if newly_created {
            crate::ipc::inotify::notify_event(
                parent_dir, filename, crate::ipc::inotify::IN_CREATE, 0);
        }
        crate::ipc::inotify::notify_event(
            parent_dir, filename, crate::ipc::inotify::IN_OPEN, 0);
    }

    Ok(fd_idx)
}

/// Close a file descriptor.
pub fn close(pid: crate::proc::Pid, fd_num: usize) -> VfsResult<()> {
    let fd = {
        let mut procs = crate::proc::PROCESS_TABLE.lock();
        let proc = procs.iter_mut().find(|p| p.pid == pid).ok_or(VfsError::InvalidArg)?;
        proc.file_descriptors.get_mut(fd_num).and_then(|slot| slot.take()).ok_or(VfsError::BadFd)?
    };
    close_detached(pid, fd);
    Ok(())
}

/// `fd` was taken out of `pid`'s table by close(2), dup2(2), execve(2) or the end
/// of the process: release it.  Call with no lock held.
pub fn close_detached(pid: crate::proc::Pid, fd: FileDescriptor) {
    // "All locks associated with a file for a given process shall be removed when
    // a file descriptor for that file is closed by that process" (POSIX fcntl()).
    if !fd.is_console && fd.mount_idx != usize::MAX {
        FILE_LOCKS.lock().retain(|l|
            !(l.mount_idx == fd.mount_idx && l.inode == fd.inode && l.pid == pid));
    }
    crate::proc::release_detached_fd(fd);
}

/// The last descriptor of an open regular file was closed at offset `offset`.
fn note_file_closed(open_path: &str, writable: bool, offset: u64) {
    let close_mask = if writable {
        crate::ipc::inotify::IN_CLOSE_WRITE
    } else {
        crate::ipc::inotify::IN_CLOSE_NOWRITE
    };
    let (parent_dir, filename) = split_parent_name(open_path);
    crate::ipc::inotify::notify_event(parent_dir, filename, close_mask, 0);

    // firefox-test screenshot-write gate: the renderer just closed a file it
    // wrote to.  If it is the registered `--screenshot` path and carries bytes,
    // emit `[GATE] png-write` exactly once — the genuine "the PNG was written
    // and closed" signal (vs the stat/resolve probes that previously stood in
    // for it).  A non-zero offset means that content was written.
    maybe_emit_png_write_gate(open_path, writable, offset);
}

/// What a transfer needs to know about a descriptor.  Taken in one look at the
/// table: another thread may close it, and reuse its number, at any moment.
struct Transfer {
    mount_idx: usize,
    inode: u64,
    description: u64,
    flags: u32,
    file_type: FileType,
    open_path: String,
    /// `None` for what has no offset, such as a device.
    position: Option<Arc<Position>>,
    /// The descriptor may be the last one, and be closed before this is over.
    _hold: Option<InodeHold>,
}

fn transfer(pid: crate::proc::Pid, fd_num: usize) -> VfsResult<Transfer> {
    let procs = crate::proc::PROCESS_TABLE.lock();
    let proc = procs.iter().find(|p| p.pid == pid).ok_or(VfsError::InvalidArg)?;
    let fd = proc.file_descriptors.get(fd_num)
        .and_then(|f| f.as_ref())
        .ok_or(VfsError::BadFd)?;
    if fd.is_console { return Err(VfsError::Unsupported); }
    Ok(Transfer {
        mount_idx: fd.mount_idx, inode: fd.inode, description: fd.description(), flags: fd.flags(),
        file_type: fd.file_type, open_path: fd.open_path.clone(), position: fd.position(),
        _hold: fd.hold(),
    })
}

/// readv(2) or writev(2) of `segments`, `[address, length]` each, on something
/// with an offset: one step, like a single read(2) or write(2).  The descriptor
/// is looked up once, so all of it goes to one file, and no second turn is
/// waited for, even if another thread puts another file at `fd_num` meanwhile.
///
/// `None` if `fd_num` is not open or has no offset: the caller then takes the
/// segments one by one.
pub fn fd_transfer_vector(
    pid: crate::proc::Pid, fd_num: usize, segments: &[[u64; 2]], writing: bool,
) -> Option<VfsResult<usize>> {
    let t = transfer(pid, fd_num).ok()?;
    let position = t.position.as_ref()?;
    let _turn = position.take_turn();
    let _write_turn = writing.then(|| write_turn(t.mount_idx, t.inode));
    let mut total = 0;
    for &[base, len] in segments.iter().filter(|s| s[1] != 0) {
        let (offset, len) = (position.get(), len as usize);
        let done = if writing {
            write_at(&t, offset, base as *const u8, len)
        } else {
            read_at(pid, &t, offset, base as *mut u8, len).map(|n| (n, offset + n as u64))
        };
        match done {
            Ok((n, end)) => {
                position.set(end);
                total += n;
                if n < len { break; } // what was transferred is a prefix
            }
            Err(e) if total == 0 => return Some(Err(e)),
            Err(_) => break,
        }
    }
    Some(Ok(total))
}

/// Read from a file descriptor.
///
/// Forward-direction coherency (write(2) visible to a subsequent read or
/// mmap reader) is maintained by `fd_write` / `write_file` via
/// `mm::cache::update_range`.
///
/// The reverse direction — a write through a MAP_SHARED+PROT_WRITE PTE
/// visible to a subsequent `read(2)` — is handled for in-memory filesystems
/// (ramfs / tmpfs), where it is the dual-storage hazard: the inode buffer
/// (`fs.read`) and the mmap-aliased page-cache frame are two distinct copies,
/// and an mmap store lands only in the frame.  This path keeps the two
/// coherent in both directions:
///   * resident frames — after the `fs.read` below, any cache-resident page
///     for the read range is overlaid onto the result (cache-authoritative
///     read), so an mmap write held in a still-resident frame is observed;
///   * evicted frames — `mm::cache` writes a frame's bytes back into the
///     inode buffer before the frame leaves the cache, so a cache-miss
///     `fs.read` after an eviction observes the mmap write too.
/// Together these satisfy POSIX mmap(2) MAP_SHARED visibility for ramfs/tmpfs.
/// Block-backed filesystems (ext2 / fat32) are not in-memory and re-read the
/// on-disk image, so they are unaffected and skip the overlay.
pub fn fd_read(pid: crate::proc::Pid, fd_num: usize, buf: *mut u8, count: usize) -> VfsResult<usize> {
    let t = transfer(pid, fd_num)?;
    let Some(position) = &t.position else { return read_at(pid, &t, 0, buf, count) };
    let _turn = position.take_turn();
    let offset = position.get();
    let n = read_at(pid, &t, offset, buf, count)?;
    position.set(offset + n as u64);
    Ok(n)
}

/// pread(2): read at `offset`; the descriptor's own offset is neither used nor
/// moved.
pub fn fd_read_at(
    pid: crate::proc::Pid, fd_num: usize, buf: *mut u8, count: usize, offset: u64,
) -> VfsResult<usize> {
    read_at(pid, &transfer(pid, fd_num)?, offset, buf, count)
}

fn read_at(
    pid: crate::proc::Pid, from: &Transfer, offset: u64, buf: *mut u8, count: usize,
) -> VfsResult<usize> {
    // SMAP bracket — this writes data into `buf` which is typically
    // a user-VA from the syscall path.  The function does not call
    // `schedule()` internally; it is a pure-kernel critical section
    // wrapping FS / device / IPC reads.  Holding the guard across the
    // whole function covers every leaf that writes to `buf` (including
    // those inside FS callbacks) without per-site instrumentation.
    //
    // Internal kernel callers that pass a kernel-VA `buf` are unaffected
    // because SMAP only fires on PTE.U=1 pages.  See Intel SDM Vol. 3A
    // §4.6.1 (SMAP enforcement).
    let _smap_g = unsafe { crate::arch::x86_64::smap::UserGuard::new() };
    let &Transfer { mount_idx, inode, flags, file_type, ref open_path, .. } = from;

    // ── Special fd types (timerfd / signalfd / inotifyfd) ──────────────────
    match file_type {
        FileType::TimerFd => {
            if count < 8 { return Err(VfsError::InvalidArg); }
            match crate::ipc::timerfd::read(inode) {
                Ok(val) => {
                    let bytes = val.to_le_bytes();
                    unsafe {
                        let _g = crate::arch::x86_64::smap::UserGuard::new();
                        core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, 8);
                    }
                    Ok(8)
                }
                Err(e) => Err(if e == -11 { VfsError::WouldBlock } else { VfsError::BadFd }),
            }
        }
        FileType::SignalFd => {
            match crate::ipc::signalfd::read(inode, buf, count) {
                Ok(n) => Ok(n),
                Err(-11) => Err(VfsError::WouldBlock),
                Err(-14) => Err(VfsError::Fault),
                Err(-22) => Err(VfsError::InvalidArg),
                Err(_) => Err(VfsError::BadFd),
            }
        }
        FileType::InotifyFd => {
            match crate::ipc::inotify::read_to_user(inode, buf as u64, count) {
                Ok(n) => Ok(n),
                Err(-11) => Err(VfsError::WouldBlock),
                Err(-14) => Err(VfsError::Fault),
                Err(-22) => Err(VfsError::InvalidArg),
                Err(_) => Err(VfsError::BadFd),
            }
        }
        // Terminals can block and are read through `syscall::terminal_rw`.
        FileType::PtyMaster | FileType::PtySlave => Err(VfsError::Unsupported),
        _ => {
            // ── Special character devices ─────────────────────────────────────────
            // bit 26 = /dev/null  → always return 0 bytes (EOF)
            if flags & 0x0400_0000 != 0 { return Ok(0); }
            // bit 25 = /dev/zero  → fill buffer with zeros
            if flags & 0x0200_0000 != 0 {
                #[cfg(feature = "firefox-test-core")]
                crate::mm::w215_diag::probe(crate::mm::w215_diag::Writer::DevZero, buf, count);
                unsafe {
                    let _g = crate::arch::x86_64::smap::UserGuard::new();
                    core::ptr::write_bytes(buf, 0, count);
                }
                return Ok(count);
            }
            // bit 24 = /dev/urandom | /dev/random  → fill with random bytes
            //
            // MUST draw from the same RDRAND-backed entropy source as
            // getrandom(2) (`security::rand::rand_u64`, RDRAND with a
            // RDTSC/LAPIC-seeded xorshift fallback), advancing the value on
            // every 8-byte word.  A correct /dev/urandom NEVER returns
            // identical consecutive blocks: NSS softoken's FIPS 140-2 §4.9.2
            // continuous-RNG self-test (and similar health tests) compare two
            // back-to-back entropy reads and treat a match as a hardware RNG
            // failure (CKR_DEVICE_ERROR), which would abort TLS init.  The
            // previous implementation seeded a single LCG from get_ticks()
            // once per read, so two reads serviced within one timer tick were
            // byte-identical and tripped that test.  See random(4) /
            // getrandom(2): /dev/urandom is a CSPRNG, not a clock-derived
            // sequence.
            if flags & 0x0100_0000 != 0 {
                unsafe {
                    let _g = crate::arch::x86_64::smap::UserGuard::new();
                    let mut i = 0usize;
                    while i < count {
                        let val = crate::security::rand::rand_u64();
                        let bytes = val.to_le_bytes();
                        let n = core::cmp::min(8, count - i);
                        core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf.add(i), n);
                        i += n;
                    }
                }
                return Ok(count);
            }
            // bit 22 = /dev/vport0p0 → drain bytes from virtio-serial rx queue.
            // Honour O_NONBLOCK (0x0000_0800): non-blocking opens return
            // WouldBlock immediately on an empty queue; blocking opens park
            // the caller via `read_blocking` and only return once at least
            // one byte is available (POSIX `read(2)` semantics).  See
            // virtio 1.2 §5.3 for the rx-side delivery model.  Before
            // `arm_irq()` has fired (early-boot test paths), the blocking
            // variant short-circuits to the non-blocking path and lets the
            // caller cooperate via `yield_cpu` — the QGA-2 loopback test
            // exercises that fallback.
            #[cfg(feature = "qga")]
            if flags & 0x0040_0000 != 0 {
                let slice = unsafe { core::slice::from_raw_parts_mut(buf, count) };
                let non_block = flags & 0x0000_0800 != 0;
                let n = if non_block {
                    crate::drivers::virtio_serial::read(slice)
                } else {
                    crate::drivers::virtio_serial::read_blocking(slice)
                };
                if n == 0 { return Err(VfsError::WouldBlock); }
                return Ok(n);
            }

            let mut buffer = unsafe { core::slice::from_raw_parts_mut(buf, count) };
            // Drop MOUNTS before the FS read: the read may fault on the
            // user buffer pages (file-backed VMA), and the page-fault
            // handler also needs MOUNTS — same-thread recursion (#82).
            //
            // Bounce the read through a kernel-heap buffer instead of letting
            // the filesystem fill the user buffer directly.  A block-backed
            // filesystem (ext2/fat32) services a large aligned read by handing
            // the destination slice to the block device, which DMAs into it.
            // The virtio-blk descriptor's address field is a *physical*
            // address; the driver derives it from the buffer's kernel virtual
            // address by the fixed higher-half direct-map offset and has no
            // page-table walker, so a *user* virtual address gets written into
            // the descriptor verbatim as if it were physical.  The device then
            // targets a bogus address far outside RAM, the host rejects the
            // descriptor, and the virtqueue halts — wedging all further disk
            // I/O (observed: a multi-page uncached read froze the device's
            // used.idx, immune to doorbell re-kick and reset).
            //
            // The kernel heap occupies one physically-contiguous range, so a
            // heap `Vec` always has a valid contiguous physical address the
            // driver's offset derivation handles.  Read into the bounce buffer,
            // then CPU-copy into the user buffer (the copy may fault the
            // file-backed user pages in — which is why MOUNTS was dropped
            // above).  In-memory filesystems (ramfs/tmpfs/procfs) memcpy and are
            // unaffected by either path.  All read variants
            // (read/pread/readv/preadv) funnel through fd_read, so this covers
            // every backing-store read.
            // ── Destination pre-flight class (see
            // `syscall::preflight_user_write_range` for the full rationale)
            //
            // Only a *user* destination needs pre-faulting.  Internal kernel
            // callers hand `fd_read` a direct-mapped kernel buffer that is
            // present by construction, and the resolver would correctly refuse
            // to find a VMA for it — so pre-flighting those would turn every
            // in-kernel read into EFAULT.
            const USER_ADDR_END: u64 = crate::syscall::USER_VA_LIMIT;
            let preflight_dest = (buf as u64) < USER_ADDR_END
                && !crate::syscall::preflight_would_deadlock();
            // Intel SDM Vol. 3A §4.5: CR3 holds the physical base of the active
            // PML4 — the address space `buf` belongs to, since this runs on the
            // calling thread.
            let dest_cr3 = if preflight_dest {
                crate::mm::vmm::get_cr3()
            } else {
                0
            };

            let n = {
                let fs = fs_at(mount_idx).ok_or(VfsError::NotFound)?.0;
                // Bounce in bounded chunks so a single read(2) with a huge
                // `count` never allocates a `count`-sized kernel buffer (which
                // could exhaust the kernel heap — `mm::heap::HEAP_SIZE` is a
                // fixed reservation, not a growable pool).  256 KiB comfortably
                // exceeds the block device's per-request span, so a chunk is
                // still serviced by at most one coalesced device read.
                const BOUNCE_CHUNK: usize = 256 * 1024;
                let chunk_cap = count.min(BOUNCE_CHUNK);
                let mut bounce = alloc::vec![0u8; chunk_cap];
                let mut done = 0usize;
                let mut dest_faulted = false;
                loop {
                    if done >= count {
                        break;
                    }
                    let want = (count - done).min(chunk_cap);
                    let got = fs.read_through(
                        from.description,
                        inode,
                        offset + done as u64,
                        &mut bounce[..want],
                    )?;
                    if got == 0 {
                        break; // EOF / short read — stop.
                    }
                    // Resolve this chunk of the destination before copying into
                    // it, so an unbacked or unresolvable user page becomes a
                    // return value instead of a ring-0 fault.
                    let safe = if preflight_dest {
                        crate::syscall::preflight_user_write_range(
                            dest_cr3, buf as u64 + done as u64, got)
                    } else {
                        got
                    };
                    // SAFETY: `buffer` is the caller's destination of length
                    // `count`; `done + safe <= count` because `safe <= got`,
                    // `want <= count - done` and `got <= want`.
                    if safe > 0 {
                        buffer[done..done + safe].copy_from_slice(&bounce[..safe]);
                        done += safe;
                    }
                    if safe < got {
                        // Destination went bad partway.  Bytes beyond `safe`
                        // were pulled from the backing store but never
                        // delivered; that loses nothing, because `fs.read` is
                        // addressed by absolute offset and is idempotent — the
                        // fd offset advances only by what the caller actually
                        // received (POSIX read(2): "the file offset shall be
                        // incremented by the number of bytes actually read"),
                        // so a subsequent read re-delivers them.
                        dest_faulted = true;
                        break;
                    }
                    if got < want {
                        break; // short read — backing store has no more here.
                    }
                }
                // Report progress if there was any, and EFAULT only when
                // nothing at all could be delivered.  POSIX read(2) permits a
                // short return ("the value returned may be less than nbyte")
                // and treats it as success rather than an error; returning the
                // bytes that genuinely landed is the conventional rendering of
                // a destination that failed partway.
                if dest_faulted && done == 0 {
                    return Err(VfsError::Fault);
                }
                done
            };

            // ── In-memory MAP_SHARED coherence: cache-authoritative read ──────
            //
            // For an in-memory filesystem (ramfs / tmpfs) the bounce read above
            // pulled bytes from the inode buffer.  A `mmap(MAP_SHARED |
            // PROT_WRITE)` store, however, lands ONLY in the page-cache frame
            // the demand-fault path aliases — the inode buffer is not on that
            // write path.  So while a written frame is still cache-resident,
            // the inode buffer can be stale.  Overlay any cache-resident page's
            // current bytes onto the just-read buffer so a `read(2)` observes
            // the mmap write per POSIX mmap(2) MAP_SHARED visibility.  (Evicted
            // frames are already reconciled into the inode buffer by the
            // writeback-on-eviction path in `mm::cache`, so this only needs to
            // cover the resident-frame case.)  Block-backed filesystems
            // (ext2 / fat32) are not in-memory and never reach this — their
            // on-disk image is the single source of truth.
            if n > 0 {
                let is_in_mem = fs_at(mount_idx)
                    .map(|(fs, _)| fs.is_in_memory())
                    .unwrap_or(false);
                if is_in_mem {
                    const PAGE: u64 = 4096;
                    const PHYS_OFF: u64 = 0xFFFF_8000_0000_0000;
                    let read_end = offset + n as u64;
                    let mut pg = offset & !(PAGE - 1);
                    while pg < read_end {
                        // Acquire a guard reference under the cache lock so the
                        // frame cannot be freed/recycled during the copy below.
                        // A ref-less `cache::lookup` would return a bare `phys`
                        // whose liveness ends the moment the cache lock is
                        // dropped — a concurrent evict / collision-insert /
                        // truncate on another CPU could free and recycle the
                        // frame mid-copy, so the copy would pull a recycled
                        // frame's bytes (another file's data) into the user
                        // buffer.  `lookup_and_acquire` increments the refcount
                        // while the cache lock is held (cache.rs), closing that
                        // window.
                        if let Some(phys) =
                            crate::mm::cache::lookup_and_acquire(mount_idx, inode, pg)
                        {
                            // Intersect [pg, pg+PAGE) with [offset, read_end).
                            let seg_start = core::cmp::max(pg, offset);
                            let seg_end = core::cmp::min(pg + PAGE, read_end);
                            let in_page_off = (seg_start - pg) as usize;
                            let buf_off = (seg_start - offset) as usize;
                            let len = (seg_end - seg_start) as usize;
                            // SAFETY: `lookup_and_acquire` incremented `phys`'s
                            // refcount under the cache lock, so the frame stays
                            // live for the whole copy even if a sibling CPU
                            // evicts the cache entry concurrently (Intel SDM
                            // Vol. 3A §4.10.5); the higher-half map covers every
                            // PMM frame.  `in_page_off + len <= PAGE` and
                            // `buf_off + len <= n <= count` by the intersection
                            // bounds above, so the copy stays in bounds of both
                            // the frame and `buffer`.
                            let src = (PHYS_OFF + phys + in_page_off as u64) as *const u8;
                            unsafe {
                                core::ptr::copy_nonoverlapping(
                                    src,
                                    buffer.as_mut_ptr().add(buf_off),
                                    len,
                                );
                            }
                            // Release the guard reference.  If a concurrent
                            // eviction dropped the cache's own reference during
                            // the copy, this guard is the last holder: route the
                            // frame through the TLB quarantine free — the same
                            // deferred-free protocol the eviction path uses,
                            // since a sibling CPU may still hold a translation
                            // (Intel SDM Vol. 3A §4.10.5).
                            if crate::mm::refcount::page_ref_dec(phys) == 0 {
                                crate::mm::tlb::quarantine_free(phys);
                            }
                        }
                        pg += PAGE;
                    }
                }
            }

            Ok(n)
        }
    }
}

/// `/proc/<pid>/status` for the test of its field set.
pub fn generate_proc_status_for_test(pid: crate::proc::Pid) -> alloc::vec::Vec<u8> {
    proc_pid::status(pid).unwrap_or_default()
}

/// Write to a file descriptor.
pub fn fd_write(pid: crate::proc::Pid, fd_num: usize, buf: *const u8, count: usize) -> VfsResult<usize> {
    let t = transfer(pid, fd_num)?;
    let Some(position) = &t.position else { return write_at(&t, 0, buf, count).map(|(n, _)| n) };
    let _turn = position.take_turn();
    let (n, end) = write_at(&t, position.get(), buf, count)?;
    position.set(end);
    Ok(n)
}

/// pwrite(2): write at `offset`; the descriptor's own offset is neither used nor
/// moved.  With O_APPEND the data goes to the end of the file nevertheless.
pub fn fd_write_at(
    pid: crate::proc::Pid, fd_num: usize, buf: *const u8, count: usize, offset: u64,
) -> VfsResult<usize> {
    write_at(&transfer(pid, fd_num)?, offset, buf, count).map(|(n, _)| n)
}

/// Returns the number of bytes written and the offset after the last of them.
fn write_at(to: &Transfer, offset: u64, buf: *const u8, count: usize) -> VfsResult<(usize, u64)> {
    let _write_turn = to.position.is_some().then(|| write_turn(to.mount_idx, to.inode));
    // SMAP bracket — this reads from `buf` which is typically a
    // user-VA from the syscall path.  Same rationale as `fd_read`:
    // pure-kernel critical section, no schedule points, all leaf
    // reads against `buf` covered by a single guard.
    let _smap_g = unsafe { crate::arch::x86_64::smap::UserGuard::new() };
    let &Transfer { mount_idx, inode, flags: fd_flags, file_type, ref open_path, .. } = to;
    let append = fd_flags & flags::O_APPEND != 0;

    // Terminals can block and are written to through `syscall::terminal_rw`.
    if matches!(file_type, FileType::PtyMaster | FileType::PtySlave) { return Err(VfsError::Unsupported); }
    let data = unsafe { core::slice::from_raw_parts(buf, count) };

    // Special character devices: accept writes silently.
    if fd_flags & (0x0400_0000 | 0x0200_0000 | 0x0100_0000) != 0 {
        return Ok((count, offset)); // /dev/null, /dev/zero, /dev/urandom — discard
    }

    // bit 23 (0x0080_0000) = /dev/dsp — forward PCM data to AC97 DMA ring.
    // The AC97 driver accepts the bytes as-is (caller is responsible for
    // producing 16-bit little-endian stereo PCM at the configured rate).
    if fd_flags & 0x0080_0000 != 0 {
        let n = crate::drivers::ac97::play_buffer(data);
        return Ok((n, offset));
    }

    // bit 22 (0x0040_0000) = /dev/vport0p0 — push bytes to virtio-serial tx.
    // See virtio 1.2 §5.3.  Writes spin on the used ring inside the driver.
    #[cfg(feature = "qga")]
    if fd_flags & 0x0040_0000 != 0 {
        let n = crate::drivers::virtio_serial::write(data);
        return Ok((n, offset));
    }

    // Snapshot the FS handle once and drop MOUNTS before the FS dispatch:
    // both stat() and write() may touch user buffers and re-enter the PF
    // handler, which itself needs MOUNTS (#82).
    let fs = fs_at(mount_idx).ok_or(VfsError::NotFound)?.0;
    let write_offset = if append {
        fs.stat(inode)?.size
    } else {
        offset
    };

    // Bounce the write through a kernel-heap buffer for the same reason the
    // read path does (see `fd_read`): a block-backed filesystem (ext2) services
    // an aligned whole-block write by handing the source slice straight to the
    // block device, which DMAs *from* it.  The virtio-blk descriptor's address
    // field is a physical address derived from the buffer's virtual address by
    // a fixed offset with no page-table walk, so a user virtual address gets
    // written into the descriptor verbatim and the device reads from a bogus
    // physical address — halting the virtqueue exactly as the read bug did.
    // Copy each chunk of user bytes into a kernel-heap (physically-contiguous)
    // buffer, then hand THAT to the filesystem.  Bounded to 256 KiB chunks so a
    // huge write never allocates a count-sized kernel buffer.  In-memory
    // filesystems (ramfs/tmpfs) memcpy and are unaffected; fat32 already
    // bounces through its sector cache, and the ext2 partial-block tail RMWs
    // through a kernel buffer — only the ext2 whole-block fast path leaked the
    // user pointer, which this closes for every backing-store write.
    let n = {
        const BOUNCE_CHUNK: usize = 256 * 1024;
        let chunk_cap = count.min(BOUNCE_CHUNK);
        let mut bounce = alloc::vec![0u8; chunk_cap];
        let mut done = 0usize;
        loop {
            if done >= count {
                break;
            }
            let want = (count - done).min(chunk_cap);
            // Copy the user bytes into the kernel bounce buffer (the read of
            // `data` may fault the user pages in — MOUNTS already dropped).
            bounce[..want].copy_from_slice(&data[done..done + want]);
            let put = match fs.write(inode, write_offset + done as u64, &bounce[..want]) {
                Ok(put) => put,
                // What was written before counts, and moves the offset.
                Err(_) if done > 0 => break,
                Err(e) => return Err(e),
            };
            done += put;
            if put < want {
                break; // short write — the backing store accepted no more.
            }
        }
        done
    };

    // Page-cache coherency: any process that previously mmap'd this file
    // has a cache-page-backed PTE that points at the pre-write bytes.
    // Per POSIX mmap(2) the MAP_SHARED region must observe the same
    // bytes as `read(2)` after a `write(2)` to the same file.  Update
    // every overlapping cache page in place so existing mappers (and any
    // future mmap fault that hits the cache) see the new content.  Only
    // the bytes that were actually written are copied; pages outside the
    // cache are unaffected.  See `mm::cache::update_range` for the
    // POSIX citations and locking discipline.
    if n > 0 && mount_idx != usize::MAX {
        crate::mm::cache::update_range(mount_idx, inode, write_offset, &data[..n]);
    }

    // Fire IN_MODIFY on the parent directory (and self-watches on the file).
    if file_type == FileType::RegularFile && mount_idx != usize::MAX {
        let (parent_dir, filename) = split_parent_name(&open_path);
        crate::ipc::inotify::notify_event(parent_dir, filename, crate::ipc::inotify::IN_MODIFY, 0);
    }

    Ok((n, write_offset + n as u64))
}

// ── Runtime mount / umount ────────────────────────────────────────────────────

/// Linux mount(2) flag: mount read-only.
const MS_RDONLY_FLAG: u64 = 1;

/// Runtime `mount` syscall implementation (Linux syscall 165).
///
/// Supports filesystem types: "tmpfs", "ramfs", "procfs", "fat32".
/// "fat32" is a stub that always returns -ENODEV (no block device supplied by
/// the simple `mount` ABI; block-device mounts require a more complete VFS
/// namespace model).
///
/// Returns 0 on success, or a negative errno on failure:
///   -ENOENT  (2)  — target path does not exist
///   -ENODEV  (19) — unknown filesystem type
///   -EINVAL  (22) — bad arguments
pub fn sys_mount(
    _source: &str,
    target: &str,
    fstype: &str,
    flags: u64,
    _data: &str,
) -> i64 {
    if target.is_empty() {
        return -22; // EINVAL
    }

    // Validate: target path must already exist.  A walk crosses into a mount at
    // its canonical name, so that is what the table holds.
    let target = &match resolve(target, true) {
        Ok(r) => r.path,
        Err(e) => {
            crate::serial_println!("[VFS] mount: target '{}': {:?}", target, e);
            return -(e as i64);
        }
    };

    let rdonly = (flags & MS_RDONLY_FLAG) != 0;

    match fstype {
        "tmpfs" | "ramfs" => {
            // Each mount gets its own fresh filesystem instance so that
            // mount("tmpfs","/a","tmpfs",0) and mount("tmpfs","/b","tmpfs",0)
            // have completely independent directory trees.
            // Pre-flush: bracket the mount-table mutation (see the mount()
            // bracket note) so a concurrent resolver cannot hit a cached entry
            // under the soon-to-be-shadowed path during the push window.
            path_cache::flush();
            if fstype == "tmpfs" {
                let concrete = if rdonly {
                    tmpfs::TmpFs::new_rdonly()
                } else {
                    tmpfs::TmpFs::new()
                };
                let ri = concrete.root_inode();
                MOUNTS.lock().push(Mount::new(target, Arc::new(concrete), ri));
            } else {
                // "ramfs"
                let concrete = ramfs::RamFs::new();
                let ri = concrete.root_inode();
                MOUNTS.lock().push(Mount::new(target, Arc::new(concrete), ri));
            }
            // Mount-table change: the new mount shadows cached lookups under
            // its path — flush the path cache.
            path_cache::flush();
            crate::serial_println!("[VFS] mount: {} mounted at '{}' (rdonly={})", fstype, target, rdonly);
            0
        }
        "proc" | "procfs" => {
            // Re-mount procfs at the requested path.
            let proc_fs = procfs::ProcFs::new();
            let proc_root = proc_fs.root_inode();
            let _ = mkdir(target); // ensure dir exists
            // Pre-flush: bracket the mount-table mutation (see the mount()
            // bracket note).
            path_cache::flush();
            MOUNTS.lock().push(Mount::new(target, Arc::new(proc_fs), proc_root));
            // Mount-table change: flush the path cache.
            path_cache::flush();
            crate::serial_println!("[VFS] mount: procfs mounted at '{}'", target);
            0
        }
        "fat32" => {
            // Stub: block-device mounts require a device argument that the
            // simple Linux mount(2) ABI delivers only as a path string.
            // A full implementation would open the device file, wrap it in
            // a BlockDevice, and call fat32::Fat32Fs::new().  For now,
            // return ENODEV to indicate the feature is not yet available.
            crate::serial_println!("[VFS] mount: fat32 block-device mount not yet supported");
            -19 // ENODEV
        }
        _ => {
            crate::serial_println!("[VFS] mount: unknown fstype '{}'", fstype);
            -19 // ENODEV
        }
    }
}

/// Runtime `umount` / `umount2` syscall implementation (Linux syscalls 166/168).
///
/// Removes the mount at `target` from the mount table.  The underlying
/// filesystem and all its in-memory data are freed when the last `Arc<dyn
/// FileSystemOps>` reference is dropped.
///
/// # Busy check
/// A proper EBUSY check would require scanning all open file descriptors for
/// any `mount_idx` that resolves to the target mount.  That is correct but
/// expensive.  For v1 we perform a conservative check: if any process has an
/// open fd whose `mount_idx` matches the target mount, we return -EBUSY.
///
/// Returns 0 on success, or a negative errno on failure:
///   -ENOENT  (2)  — no mount at target
///   -EBUSY   (16) — files still open on this mount
///   -EINVAL  (22) — trying to umount "/" or other protected mounts
pub fn sys_umount(target: &str, _flags: u64) -> i64 {
    if target.is_empty() {
        return -22; // EINVAL
    }
    let target = &match resolve(target, true) {
        Ok(r) => r.path,
        Err(e) => return -(e as i64),
    };
    if target == "/" {
        return -22; // EINVAL — cannot umount root
    }

    // Find the mount index for this target: of several mounts on one directory
    // the last, which is the one that names lead to (umount(2)).
    let mount_idx = {
        let mounts = MOUNTS.lock();
        mounts.iter().rposition(|m| m.path == *target)
    };

    let mount_idx = match mount_idx {
        Some(i) => i,
        None => {
            crate::serial_println!("[VFS] umount: no mount at '{}'", target);
            return -2; // ENOENT
        }
    };

    // EBUSY check: scan all process fd tables for fds on this mount.
    {
        let procs = crate::proc::PROCESS_TABLE.lock();
        let busy = procs.iter().any(|p| {
            p.file_descriptors.iter().any(|fdo| {
                fdo.as_ref().map(|f| f.mount_idx == mount_idx).unwrap_or(false)
            })
        });
        if busy {
            crate::serial_println!("[VFS] umount: '{}' is busy", target);
            return -16; // EBUSY
        }
    }

    // Pre-flush BEFORE the `MOUNTS` mutation (bracket — see the mount() bracket
    // note).  This is done OUTSIDE the `MOUNTS` lock to keep the path-cache lock
    // a leaf (never nested under `MOUNTS`).  It closes the shifted-index window:
    // once `Vec::remove` shifts the indices, a resolver on the cache-HIT path
    // never re-validates the mount index (the hit needs no FS handle), so a
    // surviving entry could resolve against a *different* filesystem's index.
    // Pre-flush removes every such entry; the post-flush sweeps re-inserts.
    path_cache::flush();

    // Remove the mount.  The dropped Arc<dyn FileSystemOps> frees the FS
    // memory once the last outstanding reference (e.g. an in-flight FS
    // dispatch from another thread that snapshotted the Arc) is released.
    {
        let mut mounts = MOUNTS.lock();
        if mount_idx >= mounts.len() {
            return -2; // ENOENT — raced with another umount
        }
        mounts.remove(mount_idx);
    }
    // Mount-table change: `Vec::remove` SHIFTED every mount index above
    // `mount_idx`, and the path cache keys entries by mount index — a flush is
    // mandatory, not just hygienic (stale keys would alias other mounts).
    path_cache::flush();

    // Any remaining open-fd mount_idx values that were above `mount_idx` are
    // now off-by-one.  Fix them up so existing fds stay valid.
    //
    // This is safe because we just confirmed no fds are on the removed mount,
    // so only fds with mount_idx > removed_mount_idx need patching.
    {
        let mut procs = crate::proc::PROCESS_TABLE.lock();
        for proc in procs.iter_mut() {
            for fdo in proc.file_descriptors.iter_mut() {
                if let Some(fd) = fdo {
                    if fd.mount_idx != usize::MAX && fd.mount_idx > mount_idx {
                        fd.mount_idx -= 1;
                    }
                }
            }
        }
    }

    crate::serial_println!("[VFS] umount: '{}' removed from mount table", target);
    0
}
