//! Open file descriptions.
//!
//! open(2) creates an open file description; dup(2), fork(2) and SCM_RIGHTS
//! (unix(7)) make more descriptors for the same one.  What belongs to it, and so
//! is one for all of them, is in [`OpenFile`]: the offset, the status flags, the
//! flock(2) lock, and the text that a reader of a /proc file goes on in.  What
//! belongs to each descriptor, close-on-exec, is in [`FileDescriptor`]
//! (POSIX.1-2017 XSH 2.14).
//!
//! Only descriptors, in a process's table or on their way in a message, hold an
//! `Arc<OpenFile>`.  So the last of them to go finds itself alone, exactly once,
//! in [`last_close`].  A transfer that is under way holds only the [`Position`]
//! and an [`InodeHold`]: a thread can be killed while it sleeps in one and then
//! never gives back what it holds.

extern crate alloc;

use alloc::{collections::VecDeque, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use spin::Mutex;

use super::{flags, FileDescriptor, FileRef, FileType, InodeHold};
use crate::arch::x86_64::irq::get_ticks;
use crate::proc::{self, Tid};

/// What the descriptors of one open(2) share.
pub struct OpenFile {
    /// Names the description in [`FLOCKS`] and to `procfs`; never used again.
    id: u64,
    /// Access mode and status flags, and the bits that say what kind of object
    /// this is.  Only F_SETFL changes it once a program can see the descriptor.
    flags: AtomicU32,
    position: Arc<Position>,
}

impl OpenFile {
    /// A new description, at offset 0.
    pub fn new(flags: u32) -> Arc<Self> {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        Arc::new(Self {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            flags: AtomicU32::new(flags),
            position: Arc::new(Position { offset: AtomicU64::new(0), turn: Turn::new() }),
        })
    }
}

/// These flag bits mark a device that has no offset: /dev/null, zero, urandom
/// and dsp, and the virtio serial port where there is one.
const DEVICE_BITS: u32 = 0x0780_0000 | if cfg!(feature = "qga") { 0x0040_0000 } else { 0 };

impl FileDescriptor {
    /// Access mode, status flags and kind of object.
    pub fn flags(&self) -> u32 {
        self.file.flags.load(Ordering::Relaxed)
    }

    /// Set the flags in `mask` to their values in `value`, for every descriptor
    /// of the description (F_SETFL).
    pub fn set_flags(&self, mask: u32, value: u32) {
        let _ = self.file.flags.fetch_update(Ordering::Relaxed, Ordering::Relaxed,
            |old| Some(old & !mask | value & mask));
    }

    /// Names the open file description.  No later one gets the same number.
    pub fn description(&self) -> u64 {
        self.file.id
    }

    /// The offset at this moment; to use and move it, take [`Self::position`].
    pub fn offset(&self) -> u64 {
        self.file.position.get()
    }

    /// The offset, for a transfer that uses it.  `None` if this is not a file or
    /// directory and so has none.
    pub fn position(&self) -> Option<Arc<Position>> {
        (self.is_file() && self.flags() & DEVICE_BITS == 0).then(|| self.file.position.clone())
    }

    /// Keeps the file for the calling thread, if this has an inode.
    /// Call with `PROCESS_TABLE` held and `self` in the table.
    pub fn hold(&self) -> Option<InodeHold> {
        self.is_file().then(|| InodeHold::new(self.mount_idx, self.inode))
    }

    /// Has this an inode of a file system?  That may be a device's, or a link's
    /// opened with O_PATH.
    fn is_file(&self) -> bool {
        FileRef::of(self).is_some()
    }

    /// May lseek(2) and pread(2) be used?  Not on a terminal, pipe or socket.
    pub fn is_seekable(&self) -> bool {
        !self.is_console && !self.is_inet_socket() && !matches!(self.file_type,
            FileType::Pipe | FileType::Socket | FileType::PtyMaster | FileType::PtySlave)
    }

    /// Is this an AF_INET socket (`net::socket`)?
    fn is_inet_socket(&self) -> bool {
        self.mount_idx == usize::MAX && self.file_type == FileType::CharDevice
            && self.flags() & 0x4000_0000 != 0
    }

    /// Has the last close anything to give back?  Only then does a process that
    /// ends have to take the descriptor out of its table.
    pub fn owns_something(&self) -> bool {
        match self.file_type {
            FileType::TimerFd | FileType::SignalFd | FileType::InotifyFd =>
                self.inode != u64::MAX, // no object
            _ => self.is_file() || self.is_inet_socket(),
        }
    }
}

/// The offset of an open file description.
///
/// Whoever moves it has the turn, from before it reads the offset until it has
/// stored the new one.  That makes each read(2), write(2) and lseek(2) one step
/// for all processes and threads that share the offset (POSIX.1-2017 XSH 2.9.7).
pub struct Position {
    offset: AtomicU64,
    turn: Turn,
}

impl Position {
    pub fn get(&self) -> u64 {
        self.offset.load(Ordering::Acquire)
    }

    /// The caller has the turn.
    pub fn set(&self, offset: u64) {
        self.offset.store(offset, Ordering::Release);
    }

    /// Go from `from` back to `to`, unless the offset has been moved since.
    pub fn move_back(&self, from: u64, to: u64) {
        let _ = self.offset.compare_exchange(from, to, Ordering::AcqRel, Ordering::Relaxed);
    }

    pub fn take_turn(&self) -> TurnGuard<'_> {
        self.turn.take()
    }
}

/// A lock that may be held across disk I/O.
///
/// Waiters get it in the order in which they came: whoever gives it back hands
/// it to the first of them, so a thread that asks again at once is served after
/// the others.
///
/// The thread that has it can take it again.  If that thread is killed while it
/// sleeps, it never runs again to release the lock; the next one takes it over.
/// Take a [`Position`]'s before a file's ([`write_turn`]), never two of a kind,
/// and hold no spin lock.
struct Turn(Mutex<TurnState>);

struct TurnState {
    /// 0, or the owner's thread id + 1.  Never 0 while somebody waits.
    owner: u64,
    /// The threads that wait, each once, in the order in which they came.  One
    /// that was killed stays until it would be served.
    waiters: VecDeque<Tid>,
}

/// Releases the turn, unless the thread already had it before.
pub struct TurnGuard<'a>(Option<&'a Turn>);

/// Most turns are over within so many ticks; a waiter sleeps only after them.
const POLL_TICKS: u64 = 2;
/// How often a sleeping waiter looks whether the owner was killed.
const OWNER_CHECK_TICKS: u64 = 10;

impl Turn {
    const fn new() -> Self {
        Self(Mutex::new(TurnState { owner: 0, waiters: VecDeque::new() }))
    }

    fn take(&self) -> TurnGuard<'_> {
        let tid = proc::current_tid();
        let me = tid + 1;
        {
            let mut turn = self.0.lock();
            if turn.owner == me {
                return TurnGuard(None);
            }
            if turn.owner == 0 {
                turn.owner = me;
                return TurnGuard(Some(self));
            }
            turn.waiters.push_back(tid);
        }
        let began = get_ticks();
        loop {
            let mut turn = self.0.lock();
            let polling = get_ticks() < began + POLL_TICKS;
            if !polling && turn.owner != me && proc::never_runs_again(turn.owner - 1) {
                turn.hand_over(); // perhaps to this thread
            }
            if turn.owner == me {
                return TurnGuard(Some(self));
            }
            // Go to sleep before the lock is released: the wake-up cannot come
            // too early.
            if !polling {
                proc::prepare_wait(get_ticks() + OWNER_CHECK_TICKS);
            }
            drop(turn);
            proc::schedule_parked(tid);
        }
    }
}

impl TurnState {
    /// The owner is done, or gone: the first waiter that is alive has the turn.
    ///
    /// The wake-up comes under the lock, and a waiter looks under the lock too.
    /// So it cannot come late, when the thread already waits for something else.
    fn hand_over(&mut self) {
        self.owner = 0;
        while let Some(tid) = self.waiters.pop_front() {
            if !proc::never_runs_again(tid) {
                self.owner = tid + 1;
                crate::ipc::waitlist::wake_tids(&[tid]);
                return;
            }
        }
    }
}

impl Drop for TurnGuard<'_> {
    fn drop(&mut self) {
        if let Some(turn) = self.0 {
            turn.0.lock().hand_over();
        }
    }
}

/// The turn to write to a file, whichever descriptions of it are used.  With it
/// an O_APPEND write finds the end of the file and writes there in one step, and
/// truncate(2), ftruncate(2) and O_TRUNC come before or after it:
/// "no intervening file modification operation shall occur" (POSIX write()).
///
/// Who changes the contents of a file that can be mapped has its turn, until the
/// page cache knows of the change.
///
/// A page fault waits for the turn too, after a file changed twice under it
/// (`handle_page_fault`), and its thread may have the turn of another file already:
/// write(2) from a mapping.  Such threads never wait for each other in a circle.
/// Each waits because it saw a change within its fault.  Whoever has the turn it
/// waits for and is in a fault himself made or let pass that change before that
/// fault, for he has the turn all through it.  So his fault began later than that of
/// the thread that waits for him, and so on; round a circle that is impossible.
pub fn write_turn(mount_idx: usize, inode: u64) -> TurnGuard<'static> {
    // Two files may share an entry: they then wait for each other, no more.
    const N: usize = 256;
    static TURNS: [Turn; N] = [const { Turn::new() }; N];
    let hash = (inode ^ (mount_idx as u64) << 32).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    TURNS[(hash >> 32) as usize % N].take()
}

/// A flock(2) lock.  It belongs to the description: a descriptor made by dup(2)
/// or fork(2) refers to the same lock, one from another open(2) does not.  The
/// record locks of fcntl(2) belong to the process and are in `FILE_LOCKS`; the
/// two kinds do not see each other.
struct Flock {
    owner: u64,
    mount_idx: usize,
    inode: u64,
    exclusive: bool,
}

static FLOCKS: Mutex<Vec<Flock>> = Mutex::new(Vec::new());

/// flock(2) on `fd`: `Some(exclusive)` locks or converts, `None` unlocks.
/// `false` if another description has a lock that excludes this one.
///
/// Call in the `PROCESS_TABLE` hold that found `fd` open: then the last close,
/// which removes the lock, comes later.
pub fn flock(fd: &FileDescriptor, exclusive: Option<bool>) -> bool {
    let mut locks = FLOCKS.lock();
    if let Some(exclusive) = exclusive {
        if locks.iter().any(|l| l.mount_idx == fd.mount_idx && l.inode == fd.inode
            && l.owner != fd.file.id && (exclusive || l.exclusive))
        {
            return false;
        }
    }
    locks.retain(|l| l.owner != fd.file.id);
    if let Some(exclusive) = exclusive {
        locks.push(Flock {
            owner: fd.file.id, mount_idx: fd.mount_idx, inode: fd.inode, exclusive,
        });
    }
    true
}

/// `fd` has left the table or message it was in.  If it was the last descriptor
/// of its description, release what that held (POSIX close()): nothing else frees
/// an AF_INET socket, timerfd, signalfd or inotify instance that a descriptor
/// refers to.  Pipe ends, AF_UNIX sockets, eventfds and the ends of a
/// pseudo-terminal count their descriptors themselves: see
/// `proc::release_detached_fd`, the only caller.
///
/// Call with no lock held.
pub fn last_close(fd: FileDescriptor) {
    let (is_file, is_inet) = (fd.is_file(), fd.is_inet_socket());
    // Another descriptor may be one that no table shows yet, of a child that is
    // being made: only the count tells.
    let Some(file) = Arc::into_inner(fd.file) else { return };
    match fd.file_type {
        FileType::TimerFd => crate::ipc::timerfd::close(fd.inode),
        FileType::SignalFd => crate::ipc::signalfd::close(fd.inode),
        FileType::InotifyFd => crate::ipc::inotify::close(fd.inode),
        _ if is_inet => crate::net::socket::socket_close(fd.inode),
        _ if is_file => {
            FLOCKS.lock().retain(|l| l.owner != file.id);
            if fd.file_type == FileType::RegularFile {
                super::procfs::forget_reader(file.id);
                let writable = file.flags.into_inner() & (flags::O_WRONLY | flags::O_RDWR) != 0;
                super::note_file_closed(&fd.open_path, writable, file.position.get());
            }
            // A file without a name lives until nothing refers to it (POSIX
            // unlink()).  Last: it sleeps for the disk, and a thread that is
            // killed there does nothing more.
            super::try_free_orphan_inode(fd.mount_idx, fd.inode);
        }
        _ => {}
    }
}
