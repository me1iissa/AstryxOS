//! Pipes — Inter-Process Communication
//!
//! Provides an in-kernel pipe mechanism for data transfer between threads/processes.
//! Used for shell pipelines and general IPC.
//!
//! ## Wake hooks (per `man 7 pipe`, `man 2 read`, `man 2 write`)
//!
//! When a reader finds an empty blocking pipe, it must park itself until
//! either data arrives or the write end is closed (EOF -> `read` returns 0).
//! Symmetrically, a writer that finds a full pipe parks until space is
//! available or the read end is closed (in which case `write` raises
//! `SIGPIPE` / returns `EPIPE`).
//!
//! Wait lists live OUTSIDE `PIPE_TABLE` so `PIPE_TABLE` is never held
//! across `schedule()`.  Lock order:
//!     `PIPE_*_WAITERS` -> `PIPE_TABLE` (waiter side)
//!     `PIPE_TABLE` -> drop -> `PIPE_*_WAITERS` (writer/closer side)
//! Both orders agree because no path holds both locks at once.  Identical
//! pattern to `crate::syscall::FUTEX_WAITERS` -> `THREAD_TABLE`.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use spin::Mutex;

use crate::ipc::waitlist::{ring_poll_bell_for, wake_tids, PollBellSource, WaitList};

/// POSIX write-atomicity threshold (`limits.h` `PIPE_BUF`; 4096 on Linux).
/// Writes of at most this many bytes land all-or-nothing and never
/// interleave with a concurrent writer's record (POSIX.1-2017 write(2),
/// pipe(7)).  This is a *semantic* bound, distinct from the ring capacity
/// below — POSIX only requires the ring capacity be at least `PIPE_BUF`.
const PIPE_BUF_SIZE: usize = 4096;

/// Default ring capacity for a newly created pipe — 64 KiB, matching the
/// Linux default documented in pipe(7) ("Since Linux 2.6.11, the pipe
/// capacity is 16 pages (i.e., 65,536 bytes ...)").
///
/// The ring used to be `PIPE_BUF`-sized (4 KiB, the bare POSIX minimum).
/// Combined with the POSIX block-on-full write contract, that
/// 16×-smaller-than-Linux capacity turns any bursty stdout/stderr producer
/// into a convoy: a diagnostic burst fills the ring, `writev(2)` parks for
/// seconds at a time, and — because stderr writes serialize under the libc
/// FILE lock — unrelated threads pile up behind the parked writer.
pub const PIPE_DEFAULT_CAPACITY: usize = 65536;

/// Upper bound accepted from fcntl(F_SETPIPE_SZ), mirroring the default
/// `/proc/sys/fs/pipe-max-size` limit (1 MiB) that applies to unprivileged
/// callers on Linux (fcntl(2)).
pub const PIPE_MAX_CAPACITY: usize = 1 << 20;

/// Next pipe ID.
static NEXT_PIPE_ID: AtomicU64 = AtomicU64::new(1);

/// A kernel pipe — a bounded ring buffer.
pub struct Pipe {
    pub id: u64,
    /// Ring storage.  Heap-allocated so capacity is per-pipe adjustable
    /// (fcntl F_SETPIPE_SZ) and `PIPE_TABLE`'s `Vec<Pipe>` reallocations
    /// stay cheap.  Invariant: `buffer.len()` is the pipe capacity, a
    /// power of two >= `PIPE_BUF_SIZE`.
    buffer: Vec<u8>,
    read_pos: usize,
    write_pos: usize,
    count: usize,
    /// Number of open write ends. When 0, reads past end return EOF.
    writers: u32,
    /// Number of open read ends.
    readers: u32,
    closed: bool,
}

impl Pipe {
    fn new(id: u64) -> Self {
        Self {
            id,
            buffer: alloc::vec![0; PIPE_DEFAULT_CAPACITY],
            read_pos: 0,
            write_pos: 0,
            count: 0,
            writers: 1,
            readers: 1,
            closed: false,
        }
    }

    /// Resize the ring to hold `want` bytes, per fcntl(2) F_SETPIPE_SZ:
    /// the kernel rounds the request up to the next power of two (with a
    /// floor of `PIPE_BUF_SIZE` — capacity may never drop below the POSIX
    /// atomicity bound), refuses to exceed `PIPE_MAX_CAPACITY` with
    /// `EPERM`, and refuses to shrink below the currently buffered byte
    /// count with `EBUSY`.  Returns the actual capacity on success.
    fn set_capacity(&mut self, want: usize) -> Result<usize, i32> {
        let mut cap = PIPE_BUF_SIZE;
        while cap < want {
            cap <<= 1;
            if cap > PIPE_MAX_CAPACITY {
                return Err(-1); // EPERM — beyond pipe-max-size
            }
        }
        if self.count > cap {
            return Err(-16); // EBUSY — unread data would not fit
        }
        // Linearize the live bytes into the new ring.
        let mut nb = alloc::vec![0u8; cap];
        let old_len = self.buffer.len();
        for i in 0..self.count {
            nb[i] = self.buffer[(self.read_pos + i) % old_len];
        }
        self.buffer = nb;
        self.read_pos = 0;
        self.write_pos = self.count % cap;
        Ok(cap)
    }

    /// Read up to `buf.len()` bytes from the pipe. Returns bytes read.
    pub fn read(&mut self, buf: &mut [u8]) -> usize {
        let cap = self.buffer.len();
        let to_read = buf.len().min(self.count);
        // SMAP bracket — `buf` typically points to user memory (the
        // syscall layer passes user `buf_ptr` through `from_raw_parts_mut`).
        // The bounded copy below runs synchronously under the PIPE_TABLE
        // lock, so AC=1 cannot leak past `to_read` iterations.  When
        // SMAP is not enabled, UserGuard collapses to a relaxed load.
        let _g = unsafe { crate::arch::x86_64::smap::UserGuard::new() };
        for i in 0..to_read {
            buf[i] = self.buffer[self.read_pos];
            self.read_pos = (self.read_pos + 1) % cap;
        }
        self.count -= to_read;
        to_read
    }

    /// Write up to `data.len()` bytes into the pipe. Returns bytes written.
    pub fn write(&mut self, data: &[u8]) -> usize {
        let cap = self.buffer.len();
        let space = cap - self.count;
        let to_write = data.len().min(space);
        // SMAP bracket — `data` typically points to user memory.
        let _g = unsafe { crate::arch::x86_64::smap::UserGuard::new() };
        for i in 0..to_write {
            self.buffer[self.write_pos] = data[i];
            self.write_pos = (self.write_pos + 1) % cap;
        }
        self.count += to_write;
        to_write
    }

    /// Check if the pipe has data available to read.
    pub fn has_data(&self) -> bool {
        self.count > 0
    }

    /// Check if write end is closed (EOF for readers).
    pub fn is_eof(&self) -> bool {
        self.writers == 0 && self.count == 0
    }

    /// Check if write end is closed (regardless of buffered data).  Used
    /// by the wait helper to short-circuit a parked reader when there is
    /// no possibility of more data ever arriving.
    pub fn writer_closed(&self) -> bool {
        self.writers == 0
    }

    /// Check if every read end is closed.  A blocking `write(2)` on such a
    /// pipe must fail with `EPIPE` rather than park forever (man 2 write).
    pub fn reader_closed(&self) -> bool {
        self.readers == 0
    }

    /// Available bytes (count of unread data).
    pub fn available(&self) -> usize {
        self.count
    }

    /// Free space remaining in the ring buffer.
    pub fn space(&self) -> usize {
        self.buffer.len() - self.count
    }

    /// Current ring capacity (fcntl F_GETPIPE_SZ).
    pub fn capacity(&self) -> usize {
        self.buffer.len()
    }
}

/// Atomic-write threshold per POSIX `pipe(7)` / `PIPE_BUF`: writes of at most
/// this many bytes to a pipe are guaranteed to be delivered atomically (never
/// interleaved with another writer and never split into a short write on a
/// blocking fd).  Exposed so the `write(2)` syscall layer can enforce the
/// all-or-block contract.
pub const PIPE_BUF: usize = PIPE_BUF_SIZE;

/// Global pipe table.
static PIPE_TABLE: Mutex<Vec<Pipe>> = Mutex::new(Vec::new());

/// Per-pipe reader wait queue.  Keyed by pipe id; the entry is dropped
/// when the last waiter departs to keep the map small in the steady state.
static PIPE_READ_WAITERS: Mutex<BTreeMap<u64, WaitList>> = Mutex::new(BTreeMap::new());

/// Per-pipe writer wait queue (used when `write()` would block on a full
/// buffer).  Same shape as `PIPE_READ_WAITERS`.
static PIPE_WRITE_WAITERS: Mutex<BTreeMap<u64, WaitList>> = Mutex::new(BTreeMap::new());

/// Outcome of a check-then-park call.
#[derive(Debug, PartialEq, Eq)]
pub enum WaitOutcome {
    /// Condition was already satisfied — caller may proceed without parking.
    Ready,
    /// Caller is now parked; the calling site MUST invoke `schedule()`.
    Enqueued,
    /// Pipe id no longer exists (e.g. both ends closed).  Treat as EBADF.
    Gone,
}

/// Create a new pipe. Returns the pipe ID.
pub fn create_pipe() -> u64 {
    let id = NEXT_PIPE_ID.fetch_add(1, Ordering::Relaxed);
    // Allocate + zero the ring (PIPE_DEFAULT_CAPACITY bytes) BEFORE taking the
    // global PIPE_TABLE lock, then insert the ready-made pipe under the lock.
    // Evaluating `Pipe::new(id)` as the `push` argument would run the 64 KiB
    // memset while the guard is held, serialising all pipe traffic
    // system-wide across the allocation — expensive on the FF IPC hot path,
    // which creates many pipes.
    let pipe = Pipe::new(id);
    PIPE_TABLE.lock().push(pipe);
    id
}

/// Read from a pipe by ID.
pub fn pipe_read(pipe_id: u64, buf: &mut [u8]) -> Option<usize> {
    let mut pipes = PIPE_TABLE.lock();
    let pipe = pipes.iter_mut().find(|p| p.id == pipe_id)?;
    Some(pipe.read(buf))
}

/// Read from a pipe by ID, then wake any writers parked for buffer space.
///
/// This is the canonical drain entry point for consumers that share a pipe
/// with a *blocking* writer (per `man 7 pipe`: a writer that fills the buffer
/// blocks until a reader removes data — the reader must therefore notify the
/// writer once it frees space, exactly as the symmetric `pipe_write` ->
/// `wake_readers` edge notifies a parked reader).  Without this wake a writer
/// parked in the blocking-write path (`sys_write_linux`) is woken only when an
/// fd closes, never when space is actually freed, which converts a transient
/// full-pipe stall into a permanent deadlock.
///
/// Locking: `pipe_read` takes and *drops* `PIPE_TABLE` before returning, so
/// `wake_writers_all` (which acquires `PIPE_WRITE_WAITERS` then, via
/// `wake_tids`, `THREAD_TABLE`) never nests under `PIPE_TABLE`.  Lock order
/// `PIPE_WRITE_WAITERS -> THREAD_TABLE` is preserved.
pub fn pipe_read_and_wake(pipe_id: u64, buf: &mut [u8]) -> Option<usize> {
    let n = pipe_read(pipe_id, buf)?;
    if n > 0 {
        // We freed `n` bytes — wake every writer parked waiting for space.
        wake_writers_all(pipe_id);
    }
    Some(n)
}

/// Write to a pipe by ID.
///
/// On a successful write of one or more bytes the caller should invoke
/// `wake_readers(pipe_id)` after dropping any unrelated locks, so a peer
/// thread blocked in `pipe_read` (or `poll`/`epoll_wait`) is woken
/// promptly.  The wake is NOT issued from inside the write helper itself
/// because callers in the syscall layer already separate "advance pipe
/// state" from "notify waiters" to keep `PIPE_TABLE` strictly disjoint
/// from `PIPE_*_WAITERS`.
pub fn pipe_write(pipe_id: u64, data: &[u8]) -> Option<usize> {
    let mut pipes = PIPE_TABLE.lock();
    let pipe = pipes.iter_mut().find(|p| p.id == pipe_id)?;
    Some(pipe.write(data))
}

/// Outcome of an atomic (`count <= PIPE_BUF`) deposit attempt.
#[derive(Debug, PartialEq, Eq)]
pub enum AtomicWrite {
    /// Every byte of `data` was deposited in one contiguous piece.
    Wrote,
    /// Not enough room for the whole record — NOTHING was written.  The
    /// caller must park (never publish a partial `<= PIPE_BUF` record).
    NoSpace,
    /// Pipe id no longer exists (both ends closed) — treat as `EBADF`.
    Gone,
}

/// Atomically deposit `data` iff the pipe has room for ALL of it, under a
/// SINGLE `PIPE_TABLE` critical section.
///
/// Per `man 7 pipe` (`PIPE_BUF`): a write of at most `PIPE_BUF` bytes is
/// delivered in one contiguous piece — never interleaved with another
/// writer's data and never split into a short write on a blocking fd.
/// Performing the space-check and the deposit under one lock is what
/// enforces that.  Two SEPARATE `PIPE_TABLE` acquisitions (a `pipe_space`
/// probe followed by `pipe_write`) let two concurrent atomic writers both
/// observe `space >= count`, after which the ring's self-cap
/// (`Pipe::write` copies `min(data.len(), space)`) publishes two
/// interleaved partial records.  This helper closes that window: the
/// check and the deposit are indivisible.
///
/// Returns `Wrote` once the whole record is deposited, `NoSpace` when the
/// buffer lacks room for all of `data` (nothing written — the caller
/// parks via [`wait_writable`] with `need == data.len()`), or `Gone` when
/// the pipe has vanished.
pub fn pipe_write_atomic(pipe_id: u64, data: &[u8]) -> AtomicWrite {
    let mut pipes = PIPE_TABLE.lock();
    let pipe = match pipes.iter_mut().find(|p| p.id == pipe_id) {
        Some(p) => p,
        None => return AtomicWrite::Gone,
    };
    if pipe.space() < data.len() {
        return AtomicWrite::NoSpace;
    }
    // Room for the whole record — deposit it in one shot.  `Pipe::write`
    // copies `min(data.len(), space)`, which given the guard above is
    // exactly `data.len()`, so the published record is whole and contiguous.
    let n = pipe.write(data);
    debug_assert_eq!(n, data.len(), "atomic pipe write must deposit the whole record");
    AtomicWrite::Wrote
}

/// True if every read end of `pipe_id` is closed (or the pipe no longer
/// exists).  Drives the `EPIPE` decision in the blocking-write path so a
/// writer that filled the buffer and then lost its reader fails per
/// `man 2 write` instead of parking forever.
pub fn pipe_reader_closed(pipe_id: u64) -> bool {
    let pipes = PIPE_TABLE.lock();
    pipes.iter().find(|p| p.id == pipe_id)
        .map(|p| p.reader_closed())
        .unwrap_or(true)
}

/// Number of pipes that exist, for the test that a failed call leaves none.
#[cfg(feature = "test-mode")]
pub fn pipe_count() -> usize {
    PIPE_TABLE.lock().len()
}

/// Free space (bytes) remaining in `pipe_id`'s ring buffer, or 0 if the pipe
/// no longer exists.  Used by the blocking-write atomicity check.
pub fn pipe_space(pipe_id: u64) -> usize {
    let pipes = PIPE_TABLE.lock();
    pipes.iter().find(|p| p.id == pipe_id)
        .map(|p| p.space())
        .unwrap_or(0)
}

/// Increment the writer count (e.g. when a second fd aliases the write-end).
pub fn pipe_add_writer(pipe_id: u64) {
    let mut pipes = PIPE_TABLE.lock();
    if let Some(pipe) = pipes.iter_mut().find(|p| p.id == pipe_id) {
        pipe.writers = pipe.writers.saturating_add(1);
    }
}

/// Increment the reader count (e.g. when `fork(2)` duplicates the fd table
/// and the child gains its own reference to the read-end).  Symmetric with
/// `pipe_add_writer`; without this bump a subsequent `close(2)` in either
/// process would drop the count to zero and cause the writer to observe a
/// premature `EPIPE` per POSIX `write(2)`.
pub fn pipe_add_reader(pipe_id: u64) {
    let mut pipes = PIPE_TABLE.lock();
    if let Some(pipe) = pipes.iter_mut().find(|p| p.id == pipe_id) {
        pipe.readers = pipe.readers.saturating_add(1);
    }
}

/// Test-only: number of references to the write end (0 if the pipe is gone).
#[cfg(feature = "test-mode")]
pub fn debug_writer_count(pipe_id: u64) -> usize {
    PIPE_TABLE.lock().iter().find(|p| p.id == pipe_id).map_or(0, |p| p.writers as usize)
}

/// Close the write end of a pipe.  When the writer count reaches zero,
/// every reader parked on `PIPE_READ_WAITERS` for this pipe id is woken
/// so it observes EOF (per `man 7 pipe`: "If all file descriptors
/// referring to the write end of a pipe have been closed, then an attempt
/// to read(2) from the pipe will see end-of-file (read(2) will return 0)").
pub fn pipe_close_writer(pipe_id: u64) {
    let became_eof = {
        let mut pipes = PIPE_TABLE.lock();
        match pipes.iter_mut().find(|p| p.id == pipe_id) {
            Some(pipe) => {
                pipe.writers = pipe.writers.saturating_sub(1);
                pipe.writers == 0
            }
            None => false,
        }
    };
    if became_eof {
        // Wake every reader waiting on this pipe — they must see EOF.
        wake_readers_all(pipe_id);
        // Also wake any writers parked for buffer space; without a peer
        // reader they would otherwise stall forever (in practice a SIGPIPE
        // path, but the wake still has to fire so the syscall returns).
        wake_writers_all(pipe_id);
    }
}

/// Close the read end of a pipe.  When the reader count reaches zero,
/// any writer parked waiting for buffer space must be woken so it can
/// observe `EPIPE` rather than block forever.
pub fn pipe_close_reader(pipe_id: u64) {
    let no_readers = {
        let mut pipes = PIPE_TABLE.lock();
        let result = if let Some(pipe) = pipes.iter_mut().find(|p| p.id == pipe_id) {
            pipe.readers = pipe.readers.saturating_sub(1);
            pipe.readers == 0
        } else {
            false
        };
        // Clean up pipes with no readers and no writers.
        pipes.retain(|p| p.readers > 0 || p.writers > 0);
        result
    };
    if no_readers {
        wake_writers_all(pipe_id);
        // Drop any reader waitlist that lingered (the pipe may have been
        // dropped by `retain` above).
        wake_readers_all(pipe_id);
    }
}

/// Drain — and DISCARD — all currently buffered bytes from `pipe_id`, mirroring
/// them to the serial console under the Firefox bring-up feature so the harness
/// still sees the child's stdout/stderr diagnostics.
///
/// This is the *inline* console-drain primitive used by the blocking-write path
/// to guarantee forward progress when the kernel-owned console drain
/// (`gui::terminal::poll_output`) is starved under heavy scheduler load: a
/// writer about to park on a full console pipe drains it here from its OWN
/// syscall context, freeing buffer space so its `write(2)` can proceed without
/// depending on any cooperatively-scheduled poll thread (POSIX.1-2017 write(2);
/// pipe(7)).
///
/// Returns the number of bytes drained.
///
/// Re-entrancy / locking: reads into a *kernel* buffer (no SMAP bracket, no
/// recursion into the user-buffer write path) via `pipe_read`, which takes and
/// DROPS `PIPE_TABLE` before returning — so no pipe lock is held across the
/// serial mirror, and the drain cannot recurse into the writer.  No reader wait
/// list is touched (the kernel console drain has no parked peer reader to wake);
/// the only wakeable party is the writer itself, which is the caller.
pub fn pipe_drain_console(pipe_id: u64) -> usize {
    let mut scratch = [0u8; PIPE_BUF_SIZE];
    let mut total = 0usize;
    loop {
        // The ring capacity can exceed this `PIPE_BUF_SIZE` scratch (the
        // default is 64 KiB per pipe(7); the launcher pipe is provisioned
        // larger still), so a full pipe may take several passes: each read
        // drains up to `scratch.len()` bytes and we loop until a short read
        // signals the ring is empty.  `pipe_read` returns None only if the
        // pipe id has vanished (both ends closed) — treat as "nothing more".
        let n = match pipe_read(pipe_id, &mut scratch) {
            Some(n) => n,
            None => break,
        };
        if n == 0 {
            break;
        }
        // Mirror to serial so the harness still captures child diagnostics,
        // exactly as `gui::terminal::poll_output` does for its drained chunks.
        #[cfg(any(feature = "xeyes-test", feature = "firefox-test-core"))]
        {
            let text = core::str::from_utf8(&scratch[..n]).unwrap_or("\u{FFFD}");
            crate::serial_println!("[CHILD-OUT] {}", text.trim_end_matches('\n'));
        }
        total += n;
        if n < scratch.len() {
            // Drained everything that was buffered.
            break;
        }
    }
    total
}

/// Ring capacity of `pipe_id` (fcntl F_GETPIPE_SZ).  `None` = no such pipe.
pub fn pipe_capacity(pipe_id: u64) -> Option<usize> {
    let pipes = PIPE_TABLE.lock();
    pipes.iter().find(|p| p.id == pipe_id).map(|p| p.capacity())
}

/// Set the ring capacity of `pipe_id` (fcntl F_SETPIPE_SZ semantics — see
/// `Pipe::set_capacity` for the rounding/EBUSY/EPERM contract).  On a
/// successful GROW, wakes any writer parked on the previously-full ring:
/// new space is a write-readiness edge exactly like a reader drain, so the
/// parked writer must re-evaluate (POSIX write(2) blocking contract).
pub fn pipe_set_capacity(pipe_id: u64, want: usize) -> Result<usize, i32> {
    let (res, grew) = {
        let mut pipes = PIPE_TABLE.lock();
        let pipe = match pipes.iter_mut().find(|p| p.id == pipe_id) {
            Some(p) => p,
            None => return Err(-9), // EBADF — pipe vanished
        };
        let before = pipe.capacity();
        let res = pipe.set_capacity(want);
        let grew = matches!(res, Ok(c) if c > before);
        (res, grew)
    };
    if grew {
        wake_writers_all(pipe_id);
    }
    res
}

/// Unread bytes in a pipe (FIONREAD, pipe(7)).
pub fn pipe_unread(pipe_id: u64) -> usize {
    PIPE_TABLE.lock().iter().find(|p| p.id == pipe_id).map_or(0, |p| p.available())
}

/// Check if a pipe has data.
pub fn pipe_has_data(pipe_id: u64) -> bool {
    let pipes = PIPE_TABLE.lock();
    pipes.iter().find(|p| p.id == pipe_id)
        .map(|p| p.has_data())
        .unwrap_or(false)
}

/// Check if a pipe's write end is closed.
pub fn pipe_is_eof(pipe_id: u64) -> bool {
    let pipes = PIPE_TABLE.lock();
    pipes.iter().find(|p| p.id == pipe_id)
        .map(|p| p.is_eof())
        .unwrap_or(true)
}

/// Check if every write end has been closed, regardless of whether the
/// ring buffer still has unread data.  POSIX `poll(2)` requires `POLLHUP`
/// on a pipe read-end whose writer has hung up; if data is still buffered
/// the kernel must report `POLLIN | POLLHUP` so userspace can drain the
/// remainder before observing EOF.  `pipe_is_eof` only fires once the
/// buffer is also empty, so it cannot drive the `POLLIN | POLLHUP`
/// composition on its own.
pub fn pipe_writer_closed(pipe_id: u64) -> bool {
    let pipes = PIPE_TABLE.lock();
    pipes.iter().find(|p| p.id == pipe_id)
        .map(|p| p.writer_closed())
        .unwrap_or(true)
}

// ── Wait / wake hooks ─────────────────────────────────────────────────────────

/// Atomic check-then-park for a reader on `pipe_id`.
///
/// Holds `PIPE_READ_WAITERS` across a brief `PIPE_TABLE` re-check so the
/// "pipe still empty?" decision and the "enqueue self as a waiter" step
/// happen under one critical section, mirroring the futex
/// `check-then-queue` pattern documented at
/// `crate::syscall::futex_wait_check_and_enqueue`.  Without that
/// discipline, a writer that fires its `wake_readers` between our check
/// and our enqueue would slip past us and we would park with no wake on
/// the way.
///
/// `wake_tick` is the absolute scheduler tick at which the kernel timer
/// auto-wakes a Blocked thread; pass `u64::MAX` for an indefinite block,
/// or a finite tick to honor a `poll` / `select` timeout.
///
/// Returns:
///   * `Ready`    — pipe already has data (or EOF).  Caller may retry the
///                  read without parking.
///   * `Enqueued` — caller is now in `Blocked`; caller MUST call
///                  `crate::sched::schedule()` after this returns.
///   * `Gone`     — pipe id no longer exists (caller treats as EBADF).
pub fn wait_readable(pipe_id: u64, wake_tick: u64) -> WaitOutcome {
    let tid = crate::proc::current_tid();
    let mut waiters = PIPE_READ_WAITERS.lock();

    // Brief re-check under the wait-list lock — see the doc-comment for
    // why this MUST be inside the critical section.  We take and drop
    // PIPE_TABLE while still holding PIPE_READ_WAITERS.  Lock order:
    // PIPE_READ_WAITERS -> PIPE_TABLE.  No path goes the other direction
    // (the writer/closer drop PIPE_TABLE before taking the wait-list).
    let outcome = {
        let pipes = PIPE_TABLE.lock();
        match pipes.iter().find(|p| p.id == pipe_id) {
            None => WaitOutcome::Gone,
            // Either data is buffered or the writer has closed and we
            // would observe EOF — in both cases the caller can return
            // immediately without parking.
            Some(p) if p.has_data() || p.writer_closed() => WaitOutcome::Ready,
            Some(_) => WaitOutcome::Enqueued,
        }
    };
    if matches!(outcome, WaitOutcome::Ready | WaitOutcome::Gone) {
        return outcome;
    }

    // Park the caller while still holding PIPE_READ_WAITERS.
    let entry = waiters.entry(pipe_id).or_insert_with(WaitList::new);
    entry.enqueue_self_blocked(tid, wake_tick, crate::proc::WaitClass::Interruptible);
    drop(waiters);
    WaitOutcome::Enqueued
}

/// Needs-aware check-then-park for a writer on `pipe_id`.  Symmetric with
/// `wait_readable`; a writer parks unless it can make the progress it
/// needs.  `need` is the number of free bytes the writer requires before it
/// should re-attempt:
///   * atomic write (`count <= PIPE_BUF`): `need == count` — the writer
///     must NOT wake until the whole record fits, or it would spin
///     check -> Ready-on-any-space -> retry -> still-can't-write at 100%
///     CPU (a write into `0 < space < count` makes no progress);
///   * large write (`count > PIPE_BUF`): `need == 1` — any free byte is
///     forward progress.
///
/// `Ready` is returned when `space() >= need` (enough room to advance) OR
/// `readers == 0` (the writer must wake to observe `EPIPE`).  Otherwise the
/// caller is parked.  The re-check runs under `PIPE_WRITE_WAITERS` while
/// briefly holding `PIPE_TABLE`, closing the TOCTOU window against a reader
/// drain that frees space between the caller's own space probe and the park:
/// a drain that frees `>= need` wakes us (`wake_writers_all`) and we
/// re-evaluate; a drain that frees `< need` leaves the predicate `Enqueued`
/// here, so we genuinely park rather than spin (no spurious wake-consume).
pub fn wait_writable(pipe_id: u64, need: usize, wake_tick: u64) -> WaitOutcome {
    let tid = crate::proc::current_tid();
    let mut waiters = PIPE_WRITE_WAITERS.lock();

    let outcome = {
        let pipes = PIPE_TABLE.lock();
        match pipes.iter().find(|p| p.id == pipe_id) {
            None => WaitOutcome::Gone,
            Some(p) if p.space() >= need || p.readers == 0 => WaitOutcome::Ready,
            Some(_) => WaitOutcome::Enqueued,
        }
    };
    if matches!(outcome, WaitOutcome::Ready | WaitOutcome::Gone) {
        return outcome;
    }

    let entry = waiters.entry(pipe_id).or_insert_with(WaitList::new);
    entry.enqueue_self_blocked(tid, wake_tick, crate::proc::WaitClass::Interruptible);
    drop(waiters);
    WaitOutcome::Enqueued
}

/// Wake every reader parked on `pipe_id`.  Idempotent — a no-op when no
/// waiters are registered.  The split between draining TIDs (under
/// `PIPE_READ_WAITERS`) and flipping thread state (under `THREAD_TABLE`)
/// avoids holding two locks simultaneously, identical to FUTEX_WAKE.
///
/// Bounded variant `wake_readers(pipe_id, n)` is intentionally not
/// exposed: pipe data is universally consumable so waking one reader vs.
/// many makes no spec-visible difference and the all-wake path matches
/// `wake_up_interruptible_all` in mainline pipe-EOF semantics.
pub fn wake_readers_all(pipe_id: u64) {
    let drained = {
        let mut waiters = PIPE_READ_WAITERS.lock();
        match waiters.get_mut(&pipe_id) {
            Some(list) => {
                let v = list.drain_all();
                if list.is_empty() { waiters.remove(&pipe_id); }
                v
            }
            None => Vec::new(),
        }
    };
    wake_tids(&drained);
    // Also kick the global poll bell so any poll/epoll/select caller
    // watching this pipe re-evaluates immediately rather than waiting
    // for its resync tick.
    ring_poll_bell_for(PollBellSource::Pipe);
}

/// Wake every writer parked on `pipe_id`.
pub fn wake_writers_all(pipe_id: u64) {
    let drained = {
        let mut waiters = PIPE_WRITE_WAITERS.lock();
        match waiters.get_mut(&pipe_id) {
            Some(list) => {
                let v = list.drain_all();
                if list.is_empty() { waiters.remove(&pipe_id); }
                v
            }
            None => Vec::new(),
        }
    };
    wake_tids(&drained);
    ring_poll_bell_for(PollBellSource::Pipe);
}

/// Best-effort cleanup: remove `tid` from this pipe's reader wait list.
/// Called by callers that returned from `schedule()` having timed out or
/// been interrupted, to ensure they do not leak a stale entry.
pub fn waiter_cleanup_reader(pipe_id: u64, tid: u64) {
    let mut waiters = PIPE_READ_WAITERS.lock();
    if let Some(list) = waiters.get_mut(&pipe_id) {
        list.remove_tid(tid);
        if list.is_empty() {
            waiters.remove(&pipe_id);
        }
    }
}

/// Best-effort cleanup for a writer that was parked on `pipe_id`.
pub fn waiter_cleanup_writer(pipe_id: u64, tid: u64) {
    let mut waiters = PIPE_WRITE_WAITERS.lock();
    if let Some(list) = waiters.get_mut(&pipe_id) {
        list.remove_tid(tid);
        if list.is_empty() {
            waiters.remove(&pipe_id);
        }
    }
}

/// Test-only diagnostic: returns the number of reader TIDs currently
/// parked on `pipe_id`.  Exposed to the in-kernel test runner so wake-up
/// invariants ("0 waiters after wake_readers_all") can be asserted.
pub fn debug_reader_waiter_count(pipe_id: u64) -> usize {
    let waiters = PIPE_READ_WAITERS.lock();
    waiters.get(&pipe_id).map(|l| l.len()).unwrap_or(0)
}

/// Test-only diagnostic: returns the number of writer TIDs currently
/// parked on `pipe_id`.
pub fn debug_writer_waiter_count(pipe_id: u64) -> usize {
    let waiters = PIPE_WRITE_WAITERS.lock();
    waiters.get(&pipe_id).map(|l| l.len()).unwrap_or(0)
}

/// Test-only: enqueue `tid` directly onto `pipe_id`'s writer wait list,
/// simulating a writer parked in `wait_writable` WITHOUT requiring a second
/// CPU to actually run `pipe_write_blocking` and `schedule()` away.  Unlike
/// `wait_writable`/`enqueue_self_blocked` this does NOT touch `THREAD_TABLE`
/// (the tid need not name a live Blocked thread), so the in-suite drainer can
/// assert the reader-wakes-writer edge deterministically on a single core.
#[cfg(any(feature = "test-mode", feature = "firefox-test-core"))]
pub fn test_enqueue_writer_waiter(pipe_id: u64, tid: u64) {
    let mut waiters = PIPE_WRITE_WAITERS.lock();
    waiters.entry(pipe_id).or_insert_with(WaitList::new).push_tid_raw(tid);
}
