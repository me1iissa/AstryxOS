//! AF_UNIX (UNIX domain) socket implementation.
//!
//! Provides local inter-process communication via named (path-based) and
//! unnamed (socketpair) UNIX sockets.
//!
//! Supports two socket types per `man 7 unix`:
//!   * `SOCK_STREAM`    — reliable byte-stream, no message boundaries.
//!   * `SOCK_SEQPACKET` — reliable, ordered, datagram-style messages with
//!     preserved boundaries.  A `read`/`recvmsg` returns at most one full
//!     sender-side message; if the receiver buffer is shorter than the
//!     message, the tail is discarded and `MSG_TRUNC` is set in the
//!     resulting `msghdr.msg_flags` (caller-side responsibility).
//!
//! # Concurrency
//! All state is protected by a single global Mutex.  Safe on AstryxOS's
//! single-CPU non-preemptive kernel model.

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;
use spin::Mutex;
use core::sync::atomic::{AtomicUsize, Ordering};

/// Number of live (non-`Free`) slots in the global AF_UNIX socket TABLE.
/// Maintained by [`claim_slot`] / [`release_slot`], the only two places a
/// slot changes between `Free` and in-use.  Mirrored outside the lock so
/// diagnostics (kdb `unix-table`, the test suite) can read it cheaply.
static UNIX_IN_USE: AtomicUsize = AtomicUsize::new(0);

/// High-water mark of [`UNIX_IN_USE`] since boot.  Lets an investigator see
/// the peak AF_UNIX pressure a workload generated, which is how a transient
/// table exhaustion (socket(2) → `ENFILE`) is confirmed after the fact.
static UNIX_HIGH_WATER: AtomicUsize = AtomicUsize::new(0);

/// Number of AF_UNIX slots currently in use (every one of them owned by at
/// least one open file description or by a listener's pending queue).
pub fn in_use() -> usize { UNIX_IN_USE.load(Ordering::Relaxed) }

/// Peak number of simultaneously-live AF_UNIX slots observed since boot.
pub fn high_water() -> usize { UNIX_HIGH_WATER.load(Ordering::Relaxed) }

// ── Limits ───────────────────────────────────────────────────────────────────

/// System-wide number of AF_UNIX socket slots.  When every slot is in use,
/// socket(2) and socketpair(2) fail with `ENFILE` and connect(2) cannot
/// create the server-side endpoint (also `ENFILE`).
///
/// A slot is ~0.5 KiB of static state; the 32 KiB receive ring is allocated
/// from the kernel heap only while the slot is a connected endpoint (see
/// `recv_buf`), so the table size costs static memory only.
pub const MAX_UNIX_SOCKETS: usize = 512;
/// Maximum path length for AF_UNIX addresses (Linux: 108 bytes).
const UNIX_PATH_MAX: usize = 108;
/// Receive buffer per socket (bytes — ring buffer).
/// Sized at 32 KiB to support X11 PutImage payloads (small-medium windows).
const RECV_BUF_CAP: usize = 32768;
/// Upper clamp for the listen(2) `backlog` argument.  POSIX listen() lets the
/// implementation silently reduce an over-large hint; a negative or larger
/// value is clamped to this.  A listener holds at most `backlog + 1` pending
/// connections; each one occupies a table slot until accepted.
pub const LISTEN_BACKLOG_MAX: usize = 128;
/// Maximum number of queued message-length records for a SOCK_SEQPACKET
/// socket.  Each `write` consumes one slot; each `read` releases one.
/// Sized for typical IPC bursts; a slow reader receiving more than this many
/// outstanding messages will see the writer get -EAGAIN.
const SEQ_QUEUE_CAP: usize = 64;

/// AF_UNIX socket type per `man 7 unix`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SockKind {
    /// `SOCK_STREAM` — reliable byte-stream, no message boundaries.
    Stream,
    /// `SOCK_SEQPACKET` — reliable, ordered datagrams with preserved
    /// message boundaries.  See `man 7 unix` §SOCK_SEQPACKET.
    SeqPacket,
}

// ── Socket state ─────────────────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UnixState {
    Free,
    Unbound,
    Bound,
    Listening,
    Connected,
}

// ── Socket entry ─────────────────────────────────────────────────────────────

struct UnixSocket {
    state:       UnixState,
    /// Socket type — `Stream` (byte-stream) or `SeqPacket` (boundary-preserving
    /// datagrams).  Set at creation (socket(2)/socketpair(2)) and inherited by
    /// peer sockets created by accept(2)/connect(2).
    kind:        SockKind,
    /// The bound name (see `unix_name`), empty if there is none.
    path:        Vec<u8>,
    peer_id:     u64,
    /// Receive ring.  Allocated only while the slot is a connected endpoint
    /// (socketpair(2) / connect(2)); `None` for unbound, bound and listening
    /// sockets, which never receive stream data.  Freed with the slot.
    recv_buf:    Option<Box<[u8]>>,
    recv_head:   usize,
    recv_tail:   usize,
    /// Monotonic count of bytes ever *pushed* into `recv_buf` and ever
    /// *popped* out of it.  Unlike the wrapping `recv_head`/`recv_tail`
    /// indices, these never reset on read, so they form a stable absolute
    /// stream position for the live connection (`recv_pushed - recv_popped
    /// == recv_available()`).  Used to bind a queued `SCM_RIGHTS` control
    /// message to the exact stream offset at which it was sent, so an
    /// ancillary-only frame (`iov_len == 0`) is still a *readable message*
    /// per `recvmsg(2)` / `unix(7)` / POSIX.1-2017 SCM_RIGHTS, and so a
    /// reader draining an earlier data-only frame does not prematurely
    /// receive a later frame's fds.
    recv_pushed: u64,
    recv_popped: u64,
    /// SEQPACKET message-boundary queue: each entry records the length of
    /// one outstanding sender-side message in `recv_buf`.  Unused for STREAM.
    /// Implemented as a small ring; `seq_head` is dequeue, `seq_tail` is
    /// enqueue.  Number of queued messages = `(tail - head) mod CAP`.
    seq_lens:    [u32; SEQ_QUEUE_CAP],
    seq_head:    usize,
    seq_tail:    usize,
    /// Pending (connected, not yet accepted) server-side endpoints of a
    /// `Listening` socket, oldest first.  The queue OWNS each entry: a queued
    /// slot has no file descriptor, so it is freed here if the listener is
    /// torn down before accept(2) hands it to a descriptor.  Capacity for
    /// `backlog_max + 1` entries is reserved by listen(2), so connect(2)
    /// never allocates while queueing.
    backlog:     Vec<u64>,
    /// listen(2) `backlog` argument after clamping.  The queue is full when
    /// it holds more than this many entries.
    backlog_max: usize,
    /// Per IEEE 1003.1 §shutdown.  `shut_rd` makes subsequent local reads
    /// return 0 (EOF).  `shut_wr` makes subsequent local writes fail with
    /// -EPIPE *and* causes the peer's reads to observe EOF — modelled by
    /// flipping the peer's `shut_rd`, since we have no FIN-equivalent on
    /// the in-memory pipe.
    shut_rd:     bool,
    shut_wr:     bool,
    /// "No more bytes will ever arrive" — set on this socket when its peer
    /// performs `shutdown(SHUT_WR)` or fully closes.  Distinct from the local
    /// `shut_rd` (SHUT_RD discards queued data and EOFs immediately per
    /// IEEE 1003.1 §shutdown): with `rx_eof` the reader first DRAINS any
    /// bytes already queued in `recv_buf` and only then observes the orderly
    /// EOF — the recv(2) contract for a peer that performed an orderly
    /// shutdown ("return 0 once all queued data is consumed").  Feeds the
    /// `POLLIN`/`POLLRDHUP` readiness edges via [`read_shutdown`].
    rx_eof:      bool,
    /// The peer endpoint has FULLY closed (last open file description gone).
    /// Set together with severing our `peer_id` back-pointer in [`close`], so
    /// no code path can ever dereference the freed — and possibly RECYCLED —
    /// peer slot through us.  Drives `POLLHUP` ([`fully_hung_up`]), the
    /// always-writable EPIPE fast-path ([`writable`]), and write(2) → -EPIPE.
    peer_closed: bool,
    /// Count of open file-description references to this socket slot.
    ///
    /// `socket(2)` / `socketpair(2)` initialise this to 1.  Every call that
    /// duplicates an open file description pointing at this slot — `dup(2)`,
    /// `dup2(2)`, `dup3(2)`, and the fd-table copy performed by `fork(2)` and
    /// `clone(2)` without `CLONE_FILES` — must call `inc_ref(id)` to bump this
    /// count.  `close(2)` decrements it; only when the count reaches zero is
    /// the slot actually recycled and the peer notified of the orderly close.
    /// This mirrors the POSIX requirement that "all file descriptors referring
    /// to the same open socket description" share a single underlying object
    /// (POSIX.1-2017 §2.14, `man 2 fork`: "file descriptors shall be
    /// duplicated", `man 2 dup`).
    ref_count:   u32,
    /// Credentials of the process that created (or, in the case of an
    /// accept-side socket, connected) this socket endpoint.  Captured at the
    /// moment the slot transitions out of `Free` so that subsequent
    /// `getsockopt(SO_PEERCRED)` calls on the peer can return the credentials
    /// of *this* endpoint's creator — per `unix(7)` SO_PEERCRED: "returns the
    /// credentials of the peer process connected to this socket … the
    /// credentials are those that were in effect at the time of the call to
    /// connect(2) or socketpair(2)."  Stored as PID/UID/GID; default values
    /// of (0, 0, 0) before initialisation are deliberately equivalent to
    /// "kernel-owned" and surface a structurally-detectable absence to
    /// authorisers that compare against a non-zero allowlist.
    creator_pid: u64,
    creator_uid: u32,
    creator_gid: u32,
    /// A just-freed slot whose undelivered `SCM_RIGHTS` descriptors are still
    /// being released by [`close`].  It is `Free` (not counted as in use) but
    /// cannot be claimed until the drain finishes, so the drain can never
    /// reach descriptors queued for a new owner of the same index.
    draining:    bool,
}

impl UnixSocket {
    const fn zeroed() -> Self {
        Self {
            state:       UnixState::Free,
            kind:        SockKind::Stream,
            path:        Vec::new(),
            peer_id:     u64::MAX,
            recv_buf:    None,
            recv_head:   0,
            recv_tail:   0,
            recv_pushed: 0,
            recv_popped: 0,
            seq_lens:    [0u32; SEQ_QUEUE_CAP],
            seq_head:    0,
            seq_tail:    0,
            backlog:     Vec::new(),
            backlog_max: 0,
            shut_rd:     false,
            shut_wr:     false,
            rx_eof:      false,
            peer_closed: false,
            ref_count:   0,
            creator_pid: 0,
            creator_uid: 0,
            creator_gid: 0,
            draining:    false,
        }
    }

    /// Return every field to its `Free` value and release the per-slot heap
    /// state (receive ring, pending queue).
    fn reset(&mut self) {
        self.state       = UnixState::Free;
        self.recv_buf    = None;
        self.backlog     = Vec::new();
        self.backlog_max = 0;
        self.kind        = SockKind::Stream;
        self.path        = Vec::new();
        self.peer_id     = u64::MAX;
        self.recv_head   = 0;
        self.recv_tail   = 0;
        self.recv_pushed = 0;
        self.recv_popped = 0;
        self.seq_head    = 0;
        self.seq_tail    = 0;
        self.shut_rd     = false;
        self.shut_wr     = false;
        self.rx_eof      = false;
        self.peer_closed = false;
        self.ref_count   = 0;
        self.creator_pid = 0;
        self.creator_uid = 0;
        self.creator_gid = 0;
    }

    fn recv_available(&self) -> usize {
        (self.recv_tail + RECV_BUF_CAP - self.recv_head) % RECV_BUF_CAP
    }

    fn recv_space(&self) -> usize {
        RECV_BUF_CAP - 1 - self.recv_available()
    }

    fn push(&mut self, data: &[u8]) -> usize {
        let ring = match self.recv_buf.as_deref_mut() {
            Some(r) => r,
            None => return 0,
        };
        let n = data.len().min(RECV_BUF_CAP - 1
            - (self.recv_tail + RECV_BUF_CAP - self.recv_head) % RECV_BUF_CAP);
        // SMAP bracket — `data` is typically a user-VA slice forwarded
        // from the syscall layer (sys_write_linux / sendmsg / sendto).
        // The bounded loop runs under the TABLE lock with no schedule
        // points, so AC=1 cannot leak.  Collapses to a relaxed load on
        // CPUs without SMAP.
        let _g = unsafe { crate::arch::x86_64::smap::UserGuard::new() };
        for &b in &data[..n] {
            ring[self.recv_tail] = b;
            self.recv_tail = (self.recv_tail + 1) % RECV_BUF_CAP;
        }
        self.recv_pushed = self.recv_pushed.wrapping_add(n as u64);
        n
    }

    fn pop(&mut self, buf: &mut [u8]) -> usize {
        let ring = match self.recv_buf.as_deref() {
            Some(r) => r,
            None => return 0,
        };
        let n = buf.len().min((self.recv_tail + RECV_BUF_CAP - self.recv_head) % RECV_BUF_CAP);
        // SMAP bracket — `buf` is typically a user-VA slice.
        let _g = unsafe { crate::arch::x86_64::smap::UserGuard::new() };
        for byte in &mut buf[..n] {
            *byte = ring[self.recv_head];
            self.recv_head = (self.recv_head + 1) % RECV_BUF_CAP;
        }
        self.recv_popped = self.recv_popped.wrapping_add(n as u64);
        n
    }

    /// Absolute stream position of the *next* byte that will be pushed —
    /// the offset to bind a queued `SCM_RIGHTS` batch to (see `recv_pushed`).
    fn enqueue_offset(&self) -> u64 {
        self.recv_pushed
    }
}

// ── Global socket table ───────────────────────────────────────────────────────

struct Table([UnixSocket; MAX_UNIX_SOCKETS]);

static TABLE: Mutex<Table> = Mutex::new(Table([UnixSocket::ZERO; MAX_UNIX_SOCKETS]));

impl UnixSocket { const ZERO: Self = Self::zeroed(); }

/// Take the lowest `Free` slot (other than `skip`), reset it and mark it
/// `state`.  The caller finishes initialising it.  Returns `None` when the
/// table is full.  Every transition out of `Free` goes through here so the
/// in-use count is exact.
fn claim_slot(t: &mut Table, skip: u64, state: UnixState) -> Option<usize> {
    let i = t.0.iter().enumerate()
        .position(|(i, s)| i as u64 != skip && claimable(s))?;
    let s = &mut t.0[i];
    s.reset();
    s.state = state;
    s.ref_count = 1;
    let live = UNIX_IN_USE.fetch_add(1, Ordering::Relaxed) + 1;
    UNIX_HIGH_WATER.fetch_max(live, Ordering::Relaxed);
    Some(i)
}

/// A slot [`claim_slot`] may hand out.
fn claimable(s: &UnixSocket) -> bool {
    s.state == UnixState::Free && !s.draining
}

/// Return slot `i` to `Free`, releasing its receive ring and pending queue.
/// The only transition into `Free`.
fn release_slot(t: &mut Table, i: usize) {
    if t.0[i].state == UnixState::Free { return; }
    t.0[i].reset();
    UNIX_IN_USE.fetch_sub(1, Ordering::Relaxed);
}

/// Test hook: while set, [`new_recv_buf`] fails as if the heap were
/// exhausted.  Lets the test suite check that a full table is reported as
/// `ENFILE`, not `ENOMEM`, without exhausting the real heap.  Compiled only
/// into test-suite kernels: no other build has the switch or the check.
#[cfg(feature = "test-mode")]
static FAIL_RING_ALLOC: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Make every receive-ring allocation fail (`true`) or behave normally
/// (`false`).  Test-suite kernels only; see [`FAIL_RING_ALLOC`].
#[cfg(feature = "test-mode")]
pub fn set_fail_ring_alloc(fail: bool) { FAIL_RING_ALLOC.store(fail, Ordering::Relaxed); }

/// `close` calls that found the slot already `Free`: a reference was dropped
/// twice, and had the slot been reused, someone else's socket would have closed.
#[cfg(feature = "test-mode")]
pub static CLOSED_FREE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Allocate one zeroed receive ring on the heap (never on the stack: 32 KiB
/// would not fit a kernel stack).  `None` if the heap cannot satisfy it.
fn new_recv_buf() -> Option<Box<[u8]>> {
    #[cfg(feature = "test-mode")]
    if FAIL_RING_ALLOC.load(Ordering::Relaxed) { return None; }
    let mut v: Vec<u8> = Vec::new();
    if v.try_reserve_exact(RECV_BUF_CAP).is_err() { return None; }
    v.resize(RECV_BUF_CAP, 0);
    Some(v.into_boxed_slice())
}


// ── Public API ────────────────────────────────────────────────────────────────

/// Credentials of the process opening / connecting / creating a socket end.
///
/// Captured at the moment the kernel allocates a socket slot on behalf of a
/// userland call (socket(2), connect(2), accept(2), socketpair(2)) so that a
/// later `getsockopt(SO_PEERCRED)` on the peer end can return the credentials
/// of the process that built this end — per `unix(7)` SO_PEERCRED, which
/// requires the *peer's* identity at connect/socketpair time, not the
/// caller's.  All authorisation flows that rely on SO_PEERCRED (D-Bus
/// authentication, the Mozilla content-process sandbox broker) depend on
/// this semantic.
#[derive(Clone, Copy, Debug)]
pub struct PeerCreds {
    pub pid: u64,
    pub uid: u32,
    pub gid: u32,
}

/// Normalise an AF_UNIX address slice into the byte sequence that is stored
/// in (and matched against) a socket slot's `path`.
///
/// Two namespaces per `man 7 unix`:
///   * **pathname** — `addr[0] != 0`: a NUL-terminated filesystem path.  The
///     stored name is the bytes up to (excluding) the first NUL.  This is the
///     historical behaviour; pathnames never contain a leading NUL.
///   * **abstract** — `addr[0] == 0`: an abstract-namespace name.  Its length
///     is taken from the address length (`addr.len()` here, since the syscall
///     layer already sliced to `addrlen - sizeof(sa_family)`), it is NOT
///     NUL-terminated, and it MAY contain embedded NULs.  The stored name is
///     the *entire* slice, leading NUL included — which makes it disjoint from
///     every pathname name (a pathname can never begin with a NUL) and keeps
///     embedded NULs significant rather than truncating at the first one.
///
/// A pathname is absolute here: the syscall layer has applied the working
/// directory, so it may be longer than the `sun_path` it came from.
///
/// Returns the slice to store/match; an abstract name is capped at
/// `UNIX_PATH_MAX`, which the syscall layer's copy of `sun_path` is too.  An empty
/// `addr` returns an empty slice (the caller maps that to EINVAL where the
/// contract requires a non-empty name).
fn unix_name(addr: &[u8]) -> &[u8] {
    if addr.first() == Some(&0) {
        // Abstract namespace: length is addrlen-derived; embedded NULs kept.
        &addr[..addr.len().min(UNIX_PATH_MAX)]
    } else {
        // Pathname: NUL-terminated C string.
        let raw_len = addr.iter().position(|&b| b == 0).unwrap_or(addr.len());
        &addr[..raw_len]
    }
}

/// True if `name` (as returned by [`unix_name`]) is an abstract-namespace
/// name (leading NUL) rather than a filesystem pathname.
fn is_abstract(name: &[u8]) -> bool {
    name.first() == Some(&0)
}

/// Allocate an unbound socket.  Returns `u64::MAX` when the system-wide
/// table is full (the socket(2) caller reports `ENFILE`).  No receive ring is
/// allocated until the socket is connected.
pub fn create(kind: SockKind, creds: PeerCreds) -> u64 {
    let mut t = TABLE.lock();
    let i = match claim_slot(&mut t, u64::MAX, UnixState::Unbound) {
        Some(i) => i,
        None => return u64::MAX,
    };
    let s = &mut t.0[i];
    s.kind        = kind;
    s.creator_pid = creds.pid;
    s.creator_uid = creds.uid;
    s.creator_gid = creds.gid;
    i as u64
}

pub fn bind(id: u64, path: &[u8]) -> i64 {
    if id as usize >= MAX_UNIX_SOCKETS { return -9; }
    // Select pathname vs abstract namespace per `man 7 unix`.  A pathname is
    // NUL-terminated (stored up to the first NUL); an abstract name (leading
    // NUL) keeps its full addrlen-derived length and any embedded NULs.  Using
    // the same normaliser for bind and connect guarantees a name bound here
    // matches a name connected later in *both* namespaces.
    let new_path = unix_name(path);
    // A zero-length name is not bindable (POSIX/`man 7 unix`: an autobind
    // would be requested with addrlen == sizeof(sa_family); here addrlen > 2
    // is already guaranteed by the syscall layer, but an all-empty slice is
    // still rejected defensively as EINVAL).
    if new_path.is_empty() { return -22; }
    let owned = Vec::from(new_path); // allocated with the table lock not held
    let mut t = TABLE.lock();
    for (i, s) in t.0.iter().enumerate() {
        if i as u64 == id { continue; }
        if (s.state == UnixState::Bound || s.state == UnixState::Listening)
            && s.path == new_path
        {
            return -98; // EADDRINUSE
        }
    }
    let s = &mut t.0[id as usize];
    if s.state == UnixState::Free    { return -9;  }
    if s.state != UnixState::Unbound { return -22; }
    s.path = owned;
    s.state = UnixState::Bound;
    0
}

/// listen(2).  `backlog` is clamped to `0..=LISTEN_BACKLOG_MAX` (a negative
/// value means "the maximum", as POSIX lets the implementation pick the
/// limit).  The queue is full when it holds more than `backlog` pending
/// connections.  A second listen() on a listening socket updates the limit;
/// raising it wakes connect(2) callers blocked on the full queue.
pub fn listen(id: u64, backlog: i64) -> i64 {
    if id as usize >= MAX_UNIX_SOCKETS { return -9; }
    let max = if backlog < 0 || backlog as u64 > LISTEN_BACKLOG_MAX as u64 {
        LISTEN_BACKLOG_MAX
    } else {
        backlog as usize
    };
    let mut t = TABLE.lock();
    let s = &mut t.0[id as usize];
    match s.state {
        UnixState::Bound | UnixState::Unbound | UnixState::Listening => {}
        UnixState::Free => return -9,
        _ => return -22,
    }
    // Reserve room for `max + 1` entries now so connect(2) never allocates
    // (and so can never fail half-way) when it queues a connection.
    let want = max + 1;
    if s.backlog.capacity() < want
        && s.backlog.try_reserve_exact(want - s.backlog.len()).is_err()
    {
        return -105; // ENOBUFS
    }
    let grew = s.state == UnixState::Listening && max > s.backlog_max;
    s.backlog_max = max;
    s.state = UnixState::Listening;
    drop(t);
    if grew {
        crate::ipc::waitlist::ring_poll_bell_for(
            crate::ipc::waitlist::PollBellSource::UnixShutdown);
    }
    0
}

/// Index of the listening socket bound to `name`, if any.
fn find_listener(t: &Table, name: &[u8]) -> Option<usize> {
    t.0.iter().position(|s| s.state == UnixState::Listening
        && s.path == name)
}

/// True when the pending queue of listener `s` cannot take another entry.
fn queue_full(s: &UnixSocket) -> bool {
    s.backlog.len() > s.backlog_max
}

/// One connect(2) attempt.  Never blocks: when the listener's pending queue
/// is full it returns `-EAGAIN` WITHOUT allocating anything, and the
/// syscall layer either reports that (non-blocking socket, per unix(7)) or
/// parks until [`connect_would_not_block`] and retries.
///
/// Errors are reported in this order: the caller's own socket (EBADF,
/// EISCONN, EINVAL), the name (ENOENT / ECONNREFUSED), the type
/// (EPROTOTYPE), a full queue (EAGAIN), a full table (ENFILE).  The two
/// receive rings are allocated only once every check has passed, so a probe
/// of a missing name never fails with ENOMEM and a full queue costs nothing.
///
/// On success the client becomes `Connected` to a freshly allocated
/// server-side endpoint that is owned by the listener's pending queue until
/// accept(2) hands it to a descriptor.
pub fn connect(id: u64, path: &[u8], _client_creds: PeerCreds) -> i64 {
    if id as usize >= MAX_UNIX_SOCKETS { return -9; }
    // Select pathname vs abstract namespace per `man 7 unix`, using the same
    // normaliser as bind() so a bound name matches.  Abstract names keep their
    // full addrlen-derived length and embedded NULs; pathnames are NUL-stripped.
    let search = unix_name(path);
    if search.is_empty() { return -22; } // EINVAL — empty name is not connectable
    let abstract_ns = is_abstract(search);
    // The rings of the new connection.  Allocated with the table lock
    // dropped, after a first pass of the checks below; the second pass then
    // re-validates everything under the lock.  Declared before the guard, so
    // on any return they are freed after the lock is released.
    let mut bufs: Option<(Box<[u8]>, Box<[u8]>)> = None;
    loop {
        let mut t = TABLE.lock();

        // Only an unconnected socket may connect (connect(2): EISCONN when
        // already connected; a listening socket cannot connect → EINVAL).
        // Re-connecting a connected socket would otherwise overwrite its
        // `peer_id` and orphan the old peer.
        match t.0[id as usize].state {
            UnixState::Unbound | UnixState::Bound => {}
            UnixState::Connected => return -106, // EISCONN
            UnixState::Free => return -9,
            UnixState::Listening => return -22,
        }

        // Distinguish the failure modes the contract requires (`man 2 connect`,
        // `man 7 unix`):
        //   * a *listening* socket bound to this name → connect succeeds;
        //   * a socket bound (but not listening) to a *pathname* → the socket
        //     file exists but nobody is accepting → ECONNREFUSED;
        //   * NO socket bound to this *pathname* at all → the socket file does
        //     not exist → ENOENT;
        //   * an *abstract* name with no listener → ECONNREFUSED (there is no
        //     filesystem object, so a missing abstract name maps to "refused",
        //     never ENOENT).
        let server_id = match find_listener(&t, search) {
            Some(i) => i as u64,
            None => {
                if abstract_ns {
                    return -111; // ECONNREFUSED — abstract name has no listener
                }
                // Pathname: does a (non-listening) bound socket exist here?
                let exists = t.0.iter().any(|s|
                    (s.state == UnixState::Bound || s.state == UnixState::Connected)
                    && !is_abstract(&s.path)
                    && s.path == search);
                return if exists { -111 } else { -2 }; // ECONNREFUSED vs ENOENT
            }
        };

        // The accepted peer (server-side end of the new connection) inherits
        // the server's socket type per `man 7 unix` — a SEQPACKET listener
        // must yield SEQPACKET peers, never STREAM.
        let server_kind = t.0[server_id as usize].kind;
        let client_kind = t.0[id as usize].kind;
        // POSIX: connect on a wrong-type socket fails (EPROTOTYPE).
        if client_kind != server_kind { return -91; }

        // Full pending queue: reported before anything is allocated
        // (connect(2): EAGAIN for a non-blocking UNIX domain socket whose
        // listener's backlog is full; a blocking caller waits and retries).
        if queue_full(&t.0[server_id as usize]) { return -11; }

        // System-wide table full: no slot for the server-side endpoint.
        if !t.0.iter().enumerate().any(|(i, s)| i as u64 != id && claimable(s)) {
            return -23; // ENFILE
        }

        let (client_buf, server_buf) = match bufs.take() {
            Some(b) => b,
            None => {
                // Every check passed: allocate with the lock dropped, then
                // run the checks again (the table may have changed).
                drop(t);
                match (new_recv_buf(), new_recv_buf()) {
                    (Some(c), Some(s)) => { bufs = Some((c, s)); continue; }
                    _ => return -12, // ENOMEM (unix(7))
                }
            }
        };

        // Snapshot the server's creator credentials before the mutable borrow
        // below.
        let server_creds = PeerCreds {
            pid: t.0[server_id as usize].creator_pid,
            uid: t.0[server_id as usize].creator_uid,
            gid: t.0[server_id as usize].creator_gid,
        };

        // Cannot fail: a claimable slot other than `id` was seen above under
        // this same lock hold.
        let peer = match claim_slot(&mut t, id, UnixState::Connected) {
            Some(i) => i,
            None => return -23, // ENFILE
        };
        {
            let s = &mut t.0[peer];
            s.kind     = server_kind;
            s.peer_id  = id;
            s.recv_buf = Some(server_buf);
            // Per unix(7) SO_PEERCRED: "Returns the credentials of the peer
            // process connected to this socket."  The peer of the CLIENT
            // socket is this accept-side slot, so peer_creds(client_fd) looks
            // up accept_side.creator_{pid,uid,gid}.  That must be the
            // SERVER's identity — not the client's.
            //
            // Conversely, peer_creds(server_accepted_fd) looks up
            // client_socket.creator_{pid,uid,gid}, which is set at create(2)
            // time and already holds the client's identity (correct).
            s.creator_pid = server_creds.pid;
            s.creator_uid = server_creds.uid;
            s.creator_gid = server_creds.gid;
        }
        {
            let c = &mut t.0[id as usize];
            c.state    = UnixState::Connected;
            c.peer_id  = peer as u64;
            c.recv_buf = Some(client_buf);
        }
        // Capacity for this push was reserved by listen(), and the queue is
        // not full (checked above), so this never allocates.
        t.0[server_id as usize].backlog.push(peer as u64);
        // Drop the table lock before ringing — a `poll`/`epoll_wait`
        // caller blocked on the listener fd for `POLLIN` (the
        // connection-pending readiness signal per `accept(2)`) re-checks
        // `has_pending()` on its rescan and proceeds to `accept` without
        // waiting for the resync floor.
        drop(t);
        crate::ipc::waitlist::ring_poll_bell_for(
            crate::ipc::waitlist::PollBellSource::UnixShutdown);
        return 0;
    }
}

/// Wait predicate for a blocking connect(2) that got `-EAGAIN`: true once a
/// retry would not hit a full queue — the listener at `path` has room, or it
/// is gone (the retry then reports the refusal).  Side-effect free.
pub fn connect_would_not_block(path: &[u8]) -> bool {
    let search = unix_name(path);
    let t = TABLE.lock();
    match find_listener(&t, search) {
        Some(i) => !queue_full(&t.0[i]),
        None => true,
    }
}

pub fn accept(id: u64) -> i64 {
    if id as usize >= MAX_UNIX_SOCKETS { return -9; }
    let mut t = TABLE.lock();
    let s = &mut t.0[id as usize];
    if s.state != UnixState::Listening { return -22; }
    if s.backlog.is_empty() { return -11; } // EAGAIN
    // Ownership of the endpoint passes from the queue to the caller, which
    // must install it in a descriptor or close() it.
    let peer_id = s.backlog.remove(0);
    drop(t);
    // The newly-accepted peer fd is immediately writable (and may
    // already have buffered data from a fast connect-write client), and the
    // queue now has room for a connect(2) caller blocked on it.  Wake both.
    crate::ipc::waitlist::ring_poll_bell_for(
        crate::ipc::waitlist::PollBellSource::UnixShutdown);
    peer_id as i64
}

/// socketpair(2) for callers that only need success/failure: `(u64::MAX,
/// u64::MAX)` on any failure.  See [`socketpair_checked`].
pub fn socketpair(kind: SockKind, creds: PeerCreds) -> (u64, u64) {
    socketpair_checked(kind, creds).unwrap_or((u64::MAX, u64::MAX))
}

/// socketpair(2): two connected endpoints, or `Err(-ENFILE)` when the table
/// has fewer than two free slots, or `Err(-ENOMEM)` when the receive rings
/// cannot be allocated.  Nothing stays allocated on failure.
///
/// As in [`connect`], the table is checked under the lock before anything is
/// allocated, so a full table is reported as `ENFILE` (the system-wide limit,
/// socketpair(2)) even when the heap is also short; the claims below repeat
/// the check, because the table may fill while the rings are allocated.
pub fn socketpair_checked(kind: SockKind, creds: PeerCreds) -> Result<(u64, u64), i64> {
    {
        let t = TABLE.lock();
        if t.0.iter().filter(|s| claimable(s)).take(2).count() < 2 {
            return Err(-23); // ENFILE
        }
    }
    let (buf_a, buf_b) = match (new_recv_buf(), new_recv_buf()) {
        (Some(a), Some(b)) => (a, b),
        _ => return Err(-12), // ENOMEM
    };
    let mut t = TABLE.lock();
    let a = match claim_slot(&mut t, u64::MAX, UnixState::Connected) {
        Some(i) => i,
        None => return Err(-23), // ENFILE
    };
    let b = match claim_slot(&mut t, u64::MAX, UnixState::Connected) {
        Some(i) => i,
        None => {
            release_slot(&mut t, a);
            return Err(-23);
        }
    };
    for (i, peer, buf) in [(a, b, buf_a), (b, a, buf_b)] {
        let s = &mut t.0[i];
        s.kind        = kind;
        s.peer_id     = peer as u64;
        s.recv_buf    = Some(buf);
        s.creator_pid = creds.pid;
        s.creator_uid = creds.uid;
        s.creator_gid = creds.gid;
    }
    Ok((a as u64, b as u64))
}

pub fn write(id: u64, data: &[u8]) -> i64 {
    if id as usize >= MAX_UNIX_SOCKETS { return -9; }
    let mut t = TABLE.lock();
    let (peer_id, kind) = {
        let s = &t.0[id as usize];
        if s.state != UnixState::Connected { return -32; }
        // SHUT_WR locally → -EPIPE per IEEE 1003.1 §shutdown.
        if s.shut_wr { return -32; }
        // Peer fully closed → -EPIPE per POSIX write(2)/send(2) on a
        // stream socket whose peer is gone.  (`peer_id` is severed to
        // u64::MAX at peer teardown, so the bounds check below also
        // catches this; the explicit flag keeps the intent readable.)
        if s.peer_closed { return -32; }
        (s.peer_id, s.kind)
    };
    if peer_id as usize >= MAX_UNIX_SOCKETS { return -32; }
    // Mutual-pairing gate: only deliver if the resolved peer slot still
    // points back at US.  The socket table recycles slot indices the moment
    // a slot's last reference is closed; a stale `peer_id` held across that
    // recycling would otherwise inject this stream's bytes into an UNRELATED
    // connection's receive ring (cross-channel corruption).  A connected
    // pair is mutual by construction (socketpair(2)/connect(2)), so a
    // mismatch can only mean "freed and possibly recycled" → the write must
    // observe -EPIPE, exactly as if the peer had closed (POSIX send(2)).
    {
        let peer = &t.0[peer_id as usize];
        if peer.state != UnixState::Connected || peer.peer_id != id {
            return -32;
        }
    }

    if kind == SockKind::SeqPacket {
        // SEQPACKET: an entire message must fit in the receiver's ring AND
        // a free slot must exist in the message-length queue.  Per POSIX
        // SOCK_SEQPACKET, a partial message is never delivered — either
        // the whole datagram lands or the call returns -EAGAIN.
        let peer = &mut t.0[peer_id as usize];
        let queued = (peer.seq_tail + SEQ_QUEUE_CAP - peer.seq_head) % SEQ_QUEUE_CAP;
        if queued >= SEQ_QUEUE_CAP - 1 { return -11; }   // EAGAIN — queue full
        if data.len() > peer.recv_space() { return -11; } // EAGAIN — buffer full
        let n = peer.push(data);
        // n == data.len() because we checked space above.
        peer.seq_lens[peer.seq_tail] = n as u32;
        peer.seq_tail = (peer.seq_tail + 1) % SEQ_QUEUE_CAP;
        // Drop the table lock before ringing the global poll bell so a
        // poller waking on the bell does not contend on TABLE on its
        // re-evaluation pass.
        drop(t);
        crate::ipc::waitlist::ring_poll_bell_for(
            crate::ipc::waitlist::PollBellSource::UnixWrite);
        // Attribute SEQPACKET bytes to the writer.
        crate::proc::proc_metrics::bump_net_write(
            crate::proc::current_pid_lockless(), n as u64);
        return n as i64;
    }

    // STREAM: byte-stream, partial writes permitted.
    let n = t.0[peer_id as usize].push(data);
    drop(t);
    if n > 0 {
        // Wake any poll/epoll/select caller watching the peer fd.  The
        // pre-existing read path returns -EAGAIN when the buffer is empty,
        // so without this kick the caller would wait for the next resync
        // tick to discover the new bytes.
        crate::ipc::waitlist::ring_poll_bell_for(
            crate::ipc::waitlist::PollBellSource::UnixWrite);
        // Attribute outbound AF_UNIX bytes to the writer.
        crate::proc::proc_metrics::bump_net_write(
            crate::proc::current_pid_lockless(), n as u64);
    }
    if n == 0 { -11 } else { n as i64 }
}

pub fn read(id: u64, buf: &mut [u8]) -> i64 {
    let (n, _truncated) = match read_msg(id, buf) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if n > 0 {
        crate::proc::proc_metrics::bump_net_read(
            crate::proc::current_pid_lockless(), n as u64);
    }
    n as i64
}

/// Read one message from the socket.
///
/// Returns `Ok((bytes_copied, truncated_extra))` on success:
///   * `bytes_copied`     — number of bytes actually placed in `buf`
///   * `truncated_extra`  — bytes discarded from a SEQPACKET message that
///     did not fit in `buf` (always 0 for STREAM, and 0 for SEQPACKET when
///     the buffer was large enough).  Callers (recvmsg) should set the
///     `MSG_TRUNC` flag when this is non-zero.
///
/// Returns `Err(errno)` for: -EBADF, -EAGAIN, and orderly EOF (0 from a
/// shut-rd socket is signalled as `Ok((0, 0))` to keep the existing read()
/// caller contract intact).
pub fn read_msg(id: u64, buf: &mut [u8]) -> Result<(usize, usize), i64> {
    if id as usize >= MAX_UNIX_SOCKETS { return Err(-9); }
    let mut t = TABLE.lock();
    let s = &mut t.0[id as usize];
    if s.state == UnixState::Free { return Err(-9); }
    // SHUT_RD locally → return 0 (orderly EOF) regardless of any data
    // still queued in our recv_buf.  Matches Linux AF_UNIX behaviour.
    if s.shut_rd { return Ok((0, 0)); }

    // Number of bytes the drain frees from *our* recv ring.  Draining recv
    // space makes the *peer's* write side newly POLLOUT-ready, so once we
    // have dropped the TABLE lock we ring the write-side poll bell for any
    // peer parked in poll/epoll_wait waiting to become writable (`man 7
    // unix` recv-side write-space wake).  0 ⇒ nothing drained ⇒ no edge.
    let drained: usize;
    let result: Result<(usize, usize), i64>;

    if s.kind == SockKind::SeqPacket {
        // SEQPACKET: dequeue exactly one message, truncating any tail that
        // does not fit per `man 7 unix` §SOCK_SEQPACKET.
        if s.seq_head == s.seq_tail {
            // No queued message.  If the peer's write side is gone
            // (orderly shutdown or full close), report EOF — but only
            // AFTER the queue is empty: recv(2) requires queued data to
            // be returned before the 0-byte orderly-shutdown indication.
            if s.rx_eof { return Ok((0, 0)); }
            return Err(-11); // EAGAIN — no message
        }
        let msg_len = s.seq_lens[s.seq_head] as usize;
        s.seq_head = (s.seq_head + 1) % SEQ_QUEUE_CAP;

        let want    = buf.len().min(msg_len);
        let copied  = if want > 0 { s.pop(&mut buf[..want]) } else { 0 };
        let discard = msg_len - copied;
        // Drop the truncated tail from recv_buf so the next read sees the
        // start of the following message.  (We pop into a black-hole slot.)
        for _ in 0..discard {
            s.recv_head = (s.recv_head + 1) % RECV_BUF_CAP;
        }
        // Discarded bytes leave the ring too — keep the absolute stream
        // position (`recv_popped`) consistent with the wrapping head index.
        s.recv_popped = s.recv_popped.wrapping_add(discard as u64);
        // The whole message (copied + discarded tail) leaves the recv ring.
        drained = copied + discard;
        result  = Ok((copied, discard));
    } else {
        // STREAM: byte-stream — copy as many bytes as fit, no boundaries.
        if s.recv_available() == 0 {
            // Drain-then-EOF (recv(2)): once the ring is empty AND the peer
            // can never push more bytes (peer SHUT_WR or peer fully closed),
            // the read observes the orderly EOF.  Queued bytes always win.
            if s.rx_eof { return Ok((0, 0)); }
            return Err(-11);
        }
        let copied = s.pop(buf);
        drained = copied;
        result  = Ok((copied, 0));
    }

    // Drop the TABLE lock before ringing so a peer waking on the bell does
    // not contend on TABLE during its re-evaluation pass (same discipline
    // as `write()` / `shutdown()`).
    drop(t);
    if drained > 0 {
        crate::ipc::waitlist::ring_poll_bell_for(
            crate::ipc::waitlist::PollBellSource::UnixRead);
    }
    result
}

/// Half-close per IEEE 1003.1 §shutdown.  `shut_rd_flag` / `shut_wr_flag`
/// each, when true, mark the corresponding direction closed.
///
/// Because the AF_UNIX backend uses an in-memory ring, a SHUT_WR has no
/// FIN-equivalent on the wire; instead we propagate the semantic by
/// flipping the *peer's* `shut_rd`, so the peer's next `read` returns 0
/// (orderly EOF).  This mirrors Linux AF_UNIX where one half-closing
/// the write side surfaces as EOF on the peer's recv path.
///
/// Returns 0 on success, -EBADF for an invalid id, -ENOTCONN for an
/// unconnected stream socket (POSIX requirement).
pub fn shutdown(id: u64, shut_rd_flag: bool, shut_wr_flag: bool) -> i64 {
    if id as usize >= MAX_UNIX_SOCKETS { return -9; }
    let mut t = TABLE.lock();
    let s = &t.0[id as usize];
    if s.state == UnixState::Free { return -9; }
    if s.state != UnixState::Connected { return -107; } // ENOTCONN
    let peer_id = s.peer_id;
    let s = &mut t.0[id as usize];
    if shut_rd_flag { s.shut_rd = true; }
    if shut_wr_flag { s.shut_wr = true; }
    if shut_wr_flag && (peer_id as usize) < MAX_UNIX_SOCKETS {
        let p = &mut t.0[peer_id as usize];
        // Mutual-pairing gate (see `write`): never flip half-close state on
        // a slot that no longer points back at us — after slot recycling it
        // belongs to an UNRELATED connection, and a stale SHUT_WR here would
        // EOF-kill that innocent stream.  Also: the peer's read direction is
        // marked `rx_eof` (drain-then-EOF per recv(2)), NOT `shut_rd` —
        // bytes we pushed before half-closing must remain readable.
        if p.state == UnixState::Connected && p.peer_id == id {
            p.rx_eof = true;
        }
    }
    // Drop the table lock before ringing — per `man 2 shutdown` and
    // `man 7 unix`, a half-close surfaces on the peer as an orderly
    // EOF on subsequent `read()` and as `POLLIN | POLLRDHUP` /
    // `POLLHUP` on `poll`/`epoll_wait`.  Local listeners that watch
    // the peer fd would otherwise stall on the resync floor before
    // observing the new readiness — this is exactly the wedge the
    // Mozilla parent IPC bus tripped on, where the child's
    // `SHUT_RDWR` was invisible to the parent's `epoll_pwait2` until
    // the 1 s rescan.
    drop(t);
    crate::ipc::waitlist::ring_poll_bell_for(
        crate::ipc::waitlist::PollBellSource::UnixShutdown);
    0
}

/// Increment the open-file-description reference count for socket `id`.
///
/// Must be called whenever an existing fd pointing at this socket slot is
/// duplicated — by `dup(2)`, `dup2(2)`, `dup3(2)`, or the fd-table copy
/// performed inside `fork(2)` / `clone(2)` (without `CLONE_FILES`).
/// Mirrors the `get_file()` increment in POSIX `dup_fd()`.  Per
/// POSIX.1-2017 §2.14 and `man 2 fork`: "open file descriptors shall be
/// duplicated"; the duplicated descriptors refer to the same open file
/// description and therefore the same underlying socket object.
pub fn inc_ref(id: u64) {
    if id as usize >= MAX_UNIX_SOCKETS { return; }
    let mut t = TABLE.lock();
    let s = &mut t.0[id as usize];
    if s.state != UnixState::Free {
        s.ref_count = s.ref_count.saturating_add(1);
    }
}

/// Test-only: open-file-description references on a socket (0 = free slot).
#[cfg(feature = "test-mode")]
pub fn debug_ref_count(id: u64) -> u32 {
    TABLE.lock().0.get(id as usize).map_or(0, |s| s.ref_count)
}

/// Take one reference on a live socket, for a kernel path that must keep the
/// slot from being freed and recycled while it sleeps (a blocking connect(2)
/// whose descriptor may be closed by another thread meanwhile).  Returns
/// false, taking nothing, if the slot is `Free`.  Release with [`close`].
pub fn try_pin(id: u64) -> bool {
    if id as usize >= MAX_UNIX_SOCKETS { return false; }
    let mut t = TABLE.lock();
    let s = &mut t.0[id as usize];
    if s.state == UnixState::Free { return false; }
    s.ref_count = s.ref_count.saturating_add(1);
    true
}

/// Tear down an AF_UNIX socket file description.
///
/// Decrements the open-file-description reference count.  The slot is only
/// recycled — and the peer notified of the orderly close — when the count
/// reaches zero, i.e. every fd that pointed at this socket across all
/// processes has been closed.  This satisfies POSIX.1-2017 §2.14:
/// "closing a file descriptor does not affect other file descriptors that
/// refer to the same open file description".
///
/// When the last reference is dropped we propagate the close to the
/// connected peer — marking it `rx_eof` (its reads drain any queued bytes,
/// then return 0 orderly EOF per recv(2)) and `peer_closed` (its writes fail
/// -EPIPE and any epoll/poll waiter observes `EPOLLHUP` / `POLLHUP`), and we
/// SEVER its `peer_id` back-pointer to `u64::MAX` so no later path can
/// dereference the slot index we are about to make recyclable.  We ring
/// `PollBellSource::UnixShutdown` so any thread currently parked in
/// `epoll_wait` / `poll` on the peer fd is woken in the same tick.
pub fn close(id: u64) {
    if id as usize >= MAX_UNIX_SOCKETS { return; }
    let mut t = TABLE.lock();
    let s = &mut t.0[id as usize];
    if s.state == UnixState::Free {
        #[cfg(feature = "test-mode")]
        CLOSED_FREE.fetch_add(1, Ordering::Relaxed);
        return;
    }
    // Catch double-close or close-without-inc_ref in debug builds.
    // ref_count==0 here means a slot is being closed more times than it
    // was acquired, which is a kernel bookkeeping bug — not a user error.
    debug_assert!(s.ref_count > 0,
        "net::unix::close: id={} ref_count already 0 (double-close or \
         missing inc_ref on dup/fork)", id);
    // Decrement the reference count.  Only proceed with teardown when
    // the last open reference is released (count reaches zero).
    if s.ref_count > 1 {
        s.ref_count -= 1;
        return;
    }
    // ref_count == 1 (or 0 for legacy slots created before this field
    // was added — treat as "last reference").
    //
    // A listener's pending queue owns its entries (no descriptor refers to
    // them), so they die with it: each is freed, and its client sees the
    // connection end (reads drain then return 0, writes fail EPIPE, poll
    // reports POLLHUP) — unix(7) has no other owner to hand them to.
    let was_listener = s.state == UnixState::Listening;
    let mut queued = core::mem::take(&mut s.backlog);
    let mut ring = teardown_locked(&mut t, id);
    // Keep only the entries actually torn down here (retain never allocates,
    // so close() cannot fail on an exhausted heap).
    queued.retain(|&q| {
        if (q as usize) < MAX_UNIX_SOCKETS && t.0[q as usize].state != UnixState::Free {
            ring |= teardown_locked(&mut t, q);
            true
        } else {
            false
        }
    });
    drop(t);
    // These sockets are now fully torn down.  Any `SCM_RIGHTS` ancillary fds
    // that were queued for them but never `recvmsg`'d are about to be lost —
    // release the references that the sender took at enqueue time so the
    // passed socket / pipe / file is not leaked and its peer observes the
    // hang-up (CWE-772; unix(7) / recvmsg(2) SCM_RIGHTS: undelivered fds in a
    // destroyed receive queue are dropped, mirroring close(2) of a delivered
    // copy).  The TABLE lock is released here, so draining (PENDING_SCM lock)
    // and the per-fd drop (which may re-enter this function for a passed
    // socket) cannot deadlock against the lock we just held.  The torn slots
    // are marked `draining`, so none of their indices can be claimed by a new
    // socket (and receive descriptors this drain would discard) until it ends.
    for &dead in core::iter::once(&id).chain(queued.iter()) {
        let orphaned = crate::syscall::scm_drain_receiver(dead);
        if !orphaned.is_empty() {
            crate::syscall::scm_drop_fds(orphaned);
        }
    }
    {
        let mut t = TABLE.lock();
        for &dead in core::iter::once(&id).chain(queued.iter()) {
            t.0[dead as usize].draining = false;
        }
    }
    drop(queued);
    // A closing listener also releases connect(2) callers blocked on its full
    // queue (their retry now reports ECONNREFUSED).
    if ring || was_listener {
        crate::ipc::waitlist::ring_poll_bell_for(
            crate::ipc::waitlist::PollBellSource::UnixShutdown);
    }
}

/// Free slot `id` (its last owner is gone) and tell its connected peer.
/// Returns true if a peer was notified (the caller rings the poll bell once
/// the TABLE lock is dropped).
fn teardown_locked(t: &mut Table, id: u64) -> bool {
    let peer_id = t.0[id as usize].peer_id;
    release_slot(t, id as usize);
    // Not claimable until close() has drained its in-flight SCM_RIGHTS.
    t.0[id as usize].draining = true;
    if (peer_id as usize) >= MAX_UNIX_SOCKETS { return false; }
    let peer = &mut t.0[peer_id as usize];
    // Mutual-pairing gate: only notify the peer if it still points back
    // at the slot we just freed.  Slot indices are recycled the moment a
    // slot's last reference drops; without this check, closing a STALE
    // survivor (one whose own peer died earlier) would flip half-close
    // state on whatever UNRELATED connection re-allocated the index.
    if peer.state != UnixState::Connected || peer.peer_id != id { return false; }
    // The peer survives us:
    //  * `rx_eof` — its reads drain any queued bytes, then observe
    //    the orderly EOF (recv(2): data first, then 0).
    //  * `peer_closed` — its writes fail -EPIPE, poll reports
    //    POLLHUP (full hang-up; POSIX poll(2)).
    //  * SEVER its back-pointer: our slot index is about to become
    //    recyclable, and any later dereference of it through the
    //    survivor (write/shutdown/close/SCM enqueue) would reach an
    //    unrelated connection.  u64::MAX fails every bounds check.
    peer.rx_eof      = true;
    peer.peer_closed = true;
    peer.peer_id     = u64::MAX;
    true
}

pub fn has_data(id: u64) -> bool {
    if id as usize >= MAX_UNIX_SOCKETS { return false; }
    let t = TABLE.lock();
    let s = &t.0[id as usize];
    if s.kind == SockKind::SeqPacket {
        s.seq_head != s.seq_tail
    } else {
        s.recv_available() > 0
    }
}

/// Returns true if the local read direction is at EOF — the RCV_SHUTDOWN
/// equivalent.  This is set when the local side did `shutdown(SHUT_RD)`
/// (our `shut_rd`), or when the peer did `shutdown(SHUT_WR)` or fully
/// `close()`d (our `rx_eof` — drain-then-EOF; see `shutdown()` / `close()`
/// above).  Local SHUT_RD EOFs immediately (discarding queued data); a peer
/// half-close/close returns queued bytes first, then the 0-byte EOF.
///
/// This is a *read-direction half-close*: subsequent local `read()`s return
/// 0 (orderly EOF) but the connection is NOT torn down and the local write
/// direction stays valid.  Per `epoll(7)`, a read-side hang-up maps to
/// `EPOLLRDHUP` (and the read end becomes readable, so `EPOLLIN` too); per
/// `poll(2)` it maps to `POLLIN` / `POLLRDHUP`.  It does *not* by itself
/// imply `EPOLLHUP` / `POLLHUP`, which mean a *full* hang-up — see
/// [`fully_hung_up`].
pub fn read_shutdown(id: u64) -> bool {
    if id as usize >= MAX_UNIX_SOCKETS { return false; }
    let t = TABLE.lock();
    let s = &t.0[id as usize];
    if s.state == UnixState::Free { return true; }
    // `rx_eof` (peer SHUT_WR or peer close) raises the same POLLIN/POLLRDHUP
    // readiness edges as a local SHUT_RD: the read side can no longer block
    // (queued bytes are returned, then 0).  Edge TIMING is identical to the
    // pre-`rx_eof` behaviour, which flipped `shut_rd` directly.
    s.shut_rd || s.rx_eof
}

/// Returns true on a *full* hang-up — the SHUTDOWN_MASK / TCP_CLOSE
/// equivalent — where the connection is dead in both directions.  This is
/// the only condition under which `epoll(7)` reports `EPOLLHUP` and
/// `poll(2)` reports `POLLHUP` (both meaning "connection fully dead", as
/// opposed to `EPOLLRDHUP`'s "read EOF, write still valid").
///
/// It is true when:
///   * our slot is `Free` (fully closed locally — TCP_CLOSE), or
///   * the peer fully closed (`peer_closed`, recorded at the peer's teardown
///     — TCP_CLOSE; our `peer_id` back-pointer is severed to `u64::MAX` at
///     that point, so the slot index must NOT be re-probed), or
///   * both directions have been shut down locally
///     (`shut_rd && shut_wr`, i.e. `SHUT_RDWR` — SHUTDOWN_MASK).
///
/// A read-side-only half-close (peer `shutdown(SHUT_WR)`: our `rx_eof` set
/// but `shut_wr` clear, both slots still `Connected`) is deliberately NOT a
/// full hang-up — the write direction stays usable and only
/// [`read_shutdown`] fires.
pub fn fully_hung_up(id: u64) -> bool {
    if id as usize >= MAX_UNIX_SOCKETS { return false; }
    let t = TABLE.lock();
    let s = &t.0[id as usize];
    if s.state == UnixState::Free { return true; }
    if s.shut_rd && s.shut_wr { return true; }
    // Peer fully closed — recorded as a flag at teardown time (the peer's
    // slot index is severed/recyclable, so probing `t.0[peer].state` would
    // race with re-allocation and is no longer meaningful).
    if s.peer_closed { return true; }
    let peer = s.peer_id;
    if peer == u64::MAX { return false; }
    if (peer as usize) >= MAX_UNIX_SOCKETS { return false; }
    t.0[peer as usize].state == UnixState::Free
}

/// Returns true if a `write(2)` on socket `id` would make progress right now —
/// the AF_UNIX equivalent of the `POLLOUT` / `EPOLLOUT` writable predicate.
///
/// For our in-memory backend a STREAM `write()` pushes bytes directly into the
/// *peer's* `recv_buf`; the call returns `-EAGAIN` exactly when that ring has no
/// free space (`recv_space() == 0`).  A faithful `poll(2)` / `epoll_wait(2)`
/// must therefore gate `POLLOUT` / `EPOLLOUT` on the peer having recv-buffer
/// room, rather than advertising the socket writable unconditionally — an
/// always-writable report makes a producer blocked on a full socket busy-spin
/// `poll → write → EAGAIN`, the stuck-producer pattern `poll(2)` exists to
/// avoid (`man 7 unix`, `man 2 poll`).
///
/// Per the long-standing AF_UNIX rule — writable is also reported once the
/// write side can no longer block, so a blocked writer is released to observe
/// the terminal `-EPIPE` instead of hanging forever:
///   * not in `Connected` state (unbound / listening / disconnected) — a
///     `write()` returns immediately (`-ENOTCONN` / `-EPIPE`), never blocks;
///   * locally `shut_wr` — `write()` returns `-EPIPE` immediately;
///   * peer slot gone — `write()` returns `-EPIPE` immediately.
/// In all of those cases the call completes without blocking, so `POLLOUT`
/// is the correct, stuck-socket-avoiding answer.
pub fn writable(id: u64) -> bool {
    if id as usize >= MAX_UNIX_SOCKETS { return false; }
    let t = TABLE.lock();
    let s = &t.0[id as usize];
    if s.state == UnixState::Free { return true; }     // closed: write → EPIPE, no block
    if s.state != UnixState::Connected { return true; } // not connected: never blocks
    if s.shut_wr { return true; }                       // SHUT_WR: write → EPIPE, no block
    if s.peer_closed { return true; }                   // peer gone: write → EPIPE, no block
    let kind = s.kind;
    let peer = s.peer_id;
    if peer == u64::MAX || (peer as usize) >= MAX_UNIX_SOCKETS { return true; }
    let peer = &t.0[peer as usize];
    if peer.state == UnixState::Free { return true; }   // peer gone: write → EPIPE, no block
    // Genuinely connected, write side open, peer alive: writable iff the peer's
    // recv ring has room for at least one byte — the exact condition under
    // which our STREAM/SEQPACKET `write()` returns >0 rather than -EAGAIN.
    //
    // SEQPACKET additionally enforces a per-message slot ring (`seq_lens`,
    // `SEQ_QUEUE_CAP` slots): `write()` returns -EAGAIN once that ring is full
    // *even when the byte ring has room*.  The POLLOUT / EPOLLOUT predicate
    // must mirror BOTH halves of the send-side EAGAIN condition, otherwise a
    // producer whose peer has drained the byte ring but not the slot ring is
    // told the socket is writable, retries `sendmsg(2)`, gets -EAGAIN, and
    // busy-spins poll→sendmsg→EAGAIN — the stuck-producer pattern `poll(2)` /
    // `epoll(7)` exist to avoid.  A non-full slot ring is freed as the peer
    // `recvmsg(2)`s each message, at which point the recv-drain write-space
    // wake re-checks this predicate (`man 7 unix`).
    if kind == SockKind::SeqPacket {
        let queued = (peer.seq_tail + SEQ_QUEUE_CAP - peer.seq_head) % SEQ_QUEUE_CAP;
        if queued >= SEQ_QUEUE_CAP - 1 { return false; }
    }
    peer.recv_space() > 0
}

pub fn bytes_available(id: u64) -> usize {
    if id as usize >= MAX_UNIX_SOCKETS { return 0; }
    let t = TABLE.lock();
    let s = &t.0[id as usize];
    if s.kind == SockKind::SeqPacket {
        // For SEQPACKET, ioctl(FIONREAD) and friends should report the size
        // of the *next* message, not the cumulative buffer fill.  Linux
        // returns 0 when no message is pending.
        if s.seq_head == s.seq_tail { 0 }
        else { s.seq_lens[s.seq_head] as usize }
    } else {
        s.recv_available()
    }
}

/// FIONREAD: all unread data in the receive buffer, for stream and packet
/// sockets alike; EINVAL for a listening socket (unix(7)).
pub fn unread_bytes(id: u64) -> Result<i64, i64> {
    let t = TABLE.lock();
    match t.0.get(id as usize) {
        Some(s) if s.state == UnixState::Listening => Err(-22), // EINVAL
        Some(s) => Ok(s.recv_available() as i64),
        None => Ok(0),
    }
}

/// Absolute stream position (total bytes ever pushed into the recv ring) at
/// which a freshly-sent `SCM_RIGHTS` batch should attach.  An ancillary-only
/// frame (`iov_len == 0`) pushes no bytes, so its fds attach *after* every
/// byte already queued — i.e. at the current `recv_pushed`.  See
/// [`scm_deliverable_offset`] for the matching drain-side test.  Returns 0
/// for an out-of-range id.
pub fn enqueue_offset_for(id: u64) -> u64 {
    if id as usize >= MAX_UNIX_SOCKETS { return 0; }
    let t = TABLE.lock();
    t.0[id as usize].enqueue_offset()
}

/// Total bytes ever drained (popped, including SEQPACKET-truncated tails)
/// from the recv ring of socket `id` — the absolute read position.  A queued
/// `SCM_RIGHTS` batch bound to `byte_offset` becomes deliverable once this
/// reaches `byte_offset` (the reader has consumed every data byte that
/// preceded the ancillary message).  Returns 0 for an out-of-range id.
pub fn recv_consumed(id: u64) -> u64 {
    if id as usize >= MAX_UNIX_SOCKETS { return 0; }
    let t = TABLE.lock();
    t.0[id as usize].recv_popped
}

/// Return the socket type (`Stream` or `SeqPacket`) for an open socket id.
/// Returns `Stream` for an out-of-range id (matching the default).
pub fn kind(id: u64) -> SockKind {
    if id as usize >= MAX_UNIX_SOCKETS { return SockKind::Stream; }
    TABLE.lock().0[id as usize].kind
}

/// Test-only override of a socket endpoint's creator credentials.
///
/// Used by `kernel/src/test_runner.rs` Test 230 to simulate an
/// asymmetric `connect(2)`-established socket pair where the two ends
/// have distinct creator pids — driving the same `peer_creds()` lookup
/// the SO_PEERCRED syscall path would.  Not exposed to userland in any
/// build.
#[cfg(feature = "test-mode")]
pub fn test_only_set_creds(id: u64, creds: PeerCreds) {
    if id as usize >= MAX_UNIX_SOCKETS { return; }
    let mut t = TABLE.lock();
    let s = &mut t.0[id as usize];
    if s.state == UnixState::Free { return; }
    s.creator_pid = creds.pid;
    s.creator_uid = creds.uid;
    s.creator_gid = creds.gid;
}

/// Return the credentials of the **peer** of the socket referred to by `id`.
///
/// Implements the lookup required by `getsockopt(SO_PEERCRED)` per
/// `unix(7)` SO_PEERCRED and POSIX-style local-domain credential passing:
/// "the credentials of the peer process connected to this socket."  For a
/// `socketpair(2)` the peer is the other half of the pair; for a
/// `connect(2)`/`accept(2)` pair the peer is the process at the far end
/// of the established stream.
///
/// Returns `None` when the socket is invalid, free, or has no connected
/// peer.  Callers (the SO_PEERCRED implementation) should translate that
/// into the kernel-default ucred `{ pid: 0, uid: 0, gid: 0 }` so legacy
/// callers that ignore the return value still see a well-defined struct.
///
/// Cite POSIX.1-2017 §getsockopt; Linux `unix(7)` SO_PEERCRED.  CWE-287
/// (Improper Authentication) — finding H7 of the 2026-05-16 AstryxOS
/// security audit.
pub fn peer_creds(id: u64) -> Option<PeerCreds> {
    if id as usize >= MAX_UNIX_SOCKETS { return None; }
    let t = TABLE.lock();
    let s = &t.0[id as usize];
    if s.state == UnixState::Free { return None; }
    let peer = s.peer_id;
    if peer == u64::MAX || (peer as usize) >= MAX_UNIX_SOCKETS { return None; }
    let p = &t.0[peer as usize];
    if p.state == UnixState::Free { return None; }
    Some(PeerCreds {
        pid: p.creator_pid,
        uid: p.creator_uid,
        gid: p.creator_gid,
    })
}

pub fn has_pending(id: u64) -> bool {
    if id as usize >= MAX_UNIX_SOCKETS { return false; }
    !TABLE.lock().0[id as usize].backlog.is_empty()
}

pub fn state(id: u64) -> UnixState {
    if id as usize >= MAX_UNIX_SOCKETS { return UnixState::Free; }
    TABLE.lock().0[id as usize].state
}

/// Return the peer socket id for a connected socket (u64::MAX if none).
pub fn get_peer(id: u64) -> u64 {
    if id as usize >= MAX_UNIX_SOCKETS { return u64::MAX; }
    TABLE.lock().0[id as usize].peer_id
}

/// Snapshot of one slot in the global unix socket TABLE.
/// Used by kdb `fd-map` to resolve socketpair peer relationships
/// without holding the TABLE lock across the entire traversal.
pub struct SocketSnap {
    pub id:       u64,
    pub state:    UnixState,
    pub kind:     SockKind,
    pub peer_id:  u64,
    pub recv_avail: usize,
    pub path:     Vec<u8>,
}

/// Snapshot all non-Free unix socket slots in one lock acquisition.
/// Returns at most `MAX_UNIX_SOCKETS` entries.
pub fn snapshot_all() -> Vec<SocketSnap> {
    let t = TABLE.lock();
    let mut out = Vec::new();
    for (i, s) in t.0.iter().enumerate() {
        if s.state == UnixState::Free { continue; }
        out.push(SocketSnap {
            id:          i as u64,
            state:       s.state,
            kind:        s.kind,
            peer_id:     s.peer_id,
            recv_avail:  s.recv_available(),
            path:        s.path.clone(),
        });
    }
    out
}

/// Total number of slots in the global AF_UNIX socket table
/// (`MAX_UNIX_SOCKETS`).  Exposed for the kdb `unix-table` diagnostic so a
/// caller can report live occupancy against the hard cap (a full table makes
/// `socket(AF_UNIX)`/`socketpair(2)` return `ENFILE`).
pub fn capacity() -> usize { MAX_UNIX_SOCKETS }
