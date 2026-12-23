//! Bytes to and from clients: the output queue and the limits of one pass.
//!
//! A reply or an event is a unit of the byte stream: a client that gets part of
//! one, or misses one, reads everything after it wrongly.  The socket takes only
//! what its buffer has room for, so what does not fit waits here.
//!
//! Memory stays bounded because a client that does not read is not served: over
//! `QUEUE_LIMIT` its requests are left in the socket, which fills and makes the
//! client wait, and no new replies arise.  Only events from others still arrive;
//! they have a limit of their own, `EVENT_CEILING`, which a client that is reading
//! a long reply does not come near.
//!
//! All queues together hold at most `TOTAL_LIMIT`, and beyond that, for each of
//! the `MAX_CLIENTS` clients, one reply of up to `SMALL_REPLY` bytes and
//! `QUEUE_LIMIT` of events: 26 MiB.

use super::*;
use alloc::collections::VecDeque;
use core::cell::RefCell;
use core::sync::atomic::{AtomicU64, AtomicUsize};

/// Queued bytes above which the client's requests are no longer read.  Eight
/// times the socket buffer: a client that is only slow never gets there.
pub(super) const QUEUE_LIMIT: usize = 256 << 10;
/// Queued bytes of all clients.  Above it clients with a queue are not served, and
/// a request whose reply would go beyond it waits.  Room is certain to come: the
/// clients that do not read are disconnected in the end, and the longest reply
/// (`MAX_REPLY`) fits beside a queue of `QUEUE_LIMIT` for every client.
const TOTAL_LIMIT: usize = 16 << 20;
/// Longest reply: that of QueryColors to the longest request.  GetImage refuses
/// an image that would be longer; the whole screen fits.
pub(super) const MAX_REPLY: usize = 2 * MAX_REQUEST_BYTES;
/// Longest reply that is sent whatever the other clients have queued.  Only
/// GetProperty, GetImage and QueryColors have longer ones: QueryTree lists at most
/// `MAX_CLIENTS * MAX_RESOURCES` windows, and an atom name has 16 bits of length.
const SMALL_REPLY: usize = (64 << 10) + 64;
/// Queued bytes of events, not counting replies, at which one more event ends the
/// connection: 65,536 events nobody has read.  Kernel memory has to have a last
/// limit.  While the queues are over `TOTAL_LIMIT` it is `QUEUE_LIMIT`.
const EVENT_CEILING: usize = 2 << 20;
/// How long a client may stay over `QUEUE_LIMIT` without reading a byte before
/// it is disconnected: five minutes, so that a program stopped from a terminal
/// or in a debugger survives.
const STALL_TICKS: u64 = 300 * crate::arch::x86_64::irq::TICK_HZ;

/// Work done for one client before the next one gets its turn.  The rest is
/// done in the next pass.
pub(super) const PASS_REQUESTS: usize = 2048;
pub(super) const PASS_BYTES: usize = 1 << 20;

static TOTAL_QUEUED: AtomicUsize = AtomicUsize::new(0);
/// Added to the clock that measures a stall; tests use it to let time pass.
static STALL_SKEW: AtomicU64 = AtomicU64::new(0);

fn clock() -> u64 {
    crate::arch::x86_64::irq::get_ticks() + STALL_SKEW.load(Ordering::Relaxed)
}

struct Queue {
    bytes:    VecDeque<u8>,
    /// What `bytes` consists of, in order: lengths of runs of events (true) and of
    /// replies and errors (false).
    runs:     VecDeque<(bool, usize)>,
    /// Bytes of events in `bytes`.
    events:   usize,
    /// Last time the queue was within the limit or the client read something.
    progress: u64,
    /// Why the connection has to end, if it has to.
    end:      Option<&'static str>,
}

/// Output waiting for one client.  Reached only through the locked server.
pub(super) struct Output(RefCell<Queue>);

impl Output {
    pub(super) fn new() -> Self {
        Output(RefCell::new(Queue { bytes: VecDeque::new(), runs: VecDeque::new(), events: 0,
                                    progress: 0, end: None }))
    }

    /// Send `data` after everything already queued.
    pub(super) fn send(&self, fd: u64, data: &[u8]) {
        let mut q = self.0.borrow_mut();
        if q.end.is_some() { return; }
        let sent = if q.bytes.is_empty() { q.write(fd, data) } else { 0 };
        let rest = &data[sent..];
        if rest.is_empty() || q.end.is_some() { return; }
        let is_event = data[0] > 1; // 0 is an error and 1 a reply
        let short = TOTAL_QUEUED.load(Ordering::Relaxed) > TOTAL_LIMIT;
        if is_event && q.events >= if short { QUEUE_LIMIT } else { EVENT_CEILING } {
            q.end = Some("it leaves too many events unread");
            return;
        }
        if q.bytes.try_reserve(rest.len()).is_err() || q.runs.try_reserve(1).is_err() {
            q.end = Some("no memory for its output");
            return;
        }
        if q.bytes.len() <= QUEUE_LIMIT { q.progress = clock(); }
        q.bytes.extend(rest);
        if is_event { q.events += rest.len(); }
        match q.runs.back_mut() {
            Some(run) if run.0 == is_event => run.1 += rest.len(),
            _ => q.runs.push_back((is_event, rest.len())),
        }
        TOTAL_QUEUED.fetch_add(rest.len(), Ordering::Relaxed);
    }

    /// Write out what the socket takes now.  Returns the reason when the client
    /// has to be disconnected.
    fn flush(&self, fd: u64) -> Option<&'static str> {
        let mut q = self.0.borrow_mut();
        while q.end.is_none() && !q.bytes.is_empty() {
            let front = core::mem::take(&mut q.bytes);
            let n = q.write(fd, front.as_slices().0);
            q.bytes = front;
            if n == 0 { break; }
            q.taken(n);
            TOTAL_QUEUED.fetch_sub(n, Ordering::Relaxed);
            q.progress = clock();
        }
        if q.bytes.is_empty() && q.bytes.capacity() > 4096 {
            q.bytes = VecDeque::new();
            q.runs = VecDeque::new();
        }
        let stalled = q.bytes.len() > QUEUE_LIMIT && clock() - q.progress > STALL_TICKS;
        q.end.or(stalled.then_some("it has not read its replies for a long time"))
    }

    /// Whether the client's requests have to wait until it has read more.
    pub(super) fn holds_requests(&self) -> bool {
        let queued = self.0.borrow().bytes.len();
        queued > QUEUE_LIMIT || (queued > 0 && TOTAL_QUEUED.load(Ordering::Relaxed) > TOTAL_LIMIT)
    }
}

impl Queue {
    /// Remove the first `n` bytes, which the socket has taken.
    fn taken(&mut self, mut n: usize) {
        self.bytes.drain(..n);
        while n > 0 {
            let Some(run) = self.runs.front_mut() else { break };
            let part = n.min(run.1);
            run.1 -= part;
            n -= part;
            let (is_event, left) = *run;
            if is_event { self.events -= part; }
            if left == 0 { self.runs.pop_front(); }
        }
    }

    fn write(&mut self, fd: u64, data: &[u8]) -> usize {
        match unix::write(fd, data) {
            n if n >= 0 => n as usize,
            -11 => 0, // the socket buffer is full
            _ => { self.end = Some("its socket cannot be written"); 0 }
        }
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        TOTAL_QUEUED.fetch_sub(self.0.borrow().bytes.len(), Ordering::Relaxed);
    }
}

/// Flush every queue and disconnect the clients that are gone or have stalled.
pub(super) fn flush_all(srv: &mut Server) {
    for slot in 0..MAX_CLIENTS {
        let Some(c) = &srv.clients[slot] else { continue };
        if let Some(why) = c.out.flush(c.fd) {
            crate::serial_println!("[X11] client fd={} disconnected: {}", c.fd, why);
            srv.remove_client(slot);
        }
    }
}

/// Whether to go on with this client's requests in the current pass.
pub(super) fn may_continue(fd: u64) -> bool {
    SERVER.lock().clients.iter().flatten().any(|c| c.fd == fd && !c.out.holds_requests())
}

/// Whether the reply to the complete request `data` may be queued now.  If not,
/// the request waits, unserved, until other clients have read.
pub(super) fn reply_fits(data: &[u8]) -> bool {
    // The fields follow the length, which BIG-REQUESTS makes 4 bytes longer.
    let at = if r16(data, 2) == 0 { 4 } else { 0 };
    let len = match data[0] {
        proto::OP_GET_PROPERTY if data.len() >= at + 24 =>
            SERVER.lock().property_len(r32(data, at + 4), r32(data, at + 8))
                .min((r32(data, at + 20) as usize).saturating_mul(4)),
        proto::OP_GET_IMAGE if data.len() >= at + 20 => draw::image_len(data[1], r16(data, at + 12) as usize,
            r16(data, at + 14) as usize, 32, r32(data, at + 16)).min(MAX_REPLY),
        proto::OP_QUERY_COLORS => 2 * data.len(), // 8 bytes for each 4-byte pixel
        _ => 0,
    };
    len <= SMALL_REPLY - 64 || TOTAL_QUEUED.load(Ordering::Relaxed) + len <= TOTAL_LIMIT
}

/// Length in bytes of the request at the front of `data`, with BIG-REQUESTS
/// lengths resolved.  `Ok(None)`: not known yet.  `Err`: malformed, or longer
/// than the announced maximum; the stream cannot be followed any more.
pub(super) fn request_len(data: &[u8]) -> Result<Option<usize>, ()> {
    if data.len() < 4 { return Ok(None); }
    let units = match r16(data, 2) as usize {
        0 if data.len() < 8 => return Ok(None),
        // The extended form has at least the header and the length itself.
        0 => match r32(data, 4) as usize { n if n >= 2 => n, _ => return Err(()) },
        n => n,
    };
    if units * 4 > MAX_REQUEST_BYTES { Err(()) } else { Ok(Some(units * 4)) }
}

/// Test support: let `ticks` pass for the stall limit.
#[cfg(feature = "test-mode")]
pub fn test_skip_time(ticks: u64) { STALL_SKEW.fetch_add(ticks, Ordering::Relaxed); }

/// Test support: bytes queued for all clients.
#[cfg(feature = "test-mode")]
pub fn test_queued_bytes() -> usize { TOTAL_QUEUED.load(Ordering::Relaxed) }
