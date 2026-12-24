//! TCP — Transmission Control Protocol
//!
//! Enhanced implementation with:
//! - rdtsc-based Initial Sequence Number (RFC 6528)
//! - Retransmit queue with exponential backoff (RFC 6298)
//! - Congestion control: slow start + congestion avoidance (RFC 5681)
//! - Proper window tracking and RST handling
//! - TimeWait expiry, LastAck → Closed transition

extern crate alloc;

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use spin::Mutex;
use super::Ipv4Address;

// ── Constants ──────────────────────────────────────────────────────────────────

/// TCP flag bits.
pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const PSH: u8 = 0x08;
pub const ACK: u8 = 0x10;

/// Maximum Segment Size (Ethernet 1500 − 20 IP − 20 TCP).
pub const MSS: u32 = 1460;

/// Initial RTO in PIT ticks (100 Hz → 200 = 2 s).
const RTO_INITIAL: u32 = 200;
/// Maximum RTO in ticks (64 s).
const RTO_MAX: u32 = 6400;
/// Maximum retransmit retries before RST.
const MAX_RETRIES: u8 = 5;
/// TIME_WAIT duration in ticks (2 s, simplified from 2×MSL).
const TIMEWAIT_TICKS: u64 = 200;

/// Maximum number of `TcpConnection` entries retained in `TCP_CONNECTIONS`.
///
/// `TcpConnection` carries `Vec<u8>` send/recv buffers, a `VecDeque` of
/// retransmit entries, and ~200 B of TCB fields.  In steady state every
/// outbound or accepted connection allocates one entry; without an
/// upper bound, long-soak workloads (a periodic host-side probe loop,
/// a retry-storming client, or simply many short-lived control flows)
/// accumulate Closed entries on the kernel heap until the heap
/// guard at `HEAP_START + HEAP_SIZE` fires (idt.rs page-fault handler).
///
/// 1024 is generous for the in-kernel TCP stack — the demo workload has
/// ≤ 10 live flows at any moment — and bounds the worst-case Closed
/// pile at ~200 KiB even before periodic GC catches up.  Per BSD
/// `net.inet.tcp.maxtcptw` / Linux `tcp_max_orphans` precedent the cap
/// is conventional, not a correctness lever.
const MAX_TCP_CONNECTIONS: usize = 1024;

/// Maximum bytes buffered in the per-connection out-of-order reassembly
/// queue (RFC 9293 §3.10.7.4).  Sized to the advertised receive window
/// (we advertise 65535) so a single full window of reordered/gapped data
/// can be held pending the missing segment.  OOO buffering is a "MAY" per
/// the RFC, so exceeding this cap simply drops the surplus segment (the
/// peer retransmits it) — never a correctness violation.
const OOO_MAX_BYTES: usize = 65535;

/// Maximum number of distinct out-of-order segments retained.  Bounds the
/// per-segment insert/splice cost and caps memory amplification from many
/// tiny reordered segments.  A real multi-stream HTTP(S) load reorders a
/// handful of segments at a time; 64 holes is generous.
const OOO_MAX_SEGS: usize = 64;

/// Maximum SACK blocks emitted in one ACK (RFC 2018 §3).  TCP option space
/// is 40 bytes; with the 2-NOP alignment prefix a SACK option of n blocks
/// occupies `4 + 8n` bytes, so `4 + 8*4 = 36 ≤ 40` → at most 4 blocks fit
/// when no other options (e.g. timestamps) are present.
const SACK_MAX_BLOCKS: usize = 4;

/// Grace period before a `Closed` connection is eligible for GC.
///
/// Connections enter `Closed` either via TIME_WAIT expiry, a peer RST,
/// or a local close that completed cleanly.  We keep the entry for
/// `CLOSED_GC_GRACE_TICKS` ≈ 500 ms (50 ticks at 100 Hz) so that a
/// late-arriving segment for the same 4-tuple does not allocate a
/// brand-new TCB (with all its zero-init buffers) before being RST'd.
const CLOSED_GC_GRACE_TICKS: u64 = 50;

// ── Data structures ────────────────────────────────────────────────────────────

/// One unacknowledged segment sitting in the retransmit queue.
struct RetransmitEntry {
    seq:        u32,
    data:       Vec<u8>,
    sent_ticks: u64,
    rto:        u32,
    retries:    u8,
}

/// One out-of-order segment buffered past `recv_next`, awaiting the segment
/// that fills the gap below it (RFC 9293 §3.10.7.4).  Stored in
/// `TcpConnection::ooo_queue`, keyed by the segment's **window-relative
/// offset** `seq.wrapping_sub(recv_next)` rather than the raw sequence
/// number: every buffered segment lies within the (≤ 64 KiB) receive window
/// of `recv_next`, so the offset is a small value whose plain numeric
/// ordering is correct across the 32-bit sequence-number wrap (a raw-`u32`
/// key would mis-sort at the 0xFFFFFFFF→0 boundary — RFC 1982 arithmetic).
/// The map is rebased on every `recv_next` advance so keys never go stale.
struct OooSeg {
    /// Absolute starting sequence number of this segment's first data byte.
    seq:  u32,
    /// Payload bytes.  After overlap-trimming, `seq + data.len()` is the
    /// segment's half-open end edge.
    data: Vec<u8>,
    /// True if this segment carried a FIN occupying sequence number
    /// `seq + data.len()`.  The FIN is latent until `recv_next` reaches it.
    fin:  bool,
}

impl OooSeg {
    #[inline]
    fn end(&self) -> u32 { self.seq.wrapping_add(self.data.len() as u32) }
}

/// TCP connection state (per RFC 793).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum TcpState {
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    LastAck,
    TimeWait,
}

/// TCP Connection Control Block (TCB).
pub struct TcpConnection {
    // 4-tuple
    pub local_ip:    Ipv4Address,
    pub local_port:  u16,
    pub remote_ip:   Ipv4Address,
    pub remote_port: u16,
    pub state:       TcpState,

    // Sequence numbers
    pub send_next:  u32,  // SND.NXT
    pub send_unack: u32,  // SND.UNA
    pub recv_next:  u32,  // RCV.NXT

    // Data buffers
    pub recv_buffer: Vec<u8>,  // application receive queue
    /// Bytes accepted from the application but not yet given sequence numbers,
    /// oldest first.  They are the direct continuation of the stream at
    /// SND.NXT, so everything that consumes sequence space — new data, the
    /// FIN — goes behind them.  Only [`segmentize_queued`] removes bytes.
    pub send_buffer: Vec<u8>,

    // Retransmit queue
    retransmit_queue: VecDeque<RetransmitEntry>,
    rto:  u32,   // current RTO in ticks
    srtt: u32,   // smoothed RTT

    // Congestion control (RFC 5681)
    pub cwnd:     u32,  // congestion window (bytes)
    pub ssthresh: u32,  // slow-start threshold
    dup_acks:     u8,   // dup-ACK counter

    // Flow control
    pub peer_window: u32,  // peer's advertised window

    // Out-of-order reassembly (RFC 9293 §3.10.7.4)
    /// Segments received in-window but ahead of `recv_next` (a sequence
    /// hole below them).  Keyed by window-relative offset from `recv_next`
    /// (see [`OooSeg`]); spliced into `recv_buffer` when the gap fills.
    ooo_queue: BTreeMap<u32, OooSeg>,
    /// Total payload bytes currently held in `ooo_queue`, bounded by
    /// [`OOO_MAX_BYTES`].
    ooo_bytes: usize,

    // Selective acknowledgement (RFC 2018)
    /// True once SACK-permitted was negotiated by **both** peers (we offer
    /// it in our SYN/SYN-ACK; it is enabled only if the peer also offered).
    /// Gates whether outbound ACKs carry SACK option blocks.
    sack_permitted: bool,
    /// Sequence number at which a latent FIN sits, if a FIN-bearing segment
    /// arrived out of order (its data is in `ooo_queue`).  The FIN is
    /// honoured only when `recv_next` reaches this value.  `None` = no
    /// pending out-of-order FIN.
    ooo_fin_seq: Option<u32>,

    // Socket options
    pub reuseaddr: bool,
    pub nodelay:   bool,
    pub rcvbuf:    u32,
    pub sndbuf:    u32,

    // TIME_WAIT expiry
    timewait_start: u64,

    /// Tick at which this connection most recently entered `Closed`.
    /// Sentinel `0` means "never closed" (still live).  Used by
    /// `gc_closed_in` to drop entries whose Closed dwell exceeds
    /// `CLOSED_GC_GRACE_TICKS` — bounds `TCP_CONNECTIONS` growth on
    /// long soaks where short-lived control flows would otherwise
    /// pile up indefinitely on the heap.
    closed_tick: u64,

    /// True once `accept(2)` has handed this child TCB out to user
    /// space via a freshly-allocated socket fd.  Set by
    /// [`take_pending_accept`] and never cleared.  Prevents two
    /// successive `accept(2)` calls from returning the same 4-tuple
    /// twice — IEEE Std 1003.1-2017 §accept requires each call to
    /// dequeue exactly one connection from the listener's pending
    /// queue.  Listener entries (`state == Listen`) keep the default
    /// `false`; only child TCBs created by the inbound SYN path are
    /// ever toggled.
    accepted: bool,

    /// A graceful close has been requested by the application while
    /// `send_buffer` still held unsent bytes (RFC 9293 §3.5 — "Queue this
    /// until all preceding SENDs have been segmentized, then form a FIN
    /// segment and send it").  When set, the FIN is *not* emitted until the
    /// send buffer drains: `tcp_timer_tick`'s send-buffer drain loop emits it
    /// at the true end of the byte stream and performs the state transition
    /// (ESTABLISHED -> FIN-WAIT-1, CLOSE-WAIT -> LAST-ACK).  Emitting the FIN at
    /// close time — at the snapshot of `send_next` after only the first
    /// window's worth of data — would orphan every byte still in `send_buffer`
    /// (the FIN consumes the next sequence number, so any data given a higher
    /// sequence arrives *after* the peer has seen end-of-stream and is
    /// discarded).  Default `false`; a connection whose send buffer is already
    /// empty at close time takes the immediate-FIN fast path and never sets it.
    close_pending: bool,
}

// ── ISN generation ─────────────────────────────────────────────────────────────

#[inline]
fn rdtsc() -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi,
                         options(nostack, nomem, preserves_flags));
    }
    ((hi as u64) << 32) | (lo as u64)
}

/// Generate a pseudo-random ISN from the TSC.
pub fn new_isn() -> u32 {
    let tsc = rdtsc();
    let folded = (tsc ^ (tsc >> 32)) as u32;
    folded.wrapping_mul(1_000_003).wrapping_add(0xDEAD_BEEF)
}

// ── Global table ───────────────────────────────────────────────────────────────

static TCP_CONNECTIONS: Mutex<Vec<TcpConnection>> = Mutex::new(Vec::new());

/// Diagnostic: number of entries in `TCP_CONNECTIONS`.  Brief try-lock;
/// returns `None` if contended.  Used by `kdb heap-stats` to monitor
/// long-soak growth without blocking the kdb pump thread.
pub fn connection_count() -> Option<usize> {
    for _ in 0..2048 {
        if let Some(g) = TCP_CONNECTIONS.try_lock() { return Some(g.len()); }
        core::hint::spin_loop();
    }
    None
}

/// Mark `conn` as Closed and record the tick for later GC.
///
/// All transitions to `TcpState::Closed` go through this helper so the
/// dwell timer (`closed_tick`) is set consistently.  Without it, an
/// entry torn down via a path that forgot to update `closed_tick`
/// would sit at the `0` sentinel and survive every GC pass — exactly
/// the leak pattern that produces the slow steady-state heap growth on
/// long firefox-test soaks.
#[inline]
fn mark_closed(conn: &mut TcpConnection) {
    conn.state = TcpState::Closed;
    conn.closed_tick = crate::arch::x86_64::irq::get_ticks().max(1);
    // Release any buffered out-of-order data promptly on close (RST, abort,
    // or LAST-ACK→CLOSED).  The TCB is GC'd later, but freeing the OOO queue
    // now bounds heap held by a Closed-but-not-yet-reaped entry.
    if !conn.ooo_queue.is_empty() {
        conn.ooo_queue.clear();
        conn.ooo_bytes = 0;
    }
    conn.ooo_fin_seq = None;
}

/// Drop entries whose Closed dwell exceeds `CLOSED_GC_GRACE_TICKS`.
/// Caller must hold the `TCP_CONNECTIONS` lock.
///
/// `Vec::retain(false)` drops the discarded `TcpConnection` value in
/// full, releasing the embedded `recv_buffer`/`send_buffer`/
/// `retransmit_queue` capacity back to the kernel heap.
fn gc_closed_in(conns: &mut alloc::vec::Vec<TcpConnection>, now: u64) {
    conns.retain(|c| !(
        c.state == TcpState::Closed
            && c.closed_tick != 0
            && now.wrapping_sub(c.closed_tick) >= CLOSED_GC_GRACE_TICKS
    ));
}

// ── Helpers ───────────────────────────────────────────────────────────────────

/// A fully-built outbound TCP segment captured while the `TCP_CONNECTIONS`
/// lock is held, to be transmitted by the caller *after* the lock is
/// dropped.
///
/// The receive path (`handle_tcp` → `process_segment`) must never call
/// `ipv4::send_ipv4` while `TCP_CONNECTIONS` is held: the transmit path
/// can re-enter `net::poll()` (ARP resolution polls the RX ring inside
/// `ipv4::resolve_mac`), which re-enters `handle_tcp` and would take
/// `TCP_CONNECTIONS` a second time on the same CPU.  A `spin::Mutex` is
/// not reentrant, so that is an immediate self-deadlock; on SMP a second
/// core spinning on `TCP_CONNECTIONS` during the (unbounded, I/O-bearing)
/// transmit is never timer-preempted in Ring 0 and stalls the machine.
/// Capturing the segment under the lock and sending it after the drop
/// mirrors the established discipline already used by `send_data_inner`
/// and `tcp_timer_tick`.
struct OutSeg {
    remote_ip: Ipv4Address,
    seg:       Vec<u8>,
}

/// TCP pseudo-header checksum.
fn tcp_checksum(src: Ipv4Address, dst: Ipv4Address, tcp: &[u8]) -> u16 {
    let mut buf = Vec::with_capacity(12 + tcp.len());
    buf.extend_from_slice(&src);
    buf.extend_from_slice(&dst);
    buf.push(0);
    buf.push(super::ipv4::PROTO_TCP);
    buf.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
    buf.extend_from_slice(tcp);
    let off = 12 + 16;
    if buf.len() > off + 1 { buf[off] = 0; buf[off + 1] = 0; }
    super::ipv4::checksum(&buf)
}

/// Build a TCP segment with explicit options (header + options + payload),
/// checksum filled.  `options` MUST already be padded to a 4-byte boundary
/// (RFC 9293 §3.1 — the data-offset field counts whole 32-bit words); the
/// data-offset field is computed as `(20 + options.len()) / 4`.
fn build_segment_opts(
    src_port: u16, dst_port: u16,
    seq: u32, ack: u32, flags: u8,
    src_ip: Ipv4Address, dst_ip: Ipv4Address,
    options: &[u8], payload: &[u8],
) -> Vec<u8> {
    debug_assert!(options.len() % 4 == 0, "TCP options must be 4-byte padded");
    let hlen_words = (20 + options.len()) / 4;
    let mut s = Vec::with_capacity(20 + options.len() + payload.len());
    s.extend_from_slice(&src_port.to_be_bytes());
    s.extend_from_slice(&dst_port.to_be_bytes());
    s.extend_from_slice(&seq.to_be_bytes());
    s.extend_from_slice(&ack.to_be_bytes());
    s.push(((hlen_words as u8) & 0x0F) << 4); // data offset (32-bit words)
    s.push(flags);
    s.extend_from_slice(&65535u16.to_be_bytes()); // advertise full window
    s.push(0); s.push(0);                    // checksum placeholder
    s.push(0); s.push(0);                    // urgent pointer
    s.extend_from_slice(options);
    s.extend_from_slice(payload);
    let ck = tcp_checksum(src_ip, dst_ip, &s);
    s[16] = (ck >> 8) as u8;
    s[17] = (ck & 0xFF) as u8;
    s
}

/// Build a plain TCP segment (no options), checksum filled.
#[inline]
fn build_segment(
    src_port: u16, dst_port: u16,
    seq: u32, ack: u32, flags: u8,
    src_ip: Ipv4Address, dst_ip: Ipv4Address,
    payload: &[u8],
) -> Vec<u8> {
    build_segment_opts(src_port, dst_port, seq, ack, flags, src_ip, dst_ip, &[], payload)
}

/// Encode the receiver's currently-buffered out-of-order ranges as a TCP
/// SACK option (RFC 2018 §3), prefixed by two NOPs for 4-byte alignment so
/// each 32-bit block edge lands on a word boundary (RFC 2018 examples,
/// RFC 9293 §3.1).  Returns an empty vec when there are no blocks (caller
/// then sends a plain ACK).  Block order is most-recent-first (RFC 2018 §4):
/// the first block reports the most recently arrived range.
fn build_sack_option(blocks: &[(u32, u32)]) -> Vec<u8> {
    if blocks.is_empty() { return Vec::new(); }
    let n = blocks.len().min(SACK_MAX_BLOCKS);
    // NOP, NOP, kind=5, len = 2 + 8n  → total 4 + 8n bytes (already 4-byte aligned).
    let mut o = Vec::with_capacity(4 + 8 * n);
    o.push(OPT_NOP);
    o.push(OPT_NOP);
    o.push(OPT_SACK);
    o.push((2 + 8 * n) as u8);
    for &(left, right) in &blocks[..n] {
        o.extend_from_slice(&left.to_be_bytes());
        o.extend_from_slice(&right.to_be_bytes());
    }
    o
}

/// Build a SYN/SYN-ACK segment, optionally carrying the SACK-permitted
/// option (RFC 2018 §2: kind=4, len=2), 4-byte aligned with two leading
/// NOPs.  `sack` selects whether to advertise SACK-permitted.
fn build_syn_segment(
    src_port: u16, dst_port: u16,
    seq: u32, ack: u32, flags: u8,
    src_ip: Ipv4Address, dst_ip: Ipv4Address,
    sack: bool,
) -> Vec<u8> {
    let opts: &[u8] = if sack {
        &[OPT_NOP, OPT_NOP, OPT_SACK_PERMITTED, 2]
    } else {
        &[]
    };
    build_segment_opts(src_port, dst_port, seq, ack, flags, src_ip, dst_ip, opts, &[])
}

/// Send a SYN or SYN-ACK, advertising SACK-permitted iff `sack`.
fn send_syn_options(
    src_ip: Ipv4Address, src_port: u16,
    dst_ip: Ipv4Address, dst_port: u16,
    seq: u32, ack: u32, flags: u8, sack: bool,
) {
    let s = build_syn_segment(src_port, dst_port, seq, ack, flags, src_ip, dst_ip, sack);
    super::ipv4::send_ipv4(dst_ip, super::ipv4::PROTO_TCP, &s);
}

/// Send a flag-only TCP segment.
fn send_flags(
    src_ip: Ipv4Address, src_port: u16,
    dst_ip: Ipv4Address, dst_port: u16,
    seq: u32, ack: u32, flags: u8,
) {
    let s = build_segment(src_port, dst_port, seq, ack, flags, src_ip, dst_ip, &[]);
    super::ipv4::send_ipv4(dst_ip, super::ipv4::PROTO_TCP, &s);
}

// ── Sequence-number arithmetic ────────────────────────────────────────────────

/// `a <= b` in sequence space (RFC 1982 serial-number arithmetic).
#[inline]
fn seq_le(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) <= 0
}

/// `a > b` in sequence space.
#[inline]
fn seq_gt(a: u32, b: u32) -> bool {
    (b.wrapping_sub(a) as i32) < 0
}

/// `a < b` in sequence space.
#[inline]
fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

/// `a >= b` in sequence space.
#[inline]
fn seq_ge(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) >= 0
}

// ── Out-of-order reassembly (RFC 9293 §3.10.7.4) ────────────────────────────────

/// Insert one in-window out-of-order segment `[seq, seq+data.len())` into
/// `conn.ooo_queue`, storing only the bytes not already buffered so the queue
/// holds disjoint `[start,end)` ranges (no byte stored twice, no new byte
/// lost — RFC 9293 §3.10.7.4 keeps received out-of-order data).
///
/// A single segment can bridge several existing holes, so the newcomer's
/// coverage minus the union of residents may be *multiple* disjoint
/// fragments; each surviving fragment is inserted separately.  Resident
/// bytes are never displaced.  The caller must already have verified the
/// segment is strictly above `recv_next` (a real hole) and at least partially
/// within the receive window.  `fin` records a FIN that occupies
/// `seq+data.len()`; it is latent until `recv_next` reaches it.  Returns true
/// if any new bytes were buffered.
fn ooo_insert(conn: &mut TcpConnection, seq: u32, data: Vec<u8>, fin: bool) -> bool {
    let end = seq.wrapping_add(data.len() as u32);
    let fin_seq = end; // sequence the FIN (if any) occupies

    // Sequence-ordered snapshot of resident ranges (offset-keyed map already
    // orders correctly, but copy so we can mutate the queue while iterating).
    let residents: Vec<(u32, u32)> = conn.ooo_queue.values()
        .map(|s| (s.seq, s.end())).collect();

    // Walk `[seq, end)` left to right, emitting each maximal sub-range not
    // covered by a resident.  Residents are in ascending order.
    let mut cursor = seq;
    let mut frags: Vec<(u32, u32)> = Vec::new(); // (start, end) of new bytes
    for &(s1, e1) in &residents {
        if seq_ge(cursor, end) { break; }
        if seq_le(e1, cursor) { continue; }      // resident wholly behind cursor
        if seq_ge(s1, end) { break; }            // resident starts past our end
        if seq_lt(cursor, s1) {
            // Gap [cursor, min(s1, end)) is new.
            let gap_end = if seq_lt(s1, end) { s1 } else { end };
            frags.push((cursor, gap_end));
        }
        // Skip past the resident's coverage.
        if seq_gt(e1, cursor) { cursor = e1; }
    }
    if seq_lt(cursor, end) {
        frags.push((cursor, end)); // trailing gap above the last resident
    }
    if frags.is_empty() { return false; } // wholly duplicate

    let total_new: usize = frags.iter()
        .map(|&(l, r)| r.wrapping_sub(l) as usize).sum();

    // Enforce node-count and byte caps (RFC 9293 §3.10.7.4 permits dropping
    // out-of-order data).  Evict from the highest sequence first — those are
    // furthest from `recv_next` and least likely to be filled next; never
    // evict the range adjacent to `recv_next`.  Use the lowest new fragment's
    // offset as the "how close is the newcomer" gauge.
    let new_off = frags[0].0.wrapping_sub(conn.recv_next);
    while (conn.ooo_queue.len() + frags.len() > OOO_MAX_SEGS
        || conn.ooo_bytes + total_new > OOO_MAX_BYTES)
        && !conn.ooo_queue.is_empty()
    {
        let &hi_key = conn.ooo_queue.keys().next_back().unwrap();
        if hi_key <= new_off {
            // The newcomer's closest fragment is itself the furthest — drop
            // the newcomer rather than a closer resident.
            return false;
        }
        if let Some(ev) = conn.ooo_queue.remove(&hi_key) {
            conn.ooo_bytes = conn.ooo_bytes.saturating_sub(ev.data.len());
            if conn.ooo_fin_seq == Some(ev.end()) { conn.ooo_fin_seq = None; }
        }
    }
    if conn.ooo_bytes + total_new > OOO_MAX_BYTES { return false; }

    // Insert each new fragment, slicing the payload at the fragment offsets.
    let mut buffered_any = false;
    for &(l, r) in &frags {
        let off = l.wrapping_sub(seq) as usize;
        let flen = r.wrapping_sub(l) as usize;
        let bytes = data[off..off + flen].to_vec();
        // Carry the FIN only on the fragment that ends exactly at fin_seq.
        let frag_fin = fin && r == fin_seq;
        if frag_fin { conn.ooo_fin_seq = Some(fin_seq); }
        conn.ooo_queue.insert(l.wrapping_sub(conn.recv_next),
                              OooSeg { seq: l, data: bytes, fin: frag_fin });
        conn.ooo_bytes += flen;
        buffered_any = true;
    }
    buffered_any
}

/// After `recv_next` advances, splice any contiguous buffered out-of-order
/// segments into `recv_buffer` and advance `recv_next` past them, in one
/// forward pass (RFC 9293 §3.10.7.4).  Returns true if a latent FIN's
/// sequence number was reached (the caller then performs the FIN state
/// transition).  Rebases the offset-keyed map afterwards so keys stay valid.
fn ooo_drain(conn: &mut TcpConnection) -> bool {
    let mut fin_reached = false;
    loop {
        // Lowest-keyed segment = closest to recv_next.
        let key = match conn.ooo_queue.keys().next().copied() {
            Some(k) => k,
            None => break,
        };
        let seg_seq = conn.ooo_queue[&key].seq;
        let seg_end = conn.ooo_queue[&key].end();
        if seq_gt(seg_seq, conn.recv_next) {
            break; // a real gap remains below this segment
        }
        // Pop it.
        let seg = conn.ooo_queue.remove(&key).unwrap();
        conn.ooo_bytes = conn.ooo_bytes.saturating_sub(seg.data.len());
        if seq_le(seg_end, conn.recv_next) {
            // Wholly stale (already delivered) — drop.
            if conn.ooo_fin_seq == Some(seg_end) { conn.ooo_fin_seq = None; }
            continue;
        }
        // seg_seq <= recv_next < seg_end: append only the not-yet-delivered tail.
        let skip = conn.recv_next.wrapping_sub(seg.seq) as usize;
        conn.recv_buffer.extend_from_slice(&seg.data[skip..]);
        conn.recv_next = seg_end;
        if seg.fin && conn.ooo_fin_seq == Some(seg_end) {
            fin_reached = true;
            conn.ooo_fin_seq = None;
        }
    }
    // Rebase keys: recv_next moved, so window-relative offsets shifted.
    if !conn.ooo_queue.is_empty() {
        let rn = conn.recv_next;
        let drained: Vec<OooSeg> = core::mem::take(&mut conn.ooo_queue)
            .into_values().collect();
        for s in drained {
            conn.ooo_queue.insert(s.seq.wrapping_sub(rn), s);
        }
    }
    fin_reached
}

/// Build the receiver's SACK blocks (RFC 2018 §3–§4) from the current
/// out-of-order queue.  Each contiguous run of buffered ranges becomes one
/// block `[left, right)`; the run containing `most_recent_seq` (the segment
/// that triggered this ACK) is placed first (RFC 2018 §4), the rest follow
/// in descending-left order.  At most [`SACK_MAX_BLOCKS`] blocks.
fn sack_blocks(conn: &TcpConnection, most_recent_seq: u32) -> Vec<(u32, u32)> {
    if conn.ooo_queue.is_empty() { return Vec::new(); }
    // Collect ranges in sequence order (offset-keyed map already orders them).
    let mut runs: Vec<(u32, u32)> = Vec::new();
    for s in conn.ooo_queue.values() {
        let (l, r) = (s.seq, s.end());
        if let Some(last) = runs.last_mut() {
            if last.1 == l { last.1 = r; continue; } // coalesce adjacent
        }
        runs.push((l, r));
    }
    // Move the run containing most_recent_seq to the front (RFC 2018 §4).
    if let Some(pos) = runs.iter().position(|&(l, r)|
        seq_ge(most_recent_seq, l) && seq_lt(most_recent_seq, r))
    {
        let first = runs.remove(pos);
        runs.insert(0, first);
    }
    runs.truncate(SACK_MAX_BLOCKS);
    runs
}

/// Build the ACK reply for an in-window data/dup segment.  Emits a SACK
/// option carrying the receiver's buffered ranges when SACK was negotiated
/// and a hole exists (RFC 2018); otherwise a plain cumulative ACK.
/// `trigger_seq` is the arriving segment's sequence number (for SACK block
/// ordering, RFC 2018 §4).
fn build_ack_reply(conn: &TcpConnection, trigger_seq: u32) -> Vec<u8> {
    let sn = conn.send_next;
    let rn = conn.recv_next;
    if conn.sack_permitted && !conn.ooo_queue.is_empty() {
        let blocks = sack_blocks(conn, trigger_seq);
        let opts = build_sack_option(&blocks);
        if !opts.is_empty() {
            return build_segment_opts(conn.local_port, conn.remote_port,
                                      sn, rn, ACK,
                                      conn.local_ip, conn.remote_ip, &opts, &[]);
        }
    }
    build_segment(conn.local_port, conn.remote_port, sn, rn, ACK,
                  conn.local_ip, conn.remote_ip, &[])
}

/// Receive segment text for a full-receive state (ESTABLISHED / FIN-WAIT-1 /
/// FIN-WAIT-2 — RFC 9293 §3.10.7.4).  Handles in-order delivery + OOO splice,
/// out-of-order buffering, duplicate/stale re-ACK, and latent-FIN tracking.
///
/// Returns whether the peer's FIN has now been consumed (its sequence number
/// reached `recv_next`).  The caller performs the state transition.  Any ACK
/// reply (cumulative, dup, or SACK-carrying) is pushed to `out`.
fn receive_segment_data(conn: &mut TcpConnection, hdr: &TcpHeader,
                        payload: &[u8], out: &mut Vec<OutSeg>) -> bool {
    let rip = conn.remote_ip;
    let seg_seq = hdr.seq_num;
    let has_fin = hdr.flags & FIN != 0;
    let seg_end = seg_seq.wrapping_add(payload.len() as u32);
    let mut fin_consumed = false;

    if payload.is_empty() {
        // Pure FIN / pure ACK.
        if has_fin && seg_seq == conn.recv_next {
            conn.recv_next = conn.recv_next.wrapping_add(1);
            fin_consumed = true;
            out.push(OutSeg { remote_ip: rip, seg: build_ack_reply(conn, seg_seq) });
        } else if has_fin {
            // Out-of-order bare FIN — record its latent sequence; dup-ACK so
            // the peer retransmits the gap (RFC 9293 §3.10.7.4).
            conn.ooo_fin_seq = Some(seg_seq);
            out.push(OutSeg { remote_ip: rip, seg: build_ack_reply(conn, seg_seq) });
        }
        return fin_consumed;
    }

    if seg_seq == conn.recv_next {
        // In-order data: append, advance, then splice any buffered OOO tail.
        conn.recv_buffer.extend_from_slice(payload);
        conn.recv_next = conn.recv_next.wrapping_add(payload.len() as u32);
        let spliced_fin = ooo_drain(conn);
        // This segment's own FIN (if any) sits at seg_end; consume it once
        // recv_next has reached it (it equals recv_next iff no OOO followed,
        // else the splice may have advanced past it).
        if has_fin && conn.recv_next == seg_end {
            conn.recv_next = conn.recv_next.wrapping_add(1);
            fin_consumed = true;
        }
        if spliced_fin { fin_consumed = true; }
        out.push(OutSeg { remote_ip: rip, seg: build_ack_reply(conn, seg_seq) });
    } else if seq_lt(seg_seq, conn.recv_next) {
        // Wholly or partly already-received (duplicate / stale).  If a tail
        // extends past recv_next, take that as in-window OOO/in-order data.
        if seq_gt(seg_end, conn.recv_next) {
            // Overlapping segment whose tail is new and starts above recv_next.
            let skip = conn.recv_next.wrapping_sub(seg_seq) as usize;
            // Recurse-equivalent: treat the new tail as a fresh in-order seg.
            conn.recv_buffer.extend_from_slice(&payload[skip..]);
            conn.recv_next = seg_end;
            let spliced_fin = ooo_drain(conn);
            if has_fin && conn.recv_next == seg_end {
                conn.recv_next = conn.recv_next.wrapping_add(1);
                fin_consumed = true;
            }
            if spliced_fin { fin_consumed = true; }
        }
        // Always re-ACK (cumulative + any SACK) so the peer resyncs.
        out.push(OutSeg { remote_ip: rip, seg: build_ack_reply(conn, seg_seq) });
    } else {
        // Out-of-order, strictly above recv_next: buffer in-window data and
        // emit a dup-ACK (with SACK blocks) so the peer fast-retransmits the
        // hole (RFC 5681 §3.2, RFC 2018).  Drop data wholly outside the
        // receive window [recv_next, recv_next + 65535).
        let win_end = conn.recv_next.wrapping_add(65535);
        if seq_lt(seg_seq, win_end) {
            // Trim the tail to the window edge if it straddles.
            let mut buf = payload.to_vec();
            if seq_gt(seg_end, win_end) {
                let keep = win_end.wrapping_sub(seg_seq) as usize;
                buf.truncate(keep);
            }
            let fin_in_window = has_fin && !seq_gt(seg_end, win_end);
            ooo_insert(conn, seg_seq, buf, fin_in_window);
        }
        out.push(OutSeg { remote_ip: rip, seg: build_ack_reply(conn, seg_seq) });
    }
    fin_consumed
}

// ── ACK / congestion helpers ───────────────────────────────────────────────────

/// Remove retransmit-queue entries whose end sequence ≤ ack_num.
fn drain_retransmit(conn: &mut TcpConnection, ack_num: u32) {
    while let Some(e) = conn.retransmit_queue.front() {
        let end = e.seq.wrapping_add(e.data.len() as u32);
        if seq_le(end, ack_num) {
            conn.retransmit_queue.pop_front();
        } else {
            break;
        }
    }
}

/// Update cwnd after a new cumulative ACK (RFC 5681 §3.1).
fn update_cwnd(conn: &mut TcpConnection, acked: u32) {
    if conn.cwnd < conn.ssthresh {
        // Slow start: cwnd += min(ACKed, MSS)
        conn.cwnd = conn.cwnd.saturating_add(acked.min(MSS));
    } else {
        // Congestion avoidance: cwnd += MSS²/cwnd
        let inc = MSS * MSS / conn.cwnd.max(1);
        conn.cwnd = conn.cwnd.saturating_add(inc.max(1));
    }
}

/// Handle an incoming cumulative ACK on an existing connection.
fn handle_ack(conn: &mut TcpConnection, ack_num: u32) {
    if ack_num == conn.send_unack {
        // Duplicate ACK
        conn.dup_acks = conn.dup_acks.saturating_add(1);
        if conn.dup_acks >= 3 {
            // Fast retransmit trigger (RFC 5681 §3.2)
            conn.ssthresh = (conn.cwnd / 2).max(2 * MSS);
            conn.cwnd     = conn.ssthresh + 3 * MSS;
            conn.dup_acks = 0;
            if let Some(e) = conn.retransmit_queue.front_mut() {
                e.sent_ticks = 0; // force retransmit on next timer tick
            }
        }
        return;
    }
    if seq_gt(ack_num, conn.send_unack) {
        let acked = ack_num.wrapping_sub(conn.send_unack);
        conn.send_unack = ack_num;
        conn.dup_acks   = 0;
        conn.rto        = RTO_INITIAL; // reset after fresh ACK
        drain_retransmit(conn, ack_num);
        update_cwnd(conn, acked);
    }
}

// ── Receive path ──────────────────────────────────────────────────────────────

/// Parsed TCP header fields.
pub struct TcpHeader {
    pub src_port:    u16,
    pub dst_port:    u16,
    pub seq_num:     u32,
    pub ack_num:     u32,
    pub data_offset: u8,
    pub flags:       u8,
    pub window:      u16,
    pub checksum:    u16,
}

impl TcpHeader {
    pub fn parse(d: &[u8]) -> Option<Self> {
        if d.len() < 20 { return None; }
        Some(TcpHeader {
            src_port:    u16::from_be_bytes([d[0],  d[1]]),
            dst_port:    u16::from_be_bytes([d[2],  d[3]]),
            seq_num:     u32::from_be_bytes([d[4],  d[5],  d[6],  d[7]]),
            ack_num:     u32::from_be_bytes([d[8],  d[9],  d[10], d[11]]),
            data_offset: d[12] >> 4,
            flags:       d[13],
            window:      u16::from_be_bytes([d[14], d[15]]),
            checksum:    u16::from_be_bytes([d[16], d[17]]),
        })
    }
    pub fn header_len(&self) -> usize { (self.data_offset as usize) * 4 }
}

/// TCP option kinds we recognise (RFC 9293 §3.1, RFC 2018).
const OPT_EOL: u8           = 0; // End of option list
const OPT_NOP: u8           = 1; // No-op (1 byte, padding)
const OPT_SACK_PERMITTED: u8 = 4; // SACK-permitted (kind 4, len 2) — SYN only
const OPT_SACK: u8          = 5; // SACK blocks (kind 5)

/// Scan the TCP option area (bytes between the fixed 20-byte header and the
/// payload) for the SACK-permitted option (RFC 2018 §2: kind=4, length=2).
///
/// `segment` is the full TCP segment (header + options + payload);
/// `data_offset` is the header's data-offset field (in 32-bit words).  The
/// option area is `segment[20 .. data_offset*4]`.  Returns true iff a
/// well-formed SACK-permitted option is present.  Malformed/truncated
/// options terminate the scan defensively.
fn syn_offers_sack(segment: &[u8], data_offset: u8) -> bool {
    let hlen = (data_offset as usize) * 4;
    if hlen <= 20 || hlen > segment.len() { return false; }
    let opts = &segment[20..hlen];
    let mut i = 0usize;
    while i < opts.len() {
        match opts[i] {
            OPT_EOL => break,
            OPT_NOP => { i += 1; }
            OPT_SACK_PERMITTED => {
                // kind(1) + len(1); len must be exactly 2.
                if i + 1 < opts.len() && opts[i + 1] == 2 { return true; }
                break; // malformed
            }
            _ => {
                // Generic TLV option: kind(1) + len(1) + (len-2) data.
                if i + 1 >= opts.len() { break; }
                let len = opts[i + 1] as usize;
                if len < 2 || i + len > opts.len() { break; }
                i += len;
            }
        }
    }
    false
}

/// What to do with a received RST — see [`check_rst`].
enum RstAction { Close, Challenge, Drop }

/// Decide whether a RST belongs to this connection as it stands now.
///
/// A reset answering a segment we sent earlier carries that segment's
/// acknowledgment number, so by the time it arrives newer data may have moved
/// RCV.NXT past it; obeying it would discard a live connection together with
/// received data the application has not read yet.  The same check stops a
/// third party from closing a connection by guessing only its 4-tuple.
///
///   * SYN-SENT: nothing received yet, so the reset must acknowledge our SYN
///     (SND.UNA < SEG.ACK =< SND.NXT) — RFC 9293 §3.10.7.3.
///   * Every other state: SEG.SEQ == RCV.NXT closes; elsewhere in the receive
///     window draws a challenge ACK, which a peer that really has no such
///     connection answers with a reset we do accept (`handle_tcp` does the
///     same when we are that peer); outside the window is dropped silently —
///     RFC 9293 §3.10.7.4, RFC 5961 §3.2.
///   * Once the peer's FIN is consumed, a reset at the FIN's own number also
///     closes.  A sender that does not count its FIN sends exactly that, and
///     it is not stale: the peer sent it after everything we have received.
fn check_rst(conn: &TcpConnection, hdr: &TcpHeader) -> RstAction {
    if conn.state == TcpState::SynSent {
        let acks_our_syn = hdr.flags & ACK != 0
            && seq_gt(hdr.ack_num, conn.send_unack)
            && seq_le(hdr.ack_num, conn.send_next);
        return if acks_our_syn { RstAction::Close } else { RstAction::Drop };
    }
    // Offset into the receive window; 65535 is the window we always advertise.
    match hdr.seq_num.wrapping_sub(conn.recv_next) {
        0          => RstAction::Close,
        1..=65534  => RstAction::Challenge,
        u32::MAX if matches!(conn.state, TcpState::CloseWait | TcpState::LastAck)
                   => RstAction::Close,
        _          => RstAction::Drop,
    }
}

/// Handle an incoming TCP segment dispatched from the IPv4 layer.
pub fn handle_tcp(src_ip: Ipv4Address, dst_ip: Ipv4Address, data: &[u8]) {
    let hdr = match TcpHeader::parse(data) { Some(h) => h, None => return };
    let hlen = hdr.header_len().min(data.len());
    let payload = &data[hlen..];

    // RST: close the matching connection if `check_rst` finds the reset
    // genuine.
    //
    // We MUST match against the connection's lifecycle state too — once a
    // TCB is already in `Closed`, a second RST arriving for the same
    // 4-tuple (a normal occurrence when the peer issues an abortive close
    // by sending FIN immediately followed by RST, both buffered in SLIRP's
    // outbound queue and delivered as separate frames on the next RX
    // drain) re-matched the now-Closed TCB and emitted a stale log line.
    // The duplicate log was harmless to the wire — `mark_closed` /
    // `retransmit_queue.clear` are idempotent — but pollutes the serial
    // diagnostic so per-connection RST counting overcounts.
    //
    // The same caveat applies if the connection has already transitioned
    // to TimeWait via a graceful close: a late RST for that 4-tuple
    // should be silently dropped per RFC 9293 §3.10.7.4 (TIME-WAIT state
    // ignores anything that does not advance recv_next).
    // LISTEN ignores resets altogether (§3.10.7.2).
    if hdr.flags & RST != 0 {
        let mut conns = TCP_CONNECTIONS.lock();
        if let Some(c) = conns.iter_mut().find(|c|
            c.local_port == hdr.dst_port &&
            c.remote_ip  == src_ip &&
            c.remote_port == hdr.src_port
            && !matches!(c.state, TcpState::Listen | TcpState::Closed | TcpState::TimeWait)
        ) {
            match check_rst(c, &hdr) {
                RstAction::Close => {
                    crate::serial_println!("[TCP] RST: closing port {}", c.local_port);
                    mark_closed(c);
                    c.retransmit_queue.clear();
                }
                RstAction::Challenge => {
                    let (rip, ack) = (c.remote_ip, build_ack_reply(c, hdr.seq_num));
                    drop(conns); // never transmit under the lock — see `OutSeg`
                    super::ipv4::send_ipv4(rip, super::ipv4::PROTO_TCP, &ack);
                }
                RstAction::Drop => {}
            }
        }
        return;
    }

    let mut conns = TCP_CONNECTIONS.lock();

    // Existing connection?
    let idx = conns.iter().position(|c|
        c.local_port  == hdr.dst_port &&
        c.remote_ip   == src_ip &&
        c.remote_port == hdr.src_port
    );
    if let Some(i) = idx {
        // Capture any reply segments under the lock, then drop the lock
        // BEFORE transmitting — `ipv4::send_ipv4` can re-enter `net::poll()`
        // (ARP resolution) and thus re-enter `handle_tcp`, which would take
        // `TCP_CONNECTIONS` a second time on this CPU (self-deadlock), and
        // on SMP would stall a peer core spinning on the lock across the
        // unbounded transmit.  See `OutSeg`.
        let mut out: Vec<OutSeg> = Vec::new();
        // Detect SACK-permitted in this segment's options — only meaningful
        // on the SYN-ACK that completes our active open (RFC 2018 §2).
        let seg_offers_sack = syn_offers_sack(data, hdr.data_offset);
        let readiness_edge =
            process_segment(&mut conns[i], &hdr, payload, seg_offers_sack, &mut out);
        drop(conns);
        // Ring the poll bell AFTER dropping `TCP_CONNECTIONS` (lock-free,
        // exactly like the UDP receive path) so a thread parked in
        // `poll(2)` / `epoll_wait(2)` / `select(2)` / a blocking `recv(2)`
        // on this socket re-evaluates immediately rather than only on the
        // 1 s resync floor.  IEEE Std 1003.1-2017 §poll requires a socket
        // with newly-arrived data — or a peer-FIN that makes a read return
        // EOF, or a completed handshake that makes `accept(2)` not block —
        // to report readiness; the bell delivers that edge with sub-second
        // latency.  Rung before the transmit below so the wake is not
        // delayed by the (unbounded, I/O-bearing) `send_ipv4` calls.
        if readiness_edge {
            crate::ipc::waitlist::ring_poll_bell_for(
                crate::ipc::waitlist::PollBellSource::InetRx);
        }
        for o in out {
            super::ipv4::send_ipv4(o.remote_ip, super::ipv4::PROTO_TCP, &o.seg);
        }
        return;
    }

    // An acknowledgment for a connection we do not have: tell the sender, or
    // it keeps its end open for ever (RFC 9293 §3.10.7.1; §3.10.7.2 says the
    // same when a listener holds the port).  The reset takes its sequence
    // number from SEG.ACK, so it is exactly the one the sender expects.  RFC
    // 1122 §4.2.3.10: never answer a broadcast.  An entry still in its Closed
    // grace period was matched above and stays silent.
    if hdr.flags & ACK != 0 {
        drop(conns);
        if dst_ip != [255, 255, 255, 255] {
            send_flags(dst_ip, hdr.dst_port, src_ip, hdr.src_port,
                       hdr.ack_num, 0, RST);
        }
        return;
    }

    // New SYN → find listener.
    if hdr.flags & SYN != 0 && hdr.flags & ACK == 0 {
        let listen_idx = conns.iter().position(|c|
            c.local_port == hdr.dst_port && c.state == TcpState::Listen
        );
        if let Some(li) = listen_idx {
            let isn     = new_isn();
            // SACK is enabled for this connection only if the peer offered
            // SACK-permitted in its SYN (RFC 2018 §2 — both sides must agree).
            let peer_sack = syn_offers_sack(data, hdr.data_offset);
            // Use the SYN's dst_ip as our local IP for the child TCB,
            // not the listener's stored `local_ip`.  The listener is
            // created at boot before DHCP runs, so its stored IP is
            // the hardcoded default (10.0.2.15).  After DHCP the real
            // IP differs; replying from the stale value makes the peer
            // drop the SYN-ACK as a martian source.  Using dst_ip is
            // also correct for multi-homed hosts — we reply on the
            // same address the peer reached us on.
            let lip     = dst_ip;
            let lport   = conns[li].local_port;
            let rcv_nxt = hdr.seq_num.wrapping_add(1);
            // Defensive cap: never grow `TCP_CONNECTIONS` past the upper
            // bound.  If long-soak accumulation has filled the table,
            // sweep first; if still full, drop the incoming SYN (peer
            // will retry — RFC 793 §3.4).
            let now = crate::arch::x86_64::irq::get_ticks();
            if conns.len() >= MAX_TCP_CONNECTIONS {
                gc_closed_in(&mut conns, now);
                if conns.len() >= MAX_TCP_CONNECTIONS {
                    drop(conns);
                    crate::serial_println!(
                        "[TCP] cap-reached: dropping SYN from {}.{}.{}.{}:{}",
                        src_ip[0], src_ip[1], src_ip[2], src_ip[3], hdr.src_port);
                    return;
                }
            }
            conns.push(TcpConnection {
                local_ip:    lip,
                local_port:  lport,
                remote_ip:   src_ip,
                remote_port: hdr.src_port,
                state:       TcpState::SynReceived,
                send_next:   isn.wrapping_add(1),
                send_unack:  isn,
                recv_next:   rcv_nxt,
                recv_buffer: Vec::new(),
                send_buffer: Vec::new(),
                retransmit_queue: VecDeque::new(),
                rto:         RTO_INITIAL,
                srtt:        RTO_INITIAL / 2,
                cwnd:        MSS,
                ssthresh:    65535,
                dup_acks:    0,
                peer_window: hdr.window as u32,
                ooo_queue:   BTreeMap::new(),
                ooo_bytes:   0,
                sack_permitted: peer_sack,
                ooo_fin_seq: None,
                reuseaddr:   false,
                nodelay:     false,
                rcvbuf:      87380,
                sndbuf:      131072,
                timewait_start: 0,
                closed_tick: 0,
                accepted:    false,
                close_pending: false,
            });
            drop(conns);
            // Echo SACK-permitted in our SYN-ACK iff the peer offered it,
            // completing the bilateral negotiation (RFC 2018 §2).
            send_syn_options(lip, lport, src_ip, hdr.src_port, isn, rcv_nxt,
                             SYN | ACK, peer_sack);
        } else {
            drop(conns);
            send_flags(dst_ip, hdr.dst_port, src_ip, hdr.src_port,
                       0, hdr.seq_num.wrapping_add(1), RST | ACK);
        }
    }
}

/// Process one segment on an existing connection (lock already held by
/// caller).  Any reply segments are pushed into `out` for the caller to
/// transmit *after* releasing the `TCP_CONNECTIONS` lock — see `OutSeg`.
///
/// Returns `true` if this segment advanced the connection across a
/// readiness edge a `poll(2)` / `epoll_wait(2)` / `select(2)` caller cares
/// about, so the caller can ring the poll bell *after* dropping the
/// `TCP_CONNECTIONS` lock (the bell is rung lock-free, exactly like the
/// UDP receive path).  The edges are, per IEEE Std 1003.1-2017 §poll:
///   * new in-order data delivered into `recv_buffer` → `POLLIN`;
///   * a state transition the poller observes as readable/writable —
///     `SynReceived`→`Established` (a listener child completed the
///     handshake → `accept(2)` will not block), `SynSent`→`Established`
///     (an active `connect(2)` completed → `POLLOUT`), or any move into a
///     read-closed state (`CloseWait`/`FinWait2`/`TimeWait`/`Closed`,
///     peer-FIN → an empty stream read returns 0/EOF → `POLLIN`).
/// A spurious ring is harmless: the woken poller re-scans its fd set and
/// re-parks if nothing it watches is ready.
#[must_use]
fn process_segment(conn: &mut TcpConnection, hdr: &TcpHeader, payload: &[u8],
                   seg_offers_sack: bool, out: &mut Vec<OutSeg>) -> bool {
    conn.peer_window = hdr.window as u32;

    // Snapshot the poll-relevant fields before processing so we can detect
    // a readiness edge by comparison afterwards, rather than threading a
    // flag through every `match` arm (which is brittle to future edits).
    let state_before = conn.state;
    let recv_len_before = conn.recv_buffer.len();

    let lp = conn.local_port;
    let rp = conn.remote_port;
    let lip = conn.local_ip;
    let rip = conn.remote_ip;

    match conn.state {
        TcpState::SynSent => {
            if hdr.flags & (SYN | ACK) == (SYN | ACK) {
                conn.recv_next  = hdr.seq_num.wrapping_add(1);
                conn.send_unack = hdr.ack_num;
                drain_retransmit(conn, hdr.ack_num);
                // SACK is enabled only if the peer's SYN-ACK echoed
                // SACK-permitted, completing the bilateral negotiation we
                // started in our SYN (RFC 2018 §2).
                conn.sack_permitted = seg_offers_sack;
                conn.state = TcpState::Established;
                crate::serial_println!("[TCP] Established → {}:{}", rip[0], rp);
                let sn = conn.send_next;
                let rn = conn.recv_next;
                let s = build_segment(lp, rp, sn, rn, ACK, lip, rip, &[]);
                out.push(OutSeg { remote_ip: rip, seg: s });
            }
        }

        TcpState::SynReceived => {
            if hdr.flags & ACK != 0 {
                conn.send_unack = hdr.ack_num;
                drain_retransmit(conn, hdr.ack_num);
                conn.state = TcpState::Established;
                crate::serial_println!("[TCP] Accepted from {}:{}", rip[0], rp);
            }
        }

        TcpState::Established => {
            if hdr.flags & ACK != 0 {
                handle_ack(conn, hdr.ack_num);
            }
            // Receive in-order/out-of-order text via the shared receive engine
            // (in-order append + OOO splice + buffering + SACK-aware ACK).  The
            // peer's FIN is consumed only when its sequence number reaches
            // recv_next (RFC 9293 §3.10.7.4 / RFC 793 §3.5) — never on a
            // truncated body delivered ahead of a gap.
            let fin_consumed = receive_segment_data(conn, hdr, payload, out);
            if fin_consumed {
                conn.state = TcpState::CloseWait;
            }
        }

        TcpState::FinWait1 => {
            if hdr.flags & ACK != 0 {
                handle_ack(conn, hdr.ack_num);
            }
            // FIN-WAIT-1 is a full receive state: deliver in-order text and
            // process the peer's FIN exactly as in ESTABLISHED (RFC 9293
            // §3.10.7.4).  A data-bearing FIN must be ACKed and its text
            // queued, not dropped.
            let fin_consumed = receive_segment_data(conn, hdr, payload, out);
            if fin_consumed {
                // Simultaneous close / our FIN may still be unACKed → TIME-WAIT
                // (this stack has no CLOSING state; a peer FIN here folds
                // straight to TIME-WAIT).
                conn.state = TcpState::TimeWait;
                conn.timewait_start = crate::arch::x86_64::irq::get_ticks();
            } else if hdr.flags & ACK != 0 {
                // Pure ACK (no in-order FIN): our FIN was acknowledged → move
                // to FIN-WAIT-2 (matches the prior behaviour; handle_ack above
                // already advanced send_unack).
                conn.state = TcpState::FinWait2;
            }
        }

        TcpState::FinWait2 => {
            // FIN-WAIT-2 still receives in-order text and the peer's FIN
            // (RFC 9293 §3.10.7.4).
            let fin_consumed = receive_segment_data(conn, hdr, payload, out);
            if fin_consumed {
                conn.state = TcpState::TimeWait;
                conn.timewait_start = crate::arch::x86_64::irq::get_ticks();
            }
        }

        TcpState::LastAck => {
            // Our FIN has been acknowledged → connection done.
            if hdr.flags & ACK != 0 {
                mark_closed(conn);
                conn.retransmit_queue.clear();
                crate::serial_println!("[TCP] Closed (LastAck → Closed) port {}", lp);
            }
        }

        _ => {}
    }

    // A readiness edge fired if new data landed in the receive buffer, or
    // the connection moved into a state a poller observes as readable
    // (read-closed / accept-pending) or writable (connect completed).
    // Mirrors the "wake socket sleepers on data ready" discipline: ring on
    // the data-arrival and read-shutdown edges, not on every segment.
    let data_arrived = conn.recv_buffer.len() > recv_len_before;
    let edge_state = state_before != conn.state
        && matches!(conn.state,
            TcpState::Established      // 3WHS done: accept(2)/connect(2) ready
            | TcpState::CloseWait      // peer FIN: empty read → EOF (POLLIN)
            | TcpState::FinWait2       // our FIN ACKed (no read-closed edge,
                                       //   but a poller may watch the change)
            | TcpState::TimeWait       // peer FIN: read-closed
            | TcpState::Closed);       // connection done: read-closed
    data_arrived || edge_state
}

// ── Send path ─────────────────────────────────────────────────────────────────

/// Move up to `max_segs` segments from the front of `send_buffer` into the
/// retransmit queue, as far as the congestion window and the peer's window
/// allow.  Returns the sequence number and payload of each, in order, for the
/// caller to transmit after dropping the `TCP_CONNECTIONS` lock.
///
/// This is the only place where stream data is assigned sequence numbers
/// (RFC 9293 §3.4), so bytes leave in the order they entered `send_buffer`.
fn segmentize_queued(conn: &mut TcpConnection, now: u64, max_segs: usize)
    -> Vec<(u32, Vec<u8>)>
{
    let in_flight  = conn.send_next.wrapping_sub(conn.send_unack);
    let eff_window = conn.cwnd.min(conn.peer_window.max(MSS));
    let can = (eff_window.saturating_sub(in_flight) as usize).min(conn.send_buffer.len());

    let mut segs = Vec::new();
    let mut taken = 0usize;
    while taken < can && segs.len() < max_segs {
        let end   = (taken + MSS as usize).min(can);
        let chunk = conn.send_buffer[taken..end].to_vec();
        let seq   = conn.send_next;
        conn.send_next = seq.wrapping_add(chunk.len() as u32);
        conn.retransmit_queue.push_back(RetransmitEntry {
            seq,
            data:       chunk.clone(),
            sent_ticks: now,
            rto:        conn.rto,
            retries:    0,
        });
        segs.push((seq, chunk));
        taken = end;
    }
    conn.send_buffer.drain(..taken);
    segs
}

/// Send data on an established connection.
///
/// The data joins the end of `send_buffer`, and as much of the buffer as the
/// window allows is transmitted at once; `tcp_timer_tick` sends the rest.
pub fn send_data(port: u16, data: &[u8]) -> Result<usize, &'static str> {
    send_data_inner(port, None, data)
}

/// Send `data` on the connection identified by the full 4-tuple
/// `(local_port, remote_ip, remote_port)`.
///
/// Matches the connection strictly by tuple instead of by `local_port`
/// alone — required when several concurrent client sessions share a single
/// listening port (kdb on TCP/9999 in particular).
pub fn send_data_to(local_port: u16, remote_ip: Ipv4Address, remote_port: u16,
                     data: &[u8]) -> Result<usize, &'static str>
{
    send_data_inner(local_port, Some((remote_ip, remote_port)), data)
}

fn send_data_inner(port: u16, peer: Option<(Ipv4Address, u16)>, data: &[u8])
    -> Result<usize, &'static str>
{
    if data.is_empty() { return Ok(0); }

    struct PendingSend {
        remote_ip: Ipv4Address,
        seg:       Vec<u8>,
    }
    let mut to_send: Vec<PendingSend> = Vec::new();
    let write_space_edge;

    {
        let mut conns = TCP_CONNECTIONS.lock();
        let conn = conns.iter_mut()
            .find(|c| c.local_port == port && c.state == TcpState::Established
                    && peer.map_or(true, |(rip, rp)| c.remote_ip == rip && c.remote_port == rp))
            .ok_or("no established connection on port")?;

        // Never transmit `data` ahead of bytes queued by an earlier call: they
        // come first in the stream.
        let was_full = conn.send_buffer.len() as u32 >= conn.sndbuf;
        conn.send_buffer.extend_from_slice(data);
        let ticks = crate::arch::x86_64::irq::get_ticks();
        for (seq, chunk) in segmentize_queued(conn, ticks, usize::MAX) {
            let seg = build_segment(
                conn.local_port, conn.remote_port,
                seq, conn.recv_next,
                PSH | ACK,
                conn.local_ip, conn.remote_ip,
                &chunk,
            );
            to_send.push(PendingSend { remote_ip: conn.remote_ip, seg });
        }
        write_space_edge = was_full && (conn.send_buffer.len() as u32) < conn.sndbuf;
    }

    // Sending the queued tail can make a full buffer writable again.  The
    // timer drain will not see that crossing, so wake `poll(POLLOUT)` waiters
    // from here (see the same edge in `tcp_timer_tick`).
    if write_space_edge {
        crate::ipc::waitlist::ring_poll_bell_for(
            crate::ipc::waitlist::PollBellSource::InetTx);
    }

    for ps in to_send {
        super::ipv4::send_ipv4(ps.remote_ip, super::ipv4::PROTO_TCP, &ps.seg);
    }
    Ok(data.len())
}

// ── Timer ─────────────────────────────────────────────────────────────────────

/// Called periodically from net::poll().
/// Handles retransmit timeouts and TIME_WAIT expiry.
pub fn tcp_timer_tick() {
    let now = crate::arch::x86_64::irq::get_ticks();

    struct SendJob {
        lip: Ipv4Address, lp: u16,
        rip: Ipv4Address, rp: u16,
        seq: u32, ack: u32, flags: u8,
        payload: Vec<u8>,
    }
    let mut jobs:     Vec<SendJob> = Vec::new();
    let mut aborted:  Vec<u16>    = Vec::new(); // local_ports that hit MAX_RETRIES
    // True once any connection's send buffer crosses the *rising* write-space
    // edge below — set under the lock, acted on after it is dropped.  Ringing
    // the poll bell here makes a producer parked in `poll(POLLOUT)` /
    // `epoll_wait(EPOLLOUT)` / `select(writefds)` on a previously-full send
    // buffer re-check immediately rather than only on the ~1 s resync floor.
    let mut write_space_edge = false;

    {
        let mut conns = TCP_CONNECTIONS.lock();

        for conn in conns.iter_mut() {
            // TIME_WAIT expiry.
            if conn.state == TcpState::TimeWait {
                if now.wrapping_sub(conn.timewait_start) >= TIMEWAIT_TICKS {
                    mark_closed(conn);
                }
                continue;
            }

            // Only check retransmit / send-buffer drain for states that can
            // still have unacked or unsent data on the wire.  `CloseWait` is
            // included because a graceful close requested while the send
            // buffer was non-empty (RFC 9293 §3.5) leaves the TCB in
            // `CloseWait` with `close_pending` set and a tail still to flush
            // before its FIN — without this it would never drain.
            if !matches!(conn.state,
                TcpState::SynSent | TcpState::SynReceived |
                TcpState::Established | TcpState::FinWait1 |
                TcpState::CloseWait  | TcpState::LastAck
            ) { continue; }

            if let Some(e) = conn.retransmit_queue.front_mut() {
                let elapsed = now.wrapping_sub(e.sent_ticks);
                if elapsed >= e.rto as u64 {
                    if e.retries >= MAX_RETRIES {
                        aborted.push(conn.local_port);
                        jobs.push(SendJob {
                            lip: conn.local_ip, lp: conn.local_port,
                            rip: conn.remote_ip, rp: conn.remote_port,
                            seq: conn.send_next, ack: 0, flags: RST,
                            payload: Vec::new(),
                        });
                        mark_closed(conn);
                        conn.retransmit_queue.clear();
                    } else {
                        e.retries   += 1;
                        e.rto        = (e.rto * 2).min(RTO_MAX);
                        e.sent_ticks = now;
                        conn.ssthresh = (conn.cwnd / 2).max(2 * MSS);
                        conn.cwnd     = MSS;
                        jobs.push(SendJob {
                            lip: conn.local_ip, lp: conn.local_port,
                            rip: conn.remote_ip, rp: conn.remote_port,
                            seq: e.seq, ack: conn.recv_next,
                            flags: PSH | ACK,
                            payload: e.data.clone(),
                        });
                    }
                }
            }

            // Drain send_buffer if the window reopened.  Send at most one MSS
            // per tick per connection; the buffer empties over successive
            // ticks as ACKs grow cwnd (RFC 5681 slow start).
            let len_before = conn.send_buffer.len() as u32;
            for (seq, payload) in segmentize_queued(conn, now, 1) {
                jobs.push(SendJob {
                    lip: conn.local_ip, lp: conn.local_port,
                    rip: conn.remote_ip, rp: conn.remote_port,
                    seq, ack: conn.recv_next, flags: PSH | ACK,
                    payload,
                });
            }
            // Detect the *rising* write-space edge (RFC 9293 §3.7): if the
            // send buffer was at/over the `sndbuf` high-water mark before this
            // drain — so the NDE-24 backpressure gate had de-asserted POLLOUT
            // (see `send_space_available`) — and is now below it, a parked
            // `poll(POLLOUT)` producer must be woken.  Ringing only on this
            // rising edge (not on every drain of an already-non-full buffer)
            // avoids a wake storm on a busy connection.  Mirrors the AF_UNIX
            // recv-side write-space wake and the POSIX rule that a `send(2)`
            // that would no longer block makes the socket writable.  Gated on
            // the two states that can buffer outbound app data (the same
            // states `send_space_available` evaluates for POLLOUT).
            if matches!(conn.state, TcpState::Established | TcpState::CloseWait)
                && len_before >= conn.sndbuf
                && (conn.send_buffer.len() as u32) < conn.sndbuf
            {
                write_space_edge = true;
            }

            // Graceful close (RFC 9293 §3.5): a close requested while the send
            // buffer still held data deferred its FIN (`close_pending`).  Once
            // the buffer is fully drained the FIN is formed at the true end of
            // the byte stream — `send_next` now points past every byte the
            // application ever queued — and the state advances (ESTABLISHED ->
            // FIN-WAIT-1, CLOSE-WAIT -> LAST-ACK).  The FIN consumes the next
            // sequence number, so it must follow, never precede, the buffered
            // tail; emitting it at close time would have orphaned that tail.
            if conn.close_pending && conn.send_buffer.is_empty() {
                conn.close_pending = false;
                let was_cw = conn.state == TcpState::CloseWait;
                conn.state = if was_cw { TcpState::LastAck } else { TcpState::FinWait1 };
                jobs.push(SendJob {
                    lip: conn.local_ip, lp: conn.local_port,
                    rip: conn.remote_ip, rp: conn.remote_port,
                    seq: conn.send_next, ack: conn.recv_next,
                    flags: FIN | ACK,
                    payload: Vec::new(),
                });
            }
        }

        conns.retain(|c| !(c.state == TcpState::Closed && aborted.contains(&c.local_port)));

        // Reap Closed connections whose grace period has expired.  Bounds
        // long-soak `TCP_CONNECTIONS` growth: every accepted/connected flow
        // eventually transitions to `Closed`, and without this sweep the
        // entries (plus their `Vec` send/recv buffers) accumulate on the
        // kernel heap until the heap guard fires.  Driven from the
        // 100 Hz timer tick — adds one O(n) retain per second.
        gc_closed_in(&mut conns, now);
    }

    // Ring the poll bell AFTER dropping `TCP_CONNECTIONS` (lock-free, exactly
    // like the RX data-arrival edge in `handle_tcp` and the AF_UNIX recv-side
    // write-space wake) so a producer parked in `poll(POLLOUT)` /
    // `epoll_wait(EPOLLOUT)` / `select(writefds)` on a previously-full send
    // buffer re-evaluates its mask immediately rather than only on the ~1 s
    // resync floor.  Rung before the transmit below so the wake is not delayed
    // by the (unbounded, I/O-bearing) `send_ipv4` calls, and exactly once per
    // tick regardless of how many connections crossed the edge (the bell is a
    // broadcast — every parked poller re-scans its own fd set).
    if write_space_edge {
        crate::ipc::waitlist::ring_poll_bell_for(
            crate::ipc::waitlist::PollBellSource::InetTx);
    }

    for job in jobs {
        let seg = build_segment(job.lp, job.rp, job.seq, job.ack,
                                job.flags, job.lip, job.rip, &job.payload);
        super::ipv4::send_ipv4(job.rip, super::ipv4::PROTO_TCP, &seg);
    }
}

// ── Public query API ──────────────────────────────────────────────────────────

/// Snapshot of a connection's 4-tuple + state.  Used by kdb for child-of-
/// listener discovery and by the PIVOT-C httpd_demo for accept-equivalent
/// session admission, without either consumer holding the TCB lock or
/// touching the full TCB struct.  Gated to preserve byte-identical
/// default builds — the struct would otherwise alter LLVM's symbol
/// mangling hashes of neighbouring statics.
#[cfg(any(feature = "kdb", feature = "httpd-test", feature = "test-mode",
          feature = "firefox-test-core", feature = "oracle-test"))]
#[derive(Clone, Copy)]
pub struct ConnSnap {
    pub local_port:  u16,
    pub remote_ip:   Ipv4Address,
    pub remote_port: u16,
    pub state:       TcpState,
    /// Bytes queued in the receive buffer (awaiting recv(2)).
    pub recv_len:    usize,
    /// Bytes queued in the send buffer (not yet on the wire).
    pub send_len:    usize,
    /// SND.NXT — the acknowledgment number the peer owes us once it has
    /// received everything sent so far (RFC 9293 §3.3.1).
    pub send_next:   u32,
    /// RCV.NXT — the next sequence number expected from the peer.
    pub recv_next:   u32,
}

/// Return a snapshot of every connection in the TCP table.  Caller-owned
/// copy — safe to use after the lock is dropped.
#[cfg(any(feature = "kdb", feature = "httpd-test", feature = "test-mode",
          feature = "firefox-test-core", feature = "oracle-test"))]
pub fn snapshot_connections() -> alloc::vec::Vec<ConnSnap> {
    TCP_CONNECTIONS.lock().iter().map(|c| ConnSnap {
        local_port:  c.local_port,
        remote_ip:   c.remote_ip,
        remote_port: c.remote_port,
        state:       c.state,
        recv_len:    c.recv_buffer.len(),
        send_len:    c.send_buffer.len(),
        send_next:   c.send_next,
        recv_next:   c.recv_next,
    }).collect()
}

/// Sum of bytes still in `send_buffer` (not yet on the wire) plus bytes
/// in the retransmit queue (on the wire but not yet ACKed) for the
/// given connection 4-tuple.  Returns 0 if no matching Established or
/// CloseWait connection exists.
///
/// Used by callers (kdb) that must defer FIN until the peer has actually
/// received their entire response.  Closing while either count is non-
/// zero discards the buffered tail because the FIN advances `send_next`
/// past data that has not yet been transmitted.
#[cfg(any(feature = "kdb", feature = "httpd-test", feature = "test-mode",
          feature = "firefox-test-core", feature = "oracle-test"))]
pub fn outbound_pending(local_port: u16, remote_ip: Ipv4Address, remote_port: u16) -> usize {
    TCP_CONNECTIONS.lock().iter()
        .find(|c| c.local_port == local_port
                  && c.remote_ip == remote_ip
                  && c.remote_port == remote_port
                  && matches!(c.state, TcpState::Established | TcpState::CloseWait))
        .map(|c| c.send_buffer.len()
                  + c.retransmit_queue.iter().map(|e| e.data.len()).sum::<usize>())
        .unwrap_or(0)
}

pub fn get_state(port: u16) -> Option<TcpState> {
    TCP_CONNECTIONS.lock().iter()
        .find(|c| c.local_port == port)
        .map(|c| c.state)
}

/// Per-connection state lookup keyed by the full 4-tuple.
///
/// `get_state` matches by local port alone and so can return the wrong
/// connection's state when several sessions share one listening port
/// (RFC 9293 §3.4 demultiplexing).  The poll readiness path needs the
/// state of *this* socket's exact flow, so it uses the 4-tuple form.
pub fn get_state_for(local_port: u16, remote_ip: Ipv4Address,
                     remote_port: u16) -> Option<TcpState> {
    TCP_CONNECTIONS.lock().iter()
        .find(|c| c.local_port  == local_port
                  && c.remote_ip   == remote_ip
                  && c.remote_port == remote_port)
        .map(|c| c.state)
}

/// True once the peer's FIN has been received for this 4-tuple — i.e. the
/// read direction is at end-of-stream.  Per RFC 9293 §3.3.2 the peer FIN
/// drives the local TCB into CLOSE-WAIT (and onward to LAST-ACK), or, if we
/// FINned first, FIN-WAIT-1/2 → TIME-WAIT.  Of those, the states that mean
/// "we have *seen* the peer's FIN" (RCV side closed) are CLOSE-WAIT,
/// LAST-ACK, TIME-WAIT, and CLOSED.  FIN-WAIT-1/2 mean *we* closed but the
/// peer's FIN has not yet arrived, so they are NOT read-closed.
///
/// A vanished TCB (`None`) is also read-closed: the flow is gone, so a
/// further recv returns EOF rather than blocking.  This is the
/// `EPOLLRDHUP` / `POLLRDHUP` predicate (read-side half-close), per
/// `man 2 poll` and `epoll(7)`.
pub fn peer_fin_received(local_port: u16, remote_ip: Ipv4Address,
                         remote_port: u16) -> bool {
    match get_state_for(local_port, remote_ip, remote_port) {
        Some(st) => matches!(st,
            TcpState::CloseWait | TcpState::LastAck
            | TcpState::TimeWait | TcpState::Closed),
        None => true,
    }
}

/// True when the connection is fully torn down — both directions closed or
/// the TCB has reached CLOSED (RFC 9293 §3.3.2).  This is the `POLLHUP` /
/// `EPOLLHUP` predicate: a full hang-up, which `man 2 poll` defines as an
/// unmaskable event reported independently of the requested `events`.
///
/// Note that CLOSE-WAIT and FIN-WAIT-2 are deliberately NOT a full hang-up:
/// in CLOSE-WAIT the local write direction is still open (the app may still
/// send before it close()s), and in FIN-WAIT-2 the read direction is still
/// open (the peer may still send).  Reporting `POLLHUP` for those would, per
/// the POSIX rule that `POLLHUP` is mutually exclusive with `POLLOUT`,
/// wrongly tell a writer the connection is dead while it can still send —
/// the classic "poll() on write() in CLOSE-WAIT" hazard.  A vanished TCB
/// (`None`) is treated as a full hang-up.
pub fn is_fully_closed(local_port: u16, remote_ip: Ipv4Address,
                       remote_port: u16) -> bool {
    matches!(get_state_for(local_port, remote_ip, remote_port),
             Some(TcpState::Closed) | None)
}

/// True when a `send(2)` on this 4-tuple would make progress without
/// blocking — i.e. the send buffer has room below the socket's send-buffer
/// limit (`sndbuf`).  This is the `POLLOUT` / `EPOLLOUT` backpressure
/// predicate: advertising writable only when there is space, so a producer
/// parked in `poll(POLLOUT)` on a full send buffer is not woken to a
/// `send()` that would merely re-block (the stuck-producer pattern
/// `man 2 poll` exists to avoid).
///
/// Returns `true` (writable) for an unknown/vanished TCB so a `send()` is
/// allowed to surface its own error (RFC 9293 §3.10.2 SEND on a closed
/// connection) rather than the poller hanging.  Only ESTABLISHED and
/// CLOSE-WAIT (peer-FINned but our write direction still open) can buffer
/// new outbound data; in any later state the write side is closed and a
/// `send()` returns immediately (it never blocks), so they too report
/// writable.
pub fn send_space_available(local_port: u16, remote_ip: Ipv4Address,
                            remote_port: u16) -> bool {
    let conns = TCP_CONNECTIONS.lock();
    match conns.iter().find(|c| c.local_port  == local_port
                                && c.remote_ip   == remote_ip
                                && c.remote_port == remote_port)
    {
        Some(c) => {
            if matches!(c.state, TcpState::Established | TcpState::CloseWait) {
                // Room remains below the send-buffer high-water mark.
                (c.send_buffer.len() as u32) < c.sndbuf
            } else {
                // Write side is closed/closing: send() returns without
                // blocking, so the socket is "writable" for poll purposes.
                true
            }
        }
        None => true,
    }
}

/// Returns true if any TCB on `port` is in the Listen state — used by
/// the socket-layer ephemeral-port allocator to probe for collisions.
pub fn is_listening(port: u16) -> bool {
    TCP_CONNECTIONS.lock().iter()
        .any(|c| c.local_port == port && c.state == TcpState::Listen)
}

/// Returns the bound `local_ip` recorded for a TCB on `port`, if any.
/// Prefers an Established connection (a connect()ed socket) over a
/// Listen entry, since the former carries the actual selected source
/// IP for the connection.  Returns `None` if no TCB matches.
///
/// Used by `getsockname(2)` to reconstruct the bound 4-tuple.
pub fn lookup_local_ip(port: u16) -> Option<Ipv4Address> {
    let conns = TCP_CONNECTIONS.lock();
    // Prefer Established (or any non-Listen) so getsockname on a
    // connected socket reflects the connection's source IP, not the
    // INADDR_ANY listener wildcard.
    if let Some(c) = conns.iter().find(|c|
        c.local_port == port && c.state != TcpState::Listen
    ) {
        return Some(c.local_ip);
    }
    conns.iter().find(|c| c.local_port == port).map(|c| c.local_ip)
}

pub fn retransmit_queue_len(port: u16) -> usize {
    TCP_CONNECTIONS.lock().iter()
        .find(|c| c.local_port == port)
        .map(|c| c.retransmit_queue.len())
        .unwrap_or(0)
}

pub fn get_cwnd(port: u16) -> u32 {
    TCP_CONNECTIONS.lock().iter()
        .find(|c| c.local_port == port)
        .map(|c| c.cwnd)
        .unwrap_or(0)
}

pub fn get_ssthresh(port: u16) -> u32 {
    TCP_CONNECTIONS.lock().iter()
        .find(|c| c.local_port == port)
        .map(|c| c.ssthresh)
        .unwrap_or(0)
}

pub fn get_send_next(port: u16) -> u32 {
    TCP_CONNECTIONS.lock().iter()
        .find(|c| c.local_port == port)
        .map(|c| c.send_next)
        .unwrap_or(0)
}

/// Inject a synthetic ACK directly into the connection (used by tests).
pub fn inject_ack(port: u16, ack_num: u32, window: u16) {
    let mut conns = TCP_CONNECTIONS.lock();
    if let Some(conn) = conns.iter_mut().find(|c| c.local_port == port) {
        conn.peer_window = window as u32;
        handle_ack(conn, ack_num);
    }
}

pub fn has_data(port: u16) -> bool {
    TCP_CONNECTIONS.lock().iter()
        // `CloseWait` is included alongside `Established`: a peer FIN moves
        // the TCB to CloseWait but does NOT discard receive bytes that
        // arrived before it (RFC 9293 §3.10.3 — the FIN only marks the end
        // of the peer's byte stream).  The application must still be able
        // to drain that buffered tail, so it remains readable until the
        // local side closes.
        .any(|c| c.local_port == port
                 && matches!(c.state, TcpState::Established | TcpState::CloseWait)
                 && !c.recv_buffer.is_empty())
}

/// Per-connection readability gate.  Matches the same 4-tuple as
/// [`read_from`] / [`send_data_to`] so an accept-side socket's
/// `poll(POLLIN)` only fires for bytes destined to its own peer —
/// not for another sibling session that happens to share the local
/// listening port (RFC 793 §3.8 demultiplexing).
pub fn has_data_for(local_port: u16,
                    remote_ip:  Ipv4Address,
                    remote_port: u16) -> bool {
    TCP_CONNECTIONS.lock().iter()
        .any(|c| c.local_port  == local_port
                 && c.remote_ip   == remote_ip
                 && c.remote_port == remote_port
                 // See `has_data`: a half-closed (CloseWait) TCB still has a
                 // readable receive tail (RFC 9293 §3.10.3).
                 && matches!(c.state, TcpState::Established | TcpState::CloseWait)
                 && !c.recv_buffer.is_empty())
}

/// Bytes that [`read_from`] could return now for this connection.
pub fn unread_for(local_port: u16, remote_ip: Ipv4Address, remote_port: u16) -> usize {
    TCP_CONNECTIONS.lock().iter()
        .find(|c| c.local_port == local_port && c.remote_ip == remote_ip
                  && c.remote_port == remote_port
                  && matches!(c.state, TcpState::Established | TcpState::CloseWait))
        .map_or(0, |c| c.recv_buffer.len())
}

/// Dequeue up to `max_len` bytes from the receive buffer of the
/// Established TCB on `port`, leaving any surplus queued for the next
/// read.
///
/// A byte-stream read must return *at most* the number of bytes the
/// caller asked for, and the bytes it does not return must remain
/// available for a subsequent read (IEEE Std 1003.1-2017 §read; the
/// receive side of RFC 9293 §3.10.3 — the receive buffer advances by
/// exactly the consumed octet count). The previous behaviour cloned the
/// whole buffer and cleared it unconditionally, so when the caller's
/// buffer was smaller than the queued bytes the syscall layer copied
/// `min(data, cap)` and dropped the rest on the floor — silently losing
/// stream octets.
///
/// `max_len == 0` consumes nothing and returns an empty vector.
pub fn read(port: u16, max_len: usize) -> Vec<u8> {
    let mut conns = TCP_CONNECTIONS.lock();
    if let Some(conn) = conns.iter_mut()
        // A peer FIN advances the TCB to CloseWait but does not discard the
        // receive bytes that preceded it (RFC 9293 §3.10.3): the buffered
        // tail must stay readable until the local side closes, otherwise a
        // peer that sends a body and then half-closes (Connection: close)
        // would have its final octets silently dropped on the read side.
        .find(|c| c.local_port == port
                  && matches!(c.state, TcpState::Established | TcpState::CloseWait))
    {
        drain_recv(conn, max_len)
    } else {
        Vec::new()
    }
}

/// Drain at most `max_len` leading octets from `conn.recv_buffer`,
/// shifting the remainder down to the front so it is returned by the
/// next read. Shared by [`read`] and [`read_from`] so the bounded-drain
/// invariant is enforced in exactly one place.
fn drain_recv(conn: &mut TcpConnection, max_len: usize) -> Vec<u8> {
    let take = max_len.min(conn.recv_buffer.len());
    if take == 0 {
        return Vec::new();
    }
    // `Vec::drain(..take)` removes the first `take` octets and shifts the
    // tail down, so `recv_buffer` keeps exactly the bytes not yet
    // delivered to user space.
    conn.recv_buffer.drain(..take).collect()
}

/// Test-only: synthesise an Established TCB with the given 4-tuple and a
/// pre-loaded receive buffer.  Bypasses the wire entirely so the test
/// runner can exercise drain/4-tuple-routing logic without paying the
/// e1000 + SLIRP round-trip (and its inevitable RST when the synthetic
/// peer doesn't actually exist on the host).
///
/// Behaviour mirrors a successful 3WHS finishing in `Established`: an
/// arbitrary ISN is chosen, retransmit queues are empty, congestion
/// windows are sane defaults.  Only the receive buffer is pre-populated
/// from `recv_data`.
///
/// Returns `Err` on duplicate 4-tuple.  Only the test runner needs it.
#[cfg(any(feature = "kdb", feature = "test-mode"))]
pub fn test_inject_established(local_port: u16, remote_ip: Ipv4Address,
                                remote_port: u16, recv_data: &[u8])
    -> Result<(), &'static str>
{
    let mut conns = TCP_CONNECTIONS.lock();
    if conns.iter().any(|c|
        c.local_port  == local_port
        && c.remote_ip   == remote_ip
        && c.remote_port == remote_port)
    {
        return Err("duplicate 4-tuple");
    }
    let isn = new_isn();
    let now = crate::arch::x86_64::irq::get_ticks();
    if conns.len() >= MAX_TCP_CONNECTIONS {
        gc_closed_in(&mut conns, now);
        if conns.len() >= MAX_TCP_CONNECTIONS {
            return Err("TCP_CONNECTIONS cap reached");
        }
    }
    conns.push(TcpConnection {
        local_ip:    super::our_ip(),
        local_port,
        remote_ip,
        remote_port,
        state:       TcpState::Established,
        send_next:   isn.wrapping_add(1),
        send_unack:  isn,
        recv_next:   1,
        recv_buffer: recv_data.to_vec(),
        send_buffer: Vec::new(),
        retransmit_queue: VecDeque::new(),
        rto:         RTO_INITIAL,
        srtt:        RTO_INITIAL / 2,
        cwnd:        MSS,
        ssthresh:    65535,
        dup_acks:    0,
        peer_window: 65535,
        ooo_queue:   BTreeMap::new(),
        ooo_bytes:   0,
        sack_permitted: false,
        ooo_fin_seq: None,
        reuseaddr:   false,
        nodelay:     false,
        rcvbuf:      87380,
        sndbuf:      131072,
        timewait_start: 0,
        closed_tick: 0,
        accepted:    false,
        close_pending: false,
    });
    Ok(())
}

/// Test-only: overwrite the `send_buffer` and `sndbuf` of an Established (or
/// CloseWait) TCB so a test can drive the `send_space_available` POLLOUT
/// backpressure predicate without pushing real data through `send_data`
/// (which would attempt e1000 transmission).  `buffered` is the number of
/// pending octets to simulate; `sndbuf` is the high-water mark to compare
/// against.  Returns `Err` if the 4-tuple is not present.  Gated on `kdb`.
#[cfg(feature = "kdb")]
pub fn test_set_send_buffer(local_port: u16, remote_ip: Ipv4Address,
                            remote_port: u16, buffered: usize, sndbuf: u32)
    -> Result<(), &'static str>
{
    let mut conns = TCP_CONNECTIONS.lock();
    let conn = conns.iter_mut().find(|c|
        c.local_port  == local_port
        && c.remote_ip   == remote_ip
        && c.remote_port == remote_port)
        .ok_or("4-tuple not present")?;
    conn.send_buffer = alloc::vec![0u8; buffered];
    conn.sndbuf = sndbuf;
    Ok(())
}

/// Test-only: feed a single synthetic segment to the Established TCB on
/// `(local_port, remote_ip, remote_port)` via the real `process_segment`
/// path, then report the resulting `(state, recv_buffer_len)`.
///
/// Used to cover the out-of-order receive paths a real multi-segment HTTP(S)
/// response exercises (a reordered/lost segment, a data+FIN that arrives ahead
/// of the gap) without an e1000+SLIRP round-trip.  `seq` is the segment's
/// sequence number, `payload` its data, `fin` whether the FIN flag is set.
/// Any reply segments `process_segment` builds are discarded (the test only
/// inspects connection state, not the wire ACKs).
#[cfg(feature = "kdb")]
pub fn test_feed_segment(local_port: u16, remote_ip: Ipv4Address,
                          remote_port: u16, seq: u32, payload: &[u8],
                          fin: bool) -> Option<(TcpState, usize)> {
    let mut conns = TCP_CONNECTIONS.lock();
    let conn = conns.iter_mut().find(|c|
        c.local_port  == local_port
        && c.remote_ip   == remote_ip
        && c.remote_port == remote_port)?;
    let hdr = TcpHeader {
        src_port:    remote_port,
        dst_port:    local_port,
        seq_num:     seq,
        ack_num:     conn.send_next,
        data_offset: 5,
        flags:       ACK | if fin { FIN } else { 0 },
        window:      65535,
        checksum:    0,
    };
    let mut out: Vec<OutSeg> = Vec::new();
    // The readiness-edge return is irrelevant to this state-inspection
    // helper (no poller is parked in the in-kernel test path); discard it.
    let _ = process_segment(conn, &hdr, payload, false, &mut out);
    Some((conn.state, conn.recv_buffer.len()))
}

/// Test-only: read the current recv_next of the Established TCB (so a test
/// can compute an in-order vs out-of-order sequence number).
#[cfg(feature = "kdb")]
pub fn test_recv_next(local_port: u16, remote_ip: Ipv4Address,
                       remote_port: u16) -> Option<u32> {
    let conns = TCP_CONNECTIONS.lock();
    conns.iter().find(|c|
        c.local_port  == local_port
        && c.remote_ip   == remote_ip
        && c.remote_port == remote_port)
        .map(|c| c.recv_next)
}

/// Test-only: force the `sack_permitted` flag on a synthetic TCB so the
/// SACK block-generation path can be exercised without a real SYN exchange.
#[cfg(feature = "kdb")]
pub fn test_set_sack_permitted(local_port: u16, remote_ip: Ipv4Address,
                                remote_port: u16, val: bool) {
    let mut conns = TCP_CONNECTIONS.lock();
    if let Some(c) = conns.iter_mut().find(|c|
        c.local_port  == local_port
        && c.remote_ip   == remote_ip
        && c.remote_port == remote_port)
    {
        c.sack_permitted = val;
    }
}

/// Test-only: report `(out-of-order segment count, out-of-order byte count)`
/// for a TCB, so a test can verify OOO buffering / splice / eviction.
#[cfg(feature = "kdb")]
pub fn test_ooo_state(local_port: u16, remote_ip: Ipv4Address,
                       remote_port: u16) -> Option<(usize, usize)> {
    let conns = TCP_CONNECTIONS.lock();
    conns.iter().find(|c|
        c.local_port  == local_port
        && c.remote_ip   == remote_ip
        && c.remote_port == remote_port)
        .map(|c| (c.ooo_queue.len(), c.ooo_bytes))
}

/// Test-only: feed a synthetic segment via the real `process_segment` path
/// and return the **bytes of the last ACK reply** the receive engine emitted
/// (so a test can decode the SACK option), along with `(state, recv_len)`.
/// Returns `None` if no matching TCB or no reply was produced.
#[cfg(feature = "kdb")]
pub fn test_feed_segment_reply(local_port: u16, remote_ip: Ipv4Address,
                                remote_port: u16, seq: u32, payload: &[u8],
                                fin: bool)
    -> Option<(TcpState, usize, Vec<u8>)>
{
    let mut conns = TCP_CONNECTIONS.lock();
    let conn = conns.iter_mut().find(|c|
        c.local_port  == local_port
        && c.remote_ip   == remote_ip
        && c.remote_port == remote_port)?;
    let hdr = TcpHeader {
        src_port:    remote_port,
        dst_port:    local_port,
        seq_num:     seq,
        ack_num:     conn.send_next,
        data_offset: 5,
        flags:       ACK | if fin { FIN } else { 0 },
        window:      65535,
        checksum:    0,
    };
    let mut out: Vec<OutSeg> = Vec::new();
    let _ = process_segment(conn, &hdr, payload, false, &mut out);
    let reply = out.last().map(|o| o.seg.clone())?;
    Some((conn.state, conn.recv_buffer.len(), reply))
}

/// Drain the receive buffer of the established TCB identified by the full
/// 4-tuple `(local_port, remote_ip, remote_port)`.
///
/// Required when several concurrent client sessions share a single listening
/// port (kdb on TCP/9999 is the canonical case): `read(port)` returns bytes
/// from whichever Established TCB on `port` happens to match first, which
/// can attribute one client's request bytes to another.  The 4-tuple form
/// matches strictly so per-connection drains stay isolated.
///
/// Mirrors the shape of [`send_data_to`] / [`close_connection`].
///
/// Dequeues up to `max_len` bytes and leaves any surplus queued for the
/// next read (see [`read`] for the byte-stream bounding contract — IEEE
/// Std 1003.1-2017 §read, RFC 9293 §3.10.3).
pub fn read_from(local_port: u16, remote_ip: Ipv4Address, remote_port: u16,
                 max_len: usize) -> Vec<u8> {
    let mut conns = TCP_CONNECTIONS.lock();
    if let Some(conn) = conns.iter_mut().find(|c| {
        c.local_port  == local_port
            && c.remote_ip   == remote_ip
            && c.remote_port == remote_port
            // See `read`: CloseWait keeps the pre-FIN receive tail readable
            // (RFC 9293 §3.10.3).  A server reading a body from a peer that
            // half-closes (Connection: close) must still drain that tail —
            // gating on Established alone races the FIN and loses the bytes.
            && matches!(c.state, TcpState::Established | TcpState::CloseWait)
    }) {
        drain_recv(conn, max_len)
    } else {
        Vec::new()
    }
}

/// Dequeue one accept-pending child TCB on `local_port`.
///
/// Per IEEE Std 1003.1-2017 §accept: each `accept(2)` call extracts the
/// first connection from the listener's pending queue.  A "pending"
/// child TCB is one that
///
///   * was created by the inbound SYN path (so `state != Listen` and
///     `remote_port != 0`),
///   * has progressed past the 3-way handshake into
///     [`TcpState::Established`] (RFC 793 §3.4), and
///   * has not yet been handed out by an earlier `accept(2)` call
///     (i.e. `accepted == false`).
///
/// Returns `Some((remote_ip, remote_port))` for the matched TCB and
/// marks it `accepted = true` so the same 4-tuple is never returned
/// twice.  Returns `None` when no eligible child exists — the caller
/// then either blocks (BLOCKing socket) or returns `EAGAIN`
/// (`SOCK_NONBLOCK`).
///
/// Connections still in `SynReceived` are skipped: handing them to
/// user space before the final ACK lands would let `read(2)` /
/// `write(2)` race the handshake.  Children in `CloseWait` or later
/// are also skipped — they have already FIN'd and there is no useful
/// session to expose.
///
/// The check on `state == Established` (not `>= Established`)
/// matches Linux behaviour and avoids exposing a child that has
/// already torn down before the server could accept it.
pub fn take_pending_accept(local_port: u16) -> Option<(Ipv4Address, u16)> {
    let mut conns = TCP_CONNECTIONS.lock();
    let conn = conns.iter_mut().find(|c|
        c.local_port  == local_port
            && c.state       == TcpState::Established
            && c.remote_port != 0
            && !c.accepted
    )?;
    conn.accepted = true;
    Some((conn.remote_ip, conn.remote_port))
}

/// True if there is at least one accept-pending child TCB on
/// `local_port` — i.e. a subsequent [`take_pending_accept`] would
/// succeed without blocking.  Side-effect free.
///
/// Used by `poll(2)` / `select(2)` to report `POLLIN` readiness on
/// listening AF_INET sockets per IEEE Std 1003.1-2017 §poll: a
/// listening socket is "readable" exactly when `accept(2)` would not
/// block.
pub fn has_pending_accept(local_port: u16) -> bool {
    TCP_CONNECTIONS.lock().iter().any(|c|
        c.local_port  == local_port
            && c.state       == TcpState::Established
            && c.remote_port != 0
            && !c.accepted
    )
}

// ── Control operations ────────────────────────────────────────────────────────

pub fn listen(port: u16) -> Result<(), &'static str> {
    let mut conns = TCP_CONNECTIONS.lock();
    // Check for conflicting listener (unless reuseaddr allows it).
    if conns.iter().any(|c| c.local_port == port && c.state == TcpState::Listen) {
        return Err("port already listening");
    }
    let isn = new_isn();
    let now = crate::arch::x86_64::irq::get_ticks();
    if conns.len() >= MAX_TCP_CONNECTIONS {
        gc_closed_in(&mut conns, now);
        if conns.len() >= MAX_TCP_CONNECTIONS {
            return Err("TCP_CONNECTIONS cap reached");
        }
    }
    conns.push(TcpConnection {
        local_ip:    super::our_ip(),
        local_port:  port,
        remote_ip:   [0; 4],
        remote_port: 0,
        state:       TcpState::Listen,
        send_next:   isn,
        send_unack:  isn,
        recv_next:   0,
        recv_buffer: Vec::new(),
        send_buffer: Vec::new(),
        retransmit_queue: VecDeque::new(),
        rto:         RTO_INITIAL,
        srtt:        RTO_INITIAL / 2,
        cwnd:        MSS,
        ssthresh:    65535,
        dup_acks:    0,
        peer_window: 65535,
        ooo_queue:   BTreeMap::new(),
        ooo_bytes:   0,
        sack_permitted: false,
        ooo_fin_seq: None,
        reuseaddr:   false,
        nodelay:     false,
        rcvbuf:      87380,
        sndbuf:      131072,
        timewait_start: 0,
        closed_tick: 0,
        accepted:    false,
        close_pending: false,
    });
    Ok(())
}

pub fn connect(remote_ip: Ipv4Address, remote_port: u16) -> Result<u16, &'static str> {
    static NEXT_EPHEMERAL: core::sync::atomic::AtomicU16 =
        core::sync::atomic::AtomicU16::new(49152);
    let local_port = NEXT_EPHEMERAL.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    let local_ip   = super::our_ip();
    let isn        = new_isn();

    {
        let mut conns = TCP_CONNECTIONS.lock();
        let now = crate::arch::x86_64::irq::get_ticks();
        if conns.len() >= MAX_TCP_CONNECTIONS {
            gc_closed_in(&mut conns, now);
            if conns.len() >= MAX_TCP_CONNECTIONS {
                return Err("TCP_CONNECTIONS cap reached");
            }
        }
        conns.push(TcpConnection {
            local_ip,
            local_port,
            remote_ip,
            remote_port,
            state:       TcpState::SynSent,
            send_next:   isn.wrapping_add(1),   // SYN consumed 1 byte
            send_unack:  isn,
            recv_next:   0,
            recv_buffer: Vec::new(),
            send_buffer: Vec::new(),
            retransmit_queue: VecDeque::new(),
            rto:         RTO_INITIAL,
            srtt:        RTO_INITIAL / 2,
            cwnd:        MSS,
            ssthresh:    65535,
            dup_acks:    0,
            peer_window: 65535,
            ooo_queue:   BTreeMap::new(),
            ooo_bytes:   0,
            // We advertise SACK-permitted in our SYN; the flag is confirmed
            // (or cleared) when the SYN-ACK is processed (RFC 2018 §2).
            sack_permitted: true,
            ooo_fin_seq: None,
            reuseaddr:   false,
            nodelay:     false,
            rcvbuf:      87380,
            sndbuf:      131072,
            timewait_start: 0,
            closed_tick: 0,
            accepted:    false,
            close_pending: false,
        });
    }
    // Advertise SACK-permitted in our active-open SYN (RFC 2018 §2); whether
    // SACK is actually used is decided when the SYN-ACK echoes it back.
    send_syn_options(local_ip, local_port, remote_ip, remote_port, isn, 0, SYN, true);
    Ok(local_port)
}

/// Abort the connection on `port` by transmitting a RST segment to the
/// remote peer (if any) and marking the local TCB closed.
///
/// Unlike `close()`, which initiates a graceful four-way handshake and
/// leaves the peer in CLOSE_WAIT until it acks the FIN, `abort()` tears
/// the connection down unilaterally — necessary when the test harness
/// has finished with a scratch connection pointed at an unreachable
/// address and needs to release the corresponding state on the
/// emulator's SLIRP backend.
///
/// Returns `Ok(())` whether or not a matching connection was found so
/// call sites don't have to special-case missing entries.
pub fn abort(port: u16) -> Result<(), &'static str> {
    struct AbortInfo {
        lip: Ipv4Address, lp: u16,
        rip: Ipv4Address, rp: u16,
        sn: u32, rn: u32,
    }
    let info = {
        let mut conns = TCP_CONNECTIONS.lock();
        let conn = match conns.iter_mut().find(|c| c.local_port == port) {
            Some(c) => c,
            None    => return Ok(()),
        };
        // Send a RST to the peer whenever we know who it is, regardless
        // of our local state — callers use abort() precisely to tear
        // down a connection the remote side still considers live, such
        // as a SLIRP entry left over from a test that only cleaned up
        // the local TCB.  The one case where we suppress the RST is a
        // pure listener (remote_port == 0) which has no peer to notify.
        let info = if conn.remote_port != 0 && !matches!(conn.state, TcpState::Listen) {
            Some(AbortInfo {
                lip: conn.local_ip, lp: conn.local_port,
                rip: conn.remote_ip, rp: conn.remote_port,
                sn: conn.send_next, rn: conn.recv_next,
            })
        } else { None };
        mark_closed(conn);
        conn.retransmit_queue.clear();
        info
    };
    if let Some(i) = info {
        send_flags(i.lip, i.lp, i.rip, i.rp, i.sn, i.rn, RST | ACK);
    }
    Ok(())
}

/// Drop the listener TCB on `port` (state == Listen) from the
/// connection table.  Accepted child TCBs sharing the same local
/// port are preserved — they own their own 4-tuples and their own
/// lifecycle (FIN/RST per connection).  Returns Ok even when no
/// listener entry is found (idempotent).
///
/// Cited: IEEE Std 1003.1-2017 §close — closing a listening socket
/// "shall cause any reservation of resources made by the
/// implementation on behalf of the socket to be released" but does
/// not require already-accepted connections to be torn down.
pub fn close_listener(port: u16) {
    let mut conns = TCP_CONNECTIONS.lock();
    conns.retain(|c| !(c.local_port == port && c.state == TcpState::Listen));
}

pub fn close(port: u16) -> Result<(), &'static str> {
    // `Some` only when the FIN may be emitted immediately (send buffer was
    // already empty); `None` defers the FIN to the send-buffer drain loop.
    let info: Option<CloseInfoTcb> = {
        let mut conns = TCP_CONNECTIONS.lock();
        let conn = conns.iter_mut()
            .find(|c| c.local_port == port &&
                  matches!(c.state, TcpState::Established | TcpState::CloseWait))
            .ok_or("no connection to close")?;
        request_close(conn)
    };
    if let Some(i) = info {
        send_flags(i.lip, i.lp, i.rip, i.rp, i.sn, i.rn, FIN | ACK);
    }
    Ok(())
}

/// Drive the RFC 9293 §3.5 graceful-close request on a single TCB.
///
/// If `send_buffer` is empty all preceding SENDs have been segmentized, so the
/// FIN is formed now: the state advances (ESTABLISHED -> FIN-WAIT-1,
/// CLOSE-WAIT -> LAST-ACK) and `Some(CloseInfoTcb)` is returned for the caller to
/// transmit the FIN once the `TCP_CONNECTIONS` lock is dropped.
///
/// If `send_buffer` still holds unsent bytes the FIN MUST wait — emitting it
/// at the current `send_next` (only the first window's worth has been
/// transmitted) would assign the FIN a sequence number *below* the buffered
/// tail, so the peer would observe end-of-stream and discard everything that
/// followed.  We instead set `close_pending`; `tcp_timer_tick`'s drain loop
/// flushes the buffer as the window opens and emits the FIN at the true end of
/// the byte stream.  Returns `None` in that case (no immediate segment).
fn request_close(conn: &mut TcpConnection) -> Option<CloseInfoTcb> {
    if conn.send_buffer.is_empty() {
        let was_cw = conn.state == TcpState::CloseWait;
        conn.state = if was_cw { TcpState::LastAck } else { TcpState::FinWait1 };
        Some(CloseInfoTcb {
            lip: conn.local_ip, lp: conn.local_port,
            rip: conn.remote_ip, rp: conn.remote_port,
            sn: conn.send_next, rn: conn.recv_next,
        })
    } else {
        // Stay in ESTABLISHED / CLOSE-WAIT; the drain loop owns the FIN.
        conn.close_pending = true;
        None
    }
}

/// FIN-segment coordinates handed from `request_close` (and the drain loop)
/// back to the lock-free transmit site.
struct CloseInfoTcb {
    lip: Ipv4Address, lp: u16,
    rip: Ipv4Address, rp: u16,
    sn: u32, rn: u32,
}

/// Close a specific connection identified by the full 4-tuple.
///
/// Used by services that share a single listening port across multiple
/// concurrent client sessions (e.g. kdb on TCP/9999): closing by `port`
/// alone matches the first established/close-wait TCB on that port and
/// would FIN the listener or a sibling session, not the responded one.
/// This variant matches strictly on `(local_port, remote_ip, remote_port)`
/// so the caller closes exactly the session it serviced.
pub fn close_connection(local_port: u16, remote_ip: Ipv4Address, remote_port: u16)
    -> Result<(), &'static str>
{
    // `None` when the FIN is deferred to the send-buffer drain loop because
    // `send_buffer` still holds unsent bytes (RFC 9293 §3.5 graceful close).
    let info: Option<CloseInfoTcb> = {
        let mut conns = TCP_CONNECTIONS.lock();
        let conn = conns.iter_mut()
            .find(|c| c.local_port == local_port
                   && c.remote_ip == remote_ip
                   && c.remote_port == remote_port
                   && matches!(c.state, TcpState::Established | TcpState::CloseWait))
            .ok_or("no connection to close")?;
        request_close(conn)
    };
    if let Some(i) = info {
        send_flags(i.lip, i.lp, i.rip, i.rp, i.sn, i.rn, FIN | ACK);
    }
    Ok(())
}

/// Half-close the send side of an Established / CloseWait connection
/// identified by the full 4-tuple.  Drives the same RFC 793 §3.5 state
/// transition as a full close on the local TCB (Established → FinWait1
/// or CloseWait → LastAck) and emits a single FIN segment to the peer,
/// but is a no-op when the connection is in any other state — repeated
/// SHUT_WR calls or a SHUT_WR after our peer already FIN'd us must not
/// queue stray segments.
///
/// Distinct from [`close_connection`] only in intent: the socket layer
/// keeps the user-visible socket alive after this call so that pending
/// inbound data can still be read.  The underlying TCB lifecycle is
/// identical.
pub fn shutdown_write(local_port: u16, remote_ip: Ipv4Address, remote_port: u16)
    -> Result<(), &'static str>
{
    // Same graceful-close semantics as `close_connection`: defer the FIN
    // (return `None`) while `send_buffer` still holds unsent bytes so the
    // half-closed write side flushes to completion before end-of-stream.
    let info: Option<CloseInfoTcb> = {
        let mut conns = TCP_CONNECTIONS.lock();
        let conn = match conns.iter_mut()
            .find(|c| c.local_port == local_port
                   && c.remote_ip == remote_ip
                   && c.remote_port == remote_port
                   && matches!(c.state, TcpState::Established | TcpState::CloseWait))
        {
            Some(c) => c,
            None    => return Ok(()),
        };
        request_close(conn)
    };
    if let Some(i) = info {
        send_flags(i.lip, i.lp, i.rip, i.rp, i.sn, i.rn, FIN | ACK);
    }
    Ok(())
}

/// Set a socket option on the TCP connection for a given port.
pub fn set_option(port: u16, reuseaddr: Option<bool>, nodelay: Option<bool>,
                   rcvbuf: Option<u32>, sndbuf: Option<u32>) {
    let mut conns = TCP_CONNECTIONS.lock();
    if let Some(c) = conns.iter_mut().find(|c| c.local_port == port) {
        if let Some(v) = reuseaddr { c.reuseaddr = v; }
        if let Some(v) = nodelay   { c.nodelay   = v; }
        if let Some(v) = rcvbuf    { c.rcvbuf    = v; }
        if let Some(v) = sndbuf    { c.sndbuf    = v; }
    }
}
