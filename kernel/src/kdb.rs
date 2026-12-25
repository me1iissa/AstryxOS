//! Tier 1 kdb — read-only kernel JSON introspection server on TCP/9999.
//! One JSON request per connection, one response, close.  Driven by
//! `scripts/qemu-harness.py kdb`.  Gated behind `#[cfg(feature = "kdb")]`.

#![cfg(feature = "kdb")]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use spin::Mutex;

use crate::net::tcp::{self, TcpState};

// ── Wire constants ────────────────────────────────────────────────────────────

/// TCP port the kdb server listens on.  Matches the hostfwd rule
/// synthesised by `qemu-harness.py start --features kdb`.
pub const KDB_PORT: u16 = 9999;

/// Maximum request line size.  Safeguards against a misbehaving client.
const MAX_REQ_BYTES:  usize = 16 * 1024;
/// Maximum response size written back in one segment.
const MAX_RESP_BYTES: usize = 32 * 1024;

// ── Dmesg ring buffer ────────────────────────────────────────────────────────
//
// 64 KiB byte ring.  Intended to mirror COM1 output; currently populated
// only by explicit `dmesg_write_str()` callers.  Wiring a mirror hook
// into `drivers::serial::_serial_print` is a follow-up.

const DMESG_CAP: usize = 64 * 1024;

struct DmesgRing { buf: [u8; DMESG_CAP], head: usize, filled: bool }

impl DmesgRing {
    const fn new() -> Self { Self { buf: [0u8; DMESG_CAP], head: 0, filled: false } }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.buf[self.head] = b;
            self.head += 1;
            if self.head == DMESG_CAP { self.head = 0; self.filled = true; }
        }
    }
    fn snapshot(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(if self.filled { DMESG_CAP } else { self.head });
        if self.filled {
            out.extend_from_slice(&self.buf[self.head..]);
            out.extend_from_slice(&self.buf[..self.head]);
        } else {
            out.extend_from_slice(&self.buf[..self.head]);
        }
        out
    }
}

pub(crate) static DMESG: Mutex<DmesgRing> = Mutex::new(DmesgRing::new());

/// Feed bytes into the in-kernel log ring.  Tiny / no alloc.
/// Currently only callable from within this crate; kept public so a
/// future serial-mirror hook can forward into it without refactoring.
#[allow(dead_code)]
pub fn dmesg_write_str(s: &str) {
    if let Some(mut r) = DMESG.try_lock() { r.write(s.as_bytes()); }
}

// ── Listener state machine ───────────────────────────────────────────────────

#[derive(Clone)]
struct PendingSession {
    remote_ip:   [u8; 4],
    remote_port: u16,
    local_port:  u16,
    buf:         Vec<u8>,
    responded:   bool,
}

static KDB_SESSIONS: Mutex<Vec<PendingSession>> = Mutex::new(Vec::new());
static INITED: AtomicBool = AtomicBool::new(false);
static PUMP_THREAD_STARTED: AtomicBool = AtomicBool::new(false);

/// Initialise the kdb listener.  Safe to call multiple times.
///
/// Also spawns a dedicated PRIORITY_HIGH kernel thread (`kdb_pump`) that
/// services the TCP/9999 socket independently of the BSP main loop.  The
/// BSP runs as the idle thread and is starved under heavy userland load
/// (e.g. ~40 libxul threads at PRIORITY_NORMAL); without this pump thread
/// the in-kernel debugger appears wedged to the host even though the
/// kernel itself is healthy and continues to make forward progress.
pub fn init() {
    if INITED.swap(true, Ordering::SeqCst) { return; }
    match tcp::listen(KDB_PORT) {
        Ok(()) => {
            crate::serial_println!("[KDB] listening on 0.0.0.0:{}", KDB_PORT);
            start_pump_thread();
        }
        Err(e) => {
            crate::serial_println!("[KDB] listen({}) failed: {}", KDB_PORT, e);
            INITED.store(false, Ordering::SeqCst);
        }
    }
}

/// Dedicated kdb-pump kernel thread entry point.
///
/// Runs at PRIORITY_HIGH so it stays scheduled even when ~40 userland threads
/// (e.g. libxul + content processes) are saturating CPU at PRIORITY_NORMAL.
/// The BSP main loop also calls `net::poll()`, but the BSP runs as the idle
/// thread (PRIORITY_IDLE = 0) and is starved by any Ready peer — so under
/// heavy load it can go minutes without polling, and the in-kernel TCP/9999
/// debugger appears wedged to the host even though the kernel is healthy.
///
/// Sleeping 1 timer tick (~10 ms) between iterations keeps overhead bounded
/// to one schedule + one `net::poll` per ~10 ms.  `net::poll()` itself is
/// already designed for periodic 10 ms cadence (see its docstring), so this
/// thread effectively replaces the BSP's polling on the kdb hot path while
/// letting the BSP keep doing X11/compositor work between its (rarer) slices.
fn pump_thread_entry() {
    crate::serial_println!("[KDB] pump thread started (TID {})",
                           crate::proc::current_tid());
    loop {
        // Service NIC RX + TCP timers + kdb pump.  Locks are taken inside
        // each callee; concurrent calls from the BSP main loop are
        // serialised by those locks (TCP_CONNECTIONS, KDB_SESSIONS).
        crate::net::poll();

        // Drain the running child's stdout/stderr console pipe from THIS
        // dedicated thread as well as from the BSP main loop.
        //
        // Why a second, independent drainer (windowed-Firefox first-paint
        // wedge, 2026-06-17): the BSP main loop is the primary console drainer,
        // but under a heavy clone-thread spawn burst (Firefox brings up ~70
        // threads) the BSP main thread can go long stretches without a slice —
        // long enough that the child fills its 4 KiB stdout/stderr pipe.  A
        // blocking `writev(2)` to a full pipe then correctly parks the writer
        // (POSIX.1-2017 write(2); pipe(7) full-buffer semantics); if nothing
        // reads the pipe, the writer is never woken and the whole thread group
        // wedges (observed: Firefox's main thread parked in `writev(fd=2)`,
        // run queue stalled, scheduler-deadlock watchdog 0xdead0004).  This
        // PRIORITY_HIGH pump thread is scheduled reliably every ~10 ms, so
        // calling `poll_output()` here guarantees the console pipe keeps
        // draining (and parked writers keep being woken via
        // `pipe_read_and_wake`) regardless of BSP-main-loop scheduling.
        // `poll_output()` is idempotent and self-gating (no-ops when no child
        // is running) and takes only the pipe/TERMINAL locks, which are
        // disjoint from the locks held here.
        crate::gui::terminal::poll_output();

        // Yield for 1 tick.  At the firefox-test BSP cadence of ~100 Hz
        // this gives ~100 kdb-pump opportunities per second, well above
        // the ~5 cycles a single kdb exchange (handshake + req + resp +
        // close) needs to complete.
        crate::proc::sleep_ticks(1);
    }
}

/// Spawn the dedicated kdb-pump kernel thread.  Idempotent: returns
/// immediately if already started.  Must be called AFTER `init()` (so the
/// TCP listener exists) and AFTER `proc::init()` (so `create_thread` can
/// allocate a kernel stack).
///
/// Spawned in PID 0 (idle process) — the thread shares the kernel CR3 so
/// it can call `net::poll()` safely regardless of which user CR3 the BSP
/// happens to be on when the thread is scheduled in.
pub fn start_pump_thread() {
    if !INITED.load(Ordering::Acquire) { return; }
    if PUMP_THREAD_STARTED.swap(true, Ordering::SeqCst) { return; }
    match crate::proc::create_thread(
        0,                                          // PID 0 (idle/kernel)
        "kdb_pump",
        pump_thread_entry as *const () as u64,
    ) {
        Some(tid) => {
            // Bump to PRIORITY_HIGH so we beat userland (PRIORITY_NORMAL).
            // Without this bump the new thread also runs at PRIORITY_NORMAL
            // and gets starved 1:N alongside libxul's many threads.
            let _ = crate::proc::set_thread_priority(
                tid, crate::proc::PRIORITY_HIGH);
            crate::serial_println!("[KDB] pump thread spawned as TID {} (PRIORITY_HIGH)", tid);
        }
        None => {
            PUMP_THREAD_STARTED.store(false, Ordering::SeqCst);
            crate::serial_println!("[KDB] WARNING: failed to spawn pump thread; kdb will rely on BSP polling");
        }
    }
}

/// Drive the kdb state machine.  Called from `net::poll()`.
pub fn pump() {
    if !INITED.load(Ordering::Relaxed) { return; }

    // One pumper at a time; the others have nothing to do here.  They must not
    // wait: `rip-trace` sleeps between its samples with KDB_SESSIONS held, and
    // if every CPU spins on that lock, the sleeper never runs again.
    static PUMPING: Mutex<()> = Mutex::new(());
    let Some(_pumping) = PUMPING.try_lock() else { return };

    // Find Established child connections on KDB_PORT.
    let new_peers: Vec<([u8; 4], u16)> = tcp::snapshot_connections().iter()
        .filter(|c| c.local_port == KDB_PORT
                 && c.state == TcpState::Established
                 && c.remote_port != 0)
        .map(|c| (c.remote_ip, c.remote_port))
        .collect();

    // Make sure each has a session entry.
    {
        let mut ss = KDB_SESSIONS.lock();
        for (rip, rp) in &new_peers {
            if !ss.iter().any(|s| s.remote_ip == *rip && s.remote_port == *rp) {
                ss.push(PendingSession {
                    remote_ip: *rip, remote_port: *rp, local_port: KDB_PORT,
                    buf: Vec::new(), responded: false,
                });
            }
        }
    }

    // Drain each connected child TCB by full 4-tuple so two concurrent
    // clients can't have their request bytes mis-attributed to each other.
    // `tcp::read(port)` returns bytes from whichever Established TCB on
    // KDB_PORT matches first — that's a real cross-session leak when more
    // than one harness shell is talking to kdb at the same time.  See
    // tcp::read_from for the per-connection variant.
    for (rip, rp) in &new_peers {
        // Drain everything queued for this 4-tuple into the per-session
        // accumulator (usize::MAX = no caller-buffer bound; MAX_REQ_BYTES
        // below caps the session buffer).
        let bytes = tcp::read_from(KDB_PORT, *rip, *rp, usize::MAX);
        if bytes.is_empty() { continue; }
        let mut ss = KDB_SESSIONS.lock();
        if let Some(s) = ss.iter_mut()
            .find(|s| !s.responded && s.remote_ip == *rip && s.remote_port == *rp)
        {
            if s.buf.len() + bytes.len() <= MAX_REQ_BYTES {
                s.buf.extend_from_slice(&bytes);
            } else {
                s.buf.clear();
                s.buf.extend_from_slice(b"__oversize__\n");
            }
        }
    }

    // Dispatch any session with a full line.  Identify the responded
    // connection by its full 4-tuple — closing by `local_port` alone would
    // FIN whichever TCB on KDB_PORT matches first (typically the listener
    // itself), permanently disabling kdb after the very first response.
    {
        let mut ss = KDB_SESSIONS.lock();
        for s in ss.iter_mut() {
            if s.responded { continue; }
            if let Some(nl) = s.buf.iter().position(|&b| b == b'\n') {
                let line = s.buf[..nl].to_vec();
                let resp = handle_request(&line);
                let _ = tcp::send_data_to(
                    s.local_port, s.remote_ip, s.remote_port, resp.as_bytes(),
                );
                s.responded = true;
            }
        }
    }

    // Close only sessions whose response has fully drained out of the
    // TCP send_buffer and retransmit queue.  `send_data_to` may have
    // buffered the tail of a large response when cwnd was small (one
    // MSS at start-of-connection); calling `close_connection` while
    // anything is still pending would advance send_next past that
    // unsent data and the peer would never see it.  We defer the FIN
    // to a later pump tick once `tcp::tcp_timer_tick` has drained the
    // buffer naturally.
    let mut to_close: Vec<([u8; 4], u16, u16)> = Vec::new();
    {
        let ss = KDB_SESSIONS.lock();
        for s in ss.iter() {
            if !s.responded { continue; }
            let pending = tcp::outbound_pending(s.local_port, s.remote_ip, s.remote_port);
            if pending == 0 {
                to_close.push((s.remote_ip, s.remote_port, s.local_port));
            }
        }
    }
    for (rip, rp, lp) in to_close {
        let _ = tcp::close_connection(lp, rip, rp);
    }

    // Reap sessions whose TCP side has fully closed.
    {
        let alive: Vec<([u8; 4], u16)> = tcp::snapshot_connections().iter()
            .filter(|c| c.local_port == KDB_PORT
                     && c.remote_port != 0
                     && c.state != TcpState::Closed
                     && c.state != TcpState::TimeWait)
            .map(|c| (c.remote_ip, c.remote_port))
            .collect();
        let mut ss = KDB_SESSIONS.lock();
        ss.retain(|s| alive.iter().any(|(ip, p)|
                  *ip == s.remote_ip && *p == s.remote_port));
    }
}

/// Process one request line and return the JSON response with trailing '\n'.
fn handle_request(line: &[u8]) -> String {
    let mut out = String::with_capacity(256);
    match core::str::from_utf8(line) {
        Ok(s) => dispatch(s, &mut out),
        Err(_) => { out.push_str(r#"{"error":"request not valid UTF-8"}"#); }
    }
    out.push('\n');
    if out.len() > MAX_RESP_BYTES {
        // `truncate` panics inside a character, and log text has some that are
        // longer than a byte.
        let mut end = MAX_RESP_BYTES;
        while !out.is_char_boundary(end) { end -= 1; }
        out.truncate(end);
        out.push('\n');
    }
    out
}

// ── Small JSON helpers used by ops::* ─────────────────────────────────────────

/// Append a JSON-escaped string (including surrounding quotes) to `out`.
pub(crate) fn j_str(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"'  => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use core::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Append `"key":value,` (value is written verbatim).
pub(crate) fn j_kv(out: &mut String, key: &str, value: &str) {
    j_str(out, key); out.push(':'); out.push_str(value); out.push(',');
}

/// Append `"key":"str",`.
pub(crate) fn j_kv_str(out: &mut String, key: &str, value: &str) {
    j_str(out, key); out.push(':'); j_str(out, value); out.push(',');
}

/// Drop the trailing ',' left by the `j_kv*` helpers.
pub(crate) fn j_trim_comma(out: &mut String) {
    if out.ends_with(',') { out.pop(); }
}

/// Format a u64 as 0x-prefixed hex string literal into `out`.
pub(crate) fn j_hex(out: &mut String, v: u64) {
    use core::fmt::Write;
    let _ = write!(out, "\"{:#x}\"", v);
}

// ═══════════════════════════════════════════════════════════════════════
// Operation dispatch — one handler per op.
// ═══════════════════════════════════════════════════════════════════════

use crate::proc::{PROCESS_TABLE, THREAD_TABLE};

pub fn dispatch(req: &str, out: &mut String) {
    let op = match extract_field(req, "op") {
        Some(v) => v,
        None => { out.push_str(r#"{"error":"missing 'op' field"}"#); return; }
    };
    match op.as_str() {
        "ping"           => op_ping(out),
        "proc-list"      => op_proc_list(out),
        "proc"           => op_proc(req, out),
        "proc-tree"      => op_proc_tree(req, out),
        "fd-table"       => op_fd_table(req, out),
        "fd-map"         => op_fd_map(req, out),
        // unix-table: live occupancy of the global AF_UNIX socket TABLE.
        // A full table makes socket(AF_UNIX)/socketpair(2) return EMFILE,
        // which surfaces to X clients (libxcb) as "cannot open display".
        "unix-table"     => op_unix_table(out),
        // mm-teardown: in-flight munmap teardown reservations.  `unreserved`
        // counts teardowns that ran with the slot table full, each of which
        // reopened the placement window (see vma::teardown_publish).
        "mm-teardown"    => op_mm_teardown(out),
        "epoll-watch"    => op_epoll_watch(req, out),
        "syscall-trend"  => op_syscall_trend(req, out),
        "vfs-mounts"     => op_vfs_mounts(out),
        "dmesg"          => op_dmesg(req, out),
        "syms"           => op_syms(req, out),
        "mem"            => op_mem(req, out),
        "uread"          => op_uread(req, out),
        // ubreak: CoW-private userspace execution breakpoints.  See
        // arch::x86_64::ubreak.  Sub-ops via "sub": set | clear | clear-all |
        // list | dump.
        "ubreak"         => op_ubreak(req, out),
        "read-file"      => op_read_file(req, out),
        "trace-status"   => op_trace_status(out),
        // blk-trace: dump the virtio-blk LBA trace ring as JSON (out-of-band
        // drain replacing the old per-op COM1 write). `blk-trace-flush` re-emits
        // the classic `[BLK]` serial lines for the legacy heatmap ingestion.
        "blk-trace"      => op_blk_trace(out),
        "blk-trace-flush" => op_blk_trace_flush(out),
        "log-ring"        => op_log_ring(out),
        "log-ring-flush"  => op_log_ring_flush(out),
        "log-ring-enable" => op_log_ring_enable(req, out),
        // virtio-blk wait-amplification telemetry + runtime A/B controls.
        "virtio-wait-hist"  => op_virtio_wait_hist(out),
        "virtio-wait-mode"  => op_virtio_wait_mode(req, out),
        "virtio-wait-spin"  => op_virtio_wait_spin(req, out),
        "virtio-wait-reset" => op_virtio_wait_reset(out),
        "bell-stats"       => op_bell_stats(out),
        "compose-stats"    => op_compose_stats(out),
        "mouse-state"      => op_mouse_state(out),
        "x11-windows"      => op_x11_windows(out),
        "cache-audit"      => op_cache_audit(out),
        "cache-aliasing"   => op_cache_aliasing(out),
        "cache-lookup"     => op_cache_lookup(req, out),
        "fault-cache-keys" => op_fault_cache_keys(out),
        "w215-cache-residency" => op_w215_cache_residency(out),
        "tlb-stats"        => op_tlb_stats(out),
        "uaccess-stats"    => op_uaccess_stats(out),
        "cpu-state"        => op_cpu_state(out),
        "heap-stats"       => op_heap_stats(out),
        "oom-candidates"   => op_oom_candidates(out),
        "w215-diag"        => op_w215_diag(out),
        "arm-phys"         => op_arm_phys(req, out),
        "coverage-flush" => op_coverage_flush(out),
        "proc-metrics"   => op_proc_metrics(out),
        "thread-park-audit" => op_thread_park_audit(req, out),
        "rip-trace"      => op_rip_trace(req, out),
        "procmaps"       => op_procmaps(req, out),
        #[cfg(any(feature = "firefox-test-core", feature = "test-mode-trace"))]
        "so-map"         => op_so_map(req, out),
        #[cfg(any(feature = "firefox-test-core", feature = "test-mode"))]
        "futex-stats"           => op_futex_stats(out),
        #[cfg(any(feature = "firefox-test-core", feature = "test-mode"))]
        "futex-set-cluster-wake" => op_futex_set_cluster_wake(req, out),
        // optrace: W101 op-trace gap-end freeze trigger controls + on-demand
        // non-destructive dump of a frozen per-pid syscall ring.  See
        // syscall::ring::optrace.
        #[cfg(any(feature = "firefox-test-core", feature = "test-mode"))]
        "optrace-arm"      => op_optrace_arm(req, out),
        #[cfg(any(feature = "firefox-test-core", feature = "test-mode"))]
        "optrace-disarm"   => op_optrace_disarm(out),
        #[cfg(any(feature = "firefox-test-core", feature = "test-mode"))]
        "optrace-status"   => op_optrace_status(out),
        #[cfg(any(feature = "firefox-test-core", feature = "test-mode"))]
        "optrace-freeze"   => op_optrace_freeze(out),
        #[cfg(any(feature = "firefox-test-core", feature = "test-mode"))]
        "optrace-unfreeze" => op_optrace_unfreeze(out),
        #[cfg(any(feature = "firefox-test-core", feature = "test-mode"))]
        "optrace-depth"    => op_optrace_depth(req, out),
        #[cfg(any(feature = "firefox-test-core", feature = "test-mode"))]
        "scrings-dump"     => op_scrings_dump(req, out),
        #[cfg(any(feature = "firefox-test-core", feature = "test-mode"))]
        "scrings-page"     => op_scrings_page(req, out),
        "futex-ghost-hist" => op_futex_ghost_hist(req, out),
        // cond-autopsy: one-shot musl pthread_cond/mutex wake-target-vs-
        // wait-addr report.  Composes the live struct dump + parked waiters +
        // recent wake targets + inferred lock holder into a single verdict.
        "cond-autopsy"   => op_cond_autopsy(req, out),
        // INFRA-3 record/replay introspection.  Off-path when the
        // `record-replay` feature is OFF — the ops return a fixed
        // "feature off" JSON object so the KDB protocol surface is
        // stable across builds.
        "record-status" => op_record_status(out),
        "replay-dump"   => op_replay_dump(req, out),
        // net-ipver: read or toggle the runtime IPv4/IPv6 address-family
        // enable flags (net::ipver).  One-shot, structured JSON output.
        "net-ipver"     => op_net_ipver(req, out),
        // socket-poll: per-AF_INET-socket poll-readiness divergence report.
        // For each socket dumps the readiness poll_revents would compute plus
        // the TCB state resolved by local-port-only vs the exact 4-tuple; a
        // mismatch (`divergent`) means a sibling TCB on the same local port is
        // being mis-attributed (spurious POLLIN/EOF → busy-poll livelock).
        // Emits a [SOCKPOLL] serial mirror so it survives a vCPU monopoly.
        "socket-poll"   => op_socket_poll(out),
        _ => {
            out.push_str(r#"{"error":"unknown op: "#);
            for c in op.chars().take(64) {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' { out.push(c); }
            }
            out.push_str(r#""}"#);
        }
    }
}

// ── Minimal scalar-field extraction ───────────────────────────────────────────

fn extract_field(req: &str, key: &str) -> Option<String> {
    let needle = {
        let mut s = String::with_capacity(key.len() + 4);
        s.push('"'); s.push_str(key); s.push('"'); s
    };
    let idx = req.find(needle.as_str())?;
    let rest = req[idx + needle.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    parse_scalar(rest)
}

fn parse_scalar(s: &str) -> Option<String> {
    if let Some(inner) = s.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            match c {
                '"' => return Some(out),
                '\\' => if let Some(esc) = chars.next() {
                    out.push(match esc { 'n'=>'\n','r'=>'\r','t'=>'\t','"'=>'"','\\'=>'\\',c=>c });
                },
                c => out.push(c),
            }
        }
        None
    } else {
        let end = s.find(|c: char| c == ',' || c == '}' || c.is_whitespace())
                   .unwrap_or(s.len());
        if end == 0 { None } else { Some(s[..end].into()) }
    }
}

fn parse_u64(s: &str) -> Option<u64> {
    let s = s.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else { s.parse::<u64>().ok() }
}

// ── ping ──────────────────────────────────────────────────────────────────────

fn op_ping(out: &mut String) {
    use core::fmt::Write;
    let ticks = crate::arch::x86_64::irq::get_ticks();
    let _ = write!(out, r#"{{"pong":true,"uptime_ticks":{}}}"#, ticks);
}

// ── proc-list ─────────────────────────────────────────────────────────────────

fn proc_name_string(bytes: &[u8; 64]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn proc_state_str(s: crate::proc::ProcessState) -> &'static str {
    match s {
        crate::proc::ProcessState::Active  => "active",
        crate::proc::ProcessState::Waiting => "waiting",
        crate::proc::ProcessState::Exiting => "exiting",
        crate::proc::ProcessState::Zombie  => "zombie",
    }
}

fn thread_state_str(s: crate::proc::ThreadState) -> &'static str {
    match s {
        crate::proc::ThreadState::Ready    => "ready",
        crate::proc::ThreadState::Running  => "running",
        crate::proc::ThreadState::Blocked  => "blocked",
        crate::proc::ThreadState::Sleeping => "sleeping",
        crate::proc::ThreadState::Dead     => "dead",
    }
}

/// Brief bounded try_lock — returns None if the lock is held by another CPU
/// for the entire spin window.  Used by kdb so introspection commands don't
/// block forever when a syscall holds PROCESS_TABLE during a long mmap /
/// munmap edit.  Each iteration spins ~the cost of a `pause`; total wall
/// budget is well under a millisecond, far shorter than the 5 s the host
/// kdb client allows before its own timeout.
fn try_lock_brief<'a, T>(m: &'a Mutex<T>) -> Option<spin::MutexGuard<'a, T>> {
    for _ in 0..2048 {
        if let Some(g) = m.try_lock() {
            return Some(g);
        }
        core::hint::spin_loop();
    }
    None
}

fn op_mm_teardown(out: &mut String) {
    use core::fmt::Write;
    let _ = write!(
        out,
        r#"{{"ok":true,"in_flight":{},"slots":{},"unreserved":{},"published":{},"fixed_waits":{},"fixed_denied":{}}}"#,
        crate::mm::vma::teardown_in_flight_count(),
        crate::mm::vma::teardown_slot_count(),
        crate::mm::vma::teardown_unreserved_count(),
        crate::mm::vma::teardown_published_count(),
        crate::syscall::mmap_fixed_teardown_wait_count(),
        crate::syscall::mmap_fixed_teardown_denied_count(),
    );
}

fn op_proc_list(out: &mut String) {
    struct Row {
        pid: u64, parent: u64, state: &'static str,
        name: String, thread0: Option<u64>, num_threads: usize,
    }
    let rows: Vec<Row> = match try_lock_brief(&PROCESS_TABLE) {
        Some(guard) => guard.iter().map(|p| Row {
            pid: p.pid, parent: p.parent_pid,
            state: proc_state_str(p.state),
            name: proc_name_string(&p.name),
            thread0: p.threads.first().copied(),
            num_threads: p.threads.len(),
        }).collect(),
        None => {
            // PROCESS_TABLE held — emit a `busy` envelope rather than block
            // the kdb listener thread (which serves every other op too).
            out.push_str(r#"{"busy":"PROCESS_TABLE held","procs":[]}"#);
            return;
        }
    };

    // tmap: per-PID (thread0_tid, entry_rip) so we can also resolve the
    // *current* sampled user RIP for thread0 below.  The "rip" key in the
    // response now reports the live user RIP from proc::sample (data source
    // for diagnosing userspace plateaux — see PSE memory on post-#287/#288/
    // #289 JIT plateau, which misread the frozen entry_rip as "current"),
    // while "entry_rip" preserves the historical value for callers that
    // want the immutable trampoline entry.
    let mut tmap: alloc::collections::BTreeMap<u64, (u64, u64)> =
        alloc::collections::BTreeMap::new();
    let thread_table_busy = match try_lock_brief(&THREAD_TABLE) {
        Some(tt) => {
            for r in &rows {
                if let Some(tid) = r.thread0 {
                    if let Some(t) = tt.iter().find(|t| t.tid == tid) {
                        tmap.insert(r.pid, (tid, t.user_entry_rip));
                    }
                }
            }
            false
        }
        None => true, // best-effort: omit per-thread RIPs from the response.
    };

    let sc_total = crate::syscall::syscall_count();
    // Emit `syscall_count_total` once at the response root rather than on
    // every row — it is a global counter, not per-process, and repeating it
    // on each row was actively misleading.  Per-process syscall counters
    // would need separate plumbing through dispatch and are out of scope.
    if thread_table_busy {
        out.push_str(r#"{"busy":"THREAD_TABLE held",""#);
    } else {
        out.push_str(r#"{""#);
    }
    out.push_str("syscall_count_total\":");
    use core::fmt::Write;
    let _ = write!(out, "{}", sc_total);
    out.push_str(",\"procs\":[");

    for (i, r) in rows.iter().enumerate() {
        if i > 0 { out.push(','); }
        out.push('{');
        j_kv(out, "pid", &alloc::format!("{}", r.pid));
        j_kv(out, "ppid", &alloc::format!("{}", r.parent));
        j_kv_str(out, "state", r.state);
        j_kv_str(out, "name", &r.name);
        j_kv(out, "threads", &alloc::format!("{}", r.num_threads));
        let (thread0_tid, entry_rip) = tmap.get(&r.pid).copied().unwrap_or((0, 0));
        // `rip` reports the live user RIP from the per-tick sampler when
        // available, falling back to entry_rip so the key is never absent
        // for callers that already parse it.  `entry_rip` and `tid0` are
        // additive companions so old behaviour can be reconstructed.
        let live_rip = crate::proc::sample::read_user_rip(thread0_tid)
            .map(|(rip, _, _)| rip)
            .filter(|r| *r != 0)
            .unwrap_or(entry_rip);
        j_str(out, "rip"); out.push(':'); j_hex(out, live_rip); out.push(',');
        j_str(out, "entry_rip"); out.push(':'); j_hex(out, entry_rip); out.push(',');
        j_kv(out, "tid0", &alloc::format!("{}", thread0_tid));
        j_kv(out, "pf_count", "0");
        j_trim_comma(out);
        out.push('}');
    }
    out.push_str("]}");
}

// ── proc ──────────────────────────────────────────────────────────────────────

fn op_proc(req: &str, out: &mut String) {
    let pid = match extract_field(req, "pid").and_then(|s| parse_u64(&s)) {
        Some(p) => p,
        None => { out.push_str(r#"{"error":"missing or bad 'pid'"}"#); return; }
    };

    // Stage 1: copy scalar process fields.
    struct Snap {
        pid: u64, parent: u64, state: &'static str,
        name: String, threads: Vec<u64>, cwd: String, uid: u32, gid: u32,
        vmas: Vec<(u64, u64, u32, &'static str)>,
        fds: Vec<(usize, String)>, exe: Option<String>,
    }
    let pt = match try_lock_brief(&PROCESS_TABLE) {
        Some(g) => g,
        None => {
            out.push_str(r#"{"busy":"PROCESS_TABLE held"}"#);
            return;
        }
    };
    let snap: Option<Snap> = pt.iter().find(|p| p.pid == pid).map(|p| {
        let vmas = match &p.vm_space {
            Some(vs) => vs.areas.iter().map(|a| (a.base, a.end(), a.prot, a.name)).collect(),
            None => Vec::new(),
        };
        let fds = p.file_descriptors.iter().enumerate()
            .filter_map(|(i, fd)| fd.as_ref().map(|fd| {
                let label = if fd.is_console {
                    match i { 0 => "<stdin>", 1 => "<stdout>", 2 => "<stderr>", _ => "<console>" }.into()
                } else if !fd.open_path.is_empty() { fd.open_path.clone() }
                else { alloc::format!("inode={} mount={}", fd.inode, fd.mount_idx) };
                (i, label)
            })).collect();
        Snap {
            pid: p.pid, parent: p.parent_pid, state: proc_state_str(p.state),
            name: proc_name_string(&p.name), threads: p.threads.clone(),
            cwd: p.cwd.clone(), uid: p.uid, gid: p.gid,
            vmas, fds, exe: p.exe_path.clone(),
        }
    });
    drop(pt);
    let snap = match snap {
        Some(s) => s,
        None => {
            use core::fmt::Write;
            let _ = write!(out, r#"{{"error":"pid {} not found"}}"#, pid);
            return;
        }
    };

    // Stage 2: per-thread data under a different lock.  `entry_rip` is
    // the immutable trampoline entry RIP from thread creation; the live
    // `rip` field below is populated post-lock from proc::sample so a
    // long-running thread reports where it is actually parked in
    // userspace right now (cf. PSE memory on JIT-plateau misread).
    struct TR { tid: u64, state: &'static str, entry_rip: u64, rsp: u64 }
    let trs: Vec<TR> = match try_lock_brief(&THREAD_TABLE) {
        Some(tt) => snap.threads.iter()
            .filter_map(|tid| tt.iter().find(|t| t.tid == *tid).map(|t| TR {
                tid: t.tid, state: thread_state_str(t.state),
                entry_rip: t.user_entry_rip, rsp: t.context.rsp,
            })).collect(),
        None => Vec::new(), // Lock contended — emit threads array empty.
    };

    out.push('{');
    j_kv(out, "pid", &alloc::format!("{}", snap.pid));
    j_kv(out, "ppid", &alloc::format!("{}", snap.parent));
    j_kv_str(out, "state", snap.state);
    j_kv_str(out, "name", &snap.name);
    j_kv_str(out, "cwd", &snap.cwd);
    j_kv(out, "uid", &alloc::format!("{}", snap.uid));
    j_kv(out, "gid", &alloc::format!("{}", snap.gid));
    if let Some(e) = snap.exe.as_deref() { j_kv_str(out, "exe", e); }

    j_str(out, "threads"); out.push(':'); out.push('[');
    for (i, t) in trs.iter().enumerate() {
        if i > 0 { out.push(','); }
        out.push('{');
        j_kv(out, "tid", &alloc::format!("{}", t.tid));
        j_kv_str(out, "state", t.state);
        // Live user RIP/RBP if the sampler has observed this TID in
        // Ring 3; falls back to entry_rip so `rip` is never null.
        let (live_rip, live_rbp) = crate::proc::sample::read_user_rip(t.tid)
            .map(|(r, b, _)| (if r != 0 { r } else { t.entry_rip }, b))
            .unwrap_or((t.entry_rip, 0));
        j_str(out, "rip"); out.push(':'); j_hex(out, live_rip); out.push(',');
        j_str(out, "entry_rip"); out.push(':'); j_hex(out, t.entry_rip); out.push(',');
        j_str(out, "rbp"); out.push(':'); j_hex(out, live_rbp); out.push(',');
        j_str(out, "rsp"); out.push(':'); j_hex(out, t.rsp);
        out.push('}');
    }
    out.push_str("],");

    j_str(out, "vmas"); out.push(':'); out.push('[');
    for (i, (base, end, prot, name)) in snap.vmas.iter().take(256).enumerate() {
        if i > 0 { out.push(','); }
        out.push('{');
        j_str(out, "start"); out.push(':'); j_hex(out, *base); out.push(',');
        j_str(out, "end");   out.push(':'); j_hex(out, *end);  out.push(',');
        let mut fb = [b'-'; 3];
        if *prot & crate::mm::vma::PROT_READ  != 0 { fb[0] = b'r'; }
        if *prot & crate::mm::vma::PROT_WRITE != 0 { fb[1] = b'w'; }
        if *prot & crate::mm::vma::PROT_EXEC  != 0 { fb[2] = b'x'; }
        j_kv_str(out, "flags", core::str::from_utf8(&fb).unwrap_or("---"));
        j_kv_str(out, "name", name);
        j_trim_comma(out);
        out.push('}');
    }
    out.push_str("],");

    j_str(out, "open_fds"); out.push(':'); out.push('{');
    for (i, (fd, label)) in snap.fds.iter().take(64).enumerate() {
        if i > 0 { out.push(','); }
        j_str(out, &alloc::format!("{}", fd)); out.push(':'); j_str(out, label);
    }
    out.push('}');
    out.push('}');
}

// ── vfs-mounts ────────────────────────────────────────────────────────────────

fn op_vfs_mounts(out: &mut String) {
    // Mirror the try_lock_brief discipline used by op_proc_list / op_proc:
    // a blocking MOUNTS.lock() would freeze the kdb listener thread when a
    // concurrent mount/unmount is in flight, since pump() handles every op
    // (including unrelated ones) on the same poll tick.  Emit a `busy`
    // envelope on contention so the host harness can distinguish "no
    // mounts" (`mounts:[]` with no `busy` key) from "couldn't read".
    let mounts = match try_lock_brief(&crate::vfs::MOUNTS) {
        Some(g) => g,
        None => {
            out.push_str(r#"{"busy":"MOUNTS held","mounts":[]}"#);
            return;
        }
    };
    out.push_str(r#"{"mounts":["#);
    for (i, m) in mounts.iter() {
        if i > 0 { out.push(','); } // number 0 is "/", which stays
        out.push('{');
        j_kv_str(out, "mountpoint", &m.path);
        j_kv_str(out, "fstype", m.fs.name());
        j_kv(out, "root_inode", &alloc::format!("{}", m.root_inode));
        j_trim_comma(out);
        out.push('}');
    }
    out.push_str("]}");
}

// ── dmesg ─────────────────────────────────────────────────────────────────────

fn op_dmesg(req: &str, out: &mut String) {
    let tail = extract_field(req, "tail").and_then(|s| parse_u64(&s)).unwrap_or(100) as usize;
    let snap = DMESG.lock().snapshot();
    let text = core::str::from_utf8(&snap).unwrap_or("");
    let lines: Vec<&str> = text.split('\n').collect();
    let start = lines.len().saturating_sub(tail + 1);
    out.push_str(r#"{"lines":["#);
    let mut first = true;
    let mut budget = 32 * 1024;
    for line in &lines[start..] {
        if line.is_empty() { continue; }
        if !first { out.push(','); }
        first = false;
        let before = out.len();
        j_str(out, line);
        let grew = out.len() - before;
        if grew >= budget { out.truncate(before); j_trim_comma(out); break; }
        budget -= grew;
    }
    out.push_str("]}");
}

// ── syms ──────────────────────────────────────────────────────────────────────
//
// The kernel keeps no embedded symbol table; this op answers only for a
// hand-maintained list of well-known entry points.  Full ELF resolution
// stays host-side via `qemu-harness.py sym`.

struct KSym { name: &'static str, addr: u64 }

#[allow(clippy::fn_to_numeric_cast_any)]
fn known_symbols() -> Vec<KSym> {
    fn fp(f: fn()) -> u64 { f as *const () as usize as u64 }
    alloc::vec![
        KSym { name: "kdb_init",    addr: fp(crate::kdb::init) },
        KSym { name: "kdb_pump",    addr: fp(crate::kdb::pump) },
        KSym { name: "serial_init", addr: fp(crate::drivers::serial::init) },
        KSym { name: "net_poll",    addr: fp(crate::net::poll) },
    ]
}

fn op_syms(req: &str, out: &mut String) {
    let table = known_symbols();
    if let Some(name) = extract_field(req, "name") {
        for s in &table {
            if s.name == name {
                use core::fmt::Write;
                out.push('{');
                j_kv_str(out, "name", s.name);
                j_str(out, "addr"); out.push(':'); j_hex(out, s.addr);
                let _ = write!(out, r#","source":"in-kernel"}}"#);
                return;
            }
        }
        out.push_str(r#"{"error":"symbol not in kernel-resident table — use 'qemu-harness.py sym' for full ELF lookup"}"#);
        return;
    }
    if let Some(addr) = extract_field(req, "addr").and_then(|s| parse_u64(&s)) {
        let mut best: Option<&KSym> = None;
        for s in &table {
            if s.addr <= addr {
                best = match best { None => Some(s), Some(b) => if s.addr > b.addr { Some(s) } else { Some(b) } };
            }
        }
        if let Some(s) = best {
            out.push('{');
            j_kv_str(out, "name", s.name);
            j_str(out, "addr"); out.push(':'); j_hex(out, s.addr); out.push(',');
            j_str(out, "offset"); out.push(':'); j_hex(out, addr - s.addr);
            out.push('}');
            return;
        }
        out.push_str(r#"{"error":"no symbol at or below given address"}"#);
        return;
    }
    out.push_str(r#"{"error":"syms requires 'name' or 'addr'"}"#);
}

// ── mem ───────────────────────────────────────────────────────────────────────

const MEM_MAX: u64 = 4096;

fn is_kernel_address(addr: u64) -> bool {
    // Higher-half canonical: addresses ≥ 0xFFFF_8000_0000_0000 are mapped
    // into every process via PML4[256-511], so the read is well-defined
    // regardless of the current CR3.
    addr >= 0xFFFF_8000_0000_0000
}

fn op_mem(req: &str, out: &mut String) {
    let addr = match extract_field(req, "addr").and_then(|s| parse_u64(&s)) {
        Some(a) => a,
        None => { out.push_str(r#"{"error":"missing 'addr'"}"#); return; }
    };
    let len = match extract_field(req, "len").and_then(|s| parse_u64(&s)) {
        Some(l) if l > 0 && l <= MEM_MAX => l,
        Some(_) => { out.push_str(r#"{"error":"len out of range (1..=4096)"}"#); return; }
        None    => { out.push_str(r#"{"error":"missing 'len'"}"#); return; }
    };
    if !is_kernel_address(addr) {
        out.push_str(r#"{"error":"address must be kernel higher-half (>= 0xFFFF_8000_0000_0000)"}"#);
        return;
    }
    let Some(end) = addr.checked_add(len) else {
        out.push_str(r#"{"error":"addr+len overflow"}"#); return;
    };
    if end < addr || !is_kernel_address(end - 1) {
        out.push_str(r#"{"error":"range escapes kernel half"}"#); return;
    }

    // Walk every 4 KiB page and refuse if any is unmapped — catches the
    // fault cleanly without triggering #PF in kernel mode.
    let first_page = addr & !0xFFF;
    let last_page  = (end - 1) & !0xFFF;
    let mut p = first_page;
    while p <= last_page {
        if crate::mm::vmm::virt_to_phys(p).is_none() {
            use core::fmt::Write;
            let _ = write!(out, r#"{{"error":"unmapped page at "#);
            j_hex(out, p);
            out.push_str(r#"}"#);
            return;
        }
        p += 0x1000;
    }

    // SAFETY: every page verified mapped; this is a kernel read.  Volatile
    // so the compiler can't elide or reorder.
    let mut hex = String::with_capacity((len as usize) * 2);
    for i in 0..len {
        let b = unsafe { core::ptr::read_volatile((addr + i) as *const u8) };
        use core::fmt::Write;
        let _ = write!(hex, "{:02x}", b);
    }
    out.push('{');
    j_str(out, "addr"); out.push(':'); j_hex(out, addr); out.push(',');
    j_kv(out, "len", &alloc::format!("{}", len));
    j_kv_str(out, "hex", &hex);
    j_trim_comma(out);
    out.push('}');
}

// ── uread ─────────────────────────────────────────────────────────────────────
//
// Read a slice of a *user* process's address space by walking that process's
// CR3 page table and loading through the kernel direct map (PHYS_OFF + phys).
// Unlike `mem` (which only accepts kernel higher-half VAs against the currently
// loaded CR3) this resolves the target pid's CR3 from the process table, so a
// user VA can be inspected regardless of which CR3 the inspecting vCPU happens
// to hold — the common case when both vCPUs are parked in the scheduler on the
// kernel CR3.  Per-page virt_to_phys_in walk (Intel SDM Vol.3A §4.5 4-level
// paging); refuses cleanly on an unmapped page rather than faulting.
//
// Request : {"op":"uread","pid":1,"addr":"0x7eff62006580","len":64}
// Response: {"pid":N,"cr3":..,"addr":..,"len":K,"first_phys":..,"hex":".."}
fn op_uread(req: &str, out: &mut String) {
    use core::fmt::Write;
    let pid = match extract_field(req, "pid").and_then(|s| parse_u64(&s)) {
        Some(p) => p,
        None => { out.push_str(r#"{"error":"missing or bad 'pid'"}"#); return; }
    };
    let addr = match extract_field(req, "addr").and_then(|s| parse_u64(&s)) {
        Some(a) => a,
        None => { out.push_str(r#"{"error":"missing 'addr'"}"#); return; }
    };
    let len = match extract_field(req, "len").and_then(|s| parse_u64(&s)) {
        Some(l) if l > 0 && l <= MEM_MAX => l,
        Some(_) => { out.push_str(r#"{"error":"len out of range (1..=4096)"}"#); return; }
        None    => { out.push_str(r#"{"error":"missing 'len'"}"#); return; }
    };

    // Resolve the target process's CR3 under a brief PROCESS_TABLE lock.
    let cr3 = {
        let pt = match try_lock_brief(&PROCESS_TABLE) {
            Some(g) => g,
            None => { out.push_str(r#"{"busy":"PROCESS_TABLE held"}"#); return; }
        };
        let c = pt.iter().find(|p| p.pid == pid).map(|p| p.cr3);
        drop(pt);
        match c {
            Some(c) => c,
            None => { let _ = write!(out, r#"{{"error":"pid {} not found"}}"#, pid); return; }
        }
    };

    const PHYS_OFF: u64 = 0xFFFF_8000_0000_0000;
    let Some(end) = addr.checked_add(len) else {
        out.push_str(r#"{"error":"addr+len overflow"}"#); return;
    };
    let mut first_phys: Option<u64> = None;
    let mut hex = alloc::string::String::with_capacity((len as usize) * 2);
    let mut i = 0u64;
    while i < len {
        let va = addr + i;
        let page = va & !0xFFF;
        let phys = match crate::mm::vmm::virt_to_phys_in(cr3, page) {
            Some(p) => p,
            None => {
                let _ = write!(out, r#"{{"pid":{},"cr3":"#, pid);
                j_hex(out, cr3);
                out.push_str(r#","error":"unmapped page","unmapped_page":"#);
                j_hex(out, page);
                let _ = write!(out, r#","read":{}}}"#, i);
                return;
            }
        };
        if first_phys.is_none() { first_phys = Some(phys + (va & 0xFFF)); }
        let off = va & 0xFFF;
        // bytes available in this page
        let avail = 0x1000 - off;
        let take = core::cmp::min(avail, len - i);
        for b in 0..take {
            // SAFETY: page verified mapped via virt_to_phys_in; the kernel
            // direct map (PHYS_OFF + phys) covers all PMM frames.  Volatile so
            // the read isn't elided.
            let byte = unsafe {
                core::ptr::read_volatile((PHYS_OFF + phys + off + b) as *const u8)
            };
            let _ = write!(hex, "{:02x}", byte);
        }
        i += take;
        let _ = end; // end computed for overflow check only
    }
    out.push('{');
    let _ = write!(out, r#""pid":{},"#, pid);
    j_str(out, "cr3"); out.push(':'); j_hex(out, cr3); out.push(',');
    j_str(out, "addr"); out.push(':'); j_hex(out, addr); out.push(',');
    j_kv(out, "len", &alloc::format!("{}", len));
    if let Some(fp) = first_phys { j_str(out, "first_phys"); out.push(':'); j_hex(out, fp); out.push(','); }
    j_kv_str(out, "hex", &hex);
    j_trim_comma(out);
    out.push('}');
}

// ── ubreak ────────────────────────────────────────────────────────────────────
//
// CoW-private userspace execution breakpoints.  Plants a process-private int3
// at a userspace VA so an investigator can break on a hot library routine in
// ONE process without corrupting the shared (CoW) library code page or relying
// on the debug registers (which the kernel re-programs for its own diagnostic).
// See arch::x86_64::ubreak for the mechanism.
//
//   {"op":"ubreak","sub":"set","pid":1,"addr":"0x...6e36ec5"}
//   {"op":"ubreak","sub":"clear","pid":1,"addr":"0x...6e36ec5"}
//   {"op":"ubreak","sub":"clear-all"}
//   {"op":"ubreak","sub":"list"}
//   {"op":"ubreak","sub":"dump"}
//
// `addr` is a RUNTIME virtual address (libxul base + symbol offset); the host
// computes it from the ASLR base reported in the boot's [BOOT] / procmaps lines.
#[cfg(feature = "kdb")]
fn op_ubreak(req: &str, out: &mut String) {
    use core::fmt::Write;
    let sub = extract_field(req, "sub").unwrap_or_else(|| alloc::string::String::from("list"));
    match sub.as_str() {
        "set" => {
            let pid = match extract_field(req, "pid").and_then(|s| parse_u64(&s)) {
                Some(p) => p,
                None => { out.push_str(r#"{"error":"missing 'pid'"}"#); return; }
            };
            let addr = match extract_field(req, "addr").and_then(|s| parse_u64(&s)) {
                Some(a) => a,
                None => { out.push_str(r#"{"error":"missing 'addr'"}"#); return; }
            };
            match crate::arch::x86_64::ubreak::arm(pid, addr) {
                Ok((cr3, phys, orig)) => {
                    let _ = write!(
                        out,
                        r#"{{"ok":true,"pid":{},"addr":"{:#x}","cr3":"{:#x}","private_phys":"{:#x}","orig_byte":"{:#x}"}}"#,
                        pid, addr, cr3, phys, orig
                    );
                }
                Err(e) => {
                    out.push_str(r#"{"ok":false,"error":""#);
                    out.push_str(e);
                    out.push_str(r#""}"#);
                }
            }
        }
        "clear" => {
            let pid = match extract_field(req, "pid").and_then(|s| parse_u64(&s)) {
                Some(p) => p,
                None => { out.push_str(r#"{"error":"missing 'pid'"}"#); return; }
            };
            let addr = match extract_field(req, "addr").and_then(|s| parse_u64(&s)) {
                Some(a) => a,
                None => { out.push_str(r#"{"error":"missing 'addr'"}"#); return; }
            };
            // Resolve cr3 the same way arm() did.
            let cr3 = {
                let pt = match try_lock_brief(&PROCESS_TABLE) {
                    Some(g) => g,
                    None => { out.push_str(r#"{"busy":"PROCESS_TABLE held"}"#); return; }
                };
                let c = pt.iter().find(|p| p.pid == pid).map(|p| p.cr3);
                drop(pt);
                match c { Some(c) => c, None => { out.push_str(r#"{"error":"pid not found"}"#); return; } }
            };
            let cleared = crate::arch::x86_64::ubreak::disarm(cr3, addr);
            let _ = write!(out, r#"{{"ok":{},"cleared":{}}}"#, cleared, cleared);
        }
        "clear-all" => {
            let n = crate::arch::x86_64::ubreak::disarm_all();
            let _ = write!(out, r#"{{"ok":true,"cleared":{}}}"#, n);
        }
        "list" => crate::arch::x86_64::ubreak::list_json(out),
        "dump" => crate::arch::x86_64::ubreak::dump_json(out),
        _ => {
            out.push_str(r#"{"error":"unknown ubreak sub (set|clear|clear-all|list|dump)"}"#);
        }
    }
}

// ── read-file ───────────────────────────────────────────────────────────────
//
// Read a slice of a VFS file and return it base64-encoded (RFC 4648 §4).  This
// is the robust, FFTEST-loop-independent extraction primitive: it works against
// any live kdb-attached session regardless of process / scheduler state, so a
// guest-written artefact (e.g. Firefox's /tmp/out.png screenshot) can be pulled
// to the host even when the boot's own detect-and-emit path is blocked.
//
// Request : {"op":"read-file","path":"/tmp/out.png","offset":0,"len":16384}
// Response: {"path":..,"file_size":N,"offset":O,"n":K,"eof":bool,
//            "sig_png":bool,"b64":"<K bytes base64>"}
//
// `len` is capped at READ_FILE_CHUNK so the base64 payload stays under the kdb
// MAX_RESP_BYTES truncation threshold; the host loops offset+=n until eof to
// reassemble the whole file byte-exactly.  `sig_png` reports whether the file
// begins with the 8-byte PNG signature (W3C PNG §5.2 / ISO 15948) — a cheap
// "is this a real PNG?" check the host can read off the first chunk.

/// Max raw bytes per read-file chunk.  16384 raw -> ceil(16384/3)*4 = 21848
/// base64 chars, comfortably under the 32 KiB MAX_RESP_BYTES kdb response cap.
const READ_FILE_CHUNK: u64 = 16384;

fn b64_append(out: &mut String, src: &[u8]) {
    const ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut i = 0usize;
    while i + 2 < src.len() {
        let (b0, b1, b2) = (src[i] as usize, src[i + 1] as usize, src[i + 2] as usize);
        out.push(ALPHABET[b0 >> 2] as char);
        out.push(ALPHABET[((b0 & 0x3) << 4) | (b1 >> 4)] as char);
        out.push(ALPHABET[((b1 & 0xf) << 2) | (b2 >> 6)] as char);
        out.push(ALPHABET[b2 & 0x3f] as char);
        i += 3;
    }
    if i < src.len() {
        let b0 = src[i] as usize;
        let b1 = if i + 1 < src.len() { src[i + 1] as usize } else { 0 };
        out.push(ALPHABET[b0 >> 2] as char);
        out.push(ALPHABET[((b0 & 0x3) << 4) | (b1 >> 4)] as char);
        out.push(if i + 1 < src.len() {
            ALPHABET[(b1 & 0xf) << 2] as char
        } else {
            '='
        });
        out.push('=');
    }
}

fn op_read_file(req: &str, out: &mut String) {
    let path = match extract_field(req, "path") {
        Some(p) => p,
        None => { out.push_str(r#"{"error":"missing 'path'"}"#); return; }
    };
    let offset = extract_field(req, "offset").and_then(|s| parse_u64(&s)).unwrap_or(0);
    let len = extract_field(req, "len")
        .and_then(|s| parse_u64(&s))
        .unwrap_or(READ_FILE_CHUNK)
        .min(READ_FILE_CHUNK);

    // Read the whole file once (ramfs/cache-backed; cheap for the small
    // artefacts this op targets), then slice — keeps the VFS surface minimal.
    let bytes = match crate::vfs::read_file(&path) {
        Ok(b) => b,
        Err(e) => {
            use core::fmt::Write;
            out.push('{');
            j_kv_str(out, "path", &path);
            let _ = write!(out, r#""error":"read failed: {:?}","#, e);
            j_trim_comma(out);
            out.push('}');
            return;
        }
    };

    let file_size = bytes.len() as u64;
    let start = offset.min(file_size) as usize;
    let end = (offset + len).min(file_size) as usize;
    let slice = &bytes[start..end];
    let n = slice.len() as u64;
    let eof = (offset + n) >= file_size;
    let sig_png = bytes.len() >= 8
        && bytes[..8] == [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];

    out.push('{');
    j_kv_str(out, "path", &path);
    j_kv(out, "file_size", &alloc::format!("{}", file_size));
    j_kv(out, "offset", &alloc::format!("{}", offset));
    j_kv(out, "n", &alloc::format!("{}", n));
    j_kv(out, "eof", if eof { "true" } else { "false" });
    j_kv(out, "sig_png", if sig_png { "true" } else { "false" });
    j_str(out, "b64"); out.push(':'); out.push('"');
    b64_append(out, slice);
    out.push('"');
    out.push('}');
}

// ── trace-status ──────────────────────────────────────────────────────────────

fn op_trace_status(out: &mut String) {
    use core::fmt::Write;
    let _ = write!(out, r#"{{"syscall_trace":{},"pf_trace":{},"build":"kdb"}}"#,
                   cfg!(feature = "syscall-trace"), cfg!(feature = "pf-trace"));
}

// ── blk-trace ────────────────────────────────────────────────────────────────
//
// Drain the virtio-blk LBA trace ring (drivers/blk_trace) as JSON. This is the
// out-of-band replacement for the old per-op `[BLK]` COM1 write — the kernel
// now records each request into a lock-free ring (no VM-exit storm), and this
// op serialises the most-recent window on demand. When the `blk-trace` feature
// is off the ring is absent and the op reports `feature: off`.

fn op_blk_trace(out: &mut String) {
    crate::drivers::blk_trace::dump_json(out);
}

// blk-trace-flush: re-emit the classic `[BLK] op/lba/len/pid` serial lines in a
// single controlled burst so the legacy data.img-heatmap serial-log ingestion
// keeps working. Unlike the old design these lines are emitted on demand, not
// once per disk op in the hot path. Returns the emitted line count as JSON.
fn op_blk_trace_flush(out: &mut String) {
    use core::fmt::Write;
    let emitted = crate::drivers::blk_trace::flush_to_serial();
    let _ = write!(out, r#"{{"ok":true,"emitted":{},"feature":"{}"}}"#,
                   emitted, if cfg!(feature = "blk-trace") { "on" } else { "off" });
}

// ── log-ring ─────────────────────────────────────────────────────────────────
//
// Out-of-band drain of the near-zero-overhead guest-RAM log ring
// (drivers::log_ring) — the cheap high-volume log transport that replaces the
// per-byte COM1 16550 PIO firehose.  `log-ring` serialises the live ring as
// JSON over this kdb channel (zero UART cost); `log-ring-flush` re-emits the
// buffered lines to COM1 in one burst for serial-log consumers; the
// `log-ring-enable` toggle forces the slow COM1 path on/off for an A/B
// measurement.

fn op_log_ring(out: &mut String) {
    crate::drivers::log_ring::dump_json(out);
}

fn op_log_ring_flush(out: &mut String) {
    use core::fmt::Write;
    let emitted = crate::drivers::log_ring::flush_to_serial();
    let _ = write!(out, r#"{{"ok":true,"emitted":{}}}"#, emitted);
}

fn op_log_ring_enable(req: &str, out: &mut String) {
    use core::fmt::Write;
    // Optional JSON field `"on": "on"|"off"|"true"|"false"|"1"|"0"`.  Absent →
    // report current state without changing it (query-only).  Mirrors the
    // `futex-set-cluster-wake` request shape so the kdb protocol is consistent.
    let arg = extract_field(req, "on").unwrap_or_default();
    let prev = crate::drivers::log_ring::stats().enabled;
    let now = match arg.as_str() {
        "on" | "1" | "true" => {
            crate::drivers::log_ring::set_enabled(true);
            true
        }
        "off" | "0" | "false" => {
            crate::drivers::log_ring::set_enabled(false);
            false
        }
        _ => prev, // query-only (field absent or unrecognised)
    };
    let _ = write!(
        out,
        r#"{{"ok":true,"prev":{},"enabled":{}}}"#,
        prev, now
    );
}

// ── virtio-blk wait-amplification telemetry ──────────────────────────────────
//
// `virtio-wait-hist` drains the per-round-trip wait-sample ring as a JSON
// histogram (log-scale µs buckets × mean run-queue depth, plus median/p99).
// `virtio-wait-mode block|yield` flips the wait strategy at runtime so a single
// build measures BOTH the BEFORE (spin-then-yield) and AFTER (IRQ-driven block)
// distributions with no build-to-build confound.  `virtio-wait-spin <n>` tunes
// the adaptive-spin budget.  `virtio-wait-reset` zeroes the ring for a clean
// A/B window.

fn op_virtio_wait_hist(out: &mut String) {
    use core::fmt::Write;
    // Prefix the current strategy so the histogram is self-describing.
    let mode = if crate::drivers::virtio_blk::wait_adaptive_enabled() { "adaptive" } else { "legacy" };
    let _ = write!(out, r#"{{"mode":"{}","hist":"#, mode);
    crate::drivers::virtio_blk::wait_hist_json(out);
    out.push('}');
}

fn op_virtio_wait_mode(req: &str, out: &mut String) {
    use core::fmt::Write;
    let arg = extract_field(req, "mode").unwrap_or_default();
    let prev = crate::drivers::virtio_blk::wait_adaptive_enabled();
    let now = match arg.as_str() {
        "adaptive" | "1" | "true" => {
            crate::drivers::virtio_blk::set_wait_adaptive(true);
            true
        }
        "legacy" | "0" | "false" => {
            crate::drivers::virtio_blk::set_wait_adaptive(false);
            false
        }
        _ => prev, // query-only
    };
    let _ = write!(
        out,
        r#"{{"ok":true,"prev_mode":"{}","mode":"{}"}}"#,
        if prev { "adaptive" } else { "legacy" },
        if now { "adaptive" } else { "legacy" }
    );
}

fn op_virtio_wait_spin(req: &str, out: &mut String) {
    use core::fmt::Write;
    match extract_field(req, "n").and_then(|s| s.parse::<u32>().ok()) {
        Some(n) => {
            let prev = crate::drivers::virtio_blk::set_spin_budget(n);
            let _ = write!(out, r#"{{"ok":true,"prev_spin":{},"spin":{}}}"#, prev, n.max(1));
        }
        None => {
            out.push_str(r#"{"error":"virtio-wait-spin needs integer field 'n'"}"#);
        }
    }
}

fn op_virtio_wait_reset(out: &mut String) {
    crate::drivers::virtio_blk::wait_hist_reset();
    out.push_str(r#"{"ok":true,"reset":true}"#);
}

// ── bell-stats ───────────────────────────────────────────────────────────────
//
// Dump the per-source `POLL_BELL` ring counters plus the
// bell-vs-resync wake classification.  Used by the firefox-test
// post-fix verification step (the demo-gate exit criterion is that
// `epoll_wait` returns on bell-ring rather than resync ≥ 90% of the
// time).  The output is one JSON object with:
//   sources: {<name>: <count>, ...}    one entry per PollBellSource
//   bell_wakes:    cumulative wakes attributed to a bell ring
//   resync_wakes:  cumulative wakes attributed to the resync floor
//   bell_ratio:    bell_wakes / (bell_wakes + resync_wakes) × 1000
//                  (integer per-mille so the JSON stays integer-only)
//   irq_wakes_deferred: interrupt-context wakes skipped on a held lock
//                  (`waitlist::irq_wakes_deferred`)
//   bell_irq_ring_deferrals: interrupt-context poll-bell ring attempts
//                  left pending on a held lock, per-tick retries included
//                  (`waitlist::bell_irq_ring_deferrals`; a subset of
//                  irq_wakes_deferred)
//   bell_thread_flushes: pending rings delivered by a thread-context
//                  flush rather than a later tick
//                  (`waitlist::bell_thread_flushes`)
//   bell_ring_pending: 1 while an interrupt-context ring awaits delivery
//   futex_stray_wakes: times a futex waiter was made runnable without a wake
//                  and before its deadline (`syscall::FUTEX_STRAY_WAKES`)

fn op_bell_stats(out: &mut String) {
    use core::fmt::Write;
    let (counts, bell_wakes, resync_wakes) = crate::ipc::waitlist::bell_stats();
    let total_wakes = bell_wakes.saturating_add(resync_wakes);
    let bell_ratio_permille = if total_wakes == 0 {
        0u64
    } else {
        // Integer per-mille — caller divides by 10 for percent.
        bell_wakes.saturating_mul(1000) / total_wakes
    };

    out.push_str(r#"{"sources":{"#);
    for (i, (name, count)) in crate::ipc::waitlist::BELL_SOURCE_NAMES
        .iter()
        .zip(counts.iter())
        .enumerate()
    {
        if i > 0 { out.push(','); }
        let _ = write!(out, r#""{}":{}"#, name, count);
    }
    let _ = write!(
        out,
        concat!(
            r#"}},"bell_wakes":{},"resync_wakes":{},"bell_ratio_permille":{},"irq_wakes_deferred":{},"#,
            r#""bell_irq_ring_deferrals":{},"bell_thread_flushes":{},"bell_ring_pending":{},"futex_stray_wakes":{}}}"#,
        ),
        bell_wakes, resync_wakes, bell_ratio_permille,
        crate::ipc::waitlist::irq_wakes_deferred(),
        crate::ipc::waitlist::bell_irq_ring_deferrals(),
        crate::ipc::waitlist::bell_thread_flushes(),
        crate::ipc::waitlist::deferred_ring_pending() as u8,
        crate::syscall::FUTEX_STRAY_WAKES.load(core::sync::atomic::Ordering::Relaxed),
    );
}
// ── optrace: W101 op-trace gap-end freeze trigger ─────────────────────────────
//
// Arms/queries the freeze trigger and drives the on-demand non-destructive
// frozen-ring dump.  All ops are additive JSON.  See syscall::ring::optrace.

/// `optrace-arm` — arm the gap-end trigger.  Optional `quiet_ms` / `grace_ms`
/// override the defaults (2000 / 500).
#[cfg(any(feature = "firefox-test-core", feature = "test-mode"))]
fn op_optrace_arm(req: &str, out: &mut String) {
    use core::fmt::Write;
    let quiet_ms = extract_field(req, "quiet_ms").and_then(|s| parse_u64(&s)).unwrap_or(2000);
    let grace_ms = extract_field(req, "grace_ms").and_then(|s| parse_u64(&s)).unwrap_or(500);
    crate::syscall::ring::optrace::arm(quiet_ms, grace_ms);
    let _ = write!(
        out,
        r#"{{"armed":true,"quiet_ms":{},"grace_ms":{}}}"#,
        quiet_ms, grace_ms
    );
}

#[cfg(any(feature = "firefox-test-core", feature = "test-mode"))]
fn op_optrace_disarm(out: &mut String) {
    crate::syscall::ring::optrace::disarm();
    out.push_str(r#"{"armed":false}"#);
}

#[cfg(any(feature = "firefox-test-core", feature = "test-mode"))]
fn op_optrace_freeze(out: &mut String) {
    crate::syscall::ring::optrace::freeze_now();
    let (_, _, _, _, freeze_at, frozen) = crate::syscall::ring::optrace::status();
    use core::fmt::Write;
    let _ = write!(out, r#"{{"frozen":{},"freeze_at_ns":{}}}"#, frozen, freeze_at);
}

#[cfg(any(feature = "firefox-test-core", feature = "test-mode"))]
fn op_optrace_unfreeze(out: &mut String) {
    crate::syscall::ring::optrace::unfreeze();
    out.push_str(r#"{"frozen":false,"freeze_at_ns":0}"#);
}

#[cfg(any(feature = "firefox-test-core", feature = "test-mode"))]
fn op_optrace_status(out: &mut String) {
    use core::fmt::Write;
    let (armed, quiet_ns, grace_ns, last_send_ns, freeze_at_ns, frozen) =
        crate::syscall::ring::optrace::status();
    let _ = write!(
        out,
        r#"{{"armed":{},"quiet_ms":{},"grace_ms":{},"last_tcp_send_ns":{},"freeze_at_ns":{},"frozen":{},"default_depth":{},"rings":["#,
        armed, quiet_ns / 1_000_000, grace_ns / 1_000_000,
        last_send_ns, freeze_at_ns, frozen,
        crate::syscall::ring::default_capacity()
    );
    for (i, (pid, cap, len)) in crate::syscall::ring::tracked_rings().iter().enumerate() {
        if i > 0 { out.push(','); }
        let _ = write!(out, r#"{{"pid":{},"cap":{},"len":{}}}"#, pid, cap, len);
    }
    out.push_str("]}");
}

/// `optrace-depth` — set per-pid ring depth for a capture.  With `pid`,
/// resize (and clear) that pid's ring; without, set the default for new
/// rings.  `depth` is required.
#[cfg(any(feature = "firefox-test-core", feature = "test-mode"))]
fn op_optrace_depth(req: &str, out: &mut String) {
    use core::fmt::Write;
    let depth = match extract_field(req, "depth").and_then(|s| parse_u64(&s)) {
        Some(d) if d >= 1 => d as usize,
        _ => { out.push_str(r#"{"error":"missing or bad 'depth' (>=1)"}"#); return; }
    };
    match extract_field(req, "pid").and_then(|s| parse_u64(&s)) {
        Some(pid) if pid != 0 => {
            let applied = crate::syscall::ring::resize_ring(pid, depth);
            if applied == 0 {
                let _ = write!(out, r#"{{"error":"pid {} not tracked"}}"#, pid);
            } else {
                let _ = write!(out, r#"{{"pid":{},"cap":{}}}"#, pid, applied);
            }
        }
        _ => {
            crate::syscall::ring::set_default_capacity(depth);
            let _ = write!(out, r#"{{"default_depth":{}}}"#, depth);
        }
    }
}

/// `scrings-dump` — non-destructively emit the frozen ring(s) to the COM1
/// serial log so the harness `scrings` parser can ingest them.  With `pid`,
/// just that pid; without, every tracked pid.
///
/// This is the SERIAL FALLBACK: it streams the whole ring over COM1 (~one
/// VM-exit per byte on the 16550 THR — complete but slow, minutes for a deep
/// ring), for use when the kdb channel is wedged.  The PREFERRED path for a
/// live capture is `scrings-page` (below), which pages the ring straight back
/// over kdb — fast, complete, and immune to the `[SC]` firehose that made the
/// previous guest-RAM-log-ring route (PR #695) unusable under `syscall-trace`.
#[cfg(any(feature = "firefox-test-core", feature = "test-mode"))]
fn op_scrings_dump(req: &str, out: &mut String) {
    use core::fmt::Write;
    match extract_field(req, "pid").and_then(|s| parse_u64(&s)) {
        Some(pid) if pid != 0 => {
            let entries = crate::syscall::ring::dump_for_pid(pid);
            let _ = write!(
                out,
                r#"{{"dumped":true,"pid":{},"entries":{},"route":"com1"}}"#,
                pid, entries
            );
        }
        _ => {
            let pids = crate::syscall::ring::dump_all_tracked();
            let _ = write!(
                out, r#"{{"dumped":true,"pids":{},"route":"com1"}}"#, pids
            );
        }
    }
}

/// `scrings-page` — return a bounded WINDOW of `pid`'s frozen ring directly in
/// the kdb response, for the fast harness dump path.  Request fields:
///   `pid`   (required) — the process whose frozen ring to page;
///   `from`  (default 0) — absolute chronological entry index to start at;
///   `count` (default 4096) — max entries this page (also capped by a byte
///           budget so the response stays under `MAX_RESP_BYTES`).
///
/// Response: `{"pid",​"from","emitted","next","total","eof","ns_now","lines"}`
/// where `lines` is the JSON-escaped `[SC-RING]`(+PATH/BYTES) block for the
/// window (no BEGIN/END frame — the host synthesises it once it has paged to
/// `eof`).  The host loops `from = next` until `eof`, i.e. the same offset-
/// cursor protocol the base64 PNG read (`read-png`) uses to stream a payload
/// larger than one response.  Firehose-immune (no shared ring) and capacity-
/// independent (each page is bounded), unlike the retired #695 log-ring route.
#[cfg(any(feature = "firefox-test-core", feature = "test-mode"))]
fn op_scrings_page(req: &str, out: &mut String) {
    use core::fmt::Write;
    let pid = extract_field(req, "pid").and_then(|s| parse_u64(&s)).unwrap_or(0);
    let from = extract_field(req, "from").and_then(|s| parse_u64(&s)).unwrap_or(0) as usize;
    let count = extract_field(req, "count").and_then(|s| parse_u64(&s))
        .unwrap_or(4096).max(1) as usize;

    // Keep the JSON-escaped `lines` block + envelope PROVABLY under
    // MAX_RESP_BYTES (kdb.rs hard-truncates a larger response, which would
    // corrupt the page).  `j_str` expands each byte by at most 2× here: the
    // block is printable ASCII plus `\n` line terminators, and any control
    // byte in a path is already rendered as an ASCII backslash escape by the
    // `{:?}` path formatter, so j_str never emits a 6-byte `\uXXXX`.  A 15 KiB
    // raw budget therefore escapes to <= 30 KiB, which with the ~150-byte
    // envelope stays inside the 32 KiB cap without any post-hoc drop/re-page.
    const PAGE_BYTE_BUDGET: usize = 15 * 1024;

    let mut block = String::new();
    let (emitted, total, ns_now) =
        crate::syscall::ring::page_for_pid(pid, from, count, PAGE_BYTE_BUDGET, &mut block);
    let next = from + emitted;
    let eof = next >= total;

    let _ = write!(
        out,
        r#"{{"pid":{},"from":{},"emitted":{},"next":{},"total":{},"eof":{},"ns_now":{},"lines":"#,
        pid, from, emitted, next, total, eof, ns_now
    );
    j_str(out, &block);
    out.push('}');
}

// ── compose-stats ─────────────────────────────────────────────────────────────
//
// Reports the rate-gated compositor's blit-vs-skip split: how many
// `compose_if_due` calls actually issued a full-screen framebuffer-MMIO blit
// versus how many the rate/damage gate cheaply skipped.  `gate_ratio_permille`
// is blitted/(blitted+skipped) — a low value means the spin-rate BSP loop is
// being correctly throttled (the MMIO VM-exit reduction this gate buys).
fn op_compose_stats(out: &mut String) {
    use core::fmt::Write;
    let (blitted, skipped) = crate::gui::compositor::compose_gate_stats();
    let total = blitted.saturating_add(skipped);
    let gate_ratio_permille = if total == 0 { 0u64 } else { blitted.saturating_mul(1000) / total };
    // Damage-region compositing throughput: per-frame µs, VRAM bytes moved, and
    // dirty-pixel area — cumulative + last-frame.  avg_* let a single boot
    // quantify the before/after win (idle/spinner frames drop to a tiny dirty
    // area + µs once the page settles).
    let (frames, us_total, bytes_total, dirty_px_total, last_us, last_bytes, last_dirty_px) =
        crate::gui::compositor::compose_timing_stats();
    let avg_us = if frames == 0 { 0 } else { us_total / frames };
    let avg_bytes = if frames == 0 { 0 } else { bytes_total / frames };
    let avg_dirty_px = if frames == 0 { 0 } else { dirty_px_total / frames };
    let _ = write!(
        out,
        r#"{{"blitted":{},"skipped":{},"total_calls":{},"gate_ratio_permille":{},"#,
        blitted, skipped, total, gate_ratio_permille
    );
    let _ = write!(
        out,
        r#""frames":{},"avg_us":{},"avg_bytes":{},"avg_dirty_px":{},"#,
        frames, avg_us, avg_bytes, avg_dirty_px
    );
    let _ = write!(
        out,
        r#""last_us":{},"last_bytes":{},"last_dirty_px":{},"us_total":{},"bytes_total":{}}}"#,
        last_us, last_bytes, last_dirty_px, us_total, bytes_total
    );
}
// ── mouse-state ─────────────────────────────────────────────────────────────
//
// Per-link evidence for the PS/2 mouse → input-pump → X11-pointer chain.
//   irq12_count    : IRQ12 (vector 44) fires recorded by perf — proves the
//                    QEMU PS/2 device → IOAPIC → ISR link is live.
//   initialized    : mouse::init completed (data reporting enabled).
//   x,y,buttons    : decoded pointer state from mouse.rs — advances iff
//                    handle_irq successfully assembled+decoded packets.
//   x11_*          : whether the X11 server would deliver MotionNotify to its
//                    focused window (focus_selects_motion=false ⇒ events are
//                    dropped at the server even though the sprite tracks).
fn op_mouse_state(out: &mut String) {
    use core::fmt::Write;
    let irq12 = crate::perf::interrupt_count(44);
    let irq1 = crate::perf::interrupt_count(33);
    let (mx, my) = crate::drivers::mouse::position();
    let buttons = crate::drivers::mouse::buttons();
    let initialized = crate::drivers::mouse::is_initialized();
    // CCB is best-effort: None when a device byte is in flight (see read_ccb).
    let ccb = crate::drivers::mouse::read_ccb();
    let ccb_val = ccb.map(|c| c as i32).unwrap_or(-1);
    let mouse_irq_enabled = ccb.map(|c| c & 0x02 != 0).unwrap_or(false); // CCB bit 1
    let mouse_clock_on = ccb.map(|c| c & 0x20 == 0).unwrap_or(false);    // bit 5 clear = clock on
    let (x11_init, x11_clients, x11_focus, x11_motion) =
        crate::x11::debug_pointer_state();
    let _ = write!(
        out,
        r#"{{"irq12_count":{},"irq1_count":{},"initialized":{},"x":{},"y":{},"buttons":{},"ccb":{},"mouse_irq_enabled":{},"mouse_clock_on":{},"#,
        irq12, irq1, initialized, mx, my, buttons, ccb_val, mouse_irq_enabled, mouse_clock_on
    );
    let _ = write!(
        out,
        r#""x11_initialized":{},"x11_clients":{},"x11_focus_window":{},"x11_focus_selects_motion":{}}}"#,
        x11_init, x11_clients, x11_focus, x11_motion
    );
}
// ── x11-windows ───────────────────────────────────────────────────────────────
//
// Live X11 window/compositor-surface introspection.  Reports, per window:
// geometry, mapped state, the allocated pixel-buffer length, and the count of
// non-zero (painted) pixels in the server-side source-of-truth buffer.  The
// dispositive (b) paint-never-produced vs (c) present-dropped probe for the
// large content surface (a mapped content window with nonzero==0 means the
// client never wrote into the server buffer; nonzero>0 with a blank screen
// means the compositor blit dropped it).
fn op_x11_windows(out: &mut String) {
    use core::fmt::Write;
    let wins = crate::x11::window_debug_summary();
    out.push_str(r#"{"windows":["#);
    for (i, w) in wins.iter().enumerate() {
        if i > 0 { out.push(','); }
        // win/parent are emitted as quoted hex strings so the object is valid
        // JSON (a bare 0x… literal is not JSON-parseable).
        let _ = write!(
            out,
            r#"{{"fd":{},"win":"{:#x}","parent":"{:#x}","mapped":{},"w":{},"h":{},"abs_x":{},"abs_y":{},"pixels_len":{},"nonzero":{},"chrome_colored":{},"content_colored":{},"content_white":{}}}"#,
            w.fd, w.win_id, w.parent, w.mapped, w.width, w.height,
            w.abs_x, w.abs_y, w.pixels_len, w.nonzero,
            w.chrome_colored, w.content_colored, w.content_white
        );
    }
    let _ = write!(out, r#"],"count":{}}}"#, wins.len());
}

// ── cache-aliasing ────────────────────────────────────────────────────────────
//
// W215 H3a diagnostic: dump the two new counters that instrument the
// "writer into cache frame" axis.
//
// Output (firefox-test builds):
//   {
//     "pfh_writable_alias_cache":      N,   -- writable installs aliasing a cache frame
//     "sys_mmap_shared_write_filebacked": M, -- MAP_SHARED|PROT_WRITE filebacked mmaps
//   }
//
// Disambiguation per W215_H3_CACHE_HIT_COW_2026-05-16.md §188-196:
//   sys_mmap_shared_write_filebacked > 0 AND inode matches libxul  → H3a confirmed (mmap path)
//   pfh_writable_alias_cache > 0 AND key mismatch with installer   → H3a confirmed (PFH path)
//   both == 0 AND W215 still fires                                  → H3a dead; escalate to H3b
//   pfh_writable_alias_cache > 0 but key matches installer          → NULL; re-frame

fn op_cache_aliasing(out: &mut String) {
    #[cfg(feature = "firefox-test-core")]
    {
        use core::fmt::Write;
        let pfh_alias = crate::arch::x86_64::idt::pfh_writable_alias_cache_count();
        let mmap_sw   = crate::syscall::sys_mmap_shared_write_filebacked_count();
        out.push('{');
        let _ = write!(out, r#""pfh_writable_alias_cache":{},"sys_mmap_shared_write_filebacked":{}"#,
            pfh_alias, mmap_sw);
        out.push('}');
    }
    #[cfg(not(feature = "firefox-test-core"))]
    {
        out.push_str(r#"{"error":"cache-aliasing requires firefox-test feature"}"#);
    }
}

// ── cache-lookup ──────────────────────────────────────────────────────────────
//
// W215 in-place-writer localization helper.  Given a page-cache key
// (mount, inode, page-aligned file offset) resolve the CURRENT backing
// physical frame, derive the kernel direct-map (physmap) virtual address
// (PHYS_OFF + phys, where PHYS_OFF = 0xFFFF_8000_0000_0000 — the same
// higher-half identity map the cache/pmm zeroing paths write through), and
// return a 16-byte content sample read from that physmap VA.
//
// Purpose: a GDB Z2 hardware write-watchpoint is a *linear-address* watch.
// To catch the in-place corruptor of a live file-backed cache frame, the
// caller must arm the watch on the kernel physmap VA of the CURRENT frame
// (the frame's phys is per-boot and not known statically).  This op turns
// the static, byte-proven cache key into the live (phys, kernel-VA, sample)
// triple, so the caller can (a) confirm the frame holds REAL content (not
// yet corrupted), then (b) arm `watch-set` on the returned kernel-VA and
// resume — the next write through that VA is the corruptor.
//
// Request fields: "mount" (usize), "inode" (u64), "off" (u64, page-aligned
// file offset).  All accept 0x-hex or decimal.  Read-only; no feature gate
// (cache::lookup is always present).  Per Intel SDM Vol. 3A §4.10.5 the
// direct map and the user PTE alias the same physical frame, so a write
// through either VA mutates this content — but only a write through the
// watched linear address fires the DR.
fn op_cache_lookup(req: &str, out: &mut String) {
    use core::fmt::Write;
    const PHYS_OFF: u64 = 0xFFFF_8000_0000_0000;
    let mount = match extract_field(req, "mount").and_then(|s| parse_u64(&s)) {
        Some(m) => m as usize,
        None => { out.push_str(r#"{"error":"missing 'mount'"}"#); return; }
    };
    let inode = match extract_field(req, "inode").and_then(|s| parse_u64(&s)) {
        Some(i) => i,
        None => { out.push_str(r#"{"error":"missing 'inode'"}"#); return; }
    };
    let off = match extract_field(req, "off").and_then(|s| parse_u64(&s)) {
        Some(o) => o & !0xFFF,
        None => { out.push_str(r#"{"error":"missing 'off'"}"#); return; }
    };
    let phys = match crate::mm::cache::lookup(mount, inode, off) {
        Some(p) => p,
        None => {
            out.push('{');
            j_kv(out, "mount", &alloc::format!("{}", mount));
            j_str(out, "inode"); out.push(':'); j_hex(out, inode); out.push(',');
            j_str(out, "off"); out.push(':'); j_hex(out, off); out.push(',');
            j_kv_str(out, "resident", "false");
            j_trim_comma(out);
            out.push('}');
            return;
        }
    };
    let kva = PHYS_OFF + phys;
    // Sample 16 bytes from the physmap VA (the frame is RAM, always mapped).
    let mut hex = String::with_capacity(32);
    for i in 0..16u64 {
        let b = unsafe { core::ptr::read_volatile((kva + i) as *const u8) };
        let _ = write!(hex, "{:02x}", b);
    }
    out.push('{');
    j_kv(out, "mount", &alloc::format!("{}", mount));
    j_str(out, "inode"); out.push(':'); j_hex(out, inode); out.push(',');
    j_str(out, "off"); out.push(':'); j_hex(out, off); out.push(',');
    j_kv_str(out, "resident", "true");
    j_str(out, "phys"); out.push(':'); j_hex(out, phys); out.push(',');
    j_str(out, "kernel_va"); out.push(':'); j_hex(out, kva); out.push(',');
    j_kv_str(out, "sample16", &hex);
    j_trim_comma(out);
    out.push('}');
}

// ── fault-cache-keys ──────────────────────────────────────────────────────────
//
// W215 action-(C) diagnostic: dump the three FAULT/CACHE-KEY bucket counters
// that classify each FAULT/PHYS event by the corrupted frame's cache state.
//
// Bucket A — same-key in-place corruption: frame still in cache under the
//   correct (mount,inode,page_offset) key; content corrupted by a writer with
//   direct physmap or MAP_SHARED+RW access.  Next dispatch: kernel physmap /
//   same-inode SHARED+RW user-PTE audit.
//
// Bucket B — cross-key aliased: frame in cache under a *different* key; a
//   second cache::insert raced the PFH install and evicted + reused the frame.
//   Next dispatch: cache::insert / cache::lookup_and_acquire phys-collision audit.
//
// Bucket C — not in cache (post-evict stale PTE): cache evicted the frame
//   but the PTE was not shot down; PMM may have recycled the frame.  Next
//   dispatch: VMA-shootdown-on-evict audit.
//
// clean_userspace_access_fault — the RIP frame's cache key matched its phys,
//   but the fault (CR2) does NOT implicate that frame: an ordinary userspace
//   NULL-deref or a fault against a different page.  NOT cache corruption; the
//   code page is well-formed.  These were previously mis-counted as bucket-A
//   (Intel SDM Vol. 3A §4.7 — CR2 names the faulting linear address).
//
// Requires: --features firefox-test,kdb.
// Returns zero for all buckets before any W215-cluster fault fires (idle state).

fn op_fault_cache_keys(out: &mut String) {
    #[cfg(feature = "firefox-test-core")]
    {
        use core::fmt::Write;
        let (a, b, c, clean) = crate::signal::fault_cache_key_bucket_counts();
        out.push('{');
        let _ = write!(out,
            r#""bucket_a_same_key_inplace":{a},"bucket_b_cross_key_aliased":{b},"bucket_c_post_evict_stale_pte":{c},"clean_userspace_access_fault":{clean}"#,
        );
        out.push('}');
    }
    #[cfg(not(feature = "firefox-test-core"))]
    {
        out.push_str(r#"{"error":"fault-cache-keys requires firefox-test feature"}"#);
    }
}

// ── w215-cache-residency ────────────────────────────────────────────────────
//
// W215 axis-B per-writer cache-residency probe readout.  Each counter
// represents one instrumented kernel writer; the value is the number of
// times that writer attempted to write into a user buffer whose backing
// physical frame was at that moment resident in the page cache (i.e. a
// W215 bucket-A in-place corruption opportunity, per Intel SDM Vol. 3A
// §4.10.5 page-content coherence semantics).
//
// Decision matrix:
//   - exactly one counter > 0  → that writer is the W215 trigger
//   - multiple counters > 0    → multi-writer class; need copy_to_user
//   - all counters = 0         → axis B is wrong; pivot to PHYS_OFF
//                                kernel-internal writers
//
// The first hit per writer also emits a `[H_W/<name>]` serial line with
// pid/vaddr/phys/key for provenance.  Requires --features firefox-test.

fn op_w215_cache_residency(out: &mut String) {
    #[cfg(feature = "firefox-test-core")]
    {
        use core::fmt::Write;
        out.push('{');
        let counts = crate::mm::w215_diag::counts();
        for (i, (name, val)) in counts.iter().enumerate() {
            if i > 0 { out.push(','); }
            let _ = write!(out, r#""{name}":{val}"#);
        }
        out.push('}');
    }
    #[cfg(not(feature = "firefox-test-core"))]
    {
        out.push_str(r#"{"error":"w215-cache-residency requires firefox-test feature"}"#);
    }
}

// ── tlb-stats ────────────────────────────────────────────────────────────────
//
// Unified TLB shootdown + PMM recent-free diagnostic readout.
//
// Exposes the six counters used by the W215 H1 and H2 investigations:
//
//   H1 counters (always-present paths — not currently in tlb.rs but kept here
//   as zero placeholders for unified harness output):
//     cache_audit_orphan        [cache::audit_invariant: orphaned rc=0 cache entry]
//     pmm_alloc_nonzero_rc      [pmm::alloc_page: frame handed out at rc>0]
//     refcount_set_over_nonzero [page_ref_set called on frame already live]
//
//   H2 counters (firefox-test gated):
//     shootdown_clean_ack_late  [shootdown declared clean, handler not yet done]
//     shootdown_unclean_total   [shootdown returned false → quarantine]
//     pmm_alloc_recent_free     [frame re-allocated within RECENT_FREE_WINDOW]
//
//   Plus existing TLB transport stats:
//     shootdowns_sent, ipis_sent, ack_timeouts, shootdowns_handled,
//     quarantine_deferred, quarantine_released, quarantine_depth,
//     quarantine_tick_deferred, quarantine_overflow_drained,
//     quarantine_overflow_freed.
//
// Output: single flat JSON object; all fields present in every build (H2 fields
// read as 0 when the feature is absent so the harness needs no per-build logic).

// ── w215-diag ────────────────────────────────────────────────────────────────
//
// W215 two-arm diagnostic readout.  Returns:
//   { window_race, install_race, prov_ring_overflow,
//     top_traced: [[phys, count], ...] }
//
// window_race > 0   → PREINS Arm-2 axis A confirmed at the cache-op layer.
// install_race > 0  → PREINS Arm-2 axis A confirmed at the PFH install layer.
// prov_ring_overflow > 0 (small) → some buckets are hotter than 16 entries;
//                                  acceptable.  Large → bucket sizing wrong.
//
// Requires: --features firefox-test.

fn op_w215_diag(out: &mut String) {
    #[cfg(feature = "firefox-test-core")]
    {
        use core::fmt::Write;
        let window_race = crate::mm::w215_diag::window_race_count();
        let install_race = crate::mm::w215_diag::install_race_count();
        let overflow = crate::mm::w215_diag::prov_ring_overflow_count();
        let mut top: [(u64, u32); 5] = [(0, 0); 5];
        let n = crate::mm::w215_diag::top_traced_physes(&mut top);
        out.push('{');
        let _ = write!(out,
            r#""window_race":{window_race},"install_race":{install_race},"prov_ring_overflow":{overflow}"#,
        );
        let _ = write!(out, r#","top_traced":["#);
        for i in 0..n {
            if i != 0 { out.push(','); }
            let _ = write!(out, r#"[{},{}]"#, top[i].0, top[i].1);
        }
        out.push(']');
        out.push('}');
    }
    #[cfg(not(feature = "firefox-test-core"))]
    {
        out.push_str(r#"{"error":"w215-diag requires firefox-test feature"}"#);
    }
}

// ── arm-phys ─────────────────────────────────────────────────────────────────
//
// Manually arm a write-only hardware watchpoint on a specific physical
// address, bypassing the cache::insert pre-arm key filter.  Used when the
// CRC walker has identified a corrupted phys (W215 saga) and the caller
// wants to catch the next write to it irrespective of cache-key heuristics.
//
// Request:   {"op":"arm-phys","phys":"0x29d91000"}   (hex or decimal)
// Response:  {"armed":true,"slot":N}                       on success
//            {"armed":false,"error":"<reason>"}            otherwise
//
// Reasons: "not_aligned" (phys not 4 KiB-aligned),
//          "out_of_range" (phys >= installed RAM top),
//          "pool_exhausted" (all four DR slots busy),
//          "missing_phys" (no phys field in request),
//          "bad_phys" (phys field not parseable as u64),
//          "requires_w215_diag" (kernel built without --features w215-diag).
//
// Requires: --features w215-diag.

fn op_arm_phys(req: &str, out: &mut String) {
    #[cfg(feature = "w215-diag")]
    {
        use core::fmt::Write;
        let phys_str = match extract_field(req, "phys") {
            Some(v) => v,
            None => {
                out.push_str(r#"{"armed":false,"error":"missing_phys"}"#);
                return;
            }
        };
        let phys = match parse_u64(&phys_str) {
            Some(v) => v,
            None => {
                out.push_str(r#"{"armed":false,"error":"bad_phys"}"#);
                return;
            }
        };
        use crate::arch::x86_64::debug_reg::{arm_phys_watchpoint, ArmPhysResult};
        match arm_phys_watchpoint(phys) {
            ArmPhysResult::Armed(slot) => {
                let _ = write!(
                    out,
                    r#"{{"armed":true,"slot":{},"phys":"{:#x}"}}"#,
                    slot, phys,
                );
            }
            ArmPhysResult::NotAligned => {
                out.push_str(r#"{"armed":false,"error":"not_aligned"}"#);
            }
            ArmPhysResult::OutOfRange => {
                out.push_str(r#"{"armed":false,"error":"out_of_range"}"#);
            }
            ArmPhysResult::PoolExhausted => {
                out.push_str(r#"{"armed":false,"error":"pool_exhausted"}"#);
            }
        }
    }
    #[cfg(not(feature = "w215-diag"))]
    {
        let _ = req;
        out.push_str(r#"{"armed":false,"error":"requires_w215_diag"}"#);
    }
}

// ── cpu-state ───────────────────────────────────────────────────────────────
//
// Per-CPU scheduler/timer survey for diagnosing SMP imbalance — specifically
// "de-facto single core" symptoms where one CPU carries all scheduled load and
// the other idles.  For each online CPU it reports:
//
//   * `timer_isr`       — cumulative LAPIC timer-ISR entries on that CPU.  A
//                         frozen/near-zero count vs a peer means that CPU's
//                         periodic timer is not delivering (timer-dead).
//   * `current_tid`/`current_pid` — what is running on that CPU right now.
//   * `watchdog`        — ticks since that CPU last context-switched (high ⇒
//                         CPU-bound or wedged; low ⇒ switching regularly).
//   * `nr_running`      — depth of that CPU's per-CPU runqueue mirror.
//
// Plus a `tid0` block describing the BSP poll reactor (the latency-critical
// net/x11/compositor thread): its `last_cpu`, `affinity`, `mirror_slot` (which
// runqueue it is enqueued on) and `state`.  Together these distinguish
// "cpu0 timer dead" (timer_isr frozen on cpu0) from "reactor steered to cpu1"
// (cpu0 timer alive but tid0.mirror_slot pinned to cpu1).
fn op_cpu_state(out: &mut String) {
    use core::fmt::Write;
    use crate::arch::x86_64::apic::MAX_CPUS;

    let ncpus = (crate::arch::x86_64::apic::cpu_count() as usize).min(MAX_CPUS);
    let tick = crate::arch::x86_64::irq::get_ticks();

    let timer_mode = if crate::arch::x86_64::apic::tsc_deadline_mode() {
        "tsc-deadline"
    } else {
        "periodic"
    };
    out.push('{');
    let _ = write!(
        out,
        r#""tick":{},"ncpus":{},"timer_mode":"{}","cpus":["#,
        tick, ncpus, timer_mode);
    for cpu in 0..ncpus {
        if cpu > 0 { out.push(','); }
        let timer = crate::arch::x86_64::irq::TIMER_ISR_PER_CPU[cpu]
            .load(core::sync::atomic::Ordering::Relaxed);
        let cur_tid = crate::proc::current_tid_on_cpu(cpu);
        let cur_pid = crate::proc::current_pid_on_cpu(cpu);
        let wd = crate::arch::x86_64::irq::watchdog_counter(cpu);
        let nr = crate::sched::percpu::rq_nr_running(cpu);
        let dead = crate::arch::x86_64::irq::cpu_timer_dead(cpu);
        // Per-CPU runqueue contents (the task#13 work-steal regression lens):
        // the actual TIDs enqueued on this CPU's runqueue, priority-ordered.
        // Makes a thread stranded on a stalled/dead-timer CPU's rq directly
        // visible, and lets a verifier watch a peer CPU drain those TIDs.
        let (rq_tids, rq_bitmap) = crate::sched::percpu::rq_snapshot(cpu, 64);
        let _ = write!(
            out,
            r#"{{"cpu":{},"timer_isr":{},"timer_dead":{},"current_tid":{},"current_pid":{},"watchdog":{},"nr_running":{},"rq_bitmap":{},"rq_tids":["#,
            cpu, timer, dead, cur_tid, cur_pid, wd, nr, rq_bitmap);
        for (i, t) in rq_tids.iter().enumerate() {
            if i > 0 { out.push(','); }
            let _ = write!(out, "{}", t);
        }
        out.push(']');
        // Control registers + per-CPU MSRs recorded at bring-up
        // (arch::x86_64::cpu_ctrl); "ctrl":null if this CPU never recorded.
        match crate::arch::x86_64::cpu_ctrl::snapshot(cpu) {
            Some(c) => {
                let _ = write!(
                    out,
                    r#","ctrl":{{"cr0":"{:#x}","cr4":"{:#x}","efer":"{:#x}","xcr0":"{:#x}","msrs_valid":{},"star":"{:#x}","lstar":"{:#x}","fmask":"{:#x}","tsc_aux":"{:#x}","pat":"{:#x}"}}"#,
                    c.cr0, c.cr4, c.efer, c.xcr0, c.msrs_valid, c.star, c.lstar, c.fmask, c.tsc_aux, c.pat);
            }
            None => out.push_str(r#","ctrl":null"#),
        }
        out.push('}');
    }
    out.push(']');

    // Self-heal telemetry: sibling timer-wake IPIs sent/received + per-CPU LAPIC
    // re-arms.  Non-zero `wake_ipi_sent` under SMP = the dead-sibling-LAPIC
    // self-heal is driving the cross-CPU poke.
    let _ = write!(
        out,
        r#","wake_ipi_sent":{},"wake_ipi_received":{},"percpu_timer_rearm":{},"steal_count":{}"#,
        crate::arch::x86_64::irq::timer_wake_ipi_sent(),
        crate::arch::x86_64::irq::timer_wake_ipi_received(),
        crate::arch::x86_64::irq::percpu_timer_rearm_count(),
        crate::sched::percpu::steal_count());

    // TID-0 (BSP poll reactor) placement.  Best-effort under a brief try_lock;
    // emit a `busy` marker rather than block the kdb listener if THREAD_TABLE
    // is held by an in-flight syscall.
    match try_lock_brief(&THREAD_TABLE) {
        Some(tt) => {
            if let Some(t) = tt.iter().find(|t| t.tid == 0) {
                let aff = match t.cpu_affinity {
                    Some(a) => a as i32,
                    None => -1,
                };
                let (ms_cpu, ms_prio): (i32, i32) = match t.mirror_slot {
                    Some((c, p)) => (c as i32, p as i32),
                    None => (-1, -1),
                };
                let _ = write!(
                    out,
                    r#","tid0":{{"last_cpu":{},"affinity":{},"mirror_cpu":{},"mirror_prio":{},"state":"{:?}","priority":{}}}"#,
                    t.last_cpu, aff, ms_cpu, ms_prio, t.state, t.priority);
            } else {
                out.push_str(r#","tid0":null"#);
            }
        }
        None => {
            out.push_str(r#","tid0":"THREAD_TABLE held""#);
        }
    }

    // ── Full per-thread state dump (task#13 work-steal regression lens) ──
    // For every thread: tid, pid, state, last_cpu, cpu_affinity, mirror_slot
    // (which per-CPU runqueue it is enqueued on, or -1), priority, wake_tick,
    // ctx_rsp_valid.  The decisive datum for the stranding hazard: a thread
    // that is Ready with `mcpu` pointing at a stalled/dead-timer CPU is
    // stranded-Ready-on-wrong-rq; after the work-steal fix a verifier sees a
    // peer CPU re-home (`mcpu` flips) and run it.  Bounded by MAX_RESP_BYTES
    // truncation; best-effort under a brief try_lock.
    match try_lock_brief(&THREAD_TABLE) {
        Some(tt) => {
            out.push_str(r#","threads":["#);
            for (i, t) in tt.iter().enumerate() {
                if i > 0 { out.push(','); }
                let aff = match t.cpu_affinity { Some(a) => a as i32, None => -1 };
                let (ms_cpu, ms_prio): (i32, i32) = match t.mirror_slot {
                    Some((c, p)) => (c as i32, p as i32),
                    None => (-1, -1),
                };
                let crv = t.ctx_rsp_valid.load(core::sync::atomic::Ordering::Relaxed);
                let _ = write!(
                    out,
                    r#"{{"tid":{},"pid":{},"st":"{:?}","lcpu":{},"aff":{},"mcpu":{},"mprio":{},"prio":{},"wt":{},"crv":{},"rst":{}}}"#,
                    t.tid, t.pid, t.state, t.last_cpu, aff, ms_cpu, ms_prio,
                    t.priority, t.wake_tick, crv as u8, t.ready_since_tick);
            }
            out.push(']');
        }
        None => {
            out.push_str(r#","threads":"THREAD_TABLE held""#);
        }
    }

    // ── Scheduler-liveness + candidate-gate skip population ──────────────────
    // `maintain_passes` and `ctx_switches` advance once per picker pass / real
    // context switch; a reader sampling them twice across a STARVE window can
    // tell whether `schedule()` is running (H3: gate/stamp artifact) or frozen
    // (H2: a monopolising in-kernel path).  `force_total` is the cumulative
    // anti-starvation force-select count.  `gate_skips` (feature `sched-gate-
    // stats`) is the population of Ready threads skipped by each candidate gate.
    // `benign_current_defers` / `double_dispatch_defers` are the #673 on-CPU
    // interlock split (see `sched::defer_if_live_on_other_cpu`): the former
    // counts refusals because a candidate is another CPU's *current* thread
    // (benign steady-state), the latter the genuine switch-OUT on-stack window.
    // At an interlock livelock a reader can tell which condition is firing —
    // a climbing `benign_current` with a flat `double_dispatch` means a peer
    // CPU is wedged holding the candidate as current (downstream), whereas a
    // climbing `double_dispatch` is a genuine on-stack-flag-stuck interlock bug.
    let _ = write!(
        out,
        r#","sched":{{"maintain_passes":{},"ctx_switches":{},"force_total":{},"benign_current_defers":{},"double_dispatch_defers":{}"#,
        crate::sched::percpu::maintain_passes(),
        crate::perf::context_switches(),
        crate::sched::starve_force_count(),
        crate::sched::benign_current_defers(),
        crate::sched::double_dispatch_defers(),
    );
    #[cfg(feature = "sched-gate-stats")]
    {
        let (ctx_rsp, aff, mirror, self_resume) = crate::sched::gate_stats::snapshot();
        let _ = write!(
            out,
            r#","gate_skips":{{"ctx_rsp_invalid":{},"affinity":{},"mirror":{},"self_resume_ready":{}}}"#,
            ctx_rsp, aff, mirror, self_resume);
    }
    out.push('}');

    out.push('}');
}

fn op_tlb_stats(out: &mut String) {
    use core::fmt::Write;

    let s = crate::mm::tlb::stats();
    let pmm_recent = crate::mm::pmm::pmm_alloc_recent_free_count();

    out.push('{');
    // ── TLB transport counters ─────────────────────────────────────────────
    let _ = write!(out, r#""shootdowns_sent":{},"#,    s.shootdowns_sent);
    let _ = write!(out, r#""ipis_sent":{},"#,           s.ipis_sent);
    let _ = write!(out, r#""ack_timeouts":{},"#,        s.ack_timeouts);
    let _ = write!(out, r#""shootdowns_handled":{},"#,  s.shootdowns_handled);
    let _ = write!(out, r#""quarantine_deferred":{},"#, s.quarantine_deferred);
    let _ = write!(out, r#""quarantine_released":{},"#, s.quarantine_released);
    let _ = write!(out, r#""quarantine_depth":{},"#,   s.quarantine_depth);
    let _ = write!(out, r#""quarantine_tick_deferred":{},"#,    s.quarantine_tick_deferred);
    let _ = write!(out, r#""quarantine_overflow_drained":{},"#, s.quarantine_overflow_drained);
    let _ = write!(out, r#""quarantine_overflow_freed":{},"#,   s.quarantine_overflow_freed);
    // ── H2 diagnostic counters ─────────────────────────────────────────────
    let _ = write!(out, r#""shootdown_clean_ack_late":{},"#, s.clean_ack_late);
    let _ = write!(out, r#""shootdown_unclean_total":{},"#,  s.unclean_total);
    // ── Deferred force-flush (timeout self-healing) ────────────────────────
    let _ = write!(out, r#""force_flush_posted":{},"#,    s.force_flush_posted);
    let _ = write!(out, r#""force_flush_serviced":{},"#,  s.force_flush_serviced);
    let _ = write!(out, r#""pmm_alloc_recent_free":{}"#,     pmm_recent);
    out.push('}');
}

// ── uaccess-stats ─────────────────────────────────────────────────────────────
//
// Fault-recoverable user access (arch::x86_64::uaccess): lets a workload run
// tell "the path never fired" from "it fired and recovered".
fn op_uaccess_stats(out: &mut String) {
    use core::fmt::Write;
    let (redirects, resolved, retries, range_rejects) = crate::arch::x86_64::uaccess::stats();
    let _ = write!(out, r#"{{"redirects":{},"resolved":{},"retries":{},"range_rejects":{}}}"#,
        redirects, resolved, retries, range_rejects);
}

// ── heap-stats ────────────────────────────────────────────────────────────────
//
// Snapshots the kernel-heap allocator plus the few growable collections
// that have been observed to leak over a long firefox-test soak.  The
// heap-guard panic at `HEAP_START + HEAP_SIZE` (idt.rs page-fault
// handler) is, by definition, a slow-leak class — this op makes the
// rate visible so a sampling caller can identify which collection is
// climbing linearly with wall-clock.
//
// Output shape (JSON):
//   {
//     "heap": { "current_bytes":N, "peak_bytes":N, "alloc_count":N,
//               "free_count":N, "alloc_bytes":N, "free_bytes":N,
//               "total_bytes":N, "allocator_used":N, "allocator_free":N,
//               "high_water_bytes":N, "pressure_threshold_bytes":N,
//               "pressure_warned":bool },
//     "collections": {
//       "process_table": N | -1,
//       "thread_table":  N | -1,
//       "page_cache":    N,
//       "page_cache_dirty": N,
//       "tlb_quarantine":   N,
//       "tcp_connections":  N | -1
//     },
//     "pmm": { "total_pages":N|-1, "reserved_pages":N|-1, "used_pages":N|-1,
//              "free_pages":N|-1, "bitmap_free_pages":N|-1,
//              "drift_pages":N|null, "free_mib":N|-1, "exhausted_total":N,
//              "double_free_refused":N },
//     "uptime_ticks": N
//   }
//
// The `pmm` block answers a question the heap block cannot: the kernel heap
// is carved out of a statically reserved physical span, so heap occupancy
// says nothing about how close the machine is to running out of *frames*.
// `bitmap_free_pages` is what `alloc_page` will actually find; `drift_pages`
// cross-checks the counters against it and must be 0.
//
// Collection probes that cannot acquire their lock within the brief
// try-lock window emit `-1` so the caller distinguishes "no data this
// sample" from a genuine zero.  Every probe uses a budget of ~few
// microseconds so this op never blocks the kdb pump thread.
//
// `drift_pages` is the one exception, and emits `null` instead: every other
// field is a count and cannot be negative, but drift is a signed difference
// (`counter_free - bitmap_free`) for which `-1` is a legal reading — the
// counters sitting one page below the bitmap, i.e. exactly the small-magnitude
// drift a slow leak produces first.  A `-1` sentinel there would be
// indistinguishable from that measurement.
//
// Public spec citations:
//   - POSIX 1003.1-2024 process model — process / thread table sizing.
//   - Intel SDM Vol. 3A §4.10.4 — TLB quarantine semantics this op
//     surfaces depth for.
fn op_heap_stats(out: &mut String) {
    use core::fmt::Write;

    // ── Allocator-level totals ─────────────────────────────────────────────
    let (h_total, h_alloc, h_free) = crate::mm::heap::stats();
    let (h_allocs, h_frees, h_alloc_b, h_free_b, h_cur, h_peak) =
        crate::perf::heap_alloc_stats();

    out.push('{');
    out.push_str(r#""heap":{"#);
    let _ = write!(out, r#""current_bytes":{},"#, h_cur);
    let _ = write!(out, r#""peak_bytes":{},"#, h_peak);
    let _ = write!(out, r#""alloc_count":{},"#, h_allocs);
    let _ = write!(out, r#""free_count":{},"#, h_frees);
    let _ = write!(out, r#""alloc_bytes":{},"#, h_alloc_b);
    let _ = write!(out, r#""free_bytes":{},"#, h_free_b);
    let _ = write!(out, r#""total_bytes":{},"#, h_total);
    let _ = write!(out, r#""allocator_used":{},"#, h_alloc);
    let _ = write!(out, r#""allocator_free":{},"#, h_free);
    // Block-accurate occupancy high-water for this boot, plus the capacity
    // fraction at which the one-shot `[HEAP] WARN` line fires.  `peak_bytes`
    // above is the running peak of *requested* bytes and therefore excludes
    // headers, alignment padding and un-split remainders; `high_water_bytes`
    // is the figure to size `HEAP_SIZE` against.
    let _ = write!(out, r#""high_water_bytes":{},"#,
        crate::mm::heap::high_water_bytes());
    let _ = write!(out, r#""pressure_threshold_bytes":{},"#,
        crate::mm::heap::pressure_threshold_bytes());
    let _ = write!(out, r#""pressure_warned":{}"#,
        crate::mm::heap::pressure_warned());
    out.push('}');

    // ── Per-collection sizes ───────────────────────────────────────────────
    out.push_str(r#","collections":{"#);

    let proc_n = match try_lock_brief(&PROCESS_TABLE) {
        Some(g) => g.len() as i64, None => -1,
    };
    let thr_n  = match try_lock_brief(&crate::proc::THREAD_TABLE) {
        Some(g) => g.len() as i64, None => -1,
    };
    let _ = write!(out, r#""process_table":{},"#, proc_n);
    let _ = write!(out, r#""thread_table":{},"#, thr_n);

    let (pc_total, pc_dirty) = crate::mm::cache::stats();
    let _ = write!(out, r#""page_cache":{},"#, pc_total);
    let _ = write!(out, r#""page_cache_dirty":{},"#, pc_dirty);
    let _ = write!(out, r#""tlb_quarantine":{},"#,
        crate::mm::tlb::stats().quarantine_depth);

    let tcp_n = match crate::net::tcp::connection_count() {
        Some(n) => n as i64, None => -1,
    };
    let _ = write!(out, r#""tcp_connections":{}"#, tcp_n);

    out.push('}');

    // ── Frame allocator ────────────────────────────────────────────────────
    // The kernel heap is carved out of a *statically reserved* physical span,
    // so heap occupancy alone cannot say whether the machine is close to
    // running out of frames.  `bitmap_free` is the decisive figure — it is
    // what `alloc_page` will actually find — and `drift` cross-checks the
    // counters against it (must be 0).
    out.push_str(r#","pmm":{"#);
    match crate::mm::pmm::accounting_snapshot_nonblocking() {
        Some(acct) => {
            let _ = write!(out, r#""total_pages":{},"#, acct.total);
            let _ = write!(out, r#""reserved_pages":{},"#, acct.reserved);
            let _ = write!(out, r#""used_pages":{},"#, acct.used);
            let _ = write!(out, r#""free_pages":{},"#, acct.counter_free);
            let _ = write!(out, r#""bitmap_free_pages":{},"#, acct.bitmap_free);
            let _ = write!(out, r#""drift_pages":{},"#, acct.drift());
            let _ = write!(out, r#""free_mib":{},"#, acct.counter_free * 4 / 1024);
        }
        // Same convention as the collection probes above: -1 means "no data
        // this sample", never a genuine zero — except for `drift_pages`, whose
        // whole range is legal, which reports the same condition as `null`.
        None => {
            let _ = write!(out, r#""total_pages":-1,"reserved_pages":-1,"#);
            let _ = write!(out, r#""used_pages":-1,"free_pages":-1,"#);
            let _ = write!(out, r#""bitmap_free_pages":-1,"drift_pages":null,"#);
            let _ = write!(out, r#""free_mib":-1,"#);
        }
    }
    let _ = write!(out, r#""exhausted_total":{},"#,
        crate::mm::pmm::exhausted_count());
    // Counter-only (no lock), so it is reported on every sample including the
    // contended one.  Any non-zero value is a caller that freed a frame whose
    // bitmap bit was already clear: the free was refused, so `drift_pages`
    // stays 0 and this is the only field that records it happened.
    let _ = write!(out, r#""double_free_refused":{}"#,
        crate::mm::pmm::pmm_free_already_free_count());
    out.push('}');

    // Uptime for caller-side rate computation.
    let _ = write!(out, r#","uptime_ticks":{}}}"#,
        crate::arch::x86_64::irq::get_ticks());
}

// ── oom-candidates ───────────────────────────────────────────────────────────
//
// Show the decision `mm::oom::invoke_oom_killer` WOULD make right now, without
// making it.  Every number and the verdict come from the production functions
// (`oom_score`, `mapped_pages`, `select_victim`), so this is the killer's own
// arithmetic on the live process table rather than a reimplementation of it.
//
// Why it exists: the killer only emits its `[OOM] killed` line when it
// actually fires, and the dominant production arrival — `alloc_page`
// exhaustion inside the `#PF` demand-fault handler — returns at
// `invoke_oom_killer`'s fast reject because that path already holds
// PROCESS_TABLE (see PR #751).  Selection is therefore not observable from a
// live pressure run through that path, and it needs to be: the whole point of
// scoring by resident pages is that `resident` and `mapped` differ, often by
// orders of magnitude, and only a loaded machine shows by how much.
//
// Output shape (JSON):
//   { "candidates": [ {"pid":N, "resident_pages":N|null, "resident_kib":N|null,
//                      "mapped_pages":N, "name":"..."} ],
//     "would_kill": N | null,
//     "untracked": N, "zero_resident": N,
//     "rss_slots_full": N, "rss_tracked": N, "rss_underflows": N,
//     "process_table": "read" | "contended" }
//
// `resident_pages` is null for an address space the resident-set table never
// tracked — reported as null rather than 0 because "not measured" and
// "measured empty" are different answers, and `select_victim` refuses both for
// different reasons.  Read-only: no process is signalled.
fn op_oom_candidates(out: &mut String) {
    use core::fmt::Write;

    let mut cands: alloc::vec::Vec<(crate::proc::Pid, crate::mm::oom::Candidate,
                                    alloc::string::String)> = alloc::vec::Vec::new();
    let table_state = match try_lock_brief(&PROCESS_TABLE) {
        Some(procs) => {
            for p in procs.iter() {
                // `is_eligible` and `score_process` are the killer's own
                // predicate and scorer, called rather than re-expressed: a
                // second copy here would be free to drift from the code this
                // op exists to report on, which is the failure mode that
                // motivated collapsing the killer's two scoring paths into
                // one in the first place.
                if !crate::mm::oom::is_eligible(p) {
                    continue;
                }
                let name_end = p.name.iter().position(|&b| b == 0).unwrap_or(p.name.len());
                let name = alloc::string::String::from_utf8_lossy(&p.name[..name_end])
                    .into_owned();
                cands.push((p.pid, crate::mm::oom::score_process(p), name));
            }
            "read"
        }
        None => "contended",
    };

    let only: alloc::vec::Vec<crate::mm::oom::Candidate> =
        cands.iter().map(|(_, c, _)| *c).collect();
    let would_kill = crate::mm::oom::select_victim(&only);
    let untracked = only.iter().filter(|c| c.score.is_none()).count();
    let zero_resident = only.iter().filter(|c| c.score == Some(0)).count();

    out.push_str(r#"{"candidates":["#);
    for (i, (_pid, c, name)) in cands.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('{');
        let _ = write!(out, r#""pid":{},"#, c.pid);
        match c.score {
            Some(r) => {
                let _ = write!(out, r#""resident_pages":{},"resident_kib":{},"#, r, r * 4);
            }
            None => {
                let _ = write!(out, r#""resident_pages":null,"resident_kib":null,"#);
            }
        }
        let _ = write!(out, r#""mapped_pages":{},"mapped_kib":{},"#, c.mapped, c.mapped * 4);
        let _ = write!(out, r#""name":"{}""#, name);
        out.push('}');
    }
    out.push(']');
    match would_kill {
        Some(pid) => { let _ = write!(out, r#","would_kill":{}"#, pid); }
        None => out.push_str(r#","would_kill":null"#),
    }
    let _ = write!(out, r#","untracked":{},"zero_resident":{},"#, untracked, zero_resident);
    let _ = write!(out, r#""rss_slots_full":{},"#, crate::mm::rss::attach_failures());
    let _ = write!(out, r#""rss_tracked":{},"#, crate::mm::rss::tracked_count());
    let _ = write!(out, r#""rss_underflows":{},"#, crate::mm::rss::underflow_count());
    let _ = write!(out, r#""oom_exhausted_total":{},"#, crate::mm::pmm::exhausted_count());
    let _ = write!(out, r#""oom_lock_giveups":{},"#, crate::mm::oom::lock_giveup_count());
    let _ = write!(out, r#""process_table":"{}"}}"#, table_state);
}

// ── proc-tree ────────────────────────────────────────────────────────────────
//
// Render a depth-first parent/child tree rooted at a chosen PID (default 1).
// Each node emits {pid, ppid, name, state, threads, exit_code, children:[]}.
// Cycles are guarded against by capping recursion depth and bounding the
// total number of emitted nodes; in a healthy system parent_pid forms a
// forest, but a corrupt table or a transient race during reparenting could
// otherwise loop forever.

const PROC_TREE_MAX_DEPTH: u32 = 64;
const PROC_TREE_MAX_NODES: usize = 4096;

fn op_proc_tree(req: &str, out: &mut String) {
    let root = extract_field(req, "pid").and_then(|s| parse_u64(&s)).unwrap_or(1);

    struct Node {
        pid: u64,
        ppid: u64,
        name: String,
        state: &'static str,
        threads: usize,
        exit_code: i32,
    }

    let nodes: Vec<Node> = match try_lock_brief(&PROCESS_TABLE) {
        Some(g) => g.iter().map(|p| Node {
            pid: p.pid,
            ppid: p.parent_pid,
            name: proc_name_string(&p.name),
            state: proc_state_str(p.state),
            threads: p.threads.len(),
            exit_code: p.exit_code,
        }).collect(),
        None => {
            out.push_str(r#"{"busy":"PROCESS_TABLE held","tree":null}"#);
            return;
        }
    };

    if !nodes.iter().any(|n| n.pid == root) {
        use core::fmt::Write;
        let _ = write!(out, r#"{{"error":"root pid {} not found","tree":null}}"#, root);
        return;
    }

    // Build pid → children index up front so render is O(1) per node
    // rather than O(N²) over the table.
    let mut children: alloc::collections::BTreeMap<u64, Vec<u64>> =
        alloc::collections::BTreeMap::new();
    for n in &nodes {
        if n.pid != n.ppid {  // self-parent (PID 0 / kernel) doesn't recurse
            children.entry(n.ppid).or_default().push(n.pid);
        }
    }

    let by_pid: alloc::collections::BTreeMap<u64, &Node> =
        nodes.iter().map(|n| (n.pid, n)).collect();

    // Per-call rendering counters so an enormous table can't blow the
    // response or recurse arbitrarily deep.
    struct Ctx<'a> {
        out: &'a mut String,
        nodes_emitted: usize,
        truncated: bool,
        by_pid: &'a alloc::collections::BTreeMap<u64, &'a Node>,
        children: &'a alloc::collections::BTreeMap<u64, Vec<u64>>,
    }

    fn render(ctx: &mut Ctx, pid: u64, depth: u32) {
        if ctx.truncated { return; }
        if ctx.nodes_emitted >= PROC_TREE_MAX_NODES {
            ctx.truncated = true;
            return;
        }
        let Some(n) = ctx.by_pid.get(&pid) else { return; };
        ctx.nodes_emitted += 1;

        ctx.out.push('{');
        j_kv(ctx.out, "pid",         &alloc::format!("{}", n.pid));
        j_kv(ctx.out, "ppid",        &alloc::format!("{}", n.ppid));
        j_kv_str(ctx.out, "name",    &n.name);
        j_kv_str(ctx.out, "state",   n.state);
        j_kv(ctx.out, "threads",     &alloc::format!("{}", n.threads));
        if n.state == "zombie" {
            j_kv(ctx.out, "exit_code", &alloc::format!("{}", n.exit_code));
        }
        j_str(ctx.out, "children");
        ctx.out.push(':');
        ctx.out.push('[');
        if depth + 1 < PROC_TREE_MAX_DEPTH {
            if let Some(kids) = ctx.children.get(&pid) {
                for (i, child_pid) in kids.iter().enumerate() {
                    if i > 0 { ctx.out.push(','); }
                    render(ctx, *child_pid, depth + 1);
                    if ctx.truncated { break; }
                }
            }
        }
        ctx.out.push(']');
        ctx.out.push('}');
    }

    out.push_str(r#"{"root":"#);
    use core::fmt::Write;
    let _ = write!(out, "{}", root);
    out.push_str(r#","tree":"#);

    let mut ctx = Ctx {
        out, nodes_emitted: 0, truncated: false,
        by_pid: &by_pid, children: &children,
    };
    render(&mut ctx, root, 0);
    let truncated = ctx.truncated;
    let emitted = ctx.nodes_emitted;

    out.push_str(r#","nodes_emitted":"#);
    let _ = write!(out, "{}", emitted);
    if truncated {
        out.push_str(r#","truncated":true"#);
    }
    out.push('}');
}

// ── fd-table ─────────────────────────────────────────────────────────────────
//
// Per-process file descriptor dump.  Emits {pid, count, fds:[…]} where each
// fd entry carries fd number, kind (regular/dir/pipe/socket/timerfd/…),
// flags (numeric + symbolic access mode), inode, mount_idx, offset, cloexec,
// and a best-effort label (open_path for path-backed fds, or a synthesised
// "<console>" / "pipe[id]" / "timerfd[slot]" tag for kernel-sentinel fds).
//
// FileDescriptor in the VFS does not currently track a host-side refcount —
// pipe / socket / timerfd backings refcount internally — so refcount is
// omitted rather than reported as an unreliable value.  open_path doubles
// as the "backing path/peer" identifier.

fn ftype_str(ft: crate::vfs::FileType) -> &'static str {
    use crate::vfs::FileType::*;
    match ft {
        RegularFile => "regular",
        Directory   => "directory",
        SymLink     => "symlink",
        CharDevice  => "char",
        BlockDevice => "block",
        Pipe        => "pipe",
        EventFd     => "eventfd",
        Socket      => "socket",
        TimerFd     => "timerfd",
        SignalFd    => "signalfd",
        InotifyFd   => "inotifyfd",
        PtyMaster   => "pty-master",
        PtySlave    => "pty-slave",
    }
}

fn fd_access_mode_str(flags: u32) -> &'static str {
    use crate::vfs::flags::{O_RDONLY, O_WRONLY, O_RDWR};
    // Linux ABI keeps the access mode in the low 2 bits.
    match flags & 0x3 {
        m if m == O_RDONLY => "r",
        m if m == O_WRONLY => "w",
        m if m == O_RDWR   => "rw",
        _                  => "?",
    }
}

fn op_fd_table(req: &str, out: &mut String) {
    let pid = match extract_field(req, "pid").and_then(|s| parse_u64(&s)) {
        Some(p) => p,
        None => { out.push_str(r#"{"error":"missing or bad 'pid'"}"#); return; }
    };

    struct Row {
        fd: usize,
        kind: &'static str,
        access: &'static str,
        flags: u32,
        cloexec: bool,
        is_console: bool,
        inode: u64,
        mount_idx: usize,
        offset: u64,
        label: String,
    }

    let rows: Option<Vec<Row>> = match try_lock_brief(&PROCESS_TABLE) {
        Some(g) => g.iter().find(|p| p.pid == pid).map(|p| {
            p.file_descriptors.iter().enumerate()
                .filter_map(|(i, fd)| fd.as_ref().map(|fd| {
                    let label = if fd.is_console {
                        match i {
                            0 => "<stdin>".into(),
                            1 => "<stdout>".into(),
                            2 => "<stderr>".into(),
                            _ => "<console>".into(),
                        }
                    } else if !fd.open_path.is_empty() {
                        fd.open_path.clone()
                    } else {
                        // Synthesise a tag for kernel-sentinel fds without a path.
                        match fd.file_type {
                            crate::vfs::FileType::Pipe =>
                                alloc::format!("pipe[{}]", fd.inode),
                            crate::vfs::FileType::TimerFd =>
                                alloc::format!("timerfd[{}]", fd.inode),
                            crate::vfs::FileType::SignalFd =>
                                alloc::format!("signalfd[{}]", fd.inode),
                            crate::vfs::FileType::InotifyFd =>
                                alloc::format!("inotifyfd[{}]", fd.inode),
                            crate::vfs::FileType::EventFd =>
                                alloc::format!("eventfd[{}]", fd.inode),
                            crate::vfs::FileType::Socket =>
                                alloc::format!("socket[{}]", fd.inode),
                            crate::vfs::FileType::PtyMaster =>
                                alloc::format!("ptmx[{}]", fd.inode),
                            crate::vfs::FileType::PtySlave =>
                                alloc::format!("pts[{}]", fd.inode),
                            _ =>
                                alloc::format!("inode={} mount={}", fd.inode, fd.mount_idx),
                        }
                    };
                    Row {
                        fd: i,
                        kind: ftype_str(fd.file_type),
                        access: fd_access_mode_str(fd.flags()),
                        flags: fd.flags(),
                        cloexec: fd.cloexec,
                        is_console: fd.is_console,
                        inode: fd.inode,
                        mount_idx: fd.mount_idx,
                        offset: fd.offset(),
                        label,
                    }
                })).collect()
        }),
        None => {
            out.push_str(r#"{"busy":"PROCESS_TABLE held","fds":[]}"#);
            return;
        }
    };

    let rows = match rows {
        Some(r) => r,
        None => {
            use core::fmt::Write;
            let _ = write!(out, r#"{{"error":"pid {} not found"}}"#, pid);
            return;
        }
    };

    out.push('{');
    j_kv(out, "pid",   &alloc::format!("{}", pid));
    j_kv(out, "count", &alloc::format!("{}", rows.len()));
    j_str(out, "fds"); out.push(':'); out.push('[');
    for (i, r) in rows.iter().take(256).enumerate() {
        if i > 0 { out.push(','); }
        out.push('{');
        j_kv(out, "fd",        &alloc::format!("{}", r.fd));
        j_kv_str(out, "kind",  r.kind);
        j_kv_str(out, "access", r.access);
        j_str(out, "flags"); out.push(':'); j_hex(out, r.flags as u64); out.push(',');
        j_kv(out, "cloexec",   if r.cloexec    { "true" } else { "false" });
        j_kv(out, "is_console", if r.is_console { "true" } else { "false" });
        j_kv(out, "inode",     &alloc::format!("{}", r.inode));
        j_kv(out, "mount_idx", &alloc::format!("{}", r.mount_idx as u64));
        j_kv(out, "offset",    &alloc::format!("{}", r.offset));
        j_kv_str(out, "label", &r.label);
        j_trim_comma(out);
        out.push('}');
    }
    out.push(']');
    if rows.len() > 256 {
        out.push_str(r#","truncated":true"#);
    }
    out.push('}');
}

// ── epoll-watch ────────────────────────────────────────────────────────────
//
// Per-process epoll introspection: for every epoll instance owned by the pid,
// dump each registered watch with its interest mask, the EPOLLET edge-trigger
// flag, the recorded `last_ready` edge state, and the LIVE computed readiness
// level of the target fd.  For an eventfd target the slot counter is included.
//
// This makes the edge-trigger contract directly observable: an EPOLLET watch
// is "edge-suppressed" when its target currently asserts a non-zero level but
// `level & !last_ready == 0` (no newly-asserted bit), i.e. epoll_wait will NOT
// deliver it even though the fd is ready.  Per epoll(7) ("Level-triggered and
// edge-triggered notification") that is correct ONLY if the level never
// dropped-then-rose since the last delivery; if it did, the edge was lost.
fn op_epoll_watch(req: &str, out: &mut String) {
    use core::fmt::Write;
    let pid = match extract_field(req, "pid").and_then(|s| parse_u64(&s)) {
        Some(p) => p,
        None => { out.push_str(r#"{"error":"missing or bad 'pid'"}"#); return; }
    };

    // One epoll watch, snapshotted under the PROCESS_TABLE lock.  The live
    // readiness level is computed AFTER the lock is dropped, because
    // `epoll_poll_events` itself acquires PROCESS_TABLE (would deadlock).
    struct WatchSnap {
        inst_id:    u64,
        epfd:       usize,
        watch_fd:   usize,
        events:     u32,
        last_ready: u32,
        et_rise:    u64,
        is_eventfd: bool,
        evfd_inode: u64,
    }

    let snaps: Option<Vec<WatchSnap>> = match try_lock_brief(&PROCESS_TABLE) {
        Some(g) => g.iter().find(|p| p.pid == pid).map(|p| {
            let mut v: Vec<WatchSnap> = Vec::new();
            for inst in p.epoll_sets.iter() {
                for w in inst.watches.iter() {
                    // Resolve whether the watched fd is an eventfd so the
                    // caller can correlate the asserted level with a stuck
                    // counter (the libevent notify-eventfd is the suspect).
                    let (is_eventfd, evfd_inode) = p.file_descriptors
                        .get(w.fd)
                        .and_then(|f| f.as_ref())
                        .map(|f| (matches!(f.file_type, crate::vfs::FileType::EventFd), f.inode))
                        .unwrap_or((false, 0));
                    v.push(WatchSnap {
                        inst_id:    inst.id,
                        epfd:       inst.epfd,
                        watch_fd:   w.fd,
                        events:     w.events,
                        last_ready: w.last_ready,
                        et_rise:    w.et_rise,
                        is_eventfd,
                        evfd_inode,
                    });
                }
            }
            v
        }),
        None => {
            out.push_str(r#"{"busy":"PROCESS_TABLE held","instances":[]}"#);
            return;
        }
    };

    let snaps = match snaps {
        Some(s) => s,
        None => { let _ = write!(out, r#"{{"error":"pid {} not found"}}"#, pid); return; }
    };

    const EPOLLET: u32 = 1 << 31;

    out.push('{');
    j_kv(out, "pid", &alloc::format!("{}", pid));
    j_kv(out, "watch_count", &alloc::format!("{}", snaps.len()));
    j_str(out, "watches"); out.push(':'); out.push('[');
    for (i, s) in snaps.iter().take(512).enumerate() {
        if i > 0 { out.push(','); }
        // Lock-free live reads (PROCESS_TABLE already dropped).
        let live_level = crate::subsys::linux::syscall::epoll_poll_events(pid, s.watch_fd);
        const EPOLLIN: u32 = 0x0001;
        let is_et = s.events & EPOLLET != 0;
        // The subscribed-and-asserted level, as sys_epoll_wait computes it.
        let asserted = s.events & live_level;
        // Live readiness-rise generation for an eventfd source (0 otherwise).
        let (evfd_counter, rise_seq) = if s.is_eventfd {
            (crate::ipc::eventfd::peek_counter(s.evfd_inode),
             crate::ipc::eventfd::rise_seq(s.evfd_inode).unwrap_or(0))
        } else { (None, 0) };
        // For an EPOLLET watch, the bits epoll_wait would DELIVER right now —
        // mirrors the kernel `watch_events`: level-diff PLUS a re-armed EPOLLIN
        // when the source posted a fresh 0→ready rise the epoll never observed
        // at level 0 (rise_seq != et_rise).
        let deliverable = if is_et {
            let mut d = asserted & !s.last_ready;
            if s.is_eventfd && rise_seq != s.et_rise && (asserted & EPOLLIN) != 0 {
                d |= EPOLLIN;
            }
            d
        } else { asserted };
        // "edge-suppressed" = ET watch, fd currently ready, but nothing new to
        // deliver (the residual-gap fingerprint — should be FALSE post-fix when
        // a genuine drain-then-rise occurred).
        let edge_suppressed = is_et && asserted != 0 && deliverable == 0;

        out.push('{');
        j_kv(out, "inst_id",  &alloc::format!("{}", s.inst_id));
        j_kv(out, "epfd",     &alloc::format!("{}", s.epfd));
        j_kv(out, "fd",       &alloc::format!("{}", s.watch_fd));
        j_str(out, "events");      out.push(':'); j_hex(out, s.events as u64); out.push(',');
        j_kv(out, "et",       if is_et { "true" } else { "false" });
        j_str(out, "last_ready");  out.push(':'); j_hex(out, s.last_ready as u64); out.push(',');
        j_str(out, "live_level");  out.push(':'); j_hex(out, live_level as u64); out.push(',');
        j_str(out, "asserted");    out.push(':'); j_hex(out, asserted as u64); out.push(',');
        j_str(out, "deliverable"); out.push(':'); j_hex(out, deliverable as u64); out.push(',');
        j_kv(out, "is_eventfd", if s.is_eventfd { "true" } else { "false" });
        match evfd_counter {
            Some(c) => j_kv(out, "evfd_counter", &alloc::format!("{}", c)),
            None    => j_kv_str(out, "evfd_counter", "n/a"),
        }
        j_kv(out, "rise_seq", &alloc::format!("{}", rise_seq));
        j_kv(out, "et_rise",  &alloc::format!("{}", s.et_rise));
        j_kv(out, "edge_suppressed", if edge_suppressed { "true" } else { "false" });
        j_trim_comma(out);
        out.push('}');
    }
    out.push(']');
    if snaps.len() > 512 { out.push_str(r#","truncated":true"#); }
    out.push('}');
}

// ── fd-map ───────────────────────────────────────────────────────────────────
//
// Cross-process FD map: for every open FD in the requested process(es),
// emit the FD number, kind, and — critically for socketpair/pipe diagnosis —
// the resolved (peer_pid, peer_fd) for socket and pipe endpoints.
//
// This answers Hypothesis A vs B in the T1 IPC-handshake forensic:
//   A (routing bug):  PID-1 fd=70 peer resolves to a DIFFERENT (pid,fd) than
//                     the one PID-4 TID-78 writes fd=27 to.
//   B (wake bug):     PID-1 fd=70 peer == (PID-4, fd=27) but poll never fires.
//
// The resolution algorithm:
//   sockets: snapshot the unix TABLE once; for a socket FD with id=X,
//            peer_id = TABLE[X].peer_id.  Scan all processes to find which
//            (pid, fd_n) has file_type=Socket and inode==peer_id.
//   pipes:   two FDs sharing the same inode (pipe_id) are a pair.
//            The one with flags bit-0 set is the write-end; the other is read.
//
// Output: { "pid": N | "all", "entries": [ { pid, fd, kind, socket_id,
//   peer_socket_id, peer_pid, peer_fd, pipe_id, pipe_end, path } ] }

/// unix-table — dump live occupancy of the global AF_UNIX socket TABLE.
///
/// Reports `occupied`/`capacity` plus a per-slot summary (state, kind, peer,
/// and the bound name if any).  When `occupied == capacity` the table is full
/// and any further `socket(AF_UNIX)`/`socketpair(2)` returns `ENFILE` — which
/// an X client's libxcb reports as "cannot open display".  The per-slot view
/// distinguishes the consumers (listening servers vs connected socketpair
/// endpoints vs pathname binds) so an exhaustion can be attributed.
fn op_unix_table(out: &mut String) {
    use core::fmt::Write;
    let snaps = crate::net::unix::snapshot_all();
    let cap = crate::net::unix::capacity();
    let hwm = crate::net::unix::high_water();
    let _ = write!(out,
        r#"{{"occupied":{},"capacity":{},"high_water":{},"in_use":{},"full":{},"slots":["#,
        snaps.len(), cap, hwm, crate::net::unix::in_use(), snaps.len() >= cap);
    let mut first = true;
    for s in &snaps {
        if !first { out.push(','); }
        first = false;
        let state = match s.state {
            crate::net::unix::UnixState::Free      => "free",
            crate::net::unix::UnixState::Unbound   => "unbound",
            crate::net::unix::UnixState::Bound     => "bound",
            crate::net::unix::UnixState::Listening => "listening",
            crate::net::unix::UnixState::Connected => "connected",
        };
        let kind = match s.kind {
            crate::net::unix::SockKind::Stream    => "stream",
            crate::net::unix::SockKind::SeqPacket => "seqpacket",
        };
        out.push('{');
        j_kv(out, "id", &alloc::format!("{}", s.id));
        j_kv_str(out, "state", state);
        j_kv_str(out, "kind", kind);
        if s.peer_id == u64::MAX {
            j_kv_str(out, "peer", "none");
        } else {
            j_kv(out, "peer", &alloc::format!("{}", s.peer_id));
        }
        // Render the bound name (if any).  A leading NUL marks the abstract
        // namespace per unix(7); show it as "@rest" (the ss(8) convention).
        if !s.path.is_empty() {
            let raw = &s.path[..];
            let mut name = alloc::string::String::new();
            if raw.first() == Some(&0) {
                name.push('@');
                for &b in &raw[1..] {
                    if (0x20..0x7f).contains(&b) { name.push(b as char); }
                    else { name.push('.'); }
                }
            } else {
                for &b in raw {
                    if (0x20..0x7f).contains(&b) { name.push(b as char); }
                    else { name.push('.'); }
                }
            }
            j_kv_str(out, "name", &name);
        }
        // trailing comma-free close for this slot: drop the last ','
        if out.ends_with(',') { out.pop(); }
        out.push('}');
    }
    out.push_str("]}");
}

/// Format an IPv4 address + port as `a.b.c.d:port` for the fd-map 4-tuple.
fn fmt_ipv4_port(ip: [u8; 4], port: u16) -> alloc::string::String {
    alloc::format!("{}.{}.{}.{}:{}", ip[0], ip[1], ip[2], ip[3], port)
}

fn op_fd_map(req: &str, out: &mut String) {
    use core::fmt::Write;

    // Optional pid filter — 0 means "all".
    let pid_filter: u64 = extract_field(req, "pid")
        .and_then(|s| parse_u64(&s))
        .unwrap_or(0);

    // ── Stage 1: snapshot the process table ───────────────────────────────
    //
    // Collect (pid, fd_index, file_type, inode, flags, open_path) for
    // every open FD across all processes (or just the filtered one).
    // We release PROCESS_TABLE before touching the unix TABLE.

    struct FdSnap {
        pid:       u64,
        fd:        usize,
        file_type: crate::vfs::FileType,
        inode:     u64,   // socket_id or pipe_id depending on kind
        flags:     u32,
        path:      alloc::string::String,
    }

    let fd_snaps: alloc::vec::Vec<FdSnap> = match try_lock_brief(&PROCESS_TABLE) {
        Some(g) => {
            let mut v = alloc::vec::Vec::new();
            for p in g.iter() {
                if pid_filter != 0 && p.pid != pid_filter { continue; }
                for (i, slot) in p.file_descriptors.iter().enumerate() {
                    let fd = match slot { Some(f) => f, None => continue };
                    if fd.is_console { continue; }
                    use crate::vfs::FileType::*;
                    match fd.file_type {
                        // Socket / Pipe have meaningful peers; EventFd is the
                        // GLib GWakeup source — emit it too so the main-context
                        // wakeup fd-set (self-pipe + eventfd) is fully visible.
                        Socket | Pipe | EventFd => {}
                        _ => continue,
                    }
                    v.push(FdSnap {
                        pid:       p.pid,
                        fd:        i,
                        file_type: fd.file_type,
                        inode:     fd.inode,
                        flags:     fd.flags(),
                        path:      fd.open_path.clone(),
                    });
                }
            }
            v
        }
        None => {
            out.push_str(r#"{"busy":"PROCESS_TABLE held","entries":[]}"#);
            return;
        }
    };

    if fd_snaps.is_empty() {
        // No socket/pipe FDs for the requested filter.
        if pid_filter != 0 {
            let _ = write!(out, r#"{{"pid":{},"entries":[]}}"#, pid_filter);
        } else {
            out.push_str(r#"{"pid":"all","entries":[]}"#);
        }
        return;
    }

    // ── Stage 2: snapshot the unix socket TABLE ────────────────────────────
    //
    // Build a map from socket_id → peer_socket_id from one lock
    // acquisition rather than calling get_peer() per FD.

    let sock_snaps = crate::net::unix::snapshot_all();

    // ── Stage 3: resolve peer (pid, fd) for each socket FD ────────────────
    //
    // For socket FD with inode=S: peer_socket_id = sock_snaps[S].peer_id.
    // Then find the FdSnap whose inode == peer_socket_id.

    // Helper: find (pid, fd_n) for a given socket_id.
    let find_socket_owner = |target_socket_id: u64| -> Option<(u64, usize)> {
        fd_snaps.iter()
            .find(|s| {
                matches!(s.file_type, crate::vfs::FileType::Socket)
                    && s.inode == target_socket_id
            })
            .map(|s| (s.pid, s.fd))
    };

    // ── Stage 4: emit JSON ─────────────────────────────────────────────────

    if pid_filter != 0 {
        let _ = write!(out, r#"{{"pid":{},"entries":["#, pid_filter);
    } else {
        out.push_str(r#"{"pid":"all","entries":["#);
    }

    let mut first = true;
    for snap in &fd_snaps {
        if !first { out.push(','); }
        first = false;
        out.push('{');
        j_kv(out, "pid", &alloc::format!("{}", snap.pid));
        j_kv(out, "fd",  &alloc::format!("{}", snap.fd));

        match snap.file_type {
            crate::vfs::FileType::Socket => {
                j_kv_str(out, "kind", "socket");
                j_kv(out, "socket_id", &alloc::format!("{}", snap.inode));

                // Disambiguate AF_UNIX vs AF_INET by the fd flag captured at
                // snapshot time (bit 23; same predicate `is_unix_socket_fd`
                // uses) — the two socket tables have independent id spaces, so
                // looking `snap.inode` up in the AF_UNIX table alone would
                // mis-key an INET socket that happened to share the id.
                let is_unix = snap.flags & crate::syscall::UNIX_SOCKET_FLAG != 0;

                if !is_unix {
                    // AF_INET / AF_INET6: emit the IPv4 4-tuple + L4 proto so a
                    // gap-ending send can be bound to its peer HOST.  The
                    // AF_UNIX peer_socket_id resolution below never covers an
                    // INET socket (getsockname(2)/getpeername(2)-shaped fields).
                    match crate::net::socket::socket_inet_snapshot(snap.inode) {
                        Some(t) => {
                            j_kv_str(out, "af", "inet");
                            j_kv_str(out, "l4", match t.socket_type {
                                crate::net::socket::SocketType::Tcp => "tcp",
                                crate::net::socket::SocketType::Udp => "udp",
                            });
                            j_kv_str(out, "local",  &fmt_ipv4_port(t.local_ip,  t.local_port));
                            j_kv_str(out, "remote", &fmt_ipv4_port(t.remote_ip, t.remote_port));
                            j_kv(out, "local_port",  &alloc::format!("{}", t.local_port));
                            j_kv(out, "remote_port", &alloc::format!("{}", t.remote_port));
                            j_kv_str(out, "bound",     if t.bound { "true" } else { "false" });
                            j_kv_str(out, "connected", if t.connected { "true" } else { "false" });
                        }
                        None => {
                            // Socket-flagged fd that is neither AF_UNIX-flagged
                            // nor present in the INET table — report the
                            // ambiguity rather than mislabel it as a UNIX peer.
                            j_kv_str(out, "af", "unknown");
                        }
                    }
                } else {
                    j_kv_str(out, "af", "unix");
                    // Resolve peer socket id from the snapshot.
                    let peer_socket_id = sock_snaps.iter()
                        .find(|s| s.id == snap.inode)
                        .map(|s| s.peer_id)
                        .unwrap_or(u64::MAX);

                    if peer_socket_id == u64::MAX {
                        j_kv_str(out, "peer_socket_id", "none");
                        j_kv_str(out, "peer_pid", "none");
                        j_kv_str(out, "peer_fd",  "none");
                    } else {
                        j_kv(out, "peer_socket_id", &alloc::format!("{}", peer_socket_id));
                        match find_socket_owner(peer_socket_id) {
                            Some((ppid, pfd)) => {
                                j_kv(out, "peer_pid", &alloc::format!("{}", ppid));
                                j_kv(out, "peer_fd",  &alloc::format!("{}", pfd));
                            }
                            None => {
                                // Peer socket exists in TABLE but no process owns it yet
                                // (e.g. created but not yet dup'd/installed in any FD table).
                                j_kv_str(out, "peer_pid", "unowned");
                                j_kv_str(out, "peer_fd",  "unowned");
                            }
                        }
                    }
                }
            }
            crate::vfs::FileType::EventFd => {
                // GLib GWakeup source.  Report the live readiness so the
                // main-context wakeup-fd golden-diff can see whether the
                // kernel's poll-readiness for the eventfd matches the heartbeat
                // pattern (eventfd(2) / poll(2)).
                //
                // NOTE: readiness (here and on pipes below) is sampled in this
                // Stage-4 emit, i.e. *after* the PROCESS_TABLE snapshot was
                // released, so it reflects a slightly later instant than the FD
                // snapshot.  This is a benign, intentional TOCTOU — the goal is
                // the *live* readiness level, not strict snapshot consistency.
                j_kv_str(out, "kind", "eventfd");
                j_kv(out, "eventfd_id", &alloc::format!("{}", snap.inode));
                j_kv_str(out, "readable",
                    if crate::ipc::eventfd::is_readable(snap.inode) { "true" } else { "false" });
            }
            crate::vfs::FileType::Pipe => {
                j_kv_str(out, "kind", "pipe");
                j_kv(out, "pipe_id", &alloc::format!("{}", snap.inode));
                // Bit 0 of flags: 1 = write end (see FileDescriptor::pipe_write_end)
                let is_write = snap.flags & 1 == 1;
                j_kv_str(out, "pipe_end", if is_write { "write" } else { "read" });
                // Live readiness of the read-end (data buffered).  For the GLib
                // self-pipe this is the poll(2) level the main loop keys on.
                j_kv_str(out, "has_data",
                    if crate::ipc::pipe::pipe_has_data(snap.inode) { "true" } else { "false" });

                // Find the complementary end (same pipe_id, opposite direction).
                let peer = fd_snaps.iter().find(|s| {
                    matches!(s.file_type, crate::vfs::FileType::Pipe)
                        && s.inode == snap.inode
                        && (s.flags & 1 == 1) != is_write // opposite end
                });
                match peer {
                    Some(p) => {
                        j_kv(out, "peer_pid", &alloc::format!("{}", p.pid));
                        j_kv(out, "peer_fd",  &alloc::format!("{}", p.fd));
                    }
                    None => {
                        j_kv_str(out, "peer_pid", "none");
                        j_kv_str(out, "peer_fd",  "none");
                    }
                }
            }
            _ => { j_kv_str(out, "kind", "other"); }
        }

        if !snap.path.is_empty() { j_kv_str(out, "path", &snap.path); }
        j_trim_comma(out);
        out.push('}');
    }

    out.push_str("]}");
}

// ── syscall-trend ────────────────────────────────────────────────────────────
//
// Histogram of recent syscall events from the perf::syscall_ring.  Optionally
// filter to one PID and bound the lookback to N seconds (default 5).  The
// window is capped at 600 s — matches the test-mode kdb runtime watchdog at
// 100 Hz, so the ceiling is the longest realistic introspection window.
// Note: the ring holds 16384 entries; under heavy syscall traffic (~10k/sec
// from a Firefox-class process) the oldest entries scroll out long before
// the requested window — `samples` reports what actually survived.
//
// Output: {window_seconds, pid_filter, samples, top:[{nr,name,count}…]}.
// Sorted descending by count; capped at 32 entries to keep responses bounded.

const SYSCALL_TREND_TOP_N: usize = 32;
const SYSCALL_TREND_MAX_SECONDS: u64 = 600;

fn op_syscall_trend(req: &str, out: &mut String) {
    use core::fmt::Write;

    let seconds = extract_field(req, "seconds")
        .and_then(|s| parse_u64(&s))
        .unwrap_or(5)
        .min(SYSCALL_TREND_MAX_SECONDS)
        .max(1);
    let pid_filter = extract_field(req, "pid")
        .and_then(|s| parse_u64(&s))
        .unwrap_or(0);

    // PIT runs at 100 Hz — see arch::x86_64::irq.  The ring stores ticks in
    // 32 bits; the trend window is computed in u64 with saturation.
    let now_ticks = crate::arch::x86_64::irq::get_ticks();
    let lookback_ticks = seconds.saturating_mul(100);
    let since_tick = now_ticks.saturating_sub(lookback_ticks);

    // BTreeMap → deterministic iteration; small (≤ ring distinct nrs).
    let mut hist: alloc::collections::BTreeMap<u16, u64> =
        alloc::collections::BTreeMap::new();
    let mut samples: u64 = 0;
    crate::perf::syscall_ring_walk(since_tick, pid_filter, |ev| {
        *hist.entry(ev.nr).or_insert(0) += 1;
        samples += 1;
    });

    // Rank by count descending, then nr ascending to break ties stably.
    let mut ranked: Vec<(u16, u64)> = hist.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));

    out.push('{');
    j_kv(out, "window_seconds", &alloc::format!("{}", seconds));
    j_kv(out, "pid_filter",     &alloc::format!("{}", pid_filter));
    j_kv(out, "now_tick",       &alloc::format!("{}", now_ticks));
    j_kv(out, "since_tick",     &alloc::format!("{}", since_tick));
    j_kv(out, "samples",        &alloc::format!("{}", samples));
    j_str(out, "top"); out.push(':'); out.push('[');
    for (i, (nr, count)) in ranked.iter().take(SYSCALL_TREND_TOP_N).enumerate() {
        if i > 0 { out.push(','); }
        out.push('{');
        let _ = write!(out, r#""nr":{},"#, nr);
        j_kv_str(out, "name", crate::perf::linux_syscall_name(*nr as u64));
        let _ = write!(out, r#""count":{}"#, count);
        out.push('}');
    }
    out.push(']');
    if ranked.len() > SYSCALL_TREND_TOP_N {
        out.push_str(r#","more":true"#);
    }
    out.push('}');
}

// ── cache-audit ───────────────────────────────────────────────────────────────
//
// Run `cache::audit_invariant()` (firefox-test only) and return structured
// JSON.  Also reads the PMM and refcount diagnostic counters accumulated since
// boot.
//
// Output (firefox-test builds):
//   {
//     "total_entries": N,
//     "orphan_count":  M,
//     "pmm_alloc_nonzero_rc": P,
//     "refcount_set_over_nonzero": Q,
//     "orphans": [ {"key":"(m,i,0xoff)", "phys":"0x...", "rc":0}, ... ]
//   }
//
// On non-firefox-test builds the op returns a capabilities note instead.

fn op_cache_audit(out: &mut String) {
    #[cfg(feature = "firefox-test-core")]
    {
        use core::fmt::Write;

        // Run the audit — also emits serial lines for grep.
        let (total, orphan_count) = crate::mm::cache::audit_invariant();

        // Read the PMM and refcount counters.
        let pmm_nonzero = crate::mm::pmm::pmm_alloc_nonzero_rc_count();
        let rc_set_over = crate::mm::refcount::refcount_set_over_nonzero_count();
        let pmm_residual = crate::mm::pmm::pmm_free_residual_refs_count();

        // We already logged individual orphans via serial in audit_invariant.
        // The JSON response carries the aggregate numbers plus a note that
        // full orphan detail is in the serial log.
        out.push('{');
        let _ = write!(out, r#""total_entries":{},"orphan_count":{},"pmm_alloc_nonzero_rc":{},"refcount_set_over_nonzero":{},"pmm_free_residual_refs":{}"#,
            total, orphan_count, pmm_nonzero, rc_set_over, pmm_residual,
        );
        // Indicate where to find per-orphan detail.
        out.push_str(r#","note":"per-orphan detail in serial log [CACHE/AUDIT/ORPHAN] lines""#);
        out.push('}');
    }
    #[cfg(not(feature = "firefox-test-core"))]
    {
        out.push_str(r#"{"error":"cache-audit requires firefox-test feature"}"#);
    }
}

// ── coverage-flush ────────────────────────────────────────────────────────────
//
// Triggers the in-kernel LLVM source-based coverage dump (see
// `crate::coverage::dump_profile`).  Walks `__llvm_prf_cnts` /
// `__llvm_prf_data` / `__llvm_prf_names` plus the static `__llvm_covmap` /
// `__llvm_covfun` regions and emits hex `[COV-CHUNK]` lines plus a
// `[COV-SUMMARY]` JSON line on the serial port.  Returns the region-level
// summary as a JSON envelope so the harness can confirm flush completion
// without re-grepping the serial log.
//
// Resets the once-per-boot idempotency latch first so an interactive
// caller can re-flush after additional work has executed.  Requires the
// `coverage` feature (which in turn implies the `-C instrument-coverage`
// rustflag, set by the harness).

fn op_coverage_flush(out: &mut String) {
    #[cfg(feature = "coverage")]
    {
        use core::fmt::Write;
        crate::coverage::reset();
        let (covered, total, bytes) = crate::coverage::dump_profile();
        let pct_x100 = if total == 0 { 0 } else { (covered as u64 * 10_000) / total as u64 };
        let pct_whole = pct_x100 / 100;
        let pct_frac = pct_x100 % 100;
        out.push('{');
        let _ = write!(out,
            r#""regions_covered":{},"regions_total":{},"pct":"{}.{}{}","bytes_dumped":{}"#,
            covered, total, pct_whole,
            if pct_frac < 10 { "0" } else { "" }, pct_frac, bytes,
        );
        out.push_str(r#","note":"raw chunks in serial log [COV-CHUNK] lines""#);
        out.push('}');
    }
    #[cfg(not(feature = "coverage"))]
    {
        out.push_str(r#"{"error":"coverage-flush requires coverage feature"}"#);
    }
}

// ── proc-metrics ─────────────────────────────────────────────────────────────
//
// One-shot snapshot of the per-process activity counters maintained in
// `crate::proc::proc_metrics`.  Emits one JSON object per live PID, each
// with its syscall-category breakdown, page-fault count, disk and network
// byte totals, and a "currently inside syscall N for D ticks" flag for
// stuck-thread diagnosis.  No locks held during emission beyond a brief
// try_lock on PROCESS_TABLE for name resolution; contended PROCESS_TABLE
// causes the names to be reported as "?".

fn op_proc_metrics(out: &mut String) {
    use core::fmt::Write;
    let tick_now = crate::arch::x86_64::irq::get_ticks();

    // Best-effort name lookup.  Mirror try_lock_brief discipline used by
    // op_proc_list — never block the kdb listener thread.
    let names: Vec<(u64, String)> = match try_lock_brief(&PROCESS_TABLE) {
        Some(g) => g.iter().map(|p| (p.pid, proc_name_string(&p.name))).collect(),
        None => Vec::new(),
    };

    out.push('{');
    let _ = write!(out, r#""tick":{},"procs":["#, tick_now);
    let mut first = true;
    for pid in crate::proc::proc_metrics::live_pids() {
        let Some(s) = crate::proc::proc_metrics::snapshot(pid) else { continue };
        if !first { out.push(','); }
        first = false;
        let name = names.iter().find(|(p, _)| *p == pid)
            .map(|(_, n)| n.as_str()).unwrap_or("?");
        out.push('{');
        j_kv(out, "pid", &alloc::format!("{}", pid));
        j_kv_str(out, "name", name);
        j_kv(out, "sc_total", &alloc::format!("{}", s.sc_total));
        j_kv(out, "sc_vm",    &alloc::format!("{}", s.sc_vm));
        j_kv(out, "sc_file",  &alloc::format!("{}", s.sc_file));
        j_kv(out, "sc_net",   &alloc::format!("{}", s.sc_net));
        j_kv(out, "sc_sync",  &alloc::format!("{}", s.sc_sync));
        j_kv(out, "sc_proc",  &alloc::format!("{}", s.sc_proc));
        j_kv(out, "sc_signal",&alloc::format!("{}", s.sc_signal));
        j_kv(out, "sc_other", &alloc::format!("{}", s.sc_other));
        j_kv(out, "pf_count", &alloc::format!("{}", s.pf_count));
        j_kv(out, "disk_r_bytes", &alloc::format!("{}", s.disk_r_bytes));
        j_kv(out, "disk_w_bytes", &alloc::format!("{}", s.disk_w_bytes));
        j_kv(out, "net_r_bytes",  &alloc::format!("{}", s.net_r_bytes));
        j_kv(out, "net_w_bytes",  &alloc::format!("{}", s.net_w_bytes));
        // Currently-running syscall: -1 means none.  Compute the
        // tick-delta so the caller can decide what counts as "stuck"
        // without rounding decisions baked into the kernel.
        j_kv(out, "last_sc_nr", &alloc::format!("{}", s.last_sc_nr));
        let delta = if s.last_sc_nr >= 0 {
            tick_now.saturating_sub(s.last_sc_tick)
        } else { 0 };
        j_kv(out, "in_sc_ticks", &alloc::format!("{}", delta));
        j_trim_comma(out);
        out.push('}');
    }
    out.push(']');
    out.push('}');
}

// ── thread-park-audit ────────────────────────────────────────────────────────
//
// PNG-1 plateau characterisation (post-W215-closure).  For every thread
// currently in the THREAD_TABLE that is not Dead, emit:
//
//   { tid, pid, name, state, rip, rsp, wake_tick,
//     syscall: { nr, name, arg0 } | null,
//     blocked_for_ticks,                 // tick_now - last_syscall_tick
//     wait: { kind, ... }                // classification (best effort)
//   }
//
// `kind` is one of:
//   "futex"          → uaddr resolved from FUTEX_WAITERS reverse lookup
//   "poll-bell"      → last syscall was poll/ppoll/epoll_wait/select; the
//                      thread is parked on the global POLL_BELL.  arg0 is
//                      the fd-array pointer (poll) or epfd (epoll_wait).
//   "vfork-complete" → vfork_parent_tid is set; child waits for execve/exit
//   "sleep"          → sleeping with finite wake_tick (nanosleep/clock_nanosleep)
//   "fd-blocked"     → last syscall is a blocking fd op (read/recvmsg/sendmsg/
//                      pread/preadv/accept) and the thread is Blocked.  arg0
//                      is the fd; we resolve the FD via the process table and
//                      walk the unix-socket snapshot to find the peer.
//   "unknown"        → no classifier matched.
//
// Per-thread `last_syscall_*` comes from `proc::sample::read_sample(tid)`
// (firefox-test only; populated on every syscall dispatch entry).  For
// non-firefox-test builds the syscall field is `null` and `wait.kind` is
// always "unknown" — the op stays usable but degraded.
//
// Optional pid filter: `{"op":"thread-park-audit","pid":N}`.  pid=0 (or
// omitted) means all PIDs.
//
// References:
//   - POSIX `poll(2)` and `epoll_wait(2)` for wait semantics
//   - `man 2 futex` for FUTEX_WAIT registration
//   - Intel SDM Vol 3A §8.2.3 (total store order for in-cache writes)
//     justifies the read-back order in `sample::read_sample`.

// Linux syscall numbers we classify (x86_64).  Kept inline rather than
// imported from subsys/linux/syscall.rs to avoid a kdb→subsys dependency
// for what is, fundamentally, a diagnostic-side lookup table.
const NR_READ:        u64 = 0;
const NR_POLL:        u64 = 7;
const NR_PREAD64:     u64 = 17;
const NR_PREADV:      u64 = 295;
const NR_NANOSLEEP:   u64 = 35;
const NR_CLOCK_NANOSLEEP: u64 = 230;
const NR_RECVMSG:     u64 = 47;
const NR_SENDMSG:     u64 = 46;
const NR_RECVFROM:    u64 = 45;
const NR_ACCEPT:      u64 = 43;
const NR_ACCEPT4:     u64 = 288;
const NR_SELECT:      u64 = 23;
const NR_PSELECT6:    u64 = 270;
const NR_PPOLL:       u64 = 271;
const NR_EPOLL_WAIT:  u64 = 232;
const NR_EPOLL_PWAIT: u64 = 281;
const NR_FUTEX:       u64 = 202;

fn is_poll_family(nr: u64) -> bool {
    matches!(nr, NR_POLL | NR_PPOLL | NR_SELECT | NR_PSELECT6
                | NR_EPOLL_WAIT | NR_EPOLL_PWAIT)
}
fn is_fd_blocking(nr: u64) -> bool {
    matches!(nr, NR_READ | NR_PREAD64 | NR_PREADV | NR_RECVMSG
                | NR_RECVFROM | NR_ACCEPT | NR_ACCEPT4 | NR_SENDMSG)
}

fn op_thread_park_audit(req: &str, out: &mut String) {
    use core::fmt::Write;

    let pid_filter: u64 = extract_field(req, "pid")
        .and_then(|s| parse_u64(&s))
        .unwrap_or(0);

    let tick_now = crate::arch::x86_64::irq::get_ticks();
    let sc_total = crate::syscall::syscall_count();

    // ── Stage 1: snapshot all live threads of interest ─────────────────
    struct ThreadSnap {
        tid: u64, pid: u64, name: String,
        state: &'static str, entry_rip: u64, rsp: u64,
        wake_tick: u64, clear_child_tid: u64,
        vfork_parent_tid: Option<u64>,
    }
    let thread_snaps: Vec<ThreadSnap> = match try_lock_brief(&THREAD_TABLE) {
        Some(tt) => tt.iter()
            .filter(|t| t.state != crate::proc::ThreadState::Dead)
            .filter(|t| pid_filter == 0 || t.pid == pid_filter)
            .map(|t| ThreadSnap {
                tid: t.tid, pid: t.pid,
                name: {
                    let end = t.name.iter().position(|&b| b == 0).unwrap_or(t.name.len());
                    String::from_utf8_lossy(&t.name[..end]).into_owned()
                },
                state: thread_state_str(t.state),
                entry_rip: t.user_entry_rip, rsp: t.context.rsp,
                wake_tick: t.wake_tick,
                clear_child_tid: t.clear_child_tid,
                vfork_parent_tid: t.vfork_parent_tid,
            }).collect(),
        None => {
            out.push_str(r#"{"busy":"THREAD_TABLE held","threads":[]}"#);
            return;
        }
    };

    // ── Stage 2: snapshot the per-PID process names + FD tables ────────
    // Only fetch what we need for "fd-blocked" peer resolution.  Note we
    // intentionally do NOT honour `pid_filter` here — when one thread is
    // blocked on a socket, its peer process can be ANY pid, and the FD
    // tables of those peer pids are needed to render the (peer_pid, peer_fd)
    // tuple even when the caller filtered the thread view to one pid.
    // Tuple shape: (pid, proc_name, fds[(fd, file_type, inode, flags, path)]).
    let proc_snaps: Vec<ProcFdRow> = match try_lock_brief(&PROCESS_TABLE) {
        Some(pt) => pt.iter()
            .map(|p| (
                p.pid,
                proc_name_string(&p.name),
                p.file_descriptors.iter().enumerate()
                    .filter_map(|(i, fd)| fd.as_ref().map(|fd|
                        (i, fd.file_type, fd.inode, fd.flags(), fd.open_path.clone())))
                    .collect::<Vec<_>>(),
            )).collect(),
        None => Vec::new(), // best-effort: emit per-thread state without FD resolution
    };

    // ── Stage 3: snapshot FUTEX waiters (for futex reverse-lookup) ─────
    // Map tid → (pid, uaddr) so the per-thread emit can answer "this TID
    // is waiting on which futex".  Best-effort: a long-held FUTEX_WAITERS
    // (e.g. mid-FUTEX_WAKE across a busy contentproc) is common under
    // Firefox load; rather than block the kdb listener thread we fall
    // back to the empty map so "wait.kind":"futex" classification is
    // skipped on contention but every other field still surfaces.  The
    // try_lock_brief discipline matches op_proc_list / op_fd_map.
    let mut tid_to_futex: alloc::collections::BTreeMap<u64, (u64, u64)> =
        alloc::collections::BTreeMap::new();
    let futex_busy = match try_lock_brief(&crate::syscall::FUTEX_WAITERS) {
        Some(waiters) => {
            for ((pid_k, uaddr), tids) in waiters.iter() {
                for tid in tids {
                    tid_to_futex.insert(*tid, (*pid_k, *uaddr));
                }
            }
            false
        }
        None => true,
    };

    // ── Stage 4: snapshot unix sockets (for fd-blocked peer lookup) ────
    let sock_snaps = crate::net::unix::snapshot_all();

    // ── Stage 5: emit JSON ─────────────────────────────────────────────
    out.push('{');
    let _ = write!(out, r#""tick":{},"sc_total":{},"pid_filter":{},"#,
                   tick_now, sc_total, pid_filter);
    if futex_busy {
        out.push_str(r#""futex_waiters_busy":true,"#);
    }
    out.push_str(r#""threads":["#);

    // Emission budget: each thread renders ~250-450 B of JSON; cap at
    // 24 KB so the full envelope (including overhead) clears the 32 KB
    // kernel-side MAX_RESP_BYTES truncation threshold.  If we hit the cap
    // we emit `truncated_at_thread:N` and stop — the caller can re-issue
    // with `--pid N` for a narrower view.
    //
    // Additionally, every per-thread record is mirrored to the serial log
    // as `[THREAD-PARK]` so the harness can recover from a TCP send-buffer
    // stall (rare but observed: the in-kernel TCP stack drains the
    // response over multiple pump ticks via tcp_timer_tick, and a kdb
    // response > 1 MSS may not fully arrive before the host's recv
    // deadline expires).  Serial is unconditionally drained on each
    // emission, so the lines reach the harness even if the JSON envelope
    // is truncated mid-flight.  The serial format mirrors the JSON shape
    // 1:1 so the harness can synthesise the response from serial alone.
    const EMIT_BUDGET_BYTES: usize = 24 * 1024;
    let mut first = true;
    let mut emitted = 0usize;
    let mut truncated_at: Option<u64> = None;
    let audit_id = tick_now;  // marker so harness can scope its parse
    crate::serial_println!("[THREAD-PARK] BEGIN audit_id={} tick={} sc_total={} pid_filter={} threads={}",
                            audit_id, tick_now, sc_total, pid_filter, thread_snaps.len());
    for ts in &thread_snaps {
        if out.len() > EMIT_BUDGET_BYTES {
            truncated_at = Some(ts.tid);
            // Still emit the remaining threads to serial for harness recovery.
            // (we just skip pushing into `out`).
        }
        let in_budget = out.len() <= EMIT_BUDGET_BYTES;
        if in_budget {
            if !first { out.push(','); }
            first = false;
            emitted += 1;
        }

        // Per-thread sample lookup.  Returns `None` when the writer (gated
        // behind `firefox-test`) has never fired; the downstream
        // classifier is correct under either case.
        let sample = crate::proc::sample::read_sample(ts.tid);

        // Resolve owning process name (lookup in proc_snaps).
        let proc_name = proc_snaps.iter().find(|(p, _, _)| *p == ts.pid)
            .map(|(_, n, _)| n.as_str()).unwrap_or("?");

        let (nr_opt, arg0_opt, blocked_for) = match &sample {
            Some(s) => (Some(s.last_syscall_nr), Some(s.last_syscall_arg0),
                        tick_now.saturating_sub(s.last_syscall_tick)),
            None => (None, None, 0u64),
        };

        // Live user RIP/RBP from per-tick sampler.  Falls back to
        // entry_rip so the `rip` key is never null for callers that
        // already parse it.
        let (live_rip, live_rbp) = match &sample {
            Some(s) if s.last_user_rip != 0 => (s.last_user_rip, s.last_user_rbp),
            _ => (ts.entry_rip, 0u64),
        };

        // ── JSON emission (budget-gated) ─────────────────────────────
        if in_budget {
            out.push('{');
            j_kv(out, "tid", &alloc::format!("{}", ts.tid));
            j_kv(out, "pid", &alloc::format!("{}", ts.pid));
            j_kv_str(out, "proc_name", proc_name);
            j_kv_str(out, "thread_name", &ts.name);
            j_kv_str(out, "state", ts.state);
            j_str(out, "rip"); out.push(':'); j_hex(out, live_rip); out.push(',');
            j_str(out, "entry_rip"); out.push(':'); j_hex(out, ts.entry_rip); out.push(',');
            j_str(out, "rbp"); out.push(':'); j_hex(out, live_rbp); out.push(',');
            j_str(out, "rsp"); out.push(':'); j_hex(out, ts.rsp); out.push(',');
            let _ = write!(out, r#""wake_tick":{},"#, ts.wake_tick);
            let _ = write!(out, r#""blocked_for_ticks":{},"#, blocked_for);
            match (nr_opt, arg0_opt) {
                (Some(nr), Some(arg0)) => {
                    out.push_str(r#""syscall":{"#);
                    let _ = write!(out, r#""nr":{},"#, nr);
                    j_kv_str(out, "name", crate::perf::linux_syscall_name(nr));
                    j_str(out, "arg0"); out.push(':'); j_hex(out, arg0);
                    out.push_str("},");
                }
                _ => {
                    out.push_str(r#""syscall":null,"#);
                }
            }
            out.push_str(r#""wait":"#);
            emit_wait_classification(
                out,
                ts.tid, ts.pid, ts.wake_tick,
                ts.clear_child_tid, ts.vfork_parent_tid,
                sample.as_ref(),
                &tid_to_futex, &proc_snaps, &sock_snaps,
            );
            out.push('}');
        }

        // ── Serial-log mirror (always emitted; harness fallback) ────
        // Single line per thread.  Keys are stable so the harness regex
        // is also stable.  Wait classification is rendered as a compact
        // `wait=KIND[,kv]*` suffix; the harness parses it into the same
        // shape it would synthesise from the JSON path.
        let (sn, sa0): (i64, u64) = match (nr_opt, arg0_opt) {
            (Some(n), Some(a)) => (n as i64, a),
            _                  => (-1, 0),
        };
        let mut wait_buf = String::with_capacity(96);
        render_wait_compact(&mut wait_buf,
                            ts.tid, ts.pid, ts.wake_tick,
                            ts.clear_child_tid, ts.vfork_parent_tid,
                            sample.as_ref(),
                            &tid_to_futex, &proc_snaps, &sock_snaps);
        crate::serial_println!(
            "[THREAD-PARK] id={} tid={} pid={} pname={} tname={} state={} \
             rip={:#x} entry_rip={:#x} rsp={:#x} wake_tick={} blocked_for={} \
             sc_nr={} sc_arg0={:#x} {}",
            audit_id, ts.tid, ts.pid, proc_name, ts.name, ts.state,
            live_rip, ts.entry_rip, ts.rsp, ts.wake_tick, blocked_for, sn, sa0, wait_buf,
        );
    }
    crate::serial_println!("[THREAD-PARK] END audit_id={} emitted_json={} threads_total={}",
                            audit_id, emitted, thread_snaps.len());
    out.push(']');
    let _ = write!(out, r#","emitted":{}"#, emitted);
    if let Some(tid) = truncated_at {
        let _ = write!(out, r#","truncated_at_tid":{}"#, tid);
    }
    out.push('}');
}

// Concrete shape mirrored from op_thread_park_audit's local `ProcFdSnap`.
// Kept module-private; the op_thread_park_audit function builds a Vec of
// these and passes it by reference to emit_wait_classification.
type ProcFdRow = (u64, String, Vec<(usize, crate::vfs::FileType, u64, u32, String)>);


/// Emit the `"wait":{...}` object for one thread.  Best-effort classifier;
/// see the op_thread_park_audit doc-comment for the kind taxonomy.
///
/// `proc_snaps` is a parallel slice of `(pid, name, fds)` per Stage 2 of
/// op_thread_park_audit.  Passed as primitive references rather than via
/// a trait so the function-local snapshot structs can stay encapsulated.
#[allow(clippy::too_many_arguments)]
fn emit_wait_classification(
    out: &mut String,
    tid: u64,
    pid: u64,
    wake_tick: u64,
    clear_child_tid: u64,
    vfork_parent_tid: Option<u64>,
    sample: Option<&crate::proc::sample::TidSyscallSample>,
    tid_to_futex: &alloc::collections::BTreeMap<u64, (u64, u64)>,
    proc_snaps: &[ProcFdRow],
    sock_snaps: &[crate::net::unix::SocketSnap],
) {
    use core::fmt::Write;

    // 1. Futex: highest-confidence — direct reverse lookup from the
    //    kernel's wait queue.
    if let Some((futex_pid, uaddr)) = tid_to_futex.get(&tid).copied() {
        out.push('{');
        j_kv_str(out, "kind", "futex");
        let _ = write!(out, r#""pid":{},"#, futex_pid);
        j_str(out, "uaddr"); out.push(':'); j_hex(out, uaddr);
        out.push('}');
        return;
    }

    // 2. vfork-complete: child blocked until execve/exit wakes parent.
    if let Some(parent_tid) = vfork_parent_tid {
        out.push('{');
        j_kv_str(out, "kind", "vfork-complete");
        let _ = write!(out, r#""parent_tid":{}"#, parent_tid);
        out.push('}');
        return;
    }

    // 3/4/5. Sample-driven classifications (require firefox-test).
    if let Some(s) = sample {
        let nr = s.last_syscall_nr;
        let arg0 = s.last_syscall_arg0;
        if matches!(nr, NR_NANOSLEEP | NR_CLOCK_NANOSLEEP)
            && wake_tick != u64::MAX && wake_tick != 0 {
            out.push('{');
            j_kv_str(out, "kind", "sleep");
            let _ = write!(out, r#""wake_tick":{}"#, wake_tick);
            out.push('}');
            return;
        }
        if is_poll_family(nr) {
            out.push('{');
            j_kv_str(out, "kind", "poll-bell");
            let _ = write!(out, r#""nr":{},"#, nr);
            j_str(out, "arg0"); out.push(':'); j_hex(out, arg0);
            out.push('}');
            return;
        }
        if is_fd_blocking(nr) {
            // arg0 is the fd; resolve it via the process FD table.
            let fd = arg0 as usize;
            let resolved = proc_snaps.iter().find(|(p, _, _)| *p == pid)
                .and_then(|(_, _, fds)| fds.iter()
                    .find(|(i, _, _, _, _)| *i == fd));
            out.push('{');
            j_kv_str(out, "kind", "fd-blocked");
            let _ = write!(out, r#""nr":{},"#, nr);
            let _ = write!(out, r#""fd":{},"#, fd);
            match resolved {
                Some((_, ft, inode, flags, path)) => {
                    let ft_str = file_type_str(*ft);
                    j_kv_str(out, "fd_kind", ft_str);
                    let _ = write!(out, r#""inode":{},"#, inode);
                    // For sockets: resolve peer via sock_snaps.
                    if matches!(ft, crate::vfs::FileType::Socket) {
                        let peer_socket_id = sock_snaps.iter()
                            .find(|s| s.id == *inode)
                            .map(|s| s.peer_id)
                            .unwrap_or(u64::MAX);
                        if peer_socket_id == u64::MAX {
                            j_kv_str(out, "peer_pid", "none");
                            j_kv_str(out, "peer_fd",  "none");
                        } else {
                            // Find which (pid, fd) owns peer_socket_id.
                            let owner = proc_snaps.iter().find_map(|(ppid, _, fds)|
                                fds.iter().find(|(_, ft2, inode2, _, _)|
                                    matches!(ft2, crate::vfs::FileType::Socket)
                                    && *inode2 == peer_socket_id)
                                .map(|(fd2, _, _, _, _)| (*ppid, *fd2)));
                            match owner {
                                Some((ppid, pfd)) => {
                                    let _ = write!(out, r#""peer_pid":{},"peer_fd":{},"#, ppid, pfd);
                                }
                                None => {
                                    j_kv_str(out, "peer_pid", "unowned");
                                    j_kv_str(out, "peer_fd",  "unowned");
                                }
                            }
                        }
                    }
                    // For pipes: find the opposite end.
                    if matches!(ft, crate::vfs::FileType::Pipe) {
                        let is_write = flags & 1 == 1;
                        let peer = proc_snaps.iter().find_map(|(ppid, _, fds)|
                            fds.iter().find(|(_, ft2, inode2, fl, _)|
                                matches!(ft2, crate::vfs::FileType::Pipe)
                                && *inode2 == *inode
                                && (fl & 1 == 1) != is_write)
                            .map(|(fd2, _, _, _, _)| (*ppid, *fd2)));
                        match peer {
                            Some((ppid, pfd)) => {
                                let _ = write!(out, r#""peer_pid":{},"peer_fd":{},"#, ppid, pfd);
                            }
                            None => {
                                j_kv_str(out, "peer_pid", "none");
                                j_kv_str(out, "peer_fd",  "none");
                            }
                        }
                    }
                    if !path.is_empty() { j_kv_str(out, "path", path); }
                }
                None => {
                    j_kv_str(out, "fd_kind", "unresolved");
                }
            }
            j_trim_comma(out);
            out.push('}');
            return;
        }
        if nr == NR_FUTEX {
            // FUTEX waiter without a queue entry — likely either FUTEX_WAKE
            // beat us out of the wait queue (and we just haven't returned
            // yet) or a non-WAIT futex op.  Surface arg0 (uaddr) so the
            // caller can still cross-reference.
            out.push('{');
            j_kv_str(out, "kind", "futex-other");
            j_str(out, "uaddr"); out.push(':'); j_hex(out, arg0);
            out.push('}');
            return;
        }
    }

    // 6. Catch-all: state may still be informative even without a syscall.
    out.push('{');
    j_kv_str(out, "kind", "unknown");
    if clear_child_tid != 0 {
        // Newly-spawned thread or one that's about to exit cleanly.
        j_str(out, "clear_child_tid"); out.push(':'); j_hex(out, clear_child_tid);
        out.push(',');
    }
    j_trim_comma(out);
    out.push('}');
}

/// Render a one-line `wait=KIND[,kv]*` description for the serial mirror.
/// Mirrors `emit_wait_classification`'s taxonomy but in a flat suffix shape
/// the harness can `wait=(.*)$` capture.  Same classifier inputs.
#[allow(clippy::too_many_arguments)]
fn render_wait_compact(
    out: &mut String,
    tid: u64,
    pid: u64,
    wake_tick: u64,
    clear_child_tid: u64,
    vfork_parent_tid: Option<u64>,
    sample: Option<&crate::proc::sample::TidSyscallSample>,
    tid_to_futex: &alloc::collections::BTreeMap<u64, (u64, u64)>,
    proc_snaps: &[ProcFdRow],
    sock_snaps: &[crate::net::unix::SocketSnap],
) {
    use core::fmt::Write;
    if let Some((fp, uaddr)) = tid_to_futex.get(&tid).copied() {
        let _ = write!(out, "wait=futex,fpid={},uaddr={:#x}", fp, uaddr);
        return;
    }
    if let Some(parent_tid) = vfork_parent_tid {
        let _ = write!(out, "wait=vfork-complete,parent_tid={}", parent_tid);
        return;
    }
    if let Some(s) = sample {
        let nr = s.last_syscall_nr;
        let arg0 = s.last_syscall_arg0;
        if matches!(nr, NR_NANOSLEEP | NR_CLOCK_NANOSLEEP)
            && wake_tick != u64::MAX && wake_tick != 0 {
            let _ = write!(out, "wait=sleep,wake_tick={}", wake_tick);
            return;
        }
        if is_poll_family(nr) {
            let _ = write!(out, "wait=poll-bell,nr={},arg0={:#x}", nr, arg0);
            return;
        }
        if is_fd_blocking(nr) {
            let fd = arg0 as usize;
            let resolved = proc_snaps.iter().find(|(p, _, _)| *p == pid)
                .and_then(|(_, _, fds)| fds.iter()
                    .find(|(i, _, _, _, _)| *i == fd));
            let _ = write!(out, "wait=fd-blocked,nr={},fd={}", nr, fd);
            match resolved {
                Some((_, ft, inode, flags, _path)) => {
                    let _ = write!(out, ",fd_kind={},inode={}", file_type_str(*ft), inode);
                    if matches!(ft, crate::vfs::FileType::Socket) {
                        let peer_socket_id = sock_snaps.iter()
                            .find(|s| s.id == *inode)
                            .map(|s| s.peer_id).unwrap_or(u64::MAX);
                        if peer_socket_id == u64::MAX {
                            out.push_str(",peer=none");
                        } else {
                            let owner = proc_snaps.iter().find_map(|(ppid, _, fds)|
                                fds.iter().find(|(_, ft2, inode2, _, _)|
                                    matches!(ft2, crate::vfs::FileType::Socket)
                                    && *inode2 == peer_socket_id)
                                .map(|(fd2, _, _, _, _)| (*ppid, *fd2)));
                            match owner {
                                Some((pp, pf)) => { let _ = write!(out, ",peer_pid={},peer_fd={}", pp, pf); }
                                None => out.push_str(",peer=unowned"),
                            }
                        }
                    } else if matches!(ft, crate::vfs::FileType::Pipe) {
                        let is_write = flags & 1 == 1;
                        let peer = proc_snaps.iter().find_map(|(ppid, _, fds)|
                            fds.iter().find(|(_, ft2, inode2, fl, _)|
                                matches!(ft2, crate::vfs::FileType::Pipe)
                                && *inode2 == *inode
                                && (fl & 1 == 1) != is_write)
                            .map(|(fd2, _, _, _, _)| (*ppid, *fd2)));
                        match peer {
                            Some((pp, pf)) => { let _ = write!(out, ",peer_pid={},peer_fd={}", pp, pf); }
                            None => out.push_str(",peer=none"),
                        }
                    }
                }
                None => out.push_str(",fd_kind=unresolved"),
            }
            return;
        }
        if nr == NR_FUTEX {
            let _ = write!(out, "wait=futex-other,uaddr={:#x}", arg0);
            return;
        }
    }
    out.push_str("wait=unknown");
    if clear_child_tid != 0 {
        let _ = write!(out, ",clear_child_tid={:#x}", clear_child_tid);
    }
}

// ── rip-trace ────────────────────────────────────────────────────────────────
//
// Userspace RIP sampler for one TID over a fixed time window.  Polls the
// per-TID `proc::sample` slot every kernel tick (~10 ms at the 100 Hz
// scheduler cadence) for the requested wall-clock window, walks the
// user-mode frame-pointer chain on each fresh sample, and returns a
// top-N histogram of RIPs and unique RBP-chain prefixes.
//
// Motivation: kdb `proc-list` / `proc` / `thread-park-audit` emit the
// frozen `user_entry_rip` (set once at thread creation), which is
// misleading for diagnosing userspace plateaux — a long-running thread
// looks parked at ld.so's trampoline forever even when it is actively
// looping inside libxul.  This op samples the *current* user RIP across
// the window so the host can decide which library / function is
// responsible without an external profiler.
//
// Request shape:
//   { "op": "rip-trace", "tid": N, "ms": N }
//
// Response shape:
//   { "tid": N, "pid": N, "ms_requested": N, "samples": N,
//     "errors": { "rbp_fault": N, "no_sample": N, "torn_read": N,
//                 "rsp_scan_faults": N },
//     "top_rips": [ { "rip": "0x...", "count": N, "page": "0x..." }, ... ],
//     "top_rbp_chains":
//        [ { "chain": ["0x..", "0x..", "0x.."], "count": N }, ... ],
//     "top_rsp_scan":
//        [ { "addr": "0x..", "count": N, "page": "0x..." }, ... ] }
//
// `top_rsp_scan` lists user-stack words above RSP that look like
// canonical user-code return addresses, ranked by frequency across the
// sampling window.  This is the fallback for `-fomit-frame-pointer`
// binaries (firefox-bin/libxul) where the RBP chain terminates at depth
// 1 because RBP is used as a general-purpose register; addresses that
// occur in N out of N samples are almost certainly real saved-RIPs from
// frames that the RBP walker could not reach.
//
// The op MUST NOT pause or freeze the target TID — it is purely
// observational.  It is also bounded in cost: the histogram tables are
// fixed-capacity and trimmed before emit, and the sample loop yields
// one tick per iteration via `proc::sleep_ticks(1)` (the same cadence
// the kdb pump thread itself uses between TCP polls).
//
// Page-table walks of foreign user memory use the target process's
// CR3 (loaded once at op entry) via the same software-walk path as
// `proc::sample::maybe_sample` — see Intel SDM Vol 3A §4.5 for the
// 4-level paging walk and §8.2.3 for the same-cache-line TSO guarantee
// that lets us read RIP/RBP/seq from the slot without locking.
const RIP_TRACE_MAX_MS: u64 = 5_000;
const RIP_TRACE_TOP_N: usize = 10;
const RIP_TRACE_RBP_MAX_FRAMES: usize = 10;
/// Words above RSP to scan for return-address candidates.  The 96-word
/// (768 B) window picks up the typical 10-15 frames of an active call
/// stack without inflating cost — each word is one software page-walk
/// look-up via `proc::sample::read_user_u64_at`.
const RIP_TRACE_RSP_SCAN_WORDS: u64 = 96;

fn op_rip_trace(req: &str, out: &mut String) {
    use core::fmt::Write;

    let tid = match extract_field(req, "tid").and_then(|s| parse_u64(&s)) {
        Some(t) if t != 0 => t,
        _ => { out.push_str(r#"{"error":"missing or invalid 'tid'"}"#); return; }
    };
    let ms = extract_field(req, "ms")
        .and_then(|s| parse_u64(&s))
        .unwrap_or(1000);
    let ms = ms.clamp(1, RIP_TRACE_MAX_MS);

    // Resolve the owning PID and its CR3 up front.  If the thread is
    // gone by the time we ask, return a deterministic error rather
    // than silently producing an empty histogram.
    let pid = {
        let threads = match try_lock_brief(&THREAD_TABLE) {
            Some(g) => g,
            None => { out.push_str(r#"{"busy":"THREAD_TABLE held"}"#); return; }
        };
        match threads.iter().find(|t| t.tid == tid) {
            Some(t) => t.pid,
            None => {
                let _ = write!(out,
                    r#"{{"error":"tid {} not found"}}"#, tid);
                return;
            }
        }
    };
    let cr3 = match crate::proc::get_process_cr3(pid) {
        Some(c) => c,
        None => {
            let _ = write!(out, r#"{{"error":"pid {} has no cr3"}}"#, pid);
            return;
        }
    };

    // ── Sampling loop ───────────────────────────────────────────────
    //
    // Each iteration: sleep 1 tick, then read the slot's (rip, rbp,
    // seq) triple.  Only count a sample if `seq` advanced since the
    // previous observation — otherwise the kernel hasn't produced a
    // new Ring-3 tick for this TID (either the thread was off-CPU or
    // in kernel mode the whole interval) and we'd otherwise inflate
    // the histogram by repeating the same RIP.
    let ticks_to_run = (ms.saturating_add(9) / 10).max(1);  // 10 ms/tick
    let mut last_seq: u64 = 0;
    let mut samples: u64 = 0;
    let mut errors_no_sample: u64 = 0;
    let mut errors_rbp_fault: u64 = 0;
    // `errors_torn_read` is reserved for future extension when the
    // sampler exposes a "writer was mid-update" channel; today
    // `read_user_rip` collapses that case to None and we count it as
    // a no_sample tick.  Emitted as 0 to keep the JSON schema stable
    // for future-proofed callers.
    let errors_torn_read: u64 = 0;

    // Small bounded histograms.  RIP buckets keyed by full RIP (we
    // don't bucket by page here because the response includes the
    // page for the caller anyway).  RBP chain keyed by tuple-encoded
    // string (cheap; max RIP_TRACE_RBP_MAX_FRAMES frames).
    let mut rip_hist: alloc::collections::BTreeMap<u64, u64> =
        alloc::collections::BTreeMap::new();
    let mut chain_hist:
        alloc::collections::BTreeMap<alloc::vec::Vec<u64>, u64> =
        alloc::collections::BTreeMap::new();
    // RSP-scan histogram: words found above the user RSP that look like
    // canonical user-code return addresses (canonical low-half, low bit
    // clear, > 0x10000).  Mozilla's firefox-bin/libxul build with
    // `-fomit-frame-pointer` so the RBP chain frequently terminates at
    // depth 1.  Stack-word inspection is the standard fallback in any
    // sampling profiler that lacks DWARF unwind info.
    let mut rsp_scan_hist: alloc::collections::BTreeMap<u64, u64> =
        alloc::collections::BTreeMap::new();
    let mut rsp_scan_faults: u64 = 0;

    for _ in 0..ticks_to_run {
        crate::proc::sleep_ticks(1);
        match crate::proc::sample::read_user_rip_rsp(tid) {
            None => { errors_no_sample += 1; }
            Some((_, _, _, seq)) if seq == last_seq => {
                // Same observation as last iteration — TID didn't run
                // in Ring 3 during this tick (kernel-bound, off-CPU,
                // or terminated).  Don't double-count.
                errors_no_sample += 1;
            }
            Some((rip, rbp, rsp, seq)) => {
                if rip == 0 {
                    // Slot owned by `tid` but the sampler has never
                    // observed a non-zero Ring-3 RIP — treat as a
                    // no-sample tick.
                    errors_no_sample += 1;
                    last_seq = seq;
                    continue;
                }
                last_seq = seq;
                samples += 1;
                *rip_hist.entry(rip).or_insert(0) += 1;

                // Walk the user RBP chain via the foreign CR3.  All
                // reads are software page-table walks under
                // `proc::sample::read_user_u64_at` — they cannot
                // fault.  Stop on the first unmapped slot, on a non-
                // ascending RBP (cycle / descent guard), on kernel-
                // half pointers, or on the depth cap.  Record at
                // least the head RIP even if the chain immediately
                // terminates so the caller can still see the
                // sampling distribution.
                let mut chain: alloc::vec::Vec<u64> =
                    alloc::vec::Vec::with_capacity(RIP_TRACE_RBP_MAX_FRAMES);
                chain.push(rip);
                let mut cur = rbp;
                let mut chain_faulted = false;
                for _ in 1..RIP_TRACE_RBP_MAX_FRAMES {
                    if cur == 0 || cur < 0x1000 { break; }
                    if cur >= astryx_shared::KERNEL_VIRT_BASE { break; }
                    if cur & 0x7 != 0 { break; }
                    let saved_rbp = match
                        crate::proc::sample::read_user_u64_at(cr3, cur)
                    {
                        Some(v) => v,
                        None => { chain_faulted = true; break; }
                    };
                    let saved_rip = match
                        crate::proc::sample::read_user_u64_at(cr3, cur.wrapping_add(8))
                    {
                        Some(v) => v,
                        None => { chain_faulted = true; break; }
                    };
                    chain.push(saved_rip);
                    if saved_rbp <= cur { break; }
                    cur = saved_rbp;
                }
                if chain_faulted { errors_rbp_fault += 1; }
                *chain_hist.entry(chain).or_insert(0) += 1;

                // RSP-scan fallback.  Scan up to RIP_TRACE_RSP_SCAN_WORDS
                // qwords above RSP.  Filter:
                //   - canonical user-half (< KERNEL_VIRT_BASE) and not in
                //     the kernel canonical hole
                //   - non-trivial (> 0x10000 i.e. above the unmapped first
                //     64 KiB)
                //   - even-byte alignment (return addresses are byte-
                //     aligned after `call`; we only require LSB clear
                //     because most call-site successor instructions are
                //     2-byte+ aligned in practice, but allow any byte)
                //   - the candidate's PAGE must be mapped under cr3 (we
                //     don't validate executability here — the caller's
                //     symbol-table lookup will tell us if it's code)
                //
                // A real return address may share its page with data, so
                // we cannot demand X-bit visibility from a software page
                // walk (we don't know which library's text-section pages
                // are R-X without an aux table).  This is a heuristic
                // filter, not a proof.  False positives are tolerable —
                // the caller groups by histogram count and only the most-
                // frequent candidates are meaningful.
                if rsp != 0 && rsp >= 0x1000 && rsp < astryx_shared::KERNEL_VIRT_BASE {
                    for i in 0..RIP_TRACE_RSP_SCAN_WORDS {
                        let va = rsp.wrapping_add(i * 8);
                        if va >= astryx_shared::KERNEL_VIRT_BASE { break; }
                        let w = match
                            crate::proc::sample::read_user_u64_at(cr3, va)
                        {
                            Some(v) => v,
                            None => { rsp_scan_faults += 1; break; }
                        };
                        // Canonical low-half user address?
                        if w < 0x10000 { continue; }
                        if w >= astryx_shared::KERNEL_VIRT_BASE { continue; }
                        // Bucket by full address.  Caller resolves to
                        // library/symbol via the FFTEST/mmap-so table.
                        *rsp_scan_hist.entry(w).or_insert(0) += 1;
                    }
                }
            }
        }
    }

    // ── Rank top-N RIPs and chains ───────────────────────────────────
    let mut rip_vec: alloc::vec::Vec<(u64, u64)> =
        rip_hist.into_iter().map(|(k, v)| (k, v)).collect();
    rip_vec.sort_by(|a, b| b.1.cmp(&a.1));
    rip_vec.truncate(RIP_TRACE_TOP_N);

    let mut chain_vec: alloc::vec::Vec<(alloc::vec::Vec<u64>, u64)> =
        chain_hist.into_iter().collect();
    chain_vec.sort_by(|a, b| b.1.cmp(&a.1));
    chain_vec.truncate(RIP_TRACE_TOP_N);

    let mut rsp_scan_vec: alloc::vec::Vec<(u64, u64)> =
        rsp_scan_hist.into_iter().collect();
    rsp_scan_vec.sort_by(|a, b| b.1.cmp(&a.1));
    rsp_scan_vec.truncate(RIP_TRACE_TOP_N * 2);  // wider window — caller filters by lib

    // ── Emit response JSON ───────────────────────────────────────────
    out.push('{');
    let _ = write!(out, r#""tid":{},"pid":{},"ms_requested":{},"#, tid, pid, ms);
    let _ = write!(out, r#""ticks_polled":{},"samples":{},"#, ticks_to_run, samples);
    out.push_str(r#""errors":{"#);
    let _ = write!(out, r#""rbp_fault":{},"no_sample":{},"torn_read":{},"rsp_scan_faults":{}"#,
                   errors_rbp_fault, errors_no_sample, errors_torn_read,
                   rsp_scan_faults);
    out.push_str("},");
    out.push_str(r#""top_rips":["#);
    for (i, (rip, count)) in rip_vec.iter().enumerate() {
        if i > 0 { out.push(','); }
        out.push('{');
        j_str(out, "rip"); out.push(':'); j_hex(out, *rip); out.push(',');
        let _ = write!(out, r#""count":{},"#, count);
        j_str(out, "page"); out.push(':'); j_hex(out, *rip & !0xFFFu64);
        out.push('}');
    }
    out.push_str("],");
    out.push_str(r#""top_rbp_chains":["#);
    for (i, (chain, count)) in chain_vec.iter().enumerate() {
        if i > 0 { out.push(','); }
        out.push('{');
        out.push_str(r#""chain":["#);
        for (j, addr) in chain.iter().enumerate() {
            if j > 0 { out.push(','); }
            j_hex(out, *addr);
        }
        out.push_str("],");
        let _ = write!(out, r#""count":{}"#, count);
        out.push('}');
    }
    out.push_str("],");
    out.push_str(r#""top_rsp_scan":["#);
    for (i, (addr, count)) in rsp_scan_vec.iter().enumerate() {
        if i > 0 { out.push(','); }
        out.push('{');
        j_str(out, "addr"); out.push(':'); j_hex(out, *addr); out.push(',');
        let _ = write!(out, r#""count":{},"#, count);
        j_str(out, "page"); out.push(':'); j_hex(out, *addr & !0xFFFu64);
        out.push('}');
    }
    out.push_str("]}");

    // Mirror a one-line summary to serial so the harness has a
    // fallback path even if the JSON arm is truncated.
    crate::serial_println!(
        "[RIP-TRACE] tid={} pid={} cr3={:#x} ms={} samples={} no_sample={} \
         rbp_fault={} top_rip={:#x} top_rip_count={}",
        tid, pid, cr3, ms, samples,
        errors_no_sample, errors_rbp_fault,
        rip_vec.first().map(|(r, _)| *r).unwrap_or(0),
        rip_vec.first().map(|(_, c)| *c).unwrap_or(0),
    );
}

// ── futex-ghost-hist ─────────────────────────────────────────────────────────
//
// History-based FUTEX_WAKE_GHOST diagnostic snapshot.  Returns the
// running counters (total_wakes, woken_zero, hist_hits, waits_recorded)
// and the full per-offset histogram, then emits a `[GHOST_HIST_SUMMARY]`
// block to serial so the harness can pick it up either way.
//
// Request shape:
//   { "op": "futex-ghost-hist" }
//   { "op": "futex-ghost-hist", "enable": true }    // turn on tracking
//   { "op": "futex-ghost-hist", "enable": false }   // turn off
//   { "op": "futex-ghost-hist", "reset": true }     // reset counters + ring
//
// Response shape:
//   { "enabled": bool, "total_wakes": N, "woken_zero": N, "hist_hits": N,
//     "waits_recorded": N,
//     "offsets": [ { "off": N, "count": N }, ... ],   // non-zero buckets
//     "other": N }
//
// The diagnostic state lives in `subsys::linux::syscall::ghost_hist`;
// this op is the only structured way to read it back without scraping
// the serial transcript.  The synchronous summary emission is
// idempotent — calling it multiple times just refreshes the line.
#[cfg(any(feature = "firefox-test-core", feature = "test-mode"))]
fn op_futex_ghost_hist(req: &str, out: &mut String) {
    use core::fmt::Write;
    use core::sync::atomic::Ordering;
    use crate::subsys::linux::syscall::ghost_hist;

    // Process imperative flags first (enable/reset).  Each is independently
    // optional; both can be present in one call.
    if let Some(en) = extract_field(req, "enable") {
        let on = matches!(en.as_str(), "true" | "1" | "on" | "yes");
        ghost_hist::set_enabled(on);
    }
    if let Some(rs) = extract_field(req, "reset") {
        if matches!(rs.as_str(), "true" | "1" | "on" | "yes") {
            ghost_hist::reset_for_test();
        }
    }

    // Snapshot the current counters.  Reads are independent atomics so
    // we can race against a concurrent FUTEX_WAKE — the harness is
    // tolerant of small inconsistencies between fields when called mid-trial.
    let enabled = ghost_hist::is_enabled();
    let total_wakes = ghost_hist::GHOST_HIST_TOTAL_WAKES.load(Ordering::Relaxed);
    let woken_zero  = ghost_hist::GHOST_HIST_WOKEN_ZERO.load(Ordering::Relaxed);
    let hist_hits   = ghost_hist::GHOST_HIST_HITS.load(Ordering::Relaxed);
    let waits       = ghost_hist::GHOST_HIST_WAITS.load(Ordering::Relaxed);

    out.push('{');
    j_kv(out, "enabled", if enabled { "true" } else { "false" });
    j_kv(out, "total_wakes", &alloc::format!("{}", total_wakes));
    j_kv(out, "woken_zero",  &alloc::format!("{}", woken_zero));
    j_kv(out, "hist_hits",   &alloc::format!("{}", hist_hits));
    j_kv(out, "waits_recorded", &alloc::format!("{}", waits));
    j_kv(out, "window_ticks", &alloc::format!("{}", ghost_hist::HIST_WINDOW_TICKS));
    j_kv(out, "cluster_half_bytes",
         &alloc::format!("{}", ghost_hist::HIST_CLUSTER_HALF));

    // Per-offset histogram — emit ALL buckets with count > 0 so the
    // caller sees the full distribution.  Each entry is
    // {"off":N,"count":N}.  The "other" bucket (unaligned / out of
    // half-window) is emitted separately as `other`.
    out.push_str("\"offsets\":[");
    let mut first = true;
    for (i, slot) in ghost_hist::GHOST_HIST_OFFSET_COUNTS.iter().enumerate() {
        if i == ghost_hist::OTHER_BUCKET { continue; }
        let c = slot.load(Ordering::Relaxed);
        if c == 0 { continue; }
        if !first { out.push(','); }
        first = false;
        let off = ghost_hist::bucket_to_offset(i);
        let _ = write!(out, "{{\"off\":{},\"count\":{}}}", off, c);
    }
    out.push_str("],");
    j_kv(out, "other",
         &alloc::format!("{}",
                ghost_hist::GHOST_HIST_OFFSET_COUNTS[
                    ghost_hist::OTHER_BUCKET].load(Ordering::Relaxed)));
    j_trim_comma(out);
    out.push('}');

    // Mirror the human-readable summary block to serial so a harness
    // that called this op via the network has a parallel serial
    // record (kdb responses can race the serial pump under load; the
    // [GHOST_HIST_SUMMARY] line is the reliable side channel).
    ghost_hist::dump_summary();
}

#[cfg(not(any(feature = "firefox-test-core", feature = "test-mode")))]
fn op_futex_ghost_hist(_req: &str, out: &mut String) {
    out.push_str(r#"{"error":"futex-ghost-hist requires firefox-test or test-mode feature"}"#);
}

// ── cond-autopsy ────────────────────────────────────────────────────────────
//
// One-shot wake-target-vs-wait-addr report for a musl pthread_cond_t / mutex.
//
// The decisive recurring question at a condvar/mutex livelock is: "the waiter
// parks on uaddr X, but the wake targets uaddr Y — what is the delta, who
// holds the lock, and does the holder ever run?".  This op composes the
// already-tracked pieces into ONE structured object so the answer is a single
// argv call rather than five.
//
// Request: {"op":"cond-autopsy","pid":N,"addr":"0x..","half":N}  (half def 128)
//
// Response fields:
//   pid, addr, half
//   cr3                  — guest CR3 the user reads were resolved under
//   struct.hex           — `STRUCT_WORDS` u64 words read live from `addr`
//                          (LE-byte hex string), unmapped slots filled "..".
//   struct.mutex/.cond   — labelled musl field decode (both sets emitted;
//                          the caller picks the one matching the object).
//   waiters[]            — every FUTEX_WAITERS entry in [addr-half, addr+half]
//                          for `pid`: {tid, uaddr, delta, state, nr, rip}
//   recent_wakes[]       — recent FUTEX_WAKE targets in the same window
//                          (firefox-test/test-mode only): {tid, uaddr, delta}
//   holder               — inferred lock owner {owner_tid, owner_state,
//                          owner_runs, source}
//   verdict_hint         — wake-address-mismatch | held-lock-deadlock |
//                          owner-starved | true-lost-wakeup | benign-empty
//   summary              — one-line human gloss of the verdict
//
// Public references: pthread_cond_signal(3p), pthread_mutex_lock(3p),
// futex(2).  The musl struct field offsets used below match the public
// `pthread_cond_t` / `pthread_mutex_t` layout (musl exposes `__u.__vi[]` and
// the `_c_*` / `_m_*` accessor macros in its public headers).
//
// Bounded: ≤ 64 waiters, ≤ 64 wakes, 12 struct words → response < 4 KB.

/// Number of 64-bit words dumped from the cond/mutex object (96 bytes —
/// covers a full musl pthread_cond_t plus the head of an adjacent object).
const COND_STRUCT_WORDS: u64 = 12;

/// Decode the low-30-bit owner-tid field from a musl mutex `_m_lock` word.
/// musl stores the owning kernel TID in the low bits of `_m_lock`
/// (`__u.__vi[1]`, offset +4); the high bits carry FUTEX_WAITERS (0x8000_0000)
/// and the robust/owner-dead markers.
#[inline]
fn musl_mutex_owner_tid(m_lock_word: u32) -> u32 { m_lock_word & 0x3FFF_FFFF }

fn op_cond_autopsy(req: &str, out: &mut String) {
    use core::fmt::Write;

    let pid = match extract_field(req, "pid").and_then(|s| parse_u64(&s)) {
        Some(p) => p,
        None => { out.push_str(r#"{"error":"missing or bad 'pid'"}"#); return; }
    };
    let addr = match extract_field(req, "addr").and_then(|s| parse_u64(&s)) {
        Some(a) => a,
        None => { out.push_str(r#"{"error":"missing or bad 'addr'"}"#); return; }
    };
    if addr >= astryx_shared::KERNEL_VIRT_BASE {
        out.push_str(r#"{"error":"addr must be a user (canonical low-half) VA"}"#);
        return;
    }
    // `half` window for waiter / wake scan.  Default 128 B (covers a full
    // pthread_cond_t with margin); clamp to a sane bound so the scan stays
    // cheap and the response stays < 4 KB.
    let half = extract_field(req, "half")
        .and_then(|s| parse_u64(&s))
        .unwrap_or(128)
        .clamp(4, 0x400);

    let cr3 = match crate::proc::get_process_cr3(pid) {
        Some(c) => c,
        None => { let _ = write!(out, r#"{{"error":"pid {} has no cr3"}}"#, pid); return; }
    };

    // ── Stage 1: live struct dump ──────────────────────────────────────
    // Read COND_STRUCT_WORDS u64s via the foreign-CR3 software walk (cannot
    // fault).  None for an unmapped slot → "..".  We keep both the raw word
    // array (for the decode below) and the hex string (for the caller).
    let mut words: [Option<u64>; COND_STRUCT_WORDS as usize] =
        [None; COND_STRUCT_WORDS as usize];
    let mut struct_hex = String::with_capacity(COND_STRUCT_WORDS as usize * 16);
    let mut any_mapped = false;
    for i in 0..COND_STRUCT_WORDS {
        let va = addr.wrapping_add(i * 8);
        match crate::proc::sample::read_user_u64_at(cr3, va) {
            Some(w) => {
                words[i as usize] = Some(w);
                any_mapped = true;
                // Little-endian byte order so the hex reads as memory bytes.
                for b in 0..8 { let _ = write!(struct_hex, "{:02x}", (w >> (b * 8)) & 0xff); }
            }
            None => { struct_hex.push_str(".."); for _ in 0..14 { struct_hex.push('.'); } }
        }
    }

    // Helper: extract a 32-bit field at byte offset `off` from the dumped
    // words (assumes `off` is 4-byte aligned and within the dump).
    let u32_at = |off: u64| -> Option<u32> {
        let wi = (off / 8) as usize;
        if wi >= words.len() { return None; }
        words[wi].map(|w| if off % 8 == 0 { w as u32 } else { (w >> 32) as u32 })
    };

    // ── Stage 2: parked waiters in the window ──────────────────────────
    struct WaiterRow { tid: u64, uaddr: u64, delta: i64 }
    let lo = addr.saturating_sub(half);
    let hi = addr.saturating_add(half);
    // Resolve `addr`'s physical identity in the target pid's address space
    // BEFORE taking FUTEX_WAITERS, so the shared-namespace scan below adds no
    // lock nesting (get_process_cr3 takes PROCESS_TABLE; keeping it outside the
    // FUTEX_WAITERS guard leaves the lock graph unchanged).
    let center_phys: Option<u64> = crate::proc::get_process_cr3(pid)
        .and_then(|cr3| crate::mm::vmm::virt_to_phys_in(cr3, addr));
    let mut waiters_busy = false;
    let mut waiter_rows: Vec<WaiterRow> = Vec::new();
    match try_lock_brief(&crate::syscall::FUTEX_WAITERS) {
        Some(w) => {
            for (&(wpid, wuaddr), tids) in w.range((pid, lo)..=(pid, hi)) {
                if wpid != pid { continue; }
                if tids.is_empty() { continue; }
                for &tid in tids.iter() {
                    waiter_rows.push(WaiterRow {
                        tid, uaddr: wuaddr,
                        delta: wuaddr as i64 - addr as i64,
                    });
                    if waiter_rows.len() >= 64 { break; }
                }
                if waiter_rows.len() >= 64 { break; }
            }
            // PROCESS_SHARED waiters live in the pid-independent
            // `(FUTEX_SHARED_NS, phys)` namespace, not the `(pid, uaddr)` slice
            // scanned above.  Surface any waiter parked on `addr`'s physical
            // frame so a cross-process shared-futex wedge reports its real
            // waiter instead of appearing empty.  The `uaddr` column carries the
            // physical address for these rows (delta is in phys space).
            if let Some(cphys) = center_phys {
                let plo = cphys.saturating_sub(half);
                let phi = cphys.saturating_add(half);
                for (&(ns, wphys), tids) in
                    w.range((crate::syscall::FUTEX_SHARED_NS, plo)
                            ..=(crate::syscall::FUTEX_SHARED_NS, phi))
                {
                    if ns != crate::syscall::FUTEX_SHARED_NS { continue; }
                    if tids.is_empty() { continue; }
                    if waiter_rows.len() >= 64 { break; }
                    for &tid in tids.iter() {
                        waiter_rows.push(WaiterRow {
                            tid, uaddr: wphys,
                            delta: wphys as i64 - cphys as i64,
                        });
                        if waiter_rows.len() >= 64 { break; }
                    }
                }
            }
        }
        None => waiters_busy = true,
    }

    // ── Stage 3: thread states (for waiter + holder state lookup) ──────
    // Snapshot tid → (state, runnable) so the emit phase needs no lock.
    let mut tid_state: alloc::collections::BTreeMap<u64, (&'static str, bool)> =
        alloc::collections::BTreeMap::new();
    if let Some(tt) = try_lock_brief(&THREAD_TABLE) {
        for t in tt.iter() {
            let runnable = matches!(t.state,
                crate::proc::ThreadState::Ready | crate::proc::ThreadState::Running);
            tid_state.insert(t.tid, (thread_state_str(t.state), runnable));
        }
    }

    // ── Stage 4: recent wake targets in the window ─────────────────────
    // firefox-test/test-mode only — the per-CPU wake rings live in the
    // feature-gated futex_cluster module.  Empty otherwise.
    #[cfg(any(feature = "firefox-test-core", feature = "test-mode"))]
    let recent_wakes: alloc::vec::Vec<(u64, u64, i64)> =
        crate::subsys::linux::futex_cluster::recent_wakes_near(addr, half);
    #[cfg(not(any(feature = "firefox-test-core", feature = "test-mode")))]
    let recent_wakes: alloc::vec::Vec<(u64, u64, i64)> = alloc::vec::Vec::new();

    // ── Stage 5: holder inference ──────────────────────────────────────
    // For a mutex the owner is the low-30 bits of `_m_lock` (offset +4).
    // For a cond the "holder" is whichever thread most recently woke a
    // NON-zero-delta target (the signaller advancing a paired mutex); we
    // surface the mutex decode as primary and the cond signaller as a hint.
    let m_lock = u32_at(4);
    let m_owner_tid = m_lock.map(musl_mutex_owner_tid).filter(|&t| t != 0);
    // Cond signaller hint: nearest non-zero-delta recent wake.
    let cond_signaller: Option<u64> = recent_wakes.iter()
        .filter(|&&(_, _, d)| d != 0)
        .min_by_key(|&&(_, _, d)| d.unsigned_abs())
        .map(|&(tid, _, _)| tid);
    let (owner_tid, owner_source): (Option<u64>, &'static str) = match m_owner_tid {
        Some(t) => (Some(t as u64), "m_lock"),
        None => (cond_signaller, if cond_signaller.is_some() { "cond_signaller" } else { "none" }),
    };
    let owner_state_run = owner_tid.and_then(|t| tid_state.get(&t).copied());

    // ── Stage 6: verdict ───────────────────────────────────────────────
    // Decision logic (matches the 4-case audit shape):
    //   benign-empty        : no waiter anywhere in the window
    //   true-lost-wakeup     : a waiter parks EXACTLY at `addr` (delta 0) but
    //                          the object shows no live owner & a wake fired
    //   wake-address-mismatch: a waiter parks at a NON-zero delta and a
    //                          recent wake targets a DIFFERENT slot in-window
    //   held-lock-deadlock   : an owner is named and is NOT runnable
    //   owner-starved        : an owner is named, IS runnable, yet a waiter
    //                          is still parked (owner hasn't been scheduled)
    let waiter_at_exact = waiter_rows.iter().any(|w| w.delta == 0);
    let waiter_at_offset = waiter_rows.iter().any(|w| w.delta != 0);
    let wake_offset_mismatch = recent_wakes.iter().any(|&(_, _, d)| d != 0)
        && waiter_rows.iter().any(|w| !recent_wakes.iter().any(|&(_, u, _)| u == w.uaddr));
    let (verdict, reason): (&'static str, &'static str) = if waiter_rows.is_empty() {
        ("benign-empty", "no parked waiter in the cluster window")
    } else if let Some((_, runnable)) = owner_state_run {
        if !runnable {
            ("held-lock-deadlock", "named lock owner is not runnable")
        } else if waiter_at_offset || waiter_at_exact {
            ("owner-starved", "owner is runnable but a waiter is still parked")
        } else {
            ("benign-empty", "owner runnable, no blocked waiter")
        }
    } else if wake_offset_mismatch || (waiter_at_offset && !waiter_at_exact) {
        ("wake-address-mismatch", "waiter parked at a delta the wake never targeted")
    } else if waiter_at_exact {
        ("true-lost-wakeup", "waiter parked exactly at addr; no owner, wake missed")
    } else {
        ("benign-empty", "waiters present but classification inconclusive")
    };

    // ── Stage 7: emit JSON ─────────────────────────────────────────────
    out.push('{');
    j_kv(out, "pid", &alloc::format!("{}", pid));
    j_str(out, "addr"); out.push(':'); j_hex(out, addr); out.push(',');
    j_str(out, "cr3");  out.push(':'); j_hex(out, cr3);  out.push(',');
    j_kv(out, "half", &alloc::format!("{}", half));

    // struct
    out.push_str("\"struct\":{");
    j_kv_str(out, "hex", &struct_hex);
    j_kv(out, "any_mapped", if any_mapped { "true" } else { "false" });
    // mutex decode
    out.push_str("\"mutex\":{");
    if let Some(l) = m_lock {
        j_str(out, "m_lock"); out.push(':'); j_hex(out, l as u64); out.push(',');
        j_kv(out, "owner_tid", &alloc::format!("{}", musl_mutex_owner_tid(l)));
        j_kv(out, "waiters_bit", if l & 0x8000_0000 != 0 { "true" } else { "false" });
    }
    if let Some(w) = u32_at(8) { j_str(out, "m_waiters"); out.push(':'); j_hex(out, w as u64); out.push(','); }
    j_trim_comma(out); out.push_str("},");
    // cond decode
    out.push_str("\"cond\":{");
    if let Some(s) = u32_at(8)  { j_str(out, "c_seq");      out.push(':'); j_hex(out, s as u64); out.push(','); }
    if let Some(s) = u32_at(12) { j_str(out, "c_waiters");  out.push(':'); j_hex(out, s as u64); out.push(','); }
    if let Some(s) = u32_at(0)  { j_str(out, "c_lock");     out.push(':'); j_hex(out, s as u64); out.push(','); }
    j_trim_comma(out); out.push('}');   // close "cond"
    out.push('}');                       // close "struct"
    out.push(',');

    // waiters
    if waiters_busy { out.push_str("\"waiters_busy\":true,"); }
    out.push_str("\"waiters\":[");
    for (i, w) in waiter_rows.iter().enumerate() {
        if i > 0 { out.push(','); }
        let (st, _) = tid_state.get(&w.tid).copied().unwrap_or(("?", false));
        let (nr, rip) = match crate::proc::sample::read_sample(w.tid) {
            Some(s) => (s.last_syscall_nr, s.last_user_rip),
            None => (u64::MAX, 0),
        };
        out.push('{');
        j_kv(out, "tid", &alloc::format!("{}", w.tid));
        j_str(out, "uaddr"); out.push(':'); j_hex(out, w.uaddr); out.push(',');
        j_kv(out, "delta", &alloc::format!("{}", w.delta));
        j_kv_str(out, "state", st);
        if nr != u64::MAX { j_kv(out, "nr", &alloc::format!("{}", nr)); }
        j_str(out, "rip"); out.push(':'); j_hex(out, rip); out.push(',');
        j_trim_comma(out);
        out.push('}');
    }
    out.push_str("],");

    // recent_wakes
    out.push_str("\"recent_wakes\":[");
    for (i, &(tid, u, d)) in recent_wakes.iter().enumerate() {
        if i > 0 { out.push(','); }
        out.push('{');
        j_kv(out, "tid", &alloc::format!("{}", tid));
        j_str(out, "uaddr"); out.push(':'); j_hex(out, u); out.push(',');
        j_kv(out, "delta", &alloc::format!("{}", d));
        j_trim_comma(out);
        out.push('}');
    }
    out.push_str("],");

    // holder
    out.push_str("\"holder\":{");
    match owner_tid {
        Some(t) => {
            j_kv(out, "owner_tid", &alloc::format!("{}", t));
            let (st, runs) = owner_state_run.unwrap_or(("unknown", false));
            j_kv_str(out, "owner_state", st);
            j_kv(out, "owner_runs", if runs { "true" } else { "false" });
        }
        None => { j_kv(out, "owner_tid", "0"); j_kv_str(out, "owner_state", "none"); j_kv(out, "owner_runs", "false"); }
    }
    j_kv_str(out, "source", owner_source);
    j_trim_comma(out); out.push_str("},");

    j_kv_str(out, "verdict_hint", verdict);
    j_kv_str(out, "reason", reason);
    j_trim_comma(out);
    out.push('}');

    // Serial mirror for TCP-drain recovery (mirrors op_thread_park_audit's
    // [THREAD-PARK] side channel).  One compact line; the harness can
    // reconstruct the verdict from serial even if the JSON envelope is
    // truncated mid-flight under load.
    crate::serial_println!(
        "[COND-AUTOPSY] pid={} addr={:#x} verdict={} waiters={} recent_wakes={} \
         owner_tid={} owner_runs={} reason={}",
        pid, addr, verdict, waiter_rows.len(), recent_wakes.len(),
        owner_tid.unwrap_or(0),
        owner_state_run.map(|(_, r)| r).unwrap_or(false),
        reason
    );
}

fn file_type_str(ft: crate::vfs::FileType) -> &'static str {
    use crate::vfs::FileType::*;
    match ft {
        Socket => "socket",
        Pipe => "pipe",
        RegularFile => "regular",
        Directory => "directory",
        SymLink => "symlink",
        CharDevice => "char-device",
        BlockDevice => "block-device",
        EventFd => "eventfd",
        TimerFd => "timerfd",
        SignalFd => "signalfd",
        InotifyFd => "inotifyfd",
        PtyMaster => "pty-master",
        PtySlave => "pty-slave",
    }
}

// ── futex-stats ──────────────────────────────────────────────────────────────
//
// Surfaces the counters from `subsys::linux::futex_cluster` plus the existing
// `FUTEX_WAKE_GHOST` counter from `subsys::linux::syscall`.  The qemu-harness
// front-end uses this to verify the cluster-wake compensation is firing
// during firefox-test runs.  Per POSIX `pthread_cond_signal(3p)` the wake
// recovery upholds the at-least-one-unblocked guarantee when older glibc
// loses the race documented at the public bug
// <https://sourceware.org/bugzilla/show_bug.cgi?id=25847>.
#[cfg(any(feature = "firefox-test-core", feature = "test-mode"))]
fn op_futex_stats(out: &mut String) {
    use core::fmt::Write;
    let s = crate::subsys::linux::futex_cluster::stats();
    let ghost = crate::subsys::linux::syscall::FUTEX_WAKE_GHOST_COUNT
        .load(core::sync::atomic::Ordering::Relaxed);
    out.push('{');
    let _ = write!(
        out,
        r#""cluster_wake_enabled":{},"#,
        if s.enabled { "true" } else { "false" }
    );
    let _ = write!(out, r#""cluster_wake_attempts":{},"#,      s.attempts);
    let _ = write!(out, r#""cluster_wake_recoveries":{},"#,    s.recoveries);
    let _ = write!(out, r#""cluster_wake_misses":{},"#,        s.misses);
    let _ = write!(out, r#""cluster_wake_no_candidates":{},"#, s.no_candidates);
    let _ = write!(out, r#""futex_wake_ghost":{}"#,            ghost);
    out.push('}');
}

// ── futex-set-cluster-wake ───────────────────────────────────────────────────
//
// Runtime toggle for the bounded broadcast-within-cluster wake compensation.
// Request:
//   {"op":"futex-set-cluster-wake","on":true}   or "false"
// Default is ON when the kernel was built with `firefox-test`, OFF otherwise.
// Production safety: operator must explicitly opt-in via this kdb command
// on a stock build.
#[cfg(any(feature = "firefox-test-core", feature = "test-mode"))]
fn op_futex_set_cluster_wake(req: &str, out: &mut String) {
    use core::fmt::Write;
    let on_field = extract_field(req, "on").map(|v| v.to_ascii_lowercase());
    let new_state = match on_field.as_deref() {
        Some("true") | Some("1") | Some("on")  => Some(true),
        Some("false") | Some("0") | Some("off") => Some(false),
        _ => None,
    };
    match new_state {
        Some(v) => {
            crate::subsys::linux::futex_cluster::set_enabled(v);
            let _ = write!(
                out,
                r#"{{"cluster_wake_enabled":{}}}"#,
                if v { "true" } else { "false" }
            );
        }
        None => {
            let current = crate::subsys::linux::futex_cluster::is_enabled();
            let _ = write!(
                out,
                r#"{{"error":"missing or unrecognised 'on' field","cluster_wake_enabled":{}}}"#,
                if current { "true" } else { "false" }
            );
        }
    }
}

// ── net-ipver ─────────────────────────────────────────────────────────────────
//
// Read or toggle the runtime IPv4/IPv6 address-family enable flags
// (net::ipver).  One-shot, structured JSON.
//
//   {"op":"net-ipver"}                          → report current state
//   {"op":"net-ipver","family":"6","state":"off"}  → disable IPv6, then report
//   {"op":"net-ipver","family":"4","state":"on"}   → enable IPv4, then report
//
// Always emits the full {ipv4_enabled, ipv6_enabled} state so a caller never
// needs a second round-trip to read back the effect of a toggle.
fn op_net_ipver(req: &str, out: &mut String) {
    use core::fmt::Write;
    let family = extract_field(req, "family");
    let state  = extract_field(req, "state").map(|v| v.to_ascii_lowercase());

    // Apply a toggle only when BOTH family and a recognised state are present.
    let mut applied: Option<&'static str> = None;
    let mut bad: Option<&'static str> = None;
    if let Some(fam) = family.as_deref() {
        let on = match state.as_deref() {
            Some("on") | Some("1") | Some("true")  | Some("enable")  => Some(true),
            Some("off") | Some("0") | Some("false") | Some("disable") => Some(false),
            _ => None,
        };
        match (fam, on) {
            ("4", Some(v)) => { crate::net::ipver::set_ipv4_enabled(v); applied = Some("ipv4"); }
            ("6", Some(v)) => { crate::net::ipver::set_ipv6_enabled(v); applied = Some("ipv6"); }
            (_, None)      => { bad = Some("missing or unrecognised 'state' (expected on|off)"); }
            _              => { bad = Some("unrecognised 'family' (expected 4 or 6)"); }
        }
    }

    let v4 = crate::net::ipver::ipv4_enabled();
    let v6 = crate::net::ipver::ipv6_enabled();
    out.push('{');
    if let Some(a) = applied { let _ = write!(out, r#""applied":"{}","#, a); }
    if let Some(e) = bad     { let _ = write!(out, r#""error":"{}","#, e); }
    let _ = write!(
        out,
        r#""ipv4_enabled":{},"ipv6_enabled":{}}}"#,
        if v4 { "true" } else { "false" },
        if v6 { "true" } else { "false" },
    );
}

// ── socket-poll ─────────────────────────────────────────────────────────────
//
// Per-AF_INET-socket poll-readiness divergence report.  Names, per socket,
// the readiness `poll_revents` computes AND the TCB state resolved by
// local-port-only vs the exact 4-tuple; `divergent` flags the sticky-POLLIN
// / spurious-EOF condition (a sibling TCB on the same local port being
// mis-attributed).  A [SOCKPOLL] serial mirror is emitted so the result
// survives a vCPU-monopoly busy-poll livelock (kdb starved).
fn op_socket_poll(out: &mut String) {
    use core::fmt::Write;
    fn st_name(s: Option<crate::net::tcp::TcpState>) -> &'static str {
        use crate::net::tcp::TcpState::*;
        match s {
            Some(Closed) => "CLOSED", Some(Listen) => "LISTEN",
            Some(SynSent) => "SYN_SENT", Some(SynReceived) => "SYN_RCVD",
            Some(Established) => "ESTABLISHED", Some(FinWait1) => "FIN_WAIT_1",
            Some(FinWait2) => "FIN_WAIT_2", Some(CloseWait) => "CLOSE_WAIT",
            Some(LastAck) => "LAST_ACK", Some(TimeWait) => "TIME_WAIT",
            None => "NONE",
        }
    }
    let diag = crate::net::socket::snapshot_poll_diag();
    let mut divergent = 0usize;
    let mut sticky_in = 0usize;
    out.push('{');
    let _ = write!(out, r#""count":{},"sockets":["#, diag.len());
    for (i, d) in diag.iter().enumerate() {
        if i > 0 { out.push(','); }
        out.push('{');
        j_kv(out, "id", &alloc::format!("{}", d.id));
        j_kv_str(out, "type", if d.is_tcp { "tcp" } else { "udp" });
        j_kv(out, "local_port", &alloc::format!("{}", d.local_port));
        j_kv_str(out, "remote", &alloc::format!("{}.{}.{}.{}:{}",
            d.remote_ip[0], d.remote_ip[1], d.remote_ip[2], d.remote_ip[3],
            d.remote_port));
        j_kv(out, "connected", if d.connected { "true" } else { "false" });
        j_kv(out, "bound", if d.bound { "true" } else { "false" });
        j_kv(out, "read_ready", if d.read_ready { "true" } else { "false" });
        j_kv(out, "write_ready", if d.write_ready { "true" } else { "false" });
        j_kv(out, "rdhup", if d.rdhup { "true" } else { "false" });
        j_kv(out, "hup", if d.hup { "true" } else { "false" });
        j_kv(out, "recv_len", &alloc::format!("{}", d.recv_len));
        j_kv(out, "send_len", &alloc::format!("{}", d.send_len));
        j_kv_str(out, "port_state", st_name(d.port_state));
        j_kv_str(out, "tuple_state", st_name(d.tuple_state));
        j_kv(out, "siblings_on_port", &alloc::format!("{}", d.siblings_on_port));
        j_kv(out, "divergent", if d.divergent { "true" } else { "false" });
        j_trim_comma(out);
        out.push('}');
        if d.divergent {
            divergent += 1;
            // Sticky POLLIN: poll reports readable but the exact-flow TCB has
            // no buffered data and is not at a genuine EOF — recv can't drain.
            if d.read_ready && d.recv_len == 0
               && matches!(d.tuple_state, Some(crate::net::tcp::TcpState::Established)) {
                sticky_in += 1;
            }
            crate::serial_println!(
                "[SOCKPOLL] DIVERGENT id={} lport={} remote={}.{}.{}.{}:{} \
                 port_state={} tuple_state={} read_ready={} recv_len={} \
                 siblings={}",
                d.id, d.local_port,
                d.remote_ip[0], d.remote_ip[1], d.remote_ip[2], d.remote_ip[3],
                d.remote_port, st_name(d.port_state), st_name(d.tuple_state),
                d.read_ready, d.recv_len, d.siblings_on_port);
        }
    }
    let _ = write!(out, r#"],"divergent":{},"sticky_pollin":{}}}"#,
                   divergent, sticky_in);
    crate::serial_println!(
        "[SOCKPOLL] summary sockets={} divergent={} sticky_pollin={}",
        diag.len(), divergent, sticky_in);
}

// ── procmaps ──────────────────────────────────────────────────────────────────
//
// Terse file-backed VMA map for one process.  Modeled on the Linux
// /proc/<pid>/maps format documented in proc(5) (Linux man-pages 6.7,
// §"/proc/[pid]/maps") but emitted as JSON for harness consumption.
//
// For each file-backed VMA we emit:
//   base, end, prot, name, first_page_phys
// `first_page_phys` is the physical address of the page mapping the first
// byte of the VMA, derived by walking the process's PML4.  This anchors
// the ASLR base for any ELF image (libxul, ld-musl, etc.) so a harness
// caller can run `addr2line` on the kernel's symbol-bearing copy of the
// binary.
fn op_procmaps(req: &str, out: &mut String) {
    use core::fmt::Write;
    let pid = match extract_field(req, "pid").and_then(|s| parse_u64(&s)) {
        Some(p) => p,
        None => { out.push_str(r#"{"error":"missing or bad 'pid'"}"#); return; }
    };
    // Optional filter: when `min_x=<bytes>` is set, emit ONLY executable (r-x)
    // VMAs at least that many bytes long.  The full VMA list of a Firefox
    // process overflows MAX_RESP_BYTES (truncating mid-record); this filter
    // returns just the large code regions (libxul is the only >50 MiB r-x
    // mapping), giving the ASLR base in a small, always-parseable response.
    let min_x: u64 = extract_field(req, "min_x").and_then(|s| parse_u64(&s)).unwrap_or(0);

    struct VmaRow {
        base: u64, end: u64, prot: u32, name: alloc::string::String, phys: Option<u64>,
    }

    let pt = match try_lock_brief(&PROCESS_TABLE) {
        Some(g) => g,
        None => {
            out.push_str(r#"{"busy":"PROCESS_TABLE held"}"#);
            return;
        }
    };
    let snap: Option<(u64, alloc::vec::Vec<VmaRow>)> = pt.iter().find(|p| p.pid == pid).map(|p| {
        let rows: alloc::vec::Vec<VmaRow> = match &p.vm_space {
            Some(vs) => vs.areas.iter().map(|a| {
                let phys = crate::mm::vmm::virt_to_phys_in(p.cr3, a.base);
                VmaRow {
                    base: a.base, end: a.end(), prot: a.prot,
                    name: alloc::string::String::from(a.name),
                    phys,
                }
            }).collect(),
            None => alloc::vec::Vec::new(),
        };
        (p.cr3, rows)
    });
    drop(pt);

    let (cr3, rows) = match snap {
        Some(s) => s,
        None => {
            let _ = write!(out, r#"{{"error":"pid {} not found"}}"#, pid);
            return;
        }
    };

    out.push('{');
    let _ = write!(out, r#""pid":{},"cr3":"{:#x}","vmas":["#, pid, cr3);
    let mut emitted = 0usize;
    for r in rows.iter().take(512) {
        if min_x != 0 {
            let is_x = r.prot & crate::mm::vma::PROT_EXEC != 0;
            let sz = r.end.saturating_sub(r.base);
            if !is_x || sz < min_x { continue; }
        }
        if emitted > 0 { out.push(','); }
        emitted += 1;
        out.push('{');
        j_str(out, "base"); out.push(':'); j_hex(out, r.base); out.push(',');
        j_str(out, "end");  out.push(':'); j_hex(out, r.end);  out.push(',');
        let mut fb = [b'-'; 3];
        if r.prot & crate::mm::vma::PROT_READ  != 0 { fb[0] = b'r'; }
        if r.prot & crate::mm::vma::PROT_WRITE != 0 { fb[1] = b'w'; }
        if r.prot & crate::mm::vma::PROT_EXEC  != 0 { fb[2] = b'x'; }
        j_kv_str(out, "prot", core::str::from_utf8(&fb).unwrap_or("---"));
        j_kv_str(out, "name", &r.name);
        match r.phys {
            Some(p) => { j_str(out, "first_page_phys"); out.push(':'); j_hex(out, p); }
            None    => { out.push_str(r#""first_page_phys":null"#); }
        }
        out.push('}');
    }
    out.push_str("]}");
}

// ── so-map ───────────────────────────────────────────────────────────────────
//
// {"op":"so-map","pid":N} → {"pid":N,"libs":[{"base":"0x..","end":"0x..",
// "off":"0x..","path":".."}, ..]}: where each shared library of one process is
// mapped now, also after an `munmap`, which the `[FFTEST/mmap-so]` lines do not
// show.  `off`: file offset at `base`.

#[cfg(any(feature = "firefox-test-core", feature = "test-mode-trace"))]
fn op_so_map(req: &str, out: &mut String) {
    use crate::syscall::so_map;
    use core::fmt::Write;
    let Some(pid) = extract_field(req, "pid").and_then(|s| parse_u64(&s)) else {
        out.push_str(r#"{"error":"missing or bad 'pid'"}"#);
        return;
    };
    let libs = match try_lock_brief(&PROCESS_TABLE) {
        Some(pt) => so_map::libs_of_process(&pt, pid),
        None => { out.push_str(r#"{"busy":"PROCESS_TABLE held"}"#); return; }
    };
    let Some(libs) = libs else {
        let _ = write!(out, r#"{{"error":"pid {} has no address space"}}"#, pid);
        return;
    };
    let _ = write!(out, r#"{{"pid":{},"libs":["#, pid);
    let mut sep = "";
    for l in &libs {
        let Some(path) = so_map::path_of(l) else { continue };
        let _ = write!(out, r#"{}{{"base":"{:#x}","end":"{:#x}","off":"{:#x}","path":"#,
            sep, l.base, l.end, l.offset);
        j_str(out, &path);
        out.push('}');
        sep = ",";
    }
    out.push_str("]}");
}

// ── record-status ────────────────────────────────────────────────────────────
//
// Returns the current INFRA-3 record/replay state: PRNG seed loaded at
// boot, current virtual-tick value, and current syscall-record
// ordinal.  When the `record-replay` feature is OFF, returns a stable
// "feature off" JSON so the KDB protocol surface does not change
// across builds.

#[cfg(feature = "record-replay")]
fn op_record_status(out: &mut String) {
    use core::fmt::Write;
    let seed = crate::record_replay::seed_at_boot();
    let vt   = crate::record_replay::current_virtual_ticks();
    let ord  = crate::record_replay::current_ordinal();
    let _ = write!(
        out,
        r#"{{"enabled":true,"seed":"{:#018x}","virtual_ticks":{},"ordinal":{}}}"#,
        seed, vt, ord,
    );
}

#[cfg(not(feature = "record-replay"))]
fn op_record_status(out: &mut String) {
    out.push_str(r#"{"enabled":false}"#);
}

// ── replay-dump ──────────────────────────────────────────────────────────────
//
// Writes the in-RAM `[SC-REC]` record log to a VFS path.  Request
// field: `"path":"<absolute path>"`.  Response: `{"ok":true,"records":N,"path":"..."}`
// on success, `{"ok":false,"error":"..."}` on failure.
//
// When the `record-replay` feature is OFF, returns a stable
// "feature off" JSON so the protocol surface is stable.

#[cfg(feature = "record-replay")]
fn op_replay_dump(req: &str, out: &mut String) {
    use core::fmt::Write;
    let path = match extract_field(req, "path") {
        Some(p) => p,
        None    => { out.push_str(r#"{"ok":false,"error":"missing 'path' field"}"#); return; }
    };
    match crate::record_replay::dump_records_to(&path) {
        Ok(n) => {
            let _ = write!(out, r#"{{"ok":true,"records":{},"path":""#, n);
            for c in path.chars().take(256) {
                if c == '"' || c == '\\' { out.push('\\'); }
                out.push(c);
            }
            out.push_str(r#""}"#);
        }
        Err(e) => {
            let _ = write!(out, r#"{{"ok":false,"error":""#);
            for c in e.chars().take(128) {
                if c == '"' || c == '\\' { out.push('\\'); }
                out.push(c);
            }
            out.push_str(r#""}"#);
        }
    }
}

#[cfg(not(feature = "record-replay"))]
fn op_replay_dump(_req: &str, out: &mut String) {
    out.push_str(r#"{"ok":false,"error":"record-replay feature off"}"#);
}
