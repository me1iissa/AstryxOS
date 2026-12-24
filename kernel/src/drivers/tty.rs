//! TTY Subsystem
//!
//! A [`Terminal`] is one terminal device: its settings, window size, input
//! queue, session and foreground process group ([`Tty`], behind one lock) and
//! the threads waiting for input.  [`TTY0`] is the system console.  Nothing in
//! `Terminal` knows about the keyboard or the display: input comes in through
//! [`Terminal::receive`], output leaves through the function given to
//! [`Terminal::new`], so another kind of terminal can use the same object.
//! The slave end of a pseudo-terminal pair is one too ([`Terminal::pseudo`]);
//! what is written to it stays in the state until the master end is read.
//! `drivers::pty` has the table of pairs and their names.
//!
//! Contract: POSIX.1-2017 XBD chapter 11 (General Terminal Interface);
//! termios(3); ioctl_tty(2).
//!
//! # Console input
//!
//! The keyboard interrupt queues the scan code and wakes the input worker, a
//! kernel thread that runs the line discipline at once, whether or not a
//! program is reading (an interrupt handler cannot: it must not wait for the
//! locks below).  A key has exactly one consumer: the desktop while it is
//! shown, else the worker while a session owns the console, else the kernel's
//! own shell ([`kernel_shell_scancode`]).
//!
//! # Locks
//!
//! The state lock is held only for short work and no other lock is taken under
//! it: pollers evaluate [`Terminal::readable_by`] while they hold the poll bell.
//! Signals are sent, sleepers woken and bytes output after it is released.
//! The `sleepers` list comes before the state lock and `PROCESS_TABLE`.
//!
//! Output is slow (the serial line).  It has its own lock, `output_turn`, which
//! comes before the state lock, and which the input path never waits for: echo
//! is queued in the state, and whoever has the output turn sends it.

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use spin::{Mutex, MutexGuard};

use crate::arch::x86_64::{irq, smap::UserGuard};
use crate::ipc::waitlist::{self, PollBellSource, WaitList};
use crate::mm::uaccess::{copy_in_user, copy_out_user, get_user_u32, put_user_u32};
use crate::proc::{Pid, Tid, WaitClass};
use crate::signal;

// ── termios flag constants (Linux-compatible values) ────────────────────────

// c_iflag bits
pub const IGNBRK: u32 = 0o000001;
pub const BRKINT: u32 = 0o000002;
pub const IGNPAR: u32 = 0o000004;
pub const PARMRK: u32 = 0o000010;
pub const INPCK: u32  = 0o000020;
pub const ISTRIP: u32 = 0o000040;
pub const INLCR: u32  = 0o000100;
pub const IGNCR: u32  = 0o000200;
pub const ICRNL: u32  = 0o000400;
pub const IXON: u32   = 0o002000;
pub const IXOFF: u32  = 0o010000;

// c_oflag bits
pub const OPOST: u32 = 0o000001;
pub const ONLCR: u32 = 0o000004;
pub const OCRNL: u32 = 0o000010;
pub const ONOCR: u32 = 0o000020;
pub const ONLRET: u32 = 0o000040;

// c_cflag bits
pub const CSIZE: u32  = 0o000060;
pub const CS5: u32    = 0o000000;
pub const CS6: u32    = 0o000020;
pub const CS7: u32    = 0o000040;
pub const CS8: u32    = 0o000060;
pub const CSTOPB: u32 = 0o000100;
pub const CREAD: u32  = 0o000200;
pub const PARENB: u32 = 0o000400;
pub const HUPCL: u32  = 0o002000;
pub const CLOCAL: u32 = 0o004000;

// c_lflag bits
pub const ISIG: u32   = 0o000001;
pub const ICANON: u32 = 0o000002;
pub const ECHO: u32   = 0o000010;
pub const ECHOE: u32  = 0o000020;
pub const ECHOK: u32  = 0o000040;
pub const ECHONL: u32 = 0o000100;
pub const NOFLSH: u32 = 0o000200;
pub const ECHOCTL: u32 = 0o001000;
pub const IEXTEN: u32 = 0o100000;

// c_cc indices
pub const VINTR: usize   = 0;
pub const VQUIT: usize   = 1;
pub const VERASE: usize  = 2;
pub const VKILL: usize   = 3;
pub const VEOF: usize    = 4;
pub const VTIME: usize   = 5;
pub const VMIN: usize    = 6;
pub const VSWTC: usize   = 7;
pub const VSTART: usize  = 8;
pub const VSTOP: usize   = 9;
pub const VSUSP: usize   = 10;
pub const VEOL: usize    = 11;
pub const VREPRINT: usize = 12;
pub const VDISCARD: usize = 13;
pub const VWERASE: usize = 14;
pub const VLNEXT: usize  = 15;
pub const VEOL2: usize   = 16;

/// Most bytes of unread input a terminal keeps (MAX_INPUT).  More is dropped,
/// except on a pseudo-terminal, where the writer waits.
const INPUT_MAX: usize = 4096;
/// Most bytes of a pseudo-terminal's output that wait for the master's reader.
const OUTPUT_MAX: usize = 4096;
/// Echo may go further than that, because nobody waits for room to echo; what
/// does not fit then is not shown.
const ECHO_MAX: usize = 2 * OUTPUT_MAX;

// ── ioctl request numbers ───────────────────────────────────────────────────

pub const TCGETS: u64     = 0x5401;
pub const TCSETS: u64     = 0x5402;
pub const TCSETSW: u64    = 0x5403;
pub const TCSETSF: u64    = 0x5404;
pub const TIOCGWINSZ: u64 = 0x5413;
pub const TIOCSWINSZ: u64 = 0x5414;
pub const TIOCGPGRP: u64  = 0x540f;  // get foreground process group
pub const TIOCSPGRP: u64  = 0x5410;  // set foreground process group
pub const TIOCSCTTY: u64  = 0x540e;  // make controlling terminal
pub const TIOCNOTTY: u64  = 0x5422; // release controlling terminal
pub const TIOCGETSID: u64 = 0x5429; // get session id of tty
const TCSBRK: u64         = 0x5409; // tcsendbreak, tcdrain
const TCXONC: u64         = 0x540a; // tcflow
const TCFLSH: u64         = 0x540b; // tcflush
const FIONREAD: u64       = 0x541b; // bytes a read would return
const TIOCOUTQ: u64       = 0x5411; // bytes not output yet

// ── Structures ──────────────────────────────────────────────────────────────

/// NCCS — number of control-character slots in `struct termios`, matching
/// the Linux x86_64 ABI (asm-generic/termbits.h: `#define NCCS 19`).
pub const NCCS: usize = 19;

/// Terminal I/O settings, matching the Linux `struct termios` layout exactly.
///
/// Linux x86_64 ABI layout (asm-generic/termbits.h):
///   c_iflag  u32 @ offset  0
///   c_oflag  u32 @ offset  4
///   c_cflag  u32 @ offset  8
///   c_lflag  u32 @ offset 12
///   c_line   u8  @ offset 16
///   c_cc[19] u8  @ offset 17  (NCCS = 19)
///   total = 36 bytes
///
/// NOTE: `struct termios2` (used by TCGETS2 / 0x802C542A) is different —
/// it includes c_ispeed and c_ospeed after c_cc.  Do not add speed fields
/// here; TCGETS (0x5401) strictly expects the 36-byte layout above.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Termios {
    pub c_iflag: u32,
    pub c_oflag: u32,
    pub c_cflag: u32,
    pub c_lflag: u32,
    pub c_line: u8,
    pub c_cc: [u8; NCCS],   // exactly 19 bytes — Linux NCCS
}

impl Termios {
    /// Create a default cooked-mode termios (like a freshly-opened terminal).
    pub const fn default_cooked() -> Self {
        let mut c_cc = [0u8; NCCS];
        c_cc[VINTR] = 3;      // ^C
        c_cc[VQUIT] = 28;     // ^\
        c_cc[VERASE] = 127;   // DEL
        c_cc[VKILL] = 21;     // ^U
        c_cc[VEOF] = 4;       // ^D
        c_cc[VTIME] = 0;
        c_cc[VMIN] = 1;
        c_cc[VSTART] = 17;    // ^Q
        c_cc[VSTOP] = 19;     // ^S
        c_cc[VSUSP] = 26;     // ^Z
        c_cc[VEOL] = 0;
        c_cc[VREPRINT] = 18;  // ^R
        c_cc[VDISCARD] = 15;  // ^O
        c_cc[VWERASE] = 23;   // ^W
        c_cc[VLNEXT] = 22;    // ^V

        Termios {
            c_iflag: ICRNL,
            c_oflag: OPOST | ONLCR,
            c_cflag: CS8 | CREAD | CLOCAL,
            c_lflag: ECHO | ECHOE | ICANON | ISIG | IEXTEN,
            c_line: 0,
            c_cc,
        }
    }
}

/// Terminal window size (matches Linux `struct winsize`).
#[derive(Clone, Copy, PartialEq)]
#[repr(C)]
pub struct Winsize {
    pub ws_row: u16,
    pub ws_col: u16,
    pub ws_xpixel: u16,
    pub ws_ypixel: u16,
}

/// Where processed output bytes go; the first argument tells the terminals of
/// one driver apart.
type OutputFn = fn(u8, &[u8]);

/// The state of one terminal and its line discipline.
pub struct Tty {
    pub termios: Termios,
    winsize: Winsize,
    /// Canonical mode: finished lines, oldest first.  A line ended by the EOF
    /// character does not contain it, so an empty line here is an end of file.
    lines: VecDeque<Vec<u8>>,
    /// Size of `lines`; an end of file counts as one byte.
    lines_size: usize,
    /// Canonical mode: the line being typed.  Non-canonical: all unread input.
    pending: Vec<u8>,
    /// The session this terminal controls, if any.
    session: Option<u32>,
    /// Foreground process group of that session.
    foreground: u32,
    /// Members of the session that gave the terminal up (TIOCNOTTY).
    gave_up: Vec<Pid>,
    /// Echo that has not been output yet.  On a pseudo-terminal: that is held
    /// back because the slave's output is stopped.
    echoed: Vec<u8>,
    /// Pseudo-terminal only: writing to each end, indexed by [`End`].
    writing: [Writing; 2],
    /// Pseudo-terminal only: the other end.
    master: Option<Master>,
}

/// What a pseudo-terminal has where other terminals have a device (pty(7)).
struct Master {
    /// Output of the slave that has not been read from the master.
    output: Vec<u8>,
    /// The slave was open and no descriptor for it is left.
    slave_closed: bool,
    /// No descriptor for the master is left, which hangs up the slave for good.
    hung_up: bool,
}

/// The state of writing to one end of a pseudo-terminal.
#[derive(Clone, Copy)]
struct Writing {
    /// The thread whose write(2) is under way, also while it waits for room.
    writer: Option<Tid>,
    /// Somebody else wants to write.
    wanted: bool,
    /// Stopped by tcflow(3).
    stopped: bool,
}

impl Writing { const IDLE: Self = Writing { writer: None, wanted: false, stopped: false }; }

/// The two ends of a pseudo-terminal.  Every other terminal is a `Slave`: the
/// end that programs use as their terminal.
#[derive(Clone, Copy, PartialEq)]
pub enum End { Master, Slave }

/// What input did, to be acted on once the state is not locked.
struct Arrival {
    signals: Vec<u8>,
    foreground: Option<u32>,
    readable: bool,
    arrived: bool,
    /// Something was echoed to the master's reader.
    echoed: bool,
}

impl Tty {
    const fn new() -> Self {
        Tty {
            termios: Termios::default_cooked(),
            winsize: Winsize { ws_row: 25, ws_col: 80, ws_xpixel: 0, ws_ypixel: 0 },
            lines: VecDeque::new(),
            lines_size: 0,
            pending: Vec::new(),
            session: None,
            foreground: 0,
            gave_up: Vec::new(),
            echoed: Vec::new(),
            writing: [Writing::IDLE; 2],
            master: None,
        }
    }

    fn local(&self, flag: u32) -> bool { self.termios.c_lflag & flag != 0 }

    /// Whether `ch` is the special character `index`; 0 disables a character.
    fn is_special(&self, ch: u8, index: usize) -> bool {
        ch != 0 && ch == self.termios.c_cc[index]
    }

    /// Process one input byte through the line discipline.  Returns the signal
    /// it asks for, which the caller sends to the foreground process group once
    /// it has released the state lock.
    #[must_use]
    pub fn process_input(&mut self, ch: u8) -> Option<u8> {
        let iflag = self.termios.c_iflag;
        let ch = if iflag & ISTRIP != 0 { ch & 0x7F } else { ch };
        let ch = match ch {
            b'\r' if iflag & IGNCR != 0 => return None,
            b'\r' if iflag & ICRNL != 0 => b'\n',
            b'\n' if iflag & INLCR != 0 => b'\r',
            _ => ch,
        };

        if self.local(ISIG) {
            for (index, sig, shown) in [
                (VINTR, crate::signal::SIGINT, b"^C\n"),
                (VQUIT, crate::signal::SIGQUIT, b"^\\\n"),
                (VSUSP, crate::signal::SIGTSTP, b"^Z\n"),
            ] {
                if self.is_special(ch, index) {
                    if self.local(ECHO) { self.queue_echo(shown); }
                    if !self.local(NOFLSH) { self.flush_input(); }
                    return Some(sig);
                }
            }
        }

        if !self.local(ICANON) {
            if self.unread() < INPUT_MAX {
                self.pending.push(ch);
                self.echo(ch);
            }
            return None;
        }

        // Canonical mode: line editing.
        if self.is_special(ch, VERASE) {
            if let Some(gone) = self.pending.pop() {
                if self.local(ECHOE) { self.rub_out(gone); } else { self.echo(ch); }
            }
            return None;
        }
        if self.is_special(ch, VKILL) {
            while let Some(gone) = self.pending.pop() { self.rub_out(gone); }
            return None;
        }
        if self.is_special(ch, VWERASE) && self.local(IEXTEN) {
            let mut in_word = false;
            while let Some(&last) = self.pending.last() {
                if in_word && last == b' ' { break; }
                in_word |= last != b' ';
                self.pending.pop();
                self.rub_out(last);
            }
            return None;
        }
        let eof = self.is_special(ch, VEOF);
        let ends_line = eof || ch == b'\n' || self.is_special(ch, VEOL);
        // A full queue still lets the line in progress be finished.
        if self.unread() >= INPUT_MAX && !(ends_line && !self.pending.is_empty()) {
            return None;
        }
        if !eof {
            self.pending.push(ch);
            self.echo(ch);
        }
        if ends_line { self.finish_line(); }
        None
    }

    fn finish_line(&mut self) {
        self.lines_size += self.pending.len().max(1);
        self.lines.push_back(core::mem::take(&mut self.pending));
    }

    /// Whether the line discipline has a place for `ch`, so that a writer that
    /// can wait should not.  The rest of a line longer than the queue is dropped
    /// (termios(3)): no reader could make room for it.  A signal character is
    /// never kept.
    fn accepts(&self, ch: u8) -> bool {
        self.unread() < INPUT_MAX
            || self.local(ICANON) && self.lines.is_empty()
            || self.local(ISIG) && [VINTR, VQUIT, VSUSP].iter().any(|&i| self.is_special(ch, i))
    }

    /// Process `bytes`; with `may_wait`, only as many as there is room for.
    /// Returns that number.
    fn type_in(&mut self, bytes: &[u8], may_wait: bool) -> (usize, Arrival) {
        let (before, shown) = (self.deliverable(), self.output_size());
        let mut signals = Vec::new();
        let mut taken = 0;
        for &b in bytes {
            if may_wait && !self.accepts(b) { break; }
            signals.extend(self.process_input(b));
            taken += 1;
        }
        // A signal character may have discarded what was there before.
        let arrived = self.deliverable() > before || !signals.is_empty();
        let foreground = self.session.map(|_| self.foreground);
        (taken, Arrival {
            signals, foreground, readable: self.readable(), arrived,
            echoed: self.output_size() > shown,
        })
    }

    /// Size of the unread input; an end of file counts as one.
    fn unread(&self) -> usize {
        self.pending.len() + self.lines_size
    }

    /// Finished lines, or bytes in non-canonical mode.
    fn deliverable(&self) -> usize {
        if self.local(ICANON) { self.lines.len() } else { self.pending.len() }
    }

    /// Whether a blocking read would return now.  With MIN = 0 a read never
    /// waits for ever; the terminal then counts as ready when there is input,
    /// which is what a program that polls such a terminal wants to know.
    pub fn readable(&self) -> bool {
        if self.local(ICANON) { return !self.lines.is_empty(); }
        let (min, time) = (self.termios.c_cc[VMIN], self.termios.c_cc[VTIME]);
        self.pending.len() >= if time == 0 { min.max(1) as usize } else { 1 }
    }

    /// Move unread input to `buf`: at most one line in canonical mode, else
    /// whatever there is.  Returns the number of bytes; the caller has checked
    /// that there is something to read.
    pub fn read(&mut self, buf: &mut [u8], count: usize) -> usize {
        let canonical = self.local(ICANON);
        let queue = if canonical {
            match self.lines.front_mut() { Some(line) => line, None => return 0 }
        } else {
            &mut self.pending
        };
        let n = count.min(buf.len()).min(queue.len());
        buf[..n].copy_from_slice(&queue[..n]);
        if canonical { self.lines_size -= n.max(1); }
        queue.drain(..n);
        if canonical && queue.is_empty() { self.lines.pop_front(); }
        n
    }

    /// Append `data` to `out`, applying output processing.
    fn process_output(&self, data: &[u8], out: &mut Vec<u8>) {
        let onlcr = self.termios.c_oflag & (OPOST | ONLCR) == OPOST | ONLCR;
        for &b in data {
            if onlcr && b == b'\n' { out.push(b'\r'); }
            out.push(b);
        }
    }

    fn hung_up(&self) -> bool { self.master.as_ref().is_some_and(|m| m.hung_up) }

    /// Bytes that wait for the master's reader.
    fn output_size(&self) -> usize { self.master.as_ref().map_or(0, |m| m.output.len()) }

    /// Whether there is room for any character that is written to the slave, also
    /// for one that becomes two.
    fn has_output_room(&self) -> bool { self.output_size() + 2 <= OUTPUT_MAX }

    fn stopped(&self, end: End) -> bool { self.writing[end as usize].stopped }

    /// Writes to `end` go on after [`Tty::stopped`].
    fn restart(&mut self, end: End) {
        self.writing[end as usize].stopped = false;
        if let (End::Slave, Some(m)) = (end, self.master.as_mut()) { m.output.append(&mut self.echoed); }
    }

    /// Queue `data` for the master's reader, as much as there is room for.
    /// Returns the number of bytes taken from `data`.
    fn write_to_master(&mut self, data: &[u8]) -> usize {
        let Some(m) = self.master.as_mut() else { return 0 };
        let mut output = core::mem::take(&mut m.output);
        let mut n = 0;
        while n < data.len() && output.len() + 2 <= OUTPUT_MAX {
            self.process_output(&data[n..n + 1], &mut output);
            n += 1;
        }
        if let Some(m) = self.master.as_mut() { m.output = output; }
        n
    }

    fn queue_echo(&mut self, data: &[u8]) {
        let held = self.stopped(End::Slave);
        if held && self.echoed.len() + 2 * data.len() > ECHO_MAX { return; }
        if let Some(m) = self.master.as_mut().filter(|_| !held) {
            let mut output = core::mem::take(&mut m.output);
            if output.len() + 2 * data.len() <= ECHO_MAX { self.process_output(data, &mut output); }
            if let Some(m) = self.master.as_mut() { m.output = output; }
            return;
        }
        let mut echoed = core::mem::take(&mut self.echoed);
        self.process_output(data, &mut echoed);
        self.echoed = echoed;
    }

    pub fn set_termios(&mut self, new: &Termios) {
        let was_canonical = self.local(ICANON);
        self.termios = *new;
        // Unread input stays readable in the new mode.
        if was_canonical && !self.local(ICANON) {
            let typed = core::mem::take(&mut self.pending);
            self.pending = self.lines.drain(..).flatten().chain(typed).collect();
            self.lines_size = 0;
        } else if !was_canonical && self.local(ICANON) && !self.pending.is_empty() {
            self.finish_line();
        }
    }

    pub fn get_termios(&self) -> Termios { self.termios }

    pub fn flush_input(&mut self) {
        self.lines.clear();
        self.lines_size = 0;
        self.pending.clear();
    }

    /// Whether this is the controlling terminal of process `pid` of session
    /// `sid`.  Following the session makes fork(2) inherit it, execve(2) keep it
    /// and setsid(2) drop it.  A terminal that was hung up controls nobody.
    fn controls(&self, pid: Pid, sid: u32) -> bool {
        self.session == Some(sid) && !self.gave_up.contains(&pid) && !self.hung_up()
    }

    /// Input belongs to the terminal's session while it has one.  A reader from
    /// outside waits until the session ends, so it cannot take lines typed for
    /// a program in it.  That is for the console, which any program can open; a
    /// pseudo-terminal belongs to the program that made it.
    fn gives_input_to(&self, c: &Caller) -> bool {
        self.master.is_some() || self.session.is_none() || self.controls(c.pid, c.sid)
    }

    fn set_session(&mut self, sid: u32, foreground: u32) {
        self.session = Some(sid);
        self.foreground = foreground;
        self.gave_up.clear();
    }

    /// Whether `ch` is shown as a caret and a letter.
    fn shown_as_caret(&self, ch: u8) -> bool {
        self.local(ECHOCTL) && (ch < b' ' || ch == 0x7F) && ch != b'\n' && ch != b'\t'
    }

    fn echo(&mut self, ch: u8) {
        if !self.local(ECHO) {
            if ch == b'\n' && self.local(ECHONL) && self.local(ICANON) { self.queue_echo(b"\n"); }
        } else if self.shown_as_caret(ch) {
            self.queue_echo(&[b'^', ch ^ 0x40]);
        } else {
            self.queue_echo(&[ch]);
        }
    }

    /// Take an erased character off the display.
    fn rub_out(&mut self, ch: u8) {
        if !self.local(ECHO) || !self.local(ECHOE) { return; }
        self.queue_echo(if self.shown_as_caret(ch) { b"\x08 \x08\x08 \x08" } else { b"\x08 \x08" });
    }
}

/// Bytes of a write that are output in one turn.
const OUTPUT_CHUNK: usize = 256;

/// What the terminal needs to know about the calling process.
pub(crate) struct Caller {
    pid: Pid,
    pub(crate) sid: u32,
    pub(crate) pgid: u32,
    privileged: bool,
    /// When its alarm(2) or setitimer(2) is due, in ticks.
    alarm_at: u64,
}

impl Caller {
    pub(crate) fn current() -> Option<Self> { Self::of(crate::proc::current_pid_lockless()) }

    pub(crate) fn of(pid: Pid) -> Option<Self> {
        crate::proc::PROCESS_TABLE.lock().iter().find(|p| p.pid == pid)
            .map(|p| Caller {
                pid, sid: p.sid, pgid: p.pgid, privileged: p.euid == 0,
                alarm_at: if p.alarm_deadline_ticks == 0 { u64::MAX } else { p.alarm_deadline_ticks },
            })
    }

    fn leads_session(&self) -> bool { self.pid == self.sid as Pid }
}

/// The right to write to one end of a pseudo-terminal, until it is dropped.
pub struct WriteTurn<'a> { terminal: &'a Terminal, end: End, nested: bool }

impl Drop for WriteTurn<'_> {
    fn drop(&mut self) {
        if self.nested { return; }
        let wanted = {
            let mut tty = self.terminal.lock();
            let w = &mut tty.writing[self.end as usize];
            // Another thread may have taken the turn over from a Dead one.
            if w.writer != Some(crate::proc::current_tid()) { return; }
            w.writer = None;
            core::mem::take(&mut w.wanted)
        };
        if wanted { self.terminal.end_changed(self.end); }
    }
}

/// One terminal device.
pub struct Terminal {
    state: Mutex<Tty>,
    /// Held while bytes are given to `output`.  See the module documentation.
    output_turn: Mutex<()>,
    unit: u8,
    /// `None`: a pseudo-terminal, whose output waits for the master's reader.
    output: Option<OutputFn>,
    /// Threads asleep in read(2) or write(2) on the terminal.
    sleepers: Mutex<WaitList>,
    /// Counts arrivals of readable input, for edge-triggered epoll watches.
    arrivals: AtomicU64,
    /// The same for the master end: output to read, or a changed state.
    master_arrivals: AtomicU64,
}

/// The system console.
pub static TTY0: Terminal = Terminal::new(0, console_output);

impl Terminal {
    pub const fn new(unit: u8, output: OutputFn) -> Self {
        Terminal {
            state: Mutex::new(Tty::new()),
            output_turn: Mutex::new(()),
            unit,
            output: Some(output),
            sleepers: Mutex::new(WaitList::new()),
            arrivals: AtomicU64::new(0),
            master_arrivals: AtomicU64::new(0),
        }
    }

    /// The terminal of pseudo-terminal pair `unit`.
    pub fn pseudo(unit: u8) -> Self {
        let mut terminal = Terminal::new(unit, |_, _| {});
        terminal.output = None;
        let tty = terminal.state.get_mut();
        tty.winsize.ws_row = 24;
        tty.master = Some(Master { output: Vec::new(), slave_closed: false, hung_up: false });
        terminal
    }

    fn is_pseudo(&self) -> bool { self.output.is_none() }

    pub fn unit(&self) -> u8 { self.unit }

    /// Lock the state; see the module documentation for what may be done under it.
    pub fn lock(&self) -> MutexGuard<'_, Tty> { self.state.lock() }

    /// Whether a blocking read by process `pid` would return now (poll, select,
    /// epoll).
    pub fn readable_by(&self, pid: Pid) -> bool {
        let Some(c) = Caller::of(pid) else { return false };
        let tty = self.lock();
        tty.gives_input_to(&c) && tty.readable()
    }

    pub fn arrivals(&self) -> u64 { self.arrivals.load(Ordering::Relaxed) }

    pub fn arrivals_at(&self, end: End) -> u64 {
        if end == End::Slave { &self.arrivals } else { &self.master_arrivals }.load(Ordering::Relaxed)
    }

    /// What poll(2) reports for an end of a pseudo-terminal.  An end whose other
    /// end is closed does not block; a master's buffered output stays readable.
    pub fn poll_end(&self, end: End) -> u16 {
        const POLLIN: u16 = 0x0001;
        const POLLOUT: u16 = 0x0004;
        const POLLHUP: u16 = 0x0010;
        let tty = self.lock();
        let (readable, writable, hung_up) = match end {
            End::Slave if tty.hung_up() => (true, true, true),
            End::Slave => (tty.readable(), tty.has_output_room() && !tty.stopped(end), false),
            End::Master => (tty.output_size() > 0, tty.accepts(0) && !tty.stopped(end),
                            tty.master.as_ref().is_some_and(|m| m.slave_closed || m.hung_up)),
        };
        (if readable { POLLIN } else { 0 }) | (if writable { POLLOUT } else { 0 })
            | if hung_up { POLLHUP } else { 0 }
    }

    /// The session this terminal controls.
    pub fn session(&self) -> Option<u32> { self.lock().session }

    /// Whether nobody holds the state lock.
    #[cfg(feature = "test-mode")]
    pub fn state_is_free(&self) -> bool { self.state.try_lock().is_some() }

    /// Input has arrived from the device.
    pub fn receive(&self, bytes: &[u8]) {
        let (_, arrival) = self.lock().type_in(bytes, false);
        self.announce(arrival);
        self.send_echo();
    }

    /// Tell everybody concerned about input that was processed.
    fn announce(&self, a: Arrival) {
        for &sig in &a.signals { signal_group(a.foreground, sig); }
        if a.arrived && a.readable {
            self.readiness_changed();
        } else if a.arrived {
            // Not enough for poll(), but a read of fewer than MIN bytes may
            // have what it wants.
            self.wake_sleepers();
        }
        if a.echoed { self.master_changed(); }
    }

    /// Wake the threads blocked in read(2) or write(2), to look again: for
    /// input or room, and for a signal, which a sender announces with this
    /// (`signal::announce_posted`).
    pub fn wake_sleepers(&self) {
        let sleepers = self.sleepers.lock().drain_all();
        waitlist::wake_tids(&sleepers);
    }

    /// Wake everybody who waits for `end`, to look again.
    fn end_changed(&self, end: End) {
        if end == End::Slave { self.readiness_changed() } else { self.master_changed() }
    }

    /// Wake everybody who waits for the master end, to look again.
    fn master_changed(&self) {
        self.master_arrivals.fetch_add(1, Ordering::Relaxed);
        self.wake_sleepers();
        waitlist::ring_poll_bell_for(PollBellSource::Terminal);
    }

    /// Wake everybody who waits for input, to look again.
    fn readiness_changed(&self) {
        self.arrivals.fetch_add(1, Ordering::Relaxed);
        self.wake_sleepers();
        waitlist::ring_poll_bell_for(PollBellSource::Terminal);
    }

    /// read(2): wait for input by the rules of XBD 11.1.6 and 11.1.7, then copy
    /// it to `buf`, which the caller has range-checked.  Returns the number of
    /// bytes (0 = end of file, or TIME ran out), -EAGAIN or -EINTR.
    pub fn read_user(&self, buf: *mut u8, count: usize, nonblock: bool) -> i64 {
        self.read_end(End::Slave, buf, count, nonblock)
    }

    /// read(2) of either end; see [`Terminal::read_user`].
    pub fn read_end(&self, end: End, buf: *mut u8, count: usize, nonblock: bool) -> i64 {
        if count == 0 { return 0; }
        let got = match end {
            End::Slave => self.wait_and_read(count, nonblock),
            End::Master => self.read_master(count, nonblock),
        };
        match got {
            Ok(data) => {
                // SAFETY: `buf` is valid for `count >= data.len()` bytes; no lock
                // is held, so the copy may fault pages in.
                unsafe {
                    let _g = UserGuard::new();
                    core::ptr::copy_nonoverlapping(data.as_ptr(), buf, data.len());
                }
                data.len() as i64
            }
            Err(e) => e,
        }
    }

    /// Repeat `attempt` on the state until it returns `Ok`.  In between, sleep
    /// until the terminal changes or the time in ticks that `attempt` returned
    /// as `Err`.  -EAGAIN instead if `nonblock`, -EINTR if a signal is pending
    /// that runs a handler or ends the process, which this thread then has taken
    /// (`signal::interrupted`).  An alarm that is due during the sleep has to be
    /// noticed here: SIGALRM is generated by the process itself.
    fn wait_until<T>(
        &self, nonblock: bool, mut attempt: impl FnMut(&mut Tty, &Caller) -> Result<T, u64>,
    ) -> Result<T, i64> {
        let (pid, tid) = (crate::proc::current_pid_lockless(), crate::proc::current_tid());
        loop {
            let caller = Caller::of(pid).ok_or(-3i64)?; // ESRCH
            if caller.alarm_at <= irq::get_ticks() {
                crate::subsys::linux::syscall::check_and_deliver_alarm(pid);
            }
            // Taken before the state is examined, so that a change after that
            // finds this thread on the list.
            let mut sleepers = self.sleepers.lock();
            let give_up_at = match attempt(&mut self.lock(), &caller) {
                Ok(done) => return Ok(done),
                Err(at) => at,
            };
            if nonblock { return Err(-11); } // EAGAIN
            // A sender publishes its signal before it wakes the threads on the
            // list, so it is seen here or it wakes this thread.
            if signal::ends_wait(pid, WaitClass::Interruptible) {
                drop(sleepers);
                if signal::interrupted(WaitClass::Interruptible) { return Err(-4); } // EINTR
                continue; // another thread has taken it
            }
            sleepers.enqueue_self_blocked(tid, give_up_at.min(caller.alarm_at), WaitClass::Interruptible);
            drop(sleepers);
            crate::proc::sleep_interruptible();
            self.sleepers.lock().remove_tid(tid);
        }
    }

    /// Nothing is allocated for the data while the thread sleeps.
    fn wait_and_read(&self, n: usize, nonblock: bool) -> Result<Vec<u8>, i64> {
        const TENTH: u64 = irq::TICK_HZ / 10; // the unit of TIME
        let start = irq::get_ticks();
        let (mut seen, mut last_byte) = (0, start);
        let (got, made_room) = self.wait_until(nonblock, |tty, caller| {
            if tty.hung_up() { return Ok((Vec::new(), false)); }
            if !tty.gives_input_to(caller) { return Err(u64::MAX); }
            let was_full = !tty.accepts(0);
            if tty.local(ICANON) {
                if !tty.readable() { return Err(u64::MAX); }
            } else {
                let now = irq::get_ticks();
                let (min, time) = (tty.termios.c_cc[VMIN], tty.termios.c_cc[VTIME] as u64);
                let have = tty.pending.len();
                if have != seen { (seen, last_byte) = (have, now); }
                let deadline = match (min, time) {
                    (0, _) => start + time * TENTH,
                    (_, 1..) if have > 0 => last_byte + time * TENTH,
                    _ => u64::MAX,
                };
                let enough = have >= n.min(min.max(1) as usize) || (nonblock && have > 0);
                if !enough && now < deadline { return Err(deadline); }
            }
            let mut got = alloc::vec![0u8; n.min(tty.unread())];
            let len = tty.read(&mut got, n);
            got.truncate(len);
            Ok((got, was_full && tty.accepts(0)))
        })?;
        if made_room && self.is_pseudo() { self.master_changed(); }
        Ok(got)
    }

    /// read(2) of the master: what the slave wrote and what was echoed.  Fails
    /// with EIO once all of it has been read and the slave is closed.
    fn read_master(&self, count: usize, nonblock: bool) -> Result<Vec<u8>, i64> {
        let (got, made_room) = self.wait_until(nonblock, |tty, _| {
            let was_full = !tty.has_output_room();
            let Some(m) = tty.master.as_mut() else { return Ok((Err(-5), false)) };
            if m.output.is_empty() {
                return if m.slave_closed || m.hung_up { Ok((Err(-5), false)) } else { Err(u64::MAX) };
            }
            let n = count.min(m.output.len());
            let data = m.output.drain(..n).collect();
            Ok((Ok(data), was_full && tty.has_output_room()))
        })?;
        if made_room { self.readiness_changed(); }
        got
    }

    /// Wait until no other thread is writing to `end`, so that what one call
    /// writes stays together also if it has to wait for room.  A thread that
    /// has the turn already keeps it.  -EAGAIN or -EINTR as for a full queue.
    pub fn write_turn(&self, end: End, nonblock: bool) -> Result<WriteTurn<'_>, i64> {
        let me = crate::proc::current_tid();
        // A thread that another one ended while it slept does not give the turn
        // back.  Whether it lives is looked up without the state lock, when the
        // turn is first found taken and then every tenth of a second.
        let (mut asked, mut gone, mut again_at) = (None, None, 0);
        loop {
            let taken = self.wait_until(nonblock, |tty, _| {
                let w = &mut tty.writing[end as usize];
                if w.writer.is_some() && w.writer != Some(me) && w.writer != gone {
                    w.wanted = true;
                    let look = w.writer != asked || irq::get_ticks() >= again_at;
                    return if look { Ok(Err(w.writer)) } else { Err(again_at) };
                }
                let nested = w.writer == Some(me);
                w.writer = Some(me);
                Ok(Ok(nested))
            })?;
            match taken {
                Ok(nested) => return Ok(WriteTurn { terminal: self, end, nested }),
                Err(writer) if writer.is_some_and(crate::proc::thread_has_ended) => gone = writer,
                Err(writer) => (asked, again_at) = (writer, irq::get_ticks() + irq::TICK_HZ / 10),
            }
        }
    }

    /// Give `data` to one end of a pseudo-terminal, all of it unless `nonblock`:
    /// from the master through the line discipline, from the slave through
    /// output processing.  Returns the number of bytes taken, and why not all.
    pub fn write_end(&self, end: End, data: &[u8], nonblock: bool) -> (usize, i64) {
        let _turn = match self.write_turn(end, nonblock) {
            Ok(turn) => turn,
            Err(e) => return (0, e),
        };
        let mut done = 0;
        while done < data.len() {
            let rest = &data[done..];
            let step = self.wait_until(nonblock, |tty, _| {
                if tty.hung_up() { return Ok((Err(-5), None)); } // EIO
                if tty.stopped(end) { return Err(u64::MAX); }
                let (n, arrival) = match end {
                    End::Master => { let (n, a) = tty.type_in(rest, true); (n, Some(a)) }
                    End::Slave => (tty.write_to_master(rest), None),
                };
                if n == 0 { Err(u64::MAX) } else { Ok((Ok(n), arrival)) }
            });
            let taken = step.and_then(|(taken, arrival)| {
                match arrival {
                    Some(a) => self.announce(a),
                    None if taken.is_ok() => self.master_changed(),
                    None => {}
                }
                taken
            });
            match taken {
                Ok(n) => done += n,
                Err(e) => return (done, e),
            }
        }
        (done, 0)
    }

    /// write(2) to one end of a pseudo-terminal, from a range-checked `buf`.
    pub fn write_end_user(&self, end: End, buf: *const u8, count: usize, nonblock: bool) -> i64 {
        if count == 0 { return 0; }
        let _turn = match self.write_turn(end, nonblock) {
            Ok(turn) => turn,
            Err(e) => return e,
        };
        let mut chunk = alloc::vec![0u8; count.min(INPUT_MAX)];
        let mut done = 0;
        while done < count {
            let n = chunk.len().min(count - done);
            // SAFETY: as in `write_user`.
            unsafe {
                let _g = UserGuard::new();
                core::ptr::copy_nonoverlapping(buf.add(done), chunk.as_mut_ptr(), n);
            }
            let (taken, e) = self.write_end(end, &chunk[..n], nonblock);
            done += taken;
            if e != 0 { return if done > 0 { done as i64 } else { e }; }
            if crate::sched::reschedule_pending() { crate::sched::schedule(); }
        }
        done as i64
    }

    // ── The ends of a pseudo-terminal ───────────────────────────────────

    pub(super) fn controls(&self, c: &Caller) -> bool { self.lock().controls(c.pid, c.sid) }

    /// The slave is open (again).  The caller holds the table of pairs.
    pub(super) fn slave_opened(&self) {
        if let Some(m) = self.lock().master.as_mut() { m.slave_closed = false; }
    }

    /// The last descriptor of `end` is gone.  The caller holds the table of
    /// pairs, so this takes no lock but the state, and calls
    /// [`Terminal::end_closed`] with the result once it has released the table.
    ///
    /// Without its master the slave is hung up.  Without a slave, the session
    /// that had it as its terminal has none, and output is not stopped when it
    /// is opened again (tcflow()).
    pub(crate) fn close_end(&self, end: End) -> Option<u32> {
        let mut tty = self.lock();
        if end == End::Master { tty.flush_input(); }
        if end == End::Slave { tty.restart(End::Slave); }
        let session = tty.session;
        let Some(m) = tty.master.as_mut() else { return None };
        match end {
            End::Master => { m.hung_up = true; session }
            End::Slave => {
                m.slave_closed = true;
                tty.session = None;
                tty.gave_up.clear();
                None
            }
        }
    }

    /// Both ends are closed: free what is queued, whoever still refers to this.
    pub(super) fn discard(&self) {
        let mut tty = self.lock();
        (tty.lines, tty.lines_size) = (VecDeque::new(), 0);
        (tty.pending, tty.echoed) = (Vec::new(), Vec::new());
        if let Some(m) = tty.master.as_mut() { m.output = Vec::new(); }
    }

    /// Tell those concerned: a disconnect is SIGHUP to the leader of the
    /// session (XBD 11.1.10), and SIGCONT so that a stopped one gets it.
    pub(super) fn end_closed(&self, disconnected: Option<u32>) {
        if let Some(leader @ 1..) = disconnected {
            for sig in [crate::signal::SIGHUP, crate::signal::SIGCONT] {
                crate::signal::kill(leader as u64, sig);
            }
        }
        self.arrivals.fetch_add(1, Ordering::Relaxed);
        self.master_changed();
    }

    /// Requests on the master end of a pseudo-terminal that are about that end;
    /// for all others the pair is one terminal (ioctl_tty(2)).
    pub fn master_ioctl(&self, request: u64, arg: u64, may_read: bool) -> i64 {
        let id = match request {
            FIONREAD => self.lock().output_size() as u32,
            TCFLSH if arg <= 2 => {
                if arg != 1 { // TCIFLUSH, TCIOFLUSH: what this end would read
                    if let Some(m) = self.lock().master.as_mut() { m.output.clear(); }
                    self.readiness_changed();
                }
                return 0;
            }
            TCXONC => return self.flow_control(End::Master, arg),
            TIOCNOTTY => return -25, // ENOTTY: it is not the terminal of any session
            TIOCGPGRP | TIOCGETSID => {
                let tty = self.lock();
                match tty.session {
                    Some(_) if request == TIOCGPGRP => tty.foreground,
                    Some(sid) => sid,
                    None if request == TIOCGPGRP => 0,
                    None => return -25,
                }
            }
            _ => return self.ioctl(request, arg, may_read),
        };
        put_user_u32(arg, id).map_or_else(|e| e.errno(), |_| 0)
    }

    /// ioctl(2) on the slave end of a pseudo-terminal.
    pub fn slave_ioctl(&self, request: u64, arg: u64, may_read: bool) -> i64 {
        match self.lock().hung_up() {
            false => {}
            true if request == TIOCSPGRP => return -25, // ENOTTY
            true => return -5, // EIO
        }
        if request == TCXONC { return self.flow_control(End::Slave, arg); }
        self.ioctl(request, arg, may_read)
    }

    /// tcflow(3) on one end of a pseudo-terminal: stop and restart writes to it,
    /// or send the other end the character that asks for that.
    fn flow_control(&self, end: End, action: u64) -> i64 {
        const TCOOFF: u64 = 0;
        const TCOON: u64 = 1;
        const TCIOFF: u64 = 2;
        const TCION: u64 = 3;
        let mut tty = self.lock();
        match action {
            TCOOFF => { tty.writing[end as usize].stopped = true; return 0; }
            TCOON => tty.restart(end),
            TCIOFF | TCION => {
                let ch = tty.termios.c_cc[if action == TCIOFF { VSTOP } else { VSTART }];
                if ch == 0 { return 0; }
                if end == End::Master {
                    let (_, arrival) = tty.type_in(&[ch], false);
                    drop(tty);
                    self.announce(arrival);
                    return 0;
                }
                // Also while output is stopped.
                if let Some(m) = tty.master.as_mut().filter(|m| m.output.len() < ECHO_MAX) {
                    m.output.push(ch);
                }
            }
            _ => return -22, // EINVAL
        }
        drop(tty);
        self.end_changed(end); // there may be room
        if end == End::Slave { self.master_changed(); } // and output
        0
    }

    /// write(2) from `buf`, which the caller has range-checked.  Ends early,
    /// with the number of bytes written, if a signal arrives meanwhile.
    pub fn write_user(&self, buf: *const u8, count: usize) -> i64 {
        let mut chunk = [0u8; OUTPUT_CHUNK];
        let mut done = 0;
        while done < count {
            let n = chunk.len().min(count - done);
            // SAFETY: inside the checked range.  No lock is held, because the
            // copy may fault a page in.
            unsafe {
                let _g = UserGuard::new();
                core::ptr::copy_nonoverlapping(buf.add(done), chunk.as_mut_ptr(), n);
            }
            self.write_chunk(&chunk[..n]);
            done += n;
            if done < count && signal::interrupted(WaitClass::Interruptible) { break; }
        }
        done as i64
    }

    /// Write kernel bytes to the terminal, all of them.
    pub fn write_bytes(&self, data: &[u8]) {
        for part in data.chunks(OUTPUT_CHUNK) { self.write_chunk(part); }
    }

    /// Output one piece of a write, after the echo queued before it.  Then let
    /// other threads run if it is time: kernel code is not preempted, and the
    /// input worker must not wait for the end of a long write.
    fn write_chunk(&self, data: &[u8]) {
        {
            let _turn = self.output_turn.lock();
            let bytes = {
                let mut tty = self.lock();
                let mut bytes = core::mem::take(&mut tty.echoed);
                tty.process_output(data, &mut bytes);
                bytes
            };
            if let Some(output) = self.output { output(self.unit, &bytes); }
        }
        self.send_echo();
        if crate::sched::reschedule_pending() { crate::sched::schedule(); }
    }

    /// Output the queued echo.  If somebody else has the output turn, leaves it
    /// to them: they call this after giving the turn back, so what was queued
    /// before the attempt here failed is seen there.
    fn send_echo(&self) {
        let Some(output) = self.output else { return };
        while !self.lock().echoed.is_empty() {
            let Some(_turn) = self.output_turn.try_lock() else { return };
            let echoed = core::mem::take(&mut self.lock().echoed);
            if !echoed.is_empty() { output(self.unit, &echoed); }
        }
    }

    // ── Session and foreground process group ────────────────────────────

    /// Whether this is the caller's controlling terminal.
    pub fn controls_caller(&self) -> bool {
        Caller::current().is_some_and(|c| self.controls(&c))
    }

    /// open(2) of the terminal.  It becomes the controlling terminal of a
    /// session leader that has none (XBD 11.1.3), unless O_NOCTTY is given.  A
    /// write-only open does not count: it must not end in read access, which
    /// /dev/tty would then give.
    pub fn opened(&self, open_flags: u32) {
        use crate::vfs::flags::{O_NOCTTY, O_WRONLY};
        if open_flags & O_NOCTTY == 0 && open_flags & 3 != O_WRONLY {
            self.acquire(false, true);
        }
    }

    /// TIOCSCTTY and open(2): make this the controlling terminal of the caller's
    /// session.  `steal`: also if another session has it, for a privileged
    /// caller.  `may_read`: the caller's descriptor is open for reading; without
    /// that only a privileged caller gets the terminal.
    fn acquire(&self, steal: bool, may_read: bool) -> i64 {
        let Some(c) = Caller::current() else { return -1 };
        let has_terminal = TTY0.controls(&c) || super::pty::control(&c);
        if let Err(e) = self.claim(&c, has_terminal, steal, may_read) { return e; }
        if !self.keep_session_of(&c) { return -1; }
        if !self.is_pseudo() { start_input_worker(); }
        0
    }

    /// The part of [`Terminal::acquire`] under the state lock.  An end can have
    /// been closed since the caller looked: whoever closed it told the session
    /// there was then, so a later one must not get the terminal.
    fn claim(&self, c: &Caller, has_terminal: bool, steal: bool, may_read: bool) -> Result<(), i64> {
        let mut tty = self.lock();
        if c.leads_session() && tty.controls(c.pid, c.sid) { return Ok(()); }
        // Process 0 is the kernel, whose shell does without a session.
        if !c.leads_session() || c.pid == 0 { return Err(-1); } // EPERM
        if tty.master.as_ref().is_some_and(|m| m.hung_up || m.slave_closed) { return Err(-5); } // EIO
        // A session has at most one controlling terminal (XBD 11.1.3).
        if has_terminal { return Err(-1); }
        if tty.session.is_some_and(|s| s != c.sid) && !(steal && c.privileged) { return Err(-1); }
        if !may_read && !c.privileged { return Err(-1); }
        tty.set_session(c.sid, c.pgid);
        Ok(())
    }

    /// `claim` for the leader of session `sid`, which need not exist.
    #[cfg(feature = "test-mode")]
    pub fn test_claim(&self, sid: u32) -> Result<(), i64> {
        let c = Caller { pid: sid as Pid, sid, pgid: sid, privileged: false, alarm_at: u64::MAX };
        self.claim(&c, false, false, true)
    }

    /// Make `tid` the thread that is writing to `end`.
    #[cfg(feature = "test-mode")]
    pub fn test_set_writer(&self, end: End, tid: Tid) {
        self.lock().writing[end as usize].writer = Some(tid);
    }

    /// Bytes allocated for queues.
    #[cfg(feature = "test-mode")]
    pub fn test_queue_memory(&self) -> usize {
        let tty = self.lock();
        tty.lines.capacity() + tty.pending.capacity() + tty.echoed.capacity()
            + tty.master.as_ref().map_or(0, |m| m.output.capacity())
    }

    /// Called after `c`, a session leader, got the terminal.  If its exit has
    /// begun, `process_exited` may have run before that and would not run again:
    /// take the terminal back.  An exit that begins later finds the session.
    fn keep_session_of(&self, c: &Caller) -> bool {
        let alive = crate::proc::PROCESS_TABLE.lock().iter()
            .any(|p| p.pid == c.pid && !p.state.is_terminating());
        if !alive { self.release(c.sid, &[]); }
        alive
    }

    /// Make this the controlling terminal of the session `pid` leads, whoever
    /// had it before.  For a kernel component that starts a program for the
    /// person at the terminal.
    pub fn give_to(&self, pid: Pid) {
        {
            let mut procs = crate::proc::PROCESS_TABLE.lock();
            let Some(p) = procs.iter_mut().find(|p| p.pid == pid) else { return };
            // One read-write open, as a login gives a session: programs read
            // answers from standard error and write prompts to it.
            let open = crate::vfs::open_file::OpenFile::new(crate::vfs::flags::O_RDWR);
            for fd in p.file_descriptors.iter_mut().take(3).flatten().filter(|fd| fd.is_console) {
                fd.file = open.clone();
            }
        }
        let Some(c) = Caller::of(pid) else { return };
        {
            let mut tty = self.lock();
            if tty.session.is_some_and(|s| s != c.sid) {
                tty.flush_input();
                tty.termios = Termios::default_cooked();
            }
            tty.set_session(c.sid, c.pgid);
        }
        if self.keep_session_of(&c) { start_input_worker(); }
    }

    /// Take the terminal from session `sid`; false if that session does not have
    /// it (any more).  The next one finds it in the default state, whatever a
    /// program that died in raw mode left behind.
    pub(crate) fn release(&self, sid: u32, signals: &[u8]) -> bool {
        let foreground = {
            let mut tty = self.lock();
            if tty.session != Some(sid) { return false; }
            // Those of a pseudo-terminal are its master's business.
            if !self.is_pseudo() {
                tty.flush_input();
                tty.termios = Termios::default_cooked();
            }
            tty.gave_up.clear();
            tty.session = None;
            tty.foreground
        };
        for &sig in signals { signal_group(Some(foreground), sig); }
        self.readiness_changed();
        true
    }

    /// Process `pid` is exiting.  If it leads the terminal's session, the
    /// session loses the terminal and the foreground group gets SIGHUP
    /// (POSIX.1-2017 _exit()).
    pub fn process_exited(&self, pid: Pid) {
        self.lock().gave_up.retain(|&p| p != pid);
        self.release(pid as u32, &[crate::signal::SIGHUP]);
    }

    /// TIOCNOTTY.
    fn give_up(&self, c: &Caller) -> i64 {
        {
            let mut tty = self.lock();
            if !tty.controls(c.pid, c.sid) { return -25; } // ENOTTY
            if !c.leads_session() { tty.gave_up.push(c.pid); return 0; }
        }
        if self.release(c.sid, &[crate::signal::SIGHUP, crate::signal::SIGCONT]) { 0 } else { -25 }
    }

    /// TIOCSPGRP, tcsetpgrp().  Unlike POSIX.1-2017 it does not send SIGTTOU to
    /// a caller in the background: there is no stopped state to put it in.
    fn set_foreground(&self, c: &Caller, pgrp: i32) -> i64 {
        // Before the state lock, which must not be held around PROCESS_TABLE.
        // A process that has ended but not been waited for is still a member of
        // its group (POSIX.1-2017 XBD 3, "Process Group Lifetime"): the first
        // command of a pipeline may end before the shell gets here.
        let in_session = crate::proc::PROCESS_TABLE.lock().iter()
            .any(|p| p.pgid as i32 == pgrp && p.sid == c.sid);
        let mut tty = self.lock();
        if !tty.controls(c.pid, c.sid) { return -25; } // ENOTTY
        if pgrp < 0 { return -22; } // EINVAL
        if !in_session { return -1; } // EPERM
        tty.foreground = pgrp as u32;
        0
    }

    /// Terminal requests of ioctl(2), on a descriptor that is open for reading
    /// or not (`may_read`).  Returns 0 or a negated errno.  User memory is
    /// touched only while the state is not locked.
    pub fn ioctl(&self, request: u64, arg: u64, may_read: bool) -> i64 {
        let stored = |r: Result<(), crate::mm::uaccess::UserAccessError>| match r {
            Ok(()) => 0,
            Err(e) => e.errno(),
        };
        match request {
            // SAFETY (both views): `repr(C)` structures of integers without
            // padding; every byte pattern is a value.
            TCGETS => {
                let t = self.lock().termios;
                stored(copy_out_user(arg, unsafe { bytes_of(&t) }))
            }
            TIOCGWINSZ => {
                let ws = self.lock().winsize;
                stored(copy_out_user(arg, unsafe { bytes_of(&ws) }))
            }
            // Output is never queued, so there is nothing to wait for first.
            TCSETS | TCSETSW | TCSETSF => {
                let mut t = Termios::default_cooked();
                if let Err(e) = copy_in_user(unsafe { bytes_of_mut(&mut t) }, arg) { return e.errno(); }
                {
                    let mut tty = self.lock();
                    if request == TCSETSF { tty.flush_input(); }
                    tty.set_termios(&t);
                }
                self.readiness_changed(); // what counts as readable has changed
                if self.is_pseudo() { self.master_changed(); } // and there may be room
                0
            }
            TIOCSWINSZ => {
                let mut ws = Winsize { ws_row: 0, ws_col: 0, ws_xpixel: 0, ws_ypixel: 0 };
                if let Err(e) = copy_in_user(unsafe { bytes_of_mut(&mut ws) }, arg) { return e.errno(); }
                let foreground = {
                    let mut tty = self.lock();
                    if tty.winsize == ws { return 0; }
                    tty.winsize = ws;
                    tty.session.map(|_| tty.foreground)
                };
                signal_group(foreground, crate::signal::SIGWINCH);
                0
            }
            TCSBRK => 0,
            TCXONC => if arg <= 3 { 0 } else { -22 }, // EINVAL
            TCFLSH => match arg {
                0 | 2 => { // TCIFLUSH, TCIOFLUSH
                    self.lock().flush_input();
                    if self.is_pseudo() { self.master_changed(); }
                    0
                }
                1 => 0,
                _ => -22, // EINVAL
            },
            // Written bytes are on the display, or with the master, at once.
            TIOCOUTQ => stored(put_user_u32(arg, 0)),
            FIONREAD => {
                let n = {
                    let tty = self.lock();
                    if tty.local(ICANON) { tty.lines.iter().map(Vec::len).sum() } else { tty.pending.len() }
                };
                stored(put_user_u32(arg, n as u32))
            }
            TIOCSCTTY => self.acquire(arg == 1, may_read),
            TIOCNOTTY | TIOCGPGRP | TIOCSPGRP | TIOCGETSID => {
                let Some(c) = Caller::current() else { return -25 };
                match request {
                    TIOCNOTTY => return self.give_up(&c),
                    TIOCSPGRP => return match get_user_u32(arg) {
                        Ok(pgrp) => self.set_foreground(&c, pgrp as i32),
                        Err(e) => e.errno(),
                    },
                    _ => {}
                }
                let id = {
                    let tty = self.lock();
                    if !tty.controls(c.pid, c.sid) { return -25; } // ENOTTY
                    if request == TIOCGPGRP { tty.foreground } else { c.sid }
                };
                stored(put_user_u32(arg, id))
            }
            _ => -25, // ENOTTY
        }
    }
}

/// SAFETY: `T` must have no padding.
unsafe fn bytes_of<T: Copy>(v: &T) -> &[u8] {
    core::slice::from_raw_parts(v as *const T as *const u8, core::mem::size_of::<T>())
}

/// SAFETY: `T` must have no padding, and every byte pattern must be a `T`.
unsafe fn bytes_of_mut<T: Copy>(v: &mut T) -> &mut [u8] {
    core::slice::from_raw_parts_mut(v as *mut T as *mut u8, core::mem::size_of::<T>())
}

/// Send `sig` to a foreground process group.  Call with no lock held.
fn signal_group(pgrp: Option<u32>, sig: u8) {
    if let Some(pgrp @ 1..) = pgrp {
        crate::signal::kill((-(pgrp as i64)) as u64, sig);
    }
}

// ── The console device ──────────────────────────────────────────────────────

/// Show terminal output on the display, and copy it to the serial line so that
/// a session can be followed there as text.  Not while the desktop owns the
/// display: its programs write to a window through a pipe.
fn console_output(_unit: u8, bytes: &[u8]) {
    if crate::gui::compositor::is_active() { return; }
    if let Some(ref mut console) = *crate::drivers::console::CONSOLE.lock() {
        use core::fmt::Write;
        for &b in bytes { let _ = console.write_char(b as char); }
    }
    crate::drivers::vmware_svga::display_notify();
    crate::drivers::serial::write_bytes_com1(bytes);
}

/// Initialize the TTY subsystem. Call after the console driver is initialized.
pub fn init() {
    // Not under the state lock: its holders take the console lock.
    let size = crate::drivers::console::CONSOLE.lock().as_ref().map(|c| c.dimensions());
    if let Some((cols, rows)) = size {
        TTY0.lock().winsize = Winsize {
            ws_row: rows as u16,
            ws_col: cols as u16,
            ws_xpixel: (cols * 8) as u16,  // 8px per char
            ws_ypixel: (rows * 16) as u16, // 16px per char
        };
        crate::serial_println!("[TTY] Initialized TTY0 ({}x{}, cooked mode, echo on)", cols, rows);
    } else {
        crate::serial_println!("[TTY] Initialized TTY0 (no console, default 80x25)");
    }
}

/// The input worker, while it sleeps.
static INPUT_WORKER: Mutex<WaitList> = Mutex::new(WaitList::new());
static WORKER_STARTED: AtomicBool = AtomicBool::new(false);
/// An interrupt found a lock busy and could not wake the worker.
static WAKE_OWED: AtomicBool = AtomicBool::new(false);

/// Whether keys go to the console's session.  Without the scheduler neither the
/// worker nor any program runs.
fn session_has_keyboard() -> bool {
    !crate::gui::compositor::is_active() && crate::sched::is_active() && TTY0.session().is_some()
}

/// The next scan code for the kernel's own shell: none while a session has the
/// keyboard.
pub fn kernel_shell_scancode() -> Option<u8> {
    if session_has_keyboard() { None } else { irq::read_scancode() }
}

/// Set while the kernel's own shell runs a command, or the boot thread starts
/// the login shell.
static SHELL_RUNS_COMMAND: AtomicBool = AtomicBool::new(false);

/// Run a command of the kernel's shell, or start the login shell (`crate::init`).
/// A Linux program started meanwhile gets the console as its controlling
/// terminal ([`program_created`]).
pub fn run_shell_command<R>(command: impl FnOnce() -> R) -> R {
    SHELL_RUNS_COMMAND.store(true, Ordering::Relaxed);
    let r = command();
    SHELL_RUNS_COMMAND.store(false, Ordering::Relaxed);
    r
}

/// A user process was created and has not run yet.
pub fn program_created(pid: Pid) {
    // The shell runs in process 0; other processes may create some meanwhile.
    // So does the desktop, whose programs have windows: the shell command that
    // starts it does not return.
    if crate::gui::compositor::is_active() { return; }
    if SHELL_RUNS_COMMAND.load(Ordering::Relaxed) && crate::proc::current_pid() == 0 {
        TTY0.give_to(pid);
    }
}

/// Keyboard interrupt: a scan code was queued.  Takes no lock that a thread
/// may hold: if one is busy, the wake is left to the next timer tick.
pub fn wake_input_worker_from_irq() {
    if !waitlist::try_wake_all_from_irq(&INPUT_WORKER) { WAKE_OWED.store(true, Ordering::Release); }
}

/// Timer interrupt: deliver a wake left over by the keyboard interrupt.
pub fn retry_worker_wake_from_tick() {
    if WAKE_OWED.load(Ordering::Relaxed) && WAKE_OWED.swap(false, Ordering::Acquire) {
        wake_input_worker_from_irq();
    }
}

/// The console has a session: make sure its input is processed, starting with
/// keys typed before.
fn start_input_worker() {
    if !WORKER_STARTED.swap(true, Ordering::AcqRel)
        && crate::proc::create_thread(0, "tty-input", input_worker as *const () as u64).is_none()
    {
        WORKER_STARTED.store(false, Ordering::Release);
        crate::serial_println!("[TTY] cannot start the console input worker");
    }
    let worker = INPUT_WORKER.lock().drain_all();
    waitlist::wake_tids(&worker);
}

fn input_worker() {
    crate::hal::enable_interrupts();
    let tid = crate::proc::current_tid();
    loop {
        while session_has_keyboard() {
            let Some(code) = irq::read_scancode() else { break };
            let mut bytes = Vec::new();
            if let Some(key) = crate::drivers::keyboard::process_scancode(code) {
                key_bytes(key, TTY0.lock().termios.c_cc[VERASE], &mut bytes);
            }
            TTY0.receive(&bytes);
        }
        // Looked at again under the list lock: a key that arrives later finds
        // this thread on the list, or finds the lock busy and leaves its wake
        // to the timer tick.
        let mut list = INPUT_WORKER.lock();
        if session_has_keyboard() && irq::scancode_pending() { continue; }
        list.enqueue_self_blocked(tid, u64::MAX, WaitClass::Uninterruptible);
        drop(list);
        crate::sched::schedule();
        INPUT_WORKER.lock().remove_tid(tid);
        // schedule() returns at once while the scheduler is off.
        if !crate::sched::is_active() { crate::hal::halt(); }
    }
}

/// The bytes a key sends, appended to `out`.
fn key_bytes(key: crate::drivers::keyboard::KeyEvent, erase: u8, out: &mut Vec<u8>) {
    use crate::drivers::keyboard::KeyEvent;
    match key {
        KeyEvent::Char(ch) => out.push(ch as u8),
        // The key sends CR; ICRNL makes a newline of it, and a program in raw
        // mode can tell it from Ctrl-J.
        KeyEvent::Enter => out.push(b'\r'),
        KeyEvent::Backspace => out.push(erase),
        KeyEvent::Tab => out.push(b'\t'),
        KeyEvent::Ctrl(ch) => out.push(ch as u8 & 0x1F),
        KeyEvent::Escape => out.push(0x1B),
        KeyEvent::Delete => out.push(0x7F),
        KeyEvent::ArrowUp => out.extend(b"\x1b[A"),
        KeyEvent::ArrowDown => out.extend(b"\x1b[B"),
        KeyEvent::ArrowRight => out.extend(b"\x1b[C"),
        KeyEvent::ArrowLeft => out.extend(b"\x1b[D"),
        KeyEvent::Home => out.extend(b"\x1b[H"),
        KeyEvent::End => out.extend(b"\x1b[F"),
        // Function keys, Alt and the rest send nothing yet.
        _ => {}
    }
}

// ── ioctl dispatch ──────────────────────────────────────────────────────────

/// Terminal requests on the console, for callers with a raw argument and a
/// descriptor that is open for reading.
pub fn tty_ioctl(request: u64, arg_ptr: *mut u8) -> i64 {
    TTY0.ioctl(request, arg_ptr as u64, true)
}
