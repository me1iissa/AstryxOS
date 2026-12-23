//! Pseudo-terminal pairs (pty(7), pts(4)).
//!
//! A pair is one [`Terminal`] whose slave end is what programs use as their
//! terminal, and whose master end is held by a terminal emulator, a login server
//! and the like.  This module has the table of pairs: their numbers, how many
//! descriptors each end has, and the slave's lock.  `vfs::devpts` shows the
//! table as `/dev/pts`.
//!
//! A pair is made by opening `/dev/ptmx`.  It ends, and its number can be used
//! again, when no descriptor for either end is left.
//!
//! # Locks
//!
//! `PROCESS_TABLE`, then [`PAIRS`], then a terminal's state.  An end is looked
//! up through a descriptor while `PROCESS_TABLE` is held ([`behind`]), so the
//! pair with that number is the descriptor's.  Signals are sent, sleepers woken
//! and the poll bell rung with none of them held.

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use spin::Mutex;

use super::tty::{Caller, End, Terminal};
use crate::proc::{Pid, PROCESS_TABLE};
use crate::vfs::{flags, FileDescriptor, FileType, VfsError, VfsResult};

struct Pair {
    terminal: Arc<Terminal>,
    /// Descriptors for each end, in every process and in messages under way.
    masters: usize,
    slaves: usize,
    /// The slave cannot be opened until the master's owner allows it (TIOCSPTLCK).
    locked: bool,
    /// Permissions of the slave's name, and its user and group.
    mode: u32,
    owner: (u32, u32),
}

impl Pair {
    fn open_slave(&mut self, n: u64, open_flags: u32) -> VfsResult<FileDescriptor> {
        if self.masters == 0 { return Err(VfsError::NotFound); }
        if self.locked { return Err(VfsError::Io); }
        Ok(self.count_slave(n, open_flags))
    }

    fn count_slave(&mut self, n: u64, open_flags: u32) -> FileDescriptor {
        self.slaves += 1;
        self.terminal.slave_opened();
        descriptor(n, End::Slave, open_flags)
    }
}

/// Slaves are character devices with major number 136 and their own number as
/// the minor number, which has 256 values: that is the limit on pairs.
const MAX_PAIRS: usize = 256;

/// Indexed by number.
static PAIRS: Mutex<Vec<Option<Pair>>> = Mutex::new(Vec::new());

const O_NONBLOCK: u32 = 0x0800;

/// Do `f` to pair `n`, if there is one.
fn with_pair<R>(n: u64, f: impl FnOnce(&mut Pair) -> R) -> Option<R> {
    PAIRS.lock().get_mut(n as usize)?.as_mut().map(f)
}

/// Which end of which pair a descriptor is for.
fn end_of(fd: &FileDescriptor) -> Option<(u64, End)> {
    end_type(fd.file_type).map(|end| (fd.inode, end))
}

fn end_type(file_type: FileType) -> Option<End> {
    match file_type {
        FileType::PtyMaster => Some(End::Master),
        FileType::PtySlave => Some(End::Slave),
        _ => None,
    }
}

pub fn is_end(fd: &FileDescriptor) -> bool { end_of(fd).is_some() }

// ── Opening and closing ─────────────────────────────────────────────────────

/// The descriptor for an end that has just been counted.
fn descriptor(n: u64, end: End, open_flags: u32) -> FileDescriptor {
    const O_CLOEXEC: u32 = 0x0008_0000;
    let new = if end == End::Master { FileDescriptor::pty_master } else { FileDescriptor::pty_slave };
    FileDescriptor {
        // High bits of `flags` mark other kinds of descriptors.
        flags: open_flags & (3 | flags::O_APPEND | O_NONBLOCK),
        cloexec: open_flags & O_CLOEXEC != 0,
        ..new(n as u8)
    }
}

/// open(2) of `/dev/ptmx`: a new pair, with the lowest free number and its slave
/// locked.  NoSpace if there are too many.
pub fn open_master(open_flags: u32) -> VfsResult<FileDescriptor> {
    let mut pairs = PAIRS.lock();
    let n = pairs.iter().position(|p| p.is_none()).unwrap_or(pairs.len());
    if n >= MAX_PAIRS { return Err(VfsError::NoSpace); }
    if n == pairs.len() { pairs.push(None); }
    pairs[n] = Some(Pair {
        terminal: Arc::new(Terminal::pseudo(n as u8)),
        masters: 1, slaves: 0, locked: true, mode: 0o666, owner: (0, 0),
    });
    Ok(descriptor(n as u64, End::Master, open_flags))
}

/// open(2) of `/dev/pts/<n>`: Io if it is locked (pts(4)).  Its name is gone
/// once the master is closed.
pub fn open_slave(n: u64, open_flags: u32) -> VfsResult<FileDescriptor> {
    with_pair(n, |p| p.open_slave(n, open_flags)).unwrap_or(Err(VfsError::NotFound))
}

/// open(2) of `/dev/tty`, for a caller whose controlling terminal is a slave.
/// `None` if it is not.
pub fn open_controlling(open_flags: u32) -> Option<FileDescriptor> {
    let c = Caller::current()?;
    PAIRS.lock().iter_mut().enumerate().find_map(|(n, p)| {
        p.as_mut().filter(|p| p.terminal.controls(&c)).map(|p| p.count_slave(n as u64, open_flags))
    })
}

/// Open the descriptor `fd`, which has been counted, in `pid`.  A slave may
/// become the controlling terminal of the caller's session.
pub fn install(pid: Pid, fd: FileDescriptor, open_flags: u32) -> VfsResult<usize> {
    let slave = behind(&fd).filter(|(_, end)| *end == End::Slave);
    match crate::proc::install_fds(pid, [fd.clone()]) {
        Ok([num]) => {
            if let Some((terminal, _)) = slave { terminal.opened(open_flags); }
            Ok(num)
        }
        Err(errno) => {
            closed(&fd);
            Err(if errno == -24 { VfsError::TooManyOpenFiles } else { VfsError::InvalidArg })
        }
    }
}

/// One more descriptor for the same end: fork(2), dup(2), or a copy in a
/// message.  The caller holds the `PROCESS_TABLE` in which `fd` is open.
pub fn duplicated(fd: &FileDescriptor) {
    let Some((n, end)) = end_of(fd) else { return };
    with_pair(n, |p| *if end == End::Master { &mut p.masters } else { &mut p.slaves } += 1);
}

/// A descriptor is gone.  Call with no lock held.
pub fn closed(fd: &FileDescriptor) { closed_end(fd.file_type, fd.inode) }

/// [`closed`] for a descriptor of type `file_type` for pair `n`.
pub fn closed_end(file_type: FileType, n: u64) {
    let Some(end) = end_type(file_type) else { return };
    let last = {
        let mut pairs = PAIRS.lock();
        let Some(slot) = pairs.get_mut(n as usize) else { return };
        let Some(p) = slot.as_mut() else { return };
        let count = if end == End::Master { &mut p.masters } else { &mut p.slaves };
        *count -= 1;
        if *count > 0 { return; }
        let session = p.terminal.close_end(end);
        let terminal = p.terminal.clone();
        if p.masters == 0 && p.slaves == 0 {
            terminal.discard();
            *slot = None;
        }
        (terminal, session)
    };
    last.0.end_closed(last.1);
}

// ── Using an end ────────────────────────────────────────────────────────────

/// The terminal and the end that `fd` is for, if it is for a pseudo-terminal.
/// The caller holds the `PROCESS_TABLE` in which `fd` is open; the result can be
/// used after that, also if another thread closes the descriptor meanwhile.
pub fn behind(fd: &FileDescriptor) -> Option<(Arc<Terminal>, End)> {
    let (n, end) = end_of(fd)?;
    with_pair(n, |p| (p.terminal.clone(), end))
}

/// [`behind`] for descriptor `fd` of `pid`, with its open flags.
pub fn lookup(pid: Pid, fd: usize) -> Option<(Arc<Terminal>, End, u32)> {
    let procs = PROCESS_TABLE.lock();
    let f = procs.iter().find(|p| p.pid == pid)?.file_descriptors.get(fd)?.as_ref()?;
    behind(f).map(|(terminal, end)| (terminal, end, f.flags))
}

/// What poll(2) reports for descriptor `fd` of `pid`, whatever it asked for;
/// `None` if it is not for a pseudo-terminal.
pub fn poll(pid: Pid, fd: usize) -> Option<u16> {
    lookup(pid, fd).map(|(terminal, end, _)| terminal.poll_end(end))
}

/// ioctl(2) on a descriptor for a pseudo-terminal, or `None`.
pub fn ioctl(pid: Pid, fd: usize, request: u64, arg: u64) -> Option<i64> {
    use crate::mm::uaccess::{get_user_u32, put_user_u32};
    const TIOCGPTN: u64 = 0x8004_5430;
    const TIOCSPTLCK: u64 = 0x4004_5431;
    const TIOCGPTLCK: u64 = 0x8004_5439;
    const TIOCGPTPEER: u64 = 0x5441;
    // About the descriptor (ioctl(2) on any file): O_NONBLOCK and close-on-exec.
    const FIONBIO: u64 = 0x5421;
    const FIONCLEX: u64 = 0x5450;
    const FIOCLEX: u64 = 0x5451;
    let (terminal, end, open_flags) = lookup(pid, fd)?;
    let may_read = open_flags & 3 != flags::O_WRONLY;
    if let FIONBIO | FIONCLEX | FIOCLEX = request {
        let on = match request {
            FIONBIO => match get_user_u32(arg) { Ok(v) => v != 0, Err(e) => return Some(e.errno()) },
            _ => request == FIOCLEX,
        };
        let mut procs = PROCESS_TABLE.lock();
        let f = procs.iter_mut().find(|p| p.pid == pid)?.file_descriptors.get_mut(fd)?.as_mut()?;
        if request != FIONBIO {
            f.cloexec = on;
        } else if on {
            f.flags |= O_NONBLOCK;
        } else {
            f.flags &= !O_NONBLOCK;
        }
        return Some(0);
    }
    if end == End::Slave { return Some(terminal.slave_ioctl(request, arg, may_read)); }
    let store = |v: u32| put_user_u32(arg, v).map_or_else(|e| e.errno(), |_| 0);
    let n = terminal.unit() as u64;
    // Another thread may have closed the last descriptors meanwhile, and the
    // number may be in use again.
    let own = |p: &mut Pair| Arc::ptr_eq(&p.terminal, &terminal);
    Some(match request {
        TIOCGPTN => store(n as u32),
        TIOCGPTLCK => store(with_pair(n, |p| own(p) && p.locked).unwrap_or(false) as u32),
        TIOCSPTLCK => match get_user_u32(arg) {
            Ok(v) => { with_pair(n, |p| if own(p) { p.locked = v != 0 }); 0 }
            Err(e) => e.errno(),
        },
        // Open the slave without its name; `arg` has the flags for open(2).
        TIOCGPTPEER => {
            let slave = with_pair(n, |p| if own(p) { p.open_slave(n, arg as u32) } else { Err(VfsError::Io) });
            match slave.unwrap_or(Err(VfsError::Io)).and_then(|s| install(pid, s, arg as u32)) {
                Ok(num) => num as i64,
                Err(e) => -(e as i64),
            }
        }
        _ => terminal.master_ioctl(request, arg, may_read),
    })
}

/// Terminals of all pairs.
fn terminals() -> Vec<Arc<Terminal>> {
    PAIRS.lock().iter().flatten().map(|p| p.terminal.clone()).collect()
}

/// Whether some slave is the controlling terminal of `c`.
pub(super) fn control(c: &Caller) -> bool {
    PAIRS.lock().iter().flatten().any(|p| p.terminal.controls(c))
}

/// A signal is pending somewhere: end the read(2) or write(2) it interrupts.
pub fn wake_sleepers() {
    for terminal in terminals() { terminal.wake_sleepers(); }
}

/// Process `pid` is exiting; its descriptors are still counted.
pub fn process_exited(pid: Pid) {
    for terminal in terminals() { terminal.process_exited(pid); }
}

// ── The names ───────────────────────────────────────────────────────────────

/// Permissions of the name of slave `n`, if it has one.
pub fn attributes(n: u64) -> Option<(u32, (u32, u32))> {
    with_pair(n, |p| (p.masters > 0).then_some((p.mode, p.owner)))?
}

pub fn set_mode(n: u64, mode: u32) { with_pair(n, |p| p.mode = mode & 0o7777); }
pub fn set_owner(n: u64, uid: u32, gid: u32) { with_pair(n, |p| p.owner = (uid, gid)); }

/// The numbers of the slaves that have a name.
pub fn named() -> Vec<u64> {
    PAIRS.lock().iter().enumerate()
        .filter(|(_, p)| p.as_ref().is_some_and(|p| p.masters > 0)).map(|(n, _)| n as u64).collect()
}
