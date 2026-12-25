//! `/proc/<pid>` and `/proc/<pid>/task/<tid>`: what proc(5) documents about one
//! process or thread.
//!
//! An inode number carries the process or thread it belongs to, so an open file
//! describes the same process whoever reads it, and `st_ino` tells every file
//! apart:
//!
//! ```text
//! bit 62        the id is a thread ID (below task/), not a process ID
//! bits 16..62   the id + 1; 0 in the inodes that belong to no process
//! bits 0..16    which file: a constant below, or FD + n for descriptor n
//! ```
//!
//! The text of a file is made from copies of the table entries.  PROCESS_TABLE
//! and THREAD_TABLE are taken one after the other, never together, and neither
//! is held while text is formatted or copied to the reader.

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::procfs;
use super::{FileDescriptor, FileType, VfsError, VfsResult};
use crate::proc::{Pid, Process, ProcessState, ThreadState, Tid, PROCESS_TABLE, THREAD_TABLE};

const THREAD: u64 = 1 << 62;
/// The directory of the process or thread itself.
const DIR: u64 = 0;
const AUXV: u64 = 1;
const CGROUP: u64 = 2;
const CMDLINE: u64 = 3;
const COMM: u64 = 4;
const CWD: u64 = 5;
const ENVIRON: u64 = 6;
const EXE: u64 = 7;
const FD_DIR: u64 = 8;
const LOGINUID: u64 = 9;
const MAPS: u64 = 10;
const MOUNTINFO: u64 = 11;
const MOUNTS: u64 = 12;
const OOM_SCORE_ADJ: u64 = 13;
const ROOT: u64 = 14;
const STAT: u64 = 15;
const STATM: u64 = 16;
const STATUS: u64 = 17;
const TASK: u64 = 18;
/// `fd/<n>` is FD + n.
const FD: u64 = 0x1000;

/// Name, file, type and permissions (proc(5)) of everything in the directory;
/// a thread's has all but the last.
const ENTRIES: [(&str, u64, FileType, u32); 18] = {
    use FileType::{Directory, RegularFile, SymLink};
    [
        ("auxv", AUXV, RegularFile, 0o400),
        ("cgroup", CGROUP, RegularFile, 0o444),
        ("cmdline", CMDLINE, RegularFile, 0o444),
        ("comm", COMM, RegularFile, 0o644),
        ("cwd", CWD, SymLink, 0o777),
        ("environ", ENVIRON, RegularFile, 0o400),
        ("exe", EXE, SymLink, 0o777),
        ("fd", FD_DIR, Directory, 0o500),
        ("loginuid", LOGINUID, RegularFile, 0o644),
        ("maps", MAPS, RegularFile, 0o444),
        ("mountinfo", MOUNTINFO, RegularFile, 0o444),
        ("mounts", MOUNTS, RegularFile, 0o444),
        ("oom_score_adj", OOM_SCORE_ADJ, RegularFile, 0o644),
        ("root", ROOT, SymLink, 0o777),
        ("stat", STAT, RegularFile, 0o444),
        ("statm", STATM, RegularFile, 0o444),
        ("status", STATUS, RegularFile, 0o444),
        ("task", TASK, Directory, 0o555),
    ]
};

// ── Inode numbers ────────────────────────────────────────────────────────────

/// The inode of `/proc/<pid>`.
pub fn dir_inode(pid: Pid) -> u64 { (pid + 1) << 16 }

/// True for the inodes of this file.
pub fn owns(inode: u64) -> bool { inode >= 1 << 16 }

/// The parts of an inode number: the base that all files of the same directory
/// share, and the file.
fn split(inode: u64) -> (u64, u64) { (inode & !0xffff, inode & 0xffff) }

/// The process, and the thread if the inode is below task/.  `None`: it is gone.
fn owner(inode: u64) -> Option<(Pid, Option<Tid>)> {
    let id = ((inode & !THREAD) >> 16) - 1;
    if inode & THREAD == 0 {
        return PROCESS_TABLE.lock().iter().any(|p| p.pid == id).then_some((id, None));
    }
    THREAD_TABLE.lock().iter()
        .find(|t| t.tid == id && t.state != ThreadState::Dead)
        .map(|t| (t.pid, Some(id)))
}

/// Run `f` on the process an inode belongs to.
fn with_process<R>(inode: u64, f: impl FnOnce(&Process) -> R) -> Option<R> {
    let (pid, _) = owner(inode)?;
    PROCESS_TABLE.lock().iter().find(|p| p.pid == pid).map(f)
}

// ── Directories ──────────────────────────────────────────────────────────────

/// `(key, name, inode, type)`, as in `FileSystemOps::readdir_keyed`.
pub type Entry = (u64, String, u64, FileType);

/// One directory entry for each process.  PID 0 is the kernel itself.
pub fn list_processes(first_key: u64, out: &mut Vec<Entry>) {
    let mut pids: Vec<Pid> =
        PROCESS_TABLE.lock().iter().map(|p| p.pid).filter(|&p| p != 0).collect();
    pids.sort_unstable();
    out.extend(pids.into_iter()
        .map(|p| (first_key + p, format!("{}", p), dir_inode(p), FileType::Directory)));
}

/// The entries of a directory of this file, without `.` and `..`.
pub fn readdir(inode: u64) -> VfsResult<Vec<Entry>> {
    let (base, file) = split(inode);
    let (pid, tid) = owner(inode).ok_or(VfsError::NotFound)?;
    match file {
        DIR => Ok(ENTRIES.iter().enumerate()
            .filter(|(_, e)| tid.is_none() || e.1 != TASK)
            .map(|(i, e)| (i as u64, String::from(e.0), base | e.1, e.2))
            .collect()),
        // The key is the descriptor's number: closing one during the listing,
        // which is what listing them is for, moves no other.
        FD_DIR => with_process(inode, |p| p.file_descriptors.iter().enumerate()
            .filter(|(_, fd)| fd.is_some())
            .map(|(n, _)| (n as u64, format!("{}", n), base | (FD + n as u64), FileType::SymLink))
            .collect()).ok_or(VfsError::NotFound),
        TASK => {
            let mut tids: Vec<Tid> = THREAD_TABLE.lock().iter()
                .filter(|t| t.pid == pid && t.state != ThreadState::Dead)
                .map(|t| t.tid).collect();
            tids.sort_unstable();
            Ok(tids.into_iter()
                .map(|t| (t, format!("{}", t), THREAD | dir_inode(t), FileType::Directory))
                .collect())
        }
        _ => Err(VfsError::NotADirectory),
    }
}

pub fn lookup(parent: u64, name: &str) -> VfsResult<u64> {
    let (base, file) = split(parent);
    let (pid, tid) = owner(parent).ok_or(VfsError::NotFound)?;
    let number = || procfs::parse_id(name).ok_or(VfsError::NotFound);
    match file {
        DIR => ENTRIES.iter()
            .find(|e| e.0 == name && (tid.is_none() || e.1 != TASK))
            .map(|e| base | e.1)
            .ok_or(VfsError::NotFound),
        FD_DIR => {
            let n = number()?;
            with_process(parent, |p| p.file_descriptors.get(n as usize).map_or(false, |fd| fd.is_some()))
                .filter(|&open| open && FD + n <= 0xffff)
                .map(|_| base | (FD + n))
                .ok_or(VfsError::NotFound)
        }
        TASK => {
            let id = number()?;
            let threads = THREAD_TABLE.lock();
            let live = || threads.iter().filter(|t| t.pid == pid && t.state != ThreadState::Dead);
            // The first thread of a process has the ID of the process (gettid(2)).
            // Here it has one of its own, and answers to both; only its own is
            // listed.  A thread that really has this ID comes first.
            let tid = if live().any(|t| t.tid == id) { Some(id) }
                else if id == pid { live().map(|t| t.tid).min() }
                else { None };
            tid.map(|t| THREAD | dir_inode(t)).ok_or(VfsError::NotFound)
        }
        _ => Err(VfsError::NotADirectory),
    }
}

/// The directory that a directory of this file is in, or `None` for the root.
pub fn parent(inode: u64) -> Option<u64> {
    if !owns(inode) { return None; }
    match (split(inode), owner(inode)) {
        ((_, DIR), Some((pid, Some(_)))) => Some(dir_inode(pid) | TASK),
        ((_, DIR), _) => None,
        ((base, _), _) => Some(base),
    }
}

/// Type and permissions.
pub fn stat(inode: u64) -> VfsResult<(FileType, u32)> {
    owner(inode).ok_or(VfsError::NotFound)?;
    match split(inode).1 {
        DIR => Ok((FileType::Directory, 0o555)),
        n if n >= FD => Ok((FileType::SymLink, 0o777)),
        n => ENTRIES.iter().find(|e| e.1 == n).map(|e| (e.2, e.3)).ok_or(VfsError::NotFound),
    }
}

/// Where exe, cwd, root and the entries of fd/ point.  A kernel process and a
/// zombie have no program, so their exe leads nowhere (ENOENT).
pub fn readlink(inode: u64) -> VfsResult<String> {
    let file = split(inode).1;
    with_process(inode, |p| match file {
        EXE => p.exe_path.clone().filter(|_| p.state != ProcessState::Zombie).ok_or(VfsError::NotFound),
        CWD => Ok(p.cwd.clone()),
        ROOT => Ok(String::from("/")),
        n if n >= FD => p.file_descriptors.get((n - FD) as usize)
            .and_then(|fd| fd.as_ref())
            .map(descriptor_target)
            .ok_or(VfsError::NotFound),
        _ => Err(VfsError::InvalidArg),
    }).unwrap_or(Err(VfsError::NotFound))
}

/// The target of `fd/<n>` (proc_pid_fd(5)): the name of a file, or for one that
/// has none its type, with its number if it has one.  Never empty.
pub(crate) fn descriptor_target(fd: &FileDescriptor) -> String {
    if fd.is_console && fd.open_path.is_empty() {
        return String::from("/dev/console"); // one that a session starts with
    }
    if fd.mount_idx == usize::MAX && fd.flags() & 0x4000_0000 != 0 {
        // A socket.  An equal number means the same socket, but the two families
        // number theirs independently: AF_UNIX has the slots of its table, and
        // the others follow after them.
        let first = if fd.flags() & crate::syscall::UNIX_SOCKET_FLAG != 0 { 0 }
            else { crate::net::unix::MAX_UNIX_SOCKETS as u64 };
        return format!("socket:[{}]", first + fd.inode);
    }
    match fd.file_type {
        _ if fd.open_path == "[epoll]" => String::from("anon_inode:[eventpoll]"),
        FileType::Pipe if fd.open_path.is_empty() => format!("pipe:[{}]", fd.inode),
        FileType::TimerFd => String::from("anon_inode:[timerfd]"),
        FileType::SignalFd => String::from("anon_inode:[signalfd]"),
        FileType::InotifyFd => String::from("anon_inode:inotify"),
        FileType::EventFd => String::from("anon_inode:[eventfd]"),
        _ if fd.open_path.is_empty() => String::from("anon_inode:[unknown]"),
        _ => fd.open_path.clone(),
    }
}

// ── What the text files say ──────────────────────────────────────────────────

/// The memory of a process in bytes, by the kind of mapping.
#[derive(Default)]
struct Memory { size: u64, data: u64, stack: u64, exe: u64, lib: u64, resident: u64 }

/// A copy of everything `stat`, `statm` and `status` show.  Whatever is not
/// recorded by the kernel is not here, and shown as 0.
struct Facts {
    pid: Pid,
    /// The process, or the thread below task/.
    id: u64,
    /// Bytes: a program may set any but NUL.
    comm: Vec<u8>,
    state: char,
    ppid: Pid,
    pgid: u32,
    sid: u32,
    ids: [u32; 4], // uid, euid, gid, egid
    groups: String,
    umask: u32,
    fd_slots: usize,
    threads: usize,
    start: u64,
    /// User and system time, in ticks.
    time: [u64; 2],
    last_cpu: u8,
    faults: u64,
    memory: Memory,
    rss_limit: u64,
    pending: [u64; 2], // for the thread alone, for the process
    blocked: u64,
    ignored: u64,
    caught: u64,
    pending_limit: u64,
    capabilities: [u64; 2], // permitted, effective
    no_new_privs: bool,
    wait_status: i32,
}

fn memory_of(procs: &[Process], pid: Pid) -> Memory {
    use crate::mm::vma::{MAP_ANONYMOUS, PROT_EXEC, PROT_WRITE};
    let mut m = Memory::default();
    let Some(space) = crate::proc::address_space_owner(procs, pid)
        .and_then(|i| procs[i].vm_space.as_ref()) else { return m };
    for a in &space.areas {
        m.size += a.length;
        let (write, exec) = (a.prot & PROT_WRITE != 0, a.prot & PROT_EXEC != 0);
        if a.name == "[stack]" {
            m.stack += a.length;
        } else if exec && !write {
            // The program is mapped first, its libraries after it.
            if m.exe == 0 { m.exe = a.length } else { m.lib += a.length }
        } else if write && a.flags & MAP_ANONYMOUS != 0 {
            m.data += a.length;
        }
    }
    m.resident = crate::mm::rss::resident_pages(space.cr3).unwrap_or(0) * 4096;
    m
}

/// The signals whose bit is set in the masks `ignored` and `caught`.
fn dispositions(state: &crate::signal::SignalState) -> (u64, u64) {
    use crate::signal::{sigbit, SigAction, MAX_SIGNAL};
    let (mut ignored, mut caught) = (0, 0);
    for sig in 1..MAX_SIGNAL {
        match state.actions[sig as usize] {
            SigAction::Ignore => ignored |= sigbit(sig),
            SigAction::Handler { .. } => caught |= sigbit(sig),
            _ => {}
        }
    }
    (ignored, caught)
}

fn facts(pid: Pid, tid: Option<Tid>) -> Option<Facts> {
    let (mut f, process_state) = {
        let procs = PROCESS_TABLE.lock();
        let p = procs.iter().find(|p| p.pid == pid)?;
        let signals = p.signal_state.as_ref();
        let (ignored, caught) = signals.map_or((0, 0), dispositions);
        let shown = tid.or(p.threads.first().copied()).unwrap_or(0);
        let groups = p.supplementary_groups.iter().map(|g| format!("{} ", g)).collect();
        (Facts {
            pid,
            id: tid.unwrap_or(pid),
            comm: crate::proc::comm_of(&p.info.last_comm).to_vec(),
            state: 'Z',
            ppid: p.parent_pid,
            pgid: p.pgid,
            sid: p.sid,
            ids: [p.uid, p.euid, p.gid, p.egid],
            groups,
            umask: p.umask,
            fd_slots: p.file_descriptors.len(),
            threads: 0,
            start: p.info.start_tick,
            time: p.info.ended_threads_time,
            last_cpu: 0,
            faults: 0,
            memory: memory_of(&procs, pid),
            rss_limit: p.rlimits_soft[5],
            pending: signals.map_or([0; 2], |s| [s.pending_alone(shown), s.pending]),
            blocked: signals.map_or(0, |s| s.blocked_by(shown)),
            ignored,
            caught,
            pending_limit: p.rlimits_soft[11],
            capabilities: [p.cap_permitted, p.cap_effective],
            no_new_privs: p.no_new_privs,
            wait_status: if p.state == ProcessState::Zombie {
                (p.exit_code & 0xff) << 8 | p.term_signal as i32
            } else { 0 },
        }, p.state)
    };
    {
        let threads = THREAD_TABLE.lock();
        // A process is described by its first thread, or, when that has ended
        // before the others, by the next one.
        let mut shown = None;
        for t in threads.iter().filter(|t| t.pid == pid) {
            let time = t.cpu_time.with_current(t.tid);
            if tid.is_none() {
                f.time = [f.time[0] + time[0], f.time[1] + time[1]];
            }
            if t.state == ThreadState::Dead { continue; }
            f.threads += 1;
            if tid.map_or(shown.map_or(true, |s: &crate::proc::Thread| t.tid < s.tid), |id| id == t.tid) {
                shown = Some(t);
            }
        }
        if let Some(t) = shown {
            f.comm = crate::proc::comm_of(&t.name).to_vec();
            f.last_cpu = t.last_cpu;
            f.state = match t.state {
                ThreadState::Running | ThreadState::Ready => 'R',
                _ => 'S',
            };
            if tid.is_some() {
                f.start = t.cpu_time.start_tick;
                f.time = t.cpu_time.with_current(t.tid);
            }
        } else if tid.is_some() {
            return None;
        }
    }
    // T, stopped, is never shown: a stop signal suspends no thread (see
    // `SignalState::default_action`), and what goes on running is not stopped.
    if process_state == ProcessState::Zombie {
        f.state = 'Z';
    }
    f.faults = crate::proc::proc_metrics::snapshot(pid).map_or(0, |m| m.pf_count);
    Some(f)
}

/// proc_pid_stat(5), fields 1 to 52.  Always 0, because the kernel records none
/// of them: 7 tty_nr, 9 flags, 11 to 13 (faults of children, major faults), 16
/// and 17 (time of children), 21, 26 to 30 and 45 to 51 (addresses), 35 wchan,
/// 36, 37, and 40 to 44.  8 tpgid is -1, "not connected to a terminal".  The
/// scheduler has no nice values: 18 and 19 are those of nice 0.
fn stat_line(f: &Facts) -> Vec<u8> {
    let low = |mask: u64| mask & 0x7fff_ffff;
    let after_name = format!(
        ") {} {} {} {} 0 -1 0 {} 0 0 0 {} {} 0 0 20 0 {} 0 {} {} {} {} 0 0 0 0 0 \
         {} {} {} {} 0 0 0 {} {} 0 0 0 0 0 0 0 0 0 0 0 0 {}\n",
        f.state, f.ppid, f.pgid, f.sid, f.faults, f.time[0], f.time[1],
        f.threads, f.start, f.memory.size, f.memory.resident / 4096, f.rss_limit,
        low(f.pending[0] | f.pending[1]), low(f.blocked), low(f.ignored), low(f.caught),
        crate::signal::SIGCHLD, f.last_cpu, f.wait_status,
    );
    [format!("{} (", f.id).as_bytes(), &f.comm, after_name.as_bytes()].concat()
}

/// proc_pid_statm(5), in pages; shared (3) is not recorded, lib (5) and dt (7)
/// are documented as 0.
fn statm_line(m: &Memory) -> String {
    format!("{} {} 0 {} 0 {} 0\n",
        m.size / 4096, m.resident / 4096, m.exe / 4096, (m.data + m.stack) / 4096)
}

/// proc_pid_status(5).  Not recorded, and shown as 0: VmPeak, VmLck, VmPin,
/// VmHWM, the three parts of VmRSS, VmPTE, VmSwap, HugetlbPages, the number of
/// queued signals and the two counts of context switches.  Pending signals are
/// kept for the process as a whole; both SigPnd and ShdPnd show them.
///
/// A newline in the name is shown as \n and a backslash as \\, so that a program
/// cannot add lines of its own.
fn status_text(f: &Facts) -> Vec<u8> {
    let m = &f.memory;
    let state = match f.state {
        'R' => "R (running)",
        'S' => "S (sleeping)",
        _ => "Z (zombie)",
    };
    let [uid, euid, gid, egid] = f.ids;
    let cpus = crate::arch::x86_64::apic::cpu_count().clamp(1, 64);
    let cpu_list = if cpus == 1 { String::from("0") } else { format!("0-{}", cpus - 1) };
    let mut out = b"Name:\t".to_vec();
    for &b in &f.comm {
        match b {
            b'\n' => out.extend(b"\\n"),
            b'\\' => out.extend(b"\\\\"),
            _ => out.push(b),
        }
    }
    let mut s = format!(
        "\nUmask:\t{:04o}\nState:\t{}\nTgid:\t{}\nNgid:\t0\nPid:\t{}\nPPid:\t{}\n\
         TracerPid:\t0\nUid:\t{uid}\t{euid}\t{euid}\t{euid}\nGid:\t{gid}\t{egid}\t{egid}\t{egid}\n\
         FDSize:\t{}\nGroups:\t{}\nNStgid:\t{}\nNSpid:\t{}\nNSpgid:\t{}\nNSsid:\t{}\n",
        f.umask, state, f.pid, f.id, f.ppid, f.fd_slots, f.groups, f.pid, f.id, f.pgid, f.sid,
    );
    for (name, bytes) in [
        ("VmPeak", 0), ("VmSize", m.size), ("VmLck", 0), ("VmPin", 0), ("VmHWM", 0),
        ("VmRSS", m.resident), ("RssAnon", 0), ("RssFile", 0), ("RssShmem", 0),
        ("VmData", m.data), ("VmStk", m.stack), ("VmExe", m.exe), ("VmLib", m.lib),
        ("VmPTE", 0), ("VmSwap", 0), ("HugetlbPages", 0),
    ] {
        s += &format!("{}:\t{:8} kB\n", name, bytes / 1024);
    }
    s += &format!(
        "CoreDumping:\t0\nTHP_enabled:\t0\nThreads:\t{}\nSigQ:\t0/{}\n\
         SigPnd:\t{:016x}\nShdPnd:\t{:016x}\nSigBlk:\t{:016x}\nSigIgn:\t{:016x}\nSigCgt:\t{:016x}\n\
         CapInh:\t{:016x}\nCapPrm:\t{:016x}\nCapEff:\t{:016x}\nCapBnd:\t{:016x}\nCapAmb:\t{:016x}\n\
         NoNewPrivs:\t{}\nSeccomp:\t0\nSeccomp_filters:\t0\nSpeculation_Store_Bypass:\tunknown\n\
         Cpus_allowed:\t{:x}\nCpus_allowed_list:\t{}\nMems_allowed:\t1\nMems_allowed_list:\t0\n\
         voluntary_ctxt_switches:\t0\nnonvoluntary_ctxt_switches:\t0\n",
        f.threads, f.pending_limit, f.pending[0], f.pending[1], f.blocked, f.ignored, f.caught,
        0, f.capabilities[0], f.capabilities[1], f.capabilities[0], 0,
        f.no_new_privs as u8, u64::MAX >> (64 - cpus), cpu_list,
    );
    out.extend(s.into_bytes());
    out
}

/// `/proc/<pid>/status`.
pub fn status(pid: Pid) -> Option<Vec<u8>> {
    facts(pid, None).map(|f| status_text(&f))
}

/// The auxiliary vector as (type, value) pairs of 64-bit words, ended by AT_NULL
/// (getauxval(3)).  A process of the kernel has none; it shows the two values
/// that are the same for every program.
fn auxv_bytes(p: &Process) -> Vec<u8> {
    const AT_PAGESZ: u64 = 6;
    const AT_CLKTCK: u64 = 17;
    let pairs = if p.auxv.is_empty() {
        &[(AT_PAGESZ, 4096), (AT_CLKTCK, crate::arch::x86_64::irq::TICK_HZ)][..]
    } else {
        &p.auxv[..]
    };
    pairs.iter().chain(&[(0, 0)])
        .flat_map(|(t, v)| [t.to_le_bytes(), v.to_le_bytes()].concat())
        .collect()
}

/// The environment execve(2) was given, each string ended by NUL.  A process of
/// the kernel, which was never given one, shows a single NUL.
fn environ_bytes(p: &Process) -> Vec<u8> {
    if p.state == ProcessState::Zombie { return Vec::new(); }
    if p.envp.is_empty() && p.exe_path.is_none() { return alloc::vec![0]; }
    crate::proc::join_strings(&p.envp)
}

/// The text of a file.  `NoProcess` (ESRCH): the process or thread has ended.
pub fn content(inode: u64) -> VfsResult<Vec<u8>> {
    let (pid, tid) = owner(inode).ok_or(VfsError::NoProcess)?;
    let gone = VfsError::NoProcess;
    let of_process = |f: fn(&Process) -> Vec<u8>| with_process(inode, f).ok_or(gone);
    let facts = || facts(pid, tid).ok_or(gone);
    match split(inode).1 {
        AUXV => of_process(auxv_bytes),
        CMDLINE => of_process(|p| match p.state {
            ProcessState::Zombie => Vec::new(),
            _ => p.info.cmdline.clone(),
        }),
        ENVIRON => of_process(environ_bytes),
        COMM => facts().map(|f| [&f.comm[..], b"\n"].concat()),
        STAT => facts().map(|f| stat_line(&f)),
        STATM => facts().map(|f| statm_line(&f.memory).into_bytes()),
        STATUS => facts().map(|f| status_text(&f)),
        MAPS => Ok(procfs::generate_proc_maps(pid)),
        MOUNTS => Ok(procfs::generate_mounts()),
        MOUNTINFO => Ok(procfs::generate_mountinfo()),
        CGROUP => Ok(procfs::generate_cgroup()),
        // The score adjustment is not kept; 0 is "no adjustment".
        OOM_SCORE_ADJ => Ok(b"0\n".to_vec()),
        // -1 as an unsigned number: no login user ID has been set.
        LOGINUID => Ok(b"4294967295\n".to_vec()),
        FD_DIR | TASK | DIR => Err(VfsError::IsADirectory),
        _ => Err(VfsError::InvalidArg),
    }
}

/// Write to a file.  `comm` sets the name of a thread of the caller's own
/// process (proc_pid_comm(5)); the two adjustments are accepted and not kept.
pub fn write(inode: u64, data: &[u8]) -> VfsResult<usize> {
    match split(inode).1 {
        OOM_SCORE_ADJ | LOGINUID => Ok(data.len()),
        COMM => {
            let (pid, tid) = owner(inode).ok_or(VfsError::NoProcess)?;
            if pid != crate::proc::current_pid_lockless() { return Err(VfsError::InvalidArg); }
            let tid = tid.or_else(|| THREAD_TABLE.lock().iter()
                .filter(|t| t.pid == pid && t.state != ThreadState::Dead).map(|t| t.tid).min());
            crate::proc::set_comm(tid.ok_or(VfsError::NoProcess)?,
                data.strip_suffix(b"\n").unwrap_or(data));
            Ok(data.len())
        }
        _ => Err(VfsError::PermissionDenied),
    }
}
