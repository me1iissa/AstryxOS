//! Session start: what an ordinary boot runs once the kernel is up.
//!
//! [`run`] is the last step of a boot without a test, demo or browser feature.
//! It looks at what the disk image supplies and starts, in this order:
//!
//! 1. `/sbin/init`, as process number 1, with the console as its standard
//!    descriptors (init(8)).  It starts everything else, adopts orphans and
//!    collects them.  Should it end, the kernel shell takes the console.  An
//!    init that runs but cannot do its work is not noticed, so an image must
//!    supply one only if this kernel has the calls it needs; for busybox init
//!    see scripts/install-busybox-cli.sh.
//! 2. `/bin/sh`, as a login shell on the console.  The kernel starts it again
//!    whenever it ends, as the `respawn` action of inittab(5) does; one that
//!    ends at once is started ever more slowly (see [`Service`]).
//! 3. The kernel shell (`crate::shell`), when the image has neither.
//!
//! The boot option `astryx.session=` overrides the choice (`boot_config`):
//! `kernel` goes straight to the kernel shell, which is the debugging tool, and
//! `shell` skips init.  With the harness: `qemu-harness.py start --session kernel`.
//!
//! The boot thread supervises the session and serves the network and the X
//! server meanwhile.  It does not touch the keyboard: while a session owns the
//! console, the kernel shell is not running.

extern crate alloc;
use alloc::string::String;

use crate::arch::x86_64::irq::{get_ticks, TICK_HZ};
use crate::proc::{self, ChildExit, Pid, WaitMode, WaitScan, WaitSelector};

/// Environment of init(8).
const INIT_ENV: &[&str] = &["HOME=/", "PATH=/sbin:/usr/sbin:/bin:/usr/bin", "TERM=linux"];

/// Where a session on the console and one in a window of the desktop find programs.
pub const SESSION_PATH: &str = "PATH=/bin:/usr/bin:/sbin:/usr/sbin";

/// Environment of a login shell on the console: the variables login(1) sets.
pub const LOGIN_ENV: &[&str] = &[
    "HOME=/root", "USER=root", "LOGNAME=root", "SHELL=/bin/sh",
    SESSION_PATH, "TERM=linux",
];

/// Which session a boot starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Session { Init, LoginShell, KernelShell }

/// The session for boot option `mode` on an image that has (or lacks) an init
/// program and a shell.
pub fn choose(mode: crate::boot_config::SessionMode, has_init: bool, has_shell: bool) -> Session {
    use crate::boot_config::SessionMode;
    match mode {
        SessionMode::Auto if has_init => Session::Init,
        SessionMode::Auto | SessionMode::Shell if has_shell => Session::LoginShell,
        _ => Session::KernelShell,
    }
}

/// A run at least this long counts as a session somebody used: the next one
/// starts without delay.
const LASTED_TICKS: u64 = 5 * TICK_HZ;
/// Delay after the first run that was shorter.  It doubles with each further
/// short run, up to `MAX_DELAY_TICKS`.
pub const FIRST_DELAY_TICKS: u64 = TICK_HZ;
const MAX_DELAY_TICKS: u64 = 32 * TICK_HZ;

/// A program the kernel starts, and starts again when it ends.
pub struct Service {
    path: &'static str,
    argv0: &'static str,
    env: &'static [&'static str],
    /// Runs as process number 1.
    is_init: bool,
    pid: Option<Pid>,
    started: u64,
    delay: u64,
    not_before: u64,
}

/// What one [`Service::step`] found or did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Started(Pid),
    Running,
    /// The program ended.  `None`: it was collected elsewhere, so how is not known.
    Ended(Option<ChildExit>),
    /// Not running; the delay before the next start is not over.
    Waiting,
    /// The program could not be started; tried again after a delay.
    Failed,
}

impl Service {
    /// The init program at `path`.
    pub fn init(path: &'static str) -> Self {
        Self::new(path, path, INIT_ENV, true)
    }

    /// The shell at `path`, as a login shell: argv[0] starts with '-' (sh(1)).
    pub fn login_shell(path: &'static str) -> Self {
        Self::new(path, "-sh", LOGIN_ENV, false)
    }

    fn new(path: &'static str, argv0: &'static str, env: &'static [&'static str], is_init: bool) -> Self {
        Self { path, argv0, env, is_init, pid: None, started: 0, delay: 0, not_before: 0 }
    }

    /// Collect the program if it has ended, or start it if it is due.
    pub fn step(&mut self) -> Step {
        let now = get_ticks();
        if let Some(pid) = self.pid {
            // Processes the kernel starts are children of process 0.
            let exit = match proc::wait_child(0, WaitSelector::Pid(pid), WaitMode::REAP) {
                WaitScan::Reaped(exit) => Some(exit),
                WaitScan::NoChild => None,
                // `REAP` does not ask for state changes (`Changed`).
                WaitScan::NotYet | WaitScan::Changed(_) => return Step::Running,
            };
            self.pid = None;
            let ran = now.saturating_sub(self.started);
            self.back_off(now);
            let how = match exit {
                Some(e) if e.term_signal != 0 => alloc::format!("by signal {}", e.term_signal),
                Some(e) => alloc::format!("with status {}", e.exit_code),
                None => String::from("(collected elsewhere)"),
            };
            crate::serial_println!(
                "[SESSION] {} (PID {}) ended {} after {} ticks; earliest next start in {} ticks",
                self.path, pid, how, ran, self.delay);
            return Step::Ended(exit);
        }
        if now < self.not_before {
            return Step::Waiting;
        }
        self.started = now;
        match self.launch() {
            Ok(pid) => {
                self.pid = Some(pid);
                crate::serial_println!("[SESSION] started {} as PID {}", self.path, pid);
                Step::Started(pid)
            }
            Err(why) => {
                self.back_off(now);
                crate::serial_println!("[SESSION] cannot start {}: {}", self.path, why);
                Step::Failed
            }
        }
    }

    fn back_off(&mut self, now: u64) {
        self.delay = if now.saturating_sub(self.started) >= LASTED_TICKS {
            0
        } else {
            (self.delay * 2).clamp(FIRST_DELAY_TICKS, MAX_DELAY_TICKS)
        };
        self.not_before = now + self.delay;
    }

    fn launch(&self) -> Result<Pid, String> {
        let image = crate::vfs::read_file(self.path).map_err(|e| alloc::format!("{:?}", e))?;
        let argv = &[self.argv0];
        if self.is_init {
            proc::usermode::create_init_process(self.path, &image, argv, self.env)
        } else {
            // The console becomes the shell's controlling terminal, so that keys
            // reach it.  init gets none: each program it starts asks for it.
            crate::drivers::tty::run_shell_command(|| {
                proc::usermode::create_user_process_with_args(self.path, &image, argv, self.env)
            })
        }
        .map_err(|e| alloc::format!("{:?}", e))
    }
}

/// Files of the image's /etc that a session needs.  The kernel's own /etc is in
/// RAM and hides the image's.
const IMAGE_CONFIG: &[&str] = &["inittab", "init.d", "passwd", "group", "profile"];

/// Let /etc name the image's version of each of [`IMAGE_CONFIG`] it supplies.
fn use_image_config() {
    for name in IMAGE_CONFIG {
        let on_image = alloc::format!("/disk/etc/{}", name);
        if crate::vfs::stat(&on_image).is_err() {
            continue;
        }
        let path = alloc::format!("/etc/{}", name);
        let _ = crate::vfs::remove(&path); // the kernel's default, if it has one
        if let Err(e) = crate::vfs::symlink(&path, &on_image) {
            crate::serial_println!("[SESSION] cannot link {} to the image: {:?}", path, e);
        }
    }
}

fn is_file(path: &str) -> bool {
    matches!(crate::vfs::stat(path), Ok(st) if st.file_type == crate::vfs::FileType::RegularFile)
}

/// Start the session and stay with it.  The scheduler must be running.
pub fn run() -> ! {
    let mode = crate::boot_config::session_mode();
    let has_shell = is_file("/bin/sh");
    let session = choose(mode, is_file("/sbin/init"), has_shell);
    crate::serial_println!("[SESSION] boot option {:?}: starting {:?}", mode, session);
    if session != Session::KernelShell {
        use_image_config();
    }
    if session == Session::LoginShell
        || (session == Session::Init && !supervise(Service::init("/sbin/init")) && has_shell)
    {
        supervise(Service::login_shell("/bin/sh"));
    }
    crate::serial_println!("[SESSION] kernel shell on the console");
    crate::shell::launch()
}

/// Run `service` from the boot thread.  Returns `false` if its first start
/// fails and `true` when init ends; a login shell is started again for ever.
fn supervise(mut service: Service) -> bool {
    let mut ran = false;
    // The user-mode network of a virtual machine answers only some seconds
    // after power-on: look for the gateway now, so that programs need not.
    let gateway = crate::net::gateway_ip();
    let probe_end = get_ticks() + 6 * TICK_HZ;
    let mut next_probe = 0;
    loop {
        match service.step() {
            Step::Started(_) => ran = true,
            Step::Failed if !ran => return false,
            Step::Ended(_) if service.is_init => return true,
            _ => {}
        }
        // With no init, orphans still name process 1 as their parent, and the
        // kernel collects them in its place (POSIX _Exit()).
        if !service.is_init {
            while proc::waitpid(proc::INIT_PID, -1).is_some() {}
        }
        let now = get_ticks();
        if now >= next_probe && now < probe_end {
            next_probe = now + TICK_HZ / 2;
            if crate::net::arp::lookup(gateway).is_some() {
                next_probe = probe_end;
            } else {
                crate::net::arp::send_request(gateway);
            }
        }
        crate::net::poll();
        crate::x11::poll();
        crate::sched::reactor_pause();
    }
}
