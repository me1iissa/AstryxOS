//! CPU time and system load, by sampling.
//!
//! The timer interrupt of each CPU finds it in user mode, in the kernel or
//! idle, and counts one tick (10 ms) for that.  A tick that belongs to a thread
//! stays with the CPU until the scheduler next runs there and adds it to the
//! thread, because the interrupt may not wait for THREAD_TABLE.
//!
//! These are the times of proc_pid_stat(5), proc_stat(5) and proc_uptime(5) and
//! the averages of proc_loadavg(5).

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};

use super::{Thread, Tid};
use crate::arch::x86_64::{apic, irq};

const ZERO: AtomicU64 = AtomicU64::new(0);
const USER: usize = 0;
const SYSTEM: usize = 1;
const IDLE: usize = 2;

/// Ticks of each CPU: user, system, idle.
static CPU_TICKS: [[AtomicU64; 3]; apic::MAX_CPUS] = [const { [ZERO; 3] }; apic::MAX_CPUS];
/// Ticks (user, system) not yet added to the thread each CPU is running.
static PENDING: [[AtomicU64; 2]; apic::MAX_CPUS] = [const { [ZERO; 2] }; apic::MAX_CPUS];
/// Whether the CPU waits inside the scheduler for something to do.
static WAITING: [AtomicBool; apic::MAX_CPUS] = [const { AtomicBool::new(false) }; apic::MAX_CPUS];

/// CPU time of one thread.
#[derive(Clone, Copy)]
pub struct ThreadTime {
    /// When the thread was created, in ticks since boot.
    pub start_tick: u64,
    /// User and system time in ticks.
    ticks: [u64; 2],
}

impl ThreadTime {
    pub fn starting_now() -> Self {
        ThreadTime { start_tick: irq::get_ticks(), ticks: [0; 2] }
    }

    /// The time of thread `tid`, including what its CPU has not added yet.
    /// The caller holds THREAD_TABLE, under which `charge` moves it.
    pub fn with_current(&self, tid: Tid) -> [u64; 2] {
        let mut sum = self.ticks;
        for cpu in 0..apic::MAX_CPUS {
            if tid != 0 && super::current_tid_on_cpu(cpu) == tid {
                sum[USER] += PENDING[cpu][USER].load(Relaxed);
                sum[SYSTEM] += PENDING[cpu][SYSTEM].load(Relaxed);
            }
        }
        sum
    }
}

/// Add this CPU's ticks to `t`, the thread it is running.  With THREAD_TABLE
/// held and interrupts off.
pub fn charge(t: &mut Thread) {
    let pending = &PENDING[apic::cpu_index()];
    t.cpu_time.ticks[USER] += pending[USER].swap(0, Relaxed);
    t.cpu_time.ticks[SYSTEM] += pending[SYSTEM].swap(0, Relaxed);
}

/// Take the time out of `t`, to add it to its process.
pub fn take(t: &mut Thread) -> [u64; 2] {
    core::mem::take(&mut t.cpu_time.ticks)
}

/// Marks this CPU as idle until it is dropped.  Interrupts are off, or the
/// caller cannot move to another CPU in between.
pub struct IdleMark(usize);

impl IdleMark {
    pub fn enter() -> Self {
        let cpu = apic::cpu_index();
        WAITING[cpu].store(true, Relaxed);
        IdleMark(cpu)
    }
}

impl Drop for IdleMark {
    fn drop(&mut self) { WAITING[self.0].store(false, Relaxed); }
}

/// Whether the CPU has nothing to do.  Process 0 is the loop of the kernel that
/// runs when no thread wants the CPU; it polls, so not all of its time is idle,
/// but the two cannot be told apart.
fn is_idle(cpu: usize) -> bool {
    WAITING[cpu].load(Relaxed) || super::current_pid_on_cpu(cpu) == 0
}

/// The timer interrupt of this CPU.
pub fn tick(user_mode: bool) {
    let cpu = apic::cpu_index();
    if !user_mode && is_idle(cpu) {
        CPU_TICKS[cpu][IDLE].fetch_add(1, Relaxed);
    } else {
        let mode = if user_mode { USER } else { SYSTEM };
        CPU_TICKS[cpu][mode].fetch_add(1, Relaxed);
        PENDING[cpu][mode].fetch_add(1, Relaxed);
    }
    sample_load();
}

/// User, system and idle ticks of a CPU.
pub fn cpu_ticks(cpu: u32) -> [u64; 3] {
    core::array::from_fn(|i| CPU_TICKS[cpu as usize][i].load(Relaxed))
}

// ── Load averages ────────────────────────────────────────────────────────────

/// Averages over 1, 5 and 15 minutes, in 1/2048.
static LOAD: [AtomicU64; 3] = [ZERO; 3];
/// The last 5-second period that was sampled.
static LOAD_PERIOD: AtomicU64 = AtomicU64::new(0);
/// exp(-5 s / 1, 5 and 15 min), in 1/2048: how much of an average is left after
/// one period.
const DECAY: [u64; 3] = [1884, 2014, 2037];

/// Every 5 seconds, on whichever CPU is first: how many threads run or could.
fn sample_load() {
    let period = irq::get_ticks() / (5 * irq::TICK_HZ);
    let last = LOAD_PERIOD.load(Relaxed);
    if period <= last || LOAD_PERIOD.compare_exchange(last, period, Relaxed, Relaxed).is_err() {
        return;
    }
    let running = (0..apic::MAX_CPUS).filter(|&cpu| !is_idle(cpu)).count() as u64;
    let active = (running + crate::sched::ready_depth()) * 2048;
    for (load, decay) in LOAD.iter().zip(DECAY) {
        // Rounded towards the sample, so that an average reaches it.
        let old = load.load(Relaxed);
        let up = if active > old { 2047 } else { 0 };
        load.store((old * decay + active * (2048 - decay) + up) / 2048, Relaxed);
    }
}

/// The averages over 1, 5 and 15 minutes, in hundredths.
pub fn load_averages() -> [u64; 3] {
    core::array::from_fn(|i| LOAD[i].load(Relaxed) * 100 / 2048)
}
