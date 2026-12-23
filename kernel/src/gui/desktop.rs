//! AstryxOS Demo Desktop Environment
//!
//! Creates a demonstration desktop layout with a taskbar and several
//! demo windows, then runs the main GUI event loop.

extern crate alloc;

use crate::wm::window::{WindowHandle, WindowStyle};
use crate::msg::message::*;
use crate::ipc::waitlist::WaitList;
use core::sync::atomic::{AtomicBool, Ordering};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Height of the taskbar in pixels.
pub const TASKBAR_HEIGHT: u32 = 40;

/// Colour of the taskbar background (dark blue-gray, ARGB).
pub const TASKBAR_COLOR: u32 = 0xFF1A1A2E;

// ---------------------------------------------------------------------------
// Window handles for the demo windows (stored so we can reference them)
// ---------------------------------------------------------------------------

static TASKBAR_HANDLE: spin::Mutex<Option<WindowHandle>> = spin::Mutex::new(None);
static EXPLORER_HANDLE: spin::Mutex<Option<WindowHandle>> = spin::Mutex::new(None);
static TERMINAL_HANDLE: spin::Mutex<Option<WindowHandle>> = spin::Mutex::new(None);
static SETTINGS_HANDLE: spin::Mutex<Option<WindowHandle>> = spin::Mutex::new(None);
static EDITOR_HANDLE: spin::Mutex<Option<WindowHandle>> = spin::Mutex::new(None);
static CALCULATOR_HANDLE: spin::Mutex<Option<WindowHandle>> = spin::Mutex::new(None);

// ---------------------------------------------------------------------------
// launch_desktop — create the demo desktop layout
// ---------------------------------------------------------------------------

/// Focus an app window by name. Called from start menu click handler.
pub fn focus_app(name: &str) {
    let handle = match name {
        "explorer" => *EXPLORER_HANDLE.lock(),
        "terminal" => *TERMINAL_HANDLE.lock(),
        "settings" => *SETTINGS_HANDLE.lock(),
        "editor" => *EDITOR_HANDLE.lock(),
        "calculator" => *CALCULATOR_HANDLE.lock(),
        _ => None,
    };
    if let Some(h) = handle {
        // Unminimize if needed
        crate::wm::window::with_window_mut(h, |w| {
            if w.state == crate::wm::window::WindowState::Minimized {
                w.state = crate::wm::window::WindowState::Normal;
            }
        });
        crate::wm::set_active_window(h);
        crate::wm::zorder::bring_to_front(h);
    }
}

/// Creates the demo desktop layout: a taskbar pinned to the bottom of the
/// screen and six non-overlapping demo windows laid out in a 3×2 grid
/// (File Explorer / Text Editor / Settings on the top row, Terminal /
/// Calculator on the bottom row). Tuned for 1920×1080 so each window's
/// contents remain legible in a full-desktop screenshot.
pub fn launch_desktop() {
    // (a) Get screen dimensions from the active desktop.
    let (screen_width, screen_height) =
        crate::wm::desktop::with_desktop(|desk| (desk.width, desk.height));

    // (b) Taskbar — borderless, pinned to the bottom of the screen.
    let taskbar: WindowHandle = crate::wm::create_window(
        "Static",
        "Taskbar",
        0,
        (screen_height - TASKBAR_HEIGHT) as i32,
        screen_width,
        TASKBAR_HEIGHT,
        WindowStyle::borderless(),
        None,
    );
    crate::msg::queue::create_queue(taskbar);
    *TASKBAR_HANDLE.lock() = Some(taskbar);

    // 3×2 grid layout, 1920×1080-tuned, 20 px outer margin.
    //   Row 1 (y=20):  File Explorer 600×400  |  Text Editor 520×380  |  Settings 450×300
    //   Row 2 (y=500): Terminal      500×350  |  Calculator   272×310
    // No window overlaps any other — content of each is fully visible.

    // (c) Demo Window 1 — File Explorer (row 1, col 1)
    let file_explorer: WindowHandle = crate::wm::create_window(
        "Static",
        "File Explorer",
        20,
        20,
        600,
        400,
        WindowStyle::overlapped(),
        None,
    );
    crate::msg::queue::create_queue(file_explorer);
    *EXPLORER_HANDLE.lock() = Some(file_explorer);

    // (d) Demo Window 2 — Terminal (row 2, col 1)
    let terminal: WindowHandle = crate::wm::create_window(
        "Edit",
        "Terminal",
        20,
        500,
        500,
        350,
        WindowStyle::overlapped(),
        None,
    );
    crate::msg::queue::create_queue(terminal);
    *TERMINAL_HANDLE.lock() = Some(terminal);

    // (e) Demo Window 3 — Settings (row 1, col 3)
    let settings: WindowHandle = crate::wm::create_window(
        "Static",
        "Settings",
        1240,
        20,
        450,
        300,
        WindowStyle::overlapped(),
        None,
    );
    crate::msg::queue::create_queue(settings);
    *SETTINGS_HANDLE.lock() = Some(settings);

    // (f) Demo Window 4 — Text Editor (row 1, col 2)
    let editor: WindowHandle = crate::wm::create_window(
        "Edit",
        "Text Editor",
        640,
        20,
        520,
        380,
        WindowStyle::overlapped(),
        None,
    );
    crate::msg::queue::create_queue(editor);
    *EDITOR_HANDLE.lock() = Some(editor);

    // (g) Demo Window 5 — Calculator (row 2, col 2)
    let calculator: WindowHandle = crate::wm::create_window(
        "Static",
        "Calculator",
        560,
        500,
        272,
        310,
        WindowStyle::overlapped(),
        None,
    );
    crate::msg::queue::create_queue(calculator);
    *CALCULATOR_HANDLE.lock() = Some(calculator);

    // (h) Set focus order (last = frontmost and active).
    // Terminal is last so it has keyboard focus by default.
    crate::wm::set_active_window(file_explorer);
    crate::wm::zorder::bring_to_front(file_explorer);
    crate::wm::set_active_window(editor);
    crate::wm::zorder::bring_to_front(editor);
    crate::wm::set_active_window(calculator);
    crate::wm::zorder::bring_to_front(calculator);
    crate::wm::set_active_window(settings);
    crate::wm::zorder::bring_to_front(settings);
    crate::wm::set_active_window(terminal);
    crate::wm::zorder::bring_to_front(terminal);

    // Place the mouse cursor inside the terminal window so the first click lands.
    // Terminal is at (300, 200) size 500×350; centre = (550, 375).
    crate::drivers::mouse::warp(550, 375);

    // (i) Render initial content into window surfaces.
    crate::gui::content::init_file_explorer(file_explorer);
    crate::gui::content::render_settings(settings);
    crate::gui::content::render_taskbar(taskbar);
    crate::gui::terminal::init(terminal);
    crate::gui::editor::init(editor);
    crate::gui::calculator::init(calculator);

    // (j) Log creation to serial.
    crate::serial_println!(
        "[GUI/Desktop] Demo desktop created ({}x{}) — taskbar={}, explorer={}, terminal={}, settings={}, editor={}, calculator={}",
        screen_width,
        screen_height,
        taskbar,
        file_explorer,
        terminal,
        settings,
        editor,
        calculator,
    );
}

// ---------------------------------------------------------------------------
// process_desktop_messages — drain and dispatch window messages
// ---------------------------------------------------------------------------

/// Process all pending window messages, routing them to the appropriate
/// handlers (interaction module for NC messages, terminal for keyboard, etc.).
/// Returns true if one of them may have changed what a window shows, which a
/// key release and a pointer move outside a drag do not.
fn process_desktop_messages() -> bool {
    let mut changed = false;
    let handles = crate::msg::queue::all_handles();

    for hwnd in handles {
        // Process up to N messages per window per tick to avoid starvation.
        for _ in 0..32 {
            let msg = match crate::msg::queue::get_message(hwnd) {
                Some(m) => m,
                None => break,
            };

            changed |= match msg.msg {
                WM_KEYUP => false,
                WM_MOUSEMOVE | WM_NCMOUSEMOVE => crate::gui::interaction::is_dragging(),
                _ => true,
            };
            dispatch_desktop_message(hwnd, &msg);
        }
    }

    // Also drain system queue.
    for _ in 0..16 {
        match crate::msg::queue::get_system_message() {
            Some(msg) => {
                changed = true;
                crate::msg::dispatch::dispatch_message(&msg);
            }
            None => break,
        }
    }
    changed
}

/// Route a single message to the appropriate handler.
fn dispatch_desktop_message(hwnd: WindowHandle, msg: &Message) {
    match msg.msg {
        // ── Non-client left button down: start drag / resize / button click ──
        WM_NCLBUTTONDOWN => {
            let ht = wparam_to_hittest(msg.wparam);
            let mx = get_x_lparam(msg.lparam);
            let my = get_y_lparam(msg.lparam);
            crate::gui::interaction::handle_nonclient_click(hwnd, ht, mx, my);
        }

        // ── Non-client left button up: end drag / resize ──
        WM_NCLBUTTONUP => {
            if crate::gui::interaction::is_dragging() {
                crate::gui::interaction::end_drag();
            }
        }

        // ── Mouse move (client): update drag if in progress ──
        WM_MOUSEMOVE => {
            if crate::gui::interaction::is_dragging() {
                // Convert client coords back to screen coords for drag.
                let (sx, sy) = crate::wm::window::with_window(hwnd, |w| {
                    w.client_to_screen(
                        get_x_lparam(msg.lparam),
                        get_y_lparam(msg.lparam),
                    )
                }).unwrap_or((get_x_lparam(msg.lparam), get_y_lparam(msg.lparam)));
                crate::gui::interaction::update_drag(sx, sy);
            }
        }

        // ── Non-client mouse move: update drag if in progress ──
        WM_NCMOUSEMOVE => {
            if crate::gui::interaction::is_dragging() {
                let mx = get_x_lparam(msg.lparam);
                let my = get_y_lparam(msg.lparam);
                crate::gui::interaction::update_drag(mx, my);
            }
        }

        // ── Client left button down: route to explorer / taskbar ──
        WM_LBUTTONDOWN => {
            let cx = get_x_lparam(msg.lparam);
            let cy = get_y_lparam(msg.lparam);

            let explorer_hwnd = *EXPLORER_HANDLE.lock();
            let taskbar_hwnd = *TASKBAR_HANDLE.lock();
            let calc_hwnd = *CALCULATOR_HANDLE.lock();

            if explorer_hwnd == Some(hwnd) {
                crate::gui::content::explorer_click(cx, cy);
            } else if taskbar_hwnd == Some(hwnd) {
                crate::gui::content::handle_taskbar_click(cx, cy);
            } else if calc_hwnd == Some(hwnd) {
                crate::gui::calculator::handle_click(cx, cy);
            } else {
                // Click on other windows → close start menu if open
                crate::gui::content::close_start_menu();
            }
        }

        // ── Client left button up: end drag if in progress ──
        WM_LBUTTONUP => {
            if crate::gui::interaction::is_dragging() {
                crate::gui::interaction::end_drag();
            }
        }

        // ── Keyboard: route to terminal, editor, or calculator ──
        WM_KEYDOWN | WM_KEYUP => {
            let term_hwnd = crate::gui::terminal::terminal_handle();
            let editor_hwnd = crate::gui::editor::editor_handle();
            let calc_hwnd = crate::gui::calculator::calc_handle();
            if term_hwnd == Some(hwnd) {
                crate::gui::terminal::handle_key(msg.msg, msg.wparam, msg.lparam);
            } else if editor_hwnd == Some(hwnd) {
                crate::gui::editor::handle_key(msg.msg, msg.wparam, msg.lparam);
            } else if calc_hwnd == Some(hwnd) {
                crate::gui::calculator::handle_key(msg.msg, msg.wparam, msg.lparam);
            }
        }

        // ── WM_SIZE: re-render app content after resize / maximize ──
        WM_SIZE => {
            let term_hwnd = crate::gui::terminal::terminal_handle();
            let editor_hwnd = crate::gui::editor::editor_handle();
            let calc_hwnd = crate::gui::calculator::calc_handle();
            let explorer_hwnd = *EXPLORER_HANDLE.lock();
            let settings_hwnd = *SETTINGS_HANDLE.lock();

            if term_hwnd == Some(hwnd) {
                crate::gui::terminal::re_render();
            } else if editor_hwnd == Some(hwnd) {
                crate::gui::editor::re_render();
            } else if calc_hwnd == Some(hwnd) {
                crate::gui::calculator::re_render();
            } else if explorer_hwnd == Some(hwnd) {
                crate::gui::content::render_file_explorer(hwnd);
            } else if settings_hwnd == Some(hwnd) {
                crate::gui::content::render_settings(hwnd);
            }
        }

        // ── WM_CLOSE: destroy the window ──
        WM_CLOSE => {
            crate::wm::destroy_window(hwnd);
        }

        // ── WM_DESTROY: clean up queue ──
        WM_DESTROY => {
            crate::msg::queue::destroy_queue(hwnd);
        }

        // ── Default: delegate to the registered WndProc or DefWindowProc ──
        _ => {
            crate::msg::dispatch::dispatch_message(msg);
        }
    }
}

/// Convert a wparam HT* value back to a `HitTestResult`.
fn wparam_to_hittest(wp: u64) -> crate::wm::hittest::HitTestResult {
    use crate::wm::hittest::HitTestResult;
    match wp {
        0  => HitTestResult::Nowhere,
        1  => HitTestResult::Client,
        2  => HitTestResult::TitleBar,
        8  => HitTestResult::MinimizeButton,
        9  => HitTestResult::MaximizeButton,
        10 => HitTestResult::BorderLeft,
        11 => HitTestResult::BorderRight,
        12 => HitTestResult::BorderTop,
        13 => HitTestResult::BorderTopLeft,
        14 => HitTestResult::BorderTopRight,
        15 => HitTestResult::BorderBottom,
        16 => HitTestResult::BorderBottomLeft,
        17 => HitTestResult::BorderBottomRight,
        20 => HitTestResult::CloseButton,
        _  => HitTestResult::Nowhere,
    }
}

// ---------------------------------------------------------------------------
// run_desktop_loop — main GUI event loop (never returns)
// ---------------------------------------------------------------------------

/// Longest the idle desktop sleeps, in timer ticks (10 ms).  It paces frames
/// and serves everything but keyboard and mouse interrupts, which alone end the
/// sleep earlier ([`wake_from_input_irq`]): program output, what X clients drew,
/// the network, the tablet and the clock.  An X client that waits for a reply
/// does not wait for this tick: poll(2) and select(2) run the X server too.
///
/// The end of this sleep makes the thread ready but does not preempt a program
/// that computes, so beside one the loop runs once per time slice (50 ms)
/// unless there is input.
const IDLE_TICKS: u64 = 1;

/// Ticks between taskbar repaints (it shows a clock).
const TASKBAR_TICKS: u64 = 30;

/// Priority of the desktop thread while the loop runs: just above that of a
/// started program (`PRIORITY_HIGH`), so that it is chosen at the next
/// scheduling point after a wake-up.  Every pass that finds no new input ends
/// in a sleep, so other threads always get to run, but not evenly: the
/// scheduler breaks ties by position after the thread that ran last, so when
/// the desktop runs between two programs of equal priority that both compute,
/// the one earlier in the thread table is preferred until the other's waiting
/// bonus outweighs it (some 20 ticks).
const DESKTOP_PRIORITY: u8 = crate::proc::PRIORITY_HIGH + 1;

/// Where the desktop thread sleeps.  Its own list rather than the global poll
/// bell: that one rings for every pipe, socket and eventfd in the system, and
/// a pass for each of those would take most of the CPU from the programs.
static SLEEPER: spin::Mutex<WaitList> = spin::Mutex::new(WaitList::new());

/// True while the desktop thread sleeps in [`DesktopLoop::idle`].
static DESKTOP_IDLE: AtomicBool = AtomicBool::new(false);

/// Set by every keyboard and mouse interrupt, cleared before input is read.
static INPUT_PENDING: AtomicBool = AtomicBool::new(false);

/// Wake the sleeping desktop loop from a keyboard or mouse interrupt.
/// Never waits: if a lock is busy, the loop's own deadline wakes it at the
/// next tick.
#[inline]
pub fn wake_from_input_irq() {
    INPUT_PENDING.store(true, Ordering::Relaxed);
    if DESKTOP_IDLE.load(Ordering::Relaxed) {
        crate::ipc::waitlist::try_wake_all_from_irq(&SLEEPER);
        // Also when the loop was ready already (its deadline passed while a
        // program computed): it is to run now, not at the end of the slice.
        crate::sched::request_reschedule();
    }
}

/// Test-only stand-in for a stream of input interrupts: while switched on,
/// every timer interrupt on the boot CPU, which serves the keyboard and mouse
/// interrupts, also does what those do to the desktop loop.
#[cfg(feature = "test-mode")]
pub mod test_input {
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    static ON: AtomicBool = AtomicBool::new(false);
    static MADE: AtomicU64 = AtomicU64::new(0);

    pub fn every_tick(on: bool) { ON.store(on, Ordering::Relaxed); }
    pub fn made() -> u64 { MADE.load(Ordering::Relaxed) }

    /// Called at the end of the scheduler's timer-tick work.
    pub fn tick(cpu: usize) {
        if cpu == 0 && ON.load(Ordering::Relaxed) {
            MADE.fetch_add(1, Ordering::Relaxed);
            super::wake_from_input_irq();
        }
    }
}

/// State the event loop carries from one pass to the next.
struct DesktopLoop {
    arp_gateway: [u8; 4],
    arp_start: u64,
    last_arp_probe: u64,
    arp_resolved: bool,
    last_taskbar: Option<u64>,
}

impl DesktopLoop {
    fn new() -> Self {
        // One ARP probe here, then a check per pass for up to 300 ticks (3 s),
        // so the network warm-up does not hold back the first frame.
        let arp_gateway = crate::net::gateway_ip();
        crate::net::arp::send_request(arp_gateway);
        let now = crate::arch::x86_64::irq::get_ticks();
        crate::gui::compositor::damage();
        Self {
            arp_gateway,
            arp_start: now,
            last_arp_probe: now,
            arp_resolved: crate::net::arp::lookup(arp_gateway).is_some(),
            last_taskbar: None,
        }
    }

    /// Serve everything that is pending and draw a frame if one is owed.
    fn pass(&mut self) {
        // 1. Process mouse / keyboard events → post to window queues.
        // 2. Drain and dispatch window messages (drag, resize, keys, etc.)
        // Native windows do not report what they redraw, so an event that may
        // have changed one repaints the screen.
        INPUT_PENDING.store(false, Ordering::Relaxed);
        let clicked = crate::gui::input::pump_input();
        if process_desktop_messages() || clicked {
            crate::gui::compositor::damage();
        }

        // 3. Poll the network stack and X11 server.
        crate::net::poll();
        crate::x11::poll();

        // 3a. Show output of a running child process and reap it at its end.
        crate::gui::terminal::poll_output();
        if crate::gui::terminal::take_repainted() {
            damage_window(crate::gui::terminal::terminal_handle());
        }

        let now = crate::arch::x86_64::irq::get_ticks();

        // 3b. Continue ARP warmup in background (doesn't block rendering).
        if !self.arp_resolved {
            if crate::net::arp::lookup(self.arp_gateway).is_some() {
                crate::serial_println!("[NET] Gateway ARP resolved — network ready");
                self.arp_resolved = true;
            } else if now >= self.arp_start + 300 {
                crate::serial_println!("[NET] SLIRP warmup timed out — network may be unavailable");
                self.arp_resolved = true; // stop probing
            } else if now.saturating_sub(self.last_arp_probe) >= 50 {
                crate::net::arp::send_request(self.arp_gateway);
                self.last_arp_probe = now;
            }
        }

        // 4. Re-render the taskbar periodically.
        if self.last_taskbar.map_or(true, |t| now.wrapping_sub(t) >= TASKBAR_TICKS) {
            self.last_taskbar = Some(now);
            let taskbar = *TASKBAR_HANDLE.lock();
            if let Some(tb) = taskbar {
                crate::gui::content::render_taskbar(tb);
                damage_window(Some(tb));
            }
        }

        // 5. Composite and display what changed, at the compositor's rate.
        crate::gui::compositor::compose_if_due();
    }

    /// Give up the CPU until there may be something to do.
    ///
    /// The timer interrupt does not preempt kernel code, and a CPU's run queue
    /// is served only by that CPU while the others are busy.  A bare `hlt` here
    /// would therefore keep every thread queued on this CPU from running, the
    /// program just started from the terminal included.  Blocking runs them.
    fn idle(&self) {
        if !crate::sched::is_active() {
            // Nothing else can run yet (the first launch enables scheduling).
            unsafe { core::arch::asm!("hlt"); }
            return;
        }
        let tid = crate::proc::current_tid();
        let now = crate::arch::x86_64::irq::get_ticks();
        // The input interrupts arrive on this CPU (the boot CPU).  They stay
        // off from the check until schedule() has switched away, so input that
        // came after `pass` read it either is seen here or wakes the sleeper.
        crate::hal::disable_interrupts();
        if !INPUT_PENDING.load(Ordering::Relaxed) {
            DESKTOP_IDLE.store(true, Ordering::Relaxed);
            SLEEPER.lock().enqueue_self_blocked(
                tid, now + IDLE_TICKS, crate::proc::WaitClass::Uninterruptible);
            crate::sched::schedule();
            DESKTOP_IDLE.store(false, Ordering::Relaxed);
            // Still listed if the deadline ended the sleep.
            crate::hal::disable_interrupts();
            SLEEPER.lock().remove_tid(tid);
        }
        crate::hal::enable_interrupts();
    }
}

/// Owe a repaint of one window's rectangle.
fn damage_window(handle: Option<WindowHandle>) {
    let rect = handle.and_then(|h| crate::wm::window::with_window(h, |w|
        (w.x, w.y, w.width as i32, w.height as i32)));
    if let Some((x, y, w, h)) = rect {
        crate::gui::compositor::damage_rect(x, y, w, h);
    }
}

/// Run the event loop on the calling thread until `done` holds (checked once
/// per pass).
pub fn run_desktop_until(mut done: impl FnMut() -> bool) {
    crate::hal::enable_interrupts();
    let tid = crate::proc::current_tid();
    let previous = crate::proc::set_thread_priority(tid, DESKTOP_PRIORITY);
    let mut desktop = DesktopLoop::new();
    while !done() {
        desktop.pass();
        desktop.idle();
    }
    if let Some(priority) = previous {
        crate::proc::set_thread_priority(tid, priority);
    }
}

/// The main desktop event loop: serve input, window messages, X clients and
/// program output, draw what changed, sleep.
pub fn run_desktop_loop() -> ! {
    loop {
        run_desktop_until(|| false);
    }
}

// ---------------------------------------------------------------------------
// launch_desktop_with_timeout — for test mode
// ---------------------------------------------------------------------------

/// Creates the demo desktop layout and runs the event loop for exactly `ticks`
/// iterations, then returns the number of frames that were composed.
///
/// This is intended for automated / integration tests where the loop must
/// terminate.
pub fn launch_desktop_with_timeout(ticks: u64) -> u64 {
    // Build the same desktop layout.
    launch_desktop();

    crate::hal::enable_interrupts();

    let mut frames: u64 = 0;

    for _i in 0..ticks {
        crate::gui::input::pump_input();
        process_desktop_messages();
        crate::gui::compositor::compose();
        frames += 1;

        // Spin-wait for one timer tick rather than using hlt.  hlt requires
        // the LAPIC timer to wake the BSP, which is not reliable in test mode
        // (KVM MMIO exits from framebuffer writes can mask LAPIC timer delivery).
        let t = crate::arch::x86_64::irq::get_ticks();
        while crate::arch::x86_64::irq::get_ticks() == t {
            core::hint::spin_loop();
        }
    }
    frames
}
