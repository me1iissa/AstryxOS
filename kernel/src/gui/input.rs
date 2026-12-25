//! Input Event Pump — translates raw hardware mouse/keyboard state into
//! window messages and routes them to the correct windows.
//!
//! Called once per compositor tick via [`pump_input`].  Reads the PS/2
//! keyboard scancode ring-buffer and current mouse state, performs hit
//! testing, and posts the appropriate `WM_*` / `WM_NC*` messages.
//!
//! Each event has one consumer: a native WM window, or the Xastryx X11 server
//! via [`crate::x11::inject_key_event`] and [`crate::x11::inject_mouse_event`].
//! The X11 paths are no-ops when Xastryx is not yet initialised.

extern crate alloc;

use spin::Mutex;

use crate::arch::x86_64::irq;
use crate::drivers::mouse;
use crate::msg::message::*;
use crate::msg::queue;
use crate::msg::input as msg_input;
use crate::wm::desktop;
use crate::wm::hittest::{self, HitTestResult};
use crate::wm::window::{self, WindowHandle};
use crate::wm::zorder;
use crate::x11::frame;

// ── Scan-code set 1 decoding ───────────────────────────────────────────────

/// One key transition.  `extended` tells the keys sent with the E0 prefix from
/// the keys that share their code (right Control from left Control, the arrows
/// from the keypad).
#[derive(Clone, Copy)]
struct KeyTransition {
    code:     u8,
    extended: bool,
    pressed:  bool,
}

/// Assembles the bytes of a prefixed scan code.  The keyboard sends one byte per
/// interrupt, so a sequence can span two input ticks.
#[derive(Clone, Copy, PartialEq)]
enum ScanPrefix {
    None,
    /// E0 seen: the next byte is an extended key.
    E0,
    /// E1 seen: two more bytes follow (the Pause key, 1D 45 or 9D C5).
    E1,
    /// E1 and its first byte seen.
    E1Last,
}

/// Scan code of Break (Control+Pause), also used for Pause itself: both are the
/// one physical key.
const SC_BREAK: u8 = 0x46;

impl ScanPrefix {
    /// Consume one byte; returns the key transition it completes, if any.
    fn feed(&mut self, byte: u8) -> Option<KeyTransition> {
        let prefix = core::mem::replace(self, ScanPrefix::None);
        match (prefix, byte) {
            (_, 0xE0) => { *self = ScanPrefix::E0; return None; }
            (_, 0xE1) => { *self = ScanPrefix::E1; return None; }
            (ScanPrefix::E1, _) => { *self = ScanPrefix::E1Last; return None; }
            _ => {}
        }
        let (mut code, pressed) = (byte & 0x7F, byte & SC_RELEASE == 0);
        // Keyboards wrap some extended keys in E0-prefixed shift codes.  They
        // are not transitions of a real Shift key.
        if prefix == ScanPrefix::E0 && matches!(code, SC_LSHIFT | SC_RSHIFT) { return None; }
        if prefix == ScanPrefix::E1Last { code = SC_BREAK; }
        Some(KeyTransition { code, extended: prefix != ScanPrefix::None, pressed })
    }
}

// ── Win32 HT* constants ────────────────────────────────────────────────────

/// Map a [`HitTestResult`] to its numeric Win32 `HT*` constant for wparam.
const fn ht_to_wparam(ht: HitTestResult) -> u64 {
    match ht {
        HitTestResult::Nowhere        => 0,   // HTNOWHERE
        HitTestResult::Client         => 1,   // HTCLIENT
        HitTestResult::TitleBar       => 2,   // HTCAPTION
        HitTestResult::MinimizeButton => 8,   // HTMINBUTTON
        HitTestResult::MaximizeButton => 9,   // HTMAXBUTTON
        HitTestResult::BorderLeft     => 10,  // HTLEFT
        HitTestResult::BorderRight    => 11,  // HTRIGHT
        HitTestResult::BorderTop      => 12,  // HTTOP
        HitTestResult::BorderTopLeft  => 13,  // HTTOPLEFT
        HitTestResult::BorderTopRight => 14,  // HTTOPRIGHT
        HitTestResult::BorderBottom   => 15,  // HTBOTTOM
        HitTestResult::BorderBottomLeft  => 16, // HTBOTTOMLEFT
        HitTestResult::BorderBottomRight => 17, // HTBOTTOMRIGHT
        HitTestResult::CloseButton    => 20,  // HTCLOSE
    }
}

// ── Scancode constants for modifier tracking ───────────────────────────────

const SC_LSHIFT: u8   = 0x2A;
const SC_RSHIFT: u8   = 0x36;
const SC_LCTRL: u8    = 0x1D;
const SC_LALT: u8     = 0x38;
const SC_F11: u8      = 0x57;
// Break-code flag
const SC_RELEASE: u8  = 0x80;

// ── Cursor cell size ────────────────────────────────────────────────────────

/// Software-cursor cell size in pixels (the arrow bitmap is 12×12).  Matches the
/// compositor's cursor cell; used to report *fine* cursor damage on a pointer
/// move so the move costs a ~KB partial frame rather than a full-surface
/// recomposite.
const CURSOR_CELL: i32 = 12;

// ── Input state ────────────────────────────────────────────────────────────

/// Tracks previous-frame state so we can detect deltas.
pub struct InputState {
    pub prev_buttons: u8,
    /// Those of `prev_buttons` whose press went to the X server; their release
    /// goes there too.
    x11_buttons: u8,
    pub prev_mouse_x: i32,
    pub prev_mouse_y: i32,
    pub shift_held: bool,
    pub ctrl_held: bool,
    pub alt_held: bool,
    /// F11 is down and the desktop has acted on it: it goes to nobody.
    f11_taken: bool,
    scan_prefix: ScanPrefix,
}

impl InputState {
    const fn new() -> Self {
        Self {
            prev_buttons: 0,
            x11_buttons: 0,
            prev_mouse_x: 0,
            prev_mouse_y: 0,
            shift_held: false,
            ctrl_held: false,
            alt_held: false,
            f11_taken: false,
            scan_prefix: ScanPrefix::None,
        }
    }
}

/// Global input state, protected by a spin-lock.
static INPUT_STATE: Mutex<InputState> = Mutex::new(InputState::new());

// ── Public API ─────────────────────────────────────────────────────────────

/// Initialise (or reset) the input state to match the current hardware.
pub fn init() {
    let mut state = INPUT_STATE.lock();
    let (mx, my) = mouse::position();
    state.prev_mouse_x = mx;
    state.prev_mouse_y = my;
    state.prev_buttons = mouse::buttons();
    state.shift_held = false;
    state.ctrl_held = false;
    state.alt_held = false;
    state.f11_taken = false;
    state.scan_prefix = ScanPrefix::None;
}

/// Main per-tick input pump.
///
/// 1. Reads mouse hardware state and posts mouse / non-client messages.
/// 2. Drains the keyboard scancode ring-buffer and posts key messages.
///
/// Returns true if a mouse button changed in a way that can change what a native
/// window shows without a window message or damage to show for it.
pub fn pump_input() -> bool {
    // Drain any pending virtio-input (tablet/mouse) events first so the mouse
    // state read below reflects the latest absolute pointer position.  No-op
    // until a virtio-input device is claimed; the relative PS/2 path is
    // unaffected (it updates the same mouse state from its IRQ12 handler).
    crate::drivers::virtio_input::poll();

    let mut state = INPUT_STATE.lock();

    // ── Mouse ──────────────────────────────────────────────────────────
    let (mx, my) = mouse::position();
    let buttons = mouse::buttons();

    let mouse_moved = mx != state.prev_mouse_x || my != state.prev_mouse_y;
    let buttons_changed = buttons != state.prev_buttons;

    let mut repaint = false;

    if mouse_moved {
        // On-screen cursor position changed → owe a recomposite so the
        // damage-driven compositor repaints the cursor.  Report *fine* damage
        // for just the cursor's old and new 12×12 cells (the PR #666 per-cell
        // cursor path) rather than the coarse full-surface `damage()`, which
        // forced an ~8 MB full-frame recomposite on every pointer move.
        // Recording fine rects makes the next `compose()` a partial frame; on a
        // partial frame compose() itself erases the previously-painted cursor
        // cell and paints the new one within these regions (no trail).
        // `damage_rect` takes only the lock-free DAMAGE accumulator
        // (never COMPOSITOR), so calling it while INPUT_STATE is held is sound.
        crate::gui::compositor::damage_rect(
            state.prev_mouse_x, state.prev_mouse_y, CURSOR_CELL, CURSOR_CELL);
        crate::gui::compositor::damage_rect(mx, my, CURSOR_CELL, CURSOR_CELL);
    }

    // While a window is dragged or resized the mouse does nothing else: presses
    // and releases of the right and middle buttons reach neither X nor a native
    // window.  The left button belongs to the drag, and a program must not see
    // another button go down or up at a place the pointer only passes.
    let left_down = buttons & 0x01 != 0;
    if frame::begin_asked(buttons, state.x11_buttons) { state.x11_buttons = 0; }
    if crate::gui::interaction::drive_drag(mx, my, left_down) {
        if !left_down { tell_x11(mx, my, state.x11_buttons, state.x11_buttons); }
    } else if mouse_moved || buttons_changed {
        let native_held = state.prev_buttons & !state.x11_buttons != 0
            || desktop::with_desktop(|desk| desk.capture_window).is_some();
        let to_x11 = !native_held && x11_owns_point(&state, mx, my);
        let pressed = buttons & !state.prev_buttons;
        let x11_prev = state.x11_buttons;
        let x11_now = (x11_prev | if to_x11 { pressed } else { 0 }) & buttons;

        if !to_x11 {
            repaint = process_mouse(&state, mx, my, buttons & !x11_now, state.prev_buttons & !x11_prev);
            // With frames the X focus follows the active window by itself.
            if pressed != 0 && !frame::enabled() { crate::x11::release_focus(); }
        }
        repaint = buttons_changed && (repaint || !frame::enabled());
        // Clients follow the pointer wherever it goes (an X window need not be
        // under it), except while it drags something of the desktop's own.
        if !native_held { tell_x11(mx, my, x11_now, x11_prev); }
        state.x11_buttons = x11_now;
    }

    // Update previous mouse state *after* processing.
    state.prev_mouse_x = mx;
    state.prev_mouse_y = my;
    state.prev_buttons = buttons;

    // ── Keyboard ───────────────────────────────────────────────────────
    process_keyboard(&mut state);
    repaint
}

// ── Mouse processing (internal) ────────────────────────────────────────────

/// Reorder the driver's button bits (left, right, middle) into X button order,
/// where button 2 is the middle button and button 3 the right one.
const fn x11_buttons(buttons: u8) -> u8 {
    (buttons & 0x01) | (buttons & 0x02) << 1 | (buttons & 0x04) >> 1
}

/// Report the pointer and the buttons that belong to X to the X server.
fn tell_x11(mx: i32, my: i32, now: u8, prev: u8) {
    let clamp = |v: i32| v.min(i16::MAX as i32).max(i16::MIN as i32) as i16;
    crate::x11::inject_mouse_event(clamp(mx), clamp(my), x11_buttons(now), x11_buttons(prev));
}

/// Whether the pointer at this position is the X server's rather than that of a
/// native window or of the frame of an X window.  Without frames, X windows are
/// painted above native ones.  The start menu is above both; what no window
/// covers is the X root.
fn x11_owns_point(state: &InputState, mx: i32, my: i32) -> bool {
    if state.x11_buttons != 0 { return true; } // the drag began there
    !crate::gui::content::is_start_menu_open()
        && (crate::x11::claims_pointer(mx, my) || zorder::window_from_point(mx, my).is_none())
}

/// Build the `MK_*` wparam flags from raw button bits and modifier state.
fn mouse_wparam(buttons: u8, state: &InputState) -> u64 {
    let mut wp: u64 = 0;
    if buttons & 0x01 != 0 { wp |= MK_LBUTTON; }
    if buttons & 0x02 != 0 { wp |= MK_RBUTTON; }
    if buttons & 0x04 != 0 { wp |= MK_MBUTTON; }
    if state.shift_held     { wp |= MK_SHIFT; }
    if state.ctrl_held      { wp |= MK_CONTROL; }
    wp
}

/// Determine the target window and post the correct mouse messages.  Returns
/// false if this was for the frame of an X window or for no window, and so
/// changes nothing a native window shows.
fn process_mouse(state: &InputState, mx: i32, my: i32, buttons: u8, prev_buttons: u8) -> bool {
    let left_down_early = buttons & 0x01 != 0 && prev_buttons & 0x01 == 0;

    // Intercept clicks on the start menu overlay (drawn on top of windows).
    if left_down_early && crate::gui::content::handle_start_menu_click(mx, my) {
        return true; // Click consumed by start menu.
    }

    // Determine target window: capture overrides hit-test.
    let capture = desktop::with_desktop(|desk| desk.capture_window);
    // A click that closed the menu does not act on what an X window hides.
    if prev_buttons == 0 && capture.is_none() && crate::x11::claims_pointer(mx, my) { return true; }
    let target: Option<WindowHandle> = capture
        .or_else(|| zorder::window_from_point(mx, my));

    let handle = match target {
        Some(h) => h,
        None => return false, // click on desktop background, no window
    };

    // Hit-test against the target window.
    let ht = window::with_window(handle, |w| hittest::hit_test(w, mx, my))
        .unwrap_or(HitTestResult::Nowhere);

    let lparam = make_lparam(mx, my);
    let mk_wparam = mouse_wparam(buttons, state);

    let left_down  = buttons & 0x01 != 0 && prev_buttons & 0x01 == 0;
    let left_up    = buttons & 0x01 == 0 && prev_buttons & 0x01 != 0;
    let right_down = buttons & 0x02 != 0 && prev_buttons & 0x02 == 0;
    let right_up   = buttons & 0x02 == 0 && prev_buttons & 0x02 != 0;
    let mid_down   = buttons & 0x04 != 0 && prev_buttons & 0x04 == 0;
    let mid_up     = buttons & 0x04 == 0 && prev_buttons & 0x04 != 0;

    // ── Focus management on left-button press ──────────────────────────
    if left_down {
        handle_focus_change(handle);
    }

    match ht {
        HitTestResult::Client => {
            // Convert screen coords → client coords for client-area msgs.
            let (cx, cy) = window::with_window(handle, |w| w.screen_to_client(mx, my))
                .unwrap_or((mx, my));
            let client_lp = make_lparam(cx, cy);

            queue::post_message(handle, WM_MOUSEMOVE, mk_wparam, client_lp);

            if left_down  { queue::post_message(handle, WM_LBUTTONDOWN, mk_wparam, client_lp); }
            if left_up    { queue::post_message(handle, WM_LBUTTONUP,   mk_wparam, client_lp); }
            if right_down { queue::post_message(handle, WM_RBUTTONDOWN, mk_wparam, client_lp); }
            if right_up   { queue::post_message(handle, WM_RBUTTONUP,   mk_wparam, client_lp); }
            if mid_down   { queue::post_message(handle, WM_MBUTTONDOWN, mk_wparam, client_lp); }
            if mid_up     { queue::post_message(handle, WM_MBUTTONUP,   mk_wparam, client_lp); }
        }
        HitTestResult::Nowhere => {
            // Point outside window — nothing to post.
        }
        _ => {
            // Non-client area (title bar, borders, buttons, etc.)
            let ht_wp = ht_to_wparam(ht);

            queue::post_message(handle, WM_NCMOUSEMOVE, ht_wp, lparam);

            if left_down { queue::post_message(handle, WM_NCLBUTTONDOWN, ht_wp, lparam); }
            if left_up   { queue::post_message(handle, WM_NCLBUTTONUP,   ht_wp, lparam); }
            // The right and middle buttons are dropped here: decorations have no use
            // for them, and those of an X window are not part of what its client can
            // see (`frame::at`), so the client must not get them either.
        }
    }
    frame::contents(handle).is_none()
}

/// Handle focus / z-order changes when the user clicks a window.
fn handle_focus_change(new_handle: WindowHandle) {
    if window::with_window(new_handle, |w| w.style.no_activate) == Some(true) {
        return frame::activate(new_handle); // only raises it
    }
    let current_active = window::get_active_window();

    let already_active = match current_active {
        Some(cur) => cur == new_handle,
        None => false,
    };

    if already_active {
        // Its place in the stacking order is another matter: a client can take
        // the focus without raising its window.
        if frame::enabled() { frame::activate(new_handle); }
        return;
    }

    // Kill focus on old window.
    if let Some(old) = current_active {
        queue::post_message(old, WM_KILLFOCUS, new_handle, 0);
    }

    // Set focus on new window.
    queue::post_message(new_handle, WM_SETFOCUS, current_active.unwrap_or(0), 0);
    frame::activate(new_handle);
}

// ── Keyboard processing (internal) ─────────────────────────────────────────

/// Drain the scancode ring-buffer and post keyboard messages to the focused
/// window.  Also tracks modifier (shift / ctrl / alt) state in `InputState`.
fn process_keyboard(state: &mut InputState) {
    // Max scancodes to drain per tick to avoid starvation.
    const MAX_PER_TICK: usize = 64;

    let active_hwnd = window::get_active_window().unwrap_or(0);

    for _ in 0..MAX_PER_TICK {
        let scancode = match irq::read_scancode() {
            Some(sc) => sc,
            None => break,
        };

        process_scancode(state, active_hwnd, scancode);
    }
}

/// Feed raw scan-code bytes through the same path as the keyboard ring buffer.
#[cfg(feature = "test-mode")]
pub fn test_feed_scancodes(bytes: &[u8]) {
    let mut state = INPUT_STATE.lock();
    let active_hwnd = window::get_active_window().unwrap_or(0);
    for &b in bytes { process_scancode(&mut state, active_hwnd, b); }
}

/// Handle one byte from the keyboard.
fn process_scancode(state: &mut InputState, active_hwnd: WindowHandle, scancode: u8) {
    let Some(key) = state.scan_prefix.feed(scancode) else { return };

    // Track modifier keys locally.
    update_modifiers(state, key);

    // Alt+F11 leaves fullscreen, whatever the program does.  Elsewhere it is the
    // program's.  The release goes on to the X server in any case: it is an event
    // only if a client was told of the press.
    if key.code == SC_F11 && !key.extended {
        let alone = state.alt_held && !state.ctrl_held && !state.shift_held;
        state.f11_taken = key.pressed && (state.f11_taken || alone && frame::leave_fullscreen());
        if state.f11_taken { return; }
    }

    // The X server notes every key and says whether it goes to a client.
    let x11_keycode = crate::x11::keymap::keycode_from_set1(key.code, key.extended);
    if x11_keycode.map_or(false, |kc| crate::x11::inject_key_event(kc, key.pressed)) { return; }

    // Translate to a WM_KEYDOWN / WM_KEYUP message.
    if let Some(mut msg) = msg_input::translate_scancode(key.code, key.pressed) {
        // Route to the active (focused) window.
        msg.hwnd = active_hwnd;
        queue::post_message(msg.hwnd, msg.msg, msg.wparam, msg.lparam);
    }
}

/// Update the modifier tracking bits in `InputState`.
fn update_modifiers(state: &mut InputState, key: KeyTransition) {
    let pressed = key.pressed;
    match key.code {
        SC_LSHIFT | SC_RSHIFT => state.shift_held = pressed,
        SC_LCTRL              => state.ctrl_held  = pressed,
        SC_LALT               => state.alt_held   = pressed,
        _ => {}
    }
}
