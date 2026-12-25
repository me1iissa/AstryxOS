//! Window Interaction — dragging, resizing, and caption button operations
//!
//! Handles move-by-title-bar, resize-by-border, and close / minimize /
//! maximize button clicks in the non-client area.

extern crate alloc;

use spin::Mutex;

use crate::wm::desktop;
use crate::wm::hittest::HitTestResult;
use crate::wm::window::{self, WindowHandle, WindowState};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Minimum window width during interactive resize.
pub const MIN_WIDTH: u32 = 150;
/// Minimum window height during interactive resize.
pub const MIN_HEIGHT: u32 = 80;

// ---------------------------------------------------------------------------
// Drag state
// ---------------------------------------------------------------------------

/// Describes the current interactive operation in progress.
#[derive(Debug)]
enum DragOperation {
    /// No interactive operation.
    None,
    /// The user is moving a window by its title bar.
    Moving {
        handle: WindowHandle,
        offset_x: i32,
        offset_y: i32,
    },
    /// The user is resizing a window by one of its border edges/corners.
    Resizing {
        handle: WindowHandle,
        edge: HitTestResult,
        start_x: i32,
        start_y: i32,
        orig_x: i32,
        orig_y: i32,
        orig_w: u32,
        orig_h: u32,
    },
}

impl DragOperation {
    /// The window that is moved or resized.
    fn window(&self) -> Option<WindowHandle> {
        match *self {
            DragOperation::None => None,
            DragOperation::Moving { handle, .. } | DragOperation::Resizing { handle, .. } => Some(handle),
        }
    }
}

/// Global drag/resize operation state.  Locked before the locks of the window
/// manager, and never around a call into X.
static DRAG_STATE: Mutex<DragOperation> = Mutex::new(DragOperation::None);

// ---------------------------------------------------------------------------
// Public helpers
// ---------------------------------------------------------------------------

/// Returns `true` if a drag or resize operation is currently in progress.
pub fn is_dragging() -> bool {
    !matches!(*DRAG_STATE.lock(), DragOperation::None)
}

// ---------------------------------------------------------------------------
// Begin / update / end drag
// ---------------------------------------------------------------------------

/// Begin a title-bar move operation.
///
/// Called when `WM_NCLBUTTONDOWN` fires on `HitTestResult::TitleBar`.
pub fn begin_drag(handle: WindowHandle, mouse_x: i32, mouse_y: i32) {
    begin(handle, |(x, y, _, _)| DragOperation::Moving {
        handle,
        offset_x: mouse_x - x,
        offset_y: mouse_y - y,
    });
}

/// Begin a border-resize operation.
///
/// Called when `WM_NCLBUTTONDOWN` fires on one of the border hit-test regions.
pub fn begin_resize(handle: WindowHandle, edge: HitTestResult, mouse_x: i32, mouse_y: i32) {
    begin(handle, |(x, y, w, h)| DragOperation::Resizing {
        handle,
        edge,
        start_x: mouse_x,
        start_y: mouse_y,
        orig_x: x,
        orig_y: y,
        orig_w: w,
        orig_h: h,
    });
}

/// Start an operation on a window that has this rectangle, and capture the mouse
/// for it.  A maximized or fullscreen window keeps its place and size.
///
/// The frame of an X window can be destroyed by any CPU.  So the drag state stays
/// locked from looking the window up until all is set: a destruction either came
/// first, and there is nothing to start, or its last step, [`window_destroyed`],
/// comes afterwards and finds both the operation and the capture.
fn begin(handle: WindowHandle, operation: impl FnOnce((i32, i32, u32, u32)) -> DragOperation) {
    let mut state = DRAG_STATE.lock();
    let rect = window::with_window(handle, |w| (w.state == WindowState::Normal).then(|| w.window_rect()));
    let Some(rect) = rect.flatten() else { return };
    #[cfg(feature = "test-mode")]
    test_meanwhile(handle);
    *state = operation(rect);
    desktop::set_capture(Some(handle));
}

/// Carry on the operation in progress, if there is one, with the pointer where it
/// is now; it ends once the left button is up.  Returns whether there was one.
///
/// Called by the input pump on every pass rather than for messages: those go to
/// the window under the pointer, which a fast drag leaves behind.
pub fn drive_drag(mouse_x: i32, mouse_y: i32, button_down: bool) -> bool {
    if !is_dragging() { return false; }
    update_drag(mouse_x, mouse_y, !button_down);
    if !button_down { end_drag(); }
    true
}

/// Forget an operation on a window that has gone, and its capture of the mouse.
/// Called once the window can no longer be looked up (see [`begin`]).
pub fn window_destroyed(handle: WindowHandle) { forget(handle); }

/// End an operation on this window, if there is one.  Returns whether there was.
pub fn forget(handle: WindowHandle) -> bool {
    let mut state = DRAG_STATE.lock();
    if state.window() != Some(handle) { return false; }
    *state = DragOperation::None;
    desktop::set_capture(None);
    true
}

/// Place a native window, and owe the repaint of where it was and is.
fn place(handle: WindowHandle, x: i32, y: i32, size: Option<(u32, u32)>) {
    let Some((ox, oy, ow, oh)) = window::get_window_rect(handle) else { return };
    let (w, h) = size.unwrap_or((ow, oh));
    if (x, y, w, h) == (ox, oy, ow, oh) { return; }
    window::move_window(handle, x, y);
    if (w, h) != (ow, oh) { window::resize_window(handle, w, h); }
    crate::gui::compositor::damage_rect(ox, oy, ow as i32, oh as i32);
    crate::gui::compositor::damage_rect(x, y, w as i32, h as i32);
}

/// Which edges a part of the border moves: -1 for the left or top one, 1 for the
/// right or bottom one, 0 for none in that direction.
pub fn edges(part: HitTestResult) -> (i32, i32) {
    use HitTestResult::*;
    let x = match part {
        BorderLeft | BorderTopLeft | BorderBottomLeft => -1,
        BorderRight | BorderTopRight | BorderBottomRight => 1,
        _ => 0,
    };
    let y = match part {
        BorderTop | BorderTopLeft | BorderTopRight => -1,
        BorderBottom | BorderBottomLeft | BorderBottomRight => 1,
        _ => 0,
    };
    (x, y)
}

/// The rectangle (x, y, width, height) a window gets when a part of its border is
/// pulled by `dx`, `dy`.  `fit` turns the size that asks for into one the window can
/// have; the opposite edges stay where they are.
pub fn resized(part: HitTestResult, (x, y, w, h): (i32, i32, i32, i32), (dx, dy): (i32, i32),
               fit: impl FnOnce(i32, i32) -> (i32, i32)) -> (i32, i32, i32, i32) {
    let (ex, ey) = edges(part);
    let (fit_w, fit_h) = fit(w + ex * dx, h + ey * dy);
    let (new_w, new_h) = (if ex == 0 { w } else { fit_w }, if ey == 0 { h } else { fit_h });
    (if ex < 0 { x + w - new_w } else { x }, if ey < 0 { y + h - new_h } else { y }, new_w, new_h)
}

/// Update the current drag/resize operation based on new mouse position; `last`
/// when it is about to end.
fn update_drag(mouse_x: i32, mouse_y: i32, last: bool) {
    let state = DRAG_STATE.lock();

    match *state {
        DragOperation::None => {}

        DragOperation::Moving {
            handle,
            offset_x,
            offset_y,
        } => {
            let new_x = mouse_x - offset_x;
            let new_y = mouse_y - offset_y;
            // Drop lock before calling into WM to avoid potential deadlocks.
            drop(state);
            if crate::x11::frame::contents(handle).is_some() {
                crate::x11::frame::move_frame(handle, new_x, new_y, (mouse_x, mouse_y), last);
            } else {
                place(handle, new_x, new_y, None);
            }
        }

        DragOperation::Resizing {
            handle,
            edge,
            start_x,
            start_y,
            orig_x,
            orig_y,
            orig_w,
            orig_h,
        } => {
            // Drop lock early.
            drop(state);
            let start = (orig_x, orig_y, orig_w as i32, orig_h as i32);
            let by = (mouse_x - start_x, mouse_y - start_y);
            if crate::x11::frame::contents(handle).is_some() {
                crate::x11::frame::resize_frame(handle, edge, start, by, (mouse_x, mouse_y), last);
            } else {
                let (x, y, w, h) = resized(edge, start, by, |w, h| (w.max(MIN_WIDTH as i32), h.max(MIN_HEIGHT as i32)));
                place(handle, x, y, Some((w as u32, h as u32)));
            }
        }
    }
}

/// End any in-progress drag/resize operation and release the mouse capture.
pub fn end_drag() {
    let mut state = DRAG_STATE.lock();
    *state = DragOperation::None;
    desktop::set_capture(None);
}

// ---------------------------------------------------------------------------
// Non-client click dispatch
// ---------------------------------------------------------------------------

/// Dispatch a non-client left-button-down event based on the hit-test result.
///
/// Called by the WM message loop when `WM_NCLBUTTONDOWN` is received.
pub fn handle_nonclient_click(
    handle: WindowHandle,
    hit: HitTestResult,
    mouse_x: i32,
    mouse_y: i32,
) {
    match hit {
        // --- Title bar: start moving ---
        HitTestResult::TitleBar => {
            begin_drag(handle, mouse_x, mouse_y);
        }

        // --- Close button ---
        HitTestResult::CloseButton => {
            close_window(handle);
        }

        // --- Minimize button ---
        HitTestResult::MinimizeButton => {
            window::with_window_mut(handle, |w| {
                w.state = WindowState::Minimized;
            });
            window::show_window(handle, false);
        }

        // --- Maximize / restore toggle ---
        HitTestResult::MaximizeButton => {
            toggle_maximize(handle);
        }

        // --- Border edges and corners: start resizing ---
        HitTestResult::BorderLeft
        | HitTestResult::BorderRight
        | HitTestResult::BorderTop
        | HitTestResult::BorderBottom
        | HitTestResult::BorderTopLeft
        | HitTestResult::BorderTopRight
        | HitTestResult::BorderBottomLeft
        | HitTestResult::BorderBottomRight => {
            begin_resize(handle, hit, mouse_x, mouse_y);
        }

        // Client / Nowhere — nothing to do here.
        _ => {}
    }
}

/// Close a window: destroy it, or leave that to the program if it is a frame.
pub fn close_window(handle: WindowHandle) {
    if crate::x11::frame::contents(handle).is_some() {
        crate::x11::frame::request_close(handle);
    } else {
        crate::x11::frame::close_native(handle);
    }
}

// ---------------------------------------------------------------------------
// Maximize / restore
// ---------------------------------------------------------------------------

/// The part of the screen that a maximized window fills: all but the taskbar.
pub fn work_area() -> (i32, i32, u32, u32) {
    let (width, height) = desktop::screen_size();
    (0, 0, width, height.saturating_sub(crate::gui::desktop::TASKBAR_HEIGHT))
}

/// Toggle between maximized and normal states.
fn toggle_maximize(handle: WindowHandle) {
    if crate::x11::frame::contents(handle).is_some() {
        return crate::x11::frame::toggle_maximize(handle);
    }
    let full = work_area();
    let rect = window::with_window_mut(handle, |w| {
        if w.state == WindowState::Maximized {
            w.state = WindowState::Normal;
            return w.restore.take().unwrap_or(w.window_rect());
        }
        w.restore = Some(w.window_rect());
        w.state = WindowState::Maximized;
        // Covers restore-from-minimized.
        w.style.visible = true;
        full
    });
    if let Some((x, y, width, height)) = rect { place(handle, x, y, Some((width, height))); }
}

// ---------------------------------------------------------------------------
// Test support
// ---------------------------------------------------------------------------

/// What another CPU does to a window while this one is about to act on it: run
/// once, at the next place that calls [`test_meanwhile`].
#[cfg(feature = "test-mode")]
pub static TEST_MEANWHILE: Mutex<Option<fn(WindowHandle)>> = Mutex::new(None);

#[cfg(feature = "test-mode")]
pub fn test_meanwhile(handle: WindowHandle) {
    let act = TEST_MEANWHILE.lock().take();
    if let Some(act) = act { act(handle); }
}

/// Whether [`window_destroyed`] would have to wait.
#[cfg(feature = "test-mode")]
pub fn test_destruction_waits() -> bool { DRAG_STATE.is_locked() }

/// The mouse is captured for the window in the operation in progress, if any,
/// and that window exists.
#[cfg(feature = "test-mode")]
pub fn test_check() -> Result<(), alloc::string::String> {
    let state = DRAG_STATE.lock();
    let captured = desktop::with_desktop(|desk| desk.capture_window);
    if captured != state.window() || captured.map_or(false, |h| window::get_window_rect(h).is_none()) {
        return Err(alloc::format!("the mouse is captured for {:?}, the operation is {:?}", captured, *state));
    }
    Ok(())
}
