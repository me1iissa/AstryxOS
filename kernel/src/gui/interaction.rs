//! Window Interaction — dragging, resizing, and caption button operations
//!
//! Handles move-by-title-bar, resize-by-border, and close / minimize /
//! maximize button clicks in the non-client area.

extern crate alloc;

use alloc::collections::BTreeMap;
use spin::Mutex;

use crate::wm::desktop;
use crate::wm::hittest::HitTestResult;
use crate::wm::window::{self, WindowHandle, WindowState};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Minimum window width during interactive resize.
const MIN_WIDTH: u32 = 150;
/// Minimum window height during interactive resize.
const MIN_HEIGHT: u32 = 80;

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

/// Saved rectangles for maximize-then-restore.  Maps window handle →
/// (x, y, width, height) of the window before it was maximized.
static SAVED_RECTS: Mutex<BTreeMap<WindowHandle, (i32, i32, u32, u32)>> =
    Mutex::new(BTreeMap::new());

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
/// for it.
///
/// The frame of an X window can be destroyed by any CPU.  So the drag state stays
/// locked from looking the window up until all is set: a destruction either came
/// first, and there is nothing to start, or its last step, [`window_destroyed`],
/// comes afterwards and finds both the operation and the capture.
fn begin(handle: WindowHandle, operation: impl FnOnce((i32, i32, u32, u32)) -> DragOperation) {
    let mut state = DRAG_STATE.lock();
    let Some(rect) = window::get_window_rect(handle) else { return };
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
pub fn window_destroyed(handle: WindowHandle) {
    let mut state = DRAG_STATE.lock();
    if state.window() == Some(handle) {
        *state = DragOperation::None;
        desktop::set_capture(None);
    }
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

            let dx = mouse_x - start_x;
            let dy = mouse_y - start_y;

            let (mut new_x, mut new_y, mut new_w, mut new_h) = (orig_x, orig_y, orig_w, orig_h);

            // Horizontal component
            match edge {
                HitTestResult::BorderRight
                | HitTestResult::BorderTopRight
                | HitTestResult::BorderBottomRight => {
                    new_w = clamp_u32(orig_w as i32 + dx, MIN_WIDTH);
                }
                HitTestResult::BorderLeft
                | HitTestResult::BorderTopLeft
                | HitTestResult::BorderBottomLeft => {
                    let proposed_w = orig_w as i32 - dx;
                    if proposed_w >= MIN_WIDTH as i32 {
                        new_w = proposed_w as u32;
                        new_x = orig_x + dx;
                    } else {
                        new_w = MIN_WIDTH;
                        new_x = orig_x + (orig_w as i32 - MIN_WIDTH as i32);
                    }
                }
                _ => {}
            }

            // Vertical component
            match edge {
                HitTestResult::BorderBottom
                | HitTestResult::BorderBottomLeft
                | HitTestResult::BorderBottomRight => {
                    new_h = clamp_u32(orig_h as i32 + dy, MIN_HEIGHT);
                }
                HitTestResult::BorderTop
                | HitTestResult::BorderTopLeft
                | HitTestResult::BorderTopRight => {
                    let proposed_h = orig_h as i32 - dy;
                    if proposed_h >= MIN_HEIGHT as i32 {
                        new_h = proposed_h as u32;
                        new_y = orig_y + dy;
                    } else {
                        new_h = MIN_HEIGHT;
                        new_y = orig_y + (orig_h as i32 - MIN_HEIGHT as i32);
                    }
                }
                _ => {}
            }

            place(handle, new_x, new_y, Some((new_w, new_h)));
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

/// Toggle between maximized and normal states.
fn toggle_maximize(handle: WindowHandle) {
    let current_state = window::with_window(handle, |w| w.state);

    match current_state {
        Some(WindowState::Maximized) => {
            // Restore to the saved rectangle.
            let saved = {
                let mut rects = SAVED_RECTS.lock();
                rects.remove(&handle)
            };

            if let Some((sx, sy, sw, sh)) = saved {
                window::move_window(handle, sx, sy);
                window::resize_window(handle, sw, sh);
            }

            window::with_window_mut(handle, |w| {
                w.state = WindowState::Normal;
            });
        }

        Some(WindowState::Normal) | Some(WindowState::Minimized) | None => {
            // Save the current rect, then maximize.
            if let Some((x, y, w, h)) =
                window::with_window(handle, |w| (w.x, w.y, w.width, w.height))
            {
                SAVED_RECTS.lock().insert(handle, (x, y, w, h));
            }

            let (screen_w, screen_h) = desktop::screen_size();

            // Maximized windows fill the screen minus the taskbar area.
            let taskbar_h = crate::gui::desktop::TASKBAR_HEIGHT;
            let max_h = screen_h.saturating_sub(taskbar_h);

            window::move_window(handle, 0, 0);
            window::resize_window(handle, screen_w, max_h);

            window::with_window_mut(handle, |w| {
                w.state = WindowState::Maximized;
            });

            // Make sure the window is visible (covers restore-from-minimized).
            window::show_window(handle, true);
        }
    }
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// Clamp a signed value to at least `min`, returning as `u32`.
#[inline]
fn clamp_u32(value: i32, min: u32) -> u32 {
    if value < min as i32 {
        min
    } else {
        value as u32
    }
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
