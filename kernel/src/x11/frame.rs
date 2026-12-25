//! X top-level windows in the desktop's own window manager.
//!
//! While framing is on, every top-level that a window manager would manage has
//! a `wm::Window` as its frame: border, title bar, close button, a place in the
//! desktop's one stacking order, and a share in its one active window.
//!
//! The X window stays a child of the root and its x and y stay the position of
//! its contents, so nothing that computes with X coordinates has to know about
//! frames.  Who owns what:
//!
//! - the frame's rectangle follows the X window's, set in the same critical
//!   section ([`fit_frame`]); that also goes for a resize by the user, which the
//!   size hints of the client limit ([`Axis`]);
//! - the window manager owns the stacking order of frames, and the `stack`
//!   numbers of X windows mirror it ([`sync_stack`]);
//! - the window manager owns which window is active, and the X input focus is
//!   inside that window, or None while a native window is active;
//! - the window manager owns which windows are minimized.  To its client such a window
//!   is unmapped, but it keeps its frame, its place in the stacking order and its
//!   pixels, so that bringing it back needs no memory.  A top-level has a frame
//!   exactly as long as it is mapped or minimized.
//!
//! Lock order: INPUT_STATE, COMPOSITOR, SERVER, then the locks of the window
//! manager, the message queues, the drag state and the damage list, which are
//! taken briefly and never around a call into X.  All changes of a frame, of the
//! stacking order and of the active window are made with SERVER held, because the
//! X server runs on any CPU.  The one exception is the creation of a native
//! window, which puts it on top in one step: that changes neither the order of
//! the others nor the active window.
//!
//! The rules clients rely on are in the ICCCM: section 4.1.2.3 (size hints and
//! gravity), 4.1.5 (configuring), 4.1.2.1 (WM_NAME) and 4.2.8 (closing).

use super::*;
use crate::gui::compositor::damage_rect;
use crate::gui::interaction;
use crate::msg::queue;
use crate::wm::hittest::{hit_test, HitTestResult};
use crate::wm::window::{self as native, Content, WindowHandle, WindowState};
use crate::wm::{decorator, desktop, zorder};
use alloc::string::String;
use proto::ROOT_WINDOW_ID as ROOT;

/// Width of the frame left and right of the contents and below them.
const SIDE: i32 = decorator::BORDER_WIDTH as i32;
/// Height of the frame above the contents: border and title bar.
const TOP: i32 = SIDE + decorator::TITLE_BAR_HEIGHT as i32;
/// How much of the title bar stays on the screen, left or right.
const REACH: i32 = 60;
/// Least time between two ConfigureNotify events of one drag, in clock ticks.
const TELL_TICKS: u64 = crate::arch::x86_64::irq::TICK_HZ / 20;
/// Least time between two sizes a drag gives a window.  Each one costs the client a
/// full redraw, and the server a new surface.
const RESIZE_TICKS: u64 = crate::arch::x86_64::irq::TICK_HZ / 10;
/// Largest width and height a window gets from its size hints.
const SIZE_MAX: i32 = i16::MAX as i32;
/// Longest title that is kept.
const TITLE_CHARS: usize = 128;

static ENABLED: AtomicBool = AtomicBool::new(false);

/// What an X window knows of its frame.
pub struct Link {
    handle: WindowHandle,
    /// Maximized, or to be that again after fullscreen.
    max:    bool,
    /// Without border and title bar, because its client draws its own.
    bare:   bool,
    /// The position its client was last told, and when.
    told:   (i16, i16),
    tick:   u64,
    /// When a drag last gave it another size.
    sized:  u64,
    /// The drag in progress has moved or resized it.
    moved:  bool,
}

/// Whether X top-levels get frames.  Off unless a desktop asks for it.
pub fn enabled() -> bool { ENABLED.load(Ordering::Relaxed) }

/// Switch framing on, for windows mapped from now on, or off, which takes the
/// existing frames away.
pub fn set_enabled(on: bool) {
    let srv = &mut *SERVER.lock();
    if !on {
        for id in draw::root_children(srv) { unmanage(srv, id, true); }
    }
    ENABLED.store(on, Ordering::Relaxed);
    if on { ewmh::start(srv) } else { ewmh::stop(srv) }
    input::windows_changed_locked(srv);
}

// ── Looking things up ────────────────────────────────────────────────────────

fn adjustable(h: WindowHandle) -> bool { native::with_window(h, |f| f.adjustable()).unwrap_or(false) }

fn minimized(h: WindowHandle) -> bool { native::with_window(h, |f| f.minimized).unwrap_or(false) }

/// The X window in a frame; `None` for a native window.
pub fn contents(h: WindowHandle) -> Option<u32> {
    native::with_window(h, |w| match w.content { Content::X11(id) => Some(id), Content::Surface => None })
        .flatten()
}

fn frame_of(srv: &Server, id: u32) -> Option<WindowHandle> {
    draw::window(srv, id)?.frame.as_ref().map(|l| l.handle)
}

/// The framed X window whose contents are what the user sees at a point of the
/// screen, pop-ups aside.
pub(super) fn at(x: i32, y: i32) -> Option<u32> {
    let h = zorder::window_from_point(x, y)?;
    native::with_window(h, |w| match w.content {
        // The outermost pixels of the contents are grips of a window that can be
        // resized, as they are of a native one.
        Content::X11(id) if hit_test(w, x, y) == HitTestResult::Client => Some(id),
        _ => None,
    }).flatten()
}

/// Whether the active window is one of the desktop's own.
pub(super) fn native_active() -> bool {
    enabled() && native::get_active_window().map_or(false, |h| contents(h).is_none())
}

// ── Geometry ─────────────────────────────────────────────────────────────────

const P_BASE_SIZE: u32 = 1 << 8;
const P_WIN_GRAVITY: u32 = 1 << 9;

/// WM_NORMAL_HINTS: 18 words, the flags first and win_gravity last.  All zero if the
/// client has not set them.  The form from before the ICCCM ends after 15 words, and
/// is still valid (XGetWMNormalHints); it has no base size and no gravity.
fn size_hints(w: &WindowData) -> [u32; 18] {
    let mut hints = [0; 18];
    if let Some((_, 32, v)) = w.properties.get(atoms::ATOM_WM_NORMAL_HINTS).filter(|(_, _, v)| v.len() >= 60) {
        for (h, word) in hints.iter_mut().zip(v.chunks_exact(4)) { *h = r32(word, 0); }
        if v.len() < 72 { hints[0] &= !(P_BASE_SIZE | P_WIN_GRAVITY); }
    }
    hints
}

/// What the size hints say about the width or the height.  The sizes a client
/// prefers are `base` and any number of steps of `inc` more.
#[derive(Clone, Copy)]
struct Axis { base: i32, min: i32, max: i32, inc: i32 }

impl Axis {
    /// The limits for the width and the height.  The client can write anything into
    /// the property, so the values are brought into order.
    fn both(w: &WindowData) -> [Axis; 2] {
        const P_MIN_SIZE: u32 = 1 << 4;
        const P_MAX_SIZE: u32 = 1 << 5;
        const P_RESIZE_INC: u32 = 1 << 6;
        let hints = size_hints(w);
        [0, 1].map(|axis| {
            let word = |flag: u32, i: usize| (hints[0] & flag != 0).then_some(hints[i + axis] as i32);
            let (base, min) = (word(P_BASE_SIZE, 15), word(P_MIN_SIZE, 5));
            let inc = word(P_RESIZE_INC, 9).filter(|&i| i > 1);
            // Each of the two stands in for the other (ICCCM 4.1.2.3).
            let base = base.or(min).unwrap_or(0).max(0).min(SIZE_MAX);
            let mut least = min.unwrap_or(base).max(1).min(SIZE_MAX);
            // Steps are counted from the base size up.
            if inc.is_some() { least = least.max(base); }
            let max = word(P_MAX_SIZE, 7).filter(|&m| m > 0).unwrap_or(SIZE_MAX);
            Axis { base, min: least, max: max.min(SIZE_MAX).max(least), inc: inc.unwrap_or(1).min(SIZE_MAX) }
        })
    }

    /// The largest size up to `want` that the client prefers, or else the smallest
    /// one there is.
    fn fit(self, want: i32) -> i32 {
        let want = want.max(self.min).min(self.max);
        let size = want - (want - self.base).rem_euclid(self.inc);
        if size >= self.min { size } else if size + self.inc <= self.max { size + self.inc } else { self.min }
    }
}

/// What a frame adds to the contents: to the left, to the right and below, and
/// above.
type Border = (i32, i32);
const DECORATED: Border = (SIDE, TOP);
const BARE: Border = (0, 0);

/// The border a window has now, or gets when it is mapped.
fn border(w: &WindowData) -> Border {
    let bare = w.frame.as_ref().and_then(|l| native::with_window(l.handle, |f| !f.style.has_title_bar));
    border_if(bare.unwrap_or_else(|| ewmh::draws_title_bar(w)))
}

fn border_if(bare: bool) -> Border { if bare { BARE } else { DECORATED } }

/// How far a window's reference point lies right of and below the corner of its
/// frame.  The gravity says which point of the window keeps its place when the
/// frame goes around it: a corner, the middle of an edge, the centre, or with
/// StaticGravity the contents themselves.
fn reference(w: &WindowData, (side, top): Border) -> (i32, i32) {
    const STATIC: u32 = 10;
    let hints = size_hints(w);
    let gravity = if hints[0] & P_WIN_GRAVITY != 0 { hints[17] } else { 1 };
    match gravity {
        STATIC => (side, top),
        1..=9 => ((gravity as i32 - 1) % 3 * side, (gravity as i32 - 1) / 3 * (top + side) / 2),
        _ => (0, 0),
    }
}

/// Where the contents go when the reference point is to be at `x`, `y`.
fn contents_at(w: &WindowData, x: i32, y: i32) -> (i16, i16) {
    let (dx, dy) = reference(w, border(w));
    reachable(border(w), w.width, x - dx, y - dy)
}

/// A coordinate as the protocol can say it.
fn coordinate(v: i32) -> i16 { v.max(i16::MIN as i32).min(i16::MAX as i32) as i16 }

/// The least and the greatest y of a frame whose title bar is in reach.
fn rows() -> (i32, i32) {
    let (_, y, _, height) = interaction::work_area();
    (y, y + height as i32 - TOP)
}

/// Where the contents go when the corner of the frame is to be at `x`, `y`, but
/// so that the user can always get hold of the title bar.
fn reachable((side, above): Border, width: u16, x: i32, y: i32) -> (i16, i16) {
    let ((top, bottom), outer) = (rows(), width as i32 + 2 * side);
    let x = x.min(desktop::screen_size().0 as i32 - REACH).max((REACH - outer).min(0));
    // Of a very wide window more than that stays on the screen: the protocol has no
    // number for a place further left.
    (coordinate(x + side), coordinate(y.min(bottom).max(top) + above))
}

/// The size of the contents of a frame of this size.
fn inner((side, top): Border, width: i32, height: i32) -> (i32, i32) { (width - 2 * side, height - top - side) }

/// The size of the contents when the frame fills the work area.
fn full_size(border: Border) -> (i32, i32) {
    let (_, _, width, height) = interaction::work_area();
    inner(border, width as i32, height as i32)
}

fn state(h: WindowHandle) -> WindowState { native::with_window(h, |f| f.state).unwrap_or(WindowState::Normal) }

/// Let the frame offer what the size hints allow: resizing if there is more than one
/// size, and maximizing if one of them fills the work area.
fn fit_style(w: &WindowData, h: WindowHandle) {
    let Some(link) = &w.frame else { return };
    let ([width, height], full) = (Axis::both(w), full_size(border_if(link.bare)));
    let resizable = width.min < width.max || height.min < height.max;
    let has = |a: Axis, size: i32| (a.min..=a.max).contains(&size);
    let can_fill = resizable && has(width, full.0) && has(height, full.1);
    let changed = native::with_window_mut(h, |f| {
        let new = (resizable, can_fill || link.max);
        core::mem::replace(&mut f.style.resizable, new.0) != new.0
            | (core::mem::replace(&mut f.style.has_maximize_button, new.1) != new.1)
            | fit_buttons(f)
    });
    if changed == Some(true) { damage_decorations(h); }
}

/// A narrow window has no minimize button, because the user needs some of its title bar
/// to move it.  Its button in the taskbar minimizes it too.  Returns whether that changed.
fn fit_buttons(f: &mut native::Window) -> bool {
    let others = 1 + f.style.has_maximize_button as i32;
    let room = f.width as i32 >= (others + 1) * decorator::BUTTON_WIDTH as i32 + 2 * SIDE + REACH;
    core::mem::replace(&mut f.style.has_minimize_button, room) != room
}

fn outer(w: &WindowData) -> (i32, i32, i32, i32) {
    let (side, top) = border(w);
    (w.x as i32 - side, w.y as i32 - top, w.width as i32 + 2 * side, w.height as i32 + top + side)
}

fn damage(r: (i32, i32, i32, i32)) { damage_rect(r.0, r.1, r.2, r.3); }

fn rect_of(h: WindowHandle) -> Option<(i32, i32, i32, i32)> {
    native::get_window_rect(h).map(|(x, y, w, h)| (x, y, w as i32, h as i32))
}

/// Owe a repaint of the parts of a window that show whether it is active.
fn damage_decorations(h: WindowHandle) {
    let Some((x, y, w, h)) = rect_of(h) else { return };
    damage((x, y, w, TOP));
    damage((x, y + h - SIDE, w, SIDE));
    damage((x, y, SIDE, h));
    damage((x + w - SIDE, y, SIDE, h));
}

/// Put the frame around the X window as it is now.
fn fit_frame(srv: &Server, id: u32) {
    let Some(w) = draw::window(srv, id) else { return };
    let Some(link) = &w.frame else { return };
    let (old, new) = (rect_of(link.handle), outer(w));
    if old == Some(new) { return; }
    if let Some(old) = old { damage(old); }
    damage(new);
    native::with_window_mut(link.handle, |f| {
        (f.x, f.y, f.width, f.height) = (new.0, new.1, new.2 as u32, new.3 as u32);
        f.recompute_client_area();
        fit_buttons(f);
    });
}

/// Give a framed window another place and size, those of its frame.  Returns false,
/// and changes nothing, if there is no memory for that.
fn place(srv: &mut Server, id: u32, (x, y, width, height): (i32, i32, i32, i32), must: bool) -> bool {
    let Some(w) = draw::window_mut(srv, id) else { return false };
    let (side, top) = border(w);
    let at = (coordinate(x + side), coordinate(y + top));
    let (width, height) = inner((side, top), width, height);
    if (w.width as i32, w.height as i32) == (width, height) {
        (w.x, w.y) = at;
        draw::moved(srv);
        tell_position(srv, id);
    } else {
        if !draw::reshape(srv, id, at, (width as u16, height as u16), must) {
            log_refused(id, (width, height));
            return false;
        }
        let Some(link) = draw::window_mut(srv, id).and_then(|w| w.frame.as_mut()) else { return false };
        link.told = at;
    }
    fit_frame(srv, id);
    true
}

/// Say in the log that a window keeps its size because there is no memory for the
/// pixels of another one.  A drag asks again and again: at most one line a second.
fn log_refused(id: u32, (width, height): (i32, i32)) {
    static LAST: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    let (now, last) = (crate::arch::x86_64::irq::get_ticks(), LAST.load(Ordering::Relaxed));
    if last != 0 && now.wrapping_sub(last) < crate::arch::x86_64::irq::TICK_HZ { return; }
    LAST.store(now.max(1), Ordering::Relaxed);
    crate::serial_println!("[XWM] frame {:#x}: no memory for {}x{}", id, width, height);
}

/// Tell a client that its window was moved and not resized: the event the
/// protocol asks for, then the synthetic one the ICCCM promises (4.1.5).  Both
/// carry the position on the root, which is also that in the parent.
fn tell_position(srv: &mut Server, id: u32) {
    let Some(w) = draw::window_mut(srv, id) else { return };
    let at = (w.x, w.y);
    if let Some(l) = &mut w.frame { (l.told, l.tick) = (at, crate::arch::x86_64::irq::get_ticks()); }
    tell_real(srv, id);
    tell_synthetic(srv, id);
}

fn tell_real(srv: &Server, id: u32) { tell(srv, id, 0); }

/// As from SendEvent.
fn tell_synthetic(srv: &Server, id: u32) { tell(srv, id, 0x80); }

fn tell(srv: &Server, id: u32, flag: u8) {
    let Some(w) = draw::window(srv, id) else { return };
    if w.event_mask & proto::EVENT_MASK_STRUCTURE_NOTIFY == 0 { return; }
    let mut ev = event::encode_configure_notify(0, id, w.x, w.y, w.width, w.height, w.border_width);
    ev[0] |= flag;
    draw::notify_owner(srv, id, ev);
}

fn log(srv: &Server, id: u32) {
    if let Some(w) = draw::window(srv, id) {
        crate::serial_println!("[XWM] frame {:#x} content={},{} {}x{}", id, w.x, w.y, w.width, w.height);
    }
}

// ── Coming and going ─────────────────────────────────────────────────────────

/// Give a window that is about to be mapped its frame, if it gets one: children
/// of other windows, menus and tooltips (override-redirect) and InputOnly
/// windows do not.  The client hears of its new position before MapNotify.
///
/// Returns false if the window is not to be mapped now, because its client wants it
/// minimized at first.  That counts only for a window without a frame: mapping one that
/// is minimized brings it back (ICCCM 4.1.4).
pub(super) fn manage(srv: &mut Server, id: u32) -> bool {
    if !enabled() { return true; }
    let Some(w) = draw::window_mut(srv, id) else { return true };
    if let Some(h) = w.frame.as_ref().map(|l| l.handle) {
        wake(srv, h);
        return true;
    }
    if w.parent != ROOT || w.override_redirect || w.class == INPUT_ONLY { return true; }
    let asked = (w.x, w.y);
    (w.x, w.y) = contents_at(w, asked.0 as i32, asked.1 as i32);
    let told = shrink(srv, id);
    let Some(w) = draw::window_mut(srv, id) else { return true };
    let (at, bare, (x, y, width, height)) = ((w.x, w.y), border(w) == BARE, outer(w));
    let handle = native::create_frame(&title(w), x, y, width as u32, height as u32, id);
    queue::create_queue(handle);
    w.frame = Some(Link { handle, max: false, bare, told: at, tick: 0, sized: 0, moved: false });
    dress(handle, !bare);
    fit_style(w, handle);
    sync_stack(srv);
    if at != asked && !told { tell_position(srv, id); }
    // What the client has written there is what it wants at first.
    let Some(w) = draw::window(srv, id) else { return true };
    let (first, hidden) = (ewmh::first_state(w), ewmh::starts_minimized(w));
    native::with_window_mut(handle, |f| f.minimized = hidden);
    if first != (false, false) {
        change_state(srv, id, first);
        if let Some(w) = draw::window_mut(srv, id) { w.ensure_pixels(); }
    }
    show_state(srv, id);
    damage((x, y, width, height));
    log(srv, id);
    !hidden
}

/// Make a window that is about to be mapped fit into the work area, if it can be
/// resized.  Returns whether it got another size, which its client has then been
/// told together with the position.
fn shrink(srv: &mut Server, id: u32) -> bool {
    let Some(w) = draw::window_mut(srv, id) else { return false };
    let ((side, top), [width, height]) = (border(w), Axis::both(w));
    let full = full_size((side, top));
    let fit = |a: Axis, size: i32, full: i32|
        if size > full && a.min < a.max { a.fit(full).min(size) } else { size };
    let old = (w.width as i32, w.height as i32);
    // Without a border and as large as the screen: that is what programs do that go
    // fullscreen without asking for the state.  Alt+F11 is for them, too.
    if (side, top) == BARE && (old.0 as u32, old.1 as u32) == desktop::screen_size() { return false; }
    let new = (fit(width, old.0, full.0), fit(height, old.1, full.1));
    if new == old { return false; }
    // Where it was too large it starts at the edge of the work area.
    let at = (if new.0 == old.0 { w.x } else { side as i16 }, if new.1 == old.1 { w.y } else { top as i16 });
    if !draw::reshape(srv, id, at, (new.0 as u16, new.1 as u16), false) { return false; }
    // It may have been too large to have a surface before it is seen.
    if let Some(w) = draw::window_mut(srv, id) { w.ensure_pixels(); }
    true
}

/// Take the frame away from a window that is unmapped or destroyed, or that stays on
/// the screen without one (`stays`).  The window goes back to its reference point, so
/// that it does not creep when it is mapped again, and from maximized or fullscreen to
/// the size it had before.  Its client hears of the size: the protocol has a ConfigureNotify for
/// every such change, whether the window is mapped or not.
///
/// The contents of a window that goes are lost anyway, so it needs no memory for the
/// size.  One that stays needs some, and keeps the size it has if there is none; if it
/// is minimized it comes back, as there would be no other way to get at it.
pub(super) fn unmanage(srv: &mut Server, id: u32, stays: bool) {
    if let Some(h) = frame_of(srv, id).filter(|_| stays) { bring_back(srv, h); }
    let Some(w) = draw::window_mut(srv, id) else { return };
    let (x, y, ..) = outer(w);
    let Some(link) = w.frame.take() else { return };
    let edge = border_if(link.bare);
    let (dx, dy) = reference(w, edge);
    if let Some(r) = rect_of(link.handle) { damage(r); }
    let to = (coordinate(x + dx), coordinate(y + dy));
    let back = native::with_window(link.handle, |f| f.restore).flatten().map(|(x, y, width, height)| {
        let (width, height) = inner(edge, width as i32, height as i32);
        ((coordinate(x + dx), coordinate(y + dy)), (width as u16, height as u16))
    });
    match back {
        Some((at, size)) if !stays => {
            w.drop_surface();
            ((w.x, w.y), (w.width, w.height)) = (at, size);
            tell_real(srv, id);
        }
        Some((at, size)) if draw::reshape(srv, id, at, size, false) => {}
        _ => if let Some(w) = draw::window_mut(srv, id) { (w.x, w.y) = to; },
    }
    native::destroy_window(link.handle);
    queue::destroy_queue(link.handle);
    if stays { ewmh::retract(srv, id, atoms::ATOM_WM_STATE); }
    else { ewmh::publish(srv, id, atoms::ATOM_WM_STATE, atoms::ATOM_WM_STATE, &[WITHDRAWN, 0]); }
    for name in [atoms::ATOM_NET_FRAME_EXTENTS, atoms::ATOM_NET_WM_STATE] { ewmh::retract(srv, id, name); }
}

/// WM_STATE (ICCCM 4.1.3.1).
const WITHDRAWN: u32 = 0;
const NORMAL: u32 = 1;
/// What users call minimized.
pub(super) const ICONIC: u32 = 3;

/// Say in the properties of a framed window what state it is in.
fn show_state(srv: &mut Server, id: u32) {
    let Some(w) = draw::window(srv, id) else { return };
    let ((side, top), Some(now)) = (border(w), shown_state(w)) else { return };
    let (side, top) = (side as u32, top as u32);
    let hidden = frame_of(srv, id).map_or(false, minimized);
    ewmh::publish(srv, id, atoms::ATOM_WM_STATE, atoms::ATOM_WM_STATE, &[if hidden { ICONIC } else { NORMAL }, 0]); // no icon window
    ewmh::publish(srv, id, atoms::ATOM_NET_FRAME_EXTENTS, atoms::ATOM_CARDINAL, &[side, side, top, side]);
    ewmh::publish_state(srv, id, now, hidden);
}

/// Destroy a native window.  With frames, another one may have to become active.
pub fn close_native(h: WindowHandle) {
    let srv = &mut *SERVER.lock();
    native::destroy_window(h);
    if enabled() { input::windows_changed_locked(srv); }
}

// ── Stacking order and active window ─────────────────────────────────────────

/// Number the children of the root anew: the framed ones as their frames are
/// stacked, and the others, which are menus and the like, above them all.
pub(super) fn sync_stack(srv: &mut Server) {
    if !enabled() { return; }
    let framed: Vec<u32> = zorder::get_z_order().into_iter().filter_map(contents).collect();
    let others: Vec<u32> = draw::root_children(srv).into_iter()
        .filter(|&id| frame_of(srv, id).is_none()).collect();
    for id in framed.into_iter().chain(others) {
        if let Some(w) = draw::window_mut(srv, id) { w.stack = draw::next_stack(); }
    }
}

/// Put a window above all others but the pop-ups.  X clients are sent no Expose:
/// every window keeps its pixels while it is covered.
fn raise(srv: &mut Server, h: WindowHandle) {
    if zorder::get_z_order().last() == Some(&h) { return; }
    zorder::bring_to_front(h);
    if contents(h).is_some() { sync_stack(srv); }
    if let Some(r) = rect_of(h) { damage(r); }
}

fn set_active(srv: &mut Server, h: WindowHandle) {
    let before = native::get_active_window();
    if before == Some(h) { return; }
    native::set_active_window(h);
    if let Some(b) = before { damage_decorations(b); }
    damage_decorations(h);
    show_active(srv);
}

/// Say on the root which X window is the active one, if one is.
pub(super) fn show_active(srv: &mut Server) {
    if !enabled() { return; }
    let id = native::get_active_window().and_then(contents).unwrap_or(0);
    ewmh::publish(srv, ROOT, atoms::ATOM_NET_ACTIVE_WINDOW, atoms::ATOM_WINDOW, &[id]);
}

/// Make a window the active one and raise it, and bring it back if it is minimized.
/// Everything that does so goes through here.  The X focus follows, but stays where it
/// is inside the window.  The taskbar is raised and does not become active.
pub fn activate(h: WindowHandle) {
    let takes = native::with_window(h, |w| !w.style.no_activate).unwrap_or(true);
    if !enabled() {
        native::with_window_mut(h, |w| w.minimized = false);
        if takes { native::set_active_window(h); }
        zorder::bring_to_front(h);
        return;
    }
    let srv = &mut *SERVER.lock();
    // The window may have gone since the caller found it.
    if native::get_window_rect(h).is_none() { return; }
    if takes { make_active(srv, h, input::server_time()); } else { raise(srv, h); }
}

fn make_active(srv: &mut Server, h: WindowHandle, time: u32) {
    bring_back(srv, h);
    raise(srv, h);
    set_active(srv, h);
    input::follow_active(srv, contents(h), time);
}

/// A client asks for that, because of something at `time`.
pub(super) fn bring_up(srv: &mut Server, id: u32, time: u32) {
    if let Some(h) = frame_of(srv, id) { make_active(srv, h, time); }
}

/// The X server is about to give the focus to a top-level the user or the client
/// brought forward.  Returns false if it has no frame.
pub(super) fn bring_forward(srv: &mut Server, id: u32) -> bool {
    let Some(h) = frame_of(srv, id) else { return false };
    raise(srv, h);
    set_active(srv, h);
    true
}

/// A client has moved the focus into the top-level `id`, which does not raise it.
pub(super) fn focus_moved(srv: &mut Server, id: u32) {
    if let Some(h) = frame_of(srv, id) { set_active(srv, h); }
}

/// If the active window has gone, make the next visible one active and say where
/// the X focus goes: to a framed window, or to none (`Some(None)`).
pub(super) fn successor(srv: &mut Server, viewable: impl Fn(u32) -> bool) -> Option<Option<u32>> {
    if !enabled() || native::get_active_window().is_some() { return None; }
    let next = zorder::get_z_order().into_iter().rev().find(|&h| {
        // The taskbar has no title bar.
        let x = contents(h);
        native::with_window(h, |w| w.shown() && (w.style.has_title_bar || x.is_some())) == Some(true)
            && x.map_or(true, &viewable)
    });
    let Some(next) = next else { show_active(srv); return None };
    set_active(srv, next);
    Some(contents(next))
}

// ── Minimizing ───────────────────────────────────────────────────────────────

/// The user minimizes a window.
pub fn minimize(h: WindowHandle) {
    #[cfg(feature = "test-mode")]
    crate::gui::interaction::test_meanwhile(h);
    hide(&mut *SERVER.lock(), h);
}

/// A click on the button of a window in the taskbar: the active window is minimized,
/// and any other one becomes active, whether it is minimized or not.
pub fn taskbar_clicked(h: WindowHandle) {
    #[cfg(feature = "test-mode")]
    crate::gui::interaction::test_meanwhile(h);
    let srv = &mut *SERVER.lock();
    // It may have gone since the taskbar was drawn.
    if native::get_window_rect(h).is_none() { return; }
    if native::get_active_window() == Some(h) { hide(srv, h) } else { make_active(srv, h, input::server_time()) }
}

/// A client wants a window minimized (WM_CHANGE_STATE).
pub(super) fn iconify(srv: &mut Server, id: u32) {
    if let Some(h) = frame_of(srv, id) { hide(srv, h); }
}

/// Minimize a window, unless it is that or has gone.  The topmost of those that are
/// still shown becomes active in its place.  A client is told as if it had unmapped
/// the window, and grabs in it end likewise.
fn hide(srv: &mut Server, h: WindowHandle) {
    if native::with_window_mut(h, |f| core::mem::replace(&mut f.minimized, true)) != Some(false) { return; }
    if let Some(r) = rect_of(h) { damage(r); }
    native::clear_active_window(h);
    // After it is marked, so that none can begin any more (see `interaction::begin`).
    if let Some(id) = contents(h) {
        if srv.asked.map_or(false, |a| a.0 == id) { srv.asked = None; }
        end_drag(srv, id);
        draw::set_mapped(srv, id, false);
        show_state(srv, id);
        crate::serial_println!("[XWM] frame {:#x} minimized", id);
    } else {
        interaction::forget(h);
    }
    input::windows_changed_locked(srv);
}

/// A window is no longer minimized; its contents are still to be mapped.  Returns
/// false if it was not.
fn wake(srv: &mut Server, h: WindowHandle) -> bool {
    if native::with_window_mut(h, |f| core::mem::replace(&mut f.minimized, false)) != Some(true) { return false; }
    if let Some(r) = rect_of(h) { damage(r); }
    if let Some(id) = contents(h) {
        draw::discard_contents(srv, id);
        show_state(srv, id);
        log(srv, id);
    }
    true
}

/// Show a minimized window again, in the state and the place it has.  The caller lets
/// the input know.
fn bring_back(srv: &mut Server, h: WindowHandle) {
    if !wake(srv, h) { return; }
    if let Some(id) = contents(h) { draw::set_mapped(srv, id, true); }
}

// ── Requests of the client ───────────────────────────────────────────────────

/// ConfigureWindow asks for a framed window of this size, and perhaps for a
/// position: it is that of the reference point, as when the window was mapped.
/// Returns what it gets, as the position of the contents and the size.  The position
/// can be another one than now without a request for it, because a window that gets
/// narrower may end off the screen.  While the window is maximized or fullscreen it
/// keeps both.
pub(super) fn requested(srv: &Server, id: u32, x: Option<i16>, y: Option<i16>, size: (u16, u16))
    -> Option<((i16, i16), (u16, u16))> {
    let w = draw::window(srv, id)?;
    if state(w.frame.as_ref()?.handle) != WindowState::Normal { return Some(((w.x, w.y), (w.width, w.height))); }
    let ((dx, dy), now) = (reference(w, border(w)), outer(w));
    Some((reachable(border(w), size.0, x.map_or(now.0, |x| x as i32 - dx), y.map_or(now.1, |y| y as i32 - dy)), size))
}

/// ConfigureWindow has changed the place of child `id` of the root among its
/// siblings, or asked for `top`.  Returns whether a frame was raised.
pub(super) fn restacked(srv: &mut Server, id: u32, top: bool) -> bool {
    if !enabled() { return false; }
    let mut raised = false;
    if let Some(h) = frame_of(srv, id) {
        let order: Vec<WindowHandle> = draw::root_children(srv).into_iter()
            .filter_map(|c| frame_of(srv, c)).collect();
        if top {
            raised = zorder::get_z_order().last() != Some(&h);
            raise(srv, h);
        } else {
            match order.iter().position(|&o| o == h) {
                Some(0) | None => zorder::send_to_back(h),
                Some(i) => zorder::insert_after(h, order[i - 1]),
            }
        }
        if let Some(r) = rect_of(h) { damage(r); }
    }
    sync_stack(srv);
    raised
}

/// ConfigureWindow has been carried out: the frame follows.  `resized` says that the
/// size or the border width changed.  If not, the ICCCM (4.1.5) promises a synthetic
/// ConfigureNotify: after a move, after a change of the stacking order alone, and
/// when nothing was changed.  It comes after the real one, if there was one.
pub(super) fn configured(srv: &mut Server, id: u32, resized: bool) {
    let Some(w) = draw::window_mut(srv, id) else { return };
    let at = (w.x, w.y);
    let Some(link) = &mut w.frame else { return };
    link.told = at;
    if !resized { tell_synthetic(srv, id); }
    fit_frame(srv, id);
}

// ── Acts of the user ─────────────────────────────────────────────────────────

/// Move a frame to `x`, `y` for a drag with the pointer at `pointer`; `last` at
/// its end.  The windows beneath are not told: they have all their pixels.
pub fn move_frame(h: WindowHandle, x: i32, y: i32, pointer: (i32, i32), last: bool) {
    let Some(id) = contents(h) else { return };
    let srv = &mut *SERVER.lock();
    let Some(w) = draw::window_mut(srv, id) else { return };
    let to = reachable(border(w), w.width, x, y);
    // Another CPU may have maximized or minimized it since the drag was looked up.
    let Some(link) = w.frame.as_mut().filter(|l| l.handle == h && adjustable(h)) else { return };
    link.moved |= (w.x, w.y) != to;
    let due = crate::arch::x86_64::irq::get_ticks().wrapping_sub(link.tick) >= TELL_TICKS;
    let tell = link.told != to && (last || due);
    let ended = last && core::mem::take(&mut link.moved);
    let changed = (w.x, w.y) != to;
    (w.x, w.y) = to;
    if changed {
        fit_frame(srv, id);
        draw::moved(srv);
    }
    if tell { tell_position(srv, id); }
    input::pointer_at(srv, pointer);
    if ended { log(srv, id); }
}

/// A drag has pulled a part of a frame's border by `dx`, `dy`, since when the frame
/// was at `start`; `last` at its end.  The steps between are limited in number.
pub fn resize_frame(h: WindowHandle, part: HitTestResult, start: (i32, i32, i32, i32), (dx, dy): (i32, i32),
                    pointer: (i32, i32), last: bool) {
    let Some(id) = contents(h) else { return };
    let srv = &mut *SERVER.lock();
    let Some(w) = draw::window_mut(srv, id) else { return };
    let ([width, height], now, edge) = (Axis::both(w), outer(w), border(w));
    let Some(link) = w.frame.as_mut().filter(|l| l.handle == h && adjustable(h)) else { return };
    let ticks = crate::arch::x86_64::irq::get_ticks();
    if last || ticks.wrapping_sub(link.sized) >= RESIZE_TICKS {
        let ((ex, ey), (top, bottom)) = (interaction::edges(part), rows());
        // Where nothing is pulled the client may have made a change in the meantime.
        let start = (if ex == 0 { now.0 } else { start.0 }, if ey == 0 { now.1 } else { start.1 },
            if ex == 0 { now.2 } else { start.2 }, if ey == 0 { now.3 } else { start.3 });
        let (end_x, end_y) = (start.0 + start.2, start.1 + start.3);
        // The size at which the pulled edge would take the title bar out of reach.
        let least = inner(edge, if ex < 0 { end_x - (desktop::screen_size().0 as i32 - REACH) } else { REACH - start.0 },
            if ey < 0 { end_y - bottom } else { 0 });
        let most = if ey < 0 { inner(edge, 0, end_y - top).1 } else { SIZE_MAX };
        // Room for the buttons, unless the client has made its window smaller.
        let (room, was) = (inner(edge, interaction::MIN_WIDTH as i32, interaction::MIN_HEIGHT as i32), inner(edge, start.2, start.3));
        let fit = |a: Axis, want: i32, least: i32, most: i32| {
            let max = a.max.min(most);
            Axis { min: a.min.max(least).min(max), max, ..a }.fit(want)
        };
        let to = interaction::resized(part, start, (dx, dy), |w, h| {
            let want = inner(edge, w, h);
            let (w, h) = (fit(width, want.0, least.0.max(room.0.min(was.0)), SIZE_MAX),
                fit(height, want.1, least.1.max(room.1.min(was.1)), most));
            (w + 2 * edge.0, h + edge.1 + edge.0)
        });
        // A client whose window is larger than its own maximum can still get there.
        let stays = reachable(edge, inner(edge, to.2, 0).0 as u16, to.0, to.1) == (coordinate(to.0 + edge.0), coordinate(to.1 + edge.1));
        if to != now && stays {
            (link.sized, link.moved) = (ticks, true);
            place(srv, id, to, false);
        }
    }
    let ended = last && draw::window_mut(srv, id).and_then(|w| w.frame.as_mut())
        .map_or(false, |l| core::mem::take(&mut l.moved));
    input::pointer_at(srv, pointer);
    if ended { log(srv, id); }
}

/// The user wants to leave fullscreen (Alt+F11).  Returns false if there is no window
/// to do that with.  Its client may hang, and hold the keyboard or the pointer.
pub fn leave_fullscreen() -> bool {
    let srv = &mut *SERVER.lock();
    let Some(id) = covering(srv) else { return false };
    input::end_grabs(srv);
    if let Some((max, true)) = draw::window(srv, id).and_then(shown_state) { ask_state(srv, id, (max, false)); }
    // One without a border can be that large in the state normal, too: it gets the work
    // area.  Its size hints do not count, as they do not for fullscreen.
    if draw::window(srv, id).map_or(false, covers) {
        let (x, y, width, height) = interaction::work_area();
        end_drag(srv, id);
        place(srv, id, (x, y, width as i32, height as i32), true);
        input::windows_changed_locked(srv);
        log(srv, id);
    }
    true
}

/// The framed window that covers the screen: the active one if it does, or else the
/// topmost.  Another window may have become active on its own, and while a client that
/// hangs holds the pointer, no click makes the one that covers the screen active again.
///
/// Input that a client has grabbed stays with it, unless it has a covering window
/// itself, which must not be above the one that is chosen.  And there is none to choose
/// beneath a window without a frame that covers the screen: the user cannot see it.
fn covering(srv: &Server) -> Option<u32> {
    let hidden = draw::root_children(srv).into_iter().filter_map(|id| draw::window(srv, id))
        .any(|w| w.mapped && w.frame.is_none() && w.class != INPUT_ONLY && fills(with_x_border(w)));
    if hidden { return None; }
    let all: Vec<u32> = zorder::get_z_order().into_iter().rev()
        .filter(|&h| native::with_window(h, |f| f.shown()).unwrap_or(false))
        .filter_map(contents)
        .filter(|&id| draw::window(srv, id).map_or(false, covers))
        .collect();
    let free = |id: u32| all.iter().position(|&o| o == id)
        .map_or(false, |at| input::grabs_belong_to(srv, &all[at..]));
    native::get_active_window().and_then(contents).into_iter().chain(all.iter().copied()).find(|&id| free(id))
}

/// Whether the contents of a framed window hide all of the screen.  A title bar or a
/// border stays in reach, so such a window has none.
fn covers(w: &WindowData) -> bool {
    border(w) == BARE && fills(outer(w))
}

/// The rectangle of a top-level without a frame.
fn with_x_border(w: &WindowData) -> (i32, i32, i32, i32) {
    let twice = 2 * w.border_width as i32;
    (w.x as i32, w.y as i32, w.width as i32 + twice, w.height as i32 + twice)
}

fn fills((x, y, width, height): (i32, i32, i32, i32)) -> bool {
    let (sw, sh) = desktop::screen_size();
    x <= 0 && y <= 0 && x + width >= sw as i32 && y + height >= sh as i32
}

/// Maximize a window, or give it back exactly the place and size it had.
pub fn toggle_maximize(h: WindowHandle) {
    let Some(id) = contents(h) else { return };
    let srv = &mut *SERVER.lock();
    let Some((max, full)) = draw::window(srv, id).filter(|w| w.frame.as_ref().map_or(false, |l| l.handle == h))
        .and_then(shown_state) else { return };
    ask_state(srv, id, (!max, full));
}

/// Whether a framed window is maximized, or will be after fullscreen, and whether it
/// is fullscreen.
pub(super) fn shown_state(w: &WindowData) -> Option<(bool, bool)> {
    w.frame.as_ref().map(|l| (l.max, state(l.handle) == WindowState::Fullscreen))
}

/// The user or a client wants a window (maximized, fullscreen) or not.  One that
/// becomes fullscreen covers all others, the taskbar too, and gets the focus.  A
/// minimized one stays that, and is in the new state when it comes back.
pub(super) fn ask_state(srv: &mut Server, id: u32, want: (bool, bool)) {
    let Some(was) = draw::window(srv, id).and_then(shown_state) else { return };
    if !change_state(srv, id, want) { return; }
    show_state(srv, id);
    if let Some(h) = frame_of(srv, id).filter(|&h| want.1 && !was.1 && !minimized(h)) { make_active(srv, h, input::user_time(srv)); }
    input::windows_changed_locked(srv);
    log(srv, id);
}

/// Give a framed window another state.  From fullscreen it goes back to maximized if
/// it was that, and from there to the place and size it had at first.  Returns false,
/// and changes nothing, if it has that state, if its size hints do not let it fill the
/// work area, or if there is no memory for the new size.  Leaving fullscreen does not
/// fail for that: such a window has nothing else by which the user could get rid of it.
fn change_state(srv: &mut Server, id: u32, (max, full): (bool, bool)) -> bool {
    let Some(w) = draw::window(srv, id) else { return false };
    let (Some(link), Some(was), now) = (&w.frame, shown_state(w), outer(w)) else { return false };
    let (h, bare) = (link.handle, link.bare);
    let Some((back, can_fill)) = native::with_window(h, |f| (f.restore, f.style.has_maximize_button)) else { return false };
    let max = max && (was.0 || can_fill);
    if was == (max, full) { return false; }
    let normal = back.unwrap_or((now.0, now.1, now.2 as u32, now.3 as u32));
    let (width, height) = desktop::screen_size();
    let to = if full { (0, 0, width, height) } else if max { interaction::work_area() } else { normal };
    end_drag(srv, id);
    dress(h, !full && !bare);
    if !place(srv, id, (to.0, to.1, to.2 as i32, to.3 as i32), was.1 && !full) {
        dress(h, !was.1 && !bare);
        return false;
    }
    native::with_window_mut(h, |f| (f.state, f.restore) = match (max, full) {
        (_, true) => (WindowState::Fullscreen, Some(normal)),
        (true, _) => (WindowState::Maximized, Some(normal)),
        _ => (WindowState::Normal, None),
    });
    if let Some(l) = draw::window_mut(srv, id).and_then(|w| w.frame.as_mut()) { l.max = max; }
    // The button looks different now; and it may have gone, if the hints changed.
    damage_decorations(h);
    if let Some(w) = draw::window(srv, id) { fit_style(w, h); }
    true
}

/// A client that draws its own title bar has begun or ceased to do so.  The contents
/// keep their size, unless they fill the work area, and the reference point stays.
fn redecorate(srv: &mut Server, id: u32) {
    let Some(w) = draw::window(srv, id) else { return };
    let (Some(link), bare) = (&w.frame, ewmh::draws_title_bar(w)) else { return };
    if link.bare == bare { return; }
    let (h, old, new) = (link.handle, border_if(link.bare), border_if(bare));
    let (from, to) = (reference(w, old), reference(w, new));
    let other = |(x, y, width, height): (i32, i32, i32, i32)| {
        let (width, height) = inner(old, width, height);
        let at = reachable(new, width as u16, x + from.0 - to.0, y + from.1 - to.1);
        (at.0 as i32 - new.0, at.1 as i32 - new.1, width + 2 * new.0, height + new.0 + new.1)
    };
    let (now, state) = (outer(w), state(h));
    end_drag(srv, id);
    if state != WindowState::Fullscreen {
        dress(h, !bare);
        let (x, y, width, height) = interaction::work_area();
        let to = if state == WindowState::Normal { other(now) } else { (x, y, width as i32, height as i32) };
        if !place(srv, id, to, false) { return dress(h, bare); }
    }
    native::with_window_mut(h, |f| f.restore = f.restore.map(|(x, y, width, height)| {
        let r = other((x, y, width as i32, height as i32));
        (r.0, r.1, r.2 as u32, r.3 as u32)
    }));
    if let Some(l) = draw::window_mut(srv, id).and_then(|w| w.frame.as_mut()) { l.bare = bare; }
    if let Some(w) = draw::window(srv, id) { fit_style(w, h); }
    show_state(srv, id);
    input::windows_changed_locked(srv);
}

/// Give a frame its border and title bar, or take them away.
fn dress(h: WindowHandle, decorated: bool) {
    let changed = native::with_window_mut(h, |f| {
        if f.style.has_title_bar == decorated { return false; }
        (f.style.has_title_bar, f.style.has_border, f.style.has_close_button) = (decorated, decorated, decorated);
        f.recompute_client_area();
        true
    });
    if let Some(r) = rect_of(h).filter(|_| changed == Some(true)) { damage(r); }
}

/// The input pump has seen `buttons`, of which X has `held`.  If a client has asked to
/// have its window moved or resized with the button that is down, that begins, and the
/// button is no longer X's.  Returns whether it does.
///
/// Decided here because only the pump knows whether the button is still down.  A
/// request that comes after the release starts nothing.
pub fn begin_asked(buttons: u8, held: u8) -> bool {
    if !ewmh::ASKED.swap(false, Ordering::Relaxed) { return false; }
    let srv = &mut *SERVER.lock();
    let Some((id, part)) = srv.asked.take() else { return false };
    if (buttons, held) != (1, 1) { return false; }
    let Some(h) = frame_of(srv, id) else { return false };
    let allowed = native::with_window(h, |f| f.adjustable() && (part.is_none() || f.style.resizable));
    if allowed != Some(true) { return false; }
    let Some((x, y)) = input::take_button(srv, id) else { return false };
    match part {
        None => interaction::begin_drag(h, x, y),
        Some(part) => interaction::begin_resize(h, part, x, y),
    }
    true
}

/// A drag of a window ends where it is, because the window gets another state
/// or its client asks for that.
pub(super) fn end_drag(srv: &mut Server, id: u32) {
    let Some(h) = frame_of(srv, id) else { return };
    if !interaction::forget(h) { return; }
    let Some(w) = draw::window_mut(srv, id) else { return };
    let at = (w.x, w.y);
    let Some(link) = &mut w.frame else { return };
    link.moved = false;
    if link.told != at { tell_position(srv, id); }
}

/// The user wants a window closed: ask its client if it can be asked (ICCCM
/// 4.2.8.1), and otherwise disconnect it.  [`poll`] does the latter, once no CPU
/// is serving the client.
pub fn request_close(h: WindowHandle) {
    #[cfg(feature = "test-mode")]
    crate::gui::interaction::test_meanwhile(h);
    let srv = &mut *SERVER.lock();
    // Looked up only now: the client may just have withdrawn the window, and
    // then there is nothing to close.
    if let Some(id) = contents(h) { close(srv, id); }
}

/// Close a framed window, for the user or for a client that asks for it.
pub(super) fn close(srv: &mut Server, id: u32) {
    let Some(w) = draw::window(srv, id).filter(|w| w.frame.is_some()) else { return };
    let asks = w.properties.get(atoms::ATOM_WM_PROTOCOLS).map_or(false, |(_, format, v)| format == 32
        && v.chunks_exact(4).any(|a| r32(a, 0) == atoms::ATOM_WM_DELETE_WINDOW));
    if asks {
        let data = [atoms::ATOM_WM_DELETE_WINDOW, input::server_time(), 0, 0, 0];
        let mut ev = event::encode_client_message(0, id, atoms::ATOM_WM_PROTOCOLS, data);
        ev[0] |= 0x80;
        draw::notify_owner(srv, id, ev);
    } else if let Some(c) = srv.clients.iter_mut().flatten().find(|c| c.owns_id(id)) {
        crate::serial_println!("[XWM] close {:#x}: its client cannot be asked, disconnecting it", id);
        c.closing = true;
    }
}

// ── Titles ───────────────────────────────────────────────────────────────────

/// The title of a window: _NET_WM_NAME (EWMH), else WM_NAME.
fn title(w: &WindowData) -> String {
    let name = |atom: u32| w.properties.get(atom).filter(|(_, format, v)| *format == 8 && !v.is_empty());
    let text = match name(atoms::ATOM_NET_WM_NAME).or_else(|| name(atoms::ATOM_WM_NAME)) {
        Some((type_, _, v)) if type_ == atoms::ATOM_UTF8_STRING =>
            printable(String::from_utf8_lossy(&v[..v.len().min(4 * TITLE_CHARS)]).chars()),
        // STRING is Latin-1, whose codes are those of the first 256 characters.
        Some((_, _, v)) => printable(v.iter().map(|&b| b as char)),
        None => String::new(),
    };
    if text.is_empty() { String::from("Untitled") } else { text }
}

/// Text in the characters the desktop's font has.
fn printable(text: impl Iterator<Item = char>) -> String {
    text.filter(|c| !c.is_control()).take(TITLE_CHARS).map(|c| match c {
        ' '..='~' => c,
        '\u{a0}' => ' ',
        '\u{2010}'..='\u{2015}' | '\u{2212}' => '-',
        '\u{2018}'..='\u{201b}' => '\'',
        '\u{201c}'..='\u{201f}' => '"',
        _ => '?',
    }).collect()
}

/// A property of a window was set or deleted.
pub(super) fn property_changed(srv: &mut Server, id: u32, name: u32) {
    if name == atoms::ATOM_MOTIF_WM_HINTS { return redecorate(srv, id); }
    let Some(w) = draw::window(srv, id) else { return };
    let Some(link) = &w.frame else { return };
    if name == atoms::ATOM_WM_NORMAL_HINTS { return fit_style(w, link.handle); }
    if name != atoms::ATOM_WM_NAME && name != atoms::ATOM_NET_WM_NAME { return; }
    let new = title(w);
    if native::with_window(link.handle, |f| f.title == new) != Some(false) { return; }
    native::set_window_title(link.handle, &new);
    let (x, y, width, _) = outer(w);
    damage((x, y, width, TOP));
}

// ── Painting ─────────────────────────────────────────────────────────────────

/// The X windows while one frame is painted.  They, their frames and the
/// stacking order cannot change as long as this exists.  Taken by the compositor
/// with its own lock held.
pub struct Scene { srv: spin::MutexGuard<'static, Server>, shown: Vec<draw::Shown> }

/// `None` if framing is off: X windows are then painted above all others.
pub fn scene() -> Option<Scene> {
    if !enabled() { return None; }
    let srv = SERVER.lock();
    let shown = draw::shown(&srv);
    Some(Scene { srv, shown })
}

impl Scene {
    /// Paint the X window `id` with its inferiors, or with `None` all the
    /// top-levels that have no frame.
    pub fn paint(&self, id: Option<u32>, backbuffer: &mut [u32], (width, height): (u32, u32),
                 region: (u32, u32, u32, u32)) {
        let mut wanted = false;
        for s in &self.shown {
            if s.level == 0 {
                wanted = id.map_or_else(|| frame_of(&self.srv, s.id).is_none(), |id| id == s.id);
            }
            if wanted {
                blit(&self.srv, core::slice::from_ref(s), backbuffer, width, width, height, &[region]);
            }
        }
    }
}

// ── Test support ─────────────────────────────────────────────────────────────

/// The frame of an X window.
#[cfg(feature = "test-mode")]
pub fn test_frame(id: u32) -> Option<WindowHandle> { frame_of(&SERVER.lock(), id) }

/// Take the frame from its X window, as when the client withdraws that.
#[cfg(feature = "test-mode")]
pub fn test_unmanage(h: WindowHandle) {
    let srv = &mut *SERVER.lock();
    if let Some(id) = contents(h) { unmanage(srv, id, true); }
}

/// Pretend that another CPU is serving the client that owns window `id`.
#[cfg(feature = "test-mode")]
pub fn test_serving(id: u32, on: bool) {
    for c in SERVER.lock().clients.iter_mut().flatten().filter(|c| c.owns_id(id)) { c.servicing = on; }
}

/// Compare what X and the window manager know of each other.
#[cfg(feature = "test-mode")]
pub fn test_check() -> Result<(), String> {
    crate::gui::interaction::test_check()?;
    let srv = &*SERVER.lock();
    let bad = |what: &str, id: u32| Err(alloc::format!("{} (window {:#x})", what, id));
    let stacked: Vec<(WindowHandle, u32)> = zorder::get_z_order().into_iter()
        .filter_map(|h| contents(h).map(|id| (h, id))).collect();
    let mut framed = Vec::new();
    for id in draw::root_children(srv) {
        let Some(w) = draw::window(srv, id) else { continue };
        match &w.frame {
            Some(l) if w.mapped == minimized(l.handle) => return bad(&alloc::format!("frame {}, minimized: {}", l.handle, w.mapped), id),
            Some(l) if rect_of(l.handle) != Some(outer(w)) => return bad("the frame is not around its window", id),
            Some(l) if native::with_window(l.handle, |f| f.restore.is_some()) != Some(state(l.handle) != WindowState::Normal) =>
                return bad("a frame is maximized or fullscreen and has nothing to go back to, or the reverse", id),
            Some(l) if (state(l.handle) == WindowState::Maximized) != (l.max && state(l.handle) != WindowState::Fullscreen) =>
                return bad("a frame is maximized and does not know it, or the reverse", id),
            Some(l) if (border(w) == BARE) != (l.bare || state(l.handle) == WindowState::Fullscreen) =>
                return bad("a frame has the wrong decorations", id),
            Some(l) if framed.len() < stacked.len() => framed.push((l.handle, id)),
            Some(_) => return bad("a frame is missing in the stacking order", id),
            None if enabled() && w.mapped && framed.len() != stacked.len() => return bad("a pop-up is below a frame", id),
            None => {}
        }
    }
    if framed != stacked { return bad("X and the window manager stack the frames differently", 0); }
    if native::get_active_window().map_or(false, minimized) { return bad("the active window is minimized", 0); }
    let top = srv.focus_top();
    match native::get_active_window().filter(|_| enabled()) {
        Some(h) if contents(h) != top.filter(|&t| frame_of(srv, t).is_some()) =>
            bad(&alloc::format!("the focus is not in the active window {}", h), top.unwrap_or(0)),
        _ => Ok(()),
    }
}
