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
//!   section ([`fit_frame`]);
//! - the window manager owns the stacking order of frames, and the `stack`
//!   numbers of X windows mirror it ([`sync_stack`]);
//! - the window manager owns which window is active, and the X input focus is
//!   inside that window, or None while a native window is active.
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
use crate::msg::queue;
use crate::wm::window::{self as native, Content, WindowHandle};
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
/// Longest title that is kept.
const TITLE_CHARS: usize = 128;

static ENABLED: AtomicBool = AtomicBool::new(false);

/// What an X window knows of its frame.
pub struct Link {
    handle: WindowHandle,
    /// The position its client was last told, and when.
    told:   (i16, i16),
    tick:   u64,
    /// The drag in progress has moved it.
    moved:  bool,
}

/// Whether X top-levels get frames.  Off unless a desktop asks for it.
pub fn enabled() -> bool { ENABLED.load(Ordering::Relaxed) }

/// Switch framing on, for windows mapped from now on, or off, which takes the
/// existing frames away.
pub fn set_enabled(on: bool) {
    let srv = &mut *SERVER.lock();
    if !on {
        for id in draw::root_children(srv) { unmanage(srv, id); }
    }
    ENABLED.store(on, Ordering::Relaxed);
    input::windows_changed_locked(srv);
}

// ── Looking things up ────────────────────────────────────────────────────────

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
    native::with_window(h, |w| {
        let (cx, cy) = w.screen_to_client(x, y);
        let inside = (0..w.client_width as i32).contains(&cx) && (0..w.client_height as i32).contains(&cy);
        match w.content { Content::X11(id) if inside => Some(id), _ => None }
    }).flatten()
}

/// Whether the active window is one of the desktop's own.
pub(super) fn native_active() -> bool {
    enabled() && native::get_active_window().map_or(false, |h| contents(h).is_none())
}

// ── Geometry ─────────────────────────────────────────────────────────────────

/// How far a window's reference point lies right of and below the corner of its
/// frame.  The gravity says which point of the window keeps its place when the
/// frame goes around it: a corner, the middle of an edge, the centre, or with
/// StaticGravity the contents themselves.
fn reference(w: &WindowData) -> (i32, i32) {
    // WM_SIZE_HINTS: 18 words, the flags first and win_gravity last.
    const P_WIN_GRAVITY: u32 = 1 << 9;
    const STATIC: u32 = 10;
    let gravity = w.properties.get(atoms::ATOM_WM_NORMAL_HINTS)
        .filter(|(_, format, v)| *format == 32 && v.len() >= 72 && r32(v, 0) & P_WIN_GRAVITY != 0)
        .map_or(1, |(_, _, v)| r32(v, 68));
    match gravity {
        STATIC => (SIDE, TOP),
        1..=9 => ((gravity as i32 - 1) % 3 * SIDE, (gravity as i32 - 1) / 3 * (TOP + SIDE) / 2),
        _ => (0, 0),
    }
}

/// Where the contents go when the reference point is to be at `x`, `y`.
fn contents_at(w: &WindowData, x: i32, y: i32) -> (i16, i16) {
    let (dx, dy) = reference(w);
    reachable(w.width, x - dx, y - dy)
}

/// Where the contents go when the corner of the frame is to be at `x`, `y`, but
/// so that the user can always get hold of the title bar.
fn reachable(width: u16, x: i32, y: i32) -> (i16, i16) {
    let (sw, sh) = desktop::screen_size();
    let (outer, bottom) = (width as i32 + 2 * SIDE, sh as i32 - crate::gui::desktop::TASKBAR_HEIGHT as i32);
    let x = x.min(sw as i32 - REACH).max((REACH - outer).min(0));
    let y = y.min(bottom - TOP).max(0);
    ((x + SIDE) as i16, (y + TOP) as i16)
}

fn outer(w: &WindowData) -> (i32, i32, i32, i32) {
    (w.x as i32 - SIDE, w.y as i32 - TOP, w.width as i32 + 2 * SIDE, w.height as i32 + TOP + SIDE)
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
    });
}

/// Tell a client that its window was moved and not resized: the event the
/// protocol asks for, then the synthetic one the ICCCM promises (4.1.5).  Both
/// carry the position on the root, which is also that in the parent.
fn tell_position(srv: &mut Server, id: u32) {
    let Some(w) = draw::window_mut(srv, id) else { return };
    let ev = event::encode_configure_notify(0, id, w.x, w.y, w.width, w.height, w.border_width);
    let selected = w.event_mask & proto::EVENT_MASK_STRUCTURE_NOTIFY != 0;
    let at = (w.x, w.y);
    if let Some(l) = &mut w.frame { (l.told, l.tick) = (at, crate::arch::x86_64::irq::get_ticks()); }
    if selected { draw::notify_owner(srv, id, ev); }
    tell_synthetic(srv, id);
}

fn tell_synthetic(srv: &Server, id: u32) {
    let Some(w) = draw::window(srv, id) else { return };
    if w.event_mask & proto::EVENT_MASK_STRUCTURE_NOTIFY == 0 { return; }
    let mut ev = event::encode_configure_notify(0, id, w.x, w.y, w.width, w.height, w.border_width);
    ev[0] |= 0x80; // as from SendEvent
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
pub(super) fn manage(srv: &mut Server, id: u32) {
    if !enabled() { return; }
    let Some(w) = draw::window_mut(srv, id) else { return };
    if w.parent != ROOT || w.override_redirect || w.class == INPUT_ONLY || w.frame.is_some() { return; }
    let asked = (w.x, w.y);
    (w.x, w.y) = contents_at(w, asked.0 as i32, asked.1 as i32);
    let (at, (x, y, width, height)) = ((w.x, w.y), outer(w));
    let handle = native::create_frame(&title(w), x, y, width as u32, height as u32, id);
    queue::create_queue(handle);
    w.frame = Some(Link { handle, told: at, tick: 0, moved: false });
    sync_stack(srv);
    if at != asked { tell_position(srv, id); }
    damage((x, y, width, height));
    log(srv, id);
}

/// Take the frame away from a window that is unmapped or destroyed.  The window
/// goes back to its reference point, so that it does not creep when it is mapped
/// again.
pub(super) fn unmanage(srv: &mut Server, id: u32) {
    let Some(w) = draw::window_mut(srv, id) else { return };
    let Some(link) = w.frame.take() else { return };
    let (dx, dy) = reference(w);
    let (x, y, ..) = outer(w);
    (w.x, w.y) = ((x + dx) as i16, (y + dy) as i16);
    if let Some(r) = rect_of(link.handle) { damage(r); }
    native::destroy_window(link.handle);
    queue::destroy_queue(link.handle);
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

fn set_active(h: WindowHandle) {
    let before = native::get_active_window();
    if before == Some(h) { return; }
    native::set_active_window(h);
    if let Some(b) = before { damage_decorations(b); }
    damage_decorations(h);
}

/// Make a window the active one and raise it.  Everything that does so goes
/// through here.  The X focus follows, but stays where it is inside the window.
pub fn activate(h: WindowHandle) {
    if !enabled() {
        native::set_active_window(h);
        zorder::bring_to_front(h);
        return;
    }
    let srv = &mut *SERVER.lock();
    // The window may have gone since the caller found it.
    if native::get_window_rect(h).is_none() { return; }
    raise(srv, h);
    set_active(h);
    input::follow_active(srv, contents(h));
}

/// The X server is about to give the focus to a top-level the user or the client
/// brought forward.  Returns false if it has no frame.
pub(super) fn bring_forward(srv: &mut Server, id: u32) -> bool {
    let Some(h) = frame_of(srv, id) else { return false };
    raise(srv, h);
    set_active(h);
    true
}

/// A client has moved the focus into the top-level `id`, which does not raise it.
pub(super) fn focus_moved(srv: &Server, id: u32) {
    if let Some(h) = frame_of(srv, id) { set_active(h); }
}

/// If the active window has gone, make the next visible one active and say where
/// the X focus goes: to a framed window, or to none (`Some(None)`).
pub(super) fn successor(viewable: impl Fn(u32) -> bool) -> Option<Option<u32>> {
    if !enabled() || native::get_active_window().is_some() { return None; }
    let next = zorder::get_z_order().into_iter().rev().find(|&h| {
        // The taskbar has no title bar.
        native::with_window(h, |w| w.style.visible && w.style.has_title_bar) == Some(true)
            && contents(h).map_or(true, &viewable)
    })?;
    set_active(next);
    Some(contents(next))
}

// ── Requests of the client ───────────────────────────────────────────────────

/// ConfigureWindow asks for a framed window that is `width` wide, and perhaps for
/// a position: it is that of the reference point, as when the window was mapped.
/// Returns that of the contents.  It can be another one than now without a
/// request for it, because a window that gets narrower may end off the screen.
pub(super) fn requested(srv: &Server, id: u32, x: Option<i16>, y: Option<i16>, width: u16) -> Option<(i16, i16)> {
    let w = draw::window(srv, id).filter(|w| w.frame.is_some())?;
    let ((dx, dy), now) = (reference(w), outer(w));
    Some(reachable(width, x.map_or(now.0, |x| x as i32 - dx), y.map_or(now.1, |y| y as i32 - dy)))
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

/// ConfigureWindow has been carried out: the frame follows.  `event` says that
/// the client has been sent a ConfigureNotify, `resized` that this was not for a
/// move alone.
pub(super) fn configured(srv: &mut Server, id: u32, event: bool, resized: bool) {
    let Some(w) = draw::window_mut(srv, id) else { return };
    let moved = (w.x, w.y);
    let Some(link) = &mut w.frame else { return };
    let moved = core::mem::replace(&mut link.told, moved) != moved;
    if !event || (moved && !resized) { tell_synthetic(srv, id); }
    fit_frame(srv, id);
}

// ── Acts of the user ─────────────────────────────────────────────────────────

/// Move a frame to `x`, `y` for a drag with the pointer at `pointer`; `last` at
/// its end.  The windows beneath are not told: they have all their pixels.
pub fn move_frame(h: WindowHandle, x: i32, y: i32, pointer: (i32, i32), last: bool) {
    let Some(id) = contents(h) else { return };
    let srv = &mut *SERVER.lock();
    let Some(w) = draw::window_mut(srv, id) else { return };
    let to = reachable(w.width, x, y);
    let Some(link) = w.frame.as_mut().filter(|l| l.handle == h) else { return };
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

/// The user wants a window closed: ask its client if it can be asked (ICCCM
/// 4.2.8.1), and otherwise disconnect it.  [`poll`] does the latter, once no CPU
/// is serving the client.
pub fn request_close(h: WindowHandle) {
    #[cfg(feature = "test-mode")]
    crate::gui::interaction::test_meanwhile(h);
    let srv = &mut *SERVER.lock();
    // Looked up only now: the client may just have withdrawn the window, and
    // then there is nothing to close.
    let Some(id) = contents(h) else { return };
    let Some(w) = draw::window(srv, id) else { return };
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
    let utf8 = atoms::intern("UTF8_STRING", true);
    let name = |atom: u32| w.properties.get(atom).filter(|(_, format, v)| *format == 8 && !v.is_empty());
    let text = match name(atoms::intern("_NET_WM_NAME", true)).or_else(|| name(atoms::ATOM_WM_NAME)) {
        Some((type_, _, v)) if type_ == utf8 =>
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
pub(super) fn property_changed(srv: &Server, id: u32, name: u32) {
    let Some(w) = draw::window(srv, id) else { return };
    let Some(link) = &w.frame else { return };
    if name != atoms::ATOM_WM_NAME && name != atoms::intern("_NET_WM_NAME", true) { return; }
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
    if let Some(id) = contents(h) { unmanage(srv, id); }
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
            Some(l) if !w.mapped => return bad(&alloc::format!("frame {} of an unmapped window", l.handle), id),
            Some(l) if rect_of(l.handle) != Some(outer(w)) => return bad("the frame is not around its window", id),
            Some(l) if framed.len() < stacked.len() => framed.push((l.handle, id)),
            Some(_) => return bad("a frame is missing in the stacking order", id),
            None if enabled() && w.mapped && framed.len() != stacked.len() => return bad("a pop-up is below a frame", id),
            None => {}
        }
    }
    if framed != stacked { return bad("X and the window manager stack the frames differently", 0); }
    let top = srv.focus_top();
    match native::get_active_window().filter(|_| enabled()) {
        Some(h) if contents(h) != top.filter(|&t| frame_of(srv, t).is_some()) =>
            bad(&alloc::format!("the focus is not in the active window {}", h), top.unwrap_or(0)),
        _ => Ok(()),
    }
}
