//! What programs learn of the desktop's window manager, and what they ask of it.
//!
//! While framing is on (see [`frame`]) the desktop manages the top-level windows,
//! and says so the way any window manager does:
//!
//! - a window of the server's own ([`WM_WINDOW`]), named by
//!   _NET_SUPPORTING_WM_CHECK, that carries the name of the window manager;
//! - _NET_SUPPORTED, the list of what works, and nothing else;
//! - the selection WM_S0, which tells another window manager that there is one.
//!
//! Requests come as ClientMessage events to the root.  Any client may name any
//! framed window, as pagers and taskbars do; what is said about a window without a
//! frame has no effect.
//!
//! The rules are those of the Extended Window Manager Hints (EWMH) and of the
//! ICCCM: sections 2.8 (manager selections), 4.1.2.4 (WM_HINTS), 4.1.3.1 (WM_STATE),
//! 4.1.4 (changes of state) and 4.3.
//! _MOTIF_WM_HINTS, from the Motif toolkit, is how a client that draws its own title
//! bar asks for a window without one.

use super::*;
use atoms::*;
use input::server_time;
use crate::wm::hittest::HitTestResult;
use proto::ROOT_WINDOW_ID as ROOT;

/// The window manager's own window: InputOnly, never mapped, and owned by no
/// client, so its id lies below the ranges of all of them.
pub(super) const WM_WINDOW: u32 = 0x100;

/// What the desktop's window manager honours or sets.
const SUPPORTED: [u32; 12] = [
    ATOM_NET_SUPPORTED, ATOM_NET_SUPPORTING_WM_CHECK, ATOM_NET_WM_NAME, ATOM_NET_ACTIVE_WINDOW,
    ATOM_NET_CLOSE_WINDOW, ATOM_NET_FRAME_EXTENTS, ATOM_NET_WM_STATE, ATOM_NET_WM_STATE_MAX_VERT,
    ATOM_NET_WM_STATE_MAX_HORZ, ATOM_NET_WM_STATE_FULLSCREEN, ATOM_NET_WM_STATE_HIDDEN,
    ATOM_NET_WM_MOVERESIZE,
];

/// Whether [`Server::asked`] may hold something: the input pump looks on every pass.
pub(super) static ASKED: AtomicBool = AtomicBool::new(false);

/// Exists while the desktop manages windows.
pub(super) struct Manager {
    /// [`WM_WINDOW`].
    pub(super) window: WindowData,
    /// When it took WM_S0.
    since: u32,
}

impl Server {
    /// Whether `id` is the window manager's own window.
    pub(super) fn is_wm_window(&self, id: u32) -> bool { id == WM_WINDOW && self.manager.is_some() }

    /// Windows no client can map, move or destroy.  A request for that has no
    /// effect, as the protocol says of the root.
    pub(super) fn is_fixed(&self, id: u32) -> bool { id == ROOT || self.is_wm_window(id) }
}

/// Give a window a property of format 32, and tell those who watch it if that is
/// something new.  Without memory for it the property goes, as none is better than a
/// wrong one, and this returns false.
pub(super) fn publish(srv: &mut Server, window: u32, name: u32, type_: u32, words: &[u32]) -> bool {
    let value: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let Ok(list) = srv.properties(window) else { return false };
    if list.get(name) == Some((type_, 32, &value[..])) { return true; }
    let stored = list.change(name, type_, 32, &value, 0).is_ok();
    if stored { srv.property_notify(window, name, false); } else { retract(srv, window, name); }
    stored
}

pub(super) fn retract(srv: &mut Server, window: u32, name: u32) {
    if srv.properties(window).map_or(false, |list| list.delete(name)) {
        srv.property_notify(window, name, true);
    }
}

/// The desktop starts to manage windows.  A client that did so until now does not
/// any more: it loses the selection, and the redirection of requests.
pub(super) fn start(srv: &mut Server) {
    if srv.manager.is_some() { return; }
    for c in srv.clients.iter_mut().flatten() { c.root_event_mask &= !proto::EVENT_MASK_SUBSTRUCTURE_REDIRECT; }
    let mut window = WindowData::new(ROOT, 0, 0, 1, 1, 0, 0, INPUT_ONLY, proto::ROOT_VISUAL);
    window.override_redirect = true;
    let _ = window.properties.change(ATOM_NET_WM_NAME, ATOM_UTF8_STRING, 8, b"AstryxOS", 0);
    let since = server_time();
    srv.manager = Some(Manager { window, since });
    for w in [WM_WINDOW, ROOT] { publish(srv, w, ATOM_NET_SUPPORTING_WM_CHECK, ATOM_WINDOW, &[WM_WINDOW]); }
    publish(srv, ROOT, ATOM_NET_SUPPORTED, ATOM_ATOM, &SUPPORTED);
    if interclient::own_selection(srv, ATOM_WM_S0, WM_WINDOW, u64::MAX, since).is_ok() {
        let mut ev = event::encode_client_message(0, ROOT, ATOM_MANAGER, [since, ATOM_WM_S0, WM_WINDOW, 0, 0]);
        ev[0] |= 0x80;
        interclient::deliver(srv, ROOT, proto::EVENT_MASK_STRUCTURE_NOTIFY, ev);
    }
    frame::show_active(srv);
}

/// The desktop has stopped to manage windows.
pub(super) fn stop(srv: &mut Server) {
    if srv.manager.is_none() { return; }
    for name in [ATOM_NET_SUPPORTING_WM_CHECK, ATOM_NET_SUPPORTED, ATOM_NET_ACTIVE_WINDOW] { retract(srv, ROOT, name); }
    interclient::deliver(srv, WM_WINDOW, proto::EVENT_MASK_STRUCTURE_NOTIFY, event::encode_destroy_notify(0, WM_WINDOW));
    srv.manager = None;
    srv.forget_gone_windows();
}

/// Convert WM_S0 to `target` and put the result into a property of `requestor`.
/// Returns false if that is refused, as MULTIPLE is, or if there is no memory.
pub(super) fn convert(srv: &mut Server, requestor: u32, target: u32, property: u32) -> bool {
    let Some(since) = srv.manager.as_ref().map(|m| m.since) else { return false };
    if srv.is_wm_window(requestor) { return false; }
    let (type_, words) = match target {
        ATOM_VERSION => (ATOM_INTEGER, &[2, 0][..]), // of the ICCCM
        ATOM_TIMESTAMP => (ATOM_INTEGER, &[since][..]),
        ATOM_TARGETS => (ATOM_ATOM, &[ATOM_TARGETS, ATOM_TIMESTAMP, ATOM_VERSION][..]),
        _ => return false,
    };
    publish(srv, requestor, property, type_, words)
}

/// Whether this list of states means maximized, and fullscreen.  A window can only be
/// maximized in both directions at once, so one of them alone does not count.
fn meant(states: impl Fn(u32) -> bool) -> (bool, bool) {
    (states(ATOM_NET_WM_STATE_MAX_VERT) && states(ATOM_NET_WM_STATE_MAX_HORZ), states(ATOM_NET_WM_STATE_FULLSCREEN))
}

/// The state a window is to have when it is mapped: before that its client writes the
/// property itself.
pub(super) fn first_state(w: &WindowData) -> (bool, bool) {
    let Some((ATOM_ATOM, 32, list)) = w.properties.get(ATOM_NET_WM_STATE) else { return (false, false) };
    meant(|state| list.chunks_exact(4).any(|a| r32(a, 0) == state))
}

/// Whether a client wants its window minimized when it is mapped (initial_state in
/// WM_HINTS).
pub(super) fn starts_minimized(w: &WindowData) -> bool {
    const STATE_HINT: u32 = 1 << 1;
    matches!(w.properties.get(ATOM_WM_HINTS),
        Some((_, 32, v)) if v.len() >= 12 && r32(v, 0) & STATE_HINT != 0 && r32(v, 8) == frame::ICONIC)
}

/// Say in _NET_WM_STATE what state a window is in.  `hidden` means minimized: only the
/// window manager sets that, and a request of a client for it has no effect (EWMH).
pub(super) fn publish_state(srv: &mut Server, id: u32, (max, full): (bool, bool), hidden: bool) {
    let mut list = [0; 4];
    let mut n = 0;
    for (on, state) in [(max, ATOM_NET_WM_STATE_MAX_VERT), (max, ATOM_NET_WM_STATE_MAX_HORZ), (full, ATOM_NET_WM_STATE_FULLSCREEN),
        (hidden, ATOM_NET_WM_STATE_HIDDEN)] {
        if on { list[n] = state; n += 1; }
    }
    publish(srv, id, ATOM_NET_WM_STATE, ATOM_ATOM, &list[..n]);
}

/// Whether a client asks for a window without decorations (_MOTIF_WM_HINTS: flags,
/// functions, decorations, input mode, status; bit 1 of the flags says that the
/// decorations count).
pub(super) fn draws_title_bar(w: &WindowData) -> bool {
    const DECORATIONS: u32 = 1 << 1;
    matches!(w.properties.get(ATOM_MOTIF_WM_HINTS),
        Some((_, 32, v)) if v.len() >= 12 && r32(v, 0) & DECORATIONS != 0 && r32(v, 8) == 0)
}

/// The message _NET_WM_MOVERESIZE: go on with the press of button 1 as a drag of the
/// window (8) or of one of its edges (0 to 7), or end that (11).  Where the client
/// says the press was does not count.  The keyboard cannot move windows yet.
fn move_resize(srv: &mut Server, id: u32, direction: u32, button: u32) {
    use HitTestResult::*;
    const EDGES: [HitTestResult; 8] = [BorderTopLeft, BorderTop, BorderTopRight, BorderRight,
        BorderBottomRight, BorderBottom, BorderBottomLeft, BorderLeft];
    match direction {
        0..=8 if button <= 1 => {
            srv.asked = Some((id, EDGES.get(direction as usize).copied()));
            ASKED.store(true, Ordering::Relaxed);
        }
        11 => {
            if srv.asked.map_or(false, |a| a.0 == id) { srv.asked = None; }
            frame::end_drag(srv, id);
        }
        _ => {}
    }
}

/// The message _NET_WM_STATE: remove (0), add (1) or toggle (2) one or two states.
fn change_state(srv: &mut Server, id: u32, action: u32, states: [u32; 2]) {
    let Some(now) = draw::window(srv, id).and_then(frame::shown_state) else { return };
    let named = meant(|state| states.contains(&state));
    let to = |named: bool, now: bool| match action {
        0 if named => false,
        1 if named => true,
        2 if named => !now,
        _ => now,
    };
    frame::ask_state(srv, id, (to(named.0, now.0), to(named.1, now.1)));
}

/// A client has sent the root a ClientMessage of format 32 that is meant for the
/// window manager.  All of it may be nonsense.
pub(super) fn request(srv: &mut Server, id: u32, kind: u32, data: [u32; 5]) {
    match kind {
        // A request older than the last change of the focus comes too late, as in
        // SetInputFocus.
        ATOM_NET_ACTIVE_WINDOW => if let Some(time) = input::focus_time(srv, data[1]) { frame::bring_up(srv, id, time); },
        ATOM_WM_CHANGE_STATE if data[0] == frame::ICONIC => frame::iconify(srv, id),
        ATOM_NET_CLOSE_WINDOW => frame::close(srv, id),
        ATOM_NET_WM_MOVERESIZE => move_resize(srv, id, data[2], data[3]),
        ATOM_NET_WM_STATE => change_state(srv, id, data[0], [data[1], data[2]]),
        _ => {}
    }
}
