//! What one client may ask about, or send to, the windows of another: window
//! lookups, event selection, selections and SendEvent.
//!
//! X Window System Protocol (X11 release 7.7), section 9.  A client's resources
//! live in its own table, so a window id has to be looked up in every client;
//! the root window has no entry in any of them.  Every handler here works on the
//! locked server and returns the error to send, if any.

use super::*;
use super::input::server_time;
use super::property;

/// Error code and the offending value of a refused request.
pub(super) type Refusal = (u8, u32);

/// SETofEVENT has 25 bits; the others must be zero (X protocol, section 3).
const ALL_EVENTS: u32 = 0x01FF_FFFF;
/// Input events (SETofDEVICEEVENT).
const DEVICE_EVENTS: u32 = 0x204F | 0x1F00;
/// Longest parent chain followed, against a cycle in a damaged tree.
const MAX_DEPTH: usize = 512;
/// Foreign windows one client may select events on.
const MAX_FOREIGN_SELECTIONS: usize = 512;

/// The value the list of a ChangeWindowAttributes request holds for `bit`.  The
/// list has one 4-byte value per bit set in the mask, lowest bit first.
pub(super) fn attribute(data: &[u8], bit: u32) -> Option<u32> {
    let mask = r32(data, 8);
    (mask & bit != 0).then(|| r32(data, 12 + 4 * (mask & (bit - 1)).count_ones() as usize))
}

impl Client {
    /// The events this client has selected on `window`, whoever created it.
    fn selected(&self, window: u32) -> u32 {
        if window == proto::ROOT_WINDOW_ID { return self.root_event_mask; }
        self.window(window).map(|w| w.event_mask)
            .or_else(|| self.foreign_masks.iter().find(|m| m.0 == window).map(|m| m.1))
            .unwrap_or(0)
    }

    fn window(&self, id: u32) -> Option<&WindowData> {
        self.resources.iter_all().find_map(|(i, body)| match body {
            ResourceBody::Window(w) if i == id => Some(w),
            _ => None,
        })
    }
}

impl Server {
    pub(super) fn send_to(&self, fd: u64, data: &[u8]) {
        if let Some(c) = self.clients.iter().flatten().find(|c| c.fd == fd) { c.send(data); }
    }

    /// A window by id, with the client that created it: none did the window
    /// manager's.  `None` for the root.
    fn window(&self, id: u32) -> Option<(Option<&Client>, &WindowData)> {
        if self.is_wm_window(id) { return self.manager.as_ref().map(|m| (None, &m.window)); }
        self.clients.iter().flatten().find_map(|c| c.window(id).map(|w| (Some(c), w)))
    }

    fn check_window(&self, id: u32) -> Result<(), Refusal> {
        if id == proto::ROOT_WINDOW_ID || self.window(id).is_some() { Ok(()) }
        else { Err((proto::ERR_WINDOW, id)) }
    }

    /// Children of `parent`, bottom to top as they cover each other.
    fn children(&self, parent: u32) -> Vec<(u32, &WindowData)> {
        let mut all: Vec<_> = self.clients.iter().flatten().flat_map(|c| c.resources.iter_all())
            .filter_map(|(id, body)| match body {
                ResourceBody::Window(w) if w.parent == parent => Some((id, w)),
                _ => None,
            }).collect();
        all.sort_unstable_by_key(|(_, w)| w.stack);
        all
    }

    /// `window` and its ancestors, ending with the root.
    fn ancestry(&self, window: u32) -> impl Iterator<Item = u32> + '_ {
        core::iter::successors(Some(window), move |&w| {
            if w == proto::ROOT_WINDOW_ID { return None; }
            Some(self.window(w).map_or(proto::ROOT_WINDOW_ID, |(_, d)| d.parent))
        }).take(MAX_DEPTH)
    }

    /// The topmost mapped child of `parent` that contains a point of `parent`.
    fn child_at(&self, parent: u32, x: i32, y: i32) -> Option<(u32, &WindowData)> {
        self.children(parent).into_iter().rev().find(|(_, w)| w.mapped
            && (0..w.width as i32).contains(&(x - w.x as i32))
            && (0..w.height as i32).contains(&(y - w.y as i32)))
    }

    /// Position of a window relative to the root.  This server neither draws nor
    /// counts borders: the inside of a window begins at its x and y, for drawing
    /// and for input alike.  By the protocol it begins border-width further in;
    /// adding that here alone would name a place where the window is not shown.
    fn origin(&self, window: u32) -> (i32, i32) {
        self.ancestry(window).filter_map(|w| self.window(w))
            .fold((0, 0), |(x, y), (_, w)| (x + w.x as i32, y + w.y as i32))
    }

    /// Drop what refers to windows that no longer exist.  Run whenever windows may
    /// have gone, because their ids can be used again.  A selection keeps its last-change time when its owner
    /// goes (SetSelectionOwner).
    pub(super) fn forget_gone_windows(&mut self) {
        for i in 0..MAX_CLIENTS {
            let Some(c) = self.clients[i].as_mut() else { continue };
            let mut masks = core::mem::take(&mut c.foreign_masks);
            masks.retain(|m| self.window(m.0).is_some());
            if let Some(c) = self.clients[i].as_mut() { c.foreign_masks = masks; }
        }
        for i in 0..self.selections.len() {
            let s = &self.selections[i];
            if s.owner == 0 { continue; }
            // The server itself is the owner of WM_S0.
            let live = s.owner_fd == u64::MAX || self.clients.iter().flatten().any(|c| c.fd == s.owner_fd);
            if !live || self.check_window(s.owner).is_err() {
                self.selections[i].owner = 0;
                self.selections[i].owner_fd = u64::MAX;
            }
        }
    }
}

/// Send `ev` to every client that selected any of `mask` on `window`.  Returns
/// whether there was one.
pub(super) fn deliver(srv: &Server, window: u32, mask: u32, ev: [u8; 32]) -> bool {
    let mut any = false;
    for c in srv.clients.iter().flatten().filter(|c| c.selected(window) & mask != 0) {
        c.send_event(ev);
        any = true;
    }
    any
}

/// Handle the requests of this module and of `property`.  Returns false when
/// `data` is another request.
pub(super) fn handle(fd: u64, data: &[u8], seq: u16) -> bool {
    use proto::*;
    if !matches!(data[0], OP_GET_WINDOW_ATTRS | OP_GET_GEOMETRY | OP_QUERY_TREE | OP_CHANGE_PROPERTY
        | OP_DELETE_PROPERTY | OP_GET_PROPERTY | OP_LIST_PROPERTIES | OP_ROTATE_PROPERTIES
        | OP_SET_SELECTION_OWNER | OP_GET_SELECTION_OWNER | OP_CONVERT_SELECTION | OP_SEND_EVENT
        | OP_TRANSLATE_COORDINATES) {
        return false;
    }
    let mut guard = SERVER.lock();
    let srv = &mut *guard;
    // The properties of the window manager's window are its own.
    let writes = matches!(data[0], OP_CHANGE_PROPERTY | OP_DELETE_PROPERTY | OP_ROTATE_PROPERTIES)
        || data[0] == OP_GET_PROPERTY && data[1] != 0;
    let result = match data[0] {
        _ if writes && srv.is_wm_window(r32(data, 4)) => Err((ERR_ACCESS, 0)),
        OP_GET_WINDOW_ATTRS    => get_window_attributes(srv, fd, data, seq),
        OP_GET_GEOMETRY        => get_geometry(srv, fd, data, seq),
        OP_QUERY_TREE          => query_tree(srv, fd, data, seq),
        OP_TRANSLATE_COORDINATES => translate_coordinates(srv, fd, data, seq),
        OP_CHANGE_PROPERTY     => property::change_property(srv, data),
        OP_DELETE_PROPERTY     => property::delete_property(srv, data),
        OP_GET_PROPERTY        => property::get_property(srv, fd, data, seq),
        OP_LIST_PROPERTIES     => property::list_properties(srv, fd, data, seq),
        OP_ROTATE_PROPERTIES   => property::rotate_properties(srv, data),
        OP_SET_SELECTION_OWNER => set_selection_owner(srv, fd, data),
        OP_GET_SELECTION_OWNER => get_selection_owner(srv, fd, data, seq),
        OP_CONVERT_SELECTION   => convert_selection(srv, fd, data),
        _                      => send_event(srv, fd, data),
    };
    if let Err((code, value)) = result {
        if let Some(c) = srv.clients.iter().flatten().find(|c| c.fd == fd) {
            c.send_error(code, value, data[0]);
        }
    }
    true
}

// ── Window information ───────────────────────────────────────────────────────

fn get_window_attributes(srv: &Server, fd: u64, data: &[u8], seq: u16) -> Result<(), Refusal> {
    let id = r32(data, 4);
    srv.check_window(id)?;
    let mut b = [0u8; 44];
    b[0] = 1; w16(&mut b, 2, seq); w32(&mut b, 4, 3);
    w32(&mut b, 8, proto::ROOT_VISUAL);
    w16(&mut b, 12, 1);                   // InputOutput
    b[15] = 1;                            // win-gravity NorthWest; bit-gravity Forget
    w32(&mut b, 16, u32::MAX);            // backing-planes
    b[25] = 1;                            // the one colormap is installed
    b[26] = 2;                            // Viewable
    w32(&mut b, 28, proto::DEFAULT_COLORMAP);
    if let Some((_, w)) = srv.window(id) {
        w32(&mut b, 8, w.visual);
        w16(&mut b, 12, w.class);
        let hidden = srv.ancestry(id).any(|a| srv.window(a).map_or(false, |(_, w)| !w.mapped));
        b[26] = if !w.mapped { 0 } else if hidden { 1 } else { 2 };
        b[27] = w.override_redirect as u8;
        w16(&mut b, 40, (w.do_not_propagate & DEVICE_EVENTS) as u16);
    }
    let all = srv.clients.iter().flatten().fold(0, |m, c| m | c.selected(id));
    let mine = srv.clients.iter().flatten().find(|c| c.fd == fd).map_or(0, |c| c.selected(id));
    w32(&mut b, 32, all);
    w32(&mut b, 36, mine);
    srv.send_to(fd, &b);
    Ok(())
}

fn get_geometry(srv: &Server, fd: u64, data: &[u8], seq: u16) -> Result<(), Refusal> {
    let id = r32(data, 4);
    let root = (proto::ROOT_DEPTH, 0, 0, proto::SCREEN_WIDTH, proto::SCREEN_HEIGHT, 0);
    let found = if id == proto::ROOT_WINDOW_ID { Some(root) } else if srv.is_wm_window(id) { Some((0, 0, 0, 1, 1, 0)) } else {
        srv.clients.iter().flatten().flat_map(|c| c.resources.iter_all())
            .find_map(|(i, body)| match body {
                ResourceBody::Window(w) if i == id =>
                    Some((w.depth, w.x as u16, w.y as u16, w.width, w.height, w.border_width)),
                ResourceBody::Pixmap(p) if i == id => Some((p.depth, 0, 0, p.width, p.height, 0)),
                _ => None,
            })
    };
    let (depth, x, y, width, height, border) = found.ok_or((proto::ERR_DRAWABLE, id))?;
    let mut b = [0u8; 32];
    b[0] = 1; b[1] = depth; w16(&mut b, 2, seq);
    w32(&mut b, 8, proto::ROOT_WINDOW_ID);
    for (i, v) in [x, y, width, height, border].into_iter().enumerate() { w16(&mut b, 12 + 2 * i, v); }
    srv.send_to(fd, &b);
    Ok(())
}

fn query_tree(srv: &Server, fd: u64, data: &[u8], seq: u16) -> Result<(), Refusal> {
    let id = r32(data, 4);
    srv.check_window(id)?;
    let children: Vec<u32> = srv.children(id).into_iter().map(|(c, _)| c).collect();
    let mut b = vec![0u8; 32 + children.len() * 4];
    b[0] = 1; w16(&mut b, 2, seq);
    w32(&mut b, 4, children.len() as u32);
    w32(&mut b, 8, proto::ROOT_WINDOW_ID);
    w32(&mut b, 12, srv.window(id).map_or(0, |(_, w)| w.parent));
    w16(&mut b, 16, children.len() as u16);
    for (i, &c) in children.iter().enumerate() { w32(&mut b, 32 + 4 * i, c); }
    srv.send_to(fd, &b);
    Ok(())
}

fn translate_coordinates(srv: &Server, fd: u64, data: &[u8], seq: u16) -> Result<(), Refusal> {
    let (src, dst) = (r32(data, 4), r32(data, 8));
    srv.check_window(src)?;
    srv.check_window(dst)?;
    let ((sx, sy), (dx, dy)) = (srv.origin(src), srv.origin(dst));
    let x = r16(data, 12) as i16 as i32 + sx - dx;
    let y = r16(data, 14) as i16 as i32 + sy - dy;
    let mut b = [0u8; 32];
    b[0] = 1; b[1] = 1; w16(&mut b, 2, seq); // same-screen
    w32(&mut b, 8, srv.child_at(dst, x, y).map_or(0, |(id, _)| id));
    w16(&mut b, 12, x as u16);
    w16(&mut b, 14, y as u16);
    srv.send_to(fd, &b);
    Ok(())
}

// ── Event selection on another client's window ───────────────────────────────

/// ChangeWindowAttributes: record the event mask a client selects on a window it
/// did not create (each client has its own, X protocol, ChangeWindowAttributes).
/// Runs after the owner's handler.
pub(super) fn window_attributes_changed(fd: u64, data: &[u8]) {
    let id = r32(data, 4);
    if id == proto::ROOT_WINDOW_ID { return; }
    let mut srv = SERVER.lock();
    let mut refusal = None;
    let exists = srv.window(id).is_some();
    let Some(c) = srv.clients.iter_mut().flatten().find(|c| c.fd == fd) else { return };
    if !exists {
        refusal = Some((proto::ERR_WINDOW, id));
    } else if c.window(id).is_none() {
        if let Some(events) = attribute(data, proto::CW_EVENT_MASK) {
            c.foreign_masks.retain(|m| m.0 != id);
            if events != 0 {
                if c.foreign_masks.len() < MAX_FOREIGN_SELECTIONS { c.foreign_masks.push((id, events)); }
                else { refusal = Some((proto::ERR_ALLOC, id)); }
            }
        }
    }
    if let Some((code, value)) = refusal { c.send_error(code, value, data[0]); }
}

// ── Selections ───────────────────────────────────────────────────────────────

pub(super) fn check_atom(atom: u32) -> Result<(), Refusal> {
    if atoms::exists(atom) { Ok(()) } else { Err((proto::ERR_ATOM, atom)) }
}

fn set_selection_owner(srv: &mut Server, fd: u64, data: &[u8]) -> Result<(), Refusal> {
    let (owner, selection, time) = (r32(data, 4), r32(data, 8), r32(data, 12));
    if owner != 0 { srv.check_window(owner)?; }
    check_atom(selection)?;
    let now = server_time();
    let time = if time == 0 { now } else { time };
    let earlier = |a: u32, b: u32| (a.wrapping_sub(b) as i32) < 0;
    if earlier(now, time) { return Ok(()); }
    // The desktop goes on managing windows, so it keeps this one.  A client learns
    // with GetSelectionOwner whether it became the owner (ICCCM 2.1).
    if selection == atoms::ATOM_WM_S0 && srv.manager.is_some() { return Ok(()); }
    if srv.selections.iter().any(|s| s.selection == selection && earlier(time, s.timestamp)) { return Ok(()); }
    own_selection(srv, selection, owner, if owner == 0 { u64::MAX } else { fd }, time)
}

/// Make the client with this `fd`, or with `u64::MAX` the server itself, the owner
/// of a selection, and tell the one that was.
pub(super) fn own_selection(srv: &mut Server, selection: u32, owner: u32, owner_fd: u64, time: u32) -> Result<(), Refusal> {
    let i = match srv.selections.iter().position(|s| s.selection == selection) {
        Some(i) => i,
        // One entry per atom at most, so the atom table bounds this one.
        None => {
            if srv.selections.try_reserve(1).is_err() { return Err((proto::ERR_ALLOC, 0)); }
            srv.selections.push(SelectionOwner { selection, owner: 0, owner_fd: u64::MAX, timestamp: time });
            srv.selections.len() - 1
        }
    };
    let old = srv.selections[i];
    srv.selections[i] = SelectionOwner { selection, owner, owner_fd, timestamp: time };
    if old.owner != 0 && old.owner_fd != owner_fd {
        let mut ev = [0u8; 32];
        ev[0] = proto::EVENT_SELECTION_CLEAR;
        for (o, v) in [(4, time), (8, old.owner), (12, selection)] { w32(&mut ev, o, v); }
        if let Some(c) = srv.clients.iter().flatten().find(|c| c.fd == old.owner_fd) { c.send_event(ev); }
    }
    Ok(())
}

fn get_selection_owner(srv: &Server, fd: u64, data: &[u8], seq: u16) -> Result<(), Refusal> {
    let selection = r32(data, 4);
    check_atom(selection)?;
    let mut b = [0u8; 32];
    b[0] = 1; w16(&mut b, 2, seq);
    w32(&mut b, 8, srv.selections.iter().find(|s| s.selection == selection).map_or(0, |s| s.owner));
    srv.send_to(fd, &b);
    Ok(())
}

fn convert_selection(srv: &mut Server, fd: u64, data: &[u8]) -> Result<(), Refusal> {
    let [requestor, selection, target, property, time] = [4, 8, 12, 16, 20].map(|o| r32(data, o));
    srv.check_window(requestor)?;
    check_atom(selection)?;
    check_atom(target)?;
    if property != 0 { check_atom(property)?; }
    let owner = srv.selections.iter().find(|s| s.selection == selection && s.owner != 0).copied();
    let mut ev = [0u8; 32];
    w32(&mut ev, 4, time);
    let (to, words) = match owner {
        Some(s) if s.owner_fd == u64::MAX => {
            // Clients from before the ICCCM name no property (section 2.2).
            let into = if property == 0 { target } else { property };
            ev[0] = proto::EVENT_SELECTION_NOTIFY | 0x80;
            (fd, [requestor, selection, target, if ewmh::convert(srv, requestor, target, into) { into } else { 0 }, 0])
        }
        Some(s) => {
            ev[0] = proto::EVENT_SELECTION_REQUEST;
            (s.owner_fd, [s.owner, requestor, selection, target, property])
        }
        None => {
            ev[0] = proto::EVENT_SELECTION_NOTIFY; // property None: no owner
            (fd, [requestor, selection, target, 0, 0])
        }
    };
    for (i, v) in words.into_iter().enumerate() { w32(&mut ev, 8 + 4 * i, v); }
    if let Some(c) = srv.clients.iter().flatten().find(|c| c.fd == to) { c.send_event(ev); }
    Ok(())
}

// ── SendEvent ────────────────────────────────────────────────────────────────

fn send_event(srv: &mut Server, fd: u64, data: &[u8]) -> Result<(), Refusal> {
    let (propagate, destination, mut mask) = (data[1], r32(data, 4), r32(data, 8));
    let mut ev = [0u8; 32];
    ev.copy_from_slice(&data[12..44]);
    let code = ev[0] & 0x7F;
    // Core events are 2 to 34; extension events start at 64.
    if !matches!(code, 2..=34 | 64..=127) { return Err((proto::ERR_VALUE, code as u32)); }
    if propagate > 1 { return Err((proto::ERR_VALUE, propagate as u32)); }
    if mask & !ALL_EVENTS != 0 { return Err((proto::ERR_VALUE, mask)); }
    ev[0] |= 0x80; // the mark of an event made by a client

    // PointerWindow is 0 and InputFocus is 1, which is also this server's root
    // window id.  The mask tells the two apart: what is meant for the focus is
    // input, or has no mask.  Messages to the root have the mask of its watchers:
    // Substructure for a window manager (ICCCM section 4.2.8, EWMH),
    // StructureNotify for a new manager (ICCCM section 2.8) or PropertyChange
    // (startup notification).
    let to_focus = destination == 1 && mask & !DEVICE_EVENTS == 0;
    let focus = srv.focus_window;
    let window = match destination {
        0 => srv.pointer_window(),
        _ if to_focus => {
            let p = srv.pointer_window();
            if srv.ancestry(p).any(|a| a == focus) { p } else { focus }
        }
        w => w,
    };
    if window == 0 { return Ok(()); } // focus None
    if !to_focus { srv.check_window(window)?; }

    // EWMH: what is meant for the window manager goes to the root, for those who
    // select one of these.
    const TO_MANAGER: u32 = proto::EVENT_MASK_SUBSTRUCTURE_NOTIFY | proto::EVENT_MASK_SUBSTRUCTURE_REDIRECT;
    let to_manager = destination == proto::ROOT_WINDOW_ID && mask & TO_MANAGER != 0 && srv.manager.is_some();

    if mask == 0 {
        // To the client that created the window; nobody created the root.
        if let Some((Some(c), _)) = srv.window(window) { c.send_event(ev); }
        return Ok(());
    }
    for w in srv.ancestry(window) {
        if deliver(srv, w, mask, ev) || propagate == 0 { break; }
        if to_focus && w == focus { break; }
        mask &= !srv.window(w).map_or(0, |(_, d)| d.do_not_propagate & DEVICE_EVENTS);
        if mask == 0 { break; }
    }
    match code {
        proto::EVENT_CLIENT_MESSAGE if to_manager && ev[1] == 32 =>
            ewmh::request(srv, r32(&ev, 4), r32(&ev, 8), [12, 16, 20, 24, 28].map(|o| r32(&ev, o))),
        // The window the event is about; the one it is reported to is the root.
        proto::EVENT_UNMAP_NOTIFY if to_manager => {
            let id = r32(&ev, 8);
            if srv.clients.iter().flatten().any(|c| c.fd == fd && c.owns_id(id)) { draw::withdraw(srv, id); }
        }
        _ => {}
    }
    Ok(())
}
