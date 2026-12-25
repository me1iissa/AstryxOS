//! Input routing: which window an input event is reported to.
//!
//! One pointer and one keyboard serve every client.  This module keeps the
//! window the pointer is in, the input focus, and the pointer and keyboard
//! grabs, and applies the rules of the X Window System Protocol (X11 release
//! 7.7) to every key, button and motion report:
//!
//! - device events: section 11, "Input Device events";
//! - EnterNotify and LeaveNotify: section 11, "Pointer Window events";
//! - FocusIn and FocusOut: section 11, "Input Focus events";
//! - grabs: GrabPointer, GrabButton, GrabKeyboard, GrabKey and AllowEvents.
//!
//! Each step works on a [`Tree`], a snapshot of all clients' windows taken
//! under the server lock.  Windows are named by their path from the root, so
//! two paths are enough to tell how a pair of windows is related, also when one
//! of them has just been destroyed.
//!
//! The protocol gives the root window and the focus value PointerRoot separate
//! meanings, but both are 1 in this server.  They behave alike here, because
//! there is one screen: the focus "root" is treated as PointerRoot.

use super::*;
use alloc::collections::VecDeque;
use proto::ROOT_WINDOW_ID as ROOT;

/// Index of the pointer and the keyboard in [`Seat::dev`].
const PTR: usize = 0;
const KBD: usize = 1;

/// Mode of crossing and focus events.
const NORMAL: u8 = 0;
const GRAB: u8 = 1;
const UNGRAB: u8 = 2;
const WHILE_GRABBED: u8 = 3;

// Detail of crossing and focus events.
const ANCESTOR: u8 = 0;
const VIRTUAL: u8 = 1;
const INFERIOR: u8 = 2;
const NONLINEAR: u8 = 3;
const NONLINEAR_VIRTUAL: u8 = 4;
const POINTER: u8 = 5;
const POINTER_ROOT: u8 = 6;
const NONE: u8 = 7;

/// Values of revert-to.
const REVERT_POINTER_ROOT: u8 = 1;
const REVERT_PARENT: u8 = 2;

const ANY_MODIFIER: u16 = 0x8000;
const MODIFIERS: u16 = 0x00FF;
const BUTTONS: u16 = 0x1F00;
/// Bits that may not be set in a SETofPOINTEREVENT.
const NOT_POINTER_EVENTS: u16 = 0x8003;

/// Deepest window nesting that is followed.
const MAX_DEPTH: usize = 64;
/// Most passive grabs one client may hold.
const MAX_PASSIVE_GRABS: usize = 4096;
/// Most input reports held back while a device is frozen.
const MAX_HELD: usize = 512;
/// Longest a synchronous grab may hold a report back.  The protocol sets no
/// limit, but there is one keyboard and one pointer, and a client that hangs
/// between a grab and its AllowEvents must not take them away for good.  The
/// limit is checked when the next report arrives; a frozen device without input
/// stays frozen.
const FREEZE_LIMIT_MS: u32 = 5000;

/// Server time in milliseconds, never 0 (which is CurrentTime in requests).
pub(super) fn server_time() -> u32 {
    let ms = crate::arch::x86_64::irq::get_ticks() * (1000 / crate::arch::x86_64::irq::TICK_HZ);
    (ms as u32).max(1)
}

/// Whether time `a` is later than `b`; server time wraps around.
fn later(a: u32, b: u32) -> bool { (a.wrapping_sub(b) as i32) > 0 }

// ── Window tree snapshot ─────────────────────────────────────────────────────

struct Node {
    id:       u32,
    parent:   u32,
    /// Client slot.
    slot:     usize,
    stack:    i64,
    /// Position in the parent, then on the screen.
    rel:      (i32, i32),
    abs:      (i32, i32),
    size:     (i32, i32),
    mask:     u32,
    no_propagate: u32,
    mapped:   bool,
    viewable: bool,
    /// Being destroyed, itself or with an ancestor.
    doomed:   bool,
    /// A top-level a window manager would manage: menus and tooltips
    /// (override-redirect) and InputOnly windows are left alone.
    managed:  bool,
    /// Override-redirect.
    popup:    bool,
    /// Has a frame of the desktop's window manager.
    framed:   bool,
}

/// All windows, ordered by id; the root comes first.
struct Tree(Vec<Node>);

impl Tree {
    fn build(srv: &Server) -> Tree { Tree::without(srv, &[]) }

    /// The windows once those in `doomed` (sorted) are about to be destroyed.
    fn without(srv: &Server, doomed: &[u32]) -> Tree {
        let mut t = Tree(vec![Node {
            id: ROOT, parent: 0, slot: usize::MAX, stack: 0, rel: (0, 0), abs: (0, 0),
            size: (proto::SCREEN_WIDTH as i32, proto::SCREEN_HEIGHT as i32),
            mask: 0, no_propagate: 0, mapped: true, viewable: true, doomed: false, managed: false,
            popup: false, framed: false,
        }]);
        for (slot, c) in srv.clients.iter().enumerate() {
            let Some(c) = c else { continue };
            for r in c.resources.entries.iter().flatten() {
                let resource::Resource { id, body: ResourceBody::Window(w) } = r else { continue };
                let going = doomed.binary_search(id).is_ok();
                t.0.push(Node {
                    id: *id, parent: w.parent, slot, stack: w.stack,
                    rel: (w.x as i32, w.y as i32), abs: (0, 0),
                    size: (w.width as i32, w.height as i32),
                    mask: w.event_mask, no_propagate: w.do_not_propagate,
                    mapped: w.mapped && !going, viewable: false, doomed: going,
                    // One that got its frame before it became override-redirect stays managed.
                    managed: w.frame.is_some() || !w.override_redirect && w.class != 2,
                    popup: w.override_redirect && w.frame.is_none(),
                    framed: w.frame.is_some(),
                });
            }
        }
        if let Some(m) = &srv.manager {
            // No client owns it, and as it is never mapped nothing is sent for it.
            let w = &m.window;
            t.0.push(Node {
                id: ewmh::WM_WINDOW, parent: ROOT, slot: usize::MAX, stack: w.stack, rel: (0, 0), abs: (0, 0),
                size: (1, 1), mask: 0, no_propagate: 0, mapped: false, viewable: false, doomed: false,
                managed: false, popup: true, framed: false,
            });
        }
        t.0.sort_unstable_by_key(|n| n.id);
        for i in 1..t.0.len() {
            let (mut x, mut y, mut shown, mut doomed) = (0, 0, true, false);
            let mut cur = Some(i);
            for _ in 0..MAX_DEPTH {
                let Some(j) = cur.filter(|&j| j != 0) else { break };
                let n = &t.0[j];
                x += n.rel.0; y += n.rel.1; shown &= n.mapped; doomed |= n.doomed;
                cur = t.index(n.parent);
            }
            let n = &mut t.0[i];
            n.abs = (x, y);
            n.viewable = shown && cur == Some(0); // reached the root
            n.doomed = doomed;
        }
        t
    }

    fn index(&self, id: u32) -> Option<usize> { self.0.binary_search_by_key(&id, |n| n.id).ok() }
    fn get(&self, id: u32) -> Option<&Node> { self.index(id).map(|i| &self.0[i]) }
    fn viewable(&self, id: u32) -> bool { self.get(id).map_or(false, |n| n.viewable) }

    /// The windows from the root down to `id`.
    fn path(&self, id: u32) -> Vec<u32> {
        let mut path = Vec::new();
        let mut cur = self.get(id);
        while let Some(n) = cur.filter(|_| path.len() < MAX_DEPTH) {
            path.push(n.id);
            cur = self.get(n.parent);
        }
        path.reverse();
        path
    }

    /// The path to the deepest viewable window that contains a screen point.  With
    /// frames, the root has the point if a frame's decorations or a native window
    /// are on top there.
    fn hit(&self, x: i32, y: i32) -> Vec<u32> {
        let mut path = vec![ROOT];
        let framed = if frame::enabled() { frame::at(x, y) } else { None };
        while let Some(n) = self.0.iter()
            .filter(|n| n.parent == path[path.len() - 1] && n.viewable
                && x >= n.abs.0 && y >= n.abs.1
                && x < n.abs.0 + n.size.0 && y < n.abs.1 + n.size.1
                && (!n.framed || framed == Some(n.id)))
            .max_by_key(|n| n.stack)
        {
            path.push(n.id);
        }
        path
    }
}

// ── Crossing and focus sequences ─────────────────────────────────────────────

/// One EnterNotify or FocusIn (`enter`), or LeaveNotify or FocusOut.
struct Step { enter: bool, window: u32, detail: u8 }

/// The events for a move from the window at path `a` to the one at path `b`, in
/// order.  Crossing and focus events share these rules.  An empty path is a
/// focus that is no window; a move to or from it is nonlinear.
fn walk(a: &[u32], b: &[u32]) -> Vec<Step> {
    let common = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    if common == a.len() && common == b.len() { return Vec::new(); }
    let (from, to, between) = if a.is_empty() || b.is_empty() {
            (NONLINEAR, NONLINEAR, NONLINEAR_VIRTUAL)
        } else if common == b.len() { (ANCESTOR, INFERIOR, VIRTUAL) }
        else if common == a.len() { (INFERIOR, ANCESTOR, VIRTUAL) }
        else { (NONLINEAR, NONLINEAR, NONLINEAR_VIRTUAL) };
    let mut steps = Vec::new();
    if let Some((&last, above)) = a.split_last() {
        steps.push(Step { enter: false, window: last, detail: from });
        steps.extend(above.iter().skip(common).rev()
            .map(|&window| Step { enter: false, window, detail: between }));
    }
    if let Some((&last, above)) = b.split_last() {
        steps.extend(above.iter().skip(common)
            .map(|&window| Step { enter: true, window, detail: between }));
        steps.push(Step { enter: true, window: last, detail: to });
    }
    steps
}

/// The events for a focus change from `a` to `b` while the pointer is in `p`.
/// The path of a focus is empty for None and just the root for PointerRoot.
fn focus_walk(a: &[u32], b: &[u32], p: &[u32]) -> Vec<Step> {
    if a == b { return Vec::new(); }
    let special = |f: &[u32]| if f.is_empty() { NONE } else { POINTER_ROOT };
    // Between a window and its inferior, the windows below them are told nothing
    // if the pointer is in the deeper of the two, below it or above it.
    let deeper = if a.len() > b.len() { a } else { b };
    let same_line = a.len() > 1 && b.len() > 1 && (a.starts_with(b) || b.starts_with(a))
        && (p.starts_with(deeper) || deeper.starts_with(p));
    // Windows below the focus `f` that lead to the pointer.  They are told as
    // well (detail Pointer).
    let below = |f: &[u32]| -> Vec<u32> {
        let skip = if f.len() > 1 { f.len() } else { 0 }; // PointerRoot: from the root on
        if f.is_empty() || !p.starts_with(f) || same_line { return Vec::new(); }
        p[skip..].to_vec()
    };
    let mut steps: Vec<Step> = below(a).into_iter().rev()
        .map(|window| Step { enter: false, window, detail: POINTER }).collect();
    if a.len() > 1 && b.len() > 1 {
        steps.extend(walk(a, b));
    } else {
        // To or from PointerRoot or None: nonlinear, through the root.
        if a.len() > 1 { steps.extend(walk(a, &[])); }
        else { steps.push(Step { enter: false, window: ROOT, detail: special(a) }); }
        if b.len() > 1 { steps.extend(walk(&[], b)); }
        else { steps.push(Step { enter: true, window: ROOT, detail: special(b) }); }
    }
    steps.extend(below(b).into_iter()
        .map(|window| Step { enter: true, window, detail: POINTER }));
    steps
}

// ── State ────────────────────────────────────────────────────────────────────

/// What ends an active grab, besides a request.
#[derive(Clone, Copy, PartialEq)]
enum Until { Request, ButtonsUp, KeyUp(u8) }

#[derive(Clone)]
struct ActiveGrab {
    slot:         usize,
    /// Path of the grab window.
    path:         Vec<u32>,
    owner_events: bool,
    /// Pointer events reported to the grab window (pointer grabs only).
    mask:         u32,
    confine_to:   u32,
    until:        Until,
}

impl ActiveGrab {
    fn window(&self) -> u32 { self.path.last().copied().unwrap_or(ROOT) }
}

/// A GrabButton or GrabKey, waiting for its button or key.
#[derive(Clone)]
struct PassiveGrab {
    dev:          usize,
    slot:         usize,
    window:       u32,
    /// Button or keycode; 0 is any.
    detail:       u8,
    modifiers:    u16,
    owner_events: bool,
    mask:         u32,
    sync:         [bool; 2],
    confine_to:   u32,
}

/// An input report as it arrived.
#[derive(Clone, Copy)]
struct Report { what: What, time: u32 }

#[derive(Clone, Copy)]
enum What { Motion(i16, i16), Button(u8, bool), Key(u8, bool) }

impl What {
    fn dev(&self) -> usize { if let What::Key(..) = self { KBD } else { PTR } }
}

/// What the next event reported to the grabbing client freezes again, after
/// AllowEvents SyncPointer or SyncKeyboard (`This`) or SyncBoth.
#[derive(Clone, Copy, PartialEq)]
enum Refreeze { No, This, Both }

struct Device {
    grab:      Option<ActiveGrab>,
    last_grab: u32,
    /// Whether the active pointer grab ([PTR]) and the active keyboard grab
    /// ([KBD]) freeze this device.
    frozen_by: [bool; 2],
    refreeze:  Refreeze,
    /// The report, and the state before it, that froze the device: what
    /// ReplayPointer and ReplayKeyboard process again.
    froze_on:  Option<(Report, u16)>,
}

impl Device {
    const fn new() -> Self {
        Device { grab: None, last_grab: 0, frozen_by: [false; 2], refreeze: Refreeze::No,
                 froze_on: None }
    }
}

pub(super) struct Seat {
    pointer:    (i16, i16),
    /// Path of the window the pointer is in; empty before the first look.
    path:       Vec<u32>,
    /// The top-level that got the press since which a button is down, and where.
    pressed:    (u32, (i16, i16)),
    /// Path of the focus window, when `Server::focus_window` is a window.
    focus_path: Vec<u32>,
    revert_to:  u8,
    /// Requests for the focus with an older time come too late.
    last_focus: u32,
    last_press: u32,
    dev:        [Device; 2],
    passive:    Vec<PassiveGrab>,
    /// Client and window that got a motion hint and must ask for the next.
    hinted:     Option<(usize, u32)>,
    /// Reports for a frozen device, oldest first.
    held:       VecDeque<Report>,
    /// Since when a client has kept a report waiting: the time of the freeze, or
    /// of the first report held since then if that came later.
    waiting_since: u32,
}

impl Seat {
    pub(super) const fn new() -> Self {
        Seat {
            pointer: ((proto::SCREEN_WIDTH / 2) as i16, (proto::SCREEN_HEIGHT / 2) as i16),
            path: Vec::new(), pressed: (0, (0, 0)), focus_path: Vec::new(), revert_to: REVERT_POINTER_ROOT, last_focus: 0, last_press: 0,
            dev: [Device::new(), Device::new()], passive: Vec::new(), hinted: None,
            held: VecDeque::new(), waiting_since: 0,
        }
    }

    fn frozen(&self, d: usize) -> bool { self.dev[d].frozen_by != [false; 2] }

    fn thaw(&mut self, d: usize) {
        self.dev[d].frozen_by = [false; 2];
        self.dev[d].froze_on = None;
    }

    /// Whether an active grab of the client in `slot` freezes device `d`.
    fn frozen_by_client(&self, d: usize, slot: usize) -> bool {
        (0..2).any(|k| self.dev[d].frozen_by[k] && self.holds(k, slot))
    }

    /// Whether the client in `slot` has device `d` actively grabbed.
    fn holds(&self, d: usize, slot: usize) -> bool {
        self.dev[d].grab.as_ref().map_or(false, |g| g.slot == slot)
    }

    /// End the freezes of device `d` on behalf of the client in `slot`.
    fn thaw_for(&mut self, d: usize, slot: usize) {
        for k in 0..2 { if self.holds(k, slot) { self.dev[d].frozen_by[k] = false; } }
        if !self.frozen(d) { self.dev[d].froze_on = None; }
    }
}

impl Server {
    pub(super) fn slot_of(&self, fd: u64) -> Option<usize> {
        self.clients.iter().position(|c| c.as_ref().map_or(false, |c| c.fd == fd))
    }

    fn pointer_path(&self) -> Vec<u32> {
        if self.seat.path.is_empty() { vec![ROOT] } else { self.seat.path.clone() }
    }

    /// The window the pointer is in.
    pub(super) fn pointer_window(&self) -> u32 { self.seat.path.last().copied().unwrap_or(ROOT) }

    fn focus_path(&self) -> Vec<u32> {
        match self.focus_window {
            0 => Vec::new(),
            ROOT => vec![ROOT],
            _ => self.seat.focus_path.clone(),
        }
    }

    // ── Selection and delivery ───────────────────────────────────────────────

    /// The clients that selected any of `bits` on a window.
    fn selecting(&self, t: &Tree, window: u32, bits: u32) -> Vec<usize> {
        if window == ROOT {
            return (0..MAX_CLIENTS).filter(|&i| self.clients[i].as_ref()
                .map_or(false, |c| c.root_event_mask & bits != 0)).collect();
        }
        t.get(window).filter(|n| n.mask & bits != 0).map(|n| vec![n.slot]).unwrap_or_default()
    }

    /// Search `path` from its end up to index `top` for a window on which some
    /// client selected any of `bits`.
    fn propagate(&self, t: &Tree, path: &[u32], top: usize, bits: u32) -> Option<(u32, Vec<usize>)> {
        for &w in path[top..].iter().rev() {
            let who = self.selecting(t, w, bits);
            if !who.is_empty() { return Some((w, who)); }
            if t.get(w).map_or(true, |n| n.no_propagate & bits != 0) { return None; }
        }
        None
    }

    /// Where an event of device `d` goes when no grab interferes.
    fn normal_target(&self, t: &Tree, d: usize, bits: u32) -> Option<(u32, Vec<usize>)> {
        let path = self.pointer_path();
        if d == PTR || self.focus_window == ROOT { return self.propagate(t, &path, 0, bits); }
        let focus = self.focus_window;
        if let Some(top) = path.iter().position(|&w| w == focus) {
            let found = self.propagate(t, &path, top, bits);
            if found.is_some() { return found; }
        }
        Some((focus, self.selecting(t, focus, bits))).filter(|(_, who)| !who.is_empty())
    }

    /// Send a device or crossing event for `window` to the clients in `who`.
    /// `source` is the path of the window the event comes from.
    fn send_input(&self, t: &Tree, window: u32, who: &[usize], source: &[u32], ev: event::Input) {
        let Some(n) = t.get(window) else { return };
        let child = source.iter().position(|&w| w == window)
            .and_then(|i| source.get(i + 1)).copied().unwrap_or(0);
        let (x, y) = self.seat.pointer;
        let bytes = ev.encode(window, child, (x, y),
            ((x as i32 - n.abs.0) as i16, (y as i32 - n.abs.1) as i16));
        for &i in who {
            if let Some(c) = &self.clients[i] { c.send_event(bytes); }
        }
    }

    /// Report a device event, to the grabbing client if the device is grabbed.
    /// Returns whether the grabbing client got it.
    fn deliver(&mut self, t: &Tree, d: usize, bits: u32, mut ev: event::Input) -> bool {
        let normal = self.normal_target(t, d, bits);
        let (window, who, mask) = match (&self.seat.dev[d].grab, normal) {
            (None, None) => return false,
            (None, Some((w, who))) => (w, who, None),
            (Some(g), Some((w, who))) if g.owner_events && who.contains(&g.slot) =>
                (w, vec![g.slot], None),
            (Some(g), _) => {
                // Key events of a keyboard grab are always reported.
                if d == PTR && g.mask & bits == 0 { return false; }
                (g.window(), vec![g.slot], Some(g.mask))
            }
        };
        let source = self.pointer_path();
        if ev.kind != proto::EVENT_MOTION_NOTIFY {
            self.send_input(t, window, &who, &source, ev);
            return self.seat.dev[d].grab.is_some();
        }
        for i in who {
            // PointerMotionHint: one event, then silence until the client asks
            // or something else happens.
            let mask = mask.unwrap_or_else(|| self.selection(t, window, i));
            let hint = mask & proto::EVENT_MASK_POINTER_MOTION_HINT != 0;
            if hint {
                if self.seat.hinted == Some((i, window)) { continue; }
                self.seat.hinted = Some((i, window));
            }
            ev.detail = hint as u8;
            self.send_input(t, window, &[i], &source, ev);
        }
        self.seat.dev[d].grab.is_some()
    }

    /// The event mask of the client in `slot` on `window`.
    fn selection(&self, t: &Tree, window: u32, slot: usize) -> u32 {
        if window == ROOT { return self.clients[slot].as_ref().map_or(0, |c| c.root_event_mask); }
        t.get(window).filter(|n| n.slot == slot).map_or(0, |n| n.mask)
    }

    // ── Crossing and focus events ────────────────────────────────────────────

    fn send_crossing(&self, t: &Tree, from: &[u32], to: &[u32], mode: u8) {
        let focus = self.focus_path();
        for Step { enter, window, detail } in walk(from, to) {
            let (kind, bits, side) = if enter {
                (proto::EVENT_ENTER_NOTIFY, proto::EVENT_MASK_ENTER_WINDOW, to)
            } else {
                (proto::EVENT_LEAVE_NOTIFY, proto::EVENT_MASK_LEAVE_WINDOW, from)
            };
            let who = match &self.seat.dev[PTR].grab {
                None => self.selecting(t, window, bits),
                Some(g) => {
                    let grabbed = window == g.window() && g.mask & bits != 0;
                    let own = g.owner_events && self.selection(t, window, g.slot) & bits != 0;
                    if grabbed || own { vec![g.slot] } else { continue }
                }
            };
            // The flag says whether the window is the focus window or inside it.
            let at = side.iter().position(|&w| w == window).map_or(0, |i| i + 1);
            let in_focus = !focus.is_empty() && side[..at].starts_with(&focus);
            self.send_input(t, window, &who, side, event::Input {
                kind, detail, time: server_time(), state: self.input.mask(),
                tail: [mode, 0x02 | in_focus as u8],
            });
        }
    }

    fn send_focus(&self, t: &Tree, steps: Vec<Step>, mode: u8) {
        for Step { enter, window, detail } in steps {
            for i in self.selecting(t, window, proto::EVENT_MASK_FOCUS_CHANGE) {
                if let Some(c) = &self.clients[i] {
                    c.send_event(event::encode_focus(enter, detail, window, mode));
                }
            }
        }
    }

    /// Move the focus to the window at `path` (see [`focus_walk`]); returns the
    /// events that are due, so that the caller can place them after others.
    fn move_focus(&mut self, path: Vec<u32>, revert_to: u8) -> (Vec<Step>, u8) {
        let steps = focus_walk(&self.focus_path(), &path, &self.pointer_path());
        self.focus_window = path.last().copied().unwrap_or(0);
        self.seat.focus_path = path;
        self.seat.revert_to = revert_to;
        (steps, if self.seat.dev[KBD].grab.is_some() { WHILE_GRABBED } else { NORMAL })
    }

    /// Bring everything in line with the windows as they are now: grabs of
    /// windows that cannot be seen end, the focus leaves them, and the pointer
    /// is in whatever window lies under it.
    fn settle(&mut self, t: &Tree) {
        self.seat.passive.retain(|g| t.get(g.window).map_or(false, |n| !n.doomed));
        for d in [PTR, KBD] {
            let ends = self.seat.dev[d].grab.as_ref().map_or(false, |g|
                !t.viewable(g.window()) || (g.confine_to != 0 && !t.viewable(g.confine_to)));
            if ends { self.release(t, d); }
        }
        self.track_pointer(t);
        // With frames, the next window takes over from the active one.
        if let Some(next) = frame::successor(self, |id| t.viewable(id)) {
            let (steps, mode) = self.move_focus(next.map_or(Vec::new(), |id| vec![ROOT, id]),
                REVERT_POINTER_ROOT);
            self.send_focus(t, steps, mode);
        }
        if self.focus_window > ROOT && !t.viewable(self.focus_window) {
            let (path, revert) = match self.seat.revert_to {
                REVERT_PARENT => {
                    let mut path = self.focus_path();
                    while path.last().map_or(false, |&w| !t.viewable(w)) { path.pop(); }
                    (path, 0)
                }
                REVERT_POINTER_ROOT => (vec![ROOT], REVERT_POINTER_ROOT),
                _ => (Vec::new(), 0),
            };
            let (steps, mode) = self.move_focus(path, revert);
            self.send_focus(t, steps, mode);
        }
    }

    /// Find the window under the pointer; returns whether it is another one.
    fn track_pointer(&mut self, t: &Tree) -> bool {
        let (x, y) = self.seat.pointer;
        let (from, to) = (self.pointer_path(), t.hit(x as i32, y as i32));
        if from == to { return false; }
        self.seat.hinted = None;
        self.seat.path = to.clone();
        self.send_crossing(t, &from, &to, NORMAL);
        true
    }

    // ── Focus policy without a client that manages windows ───────────────────

    /// Whether a client manages the top-level windows (ICCCM, section 4): it has
    /// selected SubstructureRedirect on the root.
    fn has_window_manager(&self) -> bool {
        self.clients.iter().flatten()
            .any(|c| c.root_event_mask & proto::EVENT_MASK_SUBSTRUCTURE_REDIRECT != 0)
    }

    /// Give the focus to a top-level window and raise it, unless a window
    /// manager decides about that or the focus is in the window already.  A framed
    /// window also becomes the desktop's active one, and is raised in any case.
    /// Whether the window selected FocusChange plays no part.  `new` says that it
    /// has just been mapped.
    ///
    /// The focus has changed at the time of the last press: the click that did it, or
    /// what the user did before a program showed the window.  A request of a client
    /// with that time or a later one still counts, an older one does not.
    fn focus_top_level(&mut self, t: &Tree, top: u32, new: bool) -> Option<(Vec<Step>, u8)> {
        let n = t.get(top).filter(|n| n.managed && n.viewable && n.parent == ROOT)?;
        let framed = frame::bring_forward(self, top);
        if (self.has_window_manager() && !framed) || self.focus_path().get(1) == Some(&top) { return None; }
        if framed {} else if new { self.put_on_top(n); } else { draw::raise(self, top); }
        self.focus_changed(self.seat.last_press);
        Some(self.move_focus(vec![ROOT, top], REVERT_POINTER_ROOT))
    }

    /// Note when the focus changed, unless that was before the last change.
    fn focus_changed(&mut self, time: u32) {
        if later(time, self.seat.last_focus) { self.seat.last_focus = time; }
    }

    /// Put a window that has just been mapped above its siblings.  All of it was
    /// exposed by that, so nothing more is due (see [`draw::raise`]).
    fn put_on_top(&mut self, n: &Node) {
        if let Some(w) = self.clients[n.slot].as_mut().and_then(|c| c.resources.get_window_mut(n.id)) {
            w.stack = draw::next_stack();
        }
        crate::gui::compositor::damage_rect(n.abs.0, n.abs.1, n.size.0, n.size.1);
    }

    // ── Active grabs ─────────────────────────────────────────────────────────

    /// Start an active grab of device `d`.  `sync` says which devices it
    /// freezes; `cause` is the report that set off a passive grab.
    fn activate(&mut self, t: &Tree, d: usize, grab: ActiveGrab, sync: [bool; 2], time: u32,
                cause: Option<(Report, u16)>) {
        let old = self.seat.dev[d].grab.take();
        for k in 0..2 { self.seat.dev[k].frozen_by[d] = false; }
        if d == PTR {
            let from = old.map_or_else(|| self.pointer_path(), |g| g.path);
            self.send_crossing(t, &from, &grab.path, GRAB);
        } else {
            let from = old.map_or_else(|| self.focus_path(), |g| g.path);
            self.send_focus(t, focus_walk(&from, &grab.path, &self.pointer_path()), GRAB);
        }
        let slot = grab.slot;
        let dev = &mut self.seat.dev[d];
        dev.grab = Some(grab);
        dev.last_grab = time;
        dev.refreeze = Refreeze::No;
        dev.froze_on = None;
        for k in 0..2 {
            if sync[k] { self.freeze(k, d); } else { self.seat.thaw_for(k, slot); }
        }
        if sync[d] { self.seat.dev[d].froze_on = cause; }
    }

    /// Freeze device `d` on behalf of the active grab of device `by`.
    fn freeze(&mut self, d: usize, by: usize) {
        if !self.seat.frozen(PTR) && !self.seat.frozen(KBD) { self.seat.waiting_since = server_time(); }
        self.seat.dev[d].frozen_by[by] = true;
    }

    /// End the active grab of device `d`, if there is one.
    fn release(&mut self, t: &Tree, d: usize) {
        let Some(g) = self.seat.dev[d].grab.take() else { return };
        for k in 0..2 { self.seat.dev[k].frozen_by[d] = false; }
        self.seat.dev[d].refreeze = Refreeze::No;
        self.seat.dev[d].froze_on = None;
        if d == PTR {
            self.send_crossing(t, &g.path, &self.pointer_path(), UNGRAB);
        } else {
            self.send_focus(t, focus_walk(&g.path, &self.focus_path(), &self.pointer_path()), UNGRAB);
        }
    }

    /// The passive grab that a press sets off: the one nearest to the root.  A
    /// replayed press passes over grabs down to and including `below`.
    fn passive_match(&self, t: &Tree, d: usize, detail: u8, state: u16, below: Option<u32>)
        -> Option<PassiveGrab> {
        let mut path = self.pointer_path();
        if d == KBD {
            // On the way to the focus window, or below it to the pointer.
            let focus = self.focus_path();
            if focus.is_empty() || !path.starts_with(&focus) { path = focus; }
        }
        let first = below.and_then(|w| path.iter().position(|&p| p == w)).map_or(0, |i| i + 1);
        path[first..].iter().find_map(|&w| self.seat.passive.iter().find(|g|
            g.dev == d && g.window == w && (g.detail == 0 || g.detail == detail)
            && (g.modifiers == ANY_MODIFIER || g.modifiers == state & MODIFIERS)
            && (g.confine_to == 0 || t.viewable(g.confine_to)))).cloned()
    }

    // ── Processing of input reports ──────────────────────────────────────────

    /// Take in a report and process everything that is not held back.
    fn report(&mut self, what: What) {
        let time = server_time();
        // Kept apart from the reports: held motion is replaced by newer motion.
        if self.seat.held.is_empty() { self.seat.waiting_since = time; }
        if self.seat.held.len() >= MAX_HELD
            || later(time, self.seat.waiting_since.wrapping_add(FREEZE_LIMIT_MS))
        {
            crate::serial_println!("[X11] input frozen by a grab for too long: going on");
            for d in [PTR, KBD] { self.seat.thaw(d); self.seat.dev[d].refreeze = Refreeze::No; }
            self.drain();
        }
        let r = Report { what, time };
        match (what, self.seat.held.back_mut()) {
            (What::Motion(..), Some(last)) if matches!(last.what, What::Motion(..)) => *last = r,
            _ => self.seat.held.push_back(r),
        }
        self.drain();
    }

    /// Process reports, in order, for every device that is not frozen.
    fn drain(&mut self) {
        while let Some(i) = self.seat.held.iter().position(|r| !self.seat.frozen(r.what.dev())) {
            let Some(r) = self.seat.held.remove(i) else { break };
            // Events report the modifiers and buttons held just before them.
            let state = self.input.mask();
            let changes = match r.what {
                What::Motion(x, y) => { self.move_pointer(x, y, state, r.time); false }
                What::Button(button, down) => self.input.button(button, down),
                What::Key(keycode, down) => self.input.key(keycode, down),
            };
            if changes {
                self.seat.hinted = None;
                self.transition(r, state, None);
            }
        }
    }

    fn move_pointer(&mut self, x: i16, y: i16, state: u16, time: u32) {
        self.seat.pointer = (x, y);
        let t = Tree::build(self);
        // A move into another window is reported by the crossing events instead
        // of a MotionNotify.  A grab window is told in any case: it may have
        // selected no crossing events, and it has to learn where a drag ends.
        if self.track_pointer(&t) && self.seat.dev[PTR].grab.is_none() { return; }
        let mut bits = proto::EVENT_MASK_POINTER_MOTION;
        if state & BUTTONS != 0 {
            // Button1Motion to Button5Motion lie in the event mask where the
            // buttons lie in the state.
            bits |= proto::EVENT_MASK_BUTTON_MOTION | (state & BUTTONS) as u32;
        }
        self.deliver(&t, PTR, bits, event::Input::device(proto::EVENT_MOTION_NOTIFY, 0, state, time));
    }

    /// Route a button or key that changed.  `below` is set for a replay.
    fn transition(&mut self, r: Report, state: u16, below: Option<u32>) {
        let (d, detail, down) = match r.what {
            What::Button(b, down) => (PTR, b, down),
            What::Key(k, down) => (KBD, k, down),
            What::Motion(..) => return,
        };
        let (kind, bits) = match (d, down) {
            (PTR, true) => (proto::EVENT_BUTTON_PRESS, proto::EVENT_MASK_BUTTON_PRESS),
            (PTR, _)    => (proto::EVENT_BUTTON_RELEASE, proto::EVENT_MASK_BUTTON_RELEASE),
            (_, true)   => (proto::EVENT_KEY_PRESS, proto::EVENT_MASK_KEY_PRESS),
            _           => (proto::EVENT_KEY_RELEASE, proto::EVENT_MASK_KEY_RELEASE),
        };
        let ev = event::Input::device(kind, detail, state, r.time);
        if down && below.is_none() { self.seat.last_press = r.time; }
        let mut t = Tree::build(self);
        if d == PTR && down && state & BUTTONS == 0 {
            self.seat.pressed = (self.pointer_path().get(1).copied().unwrap_or(0), self.seat.pointer);
        }
        if down && self.seat.dev[d].grab.is_none() {
            if d == PTR {
                let top = self.pointer_path().get(1).copied().unwrap_or(0);
                if let Some((steps, mode)) = self.focus_top_level(&t, top, false) {
                    self.send_focus(&t, steps, mode);
                    t = Tree::build(self); // raised
                }
            }
            let grab = if d == KBD || state & BUTTONS == 0 {
                self.passive_match(&t, d, detail, state, below)
            } else { None };
            if let Some(g) = grab {
                let until = if d == PTR { Until::ButtonsUp } else { Until::KeyUp(detail) };
                self.activate(&t, d, ActiveGrab {
                    slot: g.slot, path: t.path(g.window), owner_events: g.owner_events,
                    mask: g.mask, confine_to: g.confine_to, until,
                }, g.sync, r.time, Some((r, state)));
                // The press that sets off a grab is reported to the grab window.
                self.send_input(&t, g.window, &[g.slot], &self.pointer_path(), ev);
                return;
            }
            if d == PTR {
                // A press that is delivered grabs the pointer for its receiver
                // until the last button is up.
                let Some((window, who)) = self.normal_target(&t, PTR, bits) else { return };
                let mask = self.selection(&t, window, who[0]);
                self.activate(&t, PTR, ActiveGrab {
                    slot: who[0], path: t.path(window), mask, confine_to: 0,
                    owner_events: mask & proto::EVENT_MASK_OWNER_GRAB_BUTTON != 0,
                    until: Until::ButtonsUp,
                }, [false; 2], r.time, None);
            }
        }
        let reported = self.deliver(&t, d, bits, ev);
        let over = match self.seat.dev[d].grab.as_ref().map(|g| g.until) {
            Some(Until::ButtonsUp) => self.input.mask() & BUTTONS == 0,
            Some(Until::KeyUp(k)) => !down && k == detail,
            _ => false,
        };
        if over {
            self.release(&t, d);
        } else if reported && self.seat.dev[d].refreeze != Refreeze::No {
            let both = core::mem::replace(&mut self.seat.dev[d].refreeze, Refreeze::No) == Refreeze::Both;
            self.freeze(d, d);
            if both {
                self.freeze(1 - d, d);
                self.seat.dev[1 - d].refreeze = Refreeze::No;
            }
            self.seat.dev[d].froze_on = Some((r, state));
        }
    }

    /// Whether key events go to X clients at the moment.
    fn takes_keys(&self) -> bool {
        self.seat.dev[KBD].grab.is_some() || self.focus_window > ROOT
            || (self.focus_window == ROOT && self.seat.path.len() > 1 && !frame::native_active())
    }
}

// ── Entry points for the input pump ──────────────────────────────────────────

/// Report a key transition.  `keycode` is the X keycode (8 to 255).  Returns
/// whether the key belongs to X: if not, the server has only noted its state,
/// so that modifiers are right when the keyboard comes back to a client.
pub fn inject_key_event(keycode: u8, pressed: bool) -> bool {
    let mut srv = SERVER.lock();
    if !srv.initialized { return false; }
    let before = srv.takes_keys();
    srv.report(What::Key(keycode, pressed));
    before || srv.takes_keys()
}

/// Report the pointer at screen position `rx`, `ry`, and the buttons that
/// changed.  Bits 0, 1 and 2 of the button masks are buttons 1, 2 and 3.
pub fn inject_mouse_event(rx: i16, ry: i16, buttons: u8, prev_buttons: u8) {
    let mut srv = SERVER.lock();
    if !srv.initialized { return; }
    srv.report(What::Motion(rx, ry));
    for bit in 0..3 {
        if (buttons ^ prev_buttons) & (1 << bit) != 0 {
            srv.report(What::Button(bit + 1, buttons & (1 << bit) != 0));
        }
    }
}

/// Whether a click at this screen position is for an X client: the point is in
/// an X window that is on top there, or a client has grabbed the pointer.
pub fn claims_pointer(x: i32, y: i32) -> bool {
    let srv = SERVER.lock();
    srv.initialized
        && (srv.seat.dev[PTR].grab.is_some() || Tree::build(&srv).hit(x, y).len() > 1)
}

/// Do this unless a client has an active grab.  None can begin meanwhile.
pub fn unless_grabbed(f: impl FnOnce()) {
    let srv = SERVER.lock();
    if srv.seat.dev.iter().all(|dev| dev.grab.is_none()) { f(); }
}

/// The user has turned to one of the desktop's own windows: X has no focus
/// until a click on an X window, or a client, sets it again.
pub fn release_focus() {
    let mut srv = SERVER.lock();
    if !srv.initialized || srv.focus_window == 0 { return; }
    let t = Tree::build(&srv);
    let (steps, mode) = srv.move_focus(Vec::new(), 0);
    srv.send_focus(&t, steps, mode);
}

// ── Entry points for the rest of the server ──────────────────────────────────

impl Server {
    /// The top-level window the focus is in.
    pub(super) fn focus_top(&self) -> Option<u32> { self.focus_path().get(1).copied() }
}

/// The framed window `top` has become the active one, or a native window, because of
/// something at `time`.  The focus stays where it is if it is inside.
pub(super) fn follow_active(srv: &mut Server, top: Option<u32>, time: u32) {
    let t = Tree::build(srv);
    let there = if top.is_some() { srv.focus_top() == top } else { srv.focus_window == 0 };
    if !there {
        let (steps, mode) = srv.move_focus(top.map_or(Vec::new(), |id| vec![ROOT, id]), REVERT_POINTER_ROOT);
        srv.send_focus(&t, steps, mode);
    }
    // A client may still answer an earlier click: its SetInputFocus with the time
    // of that must not take the focus from this window.
    if !there || top.is_none() { srv.focus_changed(time); }
    srv.settle(&t);
    srv.drain();
}

/// The pointer is at `x`, `y` after a step of a drag that windows took part in and
/// no client.
pub(super) fn pointer_at(srv: &mut Server, (x, y): (i32, i32)) {
    srv.seat.pointer = (x as i16, y as i16);
    windows_changed_locked(srv);
}

/// The desktop goes on with the press of button 1 in the top-level `top` as a drag.  To
/// X the button is up from now on, without an event, as when a window manager grabs the
/// pointer.  Returns where the press was, or `None` if there is no such press or if
/// a client holds the pointer by its own request.
pub(super) fn take_button(srv: &mut Server, top: u32) -> Option<(i32, i32)> {
    let (pressed, (x, y)) = srv.seat.pressed;
    let ours = srv.seat.dev[PTR].grab.as_ref().map_or(true, |g|
        g.until == Until::ButtonsUp && g.path.get(1) == Some(&top));
    let only = srv.input.mask() & BUTTONS == 1 << 8;
    if pressed != top || !ours || !only || srv.seat.frozen(PTR) { return None; }
    srv.input.button(1, false);
    let t = Tree::build(srv);
    srv.release(&t, PTR);
    Some((x as i32, y as i32))
}

/// Whether each client whose active grab [`end_grabs`] would interfere with owns one of
/// these windows.  A grab that ends with the release of a button or key is not
/// interfered with, unless it freezes something or will do so with the next event.
pub(super) fn grabs_belong_to(srv: &Server, windows: &[u32]) -> bool {
    [PTR, KBD].into_iter().all(|d| {
        let Some(g) = &srv.seat.dev[d].grab else { return true };
        let harmless = g.until != Until::Request && srv.seat.dev[d].refreeze == Refreeze::No
            && srv.seat.dev.iter().all(|dev| !dev.frozen_by[d]);
        harmless || srv.clients[g.slot].as_ref().map_or(true, |c| windows.iter().any(|&w| c.owns_id(w)))
    })
}

/// The user takes the keyboard and the pointer back: active grabs end, and no input
/// stays held back.  The caller has seen to it that they are of clients from which it
/// may be taken ([`grabs_belong_to`]).  A grab that ends with the release of
/// a button or key goes on until then, so that its client hears of that.
pub(super) fn end_grabs(srv: &mut Server) {
    let t = Tree::build(srv);
    for d in [PTR, KBD] {
        if srv.seat.dev[d].grab.as_ref().map_or(false, |g| g.until == Until::Request) { srv.release(&t, d); }
    }
    // A key that was held back can set off a synchronous GrabKey, which freezes the
    // keyboard again.  Every round but the last one takes at least one report.
    loop {
        for d in [PTR, KBD] { srv.seat.thaw(d); srv.seat.dev[d].refreeze = Refreeze::No; }
        if srv.seat.held.is_empty() { break; }
        srv.drain();
    }
}

/// Windows were mapped, unmapped, moved or resized.
pub(super) fn windows_changed() { windows_changed_locked(&mut SERVER.lock()); }

pub(super) fn windows_changed_locked(srv: &mut Server) {
    let t = Tree::build(srv);
    srv.settle(&t);
    srv.drain();
}

/// A window has gone from unmapped to mapped.  When there is no window manager to
/// decide about it, a new top-level gets the focus and is raised.  A menu or
/// tooltip (override-redirect) is only raised: its parent may have been since the
/// menu was created.
pub(super) fn window_mapped(window: u32) {
    let mut srv = SERVER.lock();
    let mut t = Tree::build(&srv);
    let focus = srv.focus_top_level(&t, window, true);
    let popup = t.get(window).filter(|n| n.popup && n.parent == ROOT && !srv.has_window_manager());
    if let Some(n) = popup { srv.put_on_top(n); }
    if focus.is_some() || popup.is_some() { t = Tree::build(&srv); }
    srv.settle(&t);
    if let Some((steps, mode)) = focus { srv.send_focus(&t, steps, mode); }
    srv.drain();
}

/// Windows (sorted by id) are about to be destroyed with their inferiors, which
/// begins with unmapping them.  The caller removes them and calls
/// [`windows_changed_locked`], all under one lock: input that is processed in
/// between, held or new, would find the windows still there.
pub(super) fn windows_going(srv: &mut Server, windows: &[u32]) {
    for &w in windows { frame::unmanage(srv, w, false); }
    let t = Tree::without(srv, windows);
    srv.settle(&t);
}

/// The client that was in `slot` has gone, and its windows with it (X protocol,
/// section 10).
pub(super) fn client_gone(srv: &mut Server, slot: usize) {
    srv.seat.passive.retain(|g| g.slot != slot);
    if srv.seat.hinted.map_or(false, |(i, _)| i == slot) { srv.seat.hinted = None; }
    let t = Tree::build(srv);
    for d in [PTR, KBD] { if srv.seat.holds(d, slot) { srv.release(&t, d); } }
    srv.settle(&t);
    if srv.clients.iter().all(|c| c.is_none()) {
        // The last connection resets the server.
        srv.focus_window = ROOT;
        (srv.seat.last_focus, srv.seat.last_press) = (0, 0);
        for d in [PTR, KBD] { srv.seat.dev[d].last_grab = 0; }
    }
    srv.drain();
}

// ── Requests ─────────────────────────────────────────────────────────────────

/// Run `f` for the requesting client if the request has at least `len` bytes; an
/// error it returns, as (code, value), goes to the client.
fn request(fd: u64, data: &[u8], len: usize,
           f: impl FnOnce(&mut Server, usize) -> Result<(), (u8, u32)>) {
    let mut srv = SERVER.lock();
    let Some(slot) = srv.slot_of(fd) else { return };
    let r = if data.len() < len { Err((proto::ERR_LENGTH, 0)) } else { f(&mut *srv, slot) };
    if let (Err((code, value)), Some(c)) = (r, &srv.clients[slot]) {
        c.send_error(code, value, data[0]);
    }
}

fn known_window(t: &Tree, id: u32) -> Result<&Node, (u8, u32)> {
    t.get(id).ok_or((proto::ERR_WINDOW, id))
}

/// Decode a pointer-mode and keyboard-mode pair: true is Synchronous.
fn sync_modes(pointer: u8, keyboard: u8) -> Result<[bool; 2], (u8, u32)> {
    for m in [pointer, keyboard] { if m > 1 { return Err((proto::ERR_VALUE, m as u32)); } }
    Ok([pointer == 0, keyboard == 0])
}

/// The time a request takes effect, or None if it is out of date: before `last`
/// or in the future.  0 is CurrentTime.
fn effective_time(time: u32, last: u32) -> Option<u32> {
    let now = server_time();
    if time == 0 { return Some(now); }
    if later(last, time) || later(time, now) { None } else { Some(time) }
}

/// The time of a request to change the focus, or None if it is out of date.
pub(super) fn focus_time(srv: &Server, time: u32) -> Option<u32> { effective_time(time, srv.seat.last_focus) }

/// When the user last pressed a key or a button that X was told of.
pub(super) fn user_time(srv: &Server) -> u32 { srv.seat.last_press }

/// GrabPointer (26) and GrabKeyboard (31).
pub(super) fn op_grab_device(fd: u64, data: &[u8], seq: u16) {
    let d = if data[0] == proto::OP_GRAB_POINTER { PTR } else { KBD };
    request(fd, data, if d == PTR { 24 } else { 16 }, |srv, slot| {
        let t = Tree::build(srv);
        let window = r32(data, 4);
        let (mask, confine_to, time, modes) = if d == PTR {
            (r16(data, 8), r32(data, 12), r32(data, 20), sync_modes(data[10], data[11])?)
        } else {
            (0, 0, r32(data, 8), sync_modes(data[12], data[13])?)
        };
        known_window(&t, window)?;
        if confine_to != 0 { known_window(&t, confine_to)?; }
        if mask & NOT_POINTER_EVENTS != 0 { return Err((proto::ERR_VALUE, mask as u32)); }
        let dev = &srv.seat.dev[d];
        let status = if dev.grab.is_some() && !srv.seat.holds(d, slot) { 1 } // AlreadyGrabbed
            else if srv.seat.frozen(d) && !srv.seat.frozen_by_client(d, slot) { 4 } // Frozen
            else if !t.viewable(window) || (confine_to != 0 && !t.viewable(confine_to)) { 3 } // NotViewable
            else if let Some(time) = effective_time(time, dev.last_grab) {
                srv.activate(&t, d, ActiveGrab {
                    slot, path: t.path(window), owner_events: data[1] != 0,
                    mask: mask as u32, confine_to, until: Until::Request,
                }, modes, time, None);
                // The menu does not stay open when a client takes the input.
                crate::gui::content::close_start_menu();
                0 // Success
            } else { 2 }; // InvalidTime
        let mut b = [0u8; 32];
        b[0] = 1; b[1] = status; w16(&mut b, 2, seq);
        if let Some(c) = &srv.clients[slot] { c.send(&b); }
        srv.drain();
        Ok(())
    });
}

/// UngrabPointer (27) and UngrabKeyboard (32).
pub(super) fn op_ungrab_device(fd: u64, data: &[u8]) {
    let d = if data[0] == proto::OP_UNGRAB_POINTER { PTR } else { KBD };
    request(fd, data, 8, |srv, slot| {
        if srv.seat.holds(d, slot)
            && effective_time(r32(data, 4), srv.seat.dev[d].last_grab).is_some()
        {
            let t = Tree::build(srv);
            srv.release(&t, d);
            srv.drain();
        }
        Ok(())
    });
}

/// GrabButton (28) and GrabKey (33).
pub(super) fn op_grab_passive(fd: u64, data: &[u8]) {
    let d = if data[0] == proto::OP_GRAB_BUTTON { PTR } else { KBD };
    request(fd, data, if d == PTR { 24 } else { 16 }, |srv, slot| {
        let t = Tree::build(srv);
        let window = r32(data, 4);
        let (mask, sync, confine_to, detail, modifiers) = if d == PTR {
            (r16(data, 8), sync_modes(data[10], data[11])?, r32(data, 12), data[20], r16(data, 22))
        } else {
            (0, sync_modes(data[11], data[12])?, 0, data[10], r16(data, 8))
        };
        known_window(&t, window)?;
        if confine_to != 0 { known_window(&t, confine_to)?; }
        check_combination(d, detail, modifiers)?;
        if mask & NOT_POINTER_EVENTS != 0 { return Err((proto::ERR_VALUE, mask as u32)); }
        let overlaps = |g: &PassiveGrab| g.dev == d && g.window == window
            && (g.detail == 0 || detail == 0 || g.detail == detail)
            && (g.modifiers == ANY_MODIFIER || modifiers == ANY_MODIFIER || g.modifiers == modifiers);
        if srv.seat.passive.iter().any(|g| g.slot != slot && overlaps(g)) {
            return Err((proto::ERR_ACCESS, 0));
        }
        // The new grab replaces the client's earlier ones that it covers, and is
        // found before one that covers more.
        srv.seat.passive.retain(|g| !(g.slot == slot
            && covers(d, window, detail, modifiers, g)));
        if srv.seat.passive.iter().filter(|g| g.slot == slot).count() >= MAX_PASSIVE_GRABS {
            return Err((proto::ERR_ALLOC, 0));
        }
        srv.seat.passive.insert(0, PassiveGrab {
            dev: d, slot, window, detail, modifiers, owner_events: data[1] != 0,
            mask: mask as u32, sync, confine_to,
        });
        Ok(())
    });
}

/// Whether the combination `detail` and `modifiers` includes all of grab `g`.
fn covers(d: usize, window: u32, detail: u8, modifiers: u16, g: &PassiveGrab) -> bool {
    g.dev == d && g.window == window && (detail == 0 || g.detail == detail)
        && (modifiers == ANY_MODIFIER || g.modifiers == modifiers)
}

fn check_combination(d: usize, detail: u8, modifiers: u16) -> Result<(), (u8, u32)> {
    if modifiers != ANY_MODIFIER && modifiers & !MODIFIERS != 0 {
        return Err((proto::ERR_VALUE, modifiers as u32));
    }
    if d == KBD && detail != 0 && detail < keymap::MIN_KEYCODE {
        return Err((proto::ERR_VALUE, detail as u32));
    }
    Ok(())
}

/// UngrabButton (29) and UngrabKey (34).  A single combination cannot be taken
/// out of a grab made with AnyModifier, AnyButton or AnyKey.
pub(super) fn op_ungrab_passive(fd: u64, data: &[u8]) {
    let d = if data[0] == proto::OP_UNGRAB_BUTTON { PTR } else { KBD };
    request(fd, data, 12, |srv, slot| {
        let (detail, window, modifiers) = (data[1], r32(data, 4), r16(data, 8));
        known_window(&Tree::build(srv), window)?;
        check_combination(d, detail, modifiers)?;
        srv.seat.passive.retain(|g| !(g.slot == slot && covers(d, window, detail, modifiers, g)));
        Ok(())
    });
}

/// ChangeActivePointerGrab (30).  The cursor is accepted and unused: the server
/// draws one pointer shape.
pub(super) fn op_change_active_pointer_grab(fd: u64, data: &[u8]) {
    request(fd, data, 16, |srv, slot| {
        let mask = r16(data, 12);
        if mask & NOT_POINTER_EVENTS != 0 { return Err((proto::ERR_VALUE, mask as u32)); }
        if effective_time(r32(data, 8), srv.seat.dev[PTR].last_grab).is_some() {
            if let Some(g) = srv.seat.dev[PTR].grab.as_mut().filter(|g| g.slot == slot) {
                g.mask = mask as u32;
            }
        }
        Ok(())
    });
}

/// AllowEvents (35).
pub(super) fn op_allow_events(fd: u64, data: &[u8]) {
    request(fd, data, 8, |srv, slot| {
        let mode = data[1];
        if mode > 7 { return Err((proto::ERR_VALUE, mode as u32)); }
        let last = srv.seat.dev.iter().filter(|d| d.grab.as_ref().map_or(false, |g| g.slot == slot))
            .map(|d| d.last_grab).reduce(|a, b| if later(a, b) { a } else { b });
        // Without an active grab the client has nothing frozen.
        let Some(last) = last else { return Ok(()) };
        if effective_time(r32(data, 4), last).is_none() { return Ok(()); }
        if mode >= 6 {
            // AsyncBoth, SyncBoth
            if srv.seat.frozen_by_client(PTR, slot) && srv.seat.frozen_by_client(KBD, slot) {
                for d in [PTR, KBD] {
                    srv.seat.thaw_for(d, slot);
                    if mode == 7 && srv.seat.holds(d, slot) { srv.seat.dev[d].refreeze = Refreeze::Both; }
                }
            }
        } else {
            let d = if mode < 3 { PTR } else { KBD };
            let held = srv.seat.holds(d, slot);
            match mode % 3 {
                _ if !srv.seat.frozen_by_client(d, slot) => {}
                0 => srv.seat.thaw_for(d, slot),
                1 if held => {
                    srv.seat.thaw_for(d, slot);
                    srv.seat.dev[d].refreeze = Refreeze::This;
                }
                2 if held => if let Some((r, state)) = srv.seat.dev[d].froze_on.take() {
                    let below = srv.seat.dev[d].grab.as_ref().map(|g| g.window());
                    let t = Tree::build(srv);
                    srv.release(&t, d);
                    srv.transition(r, state, below);
                },
                _ => {}
            }
        }
        srv.drain();
        Ok(())
    });
}

/// SetInputFocus (42).
pub(super) fn op_set_input_focus(fd: u64, data: &[u8]) {
    request(fd, data, 12, |srv, _| {
        let (revert_to, focus) = (data[1], r32(data, 4));
        if revert_to > REVERT_PARENT { return Err((proto::ERR_VALUE, revert_to as u32)); }
        let t = Tree::build(srv);
        // The path of None (0) is empty, like that of an unknown window.
        if focus != 0 && !known_window(&t, focus)?.viewable { return Err((proto::ERR_MATCH, 0)); }
        if let Some(time) = effective_time(r32(data, 8), srv.seat.last_focus) {
            srv.seat.last_focus = time;
            let (steps, mode) = srv.move_focus(t.path(focus), revert_to);
            srv.send_focus(&t, steps, mode);
            if let Some(top) = srv.focus_top() { frame::focus_moved(srv, top); }
        }
        Ok(())
    });
}

/// GetInputFocus (43).
pub(super) fn op_get_input_focus(fd: u64, seq: u16) {
    let srv = SERVER.lock();
    let mut b = [0u8; 32];
    b[0] = 1; b[1] = srv.seat.revert_to; w16(&mut b, 2, seq); w32(&mut b, 8, srv.focus_window);
    if let Some(c) = srv.slot_of(fd).and_then(|i| srv.clients[i].as_ref()) { c.send(&b); }
}

/// QueryPointer (38).
pub(super) fn op_query_pointer(fd: u64, data: &[u8], seq: u16) {
    request(fd, data, 8, |srv, slot| {
        let t = Tree::build(srv);
        let window = r32(data, 4);
        let (x, y) = srv.seat.pointer;
        let (ax, ay) = known_window(&t, window)?.abs;
        let path = srv.pointer_path();
        let child = path.iter().position(|&w| w == window)
            .and_then(|i| path.get(i + 1)).copied().unwrap_or(0);
        if srv.seat.hinted.map_or(false, |(i, _)| i == slot) { srv.seat.hinted = None; }
        let mut b = [0u8; 32];
        b[0] = 1; b[1] = 1; // same-screen
        w16(&mut b, 2, seq);
        w32(&mut b, 8, ROOT);
        w32(&mut b, 12, child);
        w16(&mut b, 16, x as u16);
        w16(&mut b, 18, y as u16);
        w16(&mut b, 20, (x as i32 - ax) as u16);
        w16(&mut b, 22, (y as i32 - ay) as u16);
        w16(&mut b, 24, srv.input.mask());
        if let Some(c) = &srv.clients[slot] { c.send(&b); }
        Ok(())
    });
}
