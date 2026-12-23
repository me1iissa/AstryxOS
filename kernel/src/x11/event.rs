//! X11 event packet builders.
//!
//! Each X11 event is exactly 32 bytes.  The helpers in this module
//! encode individual event types into that 32-byte buffer.

use crate::x11::proto;

// ── Generic pack helpers ──────────────────────────────────────────────────────

#[inline]
fn w16(buf: &mut [u8], off: usize, v: u16) {
    let b = v.to_le_bytes();
    buf[off] = b[0]; buf[off+1] = b[1];
}

#[inline]
fn w32(buf: &mut [u8], off: usize, v: u32) {
    let b = v.to_le_bytes();
    buf[off] = b[0]; buf[off+1] = b[1]; buf[off+2] = b[2]; buf[off+3] = b[3];
}

// ── Expose event (12) ─────────────────────────────────────────────────────────
//
//   [0]   12 (Expose)
//   [1]   0 (pad)
//   [2-3] sequence-number
//   [4-7] window
//   [8-9]  x  [10-11] y
//   [12-13] width  [14-15] height
//   [16-17] count (0 = last in series)
//   [18-31] pad

pub fn encode_expose(seq: u16, window: u32,
                     x: i16, y: i16, w: u16, h: u16) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[0] = proto::EVENT_EXPOSE;
    w16(&mut b, 2, seq);
    w32(&mut b, 4, window);
    w16(&mut b, 8,  x as u16);
    w16(&mut b, 10, y as u16);
    w16(&mut b, 12, w);
    w16(&mut b, 14, h);
    // count = 0 (final expose in series)
    b
}

// ── GraphicsExpose (13) and NoExpose (14) events ─────────────────────────────
//
//   [4-7] drawable
//   GraphicsExpose: [8-9] x  [10-11] y  [12-13] width  [14-15] height
//                   [16-17] minor-opcode  [18-19] count  [20] major-opcode
//   NoExpose:       [8-9] minor-opcode  [10] major-opcode
//
// Sent to the client that made the copy, which stamps the sequence number.

pub fn encode_graphics_expose(drawable: u32, (x, y, w, h): (i16, i16, u16, u16),
                              count: u16, major: u8) -> [u8; 32] {
    let mut b = encode_expose(0, drawable, x, y, w, h);
    b[0] = proto::EVENT_GRAPHICS_EXPOSE;
    w16(&mut b, 18, count);
    b[20] = major;
    b
}

pub fn encode_no_expose(drawable: u32, major: u8) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[0] = proto::EVENT_NO_EXPOSE;
    w32(&mut b, 4, drawable);
    b[10] = major;
    b
}

// ── VisibilityNotify event (15) ───────────────────────────────────────────────
//
// Per X11 protocol (Appendix B, §Events):
//   [0]   15 (VisibilityNotify)
//   [1]   0 (pad)
//   [2-3] sequence-number
//   [4-7] window
//   [8]   state: 0=Unobscured, 1=PartiallyObscured, 2=FullyObscured
//   [9-31] pad
//
// A real X server, on a window selecting VisibilityChangeMask, reports the
// window's visibility when it becomes viewable.  For a freshly-mapped top-level
// with nothing above it, the state is Unobscured (0).  Toolkits use this as the
// "the surface is now visible" cue alongside the map/expose handshake.

pub fn encode_visibility_notify(seq: u16, window: u32, state: u8) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[0] = proto::EVENT_VISIBILITY_NOTIFY;
    w16(&mut b, 2, seq);
    w32(&mut b, 4, window);
    b[8] = state; // 0 = Unobscured
    b
}

// ── ConfigureNotify event (22) ────────────────────────────────────────────────
//
//   [0]   22
//   [1]   0
//   [2-3] seq
//   [4-7] event-window
//   [8-11] window
//   [12-15] above-sibling (0=None)
//   [16-17] x  [18-19] y
//   [20-21] w  [22-23] h
//   [24-25] border-width
//   [26]  override-redirect
//   [27-31] pad

pub fn encode_configure_notify(seq: u16, window: u32,
                                x: i16, y: i16, w: u16, h: u16,
                                border: u16) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[0] = proto::EVENT_CONFIGURE_NOTIFY;
    w16(&mut b, 2, seq);
    w32(&mut b, 4, window);   // event
    w32(&mut b, 8, window);   // window
    // above-sibling = 0
    w16(&mut b, 16, x as u16);
    w16(&mut b, 18, y as u16);
    w16(&mut b, 20, w);
    w16(&mut b, 22, h);
    w16(&mut b, 24, border);
    b
}

// ── MapNotify event (19) ──────────────────────────────────────────────────────
//
//   [0]   19
//   [1]   0
//   [2-3] seq
//   [4-7] event-window
//   [8-11] window
//   [12]  override-redirect
//   [13-31] pad

pub fn encode_map_notify(seq: u16, window: u32) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[0] = proto::EVENT_MAP_NOTIFY;
    w16(&mut b, 2, seq);
    w32(&mut b, 4, window);
    w32(&mut b, 8, window);
    b
}

// ── UnmapNotify event (18) ────────────────────────────────────────────────────

pub fn encode_unmap_notify(seq: u16, window: u32) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[0] = proto::EVENT_UNMAP_NOTIFY;
    w16(&mut b, 2, seq);
    w32(&mut b, 4, window);
    w32(&mut b, 8, window);
    b
}

// ── DestroyNotify event (17) ──────────────────────────────────────────────────

pub fn encode_destroy_notify(seq: u16, window: u32) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[0] = proto::EVENT_DESTROY_NOTIFY;
    w16(&mut b, 2, seq);
    w32(&mut b, 4, window);
    w32(&mut b, 8, window);
    b
}

// ── Key, button, motion and crossing events (2 to 8) ─────────────────────────
//
// They share one layout (X protocol encoding, Events):
//   [0]   code
//   [1]   detail: keycode, button, Normal/Hint, or the crossing detail
//   [2-3] sequence-number
//   [4-7] time
//   [8-11] root  [12-15] event-window  [16-19] child (0 = None)
//   [20-21] root-x  [22-23] root-y  [24-25] event-x  [26-27] event-y
//   [28-29] state (modifiers and buttons held before the event)
//   [30-31] same-screen and a pad byte; for crossing events the mode, and
//           flags: 0x01 = focus, 0x02 = same-screen

/// What does not depend on the window the event is reported to.
#[derive(Clone, Copy)]
pub struct Input {
    pub kind:   u8,
    pub detail: u8,
    pub time:   u32,
    pub state:  u16,
    /// Bytes 30 and 31.
    pub tail:   [u8; 2],
}

impl Input {
    /// A key, button or motion event.
    pub fn device(kind: u8, detail: u8, state: u16, time: u32) -> Self {
        Input { kind, detail, time, state, tail: [1, 0] }
    }

    /// The event as reported to `window`; the sender adds the sequence number.
    pub fn encode(&self, window: u32, child: u32, root: (i16, i16), at: (i16, i16)) -> [u8; 32] {
        let mut b = [0u8; 32];
        b[0] = self.kind;
        b[1] = self.detail;
        w32(&mut b, 4, self.time);
        w32(&mut b, 8, proto::ROOT_WINDOW_ID);
        w32(&mut b, 12, window);
        w32(&mut b, 16, child);
        w16(&mut b, 20, root.0 as u16);
        w16(&mut b, 22, root.1 as u16);
        w16(&mut b, 24, at.0 as u16);
        w16(&mut b, 26, at.1 as u16);
        w16(&mut b, 28, self.state);
        b[30..32].copy_from_slice(&self.tail);
        b
    }
}

// ── FocusIn / FocusOut events (9 / 10) ───────────────────────────────────────
//
//   [0]   9 (FocusIn) or 10 (FocusOut)
//   [1]   detail (0=Ancestor, 1=Virtual, 2=Inferior, 3=Nonlinear,
//                 4=NonlinearVirtual, 5=Pointer, 6=PointerRoot, 7=None)
//   [2-3] sequence-number
//   [4-7] event-window
//   [8]   mode (0=Normal, 1=Grab, 2=Ungrab, 3=WhileGrabbed)
//   [9-31] pad

pub fn encode_focus(focus_in: bool, detail: u8, window: u32, mode: u8) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[0] = if focus_in { proto::EVENT_FOCUS_IN } else { proto::EVENT_FOCUS_OUT };
    b[1] = detail;
    w32(&mut b, 4, window);
    b[8] = mode;
    b
}

// ── PropertyNotify event (28) ─────────────────────────────────────────────────
//
// Per X11 protocol (Appendix B, §Events):
//   [0]   28 (PropertyNotify)
//   [1]   pad
//   [2-3] sequence-number
//   [4-7] window
//   [8-11] atom (the property that changed)
//   [12-15] time
//   [16]  state: 0=NewValue, 1=Deleted
//   [17-31] pad

pub fn encode_property_notify(seq: u16, window: u32, atom: u32,
                               time: u32, deleted: bool) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[0] = proto::EVENT_PROPERTY_NOTIFY;
    w16(&mut b, 2, seq);
    w32(&mut b, 4, window);
    w32(&mut b, 8, atom);
    w32(&mut b, 12, time);
    b[16] = if deleted { 1 } else { 0 };
    b
}

// ── ClientMessage event (33) ──────────────────────────────────────────────────

pub fn encode_client_message(seq: u16, window: u32,
                              type_: u32, data32: [u32; 5]) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[0] = proto::EVENT_CLIENT_MESSAGE;
    b[1] = 32; // format
    w16(&mut b, 2, seq);
    w32(&mut b, 4, window);
    w32(&mut b, 8, type_);
    for (i, &v) in data32.iter().enumerate() {
        w32(&mut b, 12 + i * 4, v);
    }
    b
}
