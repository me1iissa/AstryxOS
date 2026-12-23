//! An answer for every request.
//!
//! A client that waits for a reply waits until it gets that reply or an error, so
//! no request that has one may be dropped.  The handlers of the extensions pass
//! here what they do not implement themselves.  A request without a reply that
//! only changes state this server does not keep is accepted; one with a reply
//! gets the answer that fits what the server has, or else a Request error
//! (X Window System Protocol, X11 release 7.7, section 4), like a minor opcode
//! the extension does not define.

use super::*;
use core::sync::atomic::AtomicU64;

/// Requests without a reply that are accepted without effect, by extension.
fn accepted(major: u8, minor: u8) -> bool {
    match major {
        proto::RENDER_MAJOR_OPCODE    => matches!(minor, 5..=36) && !matches!(minor, 9 | 14..=16 | 29),
        proto::XFIXES_MAJOR_OPCODE    => matches!(minor, 1..=32) && !matches!(minor, 4 | 19 | 24 | 25),
        proto::SYNC_MAJOR_OPCODE      => matches!(minor, 2..=19) && !matches!(minor, 5 | 10 | 13 | 18),
        proto::DAMAGE_MAJOR_OPCODE    => matches!(minor, 1..=4),
        proto::COMPOSITE_MAJOR_OPCODE => matches!(minor, 1..=6 | 8),
        proto::SHAPE_MAJOR_OPCODE     => matches!(minor, 1..=4 | 6),
        proto::XTEST_MAJOR_OPCODE     => matches!(minor, 2 | 3),
        proto::DPMS_MAJOR_OPCODE      => matches!(minor, 3..=6),
        proto::RANDR_MAJOR_OPCODE     => minor == 4,
        proto::GLX_MAJOR_OPCODE       => minor == proto::GLX_VENDOR_PRIVATE,
        proto::XKEYBOARD_MAJOR_OPCODE => matches!(minor, 1 | 3 | 5 | 7 | 9 | 11 | 14 | 16 | 18 | 20 | 25),
        proto::XINPUT_MAJOR_OPCODE    => matches!(minor, 6 | 8 | 14..=19 | 21 | 23 | 25 | 31 | 32 | 37 | 38
            | 41..=44 | 49 | 52 | 53 | 55 | 57 | 58 | 61),
        _ => false,
    }
}

/// Requests whose reply is 32 bytes with nothing set beyond the header: empty
/// lists (no counters, no providers, no monitors, no properties, no events
/// selected), None, priority 0, or status Success.
fn empty_reply(major: u8, minor: u8) -> bool {
    match major {
        proto::SYNC_MAJOR_OPCODE   => matches!(minor, 1 | 13),
        // GetScreenResources and GetScreenResourcesCurrent list no CRTC, output
        // or mode; GetOutputPrimary is None; GetProviders and GetMonitors are
        // empty.  The requests that take a CRTC or output have no valid argument.
        proto::RANDR_MAJOR_OPCODE  => matches!(minor, 8 | 25 | 31 | 32 | 42),
        // XI 1 selections and device properties; XIGrabDevice succeeds, as
        // GrabPointer does, and XIPassiveGrabDevice reports no failed modifier.
        proto::XINPUT_MAJOR_OPCODE => matches!(minor, 7 | 9 | 36 | 39 | 51 | 54),
        _ => false,
    }
}

/// Answer an extension request its handler does not implement.
pub(super) fn other(fd: u64, data: &[u8], seq: u16) {
    let (major, minor) = (data[0], data[1]);
    if accepted(major, minor) { return; }
    let mut b = [0u8; 32];
    b[0] = 1; w16(&mut b, 2, seq);
    if empty_reply(major, minor) {
        with_client(fd, |c| c.send(&b));
        return;
    }
    match (major, minor) {
        // The formats the server offers are all direct, and only indexed ones
        // have index values (RENDER, QueryPictIndexValues).
        (proto::RENDER_MAJOR_OPCODE, 2) =>
            with_client(fd, |c| c.send_error_minor(proto::ERR_MATCH, r32(data, 4), minor, major)),
        (proto::RENDER_MAJOR_OPCODE, 29) => query_filters(fd, seq),
        (proto::RANDR_MAJOR_OPCODE, 5) => {
            // GetScreenInfo: one size, no list of rates.
            let mut r = [0u8; 40];
            r[0] = 1; r[1] = 1; w16(&mut r, 2, seq); w32(&mut r, 4, 2); // Rotate_0
            w32(&mut r, 8, proto::ROOT_WINDOW_ID);
            w16(&mut r, 20, 1);
            w16(&mut r, 24, 1);
            for (i, v) in [proto::SCREEN_WIDTH, proto::SCREEN_HEIGHT, proto::SCREEN_WIDTH_MM,
                           proto::SCREEN_HEIGHT_MM].into_iter().enumerate() {
                w16(&mut r, 32 + 2 * i, v);
            }
            with_client(fd, |c| c.send(&r));
        }
        (proto::RANDR_MAJOR_OPCODE, 6) => {
            // GetScreenSizeRange: the size cannot change.
            for (i, v) in [proto::SCREEN_WIDTH, proto::SCREEN_HEIGHT].into_iter().enumerate() {
                w16(&mut b, 8 + 2 * i, v);
                w16(&mut b, 12 + 2 * i, v);
            }
            with_client(fd, |c| c.send(&b));
        }
        _ => {
            log_unknown(major, minor);
            with_client(fd, |c| c.send_error_minor(proto::ERR_REQUEST, 0, minor, major));
        }
    }
}

/// RENDER QueryFilters: the five filters every server has, no aliases.
fn query_filters(fd: u64, seq: u16) {
    let names = b"\x07nearest\x08bilinear\x04fast\x04good\x04best";
    let mut r = vec![0u8; 32 + proto::pad4(names.len())];
    r[0] = 1; w16(&mut r, 2, seq);
    let units = (r.len() - 32) / 4;
    w32(&mut r, 4, units as u32);
    w32(&mut r, 12, 5);
    r[32..32 + names.len()].copy_from_slice(names);
    with_client(fd, |c| c.send(&r));
}

/// Shortest valid length of a request, in 4-byte units.  A handler that lacks
/// the fields it needs cannot answer, so a shorter request is refused here.
fn shortest(data: &[u8]) -> usize {
    match data[0] {
        // A counted name follows the fixed part.
        proto::OP_INTERN_ATOM | proto::OP_QUERY_EXTENSION => 2 + (r16(data, 4) as usize + 3) / 4,
        // The core requests from CreateWindow (1) to GetModifierMapping (119).
        op @ 1..=119 => b"\x08\x03\x02\x02\x02\x02\x04\x02\x02\x02\x02\x03\x02\x02\x02\x02\x02\
            \x06\x03\x06\x02\x04\x02\x06\x0b\x06\x02\x06\x03\x04\x04\x02\x04\x03\x02\x01\x01\x02\x04\x04\
            \x06\x03\x01\x01\x03\x02\x02\x02\x02\x02\x02\x01\x04\x02\x04\x03\x04\x03\x03\x02\x04\x07\x08\
            \x03\x03\x03\x03\x03\x04\x03\x03\x06\x05\x04\x04\x04\x04\x04\x02\x03\x02\x02\x02\x04\x03\x03\
            \x04\x03\x02\x04\x02\x03\x08\x08\x02\x05\x03\x02\x01\x02\x02\x02\x01\x01\x03\x01\x03\x01\x02\
            \x01\x01\x01\x02\x03\x01\x01\x01\x01\x01"[op as usize - 1] as usize,
        proto::GLX_MAJOR_OPCODE if data[1] == proto::GLX_QUERY_SERVER_STRING => 3,
        _ => 1,
    }
}

/// Refuse a request with a Length error if it is shorter than its fixed part, or
/// if it is a drawing or window request whose contents do not fill it exactly.
pub(super) fn wrong_length(fd: u64, data: &[u8]) -> bool {
    if data.len() / 4 >= shortest(data) && draw::length_ok(data) { return false; }
    let minor = if data[0] >= 128 { data[1] } else { 0 };
    with_client(fd, |c| c.send_error_minor(proto::ERR_LENGTH, 0, minor, data[0]));
    true
}

/// Tell the serial log, once for each opcode, what a client asked for and did
/// not get.
pub(super) fn log_unknown(major: u8, minor: u8) {
    static SEEN: [AtomicU64; 129 * 4] = [const { AtomicU64::new(0) }; 129 * 4];
    // Core requests have no minor opcode; they share the last row.
    let (row, column) = if major >= 128 { (major as usize - 128, minor) } else { (128, major) };
    let bit = 1u64 << (column % 64);
    if SEEN[row * 4 + column as usize / 64].fetch_or(bit, Ordering::Relaxed) & bit == 0 {
        crate::serial_println!("[X11] request not implemented: opcode={} minor={}",
            major, if major >= 128 { minor } else { 0 });
    }
}
