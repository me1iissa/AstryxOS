//! Window properties: storage and the five property requests.
//!
//! X Window System Protocol (X11 release 7.7), section 9: ChangeProperty,
//! GetProperty, DeleteProperty, ListProperties and RotateProperties.  Any client
//! may use them on any window: properties are how clients and window managers
//! talk to each other (ICCCM, EWMH).

use super::*;
use super::interclient::{check_atom, deliver, Refusal};
use super::input::server_time;
use core::sync::atomic::AtomicUsize;

/// Longest value one property may have.  ChangeProperty can carry almost
/// `MAX_REQUEST_BYTES`, and a client that has been told that maximum may use it
/// (icons, clipboard contents), so anything smaller would refuse a legal request.
const MAX_VALUE_BYTES: usize = MAX_REQUEST_BYTES;
/// Memory all properties together may hold: an eighth of the kernel heap, which
/// they live in and which must not run out.
const MAX_TOTAL_BYTES: usize = 32 << 20;
/// Properties per window.  A toolkit sets about thirty; the limit only keeps the
/// linear search short.
const MAX_PER_WINDOW: usize = 1024;
/// What one property is charged on top of its value.
const ENTRY_BYTES: usize = 64;

/// Bytes charged to all live properties.
static TOTAL_BYTES: AtomicUsize = AtomicUsize::new(0);

fn charge(bytes: usize) -> bool {
    TOTAL_BYTES.fetch_update(Ordering::Relaxed, Ordering::Relaxed,
        |t| t.checked_add(bytes).filter(|&n| n <= MAX_TOTAL_BYTES)).is_ok()
}

struct Property {
    name:   u32,
    type_:  u32,
    format: u8,
    data:   Vec<u8>,
}

impl Drop for Property {
    fn drop(&mut self) {
        TOTAL_BYTES.fetch_sub(ENTRY_BYTES + self.data.len(), Ordering::Relaxed);
    }
}

/// The properties of one window; they go away with it.
pub struct PropertyList(Vec<Property>);

impl PropertyList {
    pub const fn new() -> Self { PropertyList(Vec::new()) }

    fn find(&self, name: u32) -> Option<usize> { self.0.iter().position(|p| p.name == name) }

    /// Type, format and value of a property.
    pub(super) fn get(&self, name: u32) -> Option<(u32, u8, &[u8])> {
        self.find(name).map(|i| { let p = &self.0[i]; (p.type_, p.format, &p.data[..]) })
    }

    /// ChangeProperty: `mode` is 0 Replace, 1 Prepend or 2 Append.  Returns the
    /// error code when the property is left as it was.
    pub(super) fn change(&mut self, name: u32, type_: u32, format: u8, value: &[u8], mode: u8)
        -> Result<(), u8> {
        let Some(i) = self.find(name) else {
            if self.0.len() >= MAX_PER_WINDOW || value.len() > MAX_VALUE_BYTES {
                return Err(proto::ERR_ALLOC);
            }
            let mut data = Vec::new();
            if self.0.try_reserve(1).is_err() || data.try_reserve_exact(value.len()).is_err()
                || !charge(ENTRY_BYTES + value.len()) {
                return Err(proto::ERR_ALLOC);
            }
            data.extend_from_slice(value);
            self.0.push(Property { name, type_, format, data });
            return Ok(());
        };
        let p = &mut self.0[i];
        if mode != 0 && (p.type_ != type_ || p.format != format) { return Err(proto::ERR_MATCH); }
        let kept = if mode == 0 { 0 } else { p.data.len() };
        let new_len = kept + value.len();
        if new_len > MAX_VALUE_BYTES { return Err(proto::ERR_ALLOC); }
        let grow = new_len.saturating_sub(p.data.len());
        if p.data.try_reserve(grow).is_err() || !charge(grow) { return Err(proto::ERR_ALLOC); }
        TOTAL_BYTES.fetch_sub(p.data.len().saturating_sub(new_len), Ordering::Relaxed);
        p.data.truncate(kept);
        p.data.extend_from_slice(value);
        if mode == 1 { p.data.rotate_right(value.len()); }
        // Do not keep the memory of a large value that a small one replaced.
        if p.data.capacity() > 2 * new_len + ENTRY_BYTES { p.data.shrink_to_fit(); }
        p.type_ = type_;
        p.format = format;
        Ok(())
    }

    pub(super) fn delete(&mut self, name: u32) -> bool {
        match self.find(name) { Some(i) => { self.0.remove(i); true } None => false }
    }
}

impl Server {
    /// The properties of any window of any client, of the root or of the window
    /// manager's window.
    pub(super) fn properties(&mut self, window: u32) -> Result<&mut PropertyList, Refusal> {
        if window == proto::ROOT_WINDOW_ID { return Ok(&mut self.root_properties); }
        if self.is_wm_window(window) {
            return self.manager.as_mut().map(|m| &mut m.window.properties).ok_or((proto::ERR_WINDOW, window));
        }
        self.clients.iter_mut().flatten().find_map(|c| c.resources.get_window_mut(window))
            .map(|w| &mut w.properties).ok_or((proto::ERR_WINDOW, window))
    }

    /// Length of a property's value; 0 if the window or the property is missing.
    pub(super) fn property_len(&mut self, window: u32, name: u32) -> usize {
        self.properties(window).ok().and_then(|l| l.find(name).map(|i| l.0[i].data.len())).unwrap_or(0)
    }

    pub(super) fn property_notify(&mut self, window: u32, atom: u32, deleted: bool) {
        let ev = event::encode_property_notify(0, window, atom, server_time(), deleted);
        deliver(self, window, proto::EVENT_MASK_PROPERTY_CHANGE, ev);
        frame::property_changed(self, window, atom);
    }
}

pub(super) fn change_property(srv: &mut Server, data: &[u8]) -> Result<(), Refusal> {
    let (mode, window, name, type_, format) =
        (data[1], r32(data, 4), r32(data, 8), r32(data, 12), data[16]);
    if mode > 2 { return Err((proto::ERR_VALUE, mode as u32)); }
    if !matches!(format, 8 | 16 | 32) { return Err((proto::ERR_VALUE, format as u32)); }
    let len = r32(data, 20) as u64 * (format / 8) as u64;
    if len > (data.len() - 24) as u64 { return Err((proto::ERR_LENGTH, 0)); }
    let value = &data[24..24 + len as usize];
    srv.properties(window)?;
    check_atom(name)?;
    check_atom(type_)?;
    srv.properties(window)?.change(name, type_, format, value, mode).map_err(|e| (e, 0))?;
    srv.property_notify(window, name, false);
    log_title(name, value);
    Ok(())
}

/// Page-load progress marker: a browser sets WM_NAME on its top-level when it
/// has parsed far enough to know the title, so the tick in this line dates that
/// moment in the serial log.  Titles change rarely.
fn log_title(name: u32, value: &[u8]) {
    if name != atoms::ATOM_WM_NAME || value.is_empty() { return; }
    let mut title = [0u8; 96];
    let n = value.len().min(title.len());
    for (dst, &b) in title.iter_mut().zip(value) {
        *dst = if (0x20..=0x7e).contains(&b) { b } else { b'.' };
    }
    if let Ok(s) = core::str::from_utf8(&title[..n]) {
        crate::serial_println!("[FF/TITLE] tick={} wm_name={:?}",
            crate::arch::x86_64::irq::get_ticks(), s);
    }
}

pub(super) fn delete_property(srv: &mut Server, data: &[u8]) -> Result<(), Refusal> {
    let (window, name) = (r32(data, 4), r32(data, 8));
    let list = srv.properties(window)?;
    check_atom(name)?;
    if list.delete(name) { srv.property_notify(window, name, true); }
    Ok(())
}

pub(super) fn get_property(srv: &mut Server, fd: u64, data: &[u8], seq: u16) -> Result<(), Refusal> {
    let (delete, window, name, want) = (data[1], r32(data, 4), r32(data, 8), r32(data, 12));
    // Both count 4-byte units and may be anything up to 2^32 - 1.
    let offset = r32(data, 16) as u64 * 4;
    let length = r32(data, 20) as u64 * 4;
    let list = srv.properties(window)?;
    check_atom(name)?;
    if want != proto::ATOM_ANY { check_atom(want)?; }
    if delete > 1 { return Err((proto::ERR_VALUE, delete as u32)); }

    let mut rep = Vec::new();
    let Some(i) = list.find(name) else {
        // Type None, format 0, no value.
        rep.resize(32, 0);
        rep[0] = 1; w16(&mut rep, 2, seq);
        srv.send_to(fd, &rep);
        return Ok(());
    };
    let p = &list.0[i];
    let mismatch = want != proto::ATOM_ANY && want != p.type_;
    let (value, after) = if mismatch {
        (&[][..], p.data.len())
    } else {
        let total = p.data.len() as u64;
        if offset > total { return Err((proto::ERR_VALUE, r32(data, 16))); }
        let end = total.min(offset + length);
        (&p.data[offset as usize..end as usize], (total - end) as usize)
    };
    let padded = proto::pad4(value.len());
    if rep.try_reserve_exact(32 + padded).is_err() { return Err((proto::ERR_ALLOC, 0)); }
    rep.resize(32, 0);
    rep[0] = 1; rep[1] = p.format;
    w16(&mut rep, 2, seq);
    w32(&mut rep, 4, (padded / 4) as u32);
    w32(&mut rep, 8, p.type_);
    w32(&mut rep, 12, after as u32);
    w32(&mut rep, 16, (value.len() / (p.format as usize / 8)) as u32);
    rep.extend_from_slice(value);
    rep.resize(32 + padded, 0);
    srv.send_to(fd, &rep);
    if delete == 1 && !mismatch && after == 0 {
        srv.properties(window)?.delete(name);
        srv.property_notify(window, name, true);
    }
    Ok(())
}

pub(super) fn list_properties(srv: &mut Server, fd: u64, data: &[u8], seq: u16) -> Result<(), Refusal> {
    let list = srv.properties(r32(data, 4))?;
    let mut rep = vec![0u8; 32 + list.0.len() * 4];
    rep[0] = 1;
    w16(&mut rep, 2, seq);
    w32(&mut rep, 4, list.0.len() as u32);
    w16(&mut rep, 8, list.0.len() as u16);
    for (i, p) in list.0.iter().enumerate() { w32(&mut rep, 32 + i * 4, p.name); }
    srv.send_to(fd, &rep);
    Ok(())
}

/// RotateProperties: the value of the i-th name moves to name (i + delta) mod N.
pub(super) fn rotate_properties(srv: &mut Server, data: &[u8]) -> Result<(), Refusal> {
    let window = r32(data, 4);
    let n = r16(data, 8) as usize;
    let delta = r16(data, 10) as i16 as i64;
    if data.len() < 12 + n * 4 { return Err((proto::ERR_LENGTH, 0)); }
    let names: Vec<u32> = (0..n).map(|i| r32(data, 12 + i * 4)).collect();
    let list = srv.properties(window)?;
    for &name in &names { check_atom(name)?; }
    // Everything is checked before anything changes.  A list longer than the
    // window's has a repeated or missing name; say so without n^2 work.
    if n > list.0.len() { return Err((proto::ERR_MATCH, 0)); }
    let mut at = Vec::with_capacity(n);
    for (i, &name) in names.iter().enumerate() {
        match list.find(name) {
            Some(k) if !names[..i].contains(&name) => at.push(k),
            _ => return Err((proto::ERR_MATCH, 0)),
        }
    }
    if n == 0 || delta.rem_euclid(n as i64) == 0 { return Ok(()); }
    let shift = delta.rem_euclid(n as i64) as usize;
    for (i, &k) in at.iter().enumerate() { list.0[k].name = names[(i + shift) % n]; }
    for &name in &names { srv.property_notify(window, name, false); }
    Ok(())
}
