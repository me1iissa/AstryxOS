//! Drawing for the X server: surfaces, graphics contexts, clipping, copies and
//! exposure.
//!
//! Every request that changes pixels goes through a [`Painter`], which is the
//! only code that writes into a drawable.  It clips to the drawable and to the
//! clip rectangles of the graphics context, and applies the context's function
//! and plane mask, so a request handler only says which pixels it means:
//!
//! - [`paint`] runs a closure with a painter for a drawable and a context, and
//!   reports protocol errors and screen damage;
//! - [`put_pixels`] draws a block of 32-bit pixels through a context.
//!
//! Pixels are 32-bit little-endian words (memory order B, G, R, A).  In a window
//! the top byte tells whether the pixel was ever painted: a window without a
//! background shows what lies beneath it until its client draws.
//!
//! Reference: X Window System Protocol, X11 release 7.7, sections 8 and 10.

use super::*;
use crate::gui::compositor;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::Arc;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicI64, AtomicUsize};
use proto::*;

// ── Rectangles ───────────────────────────────────────────────────────────────

/// A half-open rectangle.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Rect { pub x0: i32, pub y0: i32, pub x1: i32, pub y1: i32 }

impl Rect {
    pub const EMPTY: Rect = Rect { x0: 0, y0: 0, x1: 0, y1: 0 };

    pub fn new(x: i32, y: i32, w: i32, h: i32) -> Rect {
        Rect { x0: x, y0: y, x1: x.saturating_add(w), y1: y.saturating_add(h) }
    }
    /// The RECTANGLE (INT16 x, y; CARD16 width, height) at `o` in a request.
    fn wire(b: &[u8], o: usize) -> Rect {
        Rect::new(i16_at(b, o), i16_at(b, o + 2), r16(b, o + 4) as i32, r16(b, o + 6) as i32)
    }
    pub fn is_empty(self) -> bool { self.x0 >= self.x1 || self.y0 >= self.y1 }
    pub fn w(self) -> i32 { self.x1 - self.x0 }
    pub fn h(self) -> i32 { self.y1 - self.y0 }
    fn size(self) -> i64 { self.w() as i64 * self.h() as i64 }
    pub fn and(self, o: Rect) -> Rect {
        let r = Rect { x0: self.x0.max(o.x0), y0: self.y0.max(o.y0),
                       x1: self.x1.min(o.x1), y1: self.y1.min(o.y1) };
        if r.is_empty() { Rect::EMPTY } else { r }
    }
    fn hull(self, o: Rect) -> Rect {
        if self.is_empty() { return o; }
        if o.is_empty() { return self; }
        Rect { x0: self.x0.min(o.x0), y0: self.y0.min(o.y0),
               x1: self.x1.max(o.x1), y1: self.y1.max(o.y1) }
    }
    pub fn shift(self, dx: i32, dy: i32) -> Rect {
        Rect { x0: self.x0.saturating_add(dx), y0: self.y0.saturating_add(dy),
               x1: self.x1.saturating_add(dx), y1: self.y1.saturating_add(dy) }
    }
}

/// Most pieces an exposed region is described with.  Beyond it the whole
/// rectangle is reported: a client may be asked to redraw too much, never too
/// little.
const MAX_PIECES: usize = 32;

/// The parts of `r` that none of `holes` covers.  `work` is the number of steps
/// that may still be spent; without any left the answer is all of `r`.
fn subtract(r: Rect, holes: impl Iterator<Item = Rect>, work: &mut usize) -> Vec<Rect> {
    let mut left = if r.is_empty() { Vec::new() } else { vec![r] };
    let mut next = Vec::new(); // kept, so that a step does not allocate
    for hole in holes {
        if left.is_empty() { break; }
        if *work < left.len() { return vec![r]; }
        *work -= left.len();
        next.clear();
        for &p in &left {
            let c = p.and(hole);
            if c.is_empty() { next.push(p); continue; }
            for q in [Rect { y1: c.y0, ..p }, Rect { y0: c.y1, ..p },
                      Rect { x0: p.x0, x1: c.x0, ..c }, Rect { x0: c.x1, x1: p.x1, ..c }] {
                if !q.is_empty() { next.push(q); }
            }
        }
        core::mem::swap(&mut left, &mut next);
        if left.len() > MAX_PIECES { return vec![r]; }
    }
    left
}

#[inline] fn i16_at(b: &[u8], o: usize) -> i32 { r16(b, o) as i16 as i32 }

/// The 32-bit pixel at byte offset `o`; 0 outside the buffer.
#[inline]
fn pixel_at(b: &[u8], o: usize) -> u32 {
    b.get(o..o + 4).map_or(0, |p| u32::from_le_bytes([p[0], p[1], p[2], p[3]]))
}

// ── Memory held for clients ──────────────────────────────────────────────────

/// Bytes all clients together may hold in windows, pixmaps, glyphs, dashes and
/// clip lists.  They share the kernel heap, so the limit is well below its size.
const CLIENT_BYTES_MAX: usize = 64 << 20;
/// Largest single drawable, in pixels: a 3840x2160 screen fits.
pub const SURFACE_PIXELS_MAX: usize = 8 << 20;
/// Charged for each buffer on top of its contents, so that empty ones count.
const BUF_OVERHEAD: usize = 128;

static CLIENT_BYTES: AtomicUsize = AtomicUsize::new(0);

#[cfg(feature = "test-mode")]
pub fn test_client_bytes() -> usize { CLIENT_BYTES.load(Ordering::Relaxed) }

/// A share of `CLIENT_BYTES_MAX`, given back when dropped.
struct Charge(usize);

impl Charge {
    const NONE: Charge = Charge(0);
    fn take(len: usize) -> Option<Self> {
        let bytes = len.checked_add(BUF_OVERHEAD)?;
        let before = CLIENT_BYTES.fetch_add(bytes, Ordering::Relaxed);
        let charge = Charge(bytes); // from here on dropping it gives it back
        (before.saturating_add(bytes) <= CLIENT_BYTES_MAX).then_some(charge)
    }
}
impl Drop for Charge {
    fn drop(&mut self) { CLIENT_BYTES.fetch_sub(self.0, Ordering::Relaxed); }
}

/// A buffer held on behalf of a client.  Creating one can fail, which the
/// client sees as an Alloc error.
pub struct PixelBuf { data: Vec<u8>, _charge: Charge }

impl PixelBuf {
    pub const fn empty() -> Self { PixelBuf { data: Vec::new(), _charge: Charge::NONE } }

    pub fn zeroed(len: usize) -> Option<Self> {
        let mut buf = PixelBuf { data: Vec::new(), _charge: Charge::take(len)? };
        buf.data.try_reserve_exact(len).ok()?;
        buf.data.resize(len, 0);
        Some(buf)
    }

    pub fn copy_of(bytes: &[u8]) -> Option<Self> {
        let mut buf = Self::zeroed(bytes.len())?;
        buf.copy_from_slice(bytes);
        Some(buf)
    }

    /// A zeroed buffer for a drawable of `w` x `h` pixels.
    pub fn surface(w: usize, h: usize) -> Option<Self> {
        let n = w.checked_mul(h).filter(|&n| n <= SURFACE_PIXELS_MAX)?;
        Self::zeroed(n * 4)
    }
}
impl Deref for PixelBuf {
    type Target = [u8];
    fn deref(&self) -> &[u8] { &self.data }
}
impl DerefMut for PixelBuf {
    fn deref_mut(&mut self) -> &mut [u8] { &mut self.data }
}

/// Next place on top of the stacking order; see `WindowData::stack`.
static NEXT_STACK: AtomicI64 = AtomicI64::new(1);
pub fn next_stack() -> i64 { NEXT_STACK.fetch_add(1, Ordering::Relaxed) }

// ── Clip rectangles ──────────────────────────────────────────────────────────

/// Most pieces a clip list may be cut into.  Lists made from a region have one
/// piece for each rectangle; a full request holds half a million of those.
const CLIP_PIECES_MAX: usize = 1 << 19;

/// Rows `y0..y1` of a clip list, in which the columns in `spans[first..end]` pass.
#[derive(Clone, Copy)]
struct Band { y0: i32, y1: i32, first: usize, end: usize }

/// The rectangles of SetClipRectangles, relative to the clip origin, cut into
/// bands.  The bands do not overlap and are in order, and so are the spans of
/// each, so drawing finds the few that matter by binary search.
struct ClipList { bands: Vec<Band>, spans: Vec<(i32, i32)>, hull: Rect, _charge: Charge }

impl ClipList {
    /// `None` if the list needs too much memory.
    fn new(wire: &[u8]) -> Option<Self> {
        let mut rects: Vec<Rect> = Vec::new();
        rects.try_reserve_exact(wire.len() / 8).ok()?;
        rects.extend((0..wire.len() / 8).map(|i| Rect::wire(wire, i * 8)).filter(|r| !r.is_empty()));
        rects.sort_unstable_by_key(|r| (r.y0, r.x0, r.x1, r.y1));
        rects.dedup();
        let hull = rects.iter().fold(Rect::EMPTY, |h, &r| h.hull(r));
        let (mut bands, mut spans): (Vec<Band>, Vec<(i32, i32)>) = (Vec::new(), Vec::new());
        let mut active: Vec<Rect> = Vec::new(); // those that reach into row `y`
        let (mut next, mut y, mut pieces) = (0, i32::MIN, 0);
        while next < rects.len() || !active.is_empty() {
            if active.is_empty() { y = rects[next].y0; }
            while next < rects.len() && rects[next].y0 == y {
                active.try_reserve(1).ok()?;
                active.push(rects[next]);
                next += 1;
            }
            pieces += active.len();
            if pieces > CLIP_PIECES_MAX { return None; }
            active.sort_unstable_by_key(|r| r.x0);
            let below = rects.get(next).map_or(i32::MAX, |r| r.y0);
            let y1 = active.iter().fold(below, |e, r| e.min(r.y1));
            let first = spans.len();
            spans.try_reserve(active.len()).ok()?;
            for r in &active {
                match spans[first..].last_mut() {
                    Some(s) if s.1 >= r.x0 => s.1 = s.1.max(r.x1),
                    _ => spans.push((r.x0, r.x1)),
                }
            }
            match bands.last_mut() {
                // The same columns as in the rows above: one taller band.
                Some(b) if b.y1 == y && spans[b.first..b.end] == spans[first..] => {
                    b.y1 = y1;
                    spans.truncate(first);
                }
                _ => {
                    bands.try_reserve(1).ok()?;
                    bands.push(Band { y0: y, y1, first, end: spans.len() });
                }
            }
            active.retain(|r| r.y1 > y1);
            y = y1;
        }
        let bytes = bands.capacity() * core::mem::size_of::<Band>() + spans.capacity() * 8;
        Some(ClipList { bands, spans, hull, _charge: Charge::take(bytes)? })
    }
}

// ── Graphics contexts ────────────────────────────────────────────────────────

/// Fields of a graphics context, numbered by their bit in the value mask of
/// CreateGC.
mod field {
    pub const FUNCTION: usize = 0;
    pub const PLANE_MASK: usize = 1;
    pub const FOREGROUND: usize = 2;
    pub const BACKGROUND: usize = 3;
    pub const CAP_STYLE: usize = 6;
    pub const FILL_RULE: usize = 9;
    pub const FONT: usize = 14;
    pub const SUBWINDOW_MODE: usize = 15;
    pub const GRAPHICS_EXPOSURES: usize = 16;
    pub const CLIP_X: usize = 17;
    pub const CLIP_Y: usize = 18;
    pub const CLIP_MASK: usize = 19;
    pub const DASH_OFFSET: usize = 20;
    pub const DASHES: usize = 21;
    pub const COUNT: usize = 23;
}
const GX_COPY: u32 = 3;
const CAP_NOT_LAST: u32 = 0;
const INCLUDE_INFERIORS: u32 = 1;
const DEFAULT_GC: [u32; field::COUNT] =
    [GX_COPY, !0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 4, 1];
/// Largest legal value of each field.
const GC_LIMITS: [u32; field::COUNT] =
    [15, !0, !0, !0, !0, 2, 3, 2, 3, 1, !0, !0, !0, !0, !0, 1, 1, !0, !0, !0, !0, !0, 1];

/// A graphics context.  Tiles, stipples, dashes, line widths above one, a
/// clip-mask bitmap and the arc mode are kept but do not affect drawing yet.
#[derive(Clone)]
pub struct GcData {
    values: [u32; field::COUNT],
    font:   font::Face,
    /// Clip rectangles; `None` clips nothing.
    clip:   Option<Arc<ClipList>>,
    /// Dash list from SetDashes; `None` while the single DASHES value holds.
    dashes: Option<Arc<PixelBuf>>,
}

impl GcData {
    pub fn default() -> Self { GcData { values: DEFAULT_GC, font: font::Face::DEFAULT, clip: None, dashes: None } }

    /// Set the fields named in `mask` from a value list, which holds one 32-bit
    /// value for each bit set, lowest bit first.  `font` is the face of the font
    /// in it, see `listed_font`.  On a bad value nothing is changed and the error is
    /// returned.
    fn apply_value_list(&mut self, mask: u32, list: &[u8], font: Option<font::Face>) -> Result<(), (u8, u32)> {
        if mask >> field::COUNT != 0 { return Err((ERR_VALUE, mask)); }
        let mut values = self.values;
        for (n, i) in (0..field::COUNT).filter(|i| mask >> i & 1 != 0).enumerate() {
            let v = r32(list, n * 4);
            if v > GC_LIMITS[i] || (i == field::DASHES && v == 0) { return Err((ERR_VALUE, v)); }
            if i == field::FONT && font.is_none() { return Err((ERR_FONT, v)); }
            values[i] = v;
        }
        self.values = values;
        self.font = font.unwrap_or(self.font);
        if mask >> field::CLIP_MASK & 1 != 0 { self.clip = None; }
        if mask >> field::DASHES & 1 != 0 { self.dashes = None; }
        Ok(())
    }

    fn copy_fields(&mut self, src: &GcData, mask: u32) {
        for i in (0..field::COUNT).filter(|i| mask >> i & 1 != 0) { self.values[i] = src.values[i]; }
        if mask >> field::FONT & 1 != 0 { self.font = src.font; }
        if mask >> field::CLIP_MASK & 1 != 0 { self.clip = src.clip.clone(); }
        if mask >> field::DASHES & 1 != 0 { self.dashes = src.dashes.clone(); }
    }

    pub fn foreground(&self) -> u32 { self.values[field::FOREGROUND] }
    pub fn background(&self) -> u32 { self.values[field::BACKGROUND] }
    pub(super) fn font(&self) -> font::Face { self.font }
    pub(super) fn set_font(&mut self, font: font::Face) { self.font = font; }

    /// This context with its clip, but copying whole pixels, as backgrounds are
    /// painted.
    fn copying(&self) -> GcData {
        let mut gc = self.clone();
        gc.values[field::FUNCTION] = GX_COPY;
        gc.values[field::PLANE_MASK] = !0;
        gc
    }

    fn clip_origin(&self) -> (i32, i32) {
        (self.values[field::CLIP_X] as i16 as i32, self.values[field::CLIP_Y] as i16 as i32)
    }

    /// The clip in drawable coordinates, inside `bounds`; `None` if it is in too
    /// many pieces to report.
    fn clip_pieces(&self, bounds: Rect) -> Option<Vec<Rect>> {
        let Some(list) = &self.clip else { return Some(vec![bounds]) };
        if list.spans.len() > MAX_PIECES { return None; }
        let (ox, oy) = self.clip_origin();
        Some(list.bands.iter().flat_map(|b| list.spans[b.first..b.end].iter()
            .map(|s| Rect { x0: s.0, y0: b.y0, x1: s.1, y1: b.y1 }.shift(ox, oy).and(bounds)))
            .collect())
    }
}

/// The sixteen functions of a graphics context, `s` source and `d` destination.
fn combine(function: u32, s: u32, d: u32) -> u32 {
    match function {
        0 => 0,        1 => s & d,     2 => s & !d,     3 => s,
        4 => !s & d,   5 => d,         6 => s ^ d,      7 => s | d,
        8 => !(s | d), 9 => !s ^ d,   10 => !d,        11 => s | !d,
        12 => !s,     13 => !s | d,   14 => !(s & d),   _ => !0,
    }
}

// ── The painter ──────────────────────────────────────────────────────────────

/// Work one request may do, counted in pixels: sixty times a 1920x1080 screen.
/// The server is locked and the CPU cannot be preempted while a request is
/// served, so there has to be an end; a request that reaches it gets an Alloc
/// error and is not completed.
pub(super) const REQUEST_WORK: i64 = 128 << 20;
/// What looking up a resource costs: the tables are searched from the start.
pub(super) const LOOKUP_WORK: i64 = 512;
/// Lookups for each surface that is painted, and for a background besides.
const TARGET_LOOKUPS: i64 = 4;
const BACKGROUND_LOOKUPS: i64 = 4;
/// What an item of a list costs, seen or not, and a band or span of the clip, a
/// polygon edge in a row, and a row of an arc, on top of their pixels.
pub(super) const FILL_WORK: i64 = 4;
const SPAN_WORK: i64 = 2;
const EDGE_WORK: i64 = 8;
const ARC_ROW_WORK: i64 = 64;

/// Writes pixels into one surface.  All coordinates are those of the drawable
/// the client named and may lie anywhere; what is outside the clip is dropped.
pub struct Painter<'a> {
    px:       &'a mut [u8],
    /// Drawable coordinates and pixels per row of the surface in `px`.
    origin:   (i32, i32),
    stride:   i32,
    /// The visible part of the surface, and the context's clip with its origin.
    within:   Rect,
    clip:     Option<&'a ClipList>,
    clip_at:  (i32, i32),
    /// What is left of `REQUEST_WORK`; nothing is drawn once it is negative.  A
    /// list is gone through for every surface, so its items count on each.
    budget:   i64,
    function: u32,
    planes:   u32,
    /// Bits a stored pixel can hold, and bits that are always set in it.
    keep:     u32,
    set:      u32,
    touched:  Rect,
}

impl Painter<'_> {
    /// Use up some of the budget.  False when there is none left.
    pub(super) fn spend(&mut self, work: i64) -> bool {
        self.budget = self.budget.saturating_sub(work);
        self.budget >= 0
    }
    /// Nothing more will be drawn: the rest of a list need not be looked at.
    fn exhausted(&self) -> bool { self.budget < 0 }

    /// Replace every pixel of `r` inside the clip with `f(x, y, old)`.
    fn each(&mut self, r: Rect, mut f: impl FnMut(i32, i32, u32) -> u32) {
        let r = r.and(self.within);
        if !self.spend(FILL_WORK) || r.is_empty() { return; }
        let Some(clip) = self.clip else { return self.block(r, &mut f) };
        let (ox, oy) = self.clip_at;
        let own = r.shift(-ox, -oy);
        let from = clip.bands.partition_point(|b| b.y1 <= own.y0);
        for b in clip.bands[from..].iter().take_while(|b| b.y0 < own.y1) {
            if !self.spend(SPAN_WORK) { return; }
            let spans = &clip.spans[b.first..b.end];
            let from = spans.partition_point(|s| s.1 <= own.x0);
            for s in spans[from..].iter().take_while(|s| s.0 < own.x1) {
                let c = Rect { x0: s.0, y0: b.y0, x1: s.1, y1: b.y1 }.and(own);
                self.block(c.shift(ox, oy), &mut f);
                if self.budget < 0 { return; }
            }
        }
    }

    /// `each` for a rectangle that lies inside the clip.
    fn block(&mut self, c: Rect, f: &mut impl FnMut(i32, i32, u32) -> u32) {
        if !self.spend(SPAN_WORK + c.size()) { return; }
        self.touched = self.touched.hull(c);
        for y in c.y0..c.y1 {
            let start = ((y - self.origin.1) as usize * self.stride as usize
                + (c.x0 - self.origin.0) as usize) * 4;
            let Some(row) = self.px.get_mut(start..start + c.w() as usize * 4) else { return };
            for (x, p) in (c.x0..c.x1).zip(row.chunks_exact_mut(4)) {
                let new = f(x, y, u32::from_le_bytes([p[0], p[1], p[2], p[3]]));
                p.copy_from_slice(&(new & self.keep | self.set).to_le_bytes());
            }
        }
    }

    /// Draw `r` with the pixels `source(x, y)`, through function and plane mask.
    pub fn draw(&mut self, r: Rect, source: impl Fn(i32, i32) -> u32) {
        let (function, planes) = (self.function, self.planes);
        if function == GX_COPY && planes | self.set | !self.keep == !0 {
            self.each(r, |x, y, _| source(x, y));
        } else {
            self.each(r, |x, y, d| combine(function, source(x, y), d) & planes | d & !planes);
        }
    }

    pub fn fill(&mut self, r: Rect, v: u32) { self.draw(r, |_, _| v); }

    /// From here on copy, whatever the context's function: ImageText does.
    pub fn ignore_function(&mut self) { self.function = GX_COPY; }

    /// A rectangle that holds everything that can be drawn.
    pub(super) fn extent(&self) -> Rect {
        self.clip.map_or(self.within, |c| c.hull.shift(self.clip_at.0, self.clip_at.1).and(self.within))
    }

    /// A line one pixel wide.  Each pixel is drawn once; the end point only if
    /// `last`, so that joined lines do not draw their joints twice.
    fn line(&mut self, a: (i32, i32), b: (i32, i32), last: bool, v: u32) {
        let (sx, sy) = ((b.0 - a.0).signum(), (b.1 - a.1).signum());
        if sx == 0 || sy == 0 {
            let e = if last { b } else if a == b { return } else { (b.0 - sx, b.1 - sy) };
            let r = Rect { x0: a.0.min(e.0), y0: a.1.min(e.1),
                           x1: a.0.max(e.0) + 1, y1: a.1.max(e.1) + 1 };
            return self.fill(r, v);
        }
        if !self.spend(FILL_WORK) { return; } // also if no point of it is seen
        // Point `i` of `n` along the longer axis; only those inside the clip are
        // worked out, so a line may start and end far away.
        let (dx, dy) = ((b.0 - a.0).abs(), (b.1 - a.1).abs());
        let n = dx.max(dy);
        let area = self.extent();
        let (from, dir, lo, hi) = if dx >= dy { (a.0, sx, area.x0, area.x1) }
            else { (a.1, sy, area.y0, area.y1) };
        let (i0, i1) = if dir > 0 { (lo - from, hi - from) } else { (from - hi + 1, from - lo + 1) };
        let step = |i: i32, d: i32| ((2 * i as i64 * d as i64 + n as i64) / (2 * n as i64)) as i32;
        for i in i0.max(0)..i1.min(n + last as i32) {
            if self.budget < 0 { return; }
            self.fill(Rect::new(a.0 + sx * step(i, dx), a.1 + sy * step(i, dy), 1, 1), v);
        }
    }

    /// The outline PolyRectangle draws: `r` with its right and bottom edges
    /// included, no pixel twice.
    fn outline(&mut self, r: Rect, v: u32) {
        let (w, h) = (r.w(), r.h());
        self.fill(Rect::new(r.x0, r.y0, w + 1, 1), v);
        if h > 0 { self.fill(Rect::new(r.x0, r.y1, w + 1, 1), v); }
        if h > 1 {
            self.fill(Rect::new(r.x0, r.y0 + 1, 1, h - 1), v);
            if w > 0 { self.fill(Rect::new(r.x1, r.y0 + 1, 1, h - 1), v); }
        }
    }

    /// Fill a polygon.  A pixel belongs to it if its centre is inside, or on an
    /// edge with the inside to its right or, for a level edge, below it.
    fn polygon(&mut self, pts: &[(i32, i32)], winding: bool, v: u32) -> Result<(), u8> {
        if !self.spend(EDGE_WORK * pts.len() as i64) { return Ok(()); }
        let hull = pts.iter().fold(Rect::EMPTY, |h, p| h.hull(Rect::new(p.0, p.1, 1, 1)));
        let area = self.extent().and(hull);
        if area.is_empty() { return Ok(()); }
        // Upper end, first row below the lower end, direction; from the top down.
        let mut edges: Vec<((i32, i32), (i32, i32), i32)> = Vec::new();
        edges.try_reserve_exact(pts.len()).map_err(|_| ERR_ALLOC)?;
        for (i, &a) in pts.iter().enumerate() {
            let b = pts[(i + 1) % pts.len()];
            let e = if a.1 < b.1 { (a, b, 1) } else { (b, a, -1) };
            // Level edges bound nothing.
            if e.0.1 < e.1.1 && e.0.1 < area.y1 && e.1.1 > area.y0 { edges.push(e); }
        }
        edges.sort_unstable_by_key(|e| e.0.1);
        let mut active: Vec<((i32, i32), (i32, i32), i32)> = Vec::new(); // those that cross row `y`
        let mut cross: Vec<(i32, i32)> = Vec::new(); // (first pixel right of the edge, direction)
        let mut next = 0;
        for y in area.y0..area.y1 {
            active.retain(|e| e.1.1 > y);
            while next < edges.len() && edges[next].0.1 <= y {
                active.try_reserve(1).map_err(|_| ERR_ALLOC)?;
                active.push(edges[next]);
                next += 1;
            }
            if !self.spend(FILL_WORK + EDGE_WORK * active.len() as i64) { break; }
            cross.clear();
            cross.try_reserve(active.len()).map_err(|_| ERR_ALLOC)?;
            for &(lo, hi, dir) in &active {
                let (num, den) = ((y - lo.1) as i64 * (hi.0 - lo.0) as i64, (hi.1 - lo.1) as i64);
                cross.push((lo.0 + (num + den - 1).div_euclid(den) as i32, dir));
            }
            cross.sort_unstable();
            let mut count = 0;
            for i in 1..cross.len() {
                count += if winding { cross[i - 1].1 } else { 1 };
                if if winding { count != 0 } else { count & 1 != 0 } {
                    self.fill(Rect { x0: cross[i - 1].0, y0: y, x1: cross[i].0, y1: y + 1 }, v);
                }
            }
        }
        Ok(())
    }

    /// The part of the ellipse in `b` from `angle1` over `angle2` (in 1/64 degree),
    /// filled as a pie slice or as an outline one pixel wide.
    fn arc(&mut self, b: Rect, angle1: i32, angle2: i32, filled: bool, v: u32) {
        use resource::raster::{chord, in_sweep};
        if !self.spend(FILL_WORK) || b.is_empty() { return; }
        let area = self.extent();
        let whole = angle2.abs() >= 360 * 64;
        for y in b.y0.max(area.y0)..b.y1.min(area.y1) {
            if !self.spend(ARC_ROW_WORK) { return; }
            let Some((l, r)) = chord(b, y) else { continue };
            // The outline is what has a neighbour outside: all of the row but the
            // part with pixels on both sides, above and below.
            let inner = match (chord(b, y - 1), chord(b, y + 1)) {
                (Some(up), Some(down)) if !filled =>
                    (up.0.max(down.0).max(l + 1), up.1.min(down.1).min(r - 1)),
                _ => (r, r),
            };
            let runs = if inner.0 < inner.1 { [(l, inner.0), (inner.1, r)] } else { [(l, r), (r, r)] };
            for (x0, x1) in runs {
                if whole { self.fill(Rect { x0, y0: y, x1, y1: y + 1 }, v); continue; }
                let (x0, x1) = (x0.max(area.x0), x1.min(area.x1));
                if x0 >= x1 { continue; }
                if !self.spend(2 * (x1 - x0) as i64) { return; }
                let mut start = None;
                for x in x0..=x1 {
                    match (start, x < x1 && in_sweep(b, x, y, angle1, angle2)) {
                        (None, true) => start = Some(x),
                        (Some(s), false) => {
                            self.fill(Rect { x0: s, y0: y, x1: x, y1: y + 1 }, v);
                            start = None;
                        }
                        _ => {}
                    }
                }
            }
        }
    }
}

// ── Looking things up ────────────────────────────────────────────────────────

/// Any client's resource.  The upper bits of an id name the client's slot.
pub(super) fn body(srv: &Server, id: u32) -> Option<&ResourceBody> {
    let slot = ((id >> RESOURCE_ID_BITS) as usize).checked_sub(1)?;
    srv.clients.get(slot)?.as_ref()?.resources.iter_all().find(|(i, _)| *i == id).map(|(_, b)| b)
}
pub(super) fn body_mut(srv: &mut Server, id: u32) -> Option<&mut ResourceBody> {
    let slot = ((id >> RESOURCE_ID_BITS) as usize).checked_sub(1)?;
    srv.clients.get_mut(slot)?.as_mut()?.resources.entries.iter_mut()
        .filter_map(|s| s.as_mut()).find(|r| r.id == id).map(|r| &mut r.body)
}
pub(super) fn window(srv: &Server, id: u32) -> Option<&WindowData> {
    match body(srv, id) { Some(ResourceBody::Window(w)) => Some(w), _ => None }
}
pub(super) fn window_mut(srv: &mut Server, id: u32) -> Option<&mut WindowData> {
    match body_mut(srv, id) { Some(ResourceBody::Window(w)) => Some(w), _ => None }
}

/// What a request needs to know about the drawable it names.
#[derive(Clone, Copy)]
pub(super) struct Drawable { depth: u8, bounds: Rect, window: bool,
    /// The part whose pixels are kept.
    held: Rect }

/// Look up a drawable, or say which error the request gets: Match for an
/// InputOnly window, which has no contents, and Drawable for anything else.
pub(super) fn drawable(srv: &Server, id: u32) -> Result<Drawable, u8> {
    let whole = |w: u16, h: u16| Rect::new(0, 0, w as i32, h as i32);
    let (depth, bounds, held) = match body(srv, id) {
        _ if id == ROOT_WINDOW_ID => {
            let screen = whole(SCREEN_WIDTH, SCREEN_HEIGHT);
            (ROOT_DEPTH, screen, Some(screen))
        }
        _ if srv.is_wm_window(id) => return Err(ERR_MATCH),
        Some(ResourceBody::Window(w)) if w.class == INPUT_ONLY => return Err(ERR_MATCH),
        Some(ResourceBody::Window(w)) => (w.depth, whole(w.width, w.height), Some(w.area)),
        Some(ResourceBody::Pixmap(p)) => (p.depth, whole(p.width, p.height), None),
        _ => return Err(ERR_DRAWABLE),
    };
    Ok(Drawable { depth, bounds, window: held.is_some(), held: held.unwrap_or(bounds) })
}

/// A visible window: mapped, with all its ancestors mapped.
#[derive(Clone, Copy, Debug)]
pub struct Shown {
    pub id:   u32,
    /// Nesting depth, 0 for a child of the root.
    pub(super) level: usize,
    /// The whole window, and the part its ancestors let through, on the screen.
    pub rect: Rect,
    pub clip: Rect,
}

/// All visible windows of all clients, bottom to top.  A window is followed by
/// its inferiors, then by the siblings above it.
pub(super) fn shown(srv: &Server) -> Vec<Shown> {
    let mut all: Vec<(u32, i64, u32, Rect)> = Vec::new(); // parent, stack, id, place
    for c in srv.clients.iter().flatten() {
        for (id, b) in c.resources.iter_all() {
            if let ResourceBody::Window(w) = b {
                if w.mapped && w.class != INPUT_ONLY {
                    all.push((w.parent, w.stack, id, Rect::new(w.x as i32, w.y as i32,
                        w.width as i32, w.height as i32)));
                }
            }
        }
    }
    all.sort_unstable_by_key(|w| (w.0, w.1));
    let mut out = Vec::with_capacity(all.len());
    let screen = Rect { x0: i32::MIN / 2, y0: i32::MIN / 2, x1: i32::MAX / 2, y1: i32::MAX / 2 };
    let mut todo = vec![Shown { id: ROOT_WINDOW_ID, level: 0, rect: Rect::EMPTY, clip: screen }];
    while let Some(p) = todo.pop() {
        let (level, inside) = if p.id == ROOT_WINDOW_ID { (0, screen) }
            else { out.push(p); (p.level + 1, p.clip) };
        let first = all.partition_point(|w| w.0 < p.id);
        let end = all.partition_point(|w| w.0 <= p.id);
        // Pushed top first, so that the bottom child is taken next.
        for w in all[first..end].iter().rev() {
            let rect = w.3.shift(p.rect.x0, p.rect.y0);
            todo.push(Shown { id: w.2, level, rect, clip: rect.and(inside) });
        }
    }
    out
}

/// The window tree at one moment: (parent, place among its siblings, id), sorted.
struct Tree(Vec<(u32, i64, u32)>);

impl Tree {
    fn new(srv: &Server) -> Tree {
        let mut all: Vec<_> = srv.clients.iter().flatten().flat_map(|c| c.resources.iter_all())
            .filter_map(|(id, b)| match b {
                ResourceBody::Window(w) => Some((w.parent, w.stack, id)),
                _ => None,
            }).collect();
        all.sort_unstable();
        Tree(all)
    }

    /// The children of `parent`, bottom to top.
    fn children(&self, parent: u32) -> impl Iterator<Item = u32> + '_ {
        let from = self.0.partition_point(|w| w.0 < parent);
        self.0[from..].iter().take_while(move |w| w.0 == parent).map(|w| w.2)
    }

    /// `id` and all its inferiors, a parent before its children.
    fn subtree(&self, id: u32) -> Vec<u32> {
        let mut out = vec![id];
        let mut i = 0;
        while i < out.len() {
            // Every window has one parent, so only `id` itself could turn up a
            // second time, if the tree had a cycle.
            out.extend(self.children(out[i]).filter(|&w| w != id));
            i += 1;
        }
        out
    }
}

/// The top-level windows, bottom to top.
pub(super) fn root_children(srv: &Server) -> Vec<u32> { Tree::new(srv).children(ROOT_WINDOW_ID).collect() }

// ── Requests to pixels ───────────────────────────────────────────────────────

/// Major and minor opcode of the request being served, for its errors.
pub(super) type Op = (u8, u8);

pub(super) fn error(srv: &Server, fd: u64, op: Op, code: u8, value: u32) {
    if let Some(c) = srv.clients.iter().flatten().find(|c| c.fd == fd) {
        c.send_error_minor(code, value, op.1, op.0);
    }
}

/// Whether the length of a drawing or window request fits its contents.  A list
/// must end where the request ends, and a value list must have one value for
/// each bit of its mask.  (PutImage depends on the drawable: see there.)
pub(super) fn length_ok(data: &[u8]) -> bool {
    let n = data.len();
    let list = |fixed: usize, unit: usize| n >= fixed && (n - fixed) % unit == 0;
    let values = |fixed: usize, mask: u32| n >= fixed && n == fixed + 4 * mask.count_ones() as usize;
    match data[0] {
        // More than its mask announces is let pass for these two.
        OP_CREATE_WINDOW => n >= 32 && n >= 32 + 4 * (r32(data, 28) & 0x7FFF).count_ones() as usize,
        OP_CHANGE_WINDOW_ATTRS => n >= 12 && n >= 12 + 4 * (r32(data, 8) & 0x7FFF).count_ones() as usize,
        OP_DESTROY_WINDOW | OP_DESTROY_SUBWINDOWS | OP_MAP_WINDOW | OP_MAP_SUBWINDOWS
        | OP_UNMAP_WINDOW | OP_UNMAP_SUBWINDOWS | OP_FREE_PIXMAP | OP_FREE_GC | OP_CLOSE_FONT
        | OP_QUERY_FONT => n == 8,
        OP_OPEN_FONT => n >= 12 && n == 12 + pad4(r16(data, 8) as usize),
        OP_LIST_FONTS | OP_LIST_FONTS_WITH_INFO => n >= 8 && n == 8 + pad4(r16(data, 6) as usize),
        // The second byte says that the last two are padding, so there are some.
        OP_QUERY_TEXT_EXTENTS => n >= 8 && (data[1] == 0 || n > 8),
        OP_CONFIGURE_WINDOW => values(12, r16(data, 8) as u32 & 0x7F),
        OP_CREATE_PIXMAP | OP_COPY_GC | OP_CLEAR_AREA => n == 16,
        OP_CREATE_GC => values(16, r32(data, 12) & 0x7F_FFFF),
        OP_CHANGE_GC => values(12, r32(data, 8) & 0x7F_FFFF),
        OP_SET_DASHES => n >= 12 && n == 12 + pad4(r16(data, 10) as usize),
        OP_COPY_AREA => n == 28,
        OP_POLY_POINT | OP_POLY_LINE => list(12, 4),
        OP_SET_CLIP_RECTANGLES | OP_POLY_SEGMENT | OP_POLY_RECTANGLE | OP_POLY_FILL_RECTANGLE => list(12, 8),
        OP_POLY_ARC | OP_POLY_FILL_ARC => list(12, 12),
        OP_FILL_POLY => list(16, 4),
        OP_PUT_IMAGE => n >= 24,
        OP_GET_IMAGE => n == 20,
        OP_POLY_TEXT8 | OP_POLY_TEXT16 => n >= 16, // and see `font::text`
        OP_IMAGE_TEXT8 => n == 16 + pad4(data[1] as usize),
        OP_IMAGE_TEXT16 => n == 16 + pad4(2 * data[1] as usize),
        OP_QUERY_BEST_SIZE => n == 12,
        RENDER_MAJOR_OPCODE => match data[1] {
            RENDER_CREATE_PICTURE => values(20, r32(data, 16) & 0x1FFF),
            RENDER_FREE_PICTURE | RENDER_FREE_GLYPH_SET => n == 8,
            RENDER_CREATE_GLYPH_SET => n == 12,
            RENDER_ADD_GLYPHS => n >= 12, // and see there
            RENDER_FREE_GLYPHS => list(8, 4),
            RENDER_COMPOSITE_GLYPHS8 | RENDER_COMPOSITE_GLYPHS16 | RENDER_COMPOSITE_GLYPHS32 => n >= 28,
            RENDER_COMPOSITE => n == 36,
            RENDER_FILL_RECTANGLES => list(20, 8),
            _ => true,
        },
        SHM_MAJOR_OPCODE => match data[1] {
            proto::SHM_ATTACH => n == 16, // SHM_ATTACH alone is the table of segments
            SHM_DETACH => n == 8,
            SHM_PUT_IMAGE => n == 40,
            SHM_CREATE_PIXMAP => n == 28,
            _ => true,
        },
        _ => true,
    }
}

/// Draw into `draw` through `gc`: `f` runs with a painter for its surface and,
/// with subwindow-mode IncludeInferiors, for that of each visible inferior.
/// The contents of the root window are not kept: drawing there has no effect.
///
/// `work` is what is left of `REQUEST_WORK`, for everything the request does.
/// Err(Alloc) also says that it was used up; what was drawn until then stays.
pub(super) fn paint_on(srv: &mut Server, draw: u32, gc: &GcData, work: &mut i64,
            f: impl FnMut(&mut Painter, &Server) -> Result<(), u8>) -> Result<(), u8> {
    let all = if window(srv, draw).is_some() { shown(srv) } else { Vec::new() };
    paint_in(srv, &all, draw, gc, work, f)
}

/// `paint_on` with the visible windows already known.  A window that is not in
/// the list is drawn without reporting damage.
fn paint_in(srv: &mut Server, all: &[Shown], draw: u32, gc: &GcData, work: &mut i64,
            mut f: impl FnMut(&mut Painter, &Server) -> Result<(), u8>) -> Result<(), u8> {
    let d = drawable(srv, draw)?;
    if draw == ROOT_WINDOW_ID { return Ok(()); }
    let mut targets = vec![(draw, (0, 0), d.bounds)]; // id, position in `draw`, visible part
    let place = all.iter().position(|s| s.id == draw);
    if let Some(i) = place.filter(|_| gc.values[field::SUBWINDOW_MODE] == INCLUDE_INFERIORS) {
        let me = all[i];
        targets.extend(all[i + 1..].iter().take_while(|s| s.level > me.level).map(|s|
            (s.id, (s.rect.x0 - me.rect.x0, s.rect.y0 - me.rect.y0),
             s.clip.shift(-me.rect.x0, -me.rect.y0).and(d.bounds))));
    }
    let mut touched = Rect::EMPTY;
    let mut result = Ok(());
    for (id, at, visible) in targets {
        if visible.is_empty() { continue; }
        *work = work.saturating_sub(TARGET_LOOKUPS * LOOKUP_WORK);
        if *work < 0 { result = Err(ERR_ALLOC); break; }
        // The surface is taken out while it is drawn to, so that `f` can look at
        // other resources.
        let (mut px, held, depth) = match body_mut(srv, id) {
            Some(ResourceBody::Window(w)) => {
                if !w.ensure_pixels() { result = Err(ERR_ALLOC); break; }
                (core::mem::replace(&mut w.pixels, PixelBuf::empty()), w.area, w.depth.max(24))
            }
            // The storage of a shared-memory pixmap is the client's to write.
            Some(ResourceBody::Pixmap(p)) if p.is_shm_backed() => return Ok(()),
            Some(ResourceBody::Pixmap(p)) =>
                (core::mem::replace(&mut p.pixels, PixelBuf::empty()), d.bounds, p.depth),
            _ => continue,
        };
        let surface = held.shift(at.0, at.1);
        let mut p = Painter {
            px: &mut px[..], origin: (surface.x0, surface.y0), stride: surface.w(),
            within: visible.and(surface), clip: gc.clip.as_deref(), clip_at: gc.clip_origin(),
            budget: *work,
            function: gc.values[field::FUNCTION], planes: gc.values[field::PLANE_MASK],
            keep: if depth >= 24 { !0 } else { (1 << depth) - 1 },
            set: if d.window || depth == 24 { 0xFF00_0000 } else { 0 },
            touched: Rect::EMPTY,
        };
        result = f(&mut p, srv);
        *work = p.budget;
        let drawn = p.touched;
        touched = touched.hull(drawn);
        match body_mut(srv, id) {
            Some(ResourceBody::Window(w)) => {
                w.pixels = px;
                // Worth a look once a large part was painted: a window without
                // holes is copied to the screen faster.
                if w.holes && drawn.size() * 2 >= w.area.size() { w.find_holes(); }
            }
            Some(ResourceBody::Pixmap(p)) => p.pixels = px,
            _ => {}
        }
        if *work < 0 { result = Err(ERR_ALLOC); }
        if result.is_err() { break; }
    }
    if let Some(i) = place { damage(touched.shift(all[i].rect.x0, all[i].rect.y0).and(all[i].clip)); }
    result
}

/// Report that the screen changed inside `r`.
fn damage(r: Rect) { compositor::damage_rect(r.x0, r.y0, r.w(), r.h()); }

/// Send the error a request gets that is refused before it draws.
pub(super) fn refuse(fd: u64, op: Op, code: u8, value: u32) {
    error(&SERVER.lock(), fd, op, code, value);
}

/// Serve a drawing request: run `f` with a painter for `draw` and the context
/// `gcid`, and send the error if one of them is not what it should be.
pub(super) fn paint(fd: u64, op: Op, draw: u32, gcid: u32,
                    mut f: impl FnMut(&mut Painter, &GcData) -> Result<(), u8>) {
    compositor::note_damage(); // whatever happens, the damage is accounted for
    let mut srv = SERVER.lock();
    let gc = match body(&srv, gcid) {
        Some(ResourceBody::Gc(gc)) => gc.clone(),
        _ => return error(&srv, fd, op, ERR_GC, gcid),
    };
    if let Err(code) = paint_on(&mut srv, draw, &gc, &mut { REQUEST_WORK }, |p, _| f(p, &gc)) {
        error(&srv, fd, op, code, draw);
    }
}

/// Draw into `draw` without a graphics context, as RENDER does; its requests
/// have their own errors, so a drawable that is gone is left alone here.
pub(super) fn paint_plain(fd: u64, op: Op, draw: u32, mut f: impl FnMut(&mut Painter, &Server)) {
    compositor::note_damage();
    let srv = &mut *SERVER.lock();
    let r = paint_on(srv, draw, &GcData::default(), &mut { REQUEST_WORK }, |p, srv| { f(p, srv); Ok(()) });
    if r == Err(ERR_ALLOC) { error(srv, fd, op, ERR_ALLOC, draw); }
}

/// Draw the 32-bit pixels in `src` (`stride` bytes per row) into `at`.
pub(super) fn put_pixels(fd: u64, op: Op, draw: u32, gcid: u32, at: Rect, src: &[u8], stride: usize) {
    paint(fd, op, draw, gcid, |p, _| {
        p.draw(at, |x, y| pixel_at(src, (y - at.y0) as usize * stride + (x - at.x0) as usize * 4));
        Ok(())
    });
}

// ── Reading pixels ───────────────────────────────────────────────────────────

/// Copy `part` of a source whose first pixel is at `from` into `out`, which
/// covers `r`.  `part` must lie inside both.
fn copy_rows(out: &mut [u8], r: Rect, src: &[u8], stride: usize, from: (i32, i32), part: Rect) {
    let n = part.w() as usize * 4;
    for y in part.y0..part.y1 {
        let s = (y - from.1) as usize * stride + (part.x0 - from.0) as usize * 4;
        let d = ((y - r.y0) as usize * r.w() as usize + (part.x0 - r.x0) as usize) * 4;
        if let (Some(d), Some(s)) = (out.get_mut(d..d + n), src.get(s..s + n)) { d.copy_from_slice(s); }
    }
}

/// `copy_rows` from a window that is at `at` in the coordinates of `r`.
fn copy_window(out: &mut [u8], r: Rect, w: &WindowData, at: (i32, i32), part: Rect) {
    let held = w.area.shift(at.0, at.1);
    copy_rows(out, r, &w.pixels, held.w() as usize * 4, (held.x0, held.y0), part.and(held));
}

/// The pixels of `r`, which lies inside the drawable, optionally with those of
/// the visible inferiors on top.  `None` if there is no memory for them.
fn snapshot(srv: &Server, id: u32, r: Rect, inferiors: bool) -> Option<PixelBuf> {
    let mut out = PixelBuf::surface(r.w() as usize, r.h() as usize)?;
    match body(srv, id)? {
        ResourceBody::Window(w) => copy_window(&mut out, r, w, (0, 0), r),
        ResourceBody::Pixmap(p) if p.is_shm_backed() => {
            // The client may have removed the segment, or do so meanwhile.
            let pin = crate::ipc::sysv_shm::SegmentPin::new(p.shm_shmid)?;
            let len = p.shm_stride as usize * p.height as usize;
            if let Some(src) = pin.bytes(p.shm_offset as usize, len) {
                copy_rows(&mut out, r, src, p.shm_stride as usize, (0, 0), r);
            }
        }
        ResourceBody::Pixmap(p) => copy_rows(&mut out, r, &p.pixels, p.width as usize * 4, (0, 0), r),
        _ => return None,
    }
    if inferiors {
        let all = shown(srv);
        if let Some(i) = all.iter().position(|s| s.id == id) {
            let me = all[i];
            for s in all[i + 1..].iter().take_while(|s| s.level > me.level) {
                let at = s.rect.shift(-me.rect.x0, -me.rect.y0);
                let part = s.clip.shift(-me.rect.x0, -me.rect.y0).and(r);
                if let Some(w) = window(srv, s.id) {
                    copy_window(&mut out, r, w, (at.x0, at.y0), part);
                }
            }
        }
    }
    Some(out)
}

/// The pixels of `r` on the screen.  The compositor takes its own lock before
/// SERVER, so SERVER must not be held here.
fn screen_pixels(r: Rect) -> Option<PixelBuf> {
    let mut out = PixelBuf::surface(r.w() as usize, r.h() as usize)?;
    compositor::with_compositor(|c| {
        let part = r.and(Rect::new(0, 0, c.screen_width as i32, c.screen_height as i32));
        for y in part.y0..part.y1 {
            for x in part.x0..part.x1 {
                let v = c.backbuffer.get(y as usize * c.screen_width as usize + x as usize).copied();
                let o = ((y - r.y0) as usize * r.w() as usize + (x - r.x0) as usize) * 4;
                out[o..o + 4].copy_from_slice(&v.unwrap_or(0).to_le_bytes());
            }
        }
    });
    Some(out)
}

// ── Backgrounds ──────────────────────────────────────────────────────────────

/// Most levels ParentRelative backgrounds are followed up.
const RELATIVE_LEVELS_MAX: usize = 64;

/// Paint `rects` of a window with its background, through the clip of `gc`.  With
/// background None the contents stay as they are, and so do they once `work` (see
/// `paint_on`) is used up.  Damage is reported if the window is in `all`.
fn paint_background(srv: &mut Server, all: &[Shown], id: u32, rects: &[Rect], gc: &GcData, work: &mut i64) {
    if rects.is_empty() { return; }
    *work = work.saturating_sub(BACKGROUND_LOOKUPS * LOOKUP_WORK);
    // ParentRelative uses the parent's background, aligned with the parent.
    let (mut at, mut ox, mut oy, mut levels) = (id, 0, 0, 0);
    let (tile, pixel) = loop {
        levels += 1;
        *work = work.saturating_sub(LOOKUP_WORK);
        if levels > RELATIVE_LEVELS_MAX || *work < 0 { return; }
        let Some(w) = window(srv, at) else { return }; // the root's is not kept
        match w.background_pixmap {
            _ if w.background_none => return,
            1 => { ox += w.x as i32; oy += w.y as i32; at = w.parent; }
            tile => break (tile, w.background_pixel),
        }
    };
    let gc = gc.copying();
    // Taken out while it is read, like the surface that is drawn to: a copy would
    // cost as much as the whole pixmap, however little of it is needed.
    let taken = match body_mut(srv, tile) {
        Some(ResourceBody::Pixmap(p)) if !p.is_shm_backed() =>
            Some((core::mem::replace(&mut p.pixels, PixelBuf::empty()), p.width as i32, p.height as i32)),
        _ => None,
    };
    let _ = paint_in(srv, all, id, &gc, work, |p, _| {
        for &r in rects {
            match &taken {
                Some((px, w, h)) => p.draw(r, |x, y| pixel_at(px,
                    ((y + oy).rem_euclid(*h) * w + (x + ox).rem_euclid(*w)) as usize * 4)),
                None => p.fill(r, pixel),
            }
        }
        Ok(())
    });
    if let (Some((px, ..)), Some(ResourceBody::Pixmap(p))) = (taken, body_mut(srv, tile)) { p.pixels = px; }
}

/// Give windows that just became visible their background, unless they have had
/// it: what a client drew since then must stay.
pub(super) fn first_paint(ids: &[u32]) {
    if !ids.is_empty() { first_paint_locked(&mut SERVER.lock(), ids); }
}

fn first_paint_locked(srv: &mut Server, ids: &[u32]) {
    let (all, mut work) = (shown(srv), REQUEST_WORK);
    for &id in ids {
        let me = all.iter().find(|s| s.id == id);
        if let Some(s) = me { fit(srv, s, &mut work); }
        let Some(w) = window_mut(srv, id) else { continue };
        if !core::mem::replace(&mut w.bg_painted, true) {
            let whole = Rect::new(0, 0, w.width as i32, w.height as i32);
            paint_background(srv, &all, id, &[whole], &GcData::default(), &mut work);
        }
        if let Some(s) = me { damage(s.clip); }
    }
}

/// Make the surface of a window that is too large to be kept whole match what can
/// be seen of it.  Returns the parts that have become visible, with the background
/// painted there; the client has to draw them again.
fn fit(srv: &mut Server, s: &Shown, work: &mut i64) -> Vec<Rect> {
    let screen = Rect::new(0, 0, SCREEN_WIDTH as i32, SCREEN_HEIGHT as i32);
    let want = s.clip.and(screen).shift(-s.rect.x0, -s.rect.y0);
    let Some(w) = window_mut(srv, s.id).filter(|w| w.oversize()) else { return Vec::new() };
    if want == w.area || (want.is_empty() && w.area.is_empty()) { return Vec::new(); }
    let px = PixelBuf::surface(want.w() as usize, want.h() as usize).filter(|_| !want.is_empty());
    let Some(mut px) = px else { w.drop_surface(); return Vec::new() };
    let kept = w.area.and(want);
    copy_window(&mut px, want, w, (0, 0), kept);
    (w.pixels, w.area, w.holes) = (px, want, true);
    let lost = subtract(want, core::iter::once(kept), &mut { usize::MAX });
    paint_background(srv, &[], s.id, &lost, &GcData::default(), work);
    if let Some(w) = window_mut(srv, s.id) { w.find_holes(); }
    lost
}

/// A top-level has been moved by the user.  Every window keeps its pixels, so only
/// what a window too large for that newly shows has to be drawn again.
pub(super) fn moved(srv: &mut Server) {
    let mut work = REQUEST_WORK;
    for s in shown(srv) {
        let fresh = fit(srv, &s, &mut work);
        if !fresh.is_empty() { damage(s.clip); expose(srv, s.id, &fresh); }
    }
}

// ── Exposure ─────────────────────────────────────────────────────────────────

/// Send Expose for `rects`, in window coordinates, if the client asked for it.
fn expose(srv: &Server, id: u32, rects: &[Rect]) {
    let selected = window(srv, id).map_or(false, |w| w.event_mask & EVENT_MASK_EXPOSURE != 0);
    if !selected { return; }
    let Some(c) = srv.clients.iter().flatten().find(|c| c.owns_id(id)) else { return };
    for (i, r) in rects.iter().enumerate() {
        let mut ev = event::encode_expose(0, id, r.x0 as i16, r.y0 as i16, r.w() as u16, r.h() as u16);
        w16(&mut ev, 16, (rects.len() - 1 - i) as u16);
        c.send_event(ev);
    }
}

/// Finish a change of the window tree: `before` is what was shown until then, and
/// `restacked` the window that changed its place among its siblings, if any.  The
/// screen is repainted where windows went away, moved or changed place, and what
/// became visible beneath them is exposed.
///
/// Every window keeps all of its pixels, also those that are covered.  So only a
/// window whose client listens for Expose gets its background painted there and
/// is asked to redraw; any other shows what it had, as with a backing store.
/// Once `work` (see `paint_on`) is used up, windows are exposed without that.
fn uncover(srv: &mut Server, before: &[Shown], restacked: Option<u32>, work: &mut i64) {
    let after = shown(srv);
    let places = |list: &[Shown]| -> BTreeMap<u32, usize> {
        list.iter().enumerate().map(|(i, s)| (s.id, i)).collect()
    };
    let (was, is) = (places(before), places(&after));

    // What windows that went away or changed covered, with their place in `before`.
    let mut gone: Vec<(usize, Rect)> = Vec::new();
    let mut stay = 0; // the place after the last window that stayed where it was
    for (i, b) in before.iter().enumerate() {
        let now = is.get(&b.id).map(|&j| after[j]);
        if now.map_or(false, |a| a.rect == b.rect && a.clip == b.clip) { stay = i + 1; continue; }
        damage(b.clip);
        if let Some(a) = now { damage(a.clip); }
        // Most inferiors lie inside a window that is already in the list.  That is
        // enough if no window that stayed lies between the two.
        let known = gone.iter().any(|&(g, r)| g >= stay && r.and(b.clip) == b.clip);
        if !b.clip.is_empty() && !known { add_piece(&mut gone, i, b.clip); }
        if now.map_or(false, |a| a.rect == b.rect) { stay = i + 1; }
    }

    // The restacked window with its inferiors, its places, and the windows that
    // were above it and are now below it.
    let block: BTreeSet<u32> = restacked.map(|id| Tree::new(srv).subtree(id)).unwrap_or_default()
        .into_iter().collect();
    let moved = restacked.and_then(|id| Some((*was.get(&id)?, *is.get(&id)?)));
    let mut crossed = Vec::new();
    if let Some((from, to)) = moved {
        for b in before[from + 1..].iter().filter(|b| !block.contains(&b.id)) {
            if is.get(&b.id).map_or(false, |&j| j < to) { add_piece(&mut crossed, 0, b.clip); }
        }
    }

    let mut steps = UNCOVER_STEPS;
    for (j, a) in after.iter().enumerate() {
        let fresh = fit(srv, a, work);
        if !fresh.is_empty() { damage(a.clip); expose(srv, a.id, &fresh); }
        let Some(&i) = was.get(&a.id) else { continue };
        if before[i].rect != a.rect { continue; } // moved, and its contents with it
        let mut holes: Vec<Rect> = gone.iter().filter(|(g, _)| *g > i).map(|(_, r)| *r).collect();
        if block.contains(&a.id) { holes.extend(crossed.iter().map(|(_, r)| *r)); }
        else if let Some((from, _)) = moved.filter(|&(from, to)| from > i && to < j) { holes.push(before[from].clip); }
        let mut rects = Vec::new();
        for r in holes {
            rects.extend(subtract(r.and(a.clip), after[j + 1..].iter().map(|s| s.clip), &mut steps)
                .into_iter().map(|p| p.shift(-a.rect.x0, -a.rect.y0)));
        }
        if rects.is_empty() { continue; }
        damage(a.clip);
        if window(srv, a.id).map_or(true, |w| w.event_mask & EVENT_MASK_EXPOSURE == 0) { continue; }
        // Too many pieces, or pieces that overlap: one rectangle around them.
        let hull = rects.iter().fold(Rect::EMPTY, |h, &r| h.hull(r));
        if *work < 0 || rects.len() > MAX_PIECES || rects.iter().map(|r| r.size()).sum::<i64>() > hull.size() {
            rects = vec![hull];
        }
        paint_background(srv, &[], a.id, &rects, &GcData::default(), work);
        expose(srv, a.id, &rects);
    }
}

/// Steps one change of the window tree may spend on finding out what exactly
/// became visible; after that whole rectangles are exposed.
const UNCOVER_STEPS: usize = 16 << 20;

/// Add to a list of rectangles, each with a place in the stacking order.  A list
/// that gets long becomes one rectangle around all of them, at the highest place.
fn add_piece(list: &mut Vec<(usize, Rect)>, place: usize, r: Rect) {
    list.push((place, r));
    if list.len() > MAX_PIECES {
        *list = vec![(place, list.iter().fold(Rect::EMPTY, |h, (_, r)| h.hull(*r)))];
    }
}

// ── UnmapWindow (10), UnmapSubwindows (11), DestroyWindow (4, 5) ─────────────

/// Unmap a window.  Its contents and those of its inferiors are lost.  A minimized
/// window, which its client was told is unmapped, only loses its frame and the contents.
fn unmap(srv: &mut Server, tree: &Tree, id: u32) {
    let minimized = window(srv, id).map_or(false, |w| w.frame.is_some() && !w.mapped);
    frame::unmanage(srv, id, false);
    let Some(w) = window_mut(srv, id) else { return };
    let mapped = core::mem::replace(&mut w.mapped, false);
    if !mapped && !minimized { return; }
    let notify = mapped && w.event_mask & EVENT_MASK_STRUCTURE_NOTIFY != 0;
    for i in tree.subtree(id) {
        if let Some(w) = window_mut(srv, i) {
            w.drop_surface();
            w.bg_painted = false;
        }
    }
    if notify { notify_owner(srv, id, event::encode_unmap_notify(0, id)); }
}

/// The desktop minimizes a framed window or brings it back.  For its client that is
/// unmapping and mapping, with the events of those.  The surfaces of it and its
/// inferiors are kept, so that this cannot fail (see [`discard_contents`]).
pub(super) fn set_mapped(srv: &mut Server, id: u32, on: bool) {
    let Some(w) = window_mut(srv, id) else { return };
    if core::mem::replace(&mut w.mapped, on) == on { return; }
    if on {
        // It has none if there was no memory when it last got another size.
        w.ensure_pixels();
        let Some(c) = srv.clients.iter().flatten().find(|c| c.owns_id(id)) else { return };
        let seen = tell_mapped(c, id, c.seq);
        first_paint_locked(srv, &seen);
    } else if w.event_mask & EVENT_MASK_STRUCTURE_NOTIFY != 0 {
        notify_owner(srv, id, event::encode_unmap_notify(0, id));
    }
}

/// A window is about to be mapped again whose surface was kept.  X either keeps the contents
/// of a window or paints its background and sends Expose.  Those that will be sent
/// Expose are treated as in the second case; the others keep what was drawn.
pub(super) fn discard_contents(srv: &mut Server, id: u32) {
    for i in Tree::new(srv).subtree(id) {
        if let Some(w) = window_mut(srv, i).filter(|w| w.event_mask & EVENT_MASK_EXPOSURE != 0) { w.bg_painted = false; }
    }
}

/// A client withdraws its top-level with the synthetic UnmapNotify of ICCCM 4.1.4.
pub(super) fn withdraw(srv: &mut Server, id: u32) {
    if window(srv, id).map_or(true, |w| w.frame.is_none()) { return; }
    let (before, tree) = (shown(srv), Tree::new(srv));
    unmap(srv, &tree, id);
    uncover(srv, &before, None, &mut { REQUEST_WORK });
    input::windows_changed_locked(srv);
}

pub(super) fn notify_owner(srv: &Server, id: u32, ev: [u8; 32]) {
    if let Some(c) = srv.clients.iter().flatten().find(|c| c.owns_id(id)) { c.send_event(ev); }
}

/// Destroy a window and its inferiors, each before its parent.  A client that
/// watches a window of another learns of its end in this way, which is how the
/// two sides of a transfer notice each other's exit (ICCCM section 2).  The caller
/// ends with `forget_gone_windows`.
fn destroy(srv: &mut Server, tree: &Tree, id: u32) {
    unmap(srv, tree, id);
    for i in tree.subtree(id).into_iter().rev() {
        interclient::deliver(srv, i, EVENT_MASK_STRUCTURE_NOTIFY, event::encode_destroy_notify(0, i));
        if let Some(c) = srv.clients.iter_mut().flatten().find(|c| c.owns_id(i)) { c.resources.remove(i); }
    }
}

/// Destroy the windows of a client that is going away, with every inferior other
/// clients have in them.
pub(super) fn destroy_windows_of(srv: &mut Server, slot: usize) {
    let (before, mut tree) = (shown(srv), Tree::new(srv));
    while let Some(id) = srv.clients[slot].as_ref().and_then(|c| c.resources.iter_all()
        .find(|(_, b)| matches!(b, ResourceBody::Window(_))).map(|(id, _)| id)) {
        destroy(srv, &tree, id);
        // Not to be gone through again for each of its ancestors.
        let below: BTreeSet<u32> = tree.subtree(id).into_iter().collect();
        tree.0.retain(|w| !below.contains(&w.2));
    }
    uncover(srv, &before, None, &mut { REQUEST_WORK });
}

/// Serve one of the four requests that take windows off the screen.
pub(super) fn remove_windows(fd: u64, data: &[u8]) {
    compositor::note_damage();
    let srv = &mut *SERVER.lock();
    let id = r32(data, 4);
    if !srv.is_fixed(id) && window(srv, id).is_none() {
        return error(srv, fd, (data[0], 0), ERR_WINDOW, id);
    }
    let subwindows = matches!(data[0], OP_UNMAP_SUBWINDOWS | OP_DESTROY_SUBWINDOWS);
    // The root can be neither unmapped nor destroyed: that has no effect.
    if srv.is_fixed(id) && !subwindows { return; }
    let (before, tree) = (shown(srv), Tree::new(srv));
    let mut targets: Vec<u32> = if subwindows { tree.children(id).collect() } else { vec![id] };
    let destroys = matches!(data[0], OP_DESTROY_WINDOW | OP_DESTROY_SUBWINDOWS);
    // Unmapping an unmapped window has no effect, but for the client that withdraws its
    // own minimized one.
    if !destroys {
        let own = srv.clients.iter().flatten().any(|c| c.fd == fd && c.owns_id(id));
        targets.retain(|&t| window(srv, t).map_or(false, |w| w.mapped) || own);
    }
    if destroys {
        let mut going: Vec<u32> = targets.clone();
        going.sort_unstable();
        input::windows_going(srv, &going);
    }
    for t in targets {
        if destroys { destroy(srv, &tree, t) } else { unmap(srv, &tree, t) }
    }
    if destroys { srv.forget_gone_windows(); }
    uncover(srv, &before, None, &mut { REQUEST_WORK });
    input::windows_changed_locked(srv);
}

// ── ConfigureWindow (12) ─────────────────────────────────────────────────────

/// Give a window its new size and return the parts whose contents are lost, with
/// the background painted there.  The window's bit-gravity says where the old
/// contents go; ForgetGravity (0), the default, drops them.  A window that is, or
/// was, too large to be kept whole loses them too, and `fit` reports it.
///
/// `must` says that it gets the size in any case: if there is no memory for both the
/// old and the new contents the old ones go first, and all is lost.  Pixels are only
/// reached with the server locked, so nobody sees the window in between.  Should
/// even that not do, it has no pixels, as when it is mapped without memory for them.
fn resize(srv: &mut Server, id: u32, size: (u16, u16), moved: (i32, i32), must: bool,
          work: &mut i64) -> Result<Vec<Rect>, u8> {
    let Some(w) = window_mut(srv, id) else { return Err(ERR_WINDOW) };
    let (old, new) = ((w.width as i32, w.height as i32), (size.0 as i32, size.1 as i32));
    let all = Rect::new(0, 0, new.0, new.1);
    if w.pixels.is_empty() && !(w.oversize() && w.mapped) {
        (w.width, w.height) = size;
        return Ok(vec![all]);
    }
    if all.size() > SURFACE_PIXELS_MAX as i64 {
        w.drop_surface();
        (w.width, w.height) = size;
        return Ok(Vec::new());
    }
    let surface = || PixelBuf::surface(new.0 as usize, new.1 as usize);
    let mut px = surface();
    if px.is_none() && must {
        w.drop_surface();
        px = surface();
        if px.is_none() {
            (w.width, w.height) = size;
            return Ok(vec![all]);
        }
    }
    let mut px = px.ok_or(ERR_ALLOC)?;
    let (gx, gy) = match w.bit_gravity as i32 {
        g @ 1..=9 => ((g - 1) % 3 * (new.0 - old.0) / 2, (g - 1) / 3 * (new.1 - old.1) / 2),
        _ => (-moved.0, -moved.1), // StaticGravity: fixed on the screen
    };
    let kept = if w.bit_gravity == 0 || w.oversize() || w.pixels.is_empty() { Rect::EMPTY }
        else { Rect::new(gx, gy, old.0, old.1).and(all) };
    copy_rows(&mut px, all, &w.pixels, old.0 as usize * 4, (gx, gy), kept);
    (w.pixels, w.area, w.holes) = (px, all, true);
    (w.width, w.height) = size;
    let lost = subtract(all, core::iter::once(kept), &mut { usize::MAX });
    paint_background(srv, &[], id, &lost, &GcData::default(), work);
    if let Some(w) = window_mut(srv, id) { w.find_holes(); }
    Ok(lost)
}

/// Change the place of a window among its siblings.  `area` is the window with its
/// border, where it will be.  Returns whether the order changed.
fn restack(srv: &mut Server, id: u32, sibling: Option<u32>, mode: u32, area: Rect) -> Result<bool, u8> {
    let Some((parent, mapped)) = window(srv, id).map(|w| (w.parent, w.mapped)) else { return Err(ERR_WINDOW) };
    let mut order: Vec<u32> = Tree::new(srv).children(parent).collect();
    let Some(old) = order.iter().position(|&w| w == id) else { return Err(ERR_WINDOW) };
    order.remove(old);
    let at = sibling.map(|s| order.iter().position(|&w| w == s).ok_or(ERR_MATCH)).transpose()?;
    // Whether the window is hidden by, or hides, the sibling or any of them.
    let meets = |list: &[u32]| mapped && list.iter().filter(|&&w| sibling.map_or(true, |s| s == w))
        .any(|&w| window(srv, w).map_or(false, |w| w.mapped && !w.outer().and(area).is_empty()));
    let (hides, hidden) = (meets(&order[..old]), meets(&order[old..]));
    let to = match mode {
        0 => at.map_or(order.len(), |i| i + 1),       // Above
        1 => at.unwrap_or(0),                         // Below
        2 | 4 if hidden => order.len(),               // TopIf, Opposite
        3 | 4 if hides => 0,                          // BottomIf, Opposite
        _ => old,
    };
    if to == old { return Ok(false); }
    order.insert(to, id);
    for w in order { if let Some(w) = window_mut(srv, w) { w.stack = next_stack(); } }
    Ok(true)
}

pub(super) fn configure_window(fd: u64, data: &[u8]) {
    let op = (OP_CONFIGURE_WINDOW, 0);
    compositor::note_damage();
    let srv = &mut *SERVER.lock();
    let id = r32(data, 4);
    if srv.is_fixed(id) { return; }
    let Some(w) = window(srv, id) else { return error(srv, fd, op, ERR_WINDOW, id) };
    // x, y, width, height, border-width, sibling, stack-mode
    let mut v = [w.x as u32, w.y as u32, w.width as u32, w.height as u32, w.border_width as u32, 0, 0];
    let (old, mask) = (v, r16(data, 8));
    for (n, i) in (0..7).filter(|i| mask >> i & 1 != 0).enumerate() { v[i] = r32(data, 12 + n * 4); }
    let mut size = (v[2] as u16, v[3] as u16);
    if size.0 == 0 || size.1 == 0 || v[6] > 4 { return error(srv, fd, op, ERR_VALUE, if v[6] > 4 { v[6] } else { 0 }); }
    if mask & 0x60 == 0x20 { return error(srv, fd, op, ERR_MATCH, id); } // sibling without stack-mode
    // The client of a framed window gives the position of its reference point, the
    // title bar has to stay within reach, and a maximized window keeps its size.
    let axis = |i: usize| (mask >> i & 1 != 0).then_some(v[i] as i16);
    if let Some((at, allowed)) = frame::requested(srv, id, axis(0), axis(1), size) {
        size = allowed;
        (v[0], v[1], v[2], v[3]) = (at.0 as u32, at.1 as u32, size.0 as u32, size.1 as u32);
    }
    let before = shown(srv);
    let mut lost = Vec::new();
    let mut restacked = None;
    let mut work = REQUEST_WORK;
    if mask & 0x40 != 0 {
        let border = 2 * v[4] as u16 as i32;
        let area = Rect::new(v[0] as i16 as i32, v[1] as i16 as i32, size.0 as i32 + border, size.1 as i32 + border);
        match restack(srv, id, (mask & 0x20 != 0).then_some(v[5]), v[6], area) {
            Ok(changed) => {
                restacked = changed.then_some(id);
                let top = v[6] == 0 && mask & 0x20 == 0;
                if (changed || top) && frame::restacked(srv, id, top) { restacked = Some(id); }
            }
            Err(code) => return error(srv, fd, op, code, v[5]),
        }
    }
    if (size.0 as u32, size.1 as u32) != (old[2], old[3]) {
        let moved = ((v[0] as i16 as i32) - (old[0] as i16 as i32), (v[1] as i16 as i32) - (old[1] as i16 as i32));
        match resize(srv, id, size, moved, false, &mut work) {
            Ok(rects) => lost = rects,
            Err(code) => {
                // The window may have changed its place among its siblings.
                uncover(srv, &before, restacked, &mut work);
                input::windows_changed_locked(srv);
                return error(srv, fd, op, code, id);
            }
        }
    }
    if let Some(w) = window_mut(srv, id) {
        (w.x, w.y, w.border_width) = (v[0] as i16, v[1] as i16, v[4] as u16);
    }
    let same = |i: usize| v[i] as u16 == old[i] as u16;
    if restacked.is_none() && (0..5).all(same) {
        // Nothing changed: no event, but the ICCCM (4.1.5) promises a synthetic
        // one to a client whose window is managed.
        return frame::configured(srv, id, false);
    }
    if window(srv, id).map_or(false, |w| w.event_mask & EVENT_MASK_STRUCTURE_NOTIFY != 0) {
        notify_owner(srv, id, event::encode_configure_notify(0, id, v[0] as i16, v[1] as i16,
            size.0, size.1, v[4] as u16));
    }
    frame::configured(srv, id, !(2..5).all(same));
    uncover(srv, &before, restacked, &mut work);
    if let Some(s) = shown(srv).iter().find(|s| s.id == id) {
        damage(s.clip);
        expose(srv, id, &lost);
    }
    input::windows_changed_locked(srv);
}

/// The desktop's window manager gives a top-level another place and size.  Its
/// client gets a ConfigureNotify and has to draw what was lost; the windows beneath
/// are not told, as when one is moved (see [`moved`]).  Returns false, and changes
/// nothing, if there is no memory for the new size; with `must` it always succeeds
/// (see [`resize`]).
pub(super) fn reshape(srv: &mut Server, id: u32, (x, y): (i16, i16), size: (u16, u16), must: bool) -> bool {
    let Some(w) = window(srv, id) else { return false };
    let moved_by = (x as i32 - w.x as i32, y as i32 - w.y as i32);
    let Ok(lost) = resize(srv, id, size, moved_by, must, &mut { REQUEST_WORK }) else { return false };
    let Some(w) = window_mut(srv, id) else { return false };
    (w.x, w.y) = (x, y);
    let ev = event::encode_configure_notify(0, id, x, y, size.0, size.1, w.border_width);
    if w.event_mask & EVENT_MASK_STRUCTURE_NOTIFY != 0 { notify_owner(srv, id, ev); }
    if shown(srv).iter().any(|s| s.id == id) { expose(srv, id, &lost); }
    moved(srv);
    true
}

/// Put a window above its siblings, as ConfigureWindow with stack-mode Above does.
pub(super) fn raise(srv: &mut Server, id: u32) {
    let before = shown(srv);
    if restack(srv, id, None, 0, Rect::EMPTY) == Ok(true) {
        uncover(srv, &before, Some(id), &mut { REQUEST_WORK });
    }
}

/// Check the size, parent, class and depth CreateWindow asks for.  Returns the
/// window's class, or `None` after sending the error.
pub(super) fn new_window_class(fd: u64, data: &[u8]) -> Option<u16> {
    let (depth, parent, class) = (data[1], r32(data, 8), r16(data, 22));
    let srv = SERVER.lock();
    // The parent exists before its child, and only `destroy` removes a window, with
    // all its inferiors.  So the tree has no cycles.
    let above = if parent == ROOT_WINDOW_ID { Some(1) } else if srv.is_wm_window(parent) { Some(INPUT_ONLY) } else { window(&srv, parent).map(|w| w.class) };
    let class = if class == 0 { above.unwrap_or(1) } else { class };
    let (code, value) = match above {
        None => (ERR_WINDOW, parent),
        _ if class > INPUT_ONLY => (ERR_VALUE, class as u32),
        _ if r16(data, 16) == 0 || r16(data, 18) == 0 => (ERR_VALUE, 0),
        Some(INPUT_ONLY) if class != INPUT_ONLY => (ERR_MATCH, parent),
        _ if class != INPUT_ONLY && !matches!(depth, 0 | 24 | 32) => (ERR_MATCH, depth as u32),
        _ => return Some(class),
    };
    error(&srv, fd, (OP_CREATE_WINDOW, 0), code, value);
    None
}

// ── CreatePixmap (53), graphics contexts (55-59) ─────────────────────────────

/// Add a resource to the requesting client, or answer Alloc.
fn insert(srv: &mut Server, fd: u64, op: Op, id: u32, body: ResourceBody) {
    let Some(c) = srv.clients.iter_mut().flatten().find(|c| c.fd == fd) else { return };
    if !c.resources.insert(id, body) { c.send_error_minor(ERR_ALLOC, id, op.1, op.0); }
}

/// FreePixmap, FreeGC, CloseFont, and RENDER FreePicture and FreeGlyphSet.  Each
/// frees its own kind of resource and nothing else: a window in particular must
/// not go without its inferiors.
pub(super) fn free(fd: u64, data: &[u8]) {
    let op = (data[0], if data[0] == RENDER_MAJOR_OPCODE { data[1] } else { 0 });
    let id = r32(data, 4);
    let srv = &mut *SERVER.lock();
    let Some(c) = srv.clients.iter_mut().flatten().find(|c| c.fd == fd) else { return };
    let kind = c.resources.iter_all().find(|(i, _)| *i == id).map(|(_, b)| b);
    let (right, code) = match op {
        (OP_FREE_PIXMAP, _) => (matches!(kind, Some(ResourceBody::Pixmap(_))), ERR_PIXMAP),
        (OP_FREE_GC, _) => (matches!(kind, Some(ResourceBody::Gc(_))), ERR_GC),
        (OP_CLOSE_FONT, _) => (matches!(kind, Some(ResourceBody::Font(_))), ERR_FONT),
        (_, RENDER_FREE_PICTURE) => (matches!(kind, Some(ResourceBody::Picture(_))), RENDER_ERR_PICTURE),
        _ => (matches!(kind, Some(ResourceBody::GlyphSet(_))), RENDER_ERR_GLYPH_SET),
    };
    if right { c.resources.remove(id); return; }
    // RENDER can make pictures and glyph sets in ways the server accepts without
    // recording them, so an id it does not know is no error there.
    if op.0 == RENDER_MAJOR_OPCODE && kind.is_none() { return; }
    c.send_error_minor(code, id, op.1, op.0);
}

pub(super) fn create_pixmap(fd: u64, data: &[u8]) {
    let op = (OP_CREATE_PIXMAP, 0);
    let (depth, w, h) = (data[1], r16(data, 12), r16(data, 14));
    let srv = &mut *SERVER.lock();
    if w == 0 || h == 0 { return error(srv, fd, op, ERR_VALUE, 0); }
    if !matches!(depth, 1 | 4 | 8 | 16 | 24 | 32) { return error(srv, fd, op, ERR_VALUE, depth as u32); }
    match PixmapData::new(w, h, depth) {
        Some(p) => insert(srv, fd, op, r32(data, 4), ResourceBody::Pixmap(p)),
        None => error(srv, fd, op, ERR_ALLOC, 0),
    }
}

/// The face of the font a value list for a graphics context names, if it does.
fn listed_font(srv: &Server, mask: u32, list: &[u8]) -> Option<font::Face> {
    if mask >> field::FONT & 1 == 0 { return None; }
    let before = (mask & ((1 << field::FONT) - 1)).count_ones() as usize;
    font::font(srv, r32(list, before * 4))
}

pub(super) fn create_gc(fd: u64, data: &[u8]) {
    let op = (OP_CREATE_GC, 0);
    let mut gc = GcData::default();
    let srv = &mut *SERVER.lock();
    let (mask, list) = (r32(data, 12), &data[16..]);
    let set = gc.apply_value_list(mask, list, listed_font(srv, mask, list));
    match (drawable(srv, r32(data, 8)), set) {
        // An InputOnly window has a screen, which is all this drawable is for.
        (Err(ERR_DRAWABLE), _) => error(srv, fd, op, ERR_DRAWABLE, r32(data, 8)),
        (_, Err((code, value))) => error(srv, fd, op, code, value),
        _ => insert(srv, fd, op, r32(data, 4), ResourceBody::Gc(gc)),
    }
}

/// Run `f` on a graphics context and send the error it returns.
fn with_gc(fd: u64, op: Op, id: u32, f: impl FnOnce(&mut GcData) -> Result<(), (u8, u32)>) {
    let srv = &mut *SERVER.lock();
    let r = match body_mut(srv, id) {
        Some(ResourceBody::Gc(gc)) => f(gc),
        _ => Err((ERR_GC, id)),
    };
    if let Err((code, value)) = r { error(srv, fd, op, code, value); }
}

pub(super) fn change_gc(fd: u64, data: &[u8]) {
    let (mask, list) = (r32(data, 8), &data[12..]);
    let font = listed_font(&SERVER.lock(), mask, list);
    with_gc(fd, (OP_CHANGE_GC, 0), r32(data, 4), |gc| gc.apply_value_list(mask, list, font));
}

pub(super) fn copy_gc(fd: u64, data: &[u8]) {
    let (op, mask) = ((OP_COPY_GC, 0), r32(data, 12));
    let mut src = None;
    with_gc(fd, op, r32(data, 4), |gc| { src = Some(gc.clone()); Ok(()) });
    let Some(src) = src else { return };
    with_gc(fd, op, r32(data, 8), |gc| {
        if mask >> field::COUNT != 0 { return Err((ERR_VALUE, mask)); }
        gc.copy_fields(&src, mask);
        Ok(())
    });
}

pub(super) fn set_dashes(fd: u64, data: &[u8]) {
    let list = &data[12..12 + r16(data, 10) as usize];
    with_gc(fd, (OP_SET_DASHES, 0), r32(data, 4), |gc| {
        if list.is_empty() || list.contains(&0) { return Err((ERR_VALUE, 0)); }
        gc.dashes = Some(Arc::new(PixelBuf::copy_of(list).ok_or((ERR_ALLOC, 0))?));
        gc.values[field::DASH_OFFSET] = r16(data, 8) as u32;
        Ok(())
    });
}

pub(super) fn set_clip_rectangles(fd: u64, data: &[u8]) {
    with_gc(fd, (OP_SET_CLIP_RECTANGLES, 0), r32(data, 4), |gc| {
        if data[1] > 3 { return Err((ERR_VALUE, data[1] as u32)); } // ordering
        gc.clip = Some(Arc::new(ClipList::new(&data[12..]).ok_or((ERR_ALLOC, 0))?));
        gc.values[field::CLIP_X] = r16(data, 8) as u32;
        gc.values[field::CLIP_Y] = r16(data, 10) as u32;
        Ok(())
    });
}

// ── Points, lines, rectangles, arcs, polygons (64-71) ────────────────────────

/// The points of a list at `data[from..]`.  With coordinate mode Previous each
/// is relative to the one before it.
fn points(data: &[u8], from: usize, previous: bool) -> impl Iterator<Item = (i32, i32)> + '_ {
    let mut at = (0i16, 0i16);
    (from..data.len()).step_by(4).map(move |o| {
        let p = (r16(data, o) as i16, r16(data, o + 2) as i16);
        // Coordinates are INT16, so a sum that leaves the range wraps.
        at = if previous { (at.0.wrapping_add(p.0), at.1.wrapping_add(p.1)) } else { p };
        (at.0 as i32, at.1 as i32)
    })
}

/// PolyPoint, PolyLine, PolySegment, PolyRectangle, PolyArc, FillPoly,
/// PolyFillRectangle and PolyFillArc: a drawable, a context and a list.
pub(super) fn poly(fd: u64, data: &[u8]) {
    let (op, mode) = (data[0], data[1]);
    let (draw, gcid) = (r32(data, 4), r32(data, 8));
    let bad = match op {
        OP_POLY_POINT | OP_POLY_LINE if mode > 1 => Some(mode),
        OP_FILL_POLY if data[12] > 2 => Some(data[12]),
        OP_FILL_POLY if data[13] > 1 => Some(data[13]),
        _ => None,
    };
    if let Some(v) = bad { return error(&SERVER.lock(), fd, (op, 0), ERR_VALUE, v as u32); }
    let rects = |unit: usize| (12..data.len()).step_by(unit).map(move |o| (o, Rect::wire(data, o)));
    // Once for all the surfaces they are drawn on.
    let mut pts = Vec::new();
    if op == OP_FILL_POLY {
        if pts.try_reserve_exact((data.len() - 16) / 4).is_err() { return refuse(fd, (op, 0), ERR_ALLOC, 0); }
        pts.extend(points(data, 16, data[13] == 1));
    }
    paint(fd, (op, 0), draw, gcid, |p, gc| {
        let fg = gc.foreground();
        let ends = gc.values[field::CAP_STYLE] != CAP_NOT_LAST;
        match op {
            OP_POLY_POINT => for (x, y) in points(data, 12, mode == 1) {
                if p.exhausted() { break; }
                p.fill(Rect::new(x, y, 1, 1), fg);
            },
            OP_POLY_LINE => {
                let mut all = points(data, 12, mode == 1);
                let Some(first) = all.next() else { return Ok(()) };
                let (mut at, mut joined) = (first, false);
                for next in all {
                    if p.exhausted() { break; }
                    p.line(at, next, false, fg);
                    at = next;
                    joined = next == first;
                }
                // A closed line has no end: its last point is its first.
                if ends && !joined { p.fill(Rect::new(at.0, at.1, 1, 1), fg); }
            }
            OP_POLY_SEGMENT => for o in (12..data.len()).step_by(8) {
                if p.exhausted() { break; }
                p.line((i16_at(data, o), i16_at(data, o + 2)), (i16_at(data, o + 4), i16_at(data, o + 6)), ends, fg);
            },
            OP_POLY_RECTANGLE => for (_, r) in rects(8) { if p.exhausted() { break; } p.outline(r, fg); },
            OP_POLY_FILL_RECTANGLE => for (_, r) in rects(8) { if p.exhausted() { break; } p.fill(r, fg); },
            OP_FILL_POLY => p.polygon(&pts, gc.values[field::FILL_RULE] == 1, fg)?,
            _ => for (o, r) in rects(12) {
                if p.exhausted() { break; }
                let (a1, a2) = (i16_at(data, o + 8), i16_at(data, o + 10));
                p.arc(r, a1, a2, op == OP_POLY_FILL_ARC, fg);
            },
        }
        Ok(())
    });
}

// ── ClearArea (61) ───────────────────────────────────────────────────────────

pub(super) fn clear_area(fd: u64, data: &[u8]) {
    let op = (OP_CLEAR_AREA, 0);
    compositor::note_damage();
    let srv = &mut *SERVER.lock();
    let id = r32(data, 4);
    let bounds = match drawable(srv, id) {
        Ok(d) if d.window => d.bounds,
        Err(ERR_MATCH) => return error(srv, fd, op, ERR_MATCH, id),
        _ => return error(srv, fd, op, ERR_WINDOW, id),
    };
    let mut r = Rect::wire(data, 8);
    if r.x0 == r.x1 { r.x1 = bounds.x1; } // width 0: to the right edge
    if r.y0 == r.y1 { r.y1 = bounds.y1; }
    let r = r.and(bounds);
    if r.is_empty() { return; }
    let all = shown(srv);
    paint_background(srv, &all, id, &[r], &GcData::default(), &mut { REQUEST_WORK });
    if data[1] != 0 && all.iter().any(|s| s.id == id) { expose(srv, id, &[r]); }
}

// ── CopyArea (62) ────────────────────────────────────────────────────────────

pub(super) fn copy_area(fd: u64, data: &[u8]) {
    let op = (OP_COPY_AREA, 0);
    compositor::note_damage();
    let (src, dst, gcid) = (r32(data, 4), r32(data, 8), r32(data, 12));
    let (sx, sy, dx, dy) = (i16_at(data, 16), i16_at(data, 18), i16_at(data, 20), i16_at(data, 22));
    let want = Rect::new(dx, dy, r16(data, 24) as i32, r16(data, 26) as i32);
    let (gc, s, d, have) = {
        let srv = SERVER.lock();
        let gc = match body(&srv, gcid) {
            Some(ResourceBody::Gc(gc)) => gc.clone(),
            _ => return error(&srv, fd, op, ERR_GC, gcid),
        };
        let s = match drawable(&srv, src) { Ok(s) => s, Err(e) => return error(&srv, fd, op, e, src) };
        let d = match drawable(&srv, dst) { Ok(d) => d, Err(e) => return error(&srv, fd, op, e, dst) };
        if s.depth != d.depth { return error(&srv, fd, op, ERR_MATCH, dst); }
        // The part of the destination that has a source.  A window that was
        // never shown or drawn to has no contents.
        let have = s.held.shift(dx - sx, dy - sy).and(want);
        (gc, s, d, have)
    };
    let part = have.and(d.bounds);
    let (mut failed, mut work) = (None, REQUEST_WORK);
    if !part.is_empty() {
        // Taken as a whole before anything is drawn, so source and destination
        // may overlap.
        let from = part.shift(sx - dx, sy - dy);
        let inferiors = s.window && gc.values[field::SUBWINDOW_MODE] == INCLUDE_INFERIORS;
        let px = if src == ROOT_WINDOW_ID { screen_pixels(from) }
            else { snapshot(&SERVER.lock(), src, from, inferiors) };
        let stride = part.w() as usize * 4;
        match px {
            Some(px) => {
                let r = paint_on(&mut SERVER.lock(), dst, &gc, &mut work, |p, _| {
                    p.draw(part, |x, y| pixel_at(&px,
                        (y - part.y0) as usize * stride + (x - part.x0) as usize * 4));
                    Ok(())
                });
                failed = r.err();
            }
            None => failed = Some(ERR_ALLOC),
        }
    }
    let srv = &mut *SERVER.lock();
    if let Some(code) = failed { return error(srv, fd, op, code, dst); }

    // What has no source becomes background in a window, and is reported if the
    // context asks for it.
    let lost = subtract(want.and(d.bounds), core::iter::once(have), &mut { usize::MAX });
    if d.window {
        let all = shown(srv);
        paint_background(srv, &all, dst, &lost, &gc, &mut work);
    }
    if gc.values[field::GRAPHICS_EXPOSURES] == 0 { return; }
    let mut rects = lost;
    if let Some(clip) = gc.clip_pieces(d.bounds) {
        rects = rects.iter().flat_map(|r| clip.iter().map(|c| c.and(*r)))
            .filter(|r| !r.is_empty()).collect();
    }
    let Some(c) = srv.clients.iter().flatten().find(|c| c.fd == fd) else { return };
    if rects.is_empty() { c.send_event(event::encode_no_expose(dst, op.0)); }
    for (i, r) in rects.iter().enumerate() {
        c.send_event(event::encode_graphics_expose(dst, (r.x0 as i16, r.y0 as i16, r.w() as u16, r.h() as u16),
            (rects.len() - 1 - i) as u16, op.0));
    }
}

// ── PutImage (72), GetImage (73), QueryBestSize (97) ─────────────────────────

/// Bits per pixel in a ZPixmap image.  The connection set-up describes depth 24
/// only; for the others this is what Xlib assumes then.
fn bits_per_pixel(depth: u8) -> usize {
    match depth { 0..=4 => 4, 5..=8 => 8, 9..=16 => 16, _ => 32 }
}
/// Bytes in one row of an image; rows are padded to 32 bits.
fn row_bytes(bits: usize) -> usize { bits.div_ceil(32) * 4 }

pub(super) fn put_image(fd: u64, data: &[u8]) {
    let op = (OP_PUT_IMAGE, 0);
    let (format, draw, gcid) = (data[1], r32(data, 4), r32(data, 8));
    let (w, h) = (r16(data, 12) as usize, r16(data, 14) as usize);
    let (left_pad, depth) = (data[20] as usize, data[21]);
    let (row, planes) = match format {
        IMAGE_FORMAT_ZPIXMAP => (row_bytes(w * bits_per_pixel(depth)), 1),
        IMAGE_FORMAT_XYPIXMAP => (row_bytes(w + left_pad), depth as usize),
        _ => (row_bytes(w + left_pad), 1),
    };
    {
        let srv = SERVER.lock();
        let bad = match drawable(&srv, draw) {
            Err(e) => Some((e, draw)),
            _ if format > IMAGE_FORMAT_ZPIXMAP => Some((ERR_VALUE, format as u32)),
            Ok(_) if format == 0 && depth != 1 => Some((ERR_MATCH, draw)),
            Ok(d) if format != 0 && depth != d.depth => Some((ERR_MATCH, draw)),
            _ if format == IMAGE_FORMAT_ZPIXMAP && left_pad != 0 => Some((ERR_MATCH, draw)),
            // The set-up does not say how a ZPixmap of another depth is laid out.
            _ if (format != IMAGE_FORMAT_ZPIXMAP || depth >= 24) && data.len() != 24 + row * h * planes => Some((ERR_LENGTH, 0)),
            _ => None,
        };
        if let Some((code, value)) = bad { return error(&srv, fd, op, code, value); }
    }
    // Bitmaps and images of fewer than 24 planes are accepted but not drawn yet.
    if format != IMAGE_FORMAT_ZPIXMAP || depth < 24 { return compositor::note_damage(); }
    put_pixels(fd, op, draw, gcid, Rect::new(i16_at(data, 16), i16_at(data, 18), w as i32, h as i32),
        &data[24..], row);
}

/// Bits per pixel, bytes in a row and number of bitmaps of an image that
/// `pack_image` makes.
fn image_layout(w: usize, format: u8, depth: u8, planes: u32) -> (usize, usize, usize) {
    if format == IMAGE_FORMAT_ZPIXMAP { (bits_per_pixel(depth), row_bytes(w * bits_per_pixel(depth)), 1) }
    else { (1, row_bytes(w), planes.count_ones() as usize) }
}

/// Length in bytes of the reply that carries an image.
pub(super) fn image_len(format: u8, w: usize, h: usize, depth: u8, planes: u32) -> usize {
    let (_, row, count) = image_layout(w, format, depth, planes);
    32 + row * h * count
}

/// Pack 32-bit pixels as an image.  `planes` selects the planes to return: the
/// others are 0 in a ZPixmap and left out of an XYPixmap.
fn pack_image(px: &[u8], w: usize, h: usize, format: u8, depth: u8, planes: u32) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let z = format == IMAGE_FORMAT_ZPIXMAP;
    let (bits, row, count) = image_layout(w, format, depth, planes);
    let len = 32 + row * h * count;
    out.try_reserve_exact(len).ok()?;
    out.resize(len, 0);
    // An XYPixmap has one bitmap for each plane, the most significant first.
    let mut wanted = (0..32).rev().filter(|b| planes >> b & 1 != 0);
    for plane in 0..count {
        let bit = if z { 0 } else { wanted.next()? };
        for y in 0..h {
            let line = &mut out[32 + (plane * h + y) * row..][..row];
            for x in 0..w {
                let v = pixel_at(px, (y * w + x) * 4);
                let v = if z { v & planes } else { v >> bit & 1 };
                match bits {
                    32 => line[x * 4..x * 4 + 4].copy_from_slice(&v.to_le_bytes()),
                    16 => line[x * 2..x * 2 + 2].copy_from_slice(&(v as u16).to_le_bytes()),
                    _ => line[x * bits / 8] |= (v as u8) << (x * bits % 8),
                }
            }
        }
    }
    Some(out)
}

pub(super) fn get_image(fd: u64, data: &[u8], seq: u16) {
    let op = (OP_GET_IMAGE, 0);
    let (format, id, r) = (data[1], r32(data, 4), Rect::wire(data, 8));
    let fail = |code, value| error(&SERVER.lock(), fd, op, code, value);
    if !matches!(format, IMAGE_FORMAT_XYPIXMAP | IMAGE_FORMAT_ZPIXMAP) { return fail(ERR_VALUE, format as u32); }
    let (d, visual, on_screen) = {
        let srv = SERVER.lock();
        let d = match drawable(&srv, id) { Ok(d) => d, Err(e) => return error(&srv, fd, op, e, id) };
        let screen = Rect::new(0, 0, SCREEN_WIDTH as i32, SCREEN_HEIGHT as i32);
        let place = shown(&srv).iter().find(|s| s.id == id).map(|s| r.shift(s.rect.x0, s.rect.y0));
        (d, window(&srv, id).map_or(if d.window { ROOT_VISUAL } else { 0 }, |w| w.visual),
         !d.window || id == ROOT_WINDOW_ID || place.map_or(false, |p| p.and(screen) == p))
    };
    // The rectangle must lie inside the drawable, and a window must be viewable
    // with the rectangle on the screen.
    if r.is_empty() || r.and(d.bounds) != r || !on_screen { return fail(ERR_MATCH, id); }
    let planes = r32(data, 16) & if d.depth >= 32 { !0 } else { (1 << d.depth) - 1 };
    let (w, h) = (r.w() as usize, r.h() as usize);
    // Asked first, so that a refusal costs nothing.
    if image_len(format, w, h, d.depth, planes) > transport::MAX_REPLY { return fail(ERR_ALLOC, 0); }
    let px = if id == ROOT_WINDOW_ID { screen_pixels(r) } else { snapshot(&SERVER.lock(), id, r, d.window) };
    let Some(mut reply) = px.and_then(|px| pack_image(&px, w, h, format, d.depth, planes)) else {
        return fail(ERR_ALLOC, 0);
    };
    reply[0] = 1; reply[1] = d.depth;
    w16(&mut reply, 2, seq);
    let words = (reply.len() - 32) / 4;
    w32(&mut reply, 4, words as u32);
    w32(&mut reply, 8, visual);
    with_client(fd, |c| c.send(&reply));
}

pub(super) fn query_best_size(fd: u64, data: &[u8], seq: u16) {
    let op = (OP_QUERY_BEST_SIZE, 0);
    let (class, id, w, h) = (data[1], r32(data, 4), r16(data, 8), r16(data, 10));
    let srv = SERVER.lock();
    match drawable(&srv, id) {
        _ if class > 2 => return error(&srv, fd, op, ERR_VALUE, class as u32),
        Err(e) if e != ERR_MATCH || class != 0 => return error(&srv, fd, op, e, id),
        _ => {}
    }
    // Cursors have a largest size; a tile or stipple of any size is as fast.
    let (w, h) = if class == 0 { (w.min(64), h.min(64)) } else { (w.max(1), h.max(1)) };
    let mut b = [0u8; 32];
    b[0] = 1;
    w16(&mut b, 2, seq); w16(&mut b, 8, w); w16(&mut b, 10, h);
    if let Some(c) = srv.clients.iter().flatten().find(|c| c.fd == fd) { c.send(&b); }
}

// ── RENDER Composite ─────────────────────────────────────────────────────────

/// Porter-Duff "over" with straight alpha.
fn over(s: u32, d: u32) -> u32 {
    let a = s >> 24;
    let mix = |sh: u32| ((s >> sh & 0xFF) * a + (d >> sh & 0xFF) * (255 - a)) / 255 << sh;
    match a {
        0 => d,
        255 => s,
        _ => mix(0) | mix(8) | mix(16) | (a + (d >> 24) * (255 - a) / 255) << 24,
    }
}

/// Blend a glyph's coverage mask, whose first pixel is at `at`, in `color`.
pub(super) fn blend_mask(p: &mut Painter, at: Rect, mask: &[u8], color: u32) {
    p.each(at, |x, y, d| {
        let i = (y - at.y0) as usize * at.w() as usize + (x - at.x0) as usize;
        let a = mask.get(i).copied().unwrap_or(0) as u32;
        over(color & 0xFF_FFFF | a << 24, d)
    });
}

pub(super) fn render_composite(fd: u64, data: &[u8]) {
    compositor::note_damage();
    let (sx, sy) = (i16_at(data, 20), i16_at(data, 22));
    let to = Rect::new(i16_at(data, 28), i16_at(data, 30), r16(data, 32) as i32, r16(data, 34) as i32);
    let (dx, dy) = (to.x0 - sx, to.y0 - sy);
    let (dst, part, px) = {
        let srv = SERVER.lock();
        let Some(c) = srv.clients.iter().flatten().find(|c| c.fd == fd) else { return };
        let resolve = |id| c.resources.picture_drawable(id).unwrap_or(id);
        let (src, dst) = (resolve(r32(data, 8)), resolve(r32(data, 16)));
        let (Ok(s), Ok(d)) = (drawable(&srv, src), drawable(&srv, dst)) else { return };
        let part = to.and(d.bounds).and(s.bounds.shift(dx, dy));
        if part.is_empty() || src == ROOT_WINDOW_ID { return; }
        match snapshot(&srv, src, part.shift(-dx, -dy), false) {
            Some(px) => (dst, part, px),
            None => return error(&srv, fd, (RENDER_MAJOR_OPCODE, RENDER_COMPOSITE), ERR_ALLOC, 0),
        }
    };
    let stride = part.w() as usize * 4;
    let at = |x: i32, y: i32| pixel_at(&px, (y - part.y0) as usize * stride + (x - part.x0) as usize * 4);
    paint_plain(fd, (RENDER_MAJOR_OPCODE, RENDER_COMPOSITE), dst, |p, _| match data[4] {
        RENDER_OP_CLEAR => p.fill(part, 0),
        RENDER_OP_SRC => p.draw(part, at),
        _ => p.each(part, |x, y, d| over(at(x, y), d)),
    });
}
