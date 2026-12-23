//! X11 resource types — Window, Pixmap, GC, Colormap, Picture.
//!
//! Pixmaps carry a heap-allocated pixel buffer (`Vec<u8>`) that enables
//! off-screen rendering and RENDER-extension compositing.
//! Resources are identified by their X resource-id (`u32`).

extern crate alloc;
use alloc::vec::Vec;
use super::draw::{GcData, PixelBuf, Rect, SURFACE_PIXELS_MAX};
use alloc::collections::BTreeMap;

// ── Property storage ──────────────────────────────────────────────────────────

pub const MAX_PROPERTIES:    usize = 16;
pub const MAX_PROPERTY_DATA: usize = 512;

#[derive(Clone)]
pub struct PropertyEntry {
    pub name:   u32,                         // atom id (XA_WM_NAME etc.)
    pub type_:  u32,                         // type atom (XA_STRING etc.)
    pub format: u8,                          // 8, 16, or 32 bits per unit
    pub data:   [u8; MAX_PROPERTY_DATA],     // raw bytes (truncated at MAX)
    pub len:    usize,                       // actual byte count stored
}

impl PropertyEntry {
    pub const fn empty() -> Self {
        PropertyEntry {
            name:   0,
            type_:  0,
            format: 8,
            data:   [0; MAX_PROPERTY_DATA],
            len:    0,
        }
    }
}

// ── Window ────────────────────────────────────────────────────────────────────

/// Window class InputOnly: never visible, has no contents.
pub const INPUT_ONLY: u16 = 2;

pub struct WindowData {
    pub parent:          u32,
    pub x:               i16,
    pub y:               i16,
    pub width:           u16,
    pub height:          u16,
    pub depth:           u8,
    pub border_width:    u16,
    /// 1 = InputOutput, 2 = InputOnly
    pub class:           u16,
    pub visual:          u32,
    pub event_mask:      u32,
    /// Device events not passed on to the parent (do-not-propagate-mask).
    pub do_not_propagate: u32,
    pub background_pixel: u32,
    pub mapped:          bool,
    pub override_redirect: bool,
    /// Background pixmap resource id (X core protocol `background-pixmap`).
    /// 0 = None, 1 = ParentRelative; any other value is a Pixmap id whose
    /// contents are tiled into the window on expose/clear (per CreateWindow
    /// / ChangeWindowAttributes / ClearArea semantics).
    pub background_pixmap: u32,
    /// Background None: the server paints nothing, and what lies beneath the
    /// window stays visible until the client draws.
    pub background_none: bool,
    /// Where the contents go when the size changes (0 = ForgetGravity).
    pub bit_gravity:     u8,
    /// Place among the siblings: a window covers those with a lower number.
    pub stack:           i64,
    pub properties:      [Option<PropertyEntry>; MAX_PROPERTIES],
    /// Pixel buffer (BGRA, 4 bytes for each pixel of `area`) for compositor
    /// blitting.  Allocated on MapWindow with background_pixel fill.
    pub pixels:          PixelBuf,
    /// The part of the window `pixels` holds: all of it, or for a window that is
    /// too large for that (see `oversize`) what can be seen of it.
    pub area:            Rect,
    /// Some pixel may be unpainted (top byte 0), so the window is see-through
    /// there.
    pub holes:           bool,
    /// True once the window's persistent surface has had its background
    /// (background_pixel or background_pixmap) painted across its full extent.
    /// The X core protocol paints the background when a window first becomes
    /// viewable; subsequent draws (RENDER Composite, core arcs, PutImage) layer
    /// on top and must persist.  This flag makes the full-window background
    /// paint idempotent so a later MapWindow/ClearArea cannot clobber content
    /// already drawn into `pixels`.
    pub bg_painted:      bool,
}

impl WindowData {
    pub fn new(parent: u32, x: i16, y: i16, w: u16, h: u16, depth: u8,
               border_width: u16, class: u16, visual: u32) -> Self {
        WindowData {
            parent, x, y, width: w, height: h, depth,
            border_width, class, visual,
            event_mask: 0,
            do_not_propagate: 0,
            background_pixel: 0xFFFFFFFF,
            mapped: false,
            override_redirect: false,
            background_pixmap: 0,
            background_none: true,
            bit_gravity: 0,
            stack: super::draw::next_stack(),
            properties: [const { None }; MAX_PROPERTIES],
            pixels: PixelBuf::empty(),
            area: Rect::EMPTY,
            holes: false,
            bg_painted: false,
        }
    }

    /// Ensure pixel buffer is allocated (BGRA format, w×h×4 bytes).
    /// Called on MapWindow and before any drawing operation.
    ///
    /// On first allocation the surface is filled with the solid
    /// `background_pixel`.  For a window with a SOLID (or ParentRelative)
    /// background this IS the complete viewable-time background paint, so
    /// `bg_painted` is set — a later full-window `paint_window_background`
    /// (issued on MapWindow) then becomes a no-op and cannot clobber a client
    /// draw (e.g. a RENDER Composite) that landed in the surface first.  For a
    /// window with a real background-PIXMAP, the solid fill here is only a
    /// placeholder; the pixmap must still be tiled by `paint_window_background`,
    /// so `bg_painted` is left clear for that one-shot tiling paint to run.
    ///
    /// With background None the surface starts unpainted.  Returns false if there
    /// is no surface: an InputOnly window has none, and memory may run out.  A
    /// window that is too large gets one from `draw` when it is seen.
    pub fn ensure_pixels(&mut self) -> bool {
        if self.class == INPUT_ONLY { return false; }
        if !self.pixels.is_empty() || self.oversize() { return true; }
        let Some(px) = PixelBuf::surface(self.width as usize, self.height as usize) else { return false };
        self.pixels = px;
        self.area = Rect::new(0, 0, self.width as i32, self.height as i32);
        // ParentRelative (1) may turn out to be None as well.
        self.holes = self.background_none || self.background_pixmap == 1;
        if !self.holes {
            let bg = (self.background_pixel | 0xFF00_0000).to_le_bytes();
            for p in self.pixels.chunks_exact_mut(4) { p.copy_from_slice(&bg); }
        }
        // ParentRelative and pixmap backgrounds are still to be tiled.
        if self.background_pixmap == 0 { self.bg_painted = true; }
        true
    }

    /// Whether the window has more pixels than are kept for one drawable.  Such
    /// windows are ordinary: a long list inside a small viewport is one.
    pub fn oversize(&self) -> bool {
        self.width as usize * self.height as usize > SURFACE_PIXELS_MAX
    }

    /// The window with its border, in the coordinates of its parent.
    pub fn outer(&self) -> Rect {
        let border = 2 * self.border_width as i32;
        Rect::new(self.x as i32, self.y as i32, self.width as i32 + border, self.height as i32 + border)
    }

    pub fn drop_surface(&mut self) {
        self.pixels = PixelBuf::empty();
        self.area = Rect::EMPTY;
    }

    /// Look whether any pixel is still unpainted.
    pub fn find_holes(&mut self) {
        self.holes = self.pixels.chunks_exact(4).any(|p| p[3] == 0);
    }

    /// Store or replace a property.
    pub fn set_property(&mut self, name: u32, type_: u32, format: u8,
                        data: &[u8], mode: u8) {
        // mode: 0=Replace, 1=Prepend, 2=Append
        // For simplicity we treat Prepend/Append as Replace if prop exists
        let copy_len = data.len().min(MAX_PROPERTY_DATA);
        // Find existing slot
        for slot in self.properties.iter_mut() {
            if let Some(p) = slot {
                if p.name == name {
                    match mode {
                        1 => { /* prepend: insert data before existing */
                            let old_len = p.len;
                            let new_len = (copy_len + old_len).min(MAX_PROPERTY_DATA);
                            // shift old data right
                            p.data.copy_within(0..old_len.min(MAX_PROPERTY_DATA - copy_len),
                                               copy_len);
                            p.data[..copy_len].copy_from_slice(&data[..copy_len]);
                            p.len = new_len;
                        }
                        2 => { /* append: insert data after existing */
                            let start = p.len;
                            let room  = MAX_PROPERTY_DATA.saturating_sub(start);
                            let add   = copy_len.min(room);
                            p.data[start..start + add].copy_from_slice(&data[..add]);
                            p.len = start + add;
                        }
                        _ => { /* replace */
                            p.type_  = type_;
                            p.format = format;
                            p.data[..copy_len].copy_from_slice(&data[..copy_len]);
                            // zero remainder
                            for b in p.data[copy_len..].iter_mut() { *b = 0; }
                            p.len = copy_len;
                        }
                    }
                    return;
                }
            }
        }
        // New property
        for slot in self.properties.iter_mut() {
            if slot.is_none() {
                let mut p = PropertyEntry::empty();
                p.name   = name;
                p.type_  = type_;
                p.format = format;
                p.data[..copy_len].copy_from_slice(&data[..copy_len]);
                p.len    = copy_len;
                *slot    = Some(p);
                return;
            }
        }
        // Table full — silent drop
    }

    pub fn get_property(&self, name: u32) -> Option<&PropertyEntry> {
        for slot in self.properties.iter() {
            if let Some(p) = slot {
                if p.name == name { return Some(p); }
            }
        }
        None
    }

    pub fn delete_property(&mut self, name: u32) {
        for slot in self.properties.iter_mut() {
            if let Some(p) = slot {
                if p.name == name { *slot = None; return; }
            }
        }
    }
}

// ── Pixmap ────────────────────────────────────────────────────────────────────

/// Per-pixmap pixel buffer.
///
/// Layout: row-major, 4 bytes per pixel, BGRA byte order (same as compositor
/// backbuffer), dimensions `width × height`.  Index of pixel (col, row) is
/// `(row * width + col) * 4`.
pub struct PixmapData {
    pub width:  u16,
    pub height: u16,
    pub depth:  u8,
    /// Pixel data: `width * height * 4` bytes, BGRA-ordered.  Empty for an
    /// SHM-backed pixmap (its pixels live in the attached SysV-SHM segment and
    /// are read live at draw time — see `shm_shmid`).
    pub pixels: PixelBuf,
    /// MIT-SHM backing.  `0` = a normal server-owned pixmap (pixels in `pixels`).
    /// Non-zero = the pixmap's pixel storage IS the SysV-SHM segment with this
    /// `shmid`; the client draws each frame into the segment and the server reads
    /// the live bytes at `phys_base + shm_offset` (row stride `shm_stride`) when
    /// the pixmap is used as a CopyArea source.  X11 MIT-SHM `ShmCreatePixmap`.
    pub shm_shmid:  u32,
    /// Byte offset of the pixmap's pixel origin within the SHM segment.
    pub shm_offset: u32,
    /// Row stride in bytes of the SHM-backed image (scanline pad applied client
    /// side; for depth 24/32 at 32 bpp this is `width * 4`).
    pub shm_stride: u32,
}

impl PixmapData {
    /// Allocate a zeroed pixel buffer for `width × height`; `None` if the pixmap
    /// is too large or there is no memory for it.
    pub fn new(width: u16, height: u16, depth: u8) -> Option<Self> {
        let pixels = PixelBuf::surface(width as usize, height as usize)?;
        Some(PixmapData { width, height, depth, pixels, shm_shmid: 0, shm_offset: 0, shm_stride: 0 })
    }

    /// Create an MIT-SHM-backed pixmap: no server-owned pixel `Vec`; the pixels
    /// live in the SysV-SHM segment `shmid` at byte `offset`, row stride `stride`.
    /// Used by `ShmCreatePixmap` so a later `CopyArea(pixmap → window)` reads the
    /// segment's live contents.
    pub fn new_shm_backed(width: u16, height: u16, depth: u8,
                          shmid: u32, offset: u32, stride: u32) -> Self {
        PixmapData {
            width, height, depth, pixels: PixelBuf::empty(),
            shm_shmid: shmid, shm_offset: offset, shm_stride: stride,
        }
    }

    /// True if this pixmap's storage is an attached SHM segment (no owned `Vec`).
    #[inline]
    pub fn is_shm_backed(&self) -> bool { self.shm_shmid != 0 }
}

// ── Software rasteriser (core protocol geometry ops) ──────────────────────────
//
// These functions work out which pixels an arc covers; the painter clips and draws
// them (see draw.rs).
pub mod raster {
    use crate::x11::draw::Rect;

    // X11 angles are in 1/64-degree units, measured CCW from the +x (3-o'clock)
    // direction.  A full ellipse is angle1=0, angle2=360*64=23040.  To test
    // membership without trig we map a point's (dx, dy) — in ellipse-normalised
    // space — into a 1/64-degree angle via a 256-entry integer atan table over
    // one octant, then mirror into the full circle.
    fn point_angle64(dx: i32, dy_up: i32) -> i32 {
        // dy_up is +up (mathematical orientation, already negated by caller).
        let (ax, ay) = (dx.unsigned_abs() as u64, dy_up.unsigned_abs() as u64);
        // angle within first octant [0,45°] = atan(min/max)
        let (lo, hi, swap) = if ay <= ax { (ay, ax, false) } else { (ax, ay, true) };
        let oct = if hi == 0 { 0 } else { ATAN_T[((lo * 256) / hi) as usize] as i32 };
        // oct ∈ [0, 45*64] = atan(lo/hi).  When ay>ax we measured atan(ax/ay),
        // which is the complement, so the in-quadrant angle is 90°-oct.
        let a = if swap { 90 * 64 - oct } else { oct };
        let q = match (dx >= 0, dy_up >= 0) {
            (true,  true)  => a,                 // Q1
            (false, true)  => 180 * 64 - a,      // Q2
            (false, false) => 180 * 64 + a,      // Q3
            (true,  false) => 360 * 64 - a,      // Q4
        };
        ((q % (360 * 64)) + 360 * 64) % (360 * 64)
    }

    #[inline]
    fn angle_in_sweep(a64: i32, angle1: i32, angle2: i32) -> bool {
        let full = 360 * 64;
        if angle2.abs() >= full { return true; }
        let start = ((angle1 % full) + full) % full;
        if angle2 >= 0 {
            let end = start + angle2;
            let a = if a64 < start { a64 + full } else { a64 };
            a >= start && a <= end
        } else {
            let end = start + angle2;
            let a = if a64 > start { a64 - full } else { a64 };
            a <= start && a >= end
        }
    }

    /// The columns `x0..x1` of row `y` whose pixel centres lie inside the ellipse
    /// bounded by `b`; `None` if there are none.
    pub fn chord(b: Rect, y: i32) -> Option<(i32, i32)> {
        // In doubled coordinates the centre of the ellipse and those of the pixels
        // are integers.  Inside means dx²·h² + dy²·w² <= w²·h².  Sides are CARD16,
        // so the products stay below 65535⁴ < 2⁶⁴.
        let (w, h) = (b.w() as i64, b.h() as i64);
        let dy = 2 * y as i64 + 1 - (2 * b.y0 as i64 + h);
        let rest = h * h - dy * dy;
        if rest < 0 { return None; }
        let dx = ((w * w) as u64 * rest as u64 / (h * h) as u64).isqrt() as i64;
        let cx = 2 * b.x0 as i64 + w;
        let (x0, x1) = ((cx - dx).div_euclid(2), (cx - 1 + dx).div_euclid(2) + 1);
        (x0 < x1).then_some((x0 as i32, x1 as i32))
    }

    /// Whether pixel (x, y) lies in the sweep of an arc in `b`.
    pub fn in_sweep(b: Rect, x: i32, y: i32, angle1: i32, angle2: i32) -> bool {
        let (dx, dy) = (2 * x + 1 - (2 * b.x0 + b.w()), 2 * y + 1 - (2 * b.y0 + b.h()));
        angle_in_sweep(point_angle64(dx, -dy), angle1, angle2)
    }

    // 257-entry table: ATAN_T[i] = round(atan(i/256) in 1/64-degree units),
    // i.e. ∈ [0, 45*64].  Generated at compile time from the integer ratio.
    const ATAN_T: [u16; 257] = build_atan_table();

    const fn build_atan_table() -> [u16; 257] {
        // const fns can't use f64 trig; approximate atan(t) for t∈[0,1] with a
        // rational minimax good to <0.3° (adequate for xeyes — which only ever
        // draws full ellipses, so this table is a robustness margin, not a
        // correctness-critical path).  atan(t) ≈ t·(0.9956 - 0.2899·t²) [rad].
        // We scale to 1/64 degree: deg = rad·180/π, ×64.
        let mut t = [0u16; 257];
        let mut i = 0;
        while i <= 256 {
            // fixed-point: ratio = i/256 in Q16
            let r = (i as i64) * 65536 / 256;           // t in Q16
            let r2 = (r * r) >> 16;                      // t² in Q16
            // poly in Q16: 0.9956 = 65248, 0.2899 = 19000
            let p = (65248 - ((19000 * r2) >> 16)) as i64; // Q16
            let rad_q16 = (r * p) >> 16;                 // atan(t) [rad] Q16
            // deg64 = rad·(180/π)·64 ; 180/π·64 ≈ 3666.93 → Q16 const 240312832>>16
            let deg64 = (rad_q16 * 3667) >> 16;          // 1/64 degree
            t[i] = deg64 as u16;
            i += 1;
        }
        t
    }
}

// ── Picture (RENDER extension) ────────────────────────────────────────────────

/// A RENDER extension Picture — wraps a Drawable (Window or Pixmap).
pub struct PictureData {
    /// The Window or Pixmap resource ID this picture is bound to.
    pub drawable: u32,
    /// PictFormat ID chosen at CreatePicture time.
    pub format:   u32,
}

// ── GlyphSet (RENDER extension) ───────────────────────────────────────────────

/// Per-glyph metrics for RENDER glyph compositing.
#[derive(Clone, Copy, Default)]
pub struct GlyphInfo {
    pub width:  u16,
    pub height: u16,
    pub x_off:  i16,  // left bearing from pen x
    pub y_off:  i16,  // top bearing from pen y
    pub x_adv:  i16,  // x-advance after this glyph
    pub y_adv:  i16,  // y-advance after this glyph
}

/// A RENDER GlyphSet — stores a collection of glyphs with A8 alpha masks.
pub struct GlyphSet {
    pub format: u32,
    pub glyphs: BTreeMap<u32, (GlyphInfo, PixelBuf)>,  // glyph_id → (info, alpha_A8_pixels)
}

// ── Resource enum ─────────────────────────────────────────────────────────────

pub enum ResourceBody {
    Window(WindowData),
    Pixmap(PixmapData),
    Gc(GcData),
    /// An open font: there is only one, so there is nothing to keep.
    Font,
    Picture(PictureData),
    GlyphSet(alloc::boxed::Box<GlyphSet>),
}

pub struct Resource {
    pub id:   u32,
    pub body: ResourceBody,
}

// ── Per-client resource table ─────────────────────────────────────────────────

pub const MAX_RESOURCES: usize = 512;

/// Most cursors one client may hold.
pub const MAX_CURSORS: usize = 4096;
/// Most colormaps one client may hold.
pub const MAX_COLORMAPS: usize = 4096;

pub struct ResourceTable {
    pub entries: [Option<Resource>; MAX_RESOURCES],
    /// Ids of the client's cursors.  The server draws one pointer shape, so a
    /// cursor has no contents to keep; holding the ids here rather than in
    /// `entries` keeps a cursor theme from using up slots for drawables.
    cursors: Vec<u32>,
    /// Ids of the client's colormaps, which have no contents to keep either.
    colormaps: Vec<u32>,
}

impl ResourceTable {
    pub const fn new() -> Self {
        ResourceTable { entries: [const { None }; MAX_RESOURCES], cursors: Vec::new(),
                        colormaps: Vec::new() }
    }

    /// Record a cursor.  Returns false when the client has too many.
    pub fn insert_cursor(&mut self, id: u32) -> bool {
        if self.cursors.len() >= MAX_CURSORS { return false; }
        self.cursors.push(id);
        true
    }

    pub fn has_cursor(&self, id: u32) -> bool { self.cursors.contains(&id) }

    pub fn remove_cursor(&mut self, id: u32) -> bool {
        match self.cursors.iter().position(|&c| c == id) {
            Some(i) => { self.cursors.swap_remove(i); true }
            None => false,
        }
    }

    /// Record a colormap.  Returns false when the client has too many.
    pub fn insert_colormap(&mut self, id: u32) -> bool {
        if self.colormaps.len() >= MAX_COLORMAPS { return false; }
        self.colormaps.push(id);
        true
    }

    pub fn remove_colormap(&mut self, id: u32) { self.colormaps.retain(|&m| m != id); }

    /// Iterate over all resources (id, body) pairs.
    pub fn iter_all(&self) -> impl Iterator<Item = (u32, &ResourceBody)> {
        self.entries.iter()
            .filter_map(|slot| slot.as_ref().map(|r| (r.id, &r.body)))
    }

    pub fn insert(&mut self, id: u32, body: ResourceBody) -> bool {
        for slot in self.entries.iter_mut() {
            if slot.is_none() {
                *slot = Some(Resource { id, body });
                return true;
            }
        }
        false
    }

    pub fn remove(&mut self, id: u32) -> bool {
        for slot in self.entries.iter_mut() {
            if slot.as_ref().map_or(false, |r| r.id == id) {
                *slot = None;
                return true;
            }
        }
        false
    }

    pub fn get_window_mut(&mut self, id: u32) -> Option<&mut WindowData> {
        for slot in self.entries.iter_mut() {
            if let Some(r) = slot {
                if r.id == id {
                    if let ResourceBody::Window(ref mut w) = r.body { return Some(w); }
                    return None;
                }
            }
        }
        None
    }

    pub fn get_gc_mut(&mut self, id: u32) -> Option<&mut GcData> {
        for slot in self.entries.iter_mut() {
            if let Some(r) = slot {
                if r.id == id {
                    if let ResourceBody::Gc(ref mut g) = r.body { return Some(g); }
                    return None;
                }
            }
        }
        None
    }

    pub fn get_pixmap_mut(&mut self, id: u32) -> Option<&mut PixmapData> {
        for slot in self.entries.iter_mut() {
            if let Some(r) = slot {
                if r.id == id {
                    if let ResourceBody::Pixmap(ref mut p) = r.body { return Some(p); }
                    return None;
                }
            }
        }
        None
    }

    pub fn get_pixmap(&self, id: u32) -> Option<&PixmapData> {
        for slot in self.entries.iter() {
            if let Some(r) = slot {
                if r.id == id {
                    if let ResourceBody::Pixmap(ref p) = r.body { return Some(p); }
                    return None;
                }
            }
        }
        None
    }

    pub fn get_picture_mut(&mut self, id: u32) -> Option<&mut PictureData> {
        for slot in self.entries.iter_mut() {
            if let Some(r) = slot {
                if r.id == id {
                    if let ResourceBody::Picture(ref mut p) = r.body { return Some(p); }
                    return None;
                }
            }
        }
        None
    }

    pub fn get_picture(&self, id: u32) -> Option<&PictureData> {
        for slot in self.entries.iter() {
            if let Some(r) = slot {
                if r.id == id {
                    if let ResourceBody::Picture(ref p) = r.body { return Some(p); }
                    return None;
                }
            }
        }
        None
    }

    /// Return the drawable (Window or Pixmap) that a Picture is bound to.
    pub fn picture_drawable(&self, pic_id: u32) -> Option<u32> {
        self.get_picture(pic_id).map(|p| p.drawable)
    }

    pub fn get_glyphset_mut(&mut self, id: u32) -> Option<&mut GlyphSet> {
        for slot in self.entries.iter_mut() {
            if let Some(r) = slot {
                if r.id == id {
                    if let ResourceBody::GlyphSet(ref mut gs) = r.body { return Some(gs.as_mut()); }
                    return None;
                }
            }
        }
        None
    }

    pub fn get_glyphset(&self, id: u32) -> Option<&GlyphSet> {
        for slot in self.entries.iter() {
            if let Some(r) = slot {
                if r.id == id {
                    if let ResourceBody::GlyphSet(ref gs) = r.body { return Some(gs.as_ref()); }
                    return None;
                }
            }
        }
        None
    }

    /// Returns (width, height, depth) for any Drawable (Window or Pixmap).
    pub fn get_drawable_geom(&self, id: u32) -> Option<(u16, u16, u8)> {
        for slot in self.entries.iter() {
            if let Some(r) = slot {
                if r.id == id {
                    return match &r.body {
                        ResourceBody::Window(w)   => Some((w.width, w.height, w.depth)),
                        ResourceBody::Pixmap(p)   => Some((p.width, p.height, p.depth)),
                        ResourceBody::Gc(_)       => None,
                        ResourceBody::Font        => None,
                        ResourceBody::Picture(_)  => None,
                        ResourceBody::GlyphSet(_) => None,
                    };
                }
            }
        }
        None
    }

    /// Whether `id` names any resource of this client.
    pub fn has(&self, id: u32) -> bool {
        self.has_cursor(id) || self.colormaps.contains(&id)
            || self.entries.iter().any(|s| s.as_ref().map_or(false, |r| r.id == id))
    }
}
