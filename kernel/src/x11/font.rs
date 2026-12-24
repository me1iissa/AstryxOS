//! Core fonts and text.
//!
//! The server has one bitmap, the 8x16 characters of the desktop, in two weights.
//! A font resource is a [`Face`]: a weight, and the character set its name
//! promises.  Several names open the same face, as font aliases do; whatever the
//! name, QueryFont and the listings give the metrics of the face that is drawn, and
//! the FONT property its full name.
//!
//! Text is placed by its baseline.  ImageText replaces all of the rectangle the
//! string takes up; PolyText touches only the pixels of the characters.
//!
//! References: X Window System Protocol, X11 release 7.7, sections 8 and 9 and
//! appendix B; X Logical Font Description Conventions, version 1.5.

use super::*;
use super::draw::{body, error, Painter, Rect, FILL_WORK, LOOKUP_WORK, REQUEST_WORK};
use crate::gui::compositor;
use core::sync::atomic::AtomicU8;
use proto::*;

const WIDTH: i32 = 8;
const ASCENT: i32 = 12;
const DESCENT: i32 = 4;
/// The characters the bitmap has.  Any other is drawn as `DEFAULT_CHAR`, a blank
/// that takes up as much room as the rest.
const FIRST_CHAR: u16 = 0x20;
const LAST_CHAR: u16 = 0x7E;
const DEFAULT_CHAR: u16 = 0x20;

// ── Faces and their names ────────────────────────────────────────────────────

/// What a font resource and a graphics context refer to.  It is a value, so a
/// context goes on using a font after CloseFont.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Face { bold: bool, unicode: bool }

impl Face {
    /// The font of a new graphics context.
    pub const DEFAULT: Face = MEDIUM;

    /// The full name of the face, whatever name it was opened with.
    fn name(self) -> &'static str {
        NAMES.iter().find(|n| n.1 == self).map_or("", |n| n.0)
    }

    /// Row `row` of a character, leftmost pixel in the highest bit.
    fn row(self, ch: u16, row: i32) -> u8 {
        let ch = if (FIRST_CHAR..=LAST_CHAR).contains(&ch) { ch } else { DEFAULT_CHAR };
        let bits = compositor::VGA_FONT_8X16[(ch - FIRST_CHAR) as usize * 16 + row as usize];
        // Bold is drawn twice, one pixel apart, and stays inside its cell.
        if self.bold { bits | bits >> 1 } else { bits }
    }
}

const MEDIUM: Face = Face { bold: false, unicode: false };
const BOLD: Face = Face { bold: true, unicode: false };
const MEDIUM_UNICODE: Face = Face { bold: false, unicode: true };
const BOLD_UNICODE: Face = Face { bold: true, unicode: true };

/// Every font name, in the order they are listed.  The first name of each face is
/// its own; the others are aliases, for the names that programs ask for by default.
const NAMES: &[(&str, Face)] = &[
    ("-misc-fixed-medium-r-normal--16-150-75-75-c-80-iso8859-1", MEDIUM),
    ("-misc-fixed-bold-r-normal--16-150-75-75-c-80-iso8859-1", BOLD),
    ("-misc-fixed-medium-r-normal--16-150-75-75-c-80-iso10646-1", MEDIUM_UNICODE),
    ("-misc-fixed-bold-r-normal--16-150-75-75-c-80-iso10646-1", BOLD_UNICODE),
    ("-misc-fixed-medium-r-semicondensed--13-120-75-75-c-60-iso8859-1", MEDIUM),
    ("-misc-fixed-bold-r-semicondensed--13-120-75-75-c-60-iso8859-1", BOLD),
    ("-misc-fixed-medium-r-semicondensed--13-120-75-75-c-60-iso10646-1", MEDIUM_UNICODE),
    ("-misc-fixed-bold-r-semicondensed--13-120-75-75-c-60-iso10646-1", BOLD_UNICODE),
    ("-misc-fixed-medium-r-normal--13-120-75-75-c-80-iso8859-1", MEDIUM),
    ("-misc-fixed-bold-r-normal--13-120-75-75-c-80-iso8859-1", BOLD),
    ("-adobe-helvetica-medium-r-normal--12-120-75-75-p-67-iso8859-1", MEDIUM),
    ("-adobe-helvetica-bold-r-normal--12-120-75-75-p-70-iso8859-1", BOLD),
    ("-adobe-helvetica-bold-r-normal--10-100-75-75-p-60-iso8859-1", BOLD),
    ("fixed", MEDIUM), ("variable", MEDIUM),
    ("6x13", MEDIUM), ("7x13", MEDIUM), ("8x13", MEDIUM), ("8x16", MEDIUM), ("9x15", MEDIUM),
    ("6x13bold", BOLD), ("7x13bold", BOLD), ("8x13bold", BOLD), ("9x15bold", BOLD),
    // Client libraries open this one to make cursors of its characters.  The server
    // draws its own pointer shape, so only the name is needed.
    ("cursor", MEDIUM),
];

/// Whether `name` matches `pattern`, in which '?' stands for any character and '*'
/// for any number of them; case does not matter.  Only the last '*' is ever gone
/// back to, so the work stays small for any pattern.
fn matches(pattern: &[u8], name: &[u8]) -> bool {
    let (mut p, mut n) = (0, 0);
    let mut star = None; // behind the last '*', and where its match ends
    while n < name.len() {
        match pattern.get(p) {
            Some(b'*') => { p += 1; star = Some((p, n)); }
            Some(c) if *c == b'?' || c.eq_ignore_ascii_case(&name[n]) => { p += 1; n += 1; }
            _ => {
                let Some((after, end)) = star else { return false };
                star = Some((after, end + 1));
                (p, n) = (after, end + 1);
            }
        }
    }
    pattern[p..].iter().all(|&c| c == b'*')
}

/// The names that match `pattern`.
fn find(pattern: &[u8]) -> impl Iterator<Item = &'static (&'static str, Face)> + '_ {
    NAMES.iter().filter(move |n| matches(pattern, n.0.as_bytes()))
}

// ── OpenFont (45), QueryFont (47) to ListFontsWithInfo (50) ──────────────────

pub(super) fn open_font(fd: u64, data: &[u8]) {
    // A name that is refused can explain why a program does not start; the first
    // few are enough.
    static LOGGED: AtomicU8 = AtomicU8::new(0);
    let (fid, name) = (r32(data, 4), &data[12..12 + r16(data, 8) as usize]);
    let face = find(name).next().map(|n| n.1);
    if face.is_none() && LOGGED.load(Ordering::Relaxed) < 16 {
        LOGGED.fetch_add(1, Ordering::Relaxed);
        crate::serial_println!("[X11] no such font: \"{}\"", name[..name.len().min(100)].escape_ascii());
    }
    with_client(fd, |c| match face {
        None => c.send_error(ERR_NAME, 0, OP_OPEN_FONT),
        Some(f) if c.resources.insert(fid, ResourceBody::Font(f)) => {}
        Some(_) => c.send_error(ERR_ALLOC, fid, OP_OPEN_FONT),
    });
}

/// The face of a font.
pub(super) fn font(srv: &Server, id: u32) -> Option<Face> {
    match body(srv, id) { Some(ResourceBody::Font(f)) => Some(*f), _ => None }
}

/// Send the reply `make` returns for the face of a FONTABLE: a font, or a graphics
/// context, which stands for the font in it.
fn answer(fd: u64, data: &[u8], make: impl FnOnce(Face) -> Vec<u8>) {
    let (srv, id) = (SERVER.lock(), r32(data, 4));
    let face = match body(&srv, id) {
        Some(ResourceBody::Gc(gc)) => Some(gc.font()),
        _ => font(&srv, id),
    };
    let Some(face) = face else { return error(&srv, fd, (data[0], 0), ERR_FONT, id) };
    if let Some(c) = srv.clients.iter().flatten().find(|c| c.fd == fd) { c.send(&make(face)); }
}

/// The reply of QueryFont, or with a name one of those of ListFontsWithInfo: they
/// differ in the word at 56, which is the number of CHARINFOs that follow or of
/// the replies still to come.
fn font_info(seq: u16, face: Face, name: &[u8], word: u32) -> Vec<u8> {
    let mut b = vec![0u8; 68 + pad4(name.len())];
    b[0] = 1; b[1] = name.len() as u8;
    w16(&mut b, 2, seq);
    let units = (b.len() - 32) / 4;
    w32(&mut b, 4, units as u32);
    // All characters are alike, so the bounds describe each of them: bearings,
    // width, ascent and descent are those of the cell.
    for at in [8, 24] {
        for (i, v) in [0, WIDTH, WIDTH, ASCENT, DESCENT].into_iter().enumerate() {
            w16(&mut b, at + 2 * i, v as u16);
        }
    }
    w16(&mut b, 40, FIRST_CHAR);
    w16(&mut b, 42, LAST_CHAR);
    w16(&mut b, 44, DEFAULT_CHAR);
    w16(&mut b, 46, 1); // properties
    b[51] = 1; // all-chars-exist
    w16(&mut b, 52, ASCENT as u16);
    w16(&mut b, 54, DESCENT as u16);
    w32(&mut b, 56, word);
    w32(&mut b, 60, atoms::ATOM_FONT);
    w32(&mut b, 64, atoms::intern(face.name(), false));
    b[68..68 + name.len()].copy_from_slice(name);
    b
}

pub(super) fn query_font(fd: u64, data: &[u8], seq: u16) {
    answer(fd, data, |face| font_info(seq, face, b"", 0));
}

pub(super) fn query_text_extents(fd: u64, data: &[u8], seq: u16) {
    let chars = (data.len() - 8) / 2 - (data[1] != 0) as usize;
    answer(fd, data, |_| {
        let mut b = vec![0u8; 32];
        b[0] = 1;
        w16(&mut b, 2, seq);
        w16(&mut b, 8, ASCENT as u16);
        w16(&mut b, 10, DESCENT as u16);
        if chars > 0 {
            w16(&mut b, 12, ASCENT as u16);
            w16(&mut b, 14, DESCENT as u16);
            w32(&mut b, 16, chars as u32 * WIDTH as u32);
            w32(&mut b, 24, chars as u32 * WIDTH as u32);
        }
        b
    });
}

pub(super) fn list_fonts(fd: u64, data: &[u8], seq: u16) {
    let names: Vec<_> = find(&data[8..8 + r16(data, 6) as usize]).take(r16(data, 4) as usize).collect();
    if data[0] == OP_LIST_FONTS {
        let mut b = vec![0u8; 32];
        b[0] = 1;
        w16(&mut b, 2, seq);
        w16(&mut b, 8, names.len() as u16);
        for (name, _) in names {
            b.push(name.len() as u8);
            b.extend_from_slice(name.as_bytes());
        }
        b.resize(pad4(b.len()), 0);
        let units = (b.len() - 32) / 4;
        w32(&mut b, 4, units as u32);
        return with_client(fd, |c| c.send(&b));
    }
    let mut left = names.len() as u32;
    let mut replies = Vec::new();
    for (name, face) in names {
        left -= 1;
        replies.push(font_info(seq, *face, name.as_bytes(), left));
    }
    let mut last = vec![0u8; 60];
    last[0] = 1;
    w16(&mut last, 2, seq);
    w32(&mut last, 4, 7);
    replies.push(last);
    with_client(fd, |c| for r in &replies { c.send(r); });
}

// ── PolyText8 (74), PolyText16 (75), ImageText8 (76), ImageText16 (77) ───────

/// An item of a PolyText list.
enum Item<'a> { Font(u32), Text(i32, &'a [u8]) }

/// The items of a PolyText list, with `unit` bytes to a character.  `None` stands
/// for an item that reaches beyond the request.  Up to two bytes that are left over
/// are padding: no item that draws or changes anything fits into them.
fn items(mut rest: &[u8], unit: usize) -> impl Iterator<Item = Option<Item<'_>>> {
    core::iter::from_fn(move || {
        if rest.len() <= 2 { return None; }
        let shift = rest[0] == 255;
        let len = if shift { 5 } else { 2 + rest[0] as usize * unit };
        let Some((item, tail)) = rest.split_at_checked(len) else {
            rest = &[];
            return Some(None);
        };
        rest = tail;
        Some(Some(if shift {
            Item::Font(u32::from_be_bytes([item[1], item[2], item[3], item[4]]))
        } else {
            Item::Text(item[1] as i8 as i32, &item[2..])
        }))
    })
}

/// The characters of a STRING8, or with two bytes to each of a STRING16.
fn chars(string: &[u8], unit: usize) -> impl Iterator<Item = u16> + '_ {
    string.chunks_exact(unit).map(|c| c.iter().fold(0, |ch, &b| ch << 8 | b as u16))
}

/// Draw the pixels of a character whose origin is at `x`, `y`, and no others.
fn glyph(p: &mut Painter, face: Face, ch: u16, (x, y): (i32, i32), color: u32) {
    let cell = Rect::new(x, y - ASCENT, WIDTH, ASCENT + DESCENT);
    if !p.spend(FILL_WORK) || p.extent().and(cell).is_empty() { return; }
    for row in 0..ASCENT + DESCENT {
        let mut bits = face.row(ch, row);
        while bits != 0 {
            let from = bits.leading_zeros();
            let len = (bits << from).leading_ones();
            p.fill(Rect::new(x + from as i32, cell.y0 + row, len as i32, 1), color);
            bits &= (0xFFu32 >> (from + len)) as u8;
        }
    }
}

/// Serve one of the four text requests.
pub(super) fn text(fd: u64, data: &[u8]) {
    let op = (data[0], 0);
    let unit = if matches!(op.0, OP_POLY_TEXT16 | OP_IMAGE_TEXT16) { 2 } else { 1 };
    let (draw, gcid) = (r32(data, 4), r32(data, 8));
    let (x, y) = (r16(data, 12) as i16 as i32, r16(data, 14) as i16 as i32);
    compositor::note_damage(); // whatever happens, the damage is accounted for
    let srv = &mut *SERVER.lock();
    let gc = match body(srv, gcid) {
        Some(ResourceBody::Gc(gc)) => gc.clone(),
        _ => return error(srv, fd, op, ERR_GC, gcid),
    };
    if let Err(code) = draw::drawable(srv, draw) { return error(srv, fd, op, code, draw); }
    let mut work = REQUEST_WORK;
    let result = if matches!(op.0, OP_IMAGE_TEXT8 | OP_IMAGE_TEXT16) {
        let string = &data[16..16 + data[1] as usize * unit];
        draw::paint_on(srv, draw, &gc, &mut work, |p, _| {
            p.ignore_function();
            let mut cell = Rect::new(x, y - ASCENT, WIDTH, ASCENT + DESCENT);
            for ch in chars(string, unit) {
                p.draw(cell, |px, py| {
                    let set = gc.font().row(ch, py - cell.y0) >> (7 - (px - cell.x0)) & 1 != 0;
                    if set { gc.foreground() } else { gc.background() }
                });
                cell = cell.shift(WIDTH, 0);
            }
            Ok(())
        })
    } else {
        // The whole list is checked before any of it is drawn.
        let mut last = gc.font();
        for item in items(&data[16..], unit) {
            work -= FILL_WORK;
            match item {
                None => return error(srv, fd, op, ERR_LENGTH, 0),
                Some(Item::Font(id)) => {
                    work -= LOOKUP_WORK;
                    let Some(face) = font(srv, id) else { return error(srv, fd, op, ERR_FONT, id) };
                    last = face;
                }
                Some(Item::Text(..)) => {}
            }
            if work < 0 { return error(srv, fd, op, ERR_ALLOC, draw); }
        }
        if let Some(ResourceBody::Gc(gc)) = draw::body_mut(srv, gcid) { gc.set_font(last); }
        draw::paint_on(srv, draw, &gc, &mut work, |p, srv| {
            let (mut face, mut x) = (gc.font(), x);
            for item in items(&data[16..], unit).flatten() {
                if !p.spend(FILL_WORK) { break; }
                match item {
                    Item::Font(id) => {
                        if !p.spend(LOOKUP_WORK) { break; }
                        face = font(srv, id).unwrap_or(face);
                    }
                    Item::Text(delta, string) => {
                        x += delta;
                        for ch in chars(string, unit) {
                            glyph(p, face, ch, (x, y), gc.foreground());
                            x += WIDTH;
                        }
                    }
                }
            }
            Ok(())
        })
    };
    if let Err(code) = result { error(srv, fd, op, code, draw); }
}
