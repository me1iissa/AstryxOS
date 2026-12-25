//! X11 built-in and dynamic atom table.
//!
//! X11 predefined atoms 1..68 are hardcoded here (matching the standard Xlib
//! list). Clients that call `InternAtom` for a name from this list get back
//! the standard ID. New (dynamic) atoms follow and are stored in a table
//! that grows as clients create them.

extern crate alloc;
use alloc::string::String;
use alloc::vec::Vec;
use spin::Mutex;

// ── Built-in atoms (X11 specification, atoms 1–68) ───────────────────────────

pub const ATOM_PRIMARY:             u32 = 1;
pub const ATOM_SECONDARY:           u32 = 2;
pub const ATOM_ARC:                 u32 = 3;
pub const ATOM_ATOM:                u32 = 4;
pub const ATOM_BITMAP:              u32 = 5;
pub const ATOM_CARDINAL:            u32 = 6;
pub const ATOM_COLORMAP:            u32 = 7;
pub const ATOM_CURSOR:              u32 = 8;
pub const ATOM_CUT_BUFFER0:         u32 = 9;
pub const ATOM_CUT_BUFFER1:         u32 = 10;
pub const ATOM_CUT_BUFFER2:         u32 = 11;
pub const ATOM_CUT_BUFFER3:         u32 = 12;
pub const ATOM_CUT_BUFFER4:         u32 = 13;
pub const ATOM_CUT_BUFFER5:         u32 = 14;
pub const ATOM_CUT_BUFFER6:         u32 = 15;
pub const ATOM_CUT_BUFFER7:         u32 = 16;
pub const ATOM_DRAWABLE:            u32 = 17;
pub const ATOM_FONT:                u32 = 18;
pub const ATOM_INTEGER:             u32 = 19;
pub const ATOM_PIXMAP:              u32 = 20;
pub const ATOM_POINT:               u32 = 21;
pub const ATOM_RECTANGLE:           u32 = 22;
pub const ATOM_RESOURCE_MANAGER:    u32 = 23;
pub const ATOM_RGB_COLOR_MAP:       u32 = 24;
pub const ATOM_RGB_BEST_MAP:        u32 = 25;
pub const ATOM_RGB_BLUE_MAP:        u32 = 26;
pub const ATOM_RGB_DEFAULT_MAP:     u32 = 27;
pub const ATOM_RGB_GRAY_MAP:        u32 = 28;
pub const ATOM_RGB_GREEN_MAP:       u32 = 29;
pub const ATOM_RGB_RED_MAP:         u32 = 30;
pub const ATOM_STRING:              u32 = 31;
pub const ATOM_VISUALID:            u32 = 32;
pub const ATOM_WINDOW:              u32 = 33;
pub const ATOM_WM_COMMAND:          u32 = 34;
pub const ATOM_WM_HINTS:            u32 = 35;
pub const ATOM_WM_CLIENT_MACHINE:   u32 = 36;
pub const ATOM_WM_ICON_NAME:        u32 = 37;
pub const ATOM_WM_ICON_SIZE:        u32 = 38;
pub const ATOM_WM_NAME:             u32 = 39;
pub const ATOM_WM_NORMAL_HINTS:     u32 = 40;
pub const ATOM_WM_SIZE_HINTS:       u32 = 41;
pub const ATOM_WM_ZOOM_HINTS:       u32 = 42;
pub const ATOM_MIN_SPACE:           u32 = 43;
pub const ATOM_NORM_SPACE:          u32 = 44;
pub const ATOM_MAX_SPACE:           u32 = 45;
pub const ATOM_END_SPACE:           u32 = 46;
pub const ATOM_SUPERSCRIPT_X:       u32 = 47;
pub const ATOM_SUPERSCRIPT_Y:       u32 = 48;
pub const ATOM_SUBSCRIPT_X:         u32 = 49;
pub const ATOM_SUBSCRIPT_Y:         u32 = 50;
pub const ATOM_UNDERLINE_POSITION:  u32 = 51;
pub const ATOM_UNDERLINE_THICKNESS: u32 = 52;
pub const ATOM_STRIKEOUT_ASCENT:    u32 = 53;
pub const ATOM_STRIKEOUT_DESCENT:   u32 = 54;
pub const ATOM_ITALIC_ANGLE:        u32 = 55;
pub const ATOM_X_HEIGHT:            u32 = 56;
pub const ATOM_QUAD_WIDTH:          u32 = 57;
pub const ATOM_WEIGHT:              u32 = 58;
pub const ATOM_POINT_SIZE:          u32 = 59;
pub const ATOM_RESOLUTION:          u32 = 60;
pub const ATOM_COPYRIGHT:           u32 = 61;
pub const ATOM_NOTICE:              u32 = 62;
pub const ATOM_FONT_NAME:           u32 = 63;
pub const ATOM_FAMILY_NAME:         u32 = 64;
pub const ATOM_FULL_NAME:           u32 = 65;
pub const ATOM_CAP_HEIGHT:          u32 = 66;
pub const ATOM_WM_CLASS:            u32 = 67;
pub const ATOM_WM_TRANSIENT_FOR:    u32 = 68;

// ── ICCCM protocol atoms (69–71) ─────────────────────────────────────────────
//
// WM_PROTOCOLS, WM_DELETE_WINDOW, WM_TAKE_FOCUS are part of the Inter-Client
// Communication Conventions Manual (ICCCM §4.1.2.7) and are interned at
// stable IDs so that WM_PROTOCOLS property data (a list of atom IDs) can be
// compared without per-session variance.

/// WM_PROTOCOLS — ICCCM §4.1.2.7: list of supported window-manager protocols.
pub const ATOM_WM_PROTOCOLS:        u32 = 69;
/// WM_DELETE_WINDOW — ICCCM §4.2.8.1: client requests graceful close.
pub const ATOM_WM_DELETE_WINDOW:    u32 = 70;
/// WM_TAKE_FOCUS — ICCCM §4.1.7: WM requests client set its own focus.
pub const ATOM_WM_TAKE_FOCUS:       u32 = 71;

// ── Atoms the desktop's window manager uses (EWMH, ICCCM, Motif) ─────────────

pub const ATOM_NET_SUPPORTED:         u32 = 72;
pub const ATOM_NET_SUPPORTING_WM_CHECK:u32 = 73;
pub const ATOM_NET_ACTIVE_WINDOW:     u32 = 74;
pub const ATOM_NET_CLOSE_WINDOW:      u32 = 75;
pub const ATOM_NET_WM_MOVERESIZE:     u32 = 76;
pub const ATOM_NET_WM_NAME:           u32 = 77;
pub const ATOM_NET_WM_STATE:          u32 = 78;
pub const ATOM_NET_WM_STATE_MAX_VERT: u32 = 79;
pub const ATOM_NET_WM_STATE_MAX_HORZ: u32 = 80;
pub const ATOM_NET_WM_STATE_FULLSCREEN:u32 = 81;
pub const ATOM_NET_FRAME_EXTENTS:     u32 = 82;
pub const ATOM_MOTIF_WM_HINTS:        u32 = 83;
pub const ATOM_WM_STATE:              u32 = 84;
pub const ATOM_WM_S0:                 u32 = 85;
pub const ATOM_MANAGER:               u32 = 86;
pub const ATOM_TARGETS:               u32 = 87;
pub const ATOM_TIMESTAMP:             u32 = 88;
pub const ATOM_VERSION:               u32 = 89;
pub const ATOM_UTF8_STRING:           u32 = 90;
pub const ATOM_NET_WM_STATE_HIDDEN:   u32 = 91;
pub const ATOM_WM_CHANGE_STATE:       u32 = 92;

const BUILTIN_NAMES: [(&str, u32); 92] = [
    ("PRIMARY",             1), ("SECONDARY",            2),
    ("ARC",                 3), ("ATOM",                 4),
    ("BITMAP",              5), ("CARDINAL",             6),
    ("COLORMAP",            7), ("CURSOR",               8),
    ("CUT_BUFFER0",         9), ("CUT_BUFFER1",         10),
    ("CUT_BUFFER2",        11), ("CUT_BUFFER3",         12),
    ("CUT_BUFFER4",        13), ("CUT_BUFFER5",         14),
    ("CUT_BUFFER6",        15), ("CUT_BUFFER7",         16),
    ("DRAWABLE",           17), ("FONT",                18),
    ("INTEGER",            19), ("PIXMAP",              20),
    ("POINT",              21), ("RECTANGLE",           22),
    ("RESOURCE_MANAGER",   23), ("RGB_COLOR_MAP",       24),
    ("RGB_BEST_MAP",       25), ("RGB_BLUE_MAP",        26),
    ("RGB_DEFAULT_MAP",    27), ("RGB_GRAY_MAP",        28),
    ("RGB_GREEN_MAP",      29), ("RGB_RED_MAP",         30),
    ("STRING",             31), ("VISUALID",            32),
    ("WINDOW",             33), ("WM_COMMAND",          34),
    ("WM_HINTS",           35), ("WM_CLIENT_MACHINE",   36),
    ("WM_ICON_NAME",       37), ("WM_ICON_SIZE",        38),
    ("WM_NAME",            39), ("WM_NORMAL_HINTS",     40),
    ("WM_SIZE_HINTS",      41), ("WM_ZOOM_HINTS",       42),
    ("MIN_SPACE",          43), ("NORM_SPACE",          44),
    ("MAX_SPACE",          45), ("END_SPACE",           46),
    ("SUPERSCRIPT_X",      47), ("SUPERSCRIPT_Y",       48),
    ("SUBSCRIPT_X",        49), ("SUBSCRIPT_Y",         50),
    ("UNDERLINE_POSITION", 51), ("UNDERLINE_THICKNESS", 52),
    ("STRIKEOUT_ASCENT",   53), ("STRIKEOUT_DESCENT",   54),
    ("ITALIC_ANGLE",       55), ("X_HEIGHT",            56),
    ("QUAD_WIDTH",         57), ("WEIGHT",              58),
    ("POINT_SIZE",         59), ("RESOLUTION",          60),
    ("COPYRIGHT",          61), ("NOTICE",              62),
    ("FONT_NAME",          63), ("FAMILY_NAME",         64),
    ("FULL_NAME",          65), ("CAP_HEIGHT",          66),
    ("WM_CLASS",           67), ("WM_TRANSIENT_FOR",    68),
    ("WM_PROTOCOLS",       69), ("WM_DELETE_WINDOW",    70),
    ("WM_TAKE_FOCUS",      71),
    ("_NET_SUPPORTED", ATOM_NET_SUPPORTED),
    ("_NET_SUPPORTING_WM_CHECK", ATOM_NET_SUPPORTING_WM_CHECK),
    ("_NET_ACTIVE_WINDOW", ATOM_NET_ACTIVE_WINDOW),
    ("_NET_CLOSE_WINDOW", ATOM_NET_CLOSE_WINDOW),
    ("_NET_WM_MOVERESIZE", ATOM_NET_WM_MOVERESIZE),
    ("_NET_WM_NAME", ATOM_NET_WM_NAME),
    ("_NET_WM_STATE", ATOM_NET_WM_STATE),
    ("_NET_WM_STATE_MAXIMIZED_VERT", ATOM_NET_WM_STATE_MAX_VERT),
    ("_NET_WM_STATE_MAXIMIZED_HORZ", ATOM_NET_WM_STATE_MAX_HORZ),
    ("_NET_WM_STATE_FULLSCREEN", ATOM_NET_WM_STATE_FULLSCREEN),
    ("_NET_FRAME_EXTENTS", ATOM_NET_FRAME_EXTENTS),
    ("_MOTIF_WM_HINTS", ATOM_MOTIF_WM_HINTS),
    ("WM_STATE", ATOM_WM_STATE),
    ("WM_S0", ATOM_WM_S0),
    ("MANAGER", ATOM_MANAGER),
    ("TARGETS", ATOM_TARGETS),
    ("TIMESTAMP", ATOM_TIMESTAMP),
    ("VERSION", ATOM_VERSION),
    ("UTF8_STRING", ATOM_UTF8_STRING),
    ("_NET_WM_STATE_HIDDEN", ATOM_NET_WM_STATE_HIDDEN),
    ("WM_CHANGE_STATE", ATOM_WM_CHANGE_STATE),
];

// ── Dynamic atom storage ──────────────────────────────────────────────────────

const FIRST_DYNAMIC_ATOM: u32 = 93;

/// Limits on what clients can make the table hold.  Atoms are never freed (X
/// protocol: they live until the last connection closes) and any client can
/// create them, so the table grows on demand but not without bound.
const MAX_DYNAMIC_ATOMS: usize = 16384;
const MAX_ATOM_NAME_BYTES: usize = 1 << 20;

struct AtomTable {
    /// Names in creation order: atom `FIRST_DYNAMIC_ATOM + i` is `names[i]`.
    names: Vec<String>,
    bytes: usize,
}

static ATOMS: Mutex<AtomTable> = Mutex::new(AtomTable { names: Vec::new(), bytes: 0 });

// ── Public API ────────────────────────────────────────────────────────────────

/// Look up or create an atom by name.  Returns the atom ID, or 0 when the atom
/// does not exist and either `only_if_exists` is set or the table is full.
pub fn intern(name: &str, only_if_exists: bool) -> u32 {
    if let Some(&(_, id)) = BUILTIN_NAMES.iter().find(|(n, _)| *n == name) { return id; }

    let mut table = ATOMS.lock();
    if let Some(i) = table.names.iter().position(|n| n == name) {
        return FIRST_DYNAMIC_ATOM + i as u32;
    }
    if only_if_exists
        || table.names.len() >= MAX_DYNAMIC_ATOMS
        || table.bytes + name.len() > MAX_ATOM_NAME_BYTES
    {
        return 0;
    }
    table.bytes += name.len();
    table.names.push(String::from(name));
    FIRST_DYNAMIC_ATOM + table.names.len() as u32 - 1
}

/// Whether `id` names an atom.  None (0) does not.
pub fn exists(id: u32) -> bool {
    id != 0 && (id < FIRST_DYNAMIC_ATOM
        || ((id - FIRST_DYNAMIC_ATOM) as usize) < ATOMS.lock().names.len())
}

/// Return the name of an atom, or `None` if unknown.
pub fn get_name(id: u32) -> Option<String> {
    if let Some(&(n, _)) = BUILTIN_NAMES.iter().find(|&&(_, bid)| bid == id) {
        return Some(String::from(n));
    }
    let i = id.checked_sub(FIRST_DYNAMIC_ATOM)? as usize;
    ATOMS.lock().names.get(i).cloned()
}
