//! Keyboard description: scan codes to keycodes, keycodes to keysyms, and the
//! keycodes that act as modifiers.
//!
//! One place defines all three, so that the keycode in a KeyPress event, the
//! GetKeyboardMapping reply and the GetModifierMapping reply always agree.  The
//! layout is a US PC keyboard with 105 keys.  Keysym values are those of the
//! X Window System Protocol, appendix A.

/// Keycode range announced in the connection-setup reply.
pub const MIN_KEYCODE: u8 = 8;
pub const MAX_KEYCODE: u8 = 255;

/// Keysyms reported per keycode: unshifted and shifted.
pub const KEYSYMS_PER_KEYCODE: usize = 2;

// Bits of the KeyButMask in key, button and motion events and in QueryPointer.
pub const LOCK_MASK: u16 = 1 << 1;
pub const MOD2_MASK: u16 = 1 << 4;
pub const BUTTON_SHIFT: u16 = 8;

pub const KEYCODE_CAPS_LOCK: u8 = 66;
pub const KEYCODE_NUM_LOCK: u8 = 77;

/// Keycodes of each modifier, in protocol order: Shift, Lock, Control, Mod1
/// (Alt), Mod2 (Num Lock), Mod3, Mod4 (Super), Mod5.  Zero is an unused entry.
pub static MODIFIER_MAP: [[u8; 2]; 8] = [
    [50, 62], [KEYCODE_CAPS_LOCK, 0], [37, 105], [64, 108],
    [KEYCODE_NUM_LOCK, 0], [0, 0], [133, 134], [0, 0],
];

/// The modifier bit `keycode` controls, or 0 for an ordinary key.
pub fn modifier_bit(keycode: u8) -> u16 {
    MODIFIER_MAP.iter().position(|row| keycode != 0 && row.contains(&keycode))
        .map_or(0, |i| 1 << i)
}

/// Translate a scan-code set 1 make code to a keycode.  Codes without a prefix
/// are the scan code plus 8; keys sent with the E0 prefix have keycodes of
/// their own because they are different physical keys.
pub fn keycode_from_set1(code: u8, extended: bool) -> Option<u8> {
    if !extended {
        return match code {
            0x01..=0x53 | 0x56..=0x58 => Some(code + 8),
            0x54 => Some(107), // Alt+Print Screen sends its own code
            _ => None,
        };
    }
    Some(match code {
        0x1C => 104, // keypad Enter
        0x1D => 105, // right Control
        0x35 => 106, // keypad /
        0x37 => 107, // Print Screen
        0x38 => 108, // right Alt
        0x47 => 110, 0x48 => 111, 0x49 => 112, // Home, Up, Page Up
        0x4B => 113, 0x4D => 114,              // Left, Right
        0x4F => 115, 0x50 => 116, 0x51 => 117, // End, Down, Page Down
        0x52 => 118, 0x53 => 119,              // Insert, Delete
        0x46 => 127,                           // Pause / Break
        0x5B => 133, 0x5C => 134, 0x5D => 135, // left Super, right Super, Menu
        _ => return None,
    })
}

/// The unshifted and shifted keysym of `keycode`; 0 is NoSymbol.
pub fn keysyms(keycode: u8) -> [u32; KEYSYMS_PER_KEYCODE] {
    // Printable keys: the keysym of a Latin-1 character is its code.
    const ROWS: [(u8, &[u8], &[u8]); 4] = [
        (10, b"1234567890-=",   b"!@#$%^&*()_+"),
        (24, b"qwertyuiop[]",   b"QWERTYUIOP{}"),
        (38, b"asdfghjkl;'`",   b"ASDFGHJKL:\"~"),
        (51, b"\\zxcvbnm,./",   b"|ZXCVBNM<>?"),
    ];
    for (first, plain, shifted) in ROWS {
        let i = keycode.wrapping_sub(first) as usize;
        if i < plain.len() { return [plain[i] as u32, shifted[i] as u32]; }
    }
    // Keypad 7 8 9 - 4 5 6 + 1 2 3 0 . : navigation, and digits with Num Lock.
    const KEYPAD: [[u32; 2]; 13] = [
        [0xFF95, 0xFFB7], [0xFF97, 0xFFB8], [0xFF9A, 0xFFB9], [0xFFAD, 0xFFAD],
        [0xFF96, 0xFFB4], [0xFF9D, 0xFFB5], [0xFF98, 0xFFB6], [0xFFAB, 0xFFAB],
        [0xFF9C, 0xFFB1], [0xFF99, 0xFFB2], [0xFF9B, 0xFFB3],
        [0xFF9E, 0xFFB0], [0xFF9F, 0xFFAE],
    ];
    match keycode {
        9   => [0xFF1B, 0],      // Escape
        22  => [0xFF08, 0],      // BackSpace
        23  => [0xFF09, 0xFE20], // Tab, ISO_Left_Tab
        36  => [0xFF0D, 0],      // Return
        37  => [0xFFE3, 0],      // Control_L
        50  => [0xFFE1, 0],      // Shift_L
        62  => [0xFFE2, 0],      // Shift_R
        63  => [0xFFAA, 0xFFAA], // KP_Multiply
        64  => [0xFFE9, 0xFFE7], // Alt_L, Meta_L
        65  => [0x20, 0x20],     // space
        66  => [0xFFE5, 0],      // Caps_Lock
        67..=76 => [0xFFBE + (keycode - 67) as u32, 0], // F1..F10
        77  => [0xFF7F, 0],      // Num_Lock
        78  => [0xFF14, 0],      // Scroll_Lock
        79..=91 => KEYPAD[(keycode - 79) as usize],
        94  => [b'<' as u32, b'>' as u32], // the extra key of a 105-key board
        95 | 96 => [0xFFC8 + (keycode - 95) as u32, 0], // F11, F12
        104 => [0xFF8D, 0],      // KP_Enter
        105 => [0xFFE4, 0],      // Control_R
        106 => [0xFFAF, 0xFFAF], // KP_Divide
        107 => [0xFF61, 0xFF15], // Print, Sys_Req
        108 => [0xFFEA, 0xFFE8], // Alt_R, Meta_R
        110 => [0xFF50, 0],      // Home
        111 => [0xFF52, 0],      // Up
        112 => [0xFF55, 0],      // Prior (Page Up)
        113 => [0xFF51, 0],      // Left
        114 => [0xFF53, 0],      // Right
        115 => [0xFF57, 0],      // End
        116 => [0xFF54, 0],      // Down
        117 => [0xFF56, 0],      // Next (Page Down)
        118 => [0xFF63, 0],      // Insert
        119 => [0xFFFF, 0],      // Delete
        127 => [0xFF13, 0xFF6B], // Pause, Break
        133 => [0xFFEB, 0],      // Super_L
        134 => [0xFFEC, 0],      // Super_R
        135 => [0xFF67, 0],      // Menu
        _   => [0, 0],
    }
}

/// Which keys and buttons are held, and which locking modifiers are on.
pub struct InputState {
    keys_down: [u8; 32],
    locked:    u16,
    buttons:   u8,
}

impl InputState {
    pub const fn new() -> Self { InputState { keys_down: [0; 32], locked: 0, buttons: 0 } }

    /// One bit per keycode, as QueryKeymap reports it.
    pub fn keys_down(&self) -> &[u8; 32] { &self.keys_down }

    fn is_down(&self, keycode: u8) -> bool {
        self.keys_down[keycode as usize / 8] & (1 << (keycode % 8)) != 0
    }

    /// The KeyButMask: held modifiers, active locks and held buttons.
    pub fn mask(&self) -> u16 {
        let mut mask = self.locked | (self.buttons as u16) << BUTTON_SHIFT;
        for &kc in MODIFIER_MAP.iter().flatten().filter(|&&kc| kc != 0) {
            let bit = modifier_bit(kc);
            if bit & (LOCK_MASK | MOD2_MASK) == 0 && self.is_down(kc) { mask |= bit; }
        }
        mask
    }

    /// Record that `button` (1 to 5) went down or up.  Returns whether it did.
    pub fn button(&mut self, button: u8, pressed: bool) -> bool {
        let bit = 1u8 << (button - 1);
        if (self.buttons & bit != 0) == pressed { return false; }
        self.buttons ^= bit;
        true
    }

    /// Record a key transition.  Returns whether it is an event at all: the
    /// release of a key that is not down is not (its press was never seen), nor
    /// is the hardware auto-repeat of a modifier.  Ordinary keys do repeat.
    pub fn key(&mut self, keycode: u8, pressed: bool) -> bool {
        let was_down = self.is_down(keycode);
        let (byte, bit) = (keycode as usize / 8, 1u8 << (keycode % 8));
        let modifier = modifier_bit(keycode);
        if !pressed {
            self.keys_down[byte] &= !bit;
            return was_down;
        }
        self.keys_down[byte] |= bit;
        if was_down { return modifier == 0; }
        self.locked ^= modifier & (LOCK_MASK | MOD2_MASK);
        true
    }
}
