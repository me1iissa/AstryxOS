//! PS/2 Mouse Driver
//!
//! Initializes the PS/2 mouse controller through the keyboard controller (port 0x64/0x60),
//! handles IRQ12 (vector 44) for mouse data packets.

extern crate alloc;

use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, Ordering};
use spin::Mutex;

// PS/2 controller ports
const DATA_PORT: u16 = 0x60;
const STATUS_PORT: u16 = 0x64;
const COMMAND_PORT: u16 = 0x64;

/// Status bits that say the byte at the data port is unread (bit 0, output
/// buffer full) and came from the mouse (bit 5).
const MOUSE_DATA_READY: u8 = 0x21;

/// Mouse state.
static MOUSE_X: AtomicI32 = AtomicI32::new(0);
static MOUSE_Y: AtomicI32 = AtomicI32::new(0);
static MOUSE_BUTTONS: AtomicU8 = AtomicU8::new(0);
static MOUSE_INITIALIZED: AtomicBool = AtomicBool::new(false);

/// Mouse packet assembly state.
static PACKET: Mutex<PacketAssembler> = Mutex::new(PacketAssembler::new());

/// Screen dimensions for clamping.
static SCREEN_WIDTH: AtomicI32 = AtomicI32::new(1024);
static SCREEN_HEIGHT: AtomicI32 = AtomicI32::new(768);

/// Clamp an absolute cursor position to the current screen bounds, or report
/// that the screen has not been sized yet.
///
/// Returns `None` when either screen dimension is still unpublished (0) —
/// e.g. `init()`/`set_bounds()` has not run with real values yet because the
/// SVGA framebuffer is absent on this boot (headless, no display device
/// attached). That state is *permanent* for the rest of the boot unless a
/// later `set_bounds()`/`set_state()` call publishes real dimensions:
/// `drivers::init()` seeds SCREEN_WIDTH/HEIGHT from `BootInfo` exactly once,
/// and `main.rs` only re-publishes them via `set_bounds()` when an SVGA
/// device was found. In the unpublished state `dimension - 1` is negative,
/// and `i32::clamp(min, max)` requires `min <= max` — clamping against that
/// negative bound panics. Every call site must skip the position update
/// entirely rather than clamp against a bogus bound.
///
/// Each dimension is loaded from its atomic exactly once, so the same value
/// is used for both the validity check and the clamp even if a concurrent
/// `set_bounds()`/`init()` races this read. This runs on the IRQ12 ISR path
/// ([`handle_irq`]) as well as ordinary kernel context, so it is
/// atomics-only: no locks, no allocation.
#[inline]
fn clamp_to_screen(x: i32, y: i32) -> Option<(i32, i32)> {
    let max_x = SCREEN_WIDTH.load(Ordering::Relaxed) - 1;
    let max_y = SCREEN_HEIGHT.load(Ordering::Relaxed) - 1;
    if max_x < 0 || max_y < 0 {
        return None;
    }
    Some((x.clamp(0, max_x), y.clamp(0, max_y)))
}

/// Wait for the PS/2 controller input buffer to be ready.
fn wait_input() {
    for _ in 0..100_000 {
        if unsafe { crate::hal::inb(STATUS_PORT) } & 0x02 == 0 {
            return;
        }
    }
}

/// Wait for the PS/2 controller output buffer to have data.
fn wait_output() {
    for _ in 0..100_000 {
        if unsafe { crate::hal::inb(STATUS_PORT) } & 0x01 != 0 {
            return;
        }
    }
}

/// Send a command to the mouse (via the PS/2 controller).
fn mouse_write(data: u8) {
    wait_input();
    unsafe { crate::hal::outb(COMMAND_PORT, 0xD4); } // Tell controller: next byte goes to mouse
    wait_input();
    unsafe { crate::hal::outb(DATA_PORT, data); }
}

/// Read a byte from the mouse.
fn mouse_read() -> u8 {
    wait_output();
    unsafe { crate::hal::inb(DATA_PORT) }
}

/// Initialize the PS/2 mouse.
pub fn init(width: u32, height: u32) {
    SCREEN_WIDTH.store(width as i32, Ordering::Relaxed);
    SCREEN_HEIGHT.store(height as i32, Ordering::Relaxed);

    // Enable auxiliary device (mouse) on the PS/2 controller
    wait_input();
    unsafe { crate::hal::outb(COMMAND_PORT, 0xA8); } // Enable auxiliary device

    // Configure the controller command byte (CCB) for the mouse:
    //   * bit 1 (0x02) — enable the mouse/aux IRQ12.
    //   * bit 5 (0x20) — mouse-clock DISABLE: must be CLEARED or the controller
    //     gates the aux clock and the device never streams movement packets
    //     (so no IRQ12 ever fires).  The keyboard's CCB write leaves bit 5 set
    //     ("keep mouse bits as-is"), and although the `0xA8` enable-aux command
    //     is specified to clear it, we must not depend on that side effect —
    //     clear bit 5 explicitly here so the aux clock is unconditionally on.
    // Reference: IBM PS/2 / 8042 keyboard-controller command-byte definition;
    // PC/AT keyboard controller specification (command byte bits 1 and 5).
    wait_input();
    unsafe { crate::hal::outb(COMMAND_PORT, 0x20); } // Read controller config byte
    wait_output();
    let config = unsafe { crate::hal::inb(DATA_PORT) };
    let new_config = (config | 0x02) & !0x20; // enable IRQ12, clear mouse-clock-disable
    wait_input();
    unsafe { crate::hal::outb(COMMAND_PORT, 0x60); } // Write controller config byte
    wait_input();
    unsafe { crate::hal::outb(DATA_PORT, new_config); }

    // Reset mouse
    mouse_write(0xFF);
    let _ack = mouse_read(); // ACK (0xFA)
    let _id1 = mouse_read(); // Pass (0xAA)
    let _id2 = mouse_read(); // ID (0x00)

    // Set defaults
    mouse_write(0xF6);
    let _ack = mouse_read();

    // Enable data reporting
    mouse_write(0xF4);
    let _ack = mouse_read();

    // Set cursor to center
    MOUSE_X.store(width as i32 / 2, Ordering::Relaxed);
    MOUSE_Y.store(height as i32 / 2, Ordering::Relaxed);

    MOUSE_INITIALIZED.store(true, Ordering::Relaxed);
    crate::serial_println!("[MOUSE] PS/2 mouse initialized ({}x{})", width, height);
}

/// One decoded movement packet, in screen terms: `dx` grows to the right and
/// `dy` grows DOWN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Motion {
    pub dx: i32,
    pub dy: i32,
    /// Bit 0 = left, bit 1 = right, bit 2 = middle.
    pub buttons: u8,
}

/// Decode a standard 3-byte PS/2 mouse movement packet.
///
/// Byte 0 holds, from bit 7 down: Y overflow, X overflow, Y sign, X sign,
/// always-1, middle, right, left.  Each sign bit is bit 8 of a 9-bit
/// two's-complement count whose low 8 bits are byte 1 (X) or byte 2 (Y).
/// Positive X is right and positive Y is UP, so Y is negated here, once, for
/// a screen whose rows count down.  An axis whose overflow bit is set moved
/// further than its counter can say; the count is meaningless and is dropped.
/// Reference: IBM Personal System/2 Hardware Interface Technical Reference,
/// "Mouse", data packet format.
pub fn decode_packet(packet: [u8; 3]) -> Motion {
    let flags = packet[0] as i32;
    let axis = |low: u8, sign: i32, overflow: i32| {
        if flags & overflow != 0 { return 0; }
        low as i32 - if flags & sign != 0 { 256 } else { 0 }
    };
    Motion {
        dx: axis(packet[1], 0x10, 0x40),
        dy: -axis(packet[2], 0x20, 0x80),
        buttons: packet[0] & 0x07,
    }
}

/// A packet's bytes follow each other within milliseconds.  A partial packet
/// older than this (timer ticks, 0.5 s) lost its rest and is dropped.
const PACKET_STALE_TICKS: u64 = 50;

/// Collects the data stream into packets.
pub struct PacketAssembler {
    buf: [u8; 3],
    len: usize,
    last_tick: u64,
}

impl PacketAssembler {
    pub const fn new() -> Self {
        Self { buf: [0; 3], len: 0, last_tick: 0 }
    }

    /// Add the byte that arrived at tick `now`; returns a packet when complete.
    pub fn push(&mut self, byte: u8, now: u64) -> Option<[u8; 3]> {
        if self.len > 0 && now.saturating_sub(self.last_tick) > PACKET_STALE_TICKS {
            self.len = 0;
        }
        self.last_tick = now;
        // Bit 3 of a first byte is always 1; anything else is not a start.
        if self.len == 0 && byte & 0x08 == 0 {
            return None;
        }
        self.buf[self.len] = byte;
        self.len += 1;
        if self.len < self.buf.len() {
            return None;
        }
        self.len = 0;
        Some(self.buf)
    }
}

/// Handle IRQ12 mouse interrupt data byte.
/// Called from the ISR — must be quick.
pub fn handle_irq() {
    if !MOUSE_INITIALIZED.load(Ordering::Relaxed) { return; }

    // Read only a byte the controller says is there and came from the mouse.
    // `init` polls the replies to its commands while the interrupt for them
    // stays latched, so the first interrupt can find nothing new: the data port
    // then repeats the last reply (0xFA), which passes for a first packet byte
    // and shifts every byte after it.
    if unsafe { crate::hal::inb(STATUS_PORT) } & MOUSE_DATA_READY != MOUSE_DATA_READY {
        return;
    }
    let byte = unsafe { crate::hal::inb(DATA_PORT) };
    let now = crate::arch::x86_64::irq::get_ticks();
    let Some(packet) = PACKET.lock().push(byte, now) else { return };
    let motion = decode_packet(packet);

    // Update position — no-ops if the screen hasn't been sized yet
    // (SVGA-absent boot; see clamp_to_screen). Buttons still update so a
    // click isn't silently lost once the screen comes up.
    if let Some((new_x, new_y)) = clamp_to_screen(
        MOUSE_X.load(Ordering::Relaxed) + motion.dx,
        MOUSE_Y.load(Ordering::Relaxed) + motion.dy,
    ) {
        MOUSE_X.store(new_x, Ordering::Relaxed);
        MOUSE_Y.store(new_y, Ordering::Relaxed);
    }
    MOUSE_BUTTONS.store(motion.buttons, Ordering::Relaxed);
}

/// Get current mouse position.
pub fn position() -> (i32, i32) {
    (MOUSE_X.load(Ordering::Relaxed), MOUSE_Y.load(Ordering::Relaxed))
}

/// Update the screen bounds used for clamping (e.g. after SVGA mode change).
pub fn set_bounds(width: u32, height: u32) {
    SCREEN_WIDTH.store(width as i32, Ordering::Relaxed);
    SCREEN_HEIGHT.store(height as i32, Ordering::Relaxed);
    // Re-center cursor
    MOUSE_X.store(width as i32 / 2, Ordering::Relaxed);
    MOUSE_Y.store(height as i32 / 2, Ordering::Relaxed);
    crate::serial_println!("[MOUSE] Bounds updated to {}x{}", width, height);
}

/// Get mouse buttons state (bit 0=left, bit 1=right, bit 2=middle).
pub fn buttons() -> u8 {
    MOUSE_BUTTONS.load(Ordering::Relaxed)
}

/// Warp the cursor to an absolute position (clamped to screen bounds).
///
/// No-ops if the screen hasn't been sized yet (see [`clamp_to_screen`]) — a
/// later `set_bounds()`/`set_state()` call establishes a valid cursor
/// position once the display comes up.
pub fn warp(x: i32, y: i32) {
    if let Some((cx, cy)) = clamp_to_screen(x, y) {
        MOUSE_X.store(cx, Ordering::Relaxed);
        MOUSE_Y.store(cy, Ordering::Relaxed);
    }
}

/// Check if mouse is initialized.
pub fn is_initialized() -> bool {
    MOUSE_INITIALIZED.load(Ordering::Relaxed)
}

/// Current screen bounds (width, height) used for cursor clamping.  Exposed so
/// an absolute pointing device (virtio-tablet) can scale its device-space
/// coordinates onto the framebuffer.
pub fn screen_bounds() -> (i32, i32) {
    (
        SCREEN_WIDTH.load(Ordering::Relaxed),
        SCREEN_HEIGHT.load(Ordering::Relaxed),
    )
}

/// Set the full pointer state (absolute screen position + button bitmask) in a
/// single update.  Used by absolute pointing devices (e.g. virtio-tablet) whose
/// hardware already reports an absolute location, unlike the PS/2 mouse which
/// integrates relative deltas in [`handle_irq`].  Coordinates are clamped to the
/// screen.  `buttons` follows the same bit layout as [`buttons`] (bit 0=left,
/// 1=right, 2=middle).
///
/// Marking the mouse initialized here lets a virtio-tablet drive the cursor even
/// on a guest where the PS/2 controller never came up.
///
/// The position update no-ops if the screen hasn't been sized yet (see
/// [`clamp_to_screen`]); buttons and the initialized flag still update so a
/// subsequent call positions the cursor correctly once the display comes up.
pub fn set_state(x: i32, y: i32, buttons: u8) {
    if let Some((cx, cy)) = clamp_to_screen(x, y) {
        MOUSE_X.store(cx, Ordering::Relaxed);
        MOUSE_Y.store(cy, Ordering::Relaxed);
    }
    MOUSE_BUTTONS.store(buttons, Ordering::Relaxed);
    MOUSE_INITIALIZED.store(true, Ordering::Relaxed);
}

/// Best-effort read of the live i8042 controller command byte (CCB), for the
/// `mouse-state` kdb diagnostic.
///
/// Issues the `0x20` (read-config) controller command and returns the byte.
/// Bit 1 (0x02) = mouse IRQ enabled; bit 5 (0x20) = mouse-clock disabled (must
/// be 0 for the mouse to stream).  Returns `None` if the controller already has
/// an unread output byte on entry (a device packet in flight): issuing `0x20`
/// then would read that data byte instead of the config and could desync the
/// packet assembler, so we decline rather than corrupt the stream.  Interrupts
/// are masked across the command/read so the IRQ12 handler cannot race the read.
/// Reference: PC/AT 8042 keyboard-controller command byte; status-register OBF
/// (bit 0) / AUX (bit 5) flags.
pub fn read_ccb() -> Option<u8> {
    let mut flags: u64;
    // Save RFLAGS then mask interrupts so the IRQ12 handler cannot consume the
    // output byte between our `0x20` command and the `0x60` read.  Restoring the
    // saved RFLAGS re-enables interrupts only if they were enabled on entry.
    unsafe { core::arch::asm!("pushfq; pop {}; cli", out(reg) flags, options(nomem)); }
    // Decline if an output byte is already pending (OBF, status bit 0): consuming
    // it would steal a device packet byte and report garbage.
    let ccb = if unsafe { crate::hal::inb(STATUS_PORT) } & 0x01 != 0 {
        None
    } else {
        wait_input();
        unsafe { crate::hal::outb(COMMAND_PORT, 0x20); }
        wait_output();
        Some(unsafe { crate::hal::inb(DATA_PORT) })
    };
    unsafe { core::arch::asm!("push {}; popfq", in(reg) flags, options(nomem)); }
    ccb
}
