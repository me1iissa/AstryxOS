//! Aether — The AstryxOS Kernel (v0.1, codename Aether)
//!
//! This is the core kernel of AstryxOS, inspired by the Windows NT executive
//! architecture with clean subsystem boundaries in a monolithic kernel design.
//!
//! # Subsystems
//! - **HAL** — Hardware Abstraction Layer
//! - **MM** — Memory Manager (PMM + VMM + Heap)
//! - **Proc** — Process Manager
//! - **Sched** — CoreSched Scheduler
//! - **Syscall** — System Call Interface
//! - **IO** — I/O Manager
//! - **Drivers** — Device Drivers

#![no_std]
#![no_main]
#![feature(abi_x86_interrupt)]
// Enables the `#[alloc_error_handler]` attribute (mm/heap.rs) so a failed
// kernel heap allocation routes to a HEAP_EXHAUSTED bugcheck banner instead of
// the default silent panic-abort.  See the Rust `core::alloc` allocation-error
// contract.
#![feature(alloc_error_handler)]
#![allow(dead_code, unused_imports)]

// The crate root needs `alloc` in scope for the firefox-test launch path,
// which builds an owned `String` command line (runtime `--ff-url` substitution).
extern crate alloc;

mod arch;
mod config;
mod drivers;
mod ex;
mod hal;
mod io;
mod ipc;
mod ke;
mod lpc;
mod mm;
mod net;
mod nt;
mod ob;
mod perf;
mod po;
mod proc;
mod sched;
mod security;
mod signal;
mod shell;
mod syscall;
#[cfg(feature = "test-mode")]
mod test_runner;
#[cfg(feature = "test-mode")]
mod prop_test;
mod gdi;
mod gui;
#[cfg(feature = "kdb")]
mod kdb;
#[cfg(feature = "coverage")]
mod coverage;
mod msg;
mod vfs;
mod wm;
mod win32;
mod subsys;
mod x11;
mod init;
mod util;
#[cfg(feature = "record-replay")]
mod record_replay;
#[cfg(any(feature = "busybox-test", feature = "wget-test", feature = "pivot-e-test", feature = "pivot-e-tui-test", feature = "pivot-e-git-test"))]
mod busybox_demo;
#[cfg(feature = "httpd-test")]
mod httpd_demo;
#[cfg(feature = "sshd-test")]
mod sshd_demo;
#[cfg(feature = "tls-test")]
mod tls_demo;
#[cfg(any(feature = "oracle-test", feature = "oracle-daemon-test"))]
mod oracle_demo;
#[cfg(feature = "pivot-e-test")]
mod pivot_e_demo;
#[cfg(feature = "pivot-e-tui-test")]
mod pivot_e_tui_demo;
#[cfg(feature = "pivot-e-git-test")]
mod pivot_e_git_demo;
#[cfg(feature = "firefox-test-core")]
mod ff_out_png;
// Boot-time fw_cfg config (firefox-test target URL).  Compiled under the FF
// profile (where ff_url_override() is called from the launch path) AND under
// test-mode (where the test runner exercises the pure parser self-tests).
#[cfg(any(feature = "firefox-test-core", feature = "test-mode"))]
mod boot_config;

use astryx_shared::{BootInfo, BOOT_INFO_MAGIC};

extern "C" {
    static __bss_start: u8;
    static __bss_end: u8;
}

/// Kernel entry point — called by AstryxBoot after setting up page tables.
///
/// # Arguments
/// * `boot_info` — Pointer to the BootInfo structure prepared by the bootloader.
///
/// # Safety
/// This function is the kernel entry point, called directly by the bootloader
/// via a jump. It must be at the start of the .text section.
#[no_mangle]
#[link_section = ".text.boot"]
pub unsafe extern "C" fn _start(boot_info: *const BootInfo) -> ! {
    // Zero BSS — the flat binary does not include the .bss section,
    // so we must clear it ourselves before using any static variables.
    {
        let bss_start = &raw const __bss_start as *mut u8;
        let bss_end = &raw const __bss_end as *const u8;
        let bss_len = bss_end as usize - bss_start as usize;
        core::ptr::write_bytes(bss_start, 0, bss_len);
    }

    // Initialize serial first for debug output
    drivers::serial::init();
    serial_println!("[Aether] Serial port initialized");

    // Phase 0a: Record/replay infrastructure (INFRA-3).  Must run before
    // any RNG consumer (ASLR, AT_RANDOM, getrandom, kernel heap layout)
    // and before any time consumer.  Reads the QEMU fw_cfg
    // `opt/astryx/cmdline` blob if present, parses `astryx.rng_seed=<u64>`,
    // and publishes the PRNG seed + virtual-tick counter.  No-op when the
    // `record-replay` feature is OFF (the function does not exist).  Refs:
    // QEMU `docs/specs/fw_cfg.txt`.
    #[cfg(feature = "record-replay")]
    record_replay::init_early();

    // Validate boot info
    serial_println!("[Aether] Validating BootInfo at {:p}", boot_info);
    let info = &*boot_info;
    assert_eq!(info.magic, BOOT_INFO_MAGIC, "Invalid BootInfo magic");
    serial_println!("[Aether] BootInfo magic validated OK");

    // Phase 1: Hardware Abstraction Layer
    serial_println!("[Aether] Phase 1: HAL init...");
    hal::init();
    serial_println!("[Aether] Phase 1: HAL OK");

    // Phase 2: Architecture-specific init (GDT, IDT, IRQ)
    serial_println!("[Aether] Phase 2: x86_64 arch init...");
    arch::x86_64::init();
    serial_println!("[Aether] Phase 2: x86_64 arch OK");

    // Phase 3: Memory management (PMM, VMM, heap)
    serial_println!("[Aether] Phase 3: Memory management init...");
    mm::init(info);
    mm::refcount::init();
    // W215 dispatch-6 alias detector: per-pfn install shadow (~16 MiB, only
    // compiled at all under firefox-test-core — the whole w215_diag module is
    // `#![cfg(feature = "firefox-test-core")]`).  After the heap is up.
    #[cfg(feature = "firefox-test-core")]
    mm::w215_diag::alias_shadow_init();
    // Note: `mm::init()` above already calls `dma_pin::init()` internally
    // (see mm/mod.rs) — no separate call needed here (Once-guarded, but the
    // duplicate call was dead weight; removed per #727 review follow-up).
    serial_println!("[Aether] Phase 3: Memory management OK");

    // Phase 4: Initialize drivers
    serial_println!("[Aether] Phase 4: Driver init...");
    drivers::init(info);
    serial_println!("[Aether] Phase 4: Drivers OK");

    // Phase 4b: Kernel Executive (IRQL, DPC, APC)
    serial_println!("[Aether] Phase 4b: Kernel Executive init...");
    ke::init();
    serial_println!("[Aether] Phase 4b: Kernel Executive OK");

    // Phase 4c: Executive Services (EResource, FastMutex, PushLock, WorkQueues)
    serial_println!("[Aether] Phase 4c: Executive Services init...");
    ex::init();
    serial_println!("[Aether] Phase 4c: Executive Services OK");

    // Phase 5: Process manager and scheduler
    serial_println!("[Aether] Phase 5: Process & scheduler init...");
    let idle_stack_top = proc::init();
    sched::init();
    serial_println!("[Aether] Phase 5: Process & scheduler OK");

    // NOTE: the BSP keeps running on the UEFI bootstrap stack through the
    // remaining boot phases (5b-7), which create no user address space, so the
    // identity-mapped (PML4[0]) bootstrap stack is still safe.  `proc::init`
    // returned the top of TID 0's higher-half idle kstack (`idle_stack_top`);
    // the BSP is pivoted onto it below, immediately before the user-proc-launch
    // branch — see the pivot site for the full rationale.  TID 0's higher-half
    // kernel_stack_base/size are also used for TSS.RSP[0] and per_cpu.kernel_rsp
    // by the scheduler.

    // Phase 5b: APIC and SMP
    serial_println!("[Aether] Phase 5b: APIC init...");
    arch::x86_64::apic::init();
    arch::x86_64::apic::start_aps();
    // Now that the IO-APIC is live, route the virtio-blk legacy INTx line
    // to its IDT vector.  Any virtio-blk reads issued before this point
    // (none today, but keep in mind for future early-FS code) use the
    // poll fallback, see drivers/virtio_blk.rs::submit_request.
    drivers::virtio_blk::arm_irq();
    #[cfg(feature = "qga")]
    drivers::virtio_serial::arm_irq();
    serial_println!("[Aether] Phase 5b: APIC OK");

    // Phase 6: Syscall interface
    serial_println!("[Aether] Phase 6: Syscall init...");
    syscall::init();
    serial_println!("[Aether] Phase 6: Syscall OK");

    // Phase 7: VFS, IPC, and I/O subsystem
    serial_println!("[Aether] Phase 7: VFS, IPC & I/O subsystem init...");
    vfs::init();
    serial_println!("[Aether] Phase 7a: VFS OK");
    // init_fat32() probes the disk for FAT32 *and* ext2 (added 2026-05-24
    // per the FAT32 → ext2 data-disk migration plan).  The historical
    // ext2::try_mount() hardcoded ATA disk 0 (the boot ESP, never ext2)
    // and is gone; ext2 is now reached through init_disks().
    vfs::init_fat32();
    serial_println!("[Aether] Phase 7a: FAT32/ext2 OK");
    ipc::init();
    serial_println!("[Aether] Phase 7b: IPC OK");
    io::init();
    serial_println!("[Aether] Phase 7: I/O subsystem OK");

    // Phase 8: Networking
    serial_println!("[Aether] Phase 8: Network init...");
    net::init();
    serial_println!("[Aether] Phase 8: Network OK");

    // Phase 8b: kdb TCP introspection server (feature-gated).
    // Must run after net::init() because it calls tcp::listen().
    #[cfg(feature = "kdb")]
    {
        serial_println!("[Aether] Phase 8b: kdb introspection server init...");
        kdb::init();
        serial_println!("[Aether] Phase 8b: kdb OK");
    }

    // Phase 9: NT Executive subsystems
    serial_println!("[Aether] Phase 9: NT Executive subsystems init...");
    ob::init();
    serial_println!("[Aether] Phase 9a: Object Manager OK");
    security::init();
    serial_println!("[Aether] Phase 9b: Security subsystem OK");
    signal::init();
    serial_println!("[Aether] Phase 9b: Signal subsystem OK");
    config::init();
    serial_println!("[Aether] Phase 9c: Registry OK");
    lpc::init();
    serial_println!("[Aether] Phase 9c: LPC OK");
    nt::init();
    serial_println!("[Aether] Phase 9c: NT subsystem (KUSER_SHARED_DATA) OK");
    win32::init();
    serial_println!("[Aether] Phase 9d: Win32 subsystem OK");
    serial_println!("[Aether] Phase 9: NT Executive OK");

    // Phase 9e: Power management
    serial_println!("[Aether] Phase 9e: Power management init...");
    po::init();
    serial_println!("[Aether] Phase 9e: Power management OK");

    // Phase 10: Display & GUI subsystem
    // Probe SVGA first so we can use its framebuffer for everything.
    serial_println!("[Aether] Phase 10a: VMware SVGA II init...");
    let svga_ok = drivers::vmware_svga::init();
    serial_println!("[Aether] Phase 10a: VMware SVGA II {}", if svga_ok { "OK" } else { "not available (using fallback FB)" });

    // Determine actual framebuffer parameters.
    //
    // The BootInfo struct lives at `BOOT_INFO_PHYS_BASE` (16 MiB) but its
    // memory_map array spans more than one 4 KiB page and the PMM only
    // reserves the first page (see `mm/pmm.rs::init` BootInfo reservation
    // block).  Under heavy-diagnostic feature combinations (`firefox-test`
    // plus `w215-diag` plus any of `d7-bss-watch`, `f3-watch`, etc.) the
    // BSS extent pushes the dynamically-computed heap base above the
    // historical 8 MiB lower bound, and the heap range can include the
    // BootInfo location.  The kernel allocator's linked-list metadata
    // can then overwrite later BootInfo fields, leaving
    // `info.framebuffer.{width,height,stride}` reading as freelist
    // pointer fragments (a sequential u32 counter pattern).  We sanity-
    // clamp here so a garbage read does not cascade into a multi-GiB
    // Box::new in `gui::init`.  Maximum supported single-dimension is
    // 8192 pixels — well past 4K UHD (3840×2160).  When values are
    // unreasonable we fall back to zero, which matches the headless
    // firefox-test path that has been validated since PR #156.
    const FB_MAX_DIM: u32 = 8192;
    let (mut fb_base, mut fb_width, mut fb_height, mut fb_stride) = if svga_ok {
        if let Some(params) = drivers::vmware_svga::get_framebuffer() {
            params
        } else {
            (info.framebuffer.base_address, info.framebuffer.width,
             info.framebuffer.height, info.framebuffer.stride)
        }
    } else {
        (info.framebuffer.base_address, info.framebuffer.width,
         info.framebuffer.height, info.framebuffer.stride)
    };
    if fb_width > FB_MAX_DIM || fb_height > FB_MAX_DIM || fb_stride > FB_MAX_DIM {
        serial_println!(
            "[Aether] Display: dropping garbage FB dims w={} h={} stride={} fb={:#x} — \
             falling back to 0×0 headless mode",
            fb_width, fb_height, fb_stride, fb_base,
        );
        fb_base = 0;
        fb_width = 0;
        fb_height = 0;
        fb_stride = 0;
    }

    serial_println!("[Aether] Display: {}x{} fb=0x{:x} stride={}", fb_width, fb_height, fb_base, fb_stride);

    // Reconfigure console to use the active framebuffer
    if svga_ok {
        drivers::console::reconfigure_framebuffer(fb_base, fb_width, fb_height, fb_stride);
        drivers::mouse::set_bounds(fb_width, fb_height);
    }

    // Phase 10b: GUI compositor (with correct framebuffer)
    serial_println!("[Aether] Phase 10b: GUI init...");
    gui::init(fb_base, fb_width, fb_height, fb_stride);
    serial_println!("[Aether] Phase 10b: GUI OK");

    // Phase 10c: GDI engine
    serial_println!("[Aether] Phase 10c: GDI init...");
    gdi::init();
    serial_println!("[Aether] Phase 10c: GDI OK");

    // Phase 10d: Window Manager (with correct resolution)
    serial_println!("[Aether] Phase 10d: Window Manager init...");
    wm::init(fb_width, fb_height);
    serial_println!("[Aether] Phase 10d: Window Manager OK");

    // Phase 10e: Message System
    serial_println!("[Aether] Phase 10e: Message System init...");
    msg::init();
    serial_println!("[Aether] Phase 10e: Message System OK");

    // Phase 10f: GUI input pump
    serial_println!("[Aether] Phase 10f: GUI input init...");
    gui::input::init();
    serial_println!("[Aether] Phase 10f: GUI input OK");

    // Print welcome message to both serial and framebuffer
    let banner = "========================================";
    serial_println!("{}", banner);
    // Which source and feature set this binary was built from (build.rs).
    // One literal: scripts/qemu-harness.py also finds it in the kernel image.
    serial_println!("{}", env!("ASTRYX_BUILD_LINE"));
    serial_println!("  AstryxOS - Aether Kernel v0.1");
    serial_println!("  Architecture: x86_64 (UEFI)");
    serial_println!("  Framebuffer: {}x{}", info.framebuffer.width, info.framebuffer.height);
    serial_println!("  Memory regions: {}", info.memory_map.entry_count);
    serial_println!("{}", banner);
    serial_println!("");
    serial_println!("[Aether] Kernel initialization complete.");
    serial_println!("[Aether] Dropping to kernel shell...");
    serial_println!("");

    kprintln!("========================================");
    kprintln!("  AstryxOS - Aether Kernel v0.1");
    kprintln!("  Architecture: x86_64 (UEFI)");
    kprintln!("  Framebuffer: {}x{}", info.framebuffer.width, info.framebuffer.height);
    kprintln!("  Memory regions: {}", info.memory_map.entry_count);
    kprintln!("========================================");
    kprintln!("");
    kprintln!("[Aether] Kernel initialization complete.");
    kprintln!("[Aether] Dropping to kernel shell...");
    kprintln!("");

    // W215 SMP=2 #DF fix: pivot the BSP off the identity-mapped UEFI bootstrap
    // stack onto TID 0's higher-half idle kstack before running kernel_main's
    // tail (the test suite / desktop path) — where the first user CR3 comes
    // into existence.  A user CR3 (or a shootdown/CoW that write-protects the
    // shared low-VA PTE) makes the bootstrap stack unusable, which was the
    // double-fault.  The idle kstack lives in the shared kernel half
    // (PML4[256-511]) and is present+writable under every CR3 (Intel SDM
    // Vol. 3A §4.5).  IF=0 fresh-frame trampoline: no stale low-VA pointer
    // survives onto the new stack.
    //
    // Enforced invariant: the pivot must precede the first user CR3; the
    // bootstrap stack below this point is identity-mapped only.  Everything the
    // BSP runs before this pivot (phases 5b-7) creates no user address space,
    // so the bootstrap stack is still safe here.  Assert that no user address
    // space exists yet (one-shot at boot), so a future boot-phase reorder that
    // launches a user process earlier trips this loudly instead of silently
    // reopening the hole.
    let user_as = crate::mm::vma::user_address_spaces_created();
    assert!(
        user_as == 0,
        "BSP stack-pivot must precede the first user CR3, but {} user address space(s) already exist",
        user_as
    );
    pivot_to_stack_run(idle_stack_top, kernel_main_run);
}

/// Kernel panic handler.
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    // Try to print to serial port
    serial_println!("\n!!! KERNEL PANIC !!!");
    serial_println!("{}", info);

    // Also try framebuffer console
    kprintln!("\n!!! KERNEL PANIC !!!");
    kprintln!("{}", info);

    // Halt the CPU
    loop {
        unsafe {
            core::arch::asm!("cli; hlt");
        }
    }
}

/// Kernel print macros.
#[macro_export]
macro_rules! kprint {
    ($($arg:tt)*) => {
        $crate::drivers::console::_kprint(format_args!($($arg)*))
    };
}

#[macro_export]
macro_rules! kprintln {
    () => ($crate::kprint!("\n"));
    ($($arg:tt)*) => ($crate::kprint!("{}\n", format_args!($($arg)*)))
}

#[macro_export]
macro_rules! serial_print {
    ($($arg:tt)*) => {
        $crate::drivers::serial::_serial_print(format_args!($($arg)*))
    };
}

#[macro_export]
macro_rules! serial_println {
    () => ($crate::serial_print!("\n"));
    ($($arg:tt)*) => ($crate::serial_print!("{}\n", format_args!($($arg)*)))
}

/// High-volume ("fast path") log line.
///
/// Routes through the near-zero-overhead guest-RAM log ring
/// ([`crate::drivers::log_ring`]) instead of the per-byte COM1 16550 PIO path,
/// when the ring sink is enabled (the default).  Use this — not
/// `serial_println!` — for the firehose trace families (e.g. the `[SC]`
/// syscall trace) so a Firefox boot does not pay tens of millions of VM-exits
/// shipping the log out one `outb` at a time.  When the ring is disabled the
/// macro falls back to the classic COM1 path so no output is ever lost.
///
/// Always appends a trailing newline so each record is a self-contained line in
/// the drained output.
#[macro_export]
macro_rules! serial_fast_println {
    () => ($crate::drivers::serial::log_fast(format_args!("\n")));
    ($($arg:tt)*) => (
        $crate::drivers::serial::log_fast(format_args!("{}\n", format_args!($($arg)*)))
    )
}


// IF=0 fresh-frame stack-pivot trampoline (global_asm, like switch_context_asm):
// load `new_rsp` (rdi) and call `cont` (rsi) on it.  `cont` diverges.  A fresh
// call frame is established on the new stack so no stale low-VA pointer from the
// bootstrap stack survives.  Cite: Intel SDM Vol. 3A §4.5 (PML4 sharing).
core::arch::global_asm!(
    ".global pivot_to_stack_run",
    ".type pivot_to_stack_run, @function",
    "pivot_to_stack_run:",
    "cli",
    "mov rsp, rdi",
    "xor ebp, ebp",
    "call rsi",
    "ud2",
    ".size pivot_to_stack_run, . - pivot_to_stack_run",
);
extern "C" {
    fn pivot_to_stack_run(new_rsp: u64, cont: unsafe extern "C" fn() -> !) -> !;
}

/// kernel_main's tail (test suite / desktop path), run on TID 0's higher-half
/// idle kstack after the pivot in `_start`.  Diverges (never returns).
unsafe extern "C" fn kernel_main_run() -> ! {
    // Req: verify the idle-stack overflow-guard canary survived before the deep
    // suite/desktop path (loud bugcheck on overflow, not silent corruption).
    crate::proc::verify_idle_stack_canary();
    // One-shot confirmation that the BSP is now on the higher-half idle kstack
    // (RSP >= 0xFFFF_8000_..) rather than the low identity bootstrap stack — the
    // whole point of the pivot; a low RSP here would mean the pivot failed.
    {
        let rsp: u64;
        core::arch::asm!("mov {}, rsp", out(reg) rsp,
            options(nomem, nostack, preserves_flags));
        serial_println!(
            "[W215/PIVOT] BSP running kernel_main tail on higher-half idle kstack: rsp={:#x} (bootstrap-stack #DF closed)",
            rsp
        );
    }
    // In test mode, run the automated test suite instead of the shell.
    // In normal mode, launch the interactive Orbit shell.
    #[cfg(feature = "test-mode")]
    {
        serial_println!("[Aether] TEST MODE — launching automated test suite");
        test_runner::run()
    }

    #[cfg(not(feature = "test-mode"))]
    {
        // ── GUI-TEST mode: bounded desktop loop → pixel telemetry → exit ──
        // This branch runs the full compositor and window manager for 60 timer
        // ticks, samples key pixels from the backbuffer, emits them to serial,
        // then triggers QEMU's ISA debug-exit port so the test script can pick
        // up the exit code.  It does NOT launch any userspace processes.
        #[cfg(feature = "gui-test")]
        {
            serial_println!("[Aether] GUI-TEST MODE — running bounded desktop loop...");
            let frames = gui::desktop::launch_desktop_with_timeout(60);
            gui::compositor::emit_pixel_telemetry();
            serial_println!("[GUITEST] DONE frames={}", frames);
            // Give the run script ~1 second to issue a QMP screendump before
            // we pull the plug — we wait for ~100 timer ticks then exit via
            // the ISA debug-exit device (value 0 → QEMU exit code 1 = pass).
            let t0 = arch::x86_64::irq::get_ticks();
            while arch::x86_64::irq::get_ticks().wrapping_sub(t0) < 100 {
                core::hint::spin_loop();
            }
            unsafe {
                core::arch::asm!(
                    "out dx, eax",
                    in("dx")  0xf4_u16,  // ISA debug-exit iobase
                    in("eax") 0_u32,     // value 0 → exit(1) = pass
                    options(nomem, nostack)
                );
            }
            loop { unsafe { core::arch::asm!("hlt"); } }
        }

        // ── X11 pivot: xeyes (Linux app outside libxul SSP saga) ───────────
        // Activated by `--features xeyes-test`.  Launches the Alpine musl-linked
        // xeyes binary (~28 KB) as the sole user workload, after bringing up
        // Xastryx.  Proves the kernel personality stack runs unmodified Alpine
        // Linux X11 binaries end-to-end without the libxul indirect-call
        // complexity (no vfork/posix_spawn, no JIT, no SSP-canary stamping in
        // xeyes itself; libX11/libXt may have SSP callsites that reach a real
        // musl __stack_chk_guard via static-TLS).
        //
        // The block layout deliberately mirrors firefox-test below so the
        // boot-time scaffolding (kernel-stack pre-alloc, page-cache
        // pre-population, X11 desktop) is identical and any divergence in
        // outcomes is attributable to the workload binary, not the harness.
        //
        // Mutually exclusive with firefox-test: both set would race for
        // Xastryx + the visible-window slot.
        #[cfg(all(not(feature = "gui-test"),
                  not(feature = "firefox-test-core"),
                  not(feature = "busybox-test"),
                  not(feature = "wget-test"),
                  not(feature = "httpd-test"),
                  not(feature = "sshd-test"),
                  not(feature = "tls-test"),
                  not(feature = "oracle-test"),
                  not(feature = "oracle-daemon-test"),
                  not(feature = "pivot-e-test"),
                  not(feature = "pivot-e-tui-test"),
                  not(feature = "pivot-e-git-test"),
                  feature = "xeyes-test"))]
        {
            serial_println!("[XEYES] xeyes-test mode starting...");
            x11::init();
            serial_println!("[XEYES] X11 server ready");

            // DECLUTTER (xeyes-test only): unlike the default desktop boot, we
            // deliberately do NOT call gui::desktop::launch_desktop() here.  That
            // helper spawns the Orbit Shell taskbar + five demo windows, which
            // would clutter the frame and obscure the single X11 client we want
            // to observe.  The compositor and window manager are already brought
            // up at boot (gui::init / wm::init, main.rs ~300/310), and the
            // compositor's compose() unconditionally paints a neutral root
            // background (a subtle navy→teal gradient) before blitting any
            // mapped windows.  With launch_desktop() skipped, the xeyes toplevel
            // is therefore the SOLE visible client on a clean root — giving a
            // known-good baseline that isolates the native X11 paint path
            // (X server → WM/compositor → framebuffer) from the desktop shell.
            //
            // This is confined to the xeyes-test feature block and does not
            // affect the default desktop, headless, firefox, or test-suite boots.
            serial_println!("[XEYES] declutter: launch_desktop() skipped — xeyes is sole client");
            hal::enable_interrupts();

            // Let the compositor settle and paint the clean root a few times
            // before the workload maps its window (mirrors FFTEST wait).
            let t0 = arch::x86_64::irq::get_ticks();
            while arch::x86_64::irq::get_ticks().wrapping_sub(t0) < 30 {
                gui::compositor::compose_if_due();
                core::hint::spin_loop();
            }

            // Pre-allocate kernel stacks for the xeyes worker thread(s).
            // xeyes itself is single-threaded but ld-musl + libX11 may
            // spawn helpers; PMM fragmentation under page-cache pre-load
            // can otherwise starve the dead-stack cache (see PR #156
            // rationale for the firefox-test pre-alloc burst).
            {
                const PRE_ALLOC_STACKS: usize = 8;
                let mut prealloc_count = 0;
                for _ in 0..PRE_ALLOC_STACKS {
                    if let Some(phys) = mm::pmm::alloc_pages(proc::KERNEL_STACK_PAGES_PUB) {
                        let base = proc::KERNEL_VIRT_OFFSET + phys;
                        proc::write_stack_canary(base);
                        sched::push_dead_stack_pub(base);
                        prealloc_count += 1;
                    }
                }
                serial_println!("[XEYES] Pre-allocated {} kernel stacks ({} KiB)",
                    prealloc_count, prealloc_count * 64);
            }

            // Pre-populate page cache for xeyes + its 5 unique deps + musl
            // libc + the X11 libs shared with the Firefox path.  Cold ATA
            // PIO is ~100 µs/sector on WSL2/KVM; even a 28 KB binary takes
            // ~7 sectors → ~1 ms, but ld-musl + libX11 (~650 KB + ~1.4 MB)
            // dominate the start-up latency.  Pre-loading here lets the
            // desktop compositor spin while disk I/O is in flight.
            serial_println!("[XEYES] Pre-populating page cache for xeyes + deps...");
            for path in &[
                "/disk/lib/ld-musl-x86_64.so.1",            // 650 KB — interpreter
                "/disk/lib/libc.musl-x86_64.so.1",          // symlink to ld-musl
                "/disk/usr/bin/xeyes",                      // 28 KB — workload
                "/disk/usr/lib/libX11.so.6",                // ~1.4 MB — X11 client
                "/disk/usr/lib/libXt.so.6",                 // ~340 KB — Xt toolkit
                "/disk/usr/lib/libXmu.so.6",                // ~ 60 KB — Xmu shape
                "/disk/usr/lib/libXi.so.6",                 // ~ 50 KB — Xi events
                "/disk/usr/lib/libXext.so.6",               // ~ 70 KB — Xext
                "/disk/usr/lib/libXrender.so.1",            // ~ 30 KB — Xrender
                "/disk/usr/lib/libX11-xcb.so.1",            // ~  5 KB — X11-xcb glue
                "/disk/usr/lib/libxcb.so.1",                // ~140 KB — xcb core
                "/disk/usr/lib/libxcb-damage.so.0",         // stub
                "/disk/usr/lib/libxcb-present.so.0",        // stub
                "/disk/usr/lib/libxcb-xfixes.so.0",         // stub
                "/disk/usr/lib/libSM.so.6",                 // ~ 40 KB — session mgmt
                "/disk/usr/lib/libICE.so.6",                // ~110 KB — ICE transport
                "/disk/usr/lib/libuuid.so.1",               // ~ 20 KB — uuidgen (libSM dep)
            ] {
                let t0 = arch::x86_64::irq::get_ticks();
                let pages = mm::cache::prepopulate_file(path);
                let dt = arch::x86_64::irq::get_ticks().wrapping_sub(t0);
                serial_println!("[XEYES] Cached {} ({} pages, {} ticks)",
                    path, pages, dt);
                gui::compositor::compose();
            }
            let (total, _dirty) = mm::cache::stats();
            serial_println!("[XEYES] Page cache: {} pages total", total);
            serial_println!("[XEYES] Pre-load complete — launching xeyes");

            // Existence probe: stat the binary before launch_process attempts
            // exec.  Avoids the launch_process error path masking a missing-
            // staging gate as a kernel ABI fault.  POSIX stat(2): success iff
            // the file is reachable — no content read, no allocator pressure.
            let stat_res = crate::vfs::stat("/disk/usr/bin/xeyes");
            serial_println!("[XEYES] Binary probe: /disk/usr/bin/xeyes -> {:?}",
                stat_res.as_ref().map(|s| s.size).map_err(|e| *e));

            // DISPLAY=:0 wires xeyes to the kernel Xastryx instance bound at
            // /tmp/.X11-unix/X0 (see kernel/src/x11/mod.rs init()).  No
            // XAUTHORITY: Xastryx accepts kernel-pid (PID 0) and any peer
            // without auth (a non-issue for the demo soak).
            //
            // We don't pass any --display argument: libXt's XtAppInitialize
            // falls back to the DISPLAY env var, which the kernel launch
            // path's terminal::launch_process plumbs through.
            const CMDLINE: &str = "/disk/usr/bin/xeyes";
            serial_println!("[XEYES] Launching {} ...", CMDLINE);
            gui::terminal::launch_process(CMDLINE);
            serial_println!("[XEYES] launch_process returned");

            // Soak loop: same shape as FFTEST but shorter budget (xeyes is
            // tiny — if it isn't drawing within ~30 s something is wrong).
            let t_launch = arch::x86_64::irq::get_ticks();
            serial_println!("[XEYES] t_launch={}", t_launch);
            let mut last_log_tick: u64 = 0;
            let mut xeyes_exited = false;
            // Synthetic mouse-motion injection state.  xeyes enters poll(2)
            // after processing the initial Expose — it redraws only on
            // MotionNotify.  We inject a synthetic MotionNotify at the
            // centre of the xeyes window (75, 50) once the process has had
            // time to settle (~200 ticks ≈ 2 s), and then repeat every
            // 500 ticks to keep the pupils moving.  Per X11 protocol §5,
            // PointerMotion events carry root-space coordinates; xeyes
            // translates them via the window origin reported in ConfigureNotify.
            let mut next_motion_inject: u64 = 200;
            loop {
                // Service all kernel subsystems that xeyes depends on.
                // Without these calls the BSP sits in hlt while xeyes's X11
                // requests queue up unserviced in the kernel FD buffer, and
                // the compositor never fires.  Mirrors the FFTEST soak loop
                // (main.rs line ~815); must be present in every kernel-BSP
                // idle loop that runs concurrent with a GUI workload.
                gui::input::pump_input();
                crate::net::poll();
                crate::x11::poll();
                crate::gui::terminal::poll_output();
                // Rate-gated, damage-driven compositor (≈50 Hz cap, skips when
                // nothing changed) — avoids the spin-rate framebuffer-MMIO blit
                // storm that, on a single vCPU under KVM, turns this loop into a
                // VM-exit-bound spin.  See gui/compositor.rs::compose_if_due.
                gui::compositor::compose_if_due();

                let now = arch::x86_64::irq::get_ticks();
                let elapsed = now.wrapping_sub(t_launch);

                // Inject a synthetic MotionNotify to wake xeyes from poll(2)
                // and trigger pupil redraw.  The pointer is placed at the
                // centre of the default xeyes window (75, 50 in root space).
                // inject_mouse_event() delivers the event to the focused window
                // if it has PointerMotionMask in its event_mask.
                if elapsed >= next_motion_inject {
                    next_motion_inject = elapsed + 500;
                    crate::x11::inject_mouse_event(75, 50, 0, 0);
                }

                if elapsed / 1000 != last_log_tick / 1000 {
                    last_log_tick = elapsed;
                    let sc = crate::syscall::syscall_count();
                    let pf = crate::perf::page_faults();
                    match crate::proc::THREAD_TABLE.try_lock() {
                        Some(threads) => {
                            let total = threads.len();
                            serial_println!("[XEYES] tick={} sc={} pf={} total_th={}",
                                elapsed, sc, pf, total);
                        }
                        None => {
                            serial_println!("[XEYES] tick={} sc={} pf={} THREAD_TABLE busy",
                                elapsed, sc, pf);
                        }
                    }
                }

                // xeyes is a draw-and-poll event loop — under the demo soak we
                // keep compositing until the bounded budget below so a wedged
                // process can't pin the CI watchdog.
                // Note whether xeyes has terminated, but do NOT break: keep the
                // BSP composing so the eyes the client painted into its window
                // remain on screen and a QMP screendump can capture them.  The
                // window's `pixels` (and thus the composited frame) persist after
                // the client exits because the X resources are reaped lazily.
                if elapsed > 60 && !xeyes_exited && !crate::gui::terminal::is_firefox_running() {
                    serial_println!("[XEYES] xeyes exited after {} ticks (exec_pid={} exit={:?}) — continuing to composite",
                        elapsed, crate::gui::terminal::exec_pid(),
                        crate::gui::terminal::exec_exit_status());
                    xeyes_exited = true;
                }

                // Bounded soak so a wedged process can't pin the CI watchdog.
                // 4000 ticks (~40 s) is ample for the screendump after the eyes
                // are painted; the post-exit window keeps compositing until then.
                if elapsed >= 4000 {
                    serial_println!("[XEYES] Soak budget reached at {} ticks", elapsed);
                    break;
                }

                // Busy-spin (no `hlt`) — mirrors the firefox-test soak loop.
                // Under KVM the BSP's LAPIC timer is not reliably re-delivered
                // after a `hlt` (the compositor-tick wakeup is lost), so an
                // `hlt` here parks CPU0 indefinitely: compose() then stops and
                // the screen freezes on a stale blank frame while xeyes sits in
                // poll(2).  Yielding to the scheduler keeps cooperative work
                // moving without surrendering the CPU to the unreliable timer
                // wake.  See gui/compositor.rs (COMPOSITOR_TICK_DUE) and the
                // identical firefox-test loop tail.
                crate::sched::yield_cpu();
                core::hint::spin_loop();
            }

            serial_println!("[XEYES] xeyes_exited={}", xeyes_exited);
            serial_println!("[XEYES] DONE");

            // Pause briefly for QMP screendump, then exit (mirrors FFTEST).
            let t_done = arch::x86_64::irq::get_ticks();
            while arch::x86_64::irq::get_ticks().wrapping_sub(t_done) < 100 {
                core::hint::spin_loop();
            }
            unsafe {
                core::arch::asm!(
                    "out dx, eax",
                    in("dx")  0xf4_u16,
                    in("eax") 0_u32,
                    options(nomem, nostack)
                );
            }
            loop { unsafe { core::arch::asm!("hlt"); } }
        }

        // ── busybox-test / wget-test CLI demo runner (PIVOT-B, 2026-05-23) ──
        // Headless: no X11, no compositor, no Xastryx — just spawn
        // /disk/bin/busybox under various applets and capture stdout.
        // See kernel/src/busybox_demo.rs for the applet battery.
        //
        // Mutually exclusive with the other *-test cargo features (all
        // share the BSP idle slot).  Cargo feature combinations are
        // enforced at compile time via the cfg gates above.
        #[cfg(all(not(feature = "gui-test"),
                  not(feature = "xeyes-test"),
                  not(feature = "firefox-test-core"),
                  not(feature = "httpd-test"),
                  not(feature = "sshd-test"),
                  not(feature = "tls-test"),
                  not(feature = "oracle-test"),
                  not(feature = "oracle-daemon-test"),
                  not(feature = "pivot-e-test"),
                  not(feature = "pivot-e-tui-test"),
                  not(feature = "pivot-e-git-test"),
                  any(feature = "busybox-test", feature = "wget-test")))]
        {
            hal::enable_interrupts();
            if !sched::is_active() {
                sched::enable();
            }

            // Let the scheduler stabilise — same brief settle the xeyes /
            // firefox-test paths use before the first launch_process call.
            let t0 = arch::x86_64::irq::get_ticks();
            while arch::x86_64::irq::get_ticks().wrapping_sub(t0) < 30 {
                core::hint::spin_loop();
            }

            #[cfg(feature = "busybox-test")]
            busybox_demo::run_busybox_demo();

            #[cfg(feature = "wget-test")]
            busybox_demo::run_wget_demo();

            serial_println!("[BBDEMO] DONE");

            // Brief pause then exit QEMU via the isa-debug-exit port,
            // mirroring the xeyes-test / firefox-test exit shape.
            let t_done = arch::x86_64::irq::get_ticks();
            while arch::x86_64::irq::get_ticks().wrapping_sub(t_done) < 100 {
                core::hint::spin_loop();
            }
            unsafe {
                core::arch::asm!(
                    "out dx, eax",
                    in("dx")  0xf4_u16,
                    in("eax") 0_u32,
                    options(nomem, nostack)
                );
            }
            loop { unsafe { core::arch::asm!("hlt"); } }
        }

        // ── httpd-test: kernel-as-HTTP-server demo (PIVOT-C, 2026-05-23) ──
        // Headless: no X11, no compositor, no userspace processes — just
        // bind a TCP listener on port 8080 and answer inbound HTTP/1.1
        // GETs with a static HTML body served from the kernel-managed
        // in-RAM tmpfs.  See kernel/src/httpd_demo.rs for the responder.
        //
        // Mutually exclusive with the other *-test cargo features at the
        // cfg-gate level (all share the BSP idle slot).  Networking
        // (net::init) and TCP (tcp::tcp_timer_tick via net::poll()) are
        // already initialised by the earlier `net::init()` call in this
        // function; we just open a listener here and run the demo loop.
        #[cfg(all(not(feature = "gui-test"),
                  not(feature = "xeyes-test"),
                  not(feature = "firefox-test-core"),
                  not(feature = "busybox-test"),
                  not(feature = "wget-test"),
                  not(feature = "sshd-test"),
                  not(feature = "tls-test"),
                  not(feature = "oracle-test"),
                  not(feature = "oracle-daemon-test"),
                  not(feature = "pivot-e-test"),
                  not(feature = "pivot-e-tui-test"),
                  not(feature = "pivot-e-git-test"),
                  feature = "httpd-test"))]
        {
            hal::enable_interrupts();
            if !sched::is_active() {
                sched::enable();
            }
            // Brief scheduler settle (matches busybox-test / xeyes-test
            // patterns above).
            let t0 = arch::x86_64::irq::get_ticks();
            while arch::x86_64::irq::get_ticks().wrapping_sub(t0) < 30 {
                core::hint::spin_loop();
            }

            httpd_demo::run_httpd_demo();

            serial_println!("[HTTPD] DONE");

            // Brief pause then exit QEMU via the isa-debug-exit port.
            let t_done = arch::x86_64::irq::get_ticks();
            while arch::x86_64::irq::get_ticks().wrapping_sub(t_done) < 100 {
                core::hint::spin_loop();
            }
            unsafe {
                core::arch::asm!(
                    "out dx, eax",
                    in("dx")  0xf4_u16,
                    in("eax") 0_u32,
                    options(nomem, nostack)
                );
            }
            loop { unsafe { core::arch::asm!("hlt"); } }
        }

        // ── sshd-test: dropbear SSH-service userspace demo (PIVOT-D, 2026-05-23) ──
        #[cfg(all(not(feature = "gui-test"),
                  not(feature = "xeyes-test"),
                  not(feature = "firefox-test-core"),
                  not(feature = "busybox-test"),
                  not(feature = "wget-test"),
                  not(feature = "httpd-test"),
                  not(feature = "tls-test"),
                  not(feature = "oracle-test"),
                  not(feature = "oracle-daemon-test"),
                  not(feature = "pivot-e-test"),
                  not(feature = "pivot-e-tui-test"),
                  not(feature = "pivot-e-git-test"),
                  feature = "sshd-test"))]
        {
            hal::enable_interrupts();
            if !sched::is_active() {
                sched::enable();
            }
            let t0 = arch::x86_64::irq::get_ticks();
            while arch::x86_64::irq::get_ticks().wrapping_sub(t0) < 30 {
                core::hint::spin_loop();
            }

            sshd_demo::run_sshd_demo();

            serial_println!("[SSHD] DONE");

            let t_done = arch::x86_64::irq::get_ticks();
            while arch::x86_64::irq::get_ticks().wrapping_sub(t_done) < 100 {
                core::hint::spin_loop();
            }
            unsafe {
                core::arch::asm!(
                    "out dx, eax",
                    in("dx")  0xf4_u16,
                    in("eax") 0_u32,
                    options(nomem, nostack)
                );
            }
            loop { unsafe { core::arch::asm!("hlt"); } }
        }

        // ── tls-test: TLS userspace handshake demo (PIVOT-I1a, 2026-05-23) ──
        #[cfg(all(not(feature = "gui-test"),
                  not(feature = "xeyes-test"),
                  not(feature = "firefox-test-core"),
                  not(feature = "busybox-test"),
                  not(feature = "wget-test"),
                  not(feature = "httpd-test"),
                  not(feature = "sshd-test"),
                  not(feature = "oracle-test"),
                  not(feature = "oracle-daemon-test"),
                  not(feature = "pivot-e-test"),
                  not(feature = "pivot-e-tui-test"),
                  not(feature = "pivot-e-git-test"),
                  feature = "tls-test"))]
        {
            hal::enable_interrupts();
            if !sched::is_active() {
                sched::enable();
            }
            let t0 = arch::x86_64::irq::get_ticks();
            while arch::x86_64::irq::get_ticks().wrapping_sub(t0) < 30 {
                core::hint::spin_loop();
            }

            tls_demo::run_tls_demo();

            serial_println!("[TLSDEMO] DONE");

            let t_done = arch::x86_64::irq::get_ticks();
            while arch::x86_64::irq::get_ticks().wrapping_sub(t_done) < 100 {
                core::hint::spin_loop();
            }
            unsafe {
                core::arch::asm!(
                    "out dx, eax",
                    in("dx")  0xf4_u16,
                    in("eax") 0_u32,
                    options(nomem, nostack)
                );
            }
            loop { unsafe { core::arch::asm!("hlt"); } }
        }

        // ── oracle-test: oracle endpoint agent first-boot demo (PIVOT-I2, 2026-05-23) ──
        #[cfg(all(not(feature = "gui-test"),
                  not(feature = "xeyes-test"),
                  not(feature = "firefox-test-core"),
                  not(feature = "busybox-test"),
                  not(feature = "wget-test"),
                  not(feature = "httpd-test"),
                  not(feature = "sshd-test"),
                  not(feature = "tls-test"),
                  not(feature = "oracle-daemon-test"),
                  not(feature = "pivot-e-test"),
                  not(feature = "pivot-e-tui-test"),
                  not(feature = "pivot-e-git-test"),
                  feature = "oracle-test"))]
        {
            hal::enable_interrupts();
            if !sched::is_active() {
                sched::enable();
            }
            let t0 = arch::x86_64::irq::get_ticks();
            while arch::x86_64::irq::get_ticks().wrapping_sub(t0) < 30 {
                core::hint::spin_loop();
            }

            oracle_demo::run_oracle_demo();

            serial_println!("[ORACLE] DONE");

            let t_done = arch::x86_64::irq::get_ticks();
            while arch::x86_64::irq::get_ticks().wrapping_sub(t_done) < 100 {
                core::hint::spin_loop();
            }
            unsafe {
                core::arch::asm!(
                    "out dx, eax",
                    in("dx")  0xf4_u16,
                    in("eax") 0_u32,
                    options(nomem, nostack)
                );
            }
            loop { unsafe { core::arch::asm!("hlt"); } }
        }

        // ── oracle-daemon-test: oracle daemon-mode + host stub Conflux ──
        // PIVOT-I2 Phase D, 2026-05-23.  Mirrors the oracle-test block above
        // but launches `run_oracle_daemon()` (no --once) and overrides the
        // sync URL to the host stub responder via env-vars.  See
        // `kernel/src/oracle_demo.rs::run_oracle_daemon` for the full
        // contract and `scripts/oracle-stub-conflux.py` for the host side.
        #[cfg(all(not(feature = "gui-test"),
                  not(feature = "xeyes-test"),
                  not(feature = "firefox-test-core"),
                  not(feature = "busybox-test"),
                  not(feature = "wget-test"),
                  not(feature = "httpd-test"),
                  not(feature = "sshd-test"),
                  not(feature = "tls-test"),
                  not(feature = "oracle-test"),
                  not(feature = "pivot-e-test"),
                  not(feature = "pivot-e-tui-test"),
                  not(feature = "pivot-e-git-test"),
                  feature = "oracle-daemon-test"))]
        {
            hal::enable_interrupts();
            if !sched::is_active() {
                sched::enable();
            }
            let t0 = arch::x86_64::irq::get_ticks();
            while arch::x86_64::irq::get_ticks().wrapping_sub(t0) < 30 {
                core::hint::spin_loop();
            }

            oracle_demo::run_oracle_daemon();

            serial_println!("[ORACLED] DONE");

            let t_done = arch::x86_64::irq::get_ticks();
            while arch::x86_64::irq::get_ticks().wrapping_sub(t_done) < 100 {
                core::hint::spin_loop();
            }
            unsafe {
                core::arch::asm!(
                    "out dx, eax",
                    in("dx")  0xf4_u16,
                    in("eax") 0_u32,
                    options(nomem, nostack)
                );
            }
            loop { unsafe { core::arch::asm!("hlt"); } }
        }

        // ── pivot-e-test: Tier A + Tier B core utilities (PIVOT-E, 2026-05-24) ──
        // Headless: no X11, no Xastryx, no compositor.  Runs the Tier A
        // busybox-static applet battery (grep/sed/awk/find/etc.) followed
        // by Tier B standalone musl-PIE binaries (curl/jq/tar) — each is
        // its own ELF load with the kernel resolving PT_INTERP -> ld-musl
        // and the full DT_NEEDED closure.  See kernel/src/pivot_e_demo.rs
        // for the applet/binary batteries and docs/PIVOT_E_2026-05-24.md
        // for the strategic context.
        //
        // Mutually exclusive with the other *-test cargo features at the
        // cfg-gate level (all share the BSP idle slot).
        #[cfg(all(not(feature = "gui-test"),
                  not(feature = "xeyes-test"),
                  not(feature = "firefox-test-core"),
                  not(feature = "busybox-test"),
                  not(feature = "wget-test"),
                  not(feature = "httpd-test"),
                  not(feature = "sshd-test"),
                  not(feature = "tls-test"),
                  not(feature = "oracle-test"),
                  not(feature = "oracle-daemon-test"),
                  feature = "pivot-e-test"))]
        {
            hal::enable_interrupts();
            if !sched::is_active() {
                sched::enable();
            }
            // Scheduler settle — same pattern as busybox-test/oracle-test.
            let t0 = arch::x86_64::irq::get_ticks();
            while arch::x86_64::irq::get_ticks().wrapping_sub(t0) < 30 {
                core::hint::spin_loop();
            }

            pivot_e_demo::run_pivot_e_demo();

            serial_println!("[PIVOT-E] DONE");

            let t_done = arch::x86_64::irq::get_ticks();
            while arch::x86_64::irq::get_ticks().wrapping_sub(t_done) < 100 {
                core::hint::spin_loop();
            }
            unsafe {
                core::arch::asm!(
                    "out dx, eax",
                    in("dx")  0xf4_u16,
                    in("eax") 0_u32,
                    options(nomem, nostack)
                );
            }
            loop { unsafe { core::arch::asm!("hlt"); } }
        }

        // ── pivot-e-tui-test: Tier C TUI utilities (PIVOT-E, 2026-05-24) ─────
        // Headless: no X11, no Xastryx, no compositor.  Loads each of
        // nano/vim/htop/tmux through the PR #450 per-pair PTY substrate +
        // libncursesw DT_NEEDED closure and verifies a clean version-banner
        // exit.  See kernel/src/pivot_e_tui_demo.rs for the battery and
        // docs/PIVOT_E_TIER_C_2026-05-24.md for the strategic context.
        //
        // Mutually exclusive with the other *-test cargo features at the
        // cfg-gate level (all share the BSP idle slot).
        #[cfg(all(not(feature = "gui-test"),
                  not(feature = "xeyes-test"),
                  not(feature = "firefox-test-core"),
                  not(feature = "busybox-test"),
                  not(feature = "wget-test"),
                  not(feature = "httpd-test"),
                  not(feature = "sshd-test"),
                  not(feature = "tls-test"),
                  not(feature = "oracle-test"),
                  not(feature = "oracle-daemon-test"),
                  not(feature = "pivot-e-test"),
                  not(feature = "pivot-e-git-test"),
                  feature = "pivot-e-tui-test"))]
        {
            hal::enable_interrupts();
            if !sched::is_active() {
                sched::enable();
            }
            // Scheduler settle — same pattern as pivot-e-test.
            let t0 = arch::x86_64::irq::get_ticks();
            while arch::x86_64::irq::get_ticks().wrapping_sub(t0) < 30 {
                core::hint::spin_loop();
            }

            pivot_e_tui_demo::run_pivot_e_tui_demo();

            serial_println!("[PIVOT-E-TUI] DONE");

            let t_done = arch::x86_64::irq::get_ticks();
            while arch::x86_64::irq::get_ticks().wrapping_sub(t_done) < 100 {
                core::hint::spin_loop();
            }
            unsafe {
                core::arch::asm!(
                    "out dx, eax",
                    in("dx")  0xf4_u16,
                    in("eax") 0_u32,
                    options(nomem, nostack)
                );
            }
            loop { unsafe { core::arch::asm!("hlt"); } }
        }

        // ── pivot-e-git-test: Tier D git (PIVOT-E, 2026-05-24) ───────────────
        // Headless: no X11, no Xastryx, no compositor.  Stages git via
        // install-pivot-e-git.sh + verifies the local init/add/commit/log/
        // cat-file round-trip.  See kernel/src/pivot_e_git_demo.rs for the
        // step battery and docs/PIVOT_E_TIER_D_2026-05-24.md for the
        // strategic context (the FINAL canonical Linux CLI utility on
        // the PIVOT-E queue).
        //
        // Mutually exclusive with the other *-test cargo features at the
        // cfg-gate level (all share the BSP idle slot).
        #[cfg(all(not(feature = "gui-test"),
                  not(feature = "xeyes-test"),
                  not(feature = "firefox-test-core"),
                  not(feature = "busybox-test"),
                  not(feature = "wget-test"),
                  not(feature = "httpd-test"),
                  not(feature = "sshd-test"),
                  not(feature = "tls-test"),
                  not(feature = "oracle-test"),
                  not(feature = "oracle-daemon-test"),
                  not(feature = "pivot-e-test"),
                  not(feature = "pivot-e-tui-test"),
                  feature = "pivot-e-git-test"))]
        {
            hal::enable_interrupts();
            if !sched::is_active() {
                sched::enable();
            }
            // Scheduler settle — same pattern as pivot-e-test.
            let t0 = arch::x86_64::irq::get_ticks();
            while arch::x86_64::irq::get_ticks().wrapping_sub(t0) < 30 {
                core::hint::spin_loop();
            }

            pivot_e_git_demo::run_pivot_e_git_demo();

            serial_println!("[PIVOT-E-GIT] DONE");

            let t_done = arch::x86_64::irq::get_ticks();
            while arch::x86_64::irq::get_ticks().wrapping_sub(t_done) < 100 {
                core::hint::spin_loop();
            }
            unsafe {
                core::arch::asm!(
                    "out dx, eax",
                    in("dx")  0xf4_u16,
                    in("eax") 0_u32,
                    options(nomem, nostack)
                );
            }
            loop { unsafe { core::arch::asm!("hlt"); } }
        }

        // ── X11 visual test: create a colored window and hold it on screen ──
        // Activated by firefox-test mode — shows an X11 window before Firefox.
        #[cfg(all(not(feature = "gui-test"),
                  not(feature = "xeyes-test"),
                  not(feature = "busybox-test"),
                  not(feature = "wget-test"),
                  not(feature = "httpd-test"),
                  not(feature = "sshd-test"),
                  not(feature = "tls-test"),
                  not(feature = "oracle-test"),
                  not(feature = "oracle-daemon-test"),
                  not(feature = "pivot-e-test"),
                  not(feature = "pivot-e-tui-test"),
                  not(feature = "pivot-e-git-test"),
                  feature = "firefox-test-core"))]
        {
            serial_println!("[FFTEST] Firefox-test mode starting...");
            x11::init();
            serial_println!("[FFTEST] X11 server ready");

            // ── QGA daemon (Phase QGA-2) ────────────────────────────────
            // Spawn the native userspace QEMU Guest Agent daemon BEFORE
            // Firefox so the host can extract /tmp/out.png via the QGA
            // socket once the headless screenshot lands.  See
            // userspace/qga/ for the daemon source.
            //
            // The daemon exits cleanly when the kernel was built without
            // a discoverable virtio-serial-pci device (open /dev/vport0p0
            // returns -ENODEV), so this call is safe even when the harness
            // forgets to add `--features qga` on the host CLI.
            #[cfg(feature = "qga")]
            {
                serial_println!("[FFTEST] Spawning QGA daemon (Phase QGA-2)...");
                match proc::usermode::create_aether_process(
                    "qga",
                    &proc::qga_elf::QGA_ELF,
                ) {
                    Ok(pid) => serial_println!("[FFTEST] QGA daemon launched as PID {}", pid),
                    Err(e) => serial_println!("[FFTEST] QGA daemon spawn failed: {:?}", e),
                }
            }

            // Create a visible X11 test window BEFORE Firefox launches.
            // DECLUTTER (GUI mode): skip this synthetic cyan probe window when
            // running windowed Firefox (astryx.ff_gui=1).  The probe is a
            // kernel-owned 300x200 test client that would otherwise sit on the
            // compositor root and be mistaken for — or obscure — the real
            // Firefox toplevel.  Mirrors the xeyes-test declutter at the top of
            // this file: in GUI mode the only visible client must be the app
            // under observation.  Headless mode keeps the probe (it is never
            // composited to the framebuffer there) so existing demos are intact.
            if !boot_config::ff_gui_mode() {
                serial_println!("[X11-VIS] Creating X11 visual test window...");
                use crate::net::unix;
                // Kernel-owned X11 test connection — see unix(7) SO_PEERCRED.
                let kernel_creds = unix::PeerCreds { pid: 0, uid: 0, gid: 0 };
                let cfd = unix::create(unix::SockKind::Stream, kernel_creds);
                if cfd != u64::MAX
                    && unix::connect(cfd, b"/tmp/.X11-unix/X0\0", kernel_creds) >= 0
                {
                    // X11 connection setup
                    let hello: [u8; 12] = [0x6C, 0, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0];
                    unix::write(cfd, &hello);
                    x11::poll();
                    let mut buf = [0u8; 256];
                    unix::read(cfd, &mut buf);

                    // CreateWindow: 200×150 at (100,100), bright cyan background 0x00A0C0
                    let mut cw = [0u8; 40];
                    cw[0] = 1; // CreateWindow
                    cw[2] = 10; cw[3] = 0; // length=10 words
                    // wid = 0x700001
                    cw[4] = 0x01; cw[5] = 0x00; cw[6] = 0x70; cw[7] = 0x00;
                    // parent = root (1)
                    cw[8] = 0x01; cw[9] = 0x00; cw[10] = 0x00; cw[11] = 0x00;
                    // x=100, y=100
                    cw[12] = 100; cw[13] = 0; cw[14] = 100; cw[15] = 0;
                    // w=300, h=200
                    cw[16] = 0x2C; cw[17] = 0x01; // 300
                    cw[18] = 0xC8; cw[19] = 0x00; // 200
                    // border=0, class=1
                    cw[22] = 1; cw[23] = 0;
                    // visual = 32
                    cw[24] = 32; cw[25] = 0;
                    // vmask = CW_BACK_PIXEL(0x02)
                    cw[28] = 0x02;
                    // bg_pixel = 0x00A0C0 (bright teal/cyan)
                    cw[32] = 0xC0; cw[33] = 0xA0; cw[34] = 0x00; cw[35] = 0x00;
                    unix::write(cfd, &cw);
                    x11::poll();

                    // MapWindow
                    let map: [u8; 8] = [8, 0, 2, 0, 0x01, 0x00, 0x70, 0x00];
                    unix::write(cfd, &map);
                    x11::poll();

                    serial_println!("[X11-VIS] Created 300x200 window at (100,100) with cyan bg");

                    // DON'T close the connection — keep the window alive
                    // It will persist until Firefox test ends
                }
            }
            // DECLUTTER (GUI mode): in windowed Firefox mode do NOT spawn the
            // Orbit Shell taskbar + the five demo windows (File Explorer,
            // Terminal, Settings, Text Editor, Calculator).  They would cover
            // the compositor root and hide the real Firefox toplevel we want to
            // observe.  Headless mode still launches the desktop so the existing
            // screenshot demos are unchanged.
            if !boot_config::ff_gui_mode() {
                gui::desktop::launch_desktop();
            }
            hal::enable_interrupts();

            // Wait 30 ticks for the desktop to settle before launching Firefox.
            // Use spin-wait (not hlt) — LAPIC timer delivery after MMIO exits is unreliable.
            let t0 = arch::x86_64::irq::get_ticks();
            while arch::x86_64::irq::get_ticks().wrapping_sub(t0) < 30 {
                gui::compositor::compose_if_due();
                core::hint::spin_loop();
            }

            // Pre-load key files into the VFS read cache BEFORE launching Firefox.
            // ATA PIO on WSL2/KVM is ~100µs per sector (nested virt exit), making
            // the 2.7MB firefox-bin + 300KB ld-linux take 5+ minutes cold. By pre-loading
            // here, the desktop compositor can spin while we wait, and the actual
            // Firefox exec is instant (cache hit).
            // Pre-allocate kernel stacks BEFORE filling the page cache.
            // The page cache will fragment the PMM bitmap, making contiguous
            // 16-page (64KB) kernel stack allocations fail. By pre-allocating
            // stacks now, they're available from the dead-stack cache later.
            {
                const PRE_ALLOC_STACKS: usize = 32;
                let mut prealloc_count = 0;
                for _ in 0..PRE_ALLOC_STACKS {
                    if let Some(phys) = mm::pmm::alloc_pages(proc::KERNEL_STACK_PAGES_PUB) {
                        let base = proc::KERNEL_VIRT_OFFSET + phys;
                        proc::write_stack_canary(base);
                        sched::push_dead_stack_pub(base);
                        prealloc_count += 1;
                    }
                }
                serial_println!("[FFTEST] Pre-allocated {} kernel stacks ({} KiB)",
                    prealloc_count, prealloc_count * 64);
            }

            // Pre-populate the PAGE CACHE for key Firefox files.
            // This reads every 4KB page from disk into PMM-allocated pages
            // and inserts them into the global page cache.  When ld-linux
            // later mmap()s these files, demand-paging hits the cache
            // (instant) instead of reading from disk (5+ minutes on WSL2/KVM).
            serial_println!("[FFTEST] Pre-populating page cache from disk (slow ATA PIO)...");
            // We list both glibc and musl interpreter / libc paths plus all
            // possible libxul.so locations.  Whichever variant is staged on
            // the data disk resolves; the others return 0 pages benignly
            // (prepopulate_file → resolve_path Err → 0).
            //
            // libxul.so location by variant + package:
            //   - glibc:                /opt/firefox/libxul.so
            //                             (kernel-internal staging path)
            //   - musl + firefox-esr:   /usr/lib/firefox-esr/libxul.so
            //                             (DT_RUNPATH for Alpine 115.x ESR;
            //                              ELF gABI §5.4)
            //   - musl + firefox-132:   /usr/lib/firefox/libxul.so
            //                             (DT_RUNPATH for Alpine 132.x current)
            // /opt/firefox/firefox-bin is mirrored for both musl variants so
            // the kernel launch path stays stable; only the runpath tree changes.
            for path in &[
                "/disk/lib64/ld-linux-x86-64.so.2",         // glibc — 236 KB
                "/disk/lib/ld-musl-x86_64.so.1",            // musl  — 650 KB
                "/disk/opt/firefox/firefox-bin",            // 671 KB — ~3s
                "/disk/lib/x86_64-linux-gnu/libc.so.6",     // glibc — 2.0 MB
                "/disk/lib/libc.musl-x86_64.so.1",          // musl  — symlink to ld-musl
                "/disk/opt/firefox/libxul.so",              // 157 MB — glibc variant
                "/disk/usr/lib/firefox-esr/libxul.so",      // 130 MB — musl variant (firefox-esr 115.x)
                "/disk/usr/lib/firefox/libxul.so",          // 130 MB — musl variant (firefox 132.x)

                // ── Firefox start-up shared-library closure ──────────────
                // After libxul, ld-musl demand-pages the REST of Firefox's
                // DSO closure as the browser initialises XPCOM, the GTK
                // widget toolkit, PSM/crypto and the GPU-feature probe.
                // Without pre-loading, each object is faulted in piecemeal —
                // thousands of single-page readahead misses, every one a
                // busy-polled virtio round-trip (no MSI-X) — adding seconds
                // before the first window maps.  Pre-loading them here turns
                // that scatter into one sequential precache burst.
                //
                // Each entry is a SONAME symlink that resolves to the
                // versioned object on the ext2 data disk; an absent path
                // returns 0 pages benignly (prepopulate_file -> resolve Err),
                // so the list is safe to ship for both the firefox-esr (115.x)
                // and firefox (132.x) staging variants.  The bulk read is
                // bounded by prepopulate_file's PMM low-water guard, so a
                // tight-memory boot sheds the TAIL of this list rather than
                // starving the kernel — hence the ordering: most load-bearing
                // objects first, the largest/most-optional last.
                //
                // GTK3 widget toolkit + GLib object/IO core
                "/disk/usr/lib/libgtk-3.so.0",              // 8.1 MB
                "/disk/usr/lib/libgdk-3.so.0",              // 938 KB
                "/disk/usr/lib/libgio-2.0.so.0",            // 1.9 MB
                "/disk/usr/lib/libglib-2.0.so.0",           // 1.3 MB
                "/disk/usr/lib/libgobject-2.0.so.0",        // 378 KB
                // ICU (Unicode/intl tables, pulled in by XPCOM init)
                "/disk/usr/lib/libicui18n.so.74",           // 2.6 MB
                "/disk/usr/lib/libicuuc.so.74",             // 1.6 MB
                // NSS / NSPR (PSM crypto + TLS handshake init)
                "/disk/usr/lib/libnss3.so",                 // 1.2 MB
                "/disk/usr/lib/libnspr4.so",                // 236 KB
                "/disk/usr/lib/libssl3.so",                 // 406 KB
                "/disk/usr/lib/libsmime3.so",               // 166 KB
                "/disk/usr/lib/libnssutil3.so",             // 174 KB
                "/disk/usr/lib/libsoftokn3.so",             // 337 KB
                "/disk/usr/lib/libfreeblpriv3.so",          // 914 KB
                // C++ runtime + compression/parse base libs
                "/disk/usr/lib/libstdc++.so.6",             // 2.6 MB
                "/disk/usr/lib/libgcc_s.so.1",              // 138 KB
                "/disk/lib/libz.so.1",                      // 102 KB
                "/disk/usr/lib/libexpat.so.1",              // 134 KB
                "/disk/usr/lib/libbrotlidec.so.1",          // 54 KB
                // 2D text/graphics: cairo, pango, harfbuzz, freetype,
                // fontconfig, pixman, pixbuf, png
                "/disk/usr/lib/libcairo.so.2",              // 935 KB
                "/disk/usr/lib/libpango-1.0.so.0",          // 335 KB
                "/disk/usr/lib/libpangocairo-1.0.so.0",     // 54 KB
                "/disk/usr/lib/libpangoft2-1.0.so.0",       // 82 KB
                "/disk/usr/lib/libharfbuzz.so.0",           // 1.1 MB
                "/disk/usr/lib/libfreetype.so.6",           // 650 KB
                "/disk/usr/lib/libfontconfig.so.1",         // 250 KB
                "/disk/usr/lib/libpixman-1.so.0",           // 566 KB
                "/disk/usr/lib/libgdk_pixbuf-2.0.so.0",     // 150 KB
                "/disk/usr/lib/libpng16.so.16",             // 182 KB
                "/disk/usr/lib/libgraphite2.so.3",          // 122 KB
                // Mozilla support DSOs (dependentlibs.list closure)
                "/disk/usr/lib/firefox-esr/libmozsqlite3.so",       // 1.3 MB
                "/disk/usr/lib/firefox-esr/libmozsandbox.so",       // 162 KB
                "/disk/usr/lib/firefox-esr/liblgpllibs.so",         // 36 KB
                "/disk/usr/lib/firefox-esr/libipcclientcerts.so",   // 375 KB
                // Mesa GL client + dispatch (glxtest GPU-feature probe)
                "/disk/usr/lib/libGL.so.1",                 // 614 KB
                "/disk/usr/lib/libglapi.so.0",              // 226 KB
                "/disk/usr/lib/libEGL.so.1",                // 275 KB
                // Mesa software rasteriser (llvmpipe/gallium) — the largest
                // single object; demand-faulted by the glxtest probe and the
                // GL compositor path.  Listed LAST so the PMM low-water guard
                // sheds it first on a tight-memory boot.  All three driver
                // SONAMEs (libgallium_dri/swrast_dri/kms_swrast_dri) are
                // symlinks to this one inode, so caching it covers them all.
                "/disk/usr/lib/xorg/modules/dri/libgallium_dri.so", // 34 MB
            ] {
                let t0 = arch::x86_64::irq::get_ticks();
                let pages = mm::cache::prepopulate_file(path);
                let dt = arch::x86_64::irq::get_ticks().wrapping_sub(t0);
                serial_println!("[FFTEST] Cached {} ({} pages, {} ticks = ~{}s)",
                    path, pages, dt, dt / 100);
                gui::compositor::compose();
            }
            let (total, _dirty) = mm::cache::stats();
            serial_println!("[FFTEST] Page cache: {} pages total", total);
            serial_println!("[FFTEST] Pre-load complete — launching Firefox");

            // W150: write /tmp/hello.html to the VFS ramdisk so that
            // Mozilla's HeadlessShell cmdline handler can resolve the
            // file:///tmp/hello.html target passed on the command line.
            //
            // The file is staged in the FAT32 image as /disk/tmp/hello.html
            // by scripts/install-firefox.sh, but /tmp is a separate ramdisk
            // mount.  Without this write, the handler hits ENOENT and the
            // headless screenshot capture fails silently.
            //
            // See: https://firefox-source-docs.mozilla.org/widget/headless.html
            // (HeadlessShell command-line handling, --screenshot flag)
            const HELLO_HTML: &[u8] = b"<!doctype html><html><head><title>AstryxOS Headless Firefox</title></head><body style=\"background:#fff;color:#222;font:14pt sans-serif;text-align:center;margin-top:120px\"><h1>AstryxOS</h1><p>Firefox 115 ESR \xe2\x80\x94 headless screenshot demo</p></body></html>\n";
            let _ = crate::vfs::mkdir("/tmp");
            let _ = crate::vfs::create_file("/tmp/hello.html");
            match crate::vfs::write_file("/tmp/hello.html", HELLO_HTML) {
                Ok(_)  => serial_println!("[FFTEST] Wrote /tmp/hello.html ({} bytes) to VFS ramdisk", HELLO_HTML.len()),
                Err(e) => serial_println!("[FFTEST] WARNING: could not write /tmp/hello.html: {:?}", e),
            }

            // Seed the Firefox profile prefs into the VFS ramdisk.  The cmdlines
            // launch with `--profile /tmp/ff-profile`, which Firefox creates
            // fresh (empty) — so the prefs staged on the data image at
            // /opt/firefox/profile never apply, leaving telemetry, safebrowsing,
            // update, captive-portal and the GMP/OpenH264 auto-download at their
            // network-touching defaults.  Under MOZ_DISABLE_NONLOCAL_CONNECTIONS
            // (set for the in-process / no-network GUI run) the FIRST such
            // background connection is FATAL — Firefox aborts with
            //   "Non-local network connections are disabled and a connection
            //    attempt to ciscobinary.openh264.org was made"
            // (the OpenH264 GMP fetch) and crashes before painting.  Seed a
            // prefs.js that disables every background-network feature so no
            // non-local connection is ever attempted.  Ref: Firefox profile
            // user_pref(3) prefs (media.gmp-*, app.update, toolkit.telemetry,
            // browser.safebrowsing, network.captive-portal-service).
            //
            // It also pins the audio backend so that bringing up a media
            // context (HTMLMediaElement / Web Audio) does NOT initialise the
            // out-of-process AudioIPC (cubeb-remoting) path.  On a target with
            // no audio device the parent process's lazy cubeb initialisation
            // takes the sandboxed AudioIPC branch, which synchronously awaits a
            // server handshake that never completes here, parking the XPCOM
            // main-thread event queue before the GLib/GTK poll loop is reached
            // (so the browser never navigates or paints).  Two profile prefs
            // close that path off:
            //   media.cubeb.force_null_context = true  — cubeb returns a null
            //     context immediately, so neither AudioIPC nor an in-process
            //     cubeb_init() ever runs (audio is simply unavailable, which is
            //     correct: there is no device).
            //   media.cubeb.sandbox = false             — belt-and-suspenders:
            //     the in-process cubeb_init() branch instead of the AudioIPC
            //     server.  This is honoured because the content sandbox is
            //     disabled via MOZ_DISABLE_CONTENT_SANDBOX in the launch env
            //     (otherwise Firefox forces the sandboxed audio path back on).
            //   media.volume_scale = "0.0"              — silence; no playback.
            // Refs: Firefox media prefs (media.cubeb.*); content-sandbox docs
            // https://firefox-source-docs.mozilla.org/security/sandbox/ .
            //
            // Heavy real-site (multi-resource) render trims, on top of the
            // background-network and cubeb prefs above:
            //   gfx.webrender.software = true           — force the software
            //     WebRender backend (CPU rasteriser).  There is no GPU/DRM on
            //     this target; pinning SW-WebRender keeps the compositor wholly
            //     in-process and off any GL path.  Pairs with the launch env's
            //     LIBGL_ALWAYS_SOFTWARE / MOZ_ACCELERATED=0.
            //   layout.frame_rate = 0                   — "ASAP" refresh-driver
            //     mode.  A value of 0 removes the vsync-throttled cadence and
            //     drives layout/paint/composite as fast as the event loop will
            //     allow, so the content layer composites without waiting on the
            //     software-vsync timer.  Under SMP=1 the compositor would
            //     otherwise miss its vsync window when a CPU-bound thread holds
            //     the single core, leaving the content layer un-composited
            //     (chrome-only paint); ASAP makes the content frame land
            //     deterministically.  Documented as the gfx test/ASAP mode.
            //   dom.serviceWorkers.enabled = false      — no SW registration
            //     fetch/exec for sites that ship one (no compositing payoff,
            //     extra connection/JS churn under the single core).
            //   dom.ipc.processCount = 2,
            //   dom.ipc.processCount.webIsolated = 1    — cap concurrent
            //     content processes so the per-process AF_UNIX socketpair and
            //     eventfd allocations stay well under the kernel's 64-slot
            //     global caps for a multi-resource page.
            //   browser.tabs.remote.autostart = true    — keep the normal
            //     multi-process (e10s) model for the network browse path.
            //   security.sandbox.content.level = 0      — disable the content
            //     sandbox (matches MOZ_DISABLE_CONTENT_SANDBOX in the launch
            //     env) so the sandbox broker's AF_UNIX shutdown self-kill is
            //     not triggered.
            // Refs: Firefox layout.frame_rate (gfx ASAP mode) and
            // gfx.webrender.software, dom.ipc.processCount, content-sandbox
            // level prefs (firefox-source-docs.mozilla.org).
            const FF_PREFS: &[u8] = br#"user_pref("browser.shell.checkDefaultBrowser", false);
user_pref("browser.startup.page", 0);
user_pref("browser.startup.homepage_override.mstone", "ignore");
user_pref("startup.homepage_welcome_url", "");
user_pref("startup.homepage_welcome_url.additional", "");
user_pref("browser.aboutwelcome.enabled", false);
user_pref("app.update.enabled", false);
user_pref("app.update.auto", false);
user_pref("app.update.service.enabled", false);
user_pref("toolkit.telemetry.enabled", false);
user_pref("toolkit.telemetry.unified", false);
user_pref("toolkit.telemetry.server", "");
user_pref("datareporting.healthreport.service.enabled", false);
user_pref("datareporting.healthreport.uploadEnabled", false);
user_pref("datareporting.policy.dataSubmissionEnabled", false);
user_pref("browser.safebrowsing.malware.enabled", false);
user_pref("browser.safebrowsing.phishing.enabled", false);
user_pref("browser.safebrowsing.downloads.enabled", false);
user_pref("browser.safebrowsing.update.enabled", false);
user_pref("browser.safebrowsing.provider.google4.updateURL", "");
user_pref("browser.safebrowsing.provider.mozilla.updateURL", "");
user_pref("network.captive-portal-service.enabled", false);
user_pref("network.connectivity-service.enabled", false);
user_pref("network.prefetch-next", false);
user_pref("network.dns.disablePrefetch", true);
user_pref("network.dns.disablePrefetchFromHTTPS", true);
user_pref("extensions.update.enabled", false);
user_pref("extensions.update.autoUpdateDefault", false);
user_pref("extensions.getAddons.cache.enabled", false);
user_pref("extensions.systemAddon.update.enabled", false);
user_pref("extensions.blocklist.enabled", false);
user_pref("geo.enabled", false);
user_pref("browser.region.network.url", "");
user_pref("browser.region.update.enabled", false);
user_pref("app.normandy.enabled", false);
user_pref("app.normandy.api_url", "");
user_pref("app.shield.optoutstudies.enabled", false);
user_pref("services.settings.server", "");
user_pref("browser.discovery.enabled", false);
user_pref("browser.newtabpage.activity-stream.feeds.telemetry", false);
user_pref("browser.crashReports.unsubmittedCheck.enabled", false);
user_pref("breakpad.reportURL", "");
user_pref("media.gmp-manager.updateEnabled", false);
user_pref("media.gmp-manager.url", "data:text/plain,");
user_pref("media.gmp-manager.url.override", "data:text/plain,");
user_pref("media.gmp-provider.enabled", false);
user_pref("media.gmp-gmpopenh264.enabled", false);
user_pref("media.gmp-gmpopenh264.autoupdate", false);
user_pref("media.gmp.decoder.enabled", false);
user_pref("media.peerconnection.enabled", false);
user_pref("network.process.enabled", false);
user_pref("network.http.network_access_on_socket_process.enabled", false);
user_pref("media.cubeb.force_null_context", true);
user_pref("media.cubeb.sandbox", false);
user_pref("media.volume_scale", "0.0");
user_pref("gfx.webrender.software", true);
user_pref("gfx.webrender.software.opengl", false);
user_pref("layout.frame_rate", 0);
user_pref("dom.serviceWorkers.enabled", false);
user_pref("dom.ipc.processCount", 2);
user_pref("dom.ipc.processCount.webIsolated", 1);
user_pref("browser.tabs.remote.autostart", true);
user_pref("security.sandbox.content.level", 0);
"#;
            let _ = crate::vfs::mkdir("/tmp/ff-profile");
            let _ = crate::vfs::create_file("/tmp/ff-profile/prefs.js");
            match crate::vfs::write_file("/tmp/ff-profile/prefs.js", FF_PREFS) {
                Ok(_)  => serial_println!("[FFTEST] Wrote /tmp/ff-profile/prefs.js ({} bytes) — background network disabled", FF_PREFS.len()),
                Err(e) => serial_println!("[FFTEST] WARNING: could not write /tmp/ff-profile/prefs.js: {:?}", e),
            }

            // The Mozilla launcher (firefox-bin) reads its dependentlibs.list,
            // application.ini, omni.ja, defaults/, browser/, etc. via
            // readlink("/proc/self/exe") + dirname, then opens those files
            // relative to that resolved directory.  We therefore launch from
            // wherever the FULL Mozilla tree is staged.
            //
            //   musl + firefox-esr (115.x):  /disk/usr/lib/firefox-esr/firefox-bin
            //                                  (Alpine package layout for ESR;
            //                                   DT_RUNPATH target)
            //   musl + firefox     (132.x):  /disk/usr/lib/firefox/firefox-bin
            //                                  (Alpine package layout for current)
            //   glibc:                       /disk/opt/firefox/firefox-bin
            //                                  (in-tree convention; install-firefox.sh
            //                                   stages the Mozilla tarball there)
            //
            // Prefer firefox-132 → firefox-esr → glibc.  firefox-132 is
            // preferred when present because its bundled firefox-dbg lets
            // addr2line / gdb resolve C++ names natively (no Mozilla tecken
            // dependency).  All three fall through to the same --headless
            // --screenshot pipeline.
            // The target URL is a runtime option: the harness can pass
            // `astryx.ff_url=<url>` through the QEMU `opt/astryx/cmdline`
            // `fw_cfg` blob (harness flag `--ff-url`), and `boot_config` reads it
            // at launch.  When present (and validated as http/https/file per
            // RFC 3986 §3.1) it REPLACES the trailing URL token below WITHOUT a
            // rebuild; when absent, the compiled default stands.  The cmdline is
            // therefore an owned `String` rather than a `&'static str`.
            //
            // Each base ends just before the URL; the chosen base + " " + URL
            // forms the launched command line.  The `--screenshot` PATH token is
            // fixed (`/tmp/out.png`) and is registered with the VFS so the
            // close-after-write hook can emit the `[GATE] png-write` marker for
            // exactly that file.
            const CMDLINE_MUSL_132_BASE: &str = "/disk/usr/lib/firefox/firefox-bin --headless --no-remote --profile /tmp/ff-profile --new-instance --window-size 1366,8000 --screenshot /tmp/out.png";
            const CMDLINE_MUSL_ESR_BASE: &str = "/disk/usr/lib/firefox-esr/firefox-bin --headless --no-remote --profile /tmp/ff-profile --new-instance --window-size 1366,8000 --screenshot /tmp/out.png";
            const CMDLINE_GLIBC_BASE:    &str = "/disk/opt/firefox/firefox-bin --headless --no-remote --profile /tmp/ff-profile --new-instance --window-size 1366,8000 --screenshot /tmp/out.png";
            // GUI/X11 variants: NO `--headless` (so libxul calls XOpenDisplay /
            // gdk_display_open and connects to the in-kernel Xastryx server on
            // DISPLAY=:0) and NO `--screenshot` (the headless-only output flag).
            // A real top-level window is created, mapped, and painted via X11
            // PutImage into the compositor framebuffer.  Selected at runtime by
            // the `astryx.ff_gui=1` fw_cfg token (boot_config::ff_gui_mode), so
            // the same build serves both headless and GUI demos with no rebuild.
            // The --window-size is kept to a single-screen size (the SVGA
            // framebuffer is 1366×768 by default) so the window fits the display.
            const CMDLINE_MUSL_132_GUI: &str = "/disk/usr/lib/firefox/firefox-bin --no-remote --profile /tmp/ff-profile --new-instance --window-size 1280,720";
            const CMDLINE_MUSL_ESR_GUI: &str = "/disk/usr/lib/firefox-esr/firefox-bin --no-remote --profile /tmp/ff-profile --new-instance --window-size 1280,720";
            const CMDLINE_GLIBC_GUI:    &str = "/disk/opt/firefox/firefox-bin --no-remote --profile /tmp/ff-profile --new-instance --window-size 1280,720";
            // Compiled default target URL (used when no `astryx.ff_url=` override
            // is supplied via fw_cfg).  The local demo page keeps DNS/network
            // out of the default path; pass `--ff-url` for a website render.
            const DEFAULT_FF_URL: &str = "file:///tmp/hello.html";
            // Fixed screenshot output path (the token after `--screenshot`).
            const FF_SCREENSHOT_PATH: &str = "/tmp/out.png";
            // Use stat() (resolve_path + FileSystemOps::stat) for the existence
            // probe instead of read_file().  read_file() allocates a Vec sized
            // to the full file (~795 KB for firefox-bin), reads every byte, and
            // inserts into FILE_READ_CACHE; any transient failure in that
            // pipeline (short read, allocator pressure, cache lock contention)
            // reports Err here even though the file is reachable.  POSIX
            // stat(2) semantics: success iff the named file is reachable; no
            // content is read.  Emit all three probe results so future qa
            // runs can see at a glance which build was chosen.
            let musl_132_stat = crate::vfs::stat("/disk/usr/lib/firefox/firefox-bin");
            let musl_esr_stat = crate::vfs::stat("/disk/usr/lib/firefox-esr/firefox-bin");
            let glibc_stat    = crate::vfs::stat("/disk/opt/firefox/firefox-bin");
            serial_println!(
                "[FFTEST] FF binary probe: musl-132={:?} musl-esr={:?} glibc={:?}",
                musl_132_stat.as_ref().map(|s| s.size).map_err(|e| *e),
                musl_esr_stat.as_ref().map(|s| s.size).map_err(|e| *e),
                glibc_stat.as_ref().map(|s| s.size).map_err(|e| *e),
            );
            // Runtime GUI-mode selection (astryx.ff_gui=1).  When set, run the
            // X11/windowed variant of whichever binary is present and tell the
            // spawn path to omit MOZ_HEADLESS so libxul opens the display.
            let gui_mode = boot_config::ff_gui_mode();
            crate::gui::terminal::FF_GUI_MODE
                .store(gui_mode, core::sync::atomic::Ordering::Release);
            serial_println!("[FFTEST] launch mode: {}", if gui_mode { "GUI/X11" } else { "headless" });
            // Debug-only: arm a CoW-private userspace breakpoint at
            // libxul_load_base + <astryx.ubreak=offset> for every Linux process
            // the moment it demand-faults that page (auto-arm, KDB-independent).
            // See arch::x86_64::ubreak::maybe_auto_arm + the PF-install hook.
            #[cfg(feature = "kdb")]
            if let Some((entries, n)) = boot_config::ubreak_offsets() {
                for e in entries.iter().take(n) {
                    crate::arch::x86_64::ubreak::set_auto_arm_full(
                        e.offset, e.sig, e.rearm, e.gate_len,
                    );
                    serial_println!(
                        "[UBREAK] auto-arm enabled at libxul offset {:#x} sig={:#010x} rearm={} gate={}",
                        e.offset, e.sig, e.rearm, e.gate_len
                    );
                }
            }
            let cmdline_base = if musl_132_stat.is_ok() {
                if gui_mode { CMDLINE_MUSL_132_GUI } else { CMDLINE_MUSL_132_BASE }
            } else if musl_esr_stat.is_ok() {
                if gui_mode { CMDLINE_MUSL_ESR_GUI } else { CMDLINE_MUSL_ESR_BASE }
            } else if gui_mode {
                CMDLINE_GLIBC_GUI
            } else {
                CMDLINE_GLIBC_BASE
            };
            // Resolve the target URL: runtime fw_cfg override (validated) or the
            // compiled default.  Announce which source won so a forensic reader
            // of a render boot can tell at a glance whether the harness's
            // `--ff-url` actually took effect.
            // GUI (windowed) mode selects its process model from the launch
            // URL (see spawn_async): a LOCAL file:// target pairs
            // MOZ_DISABLE_NONLOCAL_CONNECTIONS=1 with the e10s-disable switch
            // for the in-process tab collapse (single-process render, no
            // content-init handshake); a NETWORK http/https target drops both
            // so the normal multi-process content tree comes up and necko may
            // fetch the page.  The compiled GUI default is therefore a local
            // page (no network needed); pass an explicit astryx.ff_url= http(s)
            // override to browse a real site.  RFC 8089 (the file URI scheme)
            // covers the local-page form used here.
            const GUI_DEFAULT_FF_URL: &str = "file:///tmp/hello.html";
            let ff_url: alloc::string::String = match boot_config::ff_url_override() {
                Some(u) => {
                    serial_println!("[FFTEST] target URL (fw_cfg override): {}", u);
                    u
                }
                None if gui_mode => {
                    serial_println!(
                        "[FFTEST] target URL (GUI compiled default): {}",
                        GUI_DEFAULT_FF_URL
                    );
                    alloc::string::String::from(GUI_DEFAULT_FF_URL)
                }
                None => {
                    serial_println!("[FFTEST] target URL (compiled default): {}", DEFAULT_FF_URL);
                    alloc::string::String::from(DEFAULT_FF_URL)
                }
            };
            // The launched command line: <base> <space> <url>.  Owned String so
            // the runtime URL substitution requires no rebuild.
            let cmdline = alloc::format!("{} {}", cmdline_base, ff_url);
            let cmdline: &str = &cmdline;
            // Register the screenshot output path so the VFS close-after-write
            // hook can emit `[GATE] png-write` for exactly this file (and only
            // on a genuine written-and-closed event, not on opens/resolves).
            crate::vfs::set_screenshot_gate_path(FF_SCREENSHOT_PATH);
            serial_println!("[FFTEST] Launching {} ...", cmdline.split(' ').next().unwrap_or(""));
            // Headless mode: pass `--headless` so libxul takes the IsHeadless()
            // path and does not call XOpenDisplay() / gdk_display_open().  With
            // a stub libX11.so XOpenDisplay returns NULL and Firefox prints
            // "Error: cannot open display: <name>" then exit_group(1) before
            // any real work is done.  Mozilla documents both `--headless` and
            // `MOZ_HEADLESS=1` (set in the spawn envp) as equivalent triggers
            // for headless rendering; we set both for defence in depth.
            // See: https://firefox-source-docs.mozilla.org/widget/headless.html
            //
            // `--screenshot <PATH> <URL>` is the documented headless flag that
            // drives the HeadlessShell command-line handler (see Mozilla's
            // browser/components/shell/HeadlessShell.sys.mjs).  Passing it
            // causes the handler to load the URL and write a PNG, which is
            // the headless demo bar for issue #88.  /tmp/hello.html is now
            // written to the ramdisk above (W150) so the handler will not
            // hit ENOENT when it resolves file:///tmp/hello.html.
            // ── Crash-recovery supervisor ──────────────────────────────────
            //
            // The headless screenshot run is flaky: roughly two boots in three
            // die early from an unhandled Ring-3 page fault (the group is then
            // torn down with `exit_group(-SIGSEGV)`; see signal(7) default
            // actions) before /tmp/out.png is written.  Rather than ending the
            // boot on the first crash, supervise the driver the way init(8) /
            // a service supervisor does: on a *crash* (non-zero / fatal-signal
            // exit, and no screenshot produced) RELAUNCH the same command line,
            // bounded by `MAX_FF_RELAUNCH`; on a *clean* exit or a produced
            // screenshot, stop with success.  This recovers a single demo from
            // a transient crash instead of dying — covering every early-crash
            // cause (page-cache zeros, CoW aliasing, argv-NULL) with one
            // mechanism.  The restart-on-failure policy mirrors the
            // `Restart::OnFailure` semantics in `init::Restart`.
            const MAX_FF_RELAUNCH: u32 = 5;
            let mut ff_relaunch_count: u32 = 0;

            gui::terminal::launch_process(cmdline);

            // Run for up to 30000 ticks (~300 s), polling output and network.
            // We detect Firefox exit via EXEC_RUNNING going false (set by poll_output).
            let mut t_launch = arch::x86_64::irq::get_ticks();
            let mut last_log_tick: u64 = 0;
            let mut firefox_exited = false;
            // Emit Firefox's rendered /tmp/out.png over serial as soon as it is
            // written, INDEPENDENT of Firefox-exit detection.  The screenshot
            // file is complete the moment Firefox closes it; waiting for full
            // process teardown is fragile (a slow Dead-thread drain can hold
            // THREAD_TABLE long enough that is_firefox_running() never reports
            // exit, so the post-loop emit below would never run).  Probing the
            // file directly decouples extraction from teardown.  Fires exactly
            // once; emit_out_png() re-reads and streams the bytes (see below).
            let mut out_png_emitted = false;
            let mut last_png_probe_tick: u64 = 0;

            // Backstop for the bootstrap-stack reservation (mm/pmm.rs): we are
            // at the deepest point of `kernel_main`-phase bring-up on the BSP
            // (TID 0) bootstrap stack, just before settling into the steady-
            // state poll loop.  Assert the live RSP still lies inside the span
            // `pmm::init` reserved against the page allocator; if a late init
            // phase descended below the reserved floor, that frame is a free
            // bootstrap-stack page the allocator could recycle out from under
            // TID 0's saved switch_context frame — turn that silent residual
            // into a loud bugcheck here rather than an intermittent torn-frame
            // fault later.
            crate::mm::pmm::bootstrap_stack_assert_rsp_reserved();

            // Reactor-loop iteration counter — printed in the heartbeat so the
            // reactor's effective service rate (iterations / 10 s) is directly
            // observable for single-core poll-reactor bandwidth measurement.
            let mut reactor_iters: u64 = 0;
            loop {
                reactor_iters += 1;
                gui::input::pump_input();
                crate::net::poll();
                crate::x11::poll();

                let now = arch::x86_64::irq::get_ticks();
                let elapsed = now.wrapping_sub(t_launch);

                // Stream the rendered screenshot the moment it lands — placed
                // HERE, immediately after net/x11 poll and BEFORE poll_output()
                // / compose(), because those later calls take the TERMINAL and
                // THREAD_TABLE locks and can be starved during a large
                // Dead-thread drain at Firefox exit (271 threads observed).
                // net::poll() above keeps kdb alive even then, so probing here
                // guarantees the emit fires before the loop body can block.
                // stat() reads no content; emit_out_png() returns false until
                // the file is a COMPLETE PNG (signature + IEND), so a probe
                // that catches the write mid-flight retries next tick.
                if !out_png_emitted && elapsed.wrapping_sub(last_png_probe_tick) >= 200 {
                    last_png_probe_tick = elapsed;
                    if let Ok(st) = crate::vfs::stat("/tmp/out.png") {
                        if st.size > 0 {
                            serial_println!(
                                "[FFTEST] /tmp/out.png present ({} bytes) — streaming",
                                st.size
                            );
                            if ff_out_png::emit_out_png() {
                                out_png_emitted = true;
                            }
                        }
                    }
                }

                crate::gui::terminal::poll_output();
                // Drive the compositor through the rate-gated, damage-driven
                // entry point.  `compose_if_due()` caps repaints at ~50 Hz and
                // skips entirely when no on-screen content changed, so the BSP
                // spin loop no longer issues a full-screen framebuffer-MMIO
                // blit on every iteration.  Under single-vCPU KVM each such
                // blit is a burst of VM-exits; the unconditional spin-rate
                // compose() made the vCPU VM-exit-bound and left little CPU for
                // net::poll / the scheduler / the userspace threads.  See
                // gui/compositor.rs::compose_if_due.
                gui::compositor::compose_if_due();

                // Log a heartbeat every 1000 ticks (~10s).  Use try_lock so a
                // contended/leaked THREAD_TABLE never wedges CPU0; the BSP must
                // remain alive to drive net::poll, X11 polling, kdb, and to
                // observe and report a deadlock rather than become its second
                // victim.  When skipping, we still emit a heartbeat so the
                // qemu-harness watchdog observes forward progress.
                if elapsed / 1000 != last_log_tick / 1000 {
                    last_log_tick = elapsed;
                    let sc = crate::syscall::syscall_count();
                    let pf = crate::perf::page_faults();
                    match crate::proc::THREAD_TABLE.try_lock() {
                        Some(threads) => {
                            let total = threads.len();
                            let mut p1_run = 0u32;   // Running
                            let mut p1_rdy = 0u32;   // Ready (runnable, waiting for CPU)
                            let mut p1_blk = 0u32;
                            let mut p1_dead = 0u32;
                            let mut p1_total = 0u32;
                            for t in threads.iter().filter(|t| t.pid == 1) {
                                p1_total += 1;
                                match t.state {
                                    crate::proc::ThreadState::Running => p1_run += 1,
                                    crate::proc::ThreadState::Ready => p1_rdy += 1,
                                    crate::proc::ThreadState::Blocked => p1_blk += 1,
                                    crate::proc::ThreadState::Sleeping => p1_blk += 1,
                                    crate::proc::ThreadState::Dead => p1_dead += 1,
                                }
                            }
                            // `force=` is the cumulative anti-starvation force-select count
                            // (≈ reactor TID-0 wakeups under load); `rloop=` is the reactor
                            // loop-iteration count.  Their per-heartbeat deltas quantify the
                            // reactor's service rate vs the FF run-queue depth (`rdy=`).
                            serial_println!("[FFTEST] tick={} sc={} pf={} total_th={} p1:{}(run={},rdy={},blk={},dead={}) force={} rloop={}",
                                elapsed, sc, pf, total, p1_total, p1_run, p1_rdy, p1_blk, p1_dead,
                                crate::sched::starve_force_count(), reactor_iters);
                        }
                        None => {
                            serial_println!("[FFTEST] tick={} sc={} pf={} THREAD_TABLE busy, skipping force={} rloop={}",
                                elapsed, sc, pf, crate::sched::starve_force_count(), reactor_iters);
                        }
                    }
                }

                // Check if Firefox has exited, and SUPERVISE the outcome.
                if elapsed > 60 && !crate::gui::terminal::is_firefox_running() {
                    let sc = crate::syscall::syscall_count();

                    // Classify the exit.  The screenshot file is the
                    // authoritative success oracle (the demo's whole point):
                    // if /tmp/out.png is a non-empty file the run SUCCEEDED
                    // regardless of the recorded exit code, because libxul
                    // writes the PNG before any late teardown fault.  Absent
                    // that, fall back to the exit-code classification
                    // (`Clean` vs `Crashed`) latched at reap time.
                    let png_ok = crate::vfs::stat("/tmp/out.png")
                        .map(|st| st.size > 0)
                        .unwrap_or(false);
                    let status = crate::gui::terminal::exec_exit_status();

                    let crashed = !png_ok
                        && matches!(status, crate::gui::terminal::ExecExit::Crashed(_));

                    if crashed && ff_relaunch_count < MAX_FF_RELAUNCH {
                        let code = match status {
                            crate::gui::terminal::ExecExit::Crashed(c) => c,
                            _ => 0,
                        };
                        ff_relaunch_count += 1;
                        serial_println!(
                            "[FFTEST] FF crashed (exit={}) at sc={} — relaunching (retry {}/{})",
                            code, sc, ff_relaunch_count, MAX_FF_RELAUNCH
                        );

                        // Pre-relaunch teardown — graceful + BOUNDED.  The
                        // crashed group (a multi-threaded FF has ~271 threads)
                        // must be fully reaped before relaunch, else a stale
                        // `running_exec` would shadow the new child and leak
                        // its pipe.  Drive the existing reap machinery
                        // (`poll_output` → waitpid; `yield_cpu` → schedule() →
                        // reap_dead_threads_sched) in a tick-bounded loop so a
                        // slow drain can never wedge the supervisor.  Each step
                        // is `try_lock`-guarded; the bound guarantees the
                        // supervisor regains control even if a thread lingers.
                        // See proc::process_thread_counts and
                        // terminal::reset_exec_tracking.
                        let crashed_pid = crate::gui::terminal::exec_pid();
                        let drain_start = arch::x86_64::irq::get_ticks();
                        const DRAIN_BUDGET_TICKS: u64 = 500; // ~5 s @ 100 Hz
                        loop {
                            crate::gui::terminal::poll_output();
                            // Reap the zombie record itself if still present.
                            if crashed_pid != 0 {
                                let _ = crate::proc::waitpid(0, crashed_pid as i64);
                            }
                            crate::sched::yield_cpu();
                            let drained = crashed_pid == 0
                                || matches!(
                                    crate::proc::process_thread_counts(crashed_pid),
                                    Some((0, _)) | Some((_, 0))
                                );
                            let elapsed_drain = arch::x86_64::irq::get_ticks()
                                .wrapping_sub(drain_start);
                            if drained || elapsed_drain >= DRAIN_BUDGET_TICKS {
                                if !drained {
                                    serial_println!(
                                        "[FFTEST] pre-relaunch drain budget hit ({}t) — proceeding",
                                        elapsed_drain
                                    );
                                }
                                break;
                            }
                        }

                        // Reset tracking so the relaunch starts clean, then
                        // re-invoke the SAME command line + env via the same
                        // launch path.  out.png-emit / per-tick probe state is
                        // reset so the new attempt's screenshot is observed.
                        crate::gui::terminal::reset_exec_tracking();
                        serial_println!(
                            "[FFTEST] Launching {} (retry {}/{}) ...",
                            cmdline.split(' ').next().unwrap_or(""),
                            ff_relaunch_count, MAX_FF_RELAUNCH
                        );
                        gui::terminal::launch_process(cmdline);
                        t_launch = arch::x86_64::irq::get_ticks();
                        last_log_tick = 0;
                        out_png_emitted = false;
                        last_png_probe_tick = 0;
                        continue;
                    }

                    // Clean exit, a produced screenshot, or retries exhausted:
                    // stop the supervisor.
                    if crashed {
                        serial_println!(
                            "[FFTEST] Firefox crashed after {} ticks — relaunch budget exhausted ({}/{})",
                            elapsed, ff_relaunch_count, MAX_FF_RELAUNCH
                        );
                    } else {
                        serial_println!(
                            "[FFTEST] Firefox exited after {} ticks (status={:?}, png={})",
                            elapsed, status, png_ok
                        );
                        // Emit the clean-exit gate marker so the harness /
                        // serial-web UI can classify a winning boot WITHOUT
                        // grepping the [FFTEST] prose.  Fires once, on the pid-1
                        // (Firefox-root) group exit in firefox-test mode.  The
                        // code is the recorded exit status (0 for a clean
                        // exit_group(0); the latched code when a screenshot was
                        // produced before a late teardown fault).  Emitted only
                        // on the non-crashed terminal branch — a relaunch-budget-
                        // exhausted crash does NOT fire it.
                        let exit_code = match status {
                            crate::gui::terminal::ExecExit::Crashed(c) => c,
                            _ => 0,
                        };
                        serial_println!("[GATE] ff-exit-clean code={}", exit_code);
                    }
                    firefox_exited = true;
                    break;
                }

                // Hard timeout after 300000 ticks (~50 min at 100 Hz)
                if elapsed >= 300000 {
                    serial_println!("[FFTEST] Timeout after {} ticks — Firefox still running", elapsed);
                    break;
                }

                // Yield CPU 0 so the scheduler can run Ready peers (Mozilla
                // workers etc.) here instead of sitting idle.  Without
                // this yield, the BSP polling loop runs
                // forever in Ring 0; the timer ISR's check_reschedule()
                // path only fires from Ring 3 (see arch/x86_64/irq.rs), so
                // Ring-0 idle never enters schedule() on its own and Ready
                // peers (cpu_affinity=None) are starved on CPU 0.  Together
                // with the sched picker invariant (sched/mod.rs) this lets
                // worker threads actually run on CPU 0 and unblock the
                // condition-variable hand-offs that drive Mozilla's event
                // loop.  Per POSIX SCHED_OTHER (1003.1-2017 §2.8) and
                // sched(7), a CPU must never be idle while a runnable peer
                // exists.
                crate::sched::yield_cpu();
                // Single-core robustness: under KVM a lone vCPU can have its
                // LAPIC periodic timer suppressed by a framebuffer-MMIO exit
                // storm and never resume, freezing the scheduler tick and
                // TICK_COUNT (the dual-core path is immune — a sibling CPU
                // keeps the global clock alive).  `idle_tick` reports whether
                // the timer is healthy AND drives the dead-timer self-heal
                // (software scheduler tick from the TSC), so it is always
                // called.
                let timer_ok = crate::arch::x86_64::irq::idle_tick(5);
                // Single-core poll-reactor bandwidth: only sleep the reactor
                // when the run queue is otherwise EMPTY.  When userspace peers
                // are Ready (the ~100-thread Firefox load), `hlt`-ing here
                // wasted the rest of the tick before the reactor's next
                // net::poll / x11::poll service — measured ~20-30 Hz reactor
                // service when 50 Hz was nominally available, because each
                // post-yield `hlt` parked the reactor until the next periodic
                // tick.  With runnable peers present, `yield_cpu()` above has
                // already handed the CPU to them, so we loop straight back to
                // poll instead of sleeping — the reactor services net/X as
                // fast as the scheduler re-selects it (bounded by its 1-tick
                // force deadline) rather than once per idle tick.  This is the
                // single-core analogue of the dedicated context a second CPU
                // gives the reactor.  Per POSIX sched(7), a CPU must never idle
                // while a runnable peer exists.  Only `hlt` (power-save) when
                // genuinely idle, and spin instead if the timer is dead (a
                // dead timer provides no wakeup to end the `hlt`).
                if crate::sched::ready_depth() == 0 {
                    // Route this second check-then-halt TOCTOU through the same
                    // idle-halt predicate as sched_wait_quantum: a hypervisor/
                    // test uniprocessor refuses the bare `hlt` and spins on the
                    // TSC (no injection-delivery dependency); SMP + bare metal
                    // still `hlt` for power.  See irq::idle_bare_hlt_ok.
                    if crate::arch::x86_64::irq::reactor_idle_may_halt(timer_ok) {
                        unsafe { core::arch::asm!("hlt"); }
                    } else {
                        core::hint::spin_loop();
                    }
                }
            }

            serial_println!("[FFTEST] firefox_exited={}", firefox_exited);
            // Emit the history-based FUTEX_WAKE_GHOST summary block one
            // last time before the QEMU shutdown port write below.  Per
            // the BZ 25847 measurement plan: total_wakes, woken_zero,
            // hist_hits, and per-offset histogram with the canonical
            // __g_refs[0,1] offsets at +0x50 / +0x54 broken out.  Gated
            // on firefox-test so test-mode boots (where the diagnostic
            // is exercised by Test 239 only) do not emit a stray
            // summary block at every kernel-test shutdown.
            #[cfg(feature = "firefox-test-core")]
            crate::subsys::linux::syscall::ghost_hist::dump_summary();

            // Read Firefox's rendered screenshot (/tmp/out.png) back out of the
            // VFS ramdisk and emit it over serial as the [FF-OUT-PNG-B64:…]
            // marker stream for host extraction.  This is the REAL rendered
            // page — distinct from the [SCREENSHOT-B64:…] stream, which carries
            // the QEMU VGA framebuffer (the boot splash in headless mode), not
            // Firefox's off-screen render.  The host decodes it with
            // `qemu-harness.py read-ff-png`.  Best-effort: a missing or empty
            // file is reported on the header line and never blocks shutdown.
            //
            // Skipped when the in-loop probe already streamed the file (the
            // common, robust path) so we never double-emit.  This post-loop
            // call is the fallback for the path where Firefox exited before the
            // 200-tick probe fired (e.g. a very fast screenshot run).
            #[cfg(feature = "firefox-test-core")]
            if !out_png_emitted {
                ff_out_png::emit_out_png();
            }

            serial_println!("[FUTEX] stray wake-ups of waiters: {}",
                syscall::FUTEX_STRAY_WAKES.load(core::sync::atomic::Ordering::Relaxed));
            serial_println!("[FFTEST] DONE");

            // Brief pause for QMP screendump, then exit.
            let t_done = arch::x86_64::irq::get_ticks();
            while arch::x86_64::irq::get_ticks().wrapping_sub(t_done) < 100 {
                core::hint::spin_loop();
            }
            unsafe {
                core::arch::asm!(
                    "out dx, eax",
                    in("dx")  0xf4_u16,
                    in("eax") 0_u32,
                    options(nomem, nostack)
                );
            }
            loop { unsafe { core::arch::asm!("hlt"); } }
        }

        // ── Normal boot: launch userspace + interactive shell ──────────────
        #[cfg(not(any(feature = "gui-test", feature = "firefox-test-core", feature = "xeyes-test", feature = "busybox-test", feature = "wget-test", feature = "httpd-test", feature = "sshd-test", feature = "tls-test", feature = "oracle-test", feature = "oracle-daemon-test")))]
        {
        // Phase 13: Launch Ascension (init) and Orbit (shell) as Ring 3 processes
        serial_println!("[Aether] Phase 13: Launching userspace processes...");

        // Launch Ascension — the init process (PID 1 equivalent)
        serial_println!("[Aether] Launching Ascension (init)...");
        match proc::usermode::create_user_process("ascension", &proc::ascension_elf::ASCENSION_ELF) {
            Ok(pid) => serial_println!("[Aether] Ascension launched as PID {}", pid),
            Err(e) => serial_println!("[Aether] Failed to launch Ascension: {:?}", e),
        }

        // Launch Orbit — the user-mode shell
        serial_println!("[Aether] Launching Orbit (shell)...");
        match proc::usermode::create_user_process("orbit", &proc::orbit_elf::ORBIT_ELF) {
            Ok(pid) => serial_println!("[Aether] Orbit launched as PID {}", pid),
            Err(e) => serial_println!("[Aether] Failed to launch Orbit: {:?}", e),
        }

        // Launch QGA — the native QEMU Guest Agent daemon (Phase QGA-2).
        // Ascension will eventually own this spawn (via sys::fork + exec
        // of /sbin/qga); for now Aether launches it directly during boot
        // so the host can talk to /dev/vport0p0 immediately after init.
        //
        // Enabling the scheduler is required for the daemon to actually
        // run — `shell::launch()` below blocks the BSP in a kernel-mode
        // input loop that only enables the scheduler when the user
        // types `exec`.  Without an explicit `sched::enable()` here the
        // QGA daemon process exists but never gets a quantum, so host
        // requests to `/dev/vport0p0` time out (the PR #158 wedge that
        // QGA-3 surfaced even on a working IRQ-driven RX path).
        #[cfg(feature = "qga")]
        {
            serial_println!("[Aether] Launching QGA daemon (Phase QGA-2)...");
            match proc::usermode::create_aether_process("qga", &proc::qga_elf::QGA_ELF) {
                Ok(pid) => serial_println!("[Aether] QGA daemon launched as PID {}", pid),
                Err(e) => serial_println!("[Aether] Failed to launch QGA daemon: {:?}", e),
            }
            if !sched::is_active() {
                sched::enable();
            }
        }

        serial_println!("[Aether] Phase 13: Userspace processes launched.");

        // Phase 10g: X11 server (Xastryx) — in-kernel display server.
        // Must be initialised after net::init() (AF_UNIX sockets) and GUI.
        serial_println!("[Aether] Phase 10g: X11 server init...");
        x11::init();
        serial_println!("[Aether] Phase 10g: X11 OK — listening on /tmp/.X11-unix/X0");

        // Phase 11: Ascension init — launch registered services from
        // /etc/ascension.conf, then hand off to the interactive shell.
        serial_println!("[Aether] Phase 11: Ascension init...");
        init::boot();
        serial_println!("[Aether] Phase 11: Ascension init complete.");

        // Drop to the kernel shell for interactive debugging/management.
        // Ascension will eventually replace this with a full user-mode init.
        shell::launch()
        } // end #[cfg(not(any(feature = "gui-test", feature = "firefox-test-core", feature = "xeyes-test", feature = "busybox-test", feature = "wget-test", feature = "httpd-test", feature = "sshd-test")))]
    }
}
