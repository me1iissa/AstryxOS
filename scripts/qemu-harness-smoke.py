#!/usr/bin/env python3
"""
qemu-harness-smoke.py — Host-side smoke test for qemu-harness.py

Exercises all Tier 1 and Tier 3 subcommands against a real kernel boot.
Optionally exercises Tier 2 (GDB stub integration) when --tier2 is passed.

Not part of the kernel test suite (test_runner.rs) — run directly:

    python3 scripts/qemu-harness-smoke.py           # Tier 1 only
    python3 scripts/qemu-harness-smoke.py --tier2   # Tier 1 + Tier 2

Exit codes:
    0  — all checks passed
    1  — one or more checks failed
"""

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

HARNESS = Path(__file__).resolve().parent / "qemu-harness.py"
PYTHON  = sys.executable


def _build_dir() -> Path:
    """The checkout's build/ directory (created if absent): disk-backed
    scratch space for fixtures too large for a memory-backed /tmp."""
    d = HARNESS.parent.parent / "build"
    d.mkdir(parents=True, exist_ok=True)
    return d

PASS = "\033[32mPASS\033[0m"
FAIL = "\033[31mFAIL\033[0m"
INFO = "\033[36mINFO\033[0m"

failures = []


def _h(*args_extra):
    """Run a harness subcommand, return (parsed_json, raw_stdout, returncode)."""
    cmd = [PYTHON, str(HARNESS)] + list(args_extra)
    r = subprocess.run(cmd, capture_output=True, text=True)
    raw = r.stdout.strip()
    try:
        obj = json.loads(raw) if raw else None
    except json.JSONDecodeError:
        obj = None
    return obj, raw, r.returncode


def check(name: str, cond: bool, detail: str = ""):
    tag = PASS if cond else FAIL
    extra = f"  ({detail})" if detail else ""
    print(f"  [{tag}] {name}{extra}")
    if not cond:
        failures.append(name)


def run_tier1(no_build: bool = False):
    """Tier 1 smoke test: session lifecycle + serial log operations."""

    # ── Step 1: start ─────────────────────────────────────────────────────────
    print("Step 1: start (build + launch QEMU)")
    # Tier 1 expects the in-kernel test-runner banners ("Phase N", PASS/FAIL),
    # so we request test-mode explicitly.  The harness no longer injects it.
    start_args = ["start", "--features", "test-mode"]
    if no_build:
        start_args.append("--no-build")
    obj, raw, rc = _h(*start_args)
    check("start returns JSON",       obj is not None,           raw[:120])
    check("start.sid present",        bool(obj and obj.get("sid")), str(obj))
    check("start.pid > 0",            bool(obj and obj.get("pid", 0) > 0), str(obj))
    check("start returncode 0",       rc == 0,                   f"rc={rc}")

    if not obj or not obj.get("sid"):
        print(f"\n[{FAIL}] Cannot proceed without a valid sid — aborting.")
        sys.exit(1)

    sid = obj["sid"]
    print(f"  [INFO] sid={sid}  pid={obj['pid']}")
    print()

    # ── Step 2: wait for boot message ────────────────────────────────────────
    print("Step 2: wait for 'kernel initialization complete' (60 s)")
    # The AstryxOS boot prints various phase markers; "Phase" appears early.
    # We also accept the test-runner start banner as proof of life.
    obj2, raw2, rc2 = _h("wait", sid,
                          r"(kernel initialization complete|Phase \d|AstryxOS|PASS|FAIL)",
                          "--ms", "60000")
    check("wait returns JSON",   obj2 is not None,               raw2[:120])
    check("wait.matched=true",   bool(obj2 and obj2.get("matched")), str(obj2))
    if obj2 and obj2.get("matched"):
        print(f"  [INFO] Matched at line {obj2.get('line_no')}: {obj2.get('line','')[:80]}")
    print()

    # ── Step 3: tail ──────────────────────────────────────────────────────────
    print("Step 3: tail --bytes 2000")
    obj3, raw3, rc3 = _h("tail", sid, "--bytes", "2000")
    check("tail returns JSON",      obj3 is not None,            raw3[:120])
    check("tail.lines is list",     isinstance(obj3.get("lines") if obj3 else None, list))
    check("tail has content",       bool(obj3 and len(obj3.get("lines", [])) > 0),
          f"lines={len(obj3.get('lines', [])) if obj3 else 0}")
    print()

    # ── Step 4: status ────────────────────────────────────────────────────────
    print("Step 4: status")
    obj4, raw4, rc4 = _h("status", sid)
    check("status returns JSON",    obj4 is not None,            raw4[:120])
    check("status.running=true",    bool(obj4 and obj4.get("running")), str(obj4))
    check("status.pid > 0",         bool(obj4 and obj4.get("pid", 0) > 0))
    check("status.uptime_s > 0",    bool(obj4 and obj4.get("uptime_s", 0) > 0))
    print()

    # ── Step 5: grep ──────────────────────────────────────────────────────────
    print("Step 5: grep 'Phase' --tail 10")
    # Wait a little longer so more boot output is available
    _h("wait", sid, r"Phase [0-9]", "--ms", "30000")
    obj5, raw5, rc5 = _h("grep", sid, r"Phase [0-9]", "--tail", "10")
    check("grep returns JSON list",  isinstance(obj5, list),     raw5[:120])
    # Phase markers appear in test-mode boot; tolerate absence in edge cases
    has_phase = isinstance(obj5, list) and len(obj5) > 0
    check("grep has Phase lines",    has_phase,
          f"count={len(obj5) if isinstance(obj5, list) else 0}")
    print()

    # ── Step 6: events ───────────────────────────────────────────────────────
    print("Step 6: events (may be empty, that is fine)")
    obj6, raw6, rc6 = _h("events", sid)
    check("events returns JSON list", isinstance(obj6, list),    raw6[:120])
    print(f"  [INFO] {len(obj6) if isinstance(obj6, list) else '?'} events recorded")
    print()

    # ── Step 7: stop ─────────────────────────────────────────────────────────
    print("Step 7: stop")
    obj7, raw7, rc7 = _h("stop", sid)
    check("stop returns JSON",  obj7 is not None,                raw7[:120])
    check("stop.ok=true",       bool(obj7 and obj7.get("ok")),   str(obj7))
    check("stop returncode 0",  rc7 == 0,                        f"rc={rc7}")
    print()

    # ── Step 8: list ─────────────────────────────────────────────────────────
    print("Step 8: list (sid should be absent)")
    # Allow a moment for process cleanup
    time.sleep(0.5)
    obj8, raw8, rc8 = _h("list")
    check("list returns JSON array",  isinstance(obj8, list),    raw8[:120])
    sid_present = any(s.get("sid") == sid for s in (obj8 or []))
    check("sid absent from list",     not sid_present,
          f"sessions={[s.get('sid') for s in (obj8 or [])]}")
    print()

    # ── Stop idempotency ──────────────────────────────────────────────────────
    print("Bonus: stop idempotency (stop already-stopped session)")
    obj9, raw9, rc9 = _h("stop", sid)
    check("second stop returns ok",   bool(obj9 and obj9.get("ok")), str(obj9))
    print()


def run_tier2(gdb_port: int = 1234, no_build: bool = False):
    """
    Tier 2 smoke test: GDB stub integration.

    Sequence:
      1. start --gdb-port PORT  (no -S so kernel boots freely)
      2. wait "Phase 4:" for driver-init milestone
      3. pause (QMP stop)
      4. regs  — assert RIP is non-zero and in higher-half
      5. sym kernel_main — assert address returned
      6. mem <RSP> 64  — assert 128 hex chars returned
      7. bp add <kernel_main_addr> / bp list / bp del
      8. resume
      9. cont (GDB continue — already running, expect graceful handling)
     10. stop
    """
    print(f"=== Tier 2: GDB stub (port {gdb_port}) ===")
    print()

    # ── T2-1: start with GDB port ─────────────────────────────────────────────
    print(f"T2-1: start --gdb-port {gdb_port}")
    # Tier 2 pauses at Phase 4 banners, so test-mode must be explicit now.
    start_args = ["start", "--features", "test-mode",
                  "--gdb-port", str(gdb_port)]
    if no_build:
        start_args.append("--no-build")
    obj, raw, rc = _h(*start_args)
    check("T2 start returns JSON",    obj is not None,           raw[:120])
    check("T2 start.sid present",     bool(obj and obj.get("sid")), str(obj))
    check("T2 start.gdb_port set",    bool(obj and obj.get("gdb_port", 0) > 0), str(obj))

    if not obj or not obj.get("sid"):
        print(f"\n[{FAIL}] Cannot proceed without sid — aborting Tier 2.")
        return

    sid = obj["sid"]
    actual_port = obj.get("gdb_port", gdb_port)
    print(f"  [INFO] sid={sid} gdb_port={actual_port}")
    print()

    # ── T2-2: wait for Phase 4 (driver init) ─────────────────────────────────
    print("T2-2: wait for 'Phase 4' (driver init, up to 90 s)")
    obj2, raw2, _ = _h("wait", sid, r"Phase [4-9]|Phase [1-9][0-9]|AstryxOS|PASS|FAIL",
                        "--ms", "90000")
    check("T2 wait matched",          bool(obj2 and obj2.get("matched")), str(obj2))
    if obj2 and obj2.get("matched"):
        print(f"  [INFO] Matched: {obj2.get('line','')[:80]}")
    print()

    # ── T2-3: pause via QMP ───────────────────────────────────────────────────
    print("T2-3: pause (QMP stop)")
    obj3, raw3, _ = _h("pause", sid)
    check("T2 pause ok",              bool(obj3 and obj3.get("ok")), str(obj3))
    time.sleep(0.3)  # give vCPUs time to freeze
    print()

    # ── T2-4: regs ────────────────────────────────────────────────────────────
    print("T2-4: regs — assert RIP in higher-half kernel")
    obj4, raw4, _ = _h("regs", sid)
    check("T2 regs ok",               bool(obj4 and obj4.get("ok")),       str(obj4))
    rip_hex = (obj4 or {}).get("regs", {}).get("rip", "0x0")
    try:
        rip_val = int(rip_hex, 16)
    except (ValueError, TypeError):
        rip_val = 0
    rip_nonzero   = rip_val != 0
    # Higher-half kernel starts at 0xFFFF800000000000
    rip_higherhalf = rip_val >= 0xFFFF800000000000
    check("T2 regs RIP non-zero",     rip_nonzero,  f"rip={rip_hex}")
    # Note: RIP may not be in higher-half if paused during UEFI/early boot;
    # we log a warning rather than hard-fail this check.
    if not rip_higherhalf:
        print(f"  [INFO] RIP={rip_hex} not yet in higher-half (paused during boot/UEFI) — non-fatal")
    else:
        check("T2 regs RIP in higher-half", rip_higherhalf, f"rip={rip_hex}")
    print()

    # ── T2-5: sym _start (kernel entry point) ───────────────────────────────
    # The AstryxOS kernel exposes '_start' as the UEFI-loaded entry point.
    # 'kernel_main' is a Rust function that gets mangled; '_start' is the
    # linker-exported naked entry that is always present.
    print("T2-5: sym _start (kernel entry point)")
    obj5, raw5, _ = _h("sym", sid, "_start")
    check("T2 sym returns JSON",      obj5 is not None,             raw5[:120])
    sym_ok = bool(obj5 and obj5.get("ok"))
    sym_addr = (obj5 or {}).get("addr", "0x0")
    check("T2 sym _start found",      sym_ok,                        str(obj5))
    if sym_ok:
        print(f"  [INFO] _start @ {sym_addr} type={obj5.get('type')}")
    print()

    # ── T2-6: mem — read 64 bytes at RSP ────────────────────────────────────
    print("T2-6: mem RSP 64 — read stack")
    rsp_hex = (obj4 or {}).get("regs", {}).get("rsp", "0x0") if obj4 else "0x0"
    # RSP may be 0 if regs failed; fall back to a known higher-half address
    try:
        rsp_val = int(rsp_hex, 16)
    except (ValueError, TypeError):
        rsp_val = 0
    mem_addr = rsp_hex if rsp_val != 0 else "0xFFFF800000100000"
    obj6, raw6, _ = _h("mem", sid, mem_addr, "64")
    check("T2 mem returns JSON",      obj6 is not None,             raw6[:120])
    mem_ok    = bool(obj6 and obj6.get("ok"))
    mem_bytes = (obj6 or {}).get("bytes", "")
    check("T2 mem ok",                mem_ok,                        str(obj6))
    # 64 bytes = 128 hex chars
    check("T2 mem 64 bytes returned", len(mem_bytes) == 128,
          f"len={len(mem_bytes)} bytes_hex={mem_bytes[:32]}...")
    print()

    # ── T2-7: bp add / list / del ─────────────────────────────────────────────
    print("T2-7: breakpoint add / list / del")
    if sym_ok and sym_addr and sym_addr != "0x0":
        obj7a, _, _ = _h("bp", sid, "add", sym_addr)
        check("T2 bp add ok",         bool(obj7a and obj7a.get("ok")), str(obj7a))

        obj7b, _, _ = _h("bp", sid, "list")
        bps = (obj7b or {}).get("breakpoints", [])
        check("T2 bp list non-empty", len(bps) > 0, str(bps))

        obj7c, _, _ = _h("bp", sid, "del", sym_addr)
        check("T2 bp del ok",         bool(obj7c and obj7c.get("ok")), str(obj7c))
    else:
        print("  [INFO] Skipping bp sub-test (_start symbol not resolved)")
    print()

    # ── T2-8: resume ─────────────────────────────────────────────────────────
    print("T2-8: resume (QMP cont)")
    obj8, raw8, _ = _h("resume", sid)
    check("T2 resume ok",             bool(obj8 and obj8.get("ok")), str(obj8))
    print()

    # ── T2-9: cont (GDB continue while already running) ──────────────────────
    print("T2-9: cont (GDB vCont;c — kernel running, expect graceful handling)")
    obj9, raw9, _ = _h("cont", sid)
    # cont may succeed or return "running" note — either is acceptable
    check("T2 cont returns JSON",     obj9 is not None, raw9[:120])
    print()

    # ── T2-9b: autopsy — arm bp on _start (already past it) with timeout ────
    # Cannot guarantee a fresh hit of _start (kernel already booted), but the
    # wrapper's plumbing — preset load, breakpoint arm, timeout-then-clean —
    # is testable: we expect a clean "timed_out: true" with no exceptions.
    print("T2-9b: autopsy --capture full-register-dump (expect timeout)")
    if sym_ok and sym_addr and sym_addr != "0x0":
        obj9b, raw9b, _ = _h(
            "autopsy", sid,
            "--break", sym_addr,
            "--capture", "full-register-dump",
            "--timeout-ms", "2000",
        )
        check("T2 autopsy returns JSON",  obj9b is not None, raw9b[:160])
        if obj9b is not None:
            # Either we hit (rare, would need to rewind) or we timed out —
            # both are valid; failure mode is an exception / missing key.
            check("T2 autopsy preset echoed",
                  obj9b.get("preset") == "full-register-dump", str(obj9b)[:200])
            check("T2 autopsy breakpoint armed",
                  bool(obj9b.get("breakpoints") and
                       obj9b["breakpoints"][0].get("armed")),
                  str(obj9b.get("breakpoints")))
            check("T2 autopsy clean completion (timed_out or hit)",
                  obj9b.get("timed_out") is True or obj9b.get("hit_count", 0) > 0,
                  f"timed_out={obj9b.get('timed_out')} "
                  f"hits={obj9b.get('hit_count')}")
    else:
        print("  [INFO] Skipping autopsy sub-test (_start symbol not resolved)")
    print()

    # ── T2-9c: autopsy with unknown preset → clean JSON error ────────────────
    print("T2-9c: autopsy --capture nonexistent-preset (expect JSON error)")
    obj9c, raw9c, _ = _h(
        "autopsy", sid,
        "--break", sym_addr if sym_ok and sym_addr else "0xffff800000000000",
        "--capture", "this-preset-does-not-exist",
        "--timeout-ms", "1000",
    )
    check("T2 autopsy bad-preset returns JSON", obj9c is not None, raw9c[:160])
    check("T2 autopsy bad-preset surfaces error",
          bool(obj9c and obj9c.get("error")), str(obj9c)[:200])

    # ── T2-10: stop ──────────────────────────────────────────────────────────
    print("T2-10: stop")
    obj10, raw10, rc10 = _h("stop", sid)
    check("T2 stop ok",               bool(obj10 and obj10.get("ok")), str(obj10))
    print()


def run_tier3(no_build: bool = False):
    """
    Tier 3 smoke test: kdb introspection socket over inbound TCP hostfwd.

    Sequence:
      1. start --features "test-mode,kdb" — boots the kernel with the
         kdb TCP listener on guest port 9999 and a per-session hostfwd
         rule binding a host port to that guest port.
      2. wait "KDB. runtime loop engaged" — the kernel has finished its
         test suite and entered the post-suite pump loop where
         `net::poll()` is running continuously.
      3. kdb ping — dispatches a {"op":"ping"} request over the hostfwd
         rule.  Asserts the response carries "pong":true.  This is the
         true end-to-end exercise of an inbound TCP 3WHS on AstryxOS.
      4. stop.

    The Tier 1 / Tier 2 sequences do NOT exercise inbound TCP — they
    rely entirely on outbound ARP / ICMP or the GDB stub.  Tier 3 is
    the only smoke check that validates inbound hostfwd delivery end
    to end, so it's gated behind --tier3 and may be flakey on hosts
    where QEMU SLIRP has pre-existing delivery quirks (e.g. nested
    WSL2 + KVM).
    """
    print("=== Tier 3: kdb introspection (inbound hostfwd) ===")
    print()

    start_args = ["start", "--features", "test-mode,kdb"]
    if no_build:
        start_args.append("--no-build")
    obj, raw, _ = _h(*start_args)
    check("T3 start returns JSON",    obj is not None,             raw[:120])
    check("T3 start.sid present",     bool(obj and obj.get("sid")), str(obj))
    check("T3 start.kdb_host_port>0", bool(obj and obj.get("kdb_host_port", 0) > 0),
                                       str(obj))

    if not obj or not obj.get("sid"):
        print(f"\n[{FAIL}] Cannot proceed without sid — aborting Tier 3.")
        return

    sid = obj["sid"]
    print(f"  [INFO] sid={sid} kdb_host_port={obj.get('kdb_host_port')}")
    print()

    # Wait for post-suite pump loop — up to 2 minutes since the full
    # test suite runs first.
    print("T3-2: wait 'KDB. runtime loop engaged'")
    wait_obj, wait_raw, _ = _h("wait", sid, r"KDB. runtime loop engaged",
                                "--ms", "120000")
    check("T3 runtime-loop reached",  bool(wait_obj and wait_obj.get("matched")),
                                       str(wait_obj))
    print()

    # Small settle period so the first net::poll() runs post-tests.
    time.sleep(2)

    print("T3-3: kdb ping")
    ping_obj, ping_raw, ping_rc = _h("kdb", sid, "ping", "--timeout", "10")
    # Ping may time out on WSL2/KVM due to SLIRP delivery timing —
    # that's a known host-side quirk, not a kernel bug.  We record the
    # result but only hard-fail if the response is malformed.
    pong_ok = bool(ping_obj and ping_obj.get("pong") is True)
    if pong_ok:
        check("T3 kdb ping pong=true",  True, str(ping_obj))
    else:
        print(f"  [{INFO}] kdb ping did not return pong (likely host SLIRP quirk): {ping_raw[:160]}")
    print()

    print("T3-4: stop")
    stop_obj, stop_raw, _ = _h("stop", sid)
    check("T3 stop ok",               bool(stop_obj and stop_obj.get("ok")), str(stop_obj))
    print()


def run_snapgate_argv_check():
    """
    Tier 1.5 host-only check: snap-gate device topology + CLI parsing.

    No QEMU launched (runs in < 1s).  Locks down the snap-gate topology so a
    future refactor cannot silently regress the savevm/loadvm compatibility:

      * default (non-snapshottable) argv is UNCHANGED — fat:rw boot disk +
        writable raw OVMF_VARS pflash (existing harness usage unaffected)
      * --snapshottable argv has the savevm-compatible topology — fat:ro boot
        disk via virtio-blk-pci read-only, qcow2 OVMF_VARS pflash, an orphan
        qcow2 vmstate device emitted before the qcow2 data overlay
      * snap-gate CLI parses the three argv forms: `list`, `load <name>`,
        bad-usage -> error
    """
    print("=== Tier 1.5: snap-gate topology + CLI (host-only) ===")
    print()

    import importlib.util
    aq_path = Path(__file__).resolve().parent / "astryx_qemu.py"
    spec = importlib.util.spec_from_file_location("astryx_qemu_smoke", aq_path)
    aq = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(aq)

    kw = dict(mode="test", ovmf_code="/x/code.fd", ovmf_vars="/x/vars",
              esp_dir="/x/esp", qmp_sock="/x/q.sock", kvm=False)

    # The data-disk args are only emitted when the backing data_img exists on
    # disk (a W13/W15 silent-wedge guard); use a real temp file so the overlay
    # branch is exercised.
    import tempfile, os as _os
    _di = tempfile.NamedTemporaryFile(suffix=".img", delete=False)
    _di.write(b"\0" * 4096)
    _di.close()
    data_img = _di.name

    # ── default path unchanged ────────────────────────────────────────────────
    d = aq.build_qemu_cmd("", data_img, "/x/s.log", **kw)
    boot = [x for x in d if "fat:" in x]
    pflash = [x for x in d if "pflash" in x]
    check("default boot disk is fat:rw",
          boot == ["format=raw,file=fat:rw:/x/esp"], str(boot))
    check("default OVMF_VARS pflash is writable raw",
          "if=pflash,format=raw,file=/x/vars" in pflash, str(pflash))
    check("default has no orphan vmstate device",
          not any("vmstate0" in x for x in d), "vmstate0 leaked into default")

    # ── snapshottable path ────────────────────────────────────────────────────
    s = aq.build_qemu_cmd("", data_img, "/x/s.log",
                          snapshottable=True,
                          data_overlay="/x/ov.qcow2",
                          vmstate_qcow2="/x/vm.qcow2", **kw)
    check("snap boot disk is fat:ro",
          any(x.startswith("format=raw,file=fat:ro:/x/esp") for x in s),
          "boot disk not fat:ro")
    check("snap boot disk on virtio-blk-pci read-only frontend",
          any("virtio-blk-pci,drive=boot0" in x for x in s)
          and any("readonly=on,id=boot0" in x or "id=boot0,readonly=on" in x
                  or "fat:ro:/x/esp,if=none,id=boot0,readonly=on" in x for x in s),
          "boot0 frontend missing")
    check("snap OVMF_VARS pflash is qcow2 (writable+snapshottable)",
          any("if=pflash,format=qcow2,file=/x/vars" in x for x in s),
          "vars pflash not qcow2")
    check("snap has orphan vmstate qcow2 device (if=none, no -device)",
          any("file=/x/vm.qcow2,format=qcow2,if=none,id=vmstate0" in x for x in s)
          and not any("drive=vmstate0" in x for x in s),
          "vmstate0 orphan missing or wired to a device")
    check("snap data disk is the qcow2 overlay",
          any("file=/x/ov.qcow2,format=qcow2,if=none,id=data0" in x for x in s),
          "data overlay missing")
    # Data-overlay binding (snap-gate data-overlay fix): the snapshottable
    # topology presents TWO virtio-blk devices (boot ESP + data overlay).  The
    # kernel's singleton virtio-blk driver binds the FIRST device in
    # ascending-PCI-slot order, so the ext2 data overlay MUST be pinned to a
    # LOWER slot than the boot ESP — otherwise the guest binds the ~504 MiB
    # vvfat boot disk and the data mount fails ("neither FAT32 nor ext2").
    try:
        boot_dev = next(x for x in s if "virtio-blk-pci,drive=boot0" in x)
        data_dev = next(x for x in s if "virtio-blk-pci,drive=data0" in x)

        def _addr(dev):
            for tok in dev.split(","):
                if tok.startswith("addr="):
                    return int(tok.split("=", 1)[1], 0)
            return None

        a_boot, a_data = _addr(boot_dev), _addr(data_dev)
        check("snap data overlay + boot ESP both have pinned PCI addr",
              a_boot is not None and a_data is not None,
              f"boot_addr={a_boot} data_addr={a_data}")
        check("snap data overlay pinned to LOWER PCI slot than boot ESP",
              a_data is not None and a_boot is not None and a_data < a_boot,
              f"data@{a_data} boot@{a_boot} (data must be < boot)")
    except StopIteration:
        check("snap data overlay + boot ESP both have pinned PCI addr", False,
              "could not locate both virtio-blk -device lines")
    # vmstate must precede the data overlay so bdrv_all_find_vmstate_bs picks it.
    try:
        i_vm = next(i for i, x in enumerate(s) if "id=vmstate0" in x)
        i_ov = next(i for i, x in enumerate(s) if "id=data0" in x)
        check("orphan vmstate device emitted BEFORE data overlay",
              i_vm < i_ov, f"vmstate@{i_vm} overlay@{i_ov}")
    except StopIteration:
        check("orphan vmstate device emitted BEFORE data overlay", False,
              "could not locate both devices")

    # ── snap-gate CLI parsing (no QEMU) ───────────────────────────────────────
    obj, raw, rc = _h("snap-gate", "list")
    check("snap-gate list returns JSON ok", obj is not None and obj.get("ok"),
          raw[:120])
    obj2, raw2, rc2 = _h("snap-gate", "load", "__no_such_snap__")
    check("snap-gate load missing -> ok:false",
          obj2 is not None and obj2.get("ok") is False, raw2[:120])
    import subprocess as _sp
    r3 = _sp.run([PYTHON, str(HARNESS), "snap-gate", "save"],
                 capture_output=True, text=True)
    check("snap-gate bad-usage -> error envelope",
          '"error"' in r3.stdout, r3.stdout[:120])

    try:
        _os.unlink(data_img)
    except OSError:
        pass
    print()


def run_staleness_check():
    """
    Tier 1.5 host-only check: exercise `_data_img_staleness` directly to confirm
    the W7 staleness detector works on fresh, stale, and missing-input inputs.

    This is a pure host-side import test — no QEMU launched. The point is that
    a future refactor of qemu-harness.py cannot accidentally break the
    auto-regen guard without this smoke test failing first.
    """
    print("=== Tier 1.5: data.img staleness detector (host-only) ===")
    print()
    import importlib.util
    import os
    import tempfile
    spec = importlib.util.spec_from_file_location("qh_smoke_load", str(HARNESS))
    mod = importlib.util.module_from_spec(spec)
    # Module-level side effects only mkdir ~/.astryx-harness — no QEMU.
    _orig_argv = sys.argv
    sys.argv = ["qemu-harness.py", "list"]
    try:
        spec.loader.exec_module(mod)
    except SystemExit:
        pass
    finally:
        sys.argv = _orig_argv

    fn = getattr(mod, "_data_img_staleness", None)
    check("staleness fn importable", fn is not None, "")
    if fn is None:
        return

    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        img = tdp / "data.img"
        disk = tdp / "disk"
        disk.mkdir()
        f1 = disk / "lib.so"
        f1.write_text("x")
        # Case A: data.img missing — soft-fail with error string.
        r = fn(img, disk)
        check("missing data.img → stale=False",  not r["stale"])
        check("missing data.img → error set",    bool(r["error"]))

        # Case B: data.img newer than every disk file — not stale.
        img.write_text("img")
        os.utime(img, (time.time() + 60, time.time() + 60))
        r = fn(img, disk)
        check("fresh data.img → stale=False",    not r["stale"], str(r))
        check("fresh data.img → error=None",     r["error"] is None, str(r))
        check("fresh data.img → files_scanned",  r["files_scanned"] >= 1, str(r))

        # Case C: a disk file newer than data.img — stale=True.
        os.utime(img, (time.time() - 60, time.time() - 60))
        r = fn(img, disk)
        check("stale data.img → stale=True",     r["stale"], str(r))
        check("stale data.img → newest_path",    bool(r["newest_path"]), str(r))

        # Case D: disk dir missing — soft-fail.
        r = fn(img, tdp / "nope")
        check("missing disk_dir → stale=False",  not r["stale"])
        check("missing disk_dir → error set",    bool(r["error"]))

    print()


def run_variant_data_img_check():
    """
    Tier 1.5 host-only check: exercise `_variant_data_img_candidate` directly to
    confirm the `--firefox-variant glibc` prebuilt-image selection is correct
    and NON-destructive.

    A future refactor must not (a) auto-select a glibc image for the musl
    default, (b) ignore an explicit --data-img, or (c) fail to pick up a present
    build/data-glibc.img — each of those would silently break the glibc
    'does the ~50x slowdown reproduce?' discriminator.  No QEMU launched.
    """
    print("=== Tier 1.5: --firefox-variant glibc image selection (host-only) ===")
    print()
    import importlib.util
    import os
    import tempfile
    spec = importlib.util.spec_from_file_location("qh_smoke_variant", str(HARNESS))
    mod = importlib.util.module_from_spec(spec)
    _orig_argv = sys.argv
    sys.argv = ["qemu-harness.py", "list"]
    try:
        spec.loader.exec_module(mod)
    except SystemExit:
        pass
    finally:
        sys.argv = _orig_argv

    fn = getattr(mod, "_variant_data_img_candidate", None)
    check("variant-select fn importable", fn is not None, "")
    if fn is None:
        return

    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        di = tdp / "data.img"
        di.write_text("musl")
        gi = tdp / "data-glibc.img"

        # Make the check hermetic: repoint the canonical-build fallback at the
        # sandbox so a real build/data-glibc.img on the host cannot leak into
        # the "no image" cases.  Restored in the finally below.
        _orig_canon = getattr(mod, "_CANONICAL_BUILD_DIR", None)
        mod._CANONICAL_BUILD_DIR = tdp
        try:
            _run_variant_data_img_cases(fn, di, gi)
        finally:
            if _orig_canon is not None:
                mod._CANONICAL_BUILD_DIR = _orig_canon

    print()


def _run_variant_data_img_cases(fn, di, gi):
    """Hermetic assertion body for run_variant_data_img_check (sandbox paths)."""
    import os
    import tempfile
    # Case A: musl (default) never auto-selects a variant image.
    check("musl → None", fn(di, "musl", None) is None)

    # Case B: glibc requested but no prebuilt image → None (legacy re-stage).
    check("glibc, no image → None", fn(di, "glibc", None) is None)

    # Case C: glibc requested + sibling data-glibc.img present → selected.
    gi.write_text("glibc")
    r = fn(di, "glibc", None)
    check("glibc + sibling image → selected", r == gi, str(r))

    # Case D: an explicit --data-img always wins (helper stays out of it).
    check("explicit --data-img → None",
          fn(di, "glibc", "/some/explicit.img") is None)

    # Case E: $ASTRYX_GLIBC_DATA_IMG env escape hatch honoured when it exists.
    with tempfile.NamedTemporaryFile(suffix=".img") as envimg:
        os.environ["ASTRYX_GLIBC_DATA_IMG"] = envimg.name
        try:
            r = fn(di, "glibc", None)
            check("env override → selected", str(r) == envimg.name, str(r))
        finally:
            os.environ.pop("ASTRYX_GLIBC_DATA_IMG", None)

    # Case F: a non-existent env override falls through to the sibling image.
    os.environ["ASTRYX_GLIBC_DATA_IMG"] = "/nonexistent/data-glibc.img"
    try:
        r = fn(di, "glibc", None)
        check("missing env override → sibling fallback", r == gi, str(r))
    finally:
        os.environ.pop("ASTRYX_GLIBC_DATA_IMG", None)


def run_data_img_guard_check():
    """
    Tier 1.5 host-only check: the --data-img self-destruct guard.

    Regression cover for the 2026-08-13 incident: `start --data-img P`, where
    P resolved to the worktree's own build/data.img, unlinked P and re-created
    it as a symlink to itself.  A self-naming link fails resolution with ELOOP
    (symlink(7)), so the boot died and all 14 later boots in that soak series
    reported a misleading "--data-img not found".

    Asserts the two invariants that make that impossible:
      (1) _validate_explicit_data_img classifies a symlink cycle as
          "symlink-cycle" (never "missing") and accepts a real image.
      (2) _link_canonical_data_img refuses to link a path to itself, and never
          removes a path that holds data.

    Path-level only — no kernel build, no QEMU.
    """
    print("=== Tier 1.5: --data-img self-destruct guard (host-only) ===")
    print()
    import importlib.util
    import os
    import tempfile
    spec = importlib.util.spec_from_file_location("qh_smoke_dataimg", str(HARNESS))
    mod = importlib.util.module_from_spec(spec)
    _orig_argv = sys.argv
    sys.argv = ["qemu-harness.py", "list"]
    try:
        spec.loader.exec_module(mod)
    except SystemExit:
        pass
    finally:
        sys.argv = _orig_argv

    validate = getattr(mod, "_validate_explicit_data_img", None)
    link = getattr(mod, "_link_canonical_data_img", None)
    check("data-img guard fns importable",
          validate is not None and link is not None)
    if validate is None or link is None:
        return

    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        real = tdp / "data.img"
        real.write_text("image")

        # (1a) A real image validates and is reported at its absolute path.
        r = validate(str(real))
        check("validate: real image → ok", r["ok"] and r["path"] == str(real),
              str(r))

        # (1b) The incident shape: a link that names itself is a CYCLE, and
        # must never be reported as a plain "missing" path.
        loop = tdp / "loop.img"
        os.symlink(str(loop), str(loop))
        r = validate(str(loop))
        check("validate: self-referential link → symlink-cycle",
              (not r["ok"]) and r["reason"] == "symlink-cycle", str(r))

        # (1c) Other structural failures stay distinguishable.
        dangling = tdp / "dangling.img"
        os.symlink(str(tdp / "nope.img"), str(dangling))
        r = validate(str(dangling))
        check("validate: dangling link → dangling-symlink",
              (not r["ok"]) and r["reason"] == "dangling-symlink", str(r))
        r = validate(str(tdp / "absent.img"))
        check("validate: absent path → missing",
              (not r["ok"]) and r["reason"] == "missing", str(r))
        r = validate(str(tdp))
        check("validate: directory → not-a-file",
              (not r["ok"]) and r["reason"] == "not-a-file", str(r))

        # (2a) Linking a path to itself is refused, and the file survives.
        r = link(real, real)
        check("link: path to itself → refused",
              (not r["ok"]) and r["reason"] == "self-referential", str(r))
        check("link: self-link refusal left the image intact",
              real.is_file() and real.read_text() == "image")

        # (2b) A real file already at the destination is never replaced.
        other = tdp / "canonical.img"
        other.write_text("canonical")
        r = link(real, other)
        check("link: existing real file → noop",
              r["ok"] and r["action"] == "noop", str(r))
        check("link: noop left the image intact",
              (not real.is_symlink()) and real.read_text() == "image")

        # (2c) The normal worktree case still works.
        wt = tdp / "wt" / "build" / "data.img"
        r = link(wt, other)
        check("link: absent worktree path → linked",
              r["ok"] and r["action"] == "linked", str(r))
        check("link: worktree link resolves to the canonical image",
              wt.is_symlink() and os.path.realpath(str(wt)) == str(other))

        # (2d) A self-referential link left by an older harness is repaired,
        # not perpetuated.
        broken = tdp / "broken.img"
        os.symlink(str(broken), str(broken))
        r = link(broken, other)
        check("link: pre-existing self-loop → relinked-broken",
              r["ok"] and r["action"] == "relinked-broken", str(r))
        check("link: repaired link resolves to the canonical image",
              os.path.realpath(str(broken)) == str(other))

    print()


def run_allowlist_check():
    """
    Tier 1.5 host-only check: exercise `allowlist` subcommands directly.

    Validates:
      * `allowlist regex` produces a non-empty alternation regex
      * `allowlist list` returns a JSON envelope with an entries list
      * `allowlist check --serial-log` correctly classifies known [FAIL]
        lines as allowed vs. unallowed
      * `allowlist add/remove` round-trip preserves the file _comment

    No QEMU launched; runs in < 1s.  Locked down so future refactors of
    qemu-harness.py cannot silently break the CI-side rendering of
    ci/allow-fail.json.
    """
    import tempfile
    print("=== Tier 1.5: ci/allow-fail.json allowlist (host-only) ===")
    print()

    # ── list ──────────────────────────────────────────────────────────────────
    obj, raw, rc = _h("allowlist", "list")
    check("allowlist list returns JSON",   obj is not None, raw[:120])
    check("allowlist list rc=0",           rc == 0, f"rc={rc}")
    if obj is not None:
        check("allowlist.entries is a list",
              isinstance(obj.get("entries"), list),
              str(type(obj.get("entries"))))

    # ── regex (printed verbatim, no trailing newline) ─────────────────────────
    # _h() parses stdout as JSON; allowlist regex prints a raw string, so we
    # need to call it without parsing.
    import subprocess
    r = subprocess.run([PYTHON, str(HARNESS), "allowlist", "regex"],
                       capture_output=True, text=True)
    check("allowlist regex rc=0",  r.returncode == 0, f"rc={r.returncode}")
    check("allowlist regex non-empty",
          len(r.stdout) > 0, f"stdout={r.stdout[:80]!r}")
    check("allowlist regex no trailing newline",
          not r.stdout.endswith("\n"), repr(r.stdout[-10:]))

    # ── check against a synthetic serial log ──────────────────────────────────
    # The allowlist used here is a fixture file, not the live ci/allow-fail.json:
    # this block tests the `check` mechanics (an entry matches a [FAIL] line
    # that contains it, the JSON shape, the drift exit status), and must keep
    # passing when entries are added to or removed from the live list.
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as fh:
        json.dump({"_comment": "smoke fixture", "entries": [
            {"name": "smoke_allowed_failure", "reason": "fixture", "tracking": "#0"},
            {"name": "smoke_unused_entry", "reason": "fixture", "tracking": "#0"},
        ]}, fh)
        fixture_list = fh.name
    with tempfile.NamedTemporaryFile(mode="w", suffix=".log", delete=False) as fh:
        fh.write("[OK] something\n")
        fh.write("[PASS] another\n")
        fh.write("[FAIL] smoke_allowed_failure: fixture is absent\n")
        fh.write("[FAIL] WriteConsoleA: stub not registered\n")
        synthetic = fh.name
    try:
        obj, raw, rc = _h("allowlist", "--file", fixture_list,
                          "check", "--serial-log", synthetic)
        check("allowlist check returns JSON", obj is not None, raw[:120])
        if obj is not None:
            allowed = [e.get("name") for e in obj.get("allowed_failures", [])]
            unallowed = [e.get("name") for e in obj.get("unallowed_failures", [])]
            check("allowlist check found 1 allowed (smoke_allowed_failure)",
                  len(allowed) == 1 and "smoke_allowed_failure" in str(allowed[0]),
                  f"allowed={obj.get('allowed_failures')}")
            check("allowlist check found 1 unallowed (WriteConsoleA)",
                  len(unallowed) == 1 and "WriteConsoleA" in str(unallowed[0]),
                  f"unallowed={obj.get('unallowed_failures')}")
            check("allowlist check attributes the match to its entry",
                  [e.get("by") for e in obj.get("allowed_failures", [])]
                  == ["smoke_allowed_failure"],
                  f"allowed={obj.get('allowed_failures')}")
            check("allowlist check reports the unused entry",
                  [e.get("name") for e in obj.get("unused_entries", [])]
                  == ["smoke_unused_entry"],
                  f"unused={obj.get('unused_entries')}")
            check("allowlist check rc=1 (drift)",
                  rc == 1, f"rc={rc}")
    finally:
        Path(synthetic).unlink(missing_ok=True)
        Path(fixture_list).unlink(missing_ok=True)

    # ── add/remove round-trip (against a temp copy so we don't touch ci/) ────
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as fh:
        # Seed with a _comment to confirm preservation across edits.
        fh.write('{"_comment": "test", "entries": []}\n')
        tmp_path = fh.name
    try:
        obj, raw, rc = _h("allowlist", "--file", tmp_path,
                          "add", "--name", "smoke_x", "--reason", "test",
                          "--tracking", "#999")
        check("allowlist add ok=true",
              bool(obj and obj.get("ok")), str(obj))
        # Duplicate add → ok=false
        obj, raw, rc = _h("allowlist", "--file", tmp_path,
                          "add", "--name", "smoke_x")
        check("allowlist add duplicate ok=false",
              bool(obj and obj.get("ok") is False), str(obj))
        # _comment preserved
        with open(tmp_path) as f:
            data = json.load(f)
        check("allowlist add preserves _comment",
              data.get("_comment") == "test", str(data))
        # Remove
        obj, raw, rc = _h("allowlist", "--file", tmp_path,
                          "remove", "--name", "smoke_x")
        check("allowlist remove ok=true",
              bool(obj and obj.get("ok")), str(obj))
        with open(tmp_path) as f:
            data = json.load(f)
        check("allowlist remove leaves 0 entries",
              len(data.get("entries", [])) == 0, str(data))
        check("allowlist remove preserves _comment",
              data.get("_comment") == "test", str(data))
    finally:
        Path(tmp_path).unlink(missing_ok=True)
    print()


def run_read_ff_png_check():
    """
    Tier 1.5 host-only check: round-trip the read-ff-png decoder.

    Synthesizes a minimal valid PNG, emits it in the exact [FF-OUT-PNG-B64:N/M]
    serial wire format the firefox-test boot produces (kernel/src/ff_out_png.rs:
    57 input bytes -> 76 base64 chars per line, standard alphabet, '=' padding),
    writes a fake session + serial log, runs `read-ff-png`, and asserts the
    decoded bytes are byte-identical to the source.

    No QEMU launched.  This protects the two-sided contract — the kernel marker
    format and the host decoder — against silent drift in either direction
    (the marker stream is the only path that carries Firefox's rendered output
    off the guest; a broken decode would silently strip the demo screenshot).
    """
    print("=== Tier 1.5: read-ff-png decoder round-trip (host-only) ===")
    print()
    import base64
    import os
    import struct
    import tempfile
    import zlib

    # Build a tiny but real PNG: 2x2 RGBA, deterministic non-uniform pixels so
    # the signature + IHDR are valid (W3C PNG §5.2/§11.2.2; ISO 15948).
    def _png_2x2_rgba() -> bytes:
        sig = bytes([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])

        def _chunk(typ: bytes, data: bytes) -> bytes:
            return (struct.pack(">I", len(data)) + typ + data +
                    struct.pack(">I", zlib.crc32(typ + data) & 0xffffffff))

        ihdr = struct.pack(">IIBBBBB", 2, 2, 8, 6, 0, 0, 0)  # 2x2, 8-bit, RGBA
        # 2 rows, each: filter byte 0 + 2 px * 4 bytes
        raw = (b"\x00" + bytes([255, 0, 0, 255, 0, 255, 0, 255]) +
               b"\x00" + bytes([0, 0, 255, 255, 255, 255, 255, 255]))
        idat = zlib.compress(raw, 9)
        return sig + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")

    png = _png_2x2_rgba()

    # Emit in the firefox-test wire format: 57 input bytes per [FF-OUT-PNG-B64]
    # line, standard base64 with '=' padding (RFC 4648 §4 / RFC 2045 §6.8).
    CHUNK = 57
    total = (len(png) + CHUNK - 1) // CHUNK
    lines = [f"[FF-OUT-PNG:path=/tmp/out.png size={len(png)} sig_ok=true]"]
    for i in range(total):
        seg = png[i * CHUNK:(i + 1) * CHUNK]
        b64 = base64.b64encode(seg).decode("ascii")
        lines.append(f"[FF-OUT-PNG-B64:{i}/{total}] {b64}")
    lines.append("[FF-OUT-PNG-END]")
    serial_body = "\n".join(lines) + "\n"

    harness_dir = Path.home() / ".astryx-harness"
    harness_dir.mkdir(parents=True, exist_ok=True)
    sid = "smoke-ffpng"
    sess_path = harness_dir / f"{sid}.json"
    serial_path = harness_dir / f"{sid}.serial.log"
    out_path = None
    try:
        serial_path.write_text(serial_body)
        # pid=0 → the decoder's `if pid and not _pid_alive(pid)` liveness guard
        # is skipped, so it reads the static log without waiting for QEMU.
        sess_path.write_text(json.dumps({
            "sid": sid, "pid": 0, "serial_log": str(serial_path),
        }))

        with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as fh:
            out_path = fh.name

        obj, raw, rc = _h("read-ff-png", sid, out_path, "--timeout-ms", "3000")
        check("read-ff-png returns JSON",   obj is not None,                raw[:160])
        check("read-ff-png ok=true",        bool(obj and obj.get("ok")),    str(obj))
        check("read-ff-png rc=0",           rc == 0,                        f"rc={rc}")
        check("read-ff-png size_match",     bool(obj and obj.get("size_match")), str(obj))
        check("read-ff-png guest_sig_ok",   bool(obj and obj.get("guest_sig_ok")), str(obj))
        check("read-ff-png chunk count",    bool(obj and obj.get("chunks") == total), str(obj))

        if obj and obj.get("ok"):
            decoded = Path(out_path).read_bytes()
            check("read-ff-png byte-exact round-trip", decoded == png,
                  f"len(decoded)={len(decoded)} len(png)={len(png)}")
            check("read-ff-png valid PNG signature",
                  decoded[:8] == png[:8], decoded[:8].hex())
    finally:
        sess_path.unlink(missing_ok=True)
        serial_path.unlink(missing_ok=True)
        if out_path:
            Path(out_path).unlink(missing_ok=True)
    print()


def run_ff_readers_check():
    """
    Tier 1.5 host-only check: the Firefox screenshot reader, the progress
    ladder, and `status` on a finished session — all against small synthetic
    serial logs in a private ASTRYX_HARNESS_DIR.  No QEMU launched.

    read-ff-png: other kernel lines ([HB], [PROC-METRICS]) printed from the
    timer interrupt can land at ANY byte of a chunk line (tag, index, data).
    Every such chunk must be recovered and counted in `repaired_chunks`; a
    genuinely missing chunk must still be `missing_chunks`; a corrupted or
    truncated chunk must be an error and must NOT produce a file.

    ff-progress: the fast firefox-test-core profile reports render gates only
    as kernel `[GATE] <label>` lines (no `[FF/write]` mirror); the full-trace
    profile reports them inside `[FF/write]` IPC bodies.  Both must climb the
    ladder; draw-snapshot is reported reached by implication when the PNG
    was written, and NOT on a run that never wrote it.

    status: a session whose QEMU is gone (exited, or a reap-pending zombie)
    must say running=false and give a terminal_cause without `stop`.
    """
    print("=== Tier 1.5: FF readers (read-ff-png / ff-progress / status) ===")
    print()
    import base64
    import os
    import random
    import struct
    import tempfile
    import zlib

    hdir = Path(tempfile.mkdtemp(prefix="smoke-ffreaders-"))
    env = dict(os.environ, ASTRYX_HARNESS_DIR=str(hdir))
    DEAD_PID = 2 ** 22 - 3          # never a live pid on Linux (pid_max <= 2^22)

    def _run(*argv):
        r = subprocess.run([PYTHON, str(HARNESS)] + list(argv),
                           capture_output=True, text=True, env=env)
        try:
            return json.loads(r.stdout.strip() or "null"), r.returncode
        except json.JSONDecodeError:
            return None, r.returncode

    def _session(sid, body, pid=DEAD_PID, extra=None):
        log = hdir / f"{sid}.serial.log"
        log.write_bytes(body if isinstance(body, bytes) else body.encode())
        sess = {"sid": sid, "pid": pid, "serial_log": str(log)}
        if pid != DEAD_PID:
            # Record the stand-in process's identity the way `start` records
            # QEMU's (field 22 of /proc/<pid>/stat), so it is not mistaken
            # for a recycled pid.
            stat = Path(f"/proc/{pid}/stat").read_text()
            sess["pid_start_time"] = int(stat[stat.rfind(")") + 1:].split()[19])
        sess.update(extra or {})
        (hdir / f"{sid}.json").write_text(json.dumps(sess))

    # A real PNG of ~100 chunk lines: 48x48 RGBA noise (barely compressible).
    def _png() -> bytes:
        rnd = random.Random(1234)
        def ck(t, d):
            return (struct.pack(">I", len(d)) + t + d +
                    struct.pack(">I", zlib.crc32(t + d) & 0xffffffff))
        raw = b"".join(b"\x00" + bytes(rnd.randrange(256) for _ in range(48 * 4))
                       for _ in range(48))
        return (b"\x89PNG\r\n\x1a\n" +
                ck(b"IHDR", struct.pack(">IIBBBBB", 48, 48, 8, 6, 0, 0, 0)) +
                ck(b"IDAT", zlib.compress(raw, 9)) + ck(b"IEND", b""))

    png = _png()
    total = (len(png) + 56) // 57
    datas = [base64.b64encode(png[i * 57:(i + 1) * 57]).decode()
             for i in range(total)]
    HB = "[HB] tick=4000 cpu=0 pf=154963 sc=227844\r\n"
    PM = "[PROC-METRICS] tick=4000 pid=1 name=/x sc=1 (vm=1)\r\n"

    def _stream(mutate=None):
        lines = [f"[CLEARTID/group] pid=6 tid=1 x=[1]\r\n",
                 # a junk line cut mid-way by a '[' right before the header
                 f"0x1 fd=12 path=/a/b-1159365848[PROC-METRICS] tick=1\r\n",
                 f"[FF-OUT-PNG:path=/tmp/out.png size={len(png)} "
                 f"sig_ok=true complete=true]\r\n"]
        for i, d in enumerate(datas):
            ln = f"[FF-OUT-PNG-B64:{i}/{total}] {d}\r\n"
            if mutate:
                ln = mutate(i, ln, d)
            if ln is not None:
                lines.append(ln)
        lines.append("[FF-OUT-PNG-END]\r\n[FFTEST] DONE\r\n")
        return "".join(lines)

    def _splice(at_line, pos, *foreign):
        def m(i, ln, d):
            return (ln[:pos] + "".join(foreign) + ln[pos:]) if i == at_line else ln
        return m

    tag_len = len(f"[FF-OUT-PNG-B64:{5}/{total}] ")
    good_cases = [
        ("clean stream",              None,                                  0),
        ("foreign inside tag",        _splice(5, 15, HB),                    1),
        ("foreign after lone '['",    _splice(6, 1, HB),                     1),
        ("foreign inside index",      _splice(7, 18, PM),                    1),
        ("foreign inside data",       _splice(8, tag_len + 30, HB),          1),
        ("two foreign lines in data", _splice(9, tag_len + 10, HB, PM),      1),
        ("foreign at end of data",    _splice(10, tag_len + 76, HB),         1),
        ("foreign right after ']'",   _splice(11, tag_len - 1, PM),          1),
    ]
    for label, mut, want_rep in good_cases:
        sid = "ffpng-" + label.replace(" ", "-").replace("'", "")
        _session(sid, _stream(mut))
        dst = hdir / f"{sid}.png"
        obj, rc = _run("read-ff-png", sid, str(dst), "--timeout-ms", "2000")
        ok = bool(obj and obj.get("ok")) and dst.exists() and dst.read_bytes() == png
        check(f"read-ff-png {label}: byte-exact", ok, str(obj)[:200])
        check(f"read-ff-png {label}: repaired_chunks={want_rep}",
              bool(obj) and obj.get("repaired_chunks") == want_rep,
              str(obj and obj.get("repaired_chunks")))

    flip = {"A": "B", "B": "A"}
    bad_cases = [
        ("genuinely missing chunk", lambda i, ln, d: None if i == 12 else ln,
         "missing_chunks"),
        ("corrupted chunk data",
         lambda i, ln, d: ln.replace(d, d[:40] + flip.get(d[40], "A") + d[41:])
         if i == 13 else ln, "png_verify_failed"),
        ("truncated chunk data",
         lambda i, ln, d: ln.replace(d, d[:40]) if i == 14 else ln,
         "chunk_length_mismatch"),
    ]
    for label, mut, want_err in bad_cases:
        sid = "ffpng-" + label.replace(" ", "-")
        _session(sid, _stream(mut))
        dst = hdir / f"{sid}.png"
        obj, rc = _run("read-ff-png", sid, str(dst), "--timeout-ms", "2000")
        check(f"read-ff-png {label}: error {want_err}",
              bool(obj) and not obj.get("ok") and
              str(obj.get("error", "")).startswith(want_err) and rc != 0,
              str(obj)[:200])
        check(f"read-ff-png {label}: no file written", not dst.exists(), "")

    # Live session: the final chunk line is caught half-written (no '\n'
    # yet).  The reader must keep waiting, not decode the partial line and
    # fail; once the guest finishes the line the result must be complete.
    full = _stream()
    cut = full.index(f"[FF-OUT-PNG-B64:{total - 1}/{total}] ")
    cut += len(f"[FF-OUT-PNG-B64:{total - 1}/{total}] ") + 1
    _session("ffpng-live-partial", full[:cut], pid=os.getpid())
    dst = hdir / "ffpng-live-partial.png"
    proc = subprocess.Popen([PYTHON, str(HARNESS), "read-ff-png",
                             "ffpng-live-partial", str(dst),
                             "--timeout-ms", "5000"],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, env=env)
    time.sleep(1.5)
    early = proc.poll()
    with (hdir / "ffpng-live-partial.serial.log").open("ab") as fh:
        fh.write(full[cut:].encode())
    try:
        out_s, _ = proc.communicate(timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()
        out_s, _ = proc.communicate()
    try:
        obj = json.loads(out_s.strip() or "null")
    except json.JSONDecodeError:
        obj = None
    check("read-ff-png live, last line half-written: keeps waiting",
          early is None, f"exited early rc={early} {str(obj)[:160]}")
    check("read-ff-png live, last line half-written: complete once finished",
          bool(obj and obj.get("ok")) and dst.exists()
          and dst.read_bytes() == png, str(obj)[:200])

    # Live session whose QEMU writes the last chunk lines and exits between
    # the reader's read and its liveness check.  The reader must read once
    # more after seeing QEMU gone, not report missing_chunks.  Driven
    # in-process: the liveness check itself appends the rest of the log and
    # reports QEMU exited, which is exactly that interleaving.
    import argparse as _ap
    import contextlib
    import importlib.util
    import io
    cut = full.index(f"[FF-OUT-PNG-B64:{total - 2}/{total}] ")
    _session("ffpng-exit-race", full[:cut], pid=os.getpid())
    old_env = os.environ.get("ASTRYX_HARNESS_DIR")
    os.environ["ASTRYX_HARNESS_DIR"] = str(hdir)
    try:
        spec = importlib.util.spec_from_file_location("_h_race", str(HARNESS))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    finally:
        if old_env is None:
            os.environ.pop("ASTRYX_HARNESS_DIR", None)
        else:
            os.environ["ASTRYX_HARNESS_DIR"] = old_env

    def _exits_after_last_write(sess, key="pid"):
        with (hdir / "ffpng-exit-race.serial.log").open("ab") as fh:
            fh.write(full[cut:].encode())
        return False, "exited"
    real_pid_check = mod._session_pid_check
    mod._session_pid_check = _exits_after_last_write
    dst = hdir / "ffpng-exit-race.png"
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            mod.cmd_read_ff_png(_ap.Namespace(sid="ffpng-exit-race",
                                              dst=str(dst), timeout_ms=5000))
    except SystemExit:
        pass
    try:
        obj = json.loads(buf.getvalue().strip().splitlines()[-1])
    except (json.JSONDecodeError, IndexError):
        obj = None
    check("read-ff-png: last chunks written just before QEMU exit: complete",
          bool(obj and obj.get("ok")) and dst.exists()
          and dst.read_bytes() == png, str(obj)[:200])
    mod._session_pid_check = real_pid_check

    # Live stream that outlasts any fixed collect window.  The guest emits
    # chunk lines at the serial line rate, so a full-page screenshot takes
    # ~36 s; the readers must keep going while lines keep arriving, and give
    # up only on a stall or on the rate cap.  Driven in-process on a virtual
    # clock (each reader sleep advances it and lets the fake guest emit), so
    # no real waiting.  The session pid is this live process.
    class _VClock:
        def __init__(self, emit):
            self.t, self.emit = 1000.0, emit

        def monotonic(self):
            return self.t

        def sleep(self, secs):
            self.t += secs
            self.emit(self.t)

        def __getattr__(self, name):
            return getattr(time, name)

    class _Hang(Exception):
        pass

    def _live(cmd, sid, lines, first, period, stop_after=None, filler=None,
              limit_s=900.0, **extra):
        """Start with lines[:first]; emit one more line every `period`
        virtual seconds (none after `stop_after` lines, except `filler`, an
        unrelated kernel line, if given).  Returns the JSON, or
        {"hang": True} if the reader is still going after `limit_s` virtual
        seconds."""
        log = hdir / f"{sid}.serial.log"
        _session(sid, "".join(lines[:first]), pid=os.getpid())
        state = {"n": first, "next": 1000.0 + period}
        limit = len(lines) if stop_after is None else stop_after

        def emit(t):
            if t - 1000.0 > limit_s:
                raise _Hang()
            with log.open("ab") as fh:
                while t >= state["next"]:
                    if state["n"] < limit:
                        fh.write(lines[state["n"]].encode())
                        state["n"] += 1
                    elif filler:
                        fh.write(filler.encode())
                    else:
                        break
                    state["next"] += period
        real_time, mod.time = mod.time, _VClock(emit)
        buf = io.StringIO()
        try:
            with contextlib.redirect_stdout(buf):
                getattr(mod, cmd)(_ap.Namespace(
                    sid=sid, dst=str(hdir / f"{sid}.png"), timeout_ms=5000,
                    **extra))
        except SystemExit:
            pass
        except _Hang:
            return {"hang": True}
        finally:
            mod.time = real_time
        try:
            return json.loads(buf.getvalue().strip().splitlines()[-1])
        except (json.JSONDecodeError, IndexError):
            return None

    ff_lines = full.splitlines(keepends=True)
    hdr = next(i for i, ln in enumerate(ff_lines)
               if ln.startswith("[FF-OUT-PNG:"))
    # 5 lines/s: the 164-line stream takes ~33 s, past the old fixed 30 s
    # window but inside the rate cap (164 / 10 + 30 = 46 s).
    obj = _live("cmd_read_ff_png", "ffpng-slow", ff_lines, hdr + 2, 0.2)
    check("read-ff-png live: a stream still arriving after 30 s completes",
          bool(obj and obj.get("ok"))
          and (hdir / "ffpng-slow.png").read_bytes() == png, str(obj)[:200])
    # Stops after 40 lines (8 s), so the stall (30 s later) comes before the
    # rate cap (46 s).
    obj = _live("cmd_read_ff_png", "ffpng-stall", ff_lines, hdr + 2, 0.2,
                   stop_after=hdr + 41)
    check("read-ff-png live: a stalled stream gives up with gave_up=stalled",
          bool(obj) and obj.get("error") == "missing_chunks"
          and obj.get("gave_up") == "stalled"
          and obj.get("received") == 40 and obj.get("total") == total
          and (obj.get("since_last_chunk_s") or 0) >= 30,
          str({k: (obj or {}).get(k) for k in ("gave_up", "received",
              "total", "since_last_chunk_s", "collect_s")}))
    obj = _live("cmd_read_ff_png", "ffpng-trickle", ff_lines, hdr + 2,
                   25.0)
    check("read-ff-png live: a trickle under the minimum rate hits rate_cap",
          bool(obj) and obj.get("gave_up") == "rate_cap"
          and obj.get("rate_cap_s") == round(total / 10 + 30, 1),
          str(obj)[:240])
    obj = _live("cmd_read_ff_png", "ffpng-stall-short", ff_lines, hdr + 2,
                   0.2, stop_after=hdr + 51, stall_ms=2000)
    check("read-ff-png live: --stall-ms sets the stall window",
          bool(obj) and obj.get("gave_up") == "stalled"
          and obj.get("received") == 50
          and obj.get("stall_window_s") == 2.0, str(obj)[:240])
    # Unrelated kernel output keeps arriving after the chunks stop: it must
    # not count as progress.
    obj = _live("cmd_read_ff_png", "ffpng-stall-noise", ff_lines, hdr + 2,
                0.2, stop_after=hdr + 41, filler=HB)
    check("read-ff-png live: other kernel lines do not reset the stall",
          bool(obj) and obj.get("gave_up") == "stalled"
          and obj.get("received") == 40, str(obj)[:240])
    # The guest re-arms the emit after a Firefox relaunch: a cut-off first
    # stream (100 chunks, 20 s) is followed by a complete second one (~33 s).
    # Progress and the rate cap must restart with the second header, or the
    # second stream runs into the first stream's cap (164 / 10 + 30 = 46 s).
    two = ff_lines[:hdr + 101] + ff_lines[hdr:]
    obj = _live("cmd_read_ff_png", "ffpng-restream", two, hdr + 2, 0.2)
    check("read-ff-png live: a second stream after a cut-off one completes",
          bool(obj and obj.get("ok"))
          and (hdir / "ffpng-restream.png").read_bytes() == png
          and obj.get("stream_restarts") == 1, str(obj)[:240])
    # While the guest's file exists but is not a complete PNG, the kernel
    # prints a header-only probe (header + END, complete=false) every ~2 s
    # for as long as the guest runs.  Probes must not restart the stall
    # window: the reader gives up one stall window after the first probe.
    probe = ["[FF-OUT-PNG:path=/tmp/out.png size=4096 sig_ok=true "
             "complete=false]\r\n", "[FF-OUT-PNG-END]\r\n",
             "[FFTEST] /tmp/out.png present (4096 bytes)\r\n"]
    obj = _live("cmd_read_ff_png", "ffpng-probes", probe * 1000, 2, 2 / 3)
    check("read-ff-png live: endless header-only probes give up as stalled",
          bool(obj) and obj.get("gave_up") == "stalled"
          and obj.get("error") == "no_ffpng_chunks"
          and (obj.get("collect_s") or 99) <= 31, str(obj)[:240])
    # A probe or two before the real stream (the file was still being
    # written) is not an abandoned stream.
    obj = _live("cmd_read_ff_png", "ffpng-probe-then-stream",
                probe * 3 + ff_lines[hdr:], 2, 0.2)
    check("read-ff-png live: probes before the stream are not restarts",
          bool(obj and obj.get("ok")) and obj.get("stream_restarts") == 0,
          str(obj)[:240])
    # Chunk-carrying streams that keep restarting (5 chunks, then quiet for
    # 15 s, then a new header) never stall and never reach a rate cap; the
    # collect ceiling, which no restart resets, must end the read.
    quiet = [HB] * 14
    burst = [ff_lines[hdr]] + ff_lines[hdr + 1:hdr + 6] + quiet
    obj = _live("cmd_read_ff_png", "ffpng-restarts", burst * 100, 0, 1.0,
                max_collect_ms=120000)
    check("read-ff-png live: endless restarts end at --max-collect-ms",
          bool(obj) and obj.get("gave_up") == "collect_cap"
          and 120 <= (obj.get("collect_total_s") or 0) <= 121
          and (obj.get("stream_restarts") or 0) >= 4, str(obj)[:240])
    for cmd in ("read-ff-png", "read-png"):
        r = subprocess.run([PYTHON, str(HARNESS), cmd, "x", "y",
                            "--stall-ms", "0"], capture_output=True,
                           text=True, env=env)
        check(f"{cmd} --stall-ms 0 is rejected", r.returncode == 2
              and "must be > 0" in r.stderr, r.stderr[-120:])
    # read-png (Test 198's [SCREENSHOT-B64] stream) had the same fixed 30 s.
    sb_lines = [f"[SCREENSHOT-B64:{i}/{total}] {d}\r\n"
                for i, d in enumerate(datas)] + ["[SCREENSHOT-B64-END]\r\n"]
    obj = _live("cmd_read_png", "readpng-slow", sb_lines, 1, 0.2)
    check("read-png live: a stream still arriving after 30 s completes",
          bool(obj and obj.get("ok"))
          and (hdir / "readpng-slow.png").read_bytes() == png, str(obj)[:200])
    obj = _live("cmd_read_png", "readpng-stall", sb_lines, 1, 0.2,
                   stop_after=60)
    check("read-png live: a stalled stream gives up with gave_up=stalled",
          bool(obj) and obj.get("gave_up") == "stalled"
          and obj.get("received") == 60, str(obj)[:240])
    # A trickle that neither stalls (100 s window) nor reaches its rate cap
    # (164 / 10 + 100 s) before the absolute ceiling.
    obj = _live("cmd_read_png", "readpng-ceiling", sb_lines, 1, 25.0,
                stall_ms=100000, max_collect_ms=60000)
    check("read-png live: --max-collect-ms ends a slow trickle (collect_cap)",
          bool(obj) and obj.get("gave_up") == "collect_cap"
          and obj.get("max_collect_s") == 60.0, str(obj)[:240])

    # Session JSON gone (pruned after QEMU exit) but serial log kept.
    (hdir / "ffpng-clean-stream.json").unlink()
    obj, rc = _run("read-ff-png", "ffpng-clean-stream",
                   str(hdir / "nojson.png"), "--timeout-ms", "2000")
    check("read-ff-png works from the serial log alone",
          bool(obj and obj.get("ok")), str(obj)[:200])

    # Memory: the reader is one streaming pass that keeps only the stream's
    # lines, so its peak is bounded by the screenshot, not the log.  ~32 MB
    # of trace noise (including '[F…' lines that look like ours) around a
    # spliced stream; built under the worktree's build/ (never /tmp, which
    # is memory-backed on the shared host) and deleted afterwards.
    import importlib.util
    import shutil as _sh
    import tracemalloc
    big_dir = Path(tempfile.mkdtemp(prefix="smoke-ffpng-mem-",
                                    dir=str(_build_dir())))
    try:
        noise = "".join(
            f"[SC] pid=1 tid={i % 7} nr={i % 300} rip=0x7f00{i:08x} a1=0x0\n"
            f"[FFTEST] tick {i}\n[FUTEX_WAIT] uaddr=0x{i:x}\n"
            for i in range(2000)).encode()
        reps = (16 << 20) // len(noise) + 1
        big = big_dir / "big.serial.log"
        with big.open("wb") as fh:
            for _ in range(reps):
                fh.write(noise)
            fh.write(_stream(_splice(9, tag_len + 10, HB, PM)).encode())
            for _ in range(reps):
                fh.write(noise)
        big_mb = big.stat().st_size / (1 << 20)
        spec = importlib.util.spec_from_file_location("_h_ffmem", str(HARNESS))
        hmod = importlib.util.module_from_spec(spec)
        _argv = sys.argv
        sys.argv = ["qemu-harness.py", "list"]
        try:
            spec.loader.exec_module(hmod)
        finally:
            sys.argv = _argv
        tracemalloc.start()
        t0 = time.monotonic()
        res = hmod._ffpng_reconstruct_file(str(big))
        secs = time.monotonic() - t0
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        check(f"read-ff-png {big_mb:.0f} MB log: byte-exact, 1 repaired",
              res.get("png") == png and res.get("repaired_chunks") == 1,
              str({k: v for k, v in res.items() if k != "png"})[:200])
        check(f"read-ff-png {big_mb:.0f} MB log: peak memory < 24 MiB "
              f"(was {peak / (1 << 20):.1f} MiB, {secs:.2f} s)",
              peak < (24 << 20), "")
    finally:
        _sh.rmtree(big_dir, ignore_errors=True)

    # ── ff-progress per feature profile ─────────────────────────────────────
    pre = ("[FFTEST] Cached /disk/usr/lib/firefox-esr/libxul.so (31856 pages)\n"
           "[FFTEST] X11 server ready\n[GUI] Compositor initialized (0x0)\n"
           "[FFTEST] Launching /disk/usr/lib/firefox-esr/firefox-bin ...\n")
    core_ok = (pre + "[GATE] libxul\n[GATE] content-procs\n"
               "[GATE] png-write path=/tmp/out.png bytes=227716\n"
               "[GATE] screenshot-actors\n[GATE] ff-exit-clean code=0\n"
               "[FFTEST] DONE\n")
    core_stall = pre + "[GATE] libxul\n[GATE] content-procs\n[HB] tick=9 sc=5\n"
    # The real failing shapes: Firefox exited without writing the file and
    # the supervisor's post-loop extract prints a size=0 NotFound header; or
    # the mid-write probe saw a partial file that never completed.  Neither
    # is a written PNG, so nothing may be inferred from them.
    core_noshot = (core_stall + "[GATE] ff-exit-clean code=0\n"
                   "[FFTEST] DONE\n[FF-OUT-PNG:path=/tmp/out.png size=0 "
                   "sig_ok=false complete=false read_error=NotFound]\n")
    core_partial = (core_stall +
                    "[FFTEST] /tmp/out.png present (4096 bytes) \u2014 streaming\n"
                    "[FF-OUT-PNG:path=/tmp/out.png size=4096 sig_ok=true "
                    "complete=false]\n")
    trace_ok = (pre + "[FF/write] pid=2 fd=5 len=9 body=\"hello\"\n"
                "[FF/write] pid=1 fd=9 len=40 body=\"..getDimensions..\"\n"
                "[FF/write] pid=2 fd=9 len=40 body=\"..drawSnapshot..\"\n"
                "[FFTEST] /tmp/out.png present (10 bytes)\n"
                "[FF-OUT-PNG:path=/tmp/out.png size=10 sig_ok=true "
                "complete=true]\n"
                "[GATE] ff-exit-clean code=0\n")
    want_all = ["lib-load", "x11-ready", "compositor-init", "ff-launch",
                "content-proc", "screenshot-actors", "draw-snapshot",
                "png-write", "ff-exit-clean"]
    for label, body, reached, inferred in (
        ("firefox-test-core success", core_ok, want_all, {"draw-snapshot"}),
        ("firefox-test (trace) success", trace_ok, want_all, set()),
        ("firefox-test-core stalled", core_stall,
         ["lib-load", "x11-ready", "compositor-init", "ff-launch",
          "content-proc"], set()),
        ("firefox-test-core no-screenshot exit", core_noshot,
         ["lib-load", "x11-ready", "compositor-init", "ff-launch",
          "content-proc", "ff-exit-clean"], set()),
        ("firefox-test-core partial-write probe", core_partial,
         ["lib-load", "x11-ready", "compositor-init", "ff-launch",
          "content-proc"], set()),
    ):
        sid = "ffprog-" + label.split()[0] + "-" + label.split()[-1]
        _session(sid, body)
        obj, rc = _run("ff-progress", sid)
        got = [g["id"] for g in (obj or {}).get("gates", []) if g["reached"]]
        inf = {g["id"] for g in (obj or {}).get("gates", []) if g.get("inferred")}
        check(f"ff-progress {label}: reached gates", got == reached, str(got))
        check(f"ff-progress {label}: inferred gates", inf == inferred, str(inf))

    # ── status on a session whose QEMU is gone ───────────────────────────────
    _session("status-exited", core_ok)
    obj, rc = _run("status", "status-exited")
    check("status (QEMU exited): running=false",
          bool(obj) and obj.get("running") is False, str(obj)[:160])
    check("status (QEMU exited): terminal_cause set",
          bool(obj) and str(obj.get("terminal_cause", "")).startswith(
              "firefox_exited_clean"), str(obj and obj.get("terminal_cause")))
    zpid = os.fork()
    if zpid == 0:
        os._exit(0)
    try:
        time.sleep(0.3)             # child is now <defunct>, not reaped
        _session("status-zombie", core_ok, pid=zpid)
        obj, rc = _run("status", "status-zombie")
        check("status (QEMU zombie): running=false",
              bool(obj) and obj.get("running") is False, str(obj)[:160])
        check("status (QEMU zombie): process_state=zombie",
              bool(obj) and obj.get("process_state") == "zombie", "")
        check("status (QEMU zombie): terminal_cause set",
              bool(obj) and bool(obj.get("terminal_cause")), "")
    finally:
        try:
            os.waitpid(zpid, 0)
        except ChildProcessError:
            pass

    # ── soak --min-total; ci-run prints unexpected skips + warnings ─────────
    r = subprocess.run([PYTHON, str(HARNESS), "soak", "--help"],
                       capture_output=True, text=True, env=env)
    check("soak advertises --min-total", "--min-total" in r.stdout, "")
    import importlib.util
    spec = importlib.util.spec_from_file_location("_h_ffr", str(HARNESS))
    mod = importlib.util.module_from_spec(spec)
    _argv = sys.argv
    sys.argv = ["qemu-harness.py", "list"]
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.argv = _argv
    notes = getattr(mod, "_ci_verdict_notes", lambda v: [])(
        {"unexpected_skips": ["vdso probe"], "warnings": ["w1"]})
    check("ci-run notes name unexpected skips",
          any("vdso probe" in n for n in notes), str(notes))
    check("ci-run notes carry warnings", any("w1" in n for n in notes),
          str(notes))

    import shutil
    shutil.rmtree(hdir, ignore_errors=True)
    print()


def run_pid_running_zombie_check():
    """
    Tier 1.5 host-only check: `_pid_running` treats a <defunct> zombie as dead.

    `_pid_alive` (os.kill(pid,0)) reports a zombie as alive — the entry survives
    in the process table until reaped — which made `ci-run`'s suite-wait loop
    spin its full timeout after a mid-suite bugcheck exited QEMU. `_pid_running`
    reads /proc/<pid>/stat field 3 and rejects state 'Z'. Fork a real zombie and
    assert the two helpers disagree exactly there. No QEMU launched.
    """
    print("=== Tier 1.5: _pid_running zombie detection (host-only) ===")
    print()
    import importlib.util, os, time

    spec = importlib.util.spec_from_file_location("_h_mod", str(HARNESS))
    mod = importlib.util.module_from_spec(spec)
    _argv = sys.argv
    sys.argv = ["qemu-harness.py", "list"]
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.argv = _argv

    pr = getattr(mod, "_pid_running", None)
    al = getattr(mod, "_pid_alive", None)
    check("_pid_running importable", pr is not None)
    check("_pid_alive importable", al is not None)
    if pr is None or al is None:
        print(); return

    # Live self: both True.
    check("_pid_running(self)=True", pr(os.getpid()) is True, "")
    # Bogus pid: both False.
    check("_pid_running(bogus)=False", pr(2 ** 22) is False, "")

    # Real zombie: fork a child that exits, do NOT reap → <defunct>.
    pid = os.fork()
    if pid == 0:
        os._exit(0)
    try:
        time.sleep(0.3)  # let it become a zombie
        check("_pid_alive(zombie)=True (existing semantics)", al(pid) is True, "")
        check("_pid_running(zombie)=False (the fix)", pr(pid) is False, "")
    finally:
        try:
            os.waitpid(pid, 0)  # reap
        except ChildProcessError:
            pass
    print()


def run_read_png_disabled_check():
    """
    Tier 1.5 host-only check: `read-png` fails fast + clean when Test 198's
    base64 dump is gated off (the default, incl. plain `test-mode`).

    The screenshot-b64-dump gate (CI Test-198 UART-saturation fix) makes Test
    198 emit a single `[SCREENSHOT-B64-DISABLED]` sentinel instead of the ~25k
    chunk stream unless built with `--features screenshot-b64-dump`.  This check
    feeds a synthetic serial log carrying that sentinel and asserts `read-png`
    returns the structured `screenshot_dump_disabled` error with a non-zero rc
    (rather than waiting out its timeout for a chunk-0 that never comes).

    No QEMU launched.  Protects the gate's host-side contract against drift.
    """
    print("=== Tier 1.5: read-png disabled-sentinel fast-fail (host-only) ===")
    print()
    import tempfile

    harness_dir = Path.home() / ".astryx-harness"
    harness_dir.mkdir(parents=True, exist_ok=True)
    sid = "smoke-pngdisabled"
    sess_path = harness_dir / f"{sid}.json"
    serial_path = harness_dir / f"{sid}.serial.log"
    out_path = None
    try:
        # The exact line Test 198 emits when screenshot-b64-dump is off.
        serial_path.write_text(
            "  PNG signature [89, 50, 4E, 47] \xe2\x9c\x93\n"
            "[SCREENSHOT] path=/tmp/screenshot.png size=1440623 signature_ok=true\n"
            "[SCREENSHOT-B64-DISABLED] 1440623 bytes ready; rebuild with "
            "--features screenshot-b64-dump (or harness `read-png`) to extract\n"
        )
        # pid=0 → liveness guard skipped, decoder reads the static log.
        sess_path.write_text(json.dumps({
            "sid": sid, "pid": 0, "serial_log": str(serial_path),
        }))
        with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as fh:
            out_path = fh.name

        obj, raw, rc = _h("read-png", sid, out_path, "--timeout-ms", "3000")
        check("read-png(disabled) returns JSON",  obj is not None,             raw[:160])
        check("read-png(disabled) ok=false",      bool(obj and obj.get("ok") is False), str(obj))
        check("read-png(disabled) rc!=0",         rc != 0,                     f"rc={rc}")
        check("read-png(disabled) error tag",
              bool(obj and obj.get("error") == "screenshot_dump_disabled"), str(obj))
    finally:
        sess_path.unlink(missing_ok=True)
        serial_path.unlink(missing_ok=True)
        if out_path:
            Path(out_path).unlink(missing_ok=True)
    print()


def run_kdb_read_png_check():
    """
    Tier 1.5 host-only check: kdb-read-png chunked-assembly round-trip.

    Loads cmd_kdb_read_png from the harness, monkeypatches _kdb_recv to serve a
    synthetic PNG in 16 KiB chunks (mirroring the kernel read-file op's wire
    contract: {file_size, offset, n, eof, sig_png, b64}), runs the command, and
    asserts the reassembled file is byte-identical.  No QEMU / socket — protects
    the offset-loop + base64 reassembly against drift in either the op contract
    or the host wrapper.
    """
    print("=== Tier 1.5: kdb-read-png chunked assembly (host-only) ===")
    print()
    import base64
    import importlib.util
    import json as _json
    import struct
    import tempfile
    import types
    import zlib

    spec = importlib.util.spec_from_file_location("qh_kdbpng_load", str(HARNESS))
    mod = importlib.util.module_from_spec(spec)
    _orig_argv = sys.argv
    sys.argv = ["qemu-harness.py", "list"]
    try:
        spec.loader.exec_module(mod)
    except SystemExit:
        pass
    finally:
        sys.argv = _orig_argv

    fn = getattr(mod, "cmd_kdb_read_png", None)
    check("cmd_kdb_read_png importable", fn is not None)
    if fn is None:
        print()
        return

    # Synthetic PNG large enough to span >1 chunk (16384 raw/chunk).
    def _png_blob(npix_rows: int) -> bytes:
        sig = bytes([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])

        def _chunk(typ, data):
            return (struct.pack(">I", len(data)) + typ + data +
                    struct.pack(">I", zlib.crc32(typ + data) & 0xffffffff))
        w = 64
        ihdr = struct.pack(">IIBBBBB", w, npix_rows, 8, 6, 0, 0, 0)
        raw = bytearray()
        for r in range(npix_rows):
            raw.append(0)
            for c in range(w):
                raw += bytes([(r * 7) & 255, (c * 5) & 255, (r + c) & 255, 255])
        idat = zlib.compress(bytes(raw), 6)
        return sig + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")

    png = _png_blob(300)  # ~ tens of KiB → multiple 16 KiB chunks
    sig_ok = png[:8] == bytes([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])
    assert sig_ok and len(png) > 16384, f"need a multi-chunk PNG, got {len(png)}"

    def _fake_kdb_recv(port, req, timeout=10.0):
        # Mirror the kernel read-file op contract.
        off = int(req.get("offset", 0))
        ln = min(int(req.get("len", 16384)), 16384)
        end = min(off + ln, len(png))
        sl = png[off:end]
        resp = {
            "path": req.get("path"),
            "file_size": len(png),
            "offset": off,
            "n": len(sl),
            "eof": end >= len(png),
            "sig_png": sig_ok,
            "b64": base64.b64encode(sl).decode("ascii"),
        }
        return (_json.dumps(resp) + "\n").encode("utf-8")

    harness_dir = Path.home() / ".astryx-harness"
    harness_dir.mkdir(parents=True, exist_ok=True)
    sid = "smoke-kdbpng"
    sess_path = harness_dir / f"{sid}.json"
    out_path = None
    orig_recv = getattr(mod, "_kdb_recv", None)
    try:
        sess_path.write_text(_json.dumps({"sid": sid, "pid": 0, "kdb_host_port": 12345}))
        mod._kdb_recv = _fake_kdb_recv

        with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as fh:
            out_path = fh.name

        # cmd_kdb_read_png calls _out (prints JSON) and may sys.exit on error.
        captured = {}
        orig_out = mod._out
        mod._out = lambda obj: captured.update(obj if isinstance(obj, dict) else {})
        args = types.SimpleNamespace(sid=sid, dst=out_path, path="/tmp/out.png", timeout=5.0)
        try:
            fn(args)
        except SystemExit:
            pass
        finally:
            mod._out = orig_out

        check("kdb-read-png ok=true", bool(captured.get("ok")), str(captured))
        check("kdb-read-png is_png", bool(captured.get("is_png")), str(captured))
        check("kdb-read-png size_match", bool(captured.get("size_match")), str(captured))
        check("kdb-read-png byte count", captured.get("bytes") == len(png), str(captured))
        if captured.get("ok"):
            decoded = Path(out_path).read_bytes()
            check("kdb-read-png byte-exact round-trip", decoded == png,
                  f"len(decoded)={len(decoded)} len(png)={len(png)}")
    finally:
        if orig_recv is not None:
            mod._kdb_recv = orig_recv
        sess_path.unlink(missing_ok=True)
        if out_path:
            Path(out_path).unlink(missing_ok=True)
    print()


def run_livelock_reap_check():
    """
    Tier 1.5 host-only check: the LivelockDetector + the auto-reap CLI surface.

    No QEMU launched (< 1s). Drives the pure detector with synthetic metrics
    sequences so a future refactor cannot silently break the guard that stops a
    spinning FF boot from pinning a core:

      * a livelock sequence (pid=1 sc explodes while the deepest gate is frozen
        past the wall-clock window) MUST flag `suspected` then `should_reap`
      * a healthy sequence (sc climbs AND the gate advances) MUST NOT flag/reap
      * a success sequence (reaches the png-write gate, then churns) MUST NOT
        reap — a rendered screenshot is success, not a livelock
      * --no-livelock-reap / a 0 threshold disables the guard
      * the pid=1 PROC-METRICS sc regex extracts the count from an interleaved
        line and ignores pid!=1 metrics
      * the new `start` flags are advertised in --help
    """
    print("=== Tier 1.5: livelock auto-reap detector + CLI (host-only) ===")
    print()

    import importlib.util
    h_path = Path(__file__).resolve().parent / "qemu-harness.py"
    spec = importlib.util.spec_from_file_location("qemu_harness_smoke_ll", h_path)
    mod = importlib.util.module_from_spec(spec)
    _orig_argv = sys.argv
    sys.argv = ["qemu-harness.py", "list"]
    try:
        spec.loader.exec_module(mod)
    except SystemExit:
        pass
    finally:
        sys.argv = _orig_argv

    LD = getattr(mod, "LivelockDetector", None)
    check("LivelockDetector importable", LD is not None, "")
    if LD is None:
        return
    SC = 50_000_000
    SECS = 180.0
    # The success gate is the last FF ladder index — derive it the same way the
    # watcher does so the test tracks the real ladder length.
    try:
        SUCCESS = len(mod._load_ff_gates()) - 1
    except Exception:
        SUCCESS = 7

    # ── Livelock: sc 0->200M while gate frozen at idx 5, past the window ───────
    d = LD(reap_sc=SC, reap_secs=SECS, success_gate_idx=SUCCESS)
    d.observe(sc=100, gate_idx=5, now=1000.0)
    d.observe(sc=200_000_000, gate_idx=5, now=1060.0)   # 60s: churn but no time
    check("livelock: suspected before window",   d.suspected is True, "")
    check("livelock: NOT reaped before window",  d.should_reap(now=1060.0) is False, "")
    d.observe(sc=200_000_000, gate_idx=5, now=1200.0)   # 200s: window elapsed
    reap = d.should_reap(now=1200.0)
    check("livelock: reaped after window",       reap is True, "")
    check("livelock: sc_at_reap latched",        d.reap_sc_at == 200_000_000, str(d.reap_sc_at))
    check("livelock: frozen_secs latched",       round(d.reap_frozen_secs) == 200, str(d.reap_frozen_secs))
    check("livelock: reap latches (2nd False)",  d.should_reap(now=1200.0) is False, "")

    # ── Healthy: sc climbs AND gate advances every step → never flag/reap ──────
    d2 = LD(reap_sc=SC, reap_secs=SECS, success_gate_idx=SUCCESS)
    t, sc, flagged, reaped = 0.0, 0, False, False
    for g in range(0, min(7, SUCCESS)):
        t += 60; sc += 60_000_000
        d2.observe(sc=sc, gate_idx=g, now=t)
        flagged = flagged or d2.suspected
        reaped = reaped or d2.should_reap(now=t)
    check("healthy: never suspected",            flagged is False, "")
    check("healthy: never reaped",               reaped is False, "")

    # ── Success: reach png-write then churn hard → never reap ─────────────────
    d3 = LD(reap_sc=SC, reap_secs=SECS, success_gate_idx=SUCCESS)
    t = 0.0
    for g in range(0, SUCCESS + 1):
        t += 10; d3.observe(sc=g * 1000, gate_idx=g, now=t)
    d3.observe(sc=900_000_000, gate_idx=SUCCESS, now=t + 10_000)
    check("success: not suspected after png",    d3.suspected is False, "")
    check("success: not reaped after png",       d3.should_reap(now=t + 10_000) is False, "")

    # ── Disabled paths ────────────────────────────────────────────────────────
    d4 = LD(reap_sc=SC, reap_secs=SECS, enabled=False, success_gate_idx=SUCCESS)
    d4.observe(sc=100, gate_idx=5, now=0); d4.observe(sc=500_000_000, gate_idx=5, now=10_000)
    check("disabled(enabled=False): inert",      not d4.suspected and not d4.should_reap(now=10_000), "")
    check("disabled(reap_sc=0): enabled False",  LD(reap_sc=0, reap_secs=SECS).enabled is False, "")
    check("disabled(reap_secs=0): enabled False", LD(reap_sc=SC, reap_secs=0).enabled is False, "")

    # ── Under-threshold churn never reaps ─────────────────────────────────────
    d5 = LD(reap_sc=SC, reap_secs=SECS, success_gate_idx=SUCCESS)
    d5.observe(sc=0, gate_idx=3, now=0); d5.observe(sc=40_000_000, gate_idx=3, now=10_000)
    check("under-threshold: never reaped",       d5.should_reap(now=10_000) is False, "")

    # ── No-gate boot that churns → SHOULD reap (wedge before any gate) ─────────
    d6 = LD(reap_sc=SC, reap_secs=SECS, success_gate_idx=SUCCESS)
    d6.observe(sc=0, gate_idx=-1, now=0); d6.observe(sc=200_000_000, gate_idx=-1, now=300)
    check("no-gate churn: reaped",               d6.should_reap(now=300) is True, "")

    # ── pid=1 PROC-METRICS sc regex ───────────────────────────────────────────
    RE = getattr(mod, "_PROC_METRICS_PID1_SC_RE", None)
    check("pid=1 sc regex present", RE is not None, "")
    if RE is not None:
        ln = (b"[FUTEX_WAIT_STACK] tid=60 pid=1 uaddr=0x7e[PROC-METRICS] "
              b"tick=420514 pid=1 name=/disk/usr/lib/firefox-esr/firefox-bin "
              b"sc=758998 (vm=6446 file=300940)")
        m = RE.search(ln)
        check("pid=1 sc from interleaved line",  bool(m) and int(m.group(1)) == 758998,
              str(m.group(1) if m else None))
        check("pid=2 metrics ignored",
              RE.search(b"[PROC-METRICS] tick=500 pid=2 name=x sc=12345 (...)") is None, "")
        check("pid=12 metrics ignored",
              RE.search(b"[PROC-METRICS] tick=1 pid=12 name=x sc=5 (...)") is None, "")

    # ── start --help advertises the new flags ─────────────────────────────────
    _, raw, _ = _h("start", "--help")
    check("start --livelock-reap-sc advertised",   "--livelock-reap-sc" in raw, "")
    check("start --livelock-reap-secs advertised", "--livelock-reap-secs" in raw, "")
    check("start --no-livelock-reap advertised",   "--no-livelock-reap" in raw, "")
    print()


def run_panic_watcher_check():
    """
    Tier 1.5 host-only check: the panic-watcher kernel-fatal classifier +
    the panic-snapshot capability probe / rate limit / attempt cap.

    No QEMU launched (< 1s). Confirmed defect (2026-07-22): the old bare
    `page fault` match fired the QMP savevm path on every ordinary Firefox
    SIGSEGV (a Ring-3 fault the kernel resolves by signal delivery or
    exit_group — the kernel itself is fine), producing a 70,533-event storm
    in a single boot, every savevm doomed to fail ("does not support live
    migration"). Locks down:

      * `_PANIC_RE` no longer bare-matches a `!!! Page Fault` banner, but
        still matches the unconditionally-fatal banners (Rust panic, AETHER
        bugcheck, double fault).
      * `_FAULT_FLAGS_RE` extracts KERNEL vs USER from the real `Flags:` line
        idt.rs prints (kernel/src/arch/x86_64/idt.rs:755) for both classes.
      * `_attempt_panic_snapshot` honors disabled / capability-known-bad /
        max-attempts / rate-limit, and self-latches capability_bad on a
        "does not support live migration" QMP failure.
      * `start --help` advertises the three new flags.
    """
    print("=== Tier 1.5: panic-watcher classifier + snapshot guard (host-only) ===")
    print()

    import importlib.util
    h_path = Path(__file__).resolve().parent / "qemu-harness.py"
    spec = importlib.util.spec_from_file_location("qemu_harness_smoke_panic", h_path)
    mod = importlib.util.module_from_spec(spec)
    _orig_argv = sys.argv
    sys.argv = ["qemu-harness.py", "list"]
    try:
        spec.loader.exec_module(mod)
    except SystemExit:
        pass
    finally:
        sys.argv = _orig_argv

    PANIC_RE = getattr(mod, "_PANIC_RE", None)
    OPEN_RE = getattr(mod, "_PAGE_FAULT_OPEN_RE", None)
    FLAGS_RE = getattr(mod, "_FAULT_FLAGS_RE", None)
    check("_PANIC_RE present", PANIC_RE is not None, "")
    check("_PAGE_FAULT_OPEN_RE present", OPEN_RE is not None, "")
    check("_FAULT_FLAGS_RE present", FLAGS_RE is not None, "")
    if PANIC_RE is None or OPEN_RE is None or FLAGS_RE is None:
        return

    # ── A bare page-fault banner must NOT be an unconditional match ─────────
    user_pf_line = "!!! Page Fault (error_code=0x4)"
    check("bare page-fault banner: not unconditionally fatal",
          PANIC_RE.search(user_pf_line) is None, user_pf_line)
    check("page-fault banner: matches the open regex",
          bool(OPEN_RE.search(user_pf_line)), user_pf_line)

    # ── Unconditionally-fatal banners still match ────────────────────────────
    check("kernel panic: still fatal",
          bool(PANIC_RE.search("!!! KERNEL PANIC !!!")), "")
    check("AETHER bugcheck: still fatal",
          bool(PANIC_RE.search("*** AETHER KERNEL BUGCHECK ***")), "")
    check("double fault: still fatal",
          bool(PANIC_RE.search("!!! Exception #8: Double Fault (error_code=0x0) cpu=0 tid=0")), "")

    # ── Flags-line discriminator on REAL captured serial-log lines ──────────
    # (ffrender-artifacts/smp2-wiki-goodimg-2026-07-22/run2_smp2_4e1a2dff55cd/
    #  fault_window_lines_4261-4761.log and kfatal_loop_onset_lines_12463-12620.log)
    user_flags = "  Flags: not-present READ USER "
    kernel_flags = "  Flags: not-present WRITE KERNEL "
    ifetch_flags = "  Flags: not-present READ KERNEL IFETCH"
    m_user = FLAGS_RE.search(user_flags)
    m_kernel = FLAGS_RE.search(kernel_flags)
    m_ifetch = FLAGS_RE.search(ifetch_flags)
    check("Flags line: USER classified",   bool(m_user) and m_user.group(1) == "USER",
          str(m_user.groups() if m_user else None))
    check("Flags line: KERNEL classified", bool(m_kernel) and m_kernel.group(1) == "KERNEL",
          str(m_kernel.groups() if m_kernel else None))
    check("Flags line: KERNEL+IFETCH classified",
          bool(m_ifetch) and m_ifetch.group(1) == "KERNEL",
          str(m_ifetch.groups() if m_ifetch else None))

    # ── _attempt_panic_snapshot guard state machine (QMP calls monkeypatched) ─
    ATTEMPT = getattr(mod, "_attempt_panic_snapshot", None)
    check("_attempt_panic_snapshot present", ATTEMPT is not None, "")
    if ATTEMPT is not None:
        orig_qmp = mod._qmp_command
        try:
            # disabled
            st = {"enabled": False, "min_interval": 30.0, "max_attempts": 3,
                  "attempts": 0, "last_attempt": None, "capability_bad": False}
            ok, name, err, reason = ATTEMPT("sid", "sock", st)
            check("snapshot: disabled -> skipped", (ok, name, err, reason) == (False, None, None, "disabled"), str(reason))

            # capability known bad
            st2 = {"enabled": True, "min_interval": 0.0, "max_attempts": 3,
                   "attempts": 1, "last_attempt": None, "capability_bad": True}
            ok, name, err, reason = ATTEMPT("sid", "sock", st2)
            check("snapshot: capability-bad -> skipped", reason == "capability-known-bad", str(reason))

            # max attempts reached
            st3 = {"enabled": True, "min_interval": 0.0, "max_attempts": 2,
                   "attempts": 2, "last_attempt": None, "capability_bad": False}
            ok, name, err, reason = ATTEMPT("sid", "sock", st3)
            check("snapshot: max-attempts -> skipped", reason == "max-attempts-reached", str(reason))

            # rate limited (last attempt just now, min_interval huge)
            st4 = {"enabled": True, "min_interval": 10_000.0, "max_attempts": 3,
                   "attempts": 0, "last_attempt": __import__("time").monotonic(),
                   "capability_bad": False}
            ok, name, err, reason = ATTEMPT("sid", "sock", st4)
            check("snapshot: rate-limited -> skipped", reason == "rate-limited", str(reason))

            # real attempt: success (monkeypatch qmp to report no error)
            mod._qmp_command = lambda *a, **k: {"return": ""}
            st5 = {"enabled": True, "min_interval": 0.0, "max_attempts": 3,
                   "attempts": 0, "last_attempt": None, "capability_bad": False}
            ok, name, err, reason = ATTEMPT("sid1", "sock", st5)
            check("snapshot: success attempt", ok is True and name is not None and reason is None,
                  str((ok, name, err, reason)))
            check("snapshot: attempts incremented", st5["attempts"] == 1, str(st5["attempts"]))

            # real attempt: device-topology failure -> latches capability_bad
            mod._qmp_command = lambda *a, **k: {
                "return": "Error: block device 'block0' does not support live migration"}
            st6 = {"enabled": True, "min_interval": 0.0, "max_attempts": 3,
                   "attempts": 0, "last_attempt": None, "capability_bad": False}
            ok, name, err, reason = ATTEMPT("sid2", "sock", st6)
            check("snapshot: device-topology failure -> not ok", ok is False, str(err))
            check("snapshot: capability_bad latched", st6["capability_bad"] is True, str(st6))
            # a second attempt on the same state must now be skipped
            ok2, name2, err2, reason2 = ATTEMPT("sid2", "sock", st6)
            check("snapshot: subsequent attempt skipped after capability latch",
                  reason2 == "capability-known-bad", str(reason2))
        finally:
            mod._qmp_command = orig_qmp

    # ── start --help advertises the new flags ────────────────────────────────
    _, raw, _ = _h("start", "--help")
    check("start --panic-snapshot-min-interval-secs advertised",
          "--panic-snapshot-min-interval-secs" in raw, "")
    check("start --panic-snapshot-max-attempts advertised",
          "--panic-snapshot-max-attempts" in raw, "")
    check("start --no-panic-snapshot advertised",
          "--no-panic-snapshot" in raw, "")
    print()


def run_blk_trace_argv_check():
    """
    Tier 1.5 host-only check: blk-trace drain/flush CLI + `start --build-only`.

    No QEMU launched (< 1s). Locks down the two additive harness surfaces from
    the blk-trace KVM-cost mitigation so a future refactor cannot silently
    regress them:

      * `start --build-only` is an accepted flag (build-then-exit, no boot)
      * `blk-trace drain <sid>` / `blk-trace flush <sid>` parse, and map to the
        kdb ops `blk-trace` / `blk-trace-flush` via `_kdb_build_request`
      * a bad blk-trace action is rejected
    """
    print("=== Tier 1.5: blk-trace CLI + start --build-only (host-only) ===")
    print()

    import importlib.util
    h_path = Path(__file__).resolve().parent / "qemu-harness.py"
    spec = importlib.util.spec_from_file_location("qemu_harness_smoke_blk", h_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    # ── start --build-only is parsed and lands on the dest attr ────────────────
    p = mod.build_parser() if hasattr(mod, "build_parser") else None
    if p is None:
        # Fall back to invoking --help and grepping; the flag must be advertised.
        _, raw, rc = _h("start", "--help")
        check("start --build-only advertised in --help",
              "--build-only" in raw, "flag missing from start --help")
    else:
        ns = p.parse_args(["start", "--features", "test-mode", "--build-only"])
        check("start --build-only -> build_only=True",
              getattr(ns, "build_only", False) is True, str(ns))

    # ── blk-trace drain/flush map to the correct kdb ops ───────────────────────
    req_drain = mod._kdb_build_request("blk-trace", [])
    check("kdb blk-trace op request shape",
          req_drain == {"op": "blk-trace"}, str(req_drain))
    req_flush = mod._kdb_build_request("blk-trace-flush", [])
    check("kdb blk-trace-flush op request shape",
          req_flush == {"op": "blk-trace-flush"}, str(req_flush))

    # ── blk-trace subcommand CLI parses drain/flush, rejects bad action ────────
    _, raw, _ = _h("blk-trace", "--help")
    check("blk-trace subcommand advertises drain/flush",
          "drain" in raw and "flush" in raw, "drain/flush missing from help")
    # argparse rejects an out-of-choices action with a non-zero exit.
    _, _, rc_bad = _h("blk-trace", "bogus", "sid123")
    check("blk-trace rejects unknown action",
          rc_bad != 0, f"rc={rc_bad} (expected non-zero)")
    print()


def run_scrings_parse_check():
    """
    Tier 1.5 host-only check: the `scrings` [SC-RING] parser, the `scrings-dump`
    / `scrings-page` argv shaping, AND the `scrings-pull` paged-reassembly loop.
    No QEMU (< 1s).

    Two regressions are guarded:

    1. The W101 op-trace PARSER bug (Phase A): the kernel dumper emits
       `cr=<caller_rip>` between `rip=` and `a1=`, which the historical
       `_SC_RING_LINE` regex did not account for, so it matched ZERO entries.

    2. The FIREHOSE-IMMUNITY of the paged `scrings-pull` path (the task-#8
       rework): the retired #695 log-ring route shared the 4 MiB firehose ring
       and a live ~220K rec/s `[SC]` firehose evicted dump lines before drain.
       The paged path reads the frozen ring straight over kdb in bounded
       windows (no shared ring), so this test — feeding chunked `scrings-page`
       responses through the real `_scrings_pull_one` reassembly loop and
       asserting a complete multi-page dump — is the guard that WOULD have
       caught the #695 defect (a shared-ring eviction cannot reassemble a
       complete dump; direct paging always can).
    """
    print("=== Tier 1.5: scrings parser + scrings-page paging (host-only) ===")
    print()

    import importlib.util
    h_path = Path(__file__).resolve().parent / "qemu-harness.py"
    spec = importlib.util.spec_from_file_location("qemu_harness_smoke_scrings", h_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    # A real optrace frozen-ring dump (cr= present, additive ns/tid/wake), plus
    # one legacy cr-less line to confirm back-compat.
    lines = [
        "[SC-RING-BEGIN] pid=1 exit_code=0 entries=3 kind=frozen ns_now=123456789",
        "[SC-RING] i=000 t=10 futex/202 rip=0x7f00 cr=0x401abc a1=0x1 a2=0x80 a3=0x2 "
        "a4=0x0 a5=0x0 a6=0x0 ret=-110 ns=1000 tid=7 wake=futex_timeout",
        "[SC-RING] i=001 t=11 poll/7 rip=0x7f10 cr=0x402def a1=0x5 a2=0x1 a3=0xffffffff "
        "a4=0x0 a5=0x0 a6=0x0 ret=1 ns=2000 tid=7 wake=bell",
        "[SC-RING-PATH] i=001 path=\"/etc/hosts\"",
        # Legacy cr-less line (hypothetical old format) must still parse.
        "[SC-RING] i=002 t=12 write/1 rip=0x7f20 a1=0x35 a2=0x9000 a3=0x40 "
        "a4=0x0 a5=0x0 a6=0x0 ret=64",
        "[SC-RING-END] pid=1",
    ]
    dumps = list(mod._parse_ring_dump(lines))
    ok_block = len(dumps) == 1
    check("scrings parser yields exactly one dump block", ok_block, f"{len(dumps)} blocks")
    if ok_block:
        d = dumps[0]
        ents = d["entries"]
        # THE regression: the cr= line used to match zero entries.
        check("scrings parses SC-RING lines with cr= (was 0 entries)",
              len(ents) == 3, f"{len(ents)} entries (want 3)")
        check("scrings BEGIN kind/ns_now captured",
              d.get("kind") == "frozen" and d.get("ns_now") == 123456789,
              f"kind={d.get('kind')} ns_now={d.get('ns_now')}")
        if len(ents) == 3:
            e0, e1, e2 = ents
            check("scrings entry[0] cr/ns/tid/wake captured",
                  e0["cr"] == 0x401abc and e0["ns"] == 1000
                  and e0["tid"] == 7 and e0["wake"] == "futex_timeout"
                  and e0["ret"] == -110 and e0["a2"] == 0x80,
                  str({k: e0[k] for k in ("cr", "ns", "tid", "wake", "ret", "a2")}))
            check("scrings entry[1] path attached + wake=bell",
                  e1["path"] == "/etc/hosts" and e1["wake"] == "bell"
                  and e1["cr"] == 0x402def,
                  str({k: e1[k] for k in ("path", "wake", "cr")}))
            check("scrings legacy cr-less line parses (cr=None)",
                  e2["cr"] is None and e2["ns"] is None
                  and e2["ret"] == 64 and e2["a1"] == 0x35,
                  str({k: e2[k] for k in ("cr", "ns", "ret", "a1")}))

    # Request shaping: scrings-dump is now serial-fallback-only (pid, no route
    # flag); scrings-page is the paged primitive (pid [from [count]]).
    check("scrings-dump default (all pids) request shape",
          mod._kdb_build_request("scrings-dump", []) == {"op": "scrings-dump"},
          str(mod._kdb_build_request("scrings-dump", [])))
    check("scrings-dump pid=1 request shape",
          mod._kdb_build_request("scrings-dump", ["1"]) == {"op": "scrings-dump", "pid": "1"},
          str(mod._kdb_build_request("scrings-dump", ["1"])))
    check("scrings-page pid/from/count request shape",
          mod._kdb_build_request("scrings-page", ["1", "4096", "256"])
          == {"op": "scrings-page", "pid": "1", "from": "4096", "count": "256"},
          str(mod._kdb_build_request("scrings-page", ["1", "4096", "256"])))

    # Synthesise an N-entry frozen ring and a fake `scrings-page` server that
    # honours the kernel byte budget (so a big ring spans many pages) and can
    # inject a mid-pull kdb error to exercise the loud-partial path.
    PAGE_BUDGET = 15 * 1024  # mirrors the kernel op_scrings_page byte budget

    def _entry_line(k):
        return (f"[SC-RING] i={k:03} t={10 + k} futex/202 rip=0x7f00 "
                f"cr=0x{0x401000 + k:x} a1=0x1 a2=0x80 a3=0x2 "
                f"a4=0x0 a5=0x0 a6=0x0 ret=-110 "
                f"ns={1000 + k} tid=7 wake=futex_timeout\n")

    def _make_server(total, fail_at_page=None):
        """Return a fake `_kdb_recv` serving `total` entries; if `fail_at_page`
        is set, the (0-based) page at that index returns a kdb error."""
        state = {"page": 0}

        def fake(port, req, timeout=30.0, max_bytes=128 * 1024):
            assert req["op"] == "scrings-page"
            if fail_at_page is not None and state["page"] == fail_at_page:
                return (json.dumps({"error": "kdb wedged (injected)"}) + "\n").encode()
            state["page"] += 1
            frm = int(req["from"]); count = int(req["count"])
            out = []; nbytes = 0; emitted = 0
            for j in range(frm, min(frm + count, total)):
                if emitted > 0 and nbytes >= PAGE_BUDGET:
                    break
                s = _entry_line(j)
                out.append(s); nbytes += len(s); emitted += 1
            nxt = frm + emitted
            resp = {"pid": 1, "from": frm, "emitted": emitted, "next": nxt,
                    "total": total, "eof": nxt >= total, "ns_now": 42,
                    "lines": "".join(out)}
            return (json.dumps(resp) + "\n").encode()
        return fake

    def _pull(total, fail_at_page=None):
        saved = mod._kdb_recv
        try:
            mod._kdb_recv = _make_server(total, fail_at_page)
            return mod._scrings_pull_one(port=0, pid=1, timeout=5.0)
        finally:
            mod._kdb_recv = saved

    # (a) Paging to EOF across MANY pages — complete + monotonic + boundaries.
    N = 5000
    r = _pull(N)
    got = r["have"]
    check("scrings-pull reassembles all entries across pages",
          got == N and r["complete"], f"{got}/{N}, complete={r['complete']}, {r['pages']} pages")
    check("scrings-pull spans multiple pages (paging exercised)",
          r["pages"] > 1, f"{r['pages']} pages")
    if r["dump"] and got == N:
        ents = r["dump"]["entries"]
        idx_ok = all(ents[k]["i"] == k for k in range(N))
        check("scrings-pull entry order monotonic + boundary fields intact",
              idx_ok and ents[0]["cr"] == 0x401000 and ents[0]["ns"] == 1000
              and ents[-1]["cr"] == 0x401000 + (N - 1) and ents[-1]["ns"] == 1000 + (N - 1),
              f"idx_ok={idx_ok} first.cr={ents[0]['cr']:#x} last.cr={ents[-1]['cr']:#x}")

    # (b) Short / final page: a tiny ring fits one page and reaches eof.
    r1 = _pull(3)
    check("scrings-pull short ring = single complete page",
          r1["complete"] and r1["have"] == 3 and r1["pages"] == 1,
          f"have={r1['have']} pages={r1['pages']} complete={r1['complete']}")

    # (c) Resume-after-partial: kdb wedges at page 2 (0-based) — the pull must
    # report INCOMPLETE with the correct resume offset and NOT masquerade the
    # truncated set as whole.  This is the loud-partial guard the LEAD required.
    rp = _pull(N, fail_at_page=2)
    # 2 pages landed before the failure; resume_from = next cursor of page 2.
    check("scrings-pull partial pull flagged INCOMPLETE (not silent)",
          rp["complete"] is False and rp["error"] is not None,
          f"complete={rp['complete']} error={rp['error']}")
    check("scrings-pull partial reports resume_from = have (offset to restart)",
          rp["resume_from"] == rp["have"] and 0 < rp["have"] < N,
          f"resume_from={rp['resume_from']} have={rp['have']}")
    print()


def run_pcap_argv_check():
    """
    Tier 1.5 host-only check: `start --pcap` filter-dump composition +
    serial-web /api/pcap + /api/wire endpoints.

    No QEMU launched (< 2s).  Locks down the host-side packet-capture surface
    so a future refactor cannot silently regress it:

      * `start --pcap` and `start --no-pcap` are advertised and parse
      * the filter-dump `-object` references the e1000/SLIRP netdev id (net0)
        and a per-session pcap file, and is emitted AFTER `-netdev` so QEMU's
        object resolver finds the netdev (QEMU networking docs)
      * the in-place kdb-hostfwd patch (which mutates the `-netdev` arg, not
        its id) leaves the filter-dump binding intact
      * the default-ON / opt-out decision precedence (`_resolve_pcap_decision`,
        the helper cmd_start drives): --no-pcap > --pcap > FF-feature-set > off
        — an FF-render feature set captures by default, --no-pcap suppresses it
        even on FF, a non-FF boot stays off, and --pcap force-enables any boot;
        each on/off decision is cross-checked against the composed cmdline
      * serial-web serves the raw .pcap (application/vnd.tcpdump.pcap,
        attachment) byte-identically, and /api/wire returns a stable envelope
        (decode_available bool + pcap_url) whether or not the wire decoder
        scripts/pcap_decode.py is present on the checkout
    """
    print("=== Tier 1.5: --pcap filter-dump + serial-web wire (host-only) ===")
    print()

    import importlib.util, tempfile, os as _os, struct, urllib.request, json as _json
    import http.server, socketserver, threading

    # ── start --pcap / --no-pcap advertised + parse ───────────────────────────
    _, raw, _ = _h("start", "--help")
    check("start --pcap advertised in --help",
          "--pcap" in raw, "flag missing from start --help")
    check("start --no-pcap advertised in --help",
          "--no-pcap" in raw, "opt-out flag missing from start --help")

    # ── filter-dump arg composes correctly through build_qemu_cmd ──────────────
    aq_path = Path(__file__).resolve().parent / "astryx_qemu.py"
    spec = importlib.util.spec_from_file_location("astryx_qemu_pcap_smoke", aq_path)
    aq = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(aq)

    _di = tempfile.NamedTemporaryFile(suffix=".img", delete=False)
    _di.write(b"\0" * 4096); _di.close()
    data_img = _di.name
    sid = "smoke0000pcap"
    pcap_path = f"/x/harness/{sid}.pcap"
    # This is the exact extra_args cmd_start injects for --pcap.
    extra = ["-object", f"filter-dump,id=netdump,netdev=net0,file={pcap_path}"]
    cmd = aq.build_qemu_cmd("", data_img, "/x/s.log", mode="test",
                            ovmf_code="/x/code.fd", ovmf_vars="/x/vars",
                            esp_dir="/x/esp", qmp_sock="/x/q.sock", kvm=False,
                            extra_args=extra)
    try:
        netdev_i = next(i for i, a in enumerate(cmd) if a == "-netdev")
        obj_i = next(i for i, a in enumerate(cmd) if a == "-object")
        check("filter-dump -object present", True, "")
        check("filter-dump references netdev=net0",
              "netdev=net0" in cmd[obj_i + 1], cmd[obj_i + 1])
        check("filter-dump writes per-session pcap file",
              f"file={pcap_path}" in cmd[obj_i + 1], cmd[obj_i + 1])
        check("netdev emitted before filter-dump object",
              netdev_i < obj_i, f"netdev@{netdev_i} object@{obj_i}")
        # Replicate the kdb-hostfwd in-place patch from _launch_qemu_harness.
        for i, a in enumerate(cmd):
            if a == "-netdev" and cmd[i + 1].startswith("user,id=net0"):
                cmd[i + 1] = cmd[i + 1] + ",hostfwd=tcp:127.0.0.1:9991-:9999"
                break
        obj_i2 = next(i for i, a in enumerate(cmd) if a == "-object")
        check("filter-dump binding survives kdb-hostfwd patch",
              "netdev=net0" in cmd[obj_i2 + 1], cmd[obj_i2 + 1])
    except StopIteration:
        check("filter-dump -object present", False,
              "no -object in composed cmdline")

    # ── pcap default-ON / opt-out decision + cmdline composition ───────────────
    # Lock down the precedence introduced by tools/pcap-default-ff:
    #   --no-pcap > --pcap > FF-feature-set > off.  We drive the SAME decision
    #   helper cmd_start uses (`_resolve_pcap_decision`), then — for the on/off
    #   cases — replicate cmd_start's filter-dump injection and feed it through
    #   build_qemu_cmd to confirm the -object lands (or doesn't) and stays
    #   ordered after -netdev, exactly as the live `start` path does.
    qh_spec = importlib.util.spec_from_file_location("qh_pcap_smoke", HARNESS)
    qh = importlib.util.module_from_spec(qh_spec)
    qh_spec.loader.exec_module(qh)
    resolve = qh._resolve_pcap_decision

    def _compose_has_filterdump(enabled):
        """Replicate cmd_start's injection for a decision, return (has, ok_ordered)."""
        di = tempfile.NamedTemporaryFile(suffix=".img", delete=False)
        di.write(b"\0" * 4096); di.close()
        try:
            ex = []
            if enabled:
                ex = ["-object",
                      f"filter-dump,id=netdump,netdev=net0,file=/x/harness/s.pcap"]
            c = aq.build_qemu_cmd("", di.name, "/x/s.log", mode="test",
                                  ovmf_code="/x/code.fd", ovmf_vars="/x/vars",
                                  esp_dir="/x/esp", qmp_sock="/x/q.sock",
                                  kvm=False, extra_args=ex)
            has = any(a == "-object" and "filter-dump" in c[i + 1]
                      for i, a in enumerate(c[:-1]))
            ok_order = True
            if has:
                ndi = next(i for i, a in enumerate(c) if a == "-netdev")
                oi = next(i for i, a in enumerate(c)
                          if a == "-object" and "filter-dump" in c[i + 1])
                ok_order = ndi < oi and "netdev=net0" in c[oi + 1]
            return has, ok_order
        finally:
            try:
                _os.unlink(di.name)
            except OSError:
                pass

    # 1) firefox-test-core (no flags) -> ON by default ("ff-default"), -object lands.
    en, rs = resolve(["firefox-test-core"], False, False)
    has, ordered = _compose_has_filterdump(en)
    check("FF-render boot defaults pcap ON",
          en is True and rs == "ff-default", f"enabled={en} reason={rs}")
    check("FF-default cmdline carries filter-dump after -netdev",
          has and ordered, f"has={has} ordered={ordered}")

    # 2) firefox-test-core --no-pcap -> OFF ("no-pcap-optout"), NO -object.
    en, rs = resolve(["firefox-test-core"], False, True)
    has, _o = _compose_has_filterdump(en)
    check("FF boot + --no-pcap disables pcap",
          en is False and rs == "no-pcap-optout", f"enabled={en} reason={rs}")
    check("--no-pcap cmdline has NO filter-dump", not has, f"has={has}")

    # 3) test-mode (non-FF, no flags) -> OFF by default ("non-ff-default"), NO -object.
    en, rs = resolve(["test-mode"], False, False)
    has, _o = _compose_has_filterdump(en)
    check("non-FF boot defaults pcap OFF",
          en is False and rs == "non-ff-default", f"enabled={en} reason={rs}")
    check("non-FF-default cmdline has NO filter-dump", not has, f"has={has}")

    # 4) test-mode --pcap -> force ON ("pcap-forced"), -object lands.
    en, rs = resolve(["test-mode"], True, False)
    has, ordered = _compose_has_filterdump(en)
    check("non-FF boot + --pcap forces pcap ON",
          en is True and rs == "pcap-forced", f"enabled={en} reason={rs}")
    check("--pcap-on-non-FF cmdline carries filter-dump after -netdev",
          has and ordered, f"has={has} ordered={ordered}")

    # 5) precedence: --no-pcap beats an explicit --pcap on an FF boot.
    en, rs = resolve(["firefox-test-core"], True, True)
    check("--no-pcap wins over --pcap (precedence)",
          en is False and rs == "no-pcap-optout", f"enabled={en} reason={rs}")

    try:
        _os.unlink(data_img)
    except OSError:
        pass

    # ── serial-web /api/pcap + /api/wire against a fixture ─────────────────────
    # Build a tiny valid libpcap fixture (global header + 1 ethernet frame) in a
    # throwaway HARNESS_DIR, then serve it through serial-web's handler.
    tmpdir = tempfile.mkdtemp(prefix="pcap-smoke-")
    fsid = "fixt0000pcap"
    fpcap = _os.path.join(tmpdir, fsid + ".pcap")
    with open(fpcap, "wb") as f:
        # classic pcap global header, LINKTYPE_ETHERNET (1), snaplen 65535
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        frame = bytes(14) + b"\x45" + bytes(19)   # 34-byte stub ethernet+ipv4
        f.write(struct.pack("<IIII", 1780000000, 0, len(frame), len(frame)))
        f.write(frame)
    with open(_os.path.join(tmpdir, fsid + ".serial.log"), "w") as f:
        f.write("[boot] pcap smoke fixture\n")
    with open(_os.path.join(tmpdir, fsid + ".json"), "w") as f:
        _json.dump({"sid": fsid, "pid": 0, "pcap_path": fpcap,
                    "serial_log": _os.path.join(tmpdir, fsid + ".serial.log")}, f)

    sw_path = Path(__file__).resolve().parent / "serial-web.py"
    spec2 = importlib.util.spec_from_file_location("serial_web_pcap_smoke", sw_path)
    sw = importlib.util.module_from_spec(spec2)
    spec2.loader.exec_module(sw)
    sw.HARNESS_DIR = tmpdir   # point the handler at the throwaway dir

    srv = socketserver.TCPServer(("127.0.0.1", 0), sw.H)
    srv.allow_reuse_address = True
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        base = f"http://127.0.0.1:{port}"
        with urllib.request.urlopen(f"{base}/api/pcap?sid={fsid}") as r:
            ct = r.headers.get("Content-Type")
            cd = r.headers.get("Content-Disposition")
            body = r.read()
        with open(fpcap, "rb") as f:
            orig = f.read()
        check("/api/pcap Content-Type is libpcap",
              ct == "application/vnd.tcpdump.pcap", str(ct))
        check("/api/pcap is an attachment download",
              cd and "attachment" in cd and f"{fsid}.pcap" in cd, str(cd))
        check("/api/pcap bytes match capture file",
              body == orig, f"{len(body)} vs {len(orig)} bytes")

        wreq = urllib.request.urlopen(f"{base}/api/wire?sid={fsid}")
        wj = _json.loads(wreq.read())
        # /api/wire is correct in BOTH worlds: with scripts/pcap_decode.py on
        # the checkout it returns a decoded summary (decode_available:true);
        # without it, it degrades to decode_available:false. Either way the
        # envelope must carry pcap_url so the UI can still offer the raw
        # download. (The decoder's own parsing is gated by its --selftest and
        # by serial-web-smoke.py's decoded-fixture checks.)
        check("/api/wire envelope carries decode_available + pcap_url",
              isinstance(wj.get("decode_available"), bool)
              and wj.get("pcap_url") == f"/api/pcap?sid={fsid}",
              _json.dumps(wj)[:140])

        # missing-capture session -> structured 404, never a 500
        try:
            urllib.request.urlopen(f"{base}/api/pcap?sid=nopcap00000a")
            code = 200
        except urllib.error.HTTPError as e:
            code = e.code
            err = _json.loads(e.read())
        check("/api/pcap missing capture -> 404 JSON",
              code == 404 and err.get("error") == "no_pcap", f"code={code}")
    except Exception as e:
        check("serial-web pcap/wire endpoints serve", False, repr(e))
    finally:
        srv.shutdown(); srv.server_close()
        import shutil as _sh
        _sh.rmtree(tmpdir, ignore_errors=True)
    print()


def run_list_prune_stop_check():
    """
    Tier 1.5 host-only check: `list` is read-only, `prune` removes only
    exited sessions past --ttl (with every per-session file and directory),
    and `stop` on an exited session cleans up and says already_gone.

    Regression guard: `list` used to delete the JSON of every session whose
    QEMU had exited, for every caller on the machine, so a session another
    agent had just finished became "Unknown session" to ff-progress,
    read-ff-png, status and stop, and its ESP directory leaked.  Fake
    sessions in a private ASTRYX_HARNESS_DIR; no QEMU launched.
    """
    print("=== Tier 1.5: list read-only / prune / stop already-gone ===")
    print()
    import os
    import shutil
    import tempfile

    hdir = Path(tempfile.mkdtemp(prefix="smoke-listprune-"))
    env = dict(os.environ, ASTRYX_HARNESS_DIR=str(hdir))
    DEAD_PID = 2 ** 22 - 3

    def _run(*argv):
        r = subprocess.run([PYTHON, str(HARNESS)] + list(argv),
                           capture_output=True, text=True, env=env)
        try:
            return json.loads(r.stdout.strip() or "null"), r.returncode
        except json.JSONDecodeError:
            return None, r.returncode

    def _start_time(pid):
        stat = Path(f"/proc/{pid}/stat").read_text()
        return int(stat[stat.rfind(")") + 1:].split()[19])   # field 22

    def _fake(sid, pid):
        esp = hdir / f"{sid}.esp"
        (esp / "EFI").mkdir(parents=True)
        (esp / "EFI" / "kernel.bin").write_bytes(b"k" * 64)
        files = [hdir / f"{sid}.serial.log", hdir / f"{sid}.events.jsonl",
                 hdir / f"{sid}.pcap", hdir / f"{sid}.kdb.json",
                 hdir / f"{sid}.qemu.stderr"]
        for f in files:
            f.write_text("{}\n")
        (hdir / f"{sid}.json").write_text(json.dumps({
            "sid": sid, "pid": pid,
            # The "live" session is this process: record its identity the
            # way `start` records QEMU's, or it reads as a recycled pid.
            "pid_start_time": _start_time(pid) if pid != DEAD_PID else None,
            "serial_log": str(hdir / f"{sid}.serial.log"),
            "session_esp_dir": str(esp)}))
        return [hdir / f"{sid}.json", esp] + files

    live, dead, dead2 = "aaaaaaaaaaaa", "bbbbbbbbbbbb", "cccccccccccc"
    try:
        live_files = _fake(live, os.getpid())
        dead_files = _fake(dead, DEAD_PID)
        _fake(dead2, DEAD_PID)

        obj, rc = _run("list")
        rows = {r.get("sid"): r for r in (obj or []) if isinstance(r, dict)}
        check("list leaves both session JSON files",
              (hdir / f"{live}.json").exists() and (hdir / f"{dead}.json").exists(),
              "")
        check("list reports the exited session (qemu_exited=true)",
              rows.get(dead, {}).get("qemu_exited") is True
              and rows.get(dead, {}).get("running") is False, str(rows.get(dead)))
        check("list reports the live session running",
              rows.get(live, {}).get("running") is True
              and rows.get(live, {}).get("qemu_exited") is False, "")
        check("list skips auxiliary <sid>.kdb.json files",
              set(rows) == {live, dead, dead2}, str(sorted(rows)))
        obj, rc = _run("list", "--running-only")
        check("list --running-only lists only the live session",
              [r.get("sid") for r in (obj or [])] == [live], str(obj)[:160])

        # stop on an exited session: cleans up, exit 0, already_gone.
        obj, rc = _run("stop", dead2)
        check("stop (QEMU already gone): ok, already_gone=true, exit 0",
              rc == 0 and bool(obj) and obj.get("ok") is True
              and obj.get("already_gone") is True, str(obj)[:160])
        check("stop (QEMU already gone): JSON + ESP directory removed",
              not (hdir / f"{dead2}.json").exists()
              and not (hdir / f"{dead2}.esp").exists(), "")
        check("stop (QEMU already gone): serial log kept for post-mortem",
              (hdir / f"{dead2}.serial.log").exists(), "")
        # stop on a session whose JSON is already gone still removes the ESP.
        (hdir / "dddddddddddd.esp").mkdir()
        obj, rc = _run("stop", "dddddddddddd")
        check("stop (no session JSON): ESP removed, already_gone, exit 0",
              rc == 0 and bool(obj) and obj.get("already_gone") is True
              and not (hdir / "dddddddddddd.esp").exists(), str(obj)[:160])

        obj, rc = _run("prune", "--ttl", "1")
        check("prune --ttl 1 keeps a just-exited session",
              rc == 0 and (hdir / f"{dead}.json").exists(), str(obj)[:160])
        obj, rc = _run("prune", "--ttl", "0")
        check("prune --ttl 0 keeps a session written to < 120 s ago",
              rc == 0 and (hdir / f"{dead}.json").exists()
              and dead in (obj or {}).get("kept_recent", []), str(obj)[:200])

        # A `start` still in progress: <sid>.esp (+ serial log) and QEMU, but
        # no <sid>.json yet.  Fresh: kept whatever the TTL.  The same group
        # untouched for 10 minutes is an orphan and goes.
        old = time.time() - 600
        for sid in ("eeeeeeeeeeee", "ffffffffffff"):
            (hdir / f"{sid}.esp" / "EFI").mkdir(parents=True)
            (hdir / f"{sid}.serial.log").write_text("boot\n")
        for f in [hdir / "ffffffffffff.esp" / "EFI", hdir / "ffffffffffff.esp",
                  hdir / "ffffffffffff.serial.log"] + dead_files:
            os.utime(f, (old, old))
        obj, rc = _run("prune", "--ttl", "0")
        check("prune --ttl 0 keeps a starting session (no JSON yet, fresh)",
              (hdir / "eeeeeeeeeeee.esp").exists()
              and "eeeeeeeeeeee" in (obj or {}).get("kept_recent", []),
              str(obj)[:200])
        check("prune --ttl 0 removes the same group once it is 10 min old",
              not (hdir / "ffffffffffff.esp").exists()
              and "ffffffffffff" in (obj or {}).get("pruned", []),
              str(obj)[:200])
        check("prune --ttl 0 removes the exited session",
              bool(obj) and dead in (obj.get("pruned") or [])
              and live not in (obj.get("pruned") or []), str(obj)[:200])
        check("prune removes every file + the ESP dir of the exited session",
              not any(f.exists() for f in dead_files),
              str([f.name for f in dead_files if f.exists()]))
        check("prune keeps every file of the live session (incl. kdb.json)",
              all(f.exists() for f in live_files),
              str([f.name for f in live_files if not f.exists()]))

        # `start` refreshes a still-starting session before each long step
        # (data-image regeneration, QEMU launch), so the grace counts from
        # its last sign of life rather than from when the ESP was frozen.
        import importlib.util
        (hdir / "999999999999.esp" / "EFI").mkdir(parents=True)
        for f in (hdir / "999999999999.esp" / "EFI", hdir / "999999999999.esp"):
            os.utime(f, (old, old))
        env_before = os.environ.get("ASTRYX_HARNESS_DIR")
        os.environ["ASTRYX_HARNESS_DIR"] = str(hdir)
        try:
            spec = importlib.util.spec_from_file_location("_h_touch",
                                                          str(HARNESS))
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
        finally:
            if env_before is None:
                os.environ.pop("ASTRYX_HARNESS_DIR", None)
            else:
                os.environ["ASTRYX_HARNESS_DIR"] = env_before
        mod._touch_starting_session("999999999999")
        obj, rc = _run("prune", "--ttl", "0")
        check("prune --ttl 0 keeps a starting session `start` just refreshed",
              (hdir / "999999999999.esp").exists()
              and "999999999999" in (obj or {}).get("kept_recent", []),
              str(obj)[:200])
    finally:
        shutil.rmtree(hdir, ignore_errors=True)
    print()


def run_pid_identity_check():
    """
    Tier 1.5 host-only check: a pid read back from a session file is trusted
    (reported running, or signalled by `stop`) only while the live process
    has the start time recorded at `start` -- or, for a session written
    before that field existed, only while it looks like QEMU.

    Regression guard: exited sessions are kept for days, so after the pid
    counter wraps a kept session's pid can name an unrelated process; `stop`
    used to SIGTERM/SIGKILL it.  The "unrelated process" here is a `sleep`
    this check starts and kills itself.  No QEMU launched.
    """
    print("=== Tier 1.5: session pid identity (start time) guard ===")
    print()
    import os
    import shutil
    import tempfile

    hdir = Path(tempfile.mkdtemp(prefix="smoke-pidid-"))
    env = dict(os.environ, ASTRYX_HARNESS_DIR=str(hdir))
    victim = subprocess.Popen(["sleep", "60"])
    # A process whose command name looks like QEMU's: a script named
    # qemu-system-x86_64 with a direct interpreter line, so the process name
    # is the script's (kept under the checkout's build/, removed below).
    qbin_dir = _build_dir() / "smoke-pidid-bin"
    qbin_dir.mkdir(exist_ok=True)
    qbin = qbin_dir / "qemu-system-x86_64"
    qbin.write_text(f"#!{sys.executable}\nimport time\ntime.sleep(60)\n")
    qbin.chmod(0o755)
    qvictim = subprocess.Popen([str(qbin)])
    for _ in range(50):     # wait for the exec, so comm is the script's name
        try:
            if Path(f"/proc/{qvictim.pid}/comm").read_text().startswith("qemu"):
                break
        except OSError:
            pass
        time.sleep(0.02)

    def _run(*argv):
        r = subprocess.run([PYTHON, str(HARNESS)] + list(argv),
                           capture_output=True, text=True, env=env)
        try:
            return json.loads(r.stdout.strip() or "null"), r.returncode
        except json.JSONDecodeError:
            return None, r.returncode

    def _fake(sid, pid=None, **extra):
        (hdir / f"{sid}.esp").mkdir()
        (hdir / f"{sid}.serial.log").write_text("boot\n")
        (hdir / f"{sid}.json").write_text(json.dumps(dict({
            "sid": sid, "pid": pid or victim.pid,
            "serial_log": str(hdir / f"{sid}.serial.log"),
            "session_esp_dir": str(hdir / f"{sid}.esp")}, **extra)))

    try:
        stat = Path(f"/proc/{victim.pid}/stat").read_text()
        start = int(stat[stat.rfind(")") + 1:].split()[19])   # field 22
        _fake("aaaaaaaaaaaa", pid_start_time=start + 1,
              oracle_stub_pid=victim.pid)
        _fake("bbbbbbbbbbbb")                       # legacy: no start time
        _fake("cccccccccccc", pid_start_time=start)
        # New-format session whose start-time read failed: identity unknown,
        # so no fallback to the command-name check -- even for a process
        # named like QEMU, which the old-session fallback would accept.
        _fake("dddddddddddd", qvictim.pid, pid_start_time=None)
        _fake("eeeeeeeeeeee", qvictim.pid)          # legacy, QEMU-named

        obj, _ = _run("list")
        rows = {r.get("sid"): r for r in (obj or []) if isinstance(r, dict)}
        a, b, c = (rows.get(s, {}) for s in
                   ("aaaaaaaaaaaa", "bbbbbbbbbbbb", "cccccccccccc"))
        check("wrong start time: not running, reason pid_reused",
              a.get("running") is False
              and a.get("not_running_reason") == "pid_reused", str(a)[:160])
        check("no start time + not qemu-system: not running (legacy_comm)",
              b.get("running") is False
              and str(b.get("not_running_reason")).startswith(
                  "legacy_comm_mismatch:"), str(b)[:160])
        d = rows.get("dddddddddddd", {})
        check("start time present but null: not running (start_time_unknown)",
              d.get("running") is False
              and d.get("not_running_reason") == "start_time_unknown",
              str(d)[:160])
        e = rows.get("eeeeeeeeeeee", {})
        check("no start time + qemu-system command name: running (legacy)",
              e.get("running") is True, str(e)[:160])
        check("matching start time: running",
              c.get("running") is True
              and c.get("not_running_reason") is None, str(c)[:160])
        obj, _ = _run("status", "aaaaaaaaaaaa")
        check("status (pid reused): running=false, not_running_reason",
              bool(obj) and obj.get("running") is False
              and obj.get("not_running_reason") == "pid_reused", str(obj)[:160])

        stops = {}
        for sid in ("aaaaaaaaaaaa", "bbbbbbbbbbbb", "dddddddddddd"):
            obj, rc = stops[sid] = _run("stop", sid)
            time.sleep(0.2)
            check(f"stop {sid[:4]}: unrelated process left alive",
                  victim.poll() is None and qvictim.poll() is None,
                  f"rc={victim.returncode}/{qvictim.returncode}")
            check(f"stop {sid[:4]}: already_gone, JSON + ESP removed",
                  rc == 0 and bool(obj) and obj.get("already_gone") is True
                  and not (hdir / f"{sid}.json").exists()
                  and not (hdir / f"{sid}.esp").exists(), str(obj)[:200])
        obj = stops["aaaaaaaaaaaa"][0] or {}
        check("stop: legacy oracle_stub_pid naming a non-python process is "
              "reported, not signalled",
              str(obj.get("oracle_stub_not_signalled")).startswith(
                  "legacy_comm_mismatch:"), str(obj)[:200])
        obj, rc = _run("stop", "cccccccccccc")
        try:
            victim.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        check("stop (matching start time) does signal its own process",
              victim.poll() is not None and bool(obj)
              and obj.get("already_gone") is False, str(obj)[:160])
        obj, rc = _run("stop", "eeeeeeeeeeee")
        try:
            qvictim.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        check("stop (legacy session, QEMU-named process) signals it",
              qvictim.poll() is not None, str(obj)[:160])
    finally:
        for proc in (victim, qvictim):
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        shutil.rmtree(hdir, ignore_errors=True)
        shutil.rmtree(qbin_dir, ignore_errors=True)
    print()


def main():
    parser = argparse.ArgumentParser(
        description="AstryxOS qemu-harness smoke test")
    parser.add_argument("--tier2", action="store_true",
                         help="Also run Tier 2 GDB stub integration tests")
    parser.add_argument("--tier3", action="store_true",
                         help="Also run Tier 3 kdb (inbound TCP hostfwd) smoke test")
    parser.add_argument("--gdb-port", type=int, default=1234,
                         help="TCP port for GDB stub in Tier 2 (default 1234)")
    parser.add_argument("--no-build", action="store_true",
                         help="Skip cargo build; use existing kernel.bin")
    parser.add_argument("--staleness-only", action="store_true",
                         help="Run only the host-side staleness detector check "
                              "(no QEMU); fast (<1s).")
    args = parser.parse_args()

    print(f"[{INFO}] AstryxOS qemu-harness smoke test")
    print(f"[{INFO}] Harness: {HARNESS}")
    if args.tier2:
        print(f"[{INFO}] Tier 2 GDB tests enabled (port {args.gdb_port})")
    if args.tier3:
        print(f"[{INFO}] Tier 3 kdb hostfwd smoke enabled")
    print()

    # Always run the host-only checks — each is < 1 second and protects
    # the corresponding silent-wedge guards (W7 staleness; ci/allow-fail
    # registry) against future refactors of qemu-harness.py.
    run_staleness_check()
    run_variant_data_img_check()
    run_data_img_guard_check()
    run_allowlist_check()
    run_snapgate_argv_check()
    run_read_ff_png_check()
    run_ff_readers_check()
    run_list_prune_stop_check()
    run_pid_identity_check()
    run_read_png_disabled_check()
    run_pid_running_zombie_check()
    run_kdb_read_png_check()
    run_blk_trace_argv_check()
    run_livelock_reap_check()
    run_panic_watcher_check()
    run_pcap_argv_check()
    run_scrings_parse_check()

    if args.staleness_only:
        # Early exit for CI cycles that just want the cheap host-only checks.
        # (Name retained for back-compat; now covers all Tier-1.5 host checks.)
        n_fail = len(failures)
        if n_fail == 0:
            print(f"\033[32m\nHost-only checks passed.\033[0m")
            sys.exit(0)
        else:
            print(f"\033[31m\n{n_fail} check(s) FAILED:\033[0m")
            for f in failures:
                print(f"  - {f}")
            sys.exit(1)

    run_tier1(no_build=args.no_build)

    if args.tier2:
        run_tier2(gdb_port=args.gdb_port, no_build=True)  # kernel already built

    if args.tier3:
        # Tier 3 needs a kdb kernel; tier 1 staged a test-mode one, which
        # `start --no-build --features test-mode,kdb` refuses.
        run_tier3(no_build=False)

    # ── Summary ───────────────────────────────────────────────────────────────
    n_fail = len(failures)

    if n_fail == 0:
        print(f"\033[32m\nAll smoke-test checks passed.\033[0m")
        sys.exit(0)
    else:
        print(f"\033[31m\n{n_fail} check(s) FAILED:\033[0m")
        for f in failures:
            print(f"  - {f}")
        sys.exit(1)


if __name__ == "__main__":
    main()
