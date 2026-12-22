#!/usr/bin/env python3
"""
AstryxOS Test Watchdog
======================
Monitors the QEMU serial log and the QEMU process simultaneously.
Detects hangs (no new output), hard timeouts, crashes, and clean exits.

Usage (launch-and-watch):
    python3 scripts/watch-test.py

Usage (watch an already-running QEMU):
    python3 scripts/watch-test.py --no-build --qemu-pid 12345

The pass/fail decision is made by scripts/ci_verdict.py (shared with
`qemu-harness.py ci-run`): a run passes ONLY on complete end-of-suite
evidence — the 'Test Results: P/T passed' line, a consistent final
'[TEST SUITE] ✓/✗' marker, a clean '[TEST SUITE/AUDIT]' line, T at or above
the floor in ci/test-floor.json, every failure named and allow-listed, and a
QEMU exit status the kernel produces for that outcome.  --allow-fail only
ever downgrades a COMPLETE suite whose every failure is allow-listed; a hang,
timeout, crash or incomplete run is never downgraded.

Exit codes:
    0  — PASS        complete suite, no failures (or only allow-listed ones)
    1  — FAIL        complete suite with a failure that gates: an unexpected
                     [FAIL] or [SKIP], a failure or skip count that does not
                     match what the log names, an audit violation, fewer
                     tests than the floor, or a different number of CPUs
                     online than --expect-cpus
    2  — HUNG        idle timeout with no new serial output
    3  — TIMEOUT     hard timeout (total runtime exceeded)
    4  — CRASH       QEMU exited with a status the kernel never produces
    5  — BUILD_FAIL  build failed
    6  — INCOMPLETE  run ended without complete end-of-suite evidence
                     (bugcheck exit, QEMU exit before/mid suite, end marker
                     inconsistent with the results line or exit status),
                     or the log is not from the kernel named by
                     --expect-commit / --expect-feature, or --expect-cpus
                     is given and the log does not say how many CPUs came
                     online

The verdict is printed as one '[CI-VERDICT] {json}' line and, with
--verdict-json PATH, also written to PATH.
"""

import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Optional

# Canonical QEMU argv builder (audit MED-2/3/5 consolidation).
sys.path.insert(0, str(Path(__file__).resolve().parent))
import astryx_qemu  # noqa: E402
import ci_verdict   # noqa: E402  — the shared pass/fail decision

# ── ANSI colours ──────────────────────────────────────────────────────────────

RED    = "\033[0;31m"
GREEN  = "\033[0;32m"
YELLOW = "\033[0;33m"
CYAN   = "\033[0;36m"
BOLD   = "\033[1m"
DIM    = "\033[2m"
NC     = "\033[0m"

def _c(code: str, text: str) -> str:
    return f"{code}{text}{NC}" if sys.stdout.isatty() else text

# ── Defaults ──────────────────────────────────────────────────────────────────

ROOT          = Path(__file__).resolve().parent.parent
SERIAL_LOG    = ROOT / "build" / "test-serial.log"
OVMF_CODE     = Path("/usr/share/OVMF/OVMF_CODE_4M.fd")
OVMF_VARS_SRC = Path("/usr/share/OVMF/OVMF_VARS_4M.fd")
OVMF_VARS_DST = ROOT / "build" / "OVMF_VARS_TEST.fd"
DATA_IMG      = ROOT / "build" / "data.img"
ESP_DIR       = ROOT / "build" / "esp"
KERNEL_ELF    = ROOT / "target" / "x86_64-astryx" / "release" / "astryx-kernel"
KERNEL_BIN    = ESP_DIR / "EFI" / "astryx" / "kernel.bin"
BOOT_EFI_SRC  = ROOT / "target" / "x86_64-unknown-uefi" / "release" / "astryx-boot.efi"
BOOT_EFI_DST  = ESP_DIR / "EFI" / "BOOT" / "BOOTX64.EFI"
KERNEL_TARGET = ROOT / "kernel" / "x86_64-astryx.json"

IDLE_TIMEOUT_DEFAULT  = 30    # seconds with no new serial output → hung
HARD_TIMEOUT_DEFAULT  = 600   # seconds total runtime → timeout
POLL_INTERVAL         = 0.25  # seconds between log polls

# ── Build ─────────────────────────────────────────────────────────────────────

def build_kernel() -> bool:
    print(_c(CYAN, "[WATCH] Building kernel (test-mode)..."))
    try:
        # Boot loader
        r = subprocess.run(
            ["cargo", "+nightly", "build",
             "--package", "astryx-boot",
             "--target", "x86_64-unknown-uefi",
             "--profile", "release"],
            cwd=ROOT, capture_output=False
        )
        if r.returncode != 0:
            print(_c(RED, "[WATCH] Boot build failed."))
            return False

        # Kernel
        r = subprocess.run(
            ["cargo", "+nightly", "build",
             "--package", "astryx-kernel",
             f"--target={KERNEL_TARGET}",
             "--profile", "release",
             "--features", "test-mode",
             "-Zbuild-std=core,alloc",
             "-Zbuild-std-features=compiler-builtins-mem",
             "-Zjson-target-spec"],
            cwd=ROOT, capture_output=False
        )
        if r.returncode != 0:
            print(_c(RED, "[WATCH] Kernel build failed."))
            return False

        # Prepare ESP
        BOOT_EFI_DST.parent.mkdir(parents=True, exist_ok=True)
        KERNEL_BIN.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(BOOT_EFI_SRC, BOOT_EFI_DST)

        # llvm-objcopy: ELF → flat binary
        sysroot = subprocess.check_output(
            ["rustc", "+nightly", "--print", "sysroot"],
            text=True, cwd=ROOT
        ).strip()
        objcopy = next(
            Path(sysroot).rglob("llvm-objcopy"), None
        ) or shutil.which("llvm-objcopy")
        if not objcopy:
            print(_c(RED, "[WATCH] llvm-objcopy not found."))
            return False
        r = subprocess.run([str(objcopy), "-O", "binary",
                            str(KERNEL_ELF), str(KERNEL_BIN)], cwd=ROOT)
        if r.returncode != 0:
            print(_c(RED, "[WATCH] objcopy failed."))
            return False

        print(_c(GREEN, "[WATCH] Build complete."))
        return True

    except Exception as e:
        print(_c(RED, f"[WATCH] Build exception: {e}"))
        return False


# ── QEMU launch ───────────────────────────────────────────────────────────────

def launch_qemu(gdb_port: Optional[int] = None, freeze: bool = False) -> subprocess.Popen:
    if not OVMF_CODE.exists():
        raise FileNotFoundError(f"OVMF not found at {OVMF_CODE}")
    shutil.copy(OVMF_VARS_SRC, OVMF_VARS_DST)

    # Truncate serial log
    SERIAL_LOG.parent.mkdir(parents=True, exist_ok=True)
    SERIAL_LOG.write_text("")

    # Canonical argv — see astryx_qemu.build_qemu_cmd for the single
    # source of truth. Previously this launcher used `ide-hd` for the
    # data disk while run-test.sh and qemu-harness.py used
    # `virtio-blk-pci` — a silent divergence that audit MED-2 flagged.
    # All launchers now go through one builder.
    cmd = astryx_qemu.build_qemu_cmd(
        kernel_path="",
        data_img=str(DATA_IMG),
        serial_path=str(SERIAL_LOG),
        mode="test",
        ovmf_code=str(OVMF_CODE),
        ovmf_vars=str(OVMF_VARS_DST),
        esp_dir=str(ESP_DIR),
        gdb_port=gdb_port,
        gdb_wait=freeze,
    )

    print(_c(CYAN, f"[WATCH] Launching QEMU: {' '.join(cmd[:6])} ..."))
    proc = subprocess.Popen(cmd, cwd=ROOT)
    print(_c(GREEN, f"[WATCH] QEMU PID {proc.pid}"))
    return proc


# ── Log watcher ───────────────────────────────────────────────────────────────

_PASS_PATTERN = re.compile(r"\[PASS\]|All tests passed|ALL TESTS PASSED", re.I)
_FAIL_PATTERN = re.compile(r"\[FAIL\]|SOME TESTS FAILED",                 re.I)
_PANIC_PATTERN = re.compile(r"PANIC|panicked at|kernel panic|double fault|page fault", re.I)
_HANG_HINTS   = re.compile(r"Waiting for|yield #\d+|idle.*spin", re.I)
# Terminal markers: when the test suite is done the kernel prints one of
# these before calling qemu_exit().  The watcher uses them to terminate
# immediately rather than wait for QEMU to exit on its own (which can be
# slow, especially under TCG) or time out (30 s HUNG window).
#   [TEST SUITE] ✓ ALL TESTS PASSED  — all tests green
#   [TEST SUITE] ✗ N TESTS FAILED    — suite ended with failures
#   [QEMU-EXIT] code=N               — kernel's qemu_exit() was reached
_SUITE_END_PATTERN = re.compile(
    r"\[TEST SUITE\]\s*[✓✗]|\[QEMU-EXIT\]",
)


def watch(
    qemu: subprocess.Popen,
    idle_timeout: int,
    hard_timeout: int,
    show_all: bool,
    quiet: bool,
) -> tuple:
    """
    Tail the serial log, monitor the QEMU process.

    Returns ``(watcher_class, qemu_rc, elapsed_s)`` — what was OBSERVED, not
    a verdict.  ``watcher_class`` is one of ci_verdict.WATCHER_CLASSES;
    ``qemu_rc`` is None when QEMU had to be killed.  main() hands this plus
    the serial log to ci_verdict.decide().

    Terminal-marker fast-path: when the kernel prints ``[TEST SUITE] ✓/✗``
    or ``[QEMU-EXIT]`` the watcher kills QEMU and returns immediately
    without waiting for the isa-debug-exit device to complete (which can
    be delayed or blocked by QEMU internals) or for the 30-second idle
    timeout.  This eliminates the HUNG window that appeared in PR #234's
    CI runs.
    """
    start_time  = time.monotonic()
    last_output = time.monotonic()
    file_pos    = 0
    last_lines: list[str] = []  # rolling window for context on hang
    pass_count  = 0
    fail_count  = 0
    had_panic   = False
    suite_ended = False   # True once a _SUITE_END_PATTERN line is seen

    print(_c(CYAN, f"[WATCH] Monitoring {SERIAL_LOG}"))
    print(_c(DIM,  f"[WATCH] idle-timeout={idle_timeout}s  hard-timeout={hard_timeout}s"))
    print()

    def _elapsed() -> str:
        return f"{time.monotonic() - start_time:6.1f}s"

    def _print_line(line: str):
        nonlocal pass_count, fail_count, had_panic, suite_ended
        stripped = line.rstrip("\n")
        if _SUITE_END_PATTERN.search(stripped):
            suite_ended = True
            if not quiet:
                print(_c(CYAN, f"  {stripped}"))
        elif _PASS_PATTERN.search(stripped):
            pass_count += 1
            if not quiet:
                print(_c(GREEN, f"  {stripped}"))
        elif _FAIL_PATTERN.search(stripped):
            fail_count += 1
            if not quiet:
                print(_c(RED, f"  {stripped}"))
        elif _PANIC_PATTERN.search(stripped):
            had_panic = True
            print(_c(RED + BOLD, f"  {stripped}"))
        else:
            if not quiet or show_all:
                print(f"  {stripped}")

    while True:
        elapsed = time.monotonic() - start_time

        # ── Hard timeout ──────────────────────────────────────────────────────
        if elapsed >= hard_timeout:
            print()
            print(_c(RED + BOLD, f"[WATCH] ✗ HARD TIMEOUT after {elapsed:.1f}s"))
            _dump_context(last_lines)
            _kill(qemu)
            return ci_verdict.CLASS_HARD, None, elapsed

        # ── Read new log lines ────────────────────────────────────────────────
        try:
            with open(SERIAL_LOG, "r", errors="replace") as fh:
                fh.seek(file_pos)
                chunk = fh.read()
                if chunk:
                    last_output = time.monotonic()
                    lines = chunk.splitlines(keepends=True)
                    for ln in lines:
                        _print_line(ln)
                        last_lines.append(ln.rstrip("\n"))
                        if len(last_lines) > 40:
                            last_lines.pop(0)
                    file_pos = fh.tell()
        except FileNotFoundError:
            pass  # log not created yet; QEMU just started

        # ── Terminal-marker fast-path ─────────────────────────────────────────
        # If the kernel printed a suite-end marker, give QEMU a short grace
        # period to exit via isa-debug-exit on its own, then kill it.  This
        # prevents the 30-second idle window that occurred when the isa-debug-
        # exit signal was delayed or when the kdb feature kept QEMU alive.
        if suite_ended:
            # Allow up to 2 s for QEMU to self-terminate via isa-debug-exit.
            grace_deadline = time.monotonic() + 2.0
            result_rc = None
            exited = False
            while time.monotonic() < grace_deadline:
                rc = qemu.poll()
                if rc is not None:
                    result_rc = _observed_status(qemu, rc)
                    exited = True
                    break
                time.sleep(0.1)
            klass = ci_verdict.CLASS_EXITED
            if not exited:
                # QEMU didn't exit during the grace period (kdb builds keep
                # the guest alive on purpose); kill it.  Its status is then
                # meaningless, so report None: ci_verdict only accepts this
                # when the complete end-of-suite evidence is in the log.
                _kill(qemu)
                klass = ci_verdict.CLASS_END_KILL
            elif result_rc is None:
                # Attached (--qemu-pid) QEMU: it exited, but its status is
                # not observable.  Treat it like a kill after the marker.
                klass = ci_verdict.CLASS_END_KILL

            # Drain any final log output.
            try:
                with open(SERIAL_LOG, "r", errors="replace") as fh:
                    fh.seek(file_pos)
                    for ln in fh:
                        _print_line(ln)
            except FileNotFoundError:
                pass

            return klass, result_rc, time.monotonic() - start_time

        # ── Idle timeout ──────────────────────────────────────────────────────
        idle = time.monotonic() - last_output
        if idle >= idle_timeout:
            print()
            print(_c(RED + BOLD,
                     f"[WATCH] ✗ HUNG — no new serial output for {idle:.1f}s "
                     f"(elapsed {elapsed:.1f}s)"))
            _dump_context(last_lines)
            _kill(qemu)
            return ci_verdict.CLASS_IDLE, None, elapsed

        # ── Check if QEMU exited ──────────────────────────────────────────────
        rc = qemu.poll()
        if rc is not None:
            # Drain any remaining log output
            try:
                with open(SERIAL_LOG, "r", errors="replace") as fh:
                    fh.seek(file_pos)
                    for ln in fh:
                        _print_line(ln)
                        last_lines.append(ln.rstrip("\n"))
                        if len(last_lines) > 40:
                            last_lines.pop(0)
            except FileNotFoundError:
                pass

            rc = _observed_status(qemu, rc)
            if rc is None:
                # Attached (--qemu-pid) QEMU exited with a status we cannot
                # observe: ci_verdict accepts that only on complete evidence.
                return (ci_verdict.CLASS_END_KILL, None,
                        time.monotonic() - start_time)
            if rc not in (1, 3):
                print(_c(RED + BOLD,
                         f"[WATCH] ✗ QEMU exited (code={rc}, "
                         f"elapsed {elapsed:.1f}s)"))
                _dump_context(last_lines)
            return ci_verdict.CLASS_EXITED, rc, time.monotonic() - start_time

        # Print periodic heartbeat so we know it's still running
        if not quiet and int(elapsed) % 30 == 0 and int(elapsed) > 0:
            idle_str = f"idle={idle:.0f}s" if idle > 5 else ""
            print(_c(DIM, f"[WATCH] {_elapsed()} running  PASS={pass_count} FAIL={fail_count} {idle_str}"),
                  end="\r", flush=True)

        time.sleep(POLL_INTERVAL)


def _dump_context(last_lines: list[str]):
    """Print the last N serial lines for context when hung/crashed."""
    if not last_lines:
        print(_c(YELLOW, "[WATCH] No serial output captured."))
        return
    count = min(20, len(last_lines))
    print(_c(YELLOW, f"\n[WATCH] Last {count} serial lines:"))
    for line in last_lines[-count:]:
        print(_c(DIM, f"  │ {line}"))
    print()


def _kill(proc: subprocess.Popen):
    if proc.poll() is None:
        print(_c(YELLOW, f"[WATCH] Killing QEMU PID {proc.pid}"))
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()


# ── Entry point ───────────────────────────────────────────────────────────────

def main():
    global SERIAL_LOG   # must be declared before any use of SERIAL_LOG in this scope

    parser = argparse.ArgumentParser(
        description="AstryxOS QEMU test watchdog",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__
    )
    parser.add_argument("--no-build",    action="store_true",
                        help="Skip cargo build; use existing kernel.bin")
    parser.add_argument("--qemu-pid",    type=int, default=None,
                        help="Attach to an already-running QEMU PID instead of launching")
    parser.add_argument("--idle-timeout", type=int, default=IDLE_TIMEOUT_DEFAULT,
                        help=f"Seconds of no serial output before declaring hung (default {IDLE_TIMEOUT_DEFAULT})")
    parser.add_argument("--hard-timeout", type=int, default=HARD_TIMEOUT_DEFAULT,
                        help=f"Total max runtime in seconds (default {HARD_TIMEOUT_DEFAULT})")
    parser.add_argument("--gdb",          type=int, default=None, metavar="PORT",
                        help="Expose QEMU GDB stub on this port (e.g. 1234)")
    parser.add_argument("--freeze",       action="store_true",
                        help="Pass -S to QEMU (freeze at boot, wait for GDB connect)")
    parser.add_argument("--quiet",        action="store_true",
                        help="Only print PASS/FAIL/PANIC lines plus summary")
    parser.add_argument("--show-all",     action="store_true",
                        help="Show every serial line even in quiet mode")
    parser.add_argument("--log",          default=str(SERIAL_LOG),
                        help=f"Path to serial log file (default: {SERIAL_LOG})")
    parser.add_argument("--allow-fail",   default="", metavar="REGEX",
                        help="Substring regex matched against [FAIL] lines: tests "
                             "matching this are tolerated (still reported but don't "
                             "set non-zero exit). Use for issue #41 env-gap tests "
                             "(NotFound /disk/bin/* fixtures, firefox_oracle SIGSEGV) "
                             "until the data.img workflow ships those prebuilts. "
                             "Any [FAIL] not matching this still exits 1. Only a "
                             "COMPLETE suite is ever downgraded; a hang, timeout, "
                             "crash or incomplete run never is.")
    parser.add_argument("--verdict-json", default=None, metavar="PATH",
                        help="Also write the verdict JSON object to PATH "
                             "(it is always printed as one [CI-VERDICT] line)")
    parser.add_argument("--min-total", type=int, default=None, metavar="N",
                        help="Minimum test count T for a pass (default: "
                             "min_total from ci/test-floor.json; 0 disables)")
    parser.add_argument("--expected-skip", default=None, metavar="PATH",
                        help="Expected-skip list: a [SKIP] whose name is not "
                             "on it fails the run; a listed skip that did not "
                             "occur is a warning (default: "
                             "ci/expected-skip.json)")
    ci_verdict.add_identity_arguments(parser)
    args = parser.parse_args()

    # Validate the allow regex and floor up front, before any build or boot.
    try:
        allow_re = re.compile(args.allow_fail) if args.allow_fail else None
    except re.error as e:
        print(_c(RED, f"[WATCH] --allow-fail is not a valid regex: {e}"))
        sys.exit(1)
    try:
        min_total = (ci_verdict.load_min_total() if args.min_total is None
                     else args.min_total)
    except ValueError as e:
        print(_c(RED, f"[WATCH] test-count floor: {e}"))
        sys.exit(1)
    try:
        if args.expect_commit is not None:
            ci_verdict.check_expected_commit(args.expect_commit)
    except ValueError as e:
        print(_c(RED, f"[WATCH] --expect-commit: {e}"))
        sys.exit(1)
    if min_total < 0:
        print(_c(RED, "[WATCH] --min-total must be >= 0"))
        sys.exit(1)
    try:
        expected_skips = ci_verdict.load_expected_skips(args.expected_skip)
    except ValueError as e:
        print(_c(RED, f"[WATCH] expected-skip list: {e}"))
        sys.exit(1)

    # ── Build ─────────────────────────────────────────────────────────────────
    SERIAL_LOG = Path(args.log)

    if not args.no_build and args.qemu_pid is None:
        if not build_kernel():
            _emit_verdict({"schema": ci_verdict.SCHEMA, "verdict": "BUILD_FAIL",
                           "exit_code": 5, "suite_complete": False,
                           "reason": "build failed"}, args.verdict_json)
            sys.exit(5)

    # ── Attach or launch QEMU ─────────────────────────────────────────────────
    if args.qemu_pid is not None:
        # Wrap an already-running process
        try:
            qemu = subprocess.Popen.__new__(subprocess.Popen)
            import os as _os
            # Use psutil-free approach: open /proc/<pid>/status
            qemu = _attach_pid(args.qemu_pid)
        except Exception as e:
            print(_c(RED, f"[WATCH] Cannot attach to PID {args.qemu_pid}: {e}"))
            sys.exit(4)
    else:
        try:
            qemu = launch_qemu(gdb_port=args.gdb, freeze=args.freeze)
        except Exception as e:
            print(_c(RED, f"[WATCH] Failed to launch QEMU: {e}"))
            sys.exit(4)

    # ── Handle Ctrl-C gracefully ──────────────────────────────────────────────
    def _sigint(sig, frame):
        print(_c(YELLOW, "\n[WATCH] Interrupted — killing QEMU"))
        _kill(qemu)
        sys.exit(130)
    signal.signal(signal.SIGINT, _sigint)

    # ── Watch ─────────────────────────────────────────────────────────────────
    watcher_class, qemu_rc, elapsed = watch(
        qemu        = qemu,
        idle_timeout= args.idle_timeout,
        hard_timeout= args.hard_timeout,
        show_all    = args.show_all,
        quiet       = args.quiet,
    )

    verdict = ci_verdict.decide(
        ci_verdict.read_log_text(SERIAL_LOG), qemu_rc, watcher_class,
        allow_re, min_total=min_total, elapsed_s=elapsed,
        expected_skips=expected_skips,
        expect_commit=args.expect_commit,
        expect_features=args.expect_features,
        expect_cpus=args.expect_cpus)
    exit_code = verdict["exit_code"]

    print()
    tot = verdict["total"]
    counts = (f"{verdict['passed']}/{tot} passed" if tot is not None
              else "no results line")
    if exit_code == 0:
        print(_c(GREEN + BOLD, f"[WATCH] ✓ PASS  ({counts}, "
                               f"elapsed {elapsed:.1f}s)"))
    else:
        print(_c(RED + BOLD, f"[WATCH] ✗ {verdict['verdict']}  ({counts}, "
                             f"elapsed {elapsed:.1f}s)"))
    print(_c(CYAN if exit_code == 0 else RED,
             f"[WATCH] reason: {verdict['reason']}"))
    if args.expect_cpus is not None:
        print(_c(CYAN, f"[WATCH] CPUs online: {verdict['online_cpus']}, "
                       f"expected {args.expect_cpus}"))
    print(_c(CYAN, f"[WATCH] test-count floor applied: {min_total}"
                   + (" (disabled)" if min_total == 0 else "")))
    if verdict["allow_listed"]:
        print(_c(YELLOW, f"[WATCH] allow-listed failures: "
                         f"{', '.join(verdict['allow_listed'])}"))
    if verdict["unexpected"]:
        print(_c(RED, f"[WATCH] {len(verdict['unexpected'])} unexpected "
                      f"failure(s): {', '.join(verdict['unexpected'])}"))
    if verdict.get("skipped_names"):
        print(_c(YELLOW, f"[WATCH] skipped: "
                         f"{', '.join(verdict['skipped_names'])}"))
    if verdict.get("unexpected_skips"):
        print(_c(RED, f"[WATCH] {len(verdict['unexpected_skips'])} unexpected "
                      f"skip(s): {', '.join(verdict['unexpected_skips'])}"))
    for w in verdict.get("warnings") or []:
        print(_c(YELLOW, f"[WATCH] warning: {w}"))
    _emit_verdict(verdict, args.verdict_json)

    print(_c(CYAN, f"[WATCH] Exit: {verdict['verdict']} (code {exit_code})"))
    sys.exit(exit_code)


def _emit_verdict(verdict: dict, path: Optional[str]):
    """Print the single tagged verdict line; also write it to ``path``."""
    print(ci_verdict.tagged_line(verdict), flush=True)
    if path:
        try:
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            Path(path).write_text(json.dumps(verdict, indent=2,
                                             ensure_ascii=False) + "\n")
        except OSError as e:
            print(_c(YELLOW, f"[WATCH] could not write {path}: {e}"))


def _observed_status(qemu, rc: int) -> Optional[int]:
    """QEMU's exit status, or None when it is not observable (an attached
    --qemu-pid process is not our child, so waitpid cannot read it)."""
    return None if getattr(qemu, "status_unobservable", False) else rc


def _attach_pid(pid: int) -> subprocess.Popen:
    """Create a minimal Popen-like wrapper around an existing PID."""
    class ExistingProcess:
        # Not our child: waitpid cannot read the exit status, so poll()
        # returns -1 once the process is gone and watch() reports the
        # status as unobserved (None) instead of as a real status of -1.
        status_unobservable = True

        def __init__(self, pid):
            self.pid = pid
        def poll(self):
            try:
                os.kill(self.pid, 0)
                # Check if zombie
                with open(f"/proc/{self.pid}/status") as f:
                    for line in f:
                        if line.startswith("State:") and "Z" in line:
                            return self._wait_exit()
                return None
            except (ProcessLookupError, FileNotFoundError):
                return self._wait_exit()
        def _wait_exit(self):
            try:
                _, status = os.waitpid(self.pid, os.WNOHANG)
                if os.WIFEXITED(status):
                    return os.WEXITSTATUS(status)
                return -1
            except ChildProcessError:
                return -1
        def terminate(self):
            try: os.kill(self.pid, signal.SIGTERM)
            except ProcessLookupError: pass
        def kill(self):
            try: os.kill(self.pid, signal.SIGKILL)
            except ProcessLookupError: pass
        def wait(self, timeout=None):
            deadline = time.monotonic() + (timeout or 999999)
            while time.monotonic() < deadline:
                try:
                    os.kill(self.pid, 0)
                    time.sleep(0.1)
                except ProcessLookupError:
                    return
            raise subprocess.TimeoutExpired([], timeout)
    return ExistingProcess(pid)


if __name__ == "__main__":
    main()
