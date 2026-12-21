#!/usr/bin/env python3
"""
Host-side unit tests for the CI pass/fail decision (scripts/ci_verdict.py)
and for scripts/watch-test.py driving it.  Standard library only; no QEMU.

    python3 -m unittest discover -s scripts/tests -v

Fixtures reproduce the exact serial formats printed by
kernel/src/test_runner.rs (test_pass!/test_fail!, the [TEST-JSON] reporter,
the summary box, the page-cache audit line, the end marker, qemu_exit()),
kernel/src/ke/bugcheck.rs (the bugcheck banner) and the panic handler in
kernel/src/main.rs.
"""
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SCRIPTS))
import ci_verdict as cv  # noqa: E402

# The regex CI renders from ci/allow-fail.json, wrapped the way build.yml
# wraps it ("\[FAIL\] (REGEX)").
ALLOW = r"\[FAIL\] (dynamic_elf|pie_elf|busybox\ basic|TCC\ compile|test_522_tcp_rx_poll_bell)"
FLOOR = 480
DASH = "\u2014"


# ── Fixture builders (kernel line formats) ──────────────────────────────────

def _banner():
    return ("\n╔══════════════════════════════════════════════════════╗\n"
            "║     AstryxOS Automated Test Suite                   ║\n"
            "║     Build: test-mode (debug)                        ║\n"
            "╚══════════════════════════════════════════════════════╝\n\n")


def _test(name, ok=True, why="boom", fail_line=True):
    s = ("\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
         f"  TEST: {name}\n"
         "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
         "  handled a page fault in the child ✓\n")   # benign keyword noise
    if ok:
        s += (f"[PASS] {name}\n[TEST-JSON] {{\"name\":\"{name}\","
              "\"result\":\"pass\",\"elapsed_ticks\":3}\n")
    elif fail_line:
        s += (f"[FAIL] {name} {DASH} {why}\n[TEST-JSON] {{\"name\":\"{name}\","
              "\"result\":\"fail\",\"elapsed_ticks\":3}\n")
    return s


def _summary(passed, total, skipped=None, audit_orphans=0, end=True,
             qexit=True, audit=True):
    sk = f", {skipped} skipped" if skipped is not None else ""
    s = ("\n╔══════════════════════════════════════════════════════╗\n"
         f"║     Test Results: {passed}/{total} passed{sk}                        ║\n"
         "╚══════════════════════════════════════════════════════╝\n\n"
         "[CACHE/AUDIT] total_entries=48139 orphan_count=0\n")
    if audit:
        if audit_orphans:
            s += ("[TEST SUITE/AUDIT] \u2717 INVARIANT VIOLATION "
                  f"orphan_count={audit_orphans} total_entries=48139\n")
        else:
            s += "[TEST SUITE/AUDIT] PASS orphan_count=0 total_entries=48139\n"
    if end:
        if passed == total:
            s += "[TEST SUITE] \u2713 ALL TESTS PASSED\n"
            code = 0
        else:
            s += f"[TEST SUITE] \u2717 {total - passed} TESTS FAILED\n"
            code = 1
        if qexit:
            s += f"[QEMU-EXIT] code={code}\n"
    return s


def suite(total=486, fails=(), silent=0, extra_fail_names=(), skipped=None,
          skip_names=(), **kw):
    """A complete suite of ``total`` tests.  ``fails`` print [FAIL];
    ``silent`` tests return false without printing [FAIL];
    ``extra_fail_names`` are additional [FAIL] names printed by an already
    failing test (one function, two names)."""
    s = _banner()
    for i in range(total - len(fails) - silent):
        s += _test(f"t{i}")
    for f in fails:
        s += _test(f, ok=False)
    for f in extra_fail_names:
        s += f"[FAIL] {f} {DASH} sub-case\n"
    for _ in range(silent):
        s += _test("silent", ok=False, fail_line=False)
    for n in skip_names:
        s += f"[SKIP] {n} {DASH} needs a fixture\n"
    failed = len(fails) + silent
    return s + _summary(total - failed, total, skipped=skipped, **kw)


def partial(n_tests=120):
    s = _banner()
    for i in range(n_tests):
        s += _test(f"t{i}")
    return s


BUGCHECK = ("\n*** AETHER KERNEL BUGCHECK ***\n\n"
            "  code=0xdead0006 p1=0x0 p2=0x0 p3=0x0 p4=0x0\n"
            "[BUGCHECK] test-mode: exiting QEMU (code 3)\n")
PANIC = ("\n!!! KERNEL PANIC !!!\n"
         "panicked at kernel/src/mm/vma.rs:812:9:\nindex out of bounds\n")


def decide(text, rc=None, klass=cv.CLASS_END_KILL, allow=ALLOW, floor=FLOOR):
    return cv.decide(text, rc, klass, allow, min_total=floor, elapsed_s=1.0)


# ── Decision tests ──────────────────────────────────────────────────────────

class DecideTests(unittest.TestCase):

    def test_clean_pass_qemu_exit_1(self):
        v = decide(suite(), rc=1, klass=cv.CLASS_EXITED)
        self.assertEqual((v["verdict"], v["exit_code"]), ("PASS", 0))
        self.assertTrue(v["suite_complete"])
        self.assertEqual((v["passed"], v["total"], v["failed"]), (486, 486, 0))
        self.assertEqual(v["audit"], "pass")

    def test_clean_pass_kdb_killed_after_marker(self):
        v = decide(suite(qexit=False), rc=None, klass=cv.CLASS_END_KILL)
        self.assertEqual(v["exit_code"], 0, v["reason"])

    def test_only_allow_listed_failures_pass(self):
        v = decide(suite(fails=["TCC compile", "test_522_tcp_rx_poll_bell"]),
                   rc=3, klass=cv.CLASS_EXITED)
        self.assertEqual(v["exit_code"], 0, v["reason"])
        self.assertEqual(v["allow_listed"],
                         ["TCC compile", "test_522_tcp_rx_poll_bell"])
        self.assertEqual(v["unexpected"], [])
        self.assertEqual(v["failed"], 2)

    def test_unexpected_failure_fails(self):
        v = decide(suite(fails=["TCC compile", "glibc_hello"]), rc=3,
                   klass=cv.CLASS_EXITED)
        self.assertEqual((v["verdict"], v["exit_code"]), ("FAIL", 1))
        self.assertEqual(v["unexpected"], ["glibc_hello"])
        self.assertEqual(v["allow_listed"], ["TCC compile"])

    def test_failure_without_allow_regex_fails(self):
        v = decide(suite(fails=["TCC compile"]), rc=3,
                   klass=cv.CLASS_EXITED, allow="")
        self.assertEqual(v["exit_code"], 1)

    def test_mid_suite_hang_without_fail_lines(self):
        v = decide(partial(200), klass=cv.CLASS_IDLE)
        self.assertEqual((v["verdict"], v["exit_code"]), ("HUNG", 2))
        self.assertFalse(v["suite_complete"])

    def test_hang_after_allow_listed_failures_is_not_downgraded(self):
        text = partial(50) + _test("TCC compile", ok=False)
        v = decide(text, klass=cv.CLASS_IDLE)
        self.assertEqual(v["exit_code"], 2)

    def test_boot_hang_no_tests(self):
        v = decide("BdsDxe: loading Boot0001\n[BOOT] kernel entry\n",
                   klass=cv.CLASS_IDLE)
        self.assertEqual(v["exit_code"], 2)
        self.assertIsNone(v["total"])

    def test_hard_timeout(self):
        v = decide(partial(10), klass=cv.CLASS_HARD)
        self.assertEqual((v["verdict"], v["exit_code"]), ("TIMEOUT", 3))

    def test_bugcheck_exit_rc3_no_results(self):
        v = decide(partial(300) + BUGCHECK, rc=3, klass=cv.CLASS_EXITED)
        self.assertEqual((v["verdict"], v["exit_code"]), ("INCOMPLETE", 6))
        self.assertTrue(v["diagnostics"]["bugcheck"])
        self.assertIn("bugcheck", v["reason"])

    def test_rust_panic_halts_then_idle(self):
        # The panic handler prints and halts; the watcher sees silence.
        v = decide(partial(300) + PANIC, klass=cv.CLASS_IDLE)
        self.assertEqual(v["exit_code"], 2)
        self.assertTrue(v["diagnostics"]["kernel_panic"])

    def test_rust_panic_if_qemu_exits(self):
        v = decide(partial(300) + PANIC, rc=3, klass=cv.CLASS_EXITED)
        self.assertEqual(v["exit_code"], 6)
        self.assertIn("panic", v["reason"])

    def test_qemu_exit_1_empty_log(self):
        v = decide("", rc=1, klass=cv.CLASS_EXITED)
        self.assertEqual((v["verdict"], v["exit_code"]), ("INCOMPLETE", 6))

    def test_qemu_startup_error_status(self):
        v = decide("", rc=-11, klass=cv.CLASS_EXITED)
        self.assertEqual((v["verdict"], v["exit_code"]), ("CRASH", 4))

    def test_total_below_floor(self):
        v = decide(suite(total=300), rc=1, klass=cv.CLASS_EXITED)
        self.assertEqual(v["exit_code"], 1)
        self.assertIn("floor", v["reason"])

    def test_floor_zero_disables(self):
        v = decide(suite(total=10), rc=1, klass=cv.CLASS_EXITED, floor=0)
        self.assertEqual(v["exit_code"], 0)

    def test_audit_violation(self):
        v = decide(suite(audit_orphans=3), rc=1, klass=cv.CLASS_EXITED)
        self.assertEqual(v["exit_code"], 1)
        self.assertEqual(v["audit"], "violation")
        self.assertEqual(v["audit_orphan_count"], 3)

    def test_audit_missing_is_incomplete(self):
        v = decide(suite(audit=False), rc=1, klass=cv.CLASS_EXITED)
        self.assertEqual(v["exit_code"], 6)

    def test_audit_line_is_not_the_end_marker(self):
        # Results + audit printed, then the guest dies before the marker.
        text = suite(end=False)
        self.assertIn("[TEST SUITE/AUDIT]", text)
        v = decide(text, rc=3, klass=cv.CLASS_EXITED)
        self.assertEqual(v["exit_code"], 6)
        self.assertIsNone(v["end_marker"])

    def test_qemu_exit_seen_but_killed_with_incomplete_evidence(self):
        # [QEMU-EXIT] triggers the watcher's kill path, but no suite ran.
        v = decide(partial(5) + "[QEMU-EXIT] code=1\n", rc=None,
                   klass=cv.CLASS_END_KILL)
        self.assertEqual(v["exit_code"], 6)

    def test_killed_after_complete_failing_suite_still_fails(self):
        v = decide(suite(fails=["glibc_hello"]), rc=None,
                   klass=cv.CLASS_END_KILL)
        self.assertEqual(v["exit_code"], 1)

    def test_silent_failure_count_mismatch(self):
        # Kernel counted 3 failures; only 2 printed [FAIL] (both allowed).
        v = decide(suite(fails=["TCC compile", "pie_elf"], silent=1), rc=3,
                   klass=cv.CLASS_EXITED)
        self.assertEqual(v["exit_code"], 1)
        self.assertEqual(v["unnamed_failures"], 1)
        self.assertIn("mismatch", v["reason"])

    def test_more_names_than_kernel_failures_mismatch(self):
        v = decide(suite(fails=["TCC compile"], extra_fail_names=["pie_elf"]),
                   rc=3, klass=cv.CLASS_EXITED)
        self.assertEqual(v["exit_code"], 1)
        self.assertIn("mismatch", v["reason"])

    def test_repeated_fail_lines_same_name_count_once(self):
        text = suite(fails=["TCC compile"]).replace(
            f"[FAIL] TCC compile {DASH} boom\n",
            f"[FAIL] TCC compile {DASH} boom\n" * 3)
        v = decide(text, rc=3, klass=cv.CLASS_EXITED)
        self.assertEqual(v["exit_code"], 0, v["reason"])

    def test_rc_inconsistent_with_pass_marker(self):
        # Clean suite printed, then a bugcheck during teardown exits 3.
        v = decide(suite() + BUGCHECK, rc=3, klass=cv.CLASS_EXITED)
        self.assertEqual(v["exit_code"], 6)

    def test_rc_inconsistent_with_fail_marker(self):
        v = decide(suite(fails=["TCC compile"]), rc=1, klass=cv.CLASS_EXITED)
        self.assertEqual(v["exit_code"], 6)

    def test_end_marker_disagrees_with_results(self):
        text = suite().replace("[TEST SUITE] \u2713 ALL TESTS PASSED",
                               "[TEST SUITE] \u2717 2 TESTS FAILED")
        v = decide(text, rc=None)
        self.assertEqual(v["exit_code"], 6)

    def test_skip_suffix_and_lines_reported_not_gated(self):
        v = decide(suite(skipped=2, skip_names=["virtio_9p", "qga ping"]),
                   rc=1, klass=cv.CLASS_EXITED)
        self.assertEqual(v["exit_code"], 0, v["reason"])
        self.assertEqual(v["skipped"], 2)
        self.assertEqual(v["skipped_names"], ["virtio_9p", "qga ping"])

    def test_interleaved_fail_line_and_invalid_utf8(self):
        raw = suite(fails=["TCC compile"]).encode()
        raw = raw.replace(b"[FAIL] TCC compile",
                          b"\xff\xfe[SCHED] cpu1 tick[FAIL] TCC compile")
        v = decide(raw.decode("utf-8", errors="replace"), rc=3,
                   klass=cv.CLASS_EXITED)
        self.assertEqual(v["exit_code"], 0, v["reason"])
        self.assertEqual(v["allow_listed"], ["TCC compile"])

    def test_crlf_line_endings(self):
        v = decide(suite().replace("\n", "\r\n"), rc=1,
                   klass=cv.CLASS_EXITED)
        self.assertEqual(v["exit_code"], 0, v["reason"])

    def test_required_fields_present(self):
        v = decide(suite(), rc=1, klass=cv.CLASS_EXITED)
        for k in ("verdict", "exit_code", "suite_complete", "passed", "total",
                  "failed", "allow_listed", "unexpected", "skipped", "audit",
                  "qemu_rc", "elapsed_s", "reason"):
            self.assertIn(k, v)
        json.dumps(v)   # serialisable
        self.assertTrue(cv.tagged_line(v).startswith("[CI-VERDICT] {"))

    def test_bad_inputs(self):
        with self.assertRaises(Exception):
            cv.decide("", 1, cv.CLASS_EXITED, "(")
        with self.assertRaises(ValueError):
            cv.decide("", 1, "exploded")

    def test_tabulate(self):
        vs = [decide(suite(), rc=1, klass=cv.CLASS_EXITED),
              decide(suite(fails=["glibc_hello"]), rc=3,
                     klass=cv.CLASS_EXITED),
              decide(partial(20), klass=cv.CLASS_IDLE)]
        md = cv.tabulate(vs)
        self.assertIn("| PASS | 1 |", md)
        self.assertIn("| FAIL | 1 |", md)
        self.assertIn("| HUNG | 1 |", md)
        self.assertIn("| glibc_hello | 1/3 | 1 |", md)

    def test_floor_file(self):
        self.assertGreater(cv.load_min_total(), 0)
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "floor.json"
            p.write_text('{"min_total": 12}')
            self.assertEqual(cv.load_min_total(p), 12)
            self.assertEqual(cv.load_min_total(Path(d) / "absent.json"), 0)


# ── watch-test.py end to end, with a fake QEMU process ──────────────────────

def _load_watch_test():
    spec = importlib.util.spec_from_file_location(
        "watch_test", SCRIPTS / "watch-test.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class FakeQemu:
    """Writes ``text`` to the serial log on first poll, then either exits
    with ``rc`` or stays alive until killed (rc=None)."""
    pid = 424242

    def __init__(self, log, text, rc):
        self.log, self.text, self.rc = log, text, rc
        self.polls, self.killed = 0, False

    def poll(self):
        self.polls += 1
        if self.polls == 1:
            Path(self.log).write_text(self.text, errors="surrogateescape")
            return None
        if self.killed:
            return -15
        return self.rc if self.polls > 3 else None

    def terminate(self):
        self.killed = True

    def kill(self):
        self.killed = True

    def wait(self, timeout=None):
        return -15


class WatchTestCliTests(unittest.TestCase):
    """Run main() exactly as CI does, minus the boot."""

    def _run(self, text, rc, extra=()):
        wt = _load_watch_test()
        with tempfile.TemporaryDirectory() as d:
            log, vj = os.path.join(d, "serial.log"), os.path.join(d, "v.json")
            Path(log).write_text("")
            fake = FakeQemu(log, text, rc)
            argv = ["watch-test.py", "--no-build", "--quiet", "--hard-timeout",
                    "20", "--idle-timeout", "2", "--log", log,
                    "--allow-fail", ALLOW, "--verdict-json", vj, *extra]
            with mock.patch.object(wt, "launch_qemu", return_value=fake), \
                    mock.patch.object(sys, "argv", argv), \
                    mock.patch("sys.stdout", new_callable=io.StringIO), \
                    mock.patch("signal.signal"):
                with self.assertRaises(SystemExit) as cm:
                    wt.main()
            return cm.exception.code, json.loads(Path(vj).read_text())

    def test_cli_pass(self):
        code, v = self._run(suite(), rc=1)
        self.assertEqual((code, v["exit_code"]), (0, 0))
        self.assertEqual(v["watcher_class"], "exited")

    def test_cli_kdb_alive_after_marker(self):
        code, v = self._run(suite(), rc=None)
        self.assertEqual(code, 0, v["reason"])
        self.assertEqual(v["watcher_class"], "end-marker-kill")

    def test_cli_hang_not_downgraded(self):
        code, v = self._run(partial(30) + _test("TCC compile", ok=False),
                            rc=None)
        self.assertEqual(code, 2)

    def test_cli_bugcheck(self):
        code, v = self._run(partial(30) + BUGCHECK, rc=3)
        self.assertEqual(code, 6)

    def test_cli_min_total_override(self):
        code, v = self._run(suite(total=20), rc=1, extra=("--min-total", "0"))
        self.assertEqual(code, 0, v["reason"])
        code, v = self._run(suite(total=20), rc=1)
        self.assertEqual(code, 1)


# ── scripts/ci-kernel-smoke.sh retry accounting, with a stub watcher ────────

_STUB_WATCHER = r'''
import json, sys, pathlib
seq = pathlib.Path("rcs").read_text().split()
n = len(list(pathlib.Path(".").glob("calls.*")))
pathlib.Path(f"calls.{n}").write_text("")
rc = int(seq[n])
pathlib.Path("build").mkdir(exist_ok=True)
pathlib.Path("build/test-serial.log").write_text(f"attempt {n + 1}\n")
vj = sys.argv[sys.argv.index("--verdict-json") + 1]
labels = {0: "PASS", 1: "FAIL", 2: "HUNG", 6: "INCOMPLETE"}
json.dump({"verdict": labels.get(rc, "X"), "exit_code": rc, "passed": 480,
           "total": 486, "reason": "stub"}, open(vj, "w"))
sys.exit(rc)
'''


class CiKernelSmokeScriptTests(unittest.TestCase):

    def _run(self, rcs, attempts=3):
        import shutil
        import subprocess
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "scripts").mkdir()
            shutil.copy(SCRIPTS / "ci-kernel-smoke.sh", Path(d) / "scripts")
            (Path(d) / "scripts" / "watch-test.py").write_text(_STUB_WATCHER)
            (Path(d) / "rcs").write_text(" ".join(map(str, rcs)))
            summ, outp = Path(d) / "summary.md", Path(d) / "gh_output"
            env = dict(os.environ, GITHUB_STEP_SUMMARY=str(summ),
                       GITHUB_OUTPUT=str(outp))
            p = subprocess.run(
                ["bash", "scripts/ci-kernel-smoke.sh", "--attempts",
                 str(attempts), "--allow-fail", "x", "--out-dir", "out",
                 "--label", "smoke"],
                cwd=d, env=env, capture_output=True, text=True)
            recs = [json.loads(ln) for ln in
                    (Path(d) / "out" / "attempts.jsonl").read_text().split("\n")
                    if ln]
            logs = sorted(x.name for x in (Path(d) / "out").glob("*.log"))
            return (p.returncode, p.stdout, recs, logs, summ.read_text(),
                    outp.read_text())

    def test_first_try_pass(self):
        rc, out, recs, logs, summ, gho = self._run([0])
        self.assertEqual(rc, 0)
        self.assertEqual(gho.strip(), "first_try_pass=true")
        self.assertEqual(len(recs), 1)
        self.assertNotIn("::warning", out)

    def test_pass_after_retry_warns_and_keeps_every_attempt(self):
        rc, out, recs, logs, summ, gho = self._run([2, 6, 0])
        self.assertEqual(rc, 0)
        self.assertIn("::warning", out)
        self.assertEqual(gho.strip(), "first_try_pass=false")
        self.assertEqual([r["exit_code"] for r in recs], [2, 6, 0])
        self.assertEqual(logs, ["attempt1.serial.log", "attempt2.serial.log",
                                "attempt3.serial.log"])
        self.assertEqual(summ.count("480/486"), 3)

    def test_real_failure_fails_fast(self):
        rc, out, recs, logs, summ, gho = self._run([1, 0])
        self.assertEqual(rc, 1)
        self.assertEqual(len(recs), 1)

    def test_exhausted(self):
        rc, out, recs, logs, summ, gho = self._run([2, 2, 6])
        self.assertEqual(rc, 6)
        self.assertEqual(len(recs), 3)
        self.assertIn("::error", out)


if __name__ == "__main__":
    unittest.main()
