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
import contextlib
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


@contextlib.contextmanager
def fixture_floor(n=FLOOR):
    """Point the default floor file at a temporary one that holds ``n``.

    The command-line tests run the real entry points (the watcher, the
    harness's ci-run and the offline ci_verdict command) with their default
    floor, which is the committed ci/test-floor.json.  That value is raised
    as the kernel gains tests, while the fixtures here stay at 486 tests.
    Without this, raising it makes every complete fixture that should pass
    fail for being below the floor, and gives every complete fixture that
    should exit 1 a second reason that can hide whether its own one fired.
    (Hang and bugcheck fixtures are decided before the floor is looked at.)
    The default-file wiring is still exercised; only the path is replaced."""
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "test-floor.json"
        p.write_text(json.dumps({"min_total": n}))
        with mock.patch.object(cv, "DEFAULT_FLOOR_FILE", p):
            yield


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


def _outcome(index, name, result, fails=1, skips=0, returned="false",
             fail_names=None, skip_names=()):
    if fail_names is None:
        fail_names = [name] if result == "fail" else []
    return (f"[TEST-OUTCOME] {{\"index\":{index},\"name\":\"{name}\","
            f"\"result\":\"{result}\",\"fail_records\":{fails},"
            f"\"skip_records\":{skips},\"returned\":{returned},"
            f"\"fail_names\":{json.dumps(list(fail_names))},"
            f"\"skip_names\":{json.dumps(list(skip_names))}}}\n")


def suite_v2(total=486, fails=(), skips=(), multi=(), silent=(),
             outcome_fails=None, outcome_skips=None, **kw):
    """A complete suite in the per-test accounting format: the results line
    carries ', S skipped' and every non-pass test has one [TEST-OUTCOME]
    line.  ``fails`` print one [FAIL] each; ``multi`` maps a failing test to
    several [FAIL] names; ``silent`` tests are named by the runner;
    ``skips`` print [SKIP].  ``outcome_fails`` / ``outcome_skips`` override
    how many outcome lines are printed (to fake a broken kernel)."""
    s = _banner()
    rows = ([("fail", [f]) for f in fails] + [("fail", list(m)) for m in multi]
            + [("fail", [f]) for f in silent] + [("skip", [n]) for n in skips])
    n_pass = total - len(rows)
    for i in range(n_pass):
        s += _test(f"t{i}")
    nf = ns = 0
    for i, (kind, names) in enumerate(rows, start=n_pass + 1):
        if kind == "fail":
            for nm in names:
                s += _test(nm, ok=False)
            if outcome_fails is None or nf < outcome_fails:
                s += _outcome(i, names[0], "fail", fails=len(names),
                              fail_names=names)
            nf += 1
        else:
            s += (f"[SKIP] {names[0]} {DASH} fixture absent\n[TEST-JSON] "
                  f"{{\"name\":\"{names[0]}\",\"result\":\"skip\","
                  "\"elapsed_ticks\":1}\n")
            if outcome_skips is None or ns < outcome_skips:
                s += _outcome(i, names[0], "skip", fails=0, skips=1,
                              returned="true", skip_names=[names[0]])
            ns += 1
    failed, skipped = nf, ns
    passed = total - failed - skipped
    end, qexit = kw.pop("end", True), kw.pop("qexit", True)
    s += _summary(passed, total, skipped=skipped, end=False, **kw)
    if end:
        s += ("[TEST SUITE] \u2713 ALL TESTS PASSED\n" if not failed else
              f"[TEST SUITE] \u2717 {failed} TESTS FAILED\n")
        if qexit:
            s += f"[QEMU-EXIT] code={1 if failed else 0}\n"
    return s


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

    def test_heap_corrupt_diagnostic_ignores_the_success_line(self):
        # The heap churn test prints the marker inside its success message on
        # every healthy run; only an actual report sets the diagnostic.
        ok_line = ("  64-vector interleaved alloc/free churn: "
                   "OK (no [HEAP CORRUPT])\n")
        v = decide(partial(300) + ok_line, klass=cv.CLASS_IDLE)
        self.assertFalse(v["diagnostics"]["heap_corrupt"])
        report = ("[HEAP CORRUPT] rear canary overwritten: block=0xffff800000a01000 "
                  "data=0xffff800000a01010\n")
        v = decide(partial(300) + ok_line + report, klass=cv.CLASS_IDLE)
        self.assertTrue(v["diagnostics"]["heap_corrupt"])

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
        # No expected-skip list given: skips are reported, not gated.
        v = decide(suite_v2(skips=["virtio_9p", "qga ping"]),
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
        with fixture_floor(7):
            self.assertEqual(cv.load_min_total(), 7)
        self.assertGreater(cv.load_min_total(), 7)
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "floor.json"
            p.write_text('{"min_total": 12}')
            self.assertEqual(cv.load_min_total(p), 12)

    def test_floor_file_never_silently_zero(self):
        # A missing file, a missing key, a bool or a bad value must raise,
        # not quietly disable the floor on the CI path.
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError):
                cv.load_min_total(Path(d) / "absent.json")
            for body in ('{}', '{"min_total": true}', '{"min_total": -1}',
                         '{"min_total": "480"}', '[480]', 'not json'):
                p = Path(d) / "floor.json"
                p.write_text(body)
                with self.assertRaises(ValueError, msg=body):
                    cv.load_min_total(p)

    # ── allow regex: whole-name match only ──────────────────────────────────

    def test_allow_listed_name_does_not_cover_a_longer_name(self):
        allow = r"\[FAIL\] (vdso_map|TCC\ compile)"
        v = decide(suite(fails=["vdso_mapping_broken"]), rc=3,
                   klass=cv.CLASS_EXITED, allow=allow)
        self.assertEqual(v["exit_code"], 1, v["reason"])
        self.assertEqual(v["unexpected"], ["vdso_mapping_broken"])
        self.assertIn("vdso_mapping_broken", v["reason"])
        v = decide(suite(fails=["vdso_map"]), rc=3, klass=cv.CLASS_EXITED,
                   allow=allow)
        self.assertEqual(v["exit_code"], 0, v["reason"])

    def test_allow_regex_never_matches_the_reason_text(self):
        # The reason mentions an allow-listed name; the test itself is not.
        text = suite(fails=["glibc_hello"]).replace(
            f"[FAIL] glibc_hello {DASH} boom",
            f"[FAIL] glibc_hello {DASH} same root cause as TCC compile")
        v = decide(text, rc=3, klass=cv.CLASS_EXITED)
        self.assertEqual(v["unexpected"], ["glibc_hello"])

    def test_bare_name_regex_ci_run_style(self):
        # ci-run passes bare names (no "[FAIL] " prefix); anchors work too.
        m = cv.allow_matches
        import re
        self.assertTrue(m(re.compile("Musl hello|pie_elf"), "pie_elf"))
        self.assertTrue(m(re.compile("^pie_elf$"), "pie_elf"))
        self.assertFalse(m(re.compile("pie_elf"), "pie_elf_v2"))
        self.assertFalse(m(re.compile("elf"), "pie_elf"))
        self.assertFalse(m(None, "pie_elf"))

    def test_prop_test_failure_is_named(self):
        # kernel/src/prop_test.rs prints [PROP-RESULT] ... FAIL and then the
        # suite-wide [FAIL] line, so the count matches and the name shows.
        text = suite(fails=["pmm_alloc_free_roundtrip"]).replace(
            f"[FAIL] pmm_alloc_free_roundtrip {DASH} boom",
            "[PROP-RESULT] pmm_alloc_free_roundtrip iterations=200 "
            f"failures=3 FAIL\n[FAIL] pmm_alloc_free_roundtrip {DASH} "
            "3 of 200 iterations failed")
        v = decide(text, rc=3, klass=cv.CLASS_EXITED)
        self.assertEqual(v["exit_code"], 1)
        self.assertEqual(v["unnamed_failures"], 0)
        self.assertIn("pmm_alloc_free_roundtrip", v["reason"])
        self.assertNotIn("mismatch", v["reason"])

    # ── end-of-suite evidence ordering and consistency ──────────────────────

    def test_qemu_exit_marker_contradicts_pass_marker(self):
        text = suite().replace("[QEMU-EXIT] code=0", "[QEMU-EXIT] code=1")
        v = decide(text, rc=None, klass=cv.CLASS_END_KILL)
        self.assertEqual(v["exit_code"], 6, v["reason"])
        self.assertIn("[QEMU-EXIT]", v["reason"])

    def test_end_marker_before_results_line(self):
        # A stray final marker, then the results + audit: not end evidence.
        text = (partial(486) + "[TEST SUITE] \u2713 ALL TESTS PASSED\n"
                + _summary(486, 486, end=False))
        v = decide(text, rc=None, klass=cv.CLASS_END_KILL)
        self.assertEqual(v["exit_code"], 6, v["reason"])
        self.assertIn("precedes", v["reason"])

    def test_last_results_line_is_the_one_judged(self):
        # An earlier (e.g. nested) results line disagrees; the last agrees.
        text = suite().replace(
            "\n╔═", "\n║     Test Results: 480/486 passed  ║\n╔═", 1)
        self.assertEqual(text.count("Test Results:"), 2)
        v = decide(text, rc=1, klass=cv.CLASS_EXITED)
        self.assertEqual(v["exit_code"], 0, v["reason"])
        self.assertEqual(v["passed"], 486)
        # ...and the reverse: only the earlier line is consistent.
        bad = suite() + "║     Test Results: 480/486 passed  ║\n"
        v = decide(bad, rc=1, klass=cv.CLASS_EXITED)
        self.assertEqual(v["exit_code"], 6, v["reason"])

    def test_tabulate_counts_missing_runs(self):
        vs = [decide(suite(), rc=1, klass=cv.CLASS_EXITED)] * 8
        md = cv.tabulate(vs, expected=10)
        self.assertIn("requested 10, verdicts found 8", md)
        self.assertIn("| PASS | 8 |", md)
        self.assertIn("| NO-VERDICT | 2 |", md)
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "run1").mkdir()
            (Path(d) / "run1" / "attempt1.verdict.json").write_text(
                json.dumps(vs[0]))
            out = io.StringIO()
            with mock.patch("sys.stdout", out):
                cv.main(["tabulate", "--expected", "3", d])
            self.assertIn("| NO-VERDICT | 2 |", out.getvalue())


class SkipAndOutcomeTests(unittest.TestCase):
    """Per-test accounting (kernel prints ', S skipped' and [TEST-OUTCOME])
    and the expected-skip gate."""

    EXPECTED = [{"name": "busybox basic"}, {"name": "TCC compile"},
                {"name": "glibc hello"}]

    def _d(self, text, expected=None, rc=None, klass=cv.CLASS_END_KILL):
        return cv.decide(text, rc, klass, ALLOW, min_total=FLOOR,
                         elapsed_s=1.0, expected_skips=expected)

    def test_skips_are_not_failures(self):
        v = self._d(suite_v2(skips=["busybox basic", "TCC compile"]),
                    expected=self.EXPECTED)
        self.assertEqual(v["exit_code"], 0, v["reason"])
        self.assertEqual((v["passed"], v["failed"], v["skipped"]),
                         (484, 0, 2))

    def test_skip_with_failures_counts_failed_as_T_minus_P_minus_S(self):
        v = self._d(suite_v2(fails=["pie_elf"], skips=["busybox basic"]),
                    expected=self.EXPECTED)
        self.assertEqual(v["exit_code"], 0, v["reason"])
        self.assertEqual(v["failed"], 1)

    def test_unexpected_skip_fails(self):
        v = self._d(suite_v2(skips=["busybox basic", "virtio-blk wait modes"]),
                    expected=self.EXPECTED)
        self.assertEqual(v["exit_code"], 1)
        self.assertEqual(v["unexpected_skips"], ["virtio-blk wait modes"])
        self.assertIn("not expected", v["reason"])

    def test_expected_skip_is_a_whole_name_match(self):
        v = self._d(suite_v2(skips=["busybox basic v2"]),
                    expected=self.EXPECTED)
        self.assertEqual(v["exit_code"], 1)
        v = self._d(suite_v2(skips=["busybox"]), expected=self.EXPECTED)
        self.assertEqual(v["exit_code"], 1)

    def test_expected_skip_regex_entry(self):
        v = self._d(suite_v2(skips=["Ping gateway"]),
                    expected=[{"name": "Ping .*", "regex": True}])
        self.assertEqual(v["exit_code"], 0, v["reason"])

    def test_listed_skip_that_did_not_occur_warns_only(self):
        v = self._d(suite_v2(skips=["busybox basic"]), expected=self.EXPECTED)
        self.assertEqual(v["exit_code"], 0, v["reason"])
        self.assertEqual(v["expected_skip_missing"],
                         ["TCC compile", "glibc hello"])
        self.assertTrue(any("TCC compile" in w for w in v["warnings"]))

    def test_no_list_means_skips_are_reported_not_gated(self):
        v = self._d(suite_v2(skips=["anything"]), expected=None)
        self.assertEqual(v["exit_code"], 0, v["reason"])
        self.assertEqual(v["unexpected_skips"], [])

    def test_one_test_two_fail_names_counts_once(self):
        # A single failing test named two sub-checks: the kernel counts one
        # failure and prints one outcome line.
        v = self._d(suite_v2(multi=[("TCC compile", "pie_elf")]))
        self.assertEqual(v["exit_code"], 0, v["reason"])
        self.assertEqual(v["failed"], 1)

    def test_two_tests_sharing_a_fail_name_count_twice(self):
        v = self._d(suite_v2(fails=["pie_elf", "pie_elf"]))
        self.assertEqual(v["exit_code"], 0, v["reason"])
        self.assertEqual(v["failed"], 2)

    def test_missing_fail_outcome_line_is_a_mismatch(self):
        v = self._d(suite_v2(fails=["pie_elf", "TCC compile"],
                             outcome_fails=1))
        self.assertEqual(v["exit_code"], 1)
        self.assertIn("mismatch", v["reason"])

    def test_missing_skip_outcome_line_is_a_mismatch(self):
        v = self._d(suite_v2(skips=["busybox basic", "TCC compile"],
                             outcome_skips=1), expected=self.EXPECTED)
        self.assertEqual(v["exit_code"], 1)
        self.assertIn("mismatch", v["reason"])

    def test_failure_with_no_fail_line_is_a_mismatch(self):
        text = suite_v2(fails=["pie_elf"]).replace(
            f"[FAIL] pie_elf {DASH} boom\n", "")
        v = self._d(text)
        self.assertEqual(v["exit_code"], 1)
        self.assertIn("mismatch", v["reason"])

    def test_runner_named_failure_is_judged_like_any_other(self):
        name = "Ascension init - config parse + service launch"
        v = self._d(suite_v2(silent=[name]))
        self.assertEqual(v["exit_code"], 1)
        self.assertEqual(v["unexpected"], [name])

    def test_counted_audit_violation_fails(self):
        text = suite_v2(fails=["page-cache invariant audit"],
                        audit_orphans=3)
        v = self._d(text)
        self.assertEqual(v["exit_code"], 1)
        self.assertIn("audit", v["reason"])
        self.assertEqual(v["unexpected"], ["page-cache invariant audit"])

    def test_skips_plus_fails_exceeding_total_is_incomplete(self):
        text = suite_v2(skips=["busybox basic"]).replace(
            "485/486 passed, 1 skipped", "486/486 passed, 1 skipped")
        v = self._d(text, expected=self.EXPECTED)
        self.assertEqual(v["exit_code"], 6)
        self.assertIn("counts more than the total", v["reason"])

    # ── Heartbeat interleave (the timer [HB] line inside a record) ──────────

    HB = "[HB] tick=4500 cpu=0 pf=64 sc=401\n"

    def test_heartbeat_inside_an_outcome_line_is_repaired(self):
        text = suite_v2(skips=["busybox basic", "TCC compile"])
        cut = '[TEST-OUTCOME] {"index":486,"name":"TCC'
        self.assertIn(cut, text)
        text = text.replace(cut, cut + self.HB, 1)
        v = self._d(text, expected=self.EXPECTED)
        self.assertEqual(v["exit_code"], 0, v["reason"])
        self.assertEqual(v["outcome_skipped"], 2)

    def test_heartbeat_inside_a_fail_line_is_repaired(self):
        text = suite_v2(fails=["pie_elf"])
        cut = f"[FAIL] pie_"
        text = text.replace(cut, cut + self.HB, 1)
        v = self._d(text)
        self.assertEqual(v["exit_code"], 0, v["reason"])
        self.assertEqual(v["failed_names"], ["pie_elf"])

    def test_heartbeat_on_its_own_line_is_kept(self):
        text = suite_v2() + self.HB
        self.assertEqual(self._d(text)["exit_code"], 0)

    # ── [FAIL] / [SKIP] lines tied to the outcome lines ─────────────────────

    def test_skip_lines_the_kernel_counted_as_passes_fail(self):
        # The kernel printed [SKIP] but counted the tests as passed (S=0, no
        # skip outcome lines): the counts agree, the lines betray it.
        text = suite_v2() + ""
        text = text.replace(
            "[TEST-JSON] {\"name\":\"t3\"",
            f"[SKIP] busybox basic {DASH} fixture absent\n"
            "[TEST-JSON] {\"name\":\"t3\"", 1)
        v = self._d(text, expected=self.EXPECTED)
        self.assertEqual(v["skipped"], 0)
        self.assertEqual(v["exit_code"], 1)
        self.assertEqual(v["uncounted_skips"], ["busybox basic"])
        self.assertIn("did not count", v["reason"])

    def test_lost_fail_line_is_caught_beside_an_allow_listed_failure(self):
        # Two failing tests; the second one's [FAIL] line is garbled.  One
        # allow-listed [FAIL] line is still present and the counts agree.
        text = suite_v2(fails=["pie_elf", "virtio-blk wait modes"])
        text = text.replace(f"[FAIL] virtio-blk wait modes {DASH} boom\n",
                            f"[FA\ufffdL] virtio-blk wait modes {DASH} boom\n")
        v = self._d(text)
        self.assertEqual(v["failed_names"], ["pie_elf"])
        self.assertEqual(v["exit_code"], 1)
        self.assertEqual(v["unlogged_failures"], ["virtio-blk wait modes"])
        self.assertIn("no readable [FAIL] line", v["reason"])

    def test_fail_outcome_naming_no_failure_fails(self):
        text = suite_v2(fails=["pie_elf"]).replace(
            '"fail_names":["pie_elf"]', '"fail_names":[]')
        v = self._d(text)
        self.assertEqual(v["exit_code"], 1)
        self.assertIn("name no failure record", v["reason"])

    def test_outcome_fail_name_is_read_up_to_the_em_dash(self):
        # test_fail!("a — b", ...) prints "[FAIL] a — b — why"; the line
        # parser reads "a", so the outcome-listed name must be read alike.
        text = suite_v2(fails=["pie_elf"]).replace(
            '"fail_names":["pie_elf"]',
            '"fail_names":["pie_elf \u2014 sub-check"]')
        v = self._d(text)
        self.assertEqual(v["exit_code"], 0, v["reason"])

    def test_lost_skip_line_is_still_gated(self):
        # The [SKIP] line is gone but the outcome line names the skip: it is
        # reported, and gated against the list like any other skip.
        text = suite_v2(skips=["virtio-blk wait modes"]).replace(
            f"[SKIP] virtio-blk wait modes {DASH} fixture absent\n", "")
        v = self._d(text, expected=self.EXPECTED)
        self.assertEqual(v["exit_code"], 1)
        self.assertEqual(v["unlogged_skips"], ["virtio-blk wait modes"])
        self.assertEqual(v["unexpected_skips"], ["virtio-blk wait modes"])

    def test_optional_expected_skip_that_did_not_occur_is_silent(self):
        expected = self.EXPECTED + [{"name": "firefox_oracle",
                                     "optional": True}]
        v = self._d(suite_v2(skips=["busybox basic", "TCC compile",
                                    "glibc hello"]), expected=expected)
        self.assertEqual(v["exit_code"], 0, v["reason"])
        self.assertEqual(v["expected_skip_missing"], [])
        self.assertEqual(v["warnings"], [])
        v = self._d(suite_v2(skips=["firefox_oracle"]), expected=expected)
        self.assertEqual(v["exit_code"], 0, v["reason"])

    def test_load_expected_skips(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "x.json"
            f.write_text(json.dumps({"entries": [{"name": "a", "reason": "r"}]}))
            self.assertEqual(cv.load_expected_skips(f), [{"name": "a",
                                                          "reason": "r"}])
            with self.assertRaises(ValueError):
                cv.load_expected_skips(Path(d) / "absent.json")
            f.write_text(json.dumps({"entries": [{"reason": "no name"}]}))
            with self.assertRaises(ValueError):
                cv.load_expected_skips(f)
            f.write_text(json.dumps({"entries": [{"name": "(", "regex": True}]}))
            with self.assertRaises(ValueError):
                cv.load_expected_skips(f)
            f.write_text(json.dumps({"entries": [{"name": "a",
                                                  "optional": "yes"}]}))
            with self.assertRaises(ValueError):
                cv.load_expected_skips(f)

    def test_committed_expected_skip_file_loads(self):
        entries = cv.load_expected_skips()
        self.assertTrue(all(e.get("reason") for e in entries))

    def test_max_cpus_entry_applies_only_up_to_that_cpu_count(self):
        expected = [{"name": "needs an AP", "max_cpus": 1}]

        def judge(online, skips=(), **kw):
            return cv.decide(_online(online) + suite_v2(skips=list(skips)),
                             None, cv.CLASS_END_KILL, ALLOW, FLOOR,
                             expected_skips=expected, **kw)
        # One CPU: the skip is expected, and its absence is worth a warning.
        self.assertEqual(judge(1, ["needs an AP"])["exit_code"], 0)
        self.assertTrue(judge(1)["warnings"])
        # Two CPUs: the test must run, and running it is not worth a warning.
        v = judge(2, ["needs an AP"])
        self.assertEqual((v["exit_code"], v["unexpected_skips"]),
                         (1, ["needs an AP"]))
        self.assertEqual(judge(2)["warnings"], [])
        # The expected count decides, not the one the guest reached.
        v = judge(1, ["needs an AP"], expect_cpus=2)
        self.assertEqual(v["unexpected_skips"], ["needs an AP"])

    def test_max_cpus_must_be_a_positive_integer(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "x.json"
            for bad in (0, "1", True):
                f.write_text(json.dumps({"entries": [{"name": "a",
                                                      "max_cpus": bad}]}))
                with self.assertRaises(ValueError):
                    cv.load_expected_skips(f)

    def test_committed_cpu_count_skips_are_not_excused_on_two_cpus(self):
        # Every entry whose reason is the CPU count, and only those.
        for e in cv.load_expected_skips():
            with self.subTest(entry=e["name"]):
                self.assertEqual(e.get("max_cpus"), 1 if
                                 e["reason"].startswith("CPU count:") else None)

    def test_offline_cli_applies_the_expected_skip_file(self):
        with tempfile.TemporaryDirectory() as d:
            ex = Path(d) / "skips.json"
            ex.write_text(json.dumps({"entries": [{"name": "busybox basic"}]}))

            def run(skip_name):
                log = Path(d) / "s.log"
                log.write_text(suite_v2(skips=[skip_name]))
                with fixture_floor(), \
                        mock.patch("sys.stdout", io.StringIO()):
                    return cv.main([str(log), "--allow-fail", ALLOW,
                                    "--expected-skip", str(ex)])

            # A skip on the list passes, so the 1 below can only come from
            # the skip that is not on it (not from the floor, nor from
            # anything else about the fixture).
            self.assertEqual(run("busybox basic"), 0)
            self.assertEqual(run("not on any list"), 1)


# ── watch-test.py end to end, with a fake QEMU process ──────────────────────

def _load_watch_test():
    spec = importlib.util.spec_from_file_location(
        "watch_test", SCRIPTS / "watch-test.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ── Online CPU count: --expect-cpus ─────────────────────────────────────────

def _online(n):
    return f"[SMP] AP bootstrap complete: {n} CPU(s) online (BSP=0)\n"


class ExpectCpusTests(unittest.TestCase):
    """A run that lost a CPU is not a run of the configuration under test."""

    def _d(self, text, cpus=2, klass=cv.CLASS_END_KILL):
        return cv.decide(text, None, klass, ALLOW, FLOOR, expect_cpus=cpus)

    def test_matching_count_passes(self):
        for n in (1, 2):
            v = self._d(_online(n) + suite(), cpus=n)
            self.assertEqual((v["exit_code"], v["online_cpus"]), (0, n),
                             v["reason"])

    def test_lost_ap_fails_and_is_not_retried(self):
        v = self._d(_online(1) + suite())
        self.assertEqual(v["exit_code"], cv.EXIT_FAIL)
        self.assertIn("1 CPU(s) online, expected 2", v["reason"])

    def test_unknown_count_is_incomplete(self):
        v = self._d(suite())
        self.assertEqual(v["exit_code"], cv.EXIT_INCOMPLETE)
        self.assertIn("AP bootstrap complete", v["reason"])

    def test_hang_and_crash_keep_their_class_and_name_the_lost_ap(self):
        v = self._d(_online(1) + partial(30), klass=cv.CLASS_IDLE)
        self.assertEqual(v["exit_code"], cv.EXIT_HUNG)
        self.assertIn("expected 2", v["reason"])
        v = self._d(_online(1) + partial(30) + BUGCHECK)
        self.assertEqual(v["exit_code"], cv.EXIT_INCOMPLETE)
        self.assertIn("expected 2", v["reason"])

    def test_not_checked_by_default(self):
        self.assertEqual(self._d(suite(), cpus=None)["exit_code"], 0)

    def test_offline_cli(self):
        with tempfile.TemporaryDirectory() as d:
            log = Path(d) / "s.log"
            log.write_text(_online(1) + suite())
            for n, want in (("1", 0), ("2", 1)):
                with fixture_floor(), \
                        mock.patch("sys.stdout", io.StringIO()):
                    self.assertEqual(cv.main([str(log), "--allow-fail", ALLOW,
                                              "--expect-cpus", n]), want)


# ── [BUILD] identity: --expect-commit / --expect-feature ────────────────────

COMMIT = "0123456789abcdef0123456789abcdef01234567"


def _build_line(commit=COMMIT, dirty=0, features="default,test-mode"):
    return (f"[BUILD] commit={commit} dirty={dirty} tree=0123456789ab "
            f"features={features} profile=release\n")


class BuildIdentityTests(unittest.TestCase):

    def _decide(self, text, rc=1, klass=cv.CLASS_EXITED, commit=COMMIT,
                features=("test-mode",)):
        return cv.decide(text, rc, klass, ALLOW, FLOOR,
                         expect_commit=commit, expect_features=features)

    def test_parse(self):
        b = cv.parse_build_line("noise\n" + _build_line())
        self.assertEqual(b, {
            "line": _build_line().strip(), "commit": COMMIT, "dirty": False,
            "tree": "0123456789ab",
            "features": ["default", "test-mode"], "profile": "release"})
        b = cv.parse_build_line("[BUILD] commit=unknown dirty=1 tree=unknown "
                                "features= profile=debug")
        self.assertEqual((b["commit"], b["dirty"], b["features"]),
                         ("unknown", True, []))
        self.assertIsNone(cv.parse_build_line("[BUILD] commit=0123"))

    def test_parse_interleaved_output(self):
        ln = _build_line().rstrip("\n")
        hb = "[HB] tick=500 cpu=1 pf=12 sc=0\n"
        for text in (f"[APIC] AP 1 onl{ln}ine\n",      # glued on both sides
                     ln[:40] + hb + ln[40:] + "\r\n",  # heartbeat inside
                     ln[:40] + "[HB] tick=500 cpu=1 pf=12 sc=0\r\n" + ln[40:]):
            b = cv.parse_build_line(text)
            self.assertIsNotNone(b, text)
            self.assertEqual(b["line"], ln)
        # Damage that cannot be undone reads as no identity, never a wrong one.
        self.assertIsNone(cv.parse_build_line(
            ln[:40] + "other cpu" + ln[40:]))

    def test_match(self):
        v = self._decide(_build_line() + suite())
        self.assertEqual((v["exit_code"], v["reason"]), (0, "ok"))
        self.assertEqual(v["build"]["commit"], COMMIT)
        self.assertEqual(
            self._decide(_build_line() + suite(), commit=COMMIT[:12])
            ["exit_code"], 0)

    def test_wrong_commit(self):
        v = self._decide(_build_line(commit="f" * 40) + suite())
        self.assertEqual(v["exit_code"], 6)
        self.assertIn("f" * 40, v["reason"])
        # A failing suite from the wrong kernel is not a real failure either.
        v = self._decide(_build_line(commit="f" * 40) + suite(fails=["x"]),
                         rc=3)
        self.assertEqual(v["exit_code"], 6)
        # Nor is its hang the hang of the commit under test.
        v = self._decide(_build_line(commit="f" * 40), None, cv.CLASS_IDLE)
        self.assertEqual(v["exit_code"], 6)

    def test_dirty_kernel_is_not_the_commit(self):
        v = self._decide(_build_line(dirty=1) + suite())
        self.assertEqual(v["exit_code"], 6)
        self.assertIn("modified", v["reason"])

    def test_missing_line(self):
        self.assertEqual(self._decide(suite())["exit_code"], 6)
        # A guest that hung before printing it is still a hang.
        v = self._decide("BdsDxe: starting\n", None, cv.CLASS_IDLE)
        self.assertEqual(v["exit_code"], 2)
        self.assertIn("[BUILD]", v["reason"])

    def test_missing_feature(self):
        v = self._decide(_build_line(features="default,test-mode-trace")
                         + suite(), commit=None)
        self.assertEqual(v["exit_code"], 6)
        self.assertIn("test-mode", v["reason"])

    def test_every_boot_in_the_log_must_match(self):
        v = self._decide(_build_line() + _build_line(commit="f" * 40)
                         + suite())
        self.assertEqual(v["exit_code"], 6)

    def test_arguments_absent(self):
        for text in (suite(), _build_line(commit="f" * 40) + suite()):
            v = cv.decide(text, 1, cv.CLASS_EXITED, ALLOW, FLOOR)
            self.assertEqual((v["exit_code"], v["reason"]), (0, "ok"))

    def test_empty_or_short_commit_is_an_error_not_a_disabled_check(self):
        for bad in ("", "abc", "HEAD"):
            with self.assertRaises(ValueError):
                self._decide(suite(), commit=bad)


class FakeQemu:
    """Writes ``text`` to the serial log on first poll, then either exits
    with ``rc`` or stays alive until killed (rc=None).  ``attached`` mimics
    a --qemu-pid process whose exit status cannot be observed."""
    pid = 424242

    def __init__(self, log, text, rc, attached=False):
        self.log, self.text, self.rc = log, text, rc
        self.status_unobservable = attached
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

    def _run(self, text, rc, extra=(), attached=False):
        wt = _load_watch_test()
        with tempfile.TemporaryDirectory() as d:
            log, vj = os.path.join(d, "serial.log"), os.path.join(d, "v.json")
            Path(log).write_text("")
            fake = FakeQemu(log, text, rc, attached=attached)
            argv = ["watch-test.py", "--no-build", "--quiet", "--hard-timeout",
                    "20", "--idle-timeout", "2", "--log", log,
                    "--allow-fail", ALLOW, "--verdict-json", vj, *extra]
            with fixture_floor(), \
                    mock.patch.object(wt, "launch_qemu", return_value=fake), \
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

    def test_cli_attached_qemu_status_unobservable(self):
        # --qemu-pid: not our child, poll() reports -1 once it is gone.
        code, v = self._run(suite(), rc=-1, attached=True)
        self.assertEqual(code, 0, v["reason"])
        self.assertIsNone(v["qemu_rc"])
        code, v = self._run(partial(30) + BUGCHECK, rc=-1, attached=True)
        self.assertEqual(code, 6, v["reason"])

    def test_attach_pid_marks_status_unobservable(self):
        import subprocess
        wt = _load_watch_test()
        # A grandchild (reparented away from us), so waitpid cannot reap it.
        pid = int(subprocess.run(["sh", "-c", "sleep 0.3 >/dev/null & echo $!"],
                                 capture_output=True, text=True).stdout)
        proc = wt._attach_pid(pid)
        self.assertTrue(proc.status_unobservable)
        import time
        deadline = time.monotonic() + 5
        while proc.poll() is None and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual(wt._observed_status(proc, proc.poll()), None)

    def test_cli_expected_build(self):
        want = ("--expect-commit", COMMIT, "--expect-feature", "test-mode")
        code, _ = self._run(_build_line() + suite(), rc=1, extra=want)
        self.assertEqual(code, 0)
        code, v = self._run(suite(), rc=1, extra=want)
        self.assertEqual((code, v["verdict"]), (6, "INCOMPLETE"))

    def test_cli_expected_cpus(self):
        want = ("--expect-cpus", "2")
        code, _ = self._run(_online(2) + suite(), rc=1, extra=want)
        self.assertEqual(code, 0)
        code, _ = self._run(_online(1) + suite(), rc=1, extra=want)
        self.assertEqual(code, 1)

    def test_cli_empty_expected_commit_fails_before_boot(self):
        wt = _load_watch_test()
        with mock.patch.object(wt, "launch_qemu") as launch, \
                mock.patch.object(sys, "argv", [
                    "watch-test.py", "--no-build", "--expect-commit", ""]), \
                mock.patch("sys.stdout", new_callable=io.StringIO), \
                self.assertRaises(SystemExit) as cm:
            wt.main()
        self.assertEqual(cm.exception.code, 1)
        launch.assert_not_called()

    def test_cli_unexpected_skip_fails(self):
        with tempfile.TemporaryDirectory() as d:
            ex = Path(d) / "skips.json"
            ex.write_text(json.dumps({"entries": [{"name": "busybox basic"}]}))
            code, v = self._run(suite_v2(skips=["busybox basic"]), rc=1,
                                extra=("--expected-skip", str(ex)))
            self.assertEqual(code, 0, v["reason"])
            code, v = self._run(suite_v2(skips=["glibc hello"]), rc=1,
                                extra=("--expected-skip", str(ex)))
            self.assertEqual(code, 1)
            self.assertEqual(v["unexpected_skips"], ["glibc hello"])

    def test_cli_uses_committed_expected_skip_file_by_default(self):
        code, v = self._run(suite_v2(skips=["no such skip on the list"]),
                            rc=1)
        self.assertEqual(code, 1)
        self.assertEqual(v["unexpected_skips"], ["no such skip on the list"])

    def test_cli_missing_expected_skip_file_fails_before_boot(self):
        wt = _load_watch_test()
        with tempfile.TemporaryDirectory() as d:
            argv = ["watch-test.py", "--no-build", "--quiet",
                    "--log", os.path.join(d, "s.log"),
                    "--expected-skip", os.path.join(d, "absent.json")]
            launch = mock.Mock()
            with mock.patch.object(wt, "launch_qemu", launch), \
                    mock.patch.object(sys, "argv", argv), \
                    mock.patch("sys.stdout", new_callable=io.StringIO):
                with self.assertRaises(SystemExit) as cm:
                    wt.main()
            self.assertEqual(cm.exception.code, 1)
            launch.assert_not_called()

    def test_cli_missing_floor_file_fails_before_boot(self):
        wt = _load_watch_test()
        with tempfile.TemporaryDirectory() as d:
            argv = ["watch-test.py", "--no-build", "--quiet",
                    "--log", os.path.join(d, "s.log")]
            launch = mock.Mock()
            with mock.patch.object(wt.ci_verdict, "DEFAULT_FLOOR_FILE",
                                   Path(d) / "absent.json"), \
                    mock.patch.object(wt, "launch_qemu", launch), \
                    mock.patch.object(sys, "argv", argv), \
                    mock.patch("sys.stdout", new_callable=io.StringIO):
                with self.assertRaises(SystemExit) as cm:
                    wt.main()
            self.assertEqual(cm.exception.code, 1)
            launch.assert_not_called()


# ── qemu-harness.py ci-run: its 'ok' must follow the verdict ────────────────

class CiRunTests(unittest.TestCase):
    """cmd_ci_run with the build, boot and stop mocked out."""

    def _run(self, text, allow="TCC compile|pie_elf", min_total=None,
             expected_skip=None):
        import types
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.dict(os.environ, {"ASTRYX_HARNESS_DIR": d}):
                spec = importlib.util.spec_from_file_location(
                    "qemu_harness_under_test", SCRIPTS / "qemu-harness.py")
                qh = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(qh)
            log = Path(d) / "sid1.serial.log"

            def fake_start(_args):
                log.write_text(text)
                (Path(d) / "sid1.json").write_text("{}")

            args = types.SimpleNamespace(
                features="test-mode", timeout_ms=1500, allow_fail=allow,
                no_build=True, no_kvm=True, min_total=min_total,
                expected_skip=expected_skip)
            out = io.StringIO()
            with fixture_floor(), \
                    mock.patch.object(qh, "cmd_start", fake_start), \
                    mock.patch.object(qh, "cmd_stop", lambda a: None), \
                    mock.patch.object(qh, "_load_session", lambda sid: {
                        "pid": 999999, "serial_log": str(log)}), \
                    mock.patch.object(qh, "_session_pid_check",
                                      lambda sess, key="pid": (False, "exited")), \
                    mock.patch.object(qh, "_classify_exit_cause",
                                      lambda *a: "test"), \
                    mock.patch("sys.stdout", out), \
                    mock.patch("sys.stderr", io.StringIO()):
                rc = qh.cmd_ci_run(args)
            return rc, json.loads(out.getvalue())

    def test_clean_suite_ok(self):
        rc, r = self._run(suite(fails=["TCC compile"]))
        self.assertEqual((rc, r["ok"]), (0, True), r["verdict"]["reason"])

    def test_silent_failure_not_ok(self):
        # Every [TEST-JSON] failure is allow-listed, so the legacy lists are
        # clean; the verdict sees the unnamed failure and must win.
        rc, r = self._run(suite(fails=["TCC compile"], silent=1))
        self.assertEqual(r["real_failures"], [])
        self.assertFalse(r["ok"])
        self.assertEqual(rc, 1)
        self.assertEqual(r["verdict"]["exit_code"], 1)

    def test_short_suite_not_ok(self):
        rc, r = self._run(suite(total=20))
        self.assertFalse(r["ok"])

    def test_bugcheck_without_results_not_ok(self):
        rc, r = self._run(partial(30) + BUGCHECK)
        self.assertFalse(r["ok"])
        self.assertEqual(r["verdict"]["exit_code"], 6)

    def test_unexpected_skip_not_ok(self):
        rc, r = self._run(suite_v2(skips=["no such skip on the list"]))
        self.assertFalse(r["ok"])
        self.assertEqual(r["verdict"]["unexpected_skips"],
                         ["no such skip on the list"])
        self.assertEqual(r["skipped"], ["no such skip on the list"])

    def test_expected_skip_ok(self):
        with tempfile.TemporaryDirectory() as d:
            ex = Path(d) / "skips.json"
            ex.write_text(json.dumps({"entries": [{"name": "busybox basic"}]}))
            rc, r = self._run(suite_v2(skips=["busybox basic"]),
                              expected_skip=str(ex))
        self.assertEqual((rc, r["ok"]), (0, True), r["verdict"]["reason"])

    def test_legacy_lists_use_whole_name_rule(self):
        rc, r = self._run(suite(fails=["pie_elf_v2"]))
        self.assertEqual(r["real_failures"], ["pie_elf_v2"])
        self.assertFalse(r["ok"])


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
pathlib.Path(f"argv.{n}").write_text("\n".join(sys.argv[1:]))
labels = {0: "PASS", 1: "FAIL", 2: "HUNG", 6: "INCOMPLETE"}
json.dump({"verdict": labels.get(rc, "X"), "exit_code": rc, "passed": 480,
           "total": 486, "reason": "stub"}, open(vj, "w"))
sys.exit(rc)
'''


class CiKernelSmokeScriptTests(unittest.TestCase):

    def _run(self, rcs, attempts=3, extra=(), smp="2"):
        import shutil
        import subprocess
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "scripts").mkdir()
            shutil.copy(SCRIPTS / "ci-kernel-smoke.sh", Path(d) / "scripts")
            (Path(d) / "scripts" / "watch-test.py").write_text(_STUB_WATCHER)
            (Path(d) / "rcs").write_text(" ".join(map(str, rcs)))
            summ, outp = Path(d) / "summary.md", Path(d) / "gh_output"
            env = dict(os.environ, GITHUB_STEP_SUMMARY=str(summ),
                       GITHUB_OUTPUT=str(outp), ASTRYX_SMP=smp)
            p = subprocess.run(
                ["bash", "scripts/ci-kernel-smoke.sh", "--attempts",
                 str(attempts), "--allow-fail", "x", "--out-dir", "out",
                 "--label", "smoke", *extra],
                cwd=d, env=env, capture_output=True, text=True)
            if not (Path(d) / "argv.0").exists():
                return p.returncode   # refused before the first boot
            self.argv0 = (Path(d) / "argv.0").read_text().split("\n")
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

    def test_expected_skip_file_reaches_the_watcher(self):
        self._run([0])
        i = self.argv0.index("--expected-skip")
        self.assertEqual(self.argv0[i + 1], "ci/expected-skip.json")
        self._run([0], extra=("--expected-skip", "other.json"))
        i = self.argv0.index("--expected-skip")
        self.assertEqual(self.argv0[i + 1], "other.json")

    def test_expected_build_reaches_the_watcher(self):
        self._run([0])
        self.assertNotIn("--expect-commit", self.argv0)
        self._run([0], extra=("--expect-commit", COMMIT,
                              "--expect-feature", "test-mode"))
        i = self.argv0.index("--expect-commit")
        self.assertEqual(self.argv0[i:i + 4], ["--expect-commit", COMMIT,
                                               "--expect-feature", "test-mode"])

    def test_vcpu_count_reaches_the_watcher(self):
        for n in ("1", "2"):
            self._run([0], smp=n)
            i = self.argv0.index("--expect-cpus")
            self.assertEqual(self.argv0[i + 1], n)

    def test_unset_or_bad_vcpu_count_is_refused(self):
        for bad in ("", "0", "two"):
            self.assertEqual(self._run([0], smp=bad), 64)

    def test_exhausted(self):
        rc, out, recs, logs, summ, gho = self._run([2, 2, 6])
        self.assertEqual(rc, 6)
        self.assertEqual(len(recs), 3)
        self.assertIn("::error", out)


if __name__ == "__main__":
    unittest.main()
