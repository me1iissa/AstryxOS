#!/usr/bin/env python3
"""
ci_verdict.py — the single pass/fail decision for a test-mode kernel run.

Pure and importable: no QEMU, no global state, no I/O beyond the optional
floor-file loader.  Used by ``scripts/watch-test.py`` (the CI watcher) and
by ``scripts/qemu-harness.py ci-run`` so both apply the same rule.

The rule: a run passes only on POSITIVE end-of-suite evidence.  All of these
must hold:

  1. the summary box line ``Test Results: P/T passed`` is present, with an
     optional ``, S skipped`` suffix; the kernel counted F = T - P - S
     failures (S = 0 without the suffix);
  2. the final ``[TEST SUITE] ✓ ALL TESTS PASSED`` or
     ``[TEST SUITE] ✗ N TESTS FAILED`` marker is present, comes after the
     summary, and agrees with it (✓ ⇔ F == 0; ✗ N ⇔ F == N);
  3. the ``[TEST SUITE/AUDIT]`` page-cache invariant line is present and is
     not a violation;
  4. T is at least the committed floor (``ci/test-floor.json``);
  5. every ``[FAIL]`` name is allow-listed (the allow regex must match the
     WHOLE name, so ``vdso_map`` does not cover ``vdso_mapping_broken``;
     see ``allow_matches``), and the failures add up.  A kernel that prints
     the ``, S skipped`` suffix also prints one ``[TEST-OUTCOME]`` line per
     failed or skipped test: F must equal the fail outcome lines, S the skip
     outcome lines, and a run with F > 0 must name at least one ``[FAIL]``.
     Each outcome line also lists the test's fail and skip record names:
     every listed fail name must appear as a ``[FAIL]`` line (so it is
     allow-listed), a fail outcome must list at least one, and the ``[SKIP]``
     lines and the listed skip names must be the same set.
     An older kernel (no suffix) must name exactly F distinct failing tests.
     Either way a test that fails without being named can never be hidden;
  5b. when an expected-skip list is given (``ci/expected-skip.json``), every
     skipped name matches an entry (whole name, as for the allow list).  An
     entry with ``max_cpus: N`` does not apply to a run with more CPUs;
     a listed skip that did not occur is only a warning, and not even that
     for an entry marked ``"optional": true``;
  6. the QEMU exit status is one the kernel produces for that outcome
     (isa-debug-exit value 0 → status 1 for ✓, value 1 → status 3 for ✗),
     or QEMU was killed by the watcher only AFTER the end marker was seen
     (kdb builds keep the guest alive after the suite).

  7. when the caller names the kernel under test (``--expect-commit``,
     ``--expect-feature``), the ``[BUILD]`` line the kernel prints at boot
     says it is that kernel: that commit, unmodified, with those features.
     A log that does not is INCOMPLETE, whatever the suite said: it holds no
     evidence about the kernel under test, which is neither a FAIL (a test
     of that kernel failed) nor a PASS.  Exception: a guest that hung, timed
     out or crashed before printing the line keeps that class;

  8. when the caller names the CPU count (``--expect-cpus``), that many CPUs
     came online.  A complete suite on any other count is a FAIL (a CPU that
     does not start is a defect, not a reason to retry); a log that does not
     give the count is INCOMPLETE.

Anything else is not a pass.  An idle or hard timeout is never a pass and is
never downgraded by the allow regex.  Keyword scans ("panic", "page fault")
never decide anything — ordinary passing runs print those words; they are
reported only as diagnostics.

Exit codes (backward compatible with the historical watcher table):
    0 PASS        1 FAIL        2 HUNG        3 TIMEOUT
    4 CRASH       5 BUILD_FAIL  6 INCOMPLETE
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Optional, Pattern, Union

SCHEMA = "astryx-ci-verdict/1"

EXIT_PASS, EXIT_FAIL, EXIT_HUNG, EXIT_TIMEOUT = 0, 1, 2, 3
EXIT_CRASH, EXIT_BUILD_FAIL, EXIT_INCOMPLETE = 4, 5, 6
LABELS = {
    EXIT_PASS: "PASS", EXIT_FAIL: "FAIL", EXIT_HUNG: "HUNG",
    EXIT_TIMEOUT: "TIMEOUT", EXIT_CRASH: "CRASH",
    EXIT_BUILD_FAIL: "BUILD_FAIL", EXIT_INCOMPLETE: "INCOMPLETE",
}

# Watcher-observed classes.
CLASS_EXITED = "exited"              # QEMU exited on its own
CLASS_END_KILL = "end-marker-kill"   # watcher killed QEMU after an end marker
CLASS_IDLE = "idle-timeout"          # no serial output for the idle window
CLASS_HARD = "hard-timeout"          # total runtime budget exceeded
WATCHER_CLASSES = (CLASS_EXITED, CLASS_END_KILL, CLASS_IDLE, CLASS_HARD)

# isa-debug-exit: QEMU exit status = (value << 1) | 1.  The kernel writes
# value 0 for a clean suite and value 1 for a failing suite or a bugcheck.
_RC_FOR_END = {"pass": 1, "fail": 3}
_QEXIT_FOR_END = {"pass": 0, "fail": 1}
_KERNEL_RCS = (1, 3)

_RESULTS_RE = re.compile(
    r"Test Results: (\d+)/(\d+) passed(?:, (\d+) skipped)?")
# `[TEST SUITE] ` with a closing bracket then a space: never matches the
# `[TEST SUITE/AUDIT]` line.
_END_RE = re.compile(
    r"\[TEST SUITE\] (?:\u2713 ALL TESTS PASSED|\u2717 (\d+) TESTS FAILED)")
_AUDIT_RE = re.compile(
    r"\[TEST SUITE/AUDIT\] (?:PASS orphan_count=(\d+) total_entries=(\d+)"
    r"|\u2717 INVARIANT VIOLATION orphan_count=(\d+) total_entries=(\d+))")
_QEXIT_RE = re.compile(r"\[QEMU-EXIT\] code=(\d+)")
_FAIL_NAME_RE = re.compile(r"\[FAIL\] (.*?)(?: \u2014 |$)")
_SKIP_NAME_RE = re.compile(r"\[SKIP\] (.*?)(?: \u2014 |$)")

# The kernel's identity (kernel/build.rs).  Not anchored to a line: another
# CPU's output may be glued to either end, so the last field is a closed set.
_BUILD_RE = re.compile(
    r"\[BUILD\] commit=([0-9a-f]{40,64}|unknown) dirty=([01]) "
    r"tree=([0-9a-f]{12}|unknown) features=([a-z0-9,-]*) "
    r"profile=(release|debug)")

# How many CPUs the boot ended up with (kernel/src/arch/x86_64/apic.rs).
_ONLINE_RE = re.compile(
    r"\[SMP\] AP bootstrap complete: (\d+) CPU\(s\) online")

# Diagnostics only — never part of the pass decision.
_DIAG = {
    "kernel_panic": re.compile(r"!!! KERNEL PANIC !!!"),
    "bugcheck": re.compile(r"\*\*\* AETHER KERNEL BUGCHECK \*\*\*"),
    # A report is "[HEAP CORRUPT] <reason>: block=...".  The heap churn test's
    # success line ends "... OK (no [HEAP CORRUPT])" and must not count.
    "heap_corrupt": re.compile(r"\[HEAP CORRUPT\] \S"),
}

DEFAULT_FLOOR_FILE = Path(__file__).resolve().parent.parent / "ci" / "test-floor.json"
DEFAULT_EXPECTED_SKIP_FILE = (Path(__file__).resolve().parent.parent / "ci"
                              / "expected-skip.json")

# One line per failed or skipped test, printed by the kernel's suite ledger.
_OUTCOME_RE = re.compile(r"\[TEST-OUTCOME\] (\{.*\})")
# The timer heartbeat (kernel/src/arch/x86_64/irq.rs) can be written inside
# another line when it fires between two serial chunks of it.  A heartbeat
# that does not start its own line is cut out, re-joining the line it split.
_HB_SPLICE_RE = re.compile(
    r"(?<=[^\n])\[HB\] tick=\d+ cpu=\d+ pf=\d+ sc=\d+\n")


def load_min_total(path: Union[str, Path, None] = None) -> int:
    """Read ``min_total`` from the floor file (default ``ci/test-floor.json``).

    Raises ``ValueError`` if the file is missing or unreadable, has no
    ``min_total`` key, or the value is not a non-negative integer (a bool is
    rejected).  A missing or mistyped floor must never quietly become 0 on
    the CI path; the only way to disable the floor is an explicit
    ``--min-total 0``."""
    p = Path(path) if path else DEFAULT_FLOOR_FILE
    try:
        data = json.loads(p.read_text())
    except (OSError, ValueError) as e:
        raise ValueError(f"{p}: cannot read the test-count floor ({e}); "
                         "pass --min-total N to set it explicitly") from None
    if not isinstance(data, dict) or "min_total" not in data:
        raise ValueError(f"{p}: no 'min_total' key")
    v = data["min_total"]
    if type(v) is not int or v < 0:
        raise ValueError(f"{p}: min_total must be a non-negative integer, "
                         f"got {v!r}")
    return v


def load_expected_skips(path: Union[str, Path, None] = None) -> list:
    """Read the ``entries`` of the expected-skip list (default
    ``ci/expected-skip.json``; same layout as ``ci/allow-fail.json``).

    Raises ``ValueError`` if the file is missing or unreadable, an entry has
    no ``name``, a ``"regex": true`` entry does not compile, or an
    ``optional`` / ``max_cpus`` value has the wrong type: a broken list must
    never quietly stop gating skips."""
    p = Path(path) if path else DEFAULT_EXPECTED_SKIP_FILE
    try:
        data = json.loads(p.read_text())
    except (OSError, ValueError) as e:
        raise ValueError(f"{p}: cannot read the expected-skip list ({e})") \
            from None
    entries = data.get("entries") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        raise ValueError(f"{p}: no 'entries' list")
    for e in entries:
        if not isinstance(e, dict) or not isinstance(e.get("name"), str) \
                or not e["name"]:
            raise ValueError(f"{p}: every entry needs a non-empty 'name'")
        if e.get("regex"):
            try:
                re.compile(e["name"])
            except re.error as err:
                raise ValueError(f"{p}: bad regex {e['name']!r}: {err}") \
                    from None
        if not isinstance(e.get("optional", False), bool):
            raise ValueError(f"{p}: 'optional' of {e['name']!r} must be "
                             "true or false")
        mc = e.get("max_cpus")
        if "max_cpus" in e and (type(mc) is not int or mc < 1):
            raise ValueError(f"{p}: 'max_cpus' of {e['name']!r} must be a "
                             "positive integer")
    return entries


def _record_name(name: str) -> str:
    """A record name as the gate reads it from a ``[FAIL] name — reason``
    or ``[SKIP] name — reason`` line: up to the first em dash, stripped."""
    return name.split(" \u2014 ", 1)[0].strip()


def skip_entry_matches(entry: dict, name: str) -> bool:
    """True if the expected-skip ``entry`` covers the skipped test ``name``.
    A plain entry must equal the whole name; a ``"regex": true`` entry must
    match the whole name (``re.fullmatch``)."""
    if entry.get("regex"):
        return re.fullmatch(entry["name"], name) is not None
    return entry["name"] == name


def read_log_text(path: Union[str, Path]) -> str:
    """Read a serial log as text, tolerating invalid UTF-8; '' if absent."""
    try:
        return Path(path).read_bytes().decode("utf-8", errors="replace")
    except FileNotFoundError:
        return ""


def _clean(serial_text: str) -> str:
    """Drop CRs and re-join lines the timer heartbeat split."""
    return _HB_SPLICE_RE.sub("", serial_text.replace("\r", ""))


def _build_lines(text: str) -> list:
    return [{"line": m.group(0), "commit": m.group(1),
             "dirty": m.group(2) == "1", "tree": m.group(3),
             "features": [f for f in m.group(4).split(",") if f],
             "profile": m.group(5)} for m in _BUILD_RE.finditer(text)]


def parse_build_line(serial_text: str) -> Optional[dict]:
    """The identity in the first readable ``[BUILD]`` line, or None."""
    return next(iter(_build_lines(_clean(serial_text))), None)


def normalize_feature(name: str) -> str:
    """A cargo feature name as the ``[BUILD]`` line spells it."""
    return name.strip().lower().replace("_", "-")


def check_expected_commit(commit: str) -> str:
    """Raise ``ValueError`` unless ``commit`` is a hash (7+ hex digits): an
    empty string from a failed ``git rev-parse`` must not disable the check."""
    if not re.fullmatch(r"[0-9a-f]{7,64}", commit):
        raise ValueError(f"expected commit {commit!r} is not a commit hash "
                         "of at least 7 lower-case hex digits")
    return commit


def _identity_problems(builds: list, commit: Optional[str],
                       features) -> list[str]:
    """Why the kernel(s) that wrote this log are not the expected one."""
    out = []
    for b in builds:
        if commit is not None:
            if not b["commit"].startswith(commit):
                out.append(f"kernel was built from commit {b['commit']}, "
                           f"expected {commit}")
            elif b["dirty"]:
                out.append(f"kernel was built from a modified tree of commit "
                           f"{commit} (tree={b['tree']})")
        missing = [f for f in map(normalize_feature, features)
                   if f not in b["features"]]
        if missing:
            out.append(f"kernel was built without {', '.join(missing)} "
                       f"(features={','.join(b['features'])})")
    return list(dict.fromkeys(out))


def _compile(allow: Union[str, Pattern, None]) -> Optional[Pattern]:
    if allow is None or allow == "":
        return None
    if isinstance(allow, str):
        return re.compile(allow)   # re.error propagates to the caller
    return allow


def allow_matches(allow_re: Optional[Pattern], name: str) -> bool:
    """True if ``allow_re`` covers the failing test ``name`` exactly.

    The pattern must match the WHOLE name, either bare (``pie_elf``) or in
    the ``[FAIL] name`` form CI renders (``\\[FAIL\\] (A|B)``).  An
    allow-listed name therefore never covers a different test whose name
    merely starts with it, and text in the failure reason can never
    satisfy the pattern."""
    if allow_re is None:
        return False
    return bool(allow_re.fullmatch(name)
                or allow_re.fullmatch(f"[FAIL] {name}"))


def _scan_marked(text: str, marker: str, name_re: Pattern):
    """Yield (name, segment) for every line containing ``marker``.

    The segment starts at the marker so a line that another CPU's output
    was interleaved in front of still parses."""
    for line in text.splitlines():
        idx = line.find(marker)
        if idx < 0:
            continue
        seg = line[idx:]
        m = name_re.match(seg)
        name = (m.group(1) if m else seg[len(marker):]).strip()
        yield name, seg


def decide(serial_text: str,
           qemu_rc: Optional[int],
           watcher_class: str,
           allow_regex: Union[str, Pattern, None] = None,
           min_total: int = 0,
           elapsed_s: Optional[float] = None,
           require_audit: bool = True,
           expected_skips: Optional[list] = None,
           expect_commit: Optional[str] = None,
           expect_features=(),
           expect_cpus: Optional[int] = None) -> dict:
    """Return the structured verdict for one run.  See the module docstring.

    ``qemu_rc`` is QEMU's exit status, or None when it was not observed
    (killed by the watcher, or an unrelated process).  ``expected_skips``
    is the entry list from ``load_expected_skips()``; None reports skips
    without gating them.  ``expect_commit`` (hash or prefix) and
    ``expect_features`` name the kernel under test (rule 7);
    ``expect_cpus`` is the CPU count the guest was given (rule 8).  Raises
    ``re.error`` for an invalid allow regex and ``ValueError`` for an unknown
    class or a malformed commit."""
    if watcher_class not in WATCHER_CLASSES:
        raise ValueError(f"unknown watcher_class {watcher_class!r}")
    allow_re = _compile(allow_regex)
    if expect_commit is not None:
        check_expected_commit(expect_commit)
    text = _clean(serial_text)
    builds = _build_lines(text)
    onlines = [int(n) for n in _ONLINE_RE.findall(text)]
    online_cpus = onlines[-1] if onlines else None
    wrong_cpus = next((f"{n} CPU(s) online, expected {expect_cpus}"
                       for n in onlines if n != expect_cpus), None) \
        if expect_cpus is not None else None

    # ── Parse ──────────────────────────────────────────────────────────────
    results = list(_RESULTS_RE.finditer(text))
    res = results[-1] if results else None
    passed = int(res.group(1)) if res else None
    total = int(res.group(2)) if res else None
    # A kernel that prints ', S skipped' also prints per-test outcome lines.
    per_test = res is not None and res.group(3) is not None
    k_skipped = int(res.group(3)) if per_test else 0
    k_failed = (total - passed - k_skipped) if res else None

    # Each outcome line lists the names of the test's fail and skip records
    # (as passed to test_fail!/test_skip!), read here the way the [FAIL] /
    # [SKIP] line parser reads them.
    outcome_fail: list[dict] = []
    outcome_skip: list[dict] = []
    for m in _OUTCOME_RE.finditer(text):
        try:
            o = json.loads(m.group(1))
        except ValueError:
            continue
        if not isinstance(o, dict):
            continue
        rec = {"name": str(o.get("name", ""))}
        for key in ("fail_names", "skip_names"):
            v = o.get(key)
            rec[key] = ([_record_name(str(n)) for n in v]
                        if isinstance(v, list) else [])
        if o.get("result") == "fail":
            outcome_fail.append(rec)
        elif o.get("result") == "skip":
            outcome_skip.append(rec)
    outcome_fail_names: list[str] = []
    outcome_skip_names: list[str] = []
    for o in outcome_fail + outcome_skip:
        for n in o["fail_names"]:
            if n not in outcome_fail_names:
                outcome_fail_names.append(n)
        for n in o["skip_names"]:
            if n not in outcome_skip_names:
                outcome_skip_names.append(n)

    ends = list(_END_RE.finditer(text))
    end = ends[-1] if ends else None
    end_kind = None if end is None else ("fail" if end.group(1) else "pass")
    end_failed = int(end.group(1)) if end is not None and end.group(1) else (
        0 if end is not None else None)

    audits = list(_AUDIT_RE.finditer(text))
    aud = audits[-1] if audits else None
    if aud is None:
        audit, orphans, entries = "missing", None, None
    elif aud.group(1) is not None:
        orphans, entries = int(aud.group(1)), int(aud.group(2))
        audit = "pass" if orphans == 0 else "violation"
    else:
        audit = "violation"
        orphans, entries = int(aud.group(3)), int(aud.group(4))

    qexits = _QEXIT_RE.findall(text)
    qexit_code = int(qexits[-1]) if qexits else None

    fail_order: list[str] = []
    unexpected_set: set[str] = set()
    for name, _seg in _scan_marked(text, "[FAIL]", _FAIL_NAME_RE):
        if name not in fail_order:
            fail_order.append(name)
        if not allow_matches(allow_re, name):
            unexpected_set.add(name)
    unexpected = [n for n in fail_order if n in unexpected_set]
    allow_listed = [n for n in fail_order if n not in unexpected_set]

    skip_names: list[str] = []
    for name, _seg in _scan_marked(text, "[SKIP]", _SKIP_NAME_RE):
        if name not in skip_names:
            skip_names.append(name)
    skipped = k_skipped if per_test else len(skip_names)

    # Per-test cross-check: every [FAIL] / [SKIP] record the outcome lines
    # name must also appear as a line, and every [SKIP] line must belong to
    # a counted skip or failure.  A lost or garbled line, or a kernel that
    # prints [SKIP] but counts the test as passed, cannot pass unseen.
    unlogged_failures: list[str] = []
    unnamed_fail_outcomes: list[str] = []
    unlogged_skips: list[str] = []
    uncounted_skips: list[str] = []
    if per_test:
        unlogged_failures = [n for n in outcome_fail_names
                             if n not in fail_order]
        unnamed_fail_outcomes = [o["name"] for o in outcome_fail
                                 if not o["fail_names"]]
        unlogged_skips = [n for n in outcome_skip_names
                          if n not in skip_names]
        uncounted_skips = [n for n in skip_names
                           if n not in outcome_skip_names]

    # Skips gated against the list: the [SKIP] lines plus any skip only the
    # outcome lines name (its line was lost).
    gated_skips = skip_names + [n for n in unlogged_skips
                                if n not in skip_names]
    unexpected_skips: list[str] = []
    expected_skip_missing: list[str] = []
    if expected_skips is not None:
        cpus = online_cpus if expect_cpus is None else expect_cpus
        expected_skips = [e for e in expected_skips if cpus is None
                          or cpus <= e.get("max_cpus", cpus)]
        unexpected_skips = [n for n in gated_skips
                            if not any(skip_entry_matches(e, n)
                                       for e in expected_skips)]
        expected_skip_missing = [e["name"] for e in expected_skips
                                 if not e.get("optional")
                                 and not any(skip_entry_matches(e, n)
                                             for n in gated_skips)]
    warnings: list[str] = []

    diagnostics = {k: bool(r.search(text)) for k, r in _DIAG.items()}

    # ── Completeness: the end-of-suite evidence, in order, self-consistent ──
    incomplete: list[str] = []
    if res is None:
        incomplete.append("no 'Test Results: P/T passed' line")
    if end is None:
        incomplete.append("no final '[TEST SUITE] \u2713/\u2717' marker")
    if res is not None and k_failed < 0:
        incomplete.append(
            f"results line {passed}/{total} passed, {k_skipped} skipped "
            "counts more than the total")
    if res is not None and end is not None and k_failed >= 0:
        if end.start() < res.start():
            incomplete.append("end marker precedes the results line")
        elif end_failed != k_failed:
            incomplete.append(
                f"end marker says {end_failed} failed but results line says "
                f"{passed}/{total} passed")
    if require_audit and aud is None:
        incomplete.append("no '[TEST SUITE/AUDIT]' line")
    suite_complete = not incomplete

    reasons: list[str] = []

    def _out(code: int) -> dict:
        return {
            "schema": SCHEMA,
            "verdict": LABELS[code],
            "exit_code": code,
            "suite_complete": suite_complete,
            "passed": passed,
            "total": total,
            "failed": k_failed,
            "failed_names": fail_order,
            "allow_listed": allow_listed,
            "unexpected": unexpected,
            "unnamed_failures": (
                max(0, k_failed - (len(outcome_fail) if per_test
                                   else len(fail_order)))
                if k_failed is not None else None),
            "skipped": skipped,
            "skipped_names": skip_names,
            "per_test_outcomes": per_test,
            "outcome_failed": len(outcome_fail),
            "outcome_skipped": len(outcome_skip),
            "unlogged_failures": unlogged_failures,
            "unlogged_skips": unlogged_skips,
            "uncounted_skips": uncounted_skips,
            "skip_gate": expected_skips is not None,
            "unexpected_skips": unexpected_skips,
            "expected_skip_missing": expected_skip_missing,
            "warnings": list(warnings),
            "audit": audit,
            "audit_orphan_count": orphans,
            "audit_total_entries": entries,
            "end_marker": end_kind,
            "qemu_exit_marker": qexit_code,
            "qemu_rc": qemu_rc,
            "watcher_class": watcher_class,
            "min_total": min_total,
            "elapsed_s": None if elapsed_s is None else round(elapsed_s, 1),
            "diagnostics": diagnostics,
            "build": builds[0] if builds else None,
            "online_cpus": online_cpus,
            "expect_cpus": expect_cpus,
            "reason": "; ".join(reasons) if reasons else "ok",
            "reasons": list(reasons),
        }

    # ── Is this the kernel under test?  Nothing below means anything if not ──
    wrong = _identity_problems(builds, expect_commit, expect_features)
    if wrong:
        reasons.extend(wrong)
        return _out(EXIT_INCOMPLETE)
    no_identity = ("no readable [BUILD] line: cannot tell which kernel ran"
                   if (expect_commit is not None or expect_features)
                   and not builds else None)

    # ── Timeouts: never a pass, never downgraded ───────────────────────────
    if watcher_class == CLASS_HARD:
        reasons.extend(filter(None, ["hard timeout", no_identity,
                                     wrong_cpus]))
        return _out(EXIT_TIMEOUT)
    if watcher_class == CLASS_IDLE:
        reasons.append("hung: no serial output for the idle window"
                       + (" (after the suite completed)" if suite_complete
                          else " before the suite completed"))
        reasons.extend(filter(None, [no_identity, wrong_cpus]))
        return _out(EXIT_HUNG)

    # ── QEMU ended (on its own or killed after a marker) ───────────────────
    if not suite_complete:
        reasons.extend(incomplete)
        if watcher_class == CLASS_EXITED and qemu_rc is not None \
                and qemu_rc not in _KERNEL_RCS:
            reasons.insert(0, f"QEMU exited with status {qemu_rc}, which the "
                              "kernel never produces")
            return _out(EXIT_CRASH)
        reasons.extend(filter(None, [no_identity, wrong_cpus]))
        if diagnostics["bugcheck"]:
            reasons.insert(0, "kernel bugcheck")
        elif diagnostics["kernel_panic"]:
            reasons.insert(0, "kernel panic")
        return _out(EXIT_INCOMPLETE)

    if no_identity:
        reasons.append(no_identity)
        return _out(EXIT_INCOMPLETE)
    if expect_cpus is not None and online_cpus is None:
        reasons.append("no '[SMP] AP bootstrap complete' line: cannot tell "
                       "how many CPUs ran")
        return _out(EXIT_INCOMPLETE)

    # Complete evidence.  The exit status must match the outcome.
    if watcher_class == CLASS_EXITED and qemu_rc is not None \
            and qemu_rc != _RC_FOR_END[end_kind]:
        reasons.append(f"QEMU status {qemu_rc} does not match the "
                       f"'{end_kind}' end marker (expected "
                       f"{_RC_FOR_END[end_kind]})")
        return _out(EXIT_INCOMPLETE if qemu_rc in _KERNEL_RCS else EXIT_CRASH)
    if qexit_code is not None and qexit_code != _QEXIT_FOR_END[end_kind]:
        reasons.append(f"[QEMU-EXIT] code={qexit_code} does not match the "
                       f"'{end_kind}' end marker")
        return _out(EXIT_INCOMPLETE)

    if wrong_cpus:
        reasons.append(wrong_cpus)
    if total < min_total:
        reasons.append(f"only {total} tests ran; floor is {min_total}")
    if audit == "violation":
        reasons.append(f"page-cache audit violation (orphan_count={orphans})")
    if per_test:
        if k_failed != len(outcome_fail):
            reasons.append(f"failure count mismatch: kernel counted "
                           f"{k_failed} failed, log has {len(outcome_fail)} "
                           "per-test fail outcome lines")
        elif k_failed > 0 and not fail_order:
            reasons.append(f"failure count mismatch: kernel counted "
                           f"{k_failed} failed, log names no [FAIL] test")
        if k_skipped != len(outcome_skip):
            reasons.append(f"skip count mismatch: kernel counted {k_skipped} "
                           f"skipped, log has {len(outcome_skip)} per-test "
                           "skip outcome lines")
        if unnamed_fail_outcomes:
            reasons.append("fail outcome line(s) name no failure record: "
                           + ", ".join(unnamed_fail_outcomes[:5]))
        if unlogged_failures:
            reasons.append("failure(s) counted by the kernel with no readable "
                           "[FAIL] line: " + ", ".join(unlogged_failures[:5]))
        if unlogged_skips:
            reasons.append("skip(s) counted by the kernel with no readable "
                           "[SKIP] line: " + ", ".join(unlogged_skips[:5]))
        if uncounted_skips:
            reasons.append("[SKIP] line(s) the kernel did not count as a "
                           "skip or failure: " + ", ".join(uncounted_skips[:5]))
    elif k_failed != len(fail_order):
        reasons.append(f"failure count mismatch: kernel counted {k_failed} "
                       f"failed, log names {len(fail_order)} failing tests")
    if unexpected_skips:
        shown = ", ".join(unexpected_skips[:5]) + (
            ", ..." if len(unexpected_skips) > 5 else "")
        reasons.append(f"{len(unexpected_skips)} skip(s) not expected "
                       f"(ci/expected-skip.json): {shown}")
    if expected_skip_missing:
        warnings.append("expected skip(s) did not occur (the fixture may now "
                        "be present; consider removing the entry): "
                        + ", ".join(expected_skip_missing))
    if unexpected:
        shown = ", ".join(unexpected[:5]) + (", ..." if len(unexpected) > 5
                                             else "")
        reasons.append(f"{len(unexpected)} failure(s) not allow-listed: "
                       f"{shown}")
    if reasons:
        return _out(EXIT_FAIL)
    if allow_listed:
        reasons.append(f"complete suite; all {len(allow_listed)} failure(s) "
                       "allow-listed")
    return _out(EXIT_PASS)


def tagged_line(verdict: dict) -> str:
    """The single-line form printed to stdout for log scrapers."""
    return "[CI-VERDICT] " + json.dumps(verdict, sort_keys=True,
                                        ensure_ascii=False)


def tabulate(verdicts: list, expected: Optional[int] = None) -> str:
    """Markdown summary of many single-attempt verdicts (calibration runs):
    outcome counts, then how often each test failed.

    ``expected`` is the number of runs requested.  Runs that left no verdict
    (a leg that failed before the suite step, or was cancelled) are counted
    as NO-VERDICT so they cannot silently drop out of the table."""
    from collections import Counter
    found = len(verdicts)
    verdicts = list(verdicts)
    if expected is not None and expected > found:
        verdicts += [{"verdict": "NO-VERDICT",
                      "reason": "run left no verdict (failed before the "
                                "suite step, or cancelled)"}] * (expected - found)
    outcome = Counter(v.get("verdict", "NO-VERDICT") for v in verdicts)
    fails: Counter = Counter()
    unexpected: Counter = Counter()
    for v in verdicts:
        fails.update(v.get("failed_names") or [])
        unexpected.update(v.get("unexpected") or [])
    totals = sorted({v.get("total") for v in verdicts
                     if v.get("total") is not None})
    n = len(verdicts)
    req = (f"requested {expected}, verdicts found {found}"
           if expected is not None else f"verdicts found {found}")
    out = [f"### Calibration: {n} run(s), one attempt each, no retry", "",
           f"Runs: {req}", "",
           "| outcome | runs |", "|---|---|"]
    for label in ("PASS", "FAIL", "HUNG", "TIMEOUT", "CRASH", "INCOMPLETE",
                  "BUILD_FAIL", "NO-VERDICT"):
        out.append(f"| {label} | {outcome.get(label, 0)} |")
    out += ["", f"Totals reported (T): {totals or 'none'}", ""]
    if fails:
        out += ["| failing test | runs failed | of which not allow-listed |",
                "|---|---|---|"]
        for name, c in fails.most_common():
            out.append(f"| {name.replace('|', '/')} | {c}/{n} | "
                       f"{unexpected.get(name, 0)} |")
    else:
        out.append("No test failed in any run.")
    reasons = Counter(v.get("reason", "") for v in verdicts
                      if v.get("verdict") != "PASS")
    if reasons:
        out += ["", "| non-pass reason | runs |", "|---|---|"]
        for r, c in reasons.most_common():
            out.append(f"| {str(r).replace('|', '/')[:200]} | {c} |")
    return "\n".join(out) + "\n"


def add_identity_arguments(ap) -> None:
    ap.add_argument("--expect-commit", default=None, metavar="HASH",
                    help="the log must come from a kernel built from this "
                         "commit, unmodified (default: not checked)")
    ap.add_argument("--expect-feature", action="append", default=[],
                    metavar="NAME", dest="expect_features",
                    help="the kernel must have this cargo feature; repeatable")
    ap.add_argument("--expect-cpus", type=int, default=None, metavar="N",
                    help="this many CPUs must have come online (default: not "
                         "checked)")


def main(argv=None) -> int:
    """Offline re-judge of a saved serial log (debug aid, one-shot), or
    ``tabulate [--expected N] DIR...`` to summarise every *.verdict.json
    under DIRs."""
    import argparse
    import sys
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["tabulate"]:
        tp = argparse.ArgumentParser(prog="ci_verdict.py tabulate")
        tp.add_argument("--expected", type=int, default=None,
                        help="runs requested; missing verdicts count as "
                             "NO-VERDICT")
        tp.add_argument("dirs", nargs="+")
        ta = tp.parse_args(argv[1:])
        vs = []
        for d in ta.dirs:
            for f in sorted(Path(d).rglob("*.verdict.json")):
                try:
                    vs.append(json.loads(f.read_text()))
                except (OSError, ValueError):
                    vs.append({"verdict": "NO-VERDICT", "reason": f"unreadable {f.name}"})
        print(tabulate(vs, ta.expected), end="")
        return 0
    ap = argparse.ArgumentParser(
        description="Re-judge a saved test-mode serial log; prints the "
                    "verdict JSON and exits with its exit code.")
    ap.add_argument("serial_log")
    ap.add_argument("--qemu-rc", type=int, default=None)
    ap.add_argument("--class", dest="watcher_class", default=CLASS_END_KILL,
                    choices=WATCHER_CLASSES)
    ap.add_argument("--allow-fail", default="")
    ap.add_argument("--min-total", type=int, default=None,
                    help="default: ci/test-floor.json")
    ap.add_argument("--expected-skip", default=None, metavar="PATH",
                    help="expected-skip list (default: ci/expected-skip.json)")
    add_identity_arguments(ap)
    a = ap.parse_args(argv)
    try:
        if a.expect_commit is not None:
            check_expected_commit(a.expect_commit)
        mt = load_min_total() if a.min_total is None else a.min_total
        skips = load_expected_skips(a.expected_skip)
    except ValueError as e:
        ap.error(str(e))
    v = decide(read_log_text(a.serial_log), a.qemu_rc, a.watcher_class,
               a.allow_fail, mt, expected_skips=skips,
               expect_commit=a.expect_commit,
               expect_features=a.expect_features,
               expect_cpus=a.expect_cpus)
    print(json.dumps(v, indent=2, ensure_ascii=False))
    return v["exit_code"]


if __name__ == "__main__":
    raise SystemExit(main())
