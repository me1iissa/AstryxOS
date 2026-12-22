#!/usr/bin/env python3
"""
Lint for the suite jobs in .github/workflows/build.yml: the one-vCPU and the
two-vCPU kernel-smoke jobs both gate pull requests, and judge a run the same
way.  Text-based, because the job that runs these tests has no YAML parser.

    python3 -m unittest discover -s scripts/tests -v
"""
import re
import unittest
from pathlib import Path

WORKFLOW = (Path(__file__).resolve().parents[2]
            / ".github" / "workflows" / "build.yml")

# The only differences the vCPU count justifies: names and the count itself.
SMP2_TO_SMP1 = (
    ("kernel-smoke-smp2", "kernel-smoke"),          # job id, artifact name
    ("kernel smoke SMP=2 (", "kernel smoke ("),     # check name
    ('ASTRYX_SMP: "2"', 'ASTRYX_SMP: "1"'),
    ("(SMP=2, bounded retry)", "(SMP=1, bounded retry)"),
    ('--label "kernel-smoke SMP=2"', '--label "kernel-smoke SMP=1"'),
)


def _job(job_id):
    """The job's lines, without blank and comment-only lines."""
    text = WORKFLOW.read_text(encoding="utf-8")
    m = re.search(rf"^  {re.escape(job_id)}:\n(?:(?:    .*| *#.*|)\n)*",
                  text, re.M)
    if m is None:
        raise AssertionError(f"job {job_id!r} not found in {WORKFLOW.name}")
    return [ln for ln in m.group(0).splitlines()
            if ln.strip() and not ln.lstrip().startswith("#")]


def _verdict_args(job_id):
    """Arguments of ci-kernel-smoke.sh that decide what counts as a pass."""
    text = "\n".join(_job(job_id))
    return re.findall(r"--(?:allow-fail|expected-skip|expect-commit"
                      r"|expect-feature|min-total) (?:\"[^\n]*?\"(?= )|\S+)",
                      text)


class SmokeJobsTests(unittest.TestCase):

    def test_both_jobs_gate_pull_requests(self):
        head = WORKFLOW.read_text(encoding="utf-8").split("\njobs:\n")[0]
        self.assertRegex(head, r"(?m)^  pull_request:\n    branches: \[master\]$")
        for job in ("kernel-smoke", "kernel-smoke-smp2"):
            with self.subTest(job=job):
                lines = _job(job)
                self.assertEqual(
                    [ln for ln in lines if re.match(r"    if:", ln)
                     or "continue-on-error" in ln], [])

    def test_jobs_differ_only_in_vcpu_count(self):
        two = "\n".join(_job("kernel-smoke-smp2"))
        for old, new in SMP2_TO_SMP1:
            self.assertIn(old, two)
            two = two.replace(old, new)
        self.maxDiff = None
        self.assertEqual(two.splitlines(), _job("kernel-smoke"))

    def test_calibration_uses_the_same_verdict_rule(self):
        # No job overrides the floor, so ci/test-floor.json applies to all.
        gate = _verdict_args("kernel-smoke")
        self.assertEqual([a.split()[0] for a in gate],
                         ["--allow-fail", "--expected-skip",
                          "--expect-commit", "--expect-feature"])
        self.assertEqual(_verdict_args("kernel-smoke-smp2"), gate)
        self.assertEqual(_verdict_args("calibrate"), gate)


if __name__ == "__main__":
    unittest.main()
