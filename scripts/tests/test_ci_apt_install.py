#!/usr/bin/env python3
"""
Tests for scripts/ci-apt-install.sh, with fake sudo, apt-get and dpkg on PATH
(no root, no network), and for how .github/workflows/build.yml uses it.

    python3 -m unittest discover -s scripts/tests -v
"""
import os
import re
import signal
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "ci-apt-install.sh"
WORKFLOW = ROOT / ".github" / "workflows" / "build.yml"

# Logs its argv, then does what the next line of $FAKE/<phase>.plan says
# (default: succeed).  'stall-hard' also ignores SIGTERM, across the exec.
FAKE_TOOL = r"""#!/bin/bash
name=${0##*/}
echo "$name $* [$DEBIAN_FRONTEND]" >> "$FAKE/calls"
case "$name $*" in
  *' update') plan=$FAKE/update.plan ;;
  *' install '*) plan=$FAKE/install.plan ;;
  *) plan=$FAKE/dpkg.plan ;;
esac
todo=$(head -n1 "$plan" 2>/dev/null); sed -i 1d "$plan" 2>/dev/null
case "$todo" in
  fail) exit 100 ;;
  stall) exec sleep 60 ;;
  stall-hard) trap '' TERM; exec sleep 60 ;;
esac
"""
# Like sudo's default env_reset: the caller's DEBIAN_FRONTEND does not pass.
FAKE_SUDO = '#!/bin/bash\n[ "$1" = -n ] || exit 99\nshift\n' \
            'unset DEBIAN_FRONTEND\nexec "$@"\n'

OPTS = ("-o Acquire::Retries=2 -o Acquire::http::Timeout=10 "
        "-o Acquire::https::Timeout=10 -o DPkg::Lock::Timeout=30")
UPDATE = f"apt-get {OPTS} update [noninteractive]"
INSTALL = f"apt-get {OPTS} install -y qemu-system-x86 ovmf [noninteractive]"
REPAIR = "dpkg --configure -a [noninteractive]"


class ScriptTests(unittest.TestCase):

    def run_script(self, *packages, env=None, **plans):
        """Returns (exit code, output lines, tool calls)."""
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp)
            for name, body in (("sudo", FAKE_SUDO), ("apt-get", FAKE_TOOL),
                               ("dpkg", FAKE_TOOL)):
                (fake / name).write_text(body)
                (fake / name).chmod(0o755)
            for phase, steps in plans.items():
                (fake / f"{phase}.plan").write_text("\n".join(steps) + "\n")
            proc = subprocess.Popen(
                ["bash", str(SCRIPT), *packages], text=True,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                start_new_session=True,
                env={**os.environ, "PATH": f"{tmp}:{os.environ['PATH']}",
                     "FAKE": tmp, "CI_APT_UPDATE_DEADLINE": "1",
                     "CI_APT_INSTALL_DEADLINE": "1", "CI_APT_KILL_AFTER": "1",
                     "CI_APT_RETRY_DELAY": "0", **(env or {})})
            try:
                out, _ = proc.communicate(timeout=15)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                out, _ = proc.communicate()
                self.fail(f"still running after 15 s; output so far:\n{out}")
            calls = fake / "calls"
            return (proc.returncode, out.splitlines(),
                    calls.read_text().splitlines() if calls.exists() else [])

    def install(self, **kw):
        return self.run_script("qemu-system-x86", "ovmf", **kw)

    def test_first_attempt_succeeds(self):
        rc, out, calls = self.install()
        self.assertEqual((rc, calls), (0, [UPDATE, INSTALL]))
        self.assertIn("[ci-apt] attempt 1/3 phase=update deadline=1s", out)
        self.assertRegex(out[-1], r"^\[ci-apt\] ok attempts=1 secs=\d+$")

    def test_failed_update_is_retried(self):
        rc, out, calls = self.install(update=["fail"])
        self.assertEqual((rc, calls), (0, [UPDATE, UPDATE, INSTALL]))
        self.assertRegex("\n".join(out), r"phase=update result=fail rc=100 ")

    def test_stalled_update_is_killed_and_retried(self):
        for how in ("stall", "stall-hard"):
            with self.subTest(how=how):
                start = time.monotonic()
                rc, out, calls = self.install(update=[how])
                self.assertLess(time.monotonic() - start, 10)
                self.assertEqual((rc, calls), (0, [UPDATE, UPDATE, INSTALL]))
                self.assertRegex("\n".join(out),
                                 r"phase=update result=timeout after=\d+s")
                self.assertRegex(out[-1], r"^\[ci-apt\] ok attempts=2 ")

    def test_interrupted_install_is_repaired_and_retried(self):
        rc, out, calls = self.install(install=["stall"])
        self.assertEqual((rc, calls),
                         (0, [UPDATE, INSTALL, REPAIR, UPDATE, INSTALL]))
        self.assertRegex("\n".join(out), r"attempt 2/3 phase=repair ")

    def test_every_attempt_fails(self):
        for phase, how, reason in (("update", "stall", "timeout"),
                                   ("install", "fail", "rc=100")):
            with self.subTest(phase=phase):
                rc, out, calls = self.install(**{phase: [how] * 9})
                self.assertEqual(rc, 1)
                self.assertEqual(calls.count(UPDATE), 3)
                self.assertRegex(out[-1], r"^\[ci-apt\] failed attempts=3 "
                                 rf"secs=\d+ phase={phase} reason={reason}$")

    def test_usage_errors(self):
        self.assertEqual(self.run_script()[::2], (2, []))
        # timeout(1) reads 0 as "no deadline".
        rc, _, calls = self.install(env={"CI_APT_UPDATE_DEADLINE": "0"})
        self.assertEqual((rc, calls), (2, []))


class WorkflowTests(unittest.TestCase):

    def setUp(self):
        self.lines = [ln for ln in WORKFLOW.read_text("utf-8").splitlines()
                      if not ln.lstrip().startswith("#")]

    def test_no_bare_apt(self):
        self.assertEqual([ln for ln in self.lines if re.search(
            r"\bapt-get\b|\bapt (update|install)\b", ln)], [])

    def test_install_steps_have_a_limit_above_the_worst_case(self):
        d = {k: int(v) for k, v in re.findall(
            r"CI_APT_(\w+):-(\d+)", SCRIPT.read_text("utf-8"))}
        kill, n = d["KILL_AFTER"], d["ATTEMPTS"]
        worst = (n * (d["UPDATE_DEADLINE"] + d["INSTALL_DEADLINE"] + 2 * kill)
                 + (n - 1) * (d["REPAIR_DEADLINE"] + kill + d["RETRY_DELAY"]))
        steps = [s for s in re.split(r"(?m)^      - ", "\n".join(self.lines))
                 if "scripts/ci-apt-install.sh" in s]
        self.assertTrue(steps)
        for step in steps:
            limit = re.search(r"(?m)^        timeout-minutes: (\d+)$", step)
            self.assertIsNotNone(limit, step)
            self.assertGreater(int(limit.group(1)) * 60, worst)


if __name__ == "__main__":
    unittest.main()
