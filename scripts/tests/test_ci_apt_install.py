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
# (default: succeed).  'stall' waits for a child, as apt-get does for dpkg;
# 'stall-hard' also ignores SIGTERM, in both; 'slow' and 'trickle' download without output, above and below the floor; 'chatter'
# prints without downloading.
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
  stall*)
    if [ "$todo" = stall-hard ]; then trap '' TERM; fi
    sleep 60 &
    echo $! >> "$FAKE/children"
    wait ;;
  slow) n=25 bytes=2000 ;;
  trickle) n=300 bytes=10 ;;
  chatter) n=25 bytes=0 ;;
  chatter-on) n=300 bytes=0 ;;
esac
for ((i = 0; i < ${n:-0}; i++)); do
  if [ "$bytes" -eq 0 ]; then echo "Setting up package $i"; fi
  head -c "$bytes" /dev/zero >> "$FAKE/archives/partial/x.deb"
  sleep 0.2
done
"""
# Like sudo's default env_reset: the caller's variables do not pass.
FAKE_SUDO = '#!/bin/bash\n[ "$1" = -n ] || exit 99\nshift\n' \
            'unset DEBIAN_FRONTEND ${!CI_APT_@}\nexec "$@"\n'

OPTS = ("-o Acquire::Retries=3 -o Acquire::http::Timeout=30 "
        "-o Acquire::https::Timeout=30 -o DPkg::Lock::Timeout=30 "
        "-o Dpkg::Use-Pty=0")
UPDATE = f"apt-get {OPTS} update [noninteractive]"
INSTALL = f"apt-get {OPTS} install -y qemu-system-x86 ovmf [noninteractive]"
REPAIR = "dpkg --configure -a [noninteractive]"


class ScriptTests(unittest.TestCase):

    def run_script(self, *packages, env=None, terminate=False, **plans):
        """Returns (exit code, output lines, tool calls).

        Whatever happened, no child of a phase and no temporary file may be
        left.  terminate: SIGTERM the script once a phase stalls.
        """
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp)
            for name, body in (("sudo", FAKE_SUDO), ("apt-get", FAKE_TOOL),
                               ("dpkg", FAKE_TOOL)):
                (fake / name).write_text(body)
                (fake / name).chmod(0o755)
            (fake / "lists").mkdir()
            (fake / "tmp").mkdir()
            children = fake / "children"
            (fake / "archives" / "partial").mkdir(parents=True)
            for phase, steps in plans.items():
                (fake / f"{phase}.plan").write_text("\n".join(steps) + "\n")
            # A regular file, not a pipe: reopening stdout would truncate it.
            log = fake / "log"
            out = log.open("w")
            self.addCleanup(out.close)
            proc = subprocess.Popen(
                ["bash", str(SCRIPT), *packages],
                stdout=out, stderr=subprocess.STDOUT,
                start_new_session=True,
                env={**os.environ, "PATH": f"{tmp}:{os.environ['PATH']}",
                     "FAKE": tmp, "TMPDIR": f"{tmp}/tmp", "CI_APT_LISTS_DIR": f"{tmp}/lists",
                     "CI_APT_ARCHIVES_DIR": f"{tmp}/archives",
                     "CI_APT_STALL": "2", "CI_APT_MIN_BYTES": "1000",
                     "CI_APT_POLL": "0.1", "CI_APT_KILL_AFTER": "1",
                     "CI_APT_RETRY_DELAY": "0", **(env or {})})
            try:
                while terminate and proc.poll() is None:
                    if children.exists():
                        proc.terminate()   # bash: every wrapper has exec'd
                        break
                    time.sleep(0.05)
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
                self.fail("still running after 30 s; output so far:\n"
                          + log.read_text())
            if children.exists():
                self.assert_gone(children.read_text().split())
            self.assertEqual(list((fake / "tmp").iterdir()), [])
            calls = fake / "calls"
            return (proc.returncode, log.read_text().splitlines(),
                    calls.read_text().splitlines() if calls.exists() else [])

    def assert_gone(self, pids):
        def running(pid):
            try:
                stat = Path(f"/proc/{pid}/stat").read_text()
            except OSError:
                return False
            return stat.rpartition(")")[2].split()[0] != "Z"

        end = time.monotonic() + 3
        while (left := [p for p in pids if running(p)]) \
                and time.monotonic() < end:
            time.sleep(0.05)
        for pid in left:
            os.kill(int(pid), signal.SIGKILL)
        self.assertEqual(left, [], "children of an ended phase still running")

    def install(self, **kw):
        return self.run_script("qemu-system-x86", "ovmf", **kw)

    def test_first_attempt_succeeds(self):
        rc, out, calls = self.install()
        self.assertEqual((rc, calls), (0, [UPDATE, INSTALL]))
        self.assertRegex(out[0], r"^\[ci-apt\] attempt 1/3 phase=update "
                                 r"stall=2s min_bytes=1000 budget_left=\d+s$")
        self.assertRegex(out[-1], r"^\[ci-apt\] ok attempts=1 secs=\d+$")

    def test_failed_update_is_retried(self):
        rc, out, calls = self.install(update=["fail"])
        self.assertEqual((rc, calls), (0, [UPDATE, UPDATE, INSTALL]))
        self.assertRegex("\n".join(out), r"phase=update result=fail rc=100 ")

    def test_stalled_update_is_killed_and_retried(self):
        for how in ("stall", "stall-hard"):
            with self.subTest(how=how):
                rc, out, calls = self.install(update=[how])
                self.assertEqual((rc, calls), (0, [UPDATE, UPDATE, INSTALL]))
                self.assertRegex("\n".join(out),
                                 r"phase=update result=stall secs=\d+ bytes=0 "
                                 r"window_secs=\d+ window_bytes=0")
                self.assertRegex(out[-1], r"^\[ci-apt\] ok attempts=2 ")

    def test_slow_download_above_the_floor_is_left_alone(self):
        # 25 x 0.2 s, against a stall window of 2 s.
        rc, out, calls = self.install(install=["slow"])
        self.assertEqual((rc, calls), (0, [UPDATE, INSTALL]), out)
        self.assertRegex("\n".join(out),
                         r"phase=install result=ok secs=\d+ bytes=50000")

    def test_trickle_below_the_floor_is_a_stall(self):
        rc, out, calls = self.install(install=["trickle"])
        self.assertEqual((rc, calls),
                         (0, [UPDATE, INSTALL, REPAIR, UPDATE, INSTALL]))
        self.assertRegex("\n".join(out), r"phase=install result=stall .*"
                                         r"window_bytes=[1-9]\d{1,2}\b")

    def test_output_without_download_is_not_a_stall(self):
        rc, out, calls = self.install(install=["chatter"])
        self.assertEqual((rc, calls), (0, [UPDATE, INSTALL]), out)
        self.assertEqual([ln for ln in out if ln.startswith("Setting up")],
                         [f"Setting up package {i}" for i in range(25)])

    def test_budget_ends_a_phase_that_is_progressing(self):
        rc, out, calls = self.install(install=["chatter-on"],
                                      env={"CI_APT_BUDGET": "4"})
        self.assertEqual((rc, calls), (1, [UPDATE, INSTALL]))
        self.assertRegex(out[-1], r"^\[ci-apt\] failed attempts=1 "
                                  r"secs=\d+ phase=install reason=budget$")

    def test_terminated_script_stops_the_running_phase(self):
        rc, _, calls = self.install(update=["stall"], terminate=True)
        self.assertNotEqual(rc, 0)
        self.assertEqual(calls, [UPDATE])

    def test_interrupted_install_is_repaired_and_retried(self):
        rc, out, calls = self.install(install=["stall"])
        self.assertEqual((rc, calls),
                         (0, [UPDATE, INSTALL, REPAIR, UPDATE, INSTALL]))
        self.assertRegex("\n".join(out), r"attempt 2/3 phase=repair ")

    def test_every_attempt_fails(self):
        for phase, how, reason in (("update", "stall", "stall"),
                                   ("install", "fail", "rc=100")):
            with self.subTest(phase=phase):
                rc, out, calls = self.install(**{phase: [how] * 9})
                self.assertEqual(rc, 1)
                self.assertEqual(calls.count(UPDATE), 3)
                self.assertRegex(out[-1], r"^\[ci-apt\] failed attempts=3 "
                                 rf"secs=\d+ phase={phase} reason={reason}$")

    def test_usage_errors(self):
        self.assertEqual(self.run_script()[::2], (2, []))
        for env in ({"CI_APT_STALL": "0"}, {"CI_APT_LISTS_DIR": "/absent"}):
            with self.subTest(env=env):
                rc, _, calls = self.install(env=env)
                self.assertEqual((rc, calls), (2, []))


class WorkflowTests(unittest.TestCase):

    def setUp(self):
        self.lines = [ln for ln in WORKFLOW.read_text("utf-8").splitlines()
                      if not ln.lstrip().startswith("#")]

    def test_no_bare_apt(self):
        self.assertEqual([ln for ln in self.lines if re.search(
            r"\bapt-get\b|\bapt (update|install)\b", ln)], [])

    def test_install_steps_have_a_limit_above_the_script_budget(self):
        # The script stops itself and names the phase; the step limit must not
        # fire first.  30 s: the last kill, and the rest of the step.
        default = re.search(r"CI_APT_BUDGET:=(\d+)", SCRIPT.read_text("utf-8"))
        steps = [s for s in re.split(r"(?m)^      - ", "\n".join(self.lines))
                 if "scripts/ci-apt-install.sh" in s]
        self.assertTrue(steps)
        for step in steps:
            limit = re.search(r"(?m)^        timeout-minutes: (\d+)$", step)
            self.assertIsNotNone(limit, step)
            budget = re.search(r'CI_APT_BUDGET: "(\d+)"', step) or default
            self.assertGreaterEqual(int(limit.group(1)) * 60,
                                    int(budget.group(1)) + 30, step)


if __name__ == "__main__":
    unittest.main()
