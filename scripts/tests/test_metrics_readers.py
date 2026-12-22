#!/usr/bin/env python3
"""
Host-side unit tests for the scripts that read the kernel's periodic
[PROC-METRICS] report.  The kernel prints a process only when it has something
new to say (counters moved, inside a system call, or exited) and at most 16 per
report, so a reader must not take "no line in this report" for "no longer
there" or "started from zero".  Standard library only; no QEMU.

    python3 -m unittest discover -s scripts/tests -v
"""
import importlib.util
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SCRIPTS))


def load(name):
    spec = importlib.util.spec_from_file_location(
        name.replace("-", "_") + "_under_test", SCRIPTS / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def line(tick, pid, sc, name="/usr/bin/prog", tag=""):
    return (f"[PROC-METRICS] tick={tick} pid={pid} name={name} sc={sc} "
            f"(vm=0 file={sc} net=0 sync=0 proc=0 sig=0 other=0) pf=1 "
            f"disk=R0/W0 rreq=0 net=R0/W0{tag}\n")


OMITTED = ("[PROC-METRICS] tick=1500 omitted=7 "
           "(stuck:1 in_call:2 changed:3 exited:1) quiet=4\n")
FILLER = "x" * 127 + "\n"


class Log(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.path = Path(d.name) / "a.serial.log"

    def append(self, text):
        with self.path.open("a") as f:
            f.write(text)
        return self.path.stat().st_size


class Health(Log):
    @classmethod
    def setUpClass(cls):
        cls.h = load("qemu-harness")

    def verdict(self, s0, s1, cpu=95.0):
        return self.h._health_classify(
            s0, s1, {"cpu_pct": cpu}, 4.0, None, 0.0, False, False, False, True)[0]

    def scan(self):
        return self.h._health_scan_serial(str(self.path))

    def test_unchanged_process_scrolling_out_is_not_a_change(self):
        # pid 7 runs in user mode only: one line, never repeated, and the
        # window slides past it between the two samples.
        self.append(line(500, 7, 900_000))
        self.append(line(1000, 1, 100))
        self.append(FILLER * (4 * 1024 * 1024 // len(FILLER) - 3))
        s0 = self.scan()
        self.append(FILLER * 8 + line(1500, 1, 160))
        s1 = self.scan()
        self.assertEqual((set(s0["proc_sc"]), set(s1["proc_sc"])), ({1, 7}, {1}))
        self.assertEqual(self.h._health_sc_delta(s0, s1), (60, False))
        self.assertEqual(self.verdict(s0, s1), "SLOW-ALIVE")

    def test_process_printed_again_after_a_silence_is_not_a_burst(self):
        self.append(line(1000, 1, 100))
        s0 = self.scan()
        self.append(line(1500, 1, 100) + line(1500, 7, 900_001))
        s1 = self.scan()
        # Neither 900,001 system calls in four seconds (SPINNING) nor nothing
        # at all (STALLED): both would let --reap-circles stop the guest.
        self.assertEqual(self.verdict(s0, s1), "SLOW-ALIVE")

    def test_no_process_line_left_in_the_second_window_is_not_activity(self):
        # A frozen guest whose other output pushed the last process line out.
        self.append(line(1000, 1, 900_000))
        s0 = self.scan()
        self.append(FILLER * (4 * 1024 * 1024 // len(FILLER) + 1))
        s1 = self.scan()
        self.assertEqual((s0["proc_sc"], s1["proc_sc"]), ({1: 900_000}, {}))
        self.assertEqual(self.h._health_sc_delta(s0, s1), (0, False))
        self.assertEqual(self.verdict(s0, s1), "STALLED")

    def test_first_process_lines_are_activity_but_not_a_burst(self):
        self.append(FILLER)
        s0 = self.scan()
        self.append(line(500, 1, 900_000))
        s1 = self.scan()
        self.assertEqual(self.h._health_sc_delta(s0, s1), (0, True))
        self.assertEqual(self.verdict(s0, s1), "SLOW-ALIVE")

    def test_real_spin_and_real_stall_are_still_seen(self):
        self.append(line(1000, 1, 100) + line(1000, 2, 5))
        s0 = self.scan()
        self.assertEqual(self.verdict(s0, self.scan()), "STALLED")
        self.append(line(1500, 1, 100_000))
        self.assertEqual(self.verdict(s0, self.scan()), "SPINNING")

    def test_summary_line_is_a_tick_and_nothing_else(self):
        self.append(line(1000, 1, 100) + OMITTED)
        s = self.scan()
        self.assertEqual((s["latest_tick"], s["proc_sc"], s["max_stuck_ticks"]),
                         (1500, {1: 100}, 0))
        self.assertIsNone(self.h._PROC_METRICS_PID1_SC_RE.search(OMITTED.encode()))
        self.assertIsNone(self.h._FF_SC_RE.search(OMITTED.encode()))


class SerialWeb(Log):
    @classmethod
    def setUpClass(cls):
        cls.w = load("serial-web")

    def scan(self):
        return self.w.scan_metrics(str(self.path))

    def test_unchanged_process_stays_after_its_line_scrolled_out(self):
        self.append(line(500, 7, 900, name="spinner") + line(500, 1, 100))
        self.assertEqual(self.scan()["agg"]["sc"], 1000)
        self.append(FILLER * (self.w.METRICS_SCAN_BYTES // len(FILLER) + 1)
                           + line(1500, 1, 160) + OMITTED)
        m = self.scan()
        self.assertEqual([p["pid"] for p in m["pids"]], [1, 7])
        self.assertEqual(m["agg"]["sc"], 1060)

    def test_reaped_process_goes_and_exited_one_is_marked(self):
        self.append(
            line(500, 7, 9) + line(500, 8, 9) + line(500, 9, 9, tag=" STUCK_IN_NR=7@400t"))
        self.assertEqual(len(self.scan()["pids"]), 3)
        self.append(
            "[PROC] waitpid: reaped PID 7 (exit_code=0 term_signal=0)\n"
            "[PROC] auto-reaped orphan zombie PID 8 (parent 1 exiting)\n"
            + line(1000, 9, 10, tag=" exited=1"))
        [p] = self.scan()["pids"]
        self.assertEqual((p["pid"], p["exited"], p["stuck_nr"]), (9, True, None))

    def test_unresolved_name_keeps_the_known_one(self):
        self.append(line(500, 7, 9, name="/bin/prog") + line(1000, 7, 10, name="?"))
        [p] = self.scan()["pids"]
        self.assertEqual((p["name"], p["sc"], p["exited"]), ("prog", 10, False))

    def test_shorter_log_is_a_new_boot(self):
        self.append(line(500, 7, 9) + line(500, 8, 9))
        self.scan()
        self.path.write_text(line(500, 3, 1))
        self.assertEqual([p["pid"] for p in self.scan()["pids"]], [3])

    def test_another_file_at_the_same_path_is_a_new_boot(self):
        self.append(line(500, 7, 9))
        self.scan()
        new = self.path.with_suffix(".new")
        new.write_text(line(500, 3, 1) + FILLER * 8)
        new.replace(self.path)
        self.assertEqual([p["pid"] for p in self.scan()["pids"]], [3])

    def test_a_late_request_does_not_erase_what_others_saw(self):
        # Two requests, one held up between opening the log and reading it
        # while the log grows and the other is served.
        self.append(line(500, 7, 9) + line(500, 1, 100))
        self.scan()
        self.append(FILLER * (self.w.METRICS_SCAN_BYTES // len(FILLER) + 1))
        opened, resume = threading.Event(), threading.Event()
        real_fstat = os.fstat

        def slow_fstat(fd):
            st = real_fstat(fd)
            if threading.current_thread() is late:
                opened.set()
                resume.wait(10)
            return st

        late = threading.Thread(target=self.scan)
        with mock.patch.object(self.w.os, "fstat", slow_fstat):
            late.start()
            self.assertTrue(opened.wait(10))
            self.append(line(1000, 1, 160))
            other = threading.Thread(target=self.scan)
            other.start()
            other.join(0.2)     # served now, or waiting its turn
            resume.set()
            late.join(10)
            other.join(10)
        self.assertEqual([(p["pid"], p["sc"]) for p in self.scan()["pids"]],
                         [(1, 160), (7, 9)])

    def test_tag_that_is_not_repeated_is_not_shown_for_ever(self):
        self.append(line(1000, 7, 9, tag=" STUCK_IN_NR=7@400t"))
        self.assertEqual(self.scan()["pids"][0]["stuck_nr"], 7)
        self.append("[HB] tick=1900 cpu=0 pf=1 sc=1\n")
        self.assertEqual(self.scan()["pids"][0]["stuck_nr"], 7)
        self.append("[HB] tick=2100 cpu=0 pf=1 sc=1\n")
        self.assertIsNone(self.scan()["pids"][0]["stuck_nr"])


class Markers(unittest.TestCase):
    def test_summary_line_carries_no_pid1_count(self):
        pm = load("perf_markers")
        self.assertIsNone(pm._SC_RE.search(OMITTED))
        self.assertEqual(pm._TICK_KERNEL.search(OMITTED).group(1), "1500")


if __name__ == "__main__":
    unittest.main()
