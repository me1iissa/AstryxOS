#!/usr/bin/env python3
"""
Host-side unit tests for the harness readers of the kernel's log: the RAM log
ring read from guest memory (`log-ring drain`).  Standard library only; no QEMU.

    python3 -m unittest discover -s scripts/tests -v
"""
import importlib.util
import argparse
import json
import re
import socket
import struct
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SCRIPTS))
_spec = importlib.util.spec_from_file_location("harness_log_sources",
                                               SCRIPTS / "qemu-harness.py")
H = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(H)


class LogRing(unittest.TestCase):
    SIZE = 1 << 12

    def ring(self, lines):
        buf, at = bytearray(self.SIZE), 0
        for ln in lines:
            for b in struct.pack("<II", 0x676F4C52, len(ln)) + ln:
                buf[at % self.SIZE] = b
                at += 1
        return bytes(buf), at

    def test_before_the_first_wrap(self):
        lines = [b"line %d\n" % i for i in range(20)]
        self.assertEqual(H._parse_log_ring(*self.ring(lines)), lines)

    def test_empty(self):
        self.assertEqual(H._parse_log_ring(bytes(self.SIZE), 0), [])

    def test_after_wrapping_the_newest_lines_come_back_in_order(self):
        for total in range(300, 340):
            lines = [b"line %d %s\n" % (i, b"x" * (i % 23)) for i in range(total)]
            got = H._parse_log_ring(*self.ring(lines))
            self.assertGreater(len(got), 100)
            self.assertEqual(got, lines[-len(got):], total)

    def test_what_is_not_a_record_is_skipped(self):
        def rec(n, body):
            return struct.pack("<II", 0x676F4C52, n) + body
        long = H._LOG_RING_MAX_RECORD + 1       # longer than the kernel writes
        data = (rec(2, b"a\n") + rec(long, b"y" * 8) + rec(2, b"b\n") + b"z" * long
                + rec(100, b"cut off"))
        self.assertEqual(H._parse_log_ring(data, len(data)), [b"a\n", b"b\n"])


class ReadAndSave(unittest.TestCase):
    """A guest whose memory holds the ring at RING and its cursor at CURSOR."""
    RING, CURSOR, SIZE = 0x4000000, 0x51F8, 1 << 12
    LINES = [b"[BOOT] tid=%d entering bootstrap\n" % i for i in range(9)]

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.alive, self.saved_at_kill = True, None
        for name, new in (("HARNESS_DIR", self.dir), ("_qmp_command", self.qmp),
                          ("_session_pid_check", lambda *a: (self.alive, None)),
                          ("_signal_session_pid", self.kill), ("_out", self.outs)):
            p = mock.patch.object(H, name, new)
            p.start()
            self.addCleanup(p.stop)
        self.out = []
        self.sess = {"sid": "s1", "pid": 1, "qmp_sock": "q",
                     "serial_log": str(self.dir / "s1.serial.log")}
        H._save_session(self.sess)
        self.boot()

    def boot(self, size=SIZE, ring=RING, cursor=CURSOR):
        # The line as the kernel's own format string gives it.
        src = (SCRIPTS.parent / "kernel/src/drivers/log_ring.rs").read_text()
        line = re.search(r'"(\[LOG-RING\] backing buffer ready: .*)"', src).group(1)
        for v in (str(size), hex(ring), hex(ring + (0xFFFF8 << 44)), hex(cursor)):
            line = re.sub(r"\{[^}]*\}", v, line, count=1)
        Path(self.sess["serial_log"]).write_text(f"first\n{line}\n")

    def outs(self, obj):
        self.out.append(obj)

    def qmp(self, _sock, cmd, a):
        self.assertEqual(cmd, "pmemsave")
        if not self.alive:
            return {"error": "QMP socket not available"}
        buf = b"".join(struct.pack("<II", 0x676F4C52, len(b)) + b for b in self.LINES)
        mem = {self.RING: buf, self.CURSOR: struct.pack("<Q", len(buf))}.get(a["val"], b"")
        Path(a["filename"]).write_bytes(mem.ljust(a["size"], b"\0")[:a["size"]])
        return {"return": {}}

    def kill(self, *_a, **_k):
        self.saved_at_kill = H._log_ring_file("s1").exists()
        self.alive = False

    def reap(self):
        det = mock.Mock(reap_frozen_secs=200.0, reap_sc_at=9, last_sc=9, sc_delta=9,
                        reap_sc=5, reap_secs=180.0)
        with mock.patch.object(sys, "stderr"):
            H._ll_reap_session("s1", "q", 1, det, "libxul")

    def test_the_ring_is_found_from_the_line_the_kernel_prints(self):
        got = H._read_log_ring_qmp(self.sess)
        self.assertEqual(got["text"].encode(), b"".join(self.LINES))
        self.assertEqual((got["cap"], got["emitted_records"]), (self.SIZE, 9))

    def test_no_ring_at_the_address_is_not_a_success(self):
        for wrong in ({"ring": 0x1000000}, {"cursor": 0x9000}, {"size": 0}):
            self.boot(**wrong)
            self.assertIsNone(H._read_log_ring_qmp(self.sess), wrong)

    def test_stop_saves_the_ring_before_it_ends_the_guest(self):
        H.cmd_stop(argparse.Namespace(sid="s1"))
        self.assertTrue(self.saved_at_kill)
        saved = Path(self.out[-1]["log_ring"])
        self.assertEqual(saved.read_bytes(), b"".join(self.LINES))

    def test_the_auto_reap_saves_it_for_the_readers(self):
        self.reap()
        self.assertTrue(self.saved_at_kill)
        self.assertEqual(H._log_lines(self.sess)[-1], "[BOOT] tid=8 entering bootstrap")
        H.cmd_log_ring(argparse.Namespace(sid="s1", log_action="drain"))
        self.assertEqual((self.out[-1]["source"], self.out[-1]["text"].encode()),
                         ("file", b"".join(self.LINES)))

    def test_a_ring_that_cannot_be_saved_does_not_keep_the_guest_alive(self):
        for end in (self.reap, lambda: H.cmd_stop(argparse.Namespace(sid="s1"))):
            self.alive = True
            with mock.patch.object(H.Path, "write_text", side_effect=OSError(28, "full")), \
                    mock.patch.object(H, "_change_session", lambda sid, f: f(dict(self.sess))), \
                    mock.patch.object(sys, "stderr"):
                end()
            self.assertFalse(self.alive)


class SilentQemu(unittest.TestCase):
    def test_a_qemu_that_does_not_accept_does_not_block_the_caller(self):
        with tempfile.TemporaryDirectory() as d, \
                socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as srv:
            path = str(Path(d) / "q")
            srv.bind(path)
            srv.listen(0)
            for _ in range(64):                       # fill the queue
                c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.addCleanup(c.close)
                c.setblocking(False)
                try:
                    c.connect(path)
                except BlockingIOError:
                    break
            else:
                self.fail("the queue never filled")
            got = []
            t = threading.Thread(target=lambda: got.append(H.QMP(path).connect(timeout=0.1)),
                                 daemon=True)
            t.start()
            t.join(20)
            self.assertEqual(got, [False])


if __name__ == "__main__":
    unittest.main()
